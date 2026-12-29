//! Who produced a result: the tenant it belongs to and the machine it came
//! from. Stamped on every envelope and on the package manifest.
//!
//! The endpoint does not decide which device it is. It describes itself
//! the same way every time, and the tenant issues the device ID:
//!
//! - The **instance ID** is calculated here from four values read off the
//!   machine. Nothing is stored. It identifies one continuous instance of a
//!   machine: a clone gets a different one, and so does a virtual machine
//!   that has been rolled back to a snapshot.
//! - The four values are recorded beside it, so a tenant can see that two
//!   instances are the same machine before and after a rollback.
//! - The **history** in each manifest is how a tenant catches the case no
//!   calculation can: two copies of a machine identical in every value read.
//!   After the copy each keeps its own boot history, and a package that
//!   does not continue the last one's history came from a different machine.

use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::hash::hex;
use crate::registry::Platform;
use crate::vmgen;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    /// Empty for a standalone run that was not given a tenant.
    pub tenant_id: String,
    /// `SHA-256(firmware UUID | TPM key hash | OS install ID | VM generation
    /// ID)`, each lower-cased, with `0` in place of a value the machine does
    /// not have. Null when a value the machine has could not be read: a
    /// wrong ID is worse than none.
    pub instance_id: Option<String>,
    /// `strong`: a TPM key or a VM generation ID is among the inputs, so a
    /// manufacturer or hypervisor vouches for it. `weak`: neither is, and a
    /// copy of this machine could calculate the same ID. `incomplete`: not
    /// all inputs could be read, normally because the agent is not elevated.
    pub instance_grade: String,
    /// Which inputs were present, joined with `+`.
    pub instance_source: String,
    /// The inputs as read. The firmware UUID is the ID a virtualization
    /// team or cloud provider knows a virtual machine by.
    pub firmware_uuid: Option<String>,
    /// SHA-256 of the TPM's endorsement public key. Unique to the chip.
    pub tpm_key_hash: Option<String>,
    pub os_install_id: Option<String>,
    /// Null on a physical machine and on a hypervisor that provides none.
    pub vm_generation_id: Option<String>,
    /// Whether the hardware is a virtual machine. Null if it cannot be told.
    pub virtual_machine: Option<bool>,
    /// Manufacturer and model as the firmware reports them.
    pub hardware_model: String,
    pub hostname: String,
    pub os: String,
    pub os_version: String,
    pub architecture: String,
}

/// What the machine's own logs say about when it has started. On one
/// machine this only ever grows; two copies of a machine share it up to the
/// copy and differ afterwards.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    /// When the running system started, UTC epoch milliseconds.
    pub current_boot: Option<i64>,
    /// Every start still in the system's log, oldest first.
    pub boots: Vec<Boot>,
    /// Where `boots` was read from. Empty when it could not be read.
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Boot {
    /// The log's own identifier for the entry: a record number on Windows,
    /// a boot ID on Linux.
    pub id: String,
    /// UTC epoch milliseconds.
    pub time: i64,
}

impl Identity {
    /// Reads who this machine is. Writes nothing.
    pub fn detect(tenant_id: &str) -> Identity {
        Identity::detect_with_history(tenant_id).0
    }

    pub fn detect_with_history(tenant_id: &str) -> (Identity, History) {
        let platform = Platform::current();
        let (mut machine, history) = machine(platform);
        let generation = vmgen::read();
        if let vmgen::Generation::Id(id) = &generation {
            machine.generation = id.clone();
        }
        // The TPM key, the generation ID, and on Linux the firmware UUID
        // can only be read with administrator or root rights. Without them
        // "not there" and "not allowed" look the same.
        let elevated = crate::privilege::is_elevated() == Some(true);
        let complete = elevated && generation != vmgen::Generation::Unreadable;
        let (instance_id, instance_grade, mut instance_source) = machine.instance(complete);
        // Say what stood in the way, so "incomplete" is never a dead end.
        if !elevated {
            instance_source.push_str("+not_elevated");
        } else if generation == vmgen::Generation::Unreadable {
            instance_source.push_str("+vm_generation_id_unreadable");
        }
        let optional = |value: &str| {
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_ascii_lowercase())
        };
        let identity = Identity {
            tenant_id: tenant_id.to_string(),
            instance_id,
            instance_grade: instance_grade.to_string(),
            instance_source,
            firmware_uuid: optional(&machine.uuid),
            tpm_key_hash: optional(&machine.tpm),
            os_install_id: optional(&machine.os_id),
            vm_generation_id: optional(&machine.generation),
            // Only a virtual machine has a generation ID device at all.
            virtual_machine: if generation == vmgen::Generation::Absent {
                is_virtual(&machine.vendor, &machine.model)
            } else {
                Some(true)
            },
            hardware_model: hardware(&machine),
            hostname: hostname(),
            os: platform.as_str().to_string(),
            os_version: os_version(platform),
            architecture: architecture(),
        };
        (identity, history)
    }
}

fn sha256_hex(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

/// What is read from the machine to describe it. Any value may be empty.
#[derive(Debug, Default, PartialEq, Eq)]
struct Machine {
    /// Firmware UUID. `uuid_source` names where it came from.
    uuid: String,
    uuid_source: &'static str,
    /// SHA-256 of the TPM endorsement public key, hex.
    tpm: String,
    /// Created when the operating system was installed: `MachineGuid` on
    /// Windows, `/etc/machine-id` on Linux. `os_id_source` names it.
    os_id: String,
    os_id_source: &'static str,
    /// VM generation ID, 32 hex digits.
    generation: String,
    vendor: String,
    model: String,
    /// The maker and name of the main board, where the firmware gives them.
    board_vendor: String,
    board: String,
}

/// What a firmware says where its maker left a field as it came: nothing
/// about this machine.
fn is_placeholder(text: &str) -> bool {
    let text = text.trim().to_ascii_lowercase();
    text.is_empty()
        || [
            "system product name",
            "system manufacturer",
            "system version",
            "to be filled by o.e.m.",
            "default string",
            "not specified",
            "not applicable",
            "o.e.m.",
            "oem",
            "none",
            "unknown",
            "all series",
        ]
        .contains(&text.as_str())
}

/// The machine's maker and model, as far as the firmware names them. A
/// machine put together from parts has no model of its own: its firmware
/// still says "System Product Name". Its main board does have a name, and
/// that is given instead, as what it is.
fn hardware(machine: &Machine) -> String {
    let named = |text: &str| (!is_placeholder(text)).then(|| text.trim().to_string());
    let join =
        |parts: [Option<String>; 2]| parts.into_iter().flatten().collect::<Vec<_>>().join(" ");
    match named(&machine.model) {
        Some(model) => join([named(&machine.vendor), Some(model)]),
        None => match named(&machine.board) {
            Some(board) => {
                let maker = named(&machine.board_vendor).or_else(|| named(&machine.vendor));
                format!(
                    "{} (main board; the machine has no model name)",
                    join([maker, Some(board)])
                )
            }
            None => named(&machine.vendor).unwrap_or_default(),
        },
    }
}

impl Machine {
    /// The instance ID, its grade, and the names of the inputs present.
    ///
    /// `SHA-256("{uuid}|{tpm}|{os_id}|{generation}")`, lower-cased, with `0`
    /// for an input the machine does not have.
    ///
    /// - The firmware UUID separates different hardware, virtual machines
    ///   cloned by their hypervisor, and cloud instances.
    /// - The TPM key separates boards shipped with the same UUID.
    /// - The OS install ID separates two installs on one machine.
    /// - The generation ID separates copies of a virtual machine that kept
    ///   its UUID. It also changes when a machine is rolled back.
    ///
    /// Network adapters, addresses and disks are deliberately left out.
    /// They change when a laptop moves networks, a dock is plugged in or a
    /// disk is replaced, which would turn one machine into many.
    fn instance(&self, complete: bool) -> (Option<String>, &'static str, String) {
        let field = |value: &str| {
            let value = value.trim().to_ascii_lowercase();
            if value.is_empty() {
                "0".to_string()
            } else {
                value
            }
        };
        let inputs = [
            (field(&self.uuid), self.uuid_source),
            (field(&self.tpm), "tpm_key"),
            (field(&self.os_id), self.os_id_source),
            (field(&self.generation), "vm_generation_id"),
        ];
        let source = inputs
            .iter()
            .filter(|(value, _)| value != "0")
            .map(|(_, name)| *name)
            .collect::<Vec<_>>()
            .join("+");
        // With neither a firmware UUID, a TPM key nor an install ID there
        // is nothing here that says which machine this is.
        let anchored = inputs[..3].iter().any(|(value, _)| value != "0");
        if !complete || !anchored {
            return (None, "incomplete", source);
        }
        let id = sha256_hex(
            &inputs
                .iter()
                .map(|(value, _)| value.as_str())
                .collect::<Vec<_>>()
                .join("|"),
        );
        let vouched = inputs[1].0 != "0" || inputs[3].0 != "0";
        (Some(id), if vouched { "strong" } else { "weak" }, source)
    }
}

/// Whether the firmware's manufacturer and model are those of a hypervisor.
/// `None` when neither could be read.
fn is_virtual(vendor: &str, model: &str) -> Option<bool> {
    let text = format!("{vendor} {model}").to_ascii_lowercase();
    if text.trim().is_empty() {
        return None;
    }
    const MARKERS: &[&str] = &[
        "vmware",
        "virtualbox",
        "innotek",
        "qemu",
        "kvm",
        "xen",
        "virtual machine", // Hyper-V and Azure
        "parallels",
        "bochs",
        "bhyve",
        "amazon ec2",
        "google compute engine",
        "openstack",
        "nutanix",
        "rhev",
        "ovirt",
        "digitalocean",
        "virtualmac",
        "firecracker",
    ];
    Some(MARKERS.iter().any(|marker| text.contains(marker)))
}

/// Runs a program that comes with the system, found by its whole path
/// (see `elevate::system_program`), and gives what it printed.
fn run(program: &str, args: &[&str]) -> Option<String> {
    let program = crate::elevate::system_program(program)?;
    let mut command = Command::new(program);
    let out = crate::elevate::without_a_window(command.args(args))
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn read_trimmed(path: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// One PowerShell start for every value: each start costs about a second.
/// Times are printed as UTC epoch milliseconds so nothing here has to parse
/// a date in the machine's own language.
const WINDOWS_MACHINE_SCRIPT: &str = "$ErrorActionPreference='SilentlyContinue'; \
    'uuid=' + (Get-CimInstance Win32_ComputerSystemProduct).UUID; \
    'osid=' + (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography').MachineGuid; \
    $c = Get-CimInstance Win32_ComputerSystem; \
    'vendor=' + $c.Manufacturer; \
    'model=' + $c.Model; \
    $b = Get-CimInstance Win32_BaseBoard; \
    'boardvendor=' + $b.Manufacturer; \
    'board=' + $b.Product; \
    'tpm=' + (Get-TpmEndorsementKeyInfo -HashAlgorithm sha256).PublicKeyHash; \
    $o = Get-CimInstance Win32_OperatingSystem; \
    if ($o) { 'boot=' + ([DateTimeOffset]$o.LastBootUpTime).ToUnixTimeMilliseconds() }; \
    Get-WinEvent -FilterHashtable @{LogName='System'; \
        ProviderName='Microsoft-Windows-Kernel-General'; Id=12} -MaxEvents 1000 | \
        ForEach-Object { 'bootrec=' + $_.RecordId + ',' + \
            ([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds() }";

fn machine(platform: Platform) -> (Machine, History) {
    match platform {
        Platform::Windows => run(
            r"WindowsPowerShell\v1.0\powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                WINDOWS_MACHINE_SCRIPT,
            ],
        )
        .map(|text| parse_key_values(&text))
        .unwrap_or_default(),
        Platform::Linux => (
            Machine {
                uuid: read_trimmed("/sys/class/dmi/id/product_uuid")
                    .filter(|u| is_real_uuid(u))
                    .unwrap_or_default(),
                uuid_source: "smbios_uuid",
                // Not read yet: it needs the TPM tools, not a file.
                tpm: String::new(),
                os_id: read_trimmed("/etc/machine-id").unwrap_or_default(),
                os_id_source: "machine_id",
                generation: String::new(),
                vendor: read_trimmed("/sys/class/dmi/id/sys_vendor").unwrap_or_default(),
                model: read_trimmed("/sys/class/dmi/id/product_name").unwrap_or_default(),
                board_vendor: read_trimmed("/sys/class/dmi/id/board_vendor").unwrap_or_default(),
                board: read_trimmed("/sys/class/dmi/id/board_name").unwrap_or_default(),
            },
            History {
                current_boot: std::fs::read_to_string("/proc/stat")
                    .ok()
                    .and_then(|text| parse_proc_stat_boot(&text)),
                boots: run("journalctl", &["--list-boots", "-o", "json", "--no-pager"])
                    .map(|json| parse_journal_boots(&json))
                    .unwrap_or_default(),
                source: "journal".to_string(),
            }
            .sourced(),
        ),
        // macOS has one identifier for both roles, the platform UUID, and
        // no TPM. Its boot history is not read yet.
        Platform::Macos => (
            Machine {
                uuid: run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"])
                    .and_then(|text| parse_ioreg_uuid(&text))
                    .unwrap_or_default(),
                uuid_source: "platform_uuid",
                tpm: String::new(),
                os_id: String::new(),
                os_id_source: "",
                generation: String::new(),
                vendor: "Apple".to_string(),
                model: run("sysctl", &["-n", "hw.model"])
                    .map(|m| m.trim().to_string())
                    .unwrap_or_default(),
                ..Machine::default()
            },
            History {
                current_boot: run("sysctl", &["-n", "kern.boottime"])
                    .and_then(|text| parse_kern_boottime(&text)),
                boots: Vec::new(),
                source: String::new(),
            },
        ),
    }
}

impl History {
    /// Oldest first, and no source named when nothing was read.
    fn sourced(mut self) -> History {
        self.boots
            .sort_by(|a, b| a.time.cmp(&b.time).then_with(|| a.id.cmp(&b.id)));
        if self.boots.is_empty() {
            self.source.clear();
        }
        self
    }
}

/// Reads the `key=value` lines the Windows script prints.
fn parse_key_values(text: &str) -> (Machine, History) {
    let value = |key: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(key))
            .map(|v| v.trim().to_string())
            .unwrap_or_default()
    };
    let uuid = value("uuid=");
    let tpm = value("tpm=");
    let machine = Machine {
        uuid: if is_real_uuid(&uuid) {
            uuid
        } else {
            String::new()
        },
        uuid_source: "smbios_uuid",
        // A key hash is hex and nothing else; anything else is an error
        // message that slipped through.
        tpm: if tpm.len() >= 32 && tpm.chars().all(|c| c.is_ascii_hexdigit()) {
            tpm
        } else {
            String::new()
        },
        os_id: value("osid="),
        os_id_source: "machine_guid",
        generation: String::new(),
        vendor: value("vendor="),
        model: value("model="),
        board_vendor: value("boardvendor="),
        board: value("board="),
    };
    let boots = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("bootrec="))
        .filter_map(|entry| {
            let (id, time) = entry.split_once(',')?;
            Some(Boot {
                id: id.trim().to_string(),
                time: time.trim().parse().ok()?,
            })
        })
        .collect();
    let history = History {
        current_boot: value("boot=").parse().ok(),
        boots,
        source: "system_event_log".to_string(),
    }
    .sourced();
    (machine, history)
}

/// `btime 1700000000` in `/proc/stat`: seconds since 1970.
fn parse_proc_stat_boot(text: &str) -> Option<i64> {
    let seconds: i64 = text
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    Some(seconds * 1000)
}

/// `journalctl --list-boots -o json`: an array of boots, times in
/// microseconds.
fn parse_journal_boots(json: &str) -> Vec<Boot> {
    let Ok(serde_json::Value::Array(boots)) = serde_json::from_str(json) else {
        return Vec::new();
    };
    boots
        .iter()
        .filter_map(|boot| {
            Some(Boot {
                id: boot["boot_id"].as_str()?.to_string(),
                time: boot["first_entry"].as_i64()? / 1000,
            })
        })
        .collect()
}

/// `{ sec = 1700000000, usec = 0 } Tue Nov 14 ...` from `sysctl kern.boottime`.
fn parse_kern_boottime(text: &str) -> Option<i64> {
    let seconds: i64 = text
        .split("sec = ")
        .nth(1)?
        .split(',')
        .next()?
        .trim()
        .parse()
        .ok()?;
    Some(seconds * 1000)
}

/// Firmware that was never given a UUID reports all zeros or all Fs, which
/// would make every such machine the same endpoint.
fn is_real_uuid(uuid: &str) -> bool {
    let digits: Vec<char> = uuid.chars().filter(char::is_ascii_hexdigit).collect();
    digits.len() == 32
        && !digits.iter().all(|c| *c == '0')
        && !digits.iter().all(|c| c.eq_ignore_ascii_case(&'f'))
}

fn parse_ioreg_uuid(text: &str) -> Option<String> {
    let line = text.lines().find(|l| l.contains("\"IOPlatformUUID\""))?;
    let value = line.split('=').nth(1)?.trim().trim_matches('"');
    is_real_uuid(value).then(|| value.to_string())
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| read_trimmed("/proc/sys/kernel/hostname"))
        .or_else(|| run("hostname", &[]).map(|h| h.trim().to_string()))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn os_version(platform: Platform) -> String {
    let version = match platform {
        Platform::Linux => std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|text| parse_os_release(&text)),
        Platform::Macos => run("sw_vers", &["-productVersion"]),
        Platform::Windows => run("cmd.exe", &["/c", "ver"]),
    };
    version.map(|v| v.trim().to_string()).unwrap_or_default()
}

/// The machine's processor, not this program's: an x64 build that Windows
/// on ARM or macOS on Apple silicon is translating still reports the ARM
/// processor it runs on. In the names the build itself would use
/// (`x86_64`, `aarch64`), which is what it falls back to where the machine
/// will not say.
fn architecture() -> String {
    named(machine_says().as_deref())
}

/// What a system calls a processor, in one set of names.
fn named(machine: Option<&str>) -> String {
    let Some(machine) = machine.map(str::trim).filter(|name| !name.is_empty()) else {
        return std::env::consts::ARCH.to_string();
    };
    match machine.to_ascii_lowercase().as_str() {
        "amd64" | "x86_64" | "x64" => "x86_64".to_string(),
        "arm64" | "aarch64" => "aarch64".to_string(),
        "x86" | "i386" | "i486" | "i586" | "i686" => "x86".to_string(),
        other => other.to_string(),
    }
}

/// Windows keeps the machine's own answer in the registry. What a process
/// is told in its environment is the processor it was built for.
#[cfg(windows)]
fn machine_says() -> Option<String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain(std::iter::once(0)).collect() };
    let key = wide("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment");
    let name = wide("PROCESSOR_ARCHITECTURE");
    let mut text = [0u16; 64];
    let mut bytes = std::mem::size_of_val(&text) as u32;
    // SAFETY: each pointer is to a live local buffer that ends in a
    // terminator, and the buffer written to is passed with its size.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            text.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let length = text.iter().position(|&unit| unit == 0).unwrap_or(text.len());
    Some(String::from_utf16_lossy(&text[..length]))
}

/// The kernel's name for the machine. macOS gives a translated program
/// the name of the processor it was built for, so it is asked first
/// whether the processor is Apple silicon.
#[cfg(unix)]
fn machine_says() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let mut is_arm = 0i32;
        let mut size = std::mem::size_of::<i32>();
        // SAFETY: the name ends in a terminator, and the number written to
        // is passed with its size.
        let found = unsafe {
            libc::sysctlbyname(
                c"hw.optional.arm64".as_ptr(),
                (&mut is_arm as *mut i32).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if found == 0 && is_arm == 1 {
            return Some("arm64".to_string());
        }
    }
    // SAFETY: uname fills the struct it is given, zeroed here.
    let mut name: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut name) } != 0 {
        return None;
    }
    let bytes: Vec<u8> = name
        .machine
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(not(any(windows, unix)))]
fn machine_says() -> Option<String> {
    None
}

fn parse_os_release(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim().trim_matches('"').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "4C4C4544-0042-3510-8056-B4C04F4B4E32";
    const OS_ID: &str = "D2B5E1A0-7C1F-4E0B-9B55-0C6A7E1F2A33";
    const TPM: &str = "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08";
    const GENERATION: &str = "99aabbccddeeff001122334455667788";

    fn machine(tpm: &str, generation: &str) -> Machine {
        Machine {
            uuid: format!(" {UUID} "),
            uuid_source: "smbios_uuid",
            tpm: tpm.into(),
            os_id: OS_ID.into(),
            os_id_source: "machine_guid",
            generation: generation.into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_processor_is_named_one_way_whatever_the_system_calls_it() {
        assert_eq!(named(Some("AMD64")), "x86_64");
        assert_eq!(named(Some("x86_64")), "x86_64");
        assert_eq!(named(Some("ARM64")), "aarch64");
        assert_eq!(named(Some("arm64")), "aarch64");
        assert_eq!(named(Some("aarch64\n")), "aarch64");
        assert_eq!(named(Some("x86")), "x86");
        assert_eq!(named(Some("i686")), "x86");
        // One with no other name is given as the system gives it.
        assert_eq!(named(Some("riscv64")), "riscv64");
        // Where the machine will not say, the build's own is all there is.
        assert_eq!(named(None), std::env::consts::ARCH);
        assert_eq!(named(Some("  ")), std::env::consts::ARCH);
    }

    /// A build for the machine's own processor must agree with the machine.
    #[test]
    fn this_machine_names_the_processor_this_test_was_built_for() {
        if matches!(std::env::consts::ARCH, "x86_64" | "aarch64") && !translated() {
            assert_eq!(architecture(), std::env::consts::ARCH);
        }
    }

    /// Whether this test is itself being translated: an x64 build on an
    /// ARM machine, where the two rightly differ.
    fn translated() -> bool {
        std::env::consts::ARCH == "x86_64" && architecture() == "aarch64"
    }

    #[test]
    fn a_machine_built_from_parts_is_named_for_its_main_board() {
        let of = |vendor: &str, model: &str, board_vendor: &str, board: &str| {
            hardware(&Machine {
                vendor: vendor.into(),
                model: model.into(),
                board_vendor: board_vendor.into(),
                board: board.into(),
                ..Machine::default()
            })
        };
        // A machine with a model of its own is named by it.
        assert_eq!(
            of("Dell Inc.", "XPS 15 9520", "Dell Inc.", "0RH4N5"),
            "Dell Inc. XPS 15 9520"
        );
        // One whose firmware was left as it came is named by its board.
        assert_eq!(
            of(
                "ASUS",
                "System Product Name",
                "ASUSTeK COMPUTER INC.",
                "PRIME X570-P"
            ),
            "ASUSTeK COMPUTER INC. PRIME X570-P (main board; the machine has no model name)"
        );
        assert_eq!(
            of(
                "System manufacturer",
                "To Be Filled By O.E.M.",
                "",
                "B450M Pro4"
            ),
            "B450M Pro4 (main board; the machine has no model name)"
        );
        // Nothing named anywhere: the maker if there is one, or nothing.
        assert_eq!(
            of("ASUS", "System Product Name", "", "Default string"),
            "ASUS"
        );
        assert_eq!(of("", "", "", ""), "");
    }

    #[test]
    fn placeholder_uuids_are_rejected() {
        assert!(is_real_uuid("4C4C4544-0042-3510-8056-B4C04F4B4E32"));
        assert!(!is_real_uuid("00000000-0000-0000-0000-000000000000"));
        assert!(!is_real_uuid("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"));
        assert!(!is_real_uuid("Not Available"));
        assert!(!is_real_uuid(""));
    }

    #[test]
    fn the_instance_id_is_the_four_inputs_in_order_with_0_for_what_is_absent() {
        let (id, grade, source) = machine(TPM, GENERATION).instance(true);
        assert_eq!(
            id.unwrap(),
            sha256_hex(&format!(
                "{}|{}|{}|{}",
                UUID.to_lowercase(),
                TPM.to_lowercase(),
                OS_ID.to_lowercase(),
                GENERATION
            ))
        );
        assert_eq!(grade, "strong");
        assert_eq!(source, "smbios_uuid+tpm_key+machine_guid+vm_generation_id");

        // A physical machine: a TPM, no generation ID.
        let (id, grade, source) = machine(TPM, "").instance(true);
        assert_eq!(
            id.unwrap(),
            sha256_hex(&format!(
                "{}|{}|{}|0",
                UUID.to_lowercase(),
                TPM.to_lowercase(),
                OS_ID.to_lowercase()
            ))
        );
        assert_eq!(grade, "strong");
        assert_eq!(source, "smbios_uuid+tpm_key+machine_guid");
    }

    #[test]
    fn the_same_machine_calculates_the_same_id_every_time() {
        assert_eq!(
            machine(TPM, GENERATION).instance(true),
            machine(&TPM.to_lowercase(), &GENERATION.to_uppercase()).instance(true),
            "letter case and stray spaces must not matter"
        );
    }

    #[test]
    fn copies_that_differ_only_in_generation_id_get_different_ids() {
        let original = machine("", GENERATION).instance(true).0.unwrap();
        let clone = machine("", "0f0e0d0c0b0a09080706050403020100")
            .instance(true)
            .0
            .unwrap();
        assert_ne!(original, clone);
    }

    #[test]
    fn an_id_nothing_vouches_for_is_weak_and_an_unreadable_one_is_not_given() {
        // A VM whose hypervisor provides no generation ID.
        let (id, grade, _) = machine("", "").instance(true);
        assert!(id.is_some());
        assert_eq!(grade, "weak");

        // Not elevated: an input may be there and unread.
        let (id, grade, source) = machine(TPM, GENERATION).instance(false);
        assert_eq!(id, None);
        assert_eq!(grade, "incomplete");
        assert!(source.contains("tpm_key"));

        // A generation ID alone does not say which machine this is.
        let adrift = Machine {
            generation: GENERATION.into(),
            ..Default::default()
        };
        assert_eq!(adrift.instance(true).0, None);
        assert_eq!(Machine::default().instance(true).1, "incomplete");
    }

    #[test]
    fn reads_what_the_windows_script_prints() {
        let (machine, history) = parse_key_values(&format!(
            "uuid={UUID}\r\nosid=d2b5e1a0-7c1f-4e0b-9b55-0c6a7e1f2a33  \r\nvendor=Dell Inc.\r\nmodel=XPS 15 9520\r\ntpm={TPM}\r\nboot=1795970000000\r\nbootrec=5120,1795970000123\r\nbootrec=4410,1794429215436\r\nbootrec=junk\r\n"
        ));
        assert_eq!(machine.uuid, UUID);
        assert_eq!(machine.os_id, "d2b5e1a0-7c1f-4e0b-9b55-0c6a7e1f2a33");
        assert_eq!(machine.tpm, TPM);
        assert_eq!(machine.vendor, "Dell Inc.");
        assert_eq!(machine.model, "XPS 15 9520");
        assert_eq!(history.current_boot, Some(1_795_970_000_000));
        assert_eq!(history.source, "system_event_log");
        assert_eq!(
            history.boots,
            vec![
                Boot {
                    id: "4410".into(),
                    time: 1_794_429_215_436
                },
                Boot {
                    id: "5120".into(),
                    time: 1_795_970_000_123
                },
            ],
            "oldest first"
        );

        let (bare, history) =
            parse_key_values("uuid=FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF\r\nosid=\r\ntpm=\r\n");
        assert_eq!(
            bare.instance(true).0,
            None,
            "a placeholder UUID is not an identifier"
        );
        assert_eq!(history, History::default());
        let (odd, _) = parse_key_values("tpm=Get-TpmEndorsementKeyInfo : not found\r\n");
        assert_eq!(odd.tpm, "", "an error message is not a key hash");
    }

    #[test]
    fn reads_boot_times_from_linux_and_macos() {
        assert_eq!(
            parse_proc_stat_boot("cpu  1 2 3\nbtime 1700000000\nprocesses 5\n"),
            Some(1_700_000_000_000)
        );
        assert_eq!(parse_proc_stat_boot("cpu 1 2 3\n"), None);
        let boots = parse_journal_boots(
            r#"[{"index":-1,"boot_id":"aaaa","first_entry":1700000000000000,"last_entry":1700000100000000},
                {"index":0,"boot_id":"bbbb","first_entry":1700000200000000,"last_entry":1700000300000000}]"#,
        );
        assert_eq!(boots.len(), 2);
        assert_eq!(boots[1].id, "bbbb");
        assert_eq!(boots[1].time, 1_700_000_200_000);
        assert!(parse_journal_boots("No journal files were found.").is_empty());
        assert_eq!(
            parse_kern_boottime("{ sec = 1700000000, usec = 123 } Tue Nov 14 22:13:20 2023"),
            Some(1_700_000_000_000)
        );
    }

    #[test]
    fn hypervisors_are_recognised_by_what_the_firmware_reports() {
        assert_eq!(
            is_virtual("VMware, Inc.", "VMware Virtual Platform"),
            Some(true)
        );
        assert_eq!(
            is_virtual("Microsoft Corporation", "Virtual Machine"),
            Some(true)
        );
        assert_eq!(is_virtual("innotek GmbH", "VirtualBox"), Some(true));
        assert_eq!(
            is_virtual("QEMU", "Standard PC (Q35 + ICH9, 2009)"),
            Some(true)
        );
        assert_eq!(is_virtual("Amazon EC2", "t3.large"), Some(true));
        assert_eq!(is_virtual("Dell Inc.", "XPS 15 9520"), Some(false));
        assert_eq!(
            is_virtual("Microsoft Corporation", "Surface Laptop 5"),
            Some(false)
        );
        assert_eq!(is_virtual("", " "), None);
    }

    #[test]
    fn reads_the_uuid_out_of_ioreg_output() {
        let sample = "    | {\n      \"IOPlatformSerialNumber\" = \"C02XXXXXXXXX\"\n      \"IOPlatformUUID\" = \"564D8E0A-1B2C-4D5E-9F00-A1B2C3D4E5F6\"\n    }";
        assert_eq!(
            parse_ioreg_uuid(sample).as_deref(),
            Some("564D8E0A-1B2C-4D5E-9F00-A1B2C3D4E5F6")
        );
        assert_eq!(parse_ioreg_uuid("nothing here"), None);
    }

    #[test]
    fn reads_the_name_out_of_os_release() {
        let sample = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\n";
        assert_eq!(
            parse_os_release(sample).as_deref(),
            Some("Ubuntu 24.04.1 LTS")
        );
    }

    #[test]
    fn detect_is_stable_and_well_formed() {
        let (a, history_a) = Identity::detect_with_history("tenant-1");
        let (b, history_b) = Identity::detect_with_history("tenant-1");
        assert_eq!(a, b);
        assert_eq!(history_a, history_b);
        assert!(!a.hostname.is_empty());
        assert_eq!(a.tenant_id, "tenant-1");
        match a.instance_grade.as_str() {
            "incomplete" => assert_eq!(a.instance_id, None),
            "strong" | "weak" => assert_eq!(a.instance_id.unwrap().len(), 64),
            other => panic!("unexpected grade {other}"),
        }
    }
}
