//! What the machine says of itself (`system_info`, on Windows): its name,
//! its Windows, its clock, and when it was last shut down.
//!
//! An examination starts here. Every time in every other artifact is read
//! against this machine's time zone; "which machine is this" and "how long
//! has this Windows been on it" come before anything else. It is all in
//! the registry, a value at a time, in the SYSTEM and SOFTWARE hives.
//!
//! An entry is one fact: what it is, what it is as a person would say it,
//! and where it was read.
//!
//!   source, hive_state    the hive, and whether its logs had to be replayed
//!   category              `Identity`, `Operating system`, `Time`,
//!                         `Shutdown`, `Settings` or `Previous installation`
//!   name                  the fact: `Computer name`, `Time zone`
//!   value                 as a person would say it: a time in UTC, an
//!                         offset as `UTC-05:00`, a setting in words
//!   raw                   as the registry has it, where that is something
//!                         else: seconds since 1970, a number of minutes,
//!                         the bytes of a time
//!   value_type            the registry type of the value it was read from
//!   key_path, value_name  where it was read. `value_name` is empty for a
//!                         fact put together from several values
//!   key_last_write        when that key was last written, UTC epoch ms
//!   control_set           for a fact from the SYSTEM hive, the control set
//!                         it is in. Windows keeps more than one: the one
//!                         in use and one or more to fall back on
//!   current_control_set   whether that is the one in use
//!
//! Only facts the hive has are entries: a value that is not there is not.
//! A value that is there and empty is: a machine in no domain has a
//! `Domain` with nothing in it, and that is what it says.
//!
//! `Operating system` has one fact put together from several, `Windows`:
//! the name, version and build as they are usually said. Windows 11 still
//! calls itself Windows 10 in `ProductName`; a build of 22000 or later is
//! Windows 11 and is called so there. `ProductName` as the hive has it is
//! an entry of its own.
//!
//! When Windows is upgraded in place it leaves a record of what it
//! replaced, under `Setup\Source OS`, one key for each time. Those are the
//! `Previous installation` facts, and the key's own name says when.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, filetime_ms, Hive, Key};
use crate::run_keys::{shown, type_name, HiveKind, Place};
use crate::services::{current_control_set, windows_folder};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: [&str; 12] = [
    "source",
    "hive_state",
    "category",
    "name",
    "value",
    "raw",
    "value_type",
    "key_path",
    "value_name",
    "key_last_write",
    "control_set",
    "current_control_set",
];

pub struct MachineInfo;

/// How a value is said.
#[derive(Clone, Copy)]
enum How {
    /// As it is.
    Plain,
    /// Seconds since 1970.
    UnixSeconds,
    /// A Windows time, as a number or as its eight bytes.
    FileTime,
    /// Minutes to add to local time to get UTC.
    Bias,
    /// Whether NTFS keeps the time a file was last read.
    LastAccess,
    /// Whether connections by remote desktop are refused.
    DenyRemoteDesktop,
    /// Zero for no, anything else for yes.
    YesNo,
    /// What is written to disk when Windows stops on an error.
    CrashDump,
}

/// (category, name, key, value, how)
type Fact = (&'static str, &'static str, &'static str, &'static str, How);

/// What is read from each control set of the SYSTEM hive.
const IN_CONTROL_SET: [Fact; 17] = [
    (
        "Identity",
        "Computer name",
        r"Control\ComputerName\ComputerName",
        "ComputerName",
        How::Plain,
    ),
    (
        "Identity",
        "Host name",
        r"Services\Tcpip\Parameters",
        "Hostname",
        How::Plain,
    ),
    (
        "Identity",
        "Host name, as set",
        r"Services\Tcpip\Parameters",
        "NV Hostname",
        How::Plain,
    ),
    (
        "Identity",
        "Domain",
        r"Services\Tcpip\Parameters",
        "Domain",
        How::Plain,
    ),
    (
        "Identity",
        "Domain, from DHCP",
        r"Services\Tcpip\Parameters",
        "DhcpDomain",
        How::Plain,
    ),
    (
        "Operating system",
        "Product type",
        r"Control\ProductOptions",
        "ProductType",
        How::Plain,
    ),
    (
        "Time",
        "Time zone",
        r"Control\TimeZoneInformation",
        "TimeZoneKeyName",
        How::Plain,
    ),
    (
        "Time",
        "Offset from UTC now",
        r"Control\TimeZoneInformation",
        "ActiveTimeBias",
        How::Bias,
    ),
    (
        "Time",
        "Offset from UTC in standard time",
        r"Control\TimeZoneInformation",
        "Bias",
        How::Bias,
    ),
    (
        "Time",
        "Standard time's name",
        r"Control\TimeZoneInformation",
        "StandardName",
        How::Plain,
    ),
    (
        "Time",
        "Daylight time's name",
        r"Control\TimeZoneInformation",
        "DaylightName",
        How::Plain,
    ),
    (
        "Time",
        "Daylight time never used",
        r"Control\TimeZoneInformation",
        "DynamicDaylightTimeDisabled",
        How::YesNo,
    ),
    (
        "Shutdown",
        "Last shutdown",
        r"Control\Windows",
        "ShutdownTime",
        How::FileTime,
    ),
    (
        "Settings",
        "Times files were last read",
        r"Control\FileSystem",
        "NtfsDisableLastAccessUpdate",
        How::LastAccess,
    ),
    (
        "Settings",
        "Connections by remote desktop",
        r"Control\Terminal Server",
        "fDenyTSConnections",
        How::DenyRemoteDesktop,
    ),
    (
        "Settings",
        "Crash dumps",
        r"Control\CrashControl",
        "CrashDumpEnabled",
        How::CrashDump,
    ),
    (
        "Settings",
        "Crash dump file",
        r"Control\CrashControl",
        "DumpFile",
        How::Plain,
    ),
];

/// What is read from `Microsoft\Windows NT\CurrentVersion`, and from each
/// record of a Windows this one replaced.
const OF_WINDOWS: [(&str, &str, How); 15] = [
    ("Product name", "ProductName", How::Plain),
    ("Edition", "EditionID", How::Plain),
    ("Version", "DisplayVersion", How::Plain),
    ("Release", "ReleaseId", How::Plain),
    ("Build", "CurrentBuild", How::Plain),
    ("Update revision", "UBR", How::Plain),
    ("Build, in full", "BuildLabEx", How::Plain),
    ("Kind of installation", "InstallationType", How::Plain),
    ("Installed", "InstallDate", How::UnixSeconds),
    ("Installed, to the tick", "InstallTime", How::FileTime),
    ("Registered owner", "RegisteredOwner", How::Plain),
    (
        "Registered organization",
        "RegisteredOrganization",
        How::Plain,
    ),
    ("Product ID", "ProductId", How::Plain),
    ("Windows folder", "SystemRoot", How::Plain),
    ("Windows folder, in full", "PathName", How::Plain),
];

const CURRENT_VERSION: &str = r"Microsoft\Windows NT\CurrentVersion";

/// A value as a person would say it, or nothing where it is not what the
/// fact expects (and then it is given as the registry has it).
fn said(value: &hive::Value, how: How) -> Option<String> {
    let number = value.number();
    let ticks = || match value.data.len() {
        8 => Some(u64::from_le_bytes(value.data[..8].try_into().ok()?)),
        _ => None,
    };
    match how {
        How::Plain => None,
        How::UnixSeconds => number
            .filter(|seconds| *seconds != 0)
            .and_then(|seconds| (seconds as i64).checked_mul(1000))
            .map(forensickle_core::time::utc_iso),
        How::FileTime => ticks()
            .filter(|ticks| *ticks != 0)
            .map(|ticks| forensickle_core::time::utc_iso(filetime_ms(ticks))),
        How::Bias => number.map(|minutes| {
            // Stored as a number that can be below zero: east of Greenwich.
            let offset = -(minutes as u32 as i32);
            format!(
                "UTC{}{:02}:{:02}",
                if offset < 0 { '-' } else { '+' },
                offset.abs() / 60,
                offset.abs() % 60
            )
        }),
        How::LastAccess => number.map(|setting| {
            match setting & 3 {
                0 => "kept (set by a person)",
                1 => "not kept (set by a person)",
                2 => "kept (left to Windows)",
                _ => "not kept (left to Windows)",
            }
            .to_string()
        }),
        How::DenyRemoteDesktop => {
            number.map(|denied| if denied == 0 { "allowed" } else { "refused" }.to_string())
        }
        How::YesNo => number.map(|set| if set == 0 { "no" } else { "yes" }.to_string()),
        How::CrashDump => number.and_then(|kind| {
            Some(
                match kind {
                    0 => "none",
                    1 => "all of memory",
                    2 => "the kernel's memory",
                    3 => "a small dump",
                    7 => "chosen by Windows",
                    _ => return None,
                }
                .to_string(),
            )
        }),
    }
}

/// One fact read from one value of `key`, if the key has that value.
fn fact(
    category: &str,
    name: &str,
    key_path: &str,
    key: &Key,
    values: &[hive::Value],
    value_name: &str,
    how: How,
) -> Option<Value> {
    let value = values
        .iter()
        .find(|value| value.name.eq_ignore_ascii_case(value_name))?;
    let stored = shown(value).0;
    let spoken = said(value, how);
    let written = key.last_write();
    Some(json!({
        "category": category,
        "name": name,
        "value": spoken.as_ref().unwrap_or(&stored),
        "raw": spoken.is_some().then_some(&stored),
        "value_type": type_name(value.kind),
        "key_path": key_path,
        "value_name": value.name,
        "key_last_write": (written != 0).then_some(written),
        "control_set": null,
        "current_control_set": null,
    }))
}

/// The facts about a Windows, from the key that describes it.
fn of_windows(category: &str, key_path: &str, key: &Key) -> Vec<Value> {
    let values = key.values_readable();
    let mut entries: Vec<Value> = OF_WINDOWS
        .iter()
        .filter_map(|(name, value, how)| fact(category, name, key_path, key, &values, value, *how))
        .collect();
    // The name, version and build as they are usually said together.
    let text = |name: &str| {
        values
            .iter()
            .find(|value| value.name.eq_ignore_ascii_case(name))
            .map(|value| shown(value).0)
            .filter(|text| !text.is_empty())
    };
    if let Some(mut product) = text("ProductName") {
        let build = text("CurrentBuild");
        // Windows 11 never changed the name it keeps here.
        let eleven = build
            .as_deref()
            .and_then(|build| build.parse::<u32>().ok())
            .is_some_and(|build| build >= 22000);
        if eleven && product.starts_with("Windows 10") {
            product.replace_range(..10, "Windows 11");
        }
        let mut whole = product;
        if let Some(version) = text("DisplayVersion").or_else(|| text("ReleaseId")) {
            whole.push_str(&format!(" {version}"));
        }
        if let Some(build) = build {
            whole.push_str(&match text("UBR") {
                Some(revision) => format!(" (build {build}.{revision})"),
                None => format!(" (build {build})"),
            });
        }
        let written = key.last_write();
        entries.insert(
            0,
            json!({
                "category": category,
                "name": "Windows",
                "value": whole,
                "raw": null,
                "value_type": null,
                "key_path": key_path,
                "value_name": null,
                "key_last_write": (written != 0).then_some(written),
                "control_set": null,
                "current_control_set": null,
            }),
        );
    }
    entries
}

/// A key and its values.
type Opened<'h> = (Key<'h>, Vec<hive::Value>);

fn from_system(hive: &Hive) -> Result<Vec<Value>, hive::HiveError> {
    let current = current_control_set(hive);
    let mut entries = Vec::new();
    for set in hive.root()?.subkeys()? {
        let set_name = set.name();
        let Some(number) = set_name
            .to_ascii_lowercase()
            .strip_prefix("controlset")
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let mut opened: Option<(&str, Option<Opened>)> = None;
        for (category, name, key, value, how) in IN_CONTROL_SET {
            // Facts from one key follow one another: it is opened once.
            if opened.as_ref().map(|(path, _)| *path) != Some(key) {
                let found = hive.open(&format!(r"{set_name}\{key}"))?;
                opened = Some((
                    key,
                    found.map(|key| {
                        let values = key.values_readable();
                        (key, values)
                    }),
                ));
            }
            let Some((_, Some((at, values)))) = &opened else {
                continue;
            };
            let path = format!(r"{set_name}\{key}");
            if let Some(mut entry) = fact(category, name, &path, at, values, value, how) {
                entry["control_set"] = json!(number);
                entry["current_control_set"] = json!(current.map(|c| c == number));
                entries.push(entry);
            }
        }
    }
    // What this Windows replaced, each time it was upgraded in place.
    if let Some(setup) = hive.open("Setup")? {
        for earlier in setup.subkeys()? {
            let name = earlier.name();
            if !name.to_ascii_lowercase().starts_with("source os") {
                continue;
            }
            let path = format!(r"Setup\{name}");
            entries.extend(of_windows("Previous installation", &path, &earlier));
        }
    }
    Ok(entries)
}

fn from_software(hive: &Hive) -> Result<Vec<Value>, hive::HiveError> {
    Ok(match hive.open(CURRENT_VERSION)? {
        Some(key) => of_windows("Operating system", CURRENT_VERSION, &key),
        None => Vec::new(),
    })
}

impl Parser for MachineInfo {
    fn artifact_id(&self) -> &'static str {
        "system_info"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let windows = sources
            .iter()
            .find_map(|source| windows_folder(&source.original_path));
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            let found = match Place::of(&source.original_path, windows.as_deref()).kind {
                HiveKind::System => from_system(&hive),
                HiveKind::Software => from_software(&hive),
                HiveKind::User | HiveKind::Other => continue,
            }
            .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
            for mut entry in found {
                let object = entry.as_object_mut().expect("built as an object");
                object.insert("source".into(), json!(source.original_path));
                object.insert("hive_state".into(), json!(hive_state(&hive)));
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn system() -> Vec<u8> {
        let mut b = Builder::new();
        let name = b.value("ComputerName", Data::Text("LAB-PC"));
        let inner = b.key("ComputerName", MARCH, &[name], &[]);
        let computer = b.key("ComputerName", MARCH, &[], &[inner]);
        let zone = [
            b.value("TimeZoneKeyName", Data::Text("Eastern Standard Time")),
            // 300 minutes behind in winter; 240 now. Stored as numbers
            // that would be below zero east of Greenwich.
            b.value("ActiveTimeBias", Data::Dword(240)),
            b.value("Bias", Data::Dword(300)),
            b.value("DynamicDaylightTimeDisabled", Data::Dword(0)),
        ];
        let zone_key = b.key("TimeZoneInformation", MARCH, &zone, &[]);
        let shutdown = b.value("ShutdownTime", Data::Raw(3, MARCH.to_le_bytes().to_vec()));
        let windows = b.key("Windows", MARCH, &[shutdown], &[]);
        let access = b.value("NtfsDisableLastAccessUpdate", Data::Dword(0x8000_0002));
        let files = b.key("FileSystem", MARCH, &[access], &[]);
        let deny = b.value("fDenyTSConnections", Data::Dword(1));
        let terminal = b.key("Terminal Server", MARCH, &[deny], &[]);
        let control = b.key(
            "Control",
            MARCH,
            &[],
            &[computer, zone_key, windows, files, terminal],
        );
        let host = b.value("Hostname", Data::Text("lab-pc"));
        let domain = b.value("Domain", Data::Text(""));
        let parameters = b.key("Parameters", MARCH, &[host, domain], &[]);
        let tcpip = b.key("Tcpip", MARCH, &[], &[parameters]);
        let services = b.key("Services", MARCH, &[], &[tcpip]);
        let set = b.key("ControlSet001", MARCH, &[], &[control, services]);
        // A second control set, east of Greenwich, not the one in use.
        let east = b.value("Bias", Data::Dword((-330i32) as u32));
        let east_zone = b.key("TimeZoneInformation", MARCH, &[east], &[]);
        let east_control = b.key("Control", MARCH, &[], &[east_zone]);
        let other = b.key("ControlSet002", MARCH, &[], &[east_control]);
        let current = b.value("Current", Data::Dword(1));
        let select = b.key("Select", MARCH, &[current], &[]);
        // What this Windows replaced.
        let before = [
            b.value("ProductName", Data::Text("Windows 10 Home")),
            b.value("CurrentBuild", Data::Text("19045")),
            b.value("InstallDate", Data::Dword(1_600_000_000)),
        ];
        let source_os = b.key(
            "Source OS (Updated on 3/1/2024 09:15:00)",
            MARCH,
            &before,
            &[],
        );
        let setup = b.key("Setup", MARCH, &[], &[source_os]);
        let root = b.key("ROOT", MARCH, &[], &[set, other, select, setup]);
        b.finish(root, 1, 1)
    }

    fn software() -> Vec<u8> {
        let mut b = Builder::new();
        let values = [
            b.value("ProductName", Data::Text("Windows 10 Pro")),
            b.value("DisplayVersion", Data::Text("24H2")),
            b.value("CurrentBuild", Data::Text("26100")),
            b.value("UBR", Data::Dword(2314)),
            b.value("InstallDate", Data::Dword(1_709_251_200)),
            b.value("InstallTime", Data::Qword(MARCH)),
            b.value("RegisteredOwner", Data::Text("Ada")),
        ];
        let current = b.key("CurrentVersion", MARCH, &values, &[]);
        let nt = b.key("Windows NT", MARCH, &[], &[current]);
        let microsoft = b.key("Microsoft", MARCH, &[], &[nt]);
        let root = b.key("ROOT", MARCH, &[], &[microsoft]);
        b.finish(root, 1, 1)
    }

    #[test]
    fn each_fact_the_hives_have_is_an_entry_said_as_a_person_would() {
        let sources = [
            SourceFile::from_bytes(r"C:\Windows\System32\config\SYSTEM", system()),
            SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", software()),
        ];
        let entries = MachineInfo.parse(&sources).unwrap();
        crate::assert_declared_fields("system_info", &FIELDS, &entries);
        let of = |name: &str, set: Option<u32>| {
            entries
                .iter()
                .find(|e| e["name"] == name && e["control_set"] == json!(set))
                .unwrap_or_else(|| panic!("{name} {set:?}"))
        };

        let computer = of("Computer name", Some(1));
        assert_eq!(computer["value"], "LAB-PC");
        assert_eq!(computer["raw"], Value::Null);
        assert_eq!(computer["category"], "Identity");
        assert_eq!(
            computer["key_path"],
            r"ControlSet001\Control\ComputerName\ComputerName"
        );
        assert_eq!(computer["value_name"], "ComputerName");
        assert_eq!(computer["current_control_set"], true);
        assert_eq!(computer["key_last_write"], MARCH_MS);
        assert_eq!(of("Host name", Some(1))["value"], "lab-pc");
        // A number of minutes becomes an offset, either side of Greenwich,
        // and the number is kept.
        assert_eq!(of("Time zone", Some(1))["value"], "Eastern Standard Time");
        let now = of("Offset from UTC now", Some(1));
        assert_eq!(
            (&now["value"], &now["raw"]),
            (&json!("UTC-04:00"), &json!("240"))
        );
        assert_eq!(
            of("Offset from UTC in standard time", Some(1))["value"],
            "UTC-05:00"
        );
        let east = of("Offset from UTC in standard time", Some(2));
        assert_eq!(east["value"], "UTC+05:30");
        assert_eq!(east["current_control_set"], false);
        assert_eq!(of("Daylight time never used", Some(1))["value"], "no");
        // Eight bytes become a time.
        let shutdown = of("Last shutdown", Some(1));
        assert_eq!(shutdown["value"], "2024-03-01T00:00:00.000Z");
        assert_eq!(shutdown["raw"], "00c052676b6bda01");
        assert_eq!(shutdown["value_type"], "REG_BINARY");
        // Settings are said in words.
        assert_eq!(
            of("Times files were last read", Some(1))["value"],
            "kept (left to Windows)"
        );
        assert_eq!(
            of("Connections by remote desktop", Some(1))["value"],
            "refused"
        );
        // A value the hive does not have is no entry; one that is there
        // and empty is.
        assert!(!entries.iter().any(|e| e["name"] == "Domain, from DHCP"));
        assert_eq!(of("Domain", Some(1))["value"], "");

        // Windows: the pieces, and all of them said together. A build of
        // Windows 11 is called so, whatever it calls itself.
        let now = |name: &str| {
            entries
                .iter()
                .find(|e| e["name"] == name && e["category"] == "Operating system")
                .unwrap_or_else(|| panic!("{name}"))
        };
        let windows = now("Windows");
        assert_eq!(windows["value"], "Windows 11 Pro 24H2 (build 26100.2314)");
        assert_eq!(windows["value_name"], Value::Null);
        assert_eq!(windows["category"], "Operating system");
        assert_eq!(now("Product name")["value"], "Windows 10 Pro");
        let installed = now("Installed");
        assert_eq!(installed["value"], "2024-03-01T00:00:00.000Z");
        assert_eq!(installed["raw"], "1709251200");
        assert_eq!(
            now("Installed, to the tick")["value"],
            "2024-03-01T00:00:00.000Z"
        );
        assert_eq!(installed["source"], r"C:\Windows\System32\config\SOFTWARE");

        // What it replaced, under the key that says when.
        let before: Vec<&Value> = entries
            .iter()
            .filter(|e| e["category"] == "Previous installation")
            .collect();
        assert_eq!(before.len(), 4);
        assert_eq!(before[0]["name"], "Windows");
        assert_eq!(before[0]["value"], "Windows 10 Home (build 19045)");
        assert_eq!(
            before[0]["key_path"],
            r"Setup\Source OS (Updated on 3/1/2024 09:15:00)"
        );
        assert_eq!(before[3]["value"], "2020-09-13T12:26:40.000Z");
    }

    #[test]
    fn hives_without_the_keys_have_no_entries_and_a_value_of_the_wrong_kind_is_kept_as_it_is() {
        let mut b = Builder::new();
        let root = b.key("ROOT", MARCH, &[], &[]);
        let empty = b.finish(root, 1, 1);
        let sources = [
            SourceFile::from_bytes(r"C:\Windows\System32\config\SYSTEM", empty.clone()),
            SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", empty),
        ];
        assert!(MachineInfo.parse(&sources).unwrap().is_empty());

        // A shutdown time that is not eight bytes is not turned into a
        // time: it is given as it is stored, and nothing is called raw.
        let mut b = Builder::new();
        let odd = b.value("ShutdownTime", Data::Raw(3, vec![1, 2, 3]));
        let windows = b.key("Windows", MARCH, &[odd], &[]);
        let control = b.key("Control", MARCH, &[], &[windows]);
        let set = b.key("ControlSet001", MARCH, &[], &[control]);
        let root = b.key("ROOT", MARCH, &[], &[set]);
        let source =
            SourceFile::from_bytes(r"C:\Windows\System32\config\SYSTEM", b.finish(root, 1, 1));
        let entries = MachineInfo.parse(&[source]).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["value"], "010203");
        assert_eq!(entries[0]["raw"], Value::Null);
        assert_eq!(entries[0]["current_control_set"], Value::Null);
    }

    /// Reads the hives in the folder `FK_HIVES` names and prints the
    /// facts: for looking at real hives by hand.
    #[test]
    #[ignore]
    fn dump() {
        let Ok(folder) = std::env::var("FK_HIVES") else {
            return;
        };
        let mut sources = Vec::new();
        for name in [
            "SYSTEM",
            "SYSTEM.LOG1",
            "SYSTEM.LOG2",
            "SOFTWARE",
            "SOFTWARE.LOG1",
            "SOFTWARE.LOG2",
        ] {
            if let Ok(bytes) = std::fs::read(format!("{folder}/{name}")) {
                sources.push(SourceFile::from_bytes(
                    format!(r"C:\Windows\System32\config\{name}"),
                    bytes,
                ));
            }
        }
        for entry in MachineInfo.parse(&sources).unwrap() {
            println!(
                "{:22} {:36} {} | {} | {}",
                entry["category"].as_str().unwrap_or_default(),
                entry["name"].as_str().unwrap_or_default(),
                entry["value"],
                entry["raw"],
                entry["control_set"],
            );
        }
    }
}
