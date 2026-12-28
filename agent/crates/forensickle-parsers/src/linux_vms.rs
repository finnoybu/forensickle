//! `virtual_machines` (Linux, macOS and Windows): the virtual machines
//! libvirt, VirtualBox and VMware Fusion and Workstation keep on the
//! machine, what each could reach on it, and when each ran.
//! A program run inside a virtual machine is not seen by what watches the
//! machine it runs on; these files are often what is left to say that it
//! was there, what it was given, and when it ran.
//!
//! Read from what each keeps on disk; nothing is run:
//! - libvirt, the system's: the machines it knows (`/etc/libvirt/qemu`),
//!   those running now (`/run/libvirt/qemu`), their snapshots
//!   (`/var/lib/libvirt/qemu/snapshot`), its networks, the addresses its
//!   DHCP server gave (`/var/lib/libvirt/dnsmasq/*.status`), and the log
//!   of each machine (`/var/log/libvirt/qemu`). A person's own libvirt
//!   keeps the same under `~/.config/libvirt` and `~/.cache/libvirt`.
//! - VirtualBox: each person's list of machines (`VirtualBox.xml`), each
//!   machine's settings (`<name>.vbox`, and the copy before its last change,
//!   `.vbox-prev`), and the logs of each machine's last four runs
//!   (`VBox.log`) and of VirtualBox's service. Only machines in the usual
//!   folder (`~/VirtualBox VMs`) are collected; one kept elsewhere is
//!   named in the list, with `registered`, and its own files are not.
//!   On a Mac its list and service log are in `~/Library/VirtualBox`.
//! - VMware Fusion, on a Mac: each machine's settings (`<name>.vmx`), its
//!   list of snapshots (`.vmsd`) and the logs of its last runs
//!   (`vmware.log`), from the usual folder (`~/Virtual Machines`); the
//!   machines on a person's list (`vmInventory`), which names those kept
//!   elsewhere; Fusion's networks (`networking`), the ports its NAT passes
//!   in (`nat.conf`) and the addresses its DHCP server gave
//!   (`/var/db/vmware`).
//! - On Windows, VirtualBox keeps its list and service log in
//!   `%USERPROFILE%\.VirtualBox` and its machines in `VirtualBox VMs`.
//!   VMware Workstation keeps each machine in a folder of `Documents\
//!   Virtual Machines`, its list in `%APPDATA%\VMware\inventory.vmls`,
//!   the logs of its tools (`vmrun`, `vmcli`) in the person's temporary
//!   folder, and in `%PROGRAMDATA%\VMware` the settings of its DHCP
//!   server (`vmnetdhcp.conf`, which gives its networks), the addresses
//!   it gave (`vmnetdhcp.leases`, one file for all networks: each lease
//!   is given the network its address is in) and its NAT's
//!   (`vmnetnat.conf`, which names its network). Paths are read as
//!   Windows writes them.
//!
//! By `record`, each with `hypervisor` (`libvirt`, `virtualbox`, `vmware`) and the
//! `machine` it is about:
//!   `machine`       `machine_uuid`, `os_type`, `memory_mb`, `cpus`,
//!                   `description`; for libvirt, the machine `state` and
//!                   its `process_id` where it is running; for VirtualBox,
//!                   `time` (when its state last changed), `registered`
//!                   (whether its person's list still names it: false is a
//!                   machine taken off the list and left on disk; the copy
//!                   of the list from before its last change is not asked)
//!                   and
//!                   `previous_copy` (from `.vbox-prev`)
//!   `disk`          `disk_path` (made whole where it was written relative
//!                   to the settings), `disk_format`, `device` (where it
//!                   is attached; empty for one that is not), `read_only`.
//!                   The file is looked up where the agent runs
//!                   (`on_disk_*`) and not collected
//!   `saved_state`   VirtualBox's file of a machine's memory, saved when it
//!                   was set aside: `disk_path`, looked up the same way
//!   `shared_folder` a folder of this machine the virtual one can reach:
//!                   `host_path`, `guest_name` (what the guest calls it)
//!                   and `writable`
//!   `adapter`       a network adapter: `mac`, `network` (`nat`,
//!                   `bridged`, a libvirt network's name, ...), `device`
//!                   (the interface or bridge it is joined to)
//!   `port_forward`  a port of this machine passed to the virtual one:
//!                   `protocol`, `host_ip`, `host_port`, `guest_ip`,
//!                   `guest_port`
//!   `use`           a VMware machine that one of VMware's own tools, such
//!                   as `vmrun`, worked with, from the log the tool kept
//!                   under the person's Library/Logs/VMware. It names a
//!                   machine wherever it is kept, so also one outside the
//!                   folders collected and off VMware's list:
//!                   `settings_file` and `disk_path` (both the machine's
//!                   `.vmx`, looked up where the agent runs), `machine`
//!                   (its folder), `time` (the first line naming it),
//!                   `state` (the last power state the log gives it),
//!                   `process_id` (the process that ran it) and `line`
//!   `remote_display` a port of this machine on which Fusion shows the
//!                   virtual one's screen over VNC: `protocol`, `host_ip`
//!                   (all of this machine's addresses where none is set)
//!                   and `host_port`. A password set for it is not given
//!   `passthrough`   a device of this machine given to the virtual one
//!                   (USB, PCI): `device`
//!   `snapshot`      `snapshot`, `time` (when it was taken), `state` (of
//!                   the machine then), `description`
//!   `registration`  a machine on a person's VirtualBox list:
//!                   `machine_uuid`, `settings_file`
//!   `network`       a libvirt network, or a VirtualBox DHCP server:
//!                   `network`, `bridge`, `forward_mode`, `address_range`
//!   `lease`         an address libvirt's DHCP server gave: `ip_address`,
//!                   `mac`, `expires`, and `machine` where an adapter has
//!                   that network address, or else where a start in a
//!                   machine's log gave it to QEMU: a machine libvirt no
//!                   longer has can still have its log
//!   `log`           a line of a log, with `line` and `text`, and `time`
//!                   where it can be told. In libvirt's, each start of
//!                   the machine is one entry with `state` `starting` and
//!                   the `command_line` QEMU was started with, and each
//!                   stop has `state` `shutting down` and its `reason`
//!                   (`destroyed`, `shutdown`, `saved`, ...). In
//!                   VirtualBox's, a line's time is when the log was opened
//!                   and how long after that the line was written, and a
//!                   change of the machine's state is in `state`. In
//!                   Fusion's, `state` is the power state a line says the
//!                   machine went to (`poweredOn`, `poweredOff`, ...)
//! Times are UTC epoch ms.

use std::collections::{BTreeMap, BTreeSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::USER_FILE_HASH_LIMIT;
use crate::mac_startup::{begin, file_name};
use crate::{blank_on_disk, Endpoint, OnDisk, ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "record",
    "hypervisor",
    "machine",
    "machine_uuid",
    "previous_copy",
    "registered",
    "os_type",
    "memory_mb",
    "cpus",
    "state",
    "reason",
    "process_id",
    "description",
    "settings_file",
    "disk_path",
    "disk_format",
    "device",
    "read_only",
    "host_path",
    "guest_name",
    "writable",
    "mac",
    "network",
    "bridge",
    "forward_mode",
    "address_range",
    "protocol",
    "host_ip",
    "host_port",
    "guest_ip",
    "guest_port",
    "ip_address",
    "expires",
    "snapshot",
    "time",
    "time_text",
    "line",
    "text",
    "command_line",
    "on_disk_found",
    "on_disk_size",
    "on_disk_modified",
    "on_disk_created",
    "on_disk_accessed",
    "on_disk_changed",
    "on_disk_md5",
    "on_disk_sha1",
    "on_disk_sha256",
    "on_disk_unchanged",
    "error",
];

const LOOKUP: [OnDisk; 1] = [OnDisk {
    prefix: "on_disk",
    path: "disk_path",
    modified: None,
    size: None,
    sha1: None,
    packages: false,
    hash_limit: Some(USER_FILE_HASH_LIMIT),
    size_low_32: false,
}];

pub struct VirtualMachines;

impl Parser for VirtualMachines {
    fn artifact_id(&self) -> &'static str {
        "virtual_machines"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux, Platform::Macos, Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            files: &LOOKUP,
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        crate::drive_paths::with_slashes(sources, &["disk_path"], read_all)
    }
}

fn read_all(sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
    {
        // What one file says is needed to read another: which machines a
        // person's VirtualBox list names, and which machine has an address.
        let mut registered: Option<BTreeSet<String>> = None;
        for source in sources {
            // The list as it is, not the copy kept from before its last
            // change, which can still name a machine taken off it.
            let path = &source.original_path;
            if kind(path) == Kind::VirtualBoxList && !path.ends_with("-prev") {
                let text = crate::linux_packages::plain_text(source)?.unwrap_or_default();
                let listed = registered.get_or_insert_with(BTreeSet::new);
                if let Ok(document) = roxmltree::Document::parse(&text) {
                    for entry in elements(document.root_element(), "MachineEntry") {
                        listed.extend(entry.attribute("src").map(slashed));
                    }
                }
            }
        }
        let mut entries = Vec::new();
        for source in sources {
            let path = source.original_path.as_str();
            let kind = kind(path);
            let text = match crate::linux_packages::plain_text(source)? {
                Ok(text) => text,
                Err(why) => {
                    let mut entry = start(source, kind.hypervisor(), None);
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            let read = match kind {
                Kind::Domain => libvirt_domain(source, &text, &mut entries),
                Kind::Status => libvirt_status(source, &text, &mut entries),
                Kind::Snapshot => libvirt_snapshot(source, &text, &mut entries),
                Kind::Network => libvirt_network(source, &text, &mut entries),
                Kind::Leases => {
                    leases(source, &text, &mut entries);
                    Ok(())
                }
                Kind::LibvirtLog => {
                    libvirt_log(source, &text, &mut entries);
                    Ok(())
                }
                Kind::VirtualBoxList => virtualbox_list(source, &text, &mut entries),
                Kind::VirtualBoxMachine => {
                    virtualbox_machine(source, &text, registered.as_ref(), &mut entries)
                }
                Kind::VirtualBoxLog => {
                    virtualbox_log(source, &text, &mut entries);
                    Ok(())
                }
                Kind::FusionMachine => {
                    fusion_machine(source, &text, &mut entries);
                    Ok(())
                }
                Kind::FusionSnapshots => {
                    fusion_snapshots(source, &text, &mut entries);
                    Ok(())
                }
                Kind::FusionList => {
                    fusion_list(source, &text, &mut entries);
                    Ok(())
                }
                Kind::FusionNetworks => {
                    fusion_networks(source, &text, &mut entries);
                    Ok(())
                }
                Kind::FusionNat => {
                    fusion_nat(source, &text, &mut entries);
                    Ok(())
                }
                Kind::FusionLeases => {
                    fusion_leases(source, &text, &mut entries);
                    Ok(())
                }
                Kind::FusionLog => {
                    fusion_log(source, &text, &mut entries);
                    Ok(())
                }
                Kind::FusionToolLog => {
                    fusion_tool_log(source, &text, &mut entries);
                    Ok(())
                }
                Kind::WorkstationNetworks => {
                    workstation_networks(source, &text, &mut entries);
                    Ok(())
                }
            };
            if let Err(why) = read {
                let mut entry = start(source, kind.hypervisor(), None);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        // An address the DHCP server gave, to the machine with that adapter,
        // or, for one libvirt no longer has, whose start in its log names it.
        let mut machines: BTreeMap<String, Value> = BTreeMap::new();
        for entry in &entries {
            if entry["record"] == "log" && entry["state"] == "starting" {
                let command = entry["command_line"].as_str().unwrap_or_default();
                for (at, _) in command.match_indices("\"mac\":\"") {
                    let mac: String = command[at + 7..].chars().take(17).collect();
                    machines.insert(mac.to_ascii_lowercase(), entry["machine"].clone());
                }
            }
        }
        for entry in entries.iter().filter(|entry| entry["record"] == "adapter") {
            if let Some(mac) = entry["mac"].as_str() {
                machines.insert(mac.to_ascii_lowercase(), entry["machine"].clone());
            }
        }
        for entry in entries
            .iter_mut()
            .filter(|entry| entry["record"] == "lease")
        {
            let found = entry["mac"]
                .as_str()
                .and_then(|mac| machines.get(&mac.to_ascii_lowercase()))
                .cloned();
            if let Some(machine) = found {
                entry["machine"] = machine;
            }
        }
        let mut nat = Vec::new();
        for source in sources {
            if file_name(&source.original_path) == "vmnetnat.conf" {
                if let Ok(text) = crate::linux_packages::plain_text(source)? {
                    nat.extend(nat_device(&text));
                }
            }
        }
        workstation_lease_networks(&mut entries, &nat);
        Ok(entries)
    }
}

/// A Windows path as the reader is given its own: with `/`.
fn slashed(path: &str) -> String {
    if drive_path(path) {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

/// Whether a path begins with a drive, `C:\` or `C:/`.
fn drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Domain,
    Status,
    Snapshot,
    Network,
    Leases,
    LibvirtLog,
    VirtualBoxList,
    VirtualBoxMachine,
    VirtualBoxLog,
    FusionMachine,
    FusionSnapshots,
    FusionList,
    FusionNetworks,
    FusionNat,
    FusionLeases,
    FusionLog,
    FusionToolLog,
    WorkstationNetworks,
}

impl Kind {
    fn hypervisor(self) -> &'static str {
        match self {
            Kind::VirtualBoxList | Kind::VirtualBoxMachine | Kind::VirtualBoxLog => "virtualbox",
            Kind::FusionMachine
            | Kind::FusionSnapshots
            | Kind::FusionList
            | Kind::FusionNetworks
            | Kind::FusionNat
            | Kind::FusionLeases
            | Kind::FusionLog
            | Kind::FusionToolLog
            | Kind::WorkstationNetworks => "vmware",
            _ => "libvirt",
        }
    }
}

/// What a file is, by where it is.
fn kind(path: &str) -> Kind {
    let name = file_name(path);
    if name.ends_with(".vmx") {
        Kind::FusionMachine
    } else if name.ends_with(".vmsd") {
        Kind::FusionSnapshots
    } else if name == "vmInventory" || name == "inventory.vmls" {
        Kind::FusionList
    } else if name == "networking" {
        Kind::FusionNetworks
    } else if name == "vmnetdhcp.conf" {
        Kind::WorkstationNetworks
    } else if name == "nat.conf" || name == "vmnetnat.conf" {
        Kind::FusionNat
    } else if name.starts_with("vmnet-dhcpd-") || name == "vmnetdhcp.leases" {
        Kind::FusionLeases
    } else if (name.starts_with("vmware-vix-") || name.starts_with("vmware-vmcli-"))
        && name.ends_with(".log")
    {
        Kind::FusionToolLog
    } else if name.starts_with("vmware") && name.ends_with(".log") {
        Kind::FusionLog
    } else if name.starts_with("VirtualBox.xml") {
        Kind::VirtualBoxList
    } else if name.ends_with(".vbox") || name.ends_with(".vbox-prev") {
        Kind::VirtualBoxMachine
    } else if name.starts_with("VBox") {
        Kind::VirtualBoxLog
    } else if name.ends_with(".status") {
        Kind::Leases
    } else if path.contains("/snapshot/") {
        Kind::Snapshot
    } else if path.contains("/networks/") {
        Kind::Network
    } else if path.starts_with("/run/") {
        Kind::Status
    } else if name.ends_with(".xml") {
        Kind::Domain
    } else {
        Kind::LibvirtLog
    }
}

fn start(source: &SourceFile, hypervisor: &str, record: Option<&str>) -> Map<String, Value> {
    let mut entry = begin(source, FIELDS);
    blank_on_disk(&mut entry);
    entry.insert("hypervisor".into(), json!(hypervisor));
    entry.insert("record".into(), json!(record));
    entry
}

fn set(entry: &mut Map<String, Value>, field: &str, value: Option<impl Into<Value>>) {
    if let Some(value) = value {
        entry.insert(field.into(), value.into());
    }
}

fn elements<'a, 'i>(
    node: roxmltree::Node<'a, 'i>,
    tag: &'a str,
) -> impl Iterator<Item = roxmltree::Node<'a, 'i>> + 'a {
    node.descendants().filter(move |n| n.has_tag_name(tag))
}

fn child<'a, 'i>(node: roxmltree::Node<'a, 'i>, tag: &str) -> Option<roxmltree::Node<'a, 'i>> {
    node.children().find(|n| n.has_tag_name(tag))
}

fn child_text(node: roxmltree::Node<'_, '_>, tag: &str) -> Option<String> {
    child(node, tag)?.text().map(|text| text.trim().to_string())
}

fn document(text: &str) -> Result<roxmltree::Document<'_>, String> {
    roxmltree::Document::parse(text).map_err(|why| format!("not read: {why}"))
}

// -------------------------------------------------------------- libvirt

/// A size libvirt gives with its unit, in MiB.
fn mebibytes(node: Option<roxmltree::Node<'_, '_>>) -> Option<u64> {
    let node = node?;
    let amount: u64 = node.text()?.trim().parse().ok()?;
    let unit = node.attribute("unit").unwrap_or("KiB");
    let bytes = match unit.to_ascii_lowercase().as_str() {
        "b" | "bytes" => amount,
        "k" | "kib" => amount << 10,
        "kb" => amount * 1000,
        "m" | "mib" => amount << 20,
        "mb" => amount * 1_000_000,
        "g" | "gib" => amount << 30,
        "gb" => amount * 1_000_000_000,
        "t" | "tib" => amount << 40,
        _ => return None,
    };
    Some(bytes >> 20)
}

/// A machine libvirt keeps: itself, and its disks, shared folders,
/// adapters and the devices given to it.
fn libvirt_domain(source: &SourceFile, text: &str, entries: &mut Vec<Value>) -> Result<(), String> {
    let document = document(text)?;
    domain(source, document.root_element(), entries);
    Ok(())
}

fn domain(source: &SourceFile, root: roxmltree::Node<'_, '_>, entries: &mut Vec<Value>) {
    let name = child_text(root, "name");
    let new = |record: &str| {
        let mut entry = start(source, "libvirt", Some(record));
        set(&mut entry, "machine", name.clone());
        entry
    };
    let mut machine = new("machine");
    set(&mut machine, "machine_uuid", child_text(root, "uuid"));
    set(&mut machine, "memory_mb", mebibytes(child(root, "memory")));
    set(
        &mut machine,
        "cpus",
        child_text(root, "vcpu").and_then(|cpus| cpus.parse::<u64>().ok()),
    );
    let os = child(root, "os").and_then(|os| child(os, "type"));
    set(
        &mut machine,
        "os_type",
        os.map(|os| {
            [os.attribute("arch"), os.attribute("machine"), os.text()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ")
        }),
    );
    let said: Vec<String> = ["title", "description"]
        .iter()
        .filter_map(|tag| child_text(root, tag))
        .collect();
    set(
        &mut machine,
        "description",
        (!said.is_empty()).then(|| said.join("\n")),
    );
    entries.push(Value::Object(machine));
    let Some(devices) = child(root, "devices") else {
        return;
    };
    for device in devices.children().filter(roxmltree::Node::is_element) {
        let source_of = child(device, "source");
        let from = |key: &str| source_of.and_then(|s| s.attribute(key)).map(str::to_string);
        let target = child(device, "target");
        let read_only = child(device, "readonly").is_some();
        match device.tag_name().name() {
            "disk" => {
                let mut entry = new("disk");
                let place = from("file").or_else(|| from("dev")).or_else(|| {
                    let name = from("name")?;
                    Some(match from("protocol") {
                        Some(protocol) => format!("{protocol}:{name}"),
                        None => name,
                    })
                });
                set(&mut entry, "disk_path", place);
                set(
                    &mut entry,
                    "disk_format",
                    child(device, "driver").and_then(|d| d.attribute("type")),
                );
                let kind = device.attribute("device").unwrap_or("disk");
                set(
                    &mut entry,
                    "device",
                    target
                        .and_then(|t| t.attribute("dev"))
                        .map(|dev| format!("{kind} {dev}")),
                );
                entry.insert("read_only".into(), json!(read_only));
                entries.push(Value::Object(entry));
            }
            "filesystem" => {
                let mut entry = new("shared_folder");
                set(
                    &mut entry,
                    "host_path",
                    from("dir").or_else(|| from("file")),
                );
                set(
                    &mut entry,
                    "guest_name",
                    target.and_then(|t| t.attribute("dir")),
                );
                entry.insert("writable".into(), json!(!read_only));
                entries.push(Value::Object(entry));
            }
            "interface" => {
                let mut entry = new("adapter");
                set(
                    &mut entry,
                    "mac",
                    child(device, "mac").and_then(|m| m.attribute("address")),
                );
                let kind = device.attribute("type");
                set(
                    &mut entry,
                    "network",
                    from("network").or_else(|| kind.map(str::to_string)),
                );
                set(
                    &mut entry,
                    "device",
                    from("bridge")
                        .or_else(|| from("dev"))
                        .or_else(|| target.and_then(|t| t.attribute("dev")).map(str::to_string)),
                );
                let mac = entry.get("mac").cloned();
                entries.push(Value::Object(entry));
                // What `passt` passes on, for a person's own machine.
                for forward in elements(device, "portForward") {
                    for range in elements(forward, "range") {
                        let mut entry = new("port_forward");
                        set(&mut entry, "mac", mac.clone());
                        set(&mut entry, "protocol", forward.attribute("proto"));
                        set(&mut entry, "host_ip", forward.attribute("address"));
                        set(&mut entry, "host_port", range.attribute("start"));
                        set(&mut entry, "guest_port", range.attribute("to"));
                        entries.push(Value::Object(entry));
                    }
                }
            }
            "hostdev" => {
                let mut entry = new("passthrough");
                let kind = device.attribute("type").unwrap_or("device");
                let said = source_of.map(|s| {
                    let mut parts = vec![kind.to_string()];
                    for part in s.descendants().filter(roxmltree::Node::is_element).skip(1) {
                        let attributes: Vec<String> = part
                            .attributes()
                            .map(|a| format!("{}={}", a.name(), a.value()))
                            .collect();
                        parts.push(format!(
                            "{} {}",
                            part.tag_name().name(),
                            attributes.join(" ")
                        ));
                    }
                    parts.join("; ")
                });
                set(&mut entry, "device", said);
                entries.push(Value::Object(entry));
            }
            _ => {}
        }
    }
}

/// A machine running now: libvirt's record of it, its state and process.
fn libvirt_status(source: &SourceFile, text: &str, entries: &mut Vec<Value>) -> Result<(), String> {
    let document = document(text)?;
    let root = document.root_element();
    let domain = child(root, "domain");
    let mut entry = start(source, "libvirt", Some("machine"));
    set(
        &mut entry,
        "machine",
        domain.and_then(|d| child_text(d, "name")),
    );
    set(
        &mut entry,
        "machine_uuid",
        domain.and_then(|d| child_text(d, "uuid")),
    );
    set(&mut entry, "state", root.attribute("state"));
    set(&mut entry, "reason", root.attribute("reason"));
    set(
        &mut entry,
        "process_id",
        root.attribute("pid")
            .and_then(|pid| pid.parse::<u64>().ok()),
    );
    entries.push(Value::Object(entry));
    Ok(())
}

fn libvirt_snapshot(
    source: &SourceFile,
    text: &str,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let document = document(text)?;
    let root = document.root_element();
    let mut entry = start(source, "libvirt", Some("snapshot"));
    set(
        &mut entry,
        "machine",
        child(root, "domain").and_then(|d| child_text(d, "name")),
    );
    set(&mut entry, "snapshot", child_text(root, "name"));
    set(&mut entry, "description", child_text(root, "description"));
    set(&mut entry, "state", child_text(root, "state"));
    set(
        &mut entry,
        "time",
        child_text(root, "creationTime")
            .and_then(|seconds| seconds.parse::<i64>().ok())
            .map(|seconds| seconds * 1000),
    );
    entries.push(Value::Object(entry));
    Ok(())
}

fn libvirt_network(
    source: &SourceFile,
    text: &str,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let document = document(text)?;
    let root = document.root_element();
    let mut entry = start(source, "libvirt", Some("network"));
    set(&mut entry, "network", child_text(root, "name"));
    set(
        &mut entry,
        "bridge",
        child(root, "bridge").and_then(|b| b.attribute("name")),
    );
    set(
        &mut entry,
        "forward_mode",
        child(root, "forward").map(|f| f.attribute("mode").unwrap_or("nat")),
    );
    let ranges: Vec<String> = elements(root, "ip")
        .map(|ip| {
            let mut said = [
                ip.attribute("address"),
                ip.attribute("netmask").or(ip.attribute("prefix")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("/");
            for range in elements(ip, "range") {
                let ends: Vec<&str> = [range.attribute("start"), range.attribute("end")]
                    .into_iter()
                    .flatten()
                    .collect();
                said.push_str(&format!(", DHCP {}", ends.join(" to ")));
            }
            said
        })
        .collect();
    set(
        &mut entry,
        "address_range",
        (!ranges.is_empty()).then(|| ranges.join("; ")),
    );
    entries.push(Value::Object(entry));
    Ok(())
}

/// The addresses libvirt's DHCP server gave, as `dnsmasq` keeps them.
fn leases(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let given: Value = match serde_json::from_str(if text.trim().is_empty() { "[]" } else { text })
    {
        Ok(given) => given,
        Err(why) => {
            let mut entry = start(source, "libvirt", Some("lease"));
            entry.insert("error".into(), json!(format!("not read: {why}")));
            entries.push(Value::Object(entry));
            return;
        }
    };
    for lease in given.as_array().into_iter().flatten() {
        let mut entry = start(source, "libvirt", Some("lease"));
        set(&mut entry, "ip_address", lease["ip-address"].as_str());
        set(&mut entry, "mac", lease["mac-address"].as_str());
        set(&mut entry, "guest_name", lease["hostname"].as_str());
        set(
            &mut entry,
            "expires",
            lease["expiry-time"].as_i64().map(|seconds| seconds * 1000),
        );
        entry.insert("text".into(), json!(lease.to_string()));
        entries.push(Value::Object(entry));
    }
}

/// `2024-03-01 09:30:00.123+0000` as libvirt writes it, or QEMU's
/// `2024-03-01T09:30:00.123456Z`, to UTC epoch ms.
fn logged_time(text: &str) -> Option<i64> {
    let stamp = text.get(..19)?;
    let rest = &text[19..];
    let (fraction, zone) = match rest.find(['+', '-', 'Z']) {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    let iso = format!("{}{}", stamp.replacen(' ', "T", 1), fraction);
    let utc = crate::wer::iso_time(&iso)?;
    let offset = match zone.get(..1) {
        Some(sign @ ("+" | "-")) => {
            let digits: String = zone[1..]
                .chars()
                .filter(char::is_ascii_digit)
                .take(4)
                .collect();
            let minutes = digits.get(..2)?.parse::<i64>().ok()? * 60
                + digits.get(2..4)?.parse::<i64>().ok()?;
            if sign == "-" {
                -minutes
            } else {
                minutes
            }
        }
        _ => 0,
    };
    Some(utc - offset * 60_000)
}

/// libvirt's log of one machine: an entry for each start, with the command
/// it ran, and for each other line.
fn libvirt_log(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let machine = file_name(&source.original_path)
        .split(".log")
        .next()
        .map(str::to_string);
    let lines: Vec<&str> = text.lines().collect();
    let mut at = 0;
    while at < lines.len() {
        let line = lines[at];
        let first = at;
        at += 1;
        if line.trim().is_empty() {
            continue;
        }
        let mut entry = start(source, "libvirt", Some("log"));
        set(&mut entry, "machine", machine.clone());
        entry.insert("line".into(), json!(first + 1));
        let time = logged_time(line);
        set(&mut entry, "time", time);
        let said = match line.find(": ") {
            Some(colon) if time.is_some() && colon <= 30 => &line[colon + 2..],
            _ => line,
        };
        let mut whole = vec![line];
        if said.starts_with("starting up") {
            entry.insert("state".into(), json!("starting"));
            // The command, a line for each part, each but the last ending
            // with a backslash.
            let mut command = Vec::new();
            while at < lines.len() {
                let part = lines[at];
                whole.push(part);
                at += 1;
                match part.strip_suffix(" \\") {
                    Some(part) => command.push(part),
                    None => {
                        command.push(part);
                        break;
                    }
                }
            }
            entry.insert("command_line".into(), json!(command.join(" ")));
        } else if let Some(reason) = said.strip_prefix("shutting down") {
            entry.insert("state".into(), json!("shutting down"));
            set(
                &mut entry,
                "reason",
                reason.split("reason=").nth(1).map(|r| r.trim().to_string()),
            );
        }
        entry.insert("text".into(), json!(whole.join("\n")));
        entries.push(Value::Object(entry));
    }
}

// ----------------------------------------------------------- VirtualBox

/// A person's VirtualBox list: the machines it names, and its networks.
fn virtualbox_list(
    source: &SourceFile,
    text: &str,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let document = document(text)?;
    let root = document.root_element();
    let previous = source.original_path.ends_with("-prev");
    for listed in elements(root, "MachineEntry") {
        let mut entry = start(source, "virtualbox", Some("registration"));
        set(
            &mut entry,
            "machine_uuid",
            listed.attribute("uuid").map(braceless),
        );
        set(&mut entry, "settings_file", listed.attribute("src"));
        set(
            &mut entry,
            "machine",
            listed.attribute("src").map(|src| {
                file_name(&slashed(src))
                    .trim_end_matches(".vbox")
                    .to_string()
            }),
        );
        entry.insert("previous_copy".into(), json!(previous));
        entries.push(Value::Object(entry));
    }
    for server in elements(root, "DHCPServer") {
        let mut entry = start(source, "virtualbox", Some("network"));
        set(&mut entry, "network", server.attribute("networkName"));
        let range = [
            server.attribute("IPAddress"),
            server.attribute("networkMask"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("/");
        let given: Vec<&str> = [server.attribute("lowerIP"), server.attribute("upperIP")]
            .into_iter()
            .flatten()
            .collect();
        set(
            &mut entry,
            "address_range",
            Some(format!("{range}, DHCP {}", given.join(" to "))),
        );
        entry.insert("previous_copy".into(), json!(previous));
        entries.push(Value::Object(entry));
    }
    // Disks the list keeps for all machines, as older versions did.
    if let Some(registry) = elements(root, "MediaRegistry").next() {
        let folder = parent(&source.original_path);
        media(
            source,
            registry,
            None,
            &folder,
            &BTreeMap::new(),
            previous,
            entries,
        );
    }
    Ok(())
}

fn braceless(uuid: &str) -> String {
    uuid.trim_matches(['{', '}']).to_string()
}

fn parent(path: &str) -> String {
    path.rsplit_once('/')
        .map_or("", |(folder, _)| folder)
        .to_string()
}

/// A path the settings give, made whole where it is written relative to
/// them.
fn whole_path(folder: &str, written: &str) -> String {
    if written.starts_with('/')
        || written.starts_with("\\\\")
        || drive_path(written)
        || folder.is_empty()
    {
        written.to_string()
    } else {
        format!("{folder}/{written}")
    }
}

/// The disks, CDs and floppies a registry of media names, each with where
/// it is attached, if it is.
fn media(
    source: &SourceFile,
    registry: roxmltree::Node<'_, '_>,
    machine: Option<&str>,
    folder: &str,
    attached: &BTreeMap<String, String>,
    previous: bool,
    entries: &mut Vec<Value>,
) {
    for medium in registry
        .descendants()
        .filter(|n| n.has_tag_name("HardDisk") || n.has_tag_name("Image"))
    {
        let Some(location) = medium.attribute("location") else {
            continue;
        };
        let mut entry = start(source, "virtualbox", Some("disk"));
        set(&mut entry, "machine", machine);
        set(&mut entry, "disk_path", Some(whole_path(folder, location)));
        set(&mut entry, "disk_format", medium.attribute("format"));
        let uuid = medium.attribute("uuid").map(braceless);
        set(
            &mut entry,
            "device",
            uuid.as_ref().and_then(|uuid| attached.get(uuid)).cloned(),
        );
        entry.insert(
            "read_only".into(),
            json!(
                medium.attribute("type") == Some("Readonly")
                    || medium.parent().is_some_and(|p| p.has_tag_name("DVDImages"))
            ),
        );
        entry.insert("previous_copy".into(), json!(previous));
        entries.push(Value::Object(entry));
    }
}

/// A machine's settings: itself, its disks, folders, adapters and
/// snapshots.
fn virtualbox_machine(
    source: &SourceFile,
    text: &str,
    registered: Option<&BTreeSet<String>>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let document = document(text)?;
    let root = document.root_element();
    let Some(machine) = child(root, "Machine") else {
        return Err("no machine is described".into());
    };
    let path = source.original_path.as_str();
    let previous = path.ends_with("-prev");
    let folder = parent(path);
    let name = machine.attribute("name").map(str::to_string);
    let new = |record: &str| {
        let mut entry = start(source, "virtualbox", Some(record));
        set(&mut entry, "machine", name.clone());
        entry.insert("previous_copy".into(), json!(previous));
        entry
    };
    let hardware = child(machine, "Hardware");
    let mut entry = new("machine");
    set(
        &mut entry,
        "machine_uuid",
        machine.attribute("uuid").map(braceless),
    );
    set(&mut entry, "os_type", machine.attribute("OSType"));
    set(
        &mut entry,
        "memory_mb",
        hardware
            .and_then(|h| child(h, "Memory"))
            .and_then(|m| m.attribute("RAMSize"))
            .and_then(|size| size.parse::<u64>().ok()),
    );
    set(
        &mut entry,
        "cpus",
        hardware.and_then(|h| child(h, "CPU")).map(|cpu| {
            cpu.attribute("count")
                .and_then(|c| c.parse::<u64>().ok())
                .unwrap_or(1)
        }),
    );
    set(
        &mut entry,
        "description",
        child_text(machine, "Description"),
    );
    set(
        &mut entry,
        "time",
        machine
            .attribute("lastStateChange")
            .and_then(crate::wer::iso_time),
    );
    set(
        &mut entry,
        "time_text",
        machine.attribute("lastStateChange"),
    );
    let settings = slashed(path.trim_end_matches("-prev"));
    set(
        &mut entry,
        "registered",
        registered.map(|listed| listed.contains(&settings)),
    );
    entries.push(Value::Object(entry));
    if let Some(state) = machine.attribute("stateFile") {
        let mut entry = new("saved_state");
        set(&mut entry, "disk_path", Some(whole_path(&folder, state)));
        entries.push(Value::Object(entry));
    }

    // Where each disk is attached now.
    let mut attached = BTreeMap::new();
    for controller in hardware
        .into_iter()
        .flat_map(|h| elements(h, "StorageController"))
    {
        for device in elements(controller, "AttachedDevice") {
            if let Some(uuid) = child(device, "Image").and_then(|i| i.attribute("uuid")) {
                let place = format!(
                    "{} port {} device {}",
                    controller.attribute("name").unwrap_or("controller"),
                    device.attribute("port").unwrap_or("?"),
                    device.attribute("device").unwrap_or("?"),
                );
                attached.insert(braceless(uuid), place);
            }
        }
    }
    if let Some(registry) = child(machine, "MediaRegistry") {
        media(
            source,
            registry,
            name.as_deref(),
            &folder,
            &attached,
            previous,
            entries,
        );
    }
    let Some(hardware) = hardware else {
        return Ok(());
    };
    for shared in hardware
        .children()
        .filter(|n| n.has_tag_name("SharedFolders"))
        .flat_map(|n| elements(n, "SharedFolder"))
    {
        let mut entry = new("shared_folder");
        set(&mut entry, "host_path", shared.attribute("hostPath"));
        set(&mut entry, "guest_name", shared.attribute("name"));
        entry.insert(
            "writable".into(),
            json!(shared.attribute("writable") != Some("false")),
        );
        entries.push(Value::Object(entry));
    }
    for adapter in child(hardware, "Network")
        .into_iter()
        .flat_map(|n| elements(n, "Adapter"))
    {
        // VirtualBox writes `enabled` only for an adapter switched on.
        if adapter.attribute("enabled") != Some("true") {
            continue;
        }
        let mut entry = new("adapter");
        let mac = adapter.attribute("MACAddress").map(|mac| {
            mac.as_bytes()
                .chunks(2)
                .map(|pair| String::from_utf8_lossy(pair).to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(":")
        });
        set(&mut entry, "mac", mac.clone());
        // VirtualBox keeps the settings of the modes not in use under
        // `DisabledModes`, before the one that is.
        let joined = adapter
            .children()
            .find(|n| n.is_element() && !n.has_tag_name("DisabledModes"));
        set(
            &mut entry,
            "network",
            joined.map(|n| n.tag_name().name().to_ascii_lowercase()),
        );
        set(
            &mut entry,
            "device",
            joined.and_then(|n| n.attribute("name")),
        );
        entries.push(Value::Object(entry));
        let in_use = |n: &roxmltree::Node| !n.ancestors().any(|a| a.has_tag_name("DisabledModes"));
        for forward in elements(adapter, "Forwarding").filter(in_use) {
            let mut entry = new("port_forward");
            set(&mut entry, "mac", mac.clone());
            set(&mut entry, "description", forward.attribute("name"));
            set(
                &mut entry,
                "protocol",
                forward.attribute("proto").map(|p| match p {
                    "0" => "udp",
                    "1" => "tcp",
                    other => other,
                }),
            );
            set(&mut entry, "host_ip", forward.attribute("hostip"));
            set(&mut entry, "host_port", forward.attribute("hostport"));
            set(&mut entry, "guest_ip", forward.attribute("guestip"));
            set(&mut entry, "guest_port", forward.attribute("guestport"));
            entries.push(Value::Object(entry));
        }
    }
    for filter in elements(hardware, "DeviceFilter") {
        let mut entry = new("passthrough");
        let said: Vec<String> = filter
            .attributes()
            .map(|a| format!("{}={}", a.name(), a.value()))
            .collect();
        set(
            &mut entry,
            "device",
            Some(format!("usb {}", said.join(" "))),
        );
        entries.push(Value::Object(entry));
    }
    for snapshot in elements(machine, "Snapshot") {
        let mut entry = new("snapshot");
        set(&mut entry, "snapshot", snapshot.attribute("name"));
        set(
            &mut entry,
            "description",
            child_text(snapshot, "Description"),
        );
        set(
            &mut entry,
            "time",
            snapshot
                .attribute("timeStamp")
                .and_then(crate::wer::iso_time),
        );
        set(&mut entry, "time_text", snapshot.attribute("timeStamp"));
        set(
            &mut entry,
            "state",
            snapshot.attribute("stateFile").map(|_| "saved"),
        );
        entries.push(Value::Object(entry));
    }
    Ok(())
}

/// `00:00:25.567931`, how long after the log was opened, in ms.
fn elapsed(stamp: &str) -> Option<i64> {
    let mut parts = stamp.split(':');
    let hours: i64 = parts.next()?.parse().ok()?;
    let minutes: i64 = parts.next()?.parse().ok()?;
    let seconds = parts.next()?;
    let (whole, fraction) = seconds.split_once('.').unwrap_or((seconds, "0"));
    let whole: i64 = whole.parse().ok()?;
    let millis: i64 = format!("{fraction:0<3}").get(..3)?.parse().ok()?;
    Some(((hours * 60 + minutes) * 60 + whole) * 1000 + millis)
}

/// A VirtualBox log: an entry for each line, its time where the log says
/// when it was opened.
fn virtualbox_log(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let path = source.original_path.as_str();
    // `<machine>/Logs/VBox.log`; VirtualBox's own service log has none.
    let machine = path
        .rsplit('/')
        .nth(2)
        .filter(|_| path.contains("/Logs/"))
        .map(str::to_string);
    let opened = text.lines().take(5).find_map(|line| {
        let (_, stamp) = line.split_once("Log opened ")?;
        crate::wer::iso_time(stamp.trim())
    });
    for (at, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut entry = start(source, "virtualbox", Some("log"));
        set(&mut entry, "machine", machine.clone());
        entry.insert("line".into(), json!(at + 1));
        let (stamp, said) = line.split_once(' ').unwrap_or((line, ""));
        let after = elapsed(stamp);
        set(
            &mut entry,
            "time",
            opened.zip(after).map(|(opened, after)| opened + after),
        );
        if after.is_some() {
            entry.insert("time_text".into(), json!(stamp));
        }
        let state = said
            .strip_prefix("Changing the VM state from '")
            .and_then(|rest| rest.split("' to '").nth(1))
            .or_else(|| said.strip_prefix("Console: Machine state changed to '"))
            .map(|state| state.trim_end_matches('\'').to_string());
        set(&mut entry, "state", state);
        entry.insert("text".into(), json!(line));
        entries.push(Value::Object(entry));
    }
}

/// The settings of one of VMware's files, `name = "value"` a line, by
/// name in the order written.
fn vmware_settings(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let (name, value) = line.split_once('=')?;
            let name = name.trim();
            if name.is_empty() || name.starts_with('#') {
                return None;
            }
            let value = value.trim();
            let value = value
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .unwrap_or(value);
            Some((name.to_string(), value.to_string()))
        })
        .collect()
}

fn truth(value: Option<&String>) -> Option<bool> {
    match value?.to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// The folder a machine's files are in, without `.vmwarevm`, for a file
/// that does not name the machine itself.
fn fusion_folder(path: &str) -> Option<String> {
    let folder = path.rsplit(['/', '\\']).nth(1)?;
    Some(
        folder
            .strip_suffix(".vmwarevm")
            .unwrap_or(folder)
            .to_string(),
    )
}

/// `56 4d a0 5e eb 20 2b 43-e7 44 22 ca e6 2a 4c 44` as the usual UUID.
fn fusion_uuid(written: &str) -> Option<String> {
    let hex: String = written
        .chars()
        .filter(char::is_ascii_hexdigit)
        .flat_map(char::to_lowercase)
        .collect();
    (hex.len() == 32).then(|| {
        format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        )
    })
}

/// A VMware machine's settings: the machine, its disks, adapters, shared
/// folders and the port its screen is shown on.
fn fusion_machine(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let settings: BTreeMap<String, String> = vmware_settings(text).into_iter().collect();
    let said = |name: &str| settings.get(name).filter(|value| !value.is_empty());
    let folder = parent(&source.original_path);
    let machine = said("displayName")
        .cloned()
        .or_else(|| fusion_folder(&source.original_path));
    let begin = |record: &str| {
        let mut entry = start(source, "vmware", Some(record));
        set(&mut entry, "machine", machine.clone());
        entry
    };
    let mut entry = begin("machine");
    set(
        &mut entry,
        "machine_uuid",
        said("uuid.bios").and_then(|uuid| fusion_uuid(uuid)),
    );
    set(&mut entry, "os_type", said("guestOS").cloned());
    set(
        &mut entry,
        "memory_mb",
        said("memsize").and_then(|size| size.parse::<u64>().ok()),
    );
    // Processors, where the number is not written, are one.
    set(
        &mut entry,
        "cpus",
        said("numvcpus").and_then(|count| count.parse::<u64>().ok()),
    );
    set(&mut entry, "description", said("annotation").cloned());
    // Whether it was shut down, and not cut off or left running.
    set(
        &mut entry,
        "state",
        truth(said("cleanShutdown")).map(|clean| if clean { "shut down" } else { "not shut down" }),
    );
    // When it was last told to start or stop, in millionths of a second.
    set(
        &mut entry,
        "time",
        said("vm.lastPowerRequestTimestamp")
            .and_then(|stamp| stamp.parse::<i64>().ok())
            .map(|micros| micros / 1000),
    );
    entries.push(Value::Object(entry));

    // What is named before the first dot is a device: `sata0:0`,
    // `ethernet0`, `sharedFolder0`.
    let devices: BTreeSet<&str> = settings
        .keys()
        .filter_map(|name| name.split_once('.').map(|(device, _)| device))
        .collect();
    for device in devices {
        let of = |what: &str| said(&format!("{device}.{what}"));
        if truth(of("present")) == Some(false) {
            continue;
        }
        if let (true, Some(file)) = (device.contains(':'), of("fileName")) {
            let mut entry = begin("disk");
            entry.insert("disk_path".into(), json!(whole_path(&folder, file)));
            set(
                &mut entry,
                "disk_format",
                file.rsplit_once('.').map(|(_, kind)| kind.to_lowercase()),
            );
            entry.insert("device".into(), json!(device));
            let kind = of("deviceType").map(|kind| kind.to_lowercase());
            if kind
                .as_deref()
                .is_some_and(|kind| kind.starts_with("cdrom"))
            {
                entry.insert("read_only".into(), json!(true));
            }
            entries.push(Value::Object(entry));
        } else if device.starts_with("ethernet") {
            // An address VMware makes up is written at the first start.
            let mut entry = begin("adapter");
            set(
                &mut entry,
                "mac",
                of("address").or_else(|| of("generatedAddress")).cloned(),
            );
            // Bridged where the kind of connection is not written.
            let network = match (of("connectionType"), of("vnet")) {
                (Some(kind), Some(net)) if kind == "custom" => net.clone(),
                (Some(kind), _) => kind.clone(),
                (None, _) => "bridged".to_string(),
            };
            entry.insert("network".into(), json!(network));
            entry.insert("device".into(), json!(device));
            entries.push(Value::Object(entry));
        } else if device.starts_with("sharedFolder") {
            let Some(host) = of("hostPath") else {
                continue;
            };
            let mut entry = begin("shared_folder");
            entry.insert("host_path".into(), json!(host));
            set(&mut entry, "guest_name", of("guestName").cloned());
            set(&mut entry, "writable", truth(of("writeAccess")));
            entries.push(Value::Object(entry));
        }
    }
    if truth(said("RemoteDisplay.vnc.enabled")) == Some(true) {
        let mut entry = begin("remote_display");
        entry.insert("protocol".into(), json!("vnc"));
        set(&mut entry, "host_ip", said("RemoteDisplay.vnc.ip").cloned());
        set(
            &mut entry,
            "host_port",
            said("RemoteDisplay.vnc.port").and_then(|port| port.parse::<u64>().ok()),
        );
        entries.push(Value::Object(entry));
    }
}

/// A VMware machine's list of snapshots.
fn fusion_snapshots(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let settings: BTreeMap<String, String> = vmware_settings(text).into_iter().collect();
    let machine = fusion_folder(&source.original_path);
    let numbers: BTreeSet<u32> = settings
        .keys()
        .filter_map(|name| {
            name.strip_prefix("snapshot")?
                .split_once('.')?
                .0
                .parse()
                .ok()
        })
        .collect();
    for number in numbers {
        let of = |what: &str| {
            settings
                .get(&format!("snapshot{number}.{what}"))
                .filter(|value| !value.is_empty())
        };
        let mut entry = start(source, "vmware", Some("snapshot"));
        set(&mut entry, "machine", machine.clone());
        set(&mut entry, "snapshot", of("displayName").cloned());
        set(&mut entry, "description", of("description").cloned());
        // Millionths of a second since 1970, in two halves of 32 bits; a
        // half may be written as a negative number.
        let half = |what: &str| of(what)?.parse::<i64>().ok().map(|half| half & 0xffff_ffff);
        set(
            &mut entry,
            "time",
            half("createTimeHigh")
                .zip(half("createTimeLow"))
                .map(|(high, low)| ((high << 32) | low) / 1000),
        );
        // The file that holds the machine as it was then.
        set(&mut entry, "settings_file", of("filename").cloned());
        entries.push(Value::Object(entry));
    }
}

/// A person's list of VMware machines.
fn fusion_list(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let settings: BTreeMap<String, String> = vmware_settings(text).into_iter().collect();
    for (name, file) in &settings {
        let Some(item) = name
            .strip_suffix(".config")
            .filter(|item| item.starts_with("vmlist"))
        else {
            continue;
        };
        // An emptied place in the list, or a folder of the list.
        if file.is_empty() || !file.ends_with(".vmx") {
            continue;
        }
        let of = |what: &str| {
            settings
                .get(&format!("{item}.{what}"))
                .filter(|value| !value.is_empty())
        };
        let mut entry = start(source, "vmware", Some("registration"));
        set(&mut entry, "machine", of("DisplayName").cloned());
        set(
            &mut entry,
            "machine_uuid",
            of("UUID").and_then(|uuid| fusion_uuid(uuid)),
        );
        entry.insert("settings_file".into(), json!(file));
        entries.push(Value::Object(entry));
    }
}

/// VMware's networks: `answer VNET_8_NAT yes` and the like.
fn fusion_networks(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let mut networks: BTreeMap<u32, BTreeMap<&str, &str>> = BTreeMap::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let (Some("answer"), Some(name), Some(value)) = (words.next(), words.next(), words.next())
        else {
            continue;
        };
        let Some((number, what)) = name
            .strip_prefix("VNET_")
            .and_then(|rest| rest.split_once('_'))
        else {
            continue;
        };
        if let Ok(number) = number.parse() {
            networks.entry(number).or_default().insert(what, value);
        }
    }
    for (number, said) in networks {
        let mut entry = start(source, "vmware", Some("network"));
        entry.insert("network".into(), json!(format!("vmnet{number}")));
        if said.get("VIRTUAL_ADAPTER") == Some(&"yes") {
            entry.insert("bridge".into(), json!(format!("vmnet{number}")));
        }
        let mode = if said.get("NAT") == Some(&"yes") {
            "nat"
        } else if said.contains_key("HOSTONLY_SUBNET") {
            "hostonly"
        } else {
            "bridged"
        };
        entry.insert("forward_mode".into(), json!(mode));
        set(
            &mut entry,
            "address_range",
            said.get("HOSTONLY_SUBNET")
                .map(|subnet| match said.get("HOSTONLY_NETMASK") {
                    Some(mask) => format!("{subnet}/{mask}"),
                    None => subnet.to_string(),
                }),
        );
        entries.push(Value::Object(entry));
    }
}

/// The ports VMware's NAT passes in: `8080 = 192.0.2.5:80` under
/// `[incomingtcp]` or `[incomingudp]`.
fn fusion_nat(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    // `<vmnet8>/nat.conf` on a Mac; on Windows, `vmnetnat.conf` names
    // its network: `device = vmnet8`.
    let network =
        nat_device(text).or_else(|| source.original_path.rsplit('/').nth(1).map(str::to_string));
    let mut protocol = None;
    for (at, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.starts_with('[') {
            protocol = match line {
                "[incomingtcp]" => Some("tcp"),
                "[incomingudp]" => Some("udp"),
                _ => None,
            };
            continue;
        }
        let (Some(protocol), Some((port, to))) = (protocol, line.split_once('=')) else {
            continue;
        };
        let (Ok(port), Some((guest, guest_port))) =
            (port.trim().parse::<u64>(), to.trim().rsplit_once(':'))
        else {
            continue;
        };
        let mut entry = start(source, "vmware", Some("port_forward"));
        set(&mut entry, "network", network.clone());
        entry.insert("protocol".into(), json!(protocol));
        entry.insert("host_port".into(), json!(port));
        entry.insert("guest_ip".into(), json!(guest));
        set(&mut entry, "guest_port", guest_port.parse::<u64>().ok());
        entry.insert("line".into(), json!(at + 1));
        entry.insert("text".into(), json!(line));
        entries.push(Value::Object(entry));
    }
}

/// The addresses VMware's DHCP server gave, as `dhcpd` writes them:
/// `lease 192.0.2.5 { ends 5 2024/03/01 09:30:00; ... }`. A lease given
/// again is written again, so an address can be there more than once.
fn fusion_leases(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    // `vmnet-dhcpd-vmnet8.leases`.
    let network = file_name(&source.original_path)
        .strip_prefix("vmnet-dhcpd-")
        .and_then(|rest| rest.split('.').next())
        .map(str::to_string);
    let mut lease: Option<Map<String, Value>> = None;
    for (at, line) in text.lines().enumerate() {
        let line = line.trim().trim_end_matches(';');
        if let Some(address) = line
            .strip_prefix("lease ")
            .and_then(|rest| rest.strip_suffix('{'))
        {
            let mut entry = start(source, "vmware", Some("lease"));
            set(&mut entry, "network", network.clone());
            entry.insert("ip_address".into(), json!(address.trim()));
            entry.insert("line".into(), json!(at + 1));
            lease = Some(entry);
        } else if line == "}" {
            entries.extend(lease.take().map(Value::Object));
        } else if let Some(entry) = lease.as_mut() {
            if let Some(mac) = line.strip_prefix("hardware ethernet ") {
                entry.insert("mac".into(), json!(mac));
            } else if let Some(name) = line.strip_prefix("client-hostname ") {
                entry.insert("guest_name".into(), json!(name.trim_matches('"')));
            } else if let Some(ends) = line.strip_prefix("ends ") {
                // The day of the week, then the day and time, in UTC.
                let stamp = ends.split_once(' ').map_or(ends, |(_, stamp)| stamp);
                set(
                    entry,
                    "expires",
                    crate::wer::iso_time(&format!(
                        "{}Z",
                        stamp.replace('/', "-").replace(' ', "T")
                    )),
                );
                entry.insert("time_text".into(), json!(stamp));
            }
        }
    }
}

/// A VMware machine's log: an entry for each line, with its time, and
/// the power state where the line says the machine went to one.
fn fusion_log(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let machine = fusion_folder(&source.original_path);
    for (at, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut entry = start(source, "vmware", Some("log"));
        set(&mut entry, "machine", machine.clone());
        entry.insert("line".into(), json!(at + 1));
        let stamp = line.split(' ').next().unwrap_or_default();
        if let Some(time) = crate::wer::iso_time(stamp) {
            entry.insert("time".into(), json!(time));
            entry.insert("time_text".into(), json!(stamp));
        }
        set(
            &mut entry,
            "state",
            line.split_once("Transitioned vmx/execState/val to ")
                .map(|(_, state)| state.trim().to_string()),
        );
        entry.insert("text".into(), json!(line));
        entries.push(Value::Object(entry));
    }
}

/// The log one of VMware's tools kept: one row for each machine it names.
fn fusion_tool_log(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let mut found: Vec<(String, Map<String, Value>)> = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let Some(end) = line.find(".vmx").map(|at| at + 4) else {
            continue;
        };
        // The path ends at `.vmx` and starts at the `/` after the last
        // `: `, `(` or word before it that is not part of a path.
        if line[end..].starts_with(|next: char| next.is_alphanumeric()) {
            continue;
        }
        let before = &line[..end];
        let from = ["] ", ": ", " VM ", "(", "vmware-vmx ", r"\\.\pipe\"]
            .iter()
            .filter_map(|mark| before.rfind(mark).map(|at| at + mark.len()))
            .max()
            .unwrap_or(0);
        let file = &before[from..];
        if !file.starts_with('/') && !drive_path(file) {
            continue;
        }
        let place = match found.iter().position(|(known, _)| known == file) {
            Some(place) => place,
            None => {
                let mut entry = start(source, "vmware", Some("use"));
                set(&mut entry, "machine", fusion_folder(file));
                entry.insert("settings_file".into(), json!(file));
                entry.insert("disk_path".into(), json!(file));
                entry.insert("line".into(), json!(at + 1));
                let stamp = line.split(' ').next().unwrap_or_default();
                if let Some(time) = crate::wer::iso_time(stamp) {
                    entry.insert("time".into(), json!(time));
                    entry.insert("time_text".into(), json!(stamp));
                }
                found.push((file.to_string(), entry));
                found.len() - 1
            }
        };
        let entry = &mut found[place].1;
        let after = &line[end..];
        if let Some((_, state)) = after.split_once("vmx/execState/val = ") {
            entry.insert("state".into(), json!(state.trim().trim_end_matches('.')));
        }
        if let Some((_, process)) = after.split_once("remote end sent pid: ") {
            set(entry, "process_id", process.trim().parse::<u64>().ok());
        }
    }
    entries.extend(found.into_iter().map(|(_, entry)| Value::Object(entry)));
}

/// VMware Workstation's networks on Windows, from the settings of its
/// DHCP server: each `subnet ... netmask ... { range ...; }`, and the
/// network it serves, from the `host VMnet8 { fixed-address ...; }` of
/// this machine's own adapter on it.
fn workstation_networks(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let mut subnets: Vec<(usize, String, String, Option<String>)> = Vec::new();
    let mut hosts: Vec<(String, String)> = Vec::new();
    let mut host: Option<String> = None;
    for (at, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let words: Vec<&str> = line
            .trim_end_matches(['{', ';'])
            .split_whitespace()
            .collect();
        match words.as_slice() {
            ["subnet", address, "netmask", mask] => {
                subnets.push((at + 1, address.to_string(), mask.to_string(), None));
                host = None;
            }
            ["range", low, high] => {
                if let Some(subnet) = subnets.last_mut() {
                    subnet.3 = Some(format!("{low} to {high}"));
                }
            }
            ["host", name] => host = Some(name.to_ascii_lowercase()),
            ["fixed-address", address] => {
                if let Some(name) = host.take() {
                    hosts.push((name, address.to_string()));
                }
            }
            _ => {}
        }
    }
    for (line, address, mask, range) in subnets {
        let mut entry = start(source, "vmware", Some("network"));
        let network = hosts
            .iter()
            .find(|(_, own)| in_subnet(own, &address, &mask))
            .map(|(name, _)| name.clone());
        set(&mut entry, "network", network.clone());
        set(&mut entry, "bridge", network);
        let range = match range {
            Some(range) => format!("{address}/{mask}, DHCP {range}"),
            None => format!("{address}/{mask}"),
        };
        entry.insert("address_range".into(), json!(range));
        entry.insert("line".into(), json!(line));
        entries.push(Value::Object(entry));
    }
}

/// The network `vmnetnat.conf` is the NAT of: `device = vmnet8`.
fn nat_device(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        (name.trim() == "device").then(|| value.trim().to_string())
    })
}

fn in_subnet(address: &str, subnet: &str, mask: &str) -> bool {
    let (Ok(address), Ok(subnet), Ok(mask)) = (
        address.parse::<std::net::Ipv4Addr>(),
        subnet.parse::<std::net::Ipv4Addr>(),
        mask.parse::<std::net::Ipv4Addr>(),
    ) else {
        return false;
    };
    let mask = u32::from(mask);
    u32::from(address) & mask == u32::from(subnet) & mask
}

/// Workstation keeps one file of leases for all its networks, and only
/// its NAT settings say which network is NAT: each lease is given the
/// network whose range it is in, and that network its mode.
fn workstation_lease_networks(entries: &mut [Value], nat: &[String]) {
    let networks: Vec<(String, String, Value)> = entries
        .iter()
        .filter(|e| e["record"] == "network" && e["name"] == "vmnetdhcp.conf")
        .filter_map(|e| {
            let range = e["address_range"].as_str()?;
            let (subnet, mask) = range.split(',').next()?.split_once('/')?;
            Some((subnet.to_string(), mask.to_string(), e["network"].clone()))
        })
        .collect();
    for entry in entries.iter_mut() {
        if entry["record"] == "lease" && entry["network"].is_null() {
            if let Some(address) = entry["ip_address"].as_str() {
                if let Some((_, _, network)) = networks
                    .iter()
                    .find(|(subnet, mask, _)| in_subnet(address, subnet, mask))
                {
                    entry["network"] = network.clone();
                }
            }
        } else if entry["record"] == "network" && entry["name"] == "vmnetdhcp.conf" {
            let mode = if entry["network"]
                .as_str()
                .is_some_and(|network| nat.iter().any(|n| n == network))
            {
                "nat"
            } else {
                "hostonly"
            };
            entry["forward_mode"] = json!(mode);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vmware_tools_log_names_the_machines_it_worked_with() {
        let log = "\
2026-03-01T10:00:00.100Z -INFO vmrun 700 [fusion@4413 threadName=\"vix\"] Log for Vix pid=700 version=-1
2026-03-01T10:00:01.200Z -INFO vmrun 700 [fusion@4413 threadName=\"vix-poll\"] /Users/example/Lab Machines/alpha/alpha.vmx: Reloading config state.
2026-03-01T10:00:01.300Z -INFO vmrun 700 [fusion@4413 threadName=\"vix-poll\"] VigorExecVMXExCommon: VM /Users/example/Lab Machines/alpha/alpha.vmx in directory /Users/example/Lab Machines/alpha
2026-03-01T10:00:01.400Z -INFO vmrun 700 [fusion@4413 threadName=\"vix-poll\"] VigorExecVMXExCommon: Exec()'ing /Applications/VMware Fusion.app/Contents/Library/vmware-vmx /Users/example/Lab Machines/alpha/alpha.vmx.
2026-03-01T10:00:05.000Z -INFO vmrun 700 [fusion@4413 threadName=\"vix-poll\"] Vix: [foundryVMPowerOps.c:989]: FoundryVMPowerStateChangeCallback: /Users/example/Lab Machines/alpha/alpha.vmx, vmx/execState/val = poweredOn.
2026-03-01T10:00:05.100Z -INFO vmrun 700 [fusion@4413 threadName=\"vix-async-pipe\"] /Users/example/Lab Machines/alpha/alpha.vmx: Connected to testAutomation-fd, remote end sent pid: 702
2026-03-01T10:00:06.000Z -INFO vmrun 700 [fusion@4413 threadName=\"vix-poll\"] Detected automation socket close for VM (/Volumes/Spare/beta.vmwarevm/beta.vmx)
";
        let entries = read(&[("/Users/example/Library/Logs/VMware/vmware-vix-700.log", log)]);
        assert_eq!(entries.len(), 2);
        let alpha = &entries[0];
        assert_eq!(alpha["record"], "use");
        assert_eq!(alpha["hypervisor"], "vmware");
        assert_eq!(alpha["machine"], "alpha");
        assert_eq!(
            alpha["settings_file"],
            "/Users/example/Lab Machines/alpha/alpha.vmx"
        );
        assert_eq!(alpha["disk_path"], alpha["settings_file"]);
        assert_eq!(alpha["line"], 2);
        assert_eq!(alpha["time"], 1772359201200i64);
        assert_eq!(alpha["state"], "poweredOn");
        assert_eq!(alpha["process_id"], 702);
        let beta = &entries[1];
        assert_eq!(beta["machine"], "beta");
        assert_eq!(
            beta["settings_file"],
            "/Volumes/Spare/beta.vmwarevm/beta.vmx"
        );
        assert_eq!(beta["line"], 7);
        assert!(beta["state"].is_null());
    }

    fn read(files: &[(&str, &str)]) -> Vec<Value> {
        let sources: Vec<SourceFile> = files
            .iter()
            .map(|(path, text)| SourceFile::from_bytes(*path, text.as_bytes().to_vec()))
            .collect();
        let entries = VirtualMachines.parse(&sources).unwrap();
        crate::assert_declared_fields("virtual_machines", FIELDS, &entries);
        entries
    }

    fn of<'a>(entries: &'a [Value], record: &str) -> Vec<&'a Value> {
        entries.iter().filter(|e| e["record"] == record).collect()
    }

    const DOMAIN: &str = r#"<domain type='kvm'>
  <name>lab</name>
  <uuid>00000000-0000-4000-8000-000000000001</uuid>
  <description>made up</description>
  <memory unit='KiB'>524288</memory>
  <vcpu placement='static'>2</vcpu>
  <os><type arch='x86_64' machine='pc-q35-10.0'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/lab.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='cdrom'>
      <source file='/srv/iso/example.iso'/>
      <target dev='sda' bus='sata'/>
      <readonly/>
    </disk>
    <filesystem type='mount' accessmode='mapped'>
      <source dir='/srv/share'/>
      <target dir='share'/>
    </filesystem>
    <interface type='network'>
      <mac address='52:54:00:00:00:01'/>
      <source network='default'/>
    </interface>
    <interface type='user'>
      <mac address='52:54:00:00:00:02'/>
      <portForward proto='tcp' address='127.0.0.1'><range start='2222' to='22'/></portForward>
    </interface>
    <hostdev mode='subsystem' type='usb'>
      <source><vendor id='0x1234'/><product id='0x5678'/></source>
    </hostdev>
  </devices>
</domain>"#;

    #[test]
    fn a_libvirt_machine_is_given_with_what_it_could_reach() {
        let entries = read(&[
            ("/etc/libvirt/qemu/lab.xml", DOMAIN),
            (
                "/run/libvirt/qemu/lab.xml",
                "<domstatus state='running' reason='booted' pid='4242'><domain><name>lab</name></domain></domstatus>",
            ),
            (
                "/var/lib/libvirt/qemu/snapshot/lab/before.xml",
                "<domainsnapshot><name>before</name><description>x</description><state>running</state><creationTime>1709285400</creationTime><domain><name>lab</name></domain></domainsnapshot>",
            ),
            (
                "/etc/libvirt/qemu/networks/default.xml",
                "<network><name>default</name><forward mode='nat'/><bridge name='virbr0'/><ip address='192.0.2.1' netmask='255.255.255.0'><dhcp><range start='192.0.2.2' end='192.0.2.254'/></dhcp></ip></network>",
            ),
            (
                "/var/lib/libvirt/dnsmasq/virbr0.status",
                r#"[{"ip-address":"192.0.2.61","mac-address":"52:54:00:00:00:01","expiry-time":1709289000}]"#,
            ),
            ("/etc/libvirt/qemu/bad.xml", "<domain>"),
        ]);
        let machines = of(&entries, "machine");
        assert_eq!(machines.len(), 2);
        assert_eq!(machines[0]["machine"], "lab");
        assert_eq!(machines[0]["memory_mb"], 512);
        assert_eq!(machines[0]["cpus"], 2);
        assert_eq!(machines[0]["os_type"], "x86_64 pc-q35-10.0 hvm");
        assert_eq!(machines[0]["description"], "made up");
        assert_eq!(machines[1]["state"], "running");
        assert_eq!(machines[1]["process_id"], 4242);
        let disks = of(&entries, "disk");
        assert_eq!(disks[0]["disk_path"], "/var/lib/libvirt/images/lab.qcow2");
        assert_eq!(disks[0]["disk_format"], "qcow2");
        assert_eq!(disks[0]["device"], "disk vda");
        assert_eq!(disks[1]["read_only"], true);
        let shared = of(&entries, "shared_folder");
        assert_eq!(
            (
                &shared[0]["host_path"],
                &shared[0]["guest_name"],
                &shared[0]["writable"]
            ),
            (&json!("/srv/share"), &json!("share"), &json!(true))
        );
        let adapters = of(&entries, "adapter");
        assert_eq!(adapters[0]["network"], "default");
        assert_eq!(adapters[1]["network"], "user");
        let forwards = of(&entries, "port_forward");
        assert_eq!(
            (
                &forwards[0]["host_port"],
                &forwards[0]["guest_port"],
                &forwards[0]["protocol"]
            ),
            (&json!("2222"), &json!("22"), &json!("tcp"))
        );
        assert!(of(&entries, "passthrough")[0]["device"]
            .as_str()
            .unwrap()
            .contains("vendor id=0x1234"));
        let snapshot = of(&entries, "snapshot")[0];
        assert_eq!(snapshot["snapshot"], "before");
        assert_eq!(snapshot["time"], 1_709_285_400_000_i64);
        let network = of(&entries, "network")[0];
        assert_eq!(network["bridge"], "virbr0");
        assert_eq!(
            network["address_range"],
            "192.0.2.1/255.255.255.0, DHCP 192.0.2.2 to 192.0.2.254"
        );
        let lease = of(&entries, "lease")[0];
        assert_eq!(lease["machine"], "lab");
        assert_eq!(lease["expires"], 1_709_289_000_000_i64);
        assert!(entries.last().unwrap()["error"]
            .as_str()
            .unwrap()
            .contains("not read"));
    }

    #[test]
    fn libvirts_log_gives_each_start_with_its_command_and_each_stop() {
        let log = "2024-03-01 09:30:00.123+0000: starting up libvirt version: 11.3.0\n\
LC_ALL=C \\\n\
/usr/bin/qemu-system-x86_64 \\\n\
-name guest=lab \\\n\
-device '{\"driver\":\"virtio-net-pci\",\"mac\":\"52:54:00:00:00:09\"}' \\\n\
-msg timestamp=on\n\
char device redirected to /dev/pts/0 (label charserial0)\n\
2024-03-01T09:31:00.000000Z qemu-system-x86_64: terminating on signal 15\n\
2024-03-01 10:30:00.000+0100: shutting down, reason=destroyed\n";
        let mut entries = read(&[
            ("/var/log/libvirt/qemu/lab.log", log),
            (
                "/var/lib/libvirt/dnsmasq/virbr0.status",
                r#"[{"ip-address":"192.0.2.9","mac-address":"52:54:00:00:00:09","expiry-time":1709289000}]"#,
            ),
        ]);
        assert_eq!(
            entries.pop().unwrap()["machine"],
            "lab",
            "a machine known only by its log"
        );
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["machine"], "lab");
        assert_eq!(entries[0]["state"], "starting");
        assert_eq!(entries[0]["time"], 1_709_285_400_123_i64);
        assert_eq!(
            entries[0]["command_line"],
            "LC_ALL=C /usr/bin/qemu-system-x86_64 -name guest=lab -device '{\"driver\":\"virtio-net-pci\",\"mac\":\"52:54:00:00:00:09\"}' -msg timestamp=on"
        );
        assert_eq!(entries[1]["line"], 7);
        assert_eq!(entries[1]["time"], Value::Null);
        assert_eq!(entries[2]["time"], 1_709_285_460_000_i64);
        assert_eq!(entries[3]["state"], "shutting down");
        assert_eq!(entries[3]["reason"], "destroyed");
        assert_eq!(
            entries[3]["time"],
            1_709_285_400_000_i64 + 3_600_000 - 3_600_000
        );
    }

    const VBOX: &str = r#"<VirtualBox xmlns="http://www.virtualbox.org/" version="1.19-linux">
  <Machine uuid="{00000000-0000-4000-8000-000000000002}" name="lab-vbox" OSType="Debian_64" lastStateChange="2024-03-01T09:30:00Z" stateFile="Snapshots/2024.sav">
    <MediaRegistry>
      <HardDisks>
        <HardDisk uuid="{d1}" location="lab-vbox.vdi" format="VDI" type="Normal">
          <HardDisk uuid="{d2}" location="Snapshots/{d2}.vdi" format="VDI"/>
        </HardDisk>
      </HardDisks>
      <DVDImages><Image uuid="{d3}" location="/srv/iso/example.iso"/></DVDImages>
    </MediaRegistry>
    <Snapshot uuid="{s1}" name="before" timeStamp="2024-03-01T09:00:00Z"><Description>made up</Description>
      <Hardware><SharedFolders><SharedFolder name="old" hostPath="/old"/></SharedFolders></Hardware>
    </Snapshot>
    <Hardware>
      <CPU count="2"/>
      <Memory RAMSize="512"/>
      <Network>
        <Adapter slot="0" enabled="true" MACAddress="080027000001"><NAT><Forwarding name="ssh" proto="1" hostip="127.0.0.1" hostport="2522" guestport="22"/></NAT></Adapter>
        <Adapter slot="1" enabled="true" MACAddress="080027000002"><DisabledModes><NAT><Forwarding name="old" proto="1" hostport="2523" guestport="22"/></NAT></DisabledModes><BridgedInterface name="eth0"/></Adapter>
        <Adapter slot="2" enabled="false" MACAddress="080027000003"/>
        <Adapter slot="3" type="82540EM"/>
      </Network>
      <SharedFolders>
        <SharedFolder name="share" hostPath="/srv/share" writable="true"/>
        <SharedFolder name="docs" hostPath="/home/ada" writable="false"/>
      </SharedFolders>
      <USB><DeviceFilters><DeviceFilter name="stick" vendorId="1234" productId="5678"/></DeviceFilters></USB>
      <StorageControllers><StorageController name="SATA"><AttachedDevice type="HardDisk" port="0" device="0"><Image uuid="{d2}"/></AttachedDevice></StorageController></StorageControllers>
    </Hardware>
  </Machine>
</VirtualBox>"#;

    #[test]
    fn the_machines_where_windows_keeps_them() {
        let home = r"C:\Users\ada";
        let vbox = VBOX
            .replace(
                "lab-vbox.vdi",
                r"C:\Users\ada\VirtualBox VMs\lab-vbox\lab-vbox.vdi",
            )
            .replace("/srv/", r"D:\srv\");
        let list = r#"<VirtualBox><Global><MachineRegistry><MachineEntry uuid="{00000000-0000-4000-8000-000000000002}" src="C:\Users\ada\VirtualBox VMs\lab-vbox\lab-vbox.vbox"/></MachineRegistry></Global></VirtualBox>"#;
        let vmx = "displayName = \"lab-vmw\"\nmemsize = \"1024\"\nscsi0:0.present = \"TRUE\"\nscsi0:0.fileName = \"lab-vmw.vmdk\"\nide1:0.present = \"TRUE\"\nide1:0.deviceType = \"cdrom-image\"\nide1:0.fileName = \"C:\\lab\\iso\\example.iso\"\nsharedFolder0.present = \"TRUE\"\nsharedFolder0.hostPath = \"C:\\lab\\share-rw\"\nsharedFolder0.guestName = \"labrw\"\nsharedFolder0.writeAccess = \"TRUE\"\n";
        let inventory = "vmlist1.config = \"C:\\Users\\ada\\Documents\\Virtual Machines\\lab-vmw\\lab-vmw.vmx\"\nvmlist1.DisplayName = \"lab-vmw\"\nvmlist1.UUID = \"56 4d 00 00 00 00 00 00-00 00 00 00 00 00 00 01\"\n";
        let dhcp = "allow unknown-clients;\nsubnet 192.0.2.0 netmask 255.255.255.0 {\nrange 192.0.2.128 192.0.2.254;            # default allows up to 125 VM's\n}\nhost VMnet1 {\n    hardware ethernet 00:50:56:C0:00:01;\n    fixed-address 192.0.2.1;\n}\nsubnet 198.51.100.0 netmask 255.255.255.0 {\nrange 198.51.100.128 198.51.100.254;\n}\nhost VMnet8 {\n    hardware ethernet 00:50:56:C0:00:08;\n    fixed-address 198.51.100.1;\n}\n";
        let nat = "[host]\nip = 198.51.100.2/24\ndevice = vmnet8\n[incomingtcp]\n8022 = 198.51.100.130:22\n[incomingudp]\n";
        let leases = "# All times in this file are in UTC (GMT)\nlease 198.51.100.130 {\n\tstarts 1 2026/12/28 16:42:54;\n\tends 1 2026/12/28 17:12:54;\n\thardware ethernet 00:0c:29:00:00:01;\n\tclient-hostname \"box\";\n}\n";
        let vix = "2026-12-28T16:35:08.076Z -INFO vmrun.exe 3352 [ws@4413 threadName=\"vix-poll\"] CnxWin32_FindSocket: Looking up PID at \\\\.\\pipe\\C:\\Users\\ada\\Documents\\Virtual Machines\\lab-vmw\\lab-vmw.vmx\n2026-12-28T16:35:09.000Z -INFO vmrun.exe 3352 [ws@4413 threadName=\"vix-poll\"] C:\\Users\\ada\\Documents\\Virtual Machines\\lab-vmw\\lab-vmw.vmx: Reloading config state.\n";
        let vms = format!(r"{home}\Documents\Virtual Machines\lab-vmw");
        let entries = read(&[
            (&format!(r"{home}\.VirtualBox\VirtualBox.xml"), list),
            (
                &format!(r"{home}\VirtualBox VMs\lab-vbox\lab-vbox.vbox"),
                &vbox,
            ),
            (&format!(r"{vms}\lab-vmw.vmx"), vmx),
            (
                &format!(r"{home}\AppData\Roaming\VMware\inventory.vmls"),
                inventory,
            ),
            (r"C:\ProgramData\VMware\vmnetdhcp.conf", dhcp),
            (r"C:\ProgramData\VMware\vmnetnat.conf", nat),
            (r"C:\ProgramData\VMware\vmnetdhcp.leases", leases),
            (
                &format!(r"{home}\AppData\Local\Temp\vmware-ada\vmware-vix-3352.log"),
                vix,
            ),
            (
                &format!(r"{home}\AppData\Local\Temp\vmware-ada\vmware-vmcli-9872.log"),
                vix,
            ),
        ]);
        let machines = of(&entries, "machine");
        let vbox_machine = machines
            .iter()
            .find(|m| m["hypervisor"] == "virtualbox")
            .unwrap();
        assert_eq!(vbox_machine["registered"], true);
        let listed = of(&entries, "registration")
            .into_iter()
            .find(|r| r["hypervisor"] == "virtualbox")
            .unwrap();
        assert_eq!(listed["machine"], "lab-vbox");
        assert_eq!(
            vbox_machine["path"],
            r"C:\Users\ada\VirtualBox VMs\lab-vbox\lab-vbox.vbox"
        );
        let disks = of(&entries, "disk");
        assert!(disks
            .iter()
            .any(|d| d["disk_path"] == r"C:\Users\ada\VirtualBox VMs\lab-vbox\lab-vbox.vdi"));
        assert!(disks
            .iter()
            .any(|d| d["disk_path"]
                == r"C:\Users\ada\Documents\Virtual Machines\lab-vmw\lab-vmw.vmdk"));
        assert!(disks
            .iter()
            .any(|d| d["disk_path"] == r"C:\lab\iso\example.iso"));
        let folder = of(&entries, "shared_folder")
            .into_iter()
            .find(|f| f["hypervisor"] == "vmware")
            .unwrap();
        assert_eq!(folder["host_path"], r"C:\lab\share-rw");
        let listed = of(&entries, "registration")
            .into_iter()
            .find(|r| r["hypervisor"] == "vmware")
            .unwrap();
        assert_eq!(listed["machine"], "lab-vmw");
        assert_eq!(
            listed["machine_uuid"],
            "564d0000-0000-0000-0000-000000000001"
        );
        let networks: Vec<_> = of(&entries, "network")
            .into_iter()
            .filter(|n| n["hypervisor"] == "vmware")
            .collect();
        assert_eq!(networks.len(), 2);
        assert_eq!(networks[0]["network"], "vmnet1");
        assert_eq!(networks[0]["forward_mode"], "hostonly");
        assert_eq!(
            networks[0]["address_range"],
            "192.0.2.0/255.255.255.0, DHCP 192.0.2.128 to 192.0.2.254"
        );
        assert_eq!(networks[1]["network"], "vmnet8");
        assert_eq!(networks[1]["forward_mode"], "nat");
        let forward = of(&entries, "port_forward")
            .into_iter()
            .find(|f| f["hypervisor"] == "vmware")
            .unwrap();
        assert_eq!(forward["network"], "vmnet8");
        assert_eq!(
            (&forward["host_port"], &forward["guest_port"]),
            (&json!(8022), &json!(22))
        );
        let lease = of(&entries, "lease")[0];
        assert_eq!(lease["network"], "vmnet8");
        assert_eq!(lease["guest_name"], "box");
        assert_eq!(lease["expires"], 1_798_477_974_000_i64);
        let uses = of(&entries, "use");
        assert_eq!(uses.len(), 2, "one from each tool's log");
        for used in uses {
            assert_eq!(
                used["settings_file"],
                r"C:\Users\ada\Documents\Virtual Machines\lab-vmw\lab-vmw.vmx"
            );
            assert_eq!(used["machine"], "lab-vmw");
            assert_eq!(used["time"], 1_798_475_708_076_i64);
        }
        assert!(
            of(&entries, "log").is_empty(),
            "a tool's log is not a machine's"
        );
    }

    #[test]
    fn a_virtualbox_machine_is_given_with_what_it_could_reach() {
        let home = "/home/ada/VirtualBox VMs";
        let entries = read(&[
            (
                "/home/ada/.config/VirtualBox/VirtualBox.xml",
                r#"<VirtualBox><Global><MachineRegistry><MachineEntry uuid="{00000000-0000-4000-8000-000000000009}" src="/srv/vms/elsewhere/elsewhere.vbox"/></MachineRegistry><NetserviceRegistry><DHCPServers><DHCPServer networkName="HostInterfaceNetworking-vboxnet0" IPAddress="192.0.2.100" networkMask="255.255.255.0" lowerIP="192.0.2.101" upperIP="192.0.2.254"/></DHCPServers></NetserviceRegistry></Global></VirtualBox>"#,
            ),
            (&format!("{home}/lab-vbox/lab-vbox.vbox"), VBOX),
            (
                "/home/ada/.config/VirtualBox/VirtualBox.xml-prev",
                r#"<VirtualBox><Global><MachineRegistry><MachineEntry src="/home/ada/VirtualBox VMs/lab-vbox/lab-vbox.vbox"/></MachineRegistry></Global></VirtualBox>"#,
            ),
        ]);
        let listed = of(&entries, "registration")[0];
        assert_eq!(of(&entries, "registration")[1]["previous_copy"], true);
        assert_eq!(listed["machine"], "elsewhere");
        assert_eq!(listed["settings_file"], "/srv/vms/elsewhere/elsewhere.vbox");
        assert_eq!(
            of(&entries, "network")[0]["address_range"],
            "192.0.2.100/255.255.255.0, DHCP 192.0.2.101 to 192.0.2.254"
        );
        let machine = of(&entries, "machine")[0];
        assert_eq!(
            machine["machine_uuid"],
            "00000000-0000-4000-8000-000000000002"
        );
        assert_eq!(
            (&machine["memory_mb"], &machine["cpus"]),
            (&json!(512), &json!(2))
        );
        assert_eq!(machine["time"], 1_709_285_400_000_i64);
        assert_eq!(machine["registered"], false);
        assert_eq!(
            of(&entries, "saved_state")[0]["disk_path"],
            format!("{home}/lab-vbox/Snapshots/2024.sav")
        );
        let disks = of(&entries, "disk");
        assert_eq!(disks.len(), 3);
        assert_eq!(
            disks[0]["disk_path"],
            format!("{home}/lab-vbox/lab-vbox.vdi")
        );
        assert_eq!(disks[0]["device"], Value::Null);
        assert_eq!(disks[1]["device"], "SATA port 0 device 0");
        assert_eq!(disks[2]["disk_path"], "/srv/iso/example.iso");
        assert_eq!(disks[2]["read_only"], true);
        let shared = of(&entries, "shared_folder");
        assert_eq!(
            shared.len(),
            2,
            "the snapshot's folders are not the machine's now"
        );
        assert_eq!(shared[1]["writable"], false);
        let adapters = of(&entries, "adapter");
        assert_eq!(adapters.len(), 2);
        assert_eq!(
            (&adapters[0]["mac"], &adapters[0]["network"]),
            (&json!("08:00:27:00:00:01"), &json!("nat"))
        );
        assert_eq!(
            (&adapters[1]["network"], &adapters[1]["device"]),
            (&json!("bridgedinterface"), &json!("eth0"))
        );
        // The rule kept for a mode not in use is not one.
        assert_eq!(of(&entries, "port_forward").len(), 1);
        let forward = of(&entries, "port_forward")[0];
        assert_eq!(
            (
                &forward["protocol"],
                &forward["host_port"],
                &forward["guest_port"]
            ),
            (&json!("tcp"), &json!("2522"), &json!("22"))
        );
        assert!(of(&entries, "passthrough")[0]["device"]
            .as_str()
            .unwrap()
            .contains("vendorId=1234"));
        let snapshot = of(&entries, "snapshot")[0];
        assert_eq!(
            (&snapshot["snapshot"], &snapshot["time"]),
            (&json!("before"), &json!(1_709_283_600_000_i64))
        );
    }

    #[test]
    fn a_virtualbox_log_gives_each_line_its_time() {
        let log = "00:00:00.063227 VirtualBox VM 7.2.24 r175303 linux.amd64 release log\n\
00:00:00.063233 Log opened 2024-03-01T09:30:00.014914000Z\n\
00:00:00.391621 Changing the VM state from 'POWERING_ON' to 'RUNNING'\n\
00:00:25.567931 Console: Machine state changed to 'Stopping'\n\
no time here\n";
        let entries = read(&[("/home/ada/VirtualBox VMs/lab-vbox/Logs/VBox.log.1", log)]);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0]["machine"], "lab-vbox");
        assert_eq!(entries[2]["time"], 1_709_285_400_014_i64 + 391);
        assert_eq!(entries[2]["state"], "RUNNING");
        assert_eq!(entries[3]["state"], "Stopping");
        assert_eq!(entries[3]["time_text"], "00:00:25.567931");
        assert_eq!(entries[4]["time"], Value::Null);
        let service = read(&[(
            "/home/ada/.config/VirtualBox/VBoxSVC.log",
            "00:00:00.000100 Log opened 2024-03-01T09:30:00Z\n",
        )]);
        assert_eq!(service[0]["machine"], Value::Null);
    }
    #[test]
    fn vmware_machines_are_read_from_their_settings_snapshots_and_logs() {
        let vmx = "\
.encoding = \"UTF-8\"
displayName = \"Example Lab\"
annotation = \"For tests\"
guestOS = \"other-64\"
memsize = \"2048\"
numvcpus = \"2\"
uuid.bios = \"56 4d 00 11 22 33 44 55-66 77 88 99 aa bb cc dd\"
sata0:0.present = \"TRUE\"
sata0:0.fileName = \"example-000001.vmdk\"
sata0:1.present = \"TRUE\"
sata0:1.deviceType = \"cdrom-image\"
sata0:1.fileName = \"/Users/ada/Downloads/install.iso\"
sata0:2.present = \"FALSE\"
sata0:2.fileName = \"gone.vmdk\"
ethernet0.present = \"TRUE\"
ethernet0.connectionType = \"nat\"
ethernet0.generatedAddress = \"00:0c:29:00:00:01\"
ethernet1.present = \"TRUE\"
ethernet1.connectionType = \"custom\"
ethernet1.vnet = \"vmnet3\"
ethernet1.address = \"00:50:56:00:00:02\"
sharedFolder0.present = \"TRUE\"
sharedFolder0.hostPath = \"/Users/ada/Shared\"
sharedFolder0.guestName = \"shared\"
sharedFolder0.writeAccess = \"FALSE\"
RemoteDisplay.vnc.enabled = \"TRUE\"
RemoteDisplay.vnc.port = \"5901\"
RemoteDisplay.vnc.password = \"not-to-be-given\"
cleanShutdown = \"FALSE\"
vm.lastPowerRequestTimestamp = \"1709285400123456\"
";
        let vmsd = "\
snapshot.lastUID = \"1\"
snapshot0.uid = \"1\"
snapshot0.filename = \"example-Snapshot1.vmsn\"
snapshot0.displayName = \"Before the change\"
snapshot0.description = \"\"
snapshot0.createTimeHigh = \"397975\"
snapshot0.createTimeLow = \"-1933194944\"
snapshot0.disk0.fileName = \"example.vmdk\"
snapshot.numSnapshots = \"1\"
";
        let log = "2024-03-01T09:30:00.123Z -INFO vmware-vmx 5016 [x threadName=\"vmx\"] Log for VMware\n\
2024-03-01T09:30:01.000Z -INFO vmware-vmx 5016 [x threadName=\"vcpu-0\"] Transitioned vmx/execState/val to poweredOn\n";
        let folder = "/Users/ada/Virtual Machines.localized/example.vmwarevm";
        let entries = read(&[
            (&format!("{folder}/example.vmx"), vmx),
            (&format!("{folder}/example.vmsd"), vmsd),
            (&format!("{folder}/vmware.log"), log),
        ]);
        assert!(entries.iter().all(|entry| entry["hypervisor"] == "vmware"));
        assert!(!entries
            .iter()
            .any(|entry| entry.to_string().contains("not-to-be-given")));
        let of = |record: &str| -> Vec<&Value> {
            entries.iter().filter(|e| e["record"] == record).collect()
        };
        let machine = of("machine")[0];
        assert_eq!(machine["machine"], "Example Lab");
        assert_eq!(
            machine["machine_uuid"],
            "564d0011-2233-4455-6677-8899aabbccdd"
        );
        assert_eq!(machine["memory_mb"], 2048);
        assert_eq!(machine["cpus"], 2);
        assert_eq!(machine["description"], "For tests");
        assert_eq!(machine["state"], "not shut down");
        assert_eq!(machine["time"], 1_709_285_400_123_i64);
        let disks = of("disk");
        assert_eq!(disks.len(), 2);
        assert_eq!(
            disks[0]["disk_path"],
            format!("{folder}/example-000001.vmdk")
        );
        assert_eq!(disks[0]["device"], "sata0:0");
        assert_eq!(disks[0]["read_only"], Value::Null);
        assert_eq!(disks[1]["disk_path"], "/Users/ada/Downloads/install.iso");
        assert_eq!(disks[1]["read_only"], true);
        let adapters = of("adapter");
        assert_eq!(
            (&adapters[0]["mac"], &adapters[0]["network"]),
            (&json!("00:0c:29:00:00:01"), &json!("nat"))
        );
        assert_eq!(
            (&adapters[1]["mac"], &adapters[1]["network"]),
            (&json!("00:50:56:00:00:02"), &json!("vmnet3"))
        );
        let folder_shared = of("shared_folder")[0];
        assert_eq!(folder_shared["host_path"], "/Users/ada/Shared");
        assert_eq!(folder_shared["guest_name"], "shared");
        assert_eq!(folder_shared["writable"], false);
        let display = of("remote_display")[0];
        assert_eq!(display["host_port"], 5901);
        assert_eq!(display["host_ip"], Value::Null);
        let snapshot = of("snapshot")[0];
        assert_eq!(snapshot["machine"], "example");
        assert_eq!(snapshot["snapshot"], "Before the change");
        assert_eq!(snapshot["settings_file"], "example-Snapshot1.vmsn");
        // 397975 * 2^32 + (2^32 - 1933194944) millionths of a second.
        assert_eq!(snapshot["time"], 1_709_291_971_397_i64);
        let lines = of("log");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["time"], 1_709_285_400_123_i64);
        assert_eq!(lines[0]["state"], Value::Null);
        assert_eq!(lines[1]["state"], "poweredOn");
        assert_eq!(lines[1]["machine"], "example");
    }

    #[test]
    fn vmwares_list_networks_forwarded_ports_and_leases_are_read() {
        let list = "\
.encoding = \"UTF-8\"
vmlist1.config = \"/Volumes/Data/machines/example.vmwarevm/example.vmx\"
vmlist1.DisplayName = \"Example Lab\"
vmlist1.UUID = \"56 4d 00 11 22 33 44 55-66 77 88 99 aa bb cc dd\"
vmlist2.config = \"\"
vmlist3.config = \"folder1\"
index.count = \"0\"
";
        let networking = "VERSION=1,0\nanswer VNET_1_DHCP yes\nanswer VNET_1_HOSTONLY_NETMASK 255.255.255.0\nanswer VNET_1_HOSTONLY_SUBNET 192.0.2.0\nanswer VNET_1_VIRTUAL_ADAPTER yes\nanswer VNET_8_HOSTONLY_NETMASK 255.255.255.0\nanswer VNET_8_HOSTONLY_SUBNET 198.51.100.0\nanswer VNET_8_NAT yes\nanswer VNET_8_VIRTUAL_ADAPTER yes\n";
        let nat = "[host]\nip = 198.51.100.2\n[incomingtcp]\n# 8080 = 198.51.100.9:80\n8022 = 198.51.100.128:22\n[incomingudp]\n5353 = 198.51.100.128:53\n";
        let leases = "# All times in this file are in UTC\nlease 198.51.100.128 {\n\tstarts 5 2024/03/01 09:00:00;\n\tends 5 2024/03/01 09:30:00;\n\thardware ethernet 00:0c:29:00:00:01;\n\tclient-hostname \"example-guest\";\n}\nlease 198.51.100.129 {\n\tends 5 2024/03/01 10:30:00;\n\thardware ethernet 00:0c:29:00:00:09;\n}\n";
        let vmx = "displayName = \"Example Lab\"\nethernet0.present = \"TRUE\"\nethernet0.generatedAddress = \"00:0C:29:00:00:01\"\n";
        let entries = read(&[
            (
                "/Users/ada/Library/Application Support/VMware Fusion/vmInventory",
                list,
            ),
            ("/Library/Preferences/VMware Fusion/networking", networking),
            ("/Library/Preferences/VMware Fusion/vmnet8/nat.conf", nat),
            ("/var/db/vmware/vmnet-dhcpd-vmnet8.leases", leases),
            (
                "/Users/ada/Virtual Machines.localized/example.vmwarevm/example.vmx",
                vmx,
            ),
        ]);
        let of = |record: &str| -> Vec<&Value> {
            entries.iter().filter(|e| e["record"] == record).collect()
        };
        let listed = of("registration");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["machine"], "Example Lab");
        assert_eq!(
            listed[0]["settings_file"],
            "/Volumes/Data/machines/example.vmwarevm/example.vmx"
        );
        let networks = of("network");
        assert_eq!(networks.len(), 2);
        assert_eq!(
            (
                &networks[0]["network"],
                &networks[0]["forward_mode"],
                &networks[0]["address_range"]
            ),
            (
                &json!("vmnet1"),
                &json!("hostonly"),
                &json!("192.0.2.0/255.255.255.0")
            )
        );
        assert_eq!(networks[1]["forward_mode"], "nat");
        let ports = of("port_forward");
        assert_eq!(ports.len(), 2);
        assert_eq!(
            (
                &ports[0]["protocol"],
                &ports[0]["host_port"],
                &ports[0]["guest_ip"],
                &ports[0]["guest_port"],
                &ports[0]["network"]
            ),
            (
                &json!("tcp"),
                &json!(8022),
                &json!("198.51.100.128"),
                &json!(22),
                &json!("vmnet8")
            )
        );
        assert_eq!(ports[1]["protocol"], "udp");
        let given = of("lease");
        assert_eq!(given.len(), 2);
        assert_eq!(given[0]["ip_address"], "198.51.100.128");
        assert_eq!(given[0]["expires"], 1_709_285_400_000_i64);
        assert_eq!(given[0]["guest_name"], "example-guest");
        // The address is the adapter's of the machine read beside it.
        assert_eq!(given[0]["machine"], "Example Lab");
        assert_eq!(given[1]["machine"], Value::Null);
        assert_eq!(given[1]["network"], "vmnet8");
    }
}

