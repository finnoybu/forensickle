//! Records of devices kept outside `Enum`, from the SYSTEM and SOFTWARE
//! hives.
//!
//! # `bluetooth_devices`
//!
//! Each Bluetooth device paired with the machine, from every control set's
//! `Services\BTHPORT\Parameters\Devices`: one key for each device, named for
//! its address. One entry for each key with a `Name`, and for each key under
//! one with a `Name` (as RECmd's plugin reads them).
//!
//!   address              the device's address, as twelve hex digits
//!   parent_address       for a key under a device's key, that device's
//!   name                 the name the device gave, as stored (UTF-8, or
//!                        Windows-1252 where it is not UTF-8)
//!   last_seen            when the device was last seen
//!   last_connected       when it was last connected
//!   class_of_device      the kind of device it said it was (COD), a number
//!
//! # `device_interfaces`
//!
//! Each device registered under five interface classes of every control
//! set's `Control\DeviceClasses`: disks, volumes, portable devices, USB
//! devices and storage ports, the classes RECmd's plugin reads. The key's
//! last-write time is often when the device was last connected.
//!
//!   interface_class      the class's GUID; class_name says which it is
//!   key_name             the device's key as stored
//!   device_instance      the device it is, as an Enum path (DeviceInstance)
//!   device_type, name, serial_number
//!                        the parts of the key's name, as RECmd's plugin
//!                        splits it
//!   deleted              true for a key read from space the hive has
//!                        freed: an interface whose key Windows has
//!                        removed and not yet written over. What such a
//!                        key pointed to may have been reused, so its
//!                        device_instance can be missing. A copy left
//!                        behind of a key that is still there, with the
//!                        same time, is not reported
//!
//! # `volume_info_cache`
//!
//! The SOFTWARE hive's `Windows Search\VolumeInfoCache`: for each drive
//! letter Windows Search has seen, the label of the volume it last had and
//! what kind of drive it was. The key's last-write time is when it was
//! recorded.
//!
//! # `bitlocker_policy`
//!
//! What has been set for BitLocker on the machine: every value under the
//! SOFTWARE hive's `Policies\Microsoft\FVE`, which Group Policy and
//! management tools write, and under each control set's
//! `Control\BitLocker`. One entry for each value.
//!
//!   key_path, value_name, value_type, value
//!                        the value as stored
//!   meaning              what the value sets, for the settings that say
//!                        which cipher is used, whether a TPM is needed,
//!                        whether recovery keys are saved to the
//!                        directory, and whether encryption is prevented

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::hive::{self, Key};
use crate::registry_settings::{machine_hives, under, MachineHive};
use crate::run_keys::{shown, type_name, HiveKind};
use crate::services::current_control_set;
use crate::{ParseError, Parser, SourceFile};

pub struct BluetoothDevices;
pub struct DeviceInterfaces;
pub struct VolumeInfoCache;
pub struct BitlockerPolicy;

/// Each control set of a SYSTEM hive, with its number.
fn control_sets<'h>(m: &'h MachineHive) -> Result<Vec<(u32, Key<'h>)>, hive::HiveError> {
    let mut found = Vec::new();
    for key in m.hive.root()?.subkeys()? {
        if let Some(number) = key
            .name()
            .to_ascii_lowercase()
            .strip_prefix("controlset")
            .and_then(|n| n.parse::<u32>().ok())
        {
            found.push((number, key));
        }
    }
    found.sort_by_key(|(number, _)| *number);
    Ok(found)
}

fn set_entry(m: &MachineHive, fields: &[&str], number: u32) -> Map<String, Value> {
    let mut entry = m.entry(fields);
    entry.insert("control_set".into(), json!(number));
    entry.insert(
        "current_control_set".into(),
        json!(current_control_set(&m.hive).map(|c| c == number)),
    );
    entry
}

fn ticks_ms(data: &[u8]) -> Option<i64> {
    let ticks = u64::from_le_bytes(data.get(..8)?.try_into().ok()?);
    (ticks != 0).then(|| hive::filetime_ms(ticks))
}

const BLUETOOTH_FIELDS: [&str; 12] = [
    "source",
    "hive_state",
    "control_set",
    "current_control_set",
    "address",
    "parent_address",
    "name",
    "last_seen",
    "last_connected",
    "class_of_device",
    "key_path",
    "key_last_write",
];

/// A device's name as stored: UTF-8 with a terminator, or Windows-1252 in
/// older records.
fn device_name(data: &[u8]) -> String {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let bytes = &data[..end];
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => bytes
            .iter()
            .map(|&b| crate::network_config::windows_1252(b))
            .collect(),
    }
}

impl Parser for BluetoothDevices {
    fn artifact_id(&self) -> &'static str {
        "bluetooth_devices"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &BLUETOOTH_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            if m.kind != HiveKind::System {
                continue;
            }
            for (number, set) in control_sets(&m).map_err(|e| m.malformed(e))? {
                let base = r"Services\BTHPORT\Parameters\Devices";
                let Some(list) = under(&set, base).map_err(|e| m.malformed(e))? else {
                    continue;
                };
                let list_path = format!(r"{}\{base}", set.name());
                for device in list.subkeys().map_err(|e| m.malformed(e))? {
                    let path = format!(r"{list_path}\{}", device.name());
                    let mut one = |key: &Key, path: &str, parent: Option<String>| {
                        let values = key.values_readable();
                        let get = |name: &str| values.iter().find(|v| v.name == name);
                        let Some(name) = get("Name") else {
                            return;
                        };
                        let mut entry = set_entry(&m, &BLUETOOTH_FIELDS, number);
                        entry.insert("address".into(), json!(key.name()));
                        entry.insert("parent_address".into(), json!(parent));
                        entry.insert("name".into(), json!(device_name(&name.data)));
                        entry.insert(
                            "last_seen".into(),
                            json!(get("LastSeen").and_then(|v| ticks_ms(&v.data))),
                        );
                        entry.insert(
                            "last_connected".into(),
                            json!(get("LastConnected").and_then(|v| ticks_ms(&v.data))),
                        );
                        entry.insert(
                            "class_of_device".into(),
                            json!(get("COD").and_then(|v| v.number())),
                        );
                        entry.insert("key_path".into(), json!(path));
                        entry.insert("key_last_write".into(), json!(key.last_write()));
                        entries.push(Value::Object(entry));
                    };
                    one(&device, &path, None);
                    for sub in device.subkeys().map_err(|e| m.malformed(e))? {
                        let sub_path = format!(r"{path}\{}", sub.name());
                        one(&sub, &sub_path, Some(device.name()));
                    }
                }
            }
        }
        Ok(entries)
    }
}

const INTERFACE_FIELDS: [&str; 14] = [
    "source",
    "hive_state",
    "control_set",
    "current_control_set",
    "interface_class",
    "class_name",
    "key_name",
    "device_instance",
    "device_type",
    "name",
    "serial_number",
    "key_path",
    "key_last_write",
    "deleted",
];

/// The interface classes read, with what each is.
const INTERFACE_CLASSES: [(&str, &str); 5] = [
    ("{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}", "disk"),
    ("{53F5630D-B6BF-11D0-94F2-00A0C91EFB8B}", "volume"),
    ("{6AC27878-A6FA-4155-BA85-F98F491D4F33}", "portable device"),
    ("{A5DCBF10-6530-11D2-901F-00C04FB951ED}", "USB device"),
    ("{10497B1B-BA51-44E5-8318-A65C837B6661}", "storage port"),
];

/// The type, name and serial number in a device interface's key name, as
/// RECmd's plugin splits it: without its leading `##?#`, the parts between
/// `#`; where the name holds `##` or `??`, the parts after it instead.
fn interface_parts(key_name: &str) -> (Option<String>, Option<String>, Option<String>) {
    let filtered = key_name.replace("##?#", "");
    let parts: Vec<&str> = filtered.split('#').collect();
    let part = |list: &[&str], at: usize| list.get(at).map(|p| p.to_string());
    let kind = part(&parts, 0);
    let mut name = part(&parts, 1);
    let mut serial = part(&parts, 2);
    let mut inner = None;
    if let Some((_, after)) = filtered.split_once("##") {
        inner = Some(after.to_string());
    }
    if let Some((_, after)) = filtered.split_once("??") {
        inner = Some(after.to_string());
    }
    if let Some(inner) = inner {
        let result: Vec<&str> = inner.split('#').collect();
        name = part(&result, 1);
        serial = part(&result, 2);
    }
    (kind, name, serial)
}

impl Parser for DeviceInterfaces {
    fn artifact_id(&self) -> &'static str {
        "device_interfaces"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &INTERFACE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            if m.kind != HiveKind::System {
                continue;
            }
            // The class keys read, and the interfaces now under each.
            let mut read: Vec<(String, u32, String, &str)> = Vec::new();
            let mut present = std::collections::HashSet::new();
            for (number, set) in control_sets(&m).map_err(|e| m.malformed(e))? {
                let base = r"Control\DeviceClasses";
                let Some(classes) = under(&set, base).map_err(|e| m.malformed(e))? else {
                    continue;
                };
                for class in classes.subkeys().map_err(|e| m.malformed(e))? {
                    let Some((_, class_name)) = INTERFACE_CLASSES
                        .iter()
                        .find(|(guid, _)| guid.eq_ignore_ascii_case(&class.name()))
                    else {
                        continue;
                    };
                    let class_path = format!(r"{}\{base}\{}", set.name(), class.name());
                    for device in class.subkeys().map_err(|e| m.malformed(e))? {
                        present.insert((
                            class_path.to_lowercase(),
                            device.name().to_lowercase(),
                            device.last_write(),
                        ));
                        entries.push(interface(
                            &m,
                            number,
                            &class.name(),
                            class_name,
                            &class_path,
                            &device,
                            false,
                        ));
                    }
                    read.push((class_path, number, class.name(), *class_name));
                }
            }
            // Interfaces whose keys have been removed and are still to be
            // read in the space the hive has freed.
            for found in m.hive.deleted_keys() {
                let Some((class_path, number, class, class_name)) =
                    found.parent.as_deref().and_then(|parent| {
                        read.iter()
                            .find(|(path, ..)| path.eq_ignore_ascii_case(parent))
                    })
                else {
                    continue;
                };
                let device = found.key;
                // Free space left by a key that is still there, unchanged.
                if !present.insert((
                    class_path.to_lowercase(),
                    device.name().to_lowercase(),
                    device.last_write(),
                )) {
                    continue;
                }
                entries.push(interface(
                    &m, *number, class, class_name, class_path, &device, true,
                ));
            }
        }
        Ok(entries)
    }
}

/// One interface's entry.
fn interface(
    m: &MachineHive,
    number: u32,
    class: &str,
    class_name: &str,
    class_path: &str,
    device: &Key<'_>,
    deleted: bool,
) -> Value {
    let key_name = device.name();
    let (kind, name, serial) = interface_parts(&key_name);
    let instance = device
        .values_readable()
        .into_iter()
        .find(|v| v.name.eq_ignore_ascii_case("DeviceInstance"))
        .and_then(|v| v.string());
    let mut entry = set_entry(m, &INTERFACE_FIELDS, number);
    // The class's GUID as the hive stores it.
    entry.insert("interface_class".into(), json!(class));
    entry.insert("class_name".into(), json!(class_name));
    entry.insert("key_name".into(), json!(key_name));
    entry.insert("device_instance".into(), json!(instance));
    entry.insert("device_type".into(), json!(kind));
    entry.insert("name".into(), json!(name));
    entry.insert("serial_number".into(), json!(serial));
    entry.insert(
        "key_path".into(),
        json!(format!(r"{class_path}\{key_name}")),
    );
    entry.insert("key_last_write".into(), json!(device.last_write()));
    entry.insert("deleted".into(), json!(deleted));
    Value::Object(entry)
}

const VOLUME_FIELDS: [&str; 8] = [
    "source",
    "hive_state",
    "drive",
    "volume_label",
    "drive_type",
    "drive_type_name",
    "key_path",
    "key_last_write",
];

/// Windows' names for a drive type (GetDriveType).
fn drive_type_name(kind: u64) -> Option<&'static str> {
    Some(match kind {
        0 => "Unknown",
        1 => "NoRootDirectory",
        2 => "Removable",
        3 => "Fixed",
        4 => "Network",
        5 => "CDROM",
        6 => "RAM",
        _ => return None,
    })
}

impl Parser for VolumeInfoCache {
    fn artifact_id(&self) -> &'static str {
        "volume_info_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &VOLUME_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let path = r"Microsoft\Windows Search\VolumeInfoCache";
        for m in machine_hives(sources)? {
            if m.kind != HiveKind::Software {
                continue;
            }
            let Some(list) = m.hive.open(path).map_err(|e| m.malformed(e))? else {
                continue;
            };
            for drive in list.subkeys().map_err(|e| m.malformed(e))? {
                let values = drive.values().map_err(|e| m.malformed(e))?;
                let get = |name: &str| values.iter().find(|v| v.name.eq_ignore_ascii_case(name));
                let kind = get("DriveType").and_then(|v| v.number());
                let mut entry = m.entry(&VOLUME_FIELDS);
                entry.insert("drive".into(), json!(drive.name()));
                entry.insert(
                    "volume_label".into(),
                    json!(get("VolumeLabel").and_then(|v| v.string())),
                );
                entry.insert("drive_type".into(), json!(kind));
                entry.insert(
                    "drive_type_name".into(),
                    json!(kind.and_then(drive_type_name)),
                );
                entry.insert(
                    "key_path".into(),
                    json!(format!(r"{path}\{}", drive.name())),
                );
                entry.insert("key_last_write".into(), json!(drive.last_write()));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

const POLICY_FIELDS: [&str; 11] = [
    "source",
    "hive_state",
    "hive",
    "control_set",
    "current_control_set",
    "key_path",
    "key_last_write",
    "value_name",
    "value_type",
    "value",
    "meaning",
];

/// What a BitLocker setting sets, for the ones that matter most.
fn policy_meaning(name: &str, number: Option<u64>) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let number = number?;
    let cipher = |n: u64| {
        Some(match n {
            1 => "AES-128 with diffuser",
            2 => "AES-256 with diffuser",
            3 => "AES-128",
            4 => "AES-256",
            6 => "XTS-AES 128",
            7 => "XTS-AES 256",
            _ => return None,
        })
    };
    if lower.starts_with("encryptionmethod") {
        return cipher(number).map(|c| format!("cipher: {c}"));
    }
    if matches!(
        lower.as_str(),
        "usetpm" | "usetpmpin" | "usetpmkey" | "usetpmkeypin"
    ) {
        let what = match lower.as_str() {
            "usetpm" => "the TPM alone",
            "usetpmpin" => "the TPM with a PIN",
            "usetpmkey" => "the TPM with a startup key",
            _ => "the TPM with a startup key and a PIN",
        };
        return Some(format!(
            "starting with {what}: {}",
            match number {
                0 => "not allowed",
                1 => "required",
                2 => "allowed",
                _ => return None,
            }
        ));
    }
    let on = match number {
        0 => false,
        1 => true,
        _ => return None,
    };
    Some(
        match (lower.as_str(), on) {
            ("enablebdewithnotpm", true) => "BitLocker is allowed without a TPM",
            ("enablebdewithnotpm", false) => "BitLocker is not allowed without a TPM",
            ("preventdeviceencryption", true) => "automatic device encryption is prevented",
            ("preventdeviceencryption", false) => "automatic device encryption is not prevented",
            ("rdvdenywriteaccess", true) => {
                "removable drives not protected by BitLocker cannot be written to"
            }
            ("rdvdenywriteaccess", false) => {
                "removable drives not protected by BitLocker can be written to"
            }
            (
                "activedirectorybackup"
                | "osactivedirectorybackup"
                | "fdvactivedirectorybackup"
                | "rdvactivedirectorybackup",
                true,
            ) => "recovery information is saved to the directory",
            (
                "activedirectorybackup"
                | "osactivedirectorybackup"
                | "fdvactivedirectorybackup"
                | "rdvactivedirectorybackup",
                false,
            ) => "recovery information is not saved to the directory",
            _ => return None,
        }
        .to_string(),
    )
}

/// An entry for each value of a key and of every key under it.
fn policy_values(
    key: &Key<'_>,
    path: &str,
    depth: usize,
    blank: &Map<String, Value>,
    entries: &mut Vec<Value>,
) -> Result<(), hive::HiveError> {
    for value in key.values()? {
        let mut entry = blank.clone();
        entry.insert("key_path".into(), json!(path));
        entry.insert("key_last_write".into(), json!(key.last_write()));
        entry.insert("value_type".into(), json!(type_name(value.kind)));
        entry.insert("value".into(), json!(shown(&value).0));
        entry.insert(
            "meaning".into(),
            json!(policy_meaning(&value.name, value.number())),
        );
        entry.insert("value_name".into(), json!(value.name));
        entries.push(Value::Object(entry));
    }
    if depth < 8 {
        for child in key.subkeys()? {
            let below = format!(r"{path}\{}", child.name());
            policy_values(&child, &below, depth + 1, blank, entries)?;
        }
    }
    Ok(())
}

impl Parser for BitlockerPolicy {
    fn artifact_id(&self) -> &'static str {
        "bitlocker_policy"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &POLICY_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            let bad = |e| m.malformed(e);
            if m.kind == HiveKind::Software {
                let path = r"Policies\Microsoft\FVE";
                if let Some(key) = m.hive.open(path).map_err(bad)? {
                    let blank = m.entry(&POLICY_FIELDS);
                    policy_values(&key, path, 0, &blank, &mut entries).map_err(bad)?;
                }
                continue;
            }
            for (number, set) in control_sets(&m).map_err(bad)? {
                let Some(key) = under(&set, r"Control\BitLocker").map_err(bad)? else {
                    continue;
                };
                let blank = set_entry(&m, &POLICY_FIELDS, number);
                let path = format!(r"ControlSet{number:03}\Control\BitLocker");
                policy_values(&key, &path, 0, &blank, &mut entries).map_err(bad)?;
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    const T: u64 = 133_537_248_000_000_000;
    const T_MS: i64 = 1_709_251_200_000;
    const SYSTEM: &str = r"C:\Windows\System32\config\SYSTEM";
    const SOFTWARE: &str = r"C:\Windows\System32\config\SOFTWARE";

    /// A SYSTEM hive with ControlSet001, current, holding `build`'s keys.
    fn system(build: impl FnOnce(&mut Builder) -> Vec<u32>) -> SourceFile {
        let mut b = Builder::new();
        let children = build(&mut b);
        let set = b.key("ControlSet001", T, &[], &children);
        let current = b.value("Current", Data::Dword(1));
        let select = b.key("Select", T, &[current], &[]);
        let root = b.key("ROOT", T, &[], &[set, select]);
        SourceFile::from_bytes(SYSTEM, b.finish(root, 1, 1))
    }

    fn chain(b: &mut Builder, path: &str, leaf: u32) -> u32 {
        let mut child = leaf;
        for name in path.rsplit('\\') {
            child = b.key(name, T, &[], &[child]);
        }
        child
    }

    #[test]
    fn an_interface_whose_key_was_removed_is_read_and_said_to_be_deleted() {
        const CLASS: &str = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
        let live_name = format!(
            "##?#STORAGE#Volume#{{0a1b2c3d-0000-11f1-8e2e-0123456789ab}}#0000000000100000#{CLASS}"
        );
        let gone_name = format!(
            "##?#STORAGE#Volume#{{0a1b2c3d-0000-11f1-8e2e-0123456789ab}}#0000000000004400#{CLASS}"
        );
        let mut b = Builder::new();
        let live = b.key(&live_name, T, &[], &[]);
        // A volume whose key was removed, and free space left by a key
        // that still exists, unchanged.
        let gone = b.key(&gone_name, T + 10_000_000, &[], &[]);
        let stale = b.key(&live_name, T, &[], &[]);
        let volumes = b.key(CLASS, T, &[], &[live]);
        // A removed key under a class that is not read.
        let mouse = b.key("##?#HID#mouse", T, &[], &[]);
        let hid = b.key("{378de44c-56ef-11d1-bc8c-00a0c91405dd}", T, &[], &[]);
        let classes = b.key("DeviceClasses", T, &[], &[volumes, hid]);
        let control = b.key("Control", T, &[], &[classes]);
        let set = b.key("ControlSet001", T, &[], &[control]);
        let current = b.value("Current", Data::Dword(1));
        let select = b.key("Select", T, &[current], &[]);
        let root = b.key("ROOT", T, &[], &[set, select]);
        // Each key says which key it is under, as Windows writes it.
        for (child, parent) in [
            (live, volumes),
            (gone, volumes),
            (stale, volumes),
            (mouse, hid),
            (volumes, classes),
            (hid, classes),
            (classes, control),
            (control, set),
            (set, root),
        ] {
            b.adopt(child, parent);
        }
        for deleted in [gone, stale, mouse] {
            b.free(deleted);
        }
        let sys = SourceFile::from_bytes(SYSTEM, b.finish(root, 1, 1));
        let entries = DeviceInterfaces.parse(&[sys]).unwrap();
        crate::assert_declared_fields("device_interfaces", &INTERFACE_FIELDS, &entries);
        // The copy of the key still there is not given a second time.
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["deleted"], false);
        assert_eq!(entries[0]["key_name"], live_name);
        let removed = &entries[1];
        assert_eq!(removed["deleted"], true);
        assert_eq!(removed["key_name"], gone_name);
        assert_eq!(removed["class_name"], "volume");
        assert_eq!(removed["interface_class"], CLASS);
        assert_eq!(removed["device_type"], "STORAGE");
        assert_eq!(removed["name"], "Volume");
        assert_eq!(
            removed["serial_number"],
            "{0a1b2c3d-0000-11f1-8e2e-0123456789ab}"
        );
        assert_eq!(removed["key_last_write"], T_MS + 1_000);
        assert_eq!(removed["control_set"], 1);
        assert_eq!(removed["current_control_set"], true);
        assert_eq!(removed["device_instance"], Value::Null);
        assert_eq!(
            removed["key_path"],
            format!(r"ControlSet001\Control\DeviceClasses\{CLASS}\{gone_name}")
        );
    }

    #[test]
    fn each_paired_bluetooth_device_is_an_entry() {
        let sys = system(|b| {
            let headphones = [
                b.value(
                    "Name",
                    Data::Raw(3, "Jabra Elite 85t\0".as_bytes().to_vec()),
                ),
                b.value("LastSeen", Data::Qword(T)),
                b.value("LastConnected", Data::Qword(T + 10_000_000)),
                b.value("COD", Data::Dword(0x240404)),
            ];
            let headphones = b.key("a1b2c3d4e5f6", T, &headphones, &[]);
            // A name in Windows-1252 that is not UTF-8.
            let old = [b.value("Name", Data::Raw(3, vec![b'C', 0xe9, b'l', 0]))];
            let old = b.key("0011223344ff", T, &old, &[]);
            // A key with no name is not a device.
            let other = b.key("CachedServices", T, &[], &[]);
            let devices = b.key("Devices", T, &[], &[headphones, old, other]);
            vec![chain(b, r"Services\BTHPORT\Parameters", devices)]
        });
        let entries = BluetoothDevices.parse(&[sys]).unwrap();
        crate::assert_declared_fields("bluetooth_devices", &BLUETOOTH_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let headphones = &entries[0];
        assert_eq!(headphones["address"], "a1b2c3d4e5f6");
        assert_eq!(headphones["name"], "Jabra Elite 85t");
        assert_eq!(headphones["last_seen"], T_MS);
        assert_eq!(headphones["last_connected"], T_MS + 1_000);
        assert_eq!(headphones["class_of_device"], 0x240404);
        assert_eq!(headphones["control_set"], 1);
        assert_eq!(entries[1]["name"], "Cél");
    }

    #[test]
    fn device_interfaces_of_the_five_classes_are_entries() {
        let sys = system(|b| {
            let instance = [b.value(
                "DeviceInstance",
                Data::Text(r"USBSTOR\Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07\2270E70C&0"),
            )];
            let stick = b.key(
                "##?#USBSTOR#Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07#2270E70C&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}",
                T,
                &instance,
                &[],
            );
            let disks = b.key("{53f56307-b6bf-11d0-94f2-00a0c91efb8b}", T, &[], &[stick]);
            let volume = b.key(
                "##?#SWD#WPDBUSENUM#_??_USBSTOR#Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07#2270E70C&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}#{6ac27878-a6fa-4155-ba85-f98f491d4f33}",
                T,
                &[],
                &[],
            );
            let portable = b.key("{6AC27878-A6FA-4155-BA85-F98F491D4F33}", T, &[], &[volume]);
            // A class not read.
            let mouse = b.key("##?#HID#mouse", T, &[], &[]);
            let hid = b.key("{378de44c-56ef-11d1-bc8c-00a0c91405dd}", T, &[], &[mouse]);
            let classes = b.key("DeviceClasses", T, &[], &[disks, portable, hid]);
            vec![b.key("Control", T, &[], &[classes])]
        });
        let entries = DeviceInterfaces.parse(&[sys]).unwrap();
        crate::assert_declared_fields("device_interfaces", &INTERFACE_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["deleted"], false);
        let stick = &entries[0];
        assert_eq!(stick["class_name"], "disk");
        assert_eq!(
            stick["interface_class"],
            "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
        );
        assert_eq!(stick["device_type"], "USBSTOR");
        assert_eq!(stick["name"], "Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07");
        assert_eq!(stick["serial_number"], "2270E70C&0");
        assert_eq!(
            stick["device_instance"],
            r"USBSTOR\Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07\2270E70C&0"
        );
        assert_eq!(stick["key_last_write"], T_MS);
        let volume = &entries[1];
        assert_eq!(volume["class_name"], "portable device");
        assert_eq!(volume["device_type"], "SWD");
        assert_eq!(volume["name"], "Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07");
        assert_eq!(volume["serial_number"], "2270E70C&0");
    }

    #[test]
    fn interface_key_names_too_short_to_split_leave_their_parts_empty() {
        assert_eq!(
            interface_parts("##?#ROOT"),
            (Some("ROOT".into()), None, None)
        );
    }

    #[test]
    fn bitlocker_settings_are_read_from_both_hives() {
        let sys = system(|b| {
            let values = [b.value("PreventDeviceEncryption", Data::Dword(1))];
            let key = b.key("BitLocker", T, &values, &[]);
            vec![b.key("Control", T, &[], &[key])]
        });
        let mut b = Builder::new();
        let deeper = [b.value("Enabled", Data::Dword(1))];
        let deeper = b.key("Exclusions", T, &deeper, &[]);
        let values = [
            b.value("EncryptionMethodWithXtsOs", Data::Dword(7)),
            b.value("UseTPMPIN", Data::Dword(2)),
            b.value("OSActiveDirectoryBackup", Data::Dword(0)),
            b.value("RecoveryKeyMessage", Data::Text("Call the help desk")),
        ];
        let fve = b.key("FVE", T, &values, &[deeper]);
        let policies = chain(&mut b, r"Policies\Microsoft", fve);
        let root = b.key("ROOT", T, &[], &[policies]);
        let soft = SourceFile::from_bytes(SOFTWARE, b.finish(root, 1, 1));
        let entries = BitlockerPolicy.parse(&[sys, soft]).unwrap();
        crate::assert_declared_fields("bitlocker_policy", &POLICY_FIELDS, &entries);
        assert_eq!(entries.len(), 6);
        let value = |name: &str| {
            entries
                .iter()
                .find(|entry| entry["value_name"] == name)
                .unwrap_or_else(|| panic!("no {name}"))
        };
        let prevented = value("PreventDeviceEncryption");
        assert_eq!(prevented["hive"], "SYSTEM");
        assert_eq!(prevented["control_set"], 1);
        assert_eq!(prevented["current_control_set"], true);
        assert_eq!(prevented["key_path"], r"ControlSet001\Control\BitLocker");
        assert_eq!(prevented["value"], "1");
        assert_eq!(
            prevented["meaning"],
            "automatic device encryption is prevented"
        );
        let cipher = value("EncryptionMethodWithXtsOs");
        assert_eq!(cipher["hive"], "SOFTWARE");
        assert_eq!(cipher["control_set"], Value::Null);
        assert_eq!(cipher["key_path"], r"Policies\Microsoft\FVE");
        assert_eq!(cipher["value_type"], "REG_DWORD");
        assert_eq!(cipher["meaning"], "cipher: XTS-AES 256");
        assert_eq!(
            value("UseTPMPIN")["meaning"],
            "starting with the TPM with a PIN: allowed"
        );
        assert_eq!(
            value("OSActiveDirectoryBackup")["meaning"],
            "recovery information is not saved to the directory"
        );
        assert_eq!(value("RecoveryKeyMessage")["meaning"], Value::Null);
        assert_eq!(value("RecoveryKeyMessage")["value"], "Call the help desk");
        assert_eq!(
            value("Enabled")["key_path"],
            r"Policies\Microsoft\FVE\Exclusions"
        );
    }

    #[test]
    fn each_drive_letter_windows_search_saw_is_an_entry() {
        let mut b = Builder::new();
        let values = [
            b.value("VolumeLabel", Data::Text("EVIDENCE")),
            b.value("DriveType", Data::Dword(2)),
        ];
        let e = b.key("E:", T, &values, &[]);
        let cache = b.key("VolumeInfoCache", T, &[], &[e]);
        let search = chain(&mut b, r"Microsoft\Windows Search", cache);
        let root = b.key("ROOT", T, &[], &[search]);
        let soft = SourceFile::from_bytes(SOFTWARE, b.finish(root, 1, 1));
        let entries = VolumeInfoCache.parse(&[soft]).unwrap();
        crate::assert_declared_fields("volume_info_cache", &VOLUME_FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["drive"], "E:");
        assert_eq!(entries[0]["volume_label"], "EVIDENCE");
        assert_eq!(entries[0]["drive_type"], 2);
        assert_eq!(entries[0]["drive_type_name"], "Removable");
        assert_eq!(entries[0]["key_last_write"], T_MS);
    }
}
