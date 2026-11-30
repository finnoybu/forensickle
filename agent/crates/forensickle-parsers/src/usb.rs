//! USB devices and mounted volumes, from the SYSTEM hive.
//!
//! Windows keeps a record of every device that has been plugged in, long
//! after it is gone. Three places in the SYSTEM hive hold it:
//!
//!   `Enum\USBSTOR`    one key for each USB storage device (a stick, a
//!                     portable drive, a card reader), named for its
//!                     vendor, product and revision, with one key under it
//!                     for each individual device
//!   `Enum\USB`        one key for every USB device of any kind, storage or
//!                     not (a phone, a keyboard, a camera), named for its
//!                     vendor and product numbers
//!   `MountedDevices`  which volume was given which drive letter
//!
//! Three artifacts are read from them, all from one reading of the hive:
//! `usb_device_history` (storage devices, joined to the other two),
//! `usb_devices` (every USB device) and `mounted_devices` (every value of
//! MountedDevices as it stands).
//!
//! Every control set in the hive is reported, and so are devices whose
//! keys have been deleted but not yet written over: clearing this record
//! is a common way to hide that a drive was attached. A deleted device's
//! values may be missing or may be something else since written there.
//!
//! Fields common to `usb_device_history` and `usb_devices`:
//!   source, hive_state, control_set, current_control_set
//!                        as for every artifact read from this hive
//!   deleted              true if the device's key was recovered from space
//!                        the hive has not yet reused
//!   device_key           the name of the key the device is under
//!   instance_id          the name of the device's own key
//!   serial_number        the device's serial number: instance_id without
//!                        the "&0" Windows adds. Null when the device
//!                        reported none
//!   serial_is_unique     false if the device reported no serial number and
//!                        Windows made up the instance_id from the port it
//!                        was plugged into: the same device in another port
//!                        then appears as another device
//!   device_name          what the device called itself when it was plugged
//!                        in ("iPhone", "My Book 1230"), which is often the
//!                        only place its real name appears
//!   friendly_name, device_description, manufacturer
//!                        as stored; the last two are often a reference
//!                        with the text after a semicolon
//!   service              the driver that runs it (disk, USBSTOR, usbhub...)
//!   class_guid           the kind of device, as Windows classifies it
//!   container_id         an identifier shared by every function of one
//!                        physical device
//!   parent_id_prefix     the start of the instance_id of devices under it
//!   hardware_ids         the names it matches drivers by, separated by "; "
//!   key_last_write       when the device's key was last written, UTC epoch
//!                        ms. Later than the times below on some systems,
//!                        because Windows touches the key in maintenance
//!   device_key_last_write
//!                        when the key the device is under was last written:
//!                        the last time any device of that make and model
//!                        was set up
//!   first_installed      when the device was first set up on this machine
//!   installed            when its driver was last installed
//!   last_connected       when it was last plugged in
//!   last_removed         when it was last unplugged; null while it is in
//!                        or if Windows never saw it go
//!
//! `usb_device_history` adds:
//!   device_class         Disk, CdRom or Other, from the device_key
//!   vendor, product, revision
//!                        the three names in the device_key
//!   disk_id              the identifier the partition manager gave the disk
//!   usb_vendor_id, usb_product_id
//!                        the device's numbers under Enum\USB, as four hex
//!                        digits each; null if its key there is gone
//!   volumes              the volumes MountedDevices records for it,
//!                        separated by "; "
//!   drive_letters        the drive letters it still holds there. A letter
//!                        is reused, so only the last device to have it is
//!                        recorded
//!
//! `usb_devices` adds:
//!   vendor_id, product_id  four hex digits each; null for a hub or other
//!                          key not named that way
//!   interface              the number after MI_ for one function of a
//!                          device that has several
//!   location               where it was plugged in (LocationInformation)
//!
//! `mounted_devices`, one entry for each value:
//!   source, hive_state, key_last_write
//!   name                 the value's name
//!   drive_letter         for a \DosDevices\X: value
//!   volume_guid          for a \??\Volume{...} value
//!   kind                 how the value identifies the volume: device_path
//!                        (the device's name, for removable media), mbr (a
//!                        disk signature and where the partition starts),
//!                        gpt (the partition's own identifier) or unknown
//!   device_path          the name, for kind device_path
//!   device_record_present
//!                        for a device_path that names a USB storage device:
//!                        true if that device still has its key under
//!                        Enum\USBSTOR in the control set in use, false if
//!                        not. A volume whose device has no record is a
//!                        device whose history was removed or has aged out
//!   disk_signature       eight hex digits, for kind mbr
//!   partition_offset     in bytes from the start of the disk, for kind mbr
//!   partition_guid       for kind gpt
//!   data                 the value as stored, as hex
//!
//! The four times come from the device's `Properties` key, where Windows
//! 8 and later record them, as properties 0064 (installed), 0065 (first
//! installed), 0066 (last connected) and 0067 (last removed). An older system has only key_last_write.

use std::collections::HashSet;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, filetime_ms, Hive, Key};
use crate::services::{current_control_set, utf16, Values};
use crate::{ParseError, Parser, SourceFile};

/// The properties Windows keeps about when a device came and went.
const TIMES: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";
/// The properties that describe the device, as it described itself.
const NAMES: &str = "{540b947e-8b40-45bc-a8a2-6a0b894cbda2}";

pub struct UsbStorage;
pub struct UsbDevices;
pub struct MountedDevices;

impl Parser for UsbStorage {
    fn artifact_id(&self) -> &'static str {
        "usb_device_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "control_set",
            "current_control_set",
            "deleted",
            "device_key",
            "instance_id",
            "serial_number",
            "serial_is_unique",
            "device_name",
            "friendly_name",
            "device_description",
            "manufacturer",
            "service",
            "class_guid",
            "container_id",
            "parent_id_prefix",
            "hardware_ids",
            "key_last_write",
            "device_key_last_write",
            "first_installed",
            "installed",
            "last_connected",
            "last_removed",
            "device_class",
            "vendor",
            "product",
            "revision",
            "disk_id",
            "usb_vendor_id",
            "usb_product_id",
            "volumes",
            "drive_letters",
        ]
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        each_hive(sources, |hive, stamp| {
            let mounted = mounted(hive)?;
            for found in devices(hive, "USBSTOR")? {
                let mut entry = device(&found);
                let object = entry.as_object_mut().unwrap();
                stamp(object, found.control_set);
                let (class, vendor, product, revision) = storage_names(&found.device_key);
                let (vendor_id, product_id) = usb_parent(hive, &found);
                let disk_id = found
                    .key
                    .subkey("Device Parameters")
                    .ok()
                    .flatten()
                    .and_then(|key| key.subkey("Partmgr").ok().flatten())
                    .and_then(|key| Values::of(&key, true).ok())
                    .and_then(|(values, _)| values.text("DiskId"));
                // MountedDevices names a device by its keys, with # between.
                let needle =
                    format!("usbstor#{}#{}#", found.device_key, found.instance_id).to_lowercase();
                let mine: Vec<&Mounted> = mounted
                    .iter()
                    .filter(|m| {
                        m.device_path
                            .as_deref()
                            .is_some_and(|p| p.to_lowercase().contains(&needle))
                    })
                    .collect();
                let listed = |pick: fn(&Mounted) -> Option<&String>| {
                    let found: Vec<&str> = mine
                        .iter()
                        .filter_map(|m| pick(m))
                        .map(String::as_str)
                        .collect();
                    (!found.is_empty()).then(|| found.join("; "))
                };
                object.insert("device_class".into(), json!(class));
                object.insert("vendor".into(), json!(vendor));
                object.insert("product".into(), json!(product));
                object.insert("revision".into(), json!(revision));
                object.insert("disk_id".into(), json!(disk_id));
                object.insert("usb_vendor_id".into(), json!(vendor_id));
                object.insert("usb_product_id".into(), json!(product_id));
                object.insert("volumes".into(), json!(listed(|m| m.volume_guid.as_ref())));
                object.insert(
                    "drive_letters".into(),
                    json!(listed(|m| m.drive_letter.as_ref())),
                );
                entries.push(entry);
            }
            Ok(())
        })?;
        Ok(entries)
    }
}

impl Parser for UsbDevices {
    fn artifact_id(&self) -> &'static str {
        "usb_devices"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "control_set",
            "current_control_set",
            "deleted",
            "device_key",
            "instance_id",
            "serial_number",
            "serial_is_unique",
            "device_name",
            "friendly_name",
            "device_description",
            "manufacturer",
            "service",
            "class_guid",
            "container_id",
            "parent_id_prefix",
            "hardware_ids",
            "key_last_write",
            "device_key_last_write",
            "first_installed",
            "installed",
            "last_connected",
            "last_removed",
            "vendor_id",
            "product_id",
            "interface",
            "location",
        ]
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        each_hive(sources, |hive, stamp| {
            for found in devices(hive, "USB")? {
                let mut entry = device(&found);
                let object = entry.as_object_mut().unwrap();
                stamp(object, found.control_set);
                let (vendor_id, product_id, interface) = usb_numbers(&found.device_key);
                let location = Values::of(&found.key, true)
                    .ok()
                    .and_then(|(values, _)| values.text("LocationInformation"));
                object.insert("vendor_id".into(), json!(vendor_id));
                object.insert("product_id".into(), json!(product_id));
                object.insert("interface".into(), json!(interface));
                object.insert("location".into(), json!(location));
                entries.push(entry);
            }
            Ok(())
        })?;
        Ok(entries)
    }
}

impl Parser for MountedDevices {
    fn artifact_id(&self) -> &'static str {
        "mounted_devices"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "key_last_write",
            "name",
            "drive_letter",
            "volume_guid",
            "kind",
            "device_path",
            "device_record_present",
            "disk_signature",
            "partition_offset",
            "partition_guid",
            "data",
        ]
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            let malformed = |e: hive::HiveError| {
                ParseError::Malformed(format!("{}: {e}", source.original_path))
            };
            let last_write = hive
                .open("MountedDevices")
                .map_err(malformed)?
                .map(|key| key.last_write());
            for m in mounted(&hive).map_err(malformed)? {
                entries.push(json!({
                    "source": source.original_path,
                    "hive_state": hive_state(&hive),
                    "key_last_write": last_write,
                    "name": m.name,
                    "drive_letter": m.drive_letter,
                    "volume_guid": m.volume_guid,
                    "kind": m.kind,
                    "device_record_present": m
                        .device_path
                        .as_deref()
                        .and_then(|path| storage_record(&hive, path)),
                    "device_path": m.device_path,
                    "disk_signature": m.disk_signature,
                    "partition_offset": m.partition_offset,
                    "partition_guid": m.partition_guid,
                    "data": m.data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                }));
            }
        }
        Ok(entries)
    }
}

/// Fills in the fields every entry from one hive shares.
type Stamp<'a> = dyn Fn(&mut serde_json::Map<String, Value>, u32) + 'a;

/// Runs `read` on every hive among the sources, turning what goes wrong in
/// the hive into a parse error that names it.
fn each_hive(
    sources: &[SourceFile],
    mut read: impl FnMut(&Hive, &Stamp) -> Result<(), hive::HiveError>,
) -> Result<(), ParseError> {
    for (source, hive) in load_hives(sources)? {
        let state = hive_state(&hive);
        let current = current_control_set(&hive);
        let stamp = |object: &mut serde_json::Map<String, Value>, number: u32| {
            object.insert("source".into(), json!(source.original_path));
            object.insert("hive_state".into(), json!(state));
            object.insert("control_set".into(), json!(number));
            object.insert(
                "current_control_set".into(),
                json!(current.map(|c| c == number)),
            );
        };
        read(&hive, &stamp)
            .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
    }
    Ok(())
}

/// One device's own key, and where it was found.
struct Found<'h> {
    control_set: u32,
    device_key: String,
    instance_id: String,
    /// When the key the device is under was last written, if that key is
    /// still there.
    device_key_last_write: Option<i64>,
    key: Key<'h>,
    deleted: bool,
}

/// The control set and device key a path under `Enum\<bus>` names:
/// `ControlSet001\Enum\USBSTOR\Disk&Ven_A` gives 1 and `Disk&Ven_A`.
fn under_bus<'p>(path: &'p str, bus: &str) -> Option<(u32, &'p str)> {
    let lower = path.to_ascii_lowercase();
    let rest = lower.strip_prefix("controlset")?;
    let digits = rest.find('\\')?;
    let number = rest[..digits].parse().ok()?;
    let middle = format!("\\enum\\{}\\", bus.to_ascii_lowercase());
    let tail = rest[digits..].strip_prefix(&middle)?;
    (!tail.is_empty() && !tail.contains('\\')).then(|| (number, &path[path.len() - tail.len()..]))
}

/// Every device under `Enum\<bus>` in every control set: those there now,
/// then those recovered from free space that are not a stale copy of one
/// that is.
fn devices<'h>(hive: &'h Hive, bus: &str) -> Result<Vec<Found<'h>>, hive::HiveError> {
    let mut found = Vec::new();
    let mut present = HashSet::new();
    let mut sets = Vec::new();
    for key in hive.root()?.subkeys()? {
        if let Some(number) = key
            .name()
            .to_ascii_lowercase()
            .strip_prefix("controlset")
            .and_then(|n| n.parse::<u32>().ok())
        {
            sets.push((number, key));
        }
    }
    sets.sort_by_key(|(number, _)| *number);
    for (number, set) in sets {
        let Some(bus_key) = set
            .subkey("Enum")?
            .map(|e| e.subkey(bus))
            .transpose()?
            .flatten()
        else {
            continue;
        };
        for device in bus_key.subkeys()? {
            for instance in device.subkeys()? {
                present.insert((
                    number,
                    device.name().to_lowercase(),
                    instance.name().to_lowercase(),
                    instance.last_write(),
                ));
                found.push(Found {
                    control_set: number,
                    device_key: device.name(),
                    instance_id: instance.name(),
                    device_key_last_write: Some(device.last_write()),
                    key: instance,
                    deleted: false,
                });
            }
        }
    }
    for deleted in hive.deleted_keys() {
        let Some((number, device_key)) = deleted
            .parent
            .as_deref()
            .and_then(|path| under_bus(path, bus))
        else {
            continue;
        };
        let key = deleted.key;
        let seen = (
            number,
            device_key.to_lowercase(),
            key.name().to_lowercase(),
            key.last_write(),
        );
        if present.insert(seen) {
            found.push(Found {
                control_set: number,
                device_key: device_key.to_string(),
                instance_id: key.name(),
                device_key_last_write: hive
                    .open(deleted.parent.as_deref().unwrap_or_default())
                    .ok()
                    .flatten()
                    .map(|key| key.last_write()),
                key,
                deleted: true,
            });
        }
    }
    Ok(found)
}

/// One property Windows keeps about the device, as stored: the default
/// value of `Properties\<set>\<id>`.
fn property(instance: &Key<'_>, set: &str, id: &str) -> Option<Vec<u8>> {
    let key = instance
        .subkey("Properties")
        .ok()??
        .subkey(set)
        .ok()??
        .subkey(id)
        .ok()??;
    Some(key.values_readable().into_iter().next()?.data)
}

/// A time Windows recorded about the device.
fn property_time(instance: &Key<'_>, id: &str) -> Option<i64> {
    let data = property(instance, TIMES, id)?;
    let ticks = u64::from_le_bytes(data.get(..8)?.try_into().ok()?);
    (ticks != 0).then(|| filetime_ms(ticks))
}

/// What the device called itself when it was plugged in.
fn reported_name(instance: &Key<'_>) -> Option<String> {
    let text = utf16(&property(instance, NAMES, "0004")?);
    let text = text.trim_end_matches('\0');
    (!text.is_empty()).then(|| text.to_string())
}

/// The fields `usb_device_history` and `usb_devices` share, except those
/// `Stamp` fills in.
fn device(found: &Found<'_>) -> Value {
    // Read leniently: for a deleted key what cannot be read is left out,
    // and for one in use there is nothing lenient about it.
    let values = Values::of(&found.key, true).map(|(values, _)| values).ok();
    let text = |name: &str| values.as_ref().and_then(|v| v.text(name));
    // An instance_id whose second character is & was made up by Windows
    // from where the device was plugged in.
    let unique = found.instance_id.chars().nth(1) != Some('&');
    let serial = unique.then(|| {
        match found.instance_id.rsplit_once('&') {
            Some((serial, suffix)) if suffix.chars().all(|c| c.is_ascii_digit()) => serial,
            _ => found.instance_id.as_str(),
        }
        .to_string()
    });
    json!({
        "deleted": found.deleted,
        "device_key": found.device_key,
        "instance_id": found.instance_id,
        "serial_number": serial,
        "serial_is_unique": unique,
        "device_name": reported_name(&found.key),
        "friendly_name": text("FriendlyName"),
        "device_description": text("DeviceDesc"),
        "manufacturer": text("Mfg"),
        "service": text("Service"),
        "class_guid": text("ClassGUID"),
        "container_id": text("ContainerID"),
        "parent_id_prefix": text("ParentIdPrefix"),
        "hardware_ids": values.as_ref().and_then(|v| v.list("HardwareID")),
        "key_last_write": found.key.last_write(),
        "device_key_last_write": found.device_key_last_write,
        "first_installed": property_time(&found.key, "0065"),
        "installed": property_time(&found.key, "0064"),
        "last_connected": property_time(&found.key, "0066"),
        "last_removed": property_time(&found.key, "0067"),
    })
}

/// The class, vendor, product and revision in a USBSTOR device key:
/// `Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07`.
fn storage_names(device_key: &str) -> (String, Option<String>, Option<String>, Option<String>) {
    let mut parts = device_key.split('&');
    let class = parts.next().unwrap_or("").to_string();
    let (mut vendor, mut product, mut revision) = (None, None, None);
    for part in parts {
        let lower = part.to_ascii_lowercase();
        let named = |prefix: &str| {
            lower
                .starts_with(prefix)
                .then(|| part[prefix.len()..].to_string())
        };
        if let Some(name) = named("ven_") {
            vendor = Some(name);
        } else if let Some(name) = named("prod_") {
            product = Some(name);
        } else if let Some(name) = named("rev_") {
            revision = Some(name);
        }
    }
    (class, vendor, product, revision)
}

/// The vendor, product and interface numbers in a USB device key:
/// `VID_058F&PID_6387&MI_00`.
fn usb_numbers(device_key: &str) -> (Option<String>, Option<String>, Option<String>) {
    let (mut vendor, mut product, mut interface) = (None, None, None);
    for part in device_key.split('&') {
        let lower = part.to_ascii_lowercase();
        let named = |prefix: &str| {
            lower
                .starts_with(prefix)
                .then(|| part[prefix.len()..].to_uppercase())
        };
        if let Some(number) = named("vid_") {
            vendor = Some(number);
        } else if let Some(number) = named("pid_") {
            product = Some(number);
        } else if let Some(number) = named("mi_") {
            interface = Some(number);
        }
    }
    (vendor, product, interface)
}

/// The vendor and product numbers of the USB device a storage device is:
/// the key under `Enum\USB` whose instance is its serial number, or whose
/// ParentIdPrefix begins its instance_id.
fn usb_parent(hive: &Hive, storage: &Found<'_>) -> (Option<String>, Option<String>) {
    let instance = storage.instance_id.to_lowercase();
    let serial = instance
        .rsplit_once('&')
        .map_or(instance.as_str(), |(s, _)| s);
    let Ok(Some(bus)) = hive.open(&format!(r"ControlSet{:03}\Enum\USB", storage.control_set))
    else {
        return (None, None);
    };
    for device in bus.subkeys().unwrap_or_default() {
        for candidate in device.subkeys().unwrap_or_default() {
            let prefix = Values::of(&candidate, true)
                .ok()
                .and_then(|(values, _)| values.text("ParentIdPrefix"))
                .map(|p| format!("{}&", p.to_lowercase()));
            let name = candidate.name().to_lowercase();
            // A long serial number is cut short in the storage device's key.
            if name == serial
                || (serial.len() >= 32 && name.starts_with(serial))
                || prefix.is_some_and(|p| instance.starts_with(&p))
            {
                let (vendor, product, _) = usb_numbers(&device.name());
                return (vendor, product);
            }
        }
    }
    (None, None)
}

/// One value of MountedDevices, read.
struct Mounted {
    name: String,
    drive_letter: Option<String>,
    volume_guid: Option<String>,
    kind: &'static str,
    device_path: Option<String>,
    disk_signature: Option<String>,
    partition_offset: Option<u64>,
    partition_guid: Option<String>,
    data: Vec<u8>,
}

fn mounted(hive: &Hive) -> Result<Vec<Mounted>, hive::HiveError> {
    let Some(key) = hive.open("MountedDevices")? else {
        return Ok(Vec::new());
    };
    Ok(key
        .values()?
        .into_iter()
        .map(|value| {
            let lower = value.name.to_ascii_lowercase();
            let drive_letter = lower
                .strip_prefix(r"\dosdevices\")
                .map(|_| value.name[r"\DosDevices\".len()..].to_string());
            let volume_guid = lower
                .strip_prefix(r"\??\volume")
                .map(|_| value.name[r"\??\Volume".len()..].to_string());
            let data = value.data;
            let mut m = Mounted {
                name: value.name,
                drive_letter,
                volume_guid,
                kind: "unknown",
                device_path: None,
                disk_signature: None,
                partition_offset: None,
                partition_guid: None,
                data,
            };
            if m.data.len() == 12 {
                // A disk's signature and the byte its partition starts at.
                m.kind = "mbr";
                m.disk_signature = Some(format!(
                    "{:08x}",
                    u32::from_le_bytes(m.data[..4].try_into().unwrap())
                ));
                m.partition_offset = Some(u64::from_le_bytes(m.data[4..].try_into().unwrap()));
            } else if m.data.len() == 24 && m.data.starts_with(b"DMIO:ID:") {
                m.kind = "gpt";
                m.partition_guid = Some(guid(&m.data[8..]));
            } else if m.data.len() >= 8 && m.data.len().is_multiple_of(2) {
                // A name in UTF-16: it begins \??\ or _??_.
                let text = utf16(&m.data);
                let text = text.trim_end_matches('\0');
                if text.get(1..3) == Some("??") && !text.chars().any(char::is_control) {
                    m.kind = "device_path";
                    m.device_path = Some(text.to_string());
                }
            }
            m
        })
        .collect())
}

/// Whether the USB storage device a MountedDevices name refers to still
/// has its key. `None` for a name that is not a USB storage device's, or
/// when the control set in use is not known.
fn storage_record(hive: &Hive, device_path: &str) -> Option<bool> {
    let mut parts = device_path.split('#');
    if !parts.next()?.to_ascii_lowercase().ends_with("usbstor") {
        return None;
    }
    let (device, instance) = (parts.next()?, parts.next()?);
    let set = current_control_set(hive)?;
    let key = format!(r"ControlSet{set:03}\Enum\USBSTOR\{device}\{instance}");
    Some(matches!(hive.open(&key), Ok(Some(_))))
}

/// Sixteen bytes as Windows writes a GUID: the first three parts are
/// stored least significant byte first.
fn guid(bytes: &[u8]) -> String {
    let hex = |range: std::ops::Range<usize>, reversed: bool| {
        let mut part: Vec<u8> = bytes[range].to_vec();
        if reversed {
            part.reverse();
        }
        part.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    format!(
        "{{{}-{}-{}-{}-{}}}",
        hex(0..4, true),
        hex(4..6, true),
        hex(6..8, true),
        hex(8..10, false),
        hex(10..16, false)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};
    use crate::hive::REG_DWORD;

    const PATH: &str = r"C:\Windows\System32\config\SYSTEM";
    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;
    const STICK: &str = "Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07";

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// The Properties key of a device with the four times set, each a
    /// second after the one before.
    fn properties(b: &mut Builder, removed: bool) -> u32 {
        let mut times = Vec::new();
        for (index, id) in ["0064", "0065", "0066", "0067"].iter().enumerate() {
            if *id == "0067" && !removed {
                continue;
            }
            let ticks = MARCH + index as u64 * 10_000_000;
            let value = b.value("", Data::Raw(0xffff_0010, ticks.to_le_bytes().to_vec()));
            times.push(b.key(id, 0, &[value], &[]));
        }
        let set = b.key(TIMES, 0, &[], &times);
        let name = b.value("", Data::Raw(0xffff_0012, wide("Flash Disk\0")));
        let name = b.key("0004", 0, &[name], &[]);
        let names = b.key(NAMES, 0, &[], &[name]);
        b.key("Properties", 0, &[], &[set, names])
    }

    fn system() -> SourceFile {
        let mut b = Builder::new();
        // A stick with a serial number.
        let props = properties(&mut b, true);
        let disk_id = b.value(
            "DiskId",
            Data::Text("{11111111-2222-3333-4444-555555555555}"),
        );
        let partmgr = b.key("Partmgr", 0, &[disk_id], &[]);
        let parameters = b.key("Device Parameters", 0, &[], &[partmgr]);
        let values = [
            b.value("FriendlyName", Data::Text("Generic Flash Disk USB Device")),
            b.value(
                "DeviceDesc",
                Data::Text("@disk.inf,%disk_devdesc%;Disk drive"),
            ),
            b.value(
                "Mfg",
                Data::Text("@disk.inf,%genmanufacturer%;(Standard disk drives)"),
            ),
            b.value("Service", Data::Text("disk")),
            b.value(
                "ClassGUID",
                Data::Text("{4d36e967-e325-11ce-bfc1-08002be10318}"),
            ),
            b.value(
                "ContainerID",
                Data::Text("{aaaaaaaa-0000-0000-0000-000000000001}"),
            ),
            b.value(
                "HardwareID",
                Data::Raw(7, wide("USBSTOR\\DiskGeneric\0USBSTOR\\Disk\0\0")),
            ),
        ];
        let stick = b.key("2270E70C&0", MARCH, &values, &[props, parameters]);
        // One with no serial number, still plugged in.
        let props = properties(&mut b, false);
        let nameless = b.key("9&36d79bc7&1&_&0", MARCH, &[], &[props]);
        let sticks = b.key(STICK, MARCH + 50_000_000, &[], &[stick, nameless]);
        // A drive whose record was deleted.
        let wiped_values = [b.value("FriendlyName", Data::Text("Secret Drive"))];
        let wiped = b.key("WIPED123&0", MARCH, &wiped_values, &[]);
        let usbstor = b.key("USBSTOR", 0, &[], &[sticks]);

        // The same devices as USB sees them, and a phone.
        let stick_usb = b.key("2270E70C", MARCH, &[], &[]);
        let prefix = b.value("ParentIdPrefix", Data::Text("9&36d79bc7&1"));
        let location = b.value("LocationInformation", Data::Text("Port_#0003.Hub_#0001"));
        let nameless_usb = b.key("7&2d93c62f&0&3", MARCH, &[prefix, location], &[]);
        let readers = b.key("VID_058F&PID_6387", 0, &[], &[stick_usb, nameless_usb]);
        let phone_usb = b.key("00008110000231641169801E", MARCH, &[], &[]);
        let phones = b.key("VID_05AC&PID_12A8&MI_00", 0, &[], &[phone_usb]);
        let hub_usb = b.key("5&239a9e6d&0&0", MARCH, &[], &[]);
        let hubs = b.key("ROOT_HUB30", 0, &[], &[hub_usb]);
        let usb = b.key("USB", 0, &[], &[readers, phones, hubs]);
        let enumeration = b.key("Enum", 0, &[], &[usbstor, usb]);
        let one = b.key("ControlSet001", 0, &[], &[enumeration]);
        b.adopt(wiped, sticks);
        b.free(wiped);
        b.adopt(sticks, usbstor);
        b.adopt(usbstor, enumeration);
        b.adopt(enumeration, one);

        let path =
            format!("_??_USBSTOR#{STICK}#2270E70C&0#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}");
        let mut mbr = 0xdead_beefu32.to_le_bytes().to_vec();
        mbr.extend_from_slice(&1_048_576u64.to_le_bytes());
        let mut gpt = b"DMIO:ID:".to_vec();
        gpt.extend_from_slice(&[
            0x27, 0x5e, 0x21, 0xd0, 0xb9, 0xe0, 0x45, 0x41, 0x9d, 0x44, 0x22, 0x1d, 0x66, 0x20,
            0x73, 0x2d,
        ]);
        let mounted_values = [
            b.value(r"\DosDevices\E:", Data::Raw(3, wide(&path))),
            b.value(
                r"\??\Volume{0c56d85d-2726-11f1-8e07-aef23c0dc323}",
                Data::Raw(3, wide(&path)),
            ),
            b.value(r"\DosDevices\C:", Data::Raw(3, gpt)),
            b.value(r"\DosDevices\D:", Data::Raw(3, mbr)),
            b.value("#{odd}", Data::Raw(3, vec![1, 2, 3])),
            b.value(
                r"\??\Volume{gone}",
                Data::Raw(
                    3,
                    wide(
                        "_??_USBSTOR#Disk&Ven_Gone#NOSUCH&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}",
                    ),
                ),
            ),
        ];
        let mounted = b.key("MountedDevices", MARCH, &mounted_values, &[]);
        let current = b.value("Current", Data::Raw(REG_DWORD, 1u32.to_le_bytes().to_vec()));
        let select = b.key("Select", 0, &[current], &[]);
        let root = b.key("ROOT", 0, &[], &[one, mounted, select]);
        b.adopt(one, root);
        SourceFile::from_bytes(PATH, b.finish(root, 1, 1))
    }

    #[test]
    fn storage_devices_are_joined_to_their_usb_key_and_their_volumes() {
        let entries = UsbStorage.parse(&[system()]).unwrap();
        crate::assert_declared_fields("usb_device_history", UsbStorage.fields(), &entries);
        assert_eq!(entries.len(), 3, "{entries:#?}");
        let find = |id: &str| entries.iter().find(|e| e["instance_id"] == id).unwrap();

        let stick = find("2270E70C&0");
        assert_eq!(stick["source"], PATH);
        assert_eq!(stick["control_set"], 1);
        assert_eq!(stick["current_control_set"], true);
        assert_eq!(stick["deleted"], false);
        assert_eq!(stick["device_key"], STICK);
        assert_eq!(stick["device_class"], "Disk");
        assert_eq!(stick["vendor"], "Generic");
        assert_eq!(stick["product"], "Flash_Disk");
        assert_eq!(stick["revision"], "8.07");
        assert_eq!(stick["serial_number"], "2270E70C");
        assert_eq!(stick["serial_is_unique"], true);
        assert_eq!(stick["friendly_name"], "Generic Flash Disk USB Device");
        assert_eq!(stick["service"], "disk");
        assert_eq!(stick["hardware_ids"], "USBSTOR\\DiskGeneric; USBSTOR\\Disk");
        assert_eq!(stick["disk_id"], "{11111111-2222-3333-4444-555555555555}");
        assert_eq!(stick["key_last_write"], MARCH_MS);
        assert_eq!(stick["device_key_last_write"], MARCH_MS + 5_000);
        assert_eq!(stick["device_name"], "Flash Disk");
        // The first install is property 0065, although 0064 comes before it.
        assert_eq!(stick["first_installed"], MARCH_MS + 1_000);
        assert_eq!(stick["installed"], MARCH_MS);
        assert_eq!(stick["last_connected"], MARCH_MS + 2_000);
        assert_eq!(stick["last_removed"], MARCH_MS + 3_000);
        assert_eq!(stick["usb_vendor_id"], "058F");
        assert_eq!(stick["usb_product_id"], "6387");
        assert_eq!(stick["volumes"], "{0c56d85d-2726-11f1-8e07-aef23c0dc323}");
        assert_eq!(stick["drive_letters"], "E:");

        // No serial number: Windows named it for the port, and it is found
        // under USB by the prefix its parent carries.
        let nameless = find("9&36d79bc7&1&_&0");
        assert_eq!(nameless["serial_is_unique"], false);
        assert_eq!(nameless["serial_number"], Value::Null);
        assert_eq!(nameless["usb_vendor_id"], "058F");
        assert_eq!(nameless["last_removed"], Value::Null, "still plugged in");
        assert_eq!(nameless["volumes"], Value::Null);

        // Deleted, and still there to be read.
        let wiped = find("WIPED123&0");
        assert_eq!(wiped["deleted"], true);
        assert_eq!(wiped["device_key"], STICK);
        assert_eq!(wiped["friendly_name"], "Secret Drive");
        assert_eq!(wiped["key_last_write"], MARCH_MS);
        assert_eq!(wiped["device_key_last_write"], MARCH_MS + 5_000);
        assert_eq!(wiped["device_name"], Value::Null);
        assert_eq!(wiped["usb_vendor_id"], Value::Null);
    }

    #[test]
    fn every_usb_device_is_reported_storage_or_not() {
        let entries = UsbDevices.parse(&[system()]).unwrap();
        crate::assert_declared_fields("usb_devices", UsbDevices.fields(), &entries);
        assert_eq!(entries.len(), 4);
        let find = |id: &str| entries.iter().find(|e| e["instance_id"] == id).unwrap();
        let phone = find("00008110000231641169801E");
        assert_eq!(phone["vendor_id"], "05AC");
        assert_eq!(phone["product_id"], "12A8");
        assert_eq!(phone["interface"], "00");
        assert_eq!(phone["serial_number"], "00008110000231641169801E");
        let port = find("7&2d93c62f&0&3");
        assert_eq!(port["serial_is_unique"], false);
        assert_eq!(port["parent_id_prefix"], "9&36d79bc7&1");
        assert_eq!(port["location"], "Port_#0003.Hub_#0001");
        let hub = find("5&239a9e6d&0&0");
        assert_eq!(hub["device_key"], "ROOT_HUB30");
        assert_eq!(hub["vendor_id"], Value::Null);
    }

    #[test]
    fn mounted_devices_are_read_whichever_way_they_name_the_volume() {
        let entries = MountedDevices.parse(&[system()]).unwrap();
        crate::assert_declared_fields("mounted_devices", MountedDevices.fields(), &entries);
        assert_eq!(entries.len(), 6);
        let find = |name: &str| entries.iter().find(|e| e["name"] == name).unwrap();
        let e = find(r"\DosDevices\E:");
        assert_eq!(e["drive_letter"], "E:");
        assert_eq!(e["kind"], "device_path");
        assert!(e["device_path"]
            .as_str()
            .unwrap()
            .starts_with("_??_USBSTOR#Disk&Ven_Generic"));
        assert_eq!(e["key_last_write"], MARCH_MS);
        assert_eq!(e["device_record_present"], true);
        assert_eq!(
            find(r"\DosDevices\C:")["device_record_present"],
            Value::Null
        );
        let gone = find(r"\??\Volume{gone}");
        assert_eq!(gone["kind"], "device_path");
        assert_eq!(gone["device_record_present"], false);
        let volume = find(r"\??\Volume{0c56d85d-2726-11f1-8e07-aef23c0dc323}");
        assert_eq!(
            volume["volume_guid"],
            "{0c56d85d-2726-11f1-8e07-aef23c0dc323}"
        );
        assert_eq!(volume["drive_letter"], Value::Null);
        let c = find(r"\DosDevices\C:");
        assert_eq!(c["kind"], "gpt");
        assert_eq!(
            c["partition_guid"],
            "{d0215e27-e0b9-4145-9d44-221d6620732d}"
        );
        let d = find(r"\DosDevices\D:");
        assert_eq!(d["kind"], "mbr");
        assert_eq!(d["disk_signature"], "deadbeef");
        assert_eq!(d["partition_offset"], 1_048_576);
        let odd = find("#{odd}");
        assert_eq!(odd["kind"], "unknown");
        assert_eq!(odd["data"], "010203");
    }

    #[test]
    fn names_and_numbers_are_taken_from_the_device_key() {
        assert_eq!(
            storage_names("CdRom&Ven_ASUS&Prod_SDRW-08D2S-U&Rev_A801"),
            (
                "CdRom".to_string(),
                Some("ASUS".to_string()),
                Some("SDRW-08D2S-U".to_string()),
                Some("A801".to_string())
            )
        );
        assert_eq!(storage_names("Other").1, None);
        assert_eq!(
            usb_numbers("vid_0781&pid_5591"),
            (Some("0781".to_string()), Some("5591".to_string()), None)
        );
        assert_eq!(
            under_bus(r"ControlSet002\Enum\USBSTOR\Disk&Ven_A", "USBSTOR"),
            Some((2, "Disk&Ven_A"))
        );
        assert_eq!(under_bus(r"ControlSet001\Enum\USBSTOR", "USBSTOR"), None);
        assert_eq!(
            under_bus(r"ControlSet001\Enum\USBSTOR\A\B", "USBSTOR"),
            None
        );
        assert_eq!(under_bus(r"ControlSet001\Enum\USB\VID_1", "USBSTOR"), None);
    }
}
