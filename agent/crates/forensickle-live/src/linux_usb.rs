//! The USB devices attached to a Linux machine at the moment of
//! collection, from `/sys/bus/usb/devices`, as `lsusb` lists them. Linux
//! keeps no record of devices attached before; the kernel's messages of
//! each one are in the journal and the system log.
//!
//! The columns are those of `usb_devices` on a Mac, with two that only
//! Linux gives:
//!   removable         whether the port is one a device can be taken from:
//!                     `removable`, `fixed` or `unknown`
//!   drivers           the drivers its interfaces are bound to, such as
//!                     `usb-storage`, `usbhid` or `hub`
//!
//! `location_id` is the kernel's name for where the device is: the bus,
//! then each port along the way (`1-1.2`), or `usb1` for a bus's own hub.
//! The same port gives the same name.

// Read only on Linux; the rest is built everywhere so that it is checked.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::Path;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: [&str; 17] = [
    "product",
    "vendor",
    "serial_number",
    "vendor_id",
    "product_id",
    "device_version",
    "device_class",
    "device_subclass",
    "device_protocol",
    "location_id",
    "address",
    "speed",
    "usb_version",
    "container_id",
    "session_id",
    "removable",
    "drivers",
];

fn text(folder: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(folder.join(name))
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

fn hex_number(folder: &Path, name: &str) -> Option<u64> {
    u64::from_str_radix(&text(folder, name)?, 16).ok()
}

/// A version the kernel gives as four hex digits of binary-coded
/// decimal: `0320` is `3.20`.
fn bcd(folder: &Path, name: &str) -> Option<String> {
    let number = hex_number(folder, name)?;
    Some(format!("{:x}.{:02x}", number >> 8, number & 0xff))
}

/// The speed, from the megabits a second the kernel gives.
fn speed(folder: &Path) -> Option<&'static str> {
    Some(match text(folder, "speed")?.as_str() {
        "1.5" => "low",
        "12" => "full",
        "480" => "high",
        "5000" => "super",
        "10000" | "20000" => "super_plus",
        _ => return None,
    })
}

/// The drivers of a device's interfaces, the folders beside it named
/// after it with `:` and the interface's number.
fn drivers(folder: &Path) -> Vec<String> {
    let Some(name) = folder.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return Vec::new();
    };
    let mut found: Vec<String> = Vec::new();
    let mut interfaces: Vec<_> = std::fs::read_dir(folder)
        .map(|listing| listing.flatten().map(|item| item.path()).collect())
        .unwrap_or_default();
    interfaces.sort();
    for interface in interfaces {
        let own = interface
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with(&format!("{name}:")));
        if !own {
            continue;
        }
        if let Ok(target) = std::fs::read_link(interface.join("driver")) {
            if let Some(driver) = target.file_name().map(|n| n.to_string_lossy().into_owned()) {
                if !found.contains(&driver) {
                    found.push(driver);
                }
            }
        }
    }
    found
}

fn device(folder: &Path) -> Value {
    let name = folder
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    json!({
        "product": text(folder, "product"),
        "vendor": text(folder, "manufacturer"),
        "serial_number": text(folder, "serial"),
        "vendor_id": text(folder, "idVendor"),
        "product_id": text(folder, "idProduct"),
        "device_version": bcd(folder, "bcdDevice"),
        "device_class": hex_number(folder, "bDeviceClass"),
        "device_subclass": hex_number(folder, "bDeviceSubClass"),
        "device_protocol": hex_number(folder, "bDeviceProtocol"),
        "location_id": name,
        "address": text(folder, "devnum").and_then(|n| n.parse::<u64>().ok()),
        "speed": speed(folder),
        "usb_version": text(folder, "version"),
        "container_id": Value::Null,
        "session_id": Value::Null,
        "removable": text(folder, "removable"),
        "drivers": drivers(folder),
    })
}

/// Every device in a folder laid out as `/sys/bus/usb/devices` is: the
/// folders of devices, and not those of their interfaces.
fn devices(root: &Path) -> Result<Vec<Value>, LiveError> {
    let listing = match std::fs::read_dir(root) {
        Ok(listing) => listing,
        // A kernel built without USB, as some made for the cloud are.
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(why) => {
            return Err(LiveError::Failed(format!(
                "{} could not be read: {why}",
                root.display()
            )))
        }
    };
    let mut folders: Vec<_> = listing
        .flatten()
        .map(|item| item.path())
        .filter(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            !name.contains(':') && path.join("idVendor").exists()
        })
        .collect();
    // In bus order, each bus's hub first, then by port.
    folders.sort_by_key(|path| {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let bus = text(path, "busnum")
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0);
        (bus, !name.starts_with("usb"), name)
    });
    Ok(folders.iter().map(|folder| device(folder)).collect())
}

pub struct LinuxUsbDevices;

impl LiveCollector for LinuxUsbDevices {
    fn artifact_id(&self) -> &'static str {
        "usb_devices"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        devices(Path::new("/sys/bus/usb/devices"))
    }
}

// Unix only: the fixture links an interface to its driver with a
// symlink, which std offers only on Unix.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn each_device_is_read_from_its_folder_and_its_interfaces_are_not_devices() {
        let root = std::env::temp_dir().join(format!("fs-usb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |path: &str, value: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, format!("{value}\n")).unwrap();
        };
        for (name, value) in [
            ("idVendor", "1d6b"),
            ("idProduct", "0002"),
            ("product", "EHCI Host Controller"),
            ("bDeviceClass", "09"),
            ("busnum", "1"),
            ("devnum", "1"),
            ("speed", "480"),
            ("version", " 2.00"),
        ] {
            write(&format!("usb1/{name}"), value);
        }
        for (name, value) in [
            ("idVendor", "0781"),
            ("idProduct", "5567"),
            ("manufacturer", "Example"),
            ("product", "Lab Stick"),
            ("serial", "4C530001230101112345"),
            ("bcdDevice", "0126"),
            ("bDeviceClass", "00"),
            ("bDeviceSubClass", "00"),
            ("bDeviceProtocol", "00"),
            ("busnum", "1"),
            ("devnum", "4"),
            ("speed", "5000"),
            ("version", " 3.20"),
            ("removable", "removable"),
            ("1-1.2:1.0/bInterfaceClass", "08"),
        ] {
            write(&format!("1-1.2/{name}"), value);
        }
        // Each interface is a folder of the device, and is also listed
        // beside it, as in sysfs.
        std::fs::create_dir_all(root.join("drivers/usb-storage")).unwrap();
        std::os::unix::fs::symlink(
            root.join("drivers/usb-storage"),
            root.join("1-1.2/1-1.2:1.0/driver"),
        )
        .unwrap();
        write("1-1.2:1.0/bInterfaceClass", "08");

        let found = devices(&root).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(devices(&root).unwrap().is_empty());
        forensickle_parsers::assert_declared_fields("usb_devices", &FIELDS, &found);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0]["location_id"], "usb1");
        assert_eq!(found[0]["device_class"], 9);
        assert_eq!(found[0]["usb_version"], "2.00");
        let stick = &found[1];
        assert_eq!(stick["product"], "Lab Stick");
        assert_eq!(stick["vendor"], "Example");
        assert_eq!(stick["serial_number"], "4C530001230101112345");
        assert_eq!(stick["vendor_id"], "0781");
        assert_eq!(stick["device_version"], "1.26");
        assert_eq!(stick["address"], 4);
        assert_eq!(stick["speed"], "super");
        assert_eq!(stick["usb_version"], "3.20");
        assert_eq!(stick["removable"], "removable");
        assert_eq!(stick["drivers"], json!(["usb-storage"]));
    }
}
