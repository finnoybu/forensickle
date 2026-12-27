//! The Bluetooth devices a Linux machine knows, from the files BlueZ
//! keeps under `/var/lib/bluetooth`: a folder for each of the machine's
//! own adapters, named by its address, and in it a folder for each
//! device it has been paired with or set up to use (`info`), and a file
//! for each device it has seen (`cache/<address>`).
//!
//! `bluetooth_devices` on Linux, one entry for each such file:
//!   record        `device` (from `info`), `seen` (from the cache) or
//!                 `adapter` (the adapter's own `settings`)
//!   adapter       the address of the machine's adapter
//!   address       the device's address; for `adapter`, its own
//!   device_name, alias
//!                 the name the device gave, and the one it was given
//!                 here
//!   device_class  the class of device as the number it announced
//!   appearance    what a low-energy device says it is, as its number
//!   address_type  `public` or `static`
//!   technologies  `BR/EDR`, `LE`, or both
//!   paired        whether a key for the device is kept, which is what
//!                 pairing leaves
//!   key_types     which keys are kept, by the name of their section
//!                 (`LinkKey`, `LongTermKey`, ...). The keys themselves
//!                 are not given
//!   trusted, blocked
//!   services      the services it offers, by UUID
//!   vendor_id, product_id, device_version, id_source
//!                 what the device says of itself: `id_source` 1 for a
//!                 Bluetooth vendor number, 2 for a USB one
//!   settings      whatever else the file says, by section and name,
//!                 with every key left out
//!
//! The times a device was paired or last used are not written in these
//! files. The times of the files themselves stand in: `info` is written
//! when a device is paired, trusted or changed, and the cache file when
//! it was last seen.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, text_of};
use crate::{ParseError, Parser, SourceFile};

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
    "adapter",
    "address",
    "device_name",
    "alias",
    "device_class",
    "appearance",
    "address_type",
    "technologies",
    "paired",
    "key_types",
    "trusted",
    "blocked",
    "services",
    "vendor_id",
    "product_id",
    "device_version",
    "id_source",
    "settings",
    "error",
];

/// The groups of a key file, each with its settings in order.
fn groups(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            out.push((line[1..line.len() - 1].to_string(), Vec::new()));
        } else if let (Some((key, value)), Some(group)) = (line.split_once('='), out.last_mut()) {
            group
                .1
                .push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    out
}

/// A number written in tens or, after `0x`, in sixteens.
fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn list(text: &str) -> Vec<&str> {
    text.split(';').filter(|part| !part.is_empty()).collect()
}

/// Whether a folder or file name is a Bluetooth address.
fn is_address(name: &str) -> bool {
    name.len() == 17
        && name.split(':').count() == 6
        && name
            .split(':')
            .all(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_hexdigit()))
}

pub struct LinuxBluetooth;

impl Parser for LinuxBluetooth {
    fn artifact_id(&self) -> &'static str {
        "bluetooth_devices"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let parts: Vec<&str> = source.original_path.rsplit('/').take(3).collect();
            // `<adapter>/<device>/info`, `<adapter>/cache/<device>` or
            // `<adapter>/settings`.
            let (record, adapter, address) = match parts.as_slice() {
                ["info", device, adapter] if is_address(device) => ("device", *adapter, *device),
                [device, "cache", adapter] if is_address(device) => ("seen", *adapter, *device),
                ["settings", adapter, ..] if is_address(adapter) => ("adapter", *adapter, *adapter),
                _ => continue,
            };
            let text = text_of(source)?;
            let mut entry = begin(source, FIELDS);
            entry.insert("record".into(), json!(record));
            entry.insert("adapter".into(), json!(adapter));
            entry.insert("address".into(), json!(address));
            let (mut keys, mut rest) = (Vec::new(), Map::new());
            for (group, settings) in groups(&text) {
                // A group that holds a key: it is named, and not given.
                if settings.iter().any(|(key, _)| key == "Key") {
                    keys.push(json!(group));
                    continue;
                }
                let mut others = Map::new();
                for (key, value) in settings {
                    let field = match (group.as_str(), key.as_str()) {
                        ("General", "Name") => Some(("device_name", json!(value))),
                        ("General", "Alias") => Some(("alias", json!(value))),
                        ("General", "Class") => Some(("device_class", json!(number(&value)))),
                        ("General", "Appearance") => Some(("appearance", json!(number(&value)))),
                        ("General", "AddressType") => Some(("address_type", json!(value))),
                        ("General", "SupportedTechnologies") => {
                            Some(("technologies", json!(list(&value))))
                        }
                        ("General", "Trusted") => Some(("trusted", json!(value == "true"))),
                        ("General", "Blocked") => Some(("blocked", json!(value == "true"))),
                        ("General", "Services") => Some(("services", json!(list(&value)))),
                        ("DeviceID", "Vendor") => Some(("vendor_id", json!(number(&value)))),
                        ("DeviceID", "Product") => Some(("product_id", json!(number(&value)))),
                        ("DeviceID", "Version") => Some(("device_version", json!(number(&value)))),
                        ("DeviceID", "Source") => Some(("id_source", json!(number(&value)))),
                        _ => None,
                    };
                    match field {
                        Some((name, found)) => {
                            entry.insert(name.into(), found);
                        }
                        None => {
                            others.insert(key, json!(value));
                        }
                    }
                }
                if !others.is_empty() {
                    rest.insert(group, Value::Object(others));
                }
            }
            if record == "device" {
                entry.insert("paired".into(), json!(!keys.is_empty()));
                entry.insert("key_types".into(), json!(keys));
            }
            if !rest.is_empty() {
                entry.insert("settings".into(), Value::Object(rest));
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(path: &str, text: &str) -> SourceFile {
        SourceFile::from_bytes(path, text.as_bytes().to_vec())
    }

    #[test]
    fn a_paired_device_is_given_without_its_keys() {
        let info = "[General]\nName=Example Keyboard\nAlias=Desk keyboard\nClass=0x000540\nAddressType=public\nSupportedTechnologies=BR/EDR;LE;\nTrusted=true\nBlocked=false\nServices=00001124-0000-1000-8000-00805f9b34fb;00001200-0000-1000-8000-00805f9b34fb;\nLastUsedBearer=bredr\n\n[DeviceID]\nSource=2\nVendor=1133\nProduct=45890\nVersion=22\n\n[LinkKey]\nKey=00112233445566778899AABBCCDDEEFF\nType=4\nPINLength=0\n\n[LongTermKey]\nKey=FFEEDDCCBBAA99887766554433221100\nAuthenticated=0\nEncSize=16\n\n[ConnectionParameters]\nMinInterval=6\n";
        let entries = LinuxBluetooth
            .parse(&[source(
                "/var/lib/bluetooth/00:AA:01:00:00:01/00:AA:01:00:00:02/info",
                info,
            )])
            .unwrap();
        crate::assert_declared_fields("bluetooth_devices", FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let device = &entries[0];
        assert_eq!(device["record"], "device");
        assert_eq!(device["adapter"], "00:AA:01:00:00:01");
        assert_eq!(device["address"], "00:AA:01:00:00:02");
        assert_eq!(device["device_name"], "Example Keyboard");
        assert_eq!(device["alias"], "Desk keyboard");
        assert_eq!(device["device_class"], 0x540);
        assert_eq!(device["technologies"], json!(["BR/EDR", "LE"]));
        assert_eq!(device["trusted"], true);
        assert_eq!(device["blocked"], false);
        assert_eq!(device["paired"], true);
        assert_eq!(device["key_types"], json!(["LinkKey", "LongTermKey"]));
        assert_eq!(device["services"].as_array().unwrap().len(), 2);
        assert_eq!(device["vendor_id"], 1133);
        assert_eq!(device["id_source"], 2);
        assert_eq!(
            device["settings"],
            json!({"General": {"LastUsedBearer": "bredr"}, "ConnectionParameters": {"MinInterval": "6"}})
        );
        assert!(!device.to_string().contains("00112233"));
        assert!(!device.to_string().contains("FFEEDDCC"));
    }

    #[test]
    fn a_device_only_seen_and_the_adapter_are_told_apart() {
        let entries = LinuxBluetooth
            .parse(&[
                source(
                    "/var/lib/bluetooth/00:AA:01:00:00:01/cache/00:AA:01:00:00:03",
                    "[General]\nName=Example Phone\n\n[ServiceRecords]\n0x00010000=3548\n",
                ),
                source(
                    "/var/lib/bluetooth/00:AA:01:00:00:01/settings",
                    "[General]\nDiscoverable=false\nAlias=desk\n",
                ),
                source(
                    "/var/lib/bluetooth/00:AA:01:00:00:01/00:AA:01:00:00:04/info",
                    "[General]\nName=Example Speaker\nTrusted=false\n",
                ),
                source("/var/lib/bluetooth/00:AA:01:00:00:01/attributes", "[x]\n"),
            ])
            .unwrap();
        crate::assert_declared_fields("bluetooth_devices", FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["record"], "seen");
        assert_eq!(entries[0]["address"], "00:AA:01:00:00:03");
        assert_eq!(entries[0]["device_name"], "Example Phone");
        assert_eq!(entries[0]["paired"], Value::Null);
        assert_eq!(
            entries[0]["settings"]["ServiceRecords"]["0x00010000"],
            "3548"
        );
        assert_eq!(entries[1]["record"], "adapter");
        assert_eq!(entries[1]["address"], "00:AA:01:00:00:01");
        assert_eq!(entries[1]["alias"], "desk");
        assert_eq!(entries[1]["settings"]["General"]["Discoverable"], "false");
        assert_eq!(entries[2]["record"], "device");
        assert_eq!(entries[2]["paired"], false);
        assert_eq!(entries[2]["key_types"], json!([]));
    }
}
