//! How BitLocker stands on each volume, as Windows reports it.
//!
//! Whether a volume was encrypted, and whether its protection was on, at
//! the moment of collection. Protection that is off on an encrypted
//! volume means its key is kept on the disk in the clear: it has been
//! suspended, by an update or by someone. A volume being decrypted, or
//! one that was encrypted and no longer is, is what turning BitLocker off
//! before taking data looks like.
//!
//! This is the running system's answer. What a partition holds as it lies
//! on the disk is in `partition_table`, the policy set for the machine in
//! `bitlocker_policy`, and each time protection was turned on or off, or
//! a volume unlocked, in the BitLocker event logs (`event_logs`).
//!
//! One entry for each volume BitLocker could protect. Entry fields:
//!   device_id            the volume, as Windows names it
//!   drive_letter         its drive letter, where it has one
//!   persistent_volume_id the identifier BitLocker gave the volume when
//!                        it was first set up; empty if it never was
//!   volume_type, volume_type_name
//!                        the operating system's volume, a fixed data
//!                        volume or a removable one
//!   protection_status, protection_status_name
//!                        off, on, or unknown (a locked volume)
//!   conversion_status, conversion_status_name
//!                        fully decrypted, fully encrypted, or part way
//!                        in either direction
//!   encryption_method, encryption_method_name
//!                        the cipher
//!   initialized_for_protection
//!                        whether BitLocker has been set up on it
//!   other                every other property Windows gave, by name
//!
//! Read from `Win32_EncryptableVolume`, which needs administrator rights.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

pub struct BitlockerVolumes;

const FIELDS: [&str; 13] = [
    "device_id",
    "drive_letter",
    "persistent_volume_id",
    "volume_type",
    "volume_type_name",
    "protection_status",
    "protection_status_name",
    "conversion_status",
    "conversion_status_name",
    "encryption_method",
    "encryption_method_name",
    "initialized_for_protection",
    "other",
];

fn volume_type_name(code: u64) -> Option<&'static str> {
    Some(match code {
        0 => "operating system volume",
        1 => "fixed data volume",
        2 => "removable data volume",
        _ => return None,
    })
}

fn protection_name(code: u64) -> Option<&'static str> {
    Some(match code {
        0 => "off",
        1 => "on",
        2 => "unknown",
        _ => return None,
    })
}

fn conversion_name(code: u64) -> Option<&'static str> {
    Some(match code {
        0 => "fully decrypted",
        1 => "fully encrypted",
        2 => "encryption in progress",
        3 => "decryption in progress",
        4 => "encryption paused",
        5 => "decryption paused",
        _ => return None,
    })
}

fn method_name(code: u64) -> Option<&'static str> {
    Some(match code {
        0 => "none",
        1 => "AES-128 with diffuser",
        2 => "AES-256 with diffuser",
        3 => "AES-128",
        4 => "AES-256",
        5 => "hardware encryption",
        6 => "XTS-AES 128",
        7 => "XTS-AES 256",
        _ => return None,
    })
}

/// An entry for each volume, from its properties as WMI gave them.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn entries(volumes: &[Map<String, Value>]) -> Vec<Value> {
    let mut out = Vec::new();
    for volume in volumes {
        let mut rest = volume.clone();
        // Properties are found whatever case WMI gives their names in.
        let mut take = |name: &str| {
            let key = rest
                .keys()
                .find(|key| key.eq_ignore_ascii_case(name))
                .cloned()?;
            rest.remove(&key).filter(|value| !value.is_null())
        };
        let mut entry = Map::new();
        entry.insert("device_id".into(), json!(take("DeviceID")));
        entry.insert(
            "drive_letter".into(),
            json!(take("DriveLetter").filter(|letter| letter != "")),
        );
        entry.insert(
            "persistent_volume_id".into(),
            json!(take("PersistentVolumeID").filter(|id| id != "")),
        );
        for (field, property, name) in [
            (
                "volume_type",
                "VolumeType",
                volume_type_name as fn(u64) -> _,
            ),
            ("protection_status", "ProtectionStatus", protection_name),
            ("conversion_status", "ConversionStatus", conversion_name),
            ("encryption_method", "EncryptionMethod", method_name),
        ] {
            let code = take(property).and_then(|value| value.as_u64());
            entry.insert(field.into(), json!(code));
            entry.insert(format!("{field}_name"), json!(code.and_then(name)));
        }
        entry.insert(
            "initialized_for_protection".into(),
            json!(take("IsVolumeInitializedForProtection")),
        );
        entry.insert("other".into(), Value::Object(rest));
        out.push(Value::Object(entry));
    }
    out.sort_by_key(|entry| {
        (
            entry["drive_letter"].as_str().map(str::to_string),
            entry["device_id"].as_str().map(str::to_string),
        )
    });
    out
}

impl LiveCollector for BitlockerVolumes {
    fn artifact_id(&self) -> &'static str {
        "bitlocker_volumes"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            let volumes = crate::win_bitlocker::volumes().map_err(LiveError::Failed)?;
            Ok(entries(&volumes))
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "BitLocker is only asked about on Windows".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume(pairs: Value) -> Map<String, Value> {
        pairs.as_object().unwrap().clone()
    }

    #[test]
    fn each_volume_is_named_with_how_it_stands() {
        let found = [
            volume(json!({
                "DeviceID": r"\\?\Volume{22222222-0000-0000-0000-000000000000}\",
                "DriveLetter": "E:",
                "PersistentVolumeID": "",
                "VolumeType": 2,
                "ProtectionStatus": 0,
                "ConversionStatus": 0,
                "EncryptionMethod": 0,
                "IsVolumeInitializedForProtection": false,
            })),
            volume(json!({
                "DeviceID": r"\\?\Volume{11111111-0000-0000-0000-000000000000}\",
                "DriveLetter": "C:",
                "PersistentVolumeID": "{AAAAAAAA-0000-0000-0000-000000000000}",
                "VolumeType": 0,
                "ProtectionStatus": 0,
                "ConversionStatus": 1,
                "EncryptionMethod": 6,
                "IsVolumeInitializedForProtection": true,
                "WipingStatus": 9,
                "Unset": null,
            })),
        ];
        let entries = entries(&found);
        forensickle_parsers::assert_declared_fields("bitlocker_volumes", &FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        // Encrypted with protection off: suspended.
        let system = &entries[0];
        assert_eq!(system["drive_letter"], "C:");
        assert_eq!(system["volume_type_name"], "operating system volume");
        assert_eq!(system["protection_status"], 0);
        assert_eq!(system["protection_status_name"], "off");
        assert_eq!(system["conversion_status_name"], "fully encrypted");
        assert_eq!(system["encryption_method_name"], "XTS-AES 128");
        assert_eq!(system["initialized_for_protection"], true);
        assert_eq!(
            system["persistent_volume_id"],
            "{AAAAAAAA-0000-0000-0000-000000000000}"
        );
        assert_eq!(system["other"], json!({"WipingStatus": 9, "Unset": null}));
        let stick = &entries[1];
        assert_eq!(stick["drive_letter"], "E:");
        assert_eq!(stick["persistent_volume_id"], Value::Null);
        assert_eq!(stick["conversion_status_name"], "fully decrypted");
        assert_eq!(stick["encryption_method_name"], "none");
        assert_eq!(stick["initialized_for_protection"], false);
    }

    #[test]
    fn a_code_windows_has_since_added_is_kept_as_its_number() {
        let entries = entries(&[volume(json!({"DeviceID": "x", "EncryptionMethod": 42}))]);
        assert_eq!(entries[0]["encryption_method"], 42);
        assert_eq!(entries[0]["encryption_method_name"], Value::Null);
        assert_eq!(entries[0]["volume_type"], Value::Null);
    }
}
