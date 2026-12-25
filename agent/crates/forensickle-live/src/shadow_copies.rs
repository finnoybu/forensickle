//! Volume shadow copies: the earlier states of a volume that Windows is
//! keeping.
//!
//! A shadow copy holds a volume as it was when the copy was made: files
//! since deleted, logs since cleared, registry hives as they were. This
//! lists the copies a machine has, so that it is known what earlier states
//! exist and from when, and whether there are fewer than there should be.
//! It reads nothing out of them: `shadow_copy_files` does that.
//!
//! One entry for each shadow copy, and one for each volume that has space
//! set aside for them, told apart by `record`.
//!
//! Entry fields:
//!   record             `shadow copy` or `storage`
//!   id                 the copy's identifier
//!   created            when it was made, UTC epoch ms
//!   device, number     the device it can be read through
//!                      (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3`)
//!                      and the number at its end
//!   volume, drive      the volume it is a copy of, and that volume's
//!                      drive letter
//!   set_id             the identifier of the set it was made in: copies
//!                      made together share one
//!   count              how many copies were in that set
//!   provider_id, provider  what made it, and its name where it is
//!                      Windows' own
//!   state, state_name  as Windows reports it; `created` is a finished copy
//!   originating_machine, service_machine  the machine it was made on and
//!                      the one that keeps it
//!   persistent, client_accessible, no_auto_release, no_writers,
//!   transportable, not_surfaced, hardware_assisted, differential, plex,
//!   imported, exposed_remotely, exposed_locally
//!                      what kind of copy it is, each true or false
//!   exposed_name, exposed_path  where it is shared or mounted, if it is
//!   storage_volume, storage_drive  for `storage`: the volume the copies'
//!                      data is kept on
//!   used_space, allocated_space, max_space  for `storage`: bytes in use,
//!                      set aside, and the most allowed
//!
//! Read through WMI (`Win32_ShadowCopy`, `Win32_ShadowStorage`,
//! `Win32_Volume`). Nothing is created, mounted or changed.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

pub struct ShadowCopies;

const FIELDS: [&str; 34] = [
    "record",
    "id",
    "created",
    "device",
    "number",
    "volume",
    "drive",
    "set_id",
    "count",
    "provider_id",
    "provider",
    "state",
    "state_name",
    "originating_machine",
    "service_machine",
    "persistent",
    "client_accessible",
    "no_auto_release",
    "no_writers",
    "transportable",
    "not_surfaced",
    "hardware_assisted",
    "differential",
    "plex",
    "imported",
    "exposed_remotely",
    "exposed_locally",
    "exposed_name",
    "exposed_path",
    "storage_volume",
    "storage_drive",
    "used_space",
    "allocated_space",
    "max_space",
];

/// The provider built into Windows.
const SYSTEM_PROVIDER: &str = "b5946137-7b9f-4925-af80-51abd60b20d5";

impl LiveCollector for ShadowCopies {
    fn artifact_id(&self) -> &'static str {
        "volume_shadow_copies"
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
            let found = crate::win_shadow::shadow_copies().map_err(LiveError::Failed)?;
            Ok(entries(&found.copies, &found.storage, &found.volumes))
        }
        #[cfg(not(windows))]
        {
            Err(LiveError::Failed(
                "shadow copies are a Windows artifact".to_string(),
            ))
        }
    }
}

fn blank(record: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("record".into(), json!(record));
    entry
}

fn text(row: &Map<String, Value>, name: &str) -> Option<String> {
    let text = row.get(name)?.as_str()?.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// WMI gives a large number as text and a small one as a number.
fn number(row: &Map<String, Value>, name: &str) -> Option<u64> {
    match row.get(name)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn identifier(row: &Map<String, Value>, name: &str) -> Option<String> {
    text(row, name).map(|id| id.trim_matches(['{', '}']).to_ascii_lowercase())
}

/// WMI's own way of writing a time, `20240301010000.000000+060`: local
/// time, then how many minutes that is ahead of UTC. To UTC epoch ms.
pub(crate) fn wmi_time(text: &str) -> Option<i64> {
    let digits = text.get(..14)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let part = |from: usize, to: usize| digits[from..to].parse::<i64>().ok();
    let (year, month, day) = (part(0, 4)?, part(4, 6)?, part(6, 8)?);
    let (hour, minute, second) = (part(8, 10)?, part(10, 12)?, part(12, 14)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let rest = text.get(14..)?;
    let millis = rest
        .strip_prefix('.')
        .and_then(|r| r.get(..3))
        .and_then(|m| m.parse::<i64>().ok())
        .unwrap_or(0);
    let ahead = match rest.find(['+', '-']) {
        Some(at) => rest[at..].parse::<i64>().ok()?,
        None => 0,
    };
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some((((days * 24 + hour) * 60 + minute - ahead) * 60 + second) * 1000 + millis)
}

/// `\\?\Volume{…}\` out of whatever it is written inside: WMI names a
/// volume by a reference that doubles every backslash.
fn volume_of(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = lower.find("volume{")?;
    let end = start + text[start..].find('}')?;
    Some(format!(r"\\?\{}\", &text[start..=end]))
}

fn state_name(state: u64) -> String {
    match state {
        0 => "unknown",
        1 => "preparing",
        2 => "processing prepare",
        3 => "prepared",
        4 => "processing precommit",
        5 => "precommitted",
        6 => "processing commit",
        7 => "committed",
        8 => "processing postcommit",
        9 => "processing prefinalcommit",
        10 => "prefinalcommitted",
        11 => "processing postfinalcommit",
        12 => "created",
        13 => "aborted",
        14 => "deleted",
        other => return other.to_string(),
    }
    .to_string()
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn entries(
    copies: &[Map<String, Value>],
    storage: &[Map<String, Value>],
    volumes: &[Map<String, Value>],
) -> Vec<Value> {
    let drive = |volume: &Option<String>| -> Option<String> {
        let wanted = volume.as_ref()?.to_ascii_lowercase();
        volumes
            .iter()
            .find(|v| {
                text(v, "DeviceID")
                    .and_then(|id| volume_of(&id))
                    .is_some_and(|id| id.to_ascii_lowercase() == wanted)
            })
            .and_then(|v| text(v, "DriveLetter"))
    };
    let mut out = Vec::new();
    for copy in copies {
        let mut entry = blank("shadow copy");
        entry.insert("id".into(), json!(identifier(copy, "ID")));
        entry.insert(
            "created".into(),
            json!(text(copy, "InstallDate").and_then(|t| wmi_time(&t))),
        );
        let device = text(copy, "DeviceObject");
        let ordinal = device.as_ref().and_then(|d| {
            let digits = d.trim_end_matches(|c: char| !c.is_ascii_digit());
            let start = digits
                .rfind(|c: char| !c.is_ascii_digit())
                .map_or(0, |at| at + 1);
            digits[start..].parse::<u64>().ok()
        });
        entry.insert("device".into(), json!(device));
        entry.insert("number".into(), json!(ordinal));
        let volume = text(copy, "VolumeName");
        entry.insert("drive".into(), json!(drive(&volume)));
        entry.insert("volume".into(), json!(volume));
        entry.insert("set_id".into(), json!(identifier(copy, "SetID")));
        entry.insert("count".into(), json!(number(copy, "Count")));
        let provider = identifier(copy, "ProviderID");
        entry.insert(
            "provider".into(),
            json!(provider
                .as_deref()
                .filter(|id| *id == SYSTEM_PROVIDER)
                .map(|_| "Microsoft Software Shadow Copy provider 1.0")),
        );
        entry.insert("provider_id".into(), json!(provider));
        let state = number(copy, "State");
        entry.insert("state".into(), json!(state));
        entry.insert("state_name".into(), json!(state.map(state_name)));
        entry.insert(
            "originating_machine".into(),
            json!(text(copy, "OriginatingMachine")),
        );
        entry.insert(
            "service_machine".into(),
            json!(text(copy, "ServiceMachine")),
        );
        for (name, field) in [
            ("Persistent", "persistent"),
            ("ClientAccessible", "client_accessible"),
            ("NoAutoRelease", "no_auto_release"),
            ("NoWriters", "no_writers"),
            ("Transportable", "transportable"),
            ("NotSurfaced", "not_surfaced"),
            ("HardwareAssisted", "hardware_assisted"),
            ("Differential", "differential"),
            ("Plex", "plex"),
            ("Imported", "imported"),
            ("ExposedRemotely", "exposed_remotely"),
            ("ExposedLocally", "exposed_locally"),
        ] {
            entry.insert(field.into(), json!(copy.get(name).and_then(Value::as_bool)));
        }
        entry.insert("exposed_name".into(), json!(text(copy, "ExposedName")));
        entry.insert("exposed_path".into(), json!(text(copy, "ExposedPath")));
        out.push(entry);
    }
    // Oldest first, as they were made.
    out.sort_by_key(|entry| (entry["created"].as_i64(), entry["number"].as_u64()));

    let mut out: Vec<Value> = out.into_iter().map(Value::Object).collect();
    for row in storage {
        let mut entry = blank("storage");
        let volume = text(row, "Volume").and_then(|v| volume_of(&v));
        let kept = text(row, "DiffVolume").and_then(|v| volume_of(&v));
        entry.insert("drive".into(), json!(drive(&volume)));
        entry.insert("volume".into(), json!(volume));
        entry.insert("storage_drive".into(), json!(drive(&kept)));
        entry.insert("storage_volume".into(), json!(kept));
        entry.insert("used_space".into(), json!(number(row, "UsedSpace")));
        entry.insert(
            "allocated_space".into(),
            json!(number(row, "AllocatedSpace")),
        );
        entry.insert("max_space".into(), json!(number(row, "MaxSpace")));
        out.push(Value::Object(entry));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn each_copy_and_each_volumes_storage_is_an_entry() {
        let volume = r"\\?\Volume{11111111-2222-3333-4444-555555555555}\";
        let copies = [
            row(json!({
                "ID": "{AAAAAAAA-0000-0000-0000-000000000002}",
                "InstallDate": "20240302010000.500000+060",
                "DeviceObject": r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12",
                "VolumeName": volume,
                "SetID": "{BBBBBBBB-0000-0000-0000-000000000000}",
                "Count": 1,
                "ProviderID": "{B5946137-7B9F-4925-AF80-51ABD60B20D5}",
                "State": 12,
                "OriginatingMachine": "HOST",
                "ServiceMachine": "HOST",
                "Persistent": true,
                "ClientAccessible": true,
                "NoAutoRelease": true,
                "NoWriters": false,
                "Transportable": false,
                "NotSurfaced": false,
                "HardwareAssisted": false,
                "Differential": true,
                "Plex": false,
                "Imported": false,
                "ExposedRemotely": false,
                "ExposedLocally": false,
                "ExposedName": null,
                "ExposedPath": "",
            })),
            row(json!({
                "ID": "{AAAAAAAA-0000-0000-0000-000000000001}",
                "InstallDate": "20240301000000.000000-300",
                "DeviceObject": r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3",
                "VolumeName": volume,
                "ProviderID": "{CCCCCCCC-0000-0000-0000-000000000000}",
                "State": 99,
            })),
        ];
        let storage = [row(json!({
            "Volume": "Win32_Volume.DeviceID=\"\\\\\\\\?\\\\Volume{11111111-2222-3333-4444-555555555555}\\\\\"",
            "DiffVolume": "Win32_Volume.DeviceID=\"\\\\\\\\?\\\\Volume{99999999-2222-3333-4444-555555555555}\\\\\"",
            "UsedSpace": "5368709120",
            "AllocatedSpace": "6442450944",
            "MaxSpace": 10_737_418_240u64,
        }))];
        let volumes = [
            row(json!({ "DeviceID": volume, "DriveLetter": "C:" })),
            row(
                json!({ "DeviceID": r"\\?\Volume{99999999-2222-3333-4444-555555555555}\", "DriveLetter": null }),
            ),
        ];
        let entries = entries(&copies, &storage, &volumes);
        forensickle_parsers::assert_declared_fields("volume_shadow_copies", &FIELDS, &entries);
        assert_eq!(entries.len(), 3);

        // The older copy comes first, whatever order WMI gave them in.
        let first = &entries[0];
        assert_eq!(first["id"], "aaaaaaaa-0000-0000-0000-000000000001");
        // Midnight five hours behind UTC is 05:00 UTC.
        assert_eq!(first["created"], 1_709_269_200_000i64);
        assert_eq!(first["number"], 3);
        assert_eq!(first["provider"], Value::Null);
        assert_eq!(first["state_name"], "99");
        assert_eq!(first["persistent"], Value::Null);

        let second = &entries[1];
        assert_eq!(second["record"], "shadow copy");
        // 01:00 an hour ahead of UTC is midnight UTC.
        assert_eq!(second["created"], 1_709_337_600_500i64);
        assert_eq!(second["number"], 12);
        assert_eq!(second["volume"], volume);
        assert_eq!(second["drive"], "C:");
        assert_eq!(second["set_id"], "bbbbbbbb-0000-0000-0000-000000000000");
        assert_eq!(second["provider_id"], SYSTEM_PROVIDER);
        assert_eq!(
            second["provider"],
            "Microsoft Software Shadow Copy provider 1.0"
        );
        assert_eq!(second["state_name"], "created");
        assert_eq!(second["persistent"], true);
        assert_eq!(second["no_writers"], false);
        assert_eq!(second["exposed_path"], Value::Null);

        let kept = &entries[2];
        assert_eq!(kept["record"], "storage");
        assert_eq!(kept["volume"], volume);
        assert_eq!(kept["drive"], "C:");
        assert_eq!(
            kept["storage_volume"],
            r"\\?\Volume{99999999-2222-3333-4444-555555555555}\"
        );
        assert_eq!(kept["storage_drive"], Value::Null);
        assert_eq!(kept["used_space"], 5_368_709_120u64);
        assert_eq!(kept["allocated_space"], 6_442_450_944u64);
        assert_eq!(kept["max_space"], 10_737_418_240u64);
    }

    #[test]
    fn a_machine_with_none_has_no_entries_and_bad_times_are_left_out() {
        assert!(entries(&[], &[], &[]).is_empty());
        assert_eq!(wmi_time("not a time"), None);
        assert_eq!(wmi_time("20241301000000.000000+000"), None);
        assert_eq!(wmi_time("20240301000000"), Some(1_709_251_200_000));
        assert_eq!(volume_of("no volume here"), None);
    }
}
