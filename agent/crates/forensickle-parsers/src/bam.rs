//! Programs each user ran, from the Background Activity Moderator.
//!
//! Windows 10 (from version 1709) and Windows 11 keep, for each user, the
//! full path of every program that user ran and when it last ran. The
//! service that keeps it (`bam`) is there to manage what runs in the
//! background, and its record is a by-product, but it is one of the few
//! places that ties a program's execution to an account and a time. `dam`,
//! the Desktop Activity Moderator, keeps the same on machines that have it.
//!
//! The record is in the SYSTEM hive, under each control set's
//! `Services\bam\State\UserSettings\<SID>` (or, on the first builds that had
//! it, `Services\bam\UserSettings\<SID>`). Entries older than about a week
//! are dropped when the machine starts, so it is a recent record.
//!
//! A program is named by the volume it is on, not by a drive letter:
//! `\Device\HarddiskVolume3\Windows\System32\cmd.exe`. On the endpoint the
//! agent finds which drive that volume is and gives the path with its
//! letter in `path`, then looks the file up (the `on_disk_*` fields).
//! A packaged app is named by its package, and has no path.
//!
//! Fields:
//!   source, hive_state   the hive, and whether its logs had to be replayed
//!   control_set          which control set the entry is in
//!   current_control_set  true if that is the one the system was using
//!   service              bam or dam
//!   user_sid             the account that ran the program
//!   key_path             the key, from the hive's root
//!   key_last_write       when the account's key was last written
//!   program              the program, as stored
//!   path                 the same with a drive letter; filled in by the
//!                        agent on the endpoint
//!   last_run             when the program last ran, UTC epoch ms
//!   data_size            the size of the value's data; 24 bytes as a rule

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, filetime_ms, Key};
use crate::run_keys::{HiveKind, Place};
use crate::services::current_control_set;
use crate::{Endpoint, OnDisk, ParseError, Parser, SourceFile};

pub struct Bam;

const FIELDS: [&str; 22] = [
    "source",
    "hive_state",
    "control_set",
    "current_control_set",
    "service",
    "user_sid",
    "key_path",
    "key_last_write",
    "program",
    "path",
    "last_run",
    "data_size",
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
];

impl Parser for Bam {
    fn artifact_id(&self) -> &'static str {
        "bam"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn endpoint(&self) -> Endpoint {
        const PROGRAM: OnDisk = OnDisk {
            prefix: "on_disk",
            path: "path",
            modified: None,
            size: None,
            sha1: None,
            packages: false,
            hash_limit: None,
            size_low_32: false,
        };
        Endpoint {
            files: &[PROGRAM],
            volume_paths: &[("program", "path")],
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, hive) in &load_hives(sources)? {
            if Place::of(&source.original_path, None).kind != HiveKind::System {
                continue;
            }
            let malformed = |e: hive::HiveError| {
                ParseError::Malformed(format!("{}: {e}", source.original_path))
            };
            let current = current_control_set(hive);
            let mut sets: Vec<(u32, Key)> = Vec::new();
            for key in hive
                .root()
                .map_err(malformed)?
                .subkeys()
                .map_err(malformed)?
            {
                let number = key
                    .name()
                    .to_ascii_lowercase()
                    .strip_prefix("controlset")
                    .and_then(|n| n.parse::<u32>().ok());
                if let Some(number) = number {
                    sets.push((number, key));
                }
            }
            sets.sort_by_key(|(number, _)| *number);
            for (number, set) in sets {
                for service in ["bam", "dam"] {
                    for place in [r"State\UserSettings", "UserSettings"] {
                        let path = format!(r"Services\{service}\{place}");
                        let mut at = Some(set);
                        for part in path.split('\\') {
                            at = match at {
                                Some(key) => key.subkey(part).map_err(malformed)?,
                                None => None,
                            };
                        }
                        let Some(users) = at else { continue };
                        for user in users.subkeys().map_err(malformed)? {
                            let sid = user.name();
                            let key_path = format!(r"ControlSet{number:03}\{path}\{sid}");
                            for value in user.values().map_err(malformed)? {
                                // The key's own bookkeeping, not a program.
                                if value.data.len() < 8 || value.kind != 3 {
                                    continue;
                                }
                                let ticks = u64::from_le_bytes(value.data[..8].try_into().unwrap());
                                let mut entry = json!({
                                    "source": source.original_path,
                                    "hive_state": hive_state(hive),
                                    "control_set": number,
                                    "current_control_set": current.map(|c| c == number),
                                    "service": service,
                                    "user_sid": sid,
                                    "key_path": key_path,
                                    "key_last_write": user.last_write(),
                                    "program": value.name,
                                    "path": null,
                                    "last_run": (ticks != 0).then(|| filetime_ms(ticks)),
                                    "data_size": value.data.len(),
                                });
                                crate::blank_on_disk(entry.as_object_mut().unwrap());
                                entries.push(entry);
                            }
                        }
                    }
                }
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

    fn run(ticks: u64) -> Data<'static> {
        let mut data = vec![0u8; 24];
        data[..8].copy_from_slice(&ticks.to_le_bytes());
        Data::Raw(3, data)
    }

    #[test]
    fn each_program_an_account_ran_is_an_entry_with_when() {
        let mut b = Builder::new();
        let programs = [
            b.value(
                r"\Device\HarddiskVolume3\Windows\System32\cmd.exe",
                run(MARCH),
            ),
            b.value(
                "Microsoft.WindowsNotepad_8wekyb3d8bbwe",
                run(MARCH + 10_000_000),
            ),
            b.value("Version", Data::Dword(1)),
            b.value("SequenceNumber", Data::Dword(7)),
        ];
        let user = b.key("S-1-5-21-1-2-3-1001", MARCH, &programs, &[]);
        let settings = b.key("UserSettings", 0, &[], &[user]);
        let state = b.key("State", 0, &[], &[settings]);
        let bam = b.key("bam", 0, &[], &[state]);
        // The older place, in another control set.
        let old = [b.value(r"\Device\HarddiskVolume3\Tools\x.exe", run(MARCH))];
        let user = b.key("S-1-5-18", MARCH, &old, &[]);
        let settings = b.key("UserSettings", 0, &[], &[user]);
        let dam = b.key("dam", 0, &[], &[settings]);
        let services1 = b.key("Services", 0, &[], &[bam]);
        let services2 = b.key("Services", 0, &[], &[dam]);
        let set1 = b.key("ControlSet001", 0, &[], &[services1]);
        let set2 = b.key("ControlSet002", 0, &[], &[services2]);
        let current = [b.value("Current", Data::Dword(1))];
        let select = b.key("Select", 0, &current, &[]);
        let root = b.key("ROOT", 0, &[], &[set1, set2, select]);
        let source =
            SourceFile::from_bytes(r"C:\Windows\System32\config\SYSTEM", b.finish(root, 1, 1));

        let entries = Bam.parse(&[source]).unwrap();
        crate::assert_declared_fields("bam", &FIELDS, &entries);
        assert_eq!(
            entries.len(),
            3,
            "the key's own two values are not programs"
        );
        let cmd = &entries[0];
        assert_eq!(
            cmd["program"],
            r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"
        );
        assert_eq!(cmd["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(cmd["last_run"], MARCH_MS);
        assert_eq!(cmd["service"], "bam");
        assert_eq!(cmd["control_set"], 1);
        assert_eq!(cmd["current_control_set"], true);
        assert_eq!(
            cmd["key_path"],
            r"ControlSet001\Services\bam\State\UserSettings\S-1-5-21-1-2-3-1001"
        );
        assert_eq!(cmd["key_last_write"], MARCH_MS);
        assert_eq!(cmd["path"], Value::Null, "filled in on the endpoint");
        assert_eq!(entries[1]["last_run"], MARCH_MS + 1000);
        let old = &entries[2];
        assert_eq!(old["service"], "dam");
        assert_eq!(old["control_set"], 2);
        assert_eq!(old["current_control_set"], false);
        assert_eq!(
            old["key_path"],
            r"ControlSet002\Services\dam\UserSettings\S-1-5-18"
        );
    }
}
