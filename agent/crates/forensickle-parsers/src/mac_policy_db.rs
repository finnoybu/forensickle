//! The databases in which macOS keeps what it decided about programs:
//! what it looked at before letting one run, the kernel extensions
//! someone was asked to allow, Gatekeeper's rules, and the tickets of
//! programs Apple has checked. Each is a set of tables, and an entry is
//! a row of one of them; `record` says which.
//!
//! `exec_policy` (`ExecPolicy`), by `record`:
//! - `scan`: a program macOS assessed. `volume_uuid` and `object_id`
//!   say which file (the database does not keep its path), or
//!   `program_path` where it is kept by path. `bundle_id`, `cdhash`,
//!   `team_id` and `signing_id` say what it was; `policy_match`,
//!   `top_policy_match`, `malware_result` and `flags` what was found, as
//!   the numbers macOS keeps; `time` when it was assessed, `file_time`
//!   when the file was last changed, `revocation_checked` when its
//!   signature was last asked about, `last_used`, and `miss_count` with
//!   `last_miss` for how often the answer had to be worked out again.
//! - `provenance`: a program macOS noted the origin of, at
//!   `program_path`, with `link` to the row it came from.
//! - `measurement`: a program whose signature was measured:
//!   `file_identifier`, `bundle_version`, `executable_hash`,
//!   `file_size`, `file_time`, `is_signed`, `is_valid`, `is_library`,
//!   `is_used`, `is_quarantined`, `responsible_file_identifier`, and
//!   `measured` for when it was reported.
//! - `scan_target`: a file waiting to be measured, with
//!   `responsible_path` for the program that loaded it, `deferrals`,
//!   and `measured`.
//! - `malware_block`, `gatekeeper_override`, `script_override`: a time
//!   something was refused as malware or let past Gatekeeper by a
//!   person, with the `cdhash` or `executable_hash` where one is kept.
//! - `setting`: a `name` and its `value`.
//!
//! `kext_policy` (`KextPolicy`), by `record`: `load` (a kernel extension
//! that was loaded: `kext_path`, `boot_uuid`, `first_seen`, `last_seen`),
//! `policy` and `managed_policy` (one someone or a management profile
//! `allowed` or refused, by `team_id` and `bundle_id`), `alert` (a
//! developer the person was warned about), `setting`.
//!
//! `gatekeeper_rules` (`SystemPolicy`), by `record`: `rule` (what may be
//! done: `operation` is `execute`, `install` or `open`; `requirement`
//! says of what code; `allow`, `disabled`, `priority`, `label`,
//! `expires`, `user` and `remarks`), `object` (a file a rule was applied
//! to, by `hash`, with `object_path` and the `rule_id` that governs
//! it), `feature` (a `name` and `value` of the database itself).
//!
//! `notarization_tickets` (`Tickets`): a ticket by its `hash`, with
//! when it was stored (`time`), last looked up (`last_access`), and the
//! hashes of the code it covers (`hashes`, with `hash_count`).

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_databases::{blank, each_database};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

/// How a column's value is given.
#[derive(Clone, Copy)]
pub(crate) enum As {
    Text,
    Whole,
    Flag,
    /// Seconds since 1970; nothing for zero or less.
    Seconds,
    /// Days by the Julian count; nothing for the far day that means never.
    Julian,
    /// Bytes, or text, as hexadecimal.
    Hex,
}

/// A table, what its rows are called, and each column with the field it
/// fills.
pub(crate) struct Table {
    pub(crate) name: &'static str,
    pub(crate) record: &'static str,
    pub(crate) columns: &'static [(&'static str, &'static str, As)],
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn given(row: &Row<'_>, column: &str, how: As) -> Value {
    match how {
        As::Text => json!(row.string(column)),
        As::Whole => json!(row.integer(column)),
        As::Flag => json!(row.integer(column).map(|flag| flag != 0)),
        As::Seconds => json!(row
            .integer(column)
            .filter(|seconds| *seconds > 0)
            .map(|seconds| seconds.saturating_mul(1000))),
        As::Julian => match row.cell(column) {
            Some(Cell::Real(days)) => json!(julian(*days)),
            Some(Cell::Integer(days)) => json!(julian(*days as f64)),
            _ => Value::Null,
        },
        As::Hex => match row.cell(column) {
            Some(Cell::Blob(bytes)) => json!(hex(bytes)),
            Some(Cell::Text(text)) => json!(text),
            _ => Value::Null,
        },
    }
}

/// A Julian day as UTC epoch milliseconds.
fn julian(days: f64) -> Option<i64> {
    (days > 0.0 && days < 4_000_000.0).then(|| ((days - 2_440_587.5) * 86_400_000.0).round() as i64)
}

/// An entry for each row of each table that is there. `more` may add to
/// an entry what its columns alone do not say.
pub(crate) fn tabled(
    source: &SourceFile,
    database: &Database<'_>,
    fields: &[&str],
    tables: &[Table],
    more: &dyn Fn(&str, i64, &Row<'_>, &mut Map<String, Value>),
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    for table in tables {
        if !database.has_table(table.name) {
            continue;
        }
        database.rows(table.name, &mut |rowid, row| {
            let mut entry = blank(source, fields);
            entry.insert("record".into(), json!(table.record));
            for (column, field, how) in table.columns {
                entry.insert((*field).into(), given(row, column, *how));
            }
            more(table.record, rowid, row, &mut entry);
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    Ok(())
}

const SETTINGS: Table = Table {
    name: "settings",
    record: "setting",
    columns: &[("name", "name", As::Text), ("value", "value", As::Text)],
};

const EXEC_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record",
    "time",
    "program_path",
    "responsible_path",
    "bundle_id",
    "bundle_version",
    "team_id",
    "signing_id",
    "cdhash",
    "executable_hash",
    "file_identifier",
    "responsible_file_identifier",
    "volume_uuid",
    "object_id",
    "fs_type",
    "policy_match",
    "top_policy_match",
    "malware_result",
    "flags",
    "matched_rule",
    "scan_version",
    "file_time",
    "file_size",
    "revocation_checked",
    "last_used",
    "miss_count",
    "last_miss",
    "is_signed",
    "is_valid",
    "is_library",
    "is_used",
    "is_quarantined",
    "measured",
    "deferrals",
    "link",
    "name",
    "value",
    "error",
];

const SCAN: &[(&str, &str, As)] = &[
    ("volume_uuid", "volume_uuid", As::Text),
    ("object_id", "object_id", As::Whole),
    ("fs_type_name", "fs_type", As::Text),
    ("bundle_id", "bundle_id", As::Text),
    ("cdhash", "cdhash", As::Hex),
    ("team_identifier", "team_id", As::Text),
    ("signing_identifier", "signing_id", As::Text),
    ("policy_match", "policy_match", As::Whole),
    ("top_policy_match", "top_policy_match", As::Whole),
    ("malware_result", "malware_result", As::Whole),
    ("flags", "flags", As::Whole),
    ("matched_rule_name", "matched_rule", As::Text),
    ("scan_version", "scan_version", As::Whole),
    ("mod_time", "file_time", As::Seconds),
    ("timestamp", "time", As::Seconds),
    ("revocation_check_time", "revocation_checked", As::Seconds),
    ("last_used_time", "last_used", As::Seconds),
];

const EXEC_TABLES: &[Table] = &[
    Table {
        name: "policy_scan_cache",
        record: "scan",
        columns: SCAN,
    },
    Table {
        name: "policy_scan_cache_by_path",
        record: "scan_by_path",
        columns: SCAN,
    },
    Table {
        name: "provenance_tracking",
        record: "provenance",
        columns: &[
            ("url", "program_path", As::Text),
            ("bundle_id", "bundle_id", As::Text),
            ("cdhash", "cdhash", As::Hex),
            ("team_identifier", "team_id", As::Text),
            ("signing_identifier", "signing_id", As::Text),
            ("flags", "flags", As::Whole),
            ("timestamp", "time", As::Seconds),
            ("link_pk", "link", As::Whole),
        ],
    },
    Table {
        name: "executable_measurements_v2",
        record: "measurement",
        columns: &[
            ("is_signed", "is_signed", As::Flag),
            ("file_identifier", "file_identifier", As::Text),
            ("bundle_identifier", "bundle_id", As::Text),
            ("bundle_version", "bundle_version", As::Text),
            ("team_identifier", "team_id", As::Text),
            ("signing_identifier", "signing_id", As::Text),
            ("cdhash", "cdhash", As::Hex),
            ("main_executable_hash", "executable_hash", As::Hex),
            ("executable_timestamp", "file_time", As::Seconds),
            ("file_size", "file_size", As::Whole),
            ("is_library", "is_library", As::Flag),
            ("is_used", "is_used", As::Flag),
            (
                "responsible_file_identifier",
                "responsible_file_identifier",
                As::Text,
            ),
            ("is_valid", "is_valid", As::Flag),
            ("is_quarantined", "is_quarantined", As::Flag),
            ("timestamp", "time", As::Seconds),
            ("reported_timestamp", "measured", As::Seconds),
        ],
    },
    Table {
        name: "scan_targets_v2",
        record: "scan_target",
        columns: &[
            ("path", "program_path", As::Text),
            ("responsible_path", "responsible_path", As::Text),
            ("is_library", "is_library", As::Flag),
            ("is_used", "is_used", As::Flag),
            ("timestamp", "time", As::Seconds),
            ("measured_timestamp", "measured", As::Seconds),
            ("deferral_count", "deferrals", As::Whole),
        ],
    },
    Table {
        name: "historic_malware_blocks",
        record: "malware_block",
        columns: &[
            ("timestamp", "time", As::Seconds),
            ("cdhash", "cdhash", As::Hex),
        ],
    },
    Table {
        name: "historic_gk_overrides",
        record: "gatekeeper_override",
        columns: &[("timestamp", "time", As::Seconds)],
    },
    Table {
        name: "script_overrides",
        record: "script_override",
        columns: &[
            ("timestamp", "time", As::Seconds),
            ("script_hash", "executable_hash", As::Hex),
        ],
    },
    SETTINGS,
];

pub struct ExecPolicy;

impl ExecPolicy {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        // How often each scan's answer was not at hand, by the scan's row.
        let misses = |table: &str| -> Result<HashMap<i64, (Option<i64>, Value)>, String> {
            let mut found = HashMap::new();
            if database.has_table(table) {
                database.rows(table, &mut |_, row| {
                    if let Some(scan) = row.integer("for_entry") {
                        let last = given(row, "last_miss", As::Seconds);
                        found.insert(scan, (row.integer("miss_count"), last));
                    }
                    Ok(())
                })?;
            }
            Ok(found)
        };
        let by_object = misses("policy_cache_meta")?;
        let by_path = misses("policy_cache_by_path_meta")?;
        let more = |record: &str, rowid: i64, row: &Row<'_>, entry: &mut Map<String, Value>| {
            let missed = match record {
                "scan" => &by_object,
                "scan_by_path" => &by_path,
                _ => return,
            };
            if let Some((count, last)) = missed.get(&row.integer("pk").unwrap_or(rowid)) {
                entry.insert("miss_count".into(), json!(count));
                entry.insert("last_miss".into(), last.clone());
            }
            if record == "scan_by_path" {
                let mount = row.string("mount_point").unwrap_or_default();
                let rest = row.string("mount_relative_path").unwrap_or_default();
                let path = format!(
                    "{}/{}",
                    mount.trim_end_matches('/'),
                    rest.trim_start_matches('/')
                );
                entry.insert("program_path".into(), json!(path));
                entry.insert("record".into(), json!("scan"));
            }
        };
        tabled(source, database, EXEC_FIELDS, EXEC_TABLES, &more, entries)
    }
}

impl Parser for ExecPolicy {
    fn artifact_id(&self) -> &'static str {
        "exec_policy"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        EXEC_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, EXEC_FIELDS, Self::read)
    }
}

const KEXT_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record",
    "kext_path",
    "team_id",
    "bundle_id",
    "developer_name",
    "allowed",
    "flags",
    "cdhash",
    "boot_uuid",
    "first_seen",
    "last_seen",
    "payload_uuid",
    "name",
    "value",
    "error",
];

const KEXT_TABLES: &[Table] = &[
    Table {
        name: "kext_load_history_v3",
        record: "load",
        columns: &[
            ("path", "kext_path", As::Text),
            ("team_id", "team_id", As::Text),
            ("bundle_id", "bundle_id", As::Text),
            ("boot_uuid", "boot_uuid", As::Text),
            ("created_at", "first_seen", As::Text),
            ("last_seen", "last_seen", As::Text),
            ("flags", "flags", As::Whole),
            ("cdhash", "cdhash", As::Hex),
        ],
    },
    Table {
        name: "kext_policy",
        record: "policy",
        columns: &[
            ("team_id", "team_id", As::Text),
            ("bundle_id", "bundle_id", As::Text),
            ("allowed", "allowed", As::Flag),
            ("developer_name", "developer_name", As::Text),
            ("flags", "flags", As::Whole),
        ],
    },
    Table {
        name: "kext_policy_mdm",
        record: "managed_policy",
        columns: &[
            ("team_id", "team_id", As::Text),
            ("bundle_id", "bundle_id", As::Text),
            ("allowed", "allowed", As::Flag),
            ("payload_uuid", "payload_uuid", As::Text),
        ],
    },
    Table {
        name: "deprecation_alert_history",
        record: "alert",
        columns: &[
            ("developer_name", "developer_name", As::Text),
            ("created_at", "first_seen", As::Text),
            ("last_alert", "last_seen", As::Text),
        ],
    },
    SETTINGS,
];

pub struct KextPolicy;

impl KextPolicy {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        tabled(
            source,
            database,
            KEXT_FIELDS,
            KEXT_TABLES,
            &|_, _, _, _| {},
            entries,
        )
    }
}

impl Parser for KextPolicy {
    fn artifact_id(&self) -> &'static str {
        "kext_policy"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        KEXT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, KEXT_FIELDS, Self::read)
    }
}

const GATEKEEPER_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record",
    "rule_id",
    "operation",
    "allow",
    "disabled",
    "requirement",
    "label",
    "priority",
    "expires",
    "flags",
    "filter_unsigned",
    "created",
    "modified",
    "user",
    "remarks",
    "hash",
    "object_path",
    "name",
    "value",
    "error",
];

const GATEKEEPER_TABLES: &[Table] = &[
    Table {
        name: "authority",
        record: "rule",
        columns: &[
            ("id", "rule_id", As::Whole),
            ("requirement", "requirement", As::Text),
            ("allow", "allow", As::Flag),
            ("disabled", "disabled", As::Flag),
            ("label", "label", As::Text),
            ("expires", "expires", As::Julian),
            ("flags", "flags", As::Whole),
            ("filter_unsigned", "filter_unsigned", As::Text),
            ("ctime", "created", As::Julian),
            ("mtime", "modified", As::Julian),
            ("user", "user", As::Text),
            ("remarks", "remarks", As::Text),
        ],
    },
    Table {
        name: "object",
        record: "object",
        columns: &[
            ("authority", "rule_id", As::Whole),
            ("hash", "hash", As::Hex),
            ("allow", "allow", As::Flag),
            ("expires", "expires", As::Julian),
            ("path", "object_path", As::Text),
            ("ctime", "created", As::Julian),
            ("mtime", "modified", As::Julian),
            ("remarks", "remarks", As::Text),
        ],
    },
    Table {
        name: "feature",
        record: "feature",
        columns: &[
            ("name", "name", As::Text),
            ("value", "value", As::Text),
            ("remarks", "remarks", As::Text),
        ],
    },
];

pub struct GatekeeperRules;

impl GatekeeperRules {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        let more = |record: &str, rowid: i64, row: &Row<'_>, entry: &mut Map<String, Value>| {
            if record == "feature" {
                return;
            }
            let operation = row.integer("type").map(|kind| match kind {
                1 => "execute".to_string(),
                2 => "install".to_string(),
                3 => "open".to_string(),
                other => other.to_string(),
            });
            entry.insert("operation".into(), json!(operation));
            if record == "rule" {
                if entry["rule_id"].is_null() {
                    entry.insert("rule_id".into(), json!(rowid));
                }
                let priority = match row.cell("priority") {
                    Some(Cell::Real(priority)) => json!(priority),
                    Some(Cell::Integer(priority)) => json!(priority),
                    _ => Value::Null,
                };
                entry.insert("priority".into(), priority);
            }
        };
        tabled(
            source,
            database,
            GATEKEEPER_FIELDS,
            GATEKEEPER_TABLES,
            &more,
            entries,
        )
    }
}

impl Parser for GatekeeperRules {
    fn artifact_id(&self) -> &'static str {
        "gatekeeper_rules"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        GATEKEEPER_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, GATEKEEPER_FIELDS, Self::read)
    }
}

const TICKET_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record",
    "ticket_id",
    "hash",
    "hash_type",
    "time",
    "last_access",
    "flags",
    "hash_count",
    "hashes",
    "name",
    "value",
    "error",
];

const TICKET_TABLES: &[Table] = &[
    Table {
        name: "tickets",
        record: "ticket",
        columns: &[
            ("id", "ticket_id", As::Whole),
            ("hash", "hash", As::Hex),
            ("hash_type", "hash_type", As::Whole),
            ("timestamp", "time", As::Seconds),
            ("last_access", "last_access", As::Seconds),
            ("flags", "flags", As::Whole),
        ],
    },
    SETTINGS,
];

pub struct NotarizationTickets;

impl NotarizationTickets {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        let mut covered: HashMap<i64, Vec<String>> = HashMap::new();
        if database.has_table("hashes") {
            database.rows("hashes", &mut |_, row| {
                if let (Some(ticket), Some(hash)) = (row.integer("ticket_id"), row.blob("hash")) {
                    covered.entry(ticket).or_default().push(hex(hash));
                }
                Ok(())
            })?;
        }
        let more = |record: &str, rowid: i64, row: &Row<'_>, entry: &mut Map<String, Value>| {
            if record != "ticket" {
                return;
            }
            let id = row.integer("id").unwrap_or(rowid);
            entry.insert("ticket_id".into(), json!(id));
            let hashes = covered.get(&id).cloned().unwrap_or_default();
            entry.insert("hash_count".into(), json!(hashes.len()));
            entry.insert("hashes".into(), json!(hashes));
        };
        tabled(
            source,
            database,
            TICKET_FIELDS,
            TICKET_TABLES,
            &more,
            entries,
        )
    }
}

impl Parser for NotarizationTickets {
    fn artifact_id(&self) -> &'static str {
        "notarization_tickets"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        TICKET_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, TICKET_FIELDS, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    const MARCH_MS: i64 = 1_709_251_200_000;
    const MARCH: i64 = MARCH_MS / 1000;
    /// The same moment by the Julian count of days.
    const MARCH_JULIAN: f64 = 2_460_370.5;

    fn text(text: &str) -> V {
        V::Text(text.to_string())
    }

    fn of<'a>(entries: &'a [Value], record: &str) -> Vec<&'a Value> {
        entries.iter().filter(|e| e["record"] == record).collect()
    }

    #[test]
    fn what_macos_assessed_measured_and_noted_are_entries_of_their_kind() {
        let raw = database(&[
            (
                "policy_scan_cache",
                "CREATE TABLE policy_scan_cache (pk INTEGER PRIMARY KEY AUTOINCREMENT, volume_uuid TEXT NOT NULL, object_id INTEGER, fs_type_name TEXT NOT NULL, bundle_id TEXT NOT NULL, cdhash TEXT, team_identifier TEXT, signing_identifier TEXT, policy_match INTEGER, malware_result INTEGER, flags INTEGER, mod_time INTEGER, timestamp INTEGER NOT NULL, revocation_check_time INTEGER, scan_version INTEGER, top_policy_match INTEGER, matched_rule_name TEXT)",
                vec![(7, vec![V::Null, text("0A1B2C3D-0000-0000-0000-000000000001"), V::Integer(9001), text("apfs"), text("com.example.notes"), text("aa11"), text("ABCDE12345"), text("com.example.notes"), V::Integer(9), V::Integer(0), V::Integer(512), V::Integer(-62_135_769_600), V::Integer(MARCH), V::Integer(MARCH + 5), V::Integer(3), V::Integer(7), V::Null])],
            ),
            (
                "policy_cache_meta",
                "CREATE TABLE policy_cache_meta (meta_id INTEGER PRIMARY KEY AUTOINCREMENT, miss_count INTEGER NOT NULL, last_miss INTEGER NOT NULL, for_entry INTEGER NOT NULL UNIQUE)",
                vec![(1, vec![V::Null, V::Integer(4), V::Integer(MARCH + 9), V::Integer(7)])],
            ),
            (
                "policy_scan_cache_by_path",
                "CREATE TABLE policy_scan_cache_by_path (pk INTEGER PRIMARY KEY AUTOINCREMENT, mount_point TEXT NOT NULL, mount_relative_path NOT NULL, fs_type_name NOT NULL, bundle_id TEXT NOT NULL, cdhash TEXT, timestamp INTEGER NOT NULL, last_used_time INTEGER)",
                vec![(1, vec![V::Null, text("/Volumes/Stick"), text("Tools/run.app"), text("exfat"), text("NOT_A_BUNDLE"), V::Null, V::Integer(MARCH), V::Integer(MARCH + 1)])],
            ),
            (
                "provenance_tracking",
                "CREATE TABLE provenance_tracking (pk INTEGER PRIMARY KEY, url TEXT NOT NULL, bundle_id TEXT, cdhash TEXT, team_identifier TEXT, signing_identifier TEXT, flags INTEGER, timestamp INTEGER NOT NULL, link_pk INTEGER)",
                vec![(1, vec![V::Null, text("/Users/ada/Downloads/tool"), text("NOT_A_BUNDLE"), text("bb22"), V::Null, text("tool"), V::Integer(2), V::Integer(MARCH), V::Integer(12)])],
            ),
            (
                "executable_measurements_v2",
                "CREATE TABLE executable_measurements_v2 (is_signed INTEGER, file_identifier TEXT NOT NULL, bundle_identifier TEXT, bundle_version TEXT, team_identifier TEXT, signing_identifier TEXT, cdhash TEXT NOT NULL, main_executable_hash TEXT, executable_timestamp INTEGER, file_size INTEGER, is_library INTEGER, is_used INTEGER, responsible_file_identifier TEXT, is_valid INTEGER, is_quarantined INTEGER, timestamp INTEGER NOT NULL, reported_timestamp INTEGER)",
                vec![(1, vec![V::Integer(1), text("vfile"), text("com.example.notes"), text("2.1"), text("ABCDE12345"), text("com.example.notes"), text("aa11"), text("cc33"), V::Integer(MARCH - 100), V::Integer(4096), V::Integer(0), V::Integer(1), text("vparent"), V::Integer(1), V::Integer(1), V::Integer(MARCH), V::Integer(MARCH + 2)])],
            ),
            (
                "historic_malware_blocks",
                "CREATE TABLE historic_malware_blocks (pk INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL, cdhash TEXT UNIQUE)",
                vec![(1, vec![V::Null, V::Integer(MARCH), text("dd44")])],
            ),
            (
                "settings",
                "CREATE TABLE settings (name TEXT, value TEXT, PRIMARY KEY (name))",
                vec![(1, vec![text("developerMode"), text("0")])],
            ),
        ]);
        let entries = ExecPolicy
            .parse(&[
                SourceFile::from_bytes("/var/db/SystemPolicyConfiguration/ExecPolicy", raw),
                SourceFile::from_bytes(
                    "/var/db/SystemPolicyConfiguration/ExecPolicy",
                    b"no".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("exec_policy", ExecPolicy.fields(), &entries);
        let scans = of(&entries, "scan");
        assert_eq!(scans.len(), 2);
        assert_eq!(scans[0]["object_id"], 9001);
        assert_eq!(scans[0]["bundle_id"], "com.example.notes");
        assert_eq!(
            (&scans[0]["policy_match"], &scans[0]["top_policy_match"]),
            (&json!(9), &json!(7))
        );
        assert_eq!(scans[0]["time"], MARCH_MS);
        assert_eq!(scans[0]["file_time"], Value::Null);
        assert_eq!(scans[0]["revocation_checked"], MARCH_MS + 5000);
        assert_eq!(
            (&scans[0]["miss_count"], &scans[0]["last_miss"]),
            (&json!(4), &json!(MARCH_MS + 9000))
        );
        assert_eq!(scans[1]["program_path"], "/Volumes/Stick/Tools/run.app");
        assert_eq!(scans[1]["last_used"], MARCH_MS + 1000);
        assert_eq!(scans[1]["miss_count"], Value::Null);
        let noted = of(&entries, "provenance");
        assert_eq!(noted[0]["program_path"], "/Users/ada/Downloads/tool");
        assert_eq!(
            (&noted[0]["cdhash"], &noted[0]["link"]),
            (&json!("bb22"), &json!(12))
        );
        let measured = of(&entries, "measurement");
        assert_eq!(measured[0]["executable_hash"], "cc33");
        assert_eq!(measured[0]["file_time"], MARCH_MS - 100_000);
        assert_eq!(
            (&measured[0]["is_library"], &measured[0]["is_quarantined"]),
            (&json!(false), &json!(true))
        );
        assert_eq!(measured[0]["measured"], MARCH_MS + 2000);
        assert_eq!(of(&entries, "malware_block")[0]["cdhash"], "dd44");
        assert_eq!(of(&entries, "setting")[0]["name"], "developerMode");
        assert!(entries.last().unwrap()["error"].is_string());
    }

    #[test]
    fn a_kernel_extension_is_an_entry_where_it_loaded_and_where_it_was_allowed() {
        let raw = database(&[
            (
                "kext_load_history_v3",
                "CREATE TABLE kext_load_history_v3 (path TEXT PRIMARY KEY, team_id TEXT, bundle_id TEXT, boot_uuid TEXT, created_at TEXT, last_seen TEXT, flags INTEGER, cdhash TEXT)",
                vec![(1, vec![text("/Library/Extensions/Driver.kext"), text("ABCDE12345"), text("com.example.driver"), text("0A1B"), text("2024-03-01 00:00:00"), text("2024-03-02 00:00:00"), V::Integer(1), text("aa11")])],
            ),
            (
                "kext_policy",
                "CREATE TABLE kext_policy (team_id TEXT, bundle_id TEXT, allowed BOOLEAN, developer_name TEXT, flags INTEGER, PRIMARY KEY (team_id, bundle_id))",
                vec![(1, vec![text("ABCDE12345"), text("com.example.driver"), V::Integer(1), text("Example Ltd"), V::Integer(8)])],
            ),
            (
                "kext_policy_mdm",
                "CREATE TABLE kext_policy_mdm (team_id TEXT, bundle_id TEXT, allowed BOOLEAN, payload_uuid TEXT, PRIMARY KEY (team_id, bundle_id))",
                vec![(1, vec![text("ABCDE12345"), text("com.example.other"), V::Integer(0), text("0A1B2C3D")])],
            ),
        ]);
        let entries = KextPolicy
            .parse(&[SourceFile::from_bytes(
                "/var/db/SystemPolicyConfiguration/KextPolicy",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("kext_policy", KextPolicy.fields(), &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["record"], "load");
        assert_eq!(entries[0]["kext_path"], "/Library/Extensions/Driver.kext");
        assert_eq!(
            (&entries[0]["first_seen"], &entries[0]["last_seen"]),
            (&json!("2024-03-01 00:00:00"), &json!("2024-03-02 00:00:00"))
        );
        assert_eq!(entries[1]["record"], "policy");
        assert_eq!(
            (&entries[1]["allowed"], &entries[1]["developer_name"]),
            (&json!(true), &json!("Example Ltd"))
        );
        assert_eq!(entries[2]["record"], "managed_policy");
        assert_eq!(
            (&entries[2]["allowed"], &entries[2]["payload_uuid"]),
            (&json!(false), &json!("0A1B2C3D"))
        );
    }

    #[test]
    fn a_gatekeeper_rule_says_what_may_be_done_and_who_added_it() {
        let raw = database(&[
            (
                "authority",
                "CREATE TABLE authority (id INTEGER PRIMARY KEY AUTOINCREMENT, version INTEGER NOT NULL, type INTEGER NOT NULL, requirement TEXT NULL, allow INTEGER NOT NULL, disabled INTEGER NOT NULL, expires FLOAT NOT NULL, priority REAL NOT NULL, label TEXT NULL, filter_unsigned TEXT NULL, flags INTEGER NOT NULL, ctime FLOAT NOT NULL, mtime FLOAT NOT NULL, user TEXT NULL, remarks TEXT NULL)",
                vec![
                    (1, vec![V::Null, V::Integer(1), V::Integer(1), text("anchor apple generic"), V::Integer(1), V::Integer(0), V::Real(5_000_000.0), V::Real(-1.0), text("Developer ID"), V::Null, V::Integer(2), V::Real(MARCH_JULIAN), V::Real(MARCH_JULIAN + 1.0), V::Null, V::Null]),
                    (2, vec![V::Null, V::Integer(1), V::Integer(3), text("cdhash H\"aa11\""), V::Integer(1), V::Integer(1), V::Real(MARCH_JULIAN + 30.0), V::Real(20.0), text("ada's exception"), V::Null, V::Integer(0), V::Real(MARCH_JULIAN), V::Real(MARCH_JULIAN), text("ada"), text("/Users/ada/Downloads/tool")]),
                ],
            ),
            (
                "object",
                "CREATE TABLE object (id INTEGER PRIMARY KEY, type INTEGER NOT NULL, hash CDHASH NOT NULL, allow INTEGER NOT NULL, expires FLOAT NOT NULL, authority INTEGER NOT NULL, path TEXT NULL, ctime FLOAT NOT NULL, mtime FLOAT NOT NULL, remarks TEXT NULL)",
                vec![(1, vec![V::Null, V::Integer(1), V::Blob(vec![0xaa, 0x11]), V::Integer(0), V::Real(5_000_000.0), V::Integer(2), text("/Users/ada/Downloads/tool"), V::Real(MARCH_JULIAN), V::Real(MARCH_JULIAN), V::Null])],
            ),
            (
                "feature",
                "CREATE TABLE feature (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, value TEXT NULL, remarks TEXT NULL)",
                vec![(1, vec![V::Null, text("gke"), text("true"), text("managed by the system")])],
            ),
        ]);
        let entries = GatekeeperRules
            .parse(&[SourceFile::from_bytes(
                "/var/db/SystemPolicyConfiguration/SystemPolicy",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("gatekeeper_rules", GatekeeperRules.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(
            (&entries[0]["rule_id"], &entries[0]["operation"]),
            (&json!(1), &json!("execute"))
        );
        assert_eq!(entries[0]["requirement"], "anchor apple generic");
        assert_eq!(
            (&entries[0]["allow"], &entries[0]["disabled"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(entries[0]["expires"], Value::Null);
        assert_eq!(entries[0]["priority"], -1.0);
        assert_eq!(entries[0]["created"], MARCH_MS);
        assert_eq!(entries[0]["modified"], MARCH_MS + 86_400_000);
        assert_eq!(
            (&entries[1]["operation"], &entries[1]["user"]),
            (&json!("open"), &json!("ada"))
        );
        assert_eq!(entries[1]["disabled"], true);
        assert_eq!(entries[1]["expires"], MARCH_MS + 30 * 86_400_000);
        assert_eq!(entries[2]["record"], "object");
        assert_eq!(
            (&entries[2]["hash"], &entries[2]["rule_id"]),
            (&json!("aa11"), &json!(2))
        );
        assert_eq!(
            (&entries[2]["allow"], &entries[2]["operation"]),
            (&json!(false), &json!("execute"))
        );
        assert_eq!(entries[2]["object_path"], "/Users/ada/Downloads/tool");
        assert_eq!(
            (&entries[3]["record"], &entries[3]["name"]),
            (&json!("feature"), &json!("gke"))
        );
    }

    #[test]
    fn a_ticket_names_the_hashes_of_the_code_it_covers() {
        let raw = database(&[
            (
                "tickets",
                "CREATE TABLE tickets (id INTEGER PRIMARY KEY AUTOINCREMENT, hash BLOB, hash_type INTEGER, timestamp INTEGER, flags INTEGER, last_access INTEGER)",
                vec![
                    (1, vec![V::Null, V::Blob(vec![0xaa, 0x11]), V::Integer(2), V::Integer(MARCH), V::Integer(0), V::Integer(MARCH + 60)]),
                    (2, vec![V::Null, V::Blob(vec![0xbb]), V::Integer(1), V::Integer(MARCH), V::Integer(0), V::Null]),
                ],
            ),
            (
                "hashes",
                "CREATE TABLE hashes (id INTEGER PRIMARY KEY AUTOINCREMENT, hash BLOB, hash_type INTEGER, ticket_id INTEGER)",
                vec![
                    (1, vec![V::Null, V::Blob(vec![0x01]), V::Integer(2), V::Integer(1)]),
                    (2, vec![V::Null, V::Blob(vec![0x02, 0xff]), V::Integer(2), V::Integer(1)]),
                ],
            ),
        ]);
        let entries = NotarizationTickets
            .parse(&[SourceFile::from_bytes(
                "/var/db/SystemPolicyConfiguration/Tickets",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields(
            "notarization_tickets",
            NotarizationTickets.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(
            (&entries[0]["ticket_id"], &entries[0]["hash"]),
            (&json!(1), &json!("aa11"))
        );
        assert_eq!(
            (&entries[0]["time"], &entries[0]["last_access"]),
            (&json!(MARCH_MS), &json!(MARCH_MS + 60_000))
        );
        assert_eq!(entries[0]["hashes"], json!(["01", "02ff"]));
        assert_eq!(entries[0]["hash_count"], 2);
        assert_eq!(
            (&entries[1]["hash_count"], &entries[1]["last_access"]),
            (&json!(0), &Value::Null)
        );
    }

    /// Reads the four databases from the folder `FS_POLICY` names and
    /// prints counts: for looking at real ones by hand.
    #[test]
    #[ignore]
    fn real() {
        let folder = std::env::var("FS_POLICY").unwrap();
        let run = |name: &str, parser: &dyn Parser| {
            let mut sources = Vec::new();
            for ending in ["", "-wal", "-shm"] {
                let path = format!("{folder}/{name}{ending}");
                if let Ok(bytes) = std::fs::read(&path) {
                    sources.push(SourceFile::from_bytes(
                        format!("/var/db/SystemPolicyConfiguration/{name}{ending}"),
                        bytes,
                    ));
                }
            }
            let entries = parser.parse(&sources).unwrap();
            let mut seen = std::collections::BTreeMap::new();
            for entry in &entries {
                *seen
                    .entry(entry["record"].as_str().unwrap_or("-").to_string())
                    .or_insert(0) += 1;
            }
            let failed: Vec<_> = entries.iter().filter_map(|e| e["error"].as_str()).collect();
            println!(
                "{name}: {} entries {seen:?} errors {failed:?}",
                entries.len()
            );
            for field in parser.fields() {
                let filled = entries.iter().filter(|e| !e[*field].is_null()).count();
                if filled == 0 {
                    println!("  never filled: {field}");
                }
            }
        };
        run("ExecPolicy", &ExecPolicy);
        run("KextPolicy", &KextPolicy);
        run("SystemPolicy", &GatekeeperRules);
        run("Tickets", &NotarizationTickets);
    }
}
