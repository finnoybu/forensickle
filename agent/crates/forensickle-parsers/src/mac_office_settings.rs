//! The settings Microsoft Office keeps on a Mac.
//!
//! Office on a Mac keeps its settings as it does on Windows, as keys
//! and values in the shape of the registry, but in a database:
//! `MicrosoftRegistrationDB.reg` in the group container the Office
//! programs share. Among the settings are the documents each program
//! opened lately, the places it opened and saved them, the accounts
//! signed in and the add-ins loaded. Every value is given, with the
//! key it is under and when that key was last written, so nothing has
//! to be known of a setting before it can be found.
//!
//! `office_settings`: one entry for each value, and one for each key
//! that has none.
//!   source              the database
//!   key                 the key's path, its parts joined with `\`
//!   key_modified        when the key was last written, UTC epoch ms
//!   value_name          the value's name; empty for a key's default
//!   value_type          `REG_SZ`, `REG_BINARY`, `REG_DWORD`,
//!                       `REG_QWORD`, or the number of another type
//!   value               text as it is, a number as a number, bytes as
//!                       hex (the first 256, with the count where
//!                       there are more)
//!   error               a database that could not be read

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::hive::filetime_ms;
use crate::mac_databases::{blank, each_database};
use crate::sqlite::{Database, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "key",
    "key_modified",
    "value_name",
    "value_type",
    "value",
    "error",
];

/// The most keys a path is followed up through.
const DEEPEST: usize = 128;
/// The most bytes of a binary value that are given.
const MOST_BYTES: usize = 256;

/// A time written as the count Windows keeps, as a number or as the
/// eight bytes of one.
fn written(cell: Option<&Cell>) -> Option<i64> {
    let ticks = match cell? {
        Cell::Integer(ticks) => *ticks as u64,
        Cell::Blob(bytes) => u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?),
        _ => return None,
    };
    (ticks != 0 && ticks < 0x7fff_ffff_ffff_ffff).then(|| filetime_ms(ticks))
}

fn type_name(kind: Option<i64>) -> Value {
    match kind {
        Some(1) => json!("REG_SZ"),
        Some(2) => json!("REG_EXPAND_SZ"),
        Some(3) => json!("REG_BINARY"),
        Some(4) => json!("REG_DWORD"),
        Some(7) => json!("REG_MULTI_SZ"),
        Some(11) => json!("REG_QWORD"),
        Some(other) => json!(other.to_string()),
        None => Value::Null,
    }
}

fn value_of(cell: Option<&Cell>) -> Value {
    match cell {
        None | Some(Cell::Null) => Value::Null,
        Some(Cell::Integer(number)) => json!(number),
        Some(Cell::Real(number)) => json!(number),
        Some(Cell::Text(text)) => json!(text),
        Some(Cell::Blob(bytes)) => {
            let mut hex: String = bytes
                .iter()
                .take(MOST_BYTES)
                .map(|byte| format!("{byte:02X}"))
                .collect();
            if bytes.len() > MOST_BYTES {
                hex.push_str(&format!("... ({} bytes)", bytes.len()));
            }
            json!(hex)
        }
    }
}

fn read(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    if !database.has_table("HKEY_CURRENT_USER") {
        return Err("the database has no table of keys".into());
    }
    // Each key: the key above it, its name and when it was written.
    let mut keys: HashMap<i64, (Option<i64>, String, Option<i64>)> = HashMap::new();
    let mut order = Vec::new();
    database.rows("HKEY_CURRENT_USER", &mut |rowid, row| {
        let id = row.integer("node_id").unwrap_or(rowid);
        let name = row.string("name").unwrap_or_default();
        keys.insert(
            id,
            (
                row.integer("parent_id"),
                name,
                written(row.cell("write_time")),
            ),
        );
        order.push(id);
        Ok(())
    })?;
    let path = |id: i64| -> String {
        let mut parts: Vec<&str> = Vec::new();
        let mut next = Some(id);
        for _ in 0..DEEPEST {
            let Some((parent, name, _)) = next.and_then(|id| keys.get(&id)) else {
                break;
            };
            if !name.is_empty() {
                parts.push(name);
            }
            next = parent.filter(|parent| Some(*parent) != next);
        }
        parts.reverse();
        parts.join("\\")
    };
    let entry_of = |id: i64| {
        let mut entry = blank(source, FIELDS);
        entry.insert("key".into(), json!(path(id)));
        entry.insert(
            "key_modified".into(),
            json!(keys.get(&id).and_then(|key| key.2)),
        );
        entry
    };
    let mut with_values = std::collections::HashSet::new();
    if database.has_table("HKEY_CURRENT_USER_values") {
        database.rows("HKEY_CURRENT_USER_values", &mut |_, row| {
            let Some(id) = row.integer("node_id") else {
                return Ok(());
            };
            with_values.insert(id);
            let mut entry = entry_of(id);
            entry.insert(
                "value_name".into(),
                json!(row.string("name").unwrap_or_default()),
            );
            entry.insert("value_type".into(), type_name(row.integer("type")));
            entry.insert("value".into(), value_of(row.cell("value")));
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    for id in order.into_iter().filter(|id| !with_values.contains(id)) {
        entries.push(Value::Object(entry_of(id)));
    }
    Ok(())
}

pub struct OfficeSettings;

impl Parser for OfficeSettings {
    fn artifact_id(&self) -> &'static str {
        "office_settings"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, FIELDS, read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn t(text: &str) -> V {
        V::Text(text.to_string())
    }

    #[test]
    fn each_value_is_an_entry_under_its_keys_path() {
        // 2023-11-14 22:13:20 UTC, as the count Windows keeps.
        let ticks = (1_700_000_000u64 + 11_644_473_600) * 10_000_000;
        let when = V::Blob(ticks.to_le_bytes().to_vec());
        let made = database(&[
            (
                "HKEY_CURRENT_USER",
                "CREATE TABLE HKEY_CURRENT_USER (node_id INTEGER PRIMARY KEY, parent_id INTEGER, name TEXT, write_time BLOB)",
                vec![
                    (1, vec![V::Null, V::Integer(-1), t(""), V::Null]),
                    (2, vec![V::Null, V::Integer(1), t("Software"), V::Null]),
                    (3, vec![V::Null, V::Integer(2), t("Microsoft"), when.clone()]),
                    (4, vec![V::Null, V::Integer(3), t("Empty"), when]),
                ],
            ),
            (
                "HKEY_CURRENT_USER_values",
                "CREATE TABLE HKEY_CURRENT_USER_values (node_id INTEGER, name TEXT, type INTEGER, value BLOB)",
                vec![
                    (1, vec![V::Integer(3), t("LastFile"), V::Integer(1), t("/Users/ada/plan.docx")]),
                    (2, vec![V::Integer(3), t("Count"), V::Integer(4), V::Integer(7)]),
                    (3, vec![V::Integer(3), t("Raw"), V::Integer(3), V::Blob(vec![0xab; 300])]),
                ],
            ),
        ]);
        let place = "/Users/ada/Library/Group Containers/AB12.Office/MicrosoftRegistrationDB.reg";
        let entries = OfficeSettings
            .parse(&[SourceFile::from_bytes(place, made)])
            .unwrap();
        crate::assert_declared_fields("office_settings", OfficeSettings.fields(), &entries);
        // Three values, then the keys that hold none.
        assert_eq!(entries.len(), 6);
        let first = &entries[0];
        assert_eq!(
            (&first["key"], &first["value_name"]),
            (&json!("Software\\Microsoft"), &json!("LastFile"))
        );
        assert_eq!(
            (&first["value_type"], &first["value"]),
            (&json!("REG_SZ"), &json!("/Users/ada/plan.docx"))
        );
        assert_eq!(
            (&first["key_modified"], &first["username"]),
            (&json!(1_700_000_000_000_i64), &json!("ada"))
        );
        assert_eq!(
            (&entries[1]["value_type"], &entries[1]["value"]),
            (&json!("REG_DWORD"), &json!(7))
        );
        let raw = entries[2]["value"].as_str().unwrap();
        assert!(raw.starts_with("ABAB") && raw.ends_with("... (300 bytes)"));
        assert_eq!(
            (&entries[5]["key"], &entries[5]["value_name"]),
            (&json!("Software\\Microsoft\\Empty"), &Value::Null)
        );
        assert_eq!(entries[4]["key_modified"], Value::Null);
    }

    #[test]
    fn a_database_of_another_kind_is_said_to_be() {
        let other = database(&[(
            "things",
            "CREATE TABLE things (a INTEGER)",
            vec![(1, vec![V::Integer(1)])],
        )]);
        let entries = OfficeSettings
            .parse(&[SourceFile::from_bytes("/Users/ada/x.reg", other)])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("no table of keys"));
    }
}
