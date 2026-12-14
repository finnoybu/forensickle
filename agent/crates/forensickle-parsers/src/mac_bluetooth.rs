//! The Bluetooth devices a Mac knows, from the two databases its
//! Bluetooth service keeps: the devices paired with it, and the others
//! it has seen or connected to.
//!
//! One entry for each device:
//!   record            `paired` or `seen`
//!   uuid              the identifier macOS gave the device
//!   device_name, name_origin
//!                     its name, and the number macOS keeps for where
//!                     the name came from
//!   address_type, address
//!                     `Public` for the address a device is made with,
//!                     `Random` for one it makes up; and the address
//!   resolved_address  the made address behind a made-up one, where
//!                     macOS worked it out
//!   last_seen, last_connection
//!                     as the numbers macOS keeps. They are small, and
//!                     not times since 1970: they seem to count seconds
//!                     from a start of the machine, so they are given
//!                     as they are
//!   tags, icloud_identifier
//!   properties        what else is kept for the device, as written

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_databases::each_database;
use crate::mac_policy_db::{tabled, As, Table};
use crate::sqlite::{Database, Row};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record",
    "uuid",
    "device_name",
    "name_origin",
    "address_type",
    "address",
    "resolved_address",
    "last_seen",
    "last_connection",
    "tags",
    "icloud_identifier",
    "properties",
    "error",
];

const DEVICE: &[(&str, &str, As)] = &[
    ("Uuid", "uuid", As::Text),
    ("Name", "device_name", As::Text),
    ("NameOrigin", "name_origin", As::Whole),
    ("ResolvedAddress", "resolved_address", As::Text),
    ("LastSeenTime", "last_seen", As::Whole),
    ("LastConnectionTime", "last_connection", As::Whole),
    ("Tags", "tags", As::Text),
    ("iCloudIdentifier", "icloud_identifier", As::Text),
];

const TABLES: &[Table] = &[
    Table {
        name: "PairedDevices",
        record: "paired",
        columns: DEVICE,
    },
    Table {
        name: "OtherDevices",
        record: "seen",
        columns: DEVICE,
    },
];

pub struct MacBluetooth;

impl MacBluetooth {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        let mut kept: HashMap<String, String> = HashMap::new();
        if database.has_table("CustomProperties") {
            database.rows("CustomProperties", &mut |_, row| {
                if let (Some(uuid), Some(json)) = (row.string("Uuid"), row.string("JSON")) {
                    kept.insert(uuid, json);
                }
                Ok(())
            })?;
        }
        let more = |_: &str, _: i64, row: &Row<'_>, entry: &mut Map<String, Value>| {
            // `Public AA:BB:CC:DD:EE:FF`: the kind of address, then it.
            let address = row.string("Address").unwrap_or_default();
            let (kind, address) = match address.split_once(' ') {
                Some((kind, address)) => (Some(kind), address),
                None => (None, address.as_str()),
            };
            entry.insert("address_type".into(), json!(kind));
            entry.insert(
                "address".into(),
                json!((!address.is_empty()).then_some(address)),
            );
            for field in [
                "device_name",
                "resolved_address",
                "tags",
                "icloud_identifier",
            ] {
                if entry[field] == "" {
                    entry.insert(field.into(), Value::Null);
                }
            }
            let properties = row.string("Uuid").and_then(|uuid| kept.get(&uuid));
            let read =
                properties.map(|text| serde_json::from_str(text).unwrap_or_else(|_| json!(text)));
            entry.insert("properties".into(), read.unwrap_or(Value::Null));
        };
        tabled(source, database, FIELDS, TABLES, &more, entries)
    }
}

impl Parser for MacBluetooth {
    fn artifact_id(&self) -> &'static str {
        "bluetooth_devices"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, FIELDS, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn text(text: &str) -> V {
        V::Text(text.to_string())
    }

    const COLUMNS: &str = "(Uuid TEXT, Name TEXT, NameOrigin INT, Address TEXT, ResolvedAddress TEXT, LastSeenTime INT, LastConnectionTime INT, GATTServiceChangeConfig INT, Tags TEXT, iCloudIdentifier TEXT)";

    #[test]
    fn a_device_is_an_entry_with_the_kind_of_its_address_apart() {
        let paired = database(&[
            (
                "PairedDevices",
                &format!("CREATE TABLE PairedDevices{COLUMNS}"),
                vec![(
                    1,
                    vec![
                        text("0A1B2C3D-0000-0000-0000-000000000001"),
                        text("Ada's Keyboard"),
                        V::Integer(1),
                        text("Public AA:BB:CC:00:11:22"),
                        text(""),
                        V::Integer(360),
                        V::Integer(420),
                        V::Integer(0),
                        text(""),
                        text(""),
                    ],
                )],
            ),
            (
                "CustomProperties",
                "CREATE TABLE CustomProperties (Uuid TEXT, JSON TEXT, UNIQUE(Uuid))",
                vec![(
                    1,
                    vec![
                        text("0A1B2C3D-0000-0000-0000-000000000001"),
                        text("{\"kind\":\"keyboard\"}"),
                    ],
                )],
            ),
        ]);
        let seen = database(&[(
            "OtherDevices",
            &format!("CREATE TABLE OtherDevices{COLUMNS}"),
            vec![(
                1,
                vec![
                    text("0A1B2C3D-0000-0000-0000-000000000002"),
                    V::Null,
                    V::Integer(0),
                    text("Random 4A:BB:CC:00:11:33"),
                    text("Public AA:BB:CC:00:11:44"),
                    V::Integer(9000),
                    V::Integer(0),
                    V::Integer(0),
                    V::Null,
                    V::Null,
                ],
            )],
        )]);
        let folder = "/Library/Bluetooth/com.apple.MobileBluetooth.ledevices";
        let entries = MacBluetooth
            .parse(&[
                SourceFile::from_bytes(format!("{folder}.paired.db"), paired),
                SourceFile::from_bytes(format!("{folder}.other.db"), seen),
                SourceFile::from_bytes(format!("{folder}.bad.db"), b"no".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("bluetooth_devices", MacBluetooth.fields(), &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(
            (&entries[0]["record"], &entries[0]["device_name"]),
            (&json!("paired"), &json!("Ada's Keyboard"))
        );
        assert_eq!(
            (&entries[0]["address_type"], &entries[0]["address"]),
            (&json!("Public"), &json!("AA:BB:CC:00:11:22"))
        );
        assert_eq!(
            (&entries[0]["last_seen"], &entries[0]["last_connection"]),
            (&json!(360), &json!(420))
        );
        assert_eq!(entries[0]["resolved_address"], Value::Null);
        assert_eq!(entries[0]["properties"], json!({"kind": "keyboard"}));
        assert_eq!(
            (&entries[1]["record"], &entries[1]["device_name"]),
            (&json!("seen"), &Value::Null)
        );
        assert_eq!(
            (&entries[1]["address_type"], &entries[1]["resolved_address"]),
            (&json!("Random"), &json!("Public AA:BB:CC:00:11:44"))
        );
        assert_eq!(entries[1]["properties"], Value::Null);
        assert!(entries[2]["error"].is_string());
    }

    /// Reads the databases in the folder `FS_BLUETOOTH` names and prints
    /// counts: for looking at real ones by hand.
    #[test]
    #[ignore]
    fn real() {
        let folder = std::env::var("FS_BLUETOOTH").unwrap();
        let sources: Vec<SourceFile> = std::fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .filter_map(|item| {
                let name = item.file_name().to_string_lossy().into_owned();
                if !name.contains(".db") {
                    return None;
                }
                let bytes = std::fs::read(item.path()).ok()?;
                Some(SourceFile::from_bytes(
                    format!("/Library/Bluetooth/{name}"),
                    bytes,
                ))
            })
            .collect();
        let entries = MacBluetooth.parse(&sources).unwrap();
        let count = |record: &str| entries.iter().filter(|e| e["record"] == record).count();
        let failed = entries.iter().filter(|e| !e["error"].is_null()).count();
        let named = entries
            .iter()
            .filter(|e| e["device_name"].is_string())
            .count();
        println!(
            "bluetooth: {} entries, {} paired, {} seen, {named} named, {failed} with an error",
            entries.len(),
            count("paired"),
            count("seen")
        );
    }
}
