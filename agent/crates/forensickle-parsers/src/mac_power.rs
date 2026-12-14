//! The power log: what a Mac was doing, as the service that accounts
//! for its energy wrote it down.
//!
//! `powerlogd` keeps a database of what used power and when, at
//! `/private/var/db/powerlog/Library/BatteryLife/CurrentPowerlog.PLSQL`,
//! and turns it over every day or so into `Archives`, compressed. It is
//! there to explain a battery, and because of that it holds, for about a
//! week, things few other places do: every program started and ended,
//! which application was in front, each sleep and wake with why, and
//! how much each program sent and received.
//!
//! The database has hundreds of tables and they change with the
//! version of macOS. The ones read are named below; each row is one
//! entry, with the columns every table shares put in fields of their
//! own and the rest kept by the names the system gives them.
//!
//! `power_log`:
//!   record              which kind of row:
//!     `process_start`, `process_exit`
//!     `app_lifecycle`       an application launched, hidden, ended
//!     `frontmost_app`       the application in front changed
//!     `app_info`            what the system knew of an application
//!     `power_state`         sleep and wake
//!     `user_idle`
//!     `power_assertion`     a program asked that the Mac stay awake
//!     `network_use`         bytes a program sent and received
//!     `network_connection`
//!     `network_wake`, `wifi_wake`   the network woke the Mac
//!     `wifi_power`, `remote_control_session`
//!     `bluetooth_paired`, `bluetooth_connected`, `bluetooth_state`
//!     `camera`, `audio_device`, `display`, `display_port`,
//!     `secondary_display`
//!     `location_client`     a program used the Mac's location
//!     `time_zone`
//!     `time_offset`         by how much the log's clock was off
//!   table, row_id       where the row is
//!   time                UTC epoch ms. The log stamps rows by a clock
//!                       of its own and notes how far that is from
//!                       the system's; the difference is added
//!   time_end            for a row about a stretch of time
//!   time_offset_seconds the difference that was added
//!   process, pid, bundle_id, name
//!   event               the row's `Event` or `Action`, a number whose
//!                       meaning is the system's own and is not told
//!   values              the row's other columns
//!   error               a database that could not be read

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_databases::{blank, each_database};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record",
    "table",
    "row_id",
    "time",
    "time_end",
    "time_offset_seconds",
    "process",
    "pid",
    "bundle_id",
    "name",
    "event",
    "values",
    "error",
];

/// The tables read, and what a row of each is called.
const TABLES: [(&str, &str); 25] = [
    ("PLStorageOperator_EventForward_TimeOffset", "time_offset"),
    (
        "PLProcessMonitorAgent_EventForward_ProcessID",
        "process_start",
    ),
    (
        "PLProcessMonitorAgent_EventPoint_ProcessExit",
        "process_exit",
    ),
    (
        "PLApplicationAgent_EventForward_AppLifecycle",
        "app_lifecycle",
    ),
    (
        "PLApplicationAgent_EventForward_FrontmostApp",
        "frontmost_app",
    ),
    ("PLApplicationAgent_EventNone_AppInfo", "app_info"),
    ("PLSleepWakeAgent_EventForward_PowerState", "power_state"),
    ("PLSleepWakeAgent_EventForward_UserIdle", "user_idle"),
    (
        "PLPowerAssertionAgent_EventForward_Assertion",
        "power_assertion",
    ),
    (
        "PLProcessNetworkAgent_EventInterval_UsageDiff",
        "network_use",
    ),
    (
        "PLProcessNetworkAgent_EventPoint_Connection",
        "network_connection",
    ),
    ("PLNetworkAgent_EventPoint_Wake", "network_wake"),
    ("PLWifiAgent_EventPoint_Wake", "wifi_wake"),
    ("PLWifiAgent_EventForward_PowerState", "wifi_power"),
    (
        "PLWifiAgent_EventPoint_RemoteControlSession",
        "remote_control_session",
    ),
    (
        "PLBluetoothAgent_EventForward_PairedDevices",
        "bluetooth_paired",
    ),
    (
        "PLBluetoothAgent_EventInterval_ConnectedDevices",
        "bluetooth_connected",
    ),
    (
        "PLBluetoothAgent_EventForward_DeviceState",
        "bluetooth_state",
    ),
    ("PLCameraAgent_EventForward_Camera", "camera"),
    ("PLAudioAgent_EventForward_AudioDevice", "audio_device"),
    ("PLDisplayAgent_EventForward_Display", "display"),
    ("PLPeripheralAgent_EventForward_DisplayPort", "display_port"),
    (
        "PLXPCAgent_EventForward_SecondaryDisplay",
        "secondary_display",
    ),
    (
        "PLLocationAgent_EventForward_ClientStatus",
        "location_client",
    ),
    ("PLLocaleAgent_EventForward_TimeZone", "time_zone"),
];

const WAKE_REASONS: &str = "PLSleepWakeAgent_EventForward_PowerState_Array_DriverWakeReason";

fn seconds(cell: Option<&Cell>) -> Option<f64> {
    match cell? {
        Cell::Real(seconds) => Some(*seconds),
        Cell::Integer(seconds) => Some(*seconds as f64),
        _ => None,
    }
}

fn plain(cell: &Cell) -> Value {
    match cell {
        Cell::Null => Value::Null,
        Cell::Integer(number) => json!(number),
        Cell::Real(number) => json!(number),
        Cell::Text(text) => json!(text),
        Cell::Blob(bytes) => json!(format!("({} bytes)", bytes.len())),
    }
}

pub struct PowerLog;

impl PowerLog {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        // When the log's clock was found to be off, and by how much.
        let mut offsets: Vec<(f64, f64)> = Vec::new();
        if database.has_table(TABLES[0].0) {
            database.rows(TABLES[0].0, &mut |_, row| {
                if let (Some(at), Some(off)) =
                    (seconds(row.cell("timestamp")), seconds(row.cell("system")))
                {
                    offsets.push((at, off));
                }
                Ok(())
            })?;
            offsets.sort_by(|a, b| a.0.total_cmp(&b.0));
        }
        // The one in force at a time is the last found before it, or
        // the first there is for a row older than any.
        let offset_at = |at: f64| -> Option<f64> {
            let before = offsets.partition_point(|(found, _)| *found <= at);
            offsets.get(before.saturating_sub(1)).map(|(_, off)| *off)
        };
        let mut reasons: std::collections::HashMap<i64, Vec<i64>> =
            std::collections::HashMap::new();
        if database.has_table(WAKE_REASONS) {
            database.rows(WAKE_REASONS, &mut |_, row| {
                if let (Some(of), Some(reason)) = (row.integer("FK_ID"), row.integer("value")) {
                    reasons.entry(of).or_default().push(reason);
                }
                Ok(())
            })?;
        }
        for (table, record) in TABLES {
            if !database.has_table(table) {
                continue;
            }
            database.rows(table, &mut |row_id, row: &Row<'_>| {
                let mut entry = blank(source, FIELDS);
                entry.insert("record".into(), json!(record));
                entry.insert("table".into(), json!(table));
                entry.insert("row_id".into(), json!(row_id));
                let stamped = seconds(row.cell("timestamp"));
                let off = stamped
                    .and_then(offset_at)
                    .filter(|_| record != "time_offset");
                let time = |at: f64| ((at + off.unwrap_or(0.0)) * 1000.0).round() as i64;
                entry.insert("time".into(), json!(stamped.map(time)));
                entry.insert("time_offset_seconds".into(), json!(off));
                let mut values = Map::new();
                let names: Vec<String> = row.columns().map(str::to_string).collect();
                for column in names {
                    let Some(cell) = row.cell(&column) else {
                        continue;
                    };
                    let field = match column.to_ascii_lowercase().as_str() {
                        "id" | "timestamp" => continue,
                        "timestampend" => {
                            entry.insert("time_end".into(), json!(seconds(Some(cell)).map(time)));
                            continue;
                        }
                        "processname" => "process",
                        "pid" => "pid",
                        "bundleid" | "bundlename" => "bundle_id",
                        "name" | "assertname" => "name",
                        "event" | "action" => "event",
                        _ => {
                            if !matches!(cell, Cell::Null) {
                                values.insert(column, plain(cell));
                            }
                            continue;
                        }
                    };
                    if entry[field].is_null() {
                        entry.insert(field.into(), plain(cell));
                    } else if !matches!(cell, Cell::Null) {
                        values.insert(column, plain(cell));
                    }
                }
                if let Some(found) = reasons.get(&row_id).filter(|_| record == "power_state") {
                    values.insert("DriverWakeReasons".into(), json!(found));
                }
                if !values.is_empty() {
                    entry.insert("values".into(), Value::Object(values));
                }
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        Ok(())
    }
}

impl Parser for PowerLog {
    fn artifact_id(&self) -> &'static str {
        "power_log"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // An older part of the log is the same database, compressed.
        let mut opened: Vec<SourceFile> = Vec::new();
        let mut refused: Vec<Value> = Vec::new();
        for source in sources {
            if !source.original_path.ends_with(".gz") {
                opened.push(source.clone());
                continue;
            }
            let mut whole = Vec::new();
            match flate2::read::MultiGzDecoder::new(&bytes_of(source)?[..]).read_to_end(&mut whole)
            {
                Ok(_) => {
                    let mut part = SourceFile::from_bytes(source.original_path.clone(), whole);
                    part.user_sid = source.user_sid.clone();
                    opened.push(part);
                }
                Err(why) => {
                    let mut entry = blank(source, FIELDS);
                    entry.insert(
                        "error".into(),
                        json!(format!("its gzip compression could not be undone: {why}")),
                    );
                    refused.push(Value::Object(entry));
                }
            }
        }
        let mut entries = each_database(&opened, FIELDS, Self::read)?;
        entries.extend(refused);
        Ok(entries)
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

    fn made() -> Vec<u8> {
        let n = V::Null;
        database(&[
            (
                "PLStorageOperator_EventForward_TimeOffset",
                "CREATE TABLE PLStorageOperator_EventForward_TimeOffset (ID INTEGER PRIMARY KEY, timestamp REAL, baseband REAL, kernel REAL, system REAL)",
                vec![
                    (1, vec![n.clone(), V::Real(1_700_000_000.0), n.clone(), V::Real(1.0), V::Real(10.0)]),
                    (2, vec![n.clone(), V::Real(1_700_000_500.0), n.clone(), V::Real(1.0), V::Real(-2.5)]),
                ],
            ),
            (
                "PLProcessMonitorAgent_EventPoint_ProcessExit",
                "CREATE TABLE PLProcessMonitorAgent_EventPoint_ProcessExit (ID INTEGER PRIMARY KEY, timestamp REAL, PID INTEGER, ProcessName TEXT, ReasonCode INTEGER, ReasonNamespace INTEGER)",
                vec![(7, vec![n.clone(), V::Real(1_700_000_100.5), V::Integer(321), t("helper"), V::Integer(9), n.clone()])],
            ),
            (
                "PLSleepWakeAgent_EventForward_PowerState",
                "CREATE TABLE PLSleepWakeAgent_EventForward_PowerState (ID INTEGER PRIMARY KEY, timestamp REAL, Event INTEGER, State INTEGER, UUID TEXT)",
                vec![(3, vec![n.clone(), V::Real(1_700_000_600.0), V::Integer(2), V::Integer(1), t("AB-12")])],
            ),
            (
                "PLSleepWakeAgent_EventForward_PowerState_Array_DriverWakeReason",
                "CREATE TABLE PLSleepWakeAgent_EventForward_PowerState_Array_DriverWakeReason (ID INTEGER PRIMARY KEY, FK_ID INTEGER, value INTEGER)",
                vec![(1, vec![n.clone(), V::Integer(3), V::Integer(64)]), (2, vec![n.clone(), V::Integer(3), V::Integer(8)])],
            ),
            (
                "PLProcessNetworkAgent_EventInterval_UsageDiff",
                "CREATE TABLE PLProcessNetworkAgent_EventInterval_UsageDiff (ID INTEGER PRIMARY KEY, timestamp REAL, BundleName TEXT, ProcessName TEXT, WifiIn INTEGER, WifiOut INTEGER, timestampEnd REAL)",
                vec![(1, vec![n.clone(), V::Real(1_699_999_000.0), t("org.example.sync"), t("syncd"), V::Integer(5000), V::Integer(700), V::Real(1_699_999_060.0)])],
            ),
            ("Unread_Table", "CREATE TABLE Unread_Table (ID INTEGER PRIMARY KEY, timestamp REAL)", vec![(1, vec![n.clone(), V::Real(1.0)])]),
        ])
    }

    #[test]
    fn the_rows_of_the_tables_read_are_entries_with_the_clock_put_right() {
        use std::io::Write;
        let place = "/private/var/db/powerlog/Library/BatteryLife/CurrentPowerlog.PLSQL";
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        packed.write_all(&made()).unwrap();
        let entries = PowerLog
            .parse(&[
                SourceFile::from_bytes(place, made()),
                SourceFile::from_bytes(
                    "/x/Archives/powerlog_2024-03-01_AB.PLSQL.gz",
                    packed.finish().unwrap(),
                ),
                SourceFile::from_bytes("/x/Archives/bad.PLSQL.gz", b"not gzip".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("power_log", PowerLog.fields(), &entries);
        assert_eq!(entries.len(), 11);
        let of = |record: &str| {
            entries
                .iter()
                .find(|e| e["record"] == json!(record))
                .unwrap()
        };
        let exit = of("process_exit");
        assert_eq!(
            (&exit["process"], &exit["pid"], &exit["row_id"]),
            (&json!("helper"), &json!(321), &json!(7))
        );
        assert_eq!(
            (&exit["time"], &exit["time_offset_seconds"]),
            (&json!(1_700_000_110_500_i64), &json!(10.0))
        );
        assert_eq!(exit["values"], json!({"ReasonCode": 9}));
        let state = of("power_state");
        assert_eq!(
            (&state["time"], &state["event"]),
            (&json!(1_700_000_597_500_i64), &json!(2))
        );
        assert_eq!(
            state["values"],
            json!({"State": 1, "UUID": "AB-12", "DriverWakeReasons": [64, 8]})
        );
        let used = of("network_use");
        // Older than any difference found: the first there is.
        assert_eq!(
            (&used["time"], &used["time_end"]),
            (&json!(1_699_999_010_000_i64), &json!(1_699_999_070_000_i64))
        );
        assert_eq!(
            (&used["process"], &used["bundle_id"]),
            (&json!("syncd"), &json!("org.example.sync"))
        );
        assert_eq!(used["values"], json!({"WifiIn": 5000, "WifiOut": 700}));
        let off = of("time_offset");
        assert_eq!(
            (&off["time"], &off["time_offset_seconds"]),
            (&json!(1_700_000_000_000_i64), &Value::Null)
        );
        assert!(entries[10]["error"].as_str().unwrap().contains("gzip"));
    }

    /// Reads the databases in the folder `FS_POWER` names and prints counts.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_POWER") else {
            return;
        };
        let sources: Vec<SourceFile> = std::fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .filter(|file| file.path().to_string_lossy().contains("PLSQL"))
            .map(|file| {
                SourceFile::from_bytes(
                    file.path().to_string_lossy().into_owned(),
                    std::fs::read(file.path()).unwrap(),
                )
            })
            .collect();
        let entries = PowerLog.parse(&sources).unwrap();
        let mut records = std::collections::BTreeMap::new();
        for entry in &entries {
            *records
                .entry(entry["record"].as_str().unwrap_or("none").to_string())
                .or_insert(0) += 1;
        }
        let filled: Vec<String> = FIELDS
            .iter()
            .map(|field| {
                format!(
                    "{field} {}",
                    entries.iter().filter(|e| !e[*field].is_null()).count()
                )
            })
            .collect();
        println!(
            "power_log: {} entries {records:?}\n  {}",
            entries.len(),
            filled.join(", ")
        );
        let times: Vec<i64> = entries.iter().filter_map(|e| e["time"].as_i64()).collect();
        println!(
            "  time {:?} to {:?}",
            times.iter().min(),
            times.iter().max()
        );
        let offs: std::collections::BTreeSet<String> = entries
            .iter()
            .filter_map(|e| e["time_offset_seconds"].as_f64())
            .map(|o| format!("{o:.1}"))
            .collect();
        println!("  offsets {offs:?}");
    }
}
