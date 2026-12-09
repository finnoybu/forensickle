//! SRUM: Windows' own record of what each program used.
//!
//! The System Resource Usage Monitor notes, about once an hour and at
//! shutdown, how much each program used since it last noted: processor
//! time, bytes read and written, bytes sent and received on each network,
//! energy. It keeps about a month, per program and per user, in one ESE
//! database (`SRUDB.dat`). It was built to draw the charts in Task
//! Manager and Settings; for an investigation it shows that a program ran
//! under an account, when, for how long, and how much data it moved over
//! which network, long after the program itself is gone.
//!
//! The database has a table for each kind of thing recorded (each
//! "provider"), named with a GUID, and one table (`SruDbIdMapTable`) that
//! gives every program and every account a number; the other tables refer
//! to programs and accounts by that number. Each provider is an artifact
//! here:
//!
//!   srum                      what each program used: processor cycles,
//!                             time in the foreground, bytes read and
//!                             written
//!   srum_network_usage        bytes sent and received by each program on
//!                             each network interface
//!   srum_network_connections  when the machine was connected to which
//!                             network, and for how long
//!   srum_push_notifications   notifications delivered to each app
//!   srum_energy_usage         the battery's charge and capacity over time
//!   srum_app_timeline         how long each program was in use, in focus
//!                             and taking input, from Windows 10 1607
//!   srum_vfu                  a provider Microsoft has not documented,
//!                             with a start and an end time for a program
//!   srum_processor_time       processor time by program, on Windows 11
//!   srum_size_in_bytes        the size of each thing measured (a volume,
//!                             for one), on Windows 11
//!   srum_total_used           how much of each volume was in use
//!   srum_network_bytes        bytes in and out of each network adapter
//!   srum_other                every row of any other provider's table,
//!                             with its columns written out
//!
//! Entry fields all of them begin with:
//!   source              the database
//!   database_state      `clean`, or `dirty` if the database was copied
//!                       while Windows had changes still in its log files
//!   table               the provider's table
//!   id                  the row's number in the table
//!   timestamp           when the row was written: the end of the period
//!                       it covers
//!   app_id, app         the program: its number, and what the map says it
//!                       is (a path, a service's name, a packaged app, or
//!                       for the newer providers a volume or an adapter)
//!   app_description     the description in the program's file, and
//!   app_timestamp       when the file says it was built: Windows notes
//!                       both for a program it has no path for
//!   app_type            `application`, `service`, `packaged_app` or
//!                       `object`
//!   user_id, user_sid   the account: its number and its SID
//!   user_name           the name of the account's profile folder, from
//!                       the SOFTWARE hive
//! then the provider's own columns, under the names Windows gives them
//! written in lower case with underscores. Times are UTC epoch ms.
//! `interface_type` is the kind of network interface, from the number
//! Windows keeps in the interface's identifier (6 Ethernet, 71 Wi-Fi).
//! `profile_name` is the name of the Wi-Fi network a row's `l2_profile_id`
//! stands for, from the SOFTWARE hive.
//!
//! Windows keeps its newest rows in memory and in log files beside the
//! database until it next tidies up, so a database read while Windows runs
//! says `dirty` and can lack up to the last hour or so. The log files are
//! not read here.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::load_hives_of;
use crate::ese::{Database, Row, Value as Stored};
use crate::hive::{filetime_ms, Hive};
use crate::{ParseError, Parser, SourceFile};

/// How a column of a provider's table is reported.
#[derive(Clone, Copy)]
enum As {
    Number,
    /// Windows' count of 100 ns since 1601.
    FileTime,
    /// An interface's identifier: reported whole, and its kind beside it.
    Luid,
    /// A Wi-Fi network's number: reported, and its name beside it.
    Profile,
}

/// One provider: the artifact it is, its tables, and its own columns as
/// (field, column, how).
pub struct Srum {
    artifact: &'static str,
    tables: &'static [&'static str],
    columns: &'static [(&'static str, &'static str, As)],
    fields: &'static [&'static str],
}

const COMMON: [&str; 13] = [
    "source",
    "database_state",
    "table",
    "id",
    "timestamp",
    "app_id",
    "app",
    "app_description",
    "app_timestamp",
    "app_type",
    "user_id",
    "user_sid",
    "user_name",
];

/// The tables this reads by name; every other provider's goes to
/// `srum_other`.
const KNOWN: [&str; 12] = [
    "{DC3D3B50-BB90-5066-FA4E-A5F90DD8B677}",
    "{841A7317-3805-518B-C2EA-AD224CB4AF84}",
    "{17F4D97B-F26A-5E79-3A82-90040A47D13D}",
    "{EEE2F477-0659-5C47-EF03-6D6BEFD441B3}",
    "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}",
    "{973F5D5C-1D90-4944-BE8E-24B94231A174}",
    "{DD6636C4-8929-4683-974E-22C046A43763}",
    "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}",
    "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}",
    "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT",
    "{5C8CF1C7-7257-4F13-B223-970EF5939312}",
    "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}",
];

macro_rules! provider {
    ($name:ident, $artifact:literal, [$($table:literal),+], [$(($field:literal, $column:literal, $how:ident)),* $(,)?]) => {
        pub const $name: Srum = Srum {
            artifact: $artifact,
            tables: &[$($table),+],
            columns: &[$(($field, $column, As::$how)),*],
            fields: &[
                "source", "database_state", "table", "id", "timestamp", "app_id", "app",
                "app_description", "app_timestamp", "app_type", "user_id", "user_sid",
                "user_name", $($field,)* "error",
            ],
        };
    };
}

provider!(
    APP_RESOURCE_USAGE,
    "srum",
    ["{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"],
    [
        ("foreground_cycle_time", "ForegroundCycleTime", Number),
        ("background_cycle_time", "BackgroundCycleTime", Number),
        ("face_time", "FaceTime", Number),
        (
            "foreground_context_switches",
            "ForegroundContextSwitches",
            Number
        ),
        (
            "background_context_switches",
            "BackgroundContextSwitches",
            Number
        ),
        ("foreground_bytes_read", "ForegroundBytesRead", Number),
        ("foreground_bytes_written", "ForegroundBytesWritten", Number),
        (
            "foreground_num_read_operations",
            "ForegroundNumReadOperations",
            Number
        ),
        (
            "foreground_num_write_operations",
            "ForegroundNumWriteOperations",
            Number
        ),
        (
            "foreground_number_of_flushes",
            "ForegroundNumberOfFlushes",
            Number
        ),
        ("background_bytes_read", "BackgroundBytesRead", Number),
        ("background_bytes_written", "BackgroundBytesWritten", Number),
        (
            "background_num_read_operations",
            "BackgroundNumReadOperations",
            Number
        ),
        (
            "background_num_write_operations",
            "BackgroundNumWriteOperations",
            Number
        ),
        (
            "background_number_of_flushes",
            "BackgroundNumberOfFlushes",
            Number
        ),
    ]
);

provider!(
    NETWORK_USAGE,
    "srum_network_usage",
    ["{973F5D5C-1D90-4944-BE8E-24B94231A174}"],
    [
        ("interface_luid", "InterfaceLuid", Luid),
        ("interface_type", "", Number),
        ("l2_profile_id", "L2ProfileId", Profile),
        ("profile_name", "", Number),
        ("l2_profile_flags", "L2ProfileFlags", Number),
        ("bytes_sent", "BytesSent", Number),
        ("bytes_received", "BytesRecvd", Number),
    ]
);

provider!(
    NETWORK_CONNECTIONS,
    "srum_network_connections",
    ["{DD6636C4-8929-4683-974E-22C046A43763}"],
    [
        ("interface_luid", "InterfaceLuid", Luid),
        ("interface_type", "", Number),
        ("l2_profile_id", "L2ProfileId", Profile),
        ("profile_name", "", Number),
        ("l2_profile_flags", "L2ProfileFlags", Number),
        ("connected_time", "ConnectedTime", Number),
        ("connect_start_time", "ConnectStartTime", FileTime),
    ]
);

provider!(
    PUSH_NOTIFICATIONS,
    "srum_push_notifications",
    ["{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}"],
    [
        ("notification_type", "NotificationType", Number),
        ("payload_size", "PayloadSize", Number),
        ("network_type", "NetworkType", Number),
    ]
);

provider!(
    ENERGY_USAGE,
    "srum_energy_usage",
    [
        "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}",
        "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT"
    ],
    [
        ("event_timestamp", "EventTimestamp", FileTime),
        ("state_transition", "StateTransition", Number),
        ("designed_capacity", "DesignedCapacity", Number),
        ("full_charged_capacity", "FullChargedCapacity", Number),
        ("charge_level", "ChargeLevel", Number),
        ("cycle_count", "CycleCount", Number),
        ("configuration_hash", "ConfigurationHash", Number),
        ("active_ac_time", "ActiveAcTime", Number),
        ("cs_ac_time", "CsAcTime", Number),
        ("active_dc_time", "ActiveDcTime", Number),
        ("cs_dc_time", "CsDcTime", Number),
        ("active_discharge_time", "ActiveDischargeTime", Number),
        ("cs_discharge_time", "CsDischargeTime", Number),
        ("active_energy", "ActiveEnergy", Number),
        ("cs_energy", "CsEnergy", Number),
    ]
);

provider!(
    APP_TIMELINE,
    "srum_app_timeline",
    ["{5C8CF1C7-7257-4F13-B223-970EF5939312}"],
    [
        ("end_time", "EndTime", FileTime),
        ("duration_ms", "DurationMS", Number),
        ("span_ms", "SpanMS", Number),
        ("flags", "Flags", Number),
        ("in_focus_s", "InFocusS", Number),
        ("psm_foreground_s", "PSMForegroundS", Number),
        ("user_input_s", "UserInputS", Number),
        ("keyboard_input_s", "KeyboardInputS", Number),
        ("mouse_input_s", "MouseInputS", Number),
        ("display_required_s", "DisplayRequiredS", Number),
        ("audio_in_s", "AudioInS", Number),
        ("audio_out_s", "AudioOutS", Number),
        ("comp_rendered_s", "CompRenderedS", Number),
        ("comp_dirtied_s", "CompDirtiedS", Number),
        ("comp_propagated_s", "CompPropagatedS", Number),
        ("cycles", "Cycles", Number),
        ("cycles_breakdown", "CyclesBreakdown", Number),
        ("cycles_attr", "CyclesAttr", Number),
        ("cycles_wob", "CyclesWOB", Number),
        ("disk_raw", "DiskRaw", Number),
        ("network_tail_raw", "NetworkTailRaw", Number),
        ("network_bytes_raw", "NetworkBytesRaw", Number),
        ("mbb_tail_raw", "MBBTailRaw", Number),
        ("mbb_bytes_raw", "MBBBytesRaw", Number),
    ]
);

provider!(
    VFU,
    "srum_vfu",
    ["{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}"],
    [
        ("flags", "Flags", Number),
        ("start_time", "StartTime", FileTime),
        ("end_time", "EndTime", FileTime),
    ]
);

provider!(
    PROCESSOR_TIME,
    "srum_processor_time",
    ["{DC3D3B50-BB90-5066-FA4E-A5F90DD8B677}"],
    [("processor_time", "ProcessorTime", Number)]
);

provider!(
    SIZE_IN_BYTES,
    "srum_size_in_bytes",
    ["{841A7317-3805-518B-C2EA-AD224CB4AF84}"],
    [("size_in_bytes", "SizeInBytes", Number)]
);

provider!(
    TOTAL_USED,
    "srum_total_used",
    ["{17F4D97B-F26A-5E79-3A82-90040A47D13D}"],
    [("total", "Total", Number), ("used", "Used", Number)]
);

provider!(
    NETWORK_BYTES,
    "srum_network_bytes",
    ["{EEE2F477-0659-5C47-EF03-6D6BEFD441B3}"],
    [
        ("bytes_in_bound", "BytesInBound", Number),
        ("bytes_out_bound", "BytesOutBound", Number),
        ("bytes_total", "BytesTotal", Number),
    ]
);

/// Every other provider's rows, with whatever columns they have.
pub const OTHER: Srum = Srum {
    artifact: "srum_other",
    tables: &[],
    columns: &[],
    fields: &[
        "source",
        "database_state",
        "table",
        "id",
        "timestamp",
        "app_id",
        "app",
        "app_description",
        "app_timestamp",
        "app_type",
        "user_id",
        "user_sid",
        "user_name",
        "values",
        "error",
    ],
};

/// A SID as Windows stores one: a revision, a count, an authority and the
/// count of numbers after it.
pub(crate) fn sid(blob: &[u8]) -> Option<String> {
    let count = *blob.get(1)? as usize;
    let authority = blob
        .get(2..8)?
        .iter()
        .fold(0u64, |all, b| (all << 8) | *b as u64);
    let mut out = format!("S-{}-{authority}", blob[0]);
    for index in 0..count {
        let at = 8 + index * 4;
        let part = u32::from_le_bytes(blob.get(at..at + 4)?.try_into().ok()?);
        out.push_str(&format!("-{part}"));
    }
    Some(out)
}

fn wide(blob: &[u8]) -> String {
    let units: Vec<u16> = blob
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_matches('\0')
        .to_string()
}

/// A program as the map names it.
struct App {
    name: String,
    description: Option<String>,
    /// When its file says it was built, UTC epoch ms.
    built: Option<i64>,
    kind: i64,
}

/// What a number in the other tables stands for.
enum Mapped {
    App(App),
    User(String),
}

/// `2021/11/16:19:18:00` as UTC epoch ms.
pub(crate) fn built_ms(text: &str) -> Option<i64> {
    let (date, time) = text.split_once(':')?;
    let mut date = date.split('/').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (date.next()??, date.next()??, date.next()??);
    let mut time = time.split(':').map(|part| part.parse::<i64>().ok());
    let (hour, minute, second) = (time.next()??, time.next()??, time.next()??);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    // Days since 1970, counting years from March so that the leap day is
    // the last of its year.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000)
}

/// A program from its text in the map. For a program Windows has no path
/// for, the text is `!!name!when built!a number!description`, and the name
/// may itself have exclamation marks in it.
fn app_of(text: String, kind: i64) -> App {
    let plain = |name: String| App {
        name,
        description: None,
        built: None,
        kind,
    };
    let Some(rest) = text.strip_prefix("!!") else {
        return plain(text);
    };
    let parts: Vec<&str> = rest.split('!').collect();
    if parts.len() < 4 {
        return plain(text);
    }
    let last = parts.len() - 1;
    let name = parts[..last - 2].join("!");
    App {
        name: if name.is_empty() {
            "!".to_string()
        } else {
            name
        },
        description: Some(parts[last].to_string()).filter(|d| !d.is_empty()),
        built: built_ms(parts[last - 2]),
        kind,
    }
}

/// What the SOFTWARE hive says of the numbers and SIDs in the database.
#[derive(Default)]
struct Names {
    /// The name of each account's profile folder, by SID.
    users: HashMap<String, String>,
    /// The name of each Wi-Fi network, by its number.
    networks: HashMap<i64, String>,
}

fn names(hive: &Hive) -> Names {
    let mut names = Names::default();
    let value = |key: &crate::hive::Key, name: &str| {
        key.values_readable()
            .into_iter()
            .find(|value| value.name.eq_ignore_ascii_case(name))
    };
    if let Ok(Some(list)) = hive.open(r"Microsoft\Windows NT\CurrentVersion\ProfileList") {
        for profile in list.subkeys().unwrap_or_default() {
            let folder = value(&profile, "ProfileImagePath").and_then(|value| value.string());
            let name = folder
                .as_deref()
                .and_then(|folder| folder.rsplit(['\\', '/']).next())
                .filter(|name| !name.is_empty());
            if let Some(name) = name {
                names
                    .users
                    .insert(profile.name().to_uppercase(), name.to_string());
            }
        }
    }
    let Ok(Some(interfaces)) = hive.open(r"Microsoft\WlanSvc\Interfaces") else {
        return names;
    };
    for interface in interfaces.subkeys().unwrap_or_default() {
        let Ok(Some(profiles)) = interface.subkey("Profiles") else {
            continue;
        };
        for profile in profiles.subkeys().unwrap_or_default() {
            let index = value(&profile, "ProfileIndex").and_then(|value| value.number());
            // The network's name opens the value: its size, then the name.
            let hints = profile
                .subkey("MetaData")
                .ok()
                .flatten()
                .and_then(|meta| value(&meta, "Channel Hints"));
            let name = hints.and_then(|hints| {
                let size = u32::from_le_bytes(hints.data.get(..4)?.try_into().ok()?) as usize;
                let name = hints.data.get(4..4 + size)?;
                Some(String::from_utf8_lossy(name).into_owned())
            });
            if let (Some(index), Some(name)) = (index, name) {
                names.networks.entry(index as i64).or_insert(name);
            }
        }
    }
    names
}

fn id_map(database: &Database<'_>) -> Result<HashMap<i64, Mapped>, String> {
    let mut map = HashMap::new();
    if !database.has_table("SruDbIdMapTable") {
        return Ok(map);
    }
    database.rows("SruDbIdMapTable", &mut |row| {
        let (Some(kind), Some(index)) = (row.integer("IdType"), row.integer("IdIndex")) else {
            return Ok(());
        };
        let blob = row.binary("IdBlob").unwrap_or_default();
        map.insert(
            index,
            if kind == 3 {
                Mapped::User(sid(&blob).unwrap_or_default())
            } else {
                Mapped::App(app_of(wide(&blob), kind))
            },
        );
        Ok(())
    })?;
    Ok(map)
}

fn app_type(kind: i64) -> String {
    match kind {
        0 => "application",
        1 => "service",
        2 => "packaged_app",
        4 => "object",
        _ => return kind.to_string(),
    }
    .to_string()
}

impl Srum {
    fn blank(&self, source: &SourceFile, state: &str) -> Map<String, Value> {
        let mut entry = Map::new();
        for field in self.fields {
            entry.insert(field.to_string(), Value::Null);
        }
        entry.insert("source".into(), json!(source.original_path));
        entry.insert("database_state".into(), json!(state));
        entry
    }

    /// Gives each row to `sink` as an entry. What is wrong with the
    /// database is the inner error, which the caller makes an entry of;
    /// what `sink` refuses is the outer one, and ends the reading.
    fn read(
        &self,
        source: &SourceFile,
        database: &Database<'_>,
        names: &Names,
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Result<(), String>, ParseError> {
        let state = if database.dirty() { "dirty" } else { "clean" };
        let map = match id_map(database) {
            Ok(map) => map,
            Err(reason) => return Ok(Err(reason)),
        };
        let tables: Vec<String> = if self.tables.is_empty() {
            // Every provider's table is named with a GUID in braces.
            database
                .table_names()
                .into_iter()
                .filter(|name| name.starts_with('{'))
                .filter(|name| !KNOWN.iter().any(|known| known.eq_ignore_ascii_case(name)))
                .map(str::to_string)
                .collect()
        } else {
            self.tables
                .iter()
                .filter(|table| database.has_table(table))
                .map(|table| table.to_string())
                .collect()
        };
        for table in tables {
            let mut refused = None;
            let outcome = database.rows(&table, &mut |row| {
                let mut entry = self.blank(source, state);
                entry.insert("table".into(), json!(table));
                entry.insert("id".into(), json!(row.integer("AutoIncId")));
                entry.insert("timestamp".into(), json!(row.ole_time("TimeStamp")));
                let app = row.integer("AppId");
                entry.insert("app_id".into(), json!(app));
                if let Some(Mapped::App(app)) = app.and_then(|app| map.get(&app)) {
                    entry.insert(
                        "app".into(),
                        json!(Some(&app.name).filter(|n| !n.is_empty())),
                    );
                    entry.insert("app_description".into(), json!(app.description));
                    entry.insert("app_timestamp".into(), json!(app.built));
                    entry.insert("app_type".into(), json!(app_type(app.kind)));
                }
                let user = row.integer("UserId");
                entry.insert("user_id".into(), json!(user));
                if let Some(Mapped::User(sid)) = user.and_then(|user| map.get(&user)) {
                    entry.insert(
                        "user_sid".into(),
                        json!(Some(sid).filter(|s| !s.is_empty())),
                    );
                    entry.insert("user_name".into(), json!(names.users.get(sid)));
                }
                for (field, column, how) in self.columns {
                    let value = row.integer(column);
                    match how {
                        As::Number if column.is_empty() => {}
                        As::Number => {
                            entry.insert(field.to_string(), json!(value));
                        }
                        As::FileTime => {
                            let time = value
                                .filter(|ticks| *ticks > 0)
                                .map(|ticks| filetime_ms(ticks as u64));
                            entry.insert(field.to_string(), json!(time));
                        }
                        As::Profile => {
                            entry.insert(field.to_string(), json!(value));
                            let name = value.and_then(|index| names.networks.get(&index));
                            entry.insert("profile_name".into(), json!(name));
                        }
                        As::Luid => {
                            entry.insert(field.to_string(), json!(value));
                            // The kind of interface is the identifier's
                            // top sixteen bits.
                            entry.insert(
                                "interface_type".into(),
                                json!(value.map(|luid| (luid as u64) >> 48)),
                            );
                        }
                    }
                }
                if self.tables.is_empty() {
                    entry.insert("values".into(), json!(other_values(row)));
                }
                sink(Value::Object(entry)).map_err(|e| {
                    refused = Some(e);
                    String::new()
                })
            });
            if let Some(refused) = refused {
                return Err(refused);
            }
            // A table that stops being readable part way keeps what was
            // read, and says where it stopped.
            if let Err(reason) = outcome {
                let mut entry = self.blank(source, state);
                entry.insert("table".into(), json!(table));
                entry.insert("error".into(), json!(reason));
                sink(Value::Object(entry))?;
            }
        }
        Ok(Ok(()))
    }
}

/// A row's own columns as `Name=value` separated by "; ", for a provider
/// this has no fields for.
fn other_values(row: &Row<'_, '_>) -> String {
    row.column_names()
        .into_iter()
        .filter(|(name, _)| !matches!(*name, "AutoIncId" | "TimeStamp" | "AppId" | "UserId"))
        .filter_map(|(name, _)| {
            let value = match row.value(name)? {
                Stored::Integer(value) => value.to_string(),
                Stored::Real(value) => value.to_string(),
                Stored::Text(text) => text,
                Stored::Binary(bytes) => bytes.iter().map(|b| format!("{b:02x}")).collect(),
            };
            Some(format!("{name}={value}"))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Opens each source as an ESE database and gives it to `read`; a source
/// that cannot be opened or read is an entry made by `failed`.
pub(crate) fn each_database(
    sources: &[&SourceFile],
    mut read: impl FnMut(&SourceFile, &Database<'_>, &mut Vec<Value>) -> Result<(), String>,
    failed: impl Fn(&SourceFile, String) -> Value,
) -> Result<Vec<Value>, ParseError> {
    let mut entries = Vec::new();
    for source in sources.iter().copied() {
        let file = source.open().map_err(|e| ParseError::Io {
            path: source.original_path.clone(),
            source: e,
        })?;
        let outcome = Database::open_named(file, &source.original_path)
            .and_then(|database| read(source, &database, &mut entries));
        if let Err(reason) = outcome {
            entries.push(failed(source, reason));
        }
    }
    Ok(entries)
}

impl Parser for Srum {
    fn artifact_id(&self) -> &'static str {
        self.artifact
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        debug_assert!(self.fields.starts_with(&COMMON));
        self.fields
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        self.parse_each(sources, &mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    /// The database has a row for every program for every hour it has
    /// kept, which is hundreds of thousands of entries: too many to hold.
    fn streamed(&self) -> bool {
        true
    }

    /// The rows name accounts and networks by number, and the names are
    /// in the SOFTWARE hive, which is another of the sources.
    fn together(&self) -> bool {
        true
    }

    fn parse_each(
        &self,
        sources: &[SourceFile],
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError> {
        // The SOFTWARE hive comes along for the names it has; the rows are
        // reported without them if it cannot be read.
        let is_hive = |source: &SourceFile| {
            let lower = source.original_path.to_ascii_lowercase();
            let name = lower.rsplit(['\\', '/']).next().unwrap_or("");
            name == "software" || name.starts_with("software.log")
        };
        let (hives, databases): (Vec<&SourceFile>, Vec<&SourceFile>) =
            sources.iter().partition(|source| is_hive(source));
        let names = load_hives_of(&hives)
            .ok()
            .and_then(|hives| hives.first().map(|(_, hive)| names(hive)))
            .unwrap_or_default();
        for source in databases {
            let file = source.open().map_err(|e| ParseError::Io {
                path: source.original_path.clone(),
                source: e,
            })?;
            let outcome = match Database::open_named(file, &source.original_path) {
                Ok(database) => self.read(source, &database, &names, sink)?,
                Err(reason) => Err(reason),
            };
            // A database that cannot be opened or read is an entry that
            // says so, after whatever was read of it.
            if let Err(reason) = outcome {
                let mut entry = self.blank(source, "");
                entry.insert("database_state".into(), Value::Null);
                entry.insert("error".into(), json!(reason));
                sink(Value::Object(entry))?;
            }
        }
        Ok(Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ese::build::{database, tagged, wide as text, ColumnOf, TableOf};
    use crate::ese::kind;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC, as the days Windows counts from the end of
    /// 1899, as 100 ns since 1601, and as epoch ms.
    const MARCH_DAYS: f64 = 45_352.0;
    const MARCH: i64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    const USAGE: &str = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}";
    const NETWORK: &str = "{973F5D5C-1D90-4944-BE8E-24B94231A174}";
    const UNKNOWN: &str = "{11111111-2222-3333-4444-555555555555}";

    fn number(value: i32) -> Option<Vec<u8>> {
        Some(value.to_le_bytes().to_vec())
    }

    fn long(value: i64) -> Option<Vec<u8>> {
        Some(value.to_le_bytes().to_vec())
    }

    /// The four columns every provider's table begins with.
    fn shared(id: i32, app: i32, user: i32) -> Vec<Option<Vec<u8>>> {
        vec![
            number(id),
            Some(MARCH_DAYS.to_le_bytes().to_vec()),
            number(app),
            number(user),
        ]
    }

    const SHARED: [ColumnOf; 4] = [
        (1, "AutoIncId", kind::LONG, 4),
        (2, "TimeStamp", kind::DATE_TIME, 8),
        (3, "AppId", kind::LONG, 4),
        (4, "UserId", kind::LONG, 4),
    ];

    fn with(mut row: Vec<Option<Vec<u8>>>, more: Vec<Option<Vec<u8>>>) -> Vec<Option<Vec<u8>>> {
        row.extend(more);
        row
    }

    fn srudb(dirty: bool) -> SourceFile {
        let sid = [
            1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0,
        ];
        let map = |kind: u8, index: i32, blob: &[u8]| {
            vec![Some(vec![kind]), number(index), tagged(0, blob)]
        };
        let tables = [
            TableOf {
                name: "SruDbIdMapTable",
                columns: vec![
                    (1, "IdType", kind::UNSIGNED_BYTE, 1),
                    (2, "IdIndex", kind::LONG, 4),
                    (256, "IdBlob", 11, 0),
                ],
                rows: vec![
                    map(0, 5, &text("\\Device\\HarddiskVolume3\\Tools\\copy.exe\0")),
                    map(
                        0,
                        6,
                        &text("!!odd!name.exe!2021/11/16:19:18:00!1a2b!Odd Tool\0"),
                    ),
                    map(1, 7, &text("Dnscache")),
                    map(3, 9, &sid),
                    // An account with nothing where its SID should be.
                    map(3, 10, &[]),
                ],
            },
            TableOf {
                name: USAGE,
                columns: with_columns(&[
                    (5, "ForegroundCycleTime", kind::LONG_LONG, 8),
                    (6, "FaceTime", kind::LONG_LONG, 8),
                    (7, "ForegroundBytesRead", kind::LONG_LONG, 8),
                    (8, "ForegroundContextSwitches", kind::LONG, 4),
                ]),
                rows: vec![
                    with(
                        shared(1, 5, 9),
                        vec![long(1_000), long(20), long(4_096), number(7)],
                    ),
                    with(shared(2, 6, 10), vec![long(0), None, None, None]),
                    // A program and an account the map does not have.
                    with(shared(3, 40, 41), vec![None, None, None, None]),
                ],
            },
            TableOf {
                name: NETWORK,
                columns: with_columns(&[
                    (5, "InterfaceLuid", kind::LONG_LONG, 8),
                    (6, "L2ProfileId", kind::LONG, 4),
                    (7, "L2ProfileFlags", kind::LONG, 4),
                    (8, "BytesSent", kind::LONG_LONG, 8),
                    (9, "BytesRecvd", kind::LONG_LONG, 8),
                ]),
                rows: vec![with(
                    shared(1, 7, 9),
                    vec![
                        long((71 << 48) | 0x0200_0000),
                        number(268),
                        number(0),
                        long(900),
                        long(5_000),
                    ],
                )],
            },
            TableOf {
                name: "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}",
                columns: with_columns(&[
                    (5, "Flags", kind::LONG, 4),
                    (6, "StartTime", kind::LONG_LONG, 8),
                    (7, "EndTime", kind::LONG_LONG, 8),
                ]),
                rows: vec![with(shared(1, 5, 9), vec![number(2), long(MARCH), long(0)])],
            },
            TableOf {
                name: UNKNOWN,
                columns: with_columns(&[
                    (5, "Count", kind::LONG, 4),
                    (128, "Label", kind::TEXT, 0),
                    (256, "Bytes", 11, 0),
                ]),
                rows: vec![with(
                    shared(1, 5, 9),
                    vec![number(3), Some(text("x")), tagged(0, &[0xAB, 0xCD])],
                )],
            },
        ];
        SourceFile::from_bytes(
            r"C:\Windows\System32\sru\SRUDB.dat",
            database(&tables, &[], dirty),
        )
    }

    fn with_columns(more: &[ColumnOf]) -> Vec<ColumnOf> {
        SHARED.iter().chain(more).copied().collect()
    }

    fn software() -> SourceFile {
        let mut b = Builder::new();
        let image = b.value("ProfileImagePath", Data::Text(r"C:\Users\analyst"));
        let profile = b.key("S-1-5-21-1-2-3-1001", 0, &[image], &[]);
        let list = b.key("ProfileList", 0, &[], &[profile]);
        let version = b.key("CurrentVersion", 0, &[], &[list]);
        let nt = b.key("Windows NT", 0, &[], &[version]);
        let mut hints = 8u32.to_le_bytes().to_vec();
        hints.extend(b"HomeWifi and what follows the name");
        let hints = b.value("Channel Hints", Data::Raw(3, hints));
        let meta = b.key("MetaData", 0, &[hints], &[]);
        let index = b.value("ProfileIndex", Data::Dword(268));
        let network = b.key("{AAAA}", 0, &[index], &[meta]);
        // A network with a number and no name, and one cut short.
        let other_index = b.value("ProfileIndex", Data::Dword(269));
        let nameless = b.key("{BBBB}", 0, &[other_index], &[]);
        let short = b.value("Channel Hints", Data::Raw(3, vec![200, 0, 0, 0, b'x']));
        let short_meta = b.key("MetaData", 0, &[short], &[]);
        let short_index = b.value("ProfileIndex", Data::Dword(270));
        let cut = b.key("{CCCC}", 0, &[short_index], &[short_meta]);
        let profiles = b.key("Profiles", 0, &[], &[network, nameless, cut]);
        let interface = b.key("{IF}", 0, &[], &[profiles]);
        let interfaces = b.key("Interfaces", 0, &[], &[interface]);
        let wlan = b.key("WlanSvc", 0, &[], &[interfaces]);
        let microsoft = b.key("Microsoft", 0, &[], &[nt, wlan]);
        let root = b.key("ROOT", 0, &[], &[microsoft]);
        SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", b.finish(root, 1, 1))
    }

    const ALL: [&Srum; 12] = [
        &APP_RESOURCE_USAGE,
        &NETWORK_USAGE,
        &NETWORK_CONNECTIONS,
        &PUSH_NOTIFICATIONS,
        &ENERGY_USAGE,
        &APP_TIMELINE,
        &VFU,
        &PROCESSOR_TIME,
        &SIZE_IN_BYTES,
        &TOTAL_USED,
        &NETWORK_BYTES,
        &OTHER,
    ];

    #[test]
    fn every_provider_declares_exactly_the_fields_it_reports() {
        let sources = [srudb(false), software()];
        let mut rows = 0;
        for provider in ALL {
            let mut declared: Vec<&str> = provider.fields().to_vec();
            declared.sort_unstable();
            for entry in provider.parse(&sources).unwrap() {
                let mut reported: Vec<&str> = entry
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect();
                reported.sort_unstable();
                assert_eq!(reported, declared, "{}", provider.artifact_id());
                rows += 1;
            }
            // Every table that has an artifact of its own is left out of
            // the one for the rest.
            for table in provider.tables {
                assert!(KNOWN.contains(table), "{table}");
            }
        }
        assert_eq!(rows, 3 + 1 + 1 + 1);
        // A database alone, and nothing at all, are read the same way.
        assert_eq!(APP_RESOURCE_USAGE.parse(&[srudb(false)]).unwrap().len(), 3);
        assert!(APP_RESOURCE_USAGE.parse(&[]).unwrap().is_empty());
    }

    #[test]
    fn programs_and_accounts_are_named_from_the_map_and_the_hive() {
        let entries = APP_RESOURCE_USAGE
            .parse(&[srudb(true), software()])
            .unwrap();
        let first = &entries[0];
        assert_eq!(first["source"], r"C:\Windows\System32\sru\SRUDB.dat");
        assert_eq!(first["database_state"], "dirty");
        assert_eq!(first["table"], USAGE);
        assert_eq!(first["id"], 1);
        assert_eq!(first["timestamp"], MARCH_MS);
        assert_eq!(first["app_id"], 5);
        assert_eq!(first["app"], r"\Device\HarddiskVolume3\Tools\copy.exe");
        assert_eq!(first["app_type"], "application");
        assert_eq!(first["app_description"], Value::Null);
        assert_eq!(first["user_id"], 9);
        assert_eq!(first["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(first["user_name"], "analyst");
        assert_eq!(first["foreground_cycle_time"], 1_000);
        assert_eq!(first["face_time"], 20);
        assert_eq!(first["foreground_bytes_read"], 4_096);
        assert_eq!(first["foreground_context_switches"], 7);
        // A column this Windows does not have is empty, not zero.
        assert_eq!(first["background_bytes_read"], Value::Null);
        assert_eq!(first["error"], Value::Null);

        // A program with no path: its name, when it was built, what it
        // says it is. The name keeps its own exclamation mark.
        let second = &entries[1];
        assert_eq!(second["app"], "odd!name.exe");
        assert_eq!(second["app_description"], "Odd Tool");
        assert_eq!(second["app_timestamp"], 1_637_090_280_000i64);
        assert_eq!(second["foreground_cycle_time"], 0);
        assert_eq!(second["face_time"], Value::Null);
        assert_eq!(second["user_id"], 10);
        assert_eq!(second["user_sid"], Value::Null);

        // Numbers the map does not have are still reported.
        let third = &entries[2];
        assert_eq!(
            (&third["app_id"], &third["user_id"]),
            (&json!(40), &json!(41))
        );
        assert_eq!(third["app"], Value::Null);
        assert_eq!(third["app_type"], Value::Null);
        assert_eq!(third["user_sid"], Value::Null);

        // Without the hive the rows are the same, less the names.
        let alone = APP_RESOURCE_USAGE.parse(&[srudb(false)]).unwrap();
        assert_eq!(alone[0]["database_state"], "clean");
        assert_eq!(alone[0]["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(alone[0]["user_name"], Value::Null);
    }

    /// The rows are handed over one at a time, and whoever takes them can
    /// stop the reading: what it refuses is the error, and no more rows
    /// are read.
    #[test]
    fn rows_are_handed_over_as_they_are_read_and_a_refusal_ends_it() {
        let sources = [srudb(false), software()];
        assert!(APP_RESOURCE_USAGE.streamed());
        let mut given = Vec::new();
        APP_RESOURCE_USAGE
            .parse_each(&sources, &mut |entry| {
                given.push(entry);
                Ok(())
            })
            .unwrap();
        assert_eq!(given, APP_RESOURCE_USAGE.parse(&sources).unwrap());
        assert_eq!(given.len(), 3);

        let mut taken = 0;
        let refused = APP_RESOURCE_USAGE.parse_each(&sources, &mut |_| {
            taken += 1;
            if taken == 2 {
                return Err(ParseError::Malformed("no more".into()));
            }
            Ok(())
        });
        assert_eq!(
            refused.unwrap_err().to_string(),
            ParseError::Malformed("no more".into()).to_string()
        );
        assert_eq!(taken, 2);
    }

    #[test]
    fn a_network_row_says_what_kind_of_interface_and_which_network() {
        let sources = [srudb(false), software()];
        let entries = NETWORK_USAGE.parse(&sources).unwrap();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry["app"], "Dnscache");
        assert_eq!(entry["app_type"], "service");
        assert_eq!(entry["interface_luid"], (71i64 << 48) | 0x0200_0000);
        assert_eq!(entry["interface_type"], 71);
        assert_eq!(entry["l2_profile_id"], 268);
        assert_eq!(entry["profile_name"], "HomeWifi");
        assert_eq!(entry["bytes_sent"], 900);
        assert_eq!(entry["bytes_received"], 5_000);

        // Times kept as 100 ns since 1601; none where the count is zero.
        let entries = VFU.parse(&sources).unwrap();
        assert_eq!(entries[0]["flags"], 2);
        assert_eq!(entries[0]["start_time"], MARCH_MS);
        assert_eq!(entries[0]["end_time"], Value::Null);

        // A table this Windows does not have is no rows and no error.
        assert!(APP_TIMELINE.parse(&sources).unwrap().is_empty());
    }

    #[test]
    fn a_provider_with_no_artifact_of_its_own_has_its_columns_written_out() {
        let entries = OTHER.parse(&[srudb(false), software()]).unwrap();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry["table"], UNKNOWN);
        assert_eq!(entry["id"], 1);
        assert_eq!(entry["timestamp"], MARCH_MS);
        assert_eq!(entry["app"], r"\Device\HarddiskVolume3\Tools\copy.exe");
        assert_eq!(entry["user_name"], "analyst");
        assert_eq!(entry["values"], "Count=3; Label=x; Bytes=abcd");
    }

    #[test]
    fn a_file_that_is_no_database_is_reported_and_not_fatal() {
        let junk = SourceFile::from_bytes(r"C:\Windows\System32\sru\SRUDB.dat", b"junk".to_vec());
        let entries = APP_RESOURCE_USAGE.parse(&[junk, srudb(false)]).unwrap();
        assert_eq!(entries.len(), 4);
        assert!(entries[0]["error"].is_string());
        assert_eq!(entries[0]["database_state"], Value::Null);
        assert_eq!(entries[0]["id"], Value::Null);
        assert_eq!(entries[1]["id"], 1);
    }

    #[test]
    fn the_time_a_program_was_built_is_read_or_left_out() {
        assert_eq!(built_ms("1970/01/01:00:00:00"), Some(0));
        assert_eq!(built_ms("2024/02/29:12:00:01"), Some(1_709_208_001_000));
        assert_eq!(built_ms("2024/13/01:00:00:00"), None);
        assert_eq!(built_ms("soon"), None);
        // Too few parts to be a name with its details: kept as it is.
        assert_eq!(app_of("!!a!b".to_string(), 0).name, "!!a!b");
        assert_eq!(app_of("!!!2020/01/01:00:00:00!0!".to_string(), 0).name, "!");
        assert_eq!(
            sid(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]).as_deref(),
            Some("S-1-5-18")
        );
        assert_eq!(sid(&[1, 2, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]), None);
    }
}
