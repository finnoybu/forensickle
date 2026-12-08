//! User Access Logging: who used which role of a Windows server, from
//! where, on which days.
//!
//! Windows Server, from 2012, counts every use of the roles it runs (file
//! server, domain controller, web server and so on) by account and by the
//! address it came from: when the pair was first and last seen, how often
//! in all, and how often on each day of the year. It keeps this year in
//! `Current.mdb`, each of the two years before in a database named with a
//! GUID, and what it knows of the server itself in `SystemIdentity.mdb`,
//! all in `System32\LogFiles\Sum`. It was built for counting licences; for
//! an investigation it places an account at an address on a day, for up
//! to three years, on machines whose event logs keep days. Windows that
//! is not a server has none of it.
//!
//! Every row of every table is an entry. Entry fields:
//!   source           the database
//!   database_state   `clean`, or `dirty` if the database was copied while
//!                    Windows had changes still in its log files
//!   record           `client` (an account at an address using a role),
//!                    `dns` (a name an address had), `role_access` (when
//!                    a role was first and last used at all), `role` (a
//!                    role's name), `virtual_machine`, `system_identity`,
//!                    `chained_database` (which database has which year),
//!                    or the name of a table this does not know
//!   role_guid        the role, and
//!   role_name        its name, from the list in `SystemIdentity.mdb`
//!   tenant_id        the tenant a client belongs to, on a server that has
//!                    tenants
//!   address          the client's address
//!   user_name        the account, as `domain\name`
//!   client_name      the client's name, where Windows noted one
//!   host_name        the name an address had
//!   total_accesses   how often the account used the role from the address
//!   first_seen       when the row was first written, and
//!   last_seen        when it was last added to, UTC epoch ms
//!   days             the count for each day there was one, as
//!                    `2021-07-23=357` separated by "; ". The database
//!                    has the day of the year; the year is the one the
//!                    row was last added to in
//!   values           the row's other columns as `Name=value` separated
//!                    by "; ", times written out in UTC
//!   error            why a database or a table could not be read
//!
//! Windows keeps its newest counts in memory and in log files until it
//! writes them out, about once a day, so a database read while Windows
//! runs says `dirty` and can lack the last day. The log files are not
//! read here.

use std::collections::HashMap;

use forensickle_core::time::utc_iso;
use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::ese::{kind, Database, Row, Value as Stored};
use crate::hive::filetime_ms;
use crate::srum::each_database;
use crate::{ParseError, Parser, SourceFile};

pub struct UserAccessLogging;

const FIELDS: [&str; 16] = [
    "source",
    "database_state",
    "record",
    "role_guid",
    "role_name",
    "tenant_id",
    "address",
    "user_name",
    "client_name",
    "host_name",
    "total_accesses",
    "first_seen",
    "last_seen",
    "days",
    "values",
    "error",
];

/// What each column of the tables this knows is reported as.
const COLUMNS: [(&str, &str, &str); 17] = [
    ("CLIENTS", "RoleGuid", "role_guid"),
    ("CLIENTS", "TenantId", "tenant_id"),
    ("CLIENTS", "TotalAccesses", "total_accesses"),
    ("CLIENTS", "InsertDate", "first_seen"),
    ("CLIENTS", "LastAccess", "last_seen"),
    ("CLIENTS", "Address", "address"),
    ("CLIENTS", "AuthenticatedUserName", "user_name"),
    ("CLIENTS", "ClientName", "client_name"),
    ("DNS", "LastSeen", "last_seen"),
    ("DNS", "Address", "address"),
    ("DNS", "HostName", "host_name"),
    ("ROLE_ACCESS", "RoleGuid", "role_guid"),
    ("ROLE_ACCESS", "FirstSeen", "first_seen"),
    ("ROLE_ACCESS", "LastSeen", "last_seen"),
    ("ROLE_IDS", "RoleGuid", "role_guid"),
    ("ROLE_IDS", "RoleName", "role_name"),
    ("VIRTUALMACHINES", "LastSeenActive", "last_seen"),
];

fn record_of(table: &str) -> String {
    match table.to_ascii_uppercase().as_str() {
        "CLIENTS" => "client".to_string(),
        "DNS" => "dns".to_string(),
        "ROLE_ACCESS" => "role_access".to_string(),
        "ROLE_IDS" => "role".to_string(),
        "VIRTUALMACHINES" => "virtual_machine".to_string(),
        "SYSTEM_IDENTITY" => "system_identity".to_string(),
        "CHAINED_DATABASES" => "chained_database".to_string(),
        _ => table.to_lowercase(),
    }
}

/// A GUID as Windows writes one, from the sixteen bytes it is stored as.
pub(crate) fn guid(bytes: &[u8]) -> Option<String> {
    let b: &[u8; 16] = bytes.try_into().ok()?;
    Some(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

/// An address as it is usually written: four bytes or sixteen are an IP
/// address, anything else is given in hex.
fn address(bytes: &[u8]) -> String {
    if let Ok(four) = <[u8; 4]>::try_from(bytes) {
        return std::net::Ipv4Addr::from(four).to_string();
    }
    if let Ok(sixteen) = <[u8; 16]>::try_from(bytes) {
        return std::net::Ipv6Addr::from(sixteen).to_string();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A time column: these databases keep Windows' count of 100 ns since
/// 1601 in them.
fn time(row: &Row<'_, '_>, column: &str) -> Option<i64> {
    row.integer(column)
        .filter(|ticks| *ticks > 0)
        .map(|ticks| filetime_ms(ticks as u64))
}

/// The date of a day of the year `in_year_of` falls in.
fn date_of(day: i64, in_year_of: i64) -> Option<String> {
    let year = utc_iso(in_year_of).get(..4)?.to_string();
    let first = crate::srum::built_ms(&format!("{year}/01/01:00:00:00"))?;
    let date = utc_iso(first + (day - 1) * 86_400_000);
    // Day 366 of a year that has 365 is not a day.
    (date.starts_with(&year) && day >= 1).then(|| date[..10].to_string())
}

fn written(column: &str, kind_of: u32, value: Stored) -> String {
    match value {
        Stored::Integer(ticks) if kind_of == kind::DATE_TIME => {
            if ticks > 0 {
                utc_iso(filetime_ms(ticks as u64))
            } else {
                String::new()
            }
        }
        Stored::Integer(value) => value.to_string(),
        Stored::Real(value) => value.to_string(),
        Stored::Text(text) => text,
        Stored::Binary(bytes) => match guid(&bytes) {
            Some(guid) if column.to_ascii_lowercase().ends_with("guid") => guid,
            _ => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        },
    }
}

fn blank(source: &SourceFile, state: Option<&str>) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("database_state".into(), json!(state));
    entry
}

/// The name of each role, by its GUID, from whichever database lists them.
fn role_names(sources: &[&SourceFile]) -> HashMap<String, String> {
    let mut names = HashMap::new();
    for source in sources {
        let Ok(file) = source.open() else { continue };
        let Ok(database) = Database::open_named(file, &source.original_path) else {
            continue;
        };
        if !database.has_table("ROLE_IDS") {
            continue;
        }
        let _ = database.rows("ROLE_IDS", &mut |row| {
            let role = row.binary("RoleGuid").and_then(|bytes| guid(&bytes));
            if let (Some(role), Some(name)) = (role, row.text("RoleName")) {
                names.insert(role, name);
            }
            Ok(())
        });
    }
    names
}

fn read(
    source: &SourceFile,
    database: &Database<'_>,
    roles: &HashMap<String, String>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let state = Some(if database.dirty() { "dirty" } else { "clean" });
    for table in database.table_names() {
        // The engine's own tables say nothing of the server.
        if table.to_ascii_lowercase().starts_with("msys") {
            continue;
        }
        let record = record_of(table);
        let outcome = database.rows(table, &mut |row| {
            let mut entry = blank(source, state);
            entry.insert("record".into(), json!(record));
            let mut days: Vec<(i64, i64)> = Vec::new();
            let mut values = Vec::new();
            for (column, kind_of) in row.column_names() {
                let field = COLUMNS
                    .iter()
                    .find(|(of, name, _)| {
                        of.eq_ignore_ascii_case(table) && name.eq_ignore_ascii_case(column)
                    })
                    .map(|(_, _, field)| *field);
                let day = column
                    .strip_prefix("Day")
                    .and_then(|day| day.parse::<i64>().ok())
                    .filter(|_| record == "client");
                let value = match (field, day) {
                    (Some("first_seen" | "last_seen"), _) => json!(time(row, column)),
                    (Some("role_guid" | "tenant_id"), _) => {
                        json!(row.binary(column).and_then(|bytes| guid(&bytes)))
                    }
                    (Some("total_accesses"), _) => json!(row.integer(column)),
                    (Some("address"), _) => match row.value(column) {
                        Some(Stored::Binary(bytes)) => json!(address(&bytes)),
                        Some(Stored::Text(text)) => json!(text),
                        _ => Value::Null,
                    },
                    (Some(_), _) => json!(row.text(column)),
                    (None, Some(day)) => {
                        if let Some(count) = row.integer(column) {
                            days.push((day, count));
                        }
                        continue;
                    }
                    (None, None) => {
                        if let Some(value) = row.value(column) {
                            let value = written(column, kind_of, value);
                            values.push(format!("{column}={value}"));
                        }
                        continue;
                    }
                };
                if let Some(field) = field {
                    entry.insert(field.to_string(), value);
                }
            }
            if entry["role_name"].is_null() {
                let name = entry["role_guid"].as_str().and_then(|role| roles.get(role));
                entry.insert("role_name".into(), json!(name));
            }
            if !days.is_empty() {
                days.sort_unstable();
                let year_of = entry["last_seen"].as_i64().or(entry["first_seen"].as_i64());
                let days: Vec<String> = days
                    .iter()
                    .map(|(day, count)| {
                        let date = year_of.and_then(|year_of| date_of(*day, year_of));
                        format!("{}={count}", date.unwrap_or_else(|| format!("day {day}")))
                    })
                    .collect();
                entry.insert("days".into(), json!(days.join("; ")));
            }
            if !values.is_empty() {
                entry.insert("values".into(), json!(values.join("; ")));
            }
            entries.push(Value::Object(entry));
            Ok(())
        });
        // A table that stops being readable part way keeps what was read,
        // and says where it stopped.
        if let Err(reason) = outcome {
            let mut entry = blank(source, state);
            entry.insert("record".into(), json!(record));
            entry.insert("error".into(), json!(reason));
            entries.push(Value::Object(entry));
        }
    }
    Ok(())
}

impl Parser for UserAccessLogging {
    fn artifact_id(&self) -> &'static str {
        "user_access_logging"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let sources: Vec<&SourceFile> = sources.iter().collect();
        let roles = role_names(&sources);
        each_database(
            &sources,
            |source, database, entries| read(source, database, &roles, entries),
            |source, reason| {
                let mut entry = blank(source, None);
                entry.insert("error".into(), json!(reason));
                Value::Object(entry)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ese::build::{database, tagged, wide, TableOf};

    /// 2021-07-23 10:30:55 UTC, and 22 November of that year at the same
    /// time, as 100 ns since 1601 and as epoch ms.
    const JULY: i64 = 132_715_098_550_000_000;
    const JULY_MS: i64 = 1_627_036_255_000;
    const NOVEMBER: i64 = JULY + 122 * 864_000_000_000;
    const NOVEMBER_MS: i64 = JULY_MS + 122 * 86_400_000;

    const ROLE: [u8; 16] = [
        0xC3, 0x5F, 0x49, 0xAD, 0xAA, 0x0E, 0x3D, 0x41, 0xBA, 0x7D, 0x8B, 0x13, 0xFA, 0x7E, 0xC5,
        0x98,
    ];
    const ROLE_TEXT: &str = "ad495fc3-0eaa-413d-ba7d-8b13fa7ec598";

    fn long(value: i64) -> Option<Vec<u8>> {
        Some(value.to_le_bytes().to_vec())
    }

    fn current(dirty: bool) -> SourceFile {
        let mut v6 = [0u8; 16];
        v6[15] = 1;
        let tables = [
            TableOf {
                name: "CLIENTS",
                columns: vec![
                    (1, "RoleGuid", 16, 16),
                    (2, "TenantId", 16, 16),
                    (3, "TotalAccesses", kind::LONG, 4),
                    (4, "InsertDate", kind::DATE_TIME, 8),
                    (5, "LastAccess", kind::DATE_TIME, 8),
                    (128, "Address", 9, 0),
                    (129, "AuthenticatedUserName", kind::TEXT, 0),
                    (130, "ClientName", kind::TEXT, 0),
                    (256, "Day1", kind::UNSIGNED_SHORT, 0),
                    (459, "Day204", kind::UNSIGNED_SHORT, 0),
                    (581, "Day326", kind::UNSIGNED_SHORT, 0),
                ],
                rows: vec![
                    vec![
                        Some(ROLE.to_vec()),
                        Some([0u8; 16].to_vec()),
                        Some(360i32.to_le_bytes().to_vec()),
                        long(JULY),
                        long(NOVEMBER),
                        Some(vec![10, 1, 2, 3]),
                        Some(wide("corp\\analyst")),
                        None,
                        None,
                        tagged(0, &357u16.to_le_bytes()),
                        tagged(0, &3u16.to_le_bytes()),
                    ],
                    // From this machine, over IPv6, on the first day of
                    // the year, with no time it was last seen.
                    vec![
                        Some(ROLE.to_vec()),
                        None,
                        Some(1i32.to_le_bytes().to_vec()),
                        long(JULY),
                        long(0),
                        Some(v6.to_vec()),
                        Some(wide("corp\\dc$")),
                        Some(wide("dc")),
                        tagged(0, &1u16.to_le_bytes()),
                    ],
                    // An address that is neither kind.
                    vec![None, None, None, None, None, Some(vec![0xAB, 0xCD])],
                ],
            },
            TableOf {
                name: "DNS",
                columns: vec![
                    (1, "LastSeen", kind::DATE_TIME, 8),
                    (128, "Address", kind::TEXT, 0),
                    (129, "HostName", kind::TEXT, 0),
                ],
                rows: vec![vec![
                    long(JULY),
                    Some(wide("10.1.2.3")),
                    Some(wide("laptop7")),
                ]],
            },
            TableOf {
                name: "ROLE_ACCESS",
                columns: vec![
                    (1, "RoleGuid", 16, 16),
                    (2, "FirstSeen", kind::DATE_TIME, 8),
                    (3, "LastSeen", kind::DATE_TIME, 8),
                ],
                rows: vec![vec![Some(ROLE.to_vec()), long(JULY), long(NOVEMBER)]],
            },
            TableOf {
                name: "VIRTUALMACHINES",
                columns: vec![
                    (1, "VmGuid", 16, 16),
                    (2, "CreationTime", kind::DATE_TIME, 8),
                    (3, "LastSeenActive", kind::DATE_TIME, 8),
                    (128, "SerialNumber", kind::TEXT, 0),
                ],
                rows: vec![vec![
                    Some(ROLE.to_vec()),
                    long(JULY),
                    long(NOVEMBER),
                    Some(wide("VM-1")),
                ]],
            },
            // The engine's own tables are not the server's.
            TableOf {
                name: "MSysLocales",
                columns: vec![(1, "Type", kind::LONG, 4)],
                rows: vec![vec![Some(1i32.to_le_bytes().to_vec())]],
            },
        ];
        SourceFile::from_bytes(
            r"C:\Windows\System32\LogFiles\Sum\Current.mdb",
            database(&tables, &[], dirty),
        )
    }

    fn identity() -> SourceFile {
        let tables = [
            TableOf {
                name: "ROLE_IDS",
                columns: vec![
                    (1, "RoleGuid", 16, 16),
                    (128, "ProductName", kind::TEXT, 0),
                    (129, "RoleName", kind::TEXT, 0),
                ],
                rows: vec![vec![
                    Some(ROLE.to_vec()),
                    Some(wide("Windows Server")),
                    Some(wide("Active Directory Domain Services")),
                ]],
            },
            TableOf {
                name: "CHAINED_DATABASES",
                columns: vec![(1, "Year", kind::LONG, 4), (128, "FileName", kind::TEXT, 0)],
                rows: vec![vec![
                    Some(2021i32.to_le_bytes().to_vec()),
                    Some(wide("Current.mdb")),
                ]],
            },
        ];
        SourceFile::from_bytes(
            r"C:\Windows\System32\LogFiles\Sum\SystemIdentity.mdb",
            database(&tables, &[], false),
        )
    }

    #[test]
    fn a_client_is_an_account_at_an_address_using_a_role_on_given_days() {
        let entries = UserAccessLogging
            .parse(&[current(true), identity()])
            .unwrap();
        let mut declared = FIELDS.to_vec();
        declared.sort_unstable();
        for entry in &entries {
            let mut reported: Vec<&str> = entry
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            reported.sort_unstable();
            assert_eq!(reported, declared);
            assert_eq!(entry["error"], Value::Null);
        }
        let records: Vec<&str> = entries
            .iter()
            .map(|e| e["record"].as_str().unwrap())
            .collect();
        assert_eq!(
            records,
            [
                "client",
                "client",
                "client",
                "dns",
                "role_access",
                "virtual_machine",
                "role",
                "chained_database"
            ]
        );

        let first = &entries[0];
        assert_eq!(
            first["source"],
            r"C:\Windows\System32\LogFiles\Sum\Current.mdb"
        );
        assert_eq!(first["database_state"], "dirty");
        assert_eq!(first["role_guid"], ROLE_TEXT);
        // The role's name is in the other database.
        assert_eq!(first["role_name"], "Active Directory Domain Services");
        assert_eq!(first["tenant_id"], "00000000-0000-0000-0000-000000000000");
        assert_eq!(first["address"], "10.1.2.3");
        assert_eq!(first["user_name"], r"corp\analyst");
        assert_eq!(first["client_name"], Value::Null);
        assert_eq!(first["total_accesses"], 360);
        assert_eq!(first["first_seen"], JULY_MS);
        assert_eq!(first["last_seen"], NOVEMBER_MS);
        // Days of the year the row was last added to in.
        assert_eq!(first["days"], "2021-07-23=357; 2021-11-22=3");
        assert_eq!(first["values"], Value::Null);

        let second = &entries[1];
        assert_eq!(second["address"], "::1");
        assert_eq!(second["client_name"], "dc");
        assert_eq!(second["tenant_id"], Value::Null);
        assert_eq!(second["last_seen"], Value::Null);
        // With no last time, the year is that of the first.
        assert_eq!(second["days"], "2021-01-01=1");

        let third = &entries[2];
        assert_eq!(third["address"], "abcd");
        assert_eq!(third["role_guid"], Value::Null);
        assert_eq!(third["role_name"], Value::Null);
        assert_eq!(third["days"], Value::Null);
    }

    #[test]
    fn the_other_tables_are_reported_row_for_row() {
        let entries = UserAccessLogging
            .parse(&[current(false), identity()])
            .unwrap();
        let dns = &entries[3];
        assert_eq!(dns["database_state"], "clean");
        assert_eq!(dns["address"], "10.1.2.3");
        assert_eq!(dns["host_name"], "laptop7");
        assert_eq!(dns["last_seen"], JULY_MS);

        let access = &entries[4];
        assert_eq!(access["role_guid"], ROLE_TEXT);
        assert_eq!(access["role_name"], "Active Directory Domain Services");
        assert_eq!(
            (&access["first_seen"], &access["last_seen"]),
            (&json!(JULY_MS), &json!(NOVEMBER_MS))
        );

        // Columns with no field of their own are written out, times and
        // GUIDs as they are usually written.
        let machine = &entries[5];
        assert_eq!(machine["last_seen"], NOVEMBER_MS);
        assert_eq!(
            machine["values"],
            format!("VmGuid={ROLE_TEXT}; CreationTime=2021-07-23T10:30:55.000Z; SerialNumber=VM-1")
        );

        let role = &entries[6];
        assert_eq!(
            role["source"],
            r"C:\Windows\System32\LogFiles\Sum\SystemIdentity.mdb"
        );
        assert_eq!(role["role_guid"], ROLE_TEXT);
        assert_eq!(role["role_name"], "Active Directory Domain Services");
        assert_eq!(role["values"], "ProductName=Windows Server");

        assert_eq!(entries[7]["values"], "Year=2021; FileName=Current.mdb");

        // Without the list of roles, a role is its GUID alone.
        let alone = UserAccessLogging.parse(&[current(false)]).unwrap();
        assert_eq!(alone[0]["role_guid"], ROLE_TEXT);
        assert_eq!(alone[0]["role_name"], Value::Null);
    }

    #[test]
    fn a_file_that_is_no_database_is_reported_and_not_fatal() {
        let junk = SourceFile::from_bytes(
            r"C:\Windows\System32\LogFiles\Sum\{A}.mdb",
            b"junk".to_vec(),
        );
        let entries = UserAccessLogging.parse(&[junk, current(false)]).unwrap();
        assert!(entries[0]["error"].is_string());
        assert_eq!(entries[0]["record"], Value::Null);
        assert_eq!(entries[1]["record"], "client");
        assert!(UserAccessLogging.parse(&[]).unwrap().is_empty());
    }

    #[test]
    fn a_day_of_the_year_is_a_date_or_nothing() {
        assert_eq!(date_of(60, NOVEMBER_MS).as_deref(), Some("2021-03-01"));
        // 2024 has a 29 February, and a day 366.
        assert_eq!(
            date_of(60, 1_709_251_200_000).as_deref(),
            Some("2024-02-29")
        );
        assert_eq!(
            date_of(366, 1_709_251_200_000).as_deref(),
            Some("2024-12-31")
        );
        assert_eq!(date_of(366, NOVEMBER_MS), None);
        assert_eq!(date_of(0, NOVEMBER_MS), None);
        assert_eq!(guid(&[1, 2, 3]), None);
    }
}
