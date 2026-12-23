//! What was installed on a Mac by the tools that install from the
//! command line, and what each application fetched and kept.
//!
//! `software_packages`: one entry for each package a package manager
//! has installed, from the manager's own record of it. None of these
//! go through the installer macOS keeps a history of, so they are in
//! no other list of what is installed.
//! - Homebrew: the receipt it writes in each formula's folder and each
//!   cask's (`manager` is `homebrew` or `homebrew_cask`).
//! - MacPorts: its registry, a database (`macports`).
//! - npm: the `package.json` of each package installed for every
//!   project (`npm`).
//! - Python: the `METADATA` of each distribution in a folder of
//!   packages that is not a project's own (`python`).
//!
//! Entry fields:
//!   source, username, user_sid
//!   manager
//!   name, version
//!   installed           when, UTC epoch ms, where the record has it
//!   requested           true if someone asked for it, false if it came
//!                       in as something another needed
//!   origin              where it came from: Homebrew's tap, a port's
//!                       place in the tree
//!   state               of a port: `installed` (active) or `imaged`
//!   architecture
//!   manager_version     the version of the manager that installed it
//!   summary             what the package says it is
//!   file_modified       when the record was last written
//!   error
//!
//! `app_network_cache`: what each application fetched over the network
//! and kept, from the `Cache.db` the system keeps for it. One entry for
//! each response kept: the address, when, and how it was asked for and
//! answered. What was fetched is not read.
//!   source, username, user_sid
//!   application         the folder the cache is in, the application's
//!                       identifier
//!   entry_id
//!   url
//!   time                when it was kept, UTC epoch ms
//!   method              `GET`, `POST`
//!   status              the answer's number, 200 and the like
//!   content_type
//!   expected_size       how long the answer said it would be
//!   user_agent          what the application called itself
//!   partition           the site it was fetched for, where kept apart
//!   storage_policy      as the system numbers it
//!   data_on_disk        true if what was fetched is in a file beside
//!   data_file           that file's name, in `fsCachedData`
//!   data_size           its size where it is in the database itself
//!   error

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_databases::blank;
use crate::sqlite::{is_side_file, open_beside, Database, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

const PACKAGE_FIELDS: [&str; 15] = [
    "source",
    "username",
    "user_sid",
    "manager",
    "name",
    "version",
    "installed",
    "requested",
    "origin",
    "state",
    "architecture",
    "manager_version",
    "summary",
    "file_modified",
    "error",
];

const CACHE_FIELDS: [&str; 19] = [
    "source",
    "username",
    "user_sid",
    "application",
    "entry_id",
    "url",
    "time",
    "method",
    "status",
    "content_type",
    "expected_size",
    "user_agent",
    "partition",
    "storage_policy",
    "data_on_disk",
    "data_file",
    "data_size",
    "file_modified",
    "error",
];

/// The part of a path after the folder named, and the one after that.
fn after<'a>(path: &'a str, folder: &str) -> (Option<&'a str>, Option<&'a str>) {
    let mut parts = path.split('/').skip_while(|part| *part != folder).skip(1);
    (parts.next(), parts.next())
}

fn start(source: &SourceFile, fields: &[&str], manager: &str) -> Map<String, Value> {
    let mut entry = blank(source, fields);
    entry.insert("manager".into(), json!(manager));
    entry.insert("file_modified".into(), json!(source.modified));
    entry
}

/// A receipt Homebrew wrote, of a formula or of a cask.
fn receipt(source: &SourceFile, bytes: &[u8], entries: &mut Vec<Value>) -> Result<(), String> {
    let read: Value =
        serde_json::from_slice(bytes).map_err(|why| format!("the receipt is not JSON: {why}"))?;
    let path = &source.original_path;
    let cask = path.contains("/Caskroom/");
    let mut entry = start(
        source,
        &PACKAGE_FIELDS,
        if cask { "homebrew_cask" } else { "homebrew" },
    );
    let (name, version) = after(path, if cask { "Caskroom" } else { "Cellar" });
    entry.insert("name".into(), json!(name));
    let version = match cask {
        true => read["source"]["version"].as_str(),
        false => version,
    };
    entry.insert("version".into(), json!(version));
    entry.insert(
        "installed".into(),
        json!(read["time"].as_i64().map(|seconds| seconds * 1000)),
    );
    entry.insert("requested".into(), read["installed_on_request"].clone());
    entry.insert("origin".into(), read["source"]["tap"].clone());
    entry.insert("architecture".into(), read["arch"].clone());
    entry.insert("manager_version".into(), read["homebrew_version"].clone());
    entries.push(Value::Object(entry));
    Ok(())
}

/// The ports in MacPorts' registry.
fn ports(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    database.rows("ports", &mut |_, row| {
        let mut entry = start(source, &PACKAGE_FIELDS, "macports");
        entry.insert("name".into(), json!(row.string("name")));
        // A port's version is its version, the revision of its
        // portfile and the variants it was built with.
        let version = row.string("version").map(|version| {
            let revision = row.integer("revision").unwrap_or(0);
            let variants = row.string("variants").unwrap_or_default();
            format!("{version}_{revision}{variants}")
        });
        entry.insert("version".into(), json!(version));
        entry.insert(
            "installed".into(),
            json!(row.integer("date").map(|seconds| seconds * 1000)),
        );
        entry.insert(
            "requested".into(),
            json!(row.integer("requested").map(|asked| asked != 0)),
        );
        entry.insert("origin".into(), json!(row.string("location")));
        entry.insert("state".into(), json!(row.string("state")));
        entry.insert("architecture".into(), json!(row.string("archs")));
        entries.push(Value::Object(entry));
        Ok(())
    })
}

/// A package npm installed, from its `package.json`.
fn node(source: &SourceFile, bytes: &[u8], entries: &mut Vec<Value>) -> Result<(), String> {
    let read: Value = serde_json::from_slice(bytes)
        .map_err(|why| format!("the package's description is not JSON: {why}"))?;
    let mut entry = start(source, &PACKAGE_FIELDS, "npm");
    entry.insert("name".into(), read["name"].clone());
    entry.insert("version".into(), read["version"].clone());
    entry.insert("summary".into(), read["description"].clone());
    entries.push(Value::Object(entry));
    Ok(())
}

/// A Python distribution, from the head of its `METADATA`.
fn python(source: &SourceFile, bytes: &[u8], entries: &mut Vec<Value>) -> Result<(), String> {
    let text = String::from_utf8_lossy(bytes);
    let mut entry = start(source, &PACKAGE_FIELDS, "python");
    // The head ends at the first empty line; the rest is the
    // package's own account of itself.
    for line in text.lines().take_while(|line| !line.trim().is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let field = match name.trim() {
            "Name" => "name",
            "Version" => "version",
            "Summary" => "summary",
            _ => continue,
        };
        entry.insert(field.into(), json!(value.trim()));
    }
    if entry["name"].is_null() {
        return Err("the distribution's description names nothing".into());
    }
    entries.push(Value::Object(entry));
    Ok(())
}

pub struct SoftwarePackages;

impl Parser for SoftwarePackages {
    fn artifact_id(&self) -> &'static str {
        "software_packages"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &PACKAGE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources
            .iter()
            .filter(|source| !is_side_file(&source.original_path))
        {
            let path = &source.original_path;
            let read = if path.ends_with("registry.db") {
                match open_beside(sources, source)? {
                    Ok(opened) => ports(source, &opened, &mut entries),
                    Err(why) => Err(why),
                }
            } else {
                let bytes = bytes_of(source)?;
                if path.ends_with("INSTALL_RECEIPT.json") {
                    receipt(source, &bytes, &mut entries)
                } else if path.ends_with("package.json") {
                    node(source, &bytes, &mut entries)
                } else {
                    python(source, &bytes, &mut entries)
                }
            };
            if let Err(why) = read {
                let mut entry = blank(source, &PACKAGE_FIELDS);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

/// `2024-03-01 09:30:00`, which is how the cache writes a time, as UTC
/// epoch milliseconds.
fn written_time(text: &str) -> Option<i64> {
    let (date, time) = text.trim().split_once(' ')?;
    let mut date = date.split('-').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (date.next()??, date.next()??, date.next()??);
    let mut time = time.split(':').map(|part| part.parse::<f64>().ok());
    let (hour, minute, second) = (time.next()??, time.next()??, time.next()??);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // The days from the start of 1970 to a date, by the count of the
    // years as they run from March.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    let seconds = days * 86_400 + (hour * 3600.0 + minute * 60.0) as i64;
    Some(seconds * 1000 + (second * 1000.0) as i64)
}

/// The list a request or an answer is kept as.
fn kept_list(blob: Option<&[u8]>) -> Vec<Value> {
    blob.and_then(|bytes| crate::plist::read(bytes).ok())
        .map(|read| read.to_json())
        .and_then(|read| read["Array"].as_array().cloned())
        .unwrap_or_default()
}

/// A header of a request or an answer, whatever the case of its name.
fn header<'a>(list: &'a [Value], name: &str) -> Option<&'a Value> {
    list.iter()
        .filter_map(Value::as_object)
        .flat_map(|headers| headers.iter())
        .find(|(key, value)| key.eq_ignore_ascii_case(name) && value.is_string())
        .map(|(_, value)| value)
}

fn responses(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    // What was asked and answered, and where what was fetched is, by
    // the number of the entry.
    let mut asked: std::collections::HashMap<i64, (Vec<Value>, Vec<Value>)> = Default::default();
    if database.has_table("cfurl_cache_blob_data") {
        database.rows("cfurl_cache_blob_data", &mut |number, row| {
            let number = row.integer("entry_ID").unwrap_or(number);
            asked.insert(
                number,
                (
                    kept_list(row.blob("request_object")),
                    kept_list(row.blob("response_object")),
                ),
            );
            Ok(())
        })?;
    }
    let mut fetched: std::collections::HashMap<i64, (Option<bool>, Option<String>, Option<usize>)> =
        Default::default();
    if database.has_table("cfurl_cache_receiver_data") {
        database.rows("cfurl_cache_receiver_data", &mut |number, row| {
            let number = row.integer("entry_ID").unwrap_or(number);
            let on_disk = row.integer("isDataOnFS").map(|on| on != 0);
            let (file, size) = match row.cell("receiver_data") {
                Some(Cell::Text(name)) if on_disk == Some(true) => (Some(name.clone()), None),
                Some(Cell::Text(text)) => (None, Some(text.len())),
                Some(Cell::Blob(bytes)) => (None, Some(bytes.len())),
                _ => (None, None),
            };
            fetched.insert(number, (on_disk, file, size));
            Ok(())
        })?;
    }
    let (_, application) = after(&source.original_path, "Library");
    let application = match after(&source.original_path, "Caches") {
        (Some(folder), Some(_)) => Some(folder),
        _ => application,
    };
    database.rows("cfurl_cache_response", &mut |number, row| {
        let number = row.integer("entry_ID").unwrap_or(number);
        let mut entry = blank(source, &CACHE_FIELDS);
        entry.insert("file_modified".into(), json!(source.modified));
        entry.insert("application".into(), json!(application));
        entry.insert("entry_id".into(), json!(number));
        entry.insert("url".into(), json!(row.string("request_key")));
        entry.insert(
            "time".into(),
            json!(row
                .string("time_stamp")
                .and_then(|text| written_time(&text))),
        );
        entry.insert("partition".into(), json!(row.string("partition")));
        entry.insert(
            "storage_policy".into(),
            json!(row.integer("storage_policy")),
        );
        if let Some((request, answer)) = asked.get(&number) {
            let method = request.iter().filter_map(Value::as_str).find(|text| {
                matches!(
                    *text,
                    "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "PATCH" | "OPTIONS" | "CONNECT"
                )
            });
            entry.insert("method".into(), json!(method));
            entry.insert("user_agent".into(), json!(header(request, "User-Agent")));
            entry.insert(
                "status".into(),
                json!(answer.get(3).and_then(Value::as_i64)),
            );
            entry.insert("content_type".into(), json!(header(answer, "Content-Type")));
            entry.insert(
                "expected_size".into(),
                json!(answer
                    .get(5)
                    .and_then(Value::as_i64)
                    .filter(|size| *size >= 0)),
            );
        }
        if let Some((on_disk, file, size)) = fetched.get(&number) {
            entry.insert("data_on_disk".into(), json!(on_disk));
            entry.insert("data_file".into(), json!(file));
            entry.insert("data_size".into(), json!(size));
        }
        entries.push(Value::Object(entry));
        Ok(())
    })
}

pub struct AppNetworkCache;

impl Parser for AppNetworkCache {
    fn artifact_id(&self) -> &'static str {
        "app_network_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CACHE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        crate::mac_databases::each_database(sources, &CACHE_FIELDS, responses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text};
    use crate::plist::Plist;
    use crate::sqlite::build::database as made_database;
    use crate::sqlite::Value as V;

    #[test]
    fn each_manager_s_record_of_a_package_is_an_entry() {
        let formula = br#"{"homebrew_version":"4.2.0","installed_on_request":false,"time":1709285400,"arch":"arm64","source":{"tap":"homebrew/core","spec":"stable"}}"#;
        let cask = br#"{"homebrew_version":"4.2.1","installed_on_request":true,"time":1709285401,"arch":"arm64","source":{"tap":"homebrew/cask","version":"3.1,45"}}"#;
        let registry = made_database(&[(
            "ports",
            "CREATE TABLE ports (id INTEGER PRIMARY KEY, name TEXT, portfile TEXT, location TEXT, epoch INTEGER, version TEXT, revision INTEGER, variants TEXT, requested_variants TEXT, state TEXT, date DATETIME, installtype TEXT, archs TEXT, requested INTEGER)",
            vec![(
                1,
                vec![
                    V::Null,
                    V::Text("example-port".into()),
                    V::Text("abc".into()),
                    V::Text("/opt/local/var/macports/software/example-port/example.tbz2".into()),
                    V::Integer(0),
                    V::Text("2.4".into()),
                    V::Integer(1),
                    V::Text("+universal".into()),
                    V::Text(String::new()),
                    V::Text("installed".into()),
                    V::Integer(1_709_285_402),
                    V::Text("image".into()),
                    V::Text("arm64".into()),
                    V::Integer(1),
                ],
            )],
        )]);
        let node = br#"{"name":"@example/tool","version":"1.2.3","description":"An example."}"#;
        let python =
            b"Metadata-Version: 2.1\nName: example-dist\nVersion: 0.9\nSummary: An example.\n\nName: not this one\n";
        let entries = SoftwarePackages
            .parse(&[
                SourceFile::from_bytes(
                    "/opt/homebrew/Cellar/example/1.2_1/INSTALL_RECEIPT.json",
                    formula.to_vec(),
                ),
                SourceFile::from_bytes(
                    "/opt/homebrew/Caskroom/example-app/.metadata/INSTALL_RECEIPT.json",
                    cask.to_vec(),
                ),
                SourceFile::from_bytes("/opt/local/var/macports/registry/registry.db", registry),
                SourceFile::from_bytes(
                    "/opt/homebrew/lib/node_modules/@example/tool/package.json",
                    node.to_vec(),
                ),
                SourceFile::from_bytes(
                    "/Users/ada/Library/Python/3.9/lib/python/site-packages/example_dist-0.9.dist-info/METADATA",
                    python.to_vec(),
                ),
                SourceFile::from_bytes(
                    "/usr/local/Cellar/broken/1.0/INSTALL_RECEIPT.json",
                    b"not a receipt".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("software_packages", SoftwarePackages.fields(), &entries);
        let seen: Vec<_> = entries
            .iter()
            .map(|entry| {
                (
                    entry["manager"].as_str().unwrap_or("-"),
                    entry["name"].as_str().unwrap_or("-"),
                    entry["version"].as_str().unwrap_or("-"),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("homebrew", "example", "1.2_1"),
                ("homebrew_cask", "example-app", "3.1,45"),
                ("macports", "example-port", "2.4_1+universal"),
                ("npm", "@example/tool", "1.2.3"),
                ("python", "example-dist", "0.9"),
                ("-", "-", "-"),
            ]
        );
        assert_eq!(
            (&entries[0]["installed"], &entries[0]["requested"]),
            (&json!(1_709_285_400_000_i64), &json!(false))
        );
        assert_eq!(
            (&entries[0]["origin"], &entries[0]["manager_version"]),
            (&json!("homebrew/core"), &json!("4.2.0"))
        );
        assert_eq!(
            (&entries[2]["state"], &entries[2]["requested"]),
            (&json!("installed"), &json!(true))
        );
        assert_eq!(entries[2]["installed"], 1_709_285_402_000_i64);
        assert_eq!(entries[3]["summary"], "An example.");
        assert_eq!(entries[4]["username"], "ada");
        assert!(entries[5]["error"].is_string());
    }

    #[test]
    fn a_kept_response_is_an_entry_with_how_it_was_asked_and_answered() {
        let list = |items: Vec<Plist>| binary(&dict(&[("Array", Plist::List(items))]));
        let request = list(vec![
            Plist::Bool(false),
            text("x"),
            text("GET"),
            dict(&[("User-Agent", text("Example/1.0"))]),
        ]);
        let answer = list(vec![
            text("x"),
            Plist::Real(1.0),
            Plist::Integer(0),
            Plist::Integer(200),
            dict(&[("content-type", text("application/json"))]),
            Plist::Integer(4096),
        ]);
        let made = made_database(&[
            (
                "cfurl_cache_response",
                "CREATE TABLE cfurl_cache_response(entry_ID INTEGER PRIMARY KEY, version INTEGER, hash_value INTEGER, storage_policy INTEGER, request_key TEXT, time_stamp, partition TEXT)",
                vec![
                    (
                        1,
                        vec![
                            V::Null,
                            V::Integer(0),
                            V::Integer(7),
                            V::Integer(0),
                            V::Text("https://example.com/api/list".into()),
                            V::Text("2024-03-01 09:30:00".into()),
                            V::Null,
                        ],
                    ),
                    (
                        2,
                        vec![
                            V::Null,
                            V::Integer(0),
                            V::Integer(8),
                            V::Integer(2),
                            V::Text("https://example.com/picture.png".into()),
                            V::Text("2024-03-01 09:30:01".into()),
                            V::Text("https://example.org".into()),
                        ],
                    ),
                ],
            ),
            (
                "cfurl_cache_blob_data",
                "CREATE TABLE cfurl_cache_blob_data(entry_ID INTEGER PRIMARY KEY, response_object BLOB, request_object BLOB, proto_props BLOB, user_info BLOB)",
                vec![(
                    1,
                    vec![V::Null, V::Blob(answer), V::Blob(request), V::Null, V::Null],
                )],
            ),
            (
                "cfurl_cache_receiver_data",
                "CREATE TABLE cfurl_cache_receiver_data(entry_ID INTEGER PRIMARY KEY, isDataOnFS INTEGER, receiver_data BLOB)",
                vec![
                    (1, vec![V::Null, V::Integer(0), V::Blob(vec![1, 2, 3])]),
                    (
                        2,
                        vec![
                            V::Null,
                            V::Integer(1),
                            V::Text("11111111-2222-3333-4444-555555555555".into()),
                        ],
                    ),
                ],
            ),
        ]);
        let entries = AppNetworkCache
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Caches/com.example.app/Cache.db",
                made,
            )])
            .unwrap();
        crate::assert_declared_fields("app_network_cache", AppNetworkCache.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(
            (&first["application"], &first["username"], &first["url"]),
            (
                &json!("com.example.app"),
                &json!("ada"),
                &json!("https://example.com/api/list")
            )
        );
        assert_eq!(first["time"], 1_709_285_400_000_i64);
        assert_eq!(
            (&first["method"], &first["status"], &first["content_type"]),
            (&json!("GET"), &json!(200), &json!("application/json"))
        );
        assert_eq!(
            (&first["user_agent"], &first["expected_size"]),
            (&json!("Example/1.0"), &json!(4096))
        );
        assert_eq!(
            (&first["data_on_disk"], &first["data_size"]),
            (&json!(false), &json!(3))
        );
        let second = &entries[1];
        assert_eq!(
            (&second["data_on_disk"], &second["data_file"]),
            (&json!(true), &json!("11111111-2222-3333-4444-555555555555"))
        );
        assert_eq!(second["partition"], "https://example.org");
        assert_eq!(second["method"], Value::Null);
        assert_eq!(written_time("1970-01-02 00:00:01.5"), Some(86_401_500));
        assert_eq!(written_time("not a time"), None);
    }

    /// Prints counts of what the files named hold. `FS_PACKAGES` and
    /// `FS_CACHES` are lists of paths, a colon between.
    #[test]
    #[ignore]
    fn real() {
        let sources = |name: &str| -> Vec<SourceFile> {
            std::env::var(name)
                .unwrap_or_default()
                .split(':')
                .filter(|path| !path.is_empty())
                // One this account may not read is left out.
                .filter_map(|path| Some(SourceFile::from_bytes(path, std::fs::read(path).ok()?)))
                .collect()
        };
        let mut counts = std::collections::BTreeMap::new();
        for entry in SoftwarePackages.parse(&sources("FS_PACKAGES")).unwrap() {
            let key = (
                entry["manager"].as_str().unwrap_or("-").to_string(),
                entry["error"].is_string(),
                entry["version"].is_string(),
                entry["installed"].is_number(),
            );
            *counts.entry(key).or_insert(0u32) += 1;
        }
        println!("packages {counts:?}");
        let mut counts = std::collections::BTreeMap::new();
        for entry in AppNetworkCache.parse(&sources("FS_CACHES")).unwrap() {
            let key = (
                entry["error"].is_string(),
                entry["time"].is_number(),
                entry["method"].is_string(),
                entry["status"].is_number(),
                entry["data_on_disk"] == true,
            );
            *counts.entry(key).or_insert(0u32) += 1;
        }
        println!("cache (error, time, method, status, on disk) {counts:?}");
    }
}
