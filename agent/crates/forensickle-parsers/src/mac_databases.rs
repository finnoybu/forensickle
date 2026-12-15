//! Three databases macOS keeps about what a person and their programs
//! did: what was downloaded, what each program was allowed, and what was
//! in use when.
//!
//! `quarantine_events`: when a program that says it downloads things (a
//! browser, a mail or chat program, AirDrop) saves a file, macOS notes it
//! in the user's `QuarantineEventsV2` and marks the file, so that it can
//! ask before the file is first opened. The note stays when the file is
//! deleted and when the browser's own history is cleared. One entry for
//! each. Entry fields:
//!   source, username, user_sid   the database, and whose it is
//!   event_id            the event's own identifier, which the mark on the
//!                       file also carries
//!   time                when the file was saved
//!   agent_bundle_identifier, agent_name
//!                       the program that saved it
//!   data_url            where the file came from
//!   origin_url, origin_title
//!                       the page that led to it
//!   origin_alias        an alias to where it came from, which older
//!                       versions of macOS kept: its bytes, in hex
//!   sender_name, sender_address
//!                       who sent it, for an attachment
//!   type_number, type   what kind of arrival it was: `web download`,
//!                       `other download`, `email attachment`,
//!                       `instant message attachment`,
//!                       `calendar event attachment`, `other attachment`
//!
//! `tcc_database`: the answers to "may this program use the camera, read
//! the Documents folder, control another program" and the rest. One
//! database is the machine's and one is each user's. One entry for each
//! answer. Entry fields:
//!   source, username, user_sid
//!   scope               `system` for the machine's database, or `user`.
//!                       macOS 27 keeps a user's in a container under
//!                       `/private/var/containers`, whose path does not
//!                       name the user, so `username` is empty for it
//!   record              `permission`, or `database` for a line of
//!                       `REG.db`, the list macOS 27 keeps beside the
//!                       machine's database of the permissions databases
//!                       there are
//!   registered_path, first_seen, last_seen, trusted
//!                       for a `database`: where macOS knew it to be,
//!                       when it first and last saw it there, and whether
//!                       it trusts it. On the one macOS 27 machine seen,
//!                       a user's is listed at its older place, last seen
//!                       the day it was moved to the container, and the
//!                       container is not listed
//!   service             what was asked for, as macOS names it
//!   service_name        the same in the words System Settings uses, for
//!                       those known
//!   client              the program: a bundle identifier or a path
//!   client_type         `bundle identifier` or `path`
//!   client_path         the path, when the program is named by one
//!   auth_value, auth    the answer: `denied`, `unknown`, `allowed` or
//!                       `limited`. From `allowed` in the older layout
//!   auth_reason, auth_reason_name
//!                       how it came to be: `user consent`, `user set`,
//!                       `system set`, `MDM policy` and so on
//!   auth_version, flags as kept
//!   indirect_object_identifier, indirect_object_identifier_type
//!                       the program to be controlled, for Automation
//!   has_requirement     true if the answer is tied to the program's
//!                       signature
//!   last_modified, last_reminded
//!                       when the answer was last set, and when the
//!                       person was last reminded of it
//!   pid, boot_uuid      as kept, in newer versions
//!   prompt_count        how often the person was asked, in the older
//!                       layout
//!   on_disk_*           the file at `client_path` now
//!
//! `knowledgec`: a record of what was in use, kept for the system's own
//! suggestions: which application was in front, whether the screen was
//! lit or locked, what was plugged in. A newer macOS keeps most of this
//! elsewhere and the database holds little. One entry for each event.
//! Entry fields:
//!   source, username, user_sid
//!   scope               `system` for the machine's database, or `user`
//!   event_id            the row
//!   stream              what kind of event, as macOS names it
//!                       (`/app/usage`, `/display/isBacklit`)
//!   value_text, value_integer, value_double
//!                       what the event says: the application in use, a
//!                       state as a number
//!   start_time, end_time, duration_seconds
//!   created             when the row was written
//!   seconds_from_gmt    the machine's offset from UTC at the time
//!   uuid
//!   source_bundle_id, source_device_id, source_item_id, source_group_id
//!                       where the event came from; a device other than
//!                       this one, for one brought by iCloud
//!   metadata            what else is kept about the event, by the name
//!                       of each column that holds something
//!
//! `error` says why a database could not be read. Times are UTC epoch
//! milliseconds.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::browser::databases;
use crate::plist::mac_time;
use crate::psreadline::username_from_path;
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

/// An entry with every field empty but those that say where it is from.
pub(crate) fn blank(source: &SourceFile, fields: &[&str]) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in fields {
        entry.insert((*field).to_string(), Value::Null);
    }
    let user = username_from_path(&source.original_path);
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("username".into(), json!(user));
    entry.insert("user_sid".into(), json!(source.user_sid));
    if fields.contains(&"scope") {
        // macOS 27 keeps a user's permissions in a container of the
        // system's, whose path does not say whose it is.
        let users = user.is_some() || source.original_path.contains("/ProtectedSystem/");
        let scope = if users { "user" } else { "system" };
        entry.insert("scope".into(), json!(scope));
    }
    entry
}

/// Runs a reader over each database, and turns what stops one into an
/// entry that says so; what was read before that is kept.
pub(crate) fn each_database(
    sources: &[SourceFile],
    fields: &[&str],
    read: fn(&SourceFile, &Database<'_>, &mut Vec<Value>) -> Result<(), String>,
) -> Result<Vec<Value>, ParseError> {
    let mut entries = Vec::new();
    for (source, opened) in databases(sources)? {
        let failed = match opened {
            Ok(database) => read(source, &database, &mut entries).err(),
            Err(reason) => Some(reason),
        };
        if let Some(reason) = failed {
            let mut entry = blank(source, fields);
            entry.insert("error".into(), json!(reason));
            entries.push(Value::Object(entry));
        }
    }
    Ok(entries)
}

/// A time kept as seconds since the start of 2001. Zero is no time.
fn mac(cell: Option<&Cell>) -> Option<i64> {
    let seconds = match cell? {
        Cell::Real(seconds) => *seconds,
        Cell::Integer(seconds) => *seconds as f64,
        _ => return None,
    };
    (seconds != 0.0).then(|| mac_time(seconds)).flatten()
}

pub struct QuarantineEvents;

const QUARANTINE_FIELDS: [&str; 16] = [
    "source",
    "username",
    "user_sid",
    "event_id",
    "time",
    "agent_bundle_identifier",
    "agent_name",
    "data_url",
    "origin_url",
    "origin_title",
    "origin_alias",
    "sender_name",
    "sender_address",
    "type_number",
    "type",
    "error",
];

fn quarantine_type(number: i64) -> Option<&'static str> {
    Some(match number {
        0 => "web download",
        1 => "other download",
        2 => "email attachment",
        3 => "instant message attachment",
        4 => "calendar event attachment",
        5 => "other attachment",
        _ => return None,
    })
}

impl QuarantineEvents {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        database.rows("LSQuarantineEvent", &mut |_, row| {
            let mut entry = blank(source, &QUARANTINE_FIELDS);
            let mut text = |field: &str, column: &str| {
                entry.insert(field.into(), json!(row.string(column)));
            };
            text("event_id", "LSQuarantineEventIdentifier");
            text(
                "agent_bundle_identifier",
                "LSQuarantineAgentBundleIdentifier",
            );
            text("agent_name", "LSQuarantineAgentName");
            text("data_url", "LSQuarantineDataURLString");
            text("origin_url", "LSQuarantineOriginURLString");
            text("origin_title", "LSQuarantineOriginTitle");
            let alias = row
                .blob("LSQuarantineOriginAlias")
                .filter(|bytes| !bytes.is_empty())
                .map(|bytes| {
                    bytes
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                });
            text("sender_name", "LSQuarantineSenderName");
            text("sender_address", "LSQuarantineSenderAddress");
            let number = row.integer("LSQuarantineTypeNumber");
            entry.insert("time".into(), json!(mac(row.cell("LSQuarantineTimeStamp"))));
            entry.insert("type_number".into(), json!(number));
            entry.insert("origin_alias".into(), json!(alias));
            entry.insert("type".into(), json!(number.and_then(quarantine_type)));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for QuarantineEvents {
    fn artifact_id(&self) -> &'static str {
        "quarantine_events"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &QUARANTINE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, &QUARANTINE_FIELDS, Self::read)
    }
}

pub struct Permissions;

const PERMISSION_FIELDS: [&str; 39] = [
    "source",
    "username",
    "user_sid",
    "scope",
    "record",
    "registered_path",
    "first_seen",
    "last_seen",
    "trusted",
    "service",
    "service_name",
    "client",
    "client_type",
    "client_path",
    "auth_value",
    "auth",
    "auth_reason",
    "auth_reason_name",
    "auth_version",
    "flags",
    "indirect_object_identifier",
    "indirect_object_identifier_type",
    "has_requirement",
    "last_modified",
    "last_reminded",
    "pid",
    "boot_uuid",
    "prompt_count",
    "error",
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

/// What a service is called in System Settings, for those it lists.
fn service_name(service: &str) -> Option<&'static str> {
    Some(match service.strip_prefix("kTCCService")? {
        "SystemPolicyAllFiles" => "Full Disk Access",
        "SystemPolicySysAdminFiles" => "Administer the computer's files",
        "SystemPolicyDesktopFolder" => "Desktop folder",
        "SystemPolicyDocumentsFolder" => "Documents folder",
        "SystemPolicyDownloadsFolder" => "Downloads folder",
        "SystemPolicyNetworkVolumes" => "Network volumes",
        "SystemPolicyRemovableVolumes" => "Removable volumes",
        "SystemPolicyDeveloperFiles" => "Developer tools",
        "SystemPolicyAppBundles" => "App management",
        "SystemPolicyAppData" => "Other apps' data",
        "Accessibility" => "Accessibility",
        "AppleEvents" => "Automation",
        "PostEvent" => "Send keystrokes and clicks",
        "ListenEvent" => "Input Monitoring",
        "ScreenCapture" => "Screen Recording",
        "Camera" => "Camera",
        "Microphone" => "Microphone",
        "AddressBook" => "Contacts",
        "Calendar" => "Calendars",
        "Reminders" => "Reminders",
        "Photos" => "Photos",
        "PhotosAdd" => "Add to Photos",
        "MediaLibrary" => "Media and Apple Music",
        "Location" | "Liverpool" => "Location",
        "BluetoothAlways" => "Bluetooth",
        "SpeechRecognition" => "Speech Recognition",
        "Motion" => "Motion and Fitness",
        "FileProviderDomain" => "Files of a cloud provider",
        "FileProviderPresence" => "See when cloud files are in use",
        "FocusStatus" => "Focus",
        "EndpointSecurityClient" => "Endpoint security",
        "DeveloperTool" => "Developer tools",
        "WillowHomeKit" | "Willow" => "HomeKit",
        "UserTracking" => "Tracking",
        _ => return None,
    })
}

fn auth_reason_name(reason: i64) -> Option<&'static str> {
    Some(match reason {
        1 => "error",
        2 => "user consent",
        3 => "user set",
        4 => "system set",
        5 => "service policy",
        6 => "MDM policy",
        7 => "override policy",
        8 => "missing usage string",
        9 => "prompt timeout",
        10 => "preflight unknown",
        11 => "entitled",
        12 => "app type policy",
        _ => return None,
    })
}

impl Permissions {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        // `REG.db`, beside the machine's database, is the list macOS
        // keeps of the permissions databases there are.
        if database.has_table("registry") && !database.has_table("access") {
            return database.rows("registry", &mut |_, row: &Row<'_>| {
                let mut entry = blank(source, &PERMISSION_FIELDS);
                // Seconds, counted from 2001 or from 1970: a number of
                // this size from 1970 would be a time before 2018.
                let time = |column: &str| match row.cell(column) {
                    Some(Cell::Real(seconds)) if *seconds > 1.5e9 => {
                        Some(((*seconds * 1e6).round() as i64).div_euclid(1000))
                    }
                    Some(Cell::Integer(seconds)) if *seconds > 1_500_000_000 => {
                        Some(seconds.saturating_mul(1000))
                    }
                    cell => mac(cell),
                };
                entry.insert("record".into(), json!("database"));
                entry.insert("registered_path".into(), json!(row.string("abs_path")));
                entry.insert("first_seen".into(), json!(time("first_seen")));
                entry.insert("last_seen".into(), json!(time("last_seen")));
                entry.insert(
                    "trusted".into(),
                    json!(row.integer("trusted").map(|trusted| trusted != 0)),
                );
                entries.push(Value::Object(entry));
                Ok(())
            });
        }
        database.rows("access", &mut |_, row: &Row<'_>| {
            let mut entry = blank(source, &PERMISSION_FIELDS);
            entry.insert("record".into(), json!("permission"));
            let service = row.string("service");
            let client = row.string("client");
            let by_path = row.integer("client_type") == Some(1);
            entry.insert(
                "service_name".into(),
                json!(service.as_deref().and_then(service_name)),
            );
            entry.insert("service".into(), json!(service));
            entry.insert(
                "client_type".into(),
                json!(row.integer("client_type").map(|kind| if kind == 1 {
                    "path"
                } else {
                    "bundle identifier"
                })),
            );
            entry.insert(
                "client_path".into(),
                json!(client.as_deref().filter(|_| by_path)),
            );
            entry.insert("client".into(), json!(client));
            // The older layout has only whether it was allowed.
            let value = row.integer("auth_value");
            let auth = match (value, row.integer("allowed")) {
                (Some(0), _) | (None, Some(0)) => Some("denied"),
                (Some(1), _) => Some("unknown"),
                (Some(2), _) | (None, Some(1)) => Some("allowed"),
                (Some(3), _) => Some("limited"),
                _ => None,
            };
            entry.insert("auth_value".into(), json!(value));
            entry.insert("auth".into(), json!(auth));
            let reason = row.integer("auth_reason");
            entry.insert("auth_reason".into(), json!(reason));
            entry.insert(
                "auth_reason_name".into(),
                json!(reason.and_then(auth_reason_name)),
            );
            entry.insert("auth_version".into(), json!(row.integer("auth_version")));
            entry.insert("flags".into(), json!(row.integer("flags")));
            // `UNUSED` is what the column holds where it does not apply.
            entry.insert(
                "indirect_object_identifier".into(),
                json!(row
                    .string("indirect_object_identifier")
                    .filter(|object| object != "UNUSED")),
            );
            entry.insert(
                "indirect_object_identifier_type".into(),
                json!(row.integer("indirect_object_identifier_type")),
            );
            entry.insert(
                "has_requirement".into(),
                json!(row.blob("csreq").is_some_and(|bytes| !bytes.is_empty())),
            );
            let seconds = |column: &str| {
                row.integer(column)
                    .filter(|seconds| *seconds > 0)
                    .map(|seconds| seconds.saturating_mul(1000))
            };
            entry.insert("last_modified".into(), json!(seconds("last_modified")));
            entry.insert("last_reminded".into(), json!(seconds("last_reminded")));
            entry.insert("pid".into(), json!(row.integer("pid")));
            entry.insert(
                "boot_uuid".into(),
                json!(row.string("boot_uuid").filter(|uuid| uuid != "UNUSED")),
            );
            entry.insert("prompt_count".into(), json!(row.integer("prompt_count")));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for Permissions {
    fn artifact_id(&self) -> &'static str {
        "tcc_database"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &PERMISSION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = each_database(sources, &PERMISSION_FIELDS, Self::read)?;
        for entry in entries.iter_mut().filter_map(Value::as_object_mut) {
            blank_on_disk(entry);
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "client_path",
                modified: None,
                size: None,
                sha1: None,
                packages: false,
                hash_limit: None,
                size_low_32: false,
            }],
            ..crate::Endpoint::default()
        }
    }
}

pub struct KnowledgeC;

const KNOWLEDGE_FIELDS: [&str; 21] = [
    "source",
    "username",
    "user_sid",
    "scope",
    "event_id",
    "stream",
    "value_text",
    "value_integer",
    "value_double",
    "start_time",
    "end_time",
    "duration_seconds",
    "created",
    "seconds_from_gmt",
    "uuid",
    "source_bundle_id",
    "source_device_id",
    "source_item_id",
    "source_group_id",
    "metadata",
    "error",
];

/// What a row holds, by column, leaving out what is empty and the
/// columns the database keeps for itself.
fn held(row: &Row<'_>) -> Map<String, Value> {
    let mut out = Map::new();
    for column in row.columns() {
        if ["Z_PK", "Z_ENT", "Z_OPT"].contains(&column) {
            continue;
        }
        let value = match row.cell(column) {
            Some(Cell::Integer(number)) => json!(number),
            Some(Cell::Real(number)) => json!(number),
            Some(Cell::Text(text)) => json!(text),
            Some(Cell::Blob(bytes)) => json!(format!("({} bytes)", bytes.len())),
            Some(Cell::Null) | None => continue,
        };
        out.insert(column.to_string(), value);
    }
    out
}

impl KnowledgeC {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        let mut sources: HashMap<i64, [Option<String>; 4]> = HashMap::new();
        if database.has_table("ZSOURCE") {
            database.rows("ZSOURCE", &mut |number, row| {
                sources.insert(
                    row.integer("Z_PK").unwrap_or(number),
                    [
                        row.string("ZBUNDLEID"),
                        row.string("ZDEVICEID"),
                        row.string("ZITEMID"),
                        row.string("ZGROUPID"),
                    ],
                );
                Ok(())
            })?;
        }
        let mut metadata: HashMap<i64, Map<String, Value>> = HashMap::new();
        if database.has_table("ZSTRUCTUREDMETADATA") {
            database.rows("ZSTRUCTUREDMETADATA", &mut |number, row| {
                metadata.insert(row.integer("Z_PK").unwrap_or(number), held(row));
                Ok(())
            })?;
        }
        database.rows("ZOBJECT", &mut |number, row| {
            let mut entry = blank(source, &KNOWLEDGE_FIELDS);
            let (start, end) = (mac(row.cell("ZSTARTDATE")), mac(row.cell("ZENDDATE")));
            entry.insert(
                "event_id".into(),
                json!(row.integer("Z_PK").unwrap_or(number)),
            );
            entry.insert("stream".into(), json!(row.string("ZSTREAMNAME")));
            entry.insert("value_text".into(), json!(row.string("ZVALUESTRING")));
            entry.insert("value_integer".into(), json!(row.integer("ZVALUEINTEGER")));
            entry.insert(
                "value_double".into(),
                json!(match row.cell("ZVALUEDOUBLE") {
                    Some(Cell::Real(number)) => Some(*number),
                    Some(Cell::Integer(number)) => Some(*number as f64),
                    _ => None,
                }),
            );
            entry.insert("start_time".into(), json!(start));
            entry.insert("end_time".into(), json!(end));
            entry.insert(
                "duration_seconds".into(),
                json!(start
                    .zip(end)
                    .map(|(start, end)| (end - start) as f64 / 1000.0)),
            );
            entry.insert("created".into(), json!(mac(row.cell("ZCREATIONDATE"))));
            entry.insert(
                "seconds_from_gmt".into(),
                json!(row.integer("ZSECONDSFROMGMT")),
            );
            entry.insert("uuid".into(), json!(row.string("ZUUID")));
            if let Some(from) = row.integer("ZSOURCE").and_then(|id| sources.get(&id)) {
                entry.insert("source_bundle_id".into(), json!(from[0]));
                entry.insert("source_device_id".into(), json!(from[1]));
                entry.insert("source_item_id".into(), json!(from[2]));
                entry.insert("source_group_id".into(), json!(from[3]));
            }
            if let Some(more) = row
                .integer("ZSTRUCTUREDMETADATA")
                .and_then(|id| metadata.get(&id))
                .filter(|more| !more.is_empty())
            {
                entry.insert("metadata".into(), Value::Object(more.clone()));
            }
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for KnowledgeC {
    fn artifact_id(&self) -> &'static str {
        "knowledgec"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &KNOWLEDGE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, &KNOWLEDGE_FIELDS, Self::read)
    }
}

/// The authorization database: for each right a program may ask for,
/// who is given it and by what.
///
/// When a program asks macOS for a right (to sign in, to unlock a
/// setting, to install software) the answer is a rule in this database.
/// A rule may hand the question to a list of mechanisms, each a plugin
/// loaded into the window that asks for the password. A rule changed to
/// allow everyone, or a mechanism added to the sign-in rule, stays after
/// a restart and is seldom looked at.
///
/// One entry for each rule:
///   rule_name           the right, or the rule other rules name
///   kind                `right` or `rule`
///   class               `user`, `rule`, `evaluate-mechanisms`, `allow` or
///                       `deny`, as `security authorizationdb` names them
///   group               for `user`, the group whose members are given it
///   k_of_n              how many of the rules it names must agree
///   timeout             for how many seconds an answer is good
///   flags, tries, version
///   shared              true if one answer serves every program that asks
///   allow_root          true if root is given it without being asked
///   session_owner       true if whoever is signed in at the screen may
///                       answer
///   authenticate_user   true if the user must give a password
///                       (the four are read out of `flags`)
///   created, modified   UTC epoch ms
///   identifier          the program that set the rule, where it says
///   has_requirement     true if only a program signed in a given way
///                       may use it
///   comment
///   mechanisms          the plugins it asks, in order, each as
///                       `plugin:mechanism`, with `,privileged` for one
///                       run as root
///   delegates           the rules it hands the question to, in order
pub struct AuthorizationDb;

const AUTHORIZATION_FIELDS: [&str; 24] = [
    "source",
    "username",
    "user_sid",
    "rule_name",
    "kind",
    "class",
    "group",
    "k_of_n",
    "timeout",
    "flags",
    "shared",
    "allow_root",
    "session_owner",
    "authenticate_user",
    "tries",
    "version",
    "created",
    "modified",
    "identifier",
    "has_requirement",
    "comment",
    "mechanisms",
    "delegates",
    "error",
];

impl AuthorizationDb {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        use std::collections::HashMap;
        let mut mechanisms: HashMap<i64, String> = HashMap::new();
        if database.has_table("mechanisms") {
            database.rows("mechanisms", &mut |rowid, row| {
                let id = row.integer("id").unwrap_or(rowid);
                let mut name = row.string("plugin").unwrap_or_default();
                if let Some(param) = row.string("param").filter(|param| !param.is_empty()) {
                    name = format!("{name}:{param}");
                }
                if row.integer("privileged").unwrap_or(0) != 0 {
                    name.push_str(",privileged");
                }
                mechanisms.insert(id, name);
                Ok(())
            })?;
        }
        // For each rule, what it names, with the place of each in the order.
        let map = |table: &str, other: &str| -> Result<HashMap<i64, Vec<(i64, i64)>>, String> {
            let mut found: HashMap<i64, Vec<(i64, i64)>> = HashMap::new();
            if database.has_table(table) {
                database.rows(table, &mut |_, row| {
                    if let (Some(rule), Some(named)) = (row.integer("r_id"), row.integer(other)) {
                        let place = row.integer("ord").unwrap_or(0);
                        found.entry(rule).or_default().push((place, named));
                    }
                    Ok(())
                })?;
            }
            for list in found.values_mut() {
                list.sort_unstable();
            }
            Ok(found)
        };
        let asked = map("mechanisms_map", "m_id")?;
        let handed = map("delegates_map", "d_id")?;
        let mut names: HashMap<i64, String> = HashMap::new();
        database.rows("rules", &mut |rowid, row| {
            if let Some(name) = row.string("name") {
                names.insert(row.integer("id").unwrap_or(rowid), name);
            }
            Ok(())
        })?;
        database.rows("rules", &mut |rowid, row| {
            let id = row.integer("id").unwrap_or(rowid);
            let listed = |from: &HashMap<i64, Vec<(i64, i64)>>, by: &HashMap<i64, String>| {
                from.get(&id).map(|list| {
                    list.iter()
                        .map(|(_, named)| {
                            by.get(named).cloned().unwrap_or_else(|| named.to_string())
                        })
                        .collect::<Vec<_>>()
                })
            };
            let kind = row.integer("type");
            let class = row.integer("class");
            let mut entry = blank(source, &AUTHORIZATION_FIELDS);
            entry.insert("rule_name".into(), json!(row.string("name")));
            entry.insert(
                "kind".into(),
                json!(kind.map(|kind| match kind {
                    1 => "right".to_string(),
                    2 => "rule".to_string(),
                    other => other.to_string(),
                })),
            );
            entry.insert(
                "class".into(),
                json!(class.map(|class| match class {
                    1 => "user".to_string(),
                    2 => "rule".to_string(),
                    3 => "evaluate-mechanisms".to_string(),
                    4 => "allow".to_string(),
                    5 => "deny".to_string(),
                    other => other.to_string(),
                })),
            );
            entry.insert("group".into(), json!(row.string("group")));
            entry.insert("k_of_n".into(), json!(row.integer("kofn")));
            entry.insert("timeout".into(), json!(row.integer("timeout")));
            let flags = row.integer("flags");
            entry.insert("flags".into(), json!(flags));
            for (name, bit) in [
                ("shared", 1),
                ("allow_root", 2),
                ("session_owner", 4),
                ("authenticate_user", 8),
            ] {
                entry.insert(name.into(), json!(flags.map(|flags| flags & bit != 0)));
            }
            entry.insert("tries".into(), json!(row.integer("tries")));
            entry.insert("version".into(), json!(row.integer("version")));
            entry.insert("created".into(), json!(mac(row.cell("created"))));
            entry.insert("modified".into(), json!(mac(row.cell("modified"))));
            entry.insert("identifier".into(), json!(row.string("identifier")));
            entry.insert(
                "has_requirement".into(),
                json!(row
                    .blob("requirement")
                    .is_some_and(|bytes| !bytes.is_empty())),
            );
            entry.insert("comment".into(), json!(row.string("comment")));
            entry.insert("mechanisms".into(), json!(listed(&asked, &mechanisms)));
            entry.insert("delegates".into(), json!(listed(&handed, &names)));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for AuthorizationDb {
    fn artifact_id(&self) -> &'static str {
        "authorization_db"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &AUTHORIZATION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, &AUTHORIZATION_FIELDS, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    const MARCH_MS: i64 = 1_709_251_200_000;
    /// The same moment as macOS counts it.
    const MARCH_MAC: f64 = (MARCH_MS - 978_307_200_000) as f64 / 1000.0;

    fn text(text: &str) -> V {
        V::Text(text.to_string())
    }

    #[test]
    fn a_quarantine_event_says_what_was_saved_from_where_and_by_what() {
        let raw = database(&[(
            "LSQuarantineEvent",
            "CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT PRIMARY KEY NOT NULL, LSQuarantineTimeStamp REAL, LSQuarantineAgentBundleIdentifier TEXT, LSQuarantineAgentName TEXT, LSQuarantineDataURLString TEXT, LSQuarantineSenderName TEXT, LSQuarantineSenderAddress TEXT, LSQuarantineTypeNumber INTEGER, LSQuarantineOriginTitle TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineOriginAlias BLOB)",
            vec![
                (1, vec![text("0A1B2C3D-1"), V::Real(MARCH_MAC), text("com.example.browser"), text("Browser"), text("https://example.org/tool.zip"), V::Null, V::Null, V::Integer(0), V::Null, text("https://example.org/"), V::Null]),
                (2, vec![text("0A1B2C3D-2"), V::Real(MARCH_MAC + 60.0), text("com.example.mail"), text("Mail"), V::Null, text("Ada"), text("ada@example.com"), V::Integer(2), V::Null, V::Null, V::Null]),
            ],
        )]);
        let entries = QuarantineEvents
            .parse(&[
                SourceFile::from_bytes(
                    "/Users/ada/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
                    raw,
                ),
                SourceFile::from_bytes(
                    "/Users/grace/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
                    b"not a database".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("quarantine_events", QuarantineEvents.fields(), &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["event_id"], "0A1B2C3D-1");
        assert_eq!(entries[0]["time"], MARCH_MS);
        assert_eq!(entries[0]["agent_name"], "Browser");
        assert_eq!(entries[0]["data_url"], "https://example.org/tool.zip");
        assert_eq!(entries[0]["origin_url"], "https://example.org/");
        assert_eq!(entries[0]["origin_alias"], Value::Null);
        assert_eq!(entries[0]["type"], "web download");
        assert_eq!(entries[1]["time"], MARCH_MS + 60_000);
        assert_eq!(entries[1]["sender_address"], "ada@example.com");
        assert_eq!(entries[1]["type"], "email attachment");
        assert_eq!(entries[2]["username"], "grace");
        assert!(entries[2]["error"].is_string());
    }

    #[test]
    fn a_permission_says_what_was_asked_who_asked_and_the_answer() {
        let raw = database(&[(
            "access",
            "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL, auth_value INTEGER NOT NULL, auth_reason INTEGER NOT NULL, auth_version INTEGER NOT NULL, csreq BLOB, policy_id INTEGER, indirect_object_identifier_type INTEGER, indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED', indirect_object_code_identity BLOB, flags INTEGER, last_modified INTEGER NOT NULL DEFAULT 0, pid INTEGER, pid_version INTEGER, boot_uuid TEXT NOT NULL DEFAULT 'UNUSED', last_reminded INTEGER NOT NULL DEFAULT 0)",
            vec![
                (1, vec![text("kTCCServiceSystemPolicyAllFiles"), text("/usr/local/bin/helper"), V::Integer(1), V::Integer(2), V::Integer(4), V::Integer(1), V::Blob(vec![0xfa, 0xde]), V::Null, V::Integer(0), text("UNUSED"), V::Null, V::Integer(0), V::Integer(MARCH_MS / 1000), V::Null, V::Null, text("UNUSED"), V::Integer(0)]),
                (2, vec![text("kTCCServiceAppleEvents"), text("com.example.notes"), V::Integer(0), V::Integer(0), V::Integer(2), V::Integer(1), V::Null, V::Null, V::Integer(0), text("com.example.finder"), V::Null, V::Integer(0), V::Integer(MARCH_MS / 1000 + 5), V::Null, V::Null, text("UNUSED"), V::Integer(0)]),
            ],
        )]);
        let older = database(&[(
            "access",
            "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL, allowed INTEGER NOT NULL, prompt_count INTEGER NOT NULL, csreq BLOB)",
            vec![(1, vec![text("kTCCServiceSomethingNew"), text("com.example.old"), V::Integer(0), V::Integer(1), V::Integer(3), V::Null])],
        )]);
        let entries = Permissions
            .parse(&[
                SourceFile::from_bytes("/Library/Application Support/com.apple.TCC/TCC.db", raw),
                SourceFile::from_bytes(
                    "/Users/ada/Library/Application Support/com.apple.TCC/TCC.db",
                    older.clone(),
                ),
                SourceFile::from_bytes(
                    "/private/var/containers/Data/ProtectedSystem/0A1B2C3D/Data/Library/Application Support/com.apple.TCC/TCC.db",
                    older,
                ),
                SourceFile::from_bytes(
                    "/Library/Application Support/com.apple.TCC/REG.db",
                    database(&[(
                        "registry",
                        "CREATE TABLE registry (abs_path TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL, trusted INTEGER NOT NULL, PRIMARY KEY (abs_path))",
                        vec![
                            (1, vec![text("/private/var/containers/Data/ProtectedSystem/0A1B2C3D/Data/Library/Application Support/com.apple.TCC/TCC.db"), V::Real(MARCH_MAC), V::Real(MARCH_MS as f64 / 1000.0), V::Integer(1)]),
                        ],
                    )]),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("tcc_database", Permissions.fields(), &entries);
        assert_eq!(entries.len(), 5);
        let listed = &entries[4];
        assert_eq!(listed["record"], "database");
        assert_eq!(listed["scope"], "system");
        assert!(listed["registered_path"]
            .as_str()
            .unwrap()
            .ends_with("com.apple.TCC/TCC.db"));
        assert_eq!(listed["first_seen"], MARCH_MS);
        assert_eq!(listed["last_seen"], MARCH_MS);
        assert_eq!(listed["trusted"], true);
        assert_eq!(listed["service"], Value::Null);
        assert_eq!(entries[0]["record"], "permission");
        assert_eq!(entries[3]["scope"], "user");
        assert_eq!(entries[3]["username"], Value::Null);

        let helper = &entries[0];
        assert_eq!(helper["scope"], "system");
        assert_eq!(helper["service_name"], "Full Disk Access");
        assert_eq!(helper["client_type"], "path");
        assert_eq!(helper["client_path"], "/usr/local/bin/helper");
        assert_eq!(helper["auth"], "allowed");
        assert_eq!(helper["auth_reason_name"], "system set");
        assert_eq!(helper["has_requirement"], true);
        assert_eq!(helper["last_modified"], MARCH_MS);
        assert_eq!(helper["last_reminded"], Value::Null);
        assert_eq!(helper["indirect_object_identifier"], Value::Null);
        assert_eq!(helper["boot_uuid"], Value::Null);

        let notes = &entries[1];
        assert_eq!(notes["service_name"], "Automation");
        assert_eq!(notes["client_type"], "bundle identifier");
        assert_eq!(notes["client_path"], Value::Null);
        assert_eq!(notes["auth"], "denied");
        assert_eq!(notes["auth_reason_name"], "user consent");
        assert_eq!(notes["indirect_object_identifier"], "com.example.finder");
        assert_eq!(notes["has_requirement"], false);

        let old = &entries[2];
        assert_eq!(old["scope"], "user");
        assert_eq!(old["username"], "ada");
        assert_eq!(old["service_name"], Value::Null);
        assert_eq!(old["auth_value"], Value::Null);
        assert_eq!(old["auth"], "allowed");
        assert_eq!(old["prompt_count"], 3);
    }

    #[test]
    fn a_knowledge_event_says_what_was_in_use_when_and_where_it_came_from() {
        let raw = database(&[
            (
                "ZOBJECT",
                "CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZSTREAMNAME VARCHAR, ZVALUESTRING VARCHAR, ZVALUEINTEGER INTEGER, ZVALUEDOUBLE FLOAT, ZSTARTDATE TIMESTAMP, ZENDDATE TIMESTAMP, ZCREATIONDATE TIMESTAMP, ZSECONDSFROMGMT INTEGER, ZSOURCE INTEGER, ZSTRUCTUREDMETADATA INTEGER, ZUUID VARCHAR)",
                vec![
                    (5, vec![V::Null, V::Integer(11), text("/app/usage"), text("com.example.notes"), V::Null, V::Null, V::Real(MARCH_MAC), V::Real(MARCH_MAC + 90.5), V::Real(MARCH_MAC + 91.0), V::Integer(-18000), V::Integer(2), V::Integer(7), text("0A1B2C3D")]),
                    (6, vec![V::Null, V::Integer(11), text("/display/isBacklit"), V::Null, V::Integer(1), V::Null, V::Integer(MARCH_MAC as i64), V::Integer(MARCH_MAC as i64), V::Null, V::Integer(0), V::Null, V::Null, V::Null]),
                ],
            ),
            (
                "ZSOURCE",
                "CREATE TABLE ZSOURCE (Z_PK INTEGER PRIMARY KEY, ZBUNDLEID VARCHAR, ZDEVICEID VARCHAR, ZITEMID VARCHAR, ZGROUPID VARCHAR)",
                vec![(2, vec![V::Null, text("com.example.notes"), text("device-2"), V::Null, V::Null])],
            ),
            (
                "ZSTRUCTUREDMETADATA",
                "CREATE TABLE ZSTRUCTUREDMETADATA (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_DKAPPLICATIONMETADATAKEY__LAUNCHREASON VARCHAR, ZMETADATAHASH VARCHAR, ZEMPTY VARCHAR)",
                vec![(7, vec![V::Null, V::Integer(3), text("x"), text("abc"), V::Null])],
            ),
        ]);
        let entries = KnowledgeC
            .parse(&[SourceFile::from_bytes(
                "/private/var/db/CoreDuet/Knowledge/knowledgeC.db",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("knowledgec", KnowledgeC.fields(), &entries);
        assert_eq!(entries.len(), 2);

        let usage = &entries[0];
        assert_eq!(usage["scope"], "system");
        assert_eq!(usage["event_id"], 5);
        assert_eq!(usage["stream"], "/app/usage");
        assert_eq!(usage["value_text"], "com.example.notes");
        assert_eq!(usage["start_time"], MARCH_MS);
        assert_eq!(usage["end_time"], MARCH_MS + 90_500);
        assert_eq!(usage["duration_seconds"], 90.5);
        assert_eq!(usage["seconds_from_gmt"], -18000);
        assert_eq!(usage["source_bundle_id"], "com.example.notes");
        assert_eq!(usage["source_device_id"], "device-2");
        assert_eq!(
            usage["metadata"],
            json!({"Z_DKAPPLICATIONMETADATAKEY__LAUNCHREASON": "x", "ZMETADATAHASH": "abc"})
        );

        let lit = &entries[1];
        assert_eq!(lit["value_integer"], 1);
        assert_eq!(lit["start_time"], MARCH_MS);
        assert_eq!(lit["duration_seconds"], 0.0);
        assert_eq!(lit["source_bundle_id"], Value::Null);
        assert_eq!(lit["metadata"], Value::Null);
    }

    #[test]
    fn an_authorization_rule_names_the_plugins_it_asks_in_their_order() {
        let raw = database(&[
            (
                "rules",
                "CREATE TABLE rules (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, type INTEGER, class INTEGER, 'group' TEXT, kofn INTEGER, timeout INTEGER, flags INTEGER, tries INTEGER, version INTEGER, created REAL, modified REAL, hash BLOB, identifier TEXT, requirement BLOB, comment TEXT)",
                vec![
                    (1, vec![V::Null, text("system.login.console"), V::Integer(1), V::Integer(3), V::Null, V::Null, V::Null, V::Integer(0), V::Integer(10000), V::Integer(11), V::Real(MARCH_MAC), V::Real(MARCH_MAC + 60.0), V::Null, V::Null, V::Null, text("Sign in at the console")]),
                    (2, vec![V::Null, text("com.example.right"), V::Integer(1), V::Integer(1), text("admin"), V::Null, V::Integer(300), V::Integer(1), V::Integer(10000), V::Integer(0), V::Real(MARCH_MAC), V::Real(MARCH_MAC), V::Null, text("com.example.app"), V::Blob(vec![1, 2]), V::Null]),
                    (3, vec![V::Null, text("example-rule"), V::Integer(2), V::Integer(2), V::Null, V::Integer(1), V::Null, V::Integer(0), V::Integer(10000), V::Integer(0), V::Real(MARCH_MAC), V::Real(MARCH_MAC), V::Null, V::Null, V::Null, V::Null]),
                ],
            ),
            (
                "mechanisms",
                "CREATE TABLE mechanisms (id INTEGER PRIMARY KEY, plugin TEXT NOT NULL, param TEXT NOT NULL, privileged INTEGER)",
                vec![
                    (1, vec![V::Null, text("builtin"), text("policy-banner"), V::Integer(0)]),
                    (2, vec![V::Null, text("ExamplePlugin"), text("invoke"), V::Integer(1)]),
                ],
            ),
            (
                "mechanisms_map",
                "CREATE TABLE mechanisms_map (r_id INTEGER NOT NULL, m_id INTEGER NOT NULL, ord INTEGER NOT NULL)",
                vec![
                    (1, vec![V::Integer(1), V::Integer(2), V::Integer(1)]),
                    (2, vec![V::Integer(1), V::Integer(1), V::Integer(0)]),
                ],
            ),
            (
                "delegates_map",
                "CREATE TABLE delegates_map (r_id INTEGER NOT NULL, d_id INTEGER NOT NULL, ord INTEGER NOT NULL)",
                vec![(1, vec![V::Integer(3), V::Integer(2), V::Integer(0)])],
            ),
        ]);
        let entries = AuthorizationDb
            .parse(&[
                SourceFile::from_bytes("/var/db/auth.db", raw),
                SourceFile::from_bytes("/var/db/auth.db", b"not a database".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("authorization_db", AuthorizationDb.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["rule_name"], "system.login.console");
        assert_eq!(
            (&entries[0]["kind"], &entries[0]["class"]),
            (&json!("right"), &json!("evaluate-mechanisms"))
        );
        assert_eq!(
            entries[0]["mechanisms"],
            json!(["builtin:policy-banner", "ExamplePlugin:invoke,privileged"])
        );
        assert_eq!(entries[0]["created"], MARCH_MS);
        assert_eq!(entries[0]["modified"], MARCH_MS + 60_000);
        assert_eq!(entries[0]["has_requirement"], false);
        assert_eq!(entries[1]["class"], "user");
        assert_eq!(entries[1]["group"], "admin");
        assert_eq!(entries[1]["timeout"], 300);
        assert_eq!(entries[1]["identifier"], "com.example.app");
        assert_eq!(entries[1]["has_requirement"], true);
        assert_eq!(entries[1]["mechanisms"], Value::Null);
        assert_eq!(
            (&entries[2]["kind"], &entries[2]["class"]),
            (&json!("rule"), &json!("rule"))
        );
        assert_eq!(entries[2]["delegates"], json!(["com.example.right"]));
        assert!(entries[3]["error"].is_string());
    }
}
