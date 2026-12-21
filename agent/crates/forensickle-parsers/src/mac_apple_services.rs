//! Three things a current macOS keeps for services of Apple's own: what
//! the Apple account has been used to sign in to and the devices on it,
//! the sessions held with Siri, and when the Mac joined and left Wi-Fi
//! networks as the system's intelligence noted it.
//!
//! `authkit`: the databases of the daemon that signs in with the Apple
//! account, in `~/Library/Application Support/com.apple.akd`. One entry
//! for each thing they hold; `record` says which.
//!   source, username, user_sid
//!   record              `authorized_app`, `device`, `deleted_device` or
//!                       `private_email`
//!   client_id, client_name, team_id, primary_client_id
//!                       of an application signed in to with the Apple
//!                       account: its identifier and name, its
//!                       developer's team, and the application it
//!                       belongs with
//!   app_name, app_developer_name, adam_id
//!                       what the App Store calls that application
//!   scopes              what it was given: the name, the address
//!   credential_state, transfer_state, origin
//!                       as the database has them
//!   private_email       the address made for that developer in place
//!                       of the person's own, or of a `private_email`
//!                       record the address itself
//!   team_user_id        the person's identifier with that developer
//!   client_key          of a `private_email` record, what it is kept by
//!   created             when the application was first signed in to
//!   device_name, serial_number, model, os, os_version, build_number
//!                       of a device signed in to the same account
//!   machine_id          the identifier the account knows the device by
//!   trusted, circle_status
//!                       whether it is trusted for sign-ins, and its
//!                       standing in the account's circle of devices,
//!                       as the database numbers it
//!   services            what the device takes part in
//!   additional_info     more the account sent of it, as text where it
//!                       is text
//!   last_updated, cache_updated
//!                       when the device's record last changed
//!   deleted, delete_reason
//!                       of a device removed from the account
//!   error
//!
//! `siri_sessions`: `AgentSessionStore.sqlite` in a container of the
//! system's. One entry for each thing said in a session, and one for a
//! session nothing was said in; `record` says which.
//!   source, username, user_sid
//!   record              `event`, `session` or `artifact`
//!   session, session_id, internal_session_id
//!   title, summary, source_bundle_identifier, pinned
//!   session_created, session_modified, agent_selected
//!   event_id, sequence_number, role, text
//!                       who spoke (`user` or `assistant`) and the words
//!   agent, external_provider
//!                       which assistant answered, and the outside
//!                       service it passed the question to, if any
//!   user_turn_id, previous_turn_id, sensitive
//!   time                when the event was, or the artifact was made
//!   artifact_id, file_name, content_kind, content_type, size,
//!   owned_path, last_accessed, complete
//!                       of a file or picture a session made or took
//!   error
//!
//! `wifi_intelligence`: the table of Wi-Fi events in
//! `~/Library/IntelligencePlatform/Artifacts/internal/views.db`. One
//! entry for each event.
//!   source, username, user_sid
//!   event               `Connect` or `Disconnect`, as written
//!   network             the network's name
//!   behavior_type       as the database numbers it
//!   time
//!   seconds_since_previous
//!   error
//!
//! `calculator_history`: what Calculator on a current macOS keeps of the
//! sums done in it, in its container. One entry for each.
//!   source, username, user_sid
//!   record_id
//!   expression, result  what was keyed in and what it came to, with
//!                       each number written out as Calculator shows it
//!   expression_stored, result_stored
//!                       the same as the store holds them, where that
//!                       differs: it keeps a number as digits and a
//!                       power of ten (`42E+0`)
//!   mode                which of Calculator's faces it was done on
//!   input_unit, result_unit
//!                       of a conversion, what was turned into what
//!   currency, reverse_polish, degrees
//!                       whether it was a conversion of money, done in
//!                       reverse Polish, and with angles in degrees
//!   time
//!   error
//!
//! Times are UTC epoch milliseconds.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::mac_apple::{flag, time};
use crate::mac_databases::{blank, each_database};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

/// A time kept as seconds since the start of 1970, with a fraction.
fn unix(row: &Row<'_>, column: &str) -> Option<i64> {
    let seconds = match row.cell(column)? {
        Cell::Real(seconds) => *seconds,
        Cell::Integer(seconds) => *seconds as f64,
        _ => return None,
    };
    (seconds > 0.0).then(|| (seconds * 1000.0).round() as i64)
}

pub struct AuthKit;

const AUTHKIT_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record",
    "client_id",
    "client_name",
    "team_id",
    "primary_client_id",
    "app_name",
    "app_developer_name",
    "adam_id",
    "scopes",
    "credential_state",
    "transfer_state",
    "origin",
    "private_email",
    "team_user_id",
    "client_key",
    "created",
    "device_name",
    "serial_number",
    "model",
    "os",
    "os_version",
    "build_number",
    "machine_id",
    "trusted",
    "circle_status",
    "services",
    "additional_info",
    "last_updated",
    "cache_updated",
    "deleted",
    "delete_reason",
    "error",
];

impl AuthKit {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        let mut known = false;
        if database.has_table("authorized_applications") {
            known = true;
            // What the App Store calls an application, by its identifier.
            let mut store: HashMap<String, (Option<String>, Option<String>, Option<String>)> =
                HashMap::new();
            if database.has_table("authorized_primary_applications") {
                database.rows("authorized_primary_applications", &mut |_, row| {
                    if let Some(client) = row.string("client_id") {
                        store.insert(
                            client,
                            (
                                row.string("app_name"),
                                row.string("app_developer_name"),
                                row.string("adam_id"),
                            ),
                        );
                    }
                    Ok(())
                })?;
            }
            // The address and identifier the person has with a developer.
            let mut teams: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
            if database.has_table("authorized_teams") {
                database.rows("authorized_teams", &mut |_, row| {
                    if let Some(team) = row.string("team_id") {
                        teams.insert(team, (row.string("private_email"), row.string("uid")));
                    }
                    Ok(())
                })?;
            }
            database.rows("authorized_applications", &mut |_, row| {
                let mut entry = blank(source, AUTHKIT_FIELDS);
                entry.insert("record".into(), json!("authorized_app"));
                let client = row.string("client_id");
                let primary = row.string("primary_client_id");
                let team = row.string("team_id");
                // An application is named under itself, or under the one
                // it belongs with.
                let named = [client.as_ref(), primary.as_ref()]
                    .into_iter()
                    .flatten()
                    .find_map(|id| store.get(id));
                if let Some((name, developer, adam)) = named {
                    entry.insert("app_name".into(), json!(name));
                    entry.insert("app_developer_name".into(), json!(developer));
                    entry.insert("adam_id".into(), json!(adam));
                }
                if let Some((email, user)) = team.as_ref().and_then(|team| teams.get(team)) {
                    entry.insert("private_email".into(), json!(email));
                    entry.insert("team_user_id".into(), json!(user));
                }
                entry.insert("client_id".into(), json!(client));
                entry.insert("client_name".into(), json!(row.string("client_name")));
                entry.insert("team_id".into(), json!(team));
                entry.insert("primary_client_id".into(), json!(primary));
                entry.insert("scopes".into(), json!(row.string("scopes")));
                entry.insert(
                    "credential_state".into(),
                    json!(row.integer("credential_state")),
                );
                entry.insert("transfer_state".into(), json!(row.string("transfer_state")));
                entry.insert("origin".into(), json!(row.string("origin")));
                entry.insert("created".into(), json!(unix(row, "creation_date")));
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        for (table, record) in [
            ("device_list", "device"),
            ("deleted_device_list", "deleted_device"),
        ] {
            if !database.has_table(table) {
                continue;
            }
            known = true;
            database.rows(table, &mut |_, row| {
                let mut entry = blank(source, AUTHKIT_FIELDS);
                entry.insert("record".into(), json!(record));
                entry.insert("device_name".into(), json!(row.string("name")));
                entry.insert("serial_number".into(), json!(row.string("serial_number")));
                entry.insert("model".into(), json!(row.string("model")));
                entry.insert("os".into(), json!(row.string("os")));
                entry.insert("os_version".into(), json!(row.string("os_version")));
                entry.insert("build_number".into(), json!(row.string("build_number")));
                entry.insert("machine_id".into(), json!(row.string("mid")));
                entry.insert("trusted".into(), json!(flag(row, "trusted")));
                entry.insert("circle_status".into(), json!(row.integer("circle_status")));
                entry.insert("services".into(), json!(row.string("services")));
                // Bytes that are text are given as the text.
                let more = row
                    .blob("additional_info")
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
                    .map(str::to_string)
                    .or_else(|| row.string("additional_info"));
                entry.insert("additional_info".into(), json!(more));
                entry.insert("last_updated".into(), json!(unix(row, "last_updated_date")));
                entry.insert(
                    "cache_updated".into(),
                    json!(unix(row, "last_cache_updated_date")),
                );
                entry.insert("deleted".into(), json!(unix(row, "deleted_date")));
                entry.insert("delete_reason".into(), json!(row.integer("reason")));
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        if database.has_table("emails") {
            known = true;
            database.rows("emails", &mut |_, row| {
                let mut entry = blank(source, AUTHKIT_FIELDS);
                entry.insert("record".into(), json!("private_email"));
                entry.insert("client_key".into(), json!(row.string("client_key")));
                entry.insert("private_email".into(), json!(row.string("email")));
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        if known {
            Ok(())
        } else {
            Err("none of the tables the Apple account's daemon keeps is in it".into())
        }
    }
}

impl Parser for AuthKit {
    fn artifact_id(&self) -> &'static str {
        "authkit"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        AUTHKIT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, AUTHKIT_FIELDS, Self::read)
    }
}

pub struct SiriSessions;

const SIRI_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record",
    "session",
    "session_id",
    "internal_session_id",
    "title",
    "summary",
    "source_bundle_identifier",
    "pinned",
    "session_created",
    "session_modified",
    "agent_selected",
    "event_id",
    "sequence_number",
    "role",
    "text",
    "agent",
    "external_provider",
    "user_turn_id",
    "previous_turn_id",
    "sensitive",
    "time",
    "artifact_id",
    "file_name",
    "content_kind",
    "content_type",
    "size",
    "owned_path",
    "last_accessed",
    "complete",
    "error",
];

/// What is said of a session with each thing that happened in it.
#[derive(Clone, Default)]
struct Session {
    session_id: Option<String>,
    internal: Option<String>,
    title: Option<String>,
    summary: Option<String>,
    from: Option<String>,
    pinned: Option<bool>,
    created: Option<i64>,
    modified: Option<i64>,
    selected: Option<i64>,
}

impl SiriSessions {
    fn of_session(
        source: &SourceFile,
        record: &str,
        number: Option<i64>,
        session: Option<&Session>,
    ) -> serde_json::Map<String, Value> {
        let mut entry = blank(source, SIRI_FIELDS);
        entry.insert("record".into(), json!(record));
        entry.insert("session".into(), json!(number));
        if let Some(session) = session {
            entry.insert("session_id".into(), json!(session.session_id));
            entry.insert("internal_session_id".into(), json!(session.internal));
            entry.insert("title".into(), json!(session.title));
            entry.insert("summary".into(), json!(session.summary));
            entry.insert("source_bundle_identifier".into(), json!(session.from));
            entry.insert("pinned".into(), json!(session.pinned));
            entry.insert("session_created".into(), json!(session.created));
            entry.insert("session_modified".into(), json!(session.modified));
            entry.insert("agent_selected".into(), json!(session.selected));
        }
        entry
    }

    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("ZAGENTSESSIONRECORDENTITY") {
            return Err("no table of sessions is in it".into());
        }
        let mut sessions: Vec<(i64, Session)> = Vec::new();
        database.rows("ZAGENTSESSIONRECORDENTITY", &mut |number, row| {
            sessions.push((
                row.integer("Z_PK").unwrap_or(number),
                Session {
                    session_id: row.string("ZSESSIONID"),
                    internal: row.string("ZINTERNALSESSIONID"),
                    title: row.string("ZTITLE"),
                    summary: row.string("ZSUMMARY"),
                    from: row.string("ZSOURCEBUNDLEID"),
                    pinned: flag(row, "ZISPINNED"),
                    created: time(row, "ZCREATIONDATE"),
                    modified: time(row, "ZLASTMODIFIEDDATE"),
                    selected: time(row, "ZSELECTEDAGENTPROVENANCESETAT"),
                },
            ));
            Ok(())
        })?;
        let by_number: HashMap<i64, &Session> = sessions
            .iter()
            .map(|(number, session)| (*number, session))
            .collect();
        // Which assistant answered, by its number.
        let mut agents: HashMap<i64, (Option<String>, Option<String>)> = HashMap::new();
        if database.has_table("ZAGENTPROVENANCEENTITY") {
            database.rows("ZAGENTPROVENANCEENTITY", &mut |number, row| {
                agents.insert(
                    row.integer("Z_PK").unwrap_or(number),
                    (row.string("ZBUNDLEID"), row.string("ZEXTERNALPROVIDER")),
                );
                Ok(())
            })?;
        }
        let mut spoken: std::collections::HashSet<i64> = std::collections::HashSet::new();
        if database.has_table("ZAGENTSESSIONEVENTENTITY") {
            let mut events: Vec<(i64, i64, Value)> = Vec::new();
            database.rows("ZAGENTSESSIONEVENTENTITY", &mut |number, row| {
                let session = row.integer("ZSESSION");
                if let Some(session) = session {
                    spoken.insert(session);
                }
                let mut entry = Self::of_session(
                    source,
                    "event",
                    session,
                    session.and_then(|number| by_number.get(&number).copied()),
                );
                entry.insert("event_id".into(), json!(row.string("ZEVENTID")));
                entry.insert(
                    "sequence_number".into(),
                    json!(row.integer("ZSEQUENCENUMBER")),
                );
                entry.insert("role".into(), json!(row.string("ZROLERAWVALUE")));
                entry.insert("text".into(), json!(row.string("ZTEXTCONTENT")));
                if let Some((agent, provider)) = row
                    .integer("ZAGENTPROVENANCE")
                    .and_then(|number| agents.get(&number))
                {
                    entry.insert("agent".into(), json!(agent));
                    entry.insert("external_provider".into(), json!(provider));
                }
                entry.insert("user_turn_id".into(), json!(row.string("ZUSERTURNID")));
                entry.insert(
                    "previous_turn_id".into(),
                    json!(row.string("ZPREVIOUSTURNID")),
                );
                entry.insert(
                    "sensitive".into(),
                    json!(flag(row, "ZISSENSITIVECONDITION")),
                );
                entry.insert("time".into(), json!(time(row, "ZCREATEDAT")));
                events.push((
                    session.unwrap_or(i64::MAX),
                    row.integer("Z_PK").unwrap_or(number),
                    Value::Object(entry),
                ));
                Ok(())
            })?;
            // In the order they were said, a session at a time.
            events.sort_by_key(|(session, number, _)| (*session, *number));
            entries.extend(events.into_iter().map(|(_, _, entry)| entry));
        }
        // A session nothing was said in is still a session that was begun.
        for (number, session) in &sessions {
            if !spoken.contains(number) {
                entries.push(Value::Object(Self::of_session(
                    source,
                    "session",
                    Some(*number),
                    Some(session),
                )));
            }
        }
        if database.has_table("ZARTIFACTENTITY") {
            database.rows("ZARTIFACTENTITY", &mut |_, row| {
                let session = row.integer("ZSESSION");
                let mut entry = Self::of_session(
                    source,
                    "artifact",
                    session,
                    session.and_then(|number| by_number.get(&number).copied()),
                );
                entry.insert("artifact_id".into(), json!(row.string("ZARTIFACTID")));
                entry.insert("file_name".into(), json!(row.string("ZFILENAME")));
                entry.insert("content_kind".into(), json!(row.string("ZCONTENTKIND")));
                entry.insert("content_type".into(), json!(row.string("ZCONTENTTYPE")));
                entry.insert("size".into(), json!(row.integer("ZFILESIZEBYTES")));
                entry.insert("owned_path".into(), json!(row.string("ZOWNEDFILEPATH")));
                entry.insert("last_accessed".into(), json!(time(row, "ZLASTACCESSEDAT")));
                entry.insert("complete".into(), json!(flag(row, "ZISCOMPLETE")));
                entry.insert("time".into(), json!(time(row, "ZCREATEDAT")));
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        Ok(())
    }
}

impl Parser for SiriSessions {
    fn artifact_id(&self) -> &'static str {
        "siri_sessions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        SIRI_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, SIRI_FIELDS, Self::read)
    }
}

pub struct WifiIntelligence;

const WIFI_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "event",
    "network",
    "behavior_type",
    "time",
    "seconds_since_previous",
    "error",
];

impl WifiIntelligence {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        // macOS 14 has the database and not yet this table: it has
        // nothing to give, which is not something that went wrong.
        if !database.has_table("wifiContextEvents") {
            return Ok(());
        }
        let mut events: Vec<(i64, Value)> = Vec::new();
        database.rows("wifiContextEvents", &mut |_, row| {
            let mut entry = blank(source, WIFI_FIELDS);
            // `Connect:<network>`; a network's name may itself hold a colon.
            let written = row.string("behaviorIdentifier");
            let (event, network) = match written.as_deref().and_then(|w| w.split_once(':')) {
                Some((event, network)) => (Some(event.to_string()), Some(network.to_string())),
                None => (written.clone(), None),
            };
            entry.insert("event".into(), json!(event));
            entry.insert("network".into(), json!(network));
            entry.insert("behavior_type".into(), json!(row.integer("behaviorType")));
            let at = time(row, "timestamp");
            entry.insert("time".into(), json!(at));
            let since = match row.cell("timeSincePreviousEvent") {
                Some(Cell::Real(seconds)) => Some(*seconds),
                Some(Cell::Integer(seconds)) => Some(*seconds as f64),
                _ => None,
            };
            entry.insert("seconds_since_previous".into(), json!(since));
            events.push((at.unwrap_or(i64::MAX), Value::Object(entry)));
            Ok(())
        })?;
        events.sort_by_key(|(at, _)| *at);
        entries.extend(events.into_iter().map(|(_, entry)| entry));
        Ok(())
    }
}

impl Parser for WifiIntelligence {
    fn artifact_id(&self) -> &'static str {
        "wifi_intelligence"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        WIFI_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, WIFI_FIELDS, Self::read)
    }
}

/// A number kept as digits and a power of ten, written out: `42E+0` is
/// `42`, `15E-1` is `1.5`, `-3E+2` is `-300`. Nothing is rounded.
fn written_out(digits: &str, fraction: &str, power: i64) -> String {
    let mut all: Vec<u8> = digits.bytes().chain(fraction.bytes()).collect();
    // Where the point stands, counted from the left of `all`.
    let mut point = digits.len() as i64 + power;
    if point <= 0 {
        let mut padded = vec![b'0'; (1 - point) as usize];
        padded.extend(&all);
        all = padded;
        point = 1;
    }
    while (all.len() as i64) < point {
        all.push(b'0');
    }
    let (whole, part) = all.split_at(point as usize);
    let whole = String::from_utf8_lossy(whole);
    let whole = whole.trim_start_matches('0');
    let part = String::from_utf8_lossy(part);
    let part = part.trim_end_matches('0');
    let whole = if whole.is_empty() { "0" } else { whole };
    if part.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{part}")
    }
}

/// A sum with every number in it that is kept as digits and a power of
/// ten written out as a person reads it. Everything else is as it was.
fn plainly(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < bytes.len() {
        let digits_from = at;
        let mut end = at;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        let digits_to = end;
        let mut fraction = (end, end);
        if end > digits_from && end + 1 < bytes.len() && bytes[end] == b'.' {
            let from = end + 1;
            let mut to = from;
            while to < bytes.len() && bytes[to].is_ascii_digit() {
                to += 1;
            }
            if to > from {
                fraction = (from, to);
                end = to;
            }
        }
        let mut power: Option<(i64, usize)> = None;
        if digits_to > digits_from && end < bytes.len() && matches!(bytes[end], b'E' | b'e') {
            let mut from = end + 1;
            let negative = bytes.get(from) == Some(&b'-');
            if matches!(bytes.get(from), Some(b'+' | b'-')) {
                from += 1;
            }
            let mut to = from;
            while to < bytes.len() && bytes[to].is_ascii_digit() {
                to += 1;
            }
            // A power too long to be one is left as it is written.
            if to > from && to - from <= 4 {
                let size: i64 = text[from..to].parse().unwrap_or(0);
                power = Some((if negative { -size } else { size }, to));
            }
        }
        match power {
            Some((power, after)) => {
                out.push_str(&written_out(
                    &text[digits_from..digits_to],
                    &text[fraction.0..fraction.1],
                    power,
                ));
                at = after;
            }
            None if end > digits_from => {
                out.push_str(&text[digits_from..end]);
                at = end;
            }
            None => {
                // Not a digit: one character, whatever its length.
                let next = text[at..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&text[at..at + next]);
                at += next;
            }
        }
    }
    out
}

pub struct CalculatorHistory;

const CALCULATOR_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record_id",
    "expression",
    "result",
    "expression_stored",
    "result_stored",
    "mode",
    "input_unit",
    "result_unit",
    "currency",
    "reverse_polish",
    "degrees",
    "time",
    "error",
];

impl CalculatorHistory {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("ZHISTORYRECORD") {
            return Err("no table of Calculator's history is in it".into());
        }
        let mut sums: Vec<(i64, i64, Value)> = Vec::new();
        database.rows("ZHISTORYRECORD", &mut |number, row| {
            let mut entry = blank(source, CALCULATOR_FIELDS);
            entry.insert("record_id".into(), json!(row.string("ZID")));
            for (field, kept, column) in [
                ("expression", "expression_stored", "ZINPUTVALUE"),
                ("result", "result_stored", "ZRESULTVALUE"),
            ] {
                let stored = row.string(column);
                let plain = stored.as_deref().map(plainly);
                if plain != stored {
                    entry.insert(kept.into(), json!(stored));
                }
                entry.insert(field.into(), json!(plain));
            }
            entry.insert("mode".into(), json!(row.string("ZMODE")));
            entry.insert("input_unit".into(), json!(row.string("ZINPUTUNITID")));
            entry.insert("result_unit".into(), json!(row.string("ZRESULTUNITID")));
            entry.insert("currency".into(), json!(flag(row, "ZISCURRENCY")));
            entry.insert("reverse_polish".into(), json!(flag(row, "ZISRPN")));
            entry.insert("degrees".into(), json!(flag(row, "ZASSUMEDEGREES")));
            let at = time(row, "ZTIMESTAMP");
            entry.insert("time".into(), json!(at));
            sums.push((
                at.unwrap_or(i64::MAX),
                row.integer("Z_PK").unwrap_or(number),
                Value::Object(entry),
            ));
            Ok(())
        })?;
        sums.sort_by_key(|(at, number, _)| (*at, *number));
        entries.extend(sums.into_iter().map(|(_, _, entry)| entry));
        Ok(())
    }
}

impl Parser for CalculatorHistory {
    fn artifact_id(&self) -> &'static str {
        "calculator_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        CALCULATOR_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, CALCULATOR_FIELDS, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::mac_time;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn t(text: &str) -> V {
        V::Text(text.to_string())
    }

    #[test]
    fn what_the_apple_account_signed_in_to_and_the_devices_on_it_are_entries() {
        let apps = database(&[
            ("authorized_applications", "CREATE TABLE authorized_applications (client_id TEXT, team_id TEXT, scopes TEXT, credential_state INTEGER, authorizedAppListVersion TEXT, transfer_state TEXT, primary_client_id TEXT, origin TEXT, creation_date INTEGER, client_name TEXT)", vec![
                (1, vec![t("org.example.notes"), t("TEAM123456"), t("name email"), V::Integer(1), V::Null, t("none"), V::Null, t("1"), V::Real(1_709_251_200.5), t("Notes for All")]),
                (2, vec![t("org.example.notes.web"), t("TEAM123456"), t("email"), V::Integer(1), V::Null, V::Null, t("org.example.notes"), V::Null, V::Integer(1_709_251_300), V::Null]),
                (3, vec![t("org.example.alone"), t("OTHER00000"), V::Null, V::Integer(0), V::Null, V::Null, V::Null, V::Null, V::Null, V::Null]),
            ]),
            ("authorized_primary_applications", "CREATE TABLE authorized_primary_applications (client_id TEXT, app_name TEXT, app_developer_name TEXT, adam_id TEXT)", vec![
                (1, vec![t("org.example.notes"), t("Notes"), t("Example Org"), t("123456789")]),
            ]),
            ("authorized_teams", "CREATE TABLE authorized_teams (team_id TEXT, uid TEXT, authorizedAppListVersion TEXT, private_email TEXT)", vec![
                (1, vec![t("TEAM123456"), t("000111.abc"), V::Null, t("abc123@relay.example.org")]),
            ]),
        ]);
        let devices = database(&[
            ("device_list", "CREATE TABLE device_list (mid TEXT, name TEXT, serial_number TEXT, model TEXT, os TEXT, os_version TEXT, circle_status INTEGER, build_number TEXT, trusted INTEGER, last_updated_date DOUBLE, additional_info BLOB, services TEXT, last_cache_updated_date DOUBLE)", vec![
                (1, vec![t("MID-1"), t("Ada's Mac"), t("C02MADEUP1"), t("Mac16,10"), t("macOS"), t("27.2"), V::Integer(1), t("26B1"), V::Integer(1), V::Real(1_709_251_200.25), V::Blob(b"{}".to_vec()), t("[\"a\",\"b\"]"), V::Real(1_709_251_201.0)]),
            ]),
            ("deleted_device_list", "CREATE TABLE deleted_device_list (mid TEXT, reason INTEGER, last_updated_date DOUBLE, altDSID TEXT, deleted_date DOUBLE, tdid TEXT)", vec![
                (1, vec![t("MID-9"), V::Integer(2), V::Real(1_709_000_000.0), V::Null, V::Real(1_709_100_000.0), V::Null]),
            ]),
        ]);
        let emails = database(&[(
            "emails",
            "CREATE TABLE emails (client_key TEXT, email TEXT)",
            vec![(1, vec![t("KEY-1"), t("xyz789@relay.example.org")])],
        )]);
        const BASE: &str = "/Users/ada/Library/Application Support/com.apple.akd";
        let entries = AuthKit
            .parse(&[
                SourceFile::from_bytes(format!("{BASE}/authorization.db"), apps),
                SourceFile::from_bytes(format!("{BASE}/devicelist.db"), devices),
                SourceFile::from_bytes(format!("{BASE}/privateEmails.db"), emails),
                SourceFile::from_bytes(
                    format!("{BASE}/other.db"),
                    database(&[("other", "CREATE TABLE other (x INTEGER)", vec![])]),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("authkit", AuthKit.fields(), &entries);
        let of = |record: &str| -> Vec<&Value> {
            entries.iter().filter(|e| e["record"] == record).collect()
        };
        let signed = of("authorized_app");
        assert_eq!(signed.len(), 3);
        assert_eq!(signed[0]["client_name"], "Notes for All");
        assert_eq!(signed[0]["app_name"], "Notes");
        assert_eq!(signed[0]["private_email"], "abc123@relay.example.org");
        assert_eq!(signed[0]["team_user_id"], "000111.abc");
        assert_eq!(signed[0]["created"], 1_709_251_200_500i64);
        assert_eq!(signed[0]["username"], "ada");
        // Named under the application it belongs with.
        assert_eq!(signed[1]["app_developer_name"], "Example Org");
        assert_eq!(signed[1]["created"], 1_709_251_300_000i64);
        // One the App Store and the teams say nothing of.
        assert_eq!(signed[2]["app_name"], Value::Null);
        assert_eq!(signed[2]["private_email"], Value::Null);
        assert_eq!(signed[2]["created"], Value::Null);
        let device = of("device")[0];
        assert_eq!(device["device_name"], "Ada's Mac");
        assert_eq!(device["trusted"], true);
        assert_eq!(device["additional_info"], "{}");
        assert_eq!(device["last_updated"], 1_709_251_200_250i64);
        let gone = of("deleted_device")[0];
        assert_eq!(gone["machine_id"], "MID-9");
        assert_eq!(gone["delete_reason"], 2);
        assert_eq!(gone["deleted"], 1_709_100_000_000i64);
        assert_eq!(
            of("private_email")[0]["private_email"],
            "xyz789@relay.example.org"
        );
        assert_eq!(of("private_email")[0]["client_key"], "KEY-1");
        // A database that is none of the three says so.
        let odd: Vec<&Value> = entries.iter().filter(|e| e["error"].is_string()).collect();
        assert_eq!(odd.len(), 1);
        assert!(odd[0]["source"].as_str().unwrap().ends_with("/other.db"));
    }

    #[test]
    fn each_thing_said_to_siri_is_an_entry_with_its_session() {
        let store = database(&[
            ("ZAGENTSESSIONRECORDENTITY", "CREATE TABLE ZAGENTSESSIONRECORDENTITY ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZISPINNED INTEGER, ZCREATIONDATE TIMESTAMP, ZLASTMODIFIEDDATE TIMESTAMP, ZSELECTEDAGENTPROVENANCESETAT TIMESTAMP, ZINTERNALSESSIONID VARCHAR, ZSESSIONID VARCHAR, ZSOURCEBUNDLEID VARCHAR, ZSUMMARY VARCHAR, ZTITLE VARCHAR )", vec![
                (1, vec![V::Null, V::Integer(1), V::Integer(1), V::Integer(1), V::Real(700_000_000.0), V::Real(700_000_600.0), V::Null, t("INT-1"), t("S-1"), t("com.apple.siri"), t("About the tides"), t("Tides")]),
                (2, vec![V::Null, V::Integer(1), V::Integer(1), V::Integer(0), V::Real(700_100_000.0), V::Null, V::Null, t("INT-2"), t("S-2"), V::Null, V::Null, V::Null]),
            ]),
            ("ZAGENTPROVENANCEENTITY", "CREATE TABLE ZAGENTPROVENANCEENTITY ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZBUNDLEID VARCHAR, ZEXTERNALPROVIDER VARCHAR )", vec![
                (4, vec![V::Null, V::Integer(2), V::Integer(1), t("com.apple.siri.agent"), t("example-provider")]),
            ]),
            ("ZAGENTSESSIONEVENTENTITY", "CREATE TABLE ZAGENTSESSIONEVENTENTITY ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZISSENSITIVECONDITION INTEGER, ZSEQUENCENUMBER INTEGER, ZAGENTPROVENANCE INTEGER, ZSESSION INTEGER, ZCREATEDAT TIMESTAMP, ZEVENTID VARCHAR, ZPREVIOUSTURNID VARCHAR, ZROLERAWVALUE VARCHAR, ZTEXTCONTENT VARCHAR, ZUSERTURNID VARCHAR )", vec![
                // Written out of order: the answer first.
                (8, vec![V::Null, V::Integer(3), V::Integer(1), V::Integer(0), V::Integer(2), V::Integer(4), V::Integer(1), V::Real(700_000_010.0), t("E-2"), t("T-1"), t("assistant"), t("High at six."), V::Null]),
                (7, vec![V::Null, V::Integer(3), V::Integer(1), V::Integer(0), V::Integer(1), V::Null, V::Integer(1), V::Real(700_000_005.0), t("E-1"), V::Null, t("user"), t("When is high tide?"), t("T-1")]),
            ]),
            ("ZARTIFACTENTITY", "CREATE TABLE ZARTIFACTENTITY ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZFILESIZEBYTES INTEGER, ZISCOMPLETE INTEGER, ZSESSION INTEGER, ZCREATEDAT TIMESTAMP, ZLASTACCESSEDAT TIMESTAMP, ZARTIFACTID VARCHAR, ZCONTENTKIND VARCHAR, ZCONTENTTYPE VARCHAR, ZFILENAME VARCHAR, ZOWNEDFILEPATH VARCHAR )", vec![
                (1, vec![V::Null, V::Integer(4), V::Integer(1), V::Integer(2048), V::Integer(1), V::Integer(1), V::Real(700_000_020.0), V::Null, t("A-1"), t("image"), t("public.png"), t("tides.png"), t("Artifacts/tides.png")]),
            ]),
        ]);
        let entries = SiriSessions
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Daemon Containers/0A0A/Data/AgentSessionKit/AgentSessionStore.sqlite",
                store,
            )])
            .unwrap();
        crate::assert_declared_fields("siri_sessions", SiriSessions.fields(), &entries);
        assert_eq!(entries.len(), 4);
        // In the order said, with the session each belongs to.
        assert_eq!(entries[0]["record"], "event");
        assert_eq!(entries[0]["role"], "user");
        assert_eq!(entries[0]["text"], "When is high tide?");
        assert_eq!(entries[0]["title"], "Tides");
        assert_eq!(entries[0]["pinned"], true);
        assert_eq!(entries[0]["time"], mac_time(700_000_005.0).unwrap());
        assert_eq!(entries[0]["agent"], Value::Null);
        assert_eq!(entries[1]["role"], "assistant");
        assert_eq!(entries[1]["agent"], "com.apple.siri.agent");
        assert_eq!(entries[1]["external_provider"], "example-provider");
        assert_eq!(entries[1]["session_id"], "S-1");
        // The session nothing was said in.
        assert_eq!(entries[2]["record"], "session");
        assert_eq!(entries[2]["session_id"], "S-2");
        assert_eq!(entries[2]["text"], Value::Null);
        assert_eq!(entries[3]["record"], "artifact");
        assert_eq!(entries[3]["file_name"], "tides.png");
        assert_eq!(entries[3]["size"], 2048);
        assert_eq!(entries[3]["title"], "Tides");
        assert!(entries.iter().all(|entry| entry["username"] == "ada"));

        let none = SiriSessions
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Daemon Containers/0A0A/Data/AgentSessionKit/AgentSessionStore.sqlite",
                database(&[("other", "CREATE TABLE other (x INTEGER)", vec![])]),
            )])
            .unwrap();
        assert!(none[0]["error"]
            .as_str()
            .unwrap()
            .contains("no table of sessions"));
    }

    #[test]
    fn a_database_from_before_wifi_events_were_kept_gives_nothing_and_no_error() {
        let views = database(&[(
            "entityAliases",
            "CREATE TABLE entityAliases (alias TEXT)",
            vec![(1, vec![t("made up")])],
        )]);
        let entries = WifiIntelligence
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/IntelligencePlatform/Artifacts/internal/views.db",
                views,
            )])
            .unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn each_time_the_mac_joined_or_left_a_network_is_an_entry() {
        let views = database(&[(
            "wifiContextEvents",
            "CREATE TABLE wifiContextEvents (behaviorType INTEGER, behaviorIdentifier TEXT, timestamp REAL, timeSincePreviousEvent REAL)",
            vec![
                (2, vec![V::Integer(7), t("Disconnect:Harbour:Guest"), V::Real(700_000_900.0), V::Real(900.0)]),
                (1, vec![V::Integer(7), t("Connect:Harbour:Guest"), V::Real(700_000_000.0), V::Null]),
                (3, vec![V::Integer(7), t("Odd"), V::Null, V::Null]),
            ],
        )]);
        let entries = WifiIntelligence
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/IntelligencePlatform/Artifacts/internal/views.db",
                views,
            )])
            .unwrap();
        crate::assert_declared_fields("wifi_intelligence", WifiIntelligence.fields(), &entries);
        assert_eq!(entries.len(), 3);
        // In the order they happened; a name with a colon is kept whole.
        assert_eq!(
            (&entries[0]["event"], &entries[0]["network"]),
            (&json!("Connect"), &json!("Harbour:Guest"))
        );
        assert_eq!(entries[0]["time"], mac_time(700_000_000.0).unwrap());
        assert_eq!(entries[1]["event"], "Disconnect");
        assert_eq!(entries[1]["seconds_since_previous"], 900.0);
        assert_eq!(entries[2]["event"], "Odd");
        assert_eq!(entries[2]["network"], Value::Null);
        assert_eq!(entries[2]["time"], Value::Null);
    }

    #[test]
    fn each_sum_done_in_calculator_is_an_entry() {
        let store = database(&[(
            "ZHISTORYRECORD",
            "CREATE TABLE ZHISTORYRECORD ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZASSUMEDEGREES INTEGER, ZISCURRENCY INTEGER, ZISRPN INTEGER, ZTIMESTAMP TIMESTAMP, ZID VARCHAR, ZINPUTUNITID VARCHAR, ZINPUTVALUE VARCHAR, ZMODE VARCHAR, ZRESULTUNITID VARCHAR, ZRESULTVALUE VARCHAR )",
            vec![
                (2, vec![V::Null, V::Integer(1), V::Integer(1), V::Integer(0), V::Integer(1), V::Integer(0), V::Real(700_000_100.0), t("ID-2"), t("USD"), t("10"), t("convert"), t("EUR"), t("9.2")]),
                (1, vec![V::Null, V::Integer(1), V::Integer(1), V::Integer(1), V::Integer(0), V::Integer(0), V::Real(700_000_000.5), t("ID-1"), V::Null, t("6E+0×7"), t("basic"), V::Null, t("42E+0")]),
            ],
        )]);
        const PLACE: &str = "/Users/ada/Library/Containers/com.apple.calculator/Data/Library/Application Support/default.store";
        let entries = CalculatorHistory
            .parse(&[SourceFile::from_bytes(PLACE, store)])
            .unwrap();
        crate::assert_declared_fields("calculator_history", CalculatorHistory.fields(), &entries);
        assert_eq!(entries.len(), 2);
        // In the order they were done.
        assert_eq!(
            (&entries[0]["expression"], &entries[0]["result"]),
            (&json!("6×7"), &json!("42"))
        );
        // The store's own form is kept beside, where it is another.
        assert_eq!(
            (
                &entries[0]["expression_stored"],
                &entries[0]["result_stored"]
            ),
            (&json!("6E+0×7"), &json!("42E+0"))
        );
        assert_eq!(entries[1]["result_stored"], Value::Null);
        assert_eq!(entries[0]["mode"], "basic");
        assert_eq!(entries[0]["degrees"], true);
        assert_eq!(entries[0]["time"], mac_time(700_000_000.5).unwrap());
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[1]["currency"], true);
        assert_eq!(
            (&entries[1]["input_unit"], &entries[1]["result_unit"]),
            (&json!("USD"), &json!("EUR"))
        );

        for (stored, plain) in [
            ("42E+0", "42"),
            ("15E-1", "1.5"),
            ("-3E+2", "-300"),
            ("1764E+0+12-34", "1764+12-34"),
            ("12.50E+1÷5", "125÷5"),
            ("5E-4", "0.0005"),
            ("1.25E-2", "0.0125"),
            ("100E-2", "1"),
            ("0E+0", "0"),
            // What is no such number is left alone.
            ("3,456", "3,456"),
            ("2×E", "2×E"),
            ("7E+", "7E+"),
            ("1E+99999", "1E+99999"),
            ("", ""),
        ] {
            assert_eq!(plainly(stored), plain, "{stored}");
        }

        let none = CalculatorHistory
            .parse(&[SourceFile::from_bytes(
                PLACE,
                database(&[("other", "CREATE TABLE other (x INTEGER)", vec![])]),
            )])
            .unwrap();
        assert!(none[0]["error"].as_str().unwrap().contains("no table"));
    }
}
