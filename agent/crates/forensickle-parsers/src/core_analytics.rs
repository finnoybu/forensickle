//! Core Analytics: the tallies macOS keeps of what the system and its
//! programs did.
//!
//! Parts of the system report events to `analyticsd`: a program was
//! launched, a file was checked, a model was run. It does not keep the
//! events. It keeps counts of them, grouped by the values that came with
//! them (which program, which version, what result), over a period of a
//! day, a week or more, and at the end of the period writes them out.
//!
//! Current versions of macOS keep the running counts in a database,
//! `/private/var/db/analyticsd/state.sqlite`:
//!
//!   sessions            each period being counted over, with its start
//!                       and end as microseconds since 1970
//!   transform_metadata  one row for each thing counted in a period: the
//!                       identifier of its definition, how many events
//!                       went into it, and when it was first counted
//!   transform_states    its counts: a key that is a list of values, and
//!                       a value that is a list of numbers. Neither says
//!                       what its members are
//!   queried_states      a few facts about the machine asked for along
//!                       the way, such as the kind of network in use
//!
//! What the members are is in the database beside it, `config.sqlite`,
//! which holds Apple's definitions. A definition names the events it
//! counts, the values it groups by in the order the key has them, and
//! the measures in the order the value has them. Where that database is
//! not collected the counts are still given, with numbers for names.
//!
//! A definition of the kind `identity` counts nothing: it keeps the last
//! event as it came, with its time.
//!
//! One entry for each count, each kept event and each fact. Entry fields:
//!   source             the database
//!   record             `count`, `event` (a kept event) or `fact`
//!   name               the definition's name, or the fact's
//!   definition         the definition's identifier
//!   events             the events the definition takes
//!   period             the period it is counted over, where the
//!                      definition says: `Daily`, `Weekly`
//!   session_id         the period's identifier
//!   session_start, session_end
//!                      the period, UTC epoch ms; no end is a period
//!                      still open
//!   first_counted      when the thing was first counted in the period,
//!                      UTC epoch ms
//!   event_count        how many events went into every count of the
//!                      thing in the period together
//!   dimensions         the values this count is for, by name
//!   measures           the counts, by name
//!   fields             a kept event's values, or a fact's
//!   time               when a kept event came or a fact was last asked
//!                      for, UTC epoch ms
//!   sampling           of a line in a file, the number it has
//!                      under that name, as written
//!   labelled           whether the definition was found, so that the
//!                      names are Apple's and not numbers
//!   error              why a database could not be read
//!
//! A count says that something happened so many times in a period, not
//! when. Older versions of macOS wrote the counts out as files of JSON
//! lines, `*.core_analytics`, in the diagnostic reports folder, one
//! file for each period. A file begins with a line saying what it is
//! and when it was written, then one saying when its period began and
//! a few things about the machine; each is given as a `fact`, named
//! `report` and `metadata`. Every line after that with a `message` is
//! a count or a kept event, with the period those two lines give. Its
//! values come already named. Where the definition is found they are
//! told apart as it tells them: what is counted by, and the counts.
//! Where it is not, the line is given as an `event` with all of them.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::browser::databases;
use crate::lnk::bytes_of;
use crate::sqlite::{Database, Row};
use crate::{ParseError, Parser, SourceFile};

pub struct CoreAnalytics;

const FIELDS: [&str; 18] = [
    "source",
    "record",
    "name",
    "definition",
    "events",
    "period",
    "session_id",
    "session_start",
    "session_end",
    "first_counted",
    "event_count",
    "dimensions",
    "measures",
    "fields",
    "time",
    "sampling",
    "labelled",
    "error",
];

fn blank(source: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source));
    entry
}

/// A column as JSON: what is kept as text is read as JSON, and a number
/// is itself.
fn json_of(row: &Row<'_>, column: &str) -> Option<Value> {
    let text = row.string(column)?;
    Some(serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

/// A column that holds a number, whether kept as one or as text.
fn number(row: &Row<'_>, column: &str) -> Option<i64> {
    row.integer(column)
        .or_else(|| row.string(column)?.trim().parse().ok())
}

/// Microseconds since 1970 as milliseconds. The least number there is
/// stands for no time.
fn from_micros(micros: Option<i64>) -> Option<i64> {
    micros.filter(|m| *m > 0).map(|m| m / 1000)
}

/// The definitions in a database of them, by identifier.
fn definitions(database: &Database<'_>, into: &mut HashMap<String, Value>) -> Result<(), String> {
    database.rows("transforms", &mut |_, row| {
        let (Some(uuid), Some(def)) = (row.string("transform_uuid"), json_of(row, "transform_def"))
        else {
            return Ok(());
        };
        if def.is_object() {
            into.insert(uuid, def);
        }
        Ok(())
    })
}

/// The names a definition gives a list, in order.
fn names(definition: Option<&Value>, list: &str) -> Vec<String> {
    definition
        .and_then(|d| d.get(list)?.as_array())
        .map(|items| {
            items
                .iter()
                .enumerate()
                .map(
                    |(index, item)| match item.get("name").and_then(Value::as_str) {
                        Some(name) => name.to_string(),
                        None => (index + 1).to_string(),
                    },
                )
                .collect()
        })
        .unwrap_or_default()
}

/// A list of values as an object, under the names given or, past the
/// end of those, under each one's place in the list.
fn named(values: &[Value], names: &[String]) -> Value {
    let mut out = Map::new();
    for (index, value) in values.iter().enumerate() {
        let name = match names.get(index) {
            Some(name) if !out.contains_key(name) => name.clone(),
            _ => (index + 1).to_string(),
        };
        out.insert(name, value.clone());
    }
    Value::Object(out)
}

struct Counted {
    uuid: Option<String>,
    session: Option<String>,
    events: Option<i64>,
    first: Option<i64>,
}

fn state(
    source: &str,
    database: &Database<'_>,
    definitions: &HashMap<String, Value>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let mut sessions: HashMap<String, (Option<i64>, Option<i64>)> = HashMap::new();
    if database.has_table("sessions") {
        database.rows("sessions", &mut |_, row| {
            if let Some(id) = row.string("session_id") {
                let times = (
                    from_micros(number(row, "start")),
                    from_micros(number(row, "end")),
                );
                sessions.insert(id, times);
            }
            Ok(())
        })?;
    }
    let mut counted: HashMap<i64, Counted> = HashMap::new();
    database.rows("transform_metadata", &mut |number_of, row| {
        let id = row.integer("transform_metadata_id").unwrap_or(number_of);
        let first = number(row, "transform_metadata_created_at");
        counted.insert(
            id,
            Counted {
                uuid: row.string("transform_uuid"),
                session: row.string("session_id"),
                events: row.integer("transform_event_count"),
                first: first.filter(|s| *s > 0).map(|s| s.saturating_mul(1000)),
            },
        );
        Ok(())
    })?;
    database.rows("transform_states", &mut |_, row| {
        let of = row
            .integer("transform_metadata_id")
            .and_then(|id| counted.get(&id));
        let definition = of
            .and_then(|c| c.uuid.as_deref())
            .and_then(|uuid| definitions.get(uuid));
        let text = |key: &str| definition.and_then(|d| d.get(key)?.as_str());
        let mut entry = blank(source);
        entry.insert("labelled".into(), json!(definition.is_some()));
        entry.insert(
            "definition".into(),
            json!(of.and_then(|c| c.uuid.as_deref())),
        );
        entry.insert(
            "name".into(),
            json!(text("name").or(of.and_then(|c| c.uuid.as_deref()))),
        );
        entry.insert("events".into(), json!(definition.and_then(inputs)));
        entry.insert("period".into(), json!(text("aggPeriod")));
        if let Some(of) = of {
            entry.insert("session_id".into(), json!(of.session));
            let times = of.session.as_ref().and_then(|id| sessions.get(id));
            entry.insert("session_start".into(), json!(times.and_then(|t| t.0)));
            entry.insert("session_end".into(), json!(times.and_then(|t| t.1)));
            entry.insert("first_counted".into(), json!(of.first));
            entry.insert("event_count".into(), json!(of.events));
        }
        let key = json_of(row, "transform_key");
        let value = json_of(row, "transform_value");
        match value {
            // A kept event: its values by their own names.
            Some(Value::Object(mut fields)) => {
                let time = fields.remove("timestamp");
                entry.insert("record".into(), json!("event"));
                entry.insert(
                    "time".into(),
                    json!(from_micros(time.as_ref().and_then(Value::as_i64))),
                );
                entry.insert("fields".into(), Value::Object(fields));
            }
            value => {
                entry.insert("record".into(), json!("count"));
                let list = |value: Option<Value>| match value {
                    Some(Value::Array(items)) => items,
                    Some(Value::Null) | None => Vec::new(),
                    Some(other) => vec![other],
                };
                entry.insert(
                    "dimensions".into(),
                    named(&list(key), &names(definition, "dimensions")),
                );
                entry.insert(
                    "measures".into(),
                    named(&list(value), &names(definition, "measures")),
                );
            }
        }
        entries.push(Value::Object(entry));
        Ok(())
    })?;
    if database.has_table("queried_states") {
        database.rows("queried_states", &mut |_, row| {
            let mut entry = blank(source);
            entry.insert("record".into(), json!("fact"));
            entry.insert("name".into(), json!(row.string("queried_state_name")));
            let mut fields = Map::new();
            for (name, column) in [
                ("value", "queried_state_value"),
                ("parameters", "queried_state_params"),
                ("error", "queried_state_error"),
            ] {
                match json_of(row, column) {
                    Some(Value::String(text)) if text.is_empty() => {}
                    Some(value) => {
                        fields.insert(name.to_string(), value);
                    }
                    None => {}
                }
            }
            entry.insert("fields".into(), Value::Object(fields));
            let asked = number(row, "queried_state_last_modified");
            entry.insert(
                "time".into(),
                json!(asked.filter(|s| *s > 0).map(|s| s.saturating_mul(1000))),
            );
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    Ok(())
}

/// The events a definition takes.
fn inputs(definition: &Value) -> Option<Vec<&str>> {
    definition.get("inputs")?.as_array().map(|inputs| {
        inputs
            .iter()
            .filter_map(|input| input.get("event")?.as_str())
            .collect()
    })
}

/// A file of JSON lines, as older versions wrote them: what the file
/// says of itself, and its counts and kept events.
fn report(
    source: &SourceFile,
    definitions: &HashMap<String, Value>,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    let bytes = bytes_of(source)?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<Map<String, Value>> = text
        .lines()
        .filter_map(|line| match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(object)) => Some(object),
            _ => None,
        })
        .collect();
    if lines.is_empty() {
        let mut entry = blank(&source.original_path);
        entry.insert(
            "error".into(),
            json!("neither a database nor a file of JSON lines"),
        );
        entries.push(Value::Object(entry));
        return Ok(());
    }
    // The period is said once for the file: its start by the line of
    // metadata, its end by when the file was written.
    let time_in = |line: &Map<String, Value>, key: &str| {
        // The zone may stand apart from the time: `... 10:00:00.00 -0500`.
        let parts: Vec<&str> = line.get(key)?.as_str()?.split_whitespace().collect();
        let joined = match parts[..] {
            [date, time, zone] => format!("{date} {time}{zone}"),
            _ => parts.join(" "),
        };
        crate::ai_tools::written_time(&joined)
    };
    let written = lines
        .iter()
        .find(|line| line.contains_key("bug_type"))
        .and_then(|line| time_in(line, "timestamp"));
    let began = lines
        .iter()
        .find(|line| line.contains_key("startTimestamp"))
        .and_then(|line| time_in(line, "startTimestamp"));
    for mut line in lines {
        let mut entry = blank(&source.original_path);
        entry.insert("session_start".into(), json!(began));
        entry.insert("session_end".into(), json!(written));
        let Some(Value::Object(mut fields)) = line.remove("message") else {
            // What the file says of itself. The marks that only part
            // the file say nothing.
            let marker = line.remove("_marker");
            if line.is_empty() {
                continue;
            }
            entry.insert("record".into(), json!("fact"));
            entry.insert(
                "name".into(),
                json!(if marker.is_some() {
                    "metadata"
                } else {
                    "report"
                }),
            );
            entry.insert("time".into(), json!(written));
            entry.insert("fields".into(), Value::Object(line));
            entry.insert("labelled".into(), json!(true));
            entries.push(Value::Object(entry));
            continue;
        };
        let uuid = line.remove("uuid");
        let definition = uuid
            .as_ref()
            .and_then(Value::as_str)
            .and_then(|uuid| definitions.get(uuid));
        entry.insert("name".into(), line.remove("name").unwrap_or(Value::Null));
        entry.insert("definition".into(), uuid.unwrap_or(Value::Null));
        entry.insert(
            "sampling".into(),
            line.remove("sampling").unwrap_or(Value::Null),
        );
        entry.insert("events".into(), json!(definition.and_then(inputs)));
        entry.insert(
            "period".into(),
            json!(definition.and_then(|d| d.get("aggPeriod")?.as_str())),
        );
        entry.insert("labelled".into(), json!(true));
        let counted =
            definition.is_some_and(|d| d.get("type").and_then(Value::as_str) != Some("identity"));
        if counted {
            // Told apart as the definition tells them. A value it names
            // as neither stays with the rest.
            let mut taken = |list: &str| {
                let mut found = Map::new();
                for name in names(definition, list) {
                    if let Some(value) = fields.remove(&name) {
                        found.insert(name, value);
                    }
                }
                Value::Object(found)
            };
            entry.insert("record".into(), json!("count"));
            entry.insert("dimensions".into(), taken("dimensions"));
            entry.insert("measures".into(), taken("measures"));
            if !fields.is_empty() {
                entry.insert("fields".into(), Value::Object(fields));
            }
        } else {
            entry.insert("record".into(), json!("event"));
            entry.insert("fields".into(), Value::Object(fields));
        }
        entries.push(Value::Object(entry));
    }
    Ok(())
}

impl Parser for CoreAnalytics {
    fn artifact_id(&self) -> &'static str {
        "core_analytics"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let opened = databases(sources)?;
        // The definitions first, from whichever databases hold them.
        let mut labels = HashMap::new();
        for (_, database) in &opened {
            if let Ok(database) = database {
                if database.has_table("transforms") {
                    // One that cannot be read leaves the counts without
                    // their names, and is no reason to give none.
                    let _ = definitions(database, &mut labels);
                }
            }
        }
        let mut entries = Vec::new();
        for (source, database) in &opened {
            let path = source.original_path.as_str();
            match database {
                Ok(database) if database.has_table("transform_states") => {
                    if let Err(why) = state(path, database, &labels, &mut entries) {
                        let mut entry = blank(path);
                        entry.insert("error".into(), json!(why));
                        entries.push(Value::Object(entry));
                    }
                }
                Ok(_) => {}
                Err(_) => report(source, &labels, &mut entries)?,
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn text(text: &str) -> V {
        V::Text(text.to_string())
    }

    const FOLDER: &str = "/private/var/db/analyticsd";
    /// 2024-03-01 00:00:00 UTC.
    const MARCH_S: i64 = 1_709_251_200;

    fn state_database() -> Vec<u8> {
        database(&[
            (
                "sessions",
                "CREATE TABLE sessions (session_id STRING PRIMARY KEY NOT NULL, state INTEGER, start STRING, end STRING, params JSON, cadence INTEGER)",
                vec![
                    (1, vec![text("session.A"), V::Integer(1), V::Integer(MARCH_S * 1_000_000), V::Integer((MARCH_S + 86_400) * 1_000_000), V::Null, V::Integer(1)]),
                    (2, vec![text("session.B"), V::Integer(1), V::Integer(MARCH_S * 1_000_000), V::Integer(i64::MIN), V::Null, V::Integer(0)]),
                ],
            ),
            (
                "transform_metadata",
                "CREATE TABLE transform_metadata (transform_metadata_id INTEGER PRIMARY KEY ASC, transform_type INTEGER, transform_uuid STRING, transform_budget_used INTEGER, transform_event_count INTEGER, transform_metadata_created_at TEXT, session_id STRING)",
                vec![
                    (5, vec![V::Null, V::Integer(1), text("aaaa_1"), V::Integer(0), V::Integer(9), text(&(MARCH_S + 60).to_string()), text("session.A")]),
                    (6, vec![V::Null, V::Integer(3), text("bbbb_2"), V::Integer(0), V::Integer(1), text(&MARCH_S.to_string()), text("session.B")]),
                    (7, vec![V::Null, V::Integer(1), text("cccc_3"), V::Integer(0), V::Integer(2), text(&MARCH_S.to_string()), text("session.B")]),
                ],
            ),
            (
                "transform_states",
                "CREATE TABLE transform_states (transform_state_id INTEGER PRIMARY KEY ASC, transform_metadata_id INTEGER NOT NULL, transform_key STRING, transform_value STRING)",
                vec![
                    (1, vec![V::Null, V::Integer(5), text(r#"["com.example.editor","2.1",true]"#), text("[7,3600]")]),
                    (2, vec![V::Null, V::Integer(5), text(r#"["com.example.mail","9.0",false]"#), text("[2,40]")]),
                    (3, vec![V::Null, V::Integer(6), text("null"), text(&format!(r#"{{"appearance":"dark","timestamp":{}}}"#, (MARCH_S + 5) * 1_000_000))]),
                    (4, vec![V::Null, V::Integer(7), text(r#"["x",4]"#), text("[2]")]),
                ],
            ),
            (
                "queried_states",
                "CREATE TABLE queried_states (queried_state_id INTEGER PRIMARY KEY ASC, queried_state_name STRING, queried_state_params STRING, queried_state_value STRING, queried_state_error STRING, queried_state_last_modified TEXT, queried_state_ttl INTEGER)",
                vec![(1, vec![V::Null, text("primaryNetworkInterface"), text(""), text("\"WiredEthernet\""), V::Null, text(&MARCH_S.to_string()), V::Integer(-1)])],
            ),
        ])
    }

    fn config_database() -> Vec<u8> {
        let counts = r#"{"aggPeriod":"Daily","dimensions":[{"name":"bundleID","type":"string"},{"name":"version","type":"string"},{"name":"foreground","type":"boolean"}],"inputs":[{"event":"com.example.appUsage"}],"measures":[{"function":"count","name":"Count"},{"function":"sum","name":"seconds"}],"name":"AppUsage_daily","type":"aggregate","uuid":"aaaa_1"}"#;
        let kept = r#"{"inputs":[{"event":"com.example.appearance"}],"name":"Appearance","type":"identity","uuid":"bbbb_2"}"#;
        database(&[(
            "transforms",
            "CREATE TABLE transforms (transform_id INTEGER PRIMARY KEY ASC, transform_uuid STRING UNIQUE, transform_def STRING, sampling_id INTEGER, superseded BOOLEAN)",
            vec![
                (1, vec![V::Null, text("aaaa_1"), text(counts), V::Null, V::Integer(0)]),
                (2, vec![V::Null, text("bbbb_2"), text(kept), V::Null, V::Integer(0)]),
            ],
        )])
    }

    #[test]
    fn counts_are_given_with_the_names_their_definitions_give_them() {
        let entries = CoreAnalytics
            .parse(&[
                SourceFile::from_bytes(format!("{FOLDER}/state.sqlite"), state_database()),
                SourceFile::from_bytes(format!("{FOLDER}/config.sqlite"), config_database()),
            ])
            .unwrap();
        assert_declared_fields("core_analytics", CoreAnalytics.fields(), &entries);
        assert_eq!(entries.len(), 5);

        let first = &entries[0];
        assert_eq!(first["record"], "count");
        assert_eq!(first["name"], "AppUsage_daily");
        assert_eq!(first["events"], json!(["com.example.appUsage"]));
        assert_eq!(first["period"], "Daily");
        assert_eq!(first["labelled"], true);
        assert_eq!(first["session_id"], "session.A");
        assert_eq!(first["session_start"], MARCH_S * 1000);
        assert_eq!(first["session_end"], (MARCH_S + 86_400) * 1000);
        assert_eq!(first["first_counted"], (MARCH_S + 60) * 1000);
        assert_eq!(first["event_count"], 9);
        assert_eq!(
            first["dimensions"],
            json!({"bundleID": "com.example.editor", "version": "2.1", "foreground": true})
        );
        assert_eq!(first["measures"], json!({"Count": 7, "seconds": 3600}));
        assert_eq!(entries[1]["dimensions"]["bundleID"], "com.example.mail");

        // A kept event has its own names, and a time.
        let kept = &entries[2];
        assert_eq!(kept["record"], "event");
        assert_eq!(kept["name"], "Appearance");
        assert_eq!(kept["fields"], json!({"appearance": "dark"}));
        assert_eq!(kept["time"], (MARCH_S + 5) * 1000);
        // Its period is still open.
        assert_eq!(kept["session_end"], Value::Null);

        // No definition: the counts are given under numbers.
        let bare = &entries[3];
        assert_eq!(bare["labelled"], false);
        assert_eq!(bare["name"], "cccc_3");
        assert_eq!(bare["dimensions"], json!({"1": "x", "2": 4}));
        assert_eq!(bare["measures"], json!({"1": 2}));

        let fact = &entries[4];
        assert_eq!(fact["record"], "fact");
        assert_eq!(fact["name"], "primaryNetworkInterface");
        assert_eq!(fact["fields"], json!({"value": "WiredEthernet"}));
        assert_eq!(fact["time"], MARCH_S * 1000);
    }

    const LINES: &str = "{\"bug_type\":\"211\",\"timestamp\":\"2024-03-02 01:00:00.00 +0100\",\"os_version\":\"macOS 12.0\"}\n\
        {\"_marker\":\"<metadata>\",\"startTimestamp\":\"2024-03-01T00:00:00Z\",\"version\":\"2.0\"}\n\
        {\"message\":{\"bundleID\":\"com.example.editor\",\"version\":\"2.1\",\"Count\":3,\"seconds\":60,\"other\":1},\"name\":\"AppUsage_daily\",\"uuid\":\"aaaa_1\",\"sampling\":100}\n\
        {\"message\":{\"appearance\":\"dark\"},\"name\":\"Appearance\",\"uuid\":\"bbbb_2\",\"sampling\":100}\n\
        {\"_marker\":\"<end-of-file>\"}\n";

    #[test]
    fn without_the_definitions_and_from_older_files_there_are_still_entries() {
        let entries = CoreAnalytics
            .parse(&[
                SourceFile::from_bytes(format!("{FOLDER}/state.sqlite"), state_database()),
                SourceFile::from_bytes(
                    "/Library/Logs/DiagnosticReports/Analytics_2024-03-01.core_analytics",
                    LINES.as_bytes().to_vec(),
                ),
                SourceFile::from_bytes(
                    "/Library/Logs/DiagnosticReports/b.core_analytics",
                    b"nothing".to_vec(),
                ),
            ])
            .unwrap();
        assert_declared_fields("core_analytics", CoreAnalytics.fields(), &entries);
        assert_eq!(entries.len(), 10);
        assert!(entries[..4].iter().all(|entry| entry["labelled"] == false));
        assert_eq!(
            entries[0]["dimensions"],
            json!({"1": "com.example.editor", "2": "2.1", "3": true})
        );
        // The file says what it is and when its period was; the mark at
        // its end says nothing.
        assert_eq!(entries[5]["record"], "fact");
        assert_eq!(entries[5]["name"], "report");
        assert_eq!(entries[5]["fields"]["os_version"], "macOS 12.0");
        assert_eq!(entries[5]["time"], (MARCH_S + 86_400) * 1000);
        assert_eq!(entries[6]["name"], "metadata");
        assert_eq!(entries[6]["fields"]["version"], "2.0");
        assert!(entries[6]["fields"].get("_marker").is_none());
        // With no definition every value of a line stays together.
        let line = &entries[7];
        assert_eq!(line["record"], "event");
        assert_eq!(line["name"], "AppUsage_daily");
        assert_eq!(line["definition"], "aaaa_1");
        assert_eq!(line["sampling"], 100);
        assert_eq!(line["fields"]["seconds"], 60);
        assert_eq!(line["session_start"], MARCH_S * 1000);
        assert_eq!(line["session_end"], (MARCH_S + 86_400) * 1000);
        assert!(line["dimensions"].is_null());
        assert_eq!(entries[8]["name"], "Appearance");
        assert!(entries[9]["error"].is_string());
    }

    #[test]
    fn a_line_of_an_older_file_is_told_apart_as_its_definition_tells_it() {
        let entries = CoreAnalytics
            .parse(&[
                SourceFile::from_bytes(format!("{FOLDER}/config.sqlite"), config_database()),
                SourceFile::from_bytes(
                    "/Library/Logs/DiagnosticReports/Analytics_2024-03-01.core_analytics",
                    LINES.as_bytes().to_vec(),
                ),
            ])
            .unwrap();
        assert_declared_fields("core_analytics", CoreAnalytics.fields(), &entries);
        assert_eq!(entries.len(), 4);
        let count = &entries[2];
        assert_eq!(count["record"], "count");
        assert_eq!(count["events"], json!(["com.example.appUsage"]));
        assert_eq!(count["period"], "Daily");
        assert_eq!(
            count["dimensions"],
            json!({"bundleID": "com.example.editor", "version": "2.1"})
        );
        assert_eq!(count["measures"], json!({"Count": 3, "seconds": 60}));
        assert_eq!(count["fields"], json!({"other": 1}));
        let kept = &entries[3];
        assert_eq!(kept["record"], "event");
        assert_eq!(kept["events"], json!(["com.example.appearance"]));
        assert_eq!(kept["fields"], json!({"appearance": "dark"}));
        assert!(kept["measures"].is_null());
    }
}
