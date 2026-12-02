//! Permanent WMI event subscriptions: programs and scripts Windows runs
//! by itself when something happens.
//!
//! A subscription is three things kept in the WMI repository. A *filter*
//! is a question asked of the system over and over ("has a process called
//! this started", "has the machine been up five minutes"). A *consumer* is
//! what to do when the answer is yes: run a command line, run a script,
//! write to a log. A *binding* joins one filter to one consumer. Once
//! bound they survive restarts, run as SYSTEM, and appear in none of the
//! places autostart programs are usually looked for, which is why they
//! are used to stay on a machine.
//!
//! One entry for each filter, consumer, binding and timer, told apart by
//! `record`. A binding carries its filter's question and its consumer's
//! action as well, so that one row says what runs and when. A filter or a
//! consumer nothing is bound to is still listed: half a subscription is
//! worth knowing about.
//!
//! Entry fields:
//!   record             `binding`, `filter`, `consumer` or `timer`
//!   namespace          where in WMI it is kept. Subscriptions are
//!                      usually in `ROOT\subscription`; every namespace is
//!                      looked in
//!   class              the object's class, which for a consumer says what
//!                      kind it is: `CommandLineEventConsumer`,
//!                      `ActiveScriptEventConsumer`, ...
//!   name               its name. A binding has none of its own
//!   path               the object's own path in WMI
//!   creator_sid        the account that created it
//!   bound              `filter`, `consumer`: whether a binding uses it
//!   filter, filter_namespace     `binding`: the filter it joins
//!   consumer, consumer_class, consumer_namespace
//!                      `binding`: the consumer it joins
//!   query, query_language, event_namespace
//!                      the filter's question, the language it is in, and
//!                      the namespace it is asked of
//!   command_line, executable_path, working_directory
//!                      a command-line consumer: what it runs
//!   script_engine, script_text, script_file
//!                      a script consumer: the script, or the file it is in
//!   properties         every property of the object as WMI gave it
//!   error              `binding`: what it joins that was not found
//!
//! Read through WMI. A subscription that has been deleted is not here,
//! though traces of it can remain in the repository's files, which the
//! `wmi_repository` artifact collects.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

pub struct WmiPersistence;

const FIELDS: [&str; 23] = [
    "record",
    "namespace",
    "class",
    "name",
    "path",
    "creator_sid",
    "bound",
    "filter",
    "filter_namespace",
    "consumer",
    "consumer_class",
    "consumer_namespace",
    "query",
    "query_language",
    "event_namespace",
    "command_line",
    "executable_path",
    "working_directory",
    "script_engine",
    "script_text",
    "script_file",
    "properties",
    "error",
];

/// One object as WMI gave it.
#[derive(Debug, Clone, Default)]
pub struct Stored {
    pub namespace: String,
    /// `__EventFilter`, `__EventConsumer`, `__FilterToConsumerBinding` or
    /// `__TimerInstruction`: the base class it was asked for by.
    pub asked_as: String,
    pub class: Option<String>,
    pub path: Option<String>,
    pub properties: Map<String, Value>,
}

impl LiveCollector for WmiPersistence {
    fn artifact_id(&self) -> &'static str {
        "wmi_persistence"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            let found = crate::win_wmi_events::subscriptions().map_err(LiveError::Failed)?;
            let stored: Vec<Stored> = found
                .objects
                .into_iter()
                .map(|object| Stored {
                    namespace: object.namespace,
                    asked_as: object.asked_as.to_string(),
                    class: object.class,
                    path: object.path,
                    properties: object.properties,
                })
                .collect();
            Ok(entries(&stored))
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "WMI subscriptions are a Windows artifact".into(),
        ))
    }
}

/// A security identifier as Windows stores it, written the usual way.
fn sid_text(value: &Value) -> Option<String> {
    let bytes: Vec<u8> = value
        .as_array()?
        .iter()
        .map(|byte| byte.as_u64().and_then(|b| u8::try_from(b).ok()))
        .collect::<Option<_>>()?;
    let count = *bytes.get(1)? as usize;
    if bytes.len() < 8 + count * 4 {
        return None;
    }
    let authority = bytes[2..8]
        .iter()
        .fold(0u64, |all, byte| (all << 8) | u64::from(*byte));
    let mut text = format!("S-{}-{authority}", bytes[0]);
    for index in 0..count {
        let at = 8 + index * 4;
        let part = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        text.push_str(&format!("-{part}"));
    }
    Some(text)
}

/// What a binding says it joins: `\\HOST\ROOT\subscription:Class.Name="x"`,
/// or without the machine and namespace when they are the binding's own.
/// As (namespace, class, name).
fn reference(text: &str) -> Option<(Option<String>, String, String)> {
    let (namespace, rest) = match text.split_once(':') {
        Some((before, rest)) if !before.contains('"') => {
            // `\\HOST\ROOT\x`: the namespace is what follows the machine.
            let namespace = before
                .strip_prefix(r"\\")
                .and_then(|after| after.split_once('\\'))
                .map_or(before, |(_, namespace)| namespace);
            (Some(namespace.to_string()), rest)
        }
        _ => (None, text),
    };
    let (class, key) = rest.split_once('.')?;
    let name = key.split_once('=')?.1.trim();
    let name = name
        .strip_prefix('"')
        .and_then(|n| n.strip_suffix('"'))
        .unwrap_or(name)
        .replace("\\\"", "\"")
        .replace("\\\\", "\\");
    Some((namespace, class.to_string(), name))
}

fn text(properties: &Map<String, Value>, name: &str) -> Option<String> {
    let text = properties.get(name)?.as_str()?;
    (!text.is_empty()).then(|| text.to_string())
}

fn blank(record: &str, object: &Stored) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("record".into(), json!(record));
    entry.insert("namespace".into(), json!(object.namespace));
    entry.insert("class".into(), json!(object.class));
    entry.insert("path".into(), json!(object.path));
    entry.insert(
        "creator_sid".into(),
        json!(object.properties.get("CreatorSID").and_then(sid_text)),
    );
    let mut properties = object.properties.clone();
    properties.remove("CreatorSID");
    entry.insert("properties".into(), Value::Object(properties));
    entry
}

/// What a filter asks, onto an entry.
fn asks(entry: &mut Map<String, Value>, filter: &Stored) {
    for (field, property) in [
        ("query", "Query"),
        ("query_language", "QueryLanguage"),
        ("event_namespace", "EventNamespace"),
    ] {
        entry.insert(field.into(), json!(text(&filter.properties, property)));
    }
}

/// What a consumer does, onto an entry.
fn does(entry: &mut Map<String, Value>, consumer: &Stored) {
    for (field, property) in [
        ("command_line", "CommandLineTemplate"),
        ("executable_path", "ExecutablePath"),
        ("working_directory", "WorkingDirectory"),
        ("script_engine", "ScriptingEngine"),
        ("script_text", "ScriptText"),
        ("script_file", "ScriptFileName"),
    ] {
        entry.insert(field.into(), json!(text(&consumer.properties, property)));
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn entries(stored: &[Stored]) -> Vec<Value> {
    // Filters and consumers by where they are and what they are called,
    // so that bindings can find them. Names are compared as WMI compares
    // them, without regard to case.
    let key = |namespace: &str, name: &str| (namespace.to_lowercase(), name.to_lowercase());
    let mut filters: HashMap<(String, String), &Stored> = HashMap::new();
    let mut consumers: HashMap<(String, String, String), &Stored> = HashMap::new();
    for object in stored {
        let Some(name) = text(&object.properties, "Name") else {
            continue;
        };
        match object.asked_as.as_str() {
            "__EventFilter" => {
                filters.insert(key(&object.namespace, &name), object);
            }
            "__EventConsumer" => {
                let (namespace, name) = key(&object.namespace, &name);
                let class = object.class.clone().unwrap_or_default().to_lowercase();
                consumers.insert((namespace, class, name), object);
            }
            _ => {}
        }
    }

    let mut used: Vec<*const Stored> = Vec::new();
    let mut bindings = Vec::new();
    for object in stored
        .iter()
        .filter(|o| o.asked_as == "__FilterToConsumerBinding")
    {
        let mut entry = blank("binding", object);
        let mut missing = Vec::new();
        if let Some((namespace, _, name)) =
            text(&object.properties, "Filter").and_then(|f| reference(&f))
        {
            let namespace = namespace.unwrap_or_else(|| object.namespace.clone());
            match filters.get(&key(&namespace, &name)) {
                Some(filter) => {
                    asks(&mut entry, filter);
                    used.push(*filter);
                }
                None => missing.push("its filter"),
            }
            entry.insert("filter".into(), json!(name));
            entry.insert("filter_namespace".into(), json!(namespace));
        }
        if let Some((namespace, class, name)) =
            text(&object.properties, "Consumer").and_then(|c| reference(&c))
        {
            let namespace = namespace.unwrap_or_else(|| object.namespace.clone());
            let (ns, n) = key(&namespace, &name);
            match consumers.get(&(ns, class.to_lowercase(), n)) {
                Some(consumer) => {
                    does(&mut entry, consumer);
                    used.push(*consumer);
                }
                None => missing.push("its consumer"),
            }
            entry.insert("consumer".into(), json!(name));
            entry.insert("consumer_class".into(), json!(class));
            entry.insert("consumer_namespace".into(), json!(namespace));
        }
        if !missing.is_empty() {
            entry.insert(
                "error".into(),
                json!(format!("not found: {}", missing.join(", "))),
            );
        }
        bindings.push(Value::Object(entry));
    }

    let mut rest = Vec::new();
    for object in stored {
        let record = match object.asked_as.as_str() {
            "__EventFilter" => "filter",
            "__EventConsumer" => "consumer",
            "__TimerInstruction" => "timer",
            _ => continue,
        };
        let mut entry = blank(record, object);
        entry.insert(
            "name".into(),
            json!(text(&object.properties, "Name").or_else(|| text(&object.properties, "TimerId"))),
        );
        match record {
            "filter" => asks(&mut entry, object),
            "consumer" => does(&mut entry, object),
            _ => {}
        }
        if record != "timer" {
            let pointer: *const Stored = object;
            entry.insert("bound".into(), json!(used.contains(&pointer)));
        }
        rest.push(Value::Object(entry));
    }
    bindings.extend(rest);
    bindings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(namespace: &str, asked_as: &str, class: &str, properties: Value) -> Stored {
        Stored {
            namespace: namespace.into(),
            asked_as: asked_as.into(),
            class: Some(class.into()),
            path: Some(format!(r"\\HOST\{namespace}:{class}.Name=..")),
            properties: properties.as_object().unwrap().clone(),
        }
    }

    /// S-1-5-21-1-2-3-1001 as Windows stores it.
    fn sid() -> Value {
        let mut bytes = vec![1u8, 5, 0, 0, 0, 0, 0, 5];
        for part in [21u32, 1, 2, 3, 1001] {
            bytes.extend(part.to_le_bytes());
        }
        json!(bytes)
    }

    #[test]
    fn a_binding_says_what_runs_and_when_and_loose_ends_are_listed() {
        let sub = r"ROOT\subscription";
        let stored = [
            object(
                sub,
                "__EventFilter",
                "__EventFilter",
                json!({
                    "Name": "Updater",
                    "Query": "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'",
                    "QueryLanguage": "WQL",
                    "EventNamespace": "root\\cimv2",
                    "CreatorSID": sid(),
                }),
            ),
            object(
                sub,
                "__EventConsumer",
                "CommandLineEventConsumer",
                json!({
                    "Name": "Updater",
                    "CommandLineTemplate": "powershell.exe -nop -w hidden -enc AAAA",
                    "ExecutablePath": null,
                    "CreatorSID": sid(),
                }),
            ),
            object(
                sub,
                "__FilterToConsumerBinding",
                "__FilterToConsumerBinding",
                json!({
                    "Filter": "__EventFilter.Name=\"updater\"",
                    "Consumer": "\\\\HOST\\ROOT\\subscription:CommandLineEventConsumer.Name=\"Updater\"",
                    "DeliverSynchronously": false,
                    "CreatorSID": sid(),
                }),
            ),
            // A script consumer nothing is bound to, and a binding whose
            // filter is gone.
            object(
                sub,
                "__EventConsumer",
                "ActiveScriptEventConsumer",
                json!({
                    "Name": "Leftover",
                    "ScriptingEngine": "VBScript",
                    "ScriptText": "CreateObject(\"WScript.Shell\").Run \"calc\"",
                }),
            ),
            object(
                r"ROOT\default",
                "__FilterToConsumerBinding",
                "__FilterToConsumerBinding",
                json!({
                    "Filter": "\\\\.\\ROOT\\subscription:__EventFilter.Name=\"Gone\"",
                    "Consumer": "ActiveScriptEventConsumer.Name=\"Elsewhere\"",
                }),
            ),
            object(
                sub,
                "__TimerInstruction",
                "__IntervalTimerInstruction",
                json!({ "TimerId": "Every hour", "IntervalBetweenEvents": 3_600_000 }),
            ),
        ];
        let entries = entries(&stored);
        forensickle_parsers::assert_declared_fields("wmi_persistence", &FIELDS, &entries);
        assert_eq!(entries.len(), 6);

        // Bindings first, each with what it joins.
        let binding = &entries[0];
        assert_eq!(binding["record"], "binding");
        assert_eq!(binding["namespace"], sub);
        assert_eq!(binding["filter"], "updater");
        assert_eq!(binding["filter_namespace"], sub);
        assert_eq!(binding["consumer"], "Updater");
        assert_eq!(binding["consumer_class"], "CommandLineEventConsumer");
        assert_eq!(binding["consumer_namespace"], r"ROOT\subscription");
        assert!(binding["query"]
            .as_str()
            .unwrap()
            .starts_with("SELECT * FROM __Instance"));
        assert_eq!(binding["event_namespace"], "root\\cimv2");
        assert_eq!(
            binding["command_line"],
            "powershell.exe -nop -w hidden -enc AAAA"
        );
        assert_eq!(binding["creator_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(binding["properties"]["DeliverSynchronously"], false);
        assert_eq!(binding["properties"].get("CreatorSID"), None);
        assert_eq!(binding["error"], Value::Null);

        let broken = &entries[1];
        assert_eq!(broken["filter"], "Gone");
        assert_eq!(broken["filter_namespace"], r"ROOT\subscription");
        assert_eq!(broken["consumer_namespace"], r"ROOT\default");
        assert_eq!(broken["error"], "not found: its filter, its consumer");

        let filter = &entries[2];
        assert_eq!(filter["record"], "filter");
        assert_eq!(filter["name"], "Updater");
        assert_eq!(filter["bound"], true);
        assert_eq!(filter["query_language"], "WQL");

        let consumer = &entries[3];
        assert_eq!(consumer["class"], "CommandLineEventConsumer");
        assert_eq!(consumer["bound"], true);
        assert_eq!(consumer["executable_path"], Value::Null);

        let leftover = &entries[4];
        assert_eq!(leftover["name"], "Leftover");
        assert_eq!(leftover["bound"], false);
        assert_eq!(leftover["script_engine"], "VBScript");
        assert!(leftover["script_text"].as_str().unwrap().contains("calc"));
        assert_eq!(leftover["creator_sid"], Value::Null);

        let timer = &entries[5];
        assert_eq!(timer["record"], "timer");
        assert_eq!(timer["name"], "Every hour");
        assert_eq!(timer["bound"], Value::Null);
        assert_eq!(timer["properties"]["IntervalBetweenEvents"], 3_600_000);
    }

    #[test]
    fn what_a_binding_joins_is_read_however_it_is_written() {
        assert_eq!(
            reference(
                r#"\\HOST\ROOT\subscription:NTEventLogEventConsumer.Name="SCM Event Log Consumer""#
            ),
            Some((
                Some(r"ROOT\subscription".into()),
                "NTEventLogEventConsumer".into(),
                "SCM Event Log Consumer".into()
            ))
        );
        assert_eq!(
            reference(r#"__EventFilter.Name="a \"quoted\" one: with a colon""#),
            Some((
                None,
                "__EventFilter".into(),
                r#"a "quoted" one: with a colon"#.into()
            ))
        );
        assert_eq!(reference("nothing to read"), None);
        assert_eq!(sid_text(&json!([1, 9, 0])), None);
        assert_eq!(sid_text(&json!("text")), None);
        assert_eq!(
            sid_text(&json!([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])).as_deref(),
            Some("S-1-5-18")
        );
    }

    /// Subscriptions are looked for well beyond the one namespace they
    /// are usually kept in.
    #[cfg(windows)]
    #[test]
    fn every_namespace_is_looked_in() {
        let found = crate::win_wmi_events::subscriptions().unwrap();
        eprintln!(
            "{} namespaces looked in, {} refused: {:?}",
            found.namespaces,
            found.refused.len(),
            found.refused
        );
        assert!(found.namespaces > 20, "only {}", found.namespaces);
    }

    /// Every Windows machine has the subscription that writes service
    /// events to the event log.
    #[cfg(windows)]
    #[test]
    fn the_subscription_windows_ships_with_is_found() {
        let entries = WmiPersistence.collect().unwrap();
        forensickle_parsers::assert_declared_fields("wmi_persistence", &FIELDS, &entries);
        assert!(
            entries.iter().any(|e| e["record"] == "binding"
                && e["consumer_class"] == "NTEventLogEventConsumer"
                && e["query"].is_string()),
            "{entries:?}"
        );
    }
}
