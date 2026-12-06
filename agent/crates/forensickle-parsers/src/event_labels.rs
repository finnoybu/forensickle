//! What an event is, in words, and which of its values say who did it, to
//! whom, from where and with what.
//!
//! An event log gives every event with all its values by name, and nothing
//! that says event 4624 of the Security log is a logon or that the account
//! is in `TargetUserName`. That is kept here: one definition for each
//! event, by channel, provider and event ID, in
//! `forensickle/registry/events/windows.json`. The definitions are
//! Forensickle's own.
//!
//! A definition fills these fields of an `event_logs` entry:
//!   label            what the event is
//!   activity         the kind of thing it records: `logon`, `account`,
//!                    `process`, `service`, `scheduled_task`,
//!                    `remote_desktop`, `powershell`, `antivirus`,
//!                    `firewall`, `log_cleared` and so on
//!   subject_account  the account that did it
//!   target_account   the account it was done to, or as. For a logon, the
//!                    account that logged on
//!   remote_host      the other machine: its name, its address, or both
//!   program          the program, command, script or service file
//!   summary          the rest of what matters about it, in one line
//!
//! An event with no definition has them all empty, and is otherwise
//! reported exactly as one with. Nothing is taken from the event to fill
//! them: every value stays in `data`.
//!
//! A field is written as a template. `{Name}` is a value of the event,
//! looked for by name among its values and, failing that, one level down
//! (the values of an event that keeps them inside an element of its own).
//! `{Element/Name}` names that element outright. `{Name[0]}` is one of the
//! unnamed values of an older event. `{Name|map}` puts a stored code in
//! words, by one of the file's maps, and leaves a code the map does not
//! have as it is. `{Name|ipv4_le}` is not one of the file's maps: it writes
//! out an IPv4 address that an event stores as a number, its first part
//! in the lowest byte. `{Name~Key}` is the text after `Key=` on a line inside a
//! value. `{A,B}` is `A`, or `B` where the event has no `A`: the same
//! event is written with named values by one version of Windows and
//! unnamed ones by another. Parts of a template are separated by `; `, and a part whose
//! values are all empty is left out: a field no part is left of is empty.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::{Map, Value};

/// The fields a definition fills, in the order they are reported.
pub(crate) const FIELDS: [&str; 7] = [
    "label",
    "activity",
    "subject_account",
    "target_account",
    "remote_host",
    "program",
    "summary",
];

/// The fields written as templates, as the definitions name them.
const TEMPLATES: [&str; 5] = ["subject", "target", "remote_host", "program", "summary"];

const DEFINITIONS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../forensickle/registry/events/windows.json"
));

/// The name that, where a map's would be, asks for an address to be
/// written out.
const IPV4_LE: &str = "ipv4_le";

/// An IPv4 address from the number an event stores it as, the address's
/// first part in the lowest byte. What is not such a number is left as
/// it is.
fn ipv4_le(value: &str) -> String {
    match value.parse::<u32>() {
        Ok(number) => {
            let [a, b, c, d] = number.to_le_bytes();
            format!("{a}.{b}.{c}.{d}")
        }
        Err(_) => value.to_string(),
    }
}

enum Piece {
    Text(String),
    Value {
        path: String,
        map: Option<String>,
        key: Option<String>,
    },
}

/// One part of a template: what is between two `; `.
type Part = Vec<Piece>;

struct Definition {
    /// In lower case. `None` is any provider.
    provider: Option<String>,
    label: String,
    activity: String,
    templates: [Option<Vec<Part>>; 5],
}

pub(crate) struct Labels {
    /// By channel in lower case, then event ID.
    events: HashMap<String, HashMap<u64, Vec<Definition>>>,
    maps: HashMap<String, HashMap<String, String>>,
}

fn template(written: &str) -> Result<Vec<Part>, String> {
    let mut parts = Vec::new();
    for part in written.split("; ") {
        let mut pieces = Vec::new();
        let mut rest = part;
        while let Some(open) = rest.find('{') {
            if open > 0 {
                pieces.push(Piece::Text(rest[..open].to_string()));
            }
            let close = rest[open..]
                .find('}')
                .ok_or_else(|| format!("no closing brace in '{written}'"))?
                + open;
            let inside = &rest[open + 1..close];
            let (inside, map) = match inside.split_once('|') {
                Some((path, map)) => (path, Some(map.to_string())),
                None => (inside, None),
            };
            let (path, key) = match inside.split_once('~') {
                Some((path, key)) => (path, Some(key.to_string())),
                None => (inside, None),
            };
            if path.is_empty() {
                return Err(format!("an empty name in '{written}'"));
            }
            pieces.push(Piece::Value {
                path: path.to_string(),
                map,
                key,
            });
            rest = &rest[close + 1..];
        }
        if !rest.is_empty() {
            pieces.push(Piece::Text(rest.to_string()));
        }
        parts.push(pieces);
    }
    Ok(parts)
}

impl Labels {
    pub(crate) fn parse(text: &str) -> Result<Labels, String> {
        let file: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let mut maps: HashMap<String, HashMap<String, String>> = HashMap::new();
        for (name, map) in file["maps"].as_object().into_iter().flatten() {
            let entries = map
                .as_object()
                .ok_or_else(|| format!("the map {name} is not an object"))?;
            maps.insert(
                name.clone(),
                entries
                    .iter()
                    .filter_map(|(code, word)| {
                        Some((code.to_lowercase(), word.as_str()?.to_string()))
                    })
                    .collect(),
            );
        }
        let mut events: HashMap<String, HashMap<u64, Vec<Definition>>> = HashMap::new();
        for event in file["events"].as_array().into_iter().flatten() {
            let text = |name: &str| event[name].as_str().map(str::to_string);
            let (Some(channel), Some(id)) = (text("channel"), event["id"].as_u64()) else {
                return Err(format!("a definition without a channel or an ID: {event}"));
            };
            let said = |what: &str| format!("{channel} {id}: {what}");
            let label = text("label").ok_or_else(|| said("no label"))?;
            let activity = text("activity").ok_or_else(|| said("no activity"))?;
            let mut templates: [Option<Vec<Part>>; 5] = Default::default();
            for (slot, name) in templates.iter_mut().zip(TEMPLATES) {
                if let Some(written) = event[name].as_str() {
                    let parts = template(written).map_err(|e| said(&e))?;
                    for piece in parts.iter().flatten() {
                        if let Piece::Value { map: Some(map), .. } = piece {
                            if map != IPV4_LE && !maps.contains_key(map) {
                                return Err(said(&format!("no map named {map}")));
                            }
                        }
                    }
                    *slot = Some(parts);
                }
            }
            let provider = text("provider").map(|provider| provider.to_lowercase());
            let known = events
                .entry(channel.to_lowercase())
                .or_default()
                .entry(id)
                .or_default();
            if known.iter().any(|other| other.provider == provider) {
                return Err(said("defined twice"));
            }
            known.push(Definition {
                provider,
                label,
                activity,
                templates,
            });
        }
        Ok(Labels { events, maps })
    }

    /// The definitions that come with the program.
    pub(crate) fn built_in() -> &'static Labels {
        static LABELS: OnceLock<Labels> = OnceLock::new();
        LABELS
            .get_or_init(|| Labels::parse(DEFINITIONS).expect("the built-in definitions are sound"))
    }

    fn definition(&self, entry: &Map<String, Value>) -> Option<&Definition> {
        let channel = entry.get("channel")?.as_str()?.to_lowercase();
        let id = entry.get("event_id")?.as_u64()?;
        let known = self.events.get(&channel)?.get(&id)?;
        let provider = |field: &str| entry.get(field).and_then(Value::as_str);
        let named = [provider("provider"), provider("event_source_name")];
        known
            .iter()
            .find(|definition| match &definition.provider {
                Some(wanted) => named
                    .iter()
                    .flatten()
                    .any(|name| name.eq_ignore_ascii_case(wanted)),
                None => false,
            })
            .or_else(|| {
                known
                    .iter()
                    .find(|definition| definition.provider.is_none())
            })
    }

    /// Adds the fields to an entry: filled where the event has a
    /// definition, empty where it has none.
    pub(crate) fn apply(&self, entry: &mut Map<String, Value>) {
        let mut filled: [Value; 7] = Default::default();
        if let Some(definition) = self.definition(entry) {
            filled[0] = Value::String(definition.label.clone());
            filled[1] = Value::String(definition.activity.clone());
            let data = entry.get("data").unwrap_or(&Value::Null);
            for (slot, parts) in filled[2..].iter_mut().zip(&definition.templates) {
                if let Some(text) = parts.as_ref().and_then(|parts| self.render(parts, data)) {
                    *slot = Value::String(text);
                }
            }
        }
        for (field, value) in FIELDS.iter().zip(filled) {
            entry.insert(field.to_string(), value);
        }
    }

    fn render(&self, parts: &[Part], data: &Value) -> Option<String> {
        let mut written = Vec::new();
        for part in parts {
            let mut text = String::new();
            let (mut values, mut found) = (0, 0);
            for piece in part {
                match piece {
                    Piece::Text(plain) => text.push_str(plain),
                    Piece::Value { path, map, key } => {
                        values += 1;
                        // The first of the names given that the event has.
                        let mut value = path
                            .split(',')
                            .filter_map(|path| lookup(data, path))
                            .find(|value| !matches!(value.trim(), "" | "-"))
                            .unwrap_or_default();
                        if let Some(key) = key {
                            value = after_key(&value, key).unwrap_or_default();
                        }
                        let value = value.trim();
                        if value.is_empty() || value == "-" {
                            continue;
                        }
                        found += 1;
                        if map.as_deref() == Some(IPV4_LE) {
                            text.push_str(&ipv4_le(value));
                            continue;
                        }
                        let worded = map
                            .as_ref()
                            .and_then(|map| self.maps.get(map))
                            .and_then(|map| map.get(&value.to_lowercase()));
                        text.push_str(worded.map_or(value, String::as_str));
                    }
                }
            }
            // A part with values, none of which the event has, says
            // nothing.
            if values > 0 && found == 0 {
                continue;
            }
            // What an absent value leaves around where it would be.
            let text = text.replace(" ()", "").replace("()", "");
            // And the one backslash between a domain and a name either of
            // which is absent; not those a value begins or ends with,
            // such as a path's `\\?\`.
            let mut text = text.trim();
            if text.starts_with('\\') && !text.starts_with("\\\\") {
                text = &text[1..];
            }
            if text.ends_with('\\') && !text.ends_with("\\\\") {
                text = &text[..text.len() - 1];
            }
            if !text.is_empty() {
                written.push(text.to_string());
            }
        }
        (!written.is_empty()).then(|| written.join("; "))
    }
}

/// A value of an event, as text. Empty for one that is not there.
fn lookup(data: &Value, path: &str) -> Option<String> {
    let (path, index) = match path.strip_suffix(']').and_then(|p| p.rsplit_once('[')) {
        Some((path, index)) => (path, Some(index.parse::<usize>().ok()?)),
        None => (path, None),
    };
    let found = match path.split_once('/') {
        Some((element, name)) => data.get(element)?.get(name),
        None => data.get(path).or_else(|| {
            // One level down, in whichever element holds the values.
            data.as_object()?
                .values()
                .filter(|inner| inner.is_object())
                .find_map(|inner| inner.get(path))
        }),
    }?;
    let found = match index {
        Some(index) => found.get(index)?,
        None => found,
    };
    Some(match found {
        Value::String(text) => text.clone(),
        Value::Null | Value::Object(_) => return None,
        Value::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map_or_else(|| item.to_string(), str::to_string)
            })
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    })
}

/// The text after `Key=` on a line of `value`.
fn after_key(value: &str, key: &str) -> Option<String> {
    value.lines().find_map(|line| {
        let (name, rest) = line.trim().split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case(key)
            .then(|| rest.trim().to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn labelled(entry: Value) -> Map<String, Value> {
        let Value::Object(mut entry) = entry else {
            panic!("an entry is an object");
        };
        Labels::built_in().apply(&mut entry);
        entry
    }

    #[test]
    fn the_built_in_definitions_are_sound_and_plainly_worded() {
        let labels = Labels::parse(DEFINITIONS).unwrap_or_else(|e| panic!("{e}"));
        let count: usize = labels
            .events
            .values()
            .flat_map(|ids| ids.values())
            .map(Vec::len)
            .sum();
        assert!(count >= 200, "{count} definitions");
        for definition in labels
            .events
            .values()
            .flat_map(|ids| ids.values())
            .flatten()
        {
            assert!(!definition.label.trim().is_empty());
            assert!(
                !definition.label.contains('\u{2014}'),
                "{}",
                definition.label
            );
            assert!(
                definition
                    .activity
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_'),
                "{}",
                definition.activity
            );
        }
    }

    #[test]
    fn a_path_keeps_the_backslashes_it_begins_with() {
        let entry = labelled(json!({
            "channel": "Application",
            "provider": "Windows Error Reporting",
            "event_id": 1001,
            "data": {"EventName": "LiveKernelEvent", "P1": "193",
                     "AttachedFiles": "\r\n\\\\?\\C:\\WINDOWS\\report.dmp"}
        }));
        assert_eq!(
            entry["summary"],
            "LiveKernelEvent; 193; \\\\?\\C:\\WINDOWS\\report.dmp"
        );
        // An absent domain leaves no backslash before the name.
        let logon = labelled(json!({
            "channel": "Security",
            "provider": "Microsoft-Windows-Security-Auditing",
            "event_id": 4624,
            "data": {"TargetUserName": "alice"}
        }));
        assert_eq!(logon["target_account"], "alice");
    }

    #[test]
    fn a_logon_says_who_from_where_and_how() {
        let entry = labelled(json!({
            "channel": "Security",
            "provider": "Microsoft-Windows-Security-Auditing",
            "event_id": 4624,
            "data": {
                "SubjectUserName": "LAB-PC$", "SubjectDomainName": "LAB",
                "TargetUserName": "alice", "TargetDomainName": "LAB",
                "LogonType": "10", "IpAddress": "10.0.0.7", "WorkstationName": "ADMIN-PC",
                "ProcessName": "C:\\Windows\\System32\\svchost.exe", "TargetLogonId": "0x3e7",
                "AuthenticationPackageName": "Negotiate", "ElevatedToken": "%%1842"
            }
        }));
        assert_eq!(entry["label"], "Logon");
        assert_eq!(entry["activity"], "logon");
        assert_eq!(entry["subject_account"], "LAB\\LAB-PC$");
        assert_eq!(entry["target_account"], "LAB\\alice");
        assert_eq!(entry["remote_host"], "ADMIN-PC (10.0.0.7)");
        assert_eq!(entry["program"], "C:\\Windows\\System32\\svchost.exe");
        assert_eq!(
            entry["summary"],
            "type 10 (remote desktop); logon ID 0x3e7; Negotiate; elevated yes"
        );
        // Every value is still where it was.
        assert_eq!(entry["data"]["TargetUserName"], "alice");
    }

    #[test]
    fn values_an_event_does_not_have_leave_nothing_behind() {
        // A local logon: no workstation, a dash for the address, no domain
        // for the account that did it.
        let entry = labelled(json!({
            "channel": "Security",
            "provider": "Microsoft-Windows-Security-Auditing",
            "event_id": 4625,
            "data": {
                "SubjectUserName": "-", "SubjectDomainName": "-",
                "TargetUserName": "administrator", "TargetDomainName": "",
                "LogonType": "3", "IpAddress": "-", "WorkstationName": "KIOSK",
                "SubStatus": "0xC000006A", "Status": "0xc000006d"
            }
        }));
        assert_eq!(entry["label"], "Logon failed");
        assert_eq!(entry["subject_account"], Value::Null);
        assert_eq!(entry["target_account"], "administrator");
        assert_eq!(entry["remote_host"], "KIOSK");
        assert_eq!(entry["program"], Value::Null);
        assert_eq!(
            entry["summary"],
            "type 3 (network); wrong password; status 0xc000006d"
        );
        // A code the map does not have is given as it is.
        let odd = labelled(json!({
            "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
            "event_id": 4634, "data": {"TargetUserName": "bob", "LogonType": "99"}
        }));
        assert_eq!(odd["summary"], "type 99 (99)");
    }

    #[test]
    fn an_address_stored_as_a_number_is_written_out() {
        // 192.0.2.10 with its first part in the lowest byte.
        assert_eq!(ipv4_le("167903424"), "192.0.2.10");
        assert_eq!(ipv4_le("0"), "0.0.0.0");
        assert_eq!(ipv4_le("192.0.2.10"), "192.0.2.10");
        assert_eq!(ipv4_le("not a number"), "not a number");
        let entry = labelled(json!({
            "channel": "Microsoft-Windows-Dhcp-Client/Operational",
            "provider": "Microsoft-Windows-Dhcp-Client",
            "event_id": 60000,
            "data": {"InterfaceGuid": "{11111111-2222-3333-4444-555555555555}",
                     "Address1": "167903424", "Address2": "16908480"}
        }));
        assert_eq!(entry["label"], "DHCP lease assigned");
        assert_eq!(entry["remote_host"], "192.0.2.1");
        assert_eq!(
            entry["summary"],
            "address 192.0.2.10; adapter {11111111-2222-3333-4444-555555555555}"
        );
    }

    #[test]
    fn values_are_found_inside_an_element_by_position_and_after_a_key() {
        // Kept inside an element of the event's own.
        let cleared = labelled(json!({
            "channel": "Security", "provider": "Microsoft-Windows-Eventlog", "event_id": 1102,
            "data": {"LogFileCleared": {"SubjectUserName": "mallory", "SubjectDomainName": "LAB"}}
        }));
        assert_eq!(cleared["label"], "Security log cleared");
        assert_eq!(cleared["activity"], "log_cleared");
        assert_eq!(cleared["subject_account"], "LAB\\mallory");
        // Found one level down without naming the element.
        let session = labelled(json!({
            "channel": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            "provider": "Microsoft-Windows-TerminalServices-LocalSessionManager", "event_id": 21,
            "data": {"EventXML": {"User": "LAB\\alice", "SessionID": "3", "Address": "10.0.0.7"}}
        }));
        assert_eq!(session["target_account"], "LAB\\alice");
        assert_eq!(session["remote_host"], "10.0.0.7");
        assert_eq!(session["summary"], "session 3");
        // An older event's unnamed values, and a key inside one of them.
        let engine = labelled(json!({
            "channel": "Windows PowerShell", "provider": "PowerShell", "event_id": 400,
            "data": {"Data": ["Available", "None",
                "\tNewEngineState=Available\r\n\tHostName=ConsoleHost\r\n\tHostApplication=powershell.exe -enc AAAA\r\n\tEngineVersion=5.1"]}
        }));
        assert_eq!(engine["label"], "PowerShell engine started");
        assert_eq!(engine["program"], "powershell.exe -enc AAAA");
        assert_eq!(engine["summary"], "host ConsoleHost; version 5.1");
        // Named by one version of Windows and not by another.
        let crash = |data: Value| {
            labelled(json!({
                "channel": "Application", "event_source_name": "Application Error",
                "event_id": 1000, "data": data
            }))
        };
        let named = crash(json!({"AppName": "tool.exe", "ModuleName": "ntdll.dll",
            "ExceptionCode": "c0000005", "AppPath": "C:\\Temp\\tool.exe"}));
        let unnamed = crash(
            json!({"Data": ["tool.exe", "1.0", "0", "ntdll.dll", "10.0", "0",
            "c0000005", "0", "0", "0", "C:\\Temp\\tool.exe"]}),
        );
        for entry in [named, unnamed] {
            assert_eq!(entry["program"], "C:\\Temp\\tool.exe");
            assert_eq!(
                entry["summary"],
                "tool.exe; module ntdll.dll; exception c0000005"
            );
        }
    }

    #[test]
    fn the_provider_tells_apart_events_that_share_a_log_and_a_number() {
        let of = |provider: &str| {
            labelled(json!({"channel": "System", "provider": provider, "event_id": 1, "data": {}}))
        };
        assert_eq!(
            of("Microsoft-Windows-Kernel-General")["label"],
            "System time changed"
        );
        assert_eq!(
            of("Microsoft-Windows-Power-Troubleshooter")["label"],
            "Woke from sleep"
        );
        // Another provider's event of that number has no definition.
        let other = of("Microsoft-Windows-FilterManager");
        for field in FIELDS {
            assert_eq!(other[field], Value::Null, "{field}");
        }
        // An older program logs under its source name.
        let classic = labelled(json!({
            "channel": "System", "provider": null, "event_source_name": "EventLog",
            "event_id": 6006, "data": {}
        }));
        assert_eq!(
            classic["label"],
            "Event log service stopped (the machine shut down)"
        );
        // An entry with no channel or number at all.
        let bare = labelled(json!({"error": "not read"}));
        assert_eq!(bare["label"], Value::Null);
    }

    #[test]
    fn a_definition_that_cannot_be_right_is_refused() {
        let twice = r#"{"events": [
            {"channel": "A", "id": 1, "label": "x", "activity": "y"},
            {"channel": "a", "id": 1, "label": "x", "activity": "y"}]}"#;
        assert!(Labels::parse(twice)
            .err()
            .unwrap()
            .contains("defined twice"));
        let open = r#"{"events": [{"channel": "A", "id": 1, "label": "x", "activity": "y", "summary": "{Name"}]}"#;
        assert!(Labels::parse(open).err().unwrap().contains("closing brace"));
        let map = r#"{"events": [{"channel": "A", "id": 1, "label": "x", "activity": "y", "summary": "{Name|nope}"}]}"#;
        assert!(Labels::parse(map).err().unwrap().contains("no map named"));
        let bare = r#"{"events": [{"channel": "A", "id": 1, "activity": "y"}]}"#;
        assert!(Labels::parse(bare).err().unwrap().contains("no label"));
    }
}
