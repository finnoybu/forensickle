//! An event's message, put together from the template the machine that
//! logged it has for it.
//!
//! A log keeps an event's values, not its message: the sentence ("Auditing
//! settings on object were changed. Subject: %1 ...") is in the program
//! that logged it, and is filled in when the event is shown. On the
//! machine itself the agent asks Windows for the template of each kind of
//! event it read, once a kind, and keeps the templates with the result
//! (see `forensickle_live::event_messages`). The report fills each event's
//! values into its template when it shows the event.
//!
//! A kind of event is its provider, number, version and, for an older
//! program's event, the upper half of its number (qualifiers), written as
//! one key: `provider|id|version|qualifiers`.
//!
//! A template is an object:
//!   provider, event_id, version, qualifiers
//!   message      the text, with `%1`, `%2` and so on where values go
//!   names        the names of the event's values in the order the
//!                numbers count them; empty for an older program's event,
//!                whose values are counted in the order they were written
//!   from         `manifest` (the provider's own description of its events)
//!                or `classic` (an older program's table of messages)

use std::collections::HashMap;

use serde_json::Value;

/// The key of the kind of event an entry is.
pub fn kind_of(entry: &Value) -> Option<String> {
    let provider = entry["provider"].as_str()?;
    let id = entry["event_id"].as_u64()?;
    let number = |field: &str| {
        entry[field]
            .as_u64()
            .map(|n| n.to_string())
            .unwrap_or_default()
    };
    Some(format!(
        "{provider}|{id}|{}|{}",
        number("version"),
        number("qualifiers")
    ))
}

/// The templates of a result's summary, by the key of the kind each is for.
pub fn templates(summary: &Value) -> HashMap<String, &Value> {
    summary["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|template| {
            let number = |field: &str| {
                template[field]
                    .as_u64()
                    .map(|n| n.to_string())
                    .unwrap_or_default()
            };
            let key = format!(
                "{}|{}|{}|{}",
                template["provider"].as_str()?,
                template["event_id"].as_u64()?,
                number("version"),
                number("qualifiers")
            );
            Some((key, template))
        })
        .collect()
}

/// The template for an entry: the one for its kind, or where there is
/// none, the one for its kind with no qualifiers. Some providers that
/// describe their events in a manifest still write a qualifiers value of 0
/// into each event, and the manifest's template, as the machine's catalog
/// gives it, has none.
pub fn template_for<'a>(
    templates: &HashMap<String, &'a Value>,
    entry: &Value,
) -> Option<&'a Value> {
    let kind = kind_of(entry)?;
    if let Some(found) = templates.get(&kind) {
        return Some(found);
    }
    let without = format!("{}|", kind.rsplit_once('|')?.0);
    (without != kind)
        .then(|| templates.get(&without).copied())
        .flatten()
}

/// A value as it reads in a sentence.
fn said(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items.iter().map(said).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

/// The value called `name` among an event's values, or one level inside
/// them, where an event's own element holds them.
fn named<'a>(data: &'a Value, name: &str) -> Option<&'a Value> {
    if let Some(found) = data.get(name) {
        return Some(found);
    }
    data.as_object()?
        .values()
        .filter(|inner| inner.is_object())
        .find_map(|inner| inner.get(name))
}

/// The message of an event with values `data`, from its template. `None`
/// if the template has no text.
pub fn render(template: &Value, data: &Value) -> Option<String> {
    let text = template["message"].as_str()?;
    let names: Vec<&str> = template["names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    // An older program's values are a list, in the order written.
    let listed: Vec<&Value> = match data.get("Data") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(one) => vec![one],
        None => Vec::new(),
    };
    let value = |number: usize| -> String {
        let found = if names.is_empty() {
            listed.get(number - 1).copied()
        } else {
            names.get(number - 1).and_then(|name| named(data, name))
        };
        found.map(said).unwrap_or_default()
    };
    let mut out = String::with_capacity(text.len() + 64);
    let mut rest = text;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || digits > 3 {
            // Not a place for a value: kept as it is.
            out.push('%');
            rest = after;
            continue;
        }
        let number: usize = after[..digits].parse().unwrap_or(0);
        let mut next = &after[digits..];
        // `%7!S!` says how the value was to be written; it is not text.
        if let Some(flagged) = next.strip_prefix('!') {
            if let Some(end) = flagged.find('!') {
                next = &flagged[end + 1..];
            }
        }
        if number > 0 {
            out.push_str(&value(number));
        }
        rest = next;
    }
    out.push_str(rest);
    Some(out.trim_end().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_entry_and_a_template_are_known_by_the_same_key() {
        let entry = json!({"provider": "Microsoft-Windows-Ntfs", "event_id": 151, "version": 0, "qualifiers": null});
        assert_eq!(kind_of(&entry).unwrap(), "Microsoft-Windows-Ntfs|151|0|");
        let old =
            json!({"provider": "Viewer", "event_id": 1000, "version": null, "qualifiers": 16384});
        assert_eq!(kind_of(&old).unwrap(), "Viewer|1000||16384");
        let summary = json!({"messages": [
            {"provider": "Microsoft-Windows-Ntfs", "event_id": 151, "version": 0, "message": "x", "names": []},
            {"provider": "Viewer", "event_id": 1000, "qualifiers": 16384, "message": "y", "names": []},
            {"event_id": 1}
        ]});
        let found = templates(&summary);
        assert_eq!(found.len(), 2);
        assert_eq!(found[&kind_of(&entry).unwrap()]["message"], "x");
        assert_eq!(found[&kind_of(&old).unwrap()]["message"], "y");
        assert!(templates(&json!(null)).is_empty());
    }

    #[test]
    fn an_event_with_qualifiers_finds_its_manifests_template_without_them() {
        let summary = json!({"messages": [
            {"provider": "Microsoft-Windows-DistributedCOM", "event_id": 10016, "version": 0, "message": "dcom", "names": []},
            {"provider": "Viewer", "event_id": 1000, "qualifiers": 16384, "message": "classic", "names": []},
        ]});
        let found = templates(&summary);
        let dcom = json!({"provider": "Microsoft-Windows-DistributedCOM", "event_id": 10016, "version": 0, "qualifiers": 0});
        assert_eq!(template_for(&found, &dcom).unwrap()["message"], "dcom");
        let exact = json!({"provider": "Viewer", "event_id": 1000, "qualifiers": 16384});
        assert_eq!(template_for(&found, &exact).unwrap()["message"], "classic");
        // Another kind's template is never taken.
        let other = json!({"provider": "Viewer", "event_id": 1001, "qualifiers": 16384});
        assert!(template_for(&found, &other).is_none());
        assert!(template_for(&found, &json!({"event_id": 1})).is_none());
    }

    #[test]
    fn values_go_where_the_template_numbers_them() {
        let template = json!({
            "message": "Auditing settings on object were changed.\r\n\r\nSubject:\r\n\tAccount Name:\t%2\r\n\
                        Object:\r\n\tObject Name:\t%7\r\n\tProcess:\t%9!s! (%8)\r\n\t100%% sure; %%1842 stays; %0\r\n",
            "names": ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
                      "ObjectServer", "ObjectType", "ObjectName", "ProcessId", "ProcessName"]
        });
        let data = json!({"SubjectUserName": "ada", "ObjectName": "C:\\Secret", "ProcessId": "0x1f4",
                          "ProcessName": "C:\\Windows\\explorer.exe", "Extra": "x"});
        let message = render(&template, &data).unwrap();
        assert!(message.contains("Account Name:\tada\r\n"), "{message}");
        assert!(message.contains("Object Name:\tC:\\Secret"));
        assert!(message.contains("Process:\tC:\\Windows\\explorer.exe (0x1f4)"));
        // What is not a place for a value is left alone, and what has no
        // value is left empty.
        assert!(message.contains("100%% sure; %%1842 stays;"), "{message}");
        assert!(message.ends_with("stays;"), "{message:?}");
    }

    #[test]
    fn an_older_programs_values_are_counted_in_the_order_written() {
        let template = json!({"message": "The %1 service entered the %2 state. %3", "names": []});
        let data = json!({"Data": ["Print Spooler", "running"], "Binary": "00"});
        assert_eq!(
            render(&template, &data).unwrap(),
            "The Print Spooler service entered the running state."
        );
        let one = json!({"Data": "only"});
        assert_eq!(render(&json!({"message": "[%1]"}), &one).unwrap(), "[only]");
        // Values kept inside an element of the event's own.
        let inner = json!({"EventXML": {"User": "LAB\\ada", "Address": "10.0.0.7"}});
        let template = json!({"message": "%1 from %2", "names": ["User", "Address"]});
        assert_eq!(render(&template, &inner).unwrap(), "LAB\\ada from 10.0.0.7");
        // A list of values under one name.
        let template = json!({"message": "%1", "names": ["Path"]});
        assert_eq!(
            render(&template, &json!({"Path": ["a", "b"]})).unwrap(),
            "a, b"
        );
        assert!(render(&json!({"names": []}), &json!({})).is_none());
        // Anything at all is read without a panic.
        for text in [
            "%",
            "%%",
            "%1!",
            "%1!s",
            "%9999",
            "%0%00%01",
            "a%",
            "%1\u{2014}%2",
        ] {
            let _ = render(&json!({"message": text, "names": ["A"]}), &json!({"A": 1}));
        }
    }
}
