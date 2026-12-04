//! The message templates of the kinds of event a collection read, as this
//! machine's event providers give them.
//!
//! A log keeps an event's values, not its message. The sentence is in the
//! provider that logged the event, and only the machine with that
//! provider installed can give it. So while collecting, the agent asks
//! Windows for the template of each kind of event it read, once a kind,
//! and keeps the templates with the event logs' result; the report fills
//! in each event's values (`forensickle_parsers::event_messages`).
//!
//! The templates are this machine's, in its own language, from the
//! provider files installed on it now. A provider updated since an event
//! was logged may word it differently, and on a machine whose files have
//! been tampered with they say what the tampering made them say. Each
//! template says where it came from.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

/// A kind of event: its provider, number, version, and for an older
/// program's event the upper half of its number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventKind {
    pub provider: String,
    pub event_id: u32,
    pub version: Option<u32>,
    pub qualifiers: Option<u32>,
}

impl EventKind {
    /// Reads the key `forensickle_parsers::event_messages::kind_of` makes:
    /// `provider|id|version|qualifiers`.
    pub fn from_key(key: &str) -> Option<EventKind> {
        let mut parts = key.rsplitn(4, '|');
        let qualifiers = parts.next()?;
        let version = parts.next()?;
        let event_id = parts.next()?.parse().ok()?;
        let provider = parts.next()?.to_string();
        if provider.is_empty() {
            return None;
        }
        let number = |text: &str| text.parse::<u32>().ok();
        Some(EventKind {
            provider,
            event_id,
            version: number(version),
            qualifiers: number(qualifiers),
        })
    }
}

/// A template as it is kept with the result.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn template(kind: &EventKind, message: &str, names: Vec<String>, from: &str) -> Value {
    json!({
        "provider": kind.provider,
        "event_id": kind.event_id,
        "version": kind.version,
        "qualifiers": kind.qualifiers,
        "message": message,
        "names": names,
        "from": from,
    })
}

/// The names of an event's values, in order, from the template a
/// provider's description of the event gives:
/// `<template><data name="SubjectUserSid" .../>...</template>`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn names_in(template: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(at) = rest.find("<data") {
        rest = &rest[at + 5..];
        let element = &rest[..rest.find('>').unwrap_or(rest.len())];
        let name = element.find("name=").and_then(|at| {
            let quoted = &element[at + 5..];
            let quote = quoted.chars().next().filter(|c| *c == '"' || *c == '\'')?;
            let inner = &quoted[1..];
            inner.find(quote).map(|end| inner[..end].to_string())
        });
        names.push(name.unwrap_or_default());
    }
    names
}

/// Fields of `event_message_catalog`.
pub const CATALOG_FIELDS: [&str; 8] = [
    "provider",
    "event_id",
    "version",
    "qualifiers",
    "message",
    "names",
    "from",
    "error",
];

/// Every event every provider registered on this machine describes, with
/// its message template, so that event logs taken from the machine can be
/// given their messages wherever they are parsed. One entry for each
/// event, and one for each provider that cannot be opened, which says so.
///
/// Older programs that keep a table of messages instead of describing
/// their events cannot be listed this way: their messages are only found
/// by the number of an event already read, as the event log parser's own
/// lookup does.
pub struct EventMessageCatalog;

impl LiveCollector for EventMessageCatalog {
    fn artifact_id(&self) -> &'static str {
        "event_message_catalog"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CATALOG_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        return crate::win_event_messages::catalog(&CATALOG_FIELDS).map_err(LiveError::Failed);
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "event message templates are read from Windows".to_string(),
        ))
    }
}

/// The templates of `kinds` this machine has, with how many it had none
/// for. `None` anywhere but Windows.
pub fn event_messages(kinds: &[EventKind]) -> Option<(Vec<Value>, usize)> {
    #[cfg(windows)]
    return Some(crate::win_event_messages::look_up(kinds));
    #[cfg(not(windows))]
    {
        let _ = kinds;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kinds_key_is_read_back() {
        assert_eq!(
            EventKind::from_key("Microsoft-Windows-Ntfs|151|0|").unwrap(),
            EventKind {
                provider: "Microsoft-Windows-Ntfs".into(),
                event_id: 151,
                version: Some(0),
                qualifiers: None
            }
        );
        assert_eq!(
            EventKind::from_key("Some|Program|1000||16384").unwrap(),
            EventKind {
                provider: "Some|Program".into(),
                event_id: 1000,
                version: None,
                qualifiers: Some(16384)
            }
        );
        assert!(EventKind::from_key("|1||").is_none());
        assert!(EventKind::from_key("x|y||").is_none());
        assert!(EventKind::from_key("nothing").is_none());
    }

    #[test]
    fn the_names_of_an_events_values_are_read_in_order() {
        let xml = r#"<template xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <data name="SubjectUserSid" inType="win:SID" outType="xs:string"/>
  <data inType="win:UnicodeString"/>
  <data name='ObjectName' inType="win:UnicodeString" outType="xs:string"/>
  <struct name="Inner"><data name="Deep" inType="win:UInt32"/></struct>
</template>"#;
        assert_eq!(names_in(xml), ["SubjectUserSid", "", "ObjectName", "Deep"]);
        assert!(names_in("").is_empty());
        assert_eq!(names_in("<data name=\"cut"), [""]);
        let kind = EventKind::from_key("P|4|1|").unwrap();
        let made = template(&kind, "%1", vec!["A".into()], "manifest");
        assert_eq!(made["provider"], "P");
        assert_eq!(made["version"], 1);
        assert!(made["qualifiers"].is_null());
        assert_eq!(made["from"], "manifest");
    }

    #[cfg(not(windows))]
    #[test]
    fn only_windows_is_asked() {
        assert!(event_messages(&[]).is_none());
    }
}
