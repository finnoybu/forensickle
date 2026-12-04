//! Asking Windows for the message templates of kinds of event.
//!
//! A provider that describes its events (one with a manifest) is opened
//! with `EvtOpenPublisherMetadata`, and its events listed once: each gives
//! its number, version, the number of its message and the template of its
//! values. The message is then put into words with `EvtFormatMessage`, given
//! no values, so the places for them stay as `%1`, `%2`. An older program
//! that keeps a table of messages instead has no description of its events;
//! its message is the one numbered by the event's full number, the
//! qualifiers above the event's own.

use std::collections::HashMap;
use std::ptr::{null, null_mut};

use serde_json::Value;
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_EVT_MAX_INSERTS_REACHED, ERROR_EVT_UNRESOLVED_PARAMETER_INSERT,
    ERROR_EVT_UNRESOLVED_VALUE_INSERT, ERROR_INSUFFICIENT_BUFFER,
};
use windows_sys::Win32::System::EventLog::{
    EventMetadataEventID, EventMetadataEventMessageID, EventMetadataEventTemplate,
    EventMetadataEventVersion, EvtClose, EvtFormatMessage, EvtFormatMessageId,
    EvtGetEventMetadataProperty, EvtNextEventMetadata, EvtNextPublisherId,
    EvtOpenEventMetadataEnum, EvtOpenPublisherEnum, EvtOpenPublisherMetadata, EvtVarTypeString,
    EvtVarTypeUInt32, EVT_EVENT_METADATA_PROPERTY_ID, EVT_HANDLE, EVT_VARIANT,
};

use crate::event_messages::{names_in, template, EventKind};

/// A handle closed when dropped.
struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the handle came from an Evt function and is closed once.
            unsafe { EvtClose(self.0) };
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A wide string Windows wrote, up to its terminator.
///
/// SAFETY: `text` must point at a string Windows terminated.
unsafe fn read_wide(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0;
    while *text.add(length) != 0 {
        length += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
}

/// One property of an event's description: a number, or text.
enum Property {
    Number(u32),
    Text(String),
    Other,
}

fn property(event: EVT_HANDLE, id: EVT_EVENT_METADATA_PROPERTY_ID) -> Option<Property> {
    let mut used = 0u32;
    // SAFETY: a size of zero with no buffer asks only how much is needed.
    let asked = unsafe { EvtGetEventMetadataProperty(event, id, 0, 0, null_mut(), &mut used) };
    if asked == 0 && unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    // Held as eight-byte words, so the variant at its start is aligned.
    let mut buffer = vec![0u64; (used as usize).div_ceil(8).max(2)];
    let size = (buffer.len() * 8) as u32;
    let variant = buffer.as_mut_ptr().cast::<EVT_VARIANT>();
    // SAFETY: the buffer holds `size` bytes, aligned for the variant at its
    // start; what the variant points at lies inside the same buffer, which
    // outlives every read of it below.
    unsafe {
        if EvtGetEventMetadataProperty(event, id, 0, size, variant, &mut used) == 0 {
            return None;
        }
        let variant = &*variant;
        let kind = variant.Type as i32;
        Some(if kind == EvtVarTypeUInt32 {
            Property::Number(variant.Anonymous.UInt32Val)
        } else if kind == EvtVarTypeString {
            Property::Text(read_wide(variant.Anonymous.StringVal))
        } else {
            Property::Other
        })
    }
}

/// A message put into words with its places for values left as they are.
fn format(publisher: EVT_HANDLE, message_id: u32) -> Option<String> {
    let acceptable = |error: u32| {
        matches!(
            error,
            ERROR_INSUFFICIENT_BUFFER
                | ERROR_EVT_UNRESOLVED_VALUE_INSERT
                | ERROR_EVT_UNRESOLVED_PARAMETER_INSERT
                | ERROR_EVT_MAX_INSERTS_REACHED
        )
    };
    let mut used = 0u32;
    // SAFETY: a size of zero with no buffer asks only how much is needed.
    let done = unsafe {
        EvtFormatMessage(
            publisher,
            0,
            message_id,
            0,
            null(),
            EvtFormatMessageId,
            0,
            null_mut(),
            &mut used,
        )
    };
    if done == 0 && !acceptable(unsafe { GetLastError() }) {
        return None;
    }
    if used == 0 {
        return None;
    }
    let mut buffer = vec![0u16; used as usize];
    // SAFETY: the buffer holds `used` units, as many as Windows asked for.
    let done = unsafe {
        EvtFormatMessage(
            publisher,
            0,
            message_id,
            0,
            null(),
            EvtFormatMessageId,
            used,
            buffer.as_mut_ptr(),
            &mut used,
        )
    };
    // Places for values that are not filled are what is wanted here.
    if done == 0 && !acceptable(unsafe { GetLastError() }) {
        return None;
    }
    let end = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    let text = String::from_utf16_lossy(&buffer[..end]);
    (!text.trim().is_empty()).then_some(text)
}

/// What a provider says of one of its events.
struct Described {
    message_id: Option<u32>,
    names: Vec<String>,
}

/// A provider, opened, with its events described by number and version.
struct Provider {
    handle: Handle,
    events: HashMap<(u32, u32), Described>,
}

fn open(name: &str) -> Option<Provider> {
    let name = wide(name);
    // SAFETY: the name is terminated; the other arguments may be empty.
    let handle = Handle(unsafe { EvtOpenPublisherMetadata(0, name.as_ptr(), null(), 0, 0) });
    if handle.0 == 0 {
        return None;
    }
    let mut events = HashMap::new();
    // SAFETY: the provider's handle is open.
    let listing = Handle(unsafe { EvtOpenEventMetadataEnum(handle.0, 0) });
    if listing.0 != 0 {
        loop {
            // SAFETY: the listing's handle is open; each event's handle is
            // closed when the next is taken.
            let event = Handle(unsafe { EvtNextEventMetadata(listing.0, 0) });
            if event.0 == 0 {
                break;
            }
            let number = |id| match property(event.0, id) {
                Some(Property::Number(n)) => Some(n),
                _ => None,
            };
            let (Some(id), Some(version)) = (
                number(EventMetadataEventID),
                number(EventMetadataEventVersion),
            ) else {
                continue;
            };
            let message_id = number(EventMetadataEventMessageID).filter(|&m| m != u32::MAX);
            let names = match property(event.0, EventMetadataEventTemplate) {
                Some(Property::Text(xml)) => names_in(&xml),
                _ => Vec::new(),
            };
            events.insert((id, version), Described { message_id, names });
        }
    }
    Some(Provider { handle, events })
}

/// The names of every provider registered on this machine.
fn providers() -> Result<Vec<String>, String> {
    // SAFETY: no session and no flags list this machine's providers.
    let listing = Handle(unsafe { EvtOpenPublisherEnum(0, 0) });
    if listing.0 == 0 {
        return Err(format!(
            "the providers could not be listed (error {})",
            // SAFETY: reads this thread's last error.
            unsafe { GetLastError() }
        ));
    }
    let mut names = Vec::new();
    let mut buffer = vec![0u16; 512];
    loop {
        let mut used = 0u32;
        // SAFETY: the buffer holds as many units as it says.
        let done = unsafe {
            EvtNextPublisherId(
                listing.0,
                buffer.len() as u32,
                buffer.as_mut_ptr(),
                &mut used,
            )
        };
        if done == 0 {
            // SAFETY: reads this thread's last error.
            if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER
                && used as usize > buffer.len()
            {
                buffer.resize(used as usize, 0);
                continue;
            }
            break;
        }
        let end = buffer
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(buffer.len());
        names.push(String::from_utf16_lossy(&buffer[..end]));
    }
    Ok(names)
}

/// Every event every provider on this machine describes, with its
/// template: one entry each. A provider that cannot be opened is one entry
/// that says so.
pub fn catalog(fields: &[&str]) -> Result<Vec<Value>, String> {
    let blank = || {
        let mut entry = serde_json::Map::new();
        for field in fields {
            entry.insert(field.to_string(), Value::Null);
        }
        entry
    };
    let mut entries = Vec::new();
    for name in providers()? {
        let Some(provider) = open(&name) else {
            let mut entry = blank();
            entry.insert("provider".into(), name.clone().into());
            entry.insert("error".into(), "the provider could not be opened".into());
            entries.push(Value::Object(entry));
            continue;
        };
        let mut described: Vec<(&(u32, u32), &Described)> = provider.events.iter().collect();
        described.sort_by_key(|(key, _)| **key);
        for ((id, version), event) in described {
            let Some(message) = event.message_id.and_then(|m| format(provider.handle.0, m)) else {
                continue;
            };
            let kind = EventKind {
                provider: name.clone(),
                event_id: *id,
                version: Some(*version),
                qualifiers: None,
            };
            let mut entry = blank();
            if let Value::Object(made) = template(&kind, &message, event.names.clone(), "manifest")
            {
                entry.extend(made);
            }
            entries.push(Value::Object(entry));
        }
    }
    Ok(entries)
}

/// The template of each kind this machine has one for, and how many kinds
/// it had none for.
pub fn look_up(kinds: &[EventKind]) -> (Vec<Value>, usize) {
    let mut providers: HashMap<&str, Option<Provider>> = HashMap::new();
    let mut found = Vec::new();
    let mut missing = 0;
    for kind in kinds {
        let provider = providers
            .entry(kind.provider.as_str())
            .or_insert_with(|| open(&kind.provider));
        let Some(provider) = provider else {
            missing += 1;
            continue;
        };
        let described = provider
            .events
            .get(&(kind.event_id, kind.version.unwrap_or(0)));
        let manifested = described.and_then(|described| {
            let message = format(provider.handle.0, described.message_id?)?;
            Some(template(
                kind,
                &message,
                described.names.clone(),
                "manifest",
            ))
        });
        // An older program numbers its messages by the event's whole number.
        let classic = || {
            let whole = (kind.qualifiers.unwrap_or(0) << 16) | (kind.event_id & 0xFFFF);
            [whole, kind.event_id]
                .into_iter()
                .find_map(|id| format(provider.handle.0, id))
                .map(|message| template(kind, &message, Vec::new(), "classic"))
        };
        match manifested.or_else(|| described.is_none().then(classic).flatten()) {
            Some(made) => found.push(made),
            None => missing += 1,
        }
    }
    (found, missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machines_providers_give_their_templates() {
        let kinds = [
            EventKind::from_key("Microsoft-Windows-Security-Auditing|4624|2|").unwrap(),
            EventKind::from_key("Microsoft-Windows-Kernel-General|16|0|").unwrap(),
            EventKind::from_key("No-Such-Provider-Anywhere|1|0|").unwrap(),
        ];
        let (found, missing) = look_up(&kinds);
        assert_eq!(missing, 1, "{found:#?}");
        let logon = &found[0];
        assert_eq!(logon["from"], "manifest");
        assert!(logon["message"].as_str().unwrap().contains("%"), "{logon}");
        let names: Vec<&str> = logon["names"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(names.contains(&"TargetUserName"), "{names:?}");
        assert!(
            found[1]["message"].as_str().unwrap().contains("hive"),
            "{}",
            found[1]
        );
    }

    #[test]
    fn every_provider_is_listed_and_its_events_given() {
        let fields = crate::event_messages::CATALOG_FIELDS;
        let entries = catalog(&fields).unwrap();
        forensickle_parsers::assert_declared_fields("event_message_catalog", &fields, &entries);
        let logon = entries
            .iter()
            .find(|e| {
                e["provider"] == "Microsoft-Windows-Security-Auditing" && e["event_id"] == 4624
            })
            .expect("the logon event");
        assert!(logon["message"].as_str().unwrap().contains("%"));
        let providers: std::collections::HashSet<&str> = entries
            .iter()
            .filter_map(|e| e["provider"].as_str())
            .collect();
        assert!(providers.len() > 100, "{}", providers.len());
    }
}
