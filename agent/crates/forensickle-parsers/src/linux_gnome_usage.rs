//! What GNOME's shell keeps of how a desktop was used, in each person's
//! `~/.local/share/gnome-shell`.
//!
//! `gnome_app_usage`, from `application_state`: the shell's own tally of
//! the programs a person uses, which is how it orders the ones it
//! offers. One entry for each program:
//!   application     the program, by the name of its desktop file
//!   context         the list the program is in, where the shell keeps
//!                   more than one; usually empty
//!   score           the shell's measure of how much the program is
//!                   used: it rises while the program has the focus
//!                   and is cut down over time, so it ranks programs
//!                   and is no count of anything
//!   last_seen       UTC epoch ms: when the program last had the focus
//!
//! `gnome_session_activity`, from `session-active-history.json`: each
//! time the person at the desktop went from away to active or back, as
//! the shell notes it to keep its screen time. One entry for each
//! change:
//!   timestamp       UTC epoch ms: when the change was
//!   old_state, new_state
//!                   `active` (someone is using the desktop) or
//!                   `inactive` (idle, locked or signed out); a number
//!                   the shell may write that is neither is given as
//!                   it is
//!   seconds_in_old_state
//!                   how long the state before lasted, from the change
//!                   before this one in the file
//!
//! Both end with `error`: what could not be read.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::mac_startup::{begin, failed, text_of};
use crate::{ParseError, Parser, SourceFile};

const APP_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "application",
    "context",
    "score",
    "last_seen",
    "error",
];

const SESSION_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "timestamp",
    "old_state",
    "new_state",
    "seconds_in_old_state",
    "error",
];

pub struct GnomeAppUsage;

impl Parser for GnomeAppUsage {
    fn artifact_id(&self) -> &'static str {
        "gnome_app_usage"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        APP_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = text_of(source)?;
            let document = match roxmltree::Document::parse(&text) {
                Ok(document) => document,
                Err(why) => {
                    entries.push(failed(source, APP_FIELDS, format!("not read: {why}")));
                    continue;
                }
            };
            for context in document
                .root_element()
                .children()
                .filter(|node| node.has_tag_name("context"))
            {
                for application in context
                    .children()
                    .filter(|node| node.has_tag_name("application"))
                {
                    let mut entry = begin(source, APP_FIELDS);
                    entry.insert("application".into(), json!(application.attribute("id")));
                    entry.insert(
                        "context".into(),
                        json!(context.attribute("id").filter(|id| !id.is_empty())),
                    );
                    entry.insert(
                        "score".into(),
                        number(application.attribute("score").unwrap_or_default()),
                    );
                    entry.insert(
                        "last_seen".into(),
                        json!(application
                            .attribute("last-seen")
                            .and_then(|seconds| seconds.trim().parse::<i64>().ok())
                            .filter(|seconds| *seconds > 0)
                            .map(|seconds| seconds * 1000)),
                    );
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

/// A number as written: whole where it is whole.
fn number(text: &str) -> Value {
    let text = text.trim();
    match text.parse::<i64>() {
        Ok(whole) => json!(whole),
        Err(_) => json!(text.parse::<f64>().ok()),
    }
}

pub struct GnomeSessionActivity;

impl Parser for GnomeSessionActivity {
    fn artifact_id(&self) -> &'static str {
        "gnome_session_activity"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        SESSION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = text_of(source)?;
            let changes = match serde_json::from_str::<Value>(&text) {
                Ok(Value::Array(changes)) => changes,
                Ok(_) => {
                    entries.push(failed(
                        source,
                        SESSION_FIELDS,
                        "not read: the file is not a list of changes",
                    ));
                    continue;
                }
                Err(why) => {
                    entries.push(failed(source, SESSION_FIELDS, format!("not read: {why}")));
                    continue;
                }
            };
            let mut before: Option<i64> = None;
            for change in &changes {
                let mut entry = begin(source, SESSION_FIELDS);
                let seconds = change.get("wallTimeSecs").and_then(Value::as_i64);
                entry.insert(
                    "timestamp".into(),
                    json!(seconds.map(|seconds| seconds * 1000)),
                );
                entry.insert("old_state".into(), state(change.get("oldState")));
                entry.insert("new_state".into(), state(change.get("newState")));
                entry.insert(
                    "seconds_in_old_state".into(),
                    json!(seconds
                        .zip(before)
                        .map(|(now, before)| now - before)
                        .filter(|lasted| *lasted >= 0)),
                );
                if seconds.is_none() {
                    entry.insert("error".into(), json!("the change has no time"));
                }
                before = seconds.or(before);
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

/// The shell's number for a state, as a word.
fn state(value: Option<&Value>) -> Value {
    match value.and_then(Value::as_i64) {
        Some(0) => json!("inactive"),
        Some(1) => json!("active"),
        Some(other) => json!(other.to_string()),
        None => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_with_their_score_and_when_last_used() {
        let state = r#"<?xml version="1.0"?>
<application-state>
  <context id="">
    <application id="org.example.Editor.desktop" score="67" last-seen="1772615411"/>
    <application id="example-browser.desktop" score="0" last-seen="0"/>
  </context>
</application-state>"#;
        let entries = GnomeAppUsage
            .parse(&[SourceFile::from_bytes(
                "/home/ada/.local/share/gnome-shell/application_state",
                state.as_bytes().to_vec(),
            )])
            .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["application"], "org.example.Editor.desktop");
        assert_eq!(entries[0]["score"], 67);
        assert_eq!(entries[0]["last_seen"], 1_772_615_411_000_i64);
        assert_eq!(entries[0]["context"], Value::Null);
        assert_eq!(entries[1]["last_seen"], Value::Null);
        let broken = GnomeAppUsage
            .parse(&[SourceFile::from_bytes(
                "/home/ada/.local/share/gnome-shell/application_state",
                b"<application-state>".to_vec(),
            )])
            .unwrap();
        assert!(broken[0]["error"].as_str().unwrap().contains("not read"));
    }

    #[test]
    fn each_change_between_active_and_away() {
        let history = r#"[{"oldState":0,"newState":1,"wallTimeSecs":1772615411},
            {"oldState":1,"newState":0,"wallTimeSecs":1772615711},
            {"oldState":0,"newState":7}]"#;
        let entries = GnomeSessionActivity
            .parse(&[SourceFile::from_bytes(
                "/home/ada/.local/share/gnome-shell/session-active-history.json",
                history.as_bytes().to_vec(),
            )])
            .unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["timestamp"], 1_772_615_411_000_i64);
        assert_eq!(entries[0]["old_state"], "inactive");
        assert_eq!(entries[0]["new_state"], "active");
        assert_eq!(entries[0]["seconds_in_old_state"], Value::Null);
        assert_eq!(entries[1]["new_state"], "inactive");
        assert_eq!(entries[1]["seconds_in_old_state"], 300);
        assert_eq!(entries[2]["new_state"], "7");
        assert_eq!(entries[2]["error"], "the change has no time");
        let other = GnomeSessionActivity
            .parse(&[SourceFile::from_bytes(
                "/home/ada/.local/share/gnome-shell/session-active-history.json",
                b"{}".to_vec(),
            )])
            .unwrap();
        assert!(other[0]["error"].as_str().unwrap().contains("not a list"));
    }
}
