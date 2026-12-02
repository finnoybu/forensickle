//! Who is connected to this machine's file shares right now, and what
//! they have open.
//!
//! When someone reaches this machine over SMB (a mapped drive, an admin
//! share, a tool copying itself across) the Server service holds a session
//! for them: the machine they came from, the account they used, how long
//! ago, and how many files they have open. It also knows each open file.
//! Both are gone when the connection closes, so this is only ever a
//! picture of the moment of collection.
//!
//! One entry for each session and each open file, told apart by `record`.
//!
//! Entry fields:
//!   record             `session` or `open file`
//!   client             `session`: the machine connected, by name or
//!                      address
//!   username           the account it is connected as, or has the file
//!                      open as
//!   opens              `session`: files, devices and pipes it has open
//!   connected_seconds, idle_seconds   `session`: how long it has been
//!                      connected, and how long since it did anything
//!   connected_since, last_active   `session`: the same as times, UTC
//!                      epoch ms, counted back from the collection
//!   guest              `session`: whether it signed in as a guest
//!   unencrypted_password   `session`: whether it signed in without
//!                      password encryption
//!   client_type        `session`: what the client says it is
//!   transport          `session`: what it is connected over
//!   file_id            `open file`: the Server service's number for it
//!   path               `open file`: the file, pipe or device
//!   permissions        `open file`: `read`, `write`, `create`
//!   locks              `open file`: locks held on it
//!
//! Read with `NetSessionEnum` and `NetFileEnum`, the calls `net session`
//! and `net file` make.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

pub struct NetSessions;

const FIELDS: [&str; 16] = [
    "record",
    "client",
    "username",
    "opens",
    "connected_seconds",
    "idle_seconds",
    "connected_since",
    "last_active",
    "guest",
    "unencrypted_password",
    "client_type",
    "transport",
    "file_id",
    "path",
    "permissions",
    "locks",
];

/// A session as the Server service reports it.
#[derive(Debug, Clone, Default)]
pub struct Session {
    pub client: Option<String>,
    pub username: Option<String>,
    pub opens: u32,
    pub seconds: u32,
    pub idle_seconds: u32,
    pub flags: u32,
    pub client_type: Option<String>,
    pub transport: Option<String>,
}

/// A file someone has open over the network.
#[derive(Debug, Clone, Default)]
pub struct OpenFile {
    pub id: u32,
    pub permissions: u32,
    pub locks: u32,
    pub path: Option<String>,
    pub username: Option<String>,
}

impl LiveCollector for NetSessions {
    fn artifact_id(&self) -> &'static str {
        "net_sessions"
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
            let sessions = crate::win_sessions::sessions()
                .map_err(|e| LiveError::Failed(format!("cannot list sessions: {e}")))?;
            // A machine whose Server service will list sessions and not
            // files still has its sessions reported.
            let files = crate::win_sessions::open_files().unwrap_or_default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64);
            Ok(entries(&sessions, &files, now))
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "sessions are only listed on Windows".into(),
        ))
    }
}

fn blank(record: &str) -> serde_json::Map<String, Value> {
    let mut entry = serde_json::Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("record".into(), json!(record));
    entry
}

fn permissions(mask: u32) -> Option<String> {
    let mut names: Vec<String> = [(1, "read"), (2, "write"), (4, "create")]
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, name)| name.to_string())
        .collect();
    let rest = mask & !7;
    if rest != 0 {
        names.push(format!("0x{rest:x}"));
    }
    (!names.is_empty()).then(|| names.join(", "))
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn entries(sessions: &[Session], files: &[OpenFile], now_ms: i64) -> Vec<Value> {
    let mut out = Vec::new();
    for session in sessions {
        let mut entry = blank("session");
        // Windows writes the client as a share path: `\\10.0.0.5`.
        entry.insert(
            "client".into(),
            json!(session
                .client
                .as_deref()
                .map(|client| client.trim_start_matches('\\'))),
        );
        entry.insert("username".into(), json!(session.username));
        entry.insert("opens".into(), json!(session.opens));
        entry.insert("connected_seconds".into(), json!(session.seconds));
        entry.insert("idle_seconds".into(), json!(session.idle_seconds));
        entry.insert(
            "connected_since".into(),
            json!(now_ms - i64::from(session.seconds) * 1000),
        );
        entry.insert(
            "last_active".into(),
            json!(now_ms - i64::from(session.idle_seconds) * 1000),
        );
        entry.insert("guest".into(), json!(session.flags & 1 != 0));
        entry.insert("unencrypted_password".into(), json!(session.flags & 2 != 0));
        entry.insert("client_type".into(), json!(session.client_type));
        entry.insert("transport".into(), json!(session.transport));
        out.push(Value::Object(entry));
    }
    for file in files {
        let mut entry = blank("open file");
        entry.insert("username".into(), json!(file.username));
        entry.insert("file_id".into(), json!(file.id));
        entry.insert("path".into(), json!(file.path));
        entry.insert("permissions".into(), json!(permissions(file.permissions)));
        entry.insert("locks".into(), json!(file.locks));
        out.push(Value::Object(entry));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_session_and_each_open_file_is_an_entry() {
        let sessions = [Session {
            client: Some(r"\\10.0.0.5".into()),
            username: Some("ada".into()),
            opens: 2,
            seconds: 600,
            idle_seconds: 45,
            flags: 1,
            client_type: None,
            transport: Some(r"\Device\NetBT_Tcpip".into()),
        }];
        let files = [
            OpenFile {
                id: 77,
                permissions: 3,
                locks: 1,
                path: Some(r"C:\Shared\plan.docx".into()),
                username: Some("ada".into()),
            },
            OpenFile {
                id: 78,
                permissions: 0x14,
                locks: 0,
                path: Some(r"\srvsvc".into()),
                username: None,
            },
        ];
        let now = 1_709_251_200_000;
        let entries = entries(&sessions, &files, now);
        forensickle_parsers::assert_declared_fields("net_sessions", &FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let session = &entries[0];
        assert_eq!(session["record"], "session");
        assert_eq!(session["client"], "10.0.0.5");
        assert_eq!(session["username"], "ada");
        assert_eq!(session["opens"], 2);
        assert_eq!(session["connected_seconds"], 600);
        assert_eq!(session["connected_since"], now - 600_000);
        assert_eq!(session["last_active"], now - 45_000);
        assert_eq!(session["guest"], true);
        assert_eq!(session["unencrypted_password"], false);
        assert_eq!(session["client_type"], Value::Null);
        assert_eq!(entries[1]["record"], "open file");
        assert_eq!(entries[1]["file_id"], 77);
        assert_eq!(entries[1]["path"], r"C:\Shared\plan.docx");
        assert_eq!(entries[1]["permissions"], "read, write");
        assert_eq!(entries[1]["locks"], 1);
        assert_eq!(entries[2]["permissions"], "create, 0x10");
        assert_eq!(entries[2]["username"], Value::Null);
        assert!(super::entries(&[], &[], now).is_empty());
    }

    /// The Server service answers on any Windows machine, with or without
    /// anyone connected.
    #[cfg(windows)]
    #[test]
    fn the_server_service_can_be_asked_when_elevated() {
        if forensickle_core::privilege::is_elevated() != Some(true) {
            eprintln!("not elevated: sessions cannot be listed, skipping");
            return;
        }
        let entries = NetSessions.collect().unwrap();
        forensickle_parsers::assert_declared_fields("net_sessions", &FIELDS, &entries);
    }
}
