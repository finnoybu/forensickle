//! What a person keeps and does on a Mac, from the files of the Dock,
//! Finder, SSH, Messages and the telephone.
//!
//! `dock_items`: one entry for each thing in a person's Dock.
//!   section               `persistent-apps`, `persistent-others` (the
//!                         folders and files beside the Trash) or
//!                         `recent-apps`
//!   position              its place in that section, from 0
//!   label, bundle_identifier, tile_type
//!   file_type, guid       the kind of thing as the Dock numbers it,
//!                         and the item's own number
//!   target                the application, folder or file, as a URL
//!   target_modified, parent_modified
//!                         when that, and the folder it is in, was
//!                         last changed, as the Dock noted it
//!
//! `finder_recents`: one entry for each place Finder remembers a person
//! going: `record` is `recent_folder` (the folders lately opened),
//! `go_to` (what was typed into Go to Folder) or `move_copy` (where
//! files were lately moved or copied to). `position` is its place in
//! that list, `target` the place, and of a recent folder `label`,
//! `volume_name` and `volume_uuid` say what it was called and which
//! volume it was on.
//!
//! `ssh_keys`: one entry for each key in a person's `.ssh` folder, public
//! or private (`kind`). Of a public key: `key_type`, `key`, `comment`
//! and `fingerprint`. Of a private key, not the key itself, which the
//! package keeps as a file when the profile asks; its `format`
//! (`openssh`, `pem`, `pkcs8`, `putty`);
//! whether it is `encrypted` with a passphrase, and the `cipher`, `kdf`
//! and `kdf_rounds` that protect it; and where the format keeps them in
//! the open, its type, public key, fingerprint and comment (see
//! `ssh_private`). The folder's other files (`authorized_keys`,
//! `known_hosts`, `config`) are other artifacts' and give nothing here.
//!
//! `messages`: one entry for each message in Messages.
//!   message_id, guid      the message's number and identifier
//!   time, time_read, time_delivered
//!   from_me               true for one the person sent
//!   handle                the other party: a number or an address
//!   service               `iMessage`, `SMS`, `RCS`
//!   chat, chat_name       the conversation, and its name if a group
//!   text                  what was written
//!   is_read
//!   attachments           each file sent with it: `filename`, `name`
//!                         (as it was sent), `mime_type`, `uti`, `size`,
//!                         `created`, `outgoing`, `sticker`
//!   account, sent_to      which of the person's own accounts the
//!                         message went through, and which of their
//!                         numbers or addresses it was sent to
//!   chat_kind             `group` or `one_to_one`
//!   chat_service, chat_members, chat_filtered, chat_archived
//!                         of the conversation: its service, everyone in
//!                         it, whether it was set aside as from an
//!                         unknown sender, whether it was archived
//!   time_edited, time_unsent, time_recovered, time_deleted
//!                         what was done to it afterwards: changed,
//!                         taken back, brought back from Recently
//!                         Deleted, or put there (and still there)
//!   edits                 for a message that was edited, each wording
//!                         it has had with when it was given that
//!                         wording, the first as sent and the last as it
//!                         stands: `part`, `time`, `text`
//!   reply_to, thread      the message it answers, and the one that
//!                         began the thread, by their identifiers
//!   reaction, reaction_type, reaction_to, reaction_emoji
//!                         for a tapback: what it says (`liked`,
//!                         `removed_liked`, ...), the number kept for
//!                         it, and the message it is on, as kept
//!   is_sent, is_delivered, is_spam, downgraded, audio_message,
//!   by_satellite          as the message's own flags say; `downgraded`
//!                         is one sent as a text message after it could
//!                         not go as an iMessage
//!   subject
//!   schedule_type, schedule_state
//!                         for a message set to be sent later, as kept
//!   event, event_action, event_party, group_title
//!                         for an entry that is no message but something
//!                         that happened in a group: `members_changed`
//!                         (with who), `renamed` (with the new name),
//!                         `group_action`, and the number kept for it
//!
//! What was done to a message afterwards, the flags and the events come
//! from columns later versions of macOS added (edits and taking back
//! with macOS 13); on a version without one the field is empty.
//!
//! `call_history`: one entry for each call.
//!   time, duration (seconds)
//!   direction             `outgoing` or `incoming`
//!   answered
//!   address               the other party, from the call's own
//!                         record or, where that is empty, from the
//!                         table of parties newer versions keep
//!   contact_name          as the Mac knew them
//!   call_type             `phone`, `facetime_video`, `facetime_audio`
//!   service_provider, country_code, location, unique_id

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::lnk::bytes_of;
use crate::mac_databases::{blank, each_database};
use crate::mac_startup::{begin, failed, text_of};
use crate::plist::{self, mac_time, Plist};
use crate::recent_items::bookmark;
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

macro_rules! fields {
    ($name:ident: $($own:literal),* $(,)?) => {
        const $name: &[&str] = &[
            "path", "name", "username", "user_sid", "file_created", "file_modified",
            "file_accessed", "file_changed", "file_size",
            $($own,)*
            "error",
        ];
    };
}

fields!(DOCK_FIELDS:
    "section", "position", "label", "bundle_identifier", "tile_type", "file_type", "guid", "target",
    "target_modified", "parent_modified", "dock_extra", "bookmark",
);

pub struct DockItems;

impl Parser for DockItems {
    fn artifact_id(&self) -> &'static str {
        "dock_items"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        DOCK_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let top = match plist::read(&bytes_of(source)?) {
                Ok(top) => top,
                Err(why) => {
                    entries.push(failed(source, DOCK_FIELDS, why));
                    continue;
                }
            };
            for section in ["persistent-apps", "persistent-others", "recent-apps"] {
                let tiles = top.get(section).map(Plist::list).unwrap_or_default();
                for (position, tile) in tiles.iter().enumerate() {
                    let data = tile.get("tile-data");
                    let of = |key: &str| data.and_then(|data| data.get(key));
                    // The Dock notes times as seconds since the start
                    // of 1904, as the older file system did.
                    // The seconds are the low four bytes; some items
                    // carry more above them, which is no part of the time.
                    let when = |key: &str| {
                        of(key)
                            .and_then(Plist::integer)
                            .map(|seconds| seconds & 0xffff_ffff)
                            .filter(|seconds| *seconds > 0)
                            .map(|seconds| (seconds - 2_082_844_800) * 1000)
                    };
                    let modified = when("file-mod-date");
                    let mut entry = begin(source, DOCK_FIELDS);
                    entry.insert("section".into(), json!(section));
                    entry.insert("position".into(), json!(position));
                    entry.insert(
                        "label".into(),
                        json!(of("file-label").and_then(Plist::text)),
                    );
                    entry.insert(
                        "bundle_identifier".into(),
                        json!(of("bundle-identifier").and_then(Plist::text)),
                    );
                    entry.insert(
                        "tile_type".into(),
                        json!(tile.get("tile-type").and_then(Plist::text)),
                    );
                    entry.insert(
                        "target".into(),
                        json!(of("file-data")
                            .and_then(|file| file.get("_CFURLString"))
                            .and_then(Plist::text)),
                    );
                    entry.insert("target_modified".into(), json!(modified));
                    entry.insert("parent_modified".into(), json!(when("parent-mod-date")));
                    entry.insert(
                        "file_type".into(),
                        json!(of("file-type").and_then(Plist::integer)),
                    );
                    entry.insert(
                        "guid".into(),
                        json!(tile.get("GUID").and_then(Plist::integer)),
                    );
                    // Whether the tile is one a program added for itself.
                    entry.insert(
                        "dock_extra".into(),
                        json!(of("dock-extra").and_then(Plist::boolean)),
                    );
                    // The Dock's own record of where the item is, as it
                    // is kept: it still names a file that has since moved.
                    entry.insert(
                        "bookmark".into(),
                        json!(of("book").and_then(|book| match book {
                            Plist::Data(bytes) => Some(crate::unified_log::base64(bytes)),
                            _ => None,
                        })),
                    );
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

fields!(FINDER_FIELDS: "record", "position", "label", "target", "volume_name", "volume_uuid");

pub struct FinderRecents;

impl Parser for FinderRecents {
    fn artifact_id(&self) -> &'static str {
        "finder_recents"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FINDER_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let top = match plist::read(&bytes_of(source)?) {
                Ok(top) => top,
                Err(why) => {
                    entries.push(failed(source, FINDER_FIELDS, why));
                    continue;
                }
            };
            let one = |record: &str, position: usize, target: Option<&str>| {
                let mut entry = begin(source, FINDER_FIELDS);
                entry.insert("record".into(), json!(record));
                entry.insert("position".into(), json!(position));
                entry.insert("target".into(), json!(target));
                entry
            };
            let folders = top
                .get("FXRecentFolders")
                .map(Plist::list)
                .unwrap_or_default();
            for (position, folder) in folders.iter().enumerate() {
                let mut entry = one("recent_folder", position, None);
                entry.insert(
                    "label".into(),
                    json!(folder.get("name").and_then(Plist::text)),
                );
                match folder.get("file-bookmark") {
                    Some(Plist::Data(bytes)) => match bookmark(bytes) {
                        Ok(read) => {
                            entry.insert("target".into(), json!(read.path));
                            entry.insert("volume_name".into(), json!(read.volume_name));
                            entry.insert("volume_uuid".into(), json!(read.volume_uuid));
                        }
                        Err(why) => {
                            entry.insert("error".into(), json!(why));
                        }
                    },
                    _ => {}
                }
                entries.push(Value::Object(entry));
            }
            // What is in the field now is the last thing typed there;
            // the history is what was typed before.
            let mut typed: Vec<&str> = top
                .get("GoToField")
                .and_then(Plist::text)
                .into_iter()
                .collect();
            for earlier in top
                .get("GoToFieldHistory")
                .map(Plist::texts)
                .unwrap_or_default()
            {
                if !typed.contains(&earlier) {
                    typed.push(earlier);
                }
            }
            for (position, target) in typed.into_iter().enumerate() {
                entries.push(Value::Object(one("go_to", position, Some(target))));
            }
            let places = top
                .get("RecentMoveAndCopyDestinations")
                .map(Plist::texts)
                .unwrap_or_default();
            for (position, target) in places.into_iter().enumerate() {
                entries.push(Value::Object(one("move_copy", position, Some(target))));
            }
        }
        Ok(entries)
    }
}

fields!(KEY_FIELDS: "kind", "key_type", "key", "comment", "fingerprint", "format", "encrypted",
    "cipher", "kdf", "kdf_rounds");

pub struct SshKeys;

impl Parser for SshKeys {
    fn artifact_id(&self) -> &'static str {
        "ssh_keys"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        KEY_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = source
                .original_path
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("");
            if !name.ends_with(".pub") {
                // Any other file of the folder may be a private key, by
                // what it holds. One that cannot be read is said to be so
                // where its name is a key's.
                let bytes = match bytes_of(source) {
                    Ok(bytes) => bytes,
                    Err(why) if name.starts_with("id_") || name.ends_with(".ppk") => {
                        let mut entry = begin(source, KEY_FIELDS);
                        entry.insert("kind".into(), json!("private"));
                        entry.insert("error".into(), json!(why.to_string()));
                        entries.push(Value::Object(entry));
                        continue;
                    }
                    Err(_) => continue,
                };
                let text = String::from_utf8_lossy(&bytes);
                if crate::ssh_private::is_private_key(&text) {
                    let mut entry = begin(source, KEY_FIELDS);
                    if let Err(why) = crate::ssh_private::read(&text, &mut entry) {
                        entry.insert("error".into(), json!(why));
                    }
                    entries.push(Value::Object(entry));
                }
                continue;
            }
            let text = text_of(source)?;
            for line in text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
            {
                let mut words = line.split_whitespace();
                let (kind, key) = (words.next(), words.next());
                let comment: Vec<&str> = words.collect();
                let mut entry = begin(source, KEY_FIELDS);
                match (kind, key) {
                    (Some(kind), Some(key)) => {
                        entry.insert("kind".into(), json!("public"));
                        entry.insert("key_type".into(), json!(kind));
                        entry.insert("key".into(), json!(key));
                        entry.insert(
                            "comment".into(),
                            json!((!comment.is_empty()).then(|| comment.join(" "))),
                        );
                        entry.insert(
                            "fingerprint".into(),
                            json!(crate::mac_network::fingerprint(key)),
                        );
                    }
                    _ => {
                        entry.insert(
                            "error".into(),
                            json!("not a public key: a kind and a key are not both there"),
                        );
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

/// A time Messages keeps: nanoseconds since 2001, or in old databases
/// seconds. Zero is no time.
fn message_time(value: Option<i64>) -> Option<i64> {
    let value = value.filter(|value| *value > 0)?;
    let seconds = if value > 100_000_000_000 {
        value as f64 / 1e9
    } else {
        value as f64
    };
    mac_time(seconds)
}

/// The text of a message kept only as an archived attributed string:
/// what follows the class name `NSString` and its marker, a length and
/// then that many bytes.
fn archived_text(blob: &[u8]) -> Option<String> {
    let name = b"NSString";
    let at = blob.windows(name.len()).position(|window| window == name)? + name.len();
    let rest = blob.get(at..)?;
    let mark = rest.iter().take(8).position(|byte| *byte == b'+')?;
    let rest = rest.get(mark + 1..)?;
    let (length, start) = match *rest.first()? {
        0x81 => (
            usize::from(u16::from_le_bytes([*rest.get(1)?, *rest.get(2)?])),
            3,
        ),
        0x82 => (
            u32::from_le_bytes([*rest.get(1)?, *rest.get(2)?, *rest.get(3)?, *rest.get(4)?])
                as usize,
            5,
        ),
        short => (usize::from(short), 1),
    };
    let text = String::from_utf8_lossy(rest.get(start..start + length)?).into_owned();
    (!text.is_empty()).then_some(text)
}

const MESSAGE_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "message_id",
    "guid",
    "time",
    "time_read",
    "time_delivered",
    "from_me",
    "handle",
    "service",
    "chat",
    "chat_name",
    "text",
    "is_read",
    "attachments",
    "account",
    "sent_to",
    "chat_kind",
    "chat_service",
    "chat_members",
    "chat_filtered",
    "chat_archived",
    "time_edited",
    "time_unsent",
    "time_recovered",
    "time_deleted",
    "edits",
    "reply_to",
    "thread",
    "reaction",
    "reaction_type",
    "reaction_to",
    "reaction_emoji",
    "is_sent",
    "is_delivered",
    "is_spam",
    "downgraded",
    "audio_message",
    "by_satellite",
    "subject",
    "schedule_type",
    "schedule_state",
    "event",
    "event_action",
    "event_party",
    "group_title",
    "error",
];

/// What a tapback says, from the number Messages keeps for it: 2000 and
/// up put one on, 3000 and up take the same one off.
fn reaction(kind: i64) -> Option<String> {
    let name = match kind % 1000 {
        0 => "loved",
        1 => "liked",
        2 => "disliked",
        3 => "laughed",
        4 => "emphasized",
        5 => "questioned",
        6 => "emoji",
        7 => "sticker",
        _ => return None,
    };
    match kind / 1000 {
        2 => Some(name.to_string()),
        3 => Some(format!("removed_{name}")),
        _ => None,
    }
}

/// What an entry that is no message stands for, from its `item_type`.
fn event(kind: i64) -> Option<&'static str> {
    match kind {
        1 => Some("members_changed"),
        2 => Some("renamed"),
        3 => Some("group_action"),
        4 => Some("location_sharing"),
        5 => Some("audio_kept"),
        6 => Some("facetime"),
        _ => None,
    }
}

/// Each wording an edited message has had. Messages keeps them in the
/// message's summary, a property list: under `ec`, for each part of the
/// message by its number, a list of the wordings in order, each with
/// when it was written (`d`, seconds since 2001) and the text as an
/// archived string (`t`).
fn edits(summary: Option<&[u8]>) -> Option<Vec<Value>> {
    let summary = plist::read(summary?).ok()?;
    let mut out = Vec::new();
    for (part, wordings) in summary.get("ec")?.pairs() {
        for wording in wordings.list() {
            let when = match wording.get("d") {
                Some(Plist::Real(seconds)) => mac_time(*seconds),
                Some(Plist::Integer(seconds)) => mac_time(*seconds as f64),
                _ => None,
            };
            let text = match wording.get("t") {
                Some(Plist::Data(bytes)) => archived_text(bytes),
                Some(other) => other.text().map(str::to_string),
                None => None,
            };
            out.push(json!({
                "part": part.parse::<i64>().ok(),
                "time": when,
                "text": text,
            }));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// A flag a row may not have: true or false where the column is there.
fn flag(row: &Row<'_>, column: &str) -> Option<bool> {
    row.integer(column).map(|value| value != 0)
}

/// Text that is there and not empty.
fn written(row: &Row<'_>, column: &str) -> Option<String> {
    row.string(column).filter(|text| !text.is_empty())
}

struct Chat {
    identifier: Option<String>,
    name: Option<String>,
    kind: Option<&'static str>,
    service: Option<String>,
    filtered: Option<bool>,
    archived: Option<bool>,
    members: Vec<String>,
}

pub struct Messages;

impl Messages {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("message") {
            return Err("the database has no table of messages".into());
        }
        let mut handles: HashMap<i64, String> = HashMap::new();
        if database.has_table("handle") {
            database.rows("handle", &mut |number, row| {
                handles.extend(row.string("id").map(|id| (number, id)));
                Ok(())
            })?;
        }
        let mut chats: HashMap<i64, Chat> = HashMap::new();
        if database.has_table("chat") {
            database.rows("chat", &mut |number, row| {
                chats.insert(
                    number,
                    Chat {
                        identifier: row.string("chat_identifier"),
                        name: written(row, "display_name"),
                        // 43 is a group's, 45 a conversation of two.
                        kind: match row.integer("style") {
                            Some(43) => Some("group"),
                            Some(45) => Some("one_to_one"),
                            _ => None,
                        },
                        service: written(row, "service_name"),
                        filtered: flag(row, "is_filtered"),
                        archived: flag(row, "is_archived"),
                        members: Vec::new(),
                    },
                );
                Ok(())
            })?;
        }
        if database.has_table("chat_handle_join") {
            database.rows("chat_handle_join", &mut |_, row| {
                if let (Some(chat), Some(handle)) = (
                    row.integer("chat_id").and_then(|chat| chats.get_mut(&chat)),
                    row.integer("handle_id")
                        .and_then(|handle| handles.get(&handle)),
                ) {
                    chat.members.push(handle.clone());
                }
                Ok(())
            })?;
        }
        // A message put in Recently Deleted, and when: it stays in the
        // table of messages until it is cleared from there.
        let mut deleted: HashMap<i64, i64> = HashMap::new();
        if database.has_table("chat_recoverable_message_join") {
            database.rows("chat_recoverable_message_join", &mut |_, row| {
                if let (Some(message), Some(when)) =
                    (row.integer("message_id"), row.integer("delete_date"))
                {
                    deleted.insert(message, when);
                }
                Ok(())
            })?;
        }
        let mut chat_of: HashMap<i64, i64> = HashMap::new();
        if database.has_table("chat_message_join") {
            database.rows("chat_message_join", &mut |_, row| {
                if let (Some(chat), Some(message)) =
                    (row.integer("chat_id"), row.integer("message_id"))
                {
                    chat_of.insert(message, chat);
                }
                Ok(())
            })?;
        }
        let mut files: HashMap<i64, Value> = HashMap::new();
        if database.has_table("attachment") {
            database.rows("attachment", &mut |number, row| {
                files.insert(
                    number,
                    json!({
                        "filename": row.string("filename"),
                        "name": written(row, "transfer_name"),
                        "mime_type": row.string("mime_type"),
                        "uti": written(row, "uti"),
                        "size": row.integer("total_bytes"),
                        "created": message_time(row.integer("created_date")),
                        "outgoing": flag(row, "is_outgoing"),
                        "sticker": flag(row, "is_sticker"),
                    }),
                );
                Ok(())
            })?;
        }
        let mut files_of: HashMap<i64, Vec<Value>> = HashMap::new();
        if database.has_table("message_attachment_join") {
            database.rows("message_attachment_join", &mut |_, row| {
                if let (Some(message), Some(file)) =
                    (row.integer("message_id"), row.integer("attachment_id"))
                {
                    files_of
                        .entry(message)
                        .or_default()
                        .extend(files.get(&file).cloned());
                }
                Ok(())
            })?;
        }
        database.rows("message", &mut |number, row| {
            let text = row
                .string("text")
                .filter(|text| !text.is_empty())
                .or_else(|| row.blob("attributedBody").and_then(archived_text));
            let chat = chat_of.get(&number).and_then(|chat| chats.get(chat));
            let mut entry = blank(source, MESSAGE_FIELDS);
            entry.insert("message_id".into(), json!(number));
            entry.insert("guid".into(), json!(row.string("guid")));
            entry.insert("time".into(), json!(message_time(row.integer("date"))));
            entry.insert(
                "time_read".into(),
                json!(message_time(row.integer("date_read"))),
            );
            entry.insert(
                "time_delivered".into(),
                json!(message_time(row.integer("date_delivered"))),
            );
            entry.insert(
                "from_me".into(),
                json!(row.integer("is_from_me").map(|flag| flag != 0)),
            );
            entry.insert(
                "handle".into(),
                json!(row
                    .integer("handle_id")
                    .and_then(|handle| handles.get(&handle))),
            );
            entry.insert("service".into(), json!(row.string("service")));
            entry.insert(
                "chat".into(),
                json!(chat.and_then(|chat| chat.identifier.clone())),
            );
            entry.insert(
                "chat_name".into(),
                json!(chat.and_then(|chat| chat.name.clone())),
            );
            entry.insert("chat_kind".into(), json!(chat.and_then(|chat| chat.kind)));
            entry.insert(
                "chat_service".into(),
                json!(chat.and_then(|chat| chat.service.clone())),
            );
            entry.insert(
                "chat_members".into(),
                json!(chat
                    .map(|chat| &chat.members)
                    .filter(|members| !members.is_empty())),
            );
            entry.insert(
                "chat_filtered".into(),
                json!(chat.and_then(|chat| chat.filtered)),
            );
            entry.insert(
                "chat_archived".into(),
                json!(chat.and_then(|chat| chat.archived)),
            );
            entry.insert("account".into(), json!(written(row, "account")));
            entry.insert(
                "sent_to".into(),
                json!(written(row, "destination_caller_id")),
            );
            for (field, column) in [
                ("time_edited", "date_edited"),
                ("time_unsent", "date_retracted"),
                ("time_recovered", "date_recovered"),
            ] {
                entry.insert(field.into(), json!(message_time(row.integer(column))));
            }
            entry.insert(
                "time_deleted".into(),
                json!(message_time(deleted.get(&number).copied())),
            );
            entry.insert(
                "edits".into(),
                json!(edits(row.blob("message_summary_info"))),
            );
            entry.insert("reply_to".into(), json!(written(row, "reply_to_guid")));
            entry.insert(
                "thread".into(),
                json!(written(row, "thread_originator_guid")),
            );
            // Nought is no tapback; the number is kept for one that is
            // not among those named.
            let tapback = row
                .integer("associated_message_type")
                .filter(|kind| *kind != 0);
            entry.insert("reaction".into(), json!(tapback.and_then(reaction)));
            entry.insert("reaction_type".into(), json!(tapback));
            entry.insert(
                "reaction_to".into(),
                json!(written(row, "associated_message_guid")),
            );
            entry.insert(
                "reaction_emoji".into(),
                json!(written(row, "associated_message_emoji")),
            );
            for (field, column) in [
                ("is_sent", "is_sent"),
                ("is_delivered", "is_delivered"),
                ("is_spam", "is_spam"),
                ("downgraded", "was_downgraded"),
                ("audio_message", "is_audio_message"),
                ("by_satellite", "sent_or_received_off_grid"),
            ] {
                entry.insert(field.into(), json!(flag(row, column)));
            }
            entry.insert("subject".into(), json!(written(row, "subject")));
            for column in ["schedule_type", "schedule_state"] {
                entry.insert(
                    column.into(),
                    json!(row.integer(column).filter(|value| *value != 0)),
                );
            }
            let kind = row.integer("item_type").filter(|kind| *kind != 0);
            entry.insert("event".into(), json!(kind.and_then(event)));
            entry.insert(
                "event_action".into(),
                json!(kind.and_then(|_| row.integer("group_action_type"))),
            );
            entry.insert(
                "event_party".into(),
                json!(kind
                    .and_then(|_| row.integer("other_handle"))
                    .and_then(|handle| handles.get(&handle))),
            );
            entry.insert("group_title".into(), json!(written(row, "group_title")));
            entry.insert("text".into(), json!(text));
            entry.insert(
                "is_read".into(),
                json!(row.integer("is_read").map(|flag| flag != 0)),
            );
            entry.insert("attachments".into(), json!(files_of.get(&number)));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for Messages {
    fn artifact_id(&self) -> &'static str {
        "messages"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        MESSAGE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, MESSAGE_FIELDS, Self::read)
    }
}

const CALL_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "time",
    "duration",
    "direction",
    "answered",
    "address",
    "contact_name",
    "call_type",
    "service_provider",
    "country_code",
    "location",
    "unique_id",
    "error",
];

/// A number a database keeps as a whole number or with a fraction.
fn number(cell: Option<&Cell>) -> Option<f64> {
    match cell? {
        Cell::Real(number) => Some(*number),
        Cell::Integer(number) => Some(*number as f64),
        _ => None,
    }
}

pub struct CallHistory;

impl CallHistory {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("ZCALLRECORD") {
            return Err("the database has no table of calls".into());
        }
        // Newer versions keep the parties to a call in a table of their
        // own, joined to the calls by a table whose name and columns
        // carry numbers that change from version to version.
        let mut parties: HashMap<i64, String> = HashMap::new();
        if database.has_table("ZHANDLE") {
            database.rows("ZHANDLE", &mut |number, row| {
                let value = row
                    .string("ZVALUE")
                    .or_else(|| row.string("ZNORMALIZEDVALUE"));
                parties.extend(value.map(|value| (number, value)));
                Ok(())
            })?;
        }
        let mut parties_of: HashMap<i64, Vec<String>> = HashMap::new();
        let join = (1..=9)
            .map(|number| format!("Z_{number}REMOTEPARTICIPANTHANDLES"))
            .find(|name| database.has_table(name));
        if let Some(join) = join {
            database.rows(&join, &mut |_, row| {
                let column = |ending: &str| {
                    let name = row
                        .columns()
                        .find(|name| name.ends_with(ending))?
                        .to_string();
                    row.integer(&name)
                };
                if let (Some(call), Some(party)) = (column("CALLS"), column("HANDLES")) {
                    parties_of
                        .entry(call)
                        .or_default()
                        .extend(parties.get(&party).cloned());
                }
                Ok(())
            })?;
        }
        database.rows("ZCALLRECORD", &mut |call, row| {
            let kind = match row.integer("ZCALLTYPE") {
                Some(1) => Some("phone".to_string()),
                Some(8) => Some("facetime_video".to_string()),
                Some(16) => Some("facetime_audio".to_string()),
                Some(other) => Some(format!("type_{other}")),
                None => None,
            };
            let outgoing = row.integer("ZORIGINATED").map(|flag| flag != 0);
            let mut entry = blank(source, CALL_FIELDS);
            entry.insert(
                "time".into(),
                json!(number(row.cell("ZDATE"))
                    .filter(|seconds| *seconds != 0.0)
                    .and_then(mac_time)),
            );
            entry.insert("duration".into(), json!(number(row.cell("ZDURATION"))));
            entry.insert(
                "direction".into(),
                json!(outgoing.map(|outgoing| if outgoing { "outgoing" } else { "incoming" })),
            );
            entry.insert(
                "answered".into(),
                json!(row.integer("ZANSWERED").map(|flag| flag != 0)),
            );
            let address = row
                .string("ZADDRESS")
                .filter(|address| !address.is_empty())
                .or_else(|| parties_of.get(&call).map(|parties| parties.join(", ")));
            entry.insert("address".into(), json!(address));
            entry.insert("contact_name".into(), json!(row.string("ZNAME")));
            entry.insert("call_type".into(), json!(kind));
            entry.insert(
                "service_provider".into(),
                json!(row.string("ZSERVICE_PROVIDER")),
            );
            entry.insert(
                "country_code".into(),
                json!(row.string("ZISO_COUNTRY_CODE")),
            );
            entry.insert("location".into(), json!(row.string("ZLOCATION")));
            entry.insert("unique_id".into(), json!(row.string("ZUNIQUE_ID")));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for CallHistory {
    fn artifact_id(&self) -> &'static str {
        "call_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        CALL_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, CALL_FIELDS, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text, texts};
    use crate::recent_items::build::{bookmark as made_bookmark, B};
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    #[test]
    fn each_thing_in_the_dock_says_where_it_is_and_what_it_opens() {
        let tile = |label: &str, bundle: Option<&str>, url: &str| {
            let mut data = vec![
                ("file-label", text(label)),
                (
                    "file-data",
                    dict(&[
                        ("_CFURLString", text(url)),
                        ("_CFURLStringType", Plist::Integer(15)),
                    ]),
                ),
                ("file-mod-date", Plist::Integer(3_782_844_800)),
                (
                    "parent-mod-date",
                    Plist::Integer((53_377 << 32) | 3_782_844_860),
                ),
                ("file-type", Plist::Integer(41)),
            ];
            data.extend(bundle.map(|bundle| ("bundle-identifier", text(bundle))));
            // A program's own tile says it is one, and has its bookmark.
            if bundle.is_some() {
                data.push(("dock-extra", Plist::Bool(false)));
                data.push(("book", Plist::Data(b"book\x00\x01".to_vec())));
            }
            dict(&[
                ("tile-type", text("file-tile")),
                ("GUID", Plist::Integer(77)),
                ("tile-data", dict(&data)),
            ])
        };
        let dock = binary(&dict(&[
            (
                "persistent-apps",
                Plist::List(vec![
                    tile(
                        "Example",
                        Some("org.example.app"),
                        "file:///Applications/Example.app/",
                    ),
                    tile(
                        "Other",
                        Some("org.example.other"),
                        "file:///Applications/Other.app/",
                    ),
                ]),
            ),
            (
                "persistent-others",
                Plist::List(vec![tile(
                    "Downloads",
                    None,
                    "file:///Users/ada/Downloads/",
                )]),
            ),
        ]));
        let entries = DockItems
            .parse(&[
                SourceFile::from_bytes("/Users/ada/Library/Preferences/com.apple.dock.plist", dock),
                SourceFile::from_bytes(
                    "/Users/grace/Library/Preferences/com.apple.dock.plist",
                    b"x".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("dock_items", DockItems.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["dock_extra"], false);
        assert_eq!(entries[0]["bookmark"], "Ym9vawAB");
        assert_eq!(entries[2]["dock_extra"], Value::Null);
        assert_eq!(entries[2]["bookmark"], Value::Null);
        assert_eq!(
            (&entries[1]["section"], &entries[1]["position"]),
            (&json!("persistent-apps"), &json!(1))
        );
        assert_eq!(
            (&entries[1]["label"], &entries[1]["bundle_identifier"]),
            (&json!("Other"), &json!("org.example.other"))
        );
        assert_eq!(entries[0]["target"], "file:///Applications/Example.app/");
        assert_eq!(entries[0]["target_modified"], json!(1_700_000_000_000_i64));
        assert_eq!(
            (
                &entries[0]["parent_modified"],
                &entries[0]["file_type"],
                &entries[0]["guid"]
            ),
            (&json!(1_700_000_060_000_i64), &json!(41), &json!(77))
        );
        assert_eq!(
            (&entries[2]["section"], &entries[2]["bundle_identifier"]),
            (&json!("persistent-others"), &Value::Null)
        );
        assert_eq!(entries[0]["username"], "ada");
        assert!(entries[3]["error"].is_string());
    }

    #[test]
    fn finder_gives_the_folders_opened_what_was_typed_and_where_files_went() {
        let folder = made_bookmark(&[
            (0x1004, B::Texts(&["Users", "ada", "Plans"])),
            (0x2010, B::Text("Macintosh HD")),
        ]);
        let finder = binary(&dict(&[
            (
                "FXRecentFolders",
                Plist::List(vec![
                    dict(&[
                        ("name", text("Plans")),
                        ("file-bookmark", Plist::Data(folder)),
                    ]),
                    dict(&[
                        ("name", text("Gone")),
                        ("file-bookmark", Plist::Data(b"nope".to_vec())),
                    ]),
                ]),
            ),
            ("GoToField", text("/private/tmp")),
            ("GoToFieldHistory", texts(&["/private/tmp", "~/Library"])),
            (
                "RecentMoveAndCopyDestinations",
                texts(&["file:///Volumes/STICK/"]),
            ),
        ]));
        let entries = FinderRecents
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Preferences/com.apple.finder.plist",
                finder,
            )])
            .unwrap();
        crate::assert_declared_fields("finder_recents", FinderRecents.fields(), &entries);
        let seen: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e["record"].as_str().unwrap(),
                    e["position"].as_u64().unwrap(),
                    e["target"].as_str(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("recent_folder", 0, Some("/Users/ada/Plans")),
                ("recent_folder", 1, None),
                ("go_to", 0, Some("/private/tmp")),
                ("go_to", 1, Some("~/Library")),
                ("move_copy", 0, Some("file:///Volumes/STICK/")),
            ]
        );
        assert_eq!(
            (&entries[0]["label"], &entries[0]["volume_name"]),
            (&json!("Plans"), &json!("Macintosh HD"))
        );
        assert!(entries[1]["error"].is_string());
    }

    /// Keys made for the test with `ssh-keygen`, for made-up names; the
    /// second's passphrase is `lab-pass`.
    const OPEN_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCJerRSqXwMQiDw/Wqqk2vFsiN+TAoaQIM+l1uvfaq7bwAAAJgRRbP6EUWz
+gAAAAtzc2gtZWQyNTUxOQAAACCJerRSqXwMQiDw/Wqqk2vFsiN+TAoaQIM+l1uvfaq7bw
AAAECytPcjRQard/ic8D6uUqXkD4PjTkxObdGE+tnKk0Sld4l6tFKpfAxCIPD9aqqTa8Wy
I35MChpAgz6XW699qrtvAAAAE2FkYUBleGFtcGxlLmludmFsaWQBAg==
-----END OPENSSH PRIVATE KEY-----
";
    const LOCKED_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBT6b68Aq
Km4t4M8y7E/jOOAAAAGAAAAAEAAABoAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlz
dHAyNTYAAABBBH95Lf5h8FGAP3zd3HzwaeGzzrIPsnWiIltDEurxUAjWsecxuHsFT3MYW+
a4yo3k7ZCmpId48dKqIzCs2m3gthcAAACwgwd15BSy+0+qOwNHAI4XjEe3ru/vOQnAEPvA
eOoQze5T8J9ojIbp/aC/qJGXZu6sCSbPgv+E5GipdOvtSeAXUsYJhcrcQ1xiVWvXj4roYn
Ks7drh82mvvTiHYT0Jx+KJcsbQSA8kogU1znG3N1tC5Q5lYGxnAt3Mt6EEx89Kj+4hdWrq
p50DGSaVC6N53rYD7uhvN+sKrmQTDFPHbnVErz5kdt1x+3aOVKrYxVGfzbI=
-----END OPENSSH PRIVATE KEY-----
";

    #[test]
    fn a_private_key_is_described_and_not_given() {
        let file = |path: &str, text: &str| SourceFile {
            original_path: path.into(),
            content: crate::Content::Bytes(std::sync::Arc::new(text.as_bytes().to_vec())),
            created: None,
            modified: None,
            accessed: None,
            changed: None,
            size: None,
            user_sid: None,
        };
        let putty = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: ada@example.invalid\nPublic-Lines: 2\nAAAAC3NzaC1lZDI1NTE5AAAAIIl6tFKpfAxCIPD9aqqTa8WyI35MChpAgz6XW699\nqrtv\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: 00\n";
        let entries = SshKeys
            .parse(&[
                file("/home/ada/.ssh/id_ed25519", OPEN_KEY),
                file("/home/ada/.ssh/deploy", LOCKED_KEY),
                file(
                    "/home/ada/.ssh/old_rsa",
                    "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00FF\n\nAAAA\n-----END RSA PRIVATE KEY-----\n",
                ),
                file("/home/ada/.ssh/cloud.pem", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
                file("/home/ada/.ssh/lab.ppk", putty),
                file("/home/ada/.ssh/known_hosts", "host.example.invalid ssh-ed25519 AAAA\n"),
                file("/home/ada/.ssh/config", "Host lab\n"),
            ])
            .unwrap();
        crate::assert_declared_fields("ssh_keys", SshKeys.fields(), &entries);
        assert_eq!(entries.len(), 5);
        assert!(entries.iter().all(|e| e["kind"] == "private"));
        let open = &entries[0];
        assert_eq!(open["format"], "openssh");
        assert_eq!(open["encrypted"], false);
        assert_eq!(open["cipher"], "none");
        assert_eq!(open["key_type"], "ssh-ed25519");
        assert_eq!(open["comment"], "ada@example.invalid");
        assert_eq!(
            open["key"],
            "AAAAC3NzaC1lZDI1NTE5AAAAIIl6tFKpfAxCIPD9aqqTa8WyI35MChpAgz6XW699qrtv"
        );
        // As `ssh-keygen -l` gives it.
        assert_eq!(
            open["fingerprint"],
            "SHA256:lqP836kaRbYnFW0IgGUJyVn5OboIAFxihK+iLObKGKA"
        );
        let locked = &entries[1];
        assert_eq!(locked["encrypted"], true);
        assert_eq!(locked["cipher"], "aes256-ctr");
        assert_eq!(locked["kdf"], "bcrypt");
        assert_eq!(locked["kdf_rounds"], 24);
        assert_eq!(locked["key_type"], "ecdsa-sha2-nistp256");
        assert_eq!(
            locked["fingerprint"],
            "SHA256:EBmRsrle6T958TWKceo7RghFsUz8iI0u2n8Jq4WOYj8"
        );
        // The comment is behind the passphrase.
        assert_eq!(locked["comment"], Value::Null);
        assert_eq!(
            (
                &entries[2]["format"],
                &entries[2]["encrypted"],
                &entries[2]["cipher"]
            ),
            (&json!("pem"), &json!(true), &json!("AES-128-CBC"))
        );
        assert_eq!(entries[2]["key_type"], "ssh-rsa");
        assert_eq!(
            (&entries[3]["format"], &entries[3]["encrypted"]),
            (&json!("pkcs8"), &json!(false))
        );
        let ppk = &entries[4];
        assert_eq!(
            (&ppk["format"], &ppk["encrypted"], &ppk["comment"]),
            (
                &json!("putty"),
                &json!(false),
                &json!("ada@example.invalid")
            )
        );
        assert_eq!(ppk["fingerprint"], open["fingerprint"]);
        // No entry carries the key's private part.
        let all = serde_json::to_string(&entries).unwrap();
        assert!(!all.contains("PRIVATE KEY") && !all.contains("b3BlbnNzaC1rZXktdjE"));
    }

    #[test]
    fn a_public_key_a_person_holds_is_an_entry_with_its_fingerprint() {
        let key = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let entries = SshKeys
            .parse(&[
                SourceFile::from_bytes(
                    "/Users/ada/.ssh/id_ed25519.pub",
                    format!("ssh-ed25519 {key} ada@example.com\n").into_bytes(),
                ),
                SourceFile::from_bytes("/Users/ada/.ssh/odd.pub", b"nothing\n".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("ssh_keys", SshKeys.fields(), &entries);
        assert_eq!(
            (&entries[0]["key_type"], &entries[0]["comment"]),
            (&json!("ssh-ed25519"), &json!("ada@example.com"))
        );
        assert!(entries[0]["fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("SHA256:"));
        assert_eq!(entries[0]["username"], "ada");
        assert!(entries[1]["error"].is_string());
    }

    #[test]
    fn text_kept_only_in_an_archive_is_found_after_its_class_name() {
        let mut blob =
            b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x08NSString\x01\x94\x84\x01+"
                .to_vec();
        blob.extend([5]);
        blob.extend(b"hello");
        blob.extend(b"\x86\x84\x02iI");
        assert_eq!(archived_text(&blob).as_deref(), Some("hello"));
        let long = "x".repeat(300);
        let mut blob = b"NSString\x01\x94\x84\x01+\x81".to_vec();
        blob.extend(300u16.to_le_bytes());
        blob.extend(long.as_bytes());
        assert_eq!(archived_text(&blob), Some(long));
        assert_eq!(archived_text(b"NSString with nothing after"), None);
        assert_eq!(archived_text(b"no class"), None);
    }

    fn t(text: &str) -> V {
        V::Text(text.to_string())
    }

    #[test]
    fn a_message_is_joined_to_who_it_was_with_and_what_was_sent_with_it() {
        let nanos = 700_000_000_000_000_000i64;
        let mut archived = b"NSString\x01\x94\x84\x01+".to_vec();
        archived.extend([2]);
        archived.extend(b"ok");
        let raw = database(&[
            ("handle", "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, service TEXT)", vec![(3, vec![V::Null, t("+15555550100"), t("iMessage")])]),
            ("chat", "CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, chat_identifier TEXT, display_name TEXT)", vec![(7, vec![V::Null, t("chat123"), t("Plans")])]),
            ("chat_message_join", "CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER)", vec![(1, vec![V::Integer(7), V::Integer(11)])]),
            ("attachment", "CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT, mime_type TEXT, total_bytes INTEGER)", vec![(5, vec![V::Null, t("~/Library/Messages/Attachments/a/plan.pdf"), t("application/pdf"), V::Integer(1200)])]),
            ("message_attachment_join", "CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER)", vec![(1, vec![V::Integer(11), V::Integer(5)])]),
            (
                "message",
                "CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, handle_id INTEGER, service TEXT, date INTEGER, date_read INTEGER, date_delivered INTEGER, is_from_me INTEGER, is_read INTEGER, attributedBody BLOB)",
                vec![
                    (11, vec![V::Null, t("G-11"), t("see the plan"), V::Integer(3), t("iMessage"), V::Integer(nanos), V::Integer(nanos + 1_000_000_000), V::Integer(0), V::Integer(0), V::Integer(1), V::Null]),
                    (12, vec![V::Null, t("G-12"), V::Null, V::Integer(3), t("SMS"), V::Integer(700_000_060), V::Integer(0), V::Integer(0), V::Integer(1), V::Integer(0), V::Blob(archived)]),
                ],
            ),
        ]);
        let entries = Messages
            .parse(&[
                SourceFile::from_bytes("/Users/ada/Library/Messages/chat.db", raw),
                SourceFile::from_bytes(
                    "/Users/grace/Library/Messages/chat.db",
                    database(&[("other", "CREATE TABLE other (a)", vec![])]),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("messages", Messages.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (&first["message_id"], &first["text"]),
            (&json!(11), &json!("see the plan"))
        );
        assert_eq!(
            (&first["handle"], &first["from_me"]),
            (&json!("+15555550100"), &json!(false))
        );
        assert_eq!(
            (&first["chat"], &first["chat_name"]),
            (&json!("chat123"), &json!("Plans"))
        );
        assert_eq!(first["time"], json!(mac_time(700_000_000.0)));
        assert_eq!(first["time_read"], json!(mac_time(700_000_001.0)));
        assert_eq!(
            (&first["time_delivered"], &first["is_read"]),
            (&Value::Null, &json!(true))
        );
        assert_eq!(first["attachments"][0]["mime_type"], "application/pdf");
        assert_eq!(
            (&first["username"], &first["service"]),
            (&json!("ada"), &json!("iMessage"))
        );
        let second = &entries[1];
        assert_eq!(
            (&second["text"], &second["from_me"]),
            (&json!("ok"), &json!(true))
        );
        assert_eq!(
            (&second["time"], &second["attachments"]),
            (&json!(mac_time(700_000_060.0)), &Value::Null)
        );
        assert_eq!(second["chat"], Value::Null);
        assert!(entries[2]["error"].is_string());
    }

    #[test]
    fn what_was_done_to_a_message_and_what_it_answers_are_given() {
        use crate::plist::build::{binary, dict};
        let nanos = 700_000_000_000_000_000i64;
        let later = |seconds: i64| V::Integer(nanos + seconds * 1_000_000_000);
        // One row of the table of messages, by what the test sets.
        let message = |guid: &str, more: &[(&str, V)]| -> Vec<V> {
            const COLUMNS: [&str; 25] = [
                "ROWID",
                "guid",
                "text",
                "handle_id",
                "service",
                "date",
                "is_from_me",
                "account",
                "destination_caller_id",
                "date_edited",
                "date_retracted",
                "date_recovered",
                "reply_to_guid",
                "thread_originator_guid",
                "associated_message_type",
                "associated_message_guid",
                "associated_message_emoji",
                "is_sent",
                "is_delivered",
                "was_downgraded",
                "subject",
                "item_type",
                "group_action_type",
                "other_handle",
                "message_summary_info",
            ];
            COLUMNS
                .iter()
                .map(|column| match *column {
                    "guid" => t(guid),
                    "date" => V::Integer(nanos),
                    other => more
                        .iter()
                        .find(|(name, _)| *name == other)
                        .map_or(V::Null, |(_, value)| value.clone()),
                })
                .collect()
        };
        // The summary of an edited message: its first wording and its second.
        let wording = |text: &str| {
            let mut archived = b"NSString\x01\x94\x84\x01+".to_vec();
            archived.push(text.len() as u8);
            archived.extend(text.as_bytes());
            Plist::Data(archived)
        };
        let summary = binary(&dict(&[
            ("amc", Plist::Integer(0)),
            (
                "ec",
                dict(&[(
                    "0",
                    Plist::List(vec![
                        dict(&[
                            ("d", Plist::Real(700_000_000.0)),
                            ("t", wording("see the plan")),
                        ]),
                        dict(&[
                            ("d", Plist::Real(700_000_030.5)),
                            ("t", wording("see the new plan")),
                        ]),
                    ]),
                )]),
            ),
        ]));
        let raw = database(&[
            ("handle", "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT)", vec![
                (3, vec![V::Null, t("+15555550100")]),
                (4, vec![V::Null, t("grace@example.com")]),
            ]),
            ("chat", "CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, chat_identifier TEXT, display_name TEXT, style INTEGER, service_name TEXT, is_filtered INTEGER, is_archived INTEGER)", vec![
                (7, vec![V::Null, t("chat123"), t("Plans"), V::Integer(43), t("iMessage"), V::Integer(1), V::Integer(0)]),
            ]),
            ("chat_handle_join", "CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER)", vec![
                (1, vec![V::Integer(7), V::Integer(3)]),
                (2, vec![V::Integer(7), V::Integer(4)]),
            ]),
            ("chat_message_join", "CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER)", vec![
                (1, vec![V::Integer(7), V::Integer(11)]),
            ]),
            ("chat_recoverable_message_join", "CREATE TABLE chat_recoverable_message_join (chat_id INTEGER, message_id INTEGER, delete_date INTEGER)", vec![
                (1, vec![V::Integer(7), V::Integer(12), later(90)]),
            ]),
            ("attachment", "CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT, mime_type TEXT, total_bytes INTEGER, transfer_name TEXT, uti TEXT, created_date INTEGER, is_outgoing INTEGER, is_sticker INTEGER)", vec![
                (5, vec![V::Null, t("~/Library/Messages/Attachments/a/0001.pdf"), t("application/pdf"), V::Integer(2048), t("plan.pdf"), t("com.adobe.pdf"), V::Integer(700_000_010), V::Integer(1), V::Integer(0)]),
            ]),
            ("message_attachment_join", "CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER)", vec![
                (1, vec![V::Integer(11), V::Integer(5)]),
            ]),
            (
                "message",
                "CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, handle_id INTEGER, service TEXT, date INTEGER, is_from_me INTEGER, account TEXT, destination_caller_id TEXT, date_edited INTEGER, date_retracted INTEGER, date_recovered INTEGER, reply_to_guid TEXT, thread_originator_guid TEXT, associated_message_type INTEGER, associated_message_guid TEXT, associated_message_emoji TEXT, is_sent INTEGER, is_delivered INTEGER, was_downgraded INTEGER, subject TEXT, item_type INTEGER, group_action_type INTEGER, other_handle INTEGER, message_summary_info BLOB)",
                vec![
                    (11, message("G-11", &[
                        ("text", t("see the plan")),
                        ("is_from_me", V::Integer(1)),
                        ("account", t("E:ada@example.com")),
                        ("destination_caller_id", t("+15555550199")),
                        ("date_edited", later(30)),
                        ("reply_to_guid", t("G-09")),
                        ("thread_originator_guid", t("G-01")),
                        ("associated_message_type", V::Integer(0)),
                        ("is_sent", V::Integer(1)),
                        ("is_delivered", V::Integer(0)),
                        ("was_downgraded", V::Integer(1)),
                        ("subject", t("Friday")),
                        ("item_type", V::Integer(0)),
                        ("message_summary_info", V::Blob(summary)),
                    ])),
                    (12, message("G-12", &[
                        ("date_retracted", later(60)),
                        ("date_recovered", later(120)),
                        ("associated_message_type", V::Integer(3001)),
                        ("associated_message_guid", t("p:0/G-11")),
                    ])),
                    (13, message("G-13", &[
                        ("associated_message_type", V::Integer(2006)),
                        ("associated_message_emoji", t("+")),
                        ("item_type", V::Integer(1)),
                        ("group_action_type", V::Integer(1)),
                        ("other_handle", V::Integer(4)),
                    ])),
                ],
            ),
        ]);
        let entries = Messages
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Messages/chat.db",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("messages", Messages.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (&first["account"], &first["sent_to"]),
            (&json!("E:ada@example.com"), &json!("+15555550199"))
        );
        assert_eq!(
            (
                &first["chat_kind"],
                &first["chat_service"],
                &first["chat_filtered"],
                &first["chat_archived"]
            ),
            (
                &json!("group"),
                &json!("iMessage"),
                &json!(true),
                &json!(false)
            )
        );
        assert_eq!(
            first["chat_members"],
            json!(["+15555550100", "grace@example.com"])
        );
        assert_eq!(first["time_edited"], json!(mac_time(700_000_030.0)));
        assert_eq!(
            first["edits"],
            json!([
                {"part": 0, "time": mac_time(700_000_000.0), "text": "see the plan"},
                {"part": 0, "time": mac_time(700_000_030.5), "text": "see the new plan"},
            ])
        );
        assert_eq!(entries[1]["edits"], Value::Null);
        assert_eq!(
            (&first["time_unsent"], &first["time_deleted"]),
            (&Value::Null, &Value::Null)
        );
        assert_eq!(
            (
                &first["reply_to"],
                &first["thread"],
                &first["reaction"],
                &first["reaction_type"]
            ),
            (&json!("G-09"), &json!("G-01"), &Value::Null, &Value::Null)
        );
        assert_eq!(
            (
                &first["is_sent"],
                &first["is_delivered"],
                &first["downgraded"],
                &first["subject"]
            ),
            (&json!(true), &json!(false), &json!(true), &json!("Friday"))
        );
        // A flag the database has no column for is not said to be false.
        assert_eq!(
            (&first["is_spam"], &first["event"]),
            (&Value::Null, &Value::Null)
        );
        let file = &first["attachments"][0];
        assert_eq!(
            (
                &file["name"],
                &file["uti"],
                &file["outgoing"],
                &file["sticker"]
            ),
            (
                &json!("plan.pdf"),
                &json!("com.adobe.pdf"),
                &json!(true),
                &json!(false)
            )
        );
        assert_eq!(file["created"], json!(mac_time(700_000_010.0)));

        let second = &entries[1];
        assert_eq!(second["time_unsent"], json!(mac_time(700_000_060.0)));
        assert_eq!(second["time_recovered"], json!(mac_time(700_000_120.0)));
        assert_eq!(second["time_deleted"], json!(mac_time(700_000_090.0)));
        assert_eq!(
            (
                &second["reaction"],
                &second["reaction_type"],
                &second["reaction_to"]
            ),
            (&json!("removed_liked"), &json!(3001), &json!("p:0/G-11"))
        );
        // It is in no conversation the table of joins names.
        assert_eq!(
            (&second["chat_kind"], &second["chat_members"]),
            (&Value::Null, &Value::Null)
        );

        let third = &entries[2];
        assert_eq!(
            (&third["reaction"], &third["reaction_emoji"]),
            (&json!("emoji"), &json!("+"))
        );
        assert_eq!(
            (
                &third["event"],
                &third["event_action"],
                &third["event_party"]
            ),
            (
                &json!("members_changed"),
                &json!(1),
                &json!("grace@example.com")
            )
        );
        assert_eq!(reaction(2000), Some("loved".to_string()));
        assert_eq!(reaction(3005), Some("removed_questioned".to_string()));
        assert_eq!(
            (reaction(1000), reaction(2099), reaction(3)),
            (None, None, None)
        );
    }

    #[test]
    fn a_call_says_which_way_it_went_and_how_long_it_lasted() {
        let raw = database(&[(
            "ZCALLRECORD",
            "CREATE TABLE ZCALLRECORD (Z_PK INTEGER PRIMARY KEY, ZANSWERED INTEGER, ZCALLTYPE INTEGER, ZORIGINATED INTEGER, ZDATE TIMESTAMP, ZDURATION FLOAT, ZADDRESS BLOB, ZNAME VARCHAR, ZSERVICE_PROVIDER VARCHAR, ZISO_COUNTRY_CODE VARCHAR, ZLOCATION VARCHAR, ZUNIQUE_ID VARCHAR)",
            vec![
                (1, vec![V::Null, V::Integer(1), V::Integer(1), V::Integer(1), V::Real(700_000_000.5), V::Real(61.5), V::Blob(b"+15555550100".to_vec()), t("Grace"), t("com.apple.Telephony"), t("us"), t("Example City"), t("U-1")]),
                (2, vec![V::Null, V::Integer(0), V::Integer(8), V::Integer(0), V::Real(700_000_100.0), V::Integer(0), t("grace@example.com"), V::Null, t("com.apple.FaceTime"), V::Null, V::Null, t("U-2")]),
            ],
        )]);
        let entries = CallHistory
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Application Support/CallHistoryDB/CallHistory.storedata",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("call_history", CallHistory.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (&first["direction"], &first["answered"]),
            (&json!("outgoing"), &json!(true))
        );
        assert_eq!(
            (&first["address"], &first["contact_name"]),
            (&json!("+15555550100"), &json!("Grace"))
        );
        assert_eq!(
            (&first["duration"], &first["call_type"]),
            (&json!(61.5), &json!("phone"))
        );
        assert_eq!(first["time"], json!(mac_time(700_000_000.5)));
        let second = &entries[1];
        assert_eq!(
            (&second["direction"], &second["answered"]),
            (&json!("incoming"), &json!(false))
        );
        assert_eq!(
            (&second["address"], &second["call_type"]),
            (&json!("grace@example.com"), &json!("facetime_video"))
        );
        assert_eq!(
            (&second["duration"], &second["username"]),
            (&json!(0.0), &json!("ada"))
        );
    }

    #[test]
    fn the_other_party_is_found_in_the_table_of_parties_where_the_call_has_none() {
        let raw = database(&[
            (
                "ZCALLRECORD",
                "CREATE TABLE ZCALLRECORD (Z_PK INTEGER PRIMARY KEY, ZORIGINATED INTEGER, ZDATE TIMESTAMP, ZADDRESS BLOB)",
                vec![(4, vec![V::Null, V::Integer(0), V::Real(700_000_000.0), V::Null])],
            ),
            (
                "ZHANDLE",
                "CREATE TABLE ZHANDLE (Z_PK INTEGER PRIMARY KEY, ZTYPE INTEGER, ZNORMALIZEDVALUE VARCHAR, ZVALUE VARCHAR)",
                vec![
                    (9, vec![V::Null, V::Integer(2), t("+15555550100"), t("+1 (555) 555-0100")]),
                    (10, vec![V::Null, V::Integer(3), t("grace@example.com"), V::Null]),
                ],
            ),
            (
                "Z_2REMOTEPARTICIPANTHANDLES",
                "CREATE TABLE Z_2REMOTEPARTICIPANTHANDLES (Z_2REMOTEPARTICIPANTCALLS INTEGER, Z_4REMOTEPARTICIPANTHANDLES INTEGER)",
                vec![(1, vec![V::Integer(4), V::Integer(9)]), (2, vec![V::Integer(4), V::Integer(10)])],
            ),
        ]);
        let entries = CallHistory
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Application Support/CallHistoryDB/CallHistory.storedata",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("call_history", CallHistory.fields(), &entries);
        assert_eq!(
            entries[0]["address"],
            "+1 (555) 555-0100, grace@example.com"
        );
        assert_eq!(entries[0]["direction"], "incoming");
    }

    /// Reads this Mac's own files and prints counts: for looking by hand.
    #[test]
    #[ignore]
    fn real() {
        let home = std::env::var("HOME").unwrap_or_default();
        let read = |path: String| -> Vec<SourceFile> {
            std::fs::read(&path)
                .map(|bytes| vec![SourceFile::from_bytes(path, bytes)])
                .unwrap_or_default()
        };
        let show = |name: &str, entries: Vec<Value>, by: &str, field: &str| {
            let mut seen = std::collections::BTreeMap::new();
            for entry in &entries {
                *seen
                    .entry(entry[by].as_str().unwrap_or("-").to_string())
                    .or_insert(0) += 1;
            }
            let failed = entries.iter().filter(|e| !e["error"].is_null()).count();
            let filled = entries.iter().filter(|e| !e[field].is_null()).count();
            println!(
                "{name}: {} entries, {failed} with an error, {filled} with {field}, {seen:?}",
                entries.len()
            );
        };
        show(
            "dock_items",
            DockItems
                .parse(&read(format!(
                    "{home}/Library/Preferences/com.apple.dock.plist"
                )))
                .unwrap(),
            "section",
            "target_modified",
        );
        show(
            "finder_recents",
            FinderRecents
                .parse(&read(format!(
                    "{home}/Library/Preferences/com.apple.finder.plist"
                )))
                .unwrap(),
            "record",
            "target",
        );
        show(
            "ssh_keys",
            SshKeys
                .parse(&read(format!("{home}/.ssh/id_ed25519.pub")))
                .unwrap(),
            "key_type",
            "fingerprint",
        );
        if let Ok(folder) = std::env::var("FS_USER") {
            show(
                "messages",
                Messages.parse(&read(format!("{folder}/chat.db"))).unwrap(),
                "service",
                "text",
            );
            show(
                "call_history",
                CallHistory
                    .parse(&read(format!("{folder}/CallHistory.storedata")))
                    .unwrap(),
                "call_type",
                "address",
            );
        }
    }
}
