//! Databases that Windows' own apps keep: notifications, the diagnostic
//! data Windows sent, the updates installed, Sticky Notes, the Photos
//! app's library, and what Phone Link copied from a phone.
//!
//! Each is a SQLite database with a table or two worth reading, and each
//! artifact here is one of those tables, a row to an entry. Where a row
//! names another table's row by number (a notification names the app that
//! raised it), what that row says is given with it.
//!
//! Every artifact's entries begin with `source`, the database, and end
//! with `error`, why a database could not be read. Those of a database in
//! a user's profile have `username` and `user_sid` too. A column a
//! database does not have is given as null. Times are UTC epoch
//! milliseconds.
//!
//! `windows_notifications`: what is in the notification centre and on the
//! Start menu's tiles, from `wpndatabase.db`.
//!   id, order           the notification's number, and its place
//!   handler_id          the number of the app that raised it
//!   application, parent, handler_type
//!                       that app: its name, the app it belongs to, and
//!                       what kind of handler it is
//!   type                toast, tile, badge
//!   text                the words shown, picked out of the payload
//!   payload             the notification whole, as stored; where it is
//!                       not text, `0x` and its bytes in hexadecimal
//!   payload_type, tag, group, data_version, boot_id, expires_on_reboot
//!   activity_id         null where it is all zeroes
//!   arrival_time, expiry_time
//!   handler_created, handler_modified, wns_id, wnf_event_name
//!   channel_id, channel_uri, channel_created, channel_expiry
//!                       the push channel of that app, if it has one
//!
//! `notification_handlers`: every app that may raise notifications, from
//! the same database, with its push channel.
//!   record_id, application, parent, handler_type, wns_id,
//!   wnf_event_name, created_time, modified_time, channel_id,
//!   channel_uri, channel_created, channel_expiry
//!
//! `diagnostic_data_events`: the diagnostic events Windows recorded for
//! the Diagnostic Data Viewer, from `EventTranscript.db`. There is one
//! only where the viewer was turned on.
//!   sid                 the account the event was raised under
//!   timestamp
//!   full_event_name, full_event_name_hash, event_keywords
//!   tags                what kinds of data Windows says the event holds
//!                       (Browsing History, Product and Service Usage)
//!   producer_id, producer
//!   provider_group_id, provider_group_guid
//!   logging_binary_name, friendly_logging_binary_name
//!   is_core, compressed_payload_size
//!   payload             the event, as stored
//!
//! `update_store`: the updates Windows Update finished with, from
//! `store.db`.
//!   time, provider_id, update_id, title, description, more_info_url,
//!   history_category, uninstall, was_reboot_required, for_os
//!   metadata            what else the database says of the update, as
//!                       stored
//!
//! `sticky_notes`: each note, from `plum.sqlite`.
//!   note_id, parent_id, text, theme, type, window_position, is_open,
//!   is_always_on_top, created_at, updated_at, deleted_at, remote_id,
//!   last_server_version
//!
//! `photos_items` and `photos_folders`: the pictures and folders the
//! Photos app indexed, from `MediaDb.v1.sqlite`.
//!   file_name, folder, file_size, width, height, latitude, longitude,
//!   application_name, camera_manufacturer, camera_model, date_taken,
//!   date_created, date_modified, date_ingested
//!   path, display_name, item_count, date_created, date_modified
//!
//! Phone Link keeps a folder of databases for each phone; `device` is that
//! folder's name.
//! `phone_link_messages`: text messages, from `phone.db`.
//!   message_id, thread_id, timestamp, from_address, type, type_name
//!   (received or sent), body
//! `phone_link_subscriptions`: the phone's SIMs, from `phone.db`.
//!   subscription_id, sim_slot_index, country_iso, name, number and the
//!   settings of each, named as the database names them
//! `phone_link_contacts`: from `contacts.db`. One entry to a contact;
//!   phone_numbers, emails, addresses, urls and dates are lists, each item
//!   with its type and label.
//! `phone_link_notifications`: the phone's notifications, from
//!   `notifications.db`.
//!   id, package_name, application, post_time, timestamp, ticker_text,
//!   title, big_text, text, sub_text, is_clearable, is_group, is_ongoing,
//!   category, payload
//! `phone_link_photos`: the phone's recent pictures, from `photos.db`.
//!   media_id, name, mime_type, last_updated_time, taken_time,
//!   last_seen_time, height, width, orientation, size, uri
//! `phone_link_apps`: the phone's apps and whether each may notify, from
//!   `settings.db`. An app with several settings has an entry for each.
//!   app_name, package_name, version, setting_key, setting_group_id,
//!   setting_type, setting_value

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::browser::databases;
use crate::mft::guid;
use crate::psreadline::username_from_path;
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

pub(crate) type Entry = Map<String, Value>;
type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;
/// Takes an entry. What it returns as an error ends the reading.
pub(crate) type Give<'a> = dyn FnMut(Entry) -> Result<(), String> + 'a;
pub(crate) type Read = fn(&Database<'_>, &dyn Fn() -> Entry, &mut Give<'_>) -> Result<(), String>;

/// One table of one app's database, as an artifact.
pub struct AppDatabase {
    pub(crate) id: &'static str,
    pub(crate) fields: &'static [&'static str],
    pub(crate) read: Read,
    /// True where there may be more rows than should be held at once.
    pub(crate) streamed: bool,
}

/// 100-nanosecond counts since 1601, which is how Windows keeps a time.
fn filetime(value: Option<i64>) -> Option<i64> {
    value
        .filter(|ticks| *ticks > 0)
        .map(|ticks| ticks / 10_000 - 11_644_473_600_000)
}

/// 100-nanosecond counts since the year 1, which is how .NET keeps one.
fn dotnet_time(value: Option<i64>) -> Option<i64> {
    value
        .filter(|ticks| *ticks > 0)
        .map(|ticks| ticks / 10_000 - 62_135_596_800_000)
}

/// Milliseconds since 1970, as they are.
fn unix_ms(value: Option<i64>) -> Option<i64> {
    value.filter(|ms| *ms > 0)
}

/// A time written `2024-03-01 10:20:30`, which is how SQLite writes the
/// time a row was made. It is UTC.
fn written_time(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 19 || !text.is_ascii() {
        return None;
    }
    let number = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let separators = [(4, b'-'), (7, b'-'), (13, b':'), (16, b':')];
    if separators.iter().any(|(at, c)| bytes[*at] != *c) || !matches!(bytes[10], b' ' | b'T') {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Days since 1970, counting years from March so that a leap day is the
    // last of its year.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some((days * 86_400 + hour * 3_600 + minute * 60 + second) * 1000)
}

/// A column that is yes or no.
fn flag(row: &Row<'_>, column: &str) -> Option<bool> {
    row.integer(column).map(|value| value != 0)
}

/// A number, whole or not, as it is stored.
fn number(row: &Row<'_>, column: &str) -> Value {
    match row.cell(column) {
        Some(Cell::Integer(value)) => json!(value),
        Some(Cell::Real(value)) => json!(value),
        Some(Cell::Text(text)) => json!(text),
        _ => Value::Null,
    }
}

/// A column of text, or what is there instead as `0x` and its bytes in
/// hexadecimal.
fn text_or_hex(row: &Row<'_>, column: &str) -> Option<String> {
    row.string(column).or_else(|| {
        row.blob(column)
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| {
                let digits: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
                format!("0x{digits}")
            })
    })
}

/// A column of text, or the size of what is there instead.
fn text_or_size(row: &Row<'_>, column: &str) -> Option<String> {
    row.string(column).or_else(|| {
        row.blob(column)
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| format!("(binary, {} bytes)", bytes.len()))
    })
}

fn put(entry: &mut Entry, field: &str, value: Value) {
    entry.insert(field.to_string(), value);
}

/// The words a notification shows: what is between each `<text>` and
/// `</text>` of its payload.
fn shown_text(payload: &str) -> Option<String> {
    let mut texts = Vec::new();
    let mut rest = payload;
    while let Some(at) = rest.find("<text") {
        let after = &rest[at + 5..];
        // `<text` may begin another element's name.
        if !after.starts_with(['>', ' ', '/', '\t', '\r', '\n']) {
            rest = after;
            continue;
        }
        let Some(close) = after.find('>') else { break };
        if after[..close].ends_with('/') {
            rest = &after[close + 1..];
            continue;
        }
        let body = &after[close + 1..];
        let Some(end) = body.find("</text>") else {
            break;
        };
        let words = body[..end]
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&");
        let words = words.trim();
        if !words.is_empty() {
            texts.push(words.to_string());
        }
        rest = &body[end + 7..];
    }
    (!texts.is_empty()).then(|| texts.join(" | "))
}

/// An app that may raise notifications.
struct Handler {
    application: Option<String>,
    parent: Option<String>,
    handler_type: Option<String>,
    wns_id: Option<String>,
    wnf_event_name: Option<String>,
    created: Option<i64>,
    modified: Option<i64>,
}

/// An app's push channel.
struct Channel {
    id: Option<String>,
    uri: Option<String>,
    created: Option<i64>,
    expiry: Option<i64>,
}

/// A time a handler's row holds: written out, or a count.
fn handler_time(row: &Row<'_>, column: &str) -> Option<i64> {
    match row.cell(column) {
        Some(Cell::Text(text)) => written_time(text),
        Some(Cell::Integer(value)) => filetime(Some(*value)),
        _ => None,
    }
}

fn handlers(database: &Database<'_>) -> Result<Vec<(i64, Handler)>, String> {
    let mut out = Vec::new();
    database.rows("NotificationHandler", &mut |number, row| {
        out.push((
            row.integer("RecordId").unwrap_or(number),
            Handler {
                application: row.string("PrimaryId"),
                parent: row.string("ParentId").filter(|parent| !parent.is_empty()),
                handler_type: row.string("HandlerType"),
                wns_id: row.string("WNSId"),
                wnf_event_name: row.string("WNFEventName"),
                created: handler_time(row, "CreatedTime"),
                modified: handler_time(row, "ModifiedTime"),
            },
        ));
        Ok(())
    })?;
    Ok(out)
}

fn channels(database: &Database<'_>) -> Result<HashMap<i64, Channel>, String> {
    let mut out = HashMap::new();
    if !database.has_table("WNSPushChannel") {
        return Ok(out);
    }
    database.rows("WNSPushChannel", &mut |number, row| {
        out.insert(
            row.integer("HandlerId").unwrap_or(number),
            Channel {
                id: row.string("ChannelId"),
                uri: row.string("Uri"),
                created: filetime(row.integer("CreatedTime")),
                expiry: filetime(row.integer("ExpiryTime")),
            },
        );
        Ok(())
    })?;
    Ok(out)
}

fn put_channel(entry: &mut Entry, channel: Option<&Channel>) {
    put(
        entry,
        "channel_id",
        json!(channel.and_then(|c| c.id.clone())),
    );
    put(
        entry,
        "channel_uri",
        json!(channel.and_then(|c| c.uri.clone())),
    );
    put(
        entry,
        "channel_created",
        json!(channel.and_then(|c| c.created)),
    );
    put(
        entry,
        "channel_expiry",
        json!(channel.and_then(|c| c.expiry)),
    );
}

const NOTIFICATION_FIELDS: [&str; 30] = [
    "source",
    "username",
    "user_sid",
    "id",
    "order",
    "handler_id",
    "application",
    "parent",
    "handler_type",
    "type",
    "text",
    "payload",
    "payload_type",
    "tag",
    "group",
    "data_version",
    "boot_id",
    "expires_on_reboot",
    "activity_id",
    "arrival_time",
    "expiry_time",
    "handler_created",
    "handler_modified",
    "wns_id",
    "wnf_event_name",
    "channel_id",
    "channel_uri",
    "channel_created",
    "channel_expiry",
    "error",
];

fn notifications(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let handlers: HashMap<i64, Handler> = handlers(database)?.into_iter().collect();
    let channels = channels(database)?;
    database.rows("Notification", &mut |number, row| {
        let mut entry = blank();
        put(&mut entry, "id", json!(row.integer("Id").unwrap_or(number)));
        put(&mut entry, "order", json!(row.integer("Order")));
        let handler_id = row.integer("HandlerId");
        put(&mut entry, "handler_id", json!(handler_id));
        if let Some(handler) = handler_id.and_then(|id| handlers.get(&id)) {
            put(&mut entry, "application", json!(handler.application));
            put(&mut entry, "parent", json!(handler.parent));
            put(&mut entry, "handler_type", json!(handler.handler_type));
            put(&mut entry, "handler_created", json!(handler.created));
            put(&mut entry, "handler_modified", json!(handler.modified));
            put(&mut entry, "wns_id", json!(handler.wns_id));
            put(&mut entry, "wnf_event_name", json!(handler.wnf_event_name));
        }
        put_channel(&mut entry, handler_id.and_then(|id| channels.get(&id)));
        put(&mut entry, "type", json!(row.string("Type")));
        let payload = row.string("Payload");
        put(
            &mut entry,
            "text",
            json!(payload.as_deref().and_then(shown_text)),
        );
        put(&mut entry, "payload", json!(text_or_hex(row, "Payload")));
        put(&mut entry, "payload_type", json!(row.string("PayloadType")));
        put(&mut entry, "tag", json!(row.string("Tag")));
        put(&mut entry, "group", json!(row.string("Group")));
        put(
            &mut entry,
            "data_version",
            json!(row.integer("DataVersion")),
        );
        put(&mut entry, "boot_id", json!(row.integer("BootId")));
        put(
            &mut entry,
            "expires_on_reboot",
            json!(flag(row, "ExpiresOnReboot")),
        );
        put(
            &mut entry,
            "activity_id",
            json!(row
                .blob("ActivityId")
                .filter(|bytes| bytes.iter().any(|b| *b != 0))
                .and_then(guid)),
        );
        put(
            &mut entry,
            "arrival_time",
            json!(filetime(row.integer("ArrivalTime"))),
        );
        put(
            &mut entry,
            "expiry_time",
            json!(filetime(row.integer("ExpiryTime"))),
        );
        give(entry)
    })
}

const HANDLER_FIELDS: [&str; 16] = [
    "source",
    "username",
    "user_sid",
    "record_id",
    "application",
    "parent",
    "handler_type",
    "wns_id",
    "wnf_event_name",
    "created_time",
    "modified_time",
    "channel_id",
    "channel_uri",
    "channel_created",
    "channel_expiry",
    "error",
];

fn notification_handlers(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let channels = channels(database)?;
    for (record_id, handler) in handlers(database)? {
        let mut entry = blank();
        put(&mut entry, "record_id", json!(record_id));
        put(&mut entry, "application", json!(handler.application));
        put(&mut entry, "parent", json!(handler.parent));
        put(&mut entry, "handler_type", json!(handler.handler_type));
        put(&mut entry, "wns_id", json!(handler.wns_id));
        put(&mut entry, "wnf_event_name", json!(handler.wnf_event_name));
        put(&mut entry, "created_time", json!(handler.created));
        put(&mut entry, "modified_time", json!(handler.modified));
        put_channel(&mut entry, channels.get(&record_id));
        give(entry)?;
    }
    Ok(())
}

const DIAGNOSTIC_FIELDS: [&str; 17] = [
    "source",
    "sid",
    "timestamp",
    "full_event_name",
    "full_event_name_hash",
    "event_keywords",
    "tags",
    "producer_id",
    "producer",
    "provider_group_id",
    "provider_group_guid",
    "logging_binary_name",
    "friendly_logging_binary_name",
    "is_core",
    "compressed_payload_size",
    "payload",
    "error",
];

/// A table of two columns, as the second by the first.
fn lookup(
    database: &Database<'_>,
    table: &str,
    key: &str,
    value: &str,
) -> Result<HashMap<i64, String>, String> {
    let mut out = HashMap::new();
    if !database.has_table(table) {
        return Ok(out);
    }
    database.rows(table, &mut |_, row| {
        if let (Some(key), Some(value)) = (row.integer(key), row.string(value)) {
            out.insert(key, value);
        }
        Ok(())
    })?;
    Ok(out)
}

fn diagnostic_events(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let producers = lookup(database, "producers", "producer_id", "producer_id_text")?;
    let groups = lookup(database, "provider_groups", "group_id", "group_guid")?;
    let tag_names = lookup(database, "tag_descriptions", "tag_id", "tag_name")?;
    // An event's kind is named by a number made from its name, and a kind
    // may have several tags.
    let mut tags: HashMap<i64, Vec<String>> = HashMap::new();
    if database.has_table("event_tags") {
        database.rows("event_tags", &mut |_, row| {
            if let (Some(hash), Some(tag)) =
                (row.integer("full_event_name_hash"), row.integer("tag_id"))
            {
                let name = tag_names
                    .get(&tag)
                    .cloned()
                    .unwrap_or_else(|| format!("tag {tag}"));
                let of_kind = tags.entry(hash).or_default();
                if !of_kind.contains(&name) {
                    of_kind.push(name);
                }
            }
            Ok(())
        })?;
    }
    database.rows("events_persisted", &mut |_, row| {
        let mut entry = blank();
        put(&mut entry, "sid", json!(row.string("sid")));
        put(
            &mut entry,
            "timestamp",
            json!(filetime(row.integer("timestamp"))),
        );
        put(
            &mut entry,
            "full_event_name",
            json!(row.string("full_event_name")),
        );
        let hash = row.integer("full_event_name_hash");
        put(&mut entry, "full_event_name_hash", json!(hash));
        put(
            &mut entry,
            "event_keywords",
            json!(row.integer("event_keywords")),
        );
        put(
            &mut entry,
            "tags",
            json!(hash
                .and_then(|hash| tags.get(&hash))
                .cloned()
                .unwrap_or_default()),
        );
        let producer = row.integer("producer_id");
        put(&mut entry, "producer_id", json!(producer));
        put(
            &mut entry,
            "producer",
            json!(producer.and_then(|id| producers.get(&id))),
        );
        let group = row.integer("provider_group_id");
        put(&mut entry, "provider_group_id", json!(group));
        put(
            &mut entry,
            "provider_group_guid",
            json!(group.and_then(|id| groups.get(&id))),
        );
        put(
            &mut entry,
            "logging_binary_name",
            json!(row.string("logging_binary_name")),
        );
        put(
            &mut entry,
            "friendly_logging_binary_name",
            json!(row.string("friendly_logging_binary_name")),
        );
        put(&mut entry, "is_core", json!(flag(row, "is_core")));
        put(
            &mut entry,
            "compressed_payload_size",
            json!(row.integer("compressed_payload_size")),
        );
        put(&mut entry, "payload", json!(text_or_size(row, "payload")));
        give(entry)
    })
}

const UPDATE_FIELDS: [&str; 13] = [
    "source",
    "time",
    "provider_id",
    "update_id",
    "title",
    "description",
    "more_info_url",
    "history_category",
    "uninstall",
    "was_reboot_required",
    "for_os",
    "metadata",
    "error",
];

fn updates(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("COMPLETEDUPDATES", &mut |_, row| {
        let mut entry = blank();
        // The time is kept as a number written out in text.
        let time = row
            .integer("TIME")
            .or_else(|| row.string("TIME")?.trim().parse().ok());
        put(&mut entry, "time", json!(unix_ms(time)));
        put(&mut entry, "provider_id", json!(row.string("PROVIDERID")));
        put(&mut entry, "update_id", json!(row.string("UPDATEID")));
        put(&mut entry, "title", json!(row.string("TITLE")));
        put(&mut entry, "description", json!(row.string("DESCRIPTION")));
        put(
            &mut entry,
            "more_info_url",
            json!(row.string("MOREINFOURL")),
        );
        put(
            &mut entry,
            "history_category",
            json!(row.string("HISTORYCATEGORY")),
        );
        put(&mut entry, "uninstall", number(row, "UNINSTALL"));
        put(
            &mut entry,
            "was_reboot_required",
            json!(flag(row, "WASREBOOTREQUIRED")),
        );
        put(&mut entry, "for_os", json!(flag(row, "FOROS")));
        put(&mut entry, "metadata", json!(row.string("METADATA")));
        give(entry)
    })
}

const NOTE_FIELDS: [&str; 17] = [
    "source",
    "username",
    "user_sid",
    "note_id",
    "parent_id",
    "text",
    "theme",
    "type",
    "window_position",
    "is_open",
    "is_always_on_top",
    "created_at",
    "updated_at",
    "deleted_at",
    "remote_id",
    "last_server_version",
    "error",
];

fn notes(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("Note", &mut |_, row| {
        let mut entry = blank();
        put(&mut entry, "note_id", json!(row.string("Id")));
        put(&mut entry, "parent_id", json!(row.string("ParentId")));
        put(&mut entry, "text", json!(row.string("Text")));
        put(&mut entry, "theme", json!(row.string("Theme")));
        put(&mut entry, "type", json!(row.string("Type")));
        put(
            &mut entry,
            "window_position",
            json!(row.string("WindowPosition")),
        );
        put(&mut entry, "is_open", json!(flag(row, "IsOpen")));
        put(
            &mut entry,
            "is_always_on_top",
            json!(flag(row, "IsAlwaysOnTop")),
        );
        for (field, column) in [
            ("created_at", "CreatedAt"),
            ("updated_at", "UpdatedAt"),
            ("deleted_at", "DeletedAt"),
        ] {
            put(&mut entry, field, json!(dotnet_time(row.integer(column))));
        }
        put(&mut entry, "remote_id", json!(row.string("RemoteId")));
        put(
            &mut entry,
            "last_server_version",
            json!(row.string("LastServerVersion")),
        );
        give(entry)
    })
}

const PHOTO_ITEM_FIELDS: [&str; 18] = [
    "source",
    "username",
    "user_sid",
    "file_name",
    "folder",
    "file_size",
    "width",
    "height",
    "latitude",
    "longitude",
    "application_name",
    "camera_manufacturer",
    "camera_model",
    "date_taken",
    "date_created",
    "date_modified",
    "date_ingested",
    "error",
];

fn photo_items(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let folders = lookup(database, "Folder", "Folder_Id", "Folder_Path")?;
    let applications = lookup(
        database,
        "ApplicationName",
        "ApplicationName_Id",
        "ApplicationName_Text",
    )?;
    let makers = lookup(
        database,
        "CameraManufacturer",
        "CameraManufacturer_Id",
        "CameraManufacturer_Text",
    )?;
    let models = lookup(
        database,
        "CameraModel",
        "CameraModel_Id",
        "CameraModel_Text",
    )?;
    database.rows("Item", &mut |_, row| {
        let named = |column: &str, names: &HashMap<i64, String>| {
            row.integer(column).and_then(|id| names.get(&id)).cloned()
        };
        let mut entry = blank();
        put(&mut entry, "file_name", json!(row.string("Item_FileName")));
        put(
            &mut entry,
            "folder",
            json!(named("Item_ParentFolderId", &folders)),
        );
        put(&mut entry, "file_size", json!(row.integer("Item_FileSize")));
        put(&mut entry, "width", json!(row.integer("Item_Width")));
        put(&mut entry, "height", json!(row.integer("Item_Height")));
        put(&mut entry, "latitude", number(row, "Item_Latitude"));
        put(&mut entry, "longitude", number(row, "Item_Longitude"));
        put(
            &mut entry,
            "application_name",
            json!(named("Item_ApplicationNameId", &applications)),
        );
        put(
            &mut entry,
            "camera_manufacturer",
            json!(named("Item_CameraManufacturerId", &makers)),
        );
        put(
            &mut entry,
            "camera_model",
            json!(named("Item_CameraModelId", &models)),
        );
        for (field, column) in [
            ("date_taken", "Item_DateTaken"),
            ("date_created", "Item_DateCreated"),
            ("date_modified", "Item_DateModified"),
            ("date_ingested", "Item_DateIngested"),
        ] {
            put(&mut entry, field, json!(filetime(row.integer(column))));
        }
        give(entry)
    })
}

const PHOTO_FOLDER_FIELDS: [&str; 9] = [
    "source",
    "username",
    "user_sid",
    "path",
    "display_name",
    "item_count",
    "date_created",
    "date_modified",
    "error",
];

fn photo_folders(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("Folder", &mut |_, row| {
        let mut entry = blank();
        put(&mut entry, "path", json!(row.string("Folder_Path")));
        put(
            &mut entry,
            "display_name",
            json!(row.string("Folder_DisplayName")),
        );
        put(
            &mut entry,
            "item_count",
            json!(row.integer("Folder_ItemCount")),
        );
        put(
            &mut entry,
            "date_created",
            json!(filetime(row.integer("Folder_DateCreated"))),
        );
        put(
            &mut entry,
            "date_modified",
            json!(filetime(row.integer("Folder_DateModified"))),
        );
        give(entry)
    })
}

const MESSAGE_FIELDS: [&str; 12] = [
    "source",
    "username",
    "user_sid",
    "device",
    "message_id",
    "thread_id",
    "timestamp",
    "from_address",
    "type",
    "type_name",
    "body",
    "error",
];

fn messages(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("message", &mut |_, row| {
        let mut entry = blank();
        put(&mut entry, "message_id", json!(row.integer("message_id")));
        put(&mut entry, "thread_id", json!(row.integer("thread_id")));
        put(
            &mut entry,
            "timestamp",
            json!(filetime(row.integer("timestamp"))),
        );
        put(
            &mut entry,
            "from_address",
            json!(row.string("from_address")),
        );
        let kind = row.integer("type");
        put(&mut entry, "type", json!(kind));
        put(
            &mut entry,
            "type_name",
            json!(match kind {
                Some(1) => Some("received"),
                Some(2) => Some("sent"),
                _ => None,
            }),
        );
        put(&mut entry, "body", json!(row.string("body")));
        give(entry)
    })
}

/// The columns of a SIM's row that are yes or no, and those that are
/// numbers, each given under its own name.
const SIM_FLAGS: [&str; 11] = [
    "is_roaming",
    "is_mms_enabled",
    "is_audio_attachment_allowed",
    "is_multipart_sms_enabled",
    "is_group_mms_enabled",
    "should_send_multipart_sms_as_separate_messages",
    "is_default_data_subscription",
    "is_default_sms_subscription",
    "is_default_subscription",
    "is_default_voice_subscription",
    "is_rcs_supported",
];
const SIM_NUMBERS: [&str; 12] = [
    "subscription_id",
    "sim_slot_index",
    "max_message_size",
    "recipient_limit",
    "max_image_height",
    "max_image_width",
    "sms_multipart_to_mms_text_threshold",
    "sms_to_mms_text_length_threshold",
    "max_message_text_length",
    "max_subject_length",
    "max_rcs_message_size",
    "max_rcs_file_size",
];

const SUBSCRIPTION_FIELDS: [&str; 31] = [
    "source",
    "username",
    "user_sid",
    "device",
    "subscription_id",
    "sim_slot_index",
    "country_iso",
    "name",
    "number",
    "is_roaming",
    "is_mms_enabled",
    "is_audio_attachment_allowed",
    "is_multipart_sms_enabled",
    "is_group_mms_enabled",
    "should_send_multipart_sms_as_separate_messages",
    "is_default_data_subscription",
    "is_default_sms_subscription",
    "is_default_subscription",
    "is_default_voice_subscription",
    "is_rcs_supported",
    "max_message_size",
    "recipient_limit",
    "max_image_height",
    "max_image_width",
    "sms_multipart_to_mms_text_threshold",
    "sms_to_mms_text_length_threshold",
    "max_message_text_length",
    "max_subject_length",
    "max_rcs_message_size",
    "max_rcs_file_size",
    "error",
];

fn subscriptions(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("subscription", &mut |_, row| {
        let mut entry = blank();
        for column in SIM_NUMBERS {
            put(&mut entry, column, json!(row.integer(column)));
        }
        for column in SIM_FLAGS {
            put(&mut entry, column, json!(flag(row, column)));
        }
        put(&mut entry, "country_iso", json!(row.string("country_iso")));
        put(&mut entry, "name", json!(row.string("name")));
        put(&mut entry, "number", json!(row.string("number")));
        give(entry)
    })
}

const CONTACT_FIELDS: [&str; 22] = [
    "source",
    "username",
    "user_sid",
    "device",
    "contact_id",
    "display_name",
    "nickname",
    "company",
    "job_title",
    "notes",
    "name_prefix",
    "given_name",
    "middle_name",
    "family_name",
    "name_suffix",
    "last_updated_time",
    "phone_numbers",
    "emails",
    "addresses",
    "urls",
    "dates",
    "error",
];

/// What kind a contact's detail is, in a word, for the kinds known.
fn kind_name(table: &str, kind: Option<i64>) -> Option<&'static str> {
    let kind = kind?;
    Some(match (table, kind) {
        ("phonenumber", 1) | ("emailaddress", 1) | ("postaladdress", 1) => "home",
        ("phonenumber", 2) => "mobile",
        ("phonenumber", 3) | ("emailaddress", 2) | ("postaladdress", 2) | ("contacturl", 3) => {
            "work"
        }
        ("phonenumber", 4) => "work_mobile",
        ("phonenumber", 5) => "main",
        ("phonenumber", 6) | ("emailaddress", 4) | ("postaladdress", 4) | ("contacturl", 5) => {
            "other"
        }
        ("phonenumber", 8) | ("emailaddress", 5) | ("postaladdress", 5) | ("contactdate", 3) => {
            "user_defined"
        }
        ("contacturl", 1) => "home_page",
        ("contacturl", 6) => "blog_or_profile",
        ("contactdate", 1) => "birthday",
        ("contactdate", 2) => "anniversary",
        _ => return None,
    })
}

/// A table of a contact's details, as lists by the contact's number. Each
/// item has the columns named, with `type` and what kind that is.
fn details(
    database: &Database<'_>,
    table: &str,
    kind_column: &str,
    columns: &[(&str, &str)],
) -> Result<HashMap<i64, Vec<Value>>, String> {
    let mut out: HashMap<i64, Vec<Value>> = HashMap::new();
    if !database.has_table(table) {
        return Ok(out);
    }
    database.rows(table, &mut |_, row| {
        let Some(contact) = row.integer("contact_id") else {
            return Ok(());
        };
        let mut item = Map::new();
        for (field, column) in columns {
            item.insert(field.to_string(), json!(row.string(column)));
        }
        let kind = row.integer(kind_column);
        item.insert("type".into(), json!(kind));
        item.insert("type_name".into(), json!(kind_name(table, kind)));
        item.insert("label".into(), json!(row.string("label")));
        out.entry(contact).or_default().push(Value::Object(item));
        Ok(())
    })?;
    Ok(out)
}

fn contacts(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    let numbers = details(
        database,
        "phonenumber",
        "phone_number_type",
        &[
            ("number", "phone_number"),
            ("display", "display_phone_number"),
        ],
    )?;
    let emails = details(database, "emailaddress", "type", &[("address", "address")])?;
    let addresses = details(
        database,
        "postaladdress",
        "type",
        &[
            ("street", "street"),
            ("city", "city"),
            ("region", "region"),
            ("postal_code", "postal_code"),
            ("country_code", "country_code"),
            ("display", "display_address"),
        ],
    )?;
    let urls = details(
        database,
        "contacturl",
        "type",
        &[("address", "url_address")],
    )?;
    let dates = details(
        database,
        "contactdate",
        "date_type",
        &[("date", "display_date")],
    )?;
    database.rows("contact", &mut |number, row| {
        let id = row.integer("contact_id").unwrap_or(number);
        let mut entry = blank();
        put(&mut entry, "contact_id", json!(id));
        for column in [
            "display_name",
            "nickname",
            "company",
            "job_title",
            "notes",
            "name_prefix",
            "given_name",
            "middle_name",
            "family_name",
            "name_suffix",
        ] {
            put(&mut entry, column, json!(row.string(column)));
        }
        put(
            &mut entry,
            "last_updated_time",
            json!(filetime(row.integer("last_updated_time"))),
        );
        let listed =
            |of: &HashMap<i64, Vec<Value>>| json!(of.get(&id).cloned().unwrap_or_default());
        put(&mut entry, "phone_numbers", listed(&numbers));
        put(&mut entry, "emails", listed(&emails));
        put(&mut entry, "addresses", listed(&addresses));
        put(&mut entry, "urls", listed(&urls));
        put(&mut entry, "dates", listed(&dates));
        give(entry)
    })
}

const PHONE_NOTIFICATION_FIELDS: [&str; 20] = [
    "source",
    "username",
    "user_sid",
    "device",
    "id",
    "package_name",
    "application",
    "post_time",
    "timestamp",
    "ticker_text",
    "title",
    "big_text",
    "text",
    "sub_text",
    "is_clearable",
    "is_group",
    "is_ongoing",
    "category",
    "payload",
    "error",
];

fn phone_notifications(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("notifications", &mut |number, row| {
        let mut entry = blank();
        put(&mut entry, "id", json!(row.integer("id").unwrap_or(number)));
        put(
            &mut entry,
            "package_name",
            json!(row.string("package_name")),
        );
        let payload = row.string("json");
        let said: Option<Value> = payload
            .as_deref()
            .and_then(|payload| serde_json::from_str(payload).ok());
        let of = |name: &str| said.as_ref().and_then(|said| said.get(name));
        let words = |name: &str| match of(name) {
            Some(Value::String(text)) => Some(text.clone()),
            Some(Value::Null) | None => None,
            Some(other) => Some(other.to_string()),
        };
        let time = |name: &str| unix_ms(of(name).and_then(Value::as_i64));
        let yes = |name: &str| match of(name) {
            Some(Value::Bool(yes)) => Some(*yes),
            Some(Value::Number(n)) => n.as_i64().map(|n| n != 0),
            _ => None,
        };
        put(&mut entry, "application", json!(words("appName")));
        put(&mut entry, "post_time", json!(time("postTime")));
        put(&mut entry, "timestamp", json!(time("timestamp")));
        put(&mut entry, "ticker_text", json!(words("tickerText")));
        put(&mut entry, "title", json!(words("title")));
        put(&mut entry, "big_text", json!(words("bigText")));
        put(&mut entry, "text", json!(words("text")));
        put(&mut entry, "sub_text", json!(words("subText")));
        put(&mut entry, "is_clearable", json!(yes("isClearable")));
        put(&mut entry, "is_group", json!(yes("isGroup")));
        put(&mut entry, "is_ongoing", json!(yes("isOngoing")));
        put(&mut entry, "category", json!(words("category")));
        put(&mut entry, "payload", json!(text_or_size(row, "json")));
        give(entry)
    })
}

const PHONE_PHOTO_FIELDS: [&str; 16] = [
    "source",
    "username",
    "user_sid",
    "device",
    "media_id",
    "name",
    "mime_type",
    "last_updated_time",
    "taken_time",
    "last_seen_time",
    "height",
    "width",
    "orientation",
    "size",
    "uri",
    "error",
];

fn phone_photos(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    database.rows("media", &mut |number, row| {
        let mut entry = blank();
        put(
            &mut entry,
            "media_id",
            json!(row.integer("id").unwrap_or(number)),
        );
        put(&mut entry, "name", json!(row.string("name")));
        put(&mut entry, "mime_type", json!(row.string("mime_type")));
        for column in ["last_updated_time", "taken_time", "last_seen_time"] {
            put(&mut entry, column, json!(filetime(row.integer(column))));
        }
        for column in ["height", "width", "orientation", "size"] {
            put(&mut entry, column, json!(row.integer(column)));
        }
        put(&mut entry, "uri", json!(row.string("uri")));
        give(entry)
    })
}

const PHONE_APP_FIELDS: [&str; 12] = [
    "source",
    "username",
    "user_sid",
    "device",
    "app_name",
    "package_name",
    "version",
    "setting_key",
    "setting_group_id",
    "setting_type",
    "setting_value",
    "error",
];

fn phone_apps(
    database: &Database<'_>,
    blank: &dyn Fn() -> Entry,
    give: &mut Give<'_>,
) -> Result<(), String> {
    // A setting names the app it is of by the app's package.
    let mut settings: HashMap<String, Vec<[Value; 3]>> = HashMap::new();
    if database.has_table("settings") {
        database.rows("settings", &mut |_, row| {
            if let Some(key) = row.string("setting_key") {
                settings.entry(key).or_default().push([
                    number(row, "setting_group_id"),
                    number(row, "setting_type"),
                    number(row, "setting_value"),
                ]);
            }
            Ok(())
        })?;
    }
    database.rows("phone_apps", &mut |_, row| {
        let package = row.string("package_name");
        let mut app = blank();
        put(&mut app, "app_name", json!(row.string("app_name")));
        put(&mut app, "package_name", json!(package));
        put(&mut app, "version", json!(row.string("version")));
        let of_app = package.as_ref().and_then(|package| settings.get(package));
        let Some(of_app) = of_app else {
            return give(app);
        };
        for [group, kind, value] in of_app {
            let mut entry = app.clone();
            put(&mut entry, "setting_key", json!(package));
            put(&mut entry, "setting_group_id", group.clone());
            put(&mut entry, "setting_type", kind.clone());
            put(&mut entry, "setting_value", value.clone());
            give(entry)?;
        }
        Ok(())
    })
}

/// The folder Phone Link keeps a phone's databases in: the one after
/// `Indexed` in a database's path.
fn device(path: &str) -> Option<&str> {
    let mut parts = path.split(['\\', '/']);
    parts.find(|part| part.eq_ignore_ascii_case("indexed"))?;
    parts.next().filter(|name| !name.is_empty())
}

impl AppDatabase {
    fn blank(&self, source: &SourceFile) -> Entry {
        let mut entry = Map::new();
        for field in self.fields {
            let value = match *field {
                "source" => json!(source.original_path),
                "username" => json!(username_from_path(&source.original_path)),
                "user_sid" => json!(source.user_sid),
                "device" => json!(device(&source.original_path)),
                _ => Value::Null,
            };
            entry.insert(field.to_string(), value);
        }
        entry
    }
}

impl Parser for AppDatabase {
    fn artifact_id(&self) -> &'static str {
        self.id
    }

    fn platforms(&self) -> &'static [Platform] {
        // The AI tools keep the same databases on a Mac; the rest here
        // are Windows' own.
        const BOTH: [&str; 5] = [
            "antigravity_",
            "codex_",
            "copilot_cli_",
            "grok_build_",
            "ollama_",
        ];
        // All but Ollama keep them on Linux too.
        const LINUX_TOO: [&str; 4] = ["antigravity_", "codex_", "copilot_cli_", "grok_build_"];
        if LINUX_TOO.iter().any(|tool| self.id.starts_with(tool)) {
            &[Platform::Windows, Platform::Macos, Platform::Linux]
        } else if BOTH.iter().any(|tool| self.id.starts_with(tool)) {
            &[Platform::Windows, Platform::Macos]
        } else {
            &[Platform::Windows]
        }
    }

    fn fields(&self) -> &'static [&'static str] {
        self.fields
    }

    fn streamed(&self) -> bool {
        self.streamed
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        self.parse_each(sources, &mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn parse_each(&self, sources: &[SourceFile], sink: &mut Sink<'_>) -> Result<Value, ParseError> {
        let mut count = 0u64;
        for (source, opened) in databases(sources)? {
            let mut refused = None;
            let failed = match opened {
                Ok(database) => (self.read)(&database, &|| self.blank(source), &mut |entry| {
                    count += 1;
                    sink(Value::Object(entry)).map_err(|e| {
                        refused = Some(e);
                        "the entries could not be taken".to_string()
                    })
                })
                .err(),
                Err(reason) => Some(reason),
            };
            if let Some(e) = refused {
                return Err(e);
            }
            // What was read before a database stopped being readable has
            // been given; why it stopped is an entry too.
            if let Some(reason) = failed {
                let mut entry = self.blank(source);
                put(&mut entry, "error", json!(reason));
                sink(Value::Object(entry))?;
            }
        }
        Ok(json!({ "entries": count }))
    }
}

pub static WINDOWS_NOTIFICATIONS: AppDatabase = AppDatabase {
    id: "windows_notifications",
    fields: &NOTIFICATION_FIELDS,
    read: notifications,
    streamed: false,
};
pub static NOTIFICATION_HANDLERS: AppDatabase = AppDatabase {
    id: "notification_handlers",
    fields: &HANDLER_FIELDS,
    read: notification_handlers,
    streamed: false,
};
pub static DIAGNOSTIC_DATA_EVENTS: AppDatabase = AppDatabase {
    id: "diagnostic_data_events",
    fields: &DIAGNOSTIC_FIELDS,
    read: diagnostic_events,
    streamed: true,
};
pub static UPDATE_STORE: AppDatabase = AppDatabase {
    id: "update_store",
    fields: &UPDATE_FIELDS,
    read: updates,
    streamed: false,
};
pub static STICKY_NOTES: AppDatabase = AppDatabase {
    id: "sticky_notes",
    fields: &NOTE_FIELDS,
    read: notes,
    streamed: false,
};
pub static PHOTOS_ITEMS: AppDatabase = AppDatabase {
    id: "photos_items",
    fields: &PHOTO_ITEM_FIELDS,
    read: photo_items,
    streamed: false,
};
pub static PHOTOS_FOLDERS: AppDatabase = AppDatabase {
    id: "photos_folders",
    fields: &PHOTO_FOLDER_FIELDS,
    read: photo_folders,
    streamed: false,
};
pub static PHONE_LINK_MESSAGES: AppDatabase = AppDatabase {
    id: "phone_link_messages",
    fields: &MESSAGE_FIELDS,
    read: messages,
    streamed: false,
};
pub static PHONE_LINK_SUBSCRIPTIONS: AppDatabase = AppDatabase {
    id: "phone_link_subscriptions",
    fields: &SUBSCRIPTION_FIELDS,
    read: subscriptions,
    streamed: false,
};
pub static PHONE_LINK_CONTACTS: AppDatabase = AppDatabase {
    id: "phone_link_contacts",
    fields: &CONTACT_FIELDS,
    read: contacts,
    streamed: false,
};
pub static PHONE_LINK_NOTIFICATIONS: AppDatabase = AppDatabase {
    id: "phone_link_notifications",
    fields: &PHONE_NOTIFICATION_FIELDS,
    read: phone_notifications,
    streamed: false,
};
pub static PHONE_LINK_PHOTOS: AppDatabase = AppDatabase {
    id: "phone_link_photos",
    fields: &PHONE_PHOTO_FIELDS,
    read: phone_photos,
    streamed: false,
};
pub static PHONE_LINK_APPS: AppDatabase = AppDatabase {
    id: "phone_link_apps",
    fields: &PHONE_APP_FIELDS,
    read: phone_apps,
    streamed: false,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn text(value: &str) -> V {
        V::Text(value.to_string())
    }

    fn parsed(artifact: &AppDatabase, path: &str, raw: Vec<u8>) -> Vec<Value> {
        let entries = artifact
            .parse(&[
                SourceFile::from_bytes(path, raw),
                SourceFile::from_bytes(format!("{path}-shm"), vec![0u8; 64]),
            ])
            .unwrap();
        crate::assert_declared_fields(artifact.id, artifact.fields, &entries);
        entries
    }

    // 2024-03-01 10:20:30 UTC.
    const WHEN_MS: i64 = 1_709_288_430_000;
    const WHEN_FILETIME: i64 = (WHEN_MS + 11_644_473_600_000) * 10_000;

    fn notification_database() -> Vec<u8> {
        let toast = "<toast><visual><binding template=\"ToastGeneric\">\
            <text>Backup finished</text><text hint-maxLines=\"1\">3 files &amp; 1 folder</text>\
            <text/><textbox id=\"x\"/></binding></visual></toast>";
        database(&[
            (
                "Notification",
                "CREATE TABLE Notification([Order] INTEGER PRIMARY KEY, [Id] INTEGER, \
                 [HandlerId] INTEGER, [ActivityId] GUID, [Type] TEXT, [Payload] BLOB, [Tag] TEXT, \
                 [Group] TEXT, [ExpiryTime] INT64, [ArrivalTime] INT64, [DataVersion] INT64, \
                 [PayloadType] TEXT, [BootId] INT64, [ExpiresOnReboot] BOOLEAN)",
                vec![
                    (
                        7,
                        vec![
                            V::Null,
                            V::Integer(91),
                            V::Integer(3),
                            V::Blob(vec![0u8; 16]),
                            text("toast"),
                            V::Blob(toast.as_bytes().to_vec()),
                            text("t1"),
                            text("g1"),
                            V::Integer(0),
                            V::Integer(WHEN_FILETIME),
                            V::Integer(2),
                            text("Xml"),
                            V::Integer(5),
                            V::Integer(0),
                        ],
                    ),
                    (
                        8,
                        vec![
                            V::Null,
                            V::Integer(92),
                            V::Integer(99),
                            V::Blob((1..=16).collect()),
                            text("tile"),
                            V::Blob(vec![0xFF, 0xFE, 0x00, 0x01]),
                            V::Null,
                            V::Null,
                            V::Integer(WHEN_FILETIME),
                            V::Integer(WHEN_FILETIME),
                            V::Null,
                            text("Binary"),
                            V::Null,
                            V::Integer(1),
                        ],
                    ),
                ],
            ),
            (
                "NotificationHandler",
                "CREATE TABLE NotificationHandler([RecordId] INTEGER PRIMARY KEY, \
                 [PrimaryId] TEXT NOT NULL, [ParentId] TEXT, [WNSId] TEXT, [HandlerType] TEXT, \
                 [WNFEventName] TEXT, [SystemDataPropertySet] BLOB, \
                 [CreatedTime] DATETIME DEFAULT CURRENT_TIMESTAMP, \
                 [ModifiedTime] DATETIME DEFAULT CURRENT_TIMESTAMP)",
                vec![
                    (
                        3,
                        vec![
                            V::Null,
                            text("Example.Backup_abc!App"),
                            text(""),
                            V::Null,
                            text("app:immersive"),
                            V::Null,
                            V::Null,
                            text("2024-03-01 10:20:30"),
                            text("not a time"),
                        ],
                    ),
                    (
                        4,
                        vec![
                            V::Null,
                            text("Example.Mail"),
                            text("Example.Suite"),
                            text("wns-4"),
                            text("app:desktop"),
                            text("wnf-4"),
                            V::Null,
                            V::Null,
                            V::Null,
                        ],
                    ),
                ],
            ),
            (
                "WNSPushChannel",
                "CREATE TABLE WNSPushChannel([ChannelId] TEXT NOT NULL, \
                 [HandlerId] INTEGER PRIMARY KEY, [Uri] TEXT, [ExpiryTime] INT64, \
                 [CreatedTime] INT64)",
                vec![(
                    3,
                    vec![
                        text("chan-3"),
                        V::Null,
                        text("https://push.example/3"),
                        V::Integer(WHEN_FILETIME + 10_000_000),
                        V::Integer(WHEN_FILETIME),
                    ],
                )],
            ),
        ])
    }

    const WPN: &str =
        "C:\\Users\\ada\\AppData\\Local\\Microsoft\\Windows\\Notifications\\wpndatabase.db";

    #[test]
    fn a_notification_is_given_with_the_app_that_raised_it_and_its_words() {
        let entries = parsed(&WINDOWS_NOTIFICATIONS, WPN, notification_database());
        assert_eq!(entries.len(), 2);
        let toast = &entries[0];
        assert_eq!(toast["source"], WPN);
        assert_eq!(toast["username"], "ada");
        assert_eq!(toast["id"], 91);
        assert_eq!(toast["order"], 7);
        assert_eq!(toast["handler_id"], 3);
        assert_eq!(toast["application"], "Example.Backup_abc!App");
        assert_eq!(toast["parent"], Value::Null);
        assert_eq!(toast["handler_type"], "app:immersive");
        assert_eq!(toast["type"], "toast");
        assert_eq!(toast["text"], "Backup finished | 3 files & 1 folder");
        assert!(toast["payload"].as_str().unwrap().starts_with("<toast>"));
        assert_eq!(toast["activity_id"], Value::Null);
        assert_eq!(toast["arrival_time"], WHEN_MS);
        assert_eq!(toast["expiry_time"], Value::Null);
        assert_eq!(toast["expires_on_reboot"], false);
        assert_eq!(toast["handler_created"], WHEN_MS);
        assert_eq!(toast["handler_modified"], Value::Null);
        assert_eq!(toast["channel_id"], "chan-3");
        assert_eq!(toast["channel_uri"], "https://push.example/3");
        assert_eq!(toast["channel_created"], WHEN_MS);
        assert_eq!(toast["channel_expiry"], WHEN_MS + 1000);

        // One whose app is not listed, and whose payload is not text.
        let tile = &entries[1];
        assert_eq!(tile["handler_id"], 99);
        assert_eq!(tile["application"], Value::Null);
        assert_eq!(tile["payload"], "0xFFFE0001");
        assert_eq!(tile["text"], Value::Null);
        assert_eq!(tile["activity_id"], "04030201-0605-0807-090a-0b0c0d0e0f10");
        assert_eq!(tile["expiry_time"], WHEN_MS);
        assert_eq!(tile["expires_on_reboot"], true);
        assert_eq!(tile["channel_id"], Value::Null);
    }

    #[test]
    fn every_app_that_may_notify_is_listed_with_its_channel() {
        let entries = parsed(&NOTIFICATION_HANDLERS, WPN, notification_database());
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["record_id"], 3);
        assert_eq!(entries[0]["channel_id"], "chan-3");
        assert_eq!(entries[0]["created_time"], WHEN_MS);
        assert_eq!(entries[1]["record_id"], 4);
        assert_eq!(entries[1]["application"], "Example.Mail");
        assert_eq!(entries[1]["parent"], "Example.Suite");
        assert_eq!(entries[1]["wns_id"], "wns-4");
        assert_eq!(entries[1]["wnf_event_name"], "wnf-4");
        assert_eq!(entries[1]["channel_id"], Value::Null);
        assert_eq!(entries[1]["created_time"], Value::Null);
    }

    #[test]
    fn a_file_that_is_not_the_database_is_said_to_be_unreadable() {
        let entries = parsed(&WINDOWS_NOTIFICATIONS, WPN, vec![1u8; 300]);
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].is_string());
        assert_eq!(entries[0]["username"], "ada");

        // And a database of some other program's with the same name.
        let other = database(&[("other", "CREATE TABLE other(a INTEGER)", vec![])]);
        let entries = parsed(&UPDATE_STORE, "C:\\ProgramData\\x\\store.db", other);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0]["error"],
            "the database has no table COMPLETEDUPDATES"
        );
    }

    #[test]
    fn a_diagnostic_event_is_given_with_its_tags_and_who_made_it() {
        let raw = database(&[
            (
                "events_persisted",
                "CREATE TABLE events_persisted(sid TEXT, timestamp INTEGER, payload TEXT, \
                 full_event_name TEXT, full_event_name_hash INTEGER, event_keywords INTEGER, \
                 is_core INTEGER, provider_group_id INTEGER, logging_binary_name TEXT, \
                 friendly_logging_binary_name TEXT, compressed_payload_size INTEGER, \
                 producer_id INTEGER)",
                vec![
                    (
                        1,
                        vec![
                            text("S-1-5-18"),
                            V::Integer(WHEN_FILETIME),
                            text("{\"data\":{\"a\":1}}"),
                            text("Example.App.Started"),
                            V::Integer(-77),
                            V::Integer(4096),
                            V::Integer(1),
                            V::Integer(2),
                            text("example.exe"),
                            text("Example"),
                            V::Integer(12),
                            V::Integer(1),
                        ],
                    ),
                    (
                        2,
                        vec![
                            text("S-1-5-21-1-2-3-1001"),
                            V::Integer(0),
                            V::Null,
                            text("Example.Other"),
                            V::Integer(5),
                            V::Null,
                            V::Integer(0),
                            V::Integer(9),
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Integer(9),
                        ],
                    ),
                ],
            ),
            (
                "event_tags",
                "CREATE TABLE event_tags(full_event_name_hash INTEGER, tag_id INTEGER)",
                vec![
                    (1, vec![V::Integer(-77), V::Integer(11)]),
                    (2, vec![V::Integer(-77), V::Integer(24)]),
                    (3, vec![V::Integer(-77), V::Integer(11)]),
                    (4, vec![V::Integer(-77), V::Integer(40)]),
                ],
            ),
            (
                "tag_descriptions",
                "CREATE TABLE tag_descriptions(tag_id INTEGER, locale_name TEXT, tag_name TEXT, \
                 description TEXT)",
                vec![
                    (
                        1,
                        vec![
                            V::Integer(11),
                            text("en-US"),
                            text("Product and Service Usage"),
                            V::Null,
                        ],
                    ),
                    (
                        2,
                        vec![
                            V::Integer(24),
                            text("en-US"),
                            text("Browsing History"),
                            V::Null,
                        ],
                    ),
                ],
            ),
            (
                "producers",
                "CREATE TABLE producers(producer_id INTEGER, producer_id_text TEXT)",
                vec![(1, vec![V::Integer(1), text("Windows")])],
            ),
            (
                "provider_groups",
                "CREATE TABLE provider_groups(group_id INTEGER, group_guid TEXT)",
                vec![(1, vec![V::Integer(2), text("{4f50731a}")])],
            ),
        ]);
        let path = "C:\\ProgramData\\Microsoft\\Diagnosis\\EventTranscript\\EventTranscript.db";
        assert!(DIAGNOSTIC_DATA_EVENTS.streamed());
        let entries = parsed(&DIAGNOSTIC_DATA_EVENTS, path, raw);
        assert_eq!(entries.len(), 2);
        let started = &entries[0];
        assert_eq!(started["sid"], "S-1-5-18");
        assert_eq!(started["timestamp"], WHEN_MS);
        assert_eq!(started["full_event_name"], "Example.App.Started");
        assert_eq!(started["full_event_name_hash"], -77);
        assert_eq!(
            started["tags"],
            json!(["Product and Service Usage", "Browsing History", "tag 40"])
        );
        assert_eq!(started["producer"], "Windows");
        assert_eq!(started["provider_group_guid"], "{4f50731a}");
        assert_eq!(started["logging_binary_name"], "example.exe");
        assert_eq!(started["is_core"], true);
        assert_eq!(started["compressed_payload_size"], 12);
        assert_eq!(started["payload"], "{\"data\":{\"a\":1}}");
        let other = &entries[1];
        assert_eq!(other["timestamp"], Value::Null);
        assert_eq!(other["tags"], json!([]));
        assert_eq!(other["producer_id"], 9);
        assert_eq!(other["producer"], Value::Null);
        assert_eq!(other["is_core"], false);
    }

    #[test]
    fn updates_notes_and_pictures_are_read_from_their_tables() {
        let raw = database(&[(
            "COMPLETEDUPDATES",
            "CREATE TABLE COMPLETEDUPDATES(PROVIDERID TEXT NOT NULL, UPDATEID TEXT NOT NULL, TIME TEXT, \
             TITLE TEXT, DESCRIPTION TEXT, MOREINFOURL TEXT, HISTORYCATEGORY TEXT, UNINSTALL INTEGER, \
             WASREBOOTREQUIRED INTEGER, FOROS INTEGER, METADATA TEXT, \
             PRIMARY KEY(PROVIDERID, UPDATEID))",
            vec![(
                1,
                vec![
                    text("{provider}"),
                    text("update-1"),
                    text("1709288430000"),
                    text("Security Update (KB0000001)"),
                    text("Fixes things."),
                    text("https://support.example/1"),
                    text("Quality Updates"),
                    V::Integer(1),
                    V::Integer(1),
                    V::Integer(0),
                    text("{\"a\":1}"),
                ],
            )],
        )]);
        let entries = parsed(
            &UPDATE_STORE,
            "C:\\ProgramData\\USOPrivate\\UpdateStore\\store.db",
            raw,
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["time"], WHEN_MS);
        assert_eq!(entries[0]["update_id"], "update-1");
        assert_eq!(entries[0]["title"], "Security Update (KB0000001)");
        assert_eq!(entries[0]["history_category"], "Quality Updates");
        assert_eq!(entries[0]["uninstall"], 1);
        assert_eq!(entries[0]["was_reboot_required"], true);
        assert_eq!(entries[0]["for_os"], false);
        assert_eq!(entries[0]["metadata"], "{\"a\":1}");

        let ticks = (WHEN_MS + 62_135_596_800_000) * 10_000;
        let raw = database(&[(
            "Note",
            "CREATE TABLE Note(Text TEXT, WindowPosition TEXT, IsOpen INTEGER, \
             IsAlwaysOnTop INTEGER, Theme TEXT, RemoteId TEXT, LastServerVersion TEXT, Type TEXT, \
             Id TEXT PRIMARY KEY, ParentId TEXT, CreatedAt BIGINT, DeletedAt BIGINT, UpdatedAt BIGINT)",
            vec![(
                1,
                vec![
                    text("\\id=1 call the bank"),
                    text("V1NERgMAAAA"),
                    V::Integer(1),
                    V::Integer(0),
                    text("Yellow"),
                    V::Null,
                    V::Null,
                    V::Null,
                    text("note-1"),
                    text("user-1"),
                    V::Integer(ticks),
                    V::Null,
                    V::Integer(ticks + 600_000_000),
                ],
            )],
        )]);
        let path = "C:\\Users\\ada\\AppData\\Local\\Packages\\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\\LocalState\\plum.sqlite";
        let entries = parsed(&STICKY_NOTES, path, raw);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["note_id"], "note-1");
        assert_eq!(entries[0]["text"], "\\id=1 call the bank");
        assert_eq!(entries[0]["theme"], "Yellow");
        assert_eq!(entries[0]["is_open"], true);
        assert_eq!(entries[0]["is_always_on_top"], false);
        assert_eq!(entries[0]["created_at"], WHEN_MS);
        assert_eq!(entries[0]["updated_at"], WHEN_MS + 60_000);
        assert_eq!(entries[0]["deleted_at"], Value::Null);

        let raw = database(&[
            (
                "Item",
                "CREATE TABLE Item(Item_Id INTEGER PRIMARY KEY, Item_ParentFolderId INTEGER, \
                 Item_FileName TEXT, Item_FileSize INTEGER, Item_Width INTEGER, Item_Height INTEGER, \
                 Item_Latitude REAL, Item_Longitude REAL, Item_ApplicationNameId INTEGER, \
                 Item_CameraManufacturerId INTEGER, Item_CameraModelId INTEGER, \
                 Item_DateTaken INTEGER, Item_DateCreated INTEGER, Item_DateModified INTEGER, \
                 Item_DateIngested INTEGER)",
                vec![(
                    1,
                    vec![
                        V::Null,
                        V::Integer(2),
                        text("IMG_0001.jpg"),
                        V::Integer(123_456),
                        V::Integer(4000),
                        V::Integer(3000),
                        V::Real(38.5),
                        V::Real(-77.25),
                        V::Null,
                        V::Integer(1),
                        V::Integer(1),
                        V::Integer(WHEN_FILETIME),
                        V::Integer(WHEN_FILETIME),
                        V::Integer(0),
                        V::Null,
                    ],
                )],
            ),
            (
                "Folder",
                "CREATE TABLE Folder(Folder_Id INTEGER PRIMARY KEY, Folder_Path TEXT, \
                 Folder_DisplayName TEXT, Folder_ItemCount INTEGER, Folder_DateCreated INTEGER, \
                 Folder_DateModified INTEGER)",
                vec![(
                    2,
                    vec![
                        V::Null,
                        text("C:\\Users\\ada\\Pictures"),
                        text("Pictures"),
                        V::Integer(1),
                        V::Integer(WHEN_FILETIME),
                        V::Null,
                    ],
                )],
            ),
            (
                "CameraManufacturer",
                "CREATE TABLE CameraManufacturer(CameraManufacturer_Id INTEGER PRIMARY KEY, \
                 CameraManufacturer_Text TEXT)",
                vec![(1, vec![V::Null, text("Example Optical")])],
            ),
            (
                "CameraModel",
                "CREATE TABLE CameraModel(CameraModel_Id INTEGER PRIMARY KEY, CameraModel_Text TEXT)",
                vec![(1, vec![V::Null, text("EO-1")])],
            ),
        ]);
        let path = "C:\\Users\\ada\\AppData\\Local\\Packages\\Microsoft.Windows.Photos_8wekyb3d8bbwe\\LocalState\\MediaDb.v1.sqlite";
        let items = parsed(&PHOTOS_ITEMS, path, raw.clone());
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["file_name"], "IMG_0001.jpg");
        assert_eq!(items[0]["folder"], "C:\\Users\\ada\\Pictures");
        assert_eq!(items[0]["file_size"], 123_456);
        assert_eq!(items[0]["latitude"], 38.5);
        assert_eq!(items[0]["longitude"], -77.25);
        assert_eq!(items[0]["application_name"], Value::Null);
        assert_eq!(items[0]["camera_manufacturer"], "Example Optical");
        assert_eq!(items[0]["camera_model"], "EO-1");
        assert_eq!(items[0]["date_taken"], WHEN_MS);
        assert_eq!(items[0]["date_modified"], Value::Null);
        let folders = parsed(&PHOTOS_FOLDERS, path, raw);
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0]["path"], "C:\\Users\\ada\\Pictures");
        assert_eq!(folders[0]["item_count"], 1);
        assert_eq!(folders[0]["date_created"], WHEN_MS);
    }

    fn phone(file: &str) -> String {
        format!(
            "C:\\Users\\ada\\AppData\\Local\\Packages\\Microsoft.YourPhone_8wekyb3d8bbwe\\LocalCache\\Indexed\\11112222-aaaa\\System\\Database\\{file}"
        )
    }

    #[test]
    fn a_phones_messages_and_sims_are_read() {
        let raw = database(&[
            (
                "message",
                "CREATE TABLE message(message_id INTEGER PRIMARY KEY, thread_id INTEGER, \
                 status INTEGER, type INTEGER, timestamp INTEGER, body TEXT, from_address TEXT)",
                vec![
                    (
                        5,
                        vec![
                            V::Null,
                            V::Integer(2),
                            V::Integer(1),
                            V::Integer(1),
                            V::Integer(WHEN_FILETIME),
                            text("running late"),
                            text("+15550100"),
                        ],
                    ),
                    (
                        6,
                        vec![
                            V::Null,
                            V::Integer(2),
                            V::Integer(1),
                            V::Integer(2),
                            V::Integer(WHEN_FILETIME + 10_000_000),
                            text("ok"),
                            V::Null,
                        ],
                    ),
                ],
            ),
            (
                "subscription",
                "CREATE TABLE subscription(subscription_id INTEGER PRIMARY KEY, \
                 sim_slot_index INTEGER, country_iso TEXT, name TEXT, is_roaming INTEGER, \
                 number TEXT, is_mms_enabled INTEGER, max_message_size INTEGER)",
                vec![(
                    1,
                    vec![
                        V::Null,
                        V::Integer(0),
                        text("us"),
                        text("Example Mobile"),
                        V::Integer(0),
                        text("+15550199"),
                        V::Integer(1),
                        V::Integer(1_048_576),
                    ],
                )],
            ),
        ]);
        let path = phone("phone.db");
        let texts = parsed(&PHONE_LINK_MESSAGES, &path, raw.clone());
        assert_eq!(texts.len(), 2);
        assert_eq!(texts[0]["device"], "11112222-aaaa");
        assert_eq!(texts[0]["username"], "ada");
        assert_eq!(texts[0]["message_id"], 5);
        assert_eq!(texts[0]["thread_id"], 2);
        assert_eq!(texts[0]["timestamp"], WHEN_MS);
        assert_eq!(texts[0]["from_address"], "+15550100");
        assert_eq!(texts[0]["type_name"], "received");
        assert_eq!(texts[0]["body"], "running late");
        assert_eq!(texts[1]["type_name"], "sent");
        assert_eq!(texts[1]["timestamp"], WHEN_MS + 1000);

        let sims = parsed(&PHONE_LINK_SUBSCRIPTIONS, &path, raw);
        assert_eq!(sims.len(), 1);
        assert_eq!(sims[0]["subscription_id"], 1);
        assert_eq!(sims[0]["sim_slot_index"], 0);
        assert_eq!(sims[0]["name"], "Example Mobile");
        assert_eq!(sims[0]["number"], "+15550199");
        assert_eq!(sims[0]["is_roaming"], false);
        assert_eq!(sims[0]["is_mms_enabled"], true);
        assert_eq!(sims[0]["max_message_size"], 1_048_576);
        // A column this database does not have.
        assert_eq!(sims[0]["is_rcs_supported"], Value::Null);
    }

    #[test]
    fn a_contact_has_each_of_its_numbers_and_addresses() {
        let raw = database(&[
            (
                "contact",
                "CREATE TABLE contact(contact_id INTEGER PRIMARY KEY, display_name TEXT, \
                 nickname TEXT, company TEXT, job_title TEXT, notes TEXT, name_prefix TEXT, \
                 given_name TEXT, middle_name TEXT, family_name TEXT, name_suffix TEXT, \
                 last_updated_time INTEGER)",
                vec![
                    (
                        1,
                        vec![
                            V::Null,
                            text("Grace Example"),
                            V::Null,
                            text("Example Co"),
                            V::Null,
                            V::Null,
                            V::Null,
                            text("Grace"),
                            V::Null,
                            text("Example"),
                            V::Null,
                            V::Integer(WHEN_FILETIME),
                        ],
                    ),
                    (
                        2,
                        vec![
                            V::Null,
                            text("Nobody"),
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Null,
                        ],
                    ),
                ],
            ),
            (
                "phonenumber",
                "CREATE TABLE phonenumber(phone_number_id INTEGER PRIMARY KEY, contact_id INTEGER, \
                 phone_number TEXT, display_phone_number TEXT, phone_number_type INTEGER, label TEXT)",
                vec![
                    (
                        1,
                        vec![
                            V::Null,
                            V::Integer(1),
                            text("+15550100"),
                            text("(555) 0100"),
                            V::Integer(2),
                            V::Null,
                        ],
                    ),
                    (
                        2,
                        vec![
                            V::Null,
                            V::Integer(1),
                            text("+15550101"),
                            text("(555) 0101"),
                            V::Integer(77),
                            text("boat"),
                        ],
                    ),
                ],
            ),
            (
                "emailaddress",
                "CREATE TABLE emailaddress(email_address_id INTEGER PRIMARY KEY, contact_id INTEGER, \
                 address TEXT, type INTEGER, label TEXT)",
                vec![(
                    1,
                    vec![
                        V::Null,
                        V::Integer(1),
                        text("grace@example.com"),
                        V::Integer(2),
                        V::Null,
                    ],
                )],
            ),
        ]);
        let entries = parsed(&PHONE_LINK_CONTACTS, &phone("contacts.db"), raw);
        assert_eq!(entries.len(), 2);
        let grace = &entries[0];
        assert_eq!(grace["contact_id"], 1);
        assert_eq!(grace["display_name"], "Grace Example");
        assert_eq!(grace["company"], "Example Co");
        assert_eq!(grace["last_updated_time"], WHEN_MS);
        assert_eq!(
            grace["phone_numbers"],
            json!([
                {"number": "+15550100", "display": "(555) 0100", "type": 2, "type_name": "mobile", "label": null},
                {"number": "+15550101", "display": "(555) 0101", "type": 77, "type_name": null, "label": "boat"},
            ])
        );
        assert_eq!(
            grace["emails"],
            json!([{"address": "grace@example.com", "type": 2, "type_name": "work", "label": null}])
        );
        // The tables this database does not have give empty lists.
        assert_eq!(grace["addresses"], json!([]));
        assert_eq!(entries[1]["phone_numbers"], json!([]));
        assert_eq!(entries[1]["last_updated_time"], Value::Null);
    }

    #[test]
    fn a_phones_notifications_pictures_and_apps_are_read() {
        let said = r#"{"appName":"Messages","postTime":1709288430000,"timestamp":1709288431000,"title":"Grace","text":"running late","isClearable":true,"isGroup":0,"category":"msg"}"#;
        let raw = database(&[(
            "notifications",
            "CREATE TABLE notifications(id INTEGER PRIMARY KEY, package_name TEXT, json TEXT)",
            vec![
                (1, vec![V::Null, text("com.example.messages"), text(said)]),
                (
                    2,
                    vec![V::Null, text("com.example.other"), text("not json")],
                ),
            ],
        )]);
        let entries = parsed(&PHONE_LINK_NOTIFICATIONS, &phone("notifications.db"), raw);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["id"], 1);
        assert_eq!(entries[0]["package_name"], "com.example.messages");
        assert_eq!(entries[0]["application"], "Messages");
        assert_eq!(entries[0]["post_time"], WHEN_MS);
        assert_eq!(entries[0]["timestamp"], WHEN_MS + 1000);
        assert_eq!(entries[0]["title"], "Grace");
        assert_eq!(entries[0]["text"], "running late");
        assert_eq!(entries[0]["big_text"], Value::Null);
        assert_eq!(entries[0]["is_clearable"], true);
        assert_eq!(entries[0]["is_group"], false);
        assert_eq!(entries[0]["is_ongoing"], Value::Null);
        assert_eq!(entries[0]["payload"], said);
        assert_eq!(entries[1]["application"], Value::Null);
        assert_eq!(entries[1]["payload"], "not json");

        let raw = database(&[(
            "media",
            "CREATE TABLE media(id INTEGER PRIMARY KEY, name TEXT, mime_type TEXT, \
             last_updated_time INTEGER, taken_time INTEGER, last_seen_time INTEGER, \
             height INTEGER, width INTEGER, orientation INTEGER, size INTEGER, uri TEXT)",
            vec![(
                4,
                vec![
                    V::Null,
                    text("20240301_102030.jpg"),
                    text("image/jpeg"),
                    V::Integer(WHEN_FILETIME),
                    V::Integer(WHEN_FILETIME),
                    V::Integer(0),
                    V::Integer(3000),
                    V::Integer(4000),
                    V::Integer(0),
                    V::Integer(2_500_000),
                    text("content://media/external/images/media/4"),
                ],
            )],
        )]);
        let entries = parsed(&PHONE_LINK_PHOTOS, &phone("photos.db"), raw);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["media_id"], 4);
        assert_eq!(entries[0]["name"], "20240301_102030.jpg");
        assert_eq!(entries[0]["taken_time"], WHEN_MS);
        assert_eq!(entries[0]["last_seen_time"], Value::Null);
        assert_eq!(entries[0]["size"], 2_500_000);

        let raw = database(&[
            (
                "phone_apps",
                "CREATE TABLE phone_apps(app_name TEXT, package_name TEXT, version TEXT)",
                vec![
                    (
                        1,
                        vec![text("Messages"), text("com.example.messages"), text("1.2")],
                    ),
                    (2, vec![text("Maps"), text("com.example.maps"), V::Null]),
                ],
            ),
            (
                "settings",
                "CREATE TABLE settings(setting_group_id INTEGER, setting_key TEXT, \
                 setting_type INTEGER, setting_value INTEGER)",
                vec![
                    (
                        1,
                        vec![
                            V::Integer(1),
                            text("com.example.messages"),
                            V::Integer(3),
                            V::Integer(1),
                        ],
                    ),
                    (
                        2,
                        vec![
                            V::Integer(2),
                            text("com.example.messages"),
                            V::Integer(3),
                            V::Integer(0),
                        ],
                    ),
                ],
            ),
        ]);
        let entries = parsed(&PHONE_LINK_APPS, &phone("settings.db"), raw);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["app_name"], "Messages");
        assert_eq!(entries[0]["setting_group_id"], 1);
        assert_eq!(entries[0]["setting_value"], 1);
        assert_eq!(entries[1]["setting_group_id"], 2);
        assert_eq!(entries[1]["setting_value"], 0);
        assert_eq!(entries[2]["app_name"], "Maps");
        assert_eq!(entries[2]["setting_key"], Value::Null);
    }

    #[test]
    fn times_and_words_are_picked_out() {
        assert_eq!(written_time("2024-03-01 10:20:30"), Some(WHEN_MS));
        assert_eq!(written_time("2024-03-01T10:20:30.123"), Some(WHEN_MS));
        assert_eq!(written_time("1970-01-01 00:00:00"), Some(0));
        assert_eq!(written_time("2024-02-29 00:00:00"), Some(1_709_164_800_000));
        assert_eq!(written_time("2024-13-01 00:00:00"), None);
        assert_eq!(written_time("yesterday"), None);
        assert_eq!(filetime(Some(0)), None);
        assert_eq!(dotnet_time(Some(-1)), None);
        assert_eq!(shown_text("<toast/>"), None);
        assert_eq!(shown_text("<text>a</text><text>").as_deref(), Some("a"));
        assert_eq!(
            shown_text("<text id=\"1\"> a &lt;b&gt; </text><textual>no</textual>").as_deref(),
            Some("a <b>")
        );
        assert_eq!(
            device("C:\\x\\Indexed\\abc\\System\\Database\\phone.db"),
            Some("abc")
        );
        assert_eq!(device("C:\\x\\phone.db"), None);
    }
}
