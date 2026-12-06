//! More of what a browser keeps: saved addresses and payment cards, what
//! was played, and three things only Edge has.
//!
//! Chrome, Edge, Brave and Opera keep the first three the same way. Every
//! entry begins as those of the other browser artifacts do:
//!   source, username, user_sid   the file, and whose profile it is in
//!   browser             `chrome`, `edge`, `brave` or `opera`
//!   profile             the browser profile
//!   error               set on an entry that stands for a file that
//!                       could not be read
//! Times are UTC epoch milliseconds.
//!
//! `browser_addresses`: one entry for each address the browser saved to
//! fill forms in with, from `Web Data`. The browsers have kept these three
//! ways over the years, and each is read.
//!   table               the table the address is in
//!   guid                the address's ID
//!   first_name, middle_name, last_name, full_name, email, phone,
//!   company, street_address, city, state, zip_code, country
//!   use_count, use_date, date_modified
//!   values              every part of the address as the browser stores
//!                       it, each with its `type` and `value`. Newer
//!                       browsers number the types; `type_name` says what
//!                       a number is, for those known. The named fields
//!                       above are picked from these, the first of each
//!
//! `browser_payment_cards`: one entry for each payment card the browser
//! knows of, from `Web Data`. The card's number is not kept in the clear:
//! a card saved in the browser has it encrypted with a key tied to the
//! user's Windows account, and a card from the user's account with the
//! browser's maker has only its last four digits.
//!   table               `credit_cards` (saved in the browser) or
//!                       `masked_credit_cards` (from the account)
//!   id, guid
//!   name_on_card, nickname, network, last_four, exp_month, exp_year
//!   status, bank_name, card_issuer, instrument_id
//!   number_encrypted    true where an encrypted number is stored
//!   use_count, use_date, date_modified
//!
//! `browser_media_history`: what was played in the browser, from `Media
//! History`.
//!   table               `playback` (a page that played sound or video,
//!                       and for how long) or `session` (something played
//!                       that said what it was)
//!   id, url, origin_id, origin
//!   last_updated
//!   watch_time_seconds, has_video, has_audio
//!   duration_ms, position_ms, title, artist, album, source_title
//!
//! `edge_collections`: Edge's Collections, from `collectionsSQLite`. One
//! entry for each item in each collection, and one for a collection that
//! holds nothing.
//!   collection_id, collection_title, collection_created,
//!   collection_modified, collection_position, collection_tag,
//!   collection_is_syncable, collection_is_marked_for_deletion,
//!   collection_suggestion_url, collection_thumbnail_url,
//!   collection_last_synced, collection_server_id
//!   item_id, item_title, item_type, item_source, item_created,
//!   item_modified, item_favicon_url, item_text_content,
//!   item_html_content, item_entity, item_third_party_data, item_tag,
//!   item_is_syncable, item_last_synced
//!   item_image_size, item_offline_data_size
//!                       the sizes of a picture and of a saved copy kept
//!                       with the item, in bytes
//!   comments            each comment on the item: its `id`, `text` and
//!                       `properties`
//!   collection_only     true on the entry of a collection that holds
//!                       nothing
//!
//! `edge_navigation_history`: pages Edge noted for its own suggestions,
//! from `WebAssistDatabase`. It is kept apart from the history and may
//! outlast it.
//!   id, url, title, last_visited_time, visit_count
//!
//! `edge_history_screenshots`: the pictures Edge took of pages visited,
//! from `History`. The pictures themselves stay in the file.
//!   visit_id, visit_time, url, title
//!   image_size, image_sha256

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::browser::chromium_time;
use crate::browser_data::{begin, each_database};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

type Entry = Map<String, Value>;
/// A part of an address, and the field it is given under if it has one.
type Part = (Value, Option<&'static str>);

fn put(entry: &mut Entry, field: &str, value: Value) {
    entry.insert(field.to_string(), value);
}

/// Seconds since 1970.
fn unix_seconds(value: Option<i64>) -> Option<i64> {
    value
        .filter(|seconds| *seconds > 0)
        .map(|seconds| seconds.saturating_mul(1000))
}

/// Milliseconds since 1970.
fn unix_ms(value: Option<i64>) -> Option<i64> {
    value.filter(|ms| *ms > 0)
}

/// Seconds since 1601.
fn seconds_since_1601(value: Option<i64>) -> Option<i64> {
    value
        .filter(|seconds| *seconds > 0)
        .map(|seconds| (seconds - 11_644_473_600).saturating_mul(1000))
}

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

/// The size of what a column holds, in bytes, where it holds anything.
fn size(row: &Row<'_>, column: &str) -> Option<usize> {
    match row.cell(column)? {
        Cell::Blob(bytes) if !bytes.is_empty() => Some(bytes.len()),
        Cell::Text(text) if !text.is_empty() => Some(text.len()),
        _ => None,
    }
}

const ADDRESS_FIELDS: [&str; 24] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "table",
    "guid",
    "first_name",
    "middle_name",
    "last_name",
    "full_name",
    "email",
    "phone",
    "company",
    "street_address",
    "city",
    "state",
    "zip_code",
    "country",
    "use_count",
    "use_date",
    "date_modified",
    "values",
    "error",
];

/// What the browsers' number for a part of an address means, and the
/// field here that part is given under.
fn address_type(kind: i64) -> Option<(&'static str, Option<&'static str>)> {
    Some(match kind {
        3 => ("name_first", Some("first_name")),
        4 => ("name_middle", Some("middle_name")),
        5 => ("name_last", Some("last_name")),
        6 => ("name_middle_initial", None),
        7 => ("name_full", Some("full_name")),
        8 => ("name_suffix", None),
        9 => ("email_address", Some("email")),
        10 => ("phone_number", None),
        11 => ("phone_city_code", None),
        12 => ("phone_country_code", None),
        13 => ("phone_city_and_number", None),
        14 => ("phone_whole_number", Some("phone")),
        30 => ("address_line1", None),
        31 => ("address_line2", None),
        32 => ("address_apartment_number", None),
        33 => ("address_city", Some("city")),
        34 => ("address_state", Some("state")),
        35 => ("address_zip", Some("zip_code")),
        36 => ("address_country", Some("country")),
        60 => ("company_name", Some("company")),
        77 => ("address_street_address", Some("street_address")),
        78 => ("address_sorting_code", None),
        79 => ("address_dependent_locality", None),
        83 => ("address_line3", None),
        _ => return None,
    })
}

/// A table that holds rows by an address's ID, as those rows by the ID.
fn by_guid(
    database: &Database<'_>,
    table: &str,
    each: &dyn Fn(&Row<'_>) -> Vec<Part>,
) -> Result<HashMap<String, Vec<Part>>, String> {
    let mut out: HashMap<String, Vec<_>> = HashMap::new();
    if !database.has_table(table) {
        return Ok(out);
    }
    database.rows(table, &mut |_, row| {
        if let Some(guid) = row.string("guid") {
            out.entry(guid).or_default().extend(each(row));
        }
        Ok(())
    })?;
    Ok(out)
}

/// Puts an address's parts into its entry: all of them in `values`, and
/// the first of each kind that has a field under that field.
fn put_parts(entry: &mut Entry, parts: Vec<Part>) {
    let mut values = Vec::new();
    for (part, field) in parts {
        if let Some(field) = field {
            let unset = entry.get(field).is_none_or(Value::is_null);
            let value = part.get("value").cloned().unwrap_or(Value::Null);
            if unset && value.as_str().is_some_and(|text| !text.is_empty()) {
                put(entry, field, value);
            }
        }
        values.push(part);
    }
    put(entry, "values", json!(values));
}

fn addresses(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let mut found = false;
    // How the browsers keep them now, and kept them for a while before:
    // a table of addresses, and one of each address's parts by number.
    for (table, parts_table) in [
        ("addresses", "address_type_tokens"),
        ("local_addresses", "local_addresses_type_tokens"),
        ("contact_info", "contact_info_type_tokens"),
    ] {
        if !database.has_table(table) {
            continue;
        }
        found = true;
        let mut parts = by_guid(database, parts_table, &|row| {
            let kind = row.integer("type");
            let known = kind.and_then(address_type);
            vec![(
                json!({
                    "type": kind,
                    "type_name": known.map(|(name, _)| name),
                    "value": row.string("value"),
                }),
                known.and_then(|(_, field)| field),
            )]
        })?;
        database.rows(table, &mut |_, row| {
            let mut entry = begin(source, &ADDRESS_FIELDS);
            put(&mut entry, "table", json!(table));
            let guid = row.string("guid");
            put(&mut entry, "use_count", json!(row.integer("use_count")));
            put(
                &mut entry,
                "use_date",
                json!(unix_seconds(row.integer("use_date"))),
            );
            put(
                &mut entry,
                "date_modified",
                json!(unix_seconds(row.integer("date_modified"))),
            );
            let of_address = guid.as_ref().and_then(|guid| parts.remove(guid));
            put_parts(&mut entry, of_address.unwrap_or_default());
            put(&mut entry, "guid", json!(guid));
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    // And how they kept them before that: a table of addresses, with the
    // names, e-mail addresses and telephone numbers each in one of its own.
    if database.has_table("autofill_profiles") {
        found = true;
        let part = |kind: &'static str, field: Option<&'static str>, value: Option<String>| {
            value.map(|value| (json!({ "type": kind, "value": value }), field))
        };
        let mut names = by_guid(database, "autofill_profile_names", &|row| {
            [
                part("first_name", Some("first_name"), row.string("first_name")),
                part(
                    "middle_name",
                    Some("middle_name"),
                    row.string("middle_name"),
                ),
                part("last_name", Some("last_name"), row.string("last_name")),
                part("full_name", Some("full_name"), row.string("full_name")),
            ]
            .into_iter()
            .flatten()
            .collect()
        })?;
        let mut emails = by_guid(database, "autofill_profile_emails", &|row| {
            part("email", Some("email"), row.string("email"))
                .into_iter()
                .collect()
        })?;
        let mut phones = by_guid(database, "autofill_profile_phones", &|row| {
            part("phone", Some("phone"), row.string("number"))
                .into_iter()
                .collect()
        })?;
        database.rows("autofill_profiles", &mut |_, row| {
            let mut entry = begin(source, &ADDRESS_FIELDS);
            put(&mut entry, "table", json!("autofill_profiles"));
            let guid = row.string("guid");
            put(&mut entry, "use_count", json!(row.integer("use_count")));
            put(
                &mut entry,
                "use_date",
                json!(unix_seconds(row.integer("use_date"))),
            );
            put(
                &mut entry,
                "date_modified",
                json!(unix_seconds(row.integer("date_modified"))),
            );
            let mut parts = Vec::new();
            for of_kind in [&mut names, &mut emails, &mut phones] {
                parts.extend(
                    guid.as_ref()
                        .and_then(|guid| of_kind.remove(guid))
                        .unwrap_or_default(),
                );
            }
            for (kind, field, column) in [
                ("company_name", "company", "company_name"),
                ("street_address", "street_address", "street_address"),
                ("city", "city", "city"),
                ("state", "state", "state"),
                ("zipcode", "zip_code", "zipcode"),
                ("country_code", "country", "country_code"),
            ] {
                parts.extend(part(kind, Some(field), row.string(column)));
            }
            for kind in ["dependent_locality", "sorting_code", "language_code"] {
                parts.extend(part(kind, None, row.string(kind)));
            }
            put_parts(&mut entry, parts);
            put(&mut entry, "guid", json!(guid));
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    if !found {
        return Err("the database has none of the tables addresses are kept in".to_string());
    }
    Ok(())
}

const CARD_FIELDS: [&str; 23] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "table",
    "id",
    "guid",
    "name_on_card",
    "nickname",
    "network",
    "last_four",
    "exp_month",
    "exp_year",
    "status",
    "bank_name",
    "card_issuer",
    "instrument_id",
    "number_encrypted",
    "use_count",
    "use_date",
    "date_modified",
    "error",
];

fn cards(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let (saved, from_account) = (
        database.has_table("credit_cards"),
        database.has_table("masked_credit_cards"),
    );
    if !saved && !from_account {
        return Err("the database has neither of the tables cards are kept in".to_string());
    }
    if saved {
        database.rows("credit_cards", &mut |_, row| {
            let mut entry = begin(source, &CARD_FIELDS);
            put(&mut entry, "table", json!("credit_cards"));
            put(&mut entry, "guid", json!(row.string("guid")));
            put(
                &mut entry,
                "name_on_card",
                json!(row.string("name_on_card")),
            );
            put(&mut entry, "nickname", json!(row.string("nickname")));
            put(&mut entry, "exp_month", number(row, "expiration_month"));
            put(&mut entry, "exp_year", number(row, "expiration_year"));
            put(
                &mut entry,
                "number_encrypted",
                json!(size(row, "card_number_encrypted").is_some()),
            );
            put(&mut entry, "use_count", json!(row.integer("use_count")));
            put(
                &mut entry,
                "use_date",
                json!(unix_seconds(row.integer("use_date"))),
            );
            put(
                &mut entry,
                "date_modified",
                json!(unix_seconds(row.integer("date_modified"))),
            );
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    if from_account {
        database.rows("masked_credit_cards", &mut |_, row| {
            let mut entry = begin(source, &CARD_FIELDS);
            put(&mut entry, "table", json!("masked_credit_cards"));
            put(&mut entry, "id", json!(row.string("id")));
            put(&mut entry, "status", json!(row.string("status")));
            put(
                &mut entry,
                "name_on_card",
                json!(row.string("name_on_card")),
            );
            put(&mut entry, "nickname", json!(row.string("nickname")));
            put(&mut entry, "network", json!(row.string("network")));
            put(&mut entry, "last_four", json!(row.string("last_four")));
            put(&mut entry, "exp_month", number(row, "exp_month"));
            put(&mut entry, "exp_year", number(row, "exp_year"));
            put(&mut entry, "bank_name", json!(row.string("bank_name")));
            put(&mut entry, "card_issuer", number(row, "card_issuer"));
            put(&mut entry, "instrument_id", number(row, "instrument_id"));
            put(&mut entry, "number_encrypted", json!(false));
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    Ok(())
}

const MEDIA_FIELDS: [&str; 21] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "table",
    "id",
    "url",
    "origin_id",
    "origin",
    "last_updated",
    "watch_time_seconds",
    "has_video",
    "has_audio",
    "duration_ms",
    "position_ms",
    "title",
    "artist",
    "album",
    "source_title",
    "error",
];

fn media(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let mut origins: HashMap<i64, String> = HashMap::new();
    if database.has_table("origin") {
        database.rows("origin", &mut |number, row| {
            if let Some(origin) = row.string("origin") {
                origins.insert(row.integer("id").unwrap_or(number), origin);
            }
            Ok(())
        })?;
    }
    let begun = |table: &str, number: i64, row: &Row<'_>| {
        let mut entry = begin(source, &MEDIA_FIELDS);
        put(&mut entry, "table", json!(table));
        put(&mut entry, "id", json!(row.integer("id").unwrap_or(number)));
        put(&mut entry, "url", json!(row.string("url")));
        let origin = row.integer("origin_id");
        put(&mut entry, "origin_id", json!(origin));
        put(
            &mut entry,
            "origin",
            json!(origin.and_then(|id| origins.get(&id))),
        );
        put(
            &mut entry,
            "last_updated",
            json!(seconds_since_1601(row.integer("last_updated_time_s"))),
        );
        entry
    };
    database.rows("playback", &mut |number, row| {
        let mut entry = begun("playback", number, row);
        put(
            &mut entry,
            "watch_time_seconds",
            json!(row.integer("watch_time_s")),
        );
        put(&mut entry, "has_video", json!(flag(row, "has_video")));
        put(&mut entry, "has_audio", json!(flag(row, "has_audio")));
        entries.push(Value::Object(entry));
        Ok(())
    })?;
    if database.has_table("playbackSession") {
        database.rows("playbackSession", &mut |number, row| {
            let mut entry = begun("session", number, row);
            put(&mut entry, "duration_ms", json!(row.integer("duration_ms")));
            put(&mut entry, "position_ms", json!(row.integer("position_ms")));
            put(&mut entry, "title", json!(row.string("title")));
            put(&mut entry, "artist", json!(row.string("artist")));
            put(&mut entry, "album", json!(row.string("album")));
            put(
                &mut entry,
                "source_title",
                json!(row.string("source_title")),
            );
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    Ok(())
}

const COLLECTION_FIELDS: [&str; 36] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "collection_id",
    "collection_title",
    "collection_created",
    "collection_modified",
    "collection_position",
    "collection_tag",
    "collection_is_syncable",
    "collection_is_marked_for_deletion",
    "collection_suggestion_url",
    "collection_thumbnail_url",
    "collection_last_synced",
    "collection_server_id",
    "item_id",
    "item_title",
    "item_type",
    "item_source",
    "item_created",
    "item_modified",
    "item_favicon_url",
    "item_text_content",
    "item_html_content",
    "item_entity",
    "item_third_party_data",
    "item_tag",
    "item_is_syncable",
    "item_last_synced",
    "item_image_size",
    "item_offline_data_size",
    "comments",
    "collection_only",
    "error",
];

/// A time Edge writes in seconds for some items and in milliseconds for
/// the rest. A count of seconds this large would be after the year 5000.
fn seconds_or_ms(value: Option<i64>) -> Option<i64> {
    let value = value.filter(|value| *value > 0)?;
    Some(if value < 100_000_000_000 {
        value.saturating_mul(1000)
    } else {
        value
    })
}

/// A whole number a column holds as one, or as one with a fraction.
fn whole(row: &Row<'_>, column: &str) -> Option<i64> {
    match row.cell(column)? {
        Cell::Integer(value) => Some(*value),
        Cell::Real(value) => Some(*value as i64),
        Cell::Text(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// A table's rows by the text in one of its columns.
fn keyed<T>(
    database: &Database<'_>,
    table: &str,
    key: &str,
    of: &dyn Fn(&Row<'_>) -> T,
) -> Result<HashMap<String, Vec<T>>, String> {
    let mut out: HashMap<String, Vec<T>> = HashMap::new();
    if !database.has_table(table) {
        return Ok(out);
    }
    database.rows(table, &mut |_, row| {
        if let Some(key) = row.string(key) {
            out.entry(key).or_default().push(of(row));
        }
        Ok(())
    })?;
    Ok(out)
}

fn collections(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    // The profile is the folder above the one the database is in.
    let profile = {
        let path = source.original_path.replace('/', "\\");
        let mut folders = path.rsplit('\\');
        folders.nth(2).map(str::to_string)
    };
    let begun = || {
        let mut entry = begin(source, &COLLECTION_FIELDS);
        put(&mut entry, "profile", json!(profile));
        entry
    };
    // What a collection's own row and its row of synchronising say.
    let synced = keyed(database, "collections_sync", "collection_id", &|row| {
        (
            unix_ms(whole(row, "date_last_synced")),
            row.string("server_id"),
        )
    })?;
    let mut of_collections: Vec<(String, Entry)> = Vec::new();
    if database.has_table("collections") {
        database.rows("collections", &mut |_, row| {
            let Some(id) = row.string("id") else {
                return Ok(());
            };
            let mut fields = Map::new();
            put(&mut fields, "collection_id", json!(id));
            put(&mut fields, "collection_title", json!(row.string("title")));
            put(
                &mut fields,
                "collection_created",
                json!(unix_ms(whole(row, "date_created"))),
            );
            put(
                &mut fields,
                "collection_modified",
                json!(unix_ms(whole(row, "date_modified"))),
            );
            put(&mut fields, "collection_position", number(row, "position"));
            put(&mut fields, "collection_tag", json!(row.string("tag")));
            put(
                &mut fields,
                "collection_is_syncable",
                json!(flag(row, "is_syncable")),
            );
            put(
                &mut fields,
                "collection_is_marked_for_deletion",
                json!(flag(row, "is_marked_for_deletion")),
            );
            put(
                &mut fields,
                "collection_suggestion_url",
                json!(row.string("suggestion_url")),
            );
            put(
                &mut fields,
                "collection_thumbnail_url",
                json!(row.string("thumbnail_url")),
            );
            let sync = synced.get(&id).and_then(|rows| rows.first());
            put(
                &mut fields,
                "collection_last_synced",
                json!(sync.and_then(|(when, _)| *when)),
            );
            put(
                &mut fields,
                "collection_server_id",
                json!(sync.and_then(|(_, server)| server.clone())),
            );
            of_collections.push((id, fields));
            Ok(())
        })?;
    }
    let holders = keyed(
        database,
        "collections_items_relationship",
        "item_id",
        &|row| row.string("parent_id"),
    )?;
    let comments = keyed(database, "comments", "parent_id", &|row| {
        json!({
            "id": row.string("id"),
            "text": row.string("text"),
            "properties": row.string("properties"),
        })
    })?;
    let offline = keyed(database, "items_offline_data", "item_id", &|row| {
        size(row, "offline_file_data")
    })?;
    let item_sync = keyed(database, "items_sync", "item_id", &|row| {
        (
            unix_ms(whole(row, "date_last_synced")),
            flag(row, "is_syncable"),
        )
    })?;
    let mut holding: Vec<String> = Vec::new();
    database.rows("items", &mut |_, row| {
        let id = row.string("id");
        let mut item = begun();
        put(&mut item, "item_id", json!(id));
        put(&mut item, "item_title", json!(row.string("title")));
        put(&mut item, "item_type", json!(row.string("type")));
        put(&mut item, "item_source", json!(row.string("source")));
        put(
            &mut item,
            "item_created",
            json!(seconds_or_ms(whole(row, "date_created"))),
        );
        put(
            &mut item,
            "item_modified",
            json!(seconds_or_ms(whole(row, "date_modified"))),
        );
        put(
            &mut item,
            "item_favicon_url",
            json!(row.string("favicon_url")),
        );
        put(
            &mut item,
            "item_text_content",
            json!(row.string("text_content")),
        );
        put(
            &mut item,
            "item_html_content",
            json!(row.string("html_content")),
        );
        put(&mut item, "item_entity", json!(row.string("entity_blob")));
        put(
            &mut item,
            "item_third_party_data",
            json!(row.string("third_party_data")),
        );
        put(&mut item, "item_tag", json!(row.string("tag")));
        put(
            &mut item,
            "item_image_size",
            json!(size(row, "canonical_image_data")),
        );
        let of_item = |id: &Option<String>| id.clone().unwrap_or_default();
        put(
            &mut item,
            "item_offline_data_size",
            json!(offline
                .get(&of_item(&id))
                .and_then(|rows| rows.first().copied().flatten())),
        );
        let sync = item_sync.get(&of_item(&id)).and_then(|rows| rows.first());
        put(
            &mut item,
            "item_last_synced",
            json!(sync.and_then(|(when, _)| *when)),
        );
        put(
            &mut item,
            "item_is_syncable",
            json!(sync.and_then(|(_, syncable)| *syncable)),
        );
        put(
            &mut item,
            "comments",
            json!(comments.get(&of_item(&id)).cloned().unwrap_or_default()),
        );
        put(&mut item, "collection_only", json!(false));
        // An item is in each collection that names it, and one that none
        // names is given by itself.
        let in_collections: Vec<String> = holders
            .get(&of_item(&id))
            .map(|parents| parents.iter().flatten().cloned().collect())
            .unwrap_or_default();
        if in_collections.is_empty() {
            entries.push(Value::Object(item));
            return Ok(());
        }
        for collection in in_collections {
            let mut entry = item.clone();
            put(&mut entry, "collection_id", json!(collection));
            if let Some((_, fields)) = of_collections.iter().find(|(id, _)| *id == collection) {
                entry.extend(fields.clone());
            }
            holding.push(collection);
            entries.push(Value::Object(entry));
        }
        Ok(())
    })?;
    for (id, fields) in of_collections {
        if holding.contains(&id) {
            continue;
        }
        let mut entry = begun();
        entry.extend(fields);
        put(&mut entry, "comments", json!([]));
        put(&mut entry, "collection_only", json!(true));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

const NAVIGATION_FIELDS: [&str; 11] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "id",
    "url",
    "title",
    "last_visited_time",
    "visit_count",
    "error",
];

fn navigation(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    database.rows("navigation_history", &mut |number, row| {
        let mut entry = begin(source, &NAVIGATION_FIELDS);
        put(&mut entry, "id", json!(row.integer("id").unwrap_or(number)));
        put(&mut entry, "url", json!(row.string("url")));
        put(&mut entry, "title", json!(row.string("title")));
        put(
            &mut entry,
            "last_visited_time",
            json!(unix_seconds(row.integer("last_visited_time"))),
        );
        put(&mut entry, "visit_count", json!(row.integer("num_visits")));
        entries.push(Value::Object(entry));
        Ok(())
    })
}

const SCREENSHOT_FIELDS: [&str; 12] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "visit_id",
    "visit_time",
    "url",
    "title",
    "image_size",
    "image_sha256",
    "error",
];

fn screenshots(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    // An older Edge took no pictures and has no table of them.
    if !database.has_table("edge_visits") {
        return Ok(());
    }
    // The pictures first, since few visits have one; then the visits and
    // pages those are of.
    let mut pictures: Vec<(i64, usize, String)> = Vec::new();
    database.rows("edge_visits", &mut |number, row| {
        if let Some(bytes) = row.blob("data").filter(|bytes| !bytes.is_empty()) {
            let digest: String = Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            pictures.push((
                row.integer("visit_id").unwrap_or(number),
                bytes.len(),
                digest,
            ));
        }
        Ok(())
    })?;
    if pictures.is_empty() {
        return Ok(());
    }
    let wanted: HashMap<i64, ()> = pictures.iter().map(|(visit, _, _)| (*visit, ())).collect();
    let mut visits: HashMap<i64, (Option<i64>, Option<i64>)> = HashMap::new();
    database.rows("visits", &mut |number, row| {
        let id = row.integer("id").unwrap_or(number);
        if wanted.contains_key(&id) {
            visits.insert(id, (row.integer("url"), row.integer("visit_time")));
        }
        Ok(())
    })?;
    let pages: HashMap<i64, ()> = visits
        .values()
        .filter_map(|(page, _)| page.map(|page| (page, ())))
        .collect();
    let mut urls: HashMap<i64, (Option<String>, Option<String>)> = HashMap::new();
    database.rows("urls", &mut |number, row| {
        let id = row.integer("id").unwrap_or(number);
        if pages.contains_key(&id) {
            urls.insert(id, (row.string("url"), row.string("title")));
        }
        Ok(())
    })?;
    for (visit, size, digest) in pictures {
        let mut entry = begin(source, &SCREENSHOT_FIELDS);
        put(&mut entry, "visit_id", json!(visit));
        let (page, when) = visits.get(&visit).copied().unwrap_or((None, None));
        put(&mut entry, "visit_time", json!(chromium_time(when)));
        if let Some((url, title)) = page.and_then(|page| urls.get(&page)) {
            put(&mut entry, "url", json!(url));
            put(&mut entry, "title", json!(title));
        }
        put(&mut entry, "image_size", json!(size));
        put(&mut entry, "image_sha256", json!(digest));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

type Read = fn(&SourceFile, &Database<'_>, &mut Vec<Value>) -> Result<(), String>;

/// One of the artifacts here: a table or two of one of a browser's
/// databases.
pub struct BrowserSaved {
    id: &'static str,
    fields: &'static [&'static str],
    read: Read,
}

impl Parser for BrowserSaved {
    fn artifact_id(&self) -> &'static str {
        self.id
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        self.fields
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, self.fields, self.read)
    }
}

pub static BROWSER_ADDRESSES: BrowserSaved = BrowserSaved {
    id: "browser_addresses",
    fields: &ADDRESS_FIELDS,
    read: addresses,
};
pub static BROWSER_PAYMENT_CARDS: BrowserSaved = BrowserSaved {
    id: "browser_payment_cards",
    fields: &CARD_FIELDS,
    read: cards,
};
pub static BROWSER_MEDIA_HISTORY: BrowserSaved = BrowserSaved {
    id: "browser_media_history",
    fields: &MEDIA_FIELDS,
    read: media,
};
pub static EDGE_COLLECTIONS: BrowserSaved = BrowserSaved {
    id: "edge_collections",
    fields: &COLLECTION_FIELDS,
    read: collections,
};
pub static EDGE_NAVIGATION_HISTORY: BrowserSaved = BrowserSaved {
    id: "edge_navigation_history",
    fields: &NAVIGATION_FIELDS,
    read: navigation,
};
pub static EDGE_HISTORY_SCREENSHOTS: BrowserSaved = BrowserSaved {
    id: "edge_history_screenshots",
    fields: &SCREENSHOT_FIELDS,
    read: screenshots,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn text(value: &str) -> V {
        V::Text(value.to_string())
    }

    fn parsed(artifact: &BrowserSaved, path: &str, raw: Vec<u8>) -> Vec<Value> {
        let entries = artifact
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        crate::assert_declared_fields(artifact.id, artifact.fields, &entries);
        entries
    }

    const WEB_DATA: &str =
        "C:\\Users\\ada\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Web Data";
    // 2024-03-01 10:20:30 UTC.
    const WHEN: i64 = 1_709_288_430;

    #[test]
    fn an_address_kept_the_new_way_is_given_by_its_parts() {
        let token = |guid: &str, kind: i64, value: &str| {
            vec![text(guid), V::Integer(kind), text(value), V::Integer(0)]
        };
        let raw = database(&[
            (
                "addresses",
                "CREATE TABLE addresses(guid VARCHAR PRIMARY KEY, use_count INTEGER NOT NULL DEFAULT 0, \
                 use_date INTEGER NOT NULL DEFAULT 0, date_modified INTEGER NOT NULL DEFAULT 0, \
                 language_code VARCHAR, label VARCHAR)",
                vec![(
                    1,
                    vec![
                        text("guid-1"),
                        V::Integer(4),
                        V::Integer(WHEN),
                        V::Integer(WHEN - 60),
                        text("en"),
                        V::Null,
                    ],
                )],
            ),
            (
                "address_type_tokens",
                "CREATE TABLE address_type_tokens(guid VARCHAR, type INTEGER, value VARCHAR, \
                 verification_status INTEGER DEFAULT 0)",
                vec![
                    (1, token("guid-1", 3, "Grace")),
                    (2, token("guid-1", 5, "Example")),
                    (3, token("guid-1", 7, "Grace Example")),
                    (4, token("guid-1", 9, "grace@example.com")),
                    (5, token("guid-1", 14, "+15550100")),
                    (6, token("guid-1", 77, "1 Example Way")),
                    (7, token("guid-1", 33, "Springfield")),
                    (8, token("guid-1", 36, "US")),
                    (9, token("guid-1", 4, "")),
                    (10, token("guid-1", 999, "something new")),
                    (11, token("guid-other", 3, "Nobody")),
                ],
            ),
        ]);
        let entries = parsed(&BROWSER_ADDRESSES, WEB_DATA, raw);
        assert_eq!(entries.len(), 1);
        let grace = &entries[0];
        assert_eq!(grace["browser"], "chrome");
        assert_eq!(grace["profile"], "Default");
        assert_eq!(grace["username"], "ada");
        assert_eq!(grace["table"], "addresses");
        assert_eq!(grace["guid"], "guid-1");
        assert_eq!(grace["first_name"], "Grace");
        assert_eq!(grace["middle_name"], Value::Null);
        assert_eq!(grace["last_name"], "Example");
        assert_eq!(grace["full_name"], "Grace Example");
        assert_eq!(grace["email"], "grace@example.com");
        assert_eq!(grace["phone"], "+15550100");
        assert_eq!(grace["street_address"], "1 Example Way");
        assert_eq!(grace["city"], "Springfield");
        assert_eq!(grace["country"], "US");
        assert_eq!(grace["use_count"], 4);
        assert_eq!(grace["use_date"], WHEN * 1000);
        assert_eq!(grace["date_modified"], (WHEN - 60) * 1000);
        let values = grace["values"].as_array().unwrap();
        assert_eq!(values.len(), 10);
        assert_eq!(
            values[0],
            json!({"type": 3, "type_name": "name_first", "value": "Grace"})
        );
        assert_eq!(
            values[9],
            json!({"type": 999, "type_name": null, "value": "something new"})
        );
    }

    #[test]
    fn an_address_kept_the_old_way_is_given_with_its_names_and_numbers() {
        let raw = database(&[
            (
                "autofill_profiles",
                "CREATE TABLE autofill_profiles(guid VARCHAR PRIMARY KEY, company_name VARCHAR, \
                 street_address VARCHAR, dependent_locality VARCHAR, city VARCHAR, state VARCHAR, \
                 zipcode VARCHAR, sorting_code VARCHAR, country_code VARCHAR, \
                 date_modified INTEGER NOT NULL DEFAULT 0, origin VARCHAR DEFAULT '', \
                 language_code VARCHAR, use_count INTEGER NOT NULL DEFAULT 0, \
                 use_date INTEGER NOT NULL DEFAULT 0)",
                vec![(
                    1,
                    vec![
                        text("guid-1"),
                        text("Example Co"),
                        text("1 Example Way"),
                        V::Null,
                        text("Springfield"),
                        text("VA"),
                        text("20000"),
                        V::Null,
                        text("US"),
                        V::Integer(WHEN),
                        text(""),
                        text("en"),
                        V::Integer(2),
                        V::Integer(0),
                    ],
                )],
            ),
            (
                "autofill_profile_names",
                "CREATE TABLE autofill_profile_names(guid VARCHAR, first_name VARCHAR, \
                 middle_name VARCHAR, last_name VARCHAR, full_name VARCHAR)",
                vec![(
                    1,
                    vec![
                        text("guid-1"),
                        text("Grace"),
                        V::Null,
                        text("Example"),
                        text("Grace Example"),
                    ],
                )],
            ),
            (
                "autofill_profile_emails",
                "CREATE TABLE autofill_profile_emails(guid VARCHAR, email VARCHAR)",
                vec![
                    (1, vec![text("guid-1"), text("grace@example.com")]),
                    (2, vec![text("guid-1"), text("g@example.org")]),
                ],
            ),
            (
                "autofill_profile_phones",
                "CREATE TABLE autofill_profile_phones(guid VARCHAR, number VARCHAR)",
                vec![(1, vec![text("guid-1"), text("+15550100")])],
            ),
        ]);
        let entries = parsed(&BROWSER_ADDRESSES, WEB_DATA, raw);
        assert_eq!(entries.len(), 1);
        let grace = &entries[0];
        assert_eq!(grace["table"], "autofill_profiles");
        assert_eq!(grace["first_name"], "Grace");
        assert_eq!(grace["last_name"], "Example");
        assert_eq!(grace["email"], "grace@example.com");
        assert_eq!(grace["phone"], "+15550100");
        assert_eq!(grace["company"], "Example Co");
        assert_eq!(grace["state"], "VA");
        assert_eq!(grace["zip_code"], "20000");
        assert_eq!(grace["date_modified"], WHEN * 1000);
        assert_eq!(grace["use_date"], Value::Null);
        let values = grace["values"].as_array().unwrap();
        assert!(values.contains(&json!({"type": "email", "value": "g@example.org"})));
        assert!(values.contains(&json!({"type": "language_code", "value": "en"})));

        // A database of something else.
        let other = database(&[("other", "CREATE TABLE other(a INTEGER)", vec![])]);
        let entries = parsed(&BROWSER_ADDRESSES, WEB_DATA, other.clone());
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].is_string());
        let entries = parsed(&BROWSER_PAYMENT_CARDS, WEB_DATA, other);
        assert!(entries[0]["error"].is_string());
    }

    #[test]
    fn cards_saved_and_cards_from_the_account_are_both_listed() {
        let raw = database(&[
            (
                "credit_cards",
                "CREATE TABLE credit_cards(guid VARCHAR PRIMARY KEY, name_on_card VARCHAR, \
                 expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB, \
                 date_modified INTEGER NOT NULL DEFAULT 0, origin VARCHAR DEFAULT '', \
                 use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0, \
                 billing_address_id VARCHAR, nickname VARCHAR)",
                vec![(
                    1,
                    vec![
                        text("card-1"),
                        text("G EXAMPLE"),
                        V::Integer(4),
                        V::Integer(2030),
                        V::Blob(vec![0x76, 0x31, 0x30, 9, 9, 9]),
                        V::Integer(WHEN),
                        text(""),
                        V::Integer(3),
                        V::Integer(WHEN),
                        V::Null,
                        text("travel"),
                    ],
                )],
            ),
            (
                "masked_credit_cards",
                "CREATE TABLE masked_credit_cards(id VARCHAR, status VARCHAR, name_on_card VARCHAR, \
                 network VARCHAR, last_four VARCHAR, exp_month INTEGER DEFAULT 0, \
                 exp_year INTEGER DEFAULT 0, bank_name VARCHAR, nickname VARCHAR, \
                 card_issuer INTEGER DEFAULT 0, instrument_id INTEGER DEFAULT 0)",
                vec![(
                    1,
                    vec![
                        text("server-1"),
                        V::Null,
                        text("Grace Example"),
                        text("VISA"),
                        text("0100"),
                        V::Integer(12),
                        V::Integer(2031),
                        text("Example Bank"),
                        V::Null,
                        V::Integer(1),
                        V::Integer(555),
                    ],
                )],
            ),
        ]);
        let entries = parsed(&BROWSER_PAYMENT_CARDS, WEB_DATA, raw);
        assert_eq!(entries.len(), 2);
        let saved = &entries[0];
        assert_eq!(saved["table"], "credit_cards");
        assert_eq!(saved["guid"], "card-1");
        assert_eq!(saved["name_on_card"], "G EXAMPLE");
        assert_eq!(saved["nickname"], "travel");
        assert_eq!(saved["exp_month"], 4);
        assert_eq!(saved["exp_year"], 2030);
        assert_eq!(saved["number_encrypted"], true);
        assert_eq!(saved["last_four"], Value::Null);
        assert_eq!(saved["use_count"], 3);
        assert_eq!(saved["use_date"], WHEN * 1000);
        let account = &entries[1];
        assert_eq!(account["table"], "masked_credit_cards");
        assert_eq!(account["id"], "server-1");
        assert_eq!(account["network"], "VISA");
        assert_eq!(account["last_four"], "0100");
        assert_eq!(account["exp_year"], 2031);
        assert_eq!(account["bank_name"], "Example Bank");
        assert_eq!(account["instrument_id"], 555);
        assert_eq!(account["number_encrypted"], false);
    }

    #[test]
    fn what_was_played_is_given_with_the_site_it_was_on() {
        let since_1601 = WHEN + 11_644_473_600;
        let raw = database(&[
            (
                "origin",
                "CREATE TABLE origin(id INTEGER PRIMARY KEY AUTOINCREMENT, origin TEXT NOT NULL UNIQUE, \
                 last_updated_time_s INTEGER)",
                vec![(
                    1,
                    vec![V::Null, text("https://video.example"), V::Integer(since_1601)],
                )],
            ),
            (
                "playback",
                "CREATE TABLE playback(id INTEGER PRIMARY KEY AUTOINCREMENT, origin_id INTEGER NOT NULL, \
                 url TEXT, watch_time_s INTEGER, has_video INTEGER, has_audio INTEGER, \
                 last_updated_time_s BIGINT NOT NULL)",
                vec![(
                    3,
                    vec![
                        V::Null,
                        V::Integer(1),
                        text("https://video.example/watch?v=1"),
                        V::Integer(95),
                        V::Integer(1),
                        V::Integer(0),
                        V::Integer(since_1601),
                    ],
                )],
            ),
            (
                "playbackSession",
                "CREATE TABLE playbackSession(id INTEGER PRIMARY KEY AUTOINCREMENT, \
                 origin_id INTEGER NOT NULL, url TEXT, duration_ms INTEGER, position_ms INTEGER, \
                 last_updated_time_s BIGINT NOT NULL, title TEXT, artist TEXT, album TEXT, \
                 source_title TEXT)",
                vec![(
                    1,
                    vec![
                        V::Null,
                        V::Integer(7),
                        text("https://video.example/watch?v=1"),
                        V::Integer(600_000),
                        V::Integer(95_000),
                        V::Integer(since_1601 + 1),
                        text("A Lecture"),
                        text("Someone"),
                        V::Null,
                        text("video.example"),
                    ],
                )],
            ),
        ]);
        let path =
            "C:\\Users\\ada\\AppData\\Local\\Microsoft\\Edge\\User Data\\Profile 1\\Media History";
        let entries = parsed(&BROWSER_MEDIA_HISTORY, path, raw);
        assert_eq!(entries.len(), 2);
        let played = &entries[0];
        assert_eq!(played["browser"], "edge");
        assert_eq!(played["profile"], "Profile 1");
        assert_eq!(played["table"], "playback");
        assert_eq!(played["id"], 3);
        assert_eq!(played["url"], "https://video.example/watch?v=1");
        assert_eq!(played["origin"], "https://video.example");
        assert_eq!(played["watch_time_seconds"], 95);
        assert_eq!(played["has_video"], true);
        assert_eq!(played["has_audio"], false);
        assert_eq!(played["last_updated"], WHEN * 1000);
        assert_eq!(played["title"], Value::Null);
        let session = &entries[1];
        assert_eq!(session["table"], "session");
        assert_eq!(session["origin_id"], 7);
        assert_eq!(session["origin"], Value::Null);
        assert_eq!(session["duration_ms"], 600_000);
        assert_eq!(session["position_ms"], 95_000);
        assert_eq!(session["title"], "A Lecture");
        assert_eq!(session["source_title"], "video.example");
        assert_eq!(session["last_updated"], (WHEN + 1) * 1000);
    }

    #[test]
    fn a_collection_is_given_item_by_item() {
        let ms = WHEN * 1000;
        let raw = database(&[
            (
                "collections",
                "CREATE TABLE collections(id TEXT PRIMARY KEY, date_created REAL, date_modified REAL, \
                 title TEXT, position INTEGER, is_syncable BOOLEAN, suggestion_url TEXT, tag TEXT, \
                 thumbnail_url TEXT, is_marked_for_deletion BOOLEAN)",
                vec![
                    (
                        1,
                        vec![
                            text("col-1"),
                            V::Real(ms as f64),
                            V::Real((ms + 5000) as f64),
                            text("Trip"),
                            V::Integer(0),
                            V::Integer(1),
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Integer(0),
                        ],
                    ),
                    (
                        2,
                        vec![
                            text("col-2"),
                            V::Real(ms as f64),
                            V::Null,
                            text("Empty"),
                            V::Integer(1),
                            V::Integer(0),
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Integer(1),
                        ],
                    ),
                ],
            ),
            (
                "collections_sync",
                "CREATE TABLE collections_sync(collection_id TEXT, is_syncable BOOLEAN, \
                 server_id TEXT, date_last_synced REAL)",
                vec![(
                    1,
                    vec![text("col-1"), V::Integer(1), text("srv-1"), V::Real(ms as f64)],
                )],
            ),
            (
                "items",
                "CREATE TABLE items(id TEXT PRIMARY KEY, date_created REAL, date_modified REAL, \
                 title TEXT, source BLOB, entity_blob BLOB, favicon_url TEXT, \
                 canonical_image_data BLOB, text_content TEXT, html_content TEXT, type TEXT, tag TEXT)",
                vec![
                    (
                        1,
                        vec![
                            text("item-1"),
                            V::Real(WHEN as f64),
                            V::Real(ms as f64),
                            text("Hotel"),
                            V::Blob(br#"{"url":"https://hotel.example"}"#.to_vec()),
                            V::Null,
                            text("https://hotel.example/favicon.ico"),
                            V::Blob(vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00]),
                            V::Null,
                            V::Null,
                            text("website"),
                            V::Null,
                        ],
                    ),
                    (
                        2,
                        vec![
                            text("item-2"),
                            V::Real(ms as f64),
                            V::Real(ms as f64),
                            text("A note"),
                            V::Null,
                            V::Null,
                            V::Null,
                            V::Null,
                            text("pack a coat"),
                            text("<p>pack a coat</p>"),
                            text("annotation"),
                            V::Null,
                        ],
                    ),
                ],
            ),
            (
                "collections_items_relationship",
                "CREATE TABLE collections_items_relationship(item_id TEXT, parent_id TEXT, position INTEGER)",
                vec![(1, vec![text("item-1"), text("col-1"), V::Integer(0)])],
            ),
            (
                "comments",
                "CREATE TABLE comments(id TEXT PRIMARY KEY, parent_id TEXT, text TEXT, properties TEXT)",
                vec![(
                    1,
                    vec![text("c-1"), text("item-1"), text("near the station"), V::Null],
                )],
            ),
        ]);
        let path = "C:\\Users\\ada\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Collections\\collectionsSQLite";
        let entries = parsed(&EDGE_COLLECTIONS, path, raw);
        assert_eq!(entries.len(), 3);
        let hotel = &entries[0];
        assert_eq!(hotel["browser"], "edge");
        assert_eq!(hotel["profile"], "Default");
        assert_eq!(hotel["collection_id"], "col-1");
        assert_eq!(hotel["collection_title"], "Trip");
        assert_eq!(hotel["collection_created"], ms);
        assert_eq!(hotel["collection_modified"], ms + 5000);
        assert_eq!(hotel["collection_is_syncable"], true);
        assert_eq!(hotel["collection_last_synced"], ms);
        assert_eq!(hotel["collection_server_id"], "srv-1");
        assert_eq!(hotel["item_id"], "item-1");
        assert_eq!(hotel["item_title"], "Hotel");
        assert_eq!(hotel["item_type"], "website");
        assert_eq!(hotel["item_source"], r#"{"url":"https://hotel.example"}"#);
        // A website's time of making is in seconds, the rest in milliseconds.
        assert_eq!(hotel["item_created"], ms);
        assert_eq!(hotel["item_modified"], ms);
        assert_eq!(hotel["item_image_size"], 5);
        assert_eq!(
            hotel["comments"],
            json!([{"id": "c-1", "text": "near the station", "properties": null}])
        );
        assert_eq!(hotel["collection_only"], false);

        // An item no collection names.
        let note = &entries[1];
        assert_eq!(note["item_id"], "item-2");
        assert_eq!(note["collection_id"], Value::Null);
        assert_eq!(note["item_created"], ms);
        assert_eq!(note["item_text_content"], "pack a coat");
        assert_eq!(note["comments"], json!([]));

        // A collection that holds nothing.
        let empty = &entries[2];
        assert_eq!(empty["collection_id"], "col-2");
        assert_eq!(empty["collection_title"], "Empty");
        assert_eq!(empty["collection_is_marked_for_deletion"], true);
        assert_eq!(empty["item_id"], Value::Null);
        assert_eq!(empty["collection_only"], true);
    }

    #[test]
    fn edges_own_record_of_pages_and_its_pictures_of_them() {
        let raw = database(&[(
            "navigation_history",
            "CREATE TABLE navigation_history(id INTEGER PRIMARY KEY, url TEXT, title TEXT, \
             last_visited_time INTEGER, num_visits INTEGER)",
            vec![(
                9,
                vec![
                    V::Null,
                    text("https://news.example/story"),
                    text("A Story"),
                    V::Integer(WHEN),
                    V::Integer(3),
                ],
            )],
        )]);
        let path =
            "C:\\Users\\ada\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\WebAssistDatabase";
        let entries = parsed(&EDGE_NAVIGATION_HISTORY, path, raw);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["id"], 9);
        assert_eq!(entries[0]["url"], "https://news.example/story");
        assert_eq!(entries[0]["title"], "A Story");
        assert_eq!(entries[0]["last_visited_time"], WHEN * 1000);
        assert_eq!(entries[0]["visit_count"], 3);

        let visit_time = (WHEN + 11_644_473_600) * 1_000_000;
        let raw = database(&[
            (
                "urls",
                "CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR)",
                vec![
                    (1, vec![V::Null, text("https://a.example/"), text("A")]),
                    (2, vec![V::Null, text("https://b.example/"), text("B")]),
                ],
            ),
            (
                "visits",
                "CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT, url INTEGER NOT NULL, \
                 visit_time INTEGER NOT NULL)",
                vec![
                    (10, vec![V::Null, V::Integer(1), V::Integer(visit_time)]),
                    (11, vec![V::Null, V::Integer(2), V::Integer(visit_time)]),
                ],
            ),
            (
                "edge_visits",
                "CREATE TABLE edge_visits(visit_id INTEGER PRIMARY KEY, data BLOB)",
                vec![
                    (10, vec![V::Null, V::Null]),
                    (11, vec![V::Null, V::Blob(b"abc".to_vec())]),
                    (12, vec![V::Null, V::Blob(vec![1, 2])]),
                ],
            ),
        ]);
        let path = "C:\\Users\\ada\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\History";
        let entries = parsed(&EDGE_HISTORY_SCREENSHOTS, path, raw);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["visit_id"], 11);
        assert_eq!(entries[0]["url"], "https://b.example/");
        assert_eq!(entries[0]["title"], "B");
        assert_eq!(entries[0]["visit_time"], WHEN * 1000);
        assert_eq!(entries[0]["image_size"], 3);
        assert_eq!(
            entries[0]["image_sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // A picture of a visit the history no longer has.
        assert_eq!(entries[1]["visit_id"], 12);
        assert_eq!(entries[1]["url"], Value::Null);
        assert_eq!(entries[1]["visit_time"], Value::Null);

        // An older Edge, with no pictures.
        let older = database(&[(
            "urls",
            "CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR)",
            vec![],
        )]);
        assert!(parsed(&EDGE_HISTORY_SCREENSHOTS, path, older).is_empty());
    }
}
