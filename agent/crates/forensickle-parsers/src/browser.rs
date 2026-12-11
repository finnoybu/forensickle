//! Browser history: where a user went on the web, what they searched for
//! and what they downloaded.
//!
//! Each browser keeps this in a SQLite database in the user's profile, one
//! for each browser profile. Chrome, Edge, Brave and Opera are the same
//! program underneath (Chromium) and keep the same database, `History`; Firefox
//! keeps `places.sqlite`. Both record every visit to a page separately,
//! with its time and how the user got there (typed, followed a link, was
//! redirected), and both record downloads with where the file came from
//! and where on the machine it was put. That last part joins the web to
//! the file system: the file a download names can be looked up and hashed.
//!
//! A browser that is running has not yet written its newest visits into
//! the database; they are in the log beside it (`-wal`), which is read
//! with it.
//!
//! One artifact holds several kinds of record, told apart by `record`.
//!
//! `chrome_history`, `edge_history`, `brave_history` and `opera_history`
//! (Brave and Opera are Chromium too, and keep the same database):
//!   source, username, user_sid   the database, and whose profile it is in
//!   profile             the browser profile: the folder the database is in
//!   record              `visit`, `download` or `search`
//! for a visit (one for each time a page was opened; a page the browser
//! knows but has no visit left for is one entry with the visit's fields
//! empty):
//!   url_id, url, title  the page
//!   visit_id, visit_time
//!   from_visit, from_url  the visit this one came from, and its page
//!   transition          how the user got there, as the browser's number
//!   transition_type     the same in a word: link, typed, reload and so on
//!   transition_qualifiers  what else the browser noted: a redirect and of
//!                       which kind, the start or end of a chain of them,
//!                       back and forward, from the address bar
//!   visit_duration      how long the page was open, in seconds
//!   visit_count, typed_count, last_visit_time, hidden
//!                       what the browser keeps for the page as a whole
//! for a download:
//!   download_id, guid
//!   target_path         where the file was to be saved
//!   current_path        where it is being written while unfinished
//!   start_time, end_time, received_bytes, total_bytes
//!   state               in_progress, complete, cancelled or interrupted
//!   danger_type         what the browser's safety check made of it
//!   interrupt_reason    why it stopped, if it did
//!   opened              true if the user opened it from the browser
//!   last_access_time    when they last did
//!   last_modified       the server's date for the file, as it sent it
//!   mime_type, original_mime_type
//!   referrer, site_url, tab_url, tab_referrer_url
//!                       the page that linked to it and the tab it was in
//!   url_chain           every address on the way to the file, in order:
//!                       the first is what was asked for, the last what
//!                       was served
//!   hash                the SHA-256 the browser took of the file
//!   by_extension_id, by_extension_name  the extension that started it
//!   on_disk_*           the file at `target_path` now
//! for a search typed into the address bar:
//!   keyword_id          which search engine, as the browser numbers them
//!   term, normalized_term
//!   url_id, url, title, last_visit_time   the results page it led to
//!
//! `firefox_history`:
//!   source, username, user_sid, profile, record (`visit` or `download`)
//!   place_id, url, title, description, preview_image_url
//!   visit_id, visit_time, from_visit, from_url
//!   visit_type          link, typed, bookmark, embed, redirect_permanent,
//!                       redirect_temporary, download, framed_link, reload
//!   visit_count, last_visit_time, hidden, typed, frecency
//! for a download (Firefox notes these against the page downloaded from):
//!   file_uri            where the file was saved, as Firefox writes it
//!   target_path         the same as a path
//!   download_state, download_end_time, download_size
//!                       from what Firefox noted when it finished
//!   date_added, last_modified
//!   on_disk_*           the file at `target_path` now
//!
//! `error` says why a database could not be read. Times are UTC epoch
//! milliseconds.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::USER_FILE_HASH_LIMIT;
use crate::psreadline::username_from_path;
use crate::sqlite::{Database, Row};
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

/// A source, and its database or why it could not be opened.
pub(crate) type Opened<'a> = (&'a SourceFile, Result<Database<'a>, String>);

/// The databases among the sources, each opened with the log or the
/// unfinished journal beside it.
/// A database that cannot be opened is given with why.
pub(crate) fn databases(sources: &[SourceFile]) -> Result<Vec<Opened<'_>>, ParseError> {
    let mut out = Vec::new();
    for source in sources
        .iter()
        .filter(|s| !crate::sqlite::is_side_file(&s.original_path))
    {
        out.push((source, crate::sqlite::open_beside(sources, source)?));
    }
    Ok(out)
}

/// The fields every entry from a profile's database begins with.
pub(crate) fn origin(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    let mut parts = source.original_path.rsplit(['\\', '/']);
    parts.next();
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert("profile".into(), json!(parts.next()));
    entry
}

const DOWNLOAD_LOOKUP: [OnDisk; 1] = [OnDisk {
    prefix: "on_disk",
    path: "target_path",
    modified: None,
    size: None,
    sha1: None,
    packages: false,
    hash_limit: Some(USER_FILE_HASH_LIMIT),
    size_low_32: false,
}];

/// Chrome's and Edge's times: microseconds since 1601. Zero is no time.
pub(crate) fn chromium_time(value: Option<i64>) -> Option<i64> {
    value
        .filter(|micros| *micros > 0)
        .map(|micros| micros / 1000 - 11_644_473_600_000)
}

/// Firefox's times: microseconds since 1970.
pub(crate) fn firefox_time(value: Option<i64>) -> Option<i64> {
    value
        .filter(|micros| *micros > 0)
        .map(|micros| micros / 1000)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A Chromium browser, by the artifact it is.
pub struct Chromium(pub &'static str);

const CHROMIUM_FIELDS: [&str; 58] = [
    "source",
    "username",
    "user_sid",
    "profile",
    "record",
    "url_id",
    "url",
    "title",
    "visit_id",
    "visit_time",
    "from_visit",
    "from_url",
    "transition",
    "transition_type",
    "transition_qualifiers",
    "visit_duration",
    "visit_count",
    "typed_count",
    "last_visit_time",
    "hidden",
    "download_id",
    "guid",
    "target_path",
    "current_path",
    "start_time",
    "end_time",
    "received_bytes",
    "total_bytes",
    "state",
    "danger_type",
    "interrupt_reason",
    "opened",
    "last_access_time",
    "last_modified",
    "mime_type",
    "original_mime_type",
    "referrer",
    "site_url",
    "tab_url",
    "tab_referrer_url",
    "url_chain",
    "hash",
    "by_extension_id",
    "by_extension_name",
    "keyword_id",
    "term",
    "normalized_term",
    "error",
    "on_disk_found",
    "on_disk_size",
    "on_disk_modified",
    "on_disk_created",
    "on_disk_accessed",
    "on_disk_changed",
    "on_disk_md5",
    "on_disk_sha1",
    "on_disk_sha256",
    "on_disk_unchanged",
];

const TRANSITIONS: [&str; 11] = [
    "link",
    "typed",
    "auto_bookmark",
    "auto_subframe",
    "manual_subframe",
    "generated",
    "auto_toplevel",
    "form_submit",
    "reload",
    "keyword",
    "keyword_generated",
];

const QUALIFIERS: [(u32, &str); 8] = [
    (0x0100_0000, "forward_back"),
    (0x0200_0000, "from_address_bar"),
    (0x0400_0000, "home_page"),
    (0x0800_0000, "from_api"),
    (0x1000_0000, "chain_start"),
    (0x2000_0000, "chain_end"),
    (0x4000_0000, "client_redirect"),
    (0x8000_0000, "server_redirect"),
];

fn download_state(state: i64) -> String {
    match state {
        0 => "in_progress",
        1 => "complete",
        2 => "cancelled",
        3 | 4 => "interrupted",
        _ => return state.to_string(),
    }
    .to_string()
}

fn danger_type(kind: i64) -> String {
    const NAMES: [&str; 24] = [
        "not_dangerous",
        "dangerous",
        "dangerous_url",
        "dangerous_content",
        "content_may_be_malicious",
        "uncommon_content",
        "dangerous_but_user_validated",
        "dangerous_host",
        "potentially_unwanted",
        "whitelisted_by_policy",
        "download_pending_detailed_verdict",
        "blocked_by_policy_password_protected",
        "blocked_by_policy_download_too_large",
        "sensitive_content_warning",
        "sensitive_content_blocked",
        "deep_scanned_safe",
        "deep_scanned_dangerous_but_opened_by_user",
        "prompt_for_deep_scanning",
        "blocked_unsupported_filetype",
        "dangerous_associated_with_account_compromise",
        "deep_scan_failed",
        "encrypted_archive_prompt_for_local_password_scanning",
        "encrypted_archive_prompt_for_local_password_scanning_pending_detailed_verdict",
        "blocked_by_policy_scan_failed",
    ];
    usize::try_from(kind)
        .ok()
        .and_then(|index| NAMES.get(index))
        .map_or_else(|| kind.to_string(), |name| name.to_string())
}

fn interrupt_reason(reason: i64) -> String {
    match reason {
        0 => "no_interrupt",
        1 => "file_error",
        2 => "access_denied",
        3 => "disk_full",
        5 => "path_too_long",
        6 => "file_too_large",
        7 => "virus",
        10 => "temporary_problem",
        11 => "blocked",
        12 => "security_check_failed",
        13 => "resume_error_file_too_short",
        14 => "file_hash_mismatch",
        15 => "file_same_as_source",
        20 => "network_error",
        21 => "operation_timed_out",
        22 => "connection_lost",
        23 => "server_down",
        24 => "network_request_invalid",
        30 => "server_error",
        31 => "range_request_error",
        32 => "server_precondition_error",
        33 => "unable_to_get_file",
        34 => "server_unauthorized",
        35 => "server_certificate_problem",
        36 => "server_access_forbidden",
        37 => "server_unreachable",
        38 => "content_length_mismatch",
        39 => "cross_origin_redirect",
        40 => "cancelled",
        41 => "browser_shutdown",
        50 => "browser_crashed",
        _ => return reason.to_string(),
    }
    .to_string()
}

/// An entry with every field of an artifact empty but those it begins with.
fn blank(source: &SourceFile, fields: &[&str], record: Option<&str>) -> Map<String, Value> {
    let mut entry = origin(source);
    for field in fields {
        entry.entry(field.to_string()).or_insert(Value::Null);
    }
    entry.insert("record".into(), json!(record));
    entry
}

/// A visit as stored: itself, its page, when, the visit it came from, how
/// the user got there, and for how long.
type ChromiumVisit = (i64, i64, Option<i64>, Option<i64>, Option<i64>, Option<i64>);

struct Page {
    url: Option<String>,
    title: Option<String>,
    visit_count: Option<i64>,
    typed_count: Option<i64>,
    last_visit_time: Option<i64>,
    hidden: Option<bool>,
}

impl Chromium {
    fn fields() -> &'static [&'static str] {
        &CHROMIUM_FIELDS
    }

    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        let fields = Self::fields();
        let mut pages: HashMap<i64, Page> = HashMap::new();
        let mut order = Vec::new();
        // A row's `id` is the number the database gives the row. Where it
        // cannot be read as a column, the row's number is used: a row is
        // never left out for want of it.
        database.rows("urls", &mut |number, row| {
            let id = row.integer("id").unwrap_or(number);
            order.push(id);
            pages.insert(
                id,
                Page {
                    url: row.text("url"),
                    title: row.text("title"),
                    visit_count: row.integer("visit_count"),
                    typed_count: row.integer("typed_count"),
                    last_visit_time: chromium_time(row.integer("last_visit_time")),
                    hidden: row.integer("hidden").map(|hidden| hidden != 0),
                },
            );
            Ok(())
        })?;
        let page_fields = |entry: &mut Map<String, Value>, id: i64| {
            entry.insert("url_id".into(), json!(id));
            if let Some(page) = pages.get(&id) {
                entry.insert("url".into(), json!(page.url));
                entry.insert("title".into(), json!(page.title));
                entry.insert("visit_count".into(), json!(page.visit_count));
                entry.insert("typed_count".into(), json!(page.typed_count));
                entry.insert("last_visit_time".into(), json!(page.last_visit_time));
                entry.insert("hidden".into(), json!(page.hidden));
            }
        };

        let mut visits: Vec<ChromiumVisit> = Vec::new();
        if database.has_table("visits") {
            database.rows("visits", &mut |number, row| {
                let id = Some(row.integer("id").unwrap_or(number));
                if let (Some(id), Some(url)) = (id, row.integer("url")) {
                    visits.push((
                        id,
                        url,
                        row.integer("visit_time"),
                        row.integer("from_visit"),
                        row.integer("transition"),
                        row.integer("visit_duration"),
                    ));
                }
                Ok(())
            })?;
        }
        let page_of: HashMap<i64, i64> = visits.iter().map(|v| (v.0, v.1)).collect();
        visits.sort_by_key(|visit| (visit.2, visit.0));
        let mut visited = std::collections::HashSet::new();
        for (id, url, time, from, transition, duration) in &visits {
            visited.insert(*url);
            let mut entry = blank(source, fields, Some("visit"));
            page_fields(&mut entry, *url);
            entry.insert("visit_id".into(), json!(id));
            entry.insert("visit_time".into(), json!(chromium_time(*time)));
            let from = from.filter(|from| *from != 0);
            entry.insert("from_visit".into(), json!(from));
            let from_url = from
                .and_then(|from| page_of.get(&from))
                .and_then(|page| pages.get(page))
                .and_then(|page| page.url.as_ref());
            entry.insert("from_url".into(), json!(from_url));
            if let Some(transition) = transition {
                // The number is kept as the browser's unsigned one.
                let bits = *transition as u32;
                entry.insert("transition".into(), json!(bits));
                entry.insert(
                    "transition_type".into(),
                    json!(TRANSITIONS
                        .get((bits & 0xFF) as usize)
                        .map_or_else(|| (bits & 0xFF).to_string(), |name| name.to_string())),
                );
                let qualifiers: Vec<&str> = QUALIFIERS
                    .iter()
                    .filter(|(bit, _)| bits & bit != 0)
                    .map(|(_, name)| *name)
                    .collect();
                entry.insert("transition_qualifiers".into(), json!(qualifiers.join(", ")));
            }
            entry.insert(
                "visit_duration".into(),
                json!(duration.map(|micros| micros as f64 / 1_000_000.0)),
            );
            entries.push(Value::Object(entry));
        }
        // Pages the browser still knows with no visit left for them.
        for id in order.iter().filter(|id| !visited.contains(id)) {
            let mut entry = blank(source, fields, Some("visit"));
            page_fields(&mut entry, *id);
            entries.push(Value::Object(entry));
        }

        if database.has_table("downloads") {
            let mut chains: HashMap<i64, Vec<(i64, String)>> = HashMap::new();
            if database.has_table("downloads_url_chains") {
                database.rows("downloads_url_chains", &mut |_, row| {
                    if let (Some(id), Some(url)) = (row.integer("id"), row.text("url")) {
                        chains
                            .entry(id)
                            .or_default()
                            .push((row.integer("chain_index").unwrap_or(0), url));
                    }
                    Ok(())
                })?;
            }
            database.rows("downloads", &mut |number, row| {
                let mut entry = blank(source, fields, Some("download"));
                let id = Some(row.integer("id").unwrap_or(number));
                let text = |entry: &mut Map<String, Value>, field: &str, column: &str| {
                    entry.insert(field.into(), json!(row.text(column)));
                };
                let time = |entry: &mut Map<String, Value>, field: &str, column: &str| {
                    entry.insert(field.into(), json!(chromium_time(row.integer(column))));
                };
                entry.insert("download_id".into(), json!(id));
                text(&mut entry, "guid", "guid");
                text(&mut entry, "target_path", "target_path");
                text(&mut entry, "current_path", "current_path");
                time(&mut entry, "start_time", "start_time");
                time(&mut entry, "end_time", "end_time");
                entry.insert(
                    "received_bytes".into(),
                    json!(row.integer("received_bytes")),
                );
                entry.insert("total_bytes".into(), json!(row.integer("total_bytes")));
                entry.insert(
                    "state".into(),
                    json!(row.integer("state").map(download_state)),
                );
                entry.insert(
                    "danger_type".into(),
                    json!(row.integer("danger_type").map(danger_type)),
                );
                entry.insert(
                    "interrupt_reason".into(),
                    json!(row.integer("interrupt_reason").map(interrupt_reason)),
                );
                entry.insert(
                    "opened".into(),
                    json!(row.integer("opened").map(|opened| opened != 0)),
                );
                time(&mut entry, "last_access_time", "last_access_time");
                text(&mut entry, "last_modified", "last_modified");
                text(&mut entry, "mime_type", "mime_type");
                text(&mut entry, "original_mime_type", "original_mime_type");
                text(&mut entry, "referrer", "referrer");
                text(&mut entry, "site_url", "site_url");
                text(&mut entry, "tab_url", "tab_url");
                text(&mut entry, "tab_referrer_url", "tab_referrer_url");
                text(&mut entry, "by_extension_id", "by_ext_id");
                text(&mut entry, "by_extension_name", "by_ext_name");
                entry.insert(
                    "hash".into(),
                    json!(row.blob("hash").filter(|hash| !hash.is_empty()).map(hex)),
                );
                let mut chain = id.and_then(|id| chains.remove(&id)).unwrap_or_default();
                chain.sort_by_key(|(index, _)| *index);
                let chain: Vec<String> = chain.into_iter().map(|(_, url)| url).collect();
                entry.insert("url_chain".into(), json!(chain));
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }

        if database.has_table("keyword_search_terms") {
            database.rows("keyword_search_terms", &mut |_, row| {
                let mut entry = blank(source, fields, Some("search"));
                if let Some(url) = row.integer("url_id") {
                    page_fields(&mut entry, url);
                    // Not about visits here: only the page's last one.
                    entry.insert("visit_count".into(), Value::Null);
                    entry.insert("typed_count".into(), Value::Null);
                    entry.insert("hidden".into(), Value::Null);
                }
                entry.insert("keyword_id".into(), json!(row.integer("keyword_id")));
                entry.insert("term".into(), json!(row.text("term")));
                entry.insert("normalized_term".into(), json!(row.text("normalized_term")));
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// Runs a reader over each database, and turns what stops one into an
/// entry that says so; what was read before that is kept.
fn each_database(
    sources: &[SourceFile],
    fields: &[&str],
    read: fn(&SourceFile, &Database<'_>, &mut Vec<Value>) -> Result<(), String>,
) -> Result<Vec<Value>, ParseError> {
    let mut entries = Vec::new();
    for (source, opened) in databases(sources)? {
        let failed = match opened {
            Ok(database) => read(source, &database, &mut entries).err(),
            Err(reason) => Some(reason),
        };
        if let Some(reason) = failed {
            let mut entry = blank(source, fields, None);
            entry.insert("error".into(), json!(reason));
            entries.push(Value::Object(entry));
        }
    }
    for entry in entries.iter_mut().filter_map(Value::as_object_mut) {
        blank_on_disk(entry);
    }
    Ok(entries)
}

impl Parser for Chromium {
    fn artifact_id(&self) -> &'static str {
        self.0
    }

    fn platforms(&self) -> &'static [Platform] {
        // The databases are the same on macOS; only the folder differs.
        &[Platform::Windows, Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        Self::fields()
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, Self::fields(), Self::read)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &DOWNLOAD_LOOKUP,
            ..crate::Endpoint::default()
        }
    }
}

pub struct Firefox;

const FIREFOX_FIELDS: [&str; 38] = [
    "source",
    "username",
    "user_sid",
    "profile",
    "record",
    "place_id",
    "url",
    "title",
    "description",
    "preview_image_url",
    "visit_id",
    "visit_time",
    "from_visit",
    "from_url",
    "visit_type",
    "visit_count",
    "last_visit_time",
    "hidden",
    "typed",
    "frecency",
    "file_uri",
    "target_path",
    "download_state",
    "download_end_time",
    "download_size",
    "date_added",
    "last_modified",
    "error",
    "on_disk_found",
    "on_disk_size",
    "on_disk_modified",
    "on_disk_created",
    "on_disk_accessed",
    "on_disk_changed",
    "on_disk_md5",
    "on_disk_sha1",
    "on_disk_sha256",
    "on_disk_unchanged",
];

const VISIT_TYPES: [&str; 9] = [
    "link",
    "typed",
    "bookmark",
    "embed",
    "redirect_permanent",
    "redirect_temporary",
    "download",
    "framed_link",
    "reload",
];

/// `file:///C:/Users/a/My%20file.zip` as `C:\Users\a\My file.zip`, and
/// `file:///Users/a/My%20file.zip` as `/Users/a/My file.zip`.
fn uri_path(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file:///")?;
    let mut bytes = Vec::with_capacity(rest.len());
    let raw = rest.as_bytes();
    let mut at = 0;
    while at < raw.len() {
        let decoded = (raw[at] == b'%')
            .then(|| rest.get(at + 1..at + 3))
            .flatten()
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match decoded {
            Some(byte) => {
                bytes.push(byte);
                at += 3;
            }
            None => {
                bytes.push(raw[at]);
                at += 1;
            }
        }
    }
    let path = String::from_utf8_lossy(&bytes);
    // A drive letter first is a Windows path. Anything else is a path
    // from the root of a system that writes them with `/`.
    let drive = path.as_bytes();
    if drive.len() >= 2 && drive[0].is_ascii_alphabetic() && drive[1] == b':' {
        Some(path.replace('/', "\\"))
    } else {
        Some(format!("/{path}"))
    }
}

/// A visit as stored: itself, its page, when, the visit it came from and
/// of what kind.
type FirefoxVisit = (i64, i64, Option<i64>, Option<i64>, Option<i64>);

struct Place {
    url: Option<String>,
    title: Option<String>,
    description: Option<String>,
    preview_image_url: Option<String>,
    visit_count: Option<i64>,
    last_visit_time: Option<i64>,
    hidden: Option<bool>,
    typed: Option<bool>,
    frecency: Option<i64>,
}

impl Firefox {
    fn fields() -> &'static [&'static str] {
        &FIREFOX_FIELDS
    }

    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        let fields = Self::fields();
        let mut places: HashMap<i64, Place> = HashMap::new();
        let flag = |row: &Row<'_>, column: &str| row.integer(column).map(|value| value != 0);
        database.rows("moz_places", &mut |number, row| {
            if let Some(id) = Some(row.integer("id").unwrap_or(number)) {
                places.insert(
                    id,
                    Place {
                        url: row.text("url"),
                        title: row.text("title"),
                        description: row.text("description"),
                        preview_image_url: row.text("preview_image_url"),
                        visit_count: row.integer("visit_count"),
                        last_visit_time: firefox_time(row.integer("last_visit_date")),
                        hidden: flag(row, "hidden"),
                        typed: flag(row, "typed"),
                        frecency: row.integer("frecency"),
                    },
                );
            }
            Ok(())
        })?;
        let place_fields = |entry: &mut Map<String, Value>, id: i64| {
            entry.insert("place_id".into(), json!(id));
            if let Some(place) = places.get(&id) {
                entry.insert("url".into(), json!(place.url));
                entry.insert("title".into(), json!(place.title));
                entry.insert("description".into(), json!(place.description));
                entry.insert("preview_image_url".into(), json!(place.preview_image_url));
                entry.insert("visit_count".into(), json!(place.visit_count));
                entry.insert("last_visit_time".into(), json!(place.last_visit_time));
                entry.insert("hidden".into(), json!(place.hidden));
                entry.insert("typed".into(), json!(place.typed));
                entry.insert("frecency".into(), json!(place.frecency));
            }
        };

        let mut visits: Vec<FirefoxVisit> = Vec::new();
        if database.has_table("moz_historyvisits") {
            database.rows("moz_historyvisits", &mut |number, row| {
                let id = Some(row.integer("id").unwrap_or(number));
                if let (Some(id), Some(place)) = (id, row.integer("place_id")) {
                    visits.push((
                        id,
                        place,
                        row.integer("visit_date"),
                        row.integer("from_visit"),
                        row.integer("visit_type"),
                    ));
                }
                Ok(())
            })?;
        }
        let place_of: HashMap<i64, i64> = visits.iter().map(|v| (v.0, v.1)).collect();
        visits.sort_by_key(|visit| (visit.2, visit.0));
        for (id, place, time, from, kind) in &visits {
            let mut entry = blank(source, fields, Some("visit"));
            place_fields(&mut entry, *place);
            entry.insert("visit_id".into(), json!(id));
            entry.insert("visit_time".into(), json!(firefox_time(*time)));
            let from = from.filter(|from| *from != 0);
            entry.insert("from_visit".into(), json!(from));
            let from_url = from
                .and_then(|from| place_of.get(&from))
                .and_then(|place| places.get(place))
                .and_then(|place| place.url.as_ref());
            entry.insert("from_url".into(), json!(from_url));
            entry.insert(
                "visit_type".into(),
                json!(kind.map(|kind| {
                    usize::try_from(kind - 1)
                        .ok()
                        .and_then(|index| VISIT_TYPES.get(index))
                        .map_or_else(|| kind.to_string(), |name| name.to_string())
                })),
            );
            entries.push(Value::Object(entry));
        }

        // Downloads are notes against the page downloaded from: one note
        // for where the file went, one for how it ended.
        if database.has_table("moz_annos") && database.has_table("moz_anno_attributes") {
            let mut names: HashMap<i64, String> = HashMap::new();
            database.rows("moz_anno_attributes", &mut |_, row| {
                if let (Some(id), Some(name)) = (row.integer("id"), row.text("name")) {
                    names.insert(id, name);
                }
                Ok(())
            })?;
            #[derive(Default)]
            struct Download {
                uri: Option<String>,
                meta: Option<String>,
                added: Option<i64>,
                modified: Option<i64>,
            }
            let mut downloads: Vec<(i64, Download)> = Vec::new();
            database.rows("moz_annos", &mut |_, row| {
                let (Some(place), Some(name)) = (
                    row.integer("place_id"),
                    row.integer("anno_attribute_id")
                        .and_then(|id| names.get(&id)),
                ) else {
                    return Ok(());
                };
                let at = match downloads.iter().position(|(id, _)| *id == place) {
                    Some(at) => at,
                    None if name.starts_with("downloads/") => {
                        downloads.push((place, Download::default()));
                        downloads.len() - 1
                    }
                    None => return Ok(()),
                };
                let download = &mut downloads[at].1;
                match name.as_str() {
                    "downloads/destinationFileURI" => {
                        download.uri = row.text("content");
                        download.added = firefox_time(row.integer("dateAdded"));
                        download.modified = firefox_time(row.integer("lastModified"));
                    }
                    "downloads/metaData" => download.meta = row.text("content"),
                    _ => {}
                }
                Ok(())
            })?;
            for (place, download) in downloads {
                let mut entry = blank(source, fields, Some("download"));
                place_fields(&mut entry, place);
                entry.insert(
                    "target_path".into(),
                    json!(download.uri.as_deref().and_then(uri_path)),
                );
                entry.insert("file_uri".into(), json!(download.uri));
                let meta: Option<Value> = download
                    .meta
                    .as_deref()
                    .and_then(|meta| serde_json::from_str(meta).ok());
                let noted = |name: &str| meta.as_ref().and_then(|meta| meta.get(name)).cloned();
                entry.insert(
                    "download_state".into(),
                    noted("state").unwrap_or(Value::Null),
                );
                entry.insert(
                    "download_end_time".into(),
                    noted("endTime").unwrap_or(Value::Null),
                );
                entry.insert(
                    "download_size".into(),
                    noted("fileSize").unwrap_or(Value::Null),
                );
                entry.insert("date_added".into(), json!(download.added));
                entry.insert("last_modified".into(), json!(download.modified));
                entries.push(Value::Object(entry));
            }
        }
        Ok(())
    }
}

impl Parser for Firefox {
    fn artifact_id(&self) -> &'static str {
        "firefox_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        // The databases are the same on macOS; only the folder differs.
        &[Platform::Windows, Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        Self::fields()
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, Self::fields(), Self::read)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &DOWNLOAD_LOOKUP,
            ..crate::Endpoint::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    /// What macOS differs in: where the databases are, and how a path is
    /// written. The databases themselves are the same.
    #[test]
    fn a_profile_on_macos_is_named_as_one_on_windows_is() {
        let source = SourceFile::from_bytes(
            "/Users/ada/Library/Application Support/Google/Chrome/Profile 1/History",
            Vec::new(),
        );
        let entry = origin(&source);
        assert_eq!(entry["username"], "ada");
        assert_eq!(entry["profile"], "Profile 1");
        for id in ["chrome_history", "edge_history", "brave_history", "opera_history", "firefox_history"] {
            assert!(crate::lookup(id, Platform::Macos).is_some(), "{id}");
            assert!(crate::lookup(id, Platform::Linux).is_none(), "{id}");
        }
    }

    #[test]
    fn a_file_address_is_given_as_the_path_its_system_writes() {
        assert_eq!(
            uri_path("file:///C:/Users/ada/Downloads/my%20tool.zip").as_deref(),
            Some("C:\\Users\\ada\\Downloads\\my tool.zip")
        );
        assert_eq!(
            uri_path("file:///Users/ada/Downloads/my%20tool.zip").as_deref(),
            Some("/Users/ada/Downloads/my tool.zip")
        );
        assert_eq!(uri_path("https://example.org/tool.zip"), None);
    }

    fn text(value: &str) -> V {
        V::Text(value.to_string())
    }

    /// 2024-03-01 10:00:30 UTC, as Chrome and as Firefox count it.
    const MARCH_MS: i64 = 1_709_288_430_000;
    const CHROME_MARCH: i64 = (MARCH_MS + 11_644_473_600_000) * 1000;
    const FIREFOX_MARCH: i64 = MARCH_MS * 1000;

    const HISTORY: &str =
        "C:\\Users\\ada\\AppData\\Local\\Google\\Chrome\\User Data\\Profile 1\\History";

    fn chrome() -> Vec<u8> {
        database(&[
            (
                "urls",
                "CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,\
                 visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,\
                 last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL)",
                vec![
                    (1, vec![V::Null, text("https://example.org/"), text("Example"), V::Integer(2), V::Integer(1), V::Integer(CHROME_MARCH), V::Integer(0)]),
                    (2, vec![V::Null, text("https://example.org/tool.zip"), text(""), V::Integer(1), V::Integer(0), V::Integer(CHROME_MARCH), V::Integer(1)]),
                    (3, vec![V::Null, text("https://search.example/?q=rust"), text("rust"), V::Integer(0), V::Integer(0), V::Integer(0), V::Integer(0)]),
                ],
            ),
            (
                "visits",
                "CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,\
                 from_visit INTEGER,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL)",
                vec![
                    // Typed into the address bar, the start and end of a chain.
                    (10, vec![V::Null, V::Integer(1), V::Integer(CHROME_MARCH), V::Integer(0), V::Integer(0x3200_0001), V::Null, V::Integer(2_500_000)]),
                    // A link followed from it, redirected by the server.
                    (11, vec![V::Null, V::Integer(2), V::Integer(CHROME_MARCH + 1_000_000), V::Integer(10), V::Integer(0x8000_0000u32 as i32 as i64), V::Null, V::Integer(0)]),
                ],
            ),
            (
                "downloads",
                "CREATE TABLE downloads(id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,\
                 target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,\
                 total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,danger_type INTEGER NOT NULL,interrupt_reason INTEGER NOT NULL,\
                 hash BLOB NOT NULL,end_time INTEGER NOT NULL,opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,\
                 referrer VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL)",
                vec![(
                    5,
                    vec![
                        V::Null, text("abc-guid"), text("C:\\Users\\ada\\Downloads\\tool.zip"), text("C:\\Users\\ada\\Downloads\\tool.zip"),
                        V::Integer(CHROME_MARCH), V::Integer(700), V::Integer(700), V::Integer(1), V::Integer(4), V::Integer(0),
                        V::Blob(vec![0xAB, 0xCD]), V::Integer(CHROME_MARCH + 2_000_000), V::Integer(1), V::Integer(0),
                        text("https://example.org/"), text("https://example.org/"), text("application/zip"),
                    ],
                )],
            ),
            (
                "downloads_url_chains",
                "CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index) )",
                vec![
                    (1, vec![V::Integer(5), V::Integer(1), text("https://cdn.example.org/tool.zip")]),
                    (2, vec![V::Integer(5), V::Integer(0), text("https://example.org/tool.zip")]),
                ],
            ),
            (
                "keyword_search_terms",
                "CREATE TABLE keyword_search_terms (keyword_id INTEGER NOT NULL,url_id INTEGER NOT NULL,term LONGVARCHAR NOT NULL,normalized_term LONGVARCHAR NOT NULL)",
                vec![(1, vec![V::Integer(2), V::Integer(3), text("Rust"), text("rust")])],
            ),
        ])
    }

    #[test]
    fn chromium_history_gives_visits_downloads_and_searches() {
        let parser = Chromium("chrome_history");
        let entries = parser
            .parse(&[
                SourceFile::from_bytes(HISTORY, chrome()),
                SourceFile::from_bytes(format!("{HISTORY}-journal"), b"left over".to_vec()),
                SourceFile::from_bytes(
                    "C:\\Users\\bob\\x\\Default\\History",
                    b"not a database".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("chrome_history", parser.fields(), &entries);
        let kinds: Vec<&str> = entries
            .iter()
            .map(|e| e["record"].as_str().unwrap_or("-"))
            .collect();
        assert_eq!(
            kinds,
            ["visit", "visit", "visit", "download", "search", "-"]
        );

        let typed = &entries[0];
        assert_eq!(typed["username"], "ada");
        assert_eq!(typed["profile"], "Profile 1");
        assert_eq!(typed["url"], "https://example.org/");
        assert_eq!(typed["title"], "Example");
        assert_eq!(typed["visit_id"], 10);
        assert_eq!(typed["visit_time"], MARCH_MS);
        assert_eq!(typed["from_visit"], Value::Null);
        assert_eq!(typed["transition_type"], "typed");
        assert_eq!(
            typed["transition_qualifiers"],
            "from_address_bar, chain_start, chain_end"
        );
        assert_eq!(typed["visit_duration"], 2.5);
        assert_eq!(typed["visit_count"], 2);
        assert_eq!(typed["hidden"], false);

        let followed = &entries[1];
        assert_eq!(followed["from_visit"], 10);
        assert_eq!(followed["from_url"], "https://example.org/");
        assert_eq!(followed["transition"], 0x8000_0000u32);
        assert_eq!(followed["transition_type"], "link");
        assert_eq!(followed["transition_qualifiers"], "server_redirect");
        assert_eq!(followed["hidden"], true);

        // A page with no visit left.
        assert_eq!(entries[2]["url_id"], 3);
        assert_eq!(entries[2]["visit_id"], Value::Null);
        assert_eq!(entries[2]["last_visit_time"], Value::Null);

        let download = &entries[3];
        assert_eq!(download["download_id"], 5);
        assert_eq!(
            download["target_path"],
            "C:\\Users\\ada\\Downloads\\tool.zip"
        );
        assert_eq!(download["state"], "complete");
        assert_eq!(download["danger_type"], "content_may_be_malicious");
        assert_eq!(download["interrupt_reason"], "no_interrupt");
        assert_eq!(download["opened"], true);
        assert_eq!(download["end_time"], MARCH_MS + 2000);
        assert_eq!(download["last_access_time"], Value::Null);
        assert_eq!(download["hash"], "abcd");
        assert_eq!(
            download["url_chain"],
            json!([
                "https://example.org/tool.zip",
                "https://cdn.example.org/tool.zip"
            ])
        );
        // A column a later version of the browser adds is simply absent.
        assert_eq!(download["site_url"], Value::Null);
        assert_eq!(download["on_disk_found"], Value::Null);

        let search = &entries[4];
        assert_eq!(search["term"], "Rust");
        assert_eq!(search["normalized_term"], "rust");
        assert_eq!(search["keyword_id"], 2);
        assert_eq!(search["url"], "https://search.example/?q=rust");

        assert!(entries[5]["error"].is_string());
        assert_eq!(entries[5]["username"], "bob");
    }

    #[test]
    fn firefox_history_gives_visits_and_downloads() {
        let raw = database(&[
            (
                "moz_places",
                "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, \
                 visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, \
                 frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER , guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, \
                 url_hash INTEGER DEFAULT 0 NOT NULL , description TEXT, preview_image_url TEXT)",
                vec![
                    (1, vec![V::Null, text("https://example.org/"), text("Example"), text("gro.elpmaxe."), V::Integer(1), V::Integer(0), V::Integer(1), V::Integer(2000), V::Integer(FIREFOX_MARCH), text("g1"), V::Integer(0), V::Integer(7), text("An example"), V::Null]),
                    (2, vec![V::Null, text("https://example.org/tool.zip"), V::Null, text("gro.elpmaxe."), V::Integer(1), V::Integer(1), V::Integer(0), V::Integer(-1), V::Integer(FIREFOX_MARCH)]),
                ],
            ),
            (
                "moz_historyvisits",
                "CREATE TABLE moz_historyvisits (  id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER)",
                vec![
                    (4, vec![V::Null, V::Integer(3), V::Integer(2), V::Integer(FIREFOX_MARCH + 5_000_000), V::Integer(7), V::Integer(0)]),
                    (3, vec![V::Null, V::Integer(0), V::Integer(1), V::Integer(FIREFOX_MARCH), V::Integer(2), V::Integer(0)]),
                ],
            ),
            (
                "moz_anno_attributes",
                "CREATE TABLE moz_anno_attributes (  id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL)",
                vec![
                    (1, vec![V::Null, text("downloads/destinationFileURI")]),
                    (2, vec![V::Null, text("downloads/metaData")]),
                ],
            ),
            (
                "moz_annos",
                "CREATE TABLE moz_annos (  id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0)",
                vec![
                    (1, vec![V::Null, V::Integer(2), V::Integer(1), text("file:///C:/Users/ada/Downloads/my%20tool.zip"), V::Integer(0), V::Integer(4), V::Integer(3), V::Integer(FIREFOX_MARCH), V::Integer(FIREFOX_MARCH)]),
                    (2, vec![V::Null, V::Integer(2), V::Integer(2), text("{\"state\":1,\"endTime\":1709288440000,\"fileSize\":700}"), V::Integer(0), V::Integer(4), V::Integer(3), V::Integer(FIREFOX_MARCH), V::Integer(FIREFOX_MARCH)]),
                ],
            ),
        ]);
        let entries = Firefox
            .parse(&[SourceFile::from_bytes(
                "C:\\Users\\ada\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\ab12.default-release\\places.sqlite",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("firefox_history", Firefox.fields(), &entries);
        assert_eq!(entries.len(), 3);

        // In the order they happened, not the order they are stored in.
        assert_eq!(entries[0]["visit_id"], 3);
        assert_eq!(entries[0]["profile"], "ab12.default-release");
        assert_eq!(entries[0]["visit_time"], MARCH_MS);
        assert_eq!(entries[0]["visit_type"], "typed");
        assert_eq!(entries[0]["typed"], true);
        assert_eq!(entries[0]["description"], "An example");
        assert_eq!(entries[0]["frecency"], 2000);

        assert_eq!(entries[1]["visit_type"], "download");
        assert_eq!(entries[1]["from_url"], "https://example.org/");
        assert_eq!(entries[1]["hidden"], true);
        assert_eq!(entries[1]["description"], Value::Null);

        let download = &entries[2];
        assert_eq!(download["record"], "download");
        assert_eq!(download["url"], "https://example.org/tool.zip");
        assert_eq!(
            download["file_uri"],
            "file:///C:/Users/ada/Downloads/my%20tool.zip"
        );
        assert_eq!(
            download["target_path"],
            "C:\\Users\\ada\\Downloads\\my tool.zip"
        );
        assert_eq!(download["download_state"], 1);
        assert_eq!(download["download_end_time"], 1_709_288_440_000i64);
        assert_eq!(download["download_size"], 700);
        assert_eq!(download["date_added"], MARCH_MS);
    }
}
