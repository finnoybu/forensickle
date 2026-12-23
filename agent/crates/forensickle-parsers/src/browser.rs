//! Browser history: where a user went on the web, what they searched for
//! and what they downloaded.
//!
//! Each browser keeps this in a SQLite database in the user's profile, one
//! for each browser profile. Chrome, Edge, Brave and Opera are the same
//! program underneath (Chromium) and keep the same database, `History`; Firefox
//! keeps `places.sqlite`, and Safari `History.db` (its downloads are in a
//! property list, which is not read here). Both record every visit to a page separately,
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
//! `safari_history` (macOS):
//!   source, username, user_sid
//!   profile             `Default`, or the folder of a Safari profile
//!   record              `visit`, `download` or `cleared`
//! for a visit (a page Safari knows and has no visit left for is one entry
//! with the visit's fields empty):
//!   item_id, url        the page
//!   domain_expansion    the site's name without `www` and the ending
//!   visit_count         visits to the page, as Safari counts them
//!   status_code         the server's answer to the last load, if kept
//!   visit_id, visit_time, title
//!   load_successful     false if the page did not load
//!   http_non_get        true if the page was the answer to a form
//!   synthesized         true if Safari made the visit up itself
//!   redirect_source, redirect_source_url
//!                       the visit that redirected to this one, and its page
//!   redirect_destination, redirect_destination_url
//!                       the visit this one redirected to, and its page
//!   origin              0 for a visit made in this Safari; another number
//!                       for one that came from another device by iCloud
//!   generation, attributes, score   as Safari keeps them
//! for history that was cleared (Safari notes what it removed, so that the
//! removal reaches the person's other devices):
//!   cleared_from, cleared_to   the span of time that was cleared; no
//!                       start where everything up to the end was
//!   url                 the one page removed, where Safari kept its address
//!   generation
//! for a download, from `Downloads.plist` beside the databases. Safari
//! keeps the list for a day, until the session ends or until the person
//! clears it, as its settings say, so a download not listed may still
//! have happened:
//!   download_id         Safari's own name for the download
//!   url                 where the file came from
//!   target_path         where it was saved, with `~` written out
//!   received_bytes, total_bytes
//!   start_time, end_time   when it was added to the list, and finished
//!   remove_when_done    true if Safari was to drop it from the list
//!   sandbox_identifier  as Safari keeps it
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
        // The databases are the same on macOS and Linux; only the folder
        // differs. Only the browsers with a Linux definition read there.
        match self.0 {
            "chrome_history" | "brave_history" | "opera_history" | "edge_history"
            | "vivaldi_history" => &[Platform::Windows, Platform::Macos, Platform::Linux],
            _ => &[Platform::Windows, Platform::Macos],
        }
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
        // The databases are the same on macOS and Linux; only the folder
        // differs.
        &[Platform::Windows, Platform::Macos, Platform::Linux]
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

pub struct Safari;

const SAFARI_FIELDS: [&str; 45] = [
    "source",
    "username",
    "user_sid",
    "profile",
    "record",
    "item_id",
    "url",
    "domain_expansion",
    "visit_count",
    "status_code",
    "visit_id",
    "visit_time",
    "title",
    "load_successful",
    "http_non_get",
    "synthesized",
    "redirect_source",
    "redirect_source_url",
    "redirect_destination",
    "redirect_destination_url",
    "origin",
    "generation",
    "attributes",
    "score",
    "cleared_from",
    "cleared_to",
    "download_id",
    "target_path",
    "received_bytes",
    "total_bytes",
    "start_time",
    "end_time",
    "remove_when_done",
    "sandbox_identifier",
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

/// Safari's times: seconds since the start of 2001, with a fraction.
pub(crate) fn safari_time(value: Option<&crate::sqlite::Value>) -> Option<i64> {
    let seconds = match value? {
        crate::sqlite::Value::Real(seconds) => *seconds,
        crate::sqlite::Value::Integer(seconds) => *seconds as f64,
        _ => return None,
    };
    // Nothing was kept in 2001, and a time that far out is not one.
    (seconds > 0.0 && seconds < 1.0e11)
        .then(|| crate::plist::mac_time(seconds))
        .flatten()
}

/// A visit as stored.
struct SafariVisit {
    id: i64,
    item: i64,
    time: Option<i64>,
    title: Option<String>,
    load_successful: Option<bool>,
    http_non_get: Option<bool>,
    synthesized: Option<bool>,
    redirect_source: Option<i64>,
    redirect_destination: Option<i64>,
    origin: Option<i64>,
    generation: Option<i64>,
    attributes: Option<i64>,
    score: Option<i64>,
}

struct SafariItem {
    url: Option<String>,
    domain_expansion: Option<String>,
    visit_count: Option<i64>,
    status_code: Option<i64>,
}

impl Safari {
    fn fields() -> &'static [&'static str] {
        &SAFARI_FIELDS
    }

    fn blank(source: &SourceFile, record: &str) -> Map<String, Value> {
        blank(source, Self::fields(), Some(record))
    }

    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        let flag = |row: &Row<'_>, column: &str| row.integer(column).map(|value| value != 0);
        let mut items: HashMap<i64, SafariItem> = HashMap::new();
        let mut order: Vec<i64> = Vec::new();
        database.rows("history_items", &mut |number, row| {
            let id = row.integer("id").unwrap_or(number);
            order.push(id);
            items.insert(
                id,
                SafariItem {
                    url: row.string("url"),
                    domain_expansion: row.text("domain_expansion"),
                    visit_count: row.integer("visit_count"),
                    status_code: row.integer("status_code"),
                },
            );
            Ok(())
        })?;
        let item_fields = |entry: &mut Map<String, Value>, id: i64| {
            entry.insert("item_id".into(), json!(id));
            if let Some(item) = items.get(&id) {
                entry.insert("url".into(), json!(item.url));
                entry.insert("domain_expansion".into(), json!(item.domain_expansion));
                entry.insert("visit_count".into(), json!(item.visit_count));
                entry.insert("status_code".into(), json!(item.status_code));
            }
        };

        let mut visits: Vec<SafariVisit> = Vec::new();
        if database.has_table("history_visits") {
            database.rows("history_visits", &mut |number, row| {
                let Some(item) = row.integer("history_item") else {
                    return Ok(());
                };
                visits.push(SafariVisit {
                    id: row.integer("id").unwrap_or(number),
                    item,
                    time: safari_time(row.cell("visit_time")),
                    title: row.string("title"),
                    load_successful: flag(row, "load_successful"),
                    http_non_get: flag(row, "http_non_get"),
                    synthesized: flag(row, "synthesized"),
                    redirect_source: row.integer("redirect_source"),
                    redirect_destination: row.integer("redirect_destination"),
                    origin: row.integer("origin"),
                    generation: row.integer("generation"),
                    attributes: row.integer("attributes"),
                    score: row.integer("score"),
                });
                Ok(())
            })?;
        }
        let item_of: HashMap<i64, i64> = visits.iter().map(|v| (v.id, v.item)).collect();
        let url_of = |visit: Option<i64>| {
            visit
                .and_then(|visit| item_of.get(&visit))
                .and_then(|item| items.get(item))
                .and_then(|item| item.url.clone())
        };
        visits.sort_by_key(|visit| (visit.time, visit.id));
        let mut visited: std::collections::HashSet<i64> = std::collections::HashSet::new();
        for visit in &visits {
            visited.insert(visit.item);
            let mut entry = Self::blank(source, "visit");
            item_fields(&mut entry, visit.item);
            entry.insert("visit_id".into(), json!(visit.id));
            entry.insert("visit_time".into(), json!(visit.time));
            entry.insert("title".into(), json!(visit.title));
            entry.insert("load_successful".into(), json!(visit.load_successful));
            entry.insert("http_non_get".into(), json!(visit.http_non_get));
            entry.insert("synthesized".into(), json!(visit.synthesized));
            entry.insert("redirect_source".into(), json!(visit.redirect_source));
            entry.insert(
                "redirect_source_url".into(),
                json!(url_of(visit.redirect_source)),
            );
            entry.insert(
                "redirect_destination".into(),
                json!(visit.redirect_destination),
            );
            entry.insert(
                "redirect_destination_url".into(),
                json!(url_of(visit.redirect_destination)),
            );
            entry.insert("origin".into(), json!(visit.origin));
            entry.insert("generation".into(), json!(visit.generation));
            entry.insert("attributes".into(), json!(visit.attributes));
            entry.insert("score".into(), json!(visit.score));
            entries.push(Value::Object(entry));
        }
        // A page with no visit left is still a page the person went to.
        for id in order.iter().filter(|id| !visited.contains(id)) {
            let mut entry = Self::blank(source, "visit");
            item_fields(&mut entry, *id);
            entries.push(Value::Object(entry));
        }

        if database.has_table("history_tombstones") {
            database.rows("history_tombstones", &mut |_, row| {
                let mut entry = Self::blank(source, "cleared");
                entry.insert(
                    "cleared_from".into(),
                    json!(safari_time(row.cell("start_time"))),
                );
                entry.insert(
                    "cleared_to".into(),
                    json!(safari_time(row.cell("end_time"))),
                );
                // Kept as text where it is one; newer versions keep only a
                // digest of the address, which names no page.
                entry.insert("url".into(), json!(row.text("url")));
                entry.insert("generation".into(), json!(row.integer("generation")));
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        Ok(())
    }
}

impl Safari {
    /// The downloads Safari lists in `Downloads.plist`.
    fn downloads(source: &SourceFile, entries: &mut Vec<Value>) -> Result<(), ParseError> {
        use crate::plist::Plist;
        let blank = |record: Option<&str>| {
            let mut entry = blank(source, Self::fields(), record);
            blank_on_disk(&mut entry);
            entry
        };
        let bytes = source.whole().map_err(|error| ParseError::Io {
            path: source.original_path.clone(),
            source: error,
        })?;
        let list = match crate::plist::read(&bytes) {
            Ok(list) => list,
            Err(reason) => {
                let mut entry = blank(None);
                entry.insert("error".into(), json!(reason));
                entries.push(Value::Object(entry));
                return Ok(());
            }
        };
        let home = username_from_path(&source.original_path).map(|name| format!("/Users/{name}"));
        for download in list.get("DownloadHistory").map_or(&[][..], Plist::list) {
            let text = |key: &str| download.get(key).and_then(Plist::text);
            // An older Safari wrote the path from the person's own folder.
            let path =
                text("DownloadEntryPath").map(|path| match (path.strip_prefix('~'), &home) {
                    (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
                        format!("{home}{rest}")
                    }
                    _ => path.to_string(),
                });
            let mut entry = blank(Some("download"));
            // Which profile it was downloaded in, where Safari says.
            match text("DownloadEntryProfileUUIDStringKey") {
                Some("DefaultProfile") | None => {}
                Some(profile) => {
                    entry.insert("profile".into(), json!(profile));
                }
            }
            entry.insert("download_id".into(), json!(text("DownloadEntryIdentifier")));
            entry.insert("url".into(), json!(text("DownloadEntryURL")));
            entry.insert("target_path".into(), json!(path));
            entry.insert(
                "received_bytes".into(),
                json!(download
                    .get("DownloadEntryProgressBytesSoFar")
                    .and_then(Plist::integer)),
            );
            entry.insert(
                "total_bytes".into(),
                json!(download
                    .get("DownloadEntryProgressTotalToLoad")
                    .and_then(Plist::integer)),
            );
            entry.insert(
                "start_time".into(),
                json!(download
                    .get("DownloadEntryDateAddedKey")
                    .and_then(Plist::time)),
            );
            entry.insert(
                "end_time".into(),
                json!(download
                    .get("DownloadEntryDateFinishedKey")
                    .and_then(Plist::time)),
            );
            entry.insert(
                "remove_when_done".into(),
                json!(download
                    .get("DownloadEntryRemoveWhenDoneKey")
                    .and_then(Plist::boolean)),
            );
            entry.insert(
                "sandbox_identifier".into(),
                json!(text("DownloadEntrySandboxIdentifier")),
            );
            entries.push(Value::Object(entry));
        }
        Ok(())
    }
}

impl Parser for Safari {
    fn artifact_id(&self) -> &'static str {
        "safari_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        Self::fields()
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // The list of downloads is a property list among the databases.
        let (lists, databases): (Vec<SourceFile>, Vec<SourceFile>) = sources
            .iter()
            .cloned()
            .partition(|source| source.original_path.ends_with(".plist"));
        let mut entries = each_database(&databases, Self::fields(), Self::read)?;
        for list in &lists {
            Self::downloads(list, &mut entries)?;
        }
        for entry in entries.iter_mut().filter_map(Value::as_object_mut) {
            // The database of the profile every Safari has is in the
            // `Safari` folder itself; the others are in folders of their own.
            if entry["profile"] == "Safari" {
                entry.insert("profile".into(), json!("Default"));
            }
        }
        Ok(entries)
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
        for id in [
            "chrome_history",
            "edge_history",
            "brave_history",
            "opera_history",
            "arc_history",
            "vivaldi_history",
            "firefox_history",
        ] {
            assert!(crate::lookup(id, Platform::Macos).is_some(), "{id}");
            let on_linux = [
                "chrome_history",
                "edge_history",
                "brave_history",
                "opera_history",
                "vivaldi_history",
                "firefox_history",
            ];
            assert_eq!(
                crate::lookup(id, Platform::Linux).is_some(),
                on_linux.contains(&id),
                "{id}"
            );
        }
        assert!(crate::lookup("safari_history", Platform::Macos).is_some());
        assert!(crate::lookup("safari_history", Platform::Windows).is_none());
    }

    #[test]
    fn safari_history_gives_visits_pages_without_one_and_what_was_cleared() {
        // 2024-03-01 10:00:30.5 UTC, as Safari counts it.
        let march = (MARCH_MS - 978_307_200_000) as f64 / 1000.0 + 0.5;
        let raw = database(&[
            (
                "history_items",
                "CREATE TABLE history_items (id INTEGER PRIMARY KEY AUTOINCREMENT,url TEXT NOT NULL UNIQUE,\
                 domain_expansion TEXT NULL,visit_count INTEGER NOT NULL,daily_visit_counts BLOB NOT NULL,\
                 weekly_visit_counts BLOB NULL,autocomplete_triggers BLOB NULL,\
                 should_recompute_derived_visit_counts INTEGER NOT NULL,visit_count_score INTEGER NOT NULL,\
                 status_code INTEGER NOT NULL DEFAULT 0)",
                vec![
                    (1, vec![V::Null, text("http://example.org/"), text("example"), V::Integer(1), V::Blob(vec![1]), V::Null, V::Null, V::Integer(0), V::Integer(100), V::Integer(301)]),
                    (2, vec![V::Null, text("https://example.org/"), text("example"), V::Integer(1), V::Blob(vec![1]), V::Null, V::Null, V::Integer(0), V::Integer(100), V::Integer(0)]),
                    (3, vec![V::Null, text("https://example.org/old"), V::Null, V::Integer(0), V::Blob(vec![0]), V::Null, V::Null, V::Integer(0), V::Integer(0), V::Integer(0)]),
                ],
            ),
            (
                "history_visits",
                "CREATE TABLE history_visits (id INTEGER PRIMARY KEY AUTOINCREMENT,history_item INTEGER NOT NULL REFERENCES history_items(id) ON DELETE CASCADE,\
                 visit_time REAL NOT NULL,title TEXT NULL,load_successful BOOLEAN NOT NULL DEFAULT 1,http_non_get BOOLEAN NOT NULL DEFAULT 0,\
                 synthesized BOOLEAN NOT NULL DEFAULT 0,redirect_source INTEGER NULL UNIQUE REFERENCES history_visits(id) ON DELETE CASCADE,\
                 redirect_destination INTEGER NULL UNIQUE REFERENCES history_visits(id) ON DELETE CASCADE,origin INTEGER NOT NULL DEFAULT 0,\
                 generation INTEGER NOT NULL DEFAULT 0,attributes INTEGER NOT NULL DEFAULT 0,score INTEGER NOT NULL DEFAULT 0)",
                vec![
                    // Stored after the visit it redirected from.
                    (8, vec![V::Null, V::Integer(2), V::Real(march + 1.0), text("Example"), V::Integer(1), V::Integer(0), V::Integer(0), V::Integer(7), V::Null, V::Integer(1), V::Integer(4), V::Integer(0), V::Integer(100)]),
                    (7, vec![V::Null, V::Integer(1), V::Real(march), V::Null, V::Integer(1), V::Integer(0), V::Integer(0), V::Null, V::Integer(8), V::Integer(0), V::Integer(4), V::Integer(1), V::Integer(100)]),
                ],
            ),
            (
                "history_tombstones",
                "CREATE TABLE history_tombstones (id INTEGER PRIMARY KEY AUTOINCREMENT,start_time REAL NOT NULL,end_time REAL NOT NULL,url TEXT,generation INTEGER NOT NULL DEFAULT 0)",
                vec![(1, vec![V::Null, V::Real(march - 3600.0), V::Real(march), V::Null, V::Integer(5)])],
            ),
        ]);
        let entries = Safari
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Safari/History.db",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("safari_history", Safari.fields(), &entries);
        assert_eq!(entries.len(), 4);

        // In the order they happened, not the order they are stored in.
        assert_eq!(entries[0]["record"], "visit");
        assert_eq!(entries[0]["visit_id"], 7);
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["profile"], "Default");
        assert_eq!(entries[0]["url"], "http://example.org/");
        assert_eq!(entries[0]["status_code"], 301);
        assert_eq!(entries[0]["visit_time"], MARCH_MS + 500);
        assert_eq!(entries[0]["title"], Value::Null);
        assert_eq!(entries[0]["redirect_destination"], 8);
        assert_eq!(
            entries[0]["redirect_destination_url"],
            "https://example.org/"
        );
        assert_eq!(entries[0]["origin"], 0);

        assert_eq!(entries[1]["visit_id"], 8);
        assert_eq!(entries[1]["title"], "Example");
        assert_eq!(entries[1]["load_successful"], true);
        assert_eq!(entries[1]["redirect_source_url"], "http://example.org/");
        assert_eq!(entries[1]["origin"], 1);
        assert_eq!(entries[1]["visit_time"], MARCH_MS + 1500);

        // A page Safari knows and has no visit left for.
        assert_eq!(entries[2]["record"], "visit");
        assert_eq!(entries[2]["url"], "https://example.org/old");
        assert_eq!(entries[2]["visit_id"], Value::Null);

        assert_eq!(entries[3]["record"], "cleared");
        assert_eq!(entries[3]["cleared_from"], MARCH_MS + 500 - 3_600_000);
        assert_eq!(entries[3]["cleared_to"], MARCH_MS + 500);
        assert_eq!(entries[3]["generation"], 5);

        // A Safari profile's database is in a folder of its own.
        let other = Safari
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Safari/Profiles/0A1B2C3D/History.db",
                b"not a database".to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("safari_history", Safari.fields(), &other);
        assert_eq!(other[0]["profile"], "0A1B2C3D");
        assert!(other[0]["error"].is_string());
    }

    #[test]
    fn safari_downloads_are_read_from_the_list_beside_the_databases() {
        use crate::plist::build::{binary, dict, text};
        use crate::plist::Plist;
        let list = binary(&dict(&[(
            "DownloadHistory",
            Plist::List(vec![
                dict(&[
                    ("DownloadEntryIdentifier", text("0A1B2C3D-0000")),
                    ("DownloadEntryURL", text("https://example.org/tool.zip")),
                    ("DownloadEntryPath", text("~/Downloads/tool.zip")),
                    ("DownloadEntryProgressBytesSoFar", Plist::Integer(4096)),
                    ("DownloadEntryProgressTotalToLoad", Plist::Integer(4096)),
                    ("DownloadEntryDateAddedKey", Plist::Date(Some(MARCH_MS))),
                    (
                        "DownloadEntryDateFinishedKey",
                        Plist::Date(Some(MARCH_MS + 2000)),
                    ),
                    ("DownloadEntryRemoveWhenDoneKey", Plist::Bool(false)),
                    ("DownloadEntryProfileUUIDStringKey", text("DefaultProfile")),
                ]),
                dict(&[
                    ("DownloadEntryPath", text("/Volumes/Work/notes.pdf")),
                    ("DownloadEntryProfileUUIDStringKey", text("0A1B2C3D")),
                ]),
            ]),
        )]));
        let entries = Safari
            .parse(&[
                SourceFile::from_bytes("/Users/ada/Library/Safari/Downloads.plist", list),
                SourceFile::from_bytes(
                    "/Users/ada/Library/Safari/Downloads.plist",
                    b"nothing".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("safari_history", Safari.fields(), &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["record"], "download");
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["profile"], "Default");
        assert_eq!(entries[0]["url"], "https://example.org/tool.zip");
        assert_eq!(entries[0]["target_path"], "/Users/ada/Downloads/tool.zip");
        assert_eq!(entries[0]["received_bytes"], 4096);
        assert_eq!(entries[0]["start_time"], MARCH_MS);
        assert_eq!(entries[0]["end_time"], MARCH_MS + 2000);
        assert_eq!(entries[0]["remove_when_done"], false);
        assert_eq!(entries[1]["profile"], "0A1B2C3D");
        assert_eq!(entries[1]["target_path"], "/Volumes/Work/notes.pdf");
        assert_eq!(entries[1]["url"], Value::Null);
        assert_eq!(entries[2]["record"], Value::Null);
        assert!(entries[2]["error"].is_string());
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
