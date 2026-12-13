//! What Safari keeps beside its history, read into the same artifacts as
//! the other browsers' so that one question has one place to look.
//!
//! Cookies. Safari does not keep its cookies in a database but in a file
//! of its own, `Cookies.binarycookies`:
//!
//!   "cook", the number of pages, the size of each page (big-endian),
//!   then the pages. A page begins 0x00000100 and gives, little-endian,
//!   how many cookies it holds and where in the page each begins. A
//!   cookie gives its size, its flags, where in it the host, the name,
//!   the path and the value begin, and when it expires and was made, as
//!   seconds since 2001. The four texts follow, each ended by a zero.
//!
//! The value of a cookie is kept in the clear.
//!
//! Bookmarks and the reading list are one property list,
//! `Bookmarks.plist`: a tree of lists and leaves under Safari's own top
//! folders.
//!
//! Tabs. `RecentlyClosedTabs.plist` holds the tabs and windows Safari
//! offers to reopen, and `LastSession.plist`, where Safari still writes
//! it, the windows as they last were. `SafariTabs.db` holds the tabs of
//! each tab group, in a table named `bookmarks` whose folders are the
//! groups. `CloudTabs.db` holds the tabs open on the person's other
//! devices, as iCloud gave them.
//!
//! Extensions are listed in `Extensions.plist`, one for those that come
//! inside an application and one for web extensions, each named by its
//! identifier and its developer's team.
//!
//! Site pictures are in `favicons.db`, and the sites of the start page in
//! `TopSites.plist`.

use std::collections::HashMap;

use serde_json::{json, Map, Value};

use crate::browser_data::{begin, browser_of};
use crate::plist::{mac_time, Plist};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::SourceFile;

type New<'a> = &'a dyn Fn() -> Map<String, Value>;

/// Whether a file is one of Safari's.
pub(crate) fn is_safari(source: &SourceFile) -> bool {
    browser_of(&source.original_path) == Some("safari")
}

/// A file's name, in small letters.
pub(crate) fn name_of(source: &SourceFile) -> String {
    source
        .original_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// A time kept as a number of seconds. Safari counts most from 2001 and
/// some from 1970; a count from 2001 does not reach this size until 2039,
/// and one from 1970 passed it in 2008.
fn seconds(value: f64) -> Option<i64> {
    if !value.is_finite() || value <= 0.0 {
        None
    } else if value < 1.2e9 {
        mac_time(value)
    } else {
        Some((value * 1000.0) as i64)
    }
}

fn real(row: &Row<'_>, column: &str) -> Option<f64> {
    match row.cell(column)? {
        Cell::Real(value) => Some(*value),
        Cell::Integer(value) => Some(*value as f64),
        _ => None,
    }
}

fn some(text: Option<&str>) -> Option<&str> {
    text.filter(|text| !text.is_empty())
}

// -------------------------------------------------------------- bookmarks

/// Safari's own top folders, as the other browsers' are named.
fn root_of(title: &str) -> Option<&'static str> {
    match title {
        "BookmarksBar" => Some("bookmark_bar"),
        "BookmarksMenu" => Some("menu"),
        "com.apple.ReadingList" => Some("reading_list"),
        _ => None,
    }
}

struct Place<'a> {
    root: Option<&'static str>,
    folders: &'a [String],
    position: Option<usize>,
}

fn bookmark_node(
    node: &Plist,
    place: &Place<'_>,
    depth: usize,
    new: New<'_>,
    out: &mut Vec<Value>,
) {
    // Nothing Safari writes is nested this deep; deeper is damage.
    if depth > 64 {
        return;
    }
    let kind = node.get("WebBookmarkType").and_then(Plist::text);
    let title = node.get("Title").and_then(Plist::text).unwrap_or_default();
    let mut entry = new();
    entry.insert("position".into(), json!(place.position));
    entry.insert(
        "guid".into(),
        json!(node.get("WebBookmarkUUID").and_then(Plist::text)),
    );
    match kind {
        Some("WebBookmarkTypeList") => {
            let top = if depth == 1 { root_of(title) } else { None };
            let root = top.or(place.root);
            let mut within = place.folders.to_vec();
            // The file itself is a list with no name, and Safari's own
            // folders are given as the root and not as a folder's name.
            if depth > 0 {
                entry.insert("record".into(), json!("folder"));
                entry.insert("root".into(), json!(root));
                entry.insert(
                    "folder".into(),
                    json!(some(Some(&place.folders.join(" / ")))),
                );
                entry.insert("name".into(), json!(title));
                out.push(Value::Object(entry));
                if top.is_none() {
                    within.push(title.to_string());
                }
            }
            let children = node.get("Children").map(Plist::list).unwrap_or_default();
            for (index, child) in children.iter().enumerate() {
                let inside = Place {
                    root,
                    folders: &within,
                    position: Some(index),
                };
                bookmark_node(child, &inside, depth + 1, new, out);
            }
        }
        Some("WebBookmarkTypeLeaf") => {
            let name = node
                .get("URIDictionary")
                .and_then(|uri| uri.get("title"))
                .and_then(Plist::text);
            let list = node.get("ReadingList");
            let time = |key: &str| list.and_then(|list| list.get(key)).and_then(Plist::time);
            entry.insert("record".into(), json!("bookmark"));
            entry.insert("root".into(), json!(place.root));
            entry.insert(
                "folder".into(),
                json!(some(Some(&place.folders.join(" / ")))),
            );
            entry.insert("name".into(), json!(name));
            entry.insert(
                "url".into(),
                json!(node.get("URLString").and_then(Plist::text)),
            );
            entry.insert("date_added".into(), json!(time("DateAdded")));
            entry.insert("date_last_used".into(), json!(time("DateLastViewed")));
            out.push(Value::Object(entry));
        }
        // A stand-in for the history, which is not a bookmark.
        _ => {}
    }
}

/// The bookmarks and the reading list of `Bookmarks.plist`.
pub(crate) fn bookmarks(bytes: &[u8], new: New<'_>, out: &mut Vec<Value>) -> Result<(), String> {
    let top = crate::plist::read(bytes)?;
    if top.get("Children").is_none() {
        return Err("not Safari's file of bookmarks".into());
    }
    let place = Place {
        root: None,
        folders: &[],
        position: None,
    };
    bookmark_node(&top, &place, 0, new, out);
    Ok(())
}

// ------------------------------------------------------------------- tabs

/// The profile a tab says it is of, where it is not the first.
fn profile_named(state: &Plist, entry: &mut Map<String, Value>) {
    match state.get("ProfileUUID").and_then(Plist::text) {
        None | Some("" | "DefaultProfile") => {}
        Some(profile) => {
            entry.insert("profile".into(), json!(profile));
        }
    }
}

fn tab_state(tab: &Plist, window: Option<&Plist>, kind: &str, new: New<'_>, out: &mut Vec<Value>) {
    let text = |key: &str| tab.get(key).and_then(Plist::text);
    let mut entry = new();
    profile_named(tab, &mut entry);
    entry.insert("kind".into(), json!(kind));
    entry.insert("window_id".into(), json!(text("WindowUUID")));
    entry.insert("tab_id".into(), json!(text("TabUUID")));
    entry.insert(
        "tab_position".into(),
        json!(tab.get("TabIndex").and_then(Plist::integer)),
    );
    entry.insert(
        "tab_last_active".into(),
        json!(tab.get("LastVisitTime").and_then(Plist::time)),
    );
    entry.insert("url".into(), json!(text("TabURL")));
    entry.insert("title".into(), json!(text("TabTitle")));
    entry.insert("current".into(), json!(true));
    if kind != "open" {
        entry.insert(
            "tab_closed".into(),
            json!(tab.get("DateClosed").and_then(Plist::time)),
        );
    }
    if let Some(window) = window {
        if entry["window_id"].is_null() {
            let id = window.get("WindowUUID").and_then(Plist::text);
            entry.insert("window_id".into(), json!(id));
        }
        if kind == "closed_window" {
            entry.insert(
                "window_closed".into(),
                json!(window.get("DateClosed").and_then(Plist::time)),
            );
        }
        entry.insert(
            "private".into(),
            json!(window.get("IsPrivateWindow").and_then(Plist::boolean)),
        );
    }
    out.push(Value::Object(entry));
}

/// The tabs of `RecentlyClosedTabs.plist` or `LastSession.plist`.
pub(crate) fn tab_list(bytes: &[u8], new: New<'_>, out: &mut Vec<Value>) -> Result<(), String> {
    let top = crate::plist::read(bytes)?;
    let closed = top.get("ClosedTabOrWindowPersistentStates");
    let last = top.get("SessionWindows");
    if closed.is_none() && last.is_none() {
        return Err("not one of Safari's lists of tabs".into());
    }
    for item in closed.map(Plist::list).unwrap_or_default() {
        let Some(state) = item.get("PersistentState") else {
            continue;
        };
        match state.get("TabStates") {
            Some(tabs) => {
                for tab in tabs.list() {
                    tab_state(tab, Some(state), "closed_window", new, out);
                }
            }
            None => tab_state(state, None, "closed_tab", new, out),
        }
    }
    for window in last.map(Plist::list).unwrap_or_default() {
        for tab in window.get("TabStates").map(Plist::list).unwrap_or_default() {
            tab_state(tab, Some(window), "open", new, out);
        }
    }
    Ok(())
}

/// One row of the table Safari keeps tabs and their groups in.
struct Held {
    parent: Option<i64>,
    title: Option<String>,
    url: Option<String>,
    uuid: Option<String>,
    order: Option<i64>,
    modified: Option<f64>,
    closed: Option<f64>,
}

/// The tabs of `SafariTabs.db`, `CloudTabs.db` or the older
/// `BrowserState.db`.
pub(crate) fn tab_database(
    database: &Database<'_>,
    new: New<'_>,
    out: &mut Vec<Value>,
) -> Result<(), String> {
    let mut known = false;
    if database.has_table("bookmarks") {
        known = true;
        let mut held: HashMap<i64, Held> = HashMap::new();
        let mut order = Vec::new();
        database.rows("bookmarks", &mut |_, row| {
            let Some(id) = row.integer("id") else {
                return Ok(());
            };
            order.push(id);
            held.insert(
                id,
                Held {
                    parent: row.integer("parent"),
                    title: row.text("title"),
                    url: row.text("url").filter(|url| !url.is_empty()),
                    uuid: row.text("external_uuid"),
                    order: row.integer("order_index"),
                    modified: real(row, "last_modified"),
                    closed: real(row, "date_closed"),
                },
            );
            Ok(())
        })?;
        for id in order {
            let tab = &held[&id];
            let Some(url) = &tab.url else {
                continue;
            };
            // The folder a tab is in is its group; Safari's own folders
            // say what kind of tab it is.
            let group = tab
                .parent
                .and_then(|parent| held.get(&parent))
                .and_then(|folder| folder.title.as_deref());
            let closed = tab.closed.and_then(seconds);
            let mut entry = new();
            entry.insert(
                "kind".into(),
                json!(if closed.is_some() || group == Some("recentlyClosed") {
                    "closed_tab"
                } else {
                    "open"
                }),
            );
            entry.insert("tab_group".into(), json!(some(group)));
            entry.insert(
                "pinned".into(),
                json!(matches!(group, Some("pinned" | "privatePinned"))),
            );
            entry.insert("private".into(), json!(group == Some("privatePinned")));
            entry.insert("tab_id".into(), json!(tab.uuid));
            entry.insert("tab_position".into(), json!(tab.order));
            entry.insert(
                "tab_last_active".into(),
                json!(tab.modified.and_then(seconds)),
            );
            entry.insert("tab_closed".into(), json!(closed));
            entry.insert("url".into(), json!(url));
            entry.insert("title".into(), json!(tab.title));
            entry.insert("current".into(), json!(true));
            out.push(Value::Object(entry));
        }
    }
    if database.has_table("cloud_tabs") {
        known = true;
        let mut devices: HashMap<String, String> = HashMap::new();
        if database.has_table("cloud_tab_devices") {
            database.rows("cloud_tab_devices", &mut |_, row| {
                if let (Some(id), Some(name)) = (row.text("device_uuid"), row.text("device_name")) {
                    devices.insert(id, name);
                }
                Ok(())
            })?;
        }
        database.rows("cloud_tabs", &mut |_, row| {
            let device = row.text("device_uuid");
            let mut entry = new();
            entry.insert("kind".into(), json!("other_device"));
            entry.insert(
                "device".into(),
                json!(device
                    .as_ref()
                    .and_then(|id| devices.get(id))
                    .or(device.as_ref())),
            );
            entry.insert("tab_id".into(), json!(row.text("tab_uuid")));
            entry.insert(
                "pinned".into(),
                json!(row.integer("is_pinned").map(|pinned| pinned != 0)),
            );
            entry.insert(
                "tab_last_active".into(),
                json!(real(row, "last_viewed_time").and_then(seconds)),
            );
            entry.insert("url".into(), json!(row.text("url")));
            entry.insert("title".into(), json!(row.text("title")));
            entry.insert("current".into(), json!(true));
            out.push(Value::Object(entry));
            Ok(())
        })?;
    }
    // What Safari kept its open tabs in before it had tab groups.
    if !known && database.has_table("tabs") {
        known = true;
        database.rows("tabs", &mut |_, row| {
            let mut entry = new();
            entry.insert("kind".into(), json!("open"));
            entry.insert("tab_id".into(), json!(row.text("uuid")));
            entry.insert("tab_position".into(), json!(row.integer("order_index")));
            entry.insert(
                "private".into(),
                json!(row.integer("private_browsing").map(|private| private != 0)),
            );
            entry.insert(
                "tab_last_active".into(),
                json!(real(row, "last_viewed_time").and_then(seconds)),
            );
            entry.insert("url".into(), json!(row.text("url")));
            entry.insert("title".into(), json!(row.text("title")));
            entry.insert("current".into(), json!(true));
            out.push(Value::Object(entry));
            Ok(())
        })?;
    }
    if known {
        Ok(())
    } else {
        Err("the database has none of Safari's tables of tabs".into())
    }
}

// ------------------------------------------------------------- extensions

/// The extensions of an `Extensions.plist`.
pub(crate) fn extensions(
    source: &SourceFile,
    bytes: &[u8],
    new: New<'_>,
    out: &mut Vec<Value>,
) -> Result<(), String> {
    let top = crate::plist::read(bytes)?;
    let path = source.original_path.to_ascii_lowercase();
    // What Safari took before extensions came inside applications: a
    // list of the files it had installed.
    if let Some(old) = top.get("Installed Extensions") {
        for item in old.list() {
            let text = |key: &str| item.get(key).and_then(Plist::text);
            let mut entry = new();
            entry.insert("kind".into(), json!("extension"));
            entry.insert("location".into(), json!("extension_file"));
            entry.insert("extension_id".into(), json!(text("Bundle Directory Name")));
            entry.insert("name".into(), json!(text("Archive File Name")));
            entry.insert(
                "enabled".into(),
                json!(item.get("Enabled").and_then(Plist::boolean)),
            );
            entry.insert("has_manifest".into(), json!(false));
            entry.insert("in_preferences".into(), json!(true));
            out.push(Value::Object(entry));
        }
        return Ok(());
    }
    let location = if path.contains("webextensions") {
        "web_extension"
    } else {
        "app_extension"
    };
    for (key, item) in top.pairs() {
        if item.pairs().is_empty() && item.get("Enabled").is_none() {
            continue;
        }
        // The identifier, then the developer's team between brackets.
        let (id, team) = match key.rsplit_once(" (") {
            Some((id, team)) => (id, team.strip_suffix(')')),
            None => (key.as_str(), None),
        };
        let access = item.get("WebsiteAccess");
        let mut may: Vec<String> = Vec::new();
        if let Some(level) = access.and_then(|a| a.get("Level")).and_then(Plist::text) {
            may.push(format!("website access: {}", level.to_ascii_lowercase()));
        }
        if access
            .and_then(|a| a.get("Has Injected Content"))
            .and_then(Plist::boolean)
            == Some(true)
        {
            may.push("injects content".into());
        }
        for named in item
            .get("Permissions")
            .map(Plist::texts)
            .unwrap_or_default()
        {
            may.push(named.to_string());
        }
        let mut sites: Vec<String> = access
            .and_then(|a| a.get("Allowed Domains"))
            .map(Plist::texts)
            .unwrap_or_default()
            .iter()
            .map(|site| site.to_string())
            .collect();
        for (site, _) in item
            .get("GrantedPermissionOrigins")
            .map(Plist::pairs)
            .unwrap_or_default()
        {
            sites.push(site.clone());
        }
        let mut entry = new();
        entry.insert("kind".into(), json!("extension"));
        entry.insert("location".into(), json!(location));
        entry.insert("extension_id".into(), json!(id));
        entry.insert("author".into(), json!(team));
        entry.insert("permissions".into(), json!(may));
        entry.insert("host_permissions".into(), json!(sites));
        entry.insert(
            "enabled".into(),
            json!(item.get("Enabled").and_then(Plist::boolean)),
        );
        entry.insert(
            "install_time".into(),
            json!(item.get("AddedDate").and_then(Plist::time)),
        );
        entry.insert(
            "update_time".into(),
            json!(item.get("EnabledModificationDate").and_then(Plist::time)),
        );
        entry.insert(
            "extension_path".into(),
            json!(item.get("LastSeenBaseURI").and_then(Plist::text)),
        );
        entry.insert("has_manifest".into(), json!(false));
        entry.insert("in_preferences".into(), json!(true));
        out.push(Value::Object(entry));
    }
    Ok(())
}

// ---------------------------------------------------------- site pictures

/// Whether a database is Safari's of site pictures.
pub(crate) fn has_favicons(database: &Database<'_>) -> bool {
    database.has_table("icon_info") && database.has_table("page_url")
}

/// The site pictures of `favicons.db`.
pub(crate) fn favicons(
    database: &Database<'_>,
    new: New<'_>,
    out: &mut Vec<Value>,
) -> Result<(), String> {
    struct Icon {
        url: Option<String>,
        fetched: Option<i64>,
        sizes: Option<String>,
        shown: bool,
    }
    let mut icons: HashMap<String, Icon> = HashMap::new();
    let mut order = Vec::new();
    database.rows("icon_info", &mut |_, row| {
        let Some(uuid) = row.text("uuid") else {
            return Ok(());
        };
        let sizes = match (row.integer("width"), row.integer("height")) {
            (Some(width), Some(height)) if width > 0 && height > 0 => {
                Some(format!("{width}x{height}"))
            }
            _ => None,
        };
        order.push(uuid.clone());
        icons.insert(
            uuid,
            Icon {
                url: row.text("url"),
                fetched: real(row, "timestamp").and_then(seconds),
                sizes,
                shown: false,
            },
        );
        Ok(())
    })?;
    let picture = |entry: &mut Map<String, Value>, icon: &Icon| {
        entry.insert("icon_type".into(), json!("favicon"));
        entry.insert("icon_url".into(), json!(icon.url));
        entry.insert("sizes".into(), json!(icon.sizes));
        entry.insert("icon_updated".into(), json!(icon.fetched));
    };
    database.rows("page_url", &mut |_, row| {
        let mut entry = new();
        entry.insert("page_url".into(), json!(row.text("url")));
        if let Some(icon) = row.text("uuid").and_then(|uuid| icons.get_mut(&uuid)) {
            icon.shown = true;
            picture(&mut entry, icon);
        }
        out.push(Value::Object(entry));
        Ok(())
    })?;
    for uuid in order {
        let icon = &icons[&uuid];
        if !icon.shown {
            let mut entry = new();
            picture(&mut entry, icon);
            out.push(Value::Object(entry));
        }
    }
    // A picture Safari asked for and would not use still says the page
    // was opened.
    if database.has_table("rejected_resources") {
        database.rows("rejected_resources", &mut |_, row| {
            let mut entry = new();
            entry.insert("icon_type".into(), json!("rejected"));
            entry.insert("page_url".into(), json!(row.text("page_url")));
            entry.insert("icon_url".into(), json!(row.text("icon_url")));
            entry.insert(
                "icon_updated".into(),
                json!(real(row, "timestamp").and_then(seconds)),
            );
            out.push(Value::Object(entry));
            Ok(())
        })?;
    }
    Ok(())
}

// -------------------------------------------------------------- top sites

/// The sites of the start page, from `TopSites.plist`.
pub(crate) fn top_sites(bytes: &[u8], new: New<'_>, out: &mut Vec<Value>) -> Result<(), String> {
    let top = crate::plist::read(bytes)?;
    let Some(sites) = top.get("TopSites") else {
        return Err("not Safari's file of top sites".into());
    };
    for (rank, site) in sites.list().iter().enumerate() {
        // Those Safari put there itself say nothing of the person.
        let own = site.get("TopSiteIsBuiltIn").and_then(Plist::boolean) == Some(true);
        let mut entry = new();
        entry.insert(
            "record".into(),
            json!(if own { "top_site_built_in" } else { "top_site" }),
        );
        entry.insert(
            "url".into(),
            json!(site.get("TopSiteURLString").and_then(Plist::text)),
        );
        entry.insert(
            "title".into(),
            json!(site.get("TopSiteTitle").and_then(Plist::text)),
        );
        entry.insert("rank".into(), json!(rank));
        out.push(Value::Object(entry));
    }
    for url in top
        .get("BannedURLStrings")
        .map(Plist::texts)
        .unwrap_or_default()
    {
        let mut entry = new();
        entry.insert("record".into(), json!("top_site_removed"));
        entry.insert("url".into(), json!(url));
        out.push(Value::Object(entry));
    }
    Ok(())
}

fn u32_le(bytes: &[u8], at: usize) -> Option<usize> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?) as usize)
}

fn u32_be(bytes: &[u8], at: usize) -> Option<usize> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(raw.try_into().ok()?) as usize)
}

fn f64_le(bytes: &[u8], at: usize) -> Option<f64> {
    let raw = bytes.get(at..at.checked_add(8)?)?;
    Some(f64::from_le_bytes(raw.try_into().ok()?))
}

/// The text that begins at a place and ends at a zero.
fn text(bytes: &[u8], at: usize) -> Option<String> {
    let rest = bytes.get(at..)?;
    let end = rest.iter().position(|byte| *byte == 0)?;
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// Whether a file is Safari's file of cookies.
pub(crate) fn is_binary_cookies(source: &SourceFile) -> bool {
    source
        .original_path
        .to_ascii_lowercase()
        .ends_with(".binarycookies")
}

/// One cookie, from its bytes.
fn cookie(source: &SourceFile, fields: &[&str], bytes: &[u8]) -> Option<Value> {
    let flags = u32_le(bytes, 8)?;
    let place = |at: usize| u32_le(bytes, at).filter(|offset| *offset != 0);
    let time = |at: usize| f64_le(bytes, at).filter(|s| *s != 0.0).and_then(mac_time);
    let value = place(28).and_then(|at| text(bytes, at));
    let expires = time(40);
    let mut entry = begin(source, fields);
    entry.insert(
        "host".into(),
        json!(place(16).and_then(|at| text(bytes, at))),
    );
    entry.insert(
        "name".into(),
        json!(place(20).and_then(|at| text(bytes, at))),
    );
    entry.insert(
        "path".into(),
        json!(place(24).and_then(|at| text(bytes, at))),
    );
    entry.insert("encrypted".into(), json!(false));
    entry.insert(
        "value_size".into(),
        json!(value.as_ref().map_or(0, String::len)),
    );
    entry.insert("value".into(), json!(value));
    entry.insert("created".into(), json!(time(48)));
    entry.insert("expires".into(), json!(expires));
    entry.insert("has_expires".into(), json!(expires.is_some()));
    entry.insert("secure".into(), json!(flags & 0x1 != 0));
    entry.insert("http_only".into(), json!(flags & 0x4 != 0));
    Some(Value::Object(entry))
}

/// The cookies of one file. What cannot be read is said in an entry, and
/// what was read before it is kept.
pub(crate) fn binary_cookies(
    source: &SourceFile,
    fields: &[&str],
    bytes: &[u8],
    entries: &mut Vec<Value>,
) {
    let fail = |entries: &mut Vec<Value>, reason: String| {
        let mut entry = begin(source, fields);
        entry.insert("error".into(), json!(reason));
        entries.push(Value::Object(entry));
    };
    if !bytes.starts_with(b"cook") {
        return fail(entries, "not a file of Safari's cookies".to_string());
    }
    let pages = u32_be(bytes, 4).unwrap_or(0);
    // More pages than the file could hold the sizes of is damage.
    if pages > bytes.len() / 4 {
        return fail(
            entries,
            "the file says it has more pages than it could hold".to_string(),
        );
    }
    let mut at = 8 + pages * 4;
    for index in 0..pages {
        let Some(size) = u32_be(bytes, 8 + index * 4) else {
            return fail(entries, "the list of pages is cut short".to_string());
        };
        let Some(page) = at.checked_add(size).and_then(|end| bytes.get(at..end)) else {
            return fail(entries, format!("page {} is cut short", index + 1));
        };
        at += size;
        if u32_be(page, 0) != Some(0x100) {
            fail(
                entries,
                format!("page {} does not begin as a page does", index + 1),
            );
            continue;
        }
        let count = u32_le(page, 4).unwrap_or(0).min(page.len() / 4);
        for number in 0..count {
            let read = u32_le(page, 8 + number * 4).and_then(|start| {
                let size = u32_le(page, start)?;
                let end = start.checked_add(size)?;
                cookie(source, fields, page.get(start..end)?)
            });
            match read {
                Some(entry) => entries.push(entry),
                None => fail(
                    entries,
                    format!(
                        "cookie {} of page {} could not be read",
                        number + 1,
                        index + 1
                    ),
                ),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod build {
    /// One cookie as Safari writes it.
    pub(crate) fn cookie(
        host: &str,
        name: &str,
        path: &str,
        value: &str,
        flags: u32,
        expires: f64,
        created: f64,
    ) -> Vec<u8> {
        let mut texts = Vec::new();
        let mut places = Vec::new();
        for text in [host, name, path, value] {
            places.push(56 + texts.len() as u32);
            texts.extend(text.bytes());
            texts.push(0);
        }
        let mut out = Vec::new();
        out.extend((56 + texts.len() as u32).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(flags.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        for place in places {
            out.extend(place.to_le_bytes());
        }
        out.extend([0u8; 8]);
        out.extend(expires.to_le_bytes());
        out.extend(created.to_le_bytes());
        out.extend(texts);
        out
    }

    /// A file of pages, each a list of cookies.
    pub(crate) fn file(pages: &[Vec<Vec<u8>>]) -> Vec<u8> {
        let built: Vec<Vec<u8>> = pages
            .iter()
            .map(|cookies| {
                let mut page = 0x100u32.to_be_bytes().to_vec();
                page.extend((cookies.len() as u32).to_le_bytes());
                let mut start = 8 + cookies.len() as u32 * 4 + 4;
                for cookie in cookies {
                    page.extend(start.to_le_bytes());
                    start += cookie.len() as u32;
                }
                page.extend(0u32.to_le_bytes());
                for cookie in cookies {
                    page.extend(cookie);
                }
                page
            })
            .collect();
        let mut out = b"cook".to_vec();
        out.extend((built.len() as u32).to_be_bytes());
        for page in &built {
            out.extend((page.len() as u32).to_be_bytes());
        }
        for page in &built {
            out.extend(page);
        }
        out.extend([0u8; 8]);
        out
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use crate::plist::build::{binary, dict, text, texts};
    use crate::plist::Plist;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;
    use crate::{assert_declared_fields, Parser, SourceFile};

    const SAFARI: &str = "/Users/ada/Library/Safari";
    const HELD: &str = "/Users/ada/Library/Containers/com.apple.Safari/Data/Library/Safari";
    /// 2024-03-01 00:00:00 UTC.
    const MARCH_MS: i64 = 1_709_251_200_000;
    const MARCH_2001: f64 = 730_944_000.0;

    fn v(value: &str) -> V {
        V::Text(value.to_string())
    }

    fn find<'a>(entries: &'a [Value], field: &str, value: &str) -> &'a Value {
        entries
            .iter()
            .find(|entry| entry[field] == value)
            .unwrap_or_else(|| panic!("no entry with {field} {value}"))
    }

    #[test]
    fn bookmarks_and_the_reading_list_are_read_with_where_they_are() {
        let leaf = |title: &str, url: &str, extra: Vec<(&str, Plist)>| {
            let mut pairs = vec![
                ("WebBookmarkType", text("WebBookmarkTypeLeaf")),
                ("WebBookmarkUUID", text("AAAA-1")),
                ("URLString", text(url)),
                ("URIDictionary", dict(&[("title", text(title))])),
            ];
            pairs.extend(extra);
            dict(&pairs)
        };
        let list = |title: &str, children: Vec<Plist>| {
            dict(&[
                ("WebBookmarkType", text("WebBookmarkTypeList")),
                ("Title", text(title)),
                ("Children", Plist::List(children)),
            ])
        };
        let read = dict(&[
            ("DateAdded", Plist::Date(Some(MARCH_MS))),
            ("DateLastViewed", Plist::Date(Some(MARCH_MS + 60_000))),
        ]);
        let top = list(
            "",
            vec![
                dict(&[
                    ("WebBookmarkType", text("WebBookmarkTypeProxy")),
                    ("Title", text("History")),
                ]),
                list(
                    "BookmarksBar",
                    vec![
                        leaf("Example", "https://example.com/", vec![]),
                        list(
                            "Work",
                            vec![leaf("Tracker", "https://tracker.example.org/", vec![])],
                        ),
                    ],
                ),
                list("BookmarksMenu", vec![]),
                list(
                    "com.apple.ReadingList",
                    vec![leaf(
                        "Long read",
                        "https://news.example.net/a",
                        vec![("ReadingList", read)],
                    )],
                ),
            ],
        );
        let entries = crate::bookmarks::BrowserBookmarks
            .parse(&[
                SourceFile::from_bytes(format!("{SAFARI}/Bookmarks.plist"), binary(&top)),
                SourceFile::from_bytes(
                    format!("{HELD}/Profiles/0A1B-22/Bookmarks.plist"),
                    b"nonsense".to_vec(),
                ),
            ])
            .unwrap();
        assert_declared_fields(
            "browser_bookmarks",
            crate::bookmarks::BrowserBookmarks.fields(),
            &entries,
        );
        // Three of Safari's folders, one of the person's, three bookmarks
        // and a file that could not be read; the history's stand-in is
        // not one.
        assert_eq!(entries.len(), 8);
        let bar = find(&entries, "name", "BookmarksBar");
        assert_eq!(bar["record"], "folder");
        assert_eq!(bar["root"], "bookmark_bar");
        assert_eq!(bar["browser"], "safari");
        assert_eq!(bar["profile"], "Default");
        assert_eq!(bar["username"], "ada");
        let first = find(&entries, "name", "Example");
        assert_eq!(first["record"], "bookmark");
        assert_eq!(first["root"], "bookmark_bar");
        assert_eq!(first["folder"], Value::Null);
        assert_eq!(first["position"], 0);
        assert_eq!(first["url"], "https://example.com/");
        assert_eq!(first["guid"], "AAAA-1");
        assert_eq!(first["date_added"], Value::Null);
        let work = find(&entries, "name", "Work");
        assert_eq!(work["record"], "folder");
        assert_eq!(work["position"], 1);
        let inner = find(&entries, "name", "Tracker");
        assert_eq!(inner["folder"], "Work");
        assert_eq!(inner["root"], "bookmark_bar");
        let later = find(&entries, "name", "Long read");
        assert_eq!(later["root"], "reading_list");
        assert_eq!(later["date_added"], MARCH_MS);
        assert_eq!(later["date_last_used"], MARCH_MS + 60_000);
        let bad = entries.last().unwrap();
        assert_eq!(bad["profile"], "0A1B-22");
        assert!(bad["error"].is_string());
    }

    #[test]
    fn closed_tabs_tab_groups_and_tabs_of_other_devices_are_read() {
        let tab = |id: &str, url: &str, index: i64, profile: &str| {
            dict(&[
                ("TabUUID", text(id)),
                ("WindowUUID", text("W-1")),
                ("TabURL", text(url)),
                ("TabTitle", text("A page")),
                ("TabIndex", Plist::Integer(index)),
                ("ProfileUUID", text(profile)),
                ("LastVisitTime", Plist::Date(Some(MARCH_MS))),
                ("DateClosed", Plist::Date(Some(MARCH_MS + 1000))),
            ])
        };
        let closed = dict(&[(
            "ClosedTabOrWindowPersistentStates",
            Plist::List(vec![
                dict(&[
                    ("PersistentStateType", Plist::Integer(0)),
                    (
                        "PersistentState",
                        tab("T-1", "https://example.com/one", 3, "DefaultProfile"),
                    ),
                ]),
                dict(&[
                    ("PersistentStateType", Plist::Integer(1)),
                    (
                        "PersistentState",
                        dict(&[
                            ("WindowUUID", text("W-1")),
                            ("IsPrivateWindow", Plist::Bool(false)),
                            ("DateClosed", Plist::Date(Some(MARCH_MS + 5000))),
                            (
                                "TabStates",
                                Plist::List(vec![
                                    tab("T-2", "https://example.org/two", 0, "DefaultProfile"),
                                    tab("T-3", "https://example.net/three", 1, "9F8E-77"),
                                ]),
                            ),
                        ]),
                    ),
                ]),
            ]),
        )]);
        let last = dict(&[(
            "SessionWindows",
            Plist::List(vec![dict(&[
                ("IsPrivateWindow", Plist::Bool(true)),
                (
                    "TabStates",
                    Plist::List(vec![tab("T-9", "https://example.com/nine", 0, "")]),
                ),
            ])]),
        )]);
        const TABS: &str = "CREATE TABLE bookmarks(id INTEGER PRIMARY KEY,parent INTEGER,type INTEGER,title TEXT,url TEXT,order_index INTEGER,external_uuid TEXT,last_modified REAL,date_closed REAL)";
        let row = |id: i64, parent: V, title: &str, url: V, order: i64, closed: V| {
            (
                id,
                vec![
                    V::Null,
                    parent,
                    V::Integer(i64::from(url == V::Null)),
                    v(title),
                    url,
                    V::Integer(order),
                    v(&format!("U-{id}")),
                    V::Real(MARCH_2001),
                    closed,
                ],
            )
        };
        let groups = database(&[(
            "bookmarks",
            TABS,
            vec![
                row(1, V::Null, "Root", V::Null, 0, V::Null),
                row(2, V::Integer(1), "pinned", V::Null, 0, V::Null),
                row(3, V::Integer(1), "Reading", V::Null, 1, V::Null),
                row(4, V::Integer(1), "recentlyClosed", V::Null, 2, V::Null),
                row(
                    5,
                    V::Integer(2),
                    "Mail",
                    v("https://mail.example.com/"),
                    0,
                    V::Null,
                ),
                row(
                    6,
                    V::Integer(3),
                    "Paper",
                    v("https://papers.example.org/1"),
                    4,
                    V::Null,
                ),
                row(
                    7,
                    V::Integer(4),
                    "Gone",
                    v("https://gone.example.net/"),
                    0,
                    V::Real(MARCH_2001 + 30.0),
                ),
            ],
        )]);
        let cloud = database(&[
            (
                "cloud_tab_devices",
                "CREATE TABLE cloud_tab_devices(device_uuid TEXT PRIMARY KEY,device_name TEXT)",
                vec![(1, vec![v("D-1"), v("Ada's phone")])],
            ),
            (
                "cloud_tabs",
                "CREATE TABLE cloud_tabs(tab_uuid TEXT PRIMARY KEY,device_uuid TEXT,title TEXT,url TEXT,is_pinned BOOLEAN,last_viewed_time REAL)",
                vec![(
                    1,
                    vec![
                        v("C-1"),
                        v("D-1"),
                        v("Elsewhere"),
                        v("https://elsewhere.example.com/"),
                        V::Integer(1),
                        // Counted from 1970.
                        V::Real(1_709_251_200.0),
                    ],
                )],
            ),
        ]);
        let other = database(&[(
            "other",
            "CREATE TABLE other(a TEXT)",
            vec![(1, vec![v("x")])],
        )]);
        let entries = crate::sessions::BrowserSessions
            .parse(&[
                SourceFile::from_bytes(
                    format!("{SAFARI}/RecentlyClosedTabs.plist"),
                    binary(&closed),
                ),
                SourceFile::from_bytes(format!("{SAFARI}/LastSession.plist"), binary(&last)),
                SourceFile::from_bytes(format!("{HELD}/SafariTabs.db"), groups),
                SourceFile::from_bytes(format!("{HELD}/CloudTabs.db"), cloud),
                SourceFile::from_bytes(format!("{SAFARI}/BrowserState.db"), other),
            ])
            .unwrap();
        assert_declared_fields(
            "browser_sessions",
            crate::sessions::BrowserSessions.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 9);

        let one = find(&entries, "tab_id", "T-1");
        assert_eq!(one["kind"], "closed_tab");
        assert_eq!(one["browser"], "safari");
        assert_eq!(one["profile"], "Default");
        assert_eq!(one["session_file"], "RecentlyClosedTabs.plist");
        assert_eq!(one["url"], "https://example.com/one");
        assert_eq!(one["title"], "A page");
        assert_eq!(one["tab_position"], 3);
        assert_eq!(one["window_id"], "W-1");
        assert_eq!(one["tab_last_active"], MARCH_MS);
        assert_eq!(one["tab_closed"], MARCH_MS + 1000);
        assert_eq!(one["window_closed"], Value::Null);
        assert_eq!(one["private"], Value::Null);

        let three = find(&entries, "tab_id", "T-3");
        assert_eq!(three["kind"], "closed_window");
        assert_eq!(three["profile"], "9F8E-77");
        assert_eq!(three["window_closed"], MARCH_MS + 5000);
        assert_eq!(three["private"], false);

        let nine = find(&entries, "tab_id", "T-9");
        assert_eq!(nine["kind"], "open");
        assert_eq!(nine["private"], true);
        assert_eq!(nine["tab_closed"], Value::Null);

        let mail = find(&entries, "title", "Mail");
        assert_eq!(mail["kind"], "open");
        assert_eq!(mail["pinned"], true);
        assert_eq!(mail["tab_group"], "pinned");
        assert_eq!(mail["tab_id"], "U-5");
        assert_eq!(mail["tab_last_active"], MARCH_MS);
        let paper = find(&entries, "title", "Paper");
        assert_eq!(paper["tab_group"], "Reading");
        assert_eq!(paper["pinned"], false);
        assert_eq!(paper["tab_position"], 4);
        let gone = find(&entries, "title", "Gone");
        assert_eq!(gone["kind"], "closed_tab");
        assert_eq!(gone["tab_closed"], MARCH_MS + 30_000);

        let far = find(&entries, "kind", "other_device");
        assert_eq!(far["device"], "Ada's phone");
        assert_eq!(far["url"], "https://elsewhere.example.com/");
        assert_eq!(far["pinned"], true);
        assert_eq!(far["tab_last_active"], MARCH_MS);

        let bad = entries.last().unwrap();
        assert_eq!(bad["session_file"], "BrowserState.db");
        assert!(bad["error"].is_string());
    }

    #[test]
    fn extensions_are_read_from_safaris_lists() {
        let list = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>com.example.Notes.Extension (AB12CD34EF)</key>
<dict>
  <key>AddedDate</key><date>2024-03-01T00:00:00Z</date>
  <key>Enabled</key><true/>
  <key>EnabledModificationDate</key><date>2024-03-01T00:01:00Z</date>
  <key>GrantedPermissionOrigins</key><dict><key>https://example.org/</key><date>2024-03-01T00:00:00Z</date></dict>
  <key>LastSeenBaseURI</key><string>safari-extension://0A1B/</string>
  <key>WebsiteAccess</key><dict>
    <key>Allowed Domains</key><array><string>example.com</string></array>
    <key>Has Injected Content</key><true/>
    <key>Level</key><string>Some</string>
  </dict>
</dict>
</dict></plist>"#;
        let old = dict(&[(
            "Installed Extensions",
            Plist::List(vec![dict(&[
                ("Archive File Name", text("Blocker.safariextz")),
                ("Bundle Directory Name", text("Blocker.safariextension")),
                ("Enabled", Plist::Bool(false)),
            ])]),
        )]);
        let entries = crate::browser_data::BrowserExtensions
            .parse(&[
                SourceFile::from_bytes(
                    format!("{HELD}/AppExtensions/Extensions.plist"),
                    list.to_vec(),
                ),
                SourceFile::from_bytes(
                    format!("{HELD}/WebExtensions/Extensions.plist"),
                    binary(&dict(&[])),
                ),
                SourceFile::from_bytes(
                    format!("{SAFARI}/Extensions/Extensions.plist"),
                    binary(&old),
                ),
                SourceFile::from_bytes(
                    format!("{HELD}/Profiles/0A1B-22/WebExtensions/Extensions.plist"),
                    b"{ old style }".to_vec(),
                ),
            ])
            .unwrap();
        assert_declared_fields(
            "browser_extensions",
            crate::browser_data::BrowserExtensions.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 3);
        let first = &entries[0];
        assert_eq!(first["browser"], "safari");
        assert_eq!(first["profile"], "Default");
        assert_eq!(first["extension_id"], "com.example.Notes.Extension");
        assert_eq!(first["author"], "AB12CD34EF");
        assert_eq!(first["location"], "app_extension");
        assert_eq!(first["enabled"], true);
        assert_eq!(first["install_time"], MARCH_MS);
        assert_eq!(first["update_time"], MARCH_MS + 60_000);
        assert_eq!(first["extension_path"], "safari-extension://0A1B/");
        assert_eq!(
            first["permissions"],
            serde_json::json!(["website access: some", "injects content"])
        );
        assert_eq!(
            first["host_permissions"],
            serde_json::json!(["example.com", "https://example.org/"])
        );
        assert_eq!(entries[1]["location"], "extension_file");
        assert_eq!(entries[1]["name"], "Blocker.safariextz");
        assert_eq!(entries[1]["enabled"], false);
        assert_eq!(entries[2]["profile"], "0A1B-22");
        assert!(entries[2]["error"].is_string());
    }

    #[test]
    fn site_pictures_and_top_sites_are_read() {
        let pictures = database(&[
            (
                "page_url",
                "CREATE TABLE page_url(url TEXT PRIMARY KEY,uuid TEXT)",
                vec![
                    (1, vec![v("https://example.com/page"), v("I-1")]),
                    (2, vec![v("https://example.com/lost"), v("I-0")]),
                ],
            ),
            (
                "icon_info",
                "CREATE TABLE icon_info(uuid TEXT PRIMARY KEY,url TEXT,timestamp REAL,width INTEGER,height INTEGER)",
                vec![
                    (
                        1,
                        vec![
                            v("I-1"),
                            v("https://example.com/favicon.ico"),
                            V::Real(MARCH_2001),
                            V::Integer(32),
                            V::Integer(32),
                        ],
                    ),
                    (
                        2,
                        vec![
                            v("I-2"),
                            v("https://example.org/icon.png"),
                            V::Real(MARCH_2001),
                            V::Integer(0),
                            V::Integer(0),
                        ],
                    ),
                ],
            ),
            (
                "rejected_resources",
                "CREATE TABLE rejected_resources(page_url TEXT,icon_url TEXT,timestamp REAL)",
                vec![(
                    1,
                    vec![
                        v("https://example.net/seen"),
                        v("https://example.net/x.ico"),
                        V::Real(MARCH_2001 + 1.0),
                    ],
                )],
            ),
        ]);
        let entries = crate::browser_traces::BrowserFavicons
            .parse(&[SourceFile::from_bytes(
                format!("{SAFARI}/Favicon Cache/favicons.db"),
                pictures,
            )])
            .unwrap();
        assert_declared_fields(
            "browser_favicons",
            crate::browser_traces::BrowserFavicons.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 4);
        let page = find(&entries, "page_url", "https://example.com/page");
        assert_eq!(page["browser"], "safari");
        assert_eq!(page["profile"], "Default");
        assert_eq!(page["icon_url"], "https://example.com/favicon.ico");
        assert_eq!(page["icon_type"], "favicon");
        assert_eq!(page["sizes"], "32x32");
        assert_eq!(page["icon_updated"], MARCH_MS);
        // A page whose picture is gone is still a page that was shown.
        let lost = find(&entries, "page_url", "https://example.com/lost");
        assert_eq!(lost["icon_url"], Value::Null);
        // A picture no page still listed was shown for.
        let alone = find(&entries, "icon_url", "https://example.org/icon.png");
        assert_eq!(alone["page_url"], Value::Null);
        assert_eq!(alone["sizes"], Value::Null);
        let refused = find(&entries, "icon_type", "rejected");
        assert_eq!(refused["page_url"], "https://example.net/seen");
        assert_eq!(refused["icon_updated"], MARCH_MS + 1000);

        let sites = dict(&[
            (
                "TopSites",
                Plist::List(vec![
                    dict(&[
                        ("TopSiteIsBuiltIn", Plist::Bool(true)),
                        ("TopSiteURLString", text("https://www.example.com/")),
                    ]),
                    dict(&[
                        ("TopSiteURLString", text("https://tracker.example.org/")),
                        ("TopSiteTitle", text("Tracker")),
                    ]),
                ]),
            ),
            ("BannedURLStrings", texts(&["https://ads.example.net/"])),
        ]);
        let entries = crate::browser_traces::BrowserSuggestions
            .parse(&[
                SourceFile::from_bytes(format!("{SAFARI}/TopSites.plist"), binary(&sites)),
                SourceFile::from_bytes(
                    format!("{HELD}/Profiles/0A1B-22/TopSites.plist"),
                    binary(&dict(&[])),
                ),
            ])
            .unwrap();
        assert_declared_fields(
            "browser_suggestions",
            crate::browser_traces::BrowserSuggestions.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["record"], "top_site_built_in");
        assert_eq!(entries[0]["browser"], "safari");
        assert_eq!(entries[1]["record"], "top_site");
        assert_eq!(entries[1]["title"], "Tracker");
        assert_eq!(entries[1]["rank"], 1);
        assert_eq!(entries[2]["record"], "top_site_removed");
        assert_eq!(entries[2]["url"], "https://ads.example.net/");
        assert_eq!(entries[3]["profile"], "0A1B-22");
        assert!(entries[3]["error"].is_string());
    }
}
