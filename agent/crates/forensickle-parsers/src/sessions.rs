//! Browser sessions: the windows and tabs that were open, and the tabs
//! closed not long before.
//!
//! A browser keeps what it needs to put its windows back after a restart
//! or a crash. That record outlives the history: clearing the history
//! does not clear it, and it holds the pages of private windows no more
//! than the history does, but every ordinary tab with the pages gone
//! back and forward through in it.
//!
//! Chrome, Edge, Brave and Opera write two kinds of file into a
//! profile's `Sessions` folder. `Session_<time>` is a log of what
//! happened to the windows and tabs since the browser started at that
//! time; read through, it gives the windows as they last were.
//! `Tabs_<time>` is the same for the tabs the browser offers to reopen.
//! Each is the letters `SNSS`, a version, and commands one after another:
//! a length, a number saying which command, and its contents. The
//! command that matters most carries one page of one tab: its address,
//! title, how it was reached and when.
//!
//! Firefox writes one compressed JSON file, `sessionstore.jsonlz4`, and
//! copies of it in `sessionstore-backups`, with its open windows, their
//! tabs, and the tabs and windows closed lately.
//!
//! Safari keeps the tabs and windows it offers to reopen in
//! `RecentlyClosedTabs.plist`, the tabs of its tab groups in
//! `SafariTabs.db`, and the tabs open on the person's other devices, as
//! iCloud gave them, in `CloudTabs.db`. It gives the page a tab was
//! showing and not the pages gone through before it.
//!
//! One entry for each page of each tab. Entry fields:
//!   source, username, user_sid, browser, profile
//!   file_modified      when the file was last written, UTC epoch ms
//!   kind               `open`, `closed_tab` (a tab closed while its
//!                      window stayed, or one offered for reopening) or
//!                      `closed_window`; for Safari also `other_device`,
//!                      a tab open on another of the person's devices
//!   session_started    when the browser run the file belongs to began
//!   window_id, tab_id  the browser's own numbers; for Firefox, counted
//!                      from 1 in the order the file has them; for Safari,
//!                      its identifiers
//!   window_active      true for the window that was in front
//!   window_closed      when a closed window was closed
//!   tab_position       the tab's place in its window, from 0
//!   pinned             true for a pinned tab
//!   tab_last_active    when the tab was last the one shown
//!   tab_closed         when a closed tab was closed
//!   navigation_index   the page's place in the tab's back and forward
//!                      list, from 0
//!   current            true for the page the tab was showing
//!   url, title
//!   original_url       the address first asked for, where a redirect
//!                      led elsewhere
//!   referrer           the page that led here
//!   transition         how the page was reached: `link`, `typed`,
//!                      `auto_bookmark`, `auto_subframe`,
//!                      `manual_subframe`, `generated`, `auto_toplevel`,
//!                      `form_submit`, `reload`, `keyword`,
//!                      `keyword_generated`
//!   transition_qualifiers
//!                      what else the browser noted of it:
//!                      `forward_back`, `from_address_bar`, `home_page`,
//!                      `from_api`, `chain_start`, `chain_end`,
//!                      `client_redirect`, `server_redirect`
//!   visit_time         when the page was loaded, UTC epoch ms
//!   http_status        the status the server answered with
//!   has_post_data      true if the page was reached by sending a form
//!   page_state_size    bytes of what the browser kept of the page's own
//!                      state (scroll position, what was typed into its
//!                      forms); the state itself is in the file
//!   tab_group          for Safari, the group the tab is in; Safari's own
//!                      groups are `pinned`, `privatePinned` and
//!                      `recentlyClosed`
//!   private            for Safari, whether the tab or its window was a
//!                      private one, where it says
//!   device             for a tab on another device, the device's name
//!   error              why a file could not be read
//!
//! Firefox keeps no time, status or transition for a page, so those are
//! empty for it. A Chromium log is read as it stands: a page a later
//! command pruned from a tab's list is still given.

use std::collections::BTreeMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::bookmarks::{mozlz4, profile_of};
use crate::browser::chromium_time;
use crate::browser_data::browser_of;
use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::{ParseError, Parser, SourceFile};

pub struct BrowserSessions;

const FIELDS: [&str; 33] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "file_modified",
    "kind",
    "session_started",
    "window_id",
    "window_active",
    "window_closed",
    "tab_id",
    "tab_position",
    "pinned",
    "tab_last_active",
    "tab_closed",
    "navigation_index",
    "current",
    "url",
    "title",
    "original_url",
    "referrer",
    "transition",
    "transition_qualifiers",
    "visit_time",
    "http_status",
    "has_post_data",
    "page_state_size",
    "error",
    "session_file",
    "tab_group",
    "private",
    "device",
];

fn begin(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert("browser".into(), json!(browser_of(&source.original_path)));
    entry.insert("profile".into(), json!(profile_of(&source.original_path)));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert(
        "session_file".into(),
        json!(source.original_path.rsplit(['\\', '/']).next()),
    );
    entry
}

/// A reader over a command's contents, as Chromium packs them: numbers
/// little-endian, and text as a length and then the text, made up to a
/// multiple of four bytes.
struct Packed<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Packed<'a> {
    fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let found = self.data.get(self.at..end)?;
        self.at = end;
        Some(found)
    }
    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.bytes(4)?.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.bytes(8)?.try_into().ok()?))
    }
    fn counted(&mut self, unit: usize) -> Option<&'a [u8]> {
        let count = usize::try_from(self.i32()?).ok()?.checked_mul(unit)?;
        let found = self.bytes(count)?;
        // Made up to four bytes; the last text of a command may not be.
        self.at = (self.at + 3) & !3;
        Some(found)
    }
    fn text(&mut self) -> Option<String> {
        Some(String::from_utf8_lossy(self.counted(1)?).into_owned())
    }
    fn wide(&mut self) -> Option<String> {
        let units: Vec<u16> = self
            .counted(2)?
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    }
}

/// One page of a tab, as a navigation command carries it.
#[derive(Default, Clone)]
struct Page {
    url: String,
    title: String,
    state_size: usize,
    transition: Option<u32>,
    posted: Option<bool>,
    referrer: Option<String>,
    original: Option<String>,
    time: Option<i64>,
    status: Option<i32>,
}

/// Reads a navigation command: the tab, the page's place in it, and the
/// page. What an older version did not write is left empty.
fn navigation(contents: &[u8]) -> Option<(i32, i32, Page)> {
    // The contents begin with their own length.
    let length = u32::from_le_bytes(contents.get(..4)?.try_into().ok()?) as usize;
    let data = contents.get(4..)?;
    let mut packed = Packed {
        data: data.get(..length.min(data.len()))?,
        at: 0,
    };
    let tab = packed.i32()?;
    let index = packed.i32()?;
    let mut page = Page {
        url: packed.text()?,
        title: packed.wide()?,
        ..Page::default()
    };
    page.state_size = packed.counted(1)?.len();
    page.transition = packed.i32().map(|t| t as u32);
    let mut later = || {
        page.posted = Some(packed.i32()? & 1 != 0);
        page.referrer = Some(packed.text()?);
        // A referrer policy no longer used.
        packed.i32()?;
        page.original = Some(packed.text()?);
        // Whether the user agent was overridden.
        packed.i32()?;
        page.time = Some(packed.i64()?);
        // Search terms, no longer written.
        packed.wide()?;
        page.status = Some(packed.i32()?);
        Some(())
    };
    let _ = later();
    Some((tab, index, page))
}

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

/// What a Chromium log says of one tab.
#[derive(Default)]
struct Tab {
    window: Option<i32>,
    position: Option<i32>,
    selected: Option<i32>,
    pinned: Option<bool>,
    last_active: Option<i64>,
    closed: Option<i64>,
    pages: BTreeMap<i32, Page>,
}

/// The commands of a Chromium session file: which command, and its
/// contents. Stops where a length runs past the file.
fn commands(data: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut at = 8;
    std::iter::from_fn(move || {
        let size = u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize;
        if size == 0 {
            return None;
        }
        let whole = data.get(at + 2..at + 2 + size)?;
        at += 2 + size;
        Some((whole[0], &whole[1..]))
    })
}

fn pair(contents: &[u8]) -> Option<(i32, i32)> {
    let mut packed = Packed {
        data: contents,
        at: 0,
    };
    Some((packed.i32()?, packed.i32()?))
}

/// A number and, eight bytes in, a time: how a tab's last use and a
/// tab's or window's closing are written.
fn timed(contents: &[u8]) -> Option<(i32, i32, i64)> {
    let mut packed = Packed {
        data: contents,
        at: 0,
    };
    Some((packed.i32()?, packed.i32()?, packed.i64()?))
}

/// The time in a file's name: `Session_13440687329220957`.
fn named_time(source: &SourceFile) -> Option<i64> {
    let name = source.original_path.rsplit(['\\', '/']).next()?;
    let digits = name.rsplit('_').next()?;
    chromium_time(digits.parse().ok())
}

fn chromium(source: &SourceFile, data: &[u8], entries: &mut Vec<Value>) -> Result<(), String> {
    if data.get(..4) != Some(b"SNSS") {
        return Err("not a session file: it does not begin as one".into());
    }
    let name = source
        .original_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    // The two kinds of file number their commands differently.
    let reopen = name.starts_with("tabs_") || name.contains("tabs");
    let mut tabs: BTreeMap<i32, Tab> = BTreeMap::new();
    let mut closed_windows: BTreeMap<i32, i64> = BTreeMap::new();
    let mut active = None;
    for (command, contents) in commands(data) {
        match (reopen, command) {
            (false, 6) | (true, 1) => {
                if let Some((tab, index, page)) = navigation(contents) {
                    tabs.entry(tab).or_default().pages.insert(index, page);
                }
            }
            (false, 0) => {
                if let Some((window, tab)) = pair(contents) {
                    tabs.entry(tab).or_default().window = Some(window);
                }
            }
            (false, 2) => {
                if let Some((tab, position)) = pair(contents) {
                    tabs.entry(tab).or_default().position = Some(position);
                }
            }
            (false, 7) => {
                if let Some((tab, index)) = pair(contents) {
                    tabs.entry(tab).or_default().selected = Some(index);
                }
            }
            (false, 12) => {
                if let Some((tab, pinned)) = pair(contents) {
                    tabs.entry(tab).or_default().pinned = Some(pinned & 0xFF != 0);
                }
            }
            (false, 16) => {
                if let Some((tab, _, time)) = timed(contents) {
                    tabs.entry(tab).or_default().closed = Some(time);
                }
            }
            (false, 17) => {
                if let Some((window, _, time)) = timed(contents) {
                    closed_windows.insert(window, time);
                }
            }
            (false, 20) => active = pair(&[contents, &[0; 4]].concat()).map(|(window, _)| window),
            (false, 21) => {
                if let Some((tab, _, time)) = timed(contents) {
                    tabs.entry(tab).or_default().last_active = Some(time);
                }
            }
            // The page a closed tab was on, and when it was closed.
            (true, 4) => {
                if let Some((tab, index, time)) = timed(contents) {
                    let tab = tabs.entry(tab).or_default();
                    tab.selected = Some(index);
                    tab.closed = Some(time);
                }
            }
            _ => {}
        }
    }
    let started = named_time(source);
    for (id, tab) in &tabs {
        let window_closed = tab.window.and_then(|w| closed_windows.get(&w)).copied();
        for (index, page) in &tab.pages {
            let mut entry = begin(source);
            let kind = if window_closed.is_some() {
                "closed_window"
            } else if reopen || tab.closed.is_some() {
                "closed_tab"
            } else {
                "open"
            };
            entry.insert("kind".into(), json!(kind));
            entry.insert("session_started".into(), json!(started));
            entry.insert("window_id".into(), json!(tab.window));
            entry.insert(
                "window_active".into(),
                json!(tab
                    .window
                    .zip(active)
                    .map(|(window, active)| window == active)),
            );
            entry.insert("window_closed".into(), json!(chromium_time(window_closed)));
            entry.insert("tab_id".into(), json!(id));
            entry.insert("tab_position".into(), json!(tab.position));
            entry.insert("pinned".into(), json!(tab.pinned));
            entry.insert(
                "tab_last_active".into(),
                json!(chromium_time(tab.last_active)),
            );
            entry.insert("tab_closed".into(), json!(chromium_time(tab.closed)));
            entry.insert("navigation_index".into(), json!(index));
            entry.insert(
                "current".into(),
                json!(tab.selected.map(|selected| selected == *index)),
            );
            entry.insert("url".into(), json!(page.url));
            entry.insert("title".into(), json!(page.title));
            entry.insert(
                "original_url".into(),
                json!(page.original.as_ref().filter(|url| !url.is_empty())),
            );
            entry.insert(
                "referrer".into(),
                json!(page.referrer.as_ref().filter(|url| !url.is_empty())),
            );
            if let Some(transition) = page.transition {
                entry.insert(
                    "transition".into(),
                    json!(TRANSITIONS
                        .get((transition & 0xFF) as usize)
                        .map_or_else(|| format!("other_{}", transition & 0xFF), |t| t.to_string())),
                );
                let noted: Vec<&str> = QUALIFIERS
                    .iter()
                    .filter(|(bit, _)| transition & bit != 0)
                    .map(|(_, name)| *name)
                    .collect();
                entry.insert("transition_qualifiers".into(), json!(noted.join(", ")));
            }
            entry.insert("visit_time".into(), json!(chromium_time(page.time)));
            entry.insert("http_status".into(), json!(page.status));
            entry.insert("has_post_data".into(), json!(page.posted));
            entry.insert("page_state_size".into(), json!(page.state_size));
            entries.push(Value::Object(entry));
        }
    }
    Ok(())
}

/// Where a Firefox tab is, and what is known of it beyond its pages.
struct Seat<'a> {
    kind: &'a str,
    started: Option<i64>,
    window: usize,
    window_active: Option<bool>,
    window_closed: Option<i64>,
    position: Option<usize>,
    tab_closed: Option<i64>,
}

fn firefox_tab(
    source: &SourceFile,
    tab: &Value,
    seat: &Seat<'_>,
    number: usize,
    entries: &mut Vec<Value>,
) {
    let Some(pages) = tab["entries"].as_array() else {
        return;
    };
    // Firefox counts the page a tab is on from 1.
    let selected = tab["index"].as_i64();
    for (index, page) in pages.iter().enumerate() {
        let mut entry = begin(source);
        entry.insert("kind".into(), json!(seat.kind));
        entry.insert("session_started".into(), json!(seat.started));
        entry.insert("window_id".into(), json!(seat.window));
        entry.insert("window_active".into(), json!(seat.window_active));
        entry.insert("window_closed".into(), json!(seat.window_closed));
        entry.insert("tab_id".into(), json!(number));
        entry.insert("tab_position".into(), json!(seat.position));
        entry.insert(
            "pinned".into(),
            json!(tab["pinned"].as_bool().unwrap_or(false)),
        );
        entry.insert(
            "tab_last_active".into(),
            json!(tab["lastAccessed"].as_i64()),
        );
        entry.insert("tab_closed".into(), json!(seat.tab_closed));
        entry.insert("navigation_index".into(), json!(index));
        entry.insert(
            "current".into(),
            json!(selected.map(|selected| selected == index as i64 + 1)),
        );
        entry.insert("url".into(), json!(page["url"].as_str()));
        entry.insert("title".into(), json!(page["title"].as_str()));
        entry.insert("original_url".into(), json!(page["originalURI"].as_str()));
        entry.insert("referrer".into(), json!(page["referrer"].as_str()));
        entries.push(Value::Object(entry));
    }
}

fn firefox(source: &SourceFile, all: &Value, entries: &mut Vec<Value>) -> Result<(), String> {
    let windows = all["windows"]
        .as_array()
        .ok_or("it has no windows in it: not a session file")?;
    let started = all["session"]["startTime"].as_i64();
    let front = all["selectedWindow"].as_i64();
    let mut tab_number = 0;
    let closed = all["_closedWindows"].as_array();
    let both = windows
        .iter()
        .map(|window| (window, false))
        .chain(closed.into_iter().flatten().map(|window| (window, true)));
    // Windows are counted from 1, as Firefox counts the one in front.
    for (window_number, (window, was_closed)) in (1..).zip(both) {
        let window_closed = was_closed.then(|| window["closedAt"].as_i64()).flatten();
        let active = (!was_closed).then(|| front == Some(window_number as i64));
        for (position, tab) in window["tabs"].as_array().into_iter().flatten().enumerate() {
            tab_number += 1;
            let seat = Seat {
                kind: if was_closed { "closed_window" } else { "open" },
                started,
                window: window_number,
                window_active: active,
                window_closed,
                position: Some(position),
                tab_closed: None,
            };
            firefox_tab(source, tab, &seat, tab_number, entries);
        }
        for gone in window["_closedTabs"].as_array().into_iter().flatten() {
            tab_number += 1;
            let seat = Seat {
                kind: "closed_tab",
                started,
                window: window_number,
                window_active: active,
                window_closed,
                position: gone["pos"].as_u64().map(|p| p as usize),
                tab_closed: gone["closedAt"].as_i64(),
            };
            firefox_tab(source, &gone["state"], &seat, tab_number, entries);
        }
    }
    Ok(())
}

impl Parser for BrowserSessions {
    fn artifact_id(&self) -> &'static str {
        "browser_sessions"
    }
    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on macOS and Linux; only the folder
        // differs.
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }
    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }
    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let (safari, others): (Vec<SourceFile>, Vec<SourceFile>) = sources
            .iter()
            .cloned()
            .partition(crate::safari_data::is_safari);
        let new_for = |source: &SourceFile| {
            let mut entry = begin(source);
            let profile = crate::browser_data::safari_profile(&source.original_path);
            entry.insert("profile".into(), json!(profile));
            entry
        };
        for source in &safari {
            if !crate::safari_data::name_of(source).ends_with(".plist") {
                continue;
            }
            let new = || new_for(source);
            let before = entries.len();
            let done = bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|data| crate::safari_data::tab_list(&data, &new, &mut entries));
            if let Err(why) = done {
                entries.truncate(before);
                let mut entry = new();
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        let stores: Vec<SourceFile> = safari
            .iter()
            .filter(|source| crate::safari_data::name_of(source).contains(".db"))
            .cloned()
            .collect();
        for (source, opened) in crate::browser::databases(&stores)? {
            let new = || new_for(source);
            let before = entries.len();
            let done = opened.and_then(|database| {
                crate::safari_data::tab_database(&database, &new, &mut entries)
            });
            if let Err(why) = done {
                entries.truncate(before);
                let mut entry = new();
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        for source in &others {
            let name = source
                .original_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let compressed = name.contains(".jsonlz4") || name.ends_with(".baklz4");
            let before = entries.len();
            let done = bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|data| {
                    if compressed {
                        let text = mozlz4(&data)?;
                        let all: Value =
                            serde_json::from_slice(&text).map_err(|e| format!("not JSON: {e}"))?;
                        firefox(source, &all, &mut entries)
                    } else {
                        chromium(source, &data, &mut entries)
                    }
                });
            if let Err(why) = done {
                entries.truncate(before);
                let mut entry = begin(source);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;

    const MARCH_MS: i64 = 1_709_251_200_000;
    const CHROME_MARCH: i64 = (MARCH_MS + 11_644_473_600_000) * 1000;
    const CHROME: &str = r"C:\Users\ada\AppData\Local\Google\Chrome\User Data\Default\Sessions";
    const FIREFOX: &str = r"C:\Users\ada\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default";

    fn text(out: &mut Vec<u8>, value: &str) {
        out.extend((value.len() as i32).to_le_bytes());
        out.extend(value.as_bytes());
        out.resize((out.len() + 3) & !3, 0);
    }

    fn wide(out: &mut Vec<u8>, value: &str) {
        let units: Vec<u16> = value.encode_utf16().collect();
        out.extend((units.len() as i32).to_le_bytes());
        out.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        out.resize((out.len() + 3) & !3, 0);
    }

    /// A navigation command's contents, as current browsers write them.
    #[allow(clippy::too_many_arguments)]
    fn page(
        tab: i32,
        index: i32,
        url: &str,
        title: &str,
        transition: u32,
        referrer: &str,
        original: &str,
        time: i64,
        status: i32,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(tab.to_le_bytes());
        body.extend(index.to_le_bytes());
        text(&mut body, url);
        wide(&mut body, title);
        text(&mut body, "state of the page");
        body.extend(transition.to_le_bytes());
        body.extend(1i32.to_le_bytes());
        text(&mut body, referrer);
        body.extend(0i32.to_le_bytes());
        text(&mut body, original);
        body.extend(0i32.to_le_bytes());
        body.extend(time.to_le_bytes());
        wide(&mut body, "");
        body.extend(status.to_le_bytes());
        // What later versions add after is not read.
        body.extend([7u8; 24]);
        let mut out = (body.len() as u32).to_le_bytes().to_vec();
        out.extend(body);
        out
    }

    fn two(first: i32, second: i32) -> Vec<u8> {
        [first.to_le_bytes(), second.to_le_bytes()].concat()
    }

    fn with_time(id: i32, second: i32, time: i64) -> Vec<u8> {
        let mut out = two(id, second);
        out.extend(time.to_le_bytes());
        out
    }

    fn log(commands: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut out = b"SNSS".to_vec();
        out.extend(3i32.to_le_bytes());
        for (command, contents) in commands {
            out.extend((contents.len() as u16 + 1).to_le_bytes());
            out.push(*command);
            out.extend(contents);
        }
        out
    }

    fn at(path: String, bytes: Vec<u8>) -> SourceFile {
        let mut source = SourceFile::from_bytes(path, bytes);
        source.user_sid = Some("S-1-5-21-1-2-3-1001".into());
        source.modified = Some(MARCH_MS + 90_000);
        source
    }

    #[test]
    fn a_chromium_log_gives_the_windows_as_they_last_were() {
        let session = log(&[
            (0, two(100, 7)),
            (2, two(7, 0)),
            (
                6,
                page(
                    7,
                    0,
                    "https://start.example/",
                    "Start",
                    6,
                    "",
                    "",
                    CHROME_MARCH,
                    200,
                ),
            ),
            (
                6,
                page(
                    7,
                    1,
                    "https://news.example/a",
                    "An old title",
                    0,
                    "https://start.example/",
                    "",
                    CHROME_MARCH + 1_000_000,
                    200,
                ),
            ),
            // The same page written again: the later one stands.
            (
                6,
                page(
                    7,
                    1,
                    "https://news.example/a",
                    "Story \u{2014} News",
                    0x1000_0000 | 0x2000_0000,
                    "https://start.example/",
                    "https://short.example/x",
                    CHROME_MARCH + 2_000_000,
                    200,
                ),
            ),
            (7, two(7, 1)),
            (12, two(7, 1)),
            (21, with_time(7, 0, CHROME_MARCH + 5_000_000)),
            (20, 100i32.to_le_bytes().to_vec()),
            // A second tab, closed while its window stayed.
            (0, two(100, 8)),
            (2, two(8, 1)),
            (
                6,
                page(
                    8,
                    0,
                    "https://bank.example/login",
                    "Sign in",
                    7 | 0x0200_0000,
                    "",
                    "",
                    CHROME_MARCH + 3_000_000,
                    302,
                ),
            ),
            (16, with_time(8, 0, CHROME_MARCH + 6_000_000)),
            // A tab in a window that was closed.
            (0, two(200, 9)),
            (
                6,
                page(
                    9,
                    0,
                    "https://gone.example/",
                    "Gone",
                    1,
                    "",
                    "",
                    CHROME_MARCH,
                    404,
                ),
            ),
            (17, with_time(200, 0, CHROME_MARCH + 7_000_000)),
            // Commands this parser has no use for.
            (14, vec![0; 24]),
            (255, vec![]),
        ]);
        let sources = [at(format!(r"{CHROME}\Session_{CHROME_MARCH}"), session)];
        let entries = BrowserSessions.parse(&sources).unwrap();
        assert_declared_fields("browser_sessions", &FIELDS, &entries);
        assert_eq!(entries.len(), 4, "{entries:#?}");

        let start = &entries[0];
        assert_eq!(start["username"], "ada");
        assert_eq!(start["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(start["browser"], "chrome");
        assert_eq!(start["profile"], "Default");
        assert_eq!(start["file_modified"], MARCH_MS + 90_000);
        assert_eq!(start["kind"], "open");
        assert_eq!(start["session_started"], MARCH_MS);
        assert_eq!(
            (&start["window_id"], &start["tab_id"]),
            (&json!(100), &json!(7))
        );
        assert_eq!(start["window_active"], true);
        assert_eq!(start["tab_position"], 0);
        assert_eq!(start["pinned"], true);
        assert_eq!(start["tab_last_active"], MARCH_MS + 5000);
        assert!(start["tab_closed"].is_null());
        assert_eq!(start["navigation_index"], 0);
        assert_eq!(start["current"], false);
        assert_eq!(start["transition"], "auto_toplevel");
        assert_eq!(start["transition_qualifiers"], "");
        assert!(start["referrer"].is_null());

        let story = &entries[1];
        assert_eq!(story["current"], true);
        assert_eq!(story["url"], "https://news.example/a");
        assert_eq!(story["title"], "Story \u{2014} News");
        assert_eq!(story["original_url"], "https://short.example/x");
        assert_eq!(story["referrer"], "https://start.example/");
        assert_eq!(story["transition"], "link");
        assert_eq!(story["transition_qualifiers"], "chain_start, chain_end");
        assert_eq!(story["visit_time"], MARCH_MS + 2000);
        assert_eq!(story["http_status"], 200);
        assert_eq!(story["has_post_data"], true);
        assert_eq!(story["page_state_size"], 17);

        let closed = &entries[2];
        assert_eq!(closed["kind"], "closed_tab");
        assert_eq!(closed["tab_closed"], MARCH_MS + 6000);
        assert_eq!(closed["transition"], "form_submit");
        assert_eq!(closed["transition_qualifiers"], "from_address_bar");
        assert_eq!(closed["http_status"], 302);
        assert!(closed["pinned"].is_null());

        let gone = &entries[3];
        assert_eq!(gone["kind"], "closed_window");
        assert_eq!(gone["window_closed"], MARCH_MS + 7000);
        assert_eq!(gone["window_active"], false);
        assert_eq!(gone["transition"], "typed");
    }

    #[test]
    fn the_tabs_offered_for_reopening_are_read_by_their_own_numbering() {
        let tabs = log(&[
            (
                1,
                page(
                    31,
                    0,
                    "https://a.example/",
                    "A",
                    0,
                    "",
                    "",
                    CHROME_MARCH,
                    200,
                ),
            ),
            (
                1,
                page(
                    31,
                    1,
                    "https://b.example/",
                    "B",
                    0,
                    "https://a.example/",
                    "",
                    CHROME_MARCH + 1_000_000,
                    200,
                ),
            ),
            (4, with_time(31, 1, CHROME_MARCH + 9_000_000)),
            // In a session file this number is a page; here it is not.
            (6, vec![0; 44]),
        ]);
        let entries = BrowserSessions
            .parse(&[at(
                format!(r"{CHROME}\Tabs_{}", CHROME_MARCH + 60_000_000),
                tabs,
            )])
            .unwrap();
        assert_declared_fields("browser_sessions", &FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e["kind"] == "closed_tab"));
        assert!(entries.iter().all(|e| e["tab_closed"] == MARCH_MS + 9000));
        assert_eq!(entries[0]["session_started"], MARCH_MS + 60_000);
        assert_eq!(
            entries[0]["session_file"],
            format!("Tabs_{}", CHROME_MARCH + 60_000_000)
        );
        assert_eq!(
            (&entries[0]["current"], &entries[1]["current"]),
            (&json!(false), &json!(true))
        );
        assert!(entries[0]["window_id"].is_null());
    }

    /// Firefox's compression of `text` as bytes alone.
    fn packed(text: &[u8]) -> Vec<u8> {
        let mut out = b"mozLz40\0".to_vec();
        out.extend((text.len() as u32).to_le_bytes());
        out.push(0xF0);
        let mut left = text.len() - 15;
        while left >= 255 {
            out.push(255);
            left -= 255;
        }
        out.push(left as u8);
        out.extend(text);
        out
    }

    #[test]
    fn firefoxs_file_gives_open_tabs_and_what_was_closed_lately() {
        let all = json!({
            "version": ["sessionrestore", 1], "selectedWindow": 1,
            "session": {"startTime": MARCH_MS, "lastUpdate": MARCH_MS + 1000},
            "windows": [{
                "selected": 1,
                "tabs": [{"index": 2, "lastAccessed": MARCH_MS + 500, "pinned": true, "entries": [
                    {"url": "https://a.example/", "title": "A"},
                    {"url": "https://b.example/", "title": "B", "referrer": "https://a.example/", "originalURI": "https://b.example/go"}]},
                    {"index": 1, "entries": []}],
                "_closedTabs": [{"closedAt": MARCH_MS + 700, "pos": 3, "title": "C",
                    "state": {"index": 1, "lastAccessed": MARCH_MS + 600, "entries": [{"url": "https://c.example/", "title": "C"}]}}]}],
            "_closedWindows": [{"closedAt": MARCH_MS + 800, "tabs": [
                {"index": 1, "entries": [{"url": "https://d.example/", "title": "D"}]}]}]
        });
        let sources = [
            at(
                format!(r"{FIREFOX}\sessionstore-backups\recovery.jsonlz4"),
                packed(all.to_string().as_bytes()),
            ),
            at(
                format!(r"{FIREFOX}\sessionstore-backups\upgrade.jsonlz4-20240301"),
                packed(b"{\"no\": \"windows\"}"),
            ),
        ];
        let entries = BrowserSessions.parse(&sources).unwrap();
        assert_declared_fields("browser_sessions", &FIELDS, &entries);
        assert_eq!(entries.len(), 5, "{entries:#?}");
        let b = &entries[1];
        assert_eq!(b["browser"], "firefox");
        assert_eq!(b["profile"], "ab12cd34.default");
        assert_eq!(b["kind"], "open");
        assert_eq!(b["session_started"], MARCH_MS);
        assert_eq!(
            (&b["window_id"], &b["tab_id"], &b["tab_position"]),
            (&json!(1), &json!(1), &json!(0))
        );
        assert_eq!(b["window_active"], true);
        assert_eq!(b["pinned"], true);
        assert_eq!(b["tab_last_active"], MARCH_MS + 500);
        assert_eq!(b["navigation_index"], 1);
        assert_eq!(b["current"], true);
        assert_eq!(entries[0]["current"], false);
        assert_eq!(b["url"], "https://b.example/");
        assert_eq!(b["referrer"], "https://a.example/");
        assert_eq!(b["original_url"], "https://b.example/go");
        assert!(b["visit_time"].is_null());

        let c = &entries[2];
        assert_eq!(c["kind"], "closed_tab");
        assert_eq!(c["tab_closed"], MARCH_MS + 700);
        assert_eq!(c["tab_position"], 3);
        assert_eq!(c["tab_id"], 3);

        let d = &entries[3];
        assert_eq!(d["kind"], "closed_window");
        assert_eq!(d["window_id"], 2);
        assert_eq!(d["window_closed"], MARCH_MS + 800);
        assert!(d["window_active"].is_null());

        assert!(entries[4]["error"].as_str().unwrap().contains("no windows"));
    }

    #[test]
    fn damage_is_said_and_never_a_panic() {
        let entries = BrowserSessions
            .parse(&[
                at(format!(r"{CHROME}\Session_1"), b"something else".to_vec()),
                at(
                    format!(r"{FIREFOX}\sessionstore.jsonlz4"),
                    b"nor this".to_vec(),
                ),
            ])
            .unwrap();
        assert_declared_fields("browser_sessions", &FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e["error"].is_string()));

        // An older, shorter page is read as far as it goes.
        let mut short = Vec::new();
        short.extend(5i32.to_le_bytes());
        short.extend(0i32.to_le_bytes());
        text(&mut short, "https://old.example/");
        wide(&mut short, "Old");
        text(&mut short, "");
        short.extend(1u32.to_le_bytes());
        let mut contents = (short.len() as u32).to_le_bytes().to_vec();
        contents.extend(short);
        let entries = BrowserSessions
            .parse(&[at(format!(r"{CHROME}\Session_2"), log(&[(6, contents)]))])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["url"], "https://old.example/");
        assert_eq!(entries[0]["transition"], "typed");
        assert!(entries[0]["visit_time"].is_null());
        assert!(entries[0]["error"].is_null());

        // Cut anywhere, and with any byte changed.
        let whole = log(&[
            (0, two(1, 2)),
            (
                6,
                page(
                    2,
                    0,
                    "https://a.example/",
                    "A",
                    0,
                    "r",
                    "o",
                    CHROME_MARCH,
                    200,
                ),
            ),
            (21, with_time(2, 0, CHROME_MARCH)),
        ]);
        for cut in 0..whole.len() {
            let _ =
                BrowserSessions.parse(&[at(format!(r"{CHROME}\Session_3"), whole[..cut].to_vec())]);
        }
        for place in 0..whole.len() {
            for flip in [0xFF, 0x80, 0x01] {
                let mut changed = whole.clone();
                changed[place] ^= flip;
                let _ = BrowserSessions.parse(&[at(format!(r"{CHROME}\Session_3"), changed)]);
            }
        }
    }
}
