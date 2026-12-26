//! What each browser kept of what it fetched.
//!
//! `browser_cache`: one entry for each thing in a browser's cache.
//!   source              the file it is in
//!   username            whose browser it is
//!   browser, profile    the browser, and the profile of it
//!   url                 the address it came from
//!   top_site            the site in the address bar when it was fetched
//!   frame_site          the site of the part of the page that asked
//!                       (Chromium)
//!   method              how it was asked for, where that is known
//!   status              the server's answer, as a number
//!   content_type, content_encoding, content_length
//!                       what the server said of the body
//!   body_size           how much of the body is kept, in bytes
//!   body_sha256         the hash of the body as it is kept. Where
//!                       `content_encoding` names a compression, or
//!                       `recompressed` is true, that is of the compressed
//!                       body and not of the file a reader would see
//!   in_pieces           true for something fetched in parts, as a film is:
//!                       `body_size` is then what the parts come to
//!   recompressed        true where the browser compressed the body itself
//!   request_time, response_time
//!                       when it was asked for and answered (Chromium).
//!                       Asking again whether it had changed moves both
//!   last_used           when the browser last took it from the cache
//!   entry_modified      when the entry was last written (Firefox, and
//!                       Chromium on Windows)
//!   expiry_time         when the browser takes it to be out of date
//!                       (Firefox)
//!   fetch_count         how often it was used (Firefox)
//!   server_date         the time by the server's clock when it answered
//!   last_modified       when the server says the thing last changed
//!   server_address, server_port
//!                       the server it came from, or the proxy
//!   response_headers    everything the server said of it, one line each.
//!                       A cookie is said to be there and is not given
//!   cache_key           what the browser keeps it under
//!   file_created, file_modified
//!   error               why the file could not be read, or not all of it;
//!                       or that the browser dropped the thing to make
//!                       room and kept only its record (Chromium on
//!                       Windows)
//!
//! On Windows a Chromium cache is one set of files for everything in it.
//! `source` is then the file a thing's body is in where it has one of its
//! own, and otherwise the file of blocks its record is in, and the file
//! times are that file's.
//!
//! The files are read where they are. They are not kept in the package:
//! there are thousands, and they hold the pages and pictures themselves.
//!
//! A cached thing was fetched by the browser and need not have been looked
//! at: a page fetches what it is made of, and advertisements theirs.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use forensickle_core::Platform;
use forensickle_parsers::browser_cache::{
    chromium_blocks, chromium_entry, chromium_index, chromium_pieces, firefox_entry,
    is_chromium_block_index, CACHE_FIELDS,
};
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const BEFORE: [&str; 4] = ["source", "username", "browser", "profile"];
const AFTER: [&str; 3] = ["file_created", "file_modified", "error"];
const COUNT: usize = BEFORE.len() + CACHE_FIELDS.len() + AFTER.len();

const FIELDS: [&str; COUNT] = {
    let mut fields = [""; COUNT];
    let mut at = 0;
    while at < COUNT {
        fields[at] = if at < BEFORE.len() {
            BEFORE[at]
        } else if at < BEFORE.len() + CACHE_FIELDS.len() {
            CACHE_FIELDS[at - BEFORE.len()]
        } else {
            AFTER[at - BEFORE.len() - CACHE_FIELDS.len()]
        };
        at += 1;
    }
    fields
};

/// Where each browser keeps its caches on a Mac, under a person's home
/// folder. The folders in it are its profiles.
const MAC_CHROMIUM: [(&str, &str); 17] = [
    ("Library/Caches/Google/Chrome", "Chrome"),
    ("Library/Caches/Google/Chrome Beta", "Chrome Beta"),
    ("Library/Caches/Google/Chrome Dev", "Chrome Dev"),
    ("Library/Caches/Google/Chrome Canary", "Chrome Canary"),
    ("Library/Caches/Chromium", "Chromium"),
    ("Library/Caches/Microsoft Edge", "Edge"),
    ("Library/Caches/Microsoft Edge Beta", "Edge Beta"),
    ("Library/Caches/Microsoft Edge Dev", "Edge Dev"),
    ("Library/Caches/Microsoft Edge Canary", "Edge Canary"),
    ("Library/Caches/BraveSoftware/Brave-Browser", "Brave"),
    (
        "Library/Caches/BraveSoftware/Brave-Browser-Beta",
        "Brave Beta",
    ),
    (
        "Library/Caches/BraveSoftware/Brave-Browser-Nightly",
        "Brave Nightly",
    ),
    ("Library/Caches/com.operasoftware.Opera", "Opera"),
    ("Library/Caches/com.operasoftware.OperaGX", "Opera GX"),
    ("Library/Caches/com.operasoftware.OperaNext", "Opera Beta"),
    (
        "Library/Caches/com.operasoftware.OperaDeveloper",
        "Opera Developer",
    ),
    ("Library/Caches/Vivaldi", "Vivaldi"),
];
const MAC_FIREFOX: [&str; 1] = ["Library/Caches/Firefox/Profiles"];

/// The same on Linux, under `~/.cache`, and for a browser installed as a
/// snap or from Flathub under the folder each of those gives it.
const LINUX_CHROMIUM: [(&str, &str); 19] = [
    (".cache/google-chrome", "Chrome"),
    (".cache/google-chrome-beta", "Chrome Beta"),
    (".cache/google-chrome-unstable", "Chrome Dev"),
    (".cache/google-chrome-canary", "Chrome Canary"),
    (".cache/chromium", "Chromium"),
    (".cache/microsoft-edge", "Edge"),
    (".cache/microsoft-edge-beta", "Edge Beta"),
    (".cache/microsoft-edge-dev", "Edge Dev"),
    (".cache/BraveSoftware/Brave-Browser", "Brave"),
    (".cache/BraveSoftware/Brave-Browser-Beta", "Brave Beta"),
    (
        ".cache/BraveSoftware/Brave-Browser-Nightly",
        "Brave Nightly",
    ),
    (".cache/opera", "Opera"),
    (".cache/opera-beta", "Opera Beta"),
    (".cache/opera-developer", "Opera Developer"),
    (".cache/vivaldi", "Vivaldi"),
    ("snap/chromium/common/.cache/chromium", "Chromium"),
    (".var/app/com.google.Chrome/cache/google-chrome", "Chrome"),
    (".var/app/org.chromium.Chromium/cache/chromium", "Chromium"),
    (
        ".var/app/com.brave.Browser/cache/BraveSoftware/Brave-Browser",
        "Brave",
    ),
];
const LINUX_FIREFOX: [&str; 3] = [
    ".cache/mozilla/firefox",
    "snap/firefox/common/.cache/mozilla/firefox",
    ".var/app/org.mozilla.firefox/cache/mozilla/firefox",
];

/// The same on Windows, under the profile's local application data. A
/// browser keeps everything of a profile in one folder there, so only the
/// folders of it that hold what was fetched are looked in (`WINDOWS_WITHIN`).
/// Opera's profile is the folder itself in older versions and a folder in
/// it in newer ones, so both are looked for.
const WINDOWS_CHROMIUM: [(&str, &str); 19] = [
    (r"AppData\Local\Google\Chrome\User Data", "Chrome"),
    (r"AppData\Local\Google\Chrome Beta\User Data", "Chrome Beta"),
    (r"AppData\Local\Google\Chrome Dev\User Data", "Chrome Dev"),
    (
        r"AppData\Local\Google\Chrome SxS\User Data",
        "Chrome Canary",
    ),
    (r"AppData\Local\Chromium\User Data", "Chromium"),
    (r"AppData\Local\Microsoft\Edge\User Data", "Edge"),
    (r"AppData\Local\Microsoft\Edge Beta\User Data", "Edge Beta"),
    (r"AppData\Local\Microsoft\Edge Dev\User Data", "Edge Dev"),
    (r"AppData\Local\Microsoft\Edge SxS\User Data", "Edge Canary"),
    (
        r"AppData\Local\BraveSoftware\Brave-Browser\User Data",
        "Brave",
    ),
    (
        r"AppData\Local\BraveSoftware\Brave-Browser-Beta\User Data",
        "Brave Beta",
    ),
    (
        r"AppData\Local\BraveSoftware\Brave-Browser-Nightly\User Data",
        "Brave Nightly",
    ),
    (r"AppData\Local\Opera Software", "Opera"),
    (r"AppData\Local\Opera Software\Opera Stable", "Opera"),
    (r"AppData\Local\Opera Software\Opera GX Stable", "Opera GX"),
    (r"AppData\Local\Opera Software\Opera Next", "Opera Beta"),
    (
        r"AppData\Local\Opera Software\Opera Developer",
        "Opera Developer",
    ),
    (r"AppData\Local\Vivaldi\User Data", "Vivaldi"),
    (
        r"AppData\Local\Vivaldi\User Data Snapshot",
        "Vivaldi Snapshot",
    ),
];
const WINDOWS_FIREFOX: [&str; 1] = [r"AppData\Local\Mozilla\Firefox\Profiles"];
/// The folders of a Chromium profile on Windows that hold what was
/// fetched: the cache itself, and those that extensions have to themselves.
const WINDOWS_WITHIN: [&str; 2] = ["Cache", "Storage"];

/// Where to look under a person's home folder: the folder that must be
/// readable for any cache to be, the browsers' own folders, and the
/// folders of a profile to look in where it holds more than caches.
struct Places {
    caches: &'static str,
    chromium: &'static [(&'static str, &'static str)],
    firefox: &'static [&'static str],
    within: &'static [&'static str],
}

const MAC: Places = Places {
    caches: "Library/Caches",
    chromium: &MAC_CHROMIUM,
    firefox: &MAC_FIREFOX,
    within: &[],
};
const LINUX: Places = Places {
    caches: "",
    chromium: &LINUX_CHROMIUM,
    firefox: &LINUX_FIREFOX,
    within: &[],
};
const WINDOWS: Places = Places {
    caches: r"AppData\Local",
    chromium: &WINDOWS_CHROMIUM,
    firefox: &WINDOWS_FIREFOX,
    within: &WINDOWS_WITHIN,
};

/// How far below a profile a cache is looked for: one that an extension
/// has to itself is the furthest down.
const DEEPEST: usize = 6;
/// The largest file read. A browser keeps nothing near it.
const LARGEST: u64 = 512 * 1024 * 1024;

/// What is in a folder, in order. One that is not there is empty; one that
/// cannot be listed is an error.
fn listed(folder: &Path) -> Result<Vec<PathBuf>, String> {
    match std::fs::read_dir(folder) {
        Ok(listing) => {
            let mut found: Vec<PathBuf> = listing.flatten().map(|item| item.path()).collect();
            found.sort();
            Ok(found)
        }
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(why) if why.kind() == std::io::ErrorKind::NotADirectory => Ok(Vec::new()),
        Err(why) => Err(format!("the folder could not be listed: {why}")),
    }
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Whose cache an entry is in.
struct Owner<'a> {
    username: &'a str,
    browser: &'a str,
    profile: &'a str,
}

type Sink<'a> = dyn FnMut(Value) -> Result<(), LiveError> + 'a;

fn entry(owner: &Owner<'_>, source: &Path) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("source".into(), json!(source.to_string_lossy()));
    entry.insert("username".into(), json!(owner.username));
    entry.insert("browser".into(), json!(owner.browser));
    entry.insert("profile".into(), json!(owner.profile));
    entry
}

fn failed(owner: &Owner<'_>, source: &Path, why: String) -> Value {
    let mut entry = entry(owner, source);
    entry.insert("error".into(), json!(why));
    Value::Object(entry)
}

/// The entry for one file, read by `reader`. `None` for a file that went
/// while the cache was being read, which a browser in use sees to.
fn read_file(
    owner: &Owner<'_>,
    path: &Path,
    reader: fn(&[u8]) -> (Map<String, Value>, Option<String>),
) -> Option<Map<String, Value>> {
    let mut entry = entry(owner, path);
    let read = path.symlink_metadata().and_then(|found| {
        let time = |time: std::io::Result<std::time::SystemTime>| {
            json!(time.ok().map(forensickle_core::time::epoch_ms))
        };
        entry.insert("file_created".into(), time(found.created()));
        entry.insert("file_modified".into(), time(found.modified()));
        if !found.is_file() || found.len() > LARGEST {
            return Err(std::io::Error::other("it is not a file, or is too large"));
        }
        std::fs::read(path)
    });
    let error = match read {
        Ok(bytes) => {
            let (read, error) = reader(&bytes);
            entry.extend(read);
            error
        }
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return None,
        Err(why) => Some(format!("the file could not be read: {why}")),
    };
    entry.insert("error".into(), json!(error));
    Some(entry)
}

/// The files of one Chromium cache.
fn chromium_cache(
    owner: &Owner<'_>,
    folder: &Path,
    files: &[PathBuf],
    sink: &mut Sink<'_>,
) -> Result<(), LiveError> {
    let used: HashMap<String, i64> = std::fs::read(folder.join("index-dir/the-real-index"))
        .ok()
        .and_then(|bytes| chromium_index(&bytes))
        .unwrap_or_default()
        .into_iter()
        .collect();
    for path in files {
        let name = name_of(path);
        let Some(hash) = name
            .strip_suffix("_0")
            .filter(|hash| hash.len() == 16 && hash.bytes().all(|c| c.is_ascii_hexdigit()))
        else {
            continue;
        };
        let Some(mut entry) = read_file(owner, path, chromium_entry) else {
            continue;
        };
        entry.insert("last_used".into(), json!(used.get(hash)));
        let pieces = std::fs::read(folder.join(format!("{hash}_s")))
            .ok()
            .and_then(|bytes| chromium_pieces(&bytes));
        if let Some(held) = pieces {
            entry.insert("in_pieces".into(), json!(true));
            entry.insert("body_size".into(), json!(held));
            entry.insert("body_sha256".into(), Value::Null);
        }
        sink(Value::Object(entry))?;
    }
    Ok(())
}

/// The things in one Chromium cache of the older kind, which is an `index`
/// and files of blocks, with a file apiece for what is too large for one.
/// Chromium keeps its cache so on Windows.
fn chromium_block_cache(
    owner: &Owner<'_>,
    folder: &Path,
    sink: &mut Sink<'_>,
) -> Result<(), LiveError> {
    let mut read = |name: &str| {
        let path = folder.join(name);
        let found = path.symlink_metadata().ok()?;
        if !found.is_file() || found.len() > LARGEST {
            return None;
        }
        std::fs::read(path).ok()
    };
    // The times of each file named, looked up once.
    let mut times: HashMap<String, (Value, Value)> = HashMap::new();
    let mut each = |read: Map<String, Value>, error: Option<String>, file: &str| {
        let path = folder.join(file);
        let mut entry = entry(owner, &path);
        let (created, modified) = times.entry(file.to_string()).or_insert_with(|| {
            let found = path.symlink_metadata().ok();
            let time = |time: Option<std::io::Result<std::time::SystemTime>>| {
                json!(time
                    .and_then(Result::ok)
                    .map(forensickle_core::time::epoch_ms))
            };
            (
                time(found.as_ref().map(|found| found.created())),
                time(found.as_ref().map(|found| found.modified())),
            )
        });
        entry.insert("file_created".into(), created.clone());
        entry.insert("file_modified".into(), modified.clone());
        entry.extend(read);
        entry.insert("error".into(), json!(error));
        sink(Value::Object(entry))
    };
    match chromium_blocks(&mut read, &mut each)? {
        Ok(()) => Ok(()),
        Err(why) => sink(failed(owner, &folder.join("index"), why)),
    }
}

/// Whether a folder's `index` is that of a cache kept in blocks.
fn kept_in_blocks(folder: &Path) -> bool {
    use std::io::Read;
    let mut start = [0u8; 4];
    std::fs::File::open(folder.join("index"))
        .and_then(|mut file| file.read_exact(&mut start))
        .is_ok()
        && is_chromium_block_index(&start)
}

/// The caches at any depth of a Chromium profile: the profile's own, and
/// those that extensions have to themselves.
fn chromium_profile(
    owner: &Owner<'_>,
    folder: &Path,
    depth: usize,
    sink: &mut Sink<'_>,
) -> Result<(), LiveError> {
    let inside = match listed(folder) {
        Ok(inside) => inside,
        Err(why) => return sink(failed(owner, folder, why)),
    };
    if inside.iter().any(|path| name_of(path) == "index-dir") {
        return chromium_cache(owner, folder, &inside, sink);
    }
    if inside.iter().any(|path| name_of(path) == "data_1") && kept_in_blocks(folder) {
        return chromium_block_cache(owner, folder, sink);
    }
    for next in inside {
        // What scripts were compiled to, which has no address of its own
        // worth having: each is of a script in the cache proper.
        if depth < DEEPEST && name_of(&next) != "Code Cache" && is_folder(&next) {
            chromium_profile(owner, &next, depth + 1, sink)?;
        }
    }
    Ok(())
}

/// Whether there is a folder at a path, and not a link to one.
fn is_folder(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|found| found.is_dir())
}

/// Every cache under one person's home folder.
fn caches(
    home: &Path,
    places: &Places,
    username: &str,
    sink: &mut Sink<'_>,
) -> Result<(), LiveError> {
    // Said once for a person whose folders cannot be read.
    let caches = home.join(places.caches);
    if let Err(why) = listed(&caches) {
        let mut entry = entry(
            &Owner {
                username,
                browser: "",
                profile: "",
            },
            &caches,
        );
        entry.insert("browser".into(), Value::Null);
        entry.insert("profile".into(), Value::Null);
        entry.insert("error".into(), json!(why));
        return sink(Value::Object(entry));
    }
    for &(place, browser) in places.chromium {
        let root = home.join(place);
        match listed(&root) {
            Ok(profiles) => {
                for profile in profiles.iter().filter(|path| is_folder(path)) {
                    let name = name_of(profile);
                    let owner = Owner {
                        username,
                        browser,
                        profile: &name,
                    };
                    if places.within.is_empty() {
                        chromium_profile(&owner, profile, 0, sink)?;
                    }
                    for within in places.within {
                        let folder = profile.join(within);
                        if is_folder(&folder) {
                            chromium_profile(&owner, &folder, 1, sink)?;
                        }
                    }
                }
            }
            Err(why) => sink(failed(
                &Owner {
                    username,
                    browser,
                    profile: "",
                },
                &root,
                why,
            ))?,
        }
    }
    for place in places.firefox {
        firefox_caches(&home.join(place), username, sink)?;
    }
    Ok(())
}

/// The caches of Firefox's profiles in one folder.
fn firefox_caches(root: &Path, username: &str, sink: &mut Sink<'_>) -> Result<(), LiveError> {
    let browser = "Firefox";
    match listed(root) {
        Ok(profiles) => {
            for profile in profiles {
                let name = name_of(&profile);
                let owner = Owner {
                    username,
                    browser,
                    profile: &name,
                };
                let folder = profile.join("cache2/entries");
                match listed(&folder) {
                    Ok(files) => {
                        for path in files {
                            if let Some(entry) = read_file(&owner, &path, firefox_entry) {
                                sink(Value::Object(entry))?;
                            }
                        }
                    }
                    Err(why) => sink(failed(&owner, &folder, why))?,
                }
            }
        }
        Err(why) => sink(failed(
            &Owner {
                username,
                browser,
                profile: "",
            },
            root,
            why,
        ))?,
    }
    Ok(())
}

pub struct BrowserCache;

impl LiveCollector for BrowserCache {
    fn artifact_id(&self) -> &'static str {
        "browser_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut entries = Vec::new();
        self.collect_each(&mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn collect_each(
        &self,
        sink: &mut dyn FnMut(Value) -> Result<(), LiveError>,
    ) -> Result<(), LiveError> {
        let drive = std::env::var("SYSTEMDRIVE").unwrap_or_else(|_| "C:".into());
        let users = format!(r"{drive}\Users");
        let (folder, own, places) = match Platform::current() {
            Platform::Linux => ("/home", Some("/root"), &LINUX),
            Platform::Windows => (users.as_str(), None, &WINDOWS),
            _ => ("/Users", Some("/var/root"), &MAC),
        };
        let mut homes: Vec<PathBuf> = listed(Path::new(folder)).unwrap_or_default();
        homes.retain(|home| is_folder(home));
        homes.extend(own.map(PathBuf::from));
        for home in homes {
            caches(&home, places, &name_of(&home), sink)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The caches of this Mac, written to the file `FS_DUMP` names.
    #[test]
    #[ignore]
    fn dump() {
        if let Ok(path) = std::env::var("FS_DUMP") {
            let entries = BrowserCache.collect().unwrap();
            std::fs::write(path, serde_json::to_vec(&entries).unwrap()).unwrap();
        }
    }

    #[test]
    fn each_browsers_caches_are_found_and_every_file_accounted_for() {
        let root = std::env::temp_dir().join(format!("fs-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |path: &str, bytes: &[u8]| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        };
        let cache = "Library/Caches/Google/Chrome/Default/Cache/Cache_Data";
        // A damaged entry is an entry that says so; what is not an entry
        // at all is passed over.
        write(&format!("{cache}/00000000000000ab_0"), b"damaged");
        write(&format!("{cache}/index"), b"x");
        write(&format!("{cache}/index-dir/the-real-index"), b"x");
        let compiled = "Library/Caches/Google/Chrome/Default/Code Cache/js";
        write(&format!("{compiled}/00000000000000ab_0"), b"x");
        write(&format!("{compiled}/index-dir/the-real-index"), b"x");
        let own = "Library/Caches/Microsoft Edge/Profile 1/Storage/ext/abc/def/Cache/Cache_Data";
        write(&format!("{own}/00000000000000cd_0"), b"damaged");
        write(&format!("{own}/index-dir/the-real-index"), b"x");
        write(
            "Library/Caches/Firefox/Profiles/made.up/cache2/entries/0A1B",
            b"damaged",
        );
        write("Library/Caches/Firefox/Profiles/made.up/cache2/index", b"x");

        let mut entries = Vec::new();
        caches(&root, &MAC, "ada", &mut |entry| {
            entries.push(entry);
            Ok(())
        })
        .unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        forensickle_parsers::assert_declared_fields("browser_cache", &FIELDS, &entries);
        let found: Vec<(&str, &str)> = entries
            .iter()
            .map(|entry| {
                assert!(entry["error"].is_string() && entry["username"] == "ada");
                assert!(entry["file_modified"].is_number());
                (
                    entry["browser"].as_str().unwrap(),
                    entry["profile"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("Chrome", "Default"),
                ("Edge", "Profile 1"),
                ("Firefox", "made.up")
            ]
        );
    }

    #[test]
    fn on_linux_the_caches_are_found_in_each_place_a_browser_is_installed_to() {
        let root = std::env::temp_dir().join(format!("fs-cache-linux-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |path: &str, bytes: &[u8]| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        };
        for cache in [
            ".cache/google-chrome/Default/Cache/Cache_Data",
            "snap/chromium/common/.cache/chromium/Profile 1/Cache/Cache_Data",
            ".var/app/com.brave.Browser/cache/BraveSoftware/Brave-Browser/Default/Cache/Cache_Data",
        ] {
            write(&format!("{cache}/00000000000000ab_0"), b"damaged");
            write(&format!("{cache}/index-dir/the-real-index"), b"x");
        }
        write(
            ".cache/mozilla/firefox/made.default-release/cache2/entries/0A1B",
            b"damaged",
        );
        write(
            "snap/firefox/common/.cache/mozilla/firefox/other.default/cache2/entries/0C",
            b"damaged",
        );

        let mut entries = Vec::new();
        caches(&root, &LINUX, "ada", &mut |entry| {
            entries.push(entry);
            Ok(())
        })
        .unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        forensickle_parsers::assert_declared_fields("browser_cache", &FIELDS, &entries);
        let found: Vec<(&str, &str)> = entries
            .iter()
            .map(|entry| {
                assert!(entry["error"].is_string() && entry["username"] == "ada");
                (
                    entry["browser"].as_str().unwrap(),
                    entry["profile"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("Chrome", "Default"),
                ("Chromium", "Profile 1"),
                ("Brave", "Default"),
                ("Firefox", "made.default-release"),
                ("Firefox", "other.default")
            ]
        );
    }

    /// The files of a cache kept in blocks that holds one thing, with
    /// nothing known of the answer.
    #[cfg(windows)]
    fn block_cache(address: &str) -> [(&'static str, Vec<u8>); 2] {
        let mut index = 0xc103_cac3u32.to_le_bytes().to_vec();
        index.resize(368, 0);
        index.extend(0xa001_0000u32.to_le_bytes());
        let key = format!("1/0/{address}");
        let mut data = vec![0u8; 8192 + 256];
        data[8192 + 32..8192 + 36].copy_from_slice(&(key.len() as u32).to_le_bytes());
        data[8192 + 96..8192 + 96 + key.len()].copy_from_slice(key.as_bytes());
        [("index", index), ("data_1", data)]
    }

    #[test]
    #[cfg(windows)]
    fn on_windows_the_caches_are_found_in_a_profile_and_nothing_else_of_it_is_read() {
        let root = std::env::temp_dir().join(format!("fs-cache-windows-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |path: &str, bytes: &[u8]| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        };
        let chrome = r"AppData\Local\Google\Chrome\User Data";
        for (name, bytes) in block_cache("https://example.com/a") {
            write(
                &format!(r"{chrome}\Default\Cache\Cache_Data\{name}"),
                &bytes,
            );
            // What the browser keeps for its own drawing is no one's page.
            write(&format!(r"{chrome}\Default\GPUCache\{name}"), &bytes);
            write(&format!(r"{chrome}\ShaderCache\{name}"), &bytes);
        }
        // An extension's own cache, kept the newer way.
        let own = format!(r"{chrome}\Profile 1\Storage\ext\abc\def\Cache\Cache_Data");
        write(&format!(r"{own}\00000000000000cd_0"), b"damaged");
        write(&format!(r"{own}\index-dir\the-real-index"), b"x");
        // Opera's profile is the folder itself, or a folder in it.
        let opera = r"AppData\Local\Opera Software";
        for (name, bytes) in block_cache("https://example.com/old") {
            write(
                &format!(r"{opera}\Opera Stable\Cache\Cache_Data\{name}"),
                &bytes,
            );
        }
        for (name, bytes) in block_cache("https://example.com/new") {
            write(
                &format!(r"{opera}\Opera GX Stable\Default\Cache\Cache_Data\{name}"),
                &bytes,
            );
        }
        write(
            r"AppData\Local\Mozilla\Firefox\Profiles\made.default-release\cache2\entries\0A1B",
            b"damaged",
        );

        let mut entries = Vec::new();
        caches(&root, &WINDOWS, "ada", &mut |entry| {
            entries.push(entry);
            Ok(())
        })
        .unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        forensickle_parsers::assert_declared_fields("browser_cache", &FIELDS, &entries);
        let found: Vec<(&str, &str, Option<&str>)> = entries
            .iter()
            .map(|entry| {
                assert!(entry["error"].is_string() && entry["username"] == "ada");
                assert!(entry["file_modified"].is_number());
                (
                    entry["browser"].as_str().unwrap(),
                    entry["profile"].as_str().unwrap(),
                    entry["url"].as_str(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("Chrome", "Default", Some("https://example.com/a")),
                ("Chrome", "Profile 1", None),
                ("Opera", "Opera Stable", Some("https://example.com/old")),
                ("Opera GX", "Default", Some("https://example.com/new")),
                ("Firefox", "made.default-release", None),
            ]
        );
        let first = entries[0]["source"].as_str().unwrap();
        assert!(
            first.ends_with(r"\Default\Cache\Cache_Data\data_1"),
            "{first}"
        );
    }
}
