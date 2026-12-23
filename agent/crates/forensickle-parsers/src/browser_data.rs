//! What a browser keeps beside its history: cookies, what was typed into
//! forms, and the extensions installed in it.
//!
//! Chrome, Edge, Brave and Opera are the same program underneath
//! (Chromium) and keep these the same way; Firefox keeps its own. Each
//! artifact here reads every browser, and says in `browser` which one an
//! entry is from.
//!
//! Every entry begins:
//!   source, username, user_sid   the file, and whose profile it is in
//!   browser             `chrome`, `edge`, `brave`, `opera` or `firefox`
//!   profile             the browser profile: the folder the file is in
//!   error               set on an entry that stands for a file that
//!                       could not be read
//!
//! `browser_cookies`: one entry for each cookie. A cookie shows that a
//! site was visited, and when it was first and last used there, after the
//! history itself has been cleared.
//!   cookie_id           the cookie's number, where the browser gives one
//!   host, name, path    the site it is for, its name, and the part of the
//!                       site it is sent to
//!   value               what it holds, where the browser stores that in
//!                       the clear. Firefox does; the Chromium browsers
//!                       store it encrypted with a key tied to the user's
//!                       Windows account, which is not undone here
//!   encrypted           true where the value is stored encrypted
//!   value_size          the size of the stored value, in bytes
//!   created, last_accessed, last_updated, expires
//!   secure, http_only   sent only over HTTPS; kept from scripts
//!   has_expires, persistent
//!                       false for a cookie meant to last only until the
//!                       browser is closed
//!   same_site           `unspecified`, `none`, `lax` or `strict`
//!   priority            `low`, `medium` or `high`
//!   source_scheme, source_port
//!                       how the page that set it was reached
//!   partition           the site the cookie is held apart for, where it
//!                       is; for Firefox, the container or the site
//!
//! `browser_autofill`: one entry for each thing typed into a form field
//! that the browser offers to fill in again: names, addresses, e-mail
//! addresses, searches on a site.
//!   entry_id, guid      the entry's number and ID, where the browser
//!                       gives them
//!   field_name          the field, as the page named it
//!   value               what was typed
//!   times_used, first_used, last_used
//! Saved addresses and payment cards are kept apart from these, and are
//! not read.
//!
//! `browser_extensions`: one entry for each extension. An extension can
//! read and change every page the user opens; one that came from outside
//! the browser's store, or was loaded from a folder, is worth a look.
//!   extension_id        the extension's ID; for Safari, its identifier
//!   kind                `extension`, `theme` or `app`; for Firefox, as it
//!                       says
//!   name, version, description, author
//!                       for Safari, the author is the developer's team
//!                       identifier, and its list gives no name or version
//!   manifest_version
//!   permissions, host_permissions
//!                       what it may do, and on which sites
//!   update_url, homepage_url
//!   enabled             whether it is switched on
//!   disable_reasons     why not, as the browser records it
//!   location            how it came to be installed. For a Chromium
//!                       browser: `internal` (by the user, from the
//!                       store), `unpacked` (loaded from a folder),
//!                       `command_line`, `external_registry`,
//!                       `external_policy` and the like, `component`
//!                       (part of the browser). For Firefox, as it says. For
//!                       Safari, `app_extension` (it came inside an
//!                       application), `web_extension` or `extension_file`
//!   from_webstore       whether the browser took it from its store
//!   install_time, update_time
//!                       for Safari, the second is when it was last
//!                       switched on or off
//!   extension_path      the folder it runs from
//!   source_url          for Firefox, where it was installed from
//!   signed_state        for Firefox, its number for whether the
//!                       extension is signed
//!   has_manifest        whether the extension's own description of
//!                       itself was among the files read
//!   in_preferences      whether the profile's settings name it. One on
//!                       disk that they do not name is not loaded
//!
//! A Chromium browser keeps an extension as a folder holding
//! `manifest.json`, and what it knows of it (when it was installed, where
//! from, whether it is on) in the profile's `Secure Preferences` or
//! `Preferences`. Firefox keeps both in `extensions.json`.

use std::collections::{BTreeMap, HashMap};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::browser::{chromium_time, databases, firefox_time};
use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::sqlite::Database;
use crate::{ParseError, Parser, SourceFile};

/// Which browser a file belongs to, from where it is.
pub(crate) fn browser_of(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    [
        (r"\google\chrome", "chrome"),
        (r"\microsoft\edge", "edge"),
        (r"\bravesoftware\", "brave"),
        (r"\opera software\", "opera"),
        (r"\mozilla\firefox\", "firefox"),
        // The names of the same folders on macOS.
        // Its trial versions are in folders named after it.
        (r"\application support\microsoft edge", "edge"),
        (r"\application support\arc\user data\", "arc"),
        (r"\vivaldi\", "vivaldi"),
        (r"\application support\com.operasoftware.opera", "opera"),
        (r"\application support\firefox\", "firefox"),
        (r"\com.apple.safari\", "safari"),
        (r"\library\safari\", "safari"),
        // The cookies every program of a user shared with Safari, before
        // Safari was given a folder of its own.
        (r"\library\cookies\cookies.binarycookies", "safari"),
        // The names of the same folders on Linux, under `~/.config`, or
        // under `config` for a browser installed from Flathub.
        (r"config\google-chrome", "chrome"),
        (r"config\microsoft-edge", "edge"),
        (r"config\opera", "opera"),
        (r"config\vivaldi", "vivaldi"),
        (r"config\chromium\", "chromium"),
        (r"\snap\chromium\", "chromium"),
        (r"\.mozilla\firefox\", "firefox"),
        (r"config\mozilla\firefox\", "firefox"),
    ]
    .into_iter()
    .find(|(mark, _)| lower.contains(mark))
    .map(|(_, name)| name)
}

/// The folder of the browser profile a file belongs to.
fn profile_folder(path: &str) -> String {
    let path = path.replace('/', "\\");
    let lower = path.to_ascii_lowercase();
    if let Some(at) = lower.find(r"\extensions\") {
        return path[..at].to_string();
    }
    let parent = path.rsplit_once('\\').map_or("", |(folder, _)| folder);
    match parent.rsplit_once('\\') {
        // Cookies are kept a folder down.
        Some((above, last)) if last.eq_ignore_ascii_case("network") => above.to_string(),
        _ => parent.to_string(),
    }
}

/// An entry with every field empty but those it begins with.
pub(crate) fn begin(source: &SourceFile, fields: &[&str]) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in fields {
        entry.insert(field.to_string(), Value::Null);
    }
    let browser = browser_of(&source.original_path);
    let folder = match browser {
        Some("safari") => safari_profile(&source.original_path),
        _ => profile_folder(&source.original_path),
    };
    entry.insert("source".into(), json!(source.original_path));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert("browser".into(), json!(browser));
    entry.insert("profile".into(), json!(folder.rsplit('\\').next()));
    entry
}

/// The Safari profile a file belongs to: the identifier of a profile's
/// own folder, and `Default` for a file kept with no profile's.
pub(crate) fn safari_profile(path: &str) -> String {
    let path = path.replace('/', "\\");
    let lower = path.to_ascii_lowercase();
    [r"\profiles\", r"\websitedatastore\"]
        .iter()
        .find_map(|mark| {
            let after = &path[lower.find(mark)? + mark.len()..];
            after.split('\\').next().filter(|name| !name.is_empty())
        })
        .unwrap_or("Default")
        .to_string()
}

/// Runs a reader over each database, and turns what stops one into an
/// entry that says so; what was read before that is kept.
pub(crate) fn each_database(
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
            let mut entry = begin(source, fields);
            entry.insert("error".into(), json!(reason));
            entries.push(Value::Object(entry));
        }
    }
    Ok(entries)
}

pub struct BrowserCookies;

const COOKIE_FIELDS: [&str; 26] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "error",
    "cookie_id",
    "host",
    "name",
    "path",
    "value",
    "encrypted",
    "value_size",
    "created",
    "last_accessed",
    "last_updated",
    "expires",
    "secure",
    "http_only",
    "has_expires",
    "persistent",
    "same_site",
    "priority",
    "source_scheme",
    "source_port",
    "partition",
];

fn named(number: Option<i64>, names: &[(i64, &str)]) -> Option<String> {
    let number = number?;
    Some(
        names
            .iter()
            .find(|(of, _)| *of == number)
            .map_or_else(|| number.to_string(), |(_, name)| name.to_string()),
    )
}

fn flag(number: Option<i64>) -> Option<bool> {
    number.map(|number| number != 0)
}

fn cookies(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let fields = &COOKIE_FIELDS;
    if database.has_table("cookies") {
        return database.rows("cookies", &mut |_, row| {
            let mut entry = begin(source, fields);
            let time = |column: &str| chromium_time(row.integer(column));
            entry.insert("host".into(), json!(row.text("host_key")));
            entry.insert("name".into(), json!(row.text("name")));
            entry.insert("path".into(), json!(row.text("path")));
            let plain = row.text("value").filter(|value| !value.is_empty());
            let sealed = row.blob("encrypted_value").map_or(0, <[u8]>::len);
            entry.insert("encrypted".into(), json!(sealed > 0));
            entry.insert(
                "value_size".into(),
                json!(if sealed > 0 {
                    sealed
                } else {
                    plain.as_ref().map_or(0, String::len)
                }),
            );
            entry.insert("value".into(), json!(plain));
            entry.insert("created".into(), json!(time("creation_utc")));
            entry.insert("last_accessed".into(), json!(time("last_access_utc")));
            entry.insert("last_updated".into(), json!(time("last_update_utc")));
            entry.insert("expires".into(), json!(time("expires_utc")));
            entry.insert("secure".into(), json!(flag(row.integer("is_secure"))));
            entry.insert("http_only".into(), json!(flag(row.integer("is_httponly"))));
            entry.insert(
                "has_expires".into(),
                json!(flag(row.integer("has_expires"))),
            );
            entry.insert(
                "persistent".into(),
                json!(flag(row.integer("is_persistent"))),
            );
            entry.insert(
                "same_site".into(),
                json!(named(
                    row.integer("samesite"),
                    &[(-1, "unspecified"), (0, "none"), (1, "lax"), (2, "strict")]
                )),
            );
            entry.insert(
                "priority".into(),
                json!(named(
                    row.integer("priority"),
                    &[(0, "low"), (1, "medium"), (2, "high")]
                )),
            );
            entry.insert(
                "source_scheme".into(),
                json!(named(
                    row.integer("source_scheme"),
                    &[(0, "unset"), (1, "http"), (2, "https")]
                )),
            );
            entry.insert("source_port".into(), json!(row.integer("source_port")));
            entry.insert(
                "partition".into(),
                json!(row
                    .text("top_frame_site_key")
                    .filter(|site| !site.is_empty())),
            );
            entries.push(Value::Object(entry));
            Ok(())
        });
    }
    if database.has_table("moz_cookies") {
        return database.rows("moz_cookies", &mut |_, row| {
            let mut entry = begin(source, fields);
            let value = row.text("value");
            entry.insert("cookie_id".into(), json!(row.integer("id")));
            entry.insert("host".into(), json!(row.text("host")));
            entry.insert("name".into(), json!(row.text("name")));
            entry.insert("path".into(), json!(row.text("path")));
            entry.insert("encrypted".into(), json!(false));
            entry.insert(
                "value_size".into(),
                json!(value.as_ref().map_or(0, String::len)),
            );
            entry.insert("value".into(), json!(value));
            entry.insert(
                "created".into(),
                json!(firefox_time(row.integer("creationTime"))),
            );
            entry.insert(
                "last_accessed".into(),
                json!(firefox_time(row.integer("lastAccessed"))),
            );
            // Seconds since 1970, and in later versions milliseconds.
            entry.insert(
                "expires".into(),
                json!(row.integer("expiry").and_then(crate::epoch::guessed)),
            );
            entry.insert("secure".into(), json!(flag(row.integer("isSecure"))));
            entry.insert("http_only".into(), json!(flag(row.integer("isHttpOnly"))));
            entry.insert(
                "same_site".into(),
                json!(named(
                    row.integer("sameSite"),
                    &[(0, "none"), (1, "lax"), (2, "strict")]
                )),
            );
            entry.insert(
                "partition".into(),
                json!(row
                    .text("originAttributes")
                    .filter(|origin| !origin.is_empty())),
            );
            entries.push(Value::Object(entry));
            Ok(())
        });
    }
    Err("the database has no table of cookies".into())
}

impl Parser for BrowserCookies {
    fn artifact_id(&self) -> &'static str {
        "browser_cookies"
    }

    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on macOS and Linux; only the folder
        // differs.
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &COOKIE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // Safari's cookies are a file of its own kind; the rest are
        // databases.
        let (safari, others): (Vec<SourceFile>, Vec<SourceFile>) = sources
            .iter()
            .cloned()
            .partition(crate::safari_data::is_binary_cookies);
        let mut entries = each_database(&others, &COOKIE_FIELDS, cookies)?;
        for source in &safari {
            let bytes = source.whole().map_err(|error| ParseError::Io {
                path: source.original_path.clone(),
                source: error,
            })?;
            crate::safari_data::binary_cookies(source, &COOKIE_FIELDS, &bytes, &mut entries);
        }
        Ok(entries)
    }
}

pub struct BrowserAutofill;

const AUTOFILL_FIELDS: [&str; 13] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "error",
    "entry_id",
    "guid",
    "field_name",
    "value",
    "times_used",
    "first_used",
    "last_used",
];

fn autofill(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    if database.has_table("autofill") {
        return database.rows("autofill", &mut |_, row| {
            let mut entry = begin(source, &AUTOFILL_FIELDS);
            // Seconds since 1970 here, unlike the browser's other times.
            let time = |column: &str| {
                row.integer(column)
                    .filter(|seconds| *seconds > 0)
                    .map(|seconds| seconds.saturating_mul(1000))
            };
            entry.insert("field_name".into(), json!(row.text("name")));
            entry.insert("value".into(), json!(row.text("value")));
            entry.insert("times_used".into(), json!(row.integer("count")));
            entry.insert("first_used".into(), json!(time("date_created")));
            entry.insert("last_used".into(), json!(time("date_last_used")));
            entries.push(Value::Object(entry));
            Ok(())
        });
    }
    if database.has_table("moz_formhistory") {
        return database.rows("moz_formhistory", &mut |_, row| {
            let mut entry = begin(source, &AUTOFILL_FIELDS);
            entry.insert("entry_id".into(), json!(row.integer("id")));
            entry.insert("guid".into(), json!(row.text("guid")));
            entry.insert("field_name".into(), json!(row.text("fieldname")));
            entry.insert("value".into(), json!(row.text("value")));
            entry.insert("times_used".into(), json!(row.integer("timesUsed")));
            entry.insert(
                "first_used".into(),
                json!(firefox_time(row.integer("firstUsed"))),
            );
            entry.insert(
                "last_used".into(),
                json!(firefox_time(row.integer("lastUsed"))),
            );
            entries.push(Value::Object(entry));
            Ok(())
        });
    }
    Err("the database has no table of form entries".into())
}

impl Parser for BrowserAutofill {
    fn artifact_id(&self) -> &'static str {
        "browser_autofill"
    }

    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on macOS and Linux; only the folder
        // differs.
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &AUTOFILL_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, &AUTOFILL_FIELDS, autofill)
    }
}

pub struct BrowserExtensions;

const EXTENSION_FIELDS: [&str; 28] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "error",
    "extension_id",
    "kind",
    "name",
    "version",
    "description",
    "author",
    "manifest_version",
    "permissions",
    "host_permissions",
    "update_url",
    "homepage_url",
    "enabled",
    "disable_reasons",
    "location",
    "from_webstore",
    "install_time",
    "update_time",
    "extension_path",
    "source_url",
    "signed_state",
    "has_manifest",
    "in_preferences",
];

/// How a Chromium browser says an extension came to be installed.
const LOCATIONS: [(i64, &str); 11] = [
    (0, "invalid"),
    (1, "internal"),
    (2, "external_pref"),
    (3, "external_registry"),
    (4, "unpacked"),
    (5, "component"),
    (6, "external_pref_download"),
    (7, "external_policy_download"),
    (8, "command_line"),
    (9, "external_policy"),
    (10, "external_component"),
];

/// A list of text from a JSON list: what is not text is given as written.
fn texts(list: Option<&Value>) -> Option<Vec<String>> {
    Some(
        list?
            .as_array()?
            .iter()
            .map(|one| one.as_str().map_or_else(|| one.to_string(), str::to_string))
            .collect(),
    )
}

/// A time a Chromium browser's settings hold as text: microseconds since
/// 1601.
fn settings_time(value: Option<&Value>) -> Option<i64> {
    let value = value?;
    let micros = match value.as_str() {
        Some(text) => text.parse().ok()?,
        None => value.as_i64()?,
    };
    chromium_time(Some(micros))
}

/// One extension's folder of a profile, among the sources.
struct OnDisk<'a> {
    source: &'a SourceFile,
    id: String,
    /// The folder under the extension's own, named for its version.
    version: String,
    manifest: Result<Value, String>,
}

/// What was read of one Chromium profile.
#[derive(Default)]
struct ChromiumProfile<'a> {
    /// The profile's settings, the protected file first.
    settings: Vec<(&'a SourceFile, Result<Value, String>)>,
    on_disk: Vec<OnDisk<'a>>,
    /// An extension's own text in one language, by its ID, its version's
    /// folder and the language, all in lower case.
    messages: HashMap<(String, String, String), Value>,
}

fn read_json(source: &SourceFile) -> Result<Result<Value, String>, ParseError> {
    let bytes = bytes_of(source)?;
    // Some are written with a mark before the text.
    let text = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    Ok(serde_json::from_slice(text).map_err(|e| format!("not read as JSON: {e}")))
}

/// Text an extension gives as `__MSG_name__`, looked up in its own text
/// for its default language, then in English.
fn localized(
    stored: Option<&str>,
    manifest: &Value,
    of: &OnDisk<'_>,
    messages: &HashMap<(String, String, String), Value>,
) -> Option<String> {
    let stored = stored?;
    let Some(name) = stored
        .strip_prefix("__MSG_")
        .and_then(|rest| rest.strip_suffix("__"))
    else {
        return Some(stored.to_string());
    };
    let default = manifest["default_locale"].as_str().unwrap_or("en");
    for language in [default, "en", "en_US", "en_GB"] {
        let key = (
            of.id.to_lowercase(),
            of.version.to_lowercase(),
            language.to_lowercase(),
        );
        let found = messages
            .get(&key)
            .and_then(Value::as_object)
            .and_then(|all| {
                all.iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .and_then(|(_, message)| message["message"].as_str())
            });
        if let Some(text) = found {
            return Some(text.to_string());
        }
    }
    Some(stored.to_string())
}

/// What an extension's own description of itself says.
fn from_manifest(entry: &mut Map<String, Value>, manifest: &Value) {
    let kind = if manifest.get("theme").is_some() {
        "theme"
    } else if manifest.get("app").is_some() {
        "app"
    } else {
        "extension"
    };
    entry.insert("kind".into(), json!(kind));
    entry.insert("version".into(), json!(manifest["version"].as_str()));
    entry.insert("name".into(), json!(manifest["name"].as_str()));
    entry.insert(
        "description".into(),
        json!(manifest["description"].as_str()),
    );
    // Text, or an object holding an address.
    let author = &manifest["author"];
    entry.insert(
        "author".into(),
        json!(author.as_str().or_else(|| author["email"].as_str())),
    );
    entry.insert(
        "manifest_version".into(),
        json!(manifest["manifest_version"].as_i64()),
    );
    entry.insert(
        "permissions".into(),
        json!(texts(manifest.get("permissions"))),
    );
    entry.insert(
        "host_permissions".into(),
        json!(texts(manifest.get("host_permissions"))),
    );
    entry.insert("update_url".into(), json!(manifest["update_url"].as_str()));
    entry.insert(
        "homepage_url".into(),
        json!(manifest["homepage_url"].as_str()),
    );
}

/// What a profile's settings say of an extension.
fn from_settings(entry: &mut Map<String, Value>, setting: &Value, folder: &str) {
    entry.insert("in_preferences".into(), json!(true));
    let reasons = setting.get("disable_reasons");
    let off = reasons.is_some_and(|reasons| match reasons {
        Value::Array(list) => !list.is_empty(),
        Value::Number(number) => number.as_i64() != Some(0),
        _ => false,
    });
    // Older versions say outright; later ones only why not, and of an
    // extension that was never switched off some keep no list of reasons
    // at all. One that is installed (the settings give where) and has no
    // reason against it is on; of an entry with neither nothing is said.
    let enabled = match setting["state"].as_i64() {
        Some(state) => Some(state == 1),
        None if reasons.is_some() || setting.get("path").is_some() => Some(!off),
        None => None,
    };
    entry.insert("enabled".into(), json!(enabled));
    entry.insert(
        "disable_reasons".into(),
        json!(reasons.filter(|_| off).map(Value::to_string)),
    );
    entry.insert(
        "location".into(),
        json!(named(setting["location"].as_i64(), &LOCATIONS)),
    );
    entry.insert(
        "from_webstore".into(),
        json!(setting["from_webstore"].as_bool()),
    );
    entry.insert(
        "install_time".into(),
        json!(settings_time(
            setting
                .get("first_install_time")
                .or_else(|| setting.get("install_time"))
        )),
    );
    entry.insert(
        "update_time".into(),
        json!(settings_time(setting.get("last_update_time"))),
    );
    if let Some(path) = setting["path"].as_str().filter(|path| !path.is_empty()) {
        // Under the profile's own folder unless it says where.
        let whole = if path.contains(':') || path.starts_with('\\') || path.starts_with('/') {
            path.to_string()
        } else {
            format!(r"{folder}\Extensions\{path}")
        };
        // The folder is held with backslashes whatever the endpoint is.
        // One that starts at the root with a single one is a macOS or
        // Linux path, and is given back as it was.
        let whole = if folder.starts_with('\\') && !folder.starts_with(r"\\") {
            whole.replace('\\', "/")
        } else {
            whole
        };
        entry.insert("extension_path".into(), json!(whole));
    }
}

fn chromium_extensions(folder: &str, profile: &ChromiumProfile<'_>, entries: &mut Vec<Value>) {
    let fields = &EXTENSION_FIELDS;
    let mut settings: BTreeMap<String, (&SourceFile, &Value)> = BTreeMap::new();
    let mut read_any = false;
    for (source, read) in &profile.settings {
        match read {
            Ok(all) => {
                read_any = true;
                let Some(found) = all["extensions"]["settings"].as_object() else {
                    continue;
                };
                for (id, setting) in found {
                    settings
                        .entry(id.to_lowercase())
                        .or_insert((source, setting));
                }
            }
            Err(reason) => {
                let mut entry = begin(source, fields);
                entry.insert("error".into(), json!(reason));
                entries.push(Value::Object(entry));
            }
        }
    }
    let mut seen = Vec::new();
    for of in &profile.on_disk {
        let mut entry = begin(of.source, fields);
        entry.insert("extension_id".into(), json!(of.id));
        entry.insert("has_manifest".into(), json!(true));
        entry.insert(
            "extension_path".into(),
            json!(of
                .source
                .original_path
                .rsplit_once(['\\', '/'])
                .map(|(folder, _)| folder)),
        );
        match &of.manifest {
            Ok(manifest) => {
                from_manifest(&mut entry, manifest);
                for field in ["name", "description"] {
                    let text = localized(manifest[field].as_str(), manifest, of, &profile.messages);
                    entry.insert(field.into(), json!(text));
                }
            }
            Err(reason) => {
                entry.insert("error".into(), json!(reason));
            }
        }
        match settings.get(&of.id.to_lowercase()) {
            Some((_, setting)) => from_settings(&mut entry, setting, folder),
            // Nothing can be said of it where no settings were read.
            None => {
                entry.insert("in_preferences".into(), json!(read_any.then_some(false)));
            }
        }
        seen.push(of.id.to_lowercase());
        entries.push(Value::Object(entry));
    }
    // Named in the settings, with no folder under the profile's own: part
    // of the browser, or loaded from somewhere else.
    for (id, (source, setting)) in settings {
        if seen.contains(&id) {
            continue;
        }
        let mut entry = begin(source, fields);
        entry.insert("extension_id".into(), json!(id));
        entry.insert("has_manifest".into(), json!(false));
        if setting["manifest"].is_object() {
            from_manifest(&mut entry, &setting["manifest"]);
        }
        from_settings(&mut entry, setting, folder);
        entries.push(Value::Object(entry));
    }
}

fn firefox_extensions(source: &SourceFile, all: &Value, entries: &mut Vec<Value>) {
    let Some(addons) = all["addons"].as_array() else {
        return;
    };
    for addon in addons {
        let mut entry = begin(source, &EXTENSION_FIELDS);
        let text = |value: &Value| value.as_str().map(str::to_string);
        let named = &addon["defaultLocale"];
        entry.insert("extension_id".into(), json!(text(&addon["id"])));
        entry.insert("kind".into(), json!(text(&addon["type"])));
        entry.insert("name".into(), json!(text(&named["name"])));
        entry.insert("version".into(), json!(text(&addon["version"])));
        entry.insert("description".into(), json!(text(&named["description"])));
        entry.insert("author".into(), json!(text(&named["creator"])));
        entry.insert(
            "manifest_version".into(),
            json!(addon["manifestVersion"].as_i64()),
        );
        let allowed = &addon["userPermissions"];
        entry.insert(
            "permissions".into(),
            json!(texts(allowed.get("permissions"))),
        );
        entry.insert(
            "host_permissions".into(),
            json!(texts(allowed.get("origins"))),
        );
        entry.insert("update_url".into(), json!(text(&addon["updateURL"])));
        entry.insert("homepage_url".into(), json!(text(&named["homepageURL"])));
        entry.insert("enabled".into(), json!(addon["active"].as_bool()));
        let reasons: Vec<&str> = [
            ("userDisabled", "user"),
            ("appDisabled", "app"),
            ("softDisabled", "soft"),
            ("embedderDisabled", "embedder"),
        ]
        .into_iter()
        .filter(|(key, _)| addon[*key].as_bool() == Some(true))
        .map(|(_, reason)| reason)
        .collect();
        entry.insert(
            "disable_reasons".into(),
            json!((!reasons.is_empty()).then(|| reasons.join(", "))),
        );
        entry.insert("location".into(), json!(text(&addon["location"])));
        entry.insert("install_time".into(), json!(addon["installDate"].as_i64()));
        entry.insert("update_time".into(), json!(addon["updateDate"].as_i64()));
        entry.insert("extension_path".into(), json!(text(&addon["path"])));
        entry.insert("source_url".into(), json!(text(&addon["sourceURI"])));
        entry.insert("signed_state".into(), json!(addon["signedState"].as_i64()));
        entry.insert("in_preferences".into(), json!(true));
        entries.push(Value::Object(entry));
    }
}

impl Parser for BrowserExtensions {
    fn artifact_id(&self) -> &'static str {
        "browser_extensions"
    }

    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on macOS and Linux; only the folder
        // differs.
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &EXTENSION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let mut profiles: BTreeMap<String, (String, ChromiumProfile<'_>)> = BTreeMap::new();
        for source in sources {
            let path = source.original_path.replace('/', "\\");
            let lower = path.to_ascii_lowercase();
            let name = lower.rsplit('\\').next().unwrap_or_default();
            if name == "extensions.plist" && crate::safari_data::is_safari(source) {
                let new = || begin(source, &EXTENSION_FIELDS);
                let before = entries.len();
                let read = bytes_of(source)?;
                if let Err(reason) =
                    crate::safari_data::extensions(source, &read, &new, &mut entries)
                {
                    entries.truncate(before);
                    let mut entry = new();
                    entry.insert("error".into(), json!(reason));
                    entries.push(Value::Object(entry));
                }
                continue;
            }
            if name == "extensions.json" {
                match read_json(source)? {
                    Ok(all) => firefox_extensions(source, &all, &mut entries),
                    Err(reason) => {
                        let mut entry = begin(source, &EXTENSION_FIELDS);
                        entry.insert("error".into(), json!(reason));
                        entries.push(Value::Object(entry));
                    }
                }
                continue;
            }
            let folder = profile_folder(&path);
            let profile = &mut profiles
                .entry(folder.to_lowercase())
                .or_insert_with(|| (folder.clone(), ChromiumProfile::default()))
                .1;
            // What follows the profile's folder: the extension, its
            // version's folder, and the file under it.
            let inside: Vec<&str> = path[folder.len()..].split('\\').skip(2).collect();
            match name {
                "secure preferences" => profile.settings.insert(0, (source, read_json(source)?)),
                "preferences" => profile.settings.push((source, read_json(source)?)),
                "manifest.json" if inside.len() == 3 => profile.on_disk.push(OnDisk {
                    source,
                    id: inside[0].to_string(),
                    version: inside[1].to_string(),
                    manifest: read_json(source)?,
                }),
                "messages.json" if inside.len() == 5 => {
                    if let Ok(read) = read_json(source)? {
                        let key = (
                            inside[0].to_lowercase(),
                            inside[1].to_lowercase(),
                            inside[3].to_lowercase(),
                        );
                        profile.messages.insert(key, read);
                    }
                }
                _ => {}
            }
        }
        for (folder, profile) in profiles.values() {
            chromium_extensions(folder, profile, &mut entries);
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_browser_is_told_from_its_folder_on_linux_too() {
        for (path, name) in [
            (
                "/home/ada/.config/google-chrome/Default/Sessions/Session_1",
                "chrome",
            ),
            ("/home/ada/.config/microsoft-edge/Default/Cookies", "edge"),
            ("/home/ada/.config/opera/Cookies", "opera"),
            (
                "/home/ada/.config/BraveSoftware/Brave-Browser/Default/Cookies",
                "brave",
            ),
            ("/home/ada/.config/vivaldi/Default/Cookies", "vivaldi"),
            (
                "/home/ada/.mozilla/firefox/abc.default/cookies.sqlite",
                "firefox",
            ),
            ("/home/ada/.config/chromium/Default/Cookies", "chromium"),
            (
                "/home/ada/snap/chromium/common/chromium/Default/Cookies",
                "chromium",
            ),
            (
                "/home/ada/.var/app/com.google.Chrome/config/google-chrome/Default/Cookies",
                "chrome",
            ),
            (
                "/home/ada/.config/vivaldi-snapshot/Default/Cookies",
                "vivaldi",
            ),
            (
                "/home/ada/snap/firefox/common/.config/mozilla/firefox/x.default/cookies.sqlite",
                "firefox",
            ),
        ] {
            assert_eq!(browser_of(path), Some(name), "{path}");
        }
        assert_eq!(browser_of("/home/ada/.config/notes/Cookies"), None);
    }
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    /// 2024-03-01 00:00:00 UTC, as each browser counts it.
    const MARCH_MS: i64 = 1_709_251_200_000;
    const CHROME_MARCH: i64 = (MARCH_MS + 11_644_473_600_000) * 1000;
    const FIREFOX_MARCH: i64 = MARCH_MS * 1000;

    fn text(text: &str) -> V {
        V::Text(text.to_string())
    }

    const CHROME: &str = r"C:\Users\analyst\AppData\Local\Google\Chrome\User Data\Default";
    const FIREFOX: &str =
        r"C:\Users\analyst\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default";

    #[test]
    fn an_extensions_folder_on_a_mac_is_given_with_its_own_slashes() {
        let setting = json!({"path": "aaaabbbbccccddddeeeeffffgggghhhh/1.2.0_0"});
        let path = |folder: &str| {
            let mut entry = Map::new();
            from_settings(&mut entry, &setting, folder);
            entry["extension_path"].as_str().unwrap().to_string()
        };
        assert_eq!(
            path(r"\Users\ada\Library\Application Support\Google\Chrome\Default"),
            "/Users/ada/Library/Application Support/Google/Chrome/Default/Extensions/aaaabbbbccccddddeeeeffffgggghhhh/1.2.0_0"
        );
        // A Windows folder, and one on a share, keep their backslashes.
        assert!(path(r"C:\Users\ada\Default").starts_with(r"C:\Users\ada\Default\Extensions\"));
        assert!(path(r"\\server\share\Default").starts_with(r"\\server\share\Default\Extensions\"));
    }

    #[test]
    fn safaris_cookies_are_read_from_its_own_kind_of_file() {
        use crate::safari_data::build::{cookie, file};
        let made = 731_000_000.0;
        let pages = vec![
            vec![
                cookie(
                    ".example.org",
                    "session",
                    "/",
                    "abc123",
                    0x5,
                    made + 3600.0,
                    made,
                ),
                cookie("example.com", "theme", "/app", "dark", 0, 0.0, made),
            ],
            vec![cookie("example.net", "id", "/", "", 0x4, made + 60.0, made)],
        ];
        let whole = file(&pages);
        let library = "/Users/ada/Library/Containers/com.apple.Safari/Data/Library";
        let entries = BrowserCookies
            .parse(&[
                SourceFile::from_bytes(format!("{library}/Cookies/Cookies.binarycookies"), whole.clone()),
                SourceFile::from_bytes(
                    format!("{library}/WebKit/WebsiteDataStore/0A1B2C3D-0000/Cookies/Cookies.binarycookies"),
                    whole[..whole.len() - 60].to_vec(),
                ),
                SourceFile::from_bytes("/Users/ada/Library/Cookies/Cookies.binarycookies", b"nope".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("browser_cookies", BrowserCookies.fields(), &entries);

        let first = &entries[0];
        assert_eq!(first["browser"], "safari");
        assert_eq!(first["profile"], "Default");
        assert_eq!(first["username"], "ada");
        assert_eq!(first["host"], ".example.org");
        assert_eq!(first["name"], "session");
        assert_eq!(first["path"], "/");
        assert_eq!(first["value"], "abc123");
        assert_eq!(first["encrypted"], false);
        assert_eq!(first["value_size"], 6);
        assert_eq!(first["secure"], true);
        assert_eq!(first["http_only"], true);
        let made_ms = (731_000_000i64 + 978_307_200) * 1000;
        assert_eq!(first["created"], made_ms);
        assert_eq!(first["expires"], made_ms + 3_600_000);
        assert_eq!(first["has_expires"], true);

        assert_eq!(entries[1]["name"], "theme");
        assert_eq!(entries[1]["secure"], false);
        assert_eq!(entries[1]["expires"], Value::Null);
        assert_eq!(entries[1]["has_expires"], false);
        assert_eq!(entries[2]["host"], "example.net");
        assert_eq!(entries[2]["http_only"], true);

        // A profile's own file, cut short: what is whole is kept and the
        // rest is said.
        assert_eq!(entries[3]["profile"], "0A1B2C3D-0000");
        assert_eq!(entries[3]["name"], "session");
        assert!(entries
            .iter()
            .any(|e| e["profile"] == "0A1B2C3D-0000" && e["error"].is_string()));
        let last = entries.last().unwrap();
        assert_eq!(last["browser"], "safari");
        assert!(last["error"].is_string());
    }

    #[test]
    fn a_file_on_macos_is_known_by_its_browser_profile_and_user() {
        let support = "/Users/ada/Library/Application Support";
        let places = [
            (
                "Google/Chrome/Profile 1/Network/Cookies",
                "chrome",
                "Profile 1",
            ),
            ("Microsoft Edge/Default/Web Data", "edge", "Default"),
            (
                "Microsoft Edge Beta/Profile 2/Web Data",
                "edge",
                "Profile 2",
            ),
            ("Google/Chrome Canary/Default/History", "chrome", "Default"),
            ("Arc/User Data/Default/Network/Cookies", "arc", "Default"),
            ("Vivaldi/Default/Bookmarks", "vivaldi", "Default"),
            (
                "BraveSoftware/Brave-Browser/Default/Cookies",
                "brave",
                "Default",
            ),
            (
                "com.operasoftware.Opera/Default/Cookies",
                "opera",
                "Default",
            ),
            (
                "Firefox/Profiles/ab12cd34.default-release/cookies.sqlite",
                "firefox",
                "ab12cd34.default-release",
            ),
            (
                "Google/Chrome/Default/Extensions/abcdefghijklmnop/1.0_0/manifest.json",
                "chrome",
                "Default",
            ),
        ];
        for (file, browser, profile) in places {
            let source = SourceFile::from_bytes(format!("{support}/{file}"), Vec::new());
            let entry = begin(&source, &[]);
            assert_eq!(entry["browser"], browser, "{file}");
            assert_eq!(entry["profile"], profile, "{file}");
            assert_eq!(entry["username"], "ada", "{file}");
        }
    }

    #[test]
    fn cookies_are_read_from_each_kind_of_browser() {
        let chrome = database(&[(
            "cookies",
            "CREATE TABLE cookies(creation_utc INTEGER NOT NULL,host_key TEXT NOT NULL,top_frame_site_key TEXT NOT NULL,\
             name TEXT NOT NULL,value TEXT NOT NULL,encrypted_value BLOB NOT NULL,path TEXT NOT NULL,expires_utc INTEGER NOT NULL,\
             is_secure INTEGER NOT NULL,is_httponly INTEGER NOT NULL,last_access_utc INTEGER NOT NULL,has_expires INTEGER NOT NULL,\
             is_persistent INTEGER NOT NULL,priority INTEGER NOT NULL,samesite INTEGER NOT NULL,source_scheme INTEGER NOT NULL,\
             source_port INTEGER NOT NULL,last_update_utc INTEGER NOT NULL)",
            vec![
                (1, vec![V::Integer(CHROME_MARCH), text(".files.example"), text(""), text("session"), text(""), V::Blob(vec![0x76, 0x32, 0x30, 1, 2, 3, 4]), text("/"),
                         V::Integer(CHROME_MARCH + 3_600_000_000), V::Integer(1), V::Integer(1), V::Integer(CHROME_MARCH + 60_000_000), V::Integer(1),
                         V::Integer(1), V::Integer(1), V::Integer(1), V::Integer(2), V::Integer(443), V::Integer(CHROME_MARCH)]),
                // Until the browser closes, stored in the clear.
                (2, vec![V::Integer(CHROME_MARCH), text("intranet.example"), text("https://portal.example"), text("lang"), text("en"), V::Blob(vec![]), text("/app"),
                         V::Integer(0), V::Integer(0), V::Integer(0), V::Integer(CHROME_MARCH), V::Integer(0),
                         V::Integer(0), V::Integer(2), V::Integer(-1), V::Integer(1), V::Integer(80), V::Integer(0)]),
            ],
        )]);
        let firefox = database(&[(
            "moz_cookies",
            "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, value TEXT, host TEXT, path TEXT, \
             expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, \
             sameSite INTEGER DEFAULT 0)",
            vec![
                (7, vec![V::Null, text("^userContextId=2"), text("sid"), text("abc123"), text("mail.example"), text("/"),
                         V::Integer(MARCH_MS / 1000 + 3600), V::Integer(FIREFOX_MARCH + 60_000_000), V::Integer(FIREFOX_MARCH), V::Integer(1), V::Integer(0), V::Integer(0), V::Integer(2)]),
                // A later version's expiry, in milliseconds.
                (8, vec![V::Null, text(""), text("pref"), text(""), text("mail.example"), text("/"),
                         V::Integer(MARCH_MS + 3_600_000), V::Integer(FIREFOX_MARCH), V::Integer(FIREFOX_MARCH), V::Integer(0), V::Integer(1), V::Integer(0), V::Integer(0)]),
            ],
        )]);
        let mut sealed = SourceFile::from_bytes(format!(r"{CHROME}\Network\Cookies"), chrome);
        sealed.user_sid = Some("S-1-5-21-1-2-3-1001".into());
        let sources = [
            sealed,
            SourceFile::from_bytes(format!(r"{FIREFOX}\cookies.sqlite"), firefox),
            SourceFile::from_bytes(format!(r"{FIREFOX}\broken\cookies.sqlite"), vec![0u8; 64]),
        ];
        let entries = BrowserCookies.parse(&sources).unwrap();
        crate::assert_declared_fields("browser_cookies", &COOKIE_FIELDS, &entries);
        assert_eq!(entries.len(), 5);

        let first = &entries[0];
        assert_eq!(
            (&first["browser"], &first["profile"]),
            (&json!("chrome"), &json!("Default"))
        );
        assert_eq!(
            (&first["username"], &first["user_sid"]),
            (&json!("analyst"), &json!("S-1-5-21-1-2-3-1001"))
        );
        assert_eq!(first["host"], ".files.example");
        assert_eq!(first["name"], "session");
        assert_eq!(first["value"], Value::Null, "stored encrypted, and left so");
        assert_eq!(
            (&first["encrypted"], &first["value_size"]),
            (&json!(true), &json!(7))
        );
        assert_eq!(first["created"], MARCH_MS);
        assert_eq!(first["last_accessed"], MARCH_MS + 60_000);
        assert_eq!(first["expires"], MARCH_MS + 3_600_000);
        assert_eq!(
            (&first["secure"], &first["http_only"]),
            (&json!(true), &json!(true))
        );
        assert_eq!(first["same_site"], "lax");
        assert_eq!(first["priority"], "medium");
        assert_eq!(
            (&first["source_scheme"], &first["source_port"]),
            (&json!("https"), &json!(443))
        );
        assert_eq!(first["partition"], Value::Null);

        let session = &entries[1];
        assert_eq!(session["value"], "en");
        assert_eq!(
            (&session["encrypted"], &session["value_size"]),
            (&json!(false), &json!(2))
        );
        assert_eq!(session["expires"], Value::Null);
        assert_eq!(
            (&session["has_expires"], &session["persistent"]),
            (&json!(false), &json!(false))
        );
        assert_eq!(session["same_site"], "unspecified");
        assert_eq!(session["last_updated"], Value::Null);
        assert_eq!(session["partition"], "https://portal.example");

        let fox = &entries[2];
        assert_eq!(
            (&fox["browser"], &fox["profile"]),
            (&json!("firefox"), &json!("ab12cd34.default"))
        );
        assert_eq!(fox["cookie_id"], 7);
        assert_eq!(fox["value"], "abc123");
        assert_eq!(fox["encrypted"], false);
        assert_eq!(fox["created"], MARCH_MS);
        assert_eq!(fox["expires"], MARCH_MS + 3_600_000);
        assert_eq!(fox["same_site"], "strict");
        assert_eq!(fox["partition"], "^userContextId=2");
        assert_eq!(entries[3]["expires"], MARCH_MS + 3_600_000);

        // What is not a database is an entry that says so.
        assert!(entries[4]["error"].is_string());
        assert_eq!(entries[4]["host"], Value::Null);
    }

    #[test]
    fn what_was_typed_into_forms_is_read_from_each_kind_of_browser() {
        let chrome = database(&[(
            "autofill",
            "CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER DEFAULT 0, \
             date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1)",
            vec![(1, vec![text("email"), text("Analyst@Lab.example"), text("analyst@lab.example"), V::Integer(MARCH_MS / 1000), V::Integer(MARCH_MS / 1000 + 60), V::Integer(4)])],
        )]);
        let firefox = database(&[(
            "moz_formhistory",
            "CREATE TABLE moz_formhistory (id INTEGER PRIMARY KEY, fieldname TEXT NOT NULL, value TEXT NOT NULL, timesUsed INTEGER, \
             firstUsed INTEGER, lastUsed INTEGER, guid TEXT)",
            vec![(3, vec![V::Null, text("searchbar-history"), text("wipe free space"), V::Integer(2), V::Integer(FIREFOX_MARCH), V::Integer(FIREFOX_MARCH + 60_000_000), text("Zx9+aa")])],
        )]);
        let other = database(&[("meta", "CREATE TABLE meta(key TEXT, value TEXT)", vec![])]);
        let sources = [
            SourceFile::from_bytes(format!(r"{CHROME}\Web Data"), chrome),
            SourceFile::from_bytes(format!(r"{FIREFOX}\formhistory.sqlite"), firefox),
            SourceFile::from_bytes(
                r"C:\Users\analyst\AppData\Local\Microsoft\Edge\User Data\Profile 1\Web Data",
                other,
            ),
        ];
        let entries = BrowserAutofill.parse(&sources).unwrap();
        crate::assert_declared_fields("browser_autofill", &AUTOFILL_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["field_name"], "email");
        assert_eq!(entries[0]["value"], "Analyst@Lab.example");
        assert_eq!(entries[0]["times_used"], 4);
        assert_eq!(entries[0]["first_used"], MARCH_MS);
        assert_eq!(entries[0]["last_used"], MARCH_MS + 60_000);
        assert_eq!(entries[0]["entry_id"], Value::Null);
        assert_eq!(entries[1]["browser"], "firefox");
        assert_eq!(entries[1]["entry_id"], 3);
        assert_eq!(entries[1]["guid"], "Zx9+aa");
        assert_eq!(entries[1]["value"], "wipe free space");
        assert_eq!(entries[1]["last_used"], MARCH_MS + 60_000);
        // A database without the table is said to be one.
        assert_eq!(
            (&entries[2]["browser"], &entries[2]["profile"]),
            (&json!("edge"), &json!("Profile 1"))
        );
        assert!(entries[2]["error"].as_str().unwrap().contains("no table"));
    }

    fn file(path: String, content: &Value) -> SourceFile {
        SourceFile::from_bytes(path, content.to_string().into_bytes())
    }

    #[test]
    fn a_chromium_extension_is_its_folder_and_what_the_settings_say_of_it() {
        const STORE: &str = "aaaabbbbccccddddeeeeffffgggghhhh";
        const LOADED: &str = "ppppoooonnnnmmmmllllkkkkjjjjiiii";
        const STRAY: &str = "zzzzyyyyxxxxwwwwvvvvuuuuttttssss";
        const QUIET: &str = "qqqqrrrrsssstttuuuuvvvvwwwwxxxxy";
        const BARE: &str = "bbbbaaaarrrreeeebbbbaaaarrrreeee";
        let install = (CHROME_MARCH).to_string();
        let sources = [
            file(
                format!(r"{CHROME}\Extensions\{STORE}\1.2.0_0\manifest.json"),
                &json!({"name": "__MSG_appName__", "description": "__MSG_missing__", "version": "1.2.0", "manifest_version": 3,
                        "default_locale": "en", "permissions": ["tabs", "storage"], "host_permissions": ["<all_urls>"],
                        "update_url": "https://clients2.google.com/service/update2/crx", "author": {"email": "dev@vendor.example"}}),
            ),
            file(
                format!(r"{CHROME}\Extensions\{STORE}\1.2.0_0\_locales\en\messages.json"),
                &json!({"APPNAME": {"message": "Tab Saver"}}),
            ),
            // On disk, and not named by the settings.
            file(
                format!(r"{CHROME}\Extensions\{STRAY}\0.1_0\manifest.json"),
                &json!({"name": "Old", "version": "0.1", "theme": {}}),
            ),
            file(
                format!(r"{CHROME}\Secure Preferences"),
                &json!({"extensions": {"settings": {
                    STORE: {"first_install_time": install, "last_update_time": install, "location": 1, "from_webstore": true,
                            "path": format!(r"{STORE}\1.2.0_0"), "disable_reasons": []},
                    LOADED: {"install_time": install, "location": 4, "from_webstore": false, "state": 0,
                             "path": r"C:\Users\analyst\Downloads\helper", "disable_reasons": 1,
                             "manifest": {"name": "Helper", "version": "9.9", "permissions": ["webRequest", {"fileSystem": ["write"]}]}},
                    // Installed, never switched off, and no list of reasons kept.
                    QUIET: {"first_install_time": install, "last_update_time": install, "location": 1, "from_webstore": true,
                            "path": format!(r"{QUIET}\0.10_1"), "manifest": {"name": "Sheets", "version": "0.10", "app": {}}},
                    // Named, and nothing said of where it is or its state.
                    BARE: {"location": 1},
                }}}),
            ),
            // The plain settings name one of them too: the protected file
            // is believed.
            file(
                format!(r"{CHROME}\Preferences"),
                &json!({"extensions": {"settings": {STORE: {"location": 5}}}}),
            ),
        ];
        let entries = BrowserExtensions.parse(&sources).unwrap();
        crate::assert_declared_fields("browser_extensions", &EXTENSION_FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        let of = |id: &str| entries.iter().find(|e| e["extension_id"] == id).unwrap();

        let quiet = of(QUIET);
        assert_eq!(
            quiet["enabled"], true,
            "installed, with no reason against it"
        );
        assert_eq!(quiet["disable_reasons"], Value::Null);
        assert_eq!(of(BARE)["enabled"], Value::Null, "nothing to go by");

        let store = of(STORE);
        assert_eq!(store["name"], "Tab Saver");
        assert_eq!(
            store["description"], "__MSG_missing__",
            "left as stored where its text was not found"
        );
        assert_eq!(
            (&store["browser"], &store["profile"]),
            (&json!("chrome"), &json!("Default"))
        );
        assert_eq!(store["version"], "1.2.0");
        assert_eq!(store["kind"], "extension");
        assert_eq!(store["author"], "dev@vendor.example");
        assert_eq!(store["manifest_version"], 3);
        assert_eq!(store["permissions"], json!(["tabs", "storage"]));
        assert_eq!(store["host_permissions"], json!(["<all_urls>"]));
        assert_eq!(store["location"], "internal");
        assert_eq!(store["from_webstore"], true);
        assert_eq!(store["enabled"], true);
        assert_eq!(store["disable_reasons"], Value::Null);
        assert_eq!(store["install_time"], MARCH_MS);
        assert_eq!(store["update_time"], MARCH_MS);
        assert_eq!(
            store["extension_path"],
            format!(r"{CHROME}\Extensions\{STORE}\1.2.0_0")
        );
        assert_eq!(
            (&store["has_manifest"], &store["in_preferences"]),
            (&json!(true), &json!(true))
        );
        assert!(store["source"].as_str().unwrap().ends_with("manifest.json"));

        // Loaded from a folder outside the profile, and switched off.
        let loaded = of(LOADED);
        assert_eq!(loaded["name"], "Helper");
        assert_eq!(loaded["location"], "unpacked");
        assert_eq!(loaded["enabled"], false);
        assert_eq!(loaded["disable_reasons"], "1");
        assert_eq!(
            loaded["extension_path"],
            r"C:\Users\analyst\Downloads\helper"
        );
        assert_eq!(
            loaded["permissions"],
            json!(["webRequest", r#"{"fileSystem":["write"]}"#])
        );
        assert_eq!(
            (&loaded["has_manifest"], &loaded["in_preferences"]),
            (&json!(false), &json!(true))
        );
        assert!(loaded["source"]
            .as_str()
            .unwrap()
            .ends_with("Secure Preferences"));

        let stray = of(STRAY);
        assert_eq!(stray["kind"], "theme");
        assert_eq!(stray["in_preferences"], false);
        assert_eq!(stray["enabled"], Value::Null);
    }

    #[test]
    fn firefox_extensions_and_a_file_that_is_not_json() {
        let sources = [
            file(
                format!(r"{FIREFOX}\extensions.json"),
                &json!({"schemaVersion": 36, "addons": [
                    {"id": "helper@vendor.example", "version": "2.0", "type": "extension", "manifestVersion": 2,
                     "defaultLocale": {"name": "Helper", "description": "Helps", "creator": "Vendor", "homepageURL": "https://vendor.example"},
                     "active": false, "userDisabled": true, "appDisabled": false, "installDate": MARCH_MS, "updateDate": MARCH_MS + 1000,
                     "path": format!(r"{FIREFOX}\extensions\helper@vendor.example.xpi"), "location": "app-profile",
                     "sourceURI": "https://downloads.example/helper.xpi", "signedState": 0,
                     "userPermissions": {"permissions": ["cookies"], "origins": ["*://*/*"]}},
                    {"id": "default-theme@mozilla.org", "type": "theme", "active": true, "location": "app-builtin"},
                ]}),
            ),
            SourceFile::from_bytes(format!(r"{CHROME}\Preferences"), b"{not json".to_vec()),
        ];
        let entries = BrowserExtensions.parse(&sources).unwrap();
        crate::assert_declared_fields("browser_extensions", &EXTENSION_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let helper = &entries[0];
        assert_eq!(
            (&helper["browser"], &helper["profile"]),
            (&json!("firefox"), &json!("ab12cd34.default"))
        );
        assert_eq!(helper["extension_id"], "helper@vendor.example");
        assert_eq!(helper["name"], "Helper");
        assert_eq!(helper["author"], "Vendor");
        assert_eq!(helper["enabled"], false);
        assert_eq!(helper["disable_reasons"], "user");
        assert_eq!(helper["install_time"], MARCH_MS);
        assert_eq!(helper["update_time"], MARCH_MS + 1000);
        assert_eq!(helper["location"], "app-profile");
        assert_eq!(helper["source_url"], "https://downloads.example/helper.xpi");
        assert_eq!(helper["signed_state"], 0);
        assert_eq!(helper["permissions"], json!(["cookies"]));
        assert_eq!(helper["host_permissions"], json!(["*://*/*"]));
        assert_eq!(entries[1]["kind"], "theme");
        assert_eq!(entries[1]["enabled"], true);
        assert_eq!(entries[1]["disable_reasons"], Value::Null);
        assert!(entries[2]["error"].as_str().unwrap().contains("JSON"));
        assert_eq!(entries[2]["browser"], "chrome");
    }
}
