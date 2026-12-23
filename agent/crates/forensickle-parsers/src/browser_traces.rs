//! What a browser keeps besides its history that says where its user has
//! been: the sign-ins it saved, the small pictures of the sites it showed,
//! and what it learned of what is typed into its address bar.
//!
//! Every entry begins as those of `browser_data` do:
//!   source, username, user_sid   the file, and whose profile it is in
//!   browser             `chrome`, `edge`, `brave`, `opera`, `firefox` or
//!                       `safari`
//!   profile             the browser profile: the folder the file is in
//!   error               set on an entry that stands for a file that
//!                       could not be read
//! Times are UTC epoch milliseconds.
//!
//! `browser_logins`: one entry for each sign-in a browser saved, each site
//! it was told never to save one for, and each site where the offer to save
//! one was turned down. Chrome, Edge, Brave and Opera keep these in
//! `Login Data`, and those saved to the user's online account in
//! `Login Data For Account`; Firefox keeps them in `logins.json`.
//! Nothing is decrypted: the Chromium browsers store the password
//! encrypted with a key tied to the user's Windows account, and Firefox
//! stores the user name and the password encrypted with the key in its
//! `key4.db`, which is collected beside it.
//!   record              `login`, `never_save` (the user asked never to
//!                       save one for the site) or `save_declined` (the
//!                       offer to save was turned down, `dismissals` times)
//!   login_id, guid      the browser's own identifiers for it
//!   url                 the page the sign-in is for
//!   action_url          where the form sent it
//!   realm               the site, or for a sign-in the site itself asked
//!                       for, the site and the name it gave
//!   account             the user name signed in with; for Firefox, empty,
//!                       since it is stored encrypted
//!   account_encrypted   true where the user name is stored encrypted
//!   username_field, password_field
//!                       the fields of the page they were typed into
//!   password_saved      whether a password is stored (encrypted)
//!   form_kind           `form`, `basic`, `digest`, `other` or
//!                       `username_only`: how the site asked for it. For
//!                       Firefox, `form` or `http_authentication`: its
//!                       file says that the site itself asked, and not
//!                       whether that was basic or digest
//!   how_saved           `form_submission` (saved when a form was sent),
//!                       `generated` (made up by the browser),
//!                       `api` (given by the site), `manually_added`,
//!                       `imported` or `received_via_sharing`
//!   display_name, federation_url
//!                       for a sign-in through another site, its name and
//!                       that site
//!   created, last_used, last_filled, password_changed
//!   times_used
//!   insecure            what the browser found wrong with the password:
//!                       `leaked`, `phished`, `weak`, `reused`
//!   dismissals          how often the offer to save was turned down
//!   account_store       true for a sign-in saved to the user's online
//!                       account (`Login Data For Account`)
//!
//! `browser_favicons`: one entry for each page a site picture was shown
//! for, and for each picture shown for no page still listed. The pictures
//! are kept apart from the history and are not cleared with it, so the
//! pages here may be gone from the history.
//!   page_url            the page
//!   via_redirect        true where the page led to the one the picture
//!                       came from
//!   icon_url            where the picture came from
//!   icon_type           `favicon`, `touch_icon`, `touch_precomposed_icon`
//!                       or `web_manifest_icon`; for Firefox, `favicon`,
//!                       or `site_root` for the picture at the site's root;
//!                       for Safari, `favicon`, or `rejected` for a
//!                       picture it asked for and would not use, which
//!                       still says the page was opened
//!   sizes               its sizes, as `16x16`; `any` for a drawing that
//!                       can be any size
//!   icon_updated        when the picture was last fetched
//!   icon_requested      when it was last shown, where the browser keeps it
//!   icon_expires        when Firefox would fetch it again
//!   icon_id, mapping_id the browser's own numbers for the picture and for
//!                       its link to the page
//!
//! `browser_suggestions`: what a Chromium browser keeps to finish what is
//! typed in its address bar. Chrome, Edge, Brave and Opera, and from
//! Safari the sites of its start page.
//!   record              `shortcut`: something typed and the page it was
//!                       taken to, from `Shortcuts`;
//!                       `predictor`: something typed and a page it led
//!                       to or did not, from `Network Action Predictor`;
//!                       `top_site`: a site shown on the new tab page,
//!                       from `Top Sites`. For Safari, from
//!                       `TopSites.plist`: `top_site`,
//!                       `top_site_built_in` (one Safari put there
//!                       itself, which says nothing of the person) and
//!                       `top_site_removed` (one the person took off)
//!   typed               what was typed
//!   url, title          the page; for a shortcut, the title is what the
//!                       suggestion showed
//!   description         what the suggestion showed under it
//!   filled_in           what the suggestion put in the address bar
//!   transition          how the page was reached: `link`, `typed`,
//!                       `auto_bookmark`, `auto_subframe`,
//!                       `manual_subframe`, `generated`, `auto_toplevel`,
//!                       `form_submit`, `reload`, `keyword`,
//!                       `keyword_generated`
//!   match_type          the kind of suggestion it was: `url_what_you_typed`,
//!                       `history_url`, `history_title`, `history_body`,
//!                       `history_keyword`, `navsuggest`,
//!                       `search_what_you_typed`, `search_history`,
//!                       `search_suggest`; others as the browser numbers them
//!   keyword             the search engine's keyword, where one was used
//!   last_used           when the shortcut was last taken
//!   hits                how often it was taken; for the predictor, how
//!                       often what was typed led to the page
//!   misses              for the predictor, how often it did not
//!   rank                a top site's place, from 0
//!   shortcut_id         the browser's own ID for a shortcut

use std::collections::{BTreeMap, HashMap};

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::browser::chromium_time;
use crate::browser_data::{begin, each_database};
use crate::lnk::bytes_of;
use crate::sqlite::Database;
use crate::{ParseError, Parser, SourceFile};

/// The name of a file, in lower case.
fn file_name(source: &SourceFile) -> String {
    source
        .original_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// A number's name in a list of them, or the number itself.
fn named(number: Option<i64>, names: &[&str]) -> Option<String> {
    let number = number?;
    Some(
        usize::try_from(number)
            .ok()
            .and_then(|at| names.get(at))
            .map_or_else(|| number.to_string(), |name| name.to_string()),
    )
}

/// Text that is there and not empty.
fn some(text: Option<String>) -> Option<String> {
    text.filter(|text| !text.is_empty())
}

// ---------------------------------------------------------------- logins

pub struct BrowserLogins;

const LOGIN_ALL: [&str; 29] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "error",
    "record",
    "login_id",
    "guid",
    "url",
    "action_url",
    "realm",
    "account",
    "account_encrypted",
    "username_field",
    "password_field",
    "password_saved",
    "form_kind",
    "how_saved",
    "display_name",
    "federation_url",
    "created",
    "last_used",
    "last_filled",
    "password_changed",
    "times_used",
    "insecure",
    "dismissals",
    "account_store",
];

fn chromium_logins(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let account_store = file_name(source) == "login data for account";
    let mut insecure: HashMap<i64, Vec<String>> = HashMap::new();
    if database.has_table("insecure_credentials") {
        database.rows("insecure_credentials", &mut |_, row| {
            if let (Some(login), Some(kind)) =
                (row.integer("parent_id"), row.integer("insecurity_type"))
            {
                insecure
                    .entry(login)
                    .or_default()
                    .extend(named(Some(kind), &["leaked", "phished", "weak", "reused"]));
            }
            Ok(())
        })?;
    }
    let start = |record: &str| {
        let mut entry = begin(source, &LOGIN_ALL);
        entry.insert("record".into(), json!(record));
        entry.insert("account_store".into(), json!(account_store));
        entry
    };
    if !database.has_table("logins") {
        return Err("the database has no table of saved sign-ins".into());
    }
    database.rows("logins", &mut |number, row| {
        let never = row.integer("blacklisted_by_user").unwrap_or(0) != 0;
        let mut entry = start(if never { "never_save" } else { "login" });
        let time = |column: &str| chromium_time(row.integer(column));
        let id = row.integer("id").unwrap_or(number);
        entry.insert("login_id".into(), json!(id));
        entry.insert("url".into(), json!(some(row.text("origin_url"))));
        entry.insert("action_url".into(), json!(some(row.text("action_url"))));
        entry.insert("realm".into(), json!(some(row.text("signon_realm"))));
        entry.insert("account".into(), json!(some(row.text("username_value"))));
        entry.insert("account_encrypted".into(), json!(false));
        entry.insert(
            "username_field".into(),
            json!(some(row.text("username_element"))),
        );
        entry.insert(
            "password_field".into(),
            json!(some(row.text("password_element"))),
        );
        entry.insert(
            "password_saved".into(),
            json!(row
                .blob("password_value")
                .is_some_and(|sealed| !sealed.is_empty())),
        );
        entry.insert(
            "form_kind".into(),
            json!(named(
                row.integer("scheme"),
                &["form", "basic", "digest", "other", "username_only"]
            )),
        );
        entry.insert(
            "how_saved".into(),
            json!(named(
                row.integer("password_type"),
                &[
                    "form_submission",
                    "generated",
                    "api",
                    "manually_added",
                    "imported",
                    "received_via_sharing"
                ]
            )),
        );
        entry.insert("display_name".into(), json!(some(row.text("display_name"))));
        entry.insert(
            "federation_url".into(),
            json!(some(row.text("federation_url"))),
        );
        entry.insert("created".into(), json!(time("date_created")));
        entry.insert("last_used".into(), json!(time("date_last_used")));
        entry.insert("last_filled".into(), json!(time("date_last_filled")));
        entry.insert(
            "password_changed".into(),
            json!(time("date_password_modified")),
        );
        entry.insert("times_used".into(), json!(row.integer("times_used")));
        entry.insert(
            "insecure".into(),
            json!(insecure.get(&id).filter(|kinds| !kinds.is_empty())),
        );
        entries.push(Value::Object(entry));
        Ok(())
    })?;
    if database.has_table("stats") {
        database.rows("stats", &mut |_, row| {
            let mut entry = start("save_declined");
            entry.insert("url".into(), json!(some(row.text("origin_domain"))));
            entry.insert("account".into(), json!(some(row.text("username_value"))));
            entry.insert("account_encrypted".into(), json!(false));
            entry.insert("dismissals".into(), json!(row.integer("dismissal_count")));
            entry.insert(
                "last_used".into(),
                json!(chromium_time(row.integer("update_time"))),
            );
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    Ok(())
}

fn firefox_logins(source: &SourceFile, all: &Value, entries: &mut Vec<Value>) {
    let number = |value: &Value| value.as_i64().filter(|n| *n > 0);
    let text = |value: &Value| value.as_str().filter(|s| !s.is_empty()).map(str::to_string);
    for login in all["logins"].as_array().into_iter().flatten() {
        let mut entry = begin(source, &LOGIN_ALL);
        let realm = text(&login["httpRealm"]);
        entry.insert("record".into(), json!("login"));
        entry.insert("account_store".into(), json!(false));
        entry.insert("login_id".into(), json!(login["id"].as_i64()));
        entry.insert("guid".into(), json!(text(&login["guid"])));
        entry.insert("url".into(), json!(text(&login["hostname"])));
        entry.insert("action_url".into(), json!(text(&login["formSubmitURL"])));
        entry.insert("realm".into(), json!(realm));
        entry.insert(
            "account_encrypted".into(),
            json!(text(&login["encryptedUsername"]).is_some()),
        );
        entry.insert(
            "username_field".into(),
            json!(text(&login["usernameField"])),
        );
        entry.insert(
            "password_field".into(),
            json!(text(&login["passwordField"])),
        );
        entry.insert(
            "password_saved".into(),
            json!(text(&login["encryptedPassword"]).is_some()),
        );
        entry.insert(
            "form_kind".into(),
            // A realm means the site asked with HTTP authentication. The
            // file does not keep which scheme it asked with.
            json!(if realm.is_some() {
                "http_authentication"
            } else {
                "form"
            }),
        );
        entry.insert("created".into(), json!(number(&login["timeCreated"])));
        entry.insert("last_used".into(), json!(number(&login["timeLastUsed"])));
        entry.insert(
            "password_changed".into(),
            json!(number(&login["timePasswordChanged"])),
        );
        entry.insert("times_used".into(), json!(login["timesUsed"].as_i64()));
        entries.push(Value::Object(entry));
    }
    // Sites Firefox was told never to save a sign-in for are kept in its
    // permissions database, not here.
}

impl Parser for BrowserLogins {
    fn artifact_id(&self) -> &'static str {
        "browser_logins"
    }
    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on macOS and Linux; only the folder
        // differs.
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }
    fn fields(&self) -> &'static [&'static str] {
        &LOGIN_ALL
    }
    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let chromium: Vec<SourceFile> = sources
            .iter()
            .filter(|source| {
                let name = file_name(source);
                name.starts_with("login data") && !name.ends_with("-journal")
            })
            .cloned()
            .collect();
        let mut entries = each_database(&chromium, &LOGIN_ALL, chromium_logins)?;
        for source in sources.iter().filter(|s| file_name(s) == "logins.json") {
            let read = bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|data| {
                    serde_json::from_slice::<Value>(&data).map_err(|e| format!("not JSON: {e}"))
                });
            match read {
                Ok(all) => firefox_logins(source, &all, &mut entries),
                Err(why) => {
                    let mut entry = begin(source, &LOGIN_ALL);
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

// -------------------------------------------------------------- favicons

pub struct BrowserFavicons;

const FAVICON_ALL: [&str; 16] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "error",
    "page_url",
    "via_redirect",
    "icon_url",
    "icon_type",
    "sizes",
    "icon_updated",
    "icon_requested",
    "icon_expires",
    "icon_id",
    "mapping_id",
];

/// What is known of one picture.
#[derive(Default)]
struct Icon {
    url: Option<String>,
    kind: Option<String>,
    sizes: Vec<String>,
    updated: Option<i64>,
    requested: Option<i64>,
    expires: Option<i64>,
}

fn size_of(width: Option<i64>, height: Option<i64>) -> Option<String> {
    match (width?, height.or(width)?) {
        (0, _) => None,
        // The largest a size can be is how a drawing is marked.
        (65535, _) => Some("any".into()),
        (w, h) => Some(format!("{w}x{h}")),
    }
}

fn favicon_entry(source: &SourceFile, id: i64, icon: &Icon) -> serde_json::Map<String, Value> {
    let mut entry = begin(source, &FAVICON_ALL);
    entry.insert("icon_id".into(), json!(id));
    entry.insert("icon_url".into(), json!(icon.url));
    entry.insert("icon_type".into(), json!(icon.kind));
    entry.insert(
        "sizes".into(),
        json!((!icon.sizes.is_empty()).then(|| icon.sizes.join(", "))),
    );
    entry.insert("icon_updated".into(), json!(icon.updated));
    entry.insert("icon_requested".into(), json!(icon.requested));
    entry.insert("icon_expires".into(), json!(icon.expires));
    entry
}

fn chromium_favicons(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let mut icons: BTreeMap<i64, Icon> = BTreeMap::new();
    database.rows("favicons", &mut |number, row| {
        let icon = icons
            .entry(row.integer("id").unwrap_or(number))
            .or_default();
        icon.url = some(row.text("url"));
        icon.kind = row.integer("icon_type").map(|kind| {
            match kind {
                1 => "favicon",
                2 => "touch_icon",
                4 => "touch_precomposed_icon",
                8 => "web_manifest_icon",
                _ => return kind.to_string(),
            }
            .to_string()
        });
        Ok(())
    })?;
    if database.has_table("favicon_bitmaps") {
        database.rows("favicon_bitmaps", &mut |_, row| {
            let Some(icon) = row.integer("icon_id").and_then(|id| icons.get_mut(&id)) else {
                return Ok(());
            };
            if let Some(size) = size_of(row.integer("width"), row.integer("height")) {
                if !icon.sizes.contains(&size) {
                    icon.sizes.push(size);
                }
            }
            let latest = |now: Option<i64>, more: Option<i64>| now.max(more);
            icon.updated = latest(icon.updated, chromium_time(row.integer("last_updated")));
            icon.requested = latest(icon.requested, chromium_time(row.integer("last_requested")));
            Ok(())
        })?;
    }
    let mut shown = std::collections::HashSet::new();
    if database.has_table("icon_mapping") {
        database.rows("icon_mapping", &mut |number, row| {
            let id = row.integer("icon_id").unwrap_or(0);
            shown.insert(id);
            let none = Icon::default();
            let mut entry = favicon_entry(source, id, icons.get(&id).unwrap_or(&none));
            entry.insert(
                "mapping_id".into(),
                json!(row.integer("id").unwrap_or(number)),
            );
            entry.insert("page_url".into(), json!(some(row.text("page_url"))));
            entry.insert(
                "via_redirect".into(),
                json!(row.integer("page_url_type").map(|kind| kind == 1)),
            );
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    for (id, icon) in &icons {
        if !shown.contains(id) {
            entries.push(Value::Object(favicon_entry(source, *id, icon)));
        }
    }
    Ok(())
}

fn firefox_favicons(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let mut icons: BTreeMap<i64, Icon> = BTreeMap::new();
    database.rows("moz_icons", &mut |number, row| {
        let icon = icons
            .entry(row.integer("id").unwrap_or(number))
            .or_default();
        icon.url = some(row.text("icon_url"));
        icon.kind = Some(
            if row.integer("root").unwrap_or(0) != 0 {
                "site_root"
            } else {
                "favicon"
            }
            .into(),
        );
        icon.sizes.extend(size_of(row.integer("width"), None));
        icon.expires = row.integer("expire_ms").filter(|ms| *ms > 0);
        Ok(())
    })?;
    let mut pages: HashMap<i64, String> = HashMap::new();
    if database.has_table("moz_pages_w_icons") {
        database.rows("moz_pages_w_icons", &mut |number, row| {
            if let Some(url) = some(row.text("page_url")) {
                pages.insert(row.integer("id").unwrap_or(number), url);
            }
            Ok(())
        })?;
    }
    let mut shown = std::collections::HashSet::new();
    if database.has_table("moz_icons_to_pages") {
        database.rows("moz_icons_to_pages", &mut |_, row| {
            let id = row.integer("icon_id").unwrap_or(0);
            shown.insert(id);
            let none = Icon::default();
            let mut entry = favicon_entry(source, id, icons.get(&id).unwrap_or(&none));
            entry.insert(
                "page_url".into(),
                json!(row.integer("page_id").and_then(|page| pages.get(&page))),
            );
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    for (id, icon) in &icons {
        if !shown.contains(id) {
            entries.push(Value::Object(favicon_entry(source, *id, icon)));
        }
    }
    Ok(())
}

impl Parser for BrowserFavicons {
    fn artifact_id(&self) -> &'static str {
        "browser_favicons"
    }
    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on macOS and Linux; only the folder
        // differs.
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }
    fn fields(&self) -> &'static [&'static str] {
        &FAVICON_ALL
    }
    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, &FAVICON_ALL, |source, database, entries| {
            if crate::safari_data::has_favicons(database) {
                let new = || begin(source, &FAVICON_ALL);
                crate::safari_data::favicons(database, &new, entries)
            } else if database.has_table("moz_icons") {
                firefox_favicons(source, database, entries)
            } else if database.has_table("favicons") {
                chromium_favicons(source, database, entries)
            } else {
                Err("the database has no table of site pictures".into())
            }
        })
    }
}

// ----------------------------------------------------------- suggestions

pub struct BrowserSuggestions;

const SUGGESTION_FIELDS: [&str; 20] = [
    "source",
    "username",
    "user_sid",
    "browser",
    "profile",
    "error",
    "record",
    "typed",
    "url",
    "title",
    "description",
    "filled_in",
    "transition",
    "match_type",
    "keyword",
    "last_used",
    "hits",
    "misses",
    "rank",
    "shortcut_id",
];

fn suggestions(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let start = |record: &str| {
        let mut entry = begin(source, &SUGGESTION_FIELDS);
        entry.insert("record".into(), json!(record));
        entry
    };
    let mut known = false;
    if database.has_table("omni_box_shortcuts") {
        known = true;
        database.rows("omni_box_shortcuts", &mut |_, row| {
            let mut entry = start("shortcut");
            entry.insert("shortcut_id".into(), json!(some(row.text("id"))));
            entry.insert("typed".into(), json!(row.text("text")));
            entry.insert("url".into(), json!(some(row.text("url"))));
            entry.insert("title".into(), json!(some(row.text("contents"))));
            entry.insert("description".into(), json!(some(row.text("description"))));
            entry.insert("filled_in".into(), json!(some(row.text("fill_into_edit"))));
            // The lowest byte is how the page was reached; the rest are
            // marks on it.
            entry.insert(
                "transition".into(),
                json!(named(
                    row.integer("transition").map(|t| t & 0xff),
                    &[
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
                        "keyword_generated"
                    ]
                )),
            );
            entry.insert(
                "match_type".into(),
                json!(named(
                    row.integer("type"),
                    &[
                        "url_what_you_typed",
                        "history_url",
                        "history_title",
                        "history_body",
                        "history_keyword",
                        "navsuggest",
                        "search_what_you_typed",
                        "search_history",
                        "search_suggest"
                    ]
                )),
            );
            entry.insert("keyword".into(), json!(some(row.text("keyword"))));
            entry.insert(
                "last_used".into(),
                json!(chromium_time(row.integer("last_access_time"))),
            );
            entry.insert("hits".into(), json!(row.integer("number_of_hits")));
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    if database.has_table("network_action_predictor") {
        known = true;
        database.rows("network_action_predictor", &mut |_, row| {
            let mut entry = start("predictor");
            entry.insert("typed".into(), json!(row.text("user_text")));
            entry.insert("url".into(), json!(some(row.text("url"))));
            entry.insert("hits".into(), json!(row.integer("number_of_hits")));
            entry.insert("misses".into(), json!(row.integer("number_of_misses")));
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    if database.has_table("top_sites") {
        known = true;
        database.rows("top_sites", &mut |_, row| {
            let mut entry = start("top_site");
            entry.insert("url".into(), json!(some(row.text("url"))));
            entry.insert("title".into(), json!(some(row.text("title"))));
            entry.insert("rank".into(), json!(row.integer("url_rank")));
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    if known {
        Ok(())
    } else {
        Err("the database has none of the tables of the address bar".into())
    }
}

impl Parser for BrowserSuggestions {
    fn artifact_id(&self) -> &'static str {
        "browser_suggestions"
    }
    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on macOS and Linux; only the folder
        // differs.
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }
    fn fields(&self) -> &'static [&'static str] {
        &SUGGESTION_FIELDS
    }
    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // Safari keeps the sites of its start page in a list of its own.
        let (lists, others): (Vec<SourceFile>, Vec<SourceFile>) =
            sources.iter().cloned().partition(|source| {
                crate::safari_data::is_safari(source)
                    && crate::safari_data::name_of(source).ends_with(".plist")
            });
        let mut entries = each_database(&others, &SUGGESTION_FIELDS, suggestions)?;
        for source in &lists {
            let new = || begin(source, &SUGGESTION_FIELDS);
            let before = entries.len();
            let read = bytes_of(source)?;
            if let Err(reason) = crate::safari_data::top_sites(&read, &new, &mut entries) {
                entries.truncate(before);
                let mut entry = new();
                entry.insert("error".into(), json!(reason));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_firefox_sign_in_the_site_asked_for_does_not_claim_a_scheme() {
        let source = SourceFile::from_bytes(
            format!(r"{FIREFOX}\logins.json"),
            serde_json::to_vec(&json!({"logins": [{
                "id": 8, "hostname": "https://intranet.example.com", "httpRealm": "Staff only",
                "formSubmitURL": null, "usernameField": "", "passwordField": "",
                "encryptedUsername": "MDoEEPgAAAA=", "encryptedPassword": "MDoEEPgAAAB=",
                "guid": "{1e6e}", "encType": 1, "timeCreated": NOV1_MS, "timeLastUsed": NOV1_MS,
                "timePasswordChanged": NOV1_MS, "timesUsed": 1
            }]}))
            .unwrap(),
        );
        let entries = BrowserLogins.parse(&[source]).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["realm"], "Staff only");
        assert_eq!(entries[0]["form_kind"], "http_authentication");
    }
    use crate::assert_declared_fields;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    const CHROME: &str = r"C:\Users\ada\AppData\Local\Google\Chrome\User Data\Default";
    const FIREFOX: &str = r"C:\Users\ada\AppData\Roaming\Mozilla\Firefox\Profiles\x1.default";
    /// 2026-11-01 12:00:00 UTC, as Chromium counts.
    const NOV1: i64 = (1_793_534_400_000 + 11_644_473_600_000) * 1000;
    const NOV1_MS: i64 = 1_793_534_400_000;

    fn t(text: &str) -> V {
        V::Text(text.into())
    }

    const LOGINS: &str = "CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, \
        username_element VARCHAR, username_value VARCHAR, password_element VARCHAR, \
        password_value BLOB, submit_element VARCHAR, signon_realm VARCHAR NOT NULL, \
        date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, scheme INTEGER NOT NULL, \
        password_type INTEGER, times_used INTEGER, form_data BLOB, display_name VARCHAR, \
        icon_url VARCHAR, federation_url VARCHAR, skip_zero_click INTEGER, \
        generation_upload_status INTEGER, possible_username_pairs BLOB, \
        id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0, \
        moving_blocked_for BLOB, date_password_modified INTEGER NOT NULL DEFAULT 0)";

    fn login(
        id: i64,
        url: &str,
        user: &str,
        sealed: &[u8],
        never: i64,
        kind: i64,
    ) -> (i64, Vec<V>) {
        (
            id,
            vec![
                t(url),
                t(&format!("{url}login")),
                t("email"),
                t(user),
                t("pass"),
                V::Blob(sealed.to_vec()),
                t(""),
                t(url),
                V::Integer(NOV1),
                V::Integer(never),
                V::Integer(0),
                V::Integer(kind),
                V::Integer(3),
                V::Null,
                t(""),
                t(""),
                t(""),
                V::Integer(0),
                V::Integer(0),
                V::Null,
                V::Null,
                V::Integer(NOV1 + 60_000_000),
                V::Null,
                V::Integer(0),
            ],
        )
    }

    fn login_data() -> Vec<u8> {
        database(&[
            (
                "logins",
                LOGINS,
                vec![
                    login(1, "https://mail.example.com/", "ada@example.com", b"v10sealed", 0, 1),
                    login(2, "https://bank.example.net/", "", b"", 1, 0),
                ],
            ),
            (
                "insecure_credentials",
                "CREATE TABLE insecure_credentials (parent_id INTEGER, insecurity_type INTEGER NOT NULL, \
                 create_time INTEGER NOT NULL, is_muted INTEGER NOT NULL DEFAULT 0)",
                vec![
                    (1, vec![V::Integer(1), V::Integer(0), V::Integer(NOV1), V::Integer(0)]),
                    (2, vec![V::Integer(1), V::Integer(3), V::Integer(NOV1), V::Integer(0)]),
                ],
            ),
            (
                "stats",
                "CREATE TABLE stats (origin_domain VARCHAR NOT NULL, username_value VARCHAR, \
                 dismissal_count INTEGER, update_time INTEGER NOT NULL)",
                vec![(1, vec![t("https://shop.example.org/"), t("ada"), V::Integer(3), V::Integer(NOV1)])],
            ),
        ])
    }

    #[test]
    fn saved_sign_ins_are_read_and_their_passwords_left_sealed() {
        let sources = vec![
            SourceFile::from_bytes(format!(r"{CHROME}\Login Data For Account"), login_data()),
            SourceFile::from_bytes(format!(r"{CHROME}\Login Data-journal"), Vec::new()),
            SourceFile::from_bytes(
                format!(r"{FIREFOX}\logins.json"),
                serde_json::to_vec(&json!({"logins": [{
                    "id": 7, "hostname": "https://forum.example.com", "httpRealm": null,
                    "formSubmitURL": "https://forum.example.com", "usernameField": "user",
                    "passwordField": "pw", "encryptedUsername": "MDoEEPgAAAA=", "encryptedPassword": "MDoEEPgAAAB=",
                    "guid": "{0d5d}", "encType": 1, "timeCreated": NOV1_MS, "timeLastUsed": NOV1_MS + 1000,
                    "timePasswordChanged": NOV1_MS, "timesUsed": 2
                }]}))
                .unwrap(),
            ),
            SourceFile::from_bytes(format!(r"{FIREFOX}\key4.db"), b"not read".to_vec()),
        ];
        let entries = BrowserLogins.parse(&sources).unwrap();
        assert_declared_fields("browser_logins", &LOGIN_ALL, &entries);
        assert_eq!(entries.len(), 4, "{entries:#?}");
        let saved = &entries[0];
        assert_eq!(saved["record"], "login");
        assert_eq!(saved["browser"], "chrome");
        assert_eq!(saved["profile"], "Default");
        assert_eq!(saved["account"], "ada@example.com");
        assert_eq!(saved["password_saved"], true);
        assert_eq!(saved["how_saved"], "generated");
        assert_eq!(saved["form_kind"], "form");
        assert_eq!(saved["created"], NOV1_MS);
        assert_eq!(saved["last_used"], NOV1_MS + 60_000);
        assert!(saved["password_changed"].is_null());
        assert_eq!(saved["insecure"], json!(["leaked", "reused"]));
        assert_eq!(saved["account_store"], true);
        // Nothing of the sealed password is in the entry.
        assert!(!serde_json::to_string(saved).unwrap().contains("sealed"));
        assert_eq!(entries[1]["record"], "never_save");
        assert_eq!(entries[1]["password_saved"], false);
        assert_eq!(entries[2]["record"], "save_declined");
        assert_eq!(entries[2]["dismissals"], 3);
        let firefox = &entries[3];
        assert_eq!(firefox["browser"], "firefox");
        assert_eq!(firefox["account_encrypted"], true);
        assert!(firefox["account"].is_null());
        assert_eq!(firefox["guid"], "{0d5d}");
        assert_eq!(firefox["last_used"], NOV1_MS + 1000);
        assert_eq!(firefox["times_used"], 2);
    }

    #[test]
    fn site_pictures_are_given_with_their_pages_and_the_ones_without() {
        let chromium = database(&[
            (
                "icon_mapping",
                "CREATE TABLE icon_mapping(id INTEGER PRIMARY KEY,page_url LONGVARCHAR NOT NULL,icon_id INTEGER,page_url_type INTEGER DEFAULT 0)",
                vec![
                    (1, vec![V::Null, t("https://news.example.com/a"), V::Integer(5), V::Integer(0)]),
                    (2, vec![V::Null, t("http://news.example.com/"), V::Integer(5), V::Integer(1)]),
                ],
            ),
            (
                "favicons",
                "CREATE TABLE favicons(id INTEGER PRIMARY KEY,url LONGVARCHAR NOT NULL,icon_type INTEGER DEFAULT 1)",
                vec![
                    (5, vec![V::Null, t("https://news.example.com/favicon.ico"), V::Integer(1)]),
                    (6, vec![V::Null, t("https://gone.example.org/icon.png"), V::Integer(2)]),
                ],
            ),
            (
                "favicon_bitmaps",
                "CREATE TABLE favicon_bitmaps(id INTEGER PRIMARY KEY,icon_id INTEGER NOT NULL,last_updated INTEGER DEFAULT 0,image_data BLOB,width INTEGER DEFAULT 0,height INTEGER DEFAULT 0,last_requested INTEGER DEFAULT 0)",
                vec![
                    (1, vec![V::Null, V::Integer(5), V::Integer(NOV1), V::Blob(vec![1]), V::Integer(16), V::Integer(16), V::Integer(0)]),
                    (2, vec![V::Null, V::Integer(5), V::Integer(NOV1 + 5_000_000), V::Blob(vec![1]), V::Integer(32), V::Integer(32), V::Integer(NOV1)]),
                ],
            ),
        ]);
        let firefox = database(&[
            (
                "moz_icons",
                "CREATE TABLE moz_icons ( id INTEGER PRIMARY KEY, icon_url TEXT NOT NULL, fixed_icon_url_hash INTEGER NOT NULL, width INTEGER NOT NULL DEFAULT 0, root INTEGER NOT NULL DEFAULT 0, color INTEGER, expire_ms INTEGER NOT NULL DEFAULT 0, flags INTEGER NOT NULL DEFAULT 0, data BLOB )",
                vec![(3, vec![V::Null, t("https://wiki.example.com/favicon.ico"), V::Integer(9), V::Integer(65535), V::Integer(1), V::Null, V::Integer(NOV1_MS), V::Integer(0), V::Null])],
            ),
            (
                "moz_pages_w_icons",
                "CREATE TABLE moz_pages_w_icons ( id INTEGER PRIMARY KEY, page_url TEXT NOT NULL, page_url_hash INTEGER NOT NULL )",
                vec![(4, vec![V::Null, t("https://wiki.example.com/Page"), V::Integer(1)])],
            ),
            (
                "moz_icons_to_pages",
                "CREATE TABLE moz_icons_to_pages ( page_id INTEGER NOT NULL, icon_id INTEGER NOT NULL, expire_ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (page_id, icon_id) ) WITHOUT ROWID",
                vec![(0, vec![V::Integer(4), V::Integer(3), V::Integer(0)])],
            ),
        ]);
        let sources = vec![
            SourceFile::from_bytes(format!(r"{CHROME}\Favicons"), chromium),
            SourceFile::from_bytes(format!(r"{FIREFOX}\favicons.sqlite"), firefox),
        ];
        let entries = BrowserFavicons.parse(&sources).unwrap();
        assert_declared_fields("browser_favicons", &FAVICON_ALL, &entries);
        assert_eq!(entries.len(), 4, "{entries:#?}");
        assert_eq!(entries[0]["page_url"], "https://news.example.com/a");
        assert_eq!(
            entries[0]["icon_url"],
            "https://news.example.com/favicon.ico"
        );
        assert_eq!(entries[0]["icon_type"], "favicon");
        assert_eq!(entries[0]["sizes"], "16x16, 32x32");
        assert_eq!(entries[0]["icon_updated"], NOV1_MS + 5_000);
        assert_eq!(entries[0]["icon_requested"], NOV1_MS);
        assert_eq!(entries[0]["via_redirect"], false);
        assert_eq!(entries[1]["via_redirect"], true);
        // A picture no page still points to: the page may be long gone.
        assert!(entries[2]["page_url"].is_null());
        assert_eq!(entries[2]["icon_url"], "https://gone.example.org/icon.png");
        assert_eq!(entries[2]["icon_type"], "touch_icon");
        assert_eq!(entries[3]["browser"], "firefox");
        assert_eq!(entries[3]["page_url"], "https://wiki.example.com/Page");
        assert_eq!(entries[3]["icon_type"], "site_root");
        assert_eq!(entries[3]["sizes"], "any");
        assert_eq!(entries[3]["icon_expires"], NOV1_MS);
    }

    #[test]
    fn what_was_typed_in_the_address_bar_is_read_from_each_file() {
        let shortcuts = database(&[(
            "omni_box_shortcuts",
            "CREATE TABLE omni_box_shortcuts(id VARCHAR PRIMARY KEY,text VARCHAR,fill_into_edit VARCHAR,url VARCHAR,document_type INTEGER,contents VARCHAR,contents_class VARCHAR,description VARCHAR,description_class VARCHAR,transition INTEGER,type INTEGER,keyword VARCHAR,last_access_time INTEGER,number_of_hits INTEGER)",
            vec![(1, vec![t("9F2C"), t("vpn"), t("vpn.example.com"), t("https://vpn.example.com/"), V::Integer(0), t("vpn.example.com"), t("0,1"), t("Remote access"), t("0,0"), V::Integer(0x0200_0001), V::Integer(1), t(""), V::Integer(NOV1), V::Integer(4)])],
        )]);
        let predictor = database(&[(
            "network_action_predictor",
            "CREATE TABLE network_action_predictor(id TEXT PRIMARY KEY, user_text TEXT, url TEXT, number_of_hits INTEGER, number_of_misses INTEGER)",
            vec![(1, vec![t("a"), t("pastebin"), t("https://pastebin.example.com/"), V::Integer(2), V::Integer(1)])],
        )]);
        let top = database(&[(
            "top_sites",
            "CREATE TABLE top_sites(url TEXT NOT NULL PRIMARY KEY,url_rank INTEGER NOT NULL,title TEXT NOT NULL)",
            vec![(1, vec![t("https://mail.example.com/"), V::Integer(0), t("Mail")])],
        )]);
        let sources = vec![
            SourceFile::from_bytes(format!(r"{CHROME}\Shortcuts"), shortcuts),
            SourceFile::from_bytes(format!(r"{CHROME}\Network Action Predictor"), predictor),
            SourceFile::from_bytes(format!(r"{CHROME}\Top Sites"), top),
            SourceFile::from_bytes(format!(r"{CHROME}\Top Sites-journal"), Vec::new()),
        ];
        let entries = BrowserSuggestions.parse(&sources).unwrap();
        assert_declared_fields("browser_suggestions", &SUGGESTION_FIELDS, &entries);
        assert_eq!(entries.len(), 3, "{entries:#?}");
        let shortcut = &entries[0];
        assert_eq!(shortcut["record"], "shortcut");
        assert_eq!(shortcut["typed"], "vpn");
        assert_eq!(shortcut["url"], "https://vpn.example.com/");
        assert_eq!(shortcut["transition"], "typed");
        assert_eq!(shortcut["match_type"], "history_url");
        assert_eq!(shortcut["last_used"], NOV1_MS);
        assert_eq!(shortcut["hits"], 4);
        assert!(shortcut["keyword"].is_null());
        assert_eq!(entries[1]["record"], "predictor");
        assert_eq!(entries[1]["typed"], "pastebin");
        assert_eq!(entries[1]["misses"], 1);
        assert_eq!(entries[2]["record"], "top_site");
        assert_eq!(entries[2]["rank"], 0);
        assert_eq!(entries[2]["title"], "Mail");
    }

    #[test]
    fn what_is_not_a_browser_file_is_said_and_never_a_panic() {
        let junk = |name: &str| {
            SourceFile::from_bytes(
                format!(r"{CHROME}\{name}"),
                b"SQLite format 3\0junk".to_vec(),
            )
        };
        for (parser, name) in [
            (&BrowserLogins as &dyn Parser, "Login Data"),
            (&BrowserFavicons, "Favicons"),
            (&BrowserSuggestions, "Shortcuts"),
        ] {
            let entries = parser.parse(&[junk(name)]).unwrap();
            assert_eq!(entries.len(), 1);
            assert!(entries[0]["error"].is_string(), "{name}: {entries:?}");
            assert_declared_fields(parser.artifact_id(), parser.fields(), &entries);
        }
        let bad = SourceFile::from_bytes(format!(r"{FIREFOX}\logins.json"), b"{".to_vec());
        let entries = BrowserLogins.parse(&[bad]).unwrap();
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .starts_with("not JSON"));
        // A database of something else entirely.
        let other = database(&[(
            "notes",
            "CREATE TABLE notes(id INTEGER PRIMARY KEY)",
            vec![],
        )]);
        let entries = BrowserSuggestions
            .parse(&[SourceFile::from_bytes(
                format!(r"{CHROME}\Shortcuts"),
                other,
            )])
            .unwrap();
        assert!(entries[0]["error"].is_string());
    }
}
