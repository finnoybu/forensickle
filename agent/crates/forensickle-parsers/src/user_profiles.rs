//! Who has a profile on the machine (`user_profiles`), from the SOFTWARE
//! hive, and the apps each user opened from the Start menu's search
//! (`recent_apps`), from each user's hive.
//!
//! # `user_profiles`
//!
//! `Microsoft\Windows NT\CurrentVersion\ProfileList` has a key for every
//! account that has a profile here, named by its SID: domain and Microsoft
//! accounts as well as the machine's own, and the service accounts. A key
//! whose name ends in `.bak` is a profile Windows set aside, as a rule
//! because it could not be loaded.
//!
//!   source, hive_state       the hive, and whether its logs were replayed
//!   sid                      the account's SID
//!   set_aside                the key's name ends in `.bak`
//!   profile_path             the profile's folder
//!   user                     the last part of it: the account's name when
//!                            the profile was made
//!   account                  the name of an account every Windows machine
//!                            has
//!   state, flags, full_profile, ref_count
//!                            as Windows keeps them
//!   last_loaded, last_unloaded
//!                            when the profile was last loaded and let go:
//!                            a sign-in and a sign-out, near enough
//!   key_path, key_last_write the key, and when it was last written
//!
//! # `recent_apps`
//!
//! `Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` has a key
//! for each app opened from the search on Windows 10 before version 1607:
//! when it was last opened and how often, and under `RecentItems` the
//! files opened with it.
//!
//!   source, hive_state, user, user_sid
//!   record                   `app` or `item` (a file opened with the app)
//!   app_key                  the app's key
//!   item_key                 the item's key, for an `item`
//!   app_id, app_path         the app
//!   launch_count             how often it was opened
//!   last_accessed            when it, or the item, was last opened
//!   display_name, path       the item
//!   key_path, key_last_write

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::{hive_state, load_hives};
use crate::explorer::user_hives;
use crate::hive::{self, filetime_ms, Hive};
use crate::run_keys::{HiveKind, Place};
use crate::services::{windows_folder, Values};
use crate::{ParseError, Parser, SourceFile};

pub struct UserProfiles;
pub struct RecentApps;

const PROFILE_FIELDS: [&str; 15] = [
    "source",
    "hive_state",
    "sid",
    "set_aside",
    "profile_path",
    "user",
    "account",
    "state",
    "flags",
    "full_profile",
    "ref_count",
    "last_loaded",
    "last_unloaded",
    "key_path",
    "key_last_write",
];

const RECENT_FIELDS: [&str; 16] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "record",
    "app_key",
    "item_key",
    "app_id",
    "app_path",
    "launch_count",
    "last_accessed",
    "display_name",
    "path",
    "key_path",
    "key_last_write",
    "item_count",
];

const PROFILE_LIST: &str = r"Microsoft\Windows NT\CurrentVersion\ProfileList";
const RECENT_APPS: &str = r"Software\Microsoft\Windows\CurrentVersion\Search\RecentApps";

/// A time kept as two numbers, its high and low halves.
fn halves(values: &Values, high: &str, low: &str) -> Option<i64> {
    let (high, low) = (values.number(high)?, values.number(low)?);
    let ticks = (high << 32) | (low & 0xFFFF_FFFF);
    (ticks > 0).then(|| filetime_ms(ticks))
}

fn profiles(hive: &Hive) -> Result<Vec<Value>, hive::HiveError> {
    let mut out = Vec::new();
    let Some(list) = hive.open(PROFILE_LIST)? else {
        return Ok(out);
    };
    for key in list.subkeys()? {
        let name = key.name();
        let (values, _) = Values::of(&key, false)?;
        let sid = name.trim_end_matches(".bak").to_string();
        let path = values.text("ProfileImagePath");
        let user = path
            .as_deref()
            .and_then(|p| p.rsplit(['\\', '/']).next())
            .filter(|u| !u.is_empty())
            .map(str::to_string);
        out.push(json!({
            "sid": sid,
            "set_aside": name.to_ascii_lowercase().ends_with(".bak"),
            "profile_path": path,
            "user": user,
            "account": crate::ntfs_security::well_known_name(&sid),
            "state": values.number("State"),
            "flags": values.number("Flags"),
            "full_profile": values.number("FullProfile"),
            "ref_count": values.number("RefCount"),
            "last_loaded": halves(&values, "LocalProfileLoadTimeHigh", "LocalProfileLoadTimeLow"),
            "last_unloaded": halves(&values, "LocalProfileUnloadTimeHigh", "LocalProfileUnloadTimeLow"),
            "key_path": format!(r"{PROFILE_LIST}\{name}"),
            "key_last_write": key.last_write(),
        }));
    }
    Ok(out)
}

impl Parser for UserProfiles {
    fn artifact_id(&self) -> &'static str {
        "user_profiles"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &PROFILE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let windows = sources
            .iter()
            .find_map(|source| windows_folder(&source.original_path));
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            if Place::of(&source.original_path, windows.as_deref()).kind != HiveKind::Software {
                continue;
            }
            let found = profiles(&hive)
                .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
            for mut entry in found {
                let object = entry.as_object_mut().expect("built as an object");
                object.insert("source".into(), json!(source.original_path));
                object.insert("hive_state".into(), json!(hive_state(&hive)));
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

impl Parser for RecentApps {
    fn artifact_id(&self) -> &'static str {
        "recent_apps"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &RECENT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let time = |values: &Values| {
            values
                .number("LastAccessedTime")
                .filter(|&t| t > 0)
                .map(filetime_ms)
        };
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let Some(apps) = user.hive.open(RECENT_APPS).map_err(|e| user.malformed(e))? else {
                continue;
            };
            for app in apps.subkeys().map_err(|e| user.malformed(e))? {
                let app_key = app.name();
                let (values, _) = Values::of(&app, false).map_err(|e| user.malformed(e))?;
                let path = format!(r"{RECENT_APPS}\{app_key}");
                let items = match app.subkey("RecentItems").map_err(|e| user.malformed(e))? {
                    Some(items) => items.subkeys().map_err(|e| user.malformed(e))?,
                    None => Vec::new(),
                };
                let mut entry: Map<String, Value> = user.entry(&RECENT_FIELDS);
                entry.insert("record".into(), json!("app"));
                entry.insert("app_key".into(), json!(app_key));
                entry.insert("app_id".into(), json!(values.text("AppId")));
                entry.insert("app_path".into(), json!(values.text("AppPath")));
                entry.insert("launch_count".into(), json!(values.number("LaunchCount")));
                entry.insert("last_accessed".into(), json!(time(&values)));
                entry.insert("item_count".into(), json!(items.len()));
                entry.insert("key_path".into(), json!(path));
                entry.insert("key_last_write".into(), json!(app.last_write()));
                entries.push(Value::Object(entry));
                for item in items {
                    let item_key = item.name();
                    let (item_values, _) =
                        Values::of(&item, false).map_err(|e| user.malformed(e))?;
                    let mut entry = user.entry(&RECENT_FIELDS);
                    entry.insert("record".into(), json!("item"));
                    entry.insert("app_key".into(), json!(app_key));
                    entry.insert("item_key".into(), json!(item_key));
                    entry.insert("app_id".into(), json!(values.text("AppId")));
                    entry.insert("app_path".into(), json!(values.text("AppPath")));
                    entry.insert(
                        "display_name".into(),
                        json!(item_values.text("DisplayName")),
                    );
                    entry.insert("path".into(), json!(item_values.text("Path")));
                    entry.insert("last_accessed".into(), json!(time(&item_values)));
                    entry.insert(
                        "key_path".into(),
                        json!(format!(r"{path}\RecentItems\{item_key}")),
                    );
                    entry.insert("key_last_write".into(), json!(item.last_write()));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    const T: u64 = 133_537_248_000_000_000;
    const T_MS: i64 = 1_709_251_200_000;

    fn chain(b: &mut Builder, path: &str, leaf: u32) -> u32 {
        let mut child = leaf;
        for name in path.rsplit('\\') {
            child = b.key(name, T, &[], &[child]);
        }
        child
    }

    #[test]
    fn each_profile_is_an_entry_with_when_it_was_loaded() {
        let mut b = Builder::new();
        let ada = [
            b.value("ProfileImagePath", Data::Text(r"C:\Users\ada")),
            b.value("State", Data::Dword(0)),
            b.value("LocalProfileLoadTimeHigh", Data::Dword((T >> 32) as u32)),
            b.value("LocalProfileLoadTimeLow", Data::Dword(T as u32)),
        ];
        let ada_key = b.key("S-1-5-21-1-2-3-1001", T, &ada, &[]);
        let system_path = b.value(
            "ProfileImagePath",
            Data::Text(r"%systemroot%\system32\config\systemprofile"),
        );
        let system = b.key("S-1-5-18", T, &[system_path], &[]);
        let bak = b.key("S-1-5-21-1-2-3-1002.bak", T, &[], &[]);
        let list = b.key("ProfileList", T, &[], &[ada_key, system, bak]);
        let root_child = chain(&mut b, r"Microsoft\Windows NT\CurrentVersion", list);
        let root = b.key("ROOT", T, &[], &[root_child]);
        let hive = b.finish(root, 1, 1);
        let entries = UserProfiles
            .parse(&[SourceFile::from_bytes(
                r"C:\Windows\System32\config\SOFTWARE",
                hive,
            )])
            .unwrap();
        crate::assert_declared_fields("user_profiles", &PROFILE_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let ada = &entries[0];
        assert_eq!(ada["sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(ada["user"], "ada");
        assert_eq!(ada["last_loaded"], T_MS);
        assert_eq!(ada["last_unloaded"], Value::Null);
        assert_eq!(entries[1]["account"], "NT AUTHORITY\\SYSTEM");
        assert_eq!(entries[2]["set_aside"], true);
        assert_eq!(entries[2]["sid"], "S-1-5-21-1-2-3-1002");
    }

    #[test]
    fn each_app_and_each_file_opened_with_it_is_an_entry() {
        let mut b = Builder::new();
        let item_values = [
            b.value("DisplayName", Data::Text("report.docx")),
            b.value("Path", Data::Text(r"C:\Users\ada\report.docx")),
            b.value("LastAccessedTime", Data::Qword(T)),
        ];
        let item = b.key("{I}", T, &item_values, &[]);
        let items = b.key("RecentItems", T, &[], &[item]);
        let app_values = [
            b.value("AppId", Data::Text("Microsoft.Office.WINWORD.EXE.15")),
            b.value("AppPath", Data::Text(r"C:\Program Files\Word.exe")),
            b.value("LastAccessedTime", Data::Qword(T)),
            b.value("LaunchCount", Data::Dword(4)),
        ];
        let app = b.key("{A}", T, &app_values, &[items]);
        let apps = b.key("RecentApps", T, &[], &[app]);
        let top = chain(
            &mut b,
            r"Software\Microsoft\Windows\CurrentVersion\Search",
            apps,
        );
        let root = b.key("ROOT", T, &[], &[top]);
        let hive = b.finish(root, 1, 1);
        let entries = RecentApps
            .parse(&[SourceFile::from_bytes(r"C:\Users\ada\NTUSER.DAT", hive)])
            .unwrap();
        crate::assert_declared_fields("recent_apps", &RECENT_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["record"], "app");
        assert_eq!(entries[0]["launch_count"], 4);
        assert_eq!(entries[0]["last_accessed"], T_MS);
        assert_eq!(entries[0]["item_count"], 1);
        assert_eq!(entries[1]["record"], "item");
        assert_eq!(entries[1]["display_name"], "report.docx");
        assert_eq!(entries[1]["app_key"], "{A}");
    }
}
