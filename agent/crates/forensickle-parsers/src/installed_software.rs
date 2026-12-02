//! Installed software, from the Uninstall keys.
//!
//! A program that can be removed through Windows registers itself under
//! `Microsoft\Windows\CurrentVersion\Uninstall`: in the SOFTWARE hive for
//! every user of the machine, with a second copy of the key under
//! `WOW6432Node` for 32-bit programs, and in a user's own hive for a
//! program installed for that user alone. Each program has one key, named
//! as its installer chose: often an identifier in braces for a Windows
//! Installer package, otherwise a name.
//!
//! It is what installers chose to register, not everything on the disk. A
//! program copied into place registers nothing, and an entry can outlive
//! the files it describes. Every value in a key is written by the
//! installer, so none of it is Windows vouching for anything.
//!
//! One entry for each key:
//!   source                 the hive the entry was read from
//!   hive_state             clean, logs_replayed or logs_missing
//!   hive                   SOFTWARE or NTUSER
//!   user                   the profile folder the hive is in, for a
//!                          program installed for one user
//!   user_sid               that account's SID, from the machine's list of
//!                          profiles
//!   key_path               the key, from the hive's root
//!   key_name               the key's own name
//!   key_last_write         when the key was last written, UTC epoch ms.
//!                          For a program never updated, when it was
//!                          installed
//!   wow64                  true for a key under WOW6432Node
//!   deleted                true if the key is no longer in the hive and
//!                          was recovered from its free space (see below)
//!   display_name           the name shown in the list of programs
//!   display_version        the version shown
//!   publisher
//!   install_date           the date as the installer wrote it
//!   installed_on           that date as YYYY-MM-DD, where it was written
//!                          the usual way (YYYYMMDD)
//!   install_location       the folder it says it was installed in
//!   install_source         where it says it was installed from
//!   uninstall_string       the command that removes it
//!   quiet_uninstall_string the command that removes it without asking
//!   modify_path            the command that changes it
//!   display_icon           the icon shown, as stored
//!   url_info_about, help_link, comments
//!   estimated_size_kb      the size it reports, in kilobytes
//!   version                its version as one number
//!   version_major, version_minor
//!   language               the language identifier it reports
//!   system_component       true if it is marked to be left out of the
//!                          list of programs; null if not said
//!   windows_installer      true if it says Windows Installer installed it
//!   parent_key_name        the key of the program it is a part of
//!   release_type           what kind of update it says it is
//!   other_values           every other value in the key, by name
//!   uninstaller            the program `uninstall_string` runs, as an
//!                          ordinary path
//!   icon_file              the file `display_icon` names, as an ordinary
//!                          path. It is very often the program itself
//!
//! A deleted entry is one whose key Windows has removed but whose bytes are
//! still in the hive: a program that was uninstalled, or the earlier key
//! of one that has since been updated or installed again, which shows the
//! version it had before. What its key pointed to is free space too and
//! may have been written over, so its values can be missing or wrong. A
//! deleted entry is a lead to corroborate.
//!
//! On the endpoint the agent looks up the two files and fills in the
//! `uninstaller_*` and `icon_*` fields (see `ON_DISK_FIELDS`).

use std::collections::{HashMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, Key, REG_MULTI_SZ};
use crate::run_keys::{profile_owners, HiveKind, Place};
use crate::services::{ordinary_path, utf16, windows_folder, Values};
use crate::{Endpoint, OnDisk, ParseError, Parser, SourceFile};

pub struct InstalledSoftware;

const UNINSTALL: &str = r"Microsoft\Windows\CurrentVersion\Uninstall";

/// The values reported under a name of their own: the name in the registry
/// and the field. Everything else goes in `other_values`.
const TEXTS: [(&str, &str); 14] = [
    ("DisplayName", "display_name"),
    ("DisplayVersion", "display_version"),
    ("Publisher", "publisher"),
    ("InstallDate", "install_date"),
    ("InstallLocation", "install_location"),
    ("InstallSource", "install_source"),
    ("UninstallString", "uninstall_string"),
    ("QuietUninstallString", "quiet_uninstall_string"),
    ("ModifyPath", "modify_path"),
    ("DisplayIcon", "display_icon"),
    ("URLInfoAbout", "url_info_about"),
    ("HelpLink", "help_link"),
    ("Comments", "comments"),
    ("ParentKeyName", "parent_key_name"),
];

const NUMBERS: [(&str, &str); 5] = [
    ("EstimatedSize", "estimated_size_kb"),
    ("Version", "version"),
    ("VersionMajor", "version_major"),
    ("VersionMinor", "version_minor"),
    ("Language", "language"),
];

const SWITCHES: [(&str, &str); 2] = [
    ("SystemComponent", "system_component"),
    ("WindowsInstaller", "windows_installer"),
];

impl Parser for InstalledSoftware {
    fn artifact_id(&self) -> &'static str {
        "installed_software"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "hive",
            "user",
            "user_sid",
            "key_path",
            "key_name",
            "key_last_write",
            "wow64",
            "deleted",
            "display_name",
            "display_version",
            "publisher",
            "install_date",
            "installed_on",
            "install_location",
            "install_source",
            "uninstall_string",
            "quiet_uninstall_string",
            "modify_path",
            "display_icon",
            "url_info_about",
            "help_link",
            "comments",
            "estimated_size_kb",
            "version",
            "version_major",
            "version_minor",
            "language",
            "system_component",
            "windows_installer",
            "parent_key_name",
            "release_type",
            "other_values",
            "uninstaller",
            "icon_file",
            "uninstaller_found",
            "uninstaller_size",
            "uninstaller_modified",
            "uninstaller_created",
            "uninstaller_accessed",
            "uninstaller_changed",
            "uninstaller_md5",
            "uninstaller_sha1",
            "uninstaller_sha256",
            "uninstaller_unchanged",
            "icon_found",
            "icon_size",
            "icon_modified",
            "icon_created",
            "icon_accessed",
            "icon_changed",
            "icon_md5",
            "icon_sha1",
            "icon_sha256",
            "icon_unchanged",
        ]
    }

    fn endpoint(&self) -> Endpoint {
        const UNINSTALLER: OnDisk = OnDisk {
            prefix: "uninstaller",
            path: "uninstaller",
            modified: None,
            size: None,
            sha1: None,
            packages: false,
            hash_limit: None,
            size_low_32: false,
        };
        const ICON: OnDisk = OnDisk {
            prefix: "icon",
            path: "icon_file",
            modified: None,
            size: None,
            sha1: None,
            packages: false,
            hash_limit: None,
            size_low_32: false,
        };
        Endpoint {
            files: &[UNINSTALLER, ICON],
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let windows = sources
            .iter()
            .find_map(|source| windows_folder(&source.original_path));
        let hives = load_hives(sources)?;
        let mut owners = HashMap::new();
        for (source, hive) in &hives {
            if Place::of(&source.original_path, windows.as_deref()).kind == HiveKind::Software {
                owners.extend(profile_owners(hive, windows.as_deref()));
            }
        }
        let mut entries = Vec::new();
        for (source, hive) in &hives {
            let place = Place::of(&source.original_path, windows.as_deref());
            // Where the keys are in this kind of hive, and which is the
            // 32-bit copy.
            let places: Vec<(String, bool)> = match place.kind {
                HiveKind::Software => vec![
                    (UNINSTALL.to_string(), false),
                    (format!(r"WOW6432Node\{UNINSTALL}"), true),
                ],
                HiveKind::User => vec![
                    (format!(r"Software\{UNINSTALL}"), false),
                    (format!(r"Software\WOW6432Node\{UNINSTALL}"), true),
                ],
                _ => continue,
            };
            let malformed = |e: hive::HiveError| {
                ParseError::Malformed(format!("{}: {e}", source.original_path))
            };
            let sid = place
                .profile
                .as_ref()
                .and_then(|profile| owners.get(&profile.to_lowercase()))
                .cloned()
                .or_else(|| place.system_account.map(str::to_string));
            let mut report = |key: &Key<'_>, path: &str, wow64: bool, deleted: bool| {
                let Ok(mut entry) = program(key, windows.as_deref(), deleted) else {
                    return;
                };
                entry.insert("source".into(), json!(source.original_path));
                entry.insert("hive_state".into(), json!(hive_state(hive)));
                entry.insert("hive".into(), json!(place.kind.name()));
                entry.insert("user".into(), json!(place.user));
                entry.insert("user_sid".into(), json!(sid));
                entry.insert("key_path".into(), json!(format!(r"{path}\{}", key.name())));
                entry.insert("wow64".into(), json!(wow64));
                entry.insert("deleted".into(), json!(deleted));
                crate::blank_lookup(&mut entry, "uninstaller");
                crate::blank_lookup(&mut entry, "icon");
                entries.push(Value::Object(entry));
            };
            // What is there now, to tell an uninstalled program from a
            // stale copy of one that is still installed.
            let mut present = HashSet::new();
            for (path, wow64) in &places {
                let Some(parent) = hive.open(path).map_err(malformed)? else {
                    continue;
                };
                for key in parent.subkeys().map_err(malformed)? {
                    // A key that cannot be read whole is damage.
                    program(&key, windows.as_deref(), false).map_err(malformed)?;
                    present.insert((*wow64, key.name().to_lowercase(), key.last_write()));
                    report(&key, path, *wow64, false);
                }
            }
            for found in hive.deleted_keys() {
                let Some((path, wow64)) = found.parent.as_deref().and_then(|parent| {
                    places
                        .iter()
                        .find(|(path, _)| path.eq_ignore_ascii_case(parent))
                }) else {
                    continue;
                };
                let key = found.key;
                if present.contains(&(*wow64, key.name().to_lowercase(), key.last_write())) {
                    continue;
                }
                report(&key, path, *wow64, true);
            }
        }
        Ok(entries)
    }
}

/// What one program's key says, without the fields that say where the key
/// is.
fn program(
    key: &Key<'_>,
    windows: Option<&str>,
    deleted: bool,
) -> Result<Map<String, Value>, hive::HiveError> {
    let (values, names) = Values::of(key, deleted)?;
    let mut entry = Map::new();
    entry.insert("key_name".into(), json!(key.name()));
    entry.insert("key_last_write".into(), json!(key.last_write()));
    let mut named = HashSet::new();
    for (name, field) in TEXTS {
        entry.insert(field.into(), json!(values.get(name).map(shown)));
        named.insert(name.to_ascii_lowercase());
    }
    for (name, field) in NUMBERS {
        entry.insert(field.into(), json!(values.number(name)));
        named.insert(name.to_ascii_lowercase());
    }
    for (name, field) in SWITCHES {
        entry.insert(field.into(), json!(values.number(name).map(|n| n != 0)));
        named.insert(name.to_ascii_lowercase());
    }
    // Written as text by some installers and as a number by others.
    entry.insert(
        "release_type".into(),
        json!(values.get("ReleaseType").map(shown)),
    );
    named.insert("releasetype".into());

    let mut others = Map::new();
    for name in names {
        let lower = name.to_ascii_lowercase();
        // A number or switch stored as something else is kept as it is.
        let kept = named.contains(&lower)
            && (TEXTS.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name))
                || lower == "releasetype"
                || values.number(&name).is_some());
        if !kept {
            if let Some(value) = values.get(&name) {
                others.insert(name, json!(shown(value)));
            }
        }
    }
    entry.insert("other_values".into(), Value::Object(others));

    let date = entry["install_date"].as_str().and_then(day);
    entry.insert("installed_on".into(), json!(date));
    let uninstaller = entry["uninstall_string"]
        .as_str()
        .map(|command| ordinary_path(command, true, windows))
        .filter(|path| is_file_name(path));
    entry.insert("uninstaller".into(), json!(uninstaller));
    let icon = entry["display_icon"]
        .as_str()
        .and_then(|stored| icon_file(stored, windows));
    entry.insert("icon_file".into(), json!(icon));
    Ok(entry)
}

/// A value as text: text as it is, a list joined, a number in decimal,
/// anything else as hex.
fn shown(value: &hive::Value) -> String {
    if let Some(text) = value.string() {
        return text;
    }
    if value.kind == REG_MULTI_SZ {
        return utf16(&value.data)
            .split('\0')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("; ");
    }
    if let Some(number) = value.number() {
        return number.to_string();
    }
    value.data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether text can be the name of a file. What is read through a deleted
/// key can be something else's bytes.
fn is_file_name(text: &str) -> bool {
    text.contains(['\\', '.']) && !text.chars().any(char::is_control)
}

/// `20240301` as `2024-03-01`. `None` for anything that is not a date
/// written that way.
fn day(stored: &str) -> Option<String> {
    let text = stored.trim();
    if text.len() != 8 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, month, day) = (&text[..4], &text[4..6], &text[6..]);
    let in_range = |part: &str, most: u32| (1..=most).contains(&part.parse().unwrap_or(0));
    (in_range(month, 12) && in_range(day, 31)).then(|| format!("{year}-{month}-{day}"))
}

/// The file an icon is taken from: the stored text without its quotes and
/// without the number of the icon inside the file (`C:\a\b.exe,0`).
fn icon_file(stored: &str, windows: Option<&str>) -> Option<String> {
    let mut text = stored.trim();
    if let Some((before, after)) = text.rsplit_once(',') {
        let number = after.trim().trim_start_matches('-');
        if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
            text = before.trim();
        }
    }
    let text = text.trim_matches('"').trim();
    Some(ordinary_path(text, false, windows)).filter(|path| is_file_name(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn nest(b: &mut Builder, path: &str, leaf: u32) -> u32 {
        path.rsplit('\\')
            .fold(leaf, |inner, name| b.key(name, 0, &[], &[inner]))
    }

    fn software() -> SourceFile {
        let mut b = Builder::new();
        let editor_values = [
            b.value("DisplayName", Data::Text("Editor")),
            b.value("DisplayVersion", Data::Text("2.1")),
            b.value("Publisher", Data::Text("Example Ltd")),
            b.value("InstallDate", Data::Text("20240301")),
            b.value("InstallLocation", Data::Text(r"C:\Program Files\Editor\")),
            b.value(
                "UninstallString",
                Data::Text(r#""C:\Program Files\Editor\unins000.exe" /SILENT"#),
            ),
            b.value(
                "DisplayIcon",
                Data::Text(r"C:\Program Files\Editor\editor.exe,0"),
            ),
            b.value("EstimatedSize", Data::Dword(2048)),
            b.value("NoModify", Data::Dword(1)),
            b.value(
                "Inno Setup: App Path",
                Data::Text(r"C:\Program Files\Editor"),
            ),
        ];
        let editor = b.key("Editor_is1", MARCH, &editor_values, &[]);
        let package_values = [
            b.value("DisplayName", Data::Text("Runtime")),
            b.value("InstallDate", Data::Text("soon")),
            b.value(
                "UninstallString",
                Data::Text("MsiExec.exe /X{11111111-2222-3333-4444-555555555555}"),
            ),
            b.value("SystemComponent", Data::Dword(1)),
            b.value("WindowsInstaller", Data::Dword(1)),
            b.value("Version", Data::Dword(0x0201_0000)),
            b.value("Language", Data::Dword(1033)),
        ];
        let package = b.key(
            "{11111111-2222-3333-4444-555555555555}",
            MARCH,
            &package_values,
            &[],
        );
        // A key that registers nothing: reported, with nothing in it.
        let bare = b.key("Bare", MARCH, &[], &[]);
        // A program that was uninstalled: its key is free space.
        let gone_values = [
            b.value("DisplayName", Data::Text("Wiper")),
            b.value(
                "UninstallString",
                Data::Text(r"C:\Users\Public\wiper\remove.exe"),
            ),
        ];
        let gone = b.key("Wiper", MARCH, &gone_values, &[]);
        // And free space left by a key that still exists, unchanged.
        let stale = b.key("Bare", MARCH, &[], &[]);
        let uninstall = b.key("Uninstall", 0, &[], &[editor, package, bare]);
        for deleted in [gone, stale] {
            b.adopt(deleted, uninstall);
            b.free(deleted);
        }
        let version = b.key("CurrentVersion", 0, &[], &[uninstall]);
        let windows = b.key("Windows", 0, &[], &[version]);

        let image = b.value("ProfileImagePath", Data::Text(r"C:\Users\analyst"));
        let profile = b.key("S-1-5-21-1-2-3-1001", 0, &[image], &[]);
        let list = b.key("ProfileList", 0, &[], &[profile]);
        let nt = nest(&mut b, r"Windows NT\CurrentVersion", list);
        let microsoft = b.key("Microsoft", 0, &[], &[windows, nt]);

        let old_values = [
            b.value("DisplayName", Data::Text("Old Tool (32-bit)")),
            b.value(
                "DisplayIcon",
                Data::Text(r#""%ProgramFiles(x86)%\Old Tool\old.ico""#),
            ),
        ];
        let old = b.key("OldTool", MARCH, &old_values, &[]);
        let old_uninstall = b.key("Uninstall", 0, &[], &[old]);
        let wow = nest(
            &mut b,
            r"WOW6432Node\Microsoft\Windows\CurrentVersion",
            old_uninstall,
        );
        let root = b.key("ROOT", 0, &[], &[microsoft, wow]);
        // A deleted key is placed by following its parents to the root.
        for (child, parent) in [
            (uninstall, version),
            (version, windows),
            (windows, microsoft),
            (microsoft, root),
        ] {
            b.adopt(child, parent);
        }
        SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", b.finish(root, 1, 1))
    }

    fn ntuser() -> SourceFile {
        let mut b = Builder::new();
        let values = [
            b.value("DisplayName", Data::Text("Chat")),
            b.value(
                "UninstallString",
                Data::Text(r"C:\Users\analyst\AppData\Local\Chat\Update.exe --uninstall"),
            ),
        ];
        let chat = b.key("Chat", MARCH, &values, &[]);
        let uninstall = b.key("Uninstall", 0, &[], &[chat]);
        let top = nest(
            &mut b,
            r"Software\Microsoft\Windows\CurrentVersion",
            uninstall,
        );
        let root = b.key("ROOT", 0, &[], &[top]);
        SourceFile::from_bytes(r"C:\Users\analyst\NTUSER.DAT", b.finish(root, 1, 1))
    }

    #[test]
    fn every_registered_program_is_reported_for_the_machine_and_each_user() {
        let entries = InstalledSoftware.parse(&[software(), ntuser()]).unwrap();
        crate::assert_declared_fields("installed_software", InstalledSoftware.fields(), &entries);
        let find = |name: &str| entries.iter().find(|e| e["key_name"] == name).unwrap();
        assert_eq!(entries.len(), 6);

        let editor = find("Editor_is1");
        assert_eq!(editor["hive"], "SOFTWARE");
        assert_eq!(editor["user"], Value::Null);
        assert_eq!(
            editor["key_path"],
            r"Microsoft\Windows\CurrentVersion\Uninstall\Editor_is1"
        );
        assert_eq!(editor["key_last_write"], MARCH_MS);
        assert_eq!(editor["wow64"], false);
        assert_eq!(editor["deleted"], false);
        assert_eq!(editor["display_name"], "Editor");
        assert_eq!(editor["display_version"], "2.1");
        assert_eq!(editor["publisher"], "Example Ltd");
        assert_eq!(editor["install_date"], "20240301");
        assert_eq!(editor["installed_on"], "2024-03-01");
        assert_eq!(editor["estimated_size_kb"], 2048);
        assert_eq!(
            editor["uninstaller"],
            r"C:\Program Files\Editor\unins000.exe"
        );
        assert_eq!(editor["icon_file"], r"C:\Program Files\Editor\editor.exe");
        assert_eq!(editor["system_component"], Value::Null);
        // Nothing in the key is left out.
        assert_eq!(
            editor["other_values"],
            json!({"NoModify": "1", "Inno Setup: App Path": r"C:\Program Files\Editor"})
        );
        assert_eq!(editor["uninstaller_found"], Value::Null);

        let package = find("{11111111-2222-3333-4444-555555555555}");
        assert_eq!(package["install_date"], "soon");
        assert_eq!(package["installed_on"], Value::Null);
        assert_eq!(package["system_component"], true);
        assert_eq!(package["windows_installer"], true);
        assert_eq!(package["version"], 0x0201_0000);
        assert_eq!(package["language"], 1033);
        assert_eq!(package["uninstaller"], "MsiExec.exe");
        assert_eq!(package["other_values"], json!({}));

        let bare = find("Bare");
        assert_eq!(bare["display_name"], Value::Null);
        assert_eq!(bare["deleted"], false);

        let old = find("OldTool");
        assert_eq!(old["wow64"], true);
        assert_eq!(
            old["key_path"],
            r"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\OldTool"
        );
        assert_eq!(old["icon_file"], r"C:\Program Files (x86)\Old Tool\old.ico");
        assert_eq!(old["uninstaller"], Value::Null);

        // Uninstalled, and still to be read; the stale copy of a key that
        // is still there is not reported a second time.
        let gone = find("Wiper");
        assert_eq!(gone["deleted"], true);
        assert_eq!(gone["display_name"], "Wiper");
        assert_eq!(gone["uninstaller"], r"C:\Users\Public\wiper\remove.exe");

        let chat = find("Chat");
        assert_eq!(chat["hive"], "NTUSER");
        assert_eq!(chat["user"], "analyst");
        assert_eq!(chat["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(
            chat["key_path"],
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Chat"
        );
        assert_eq!(
            chat["uninstaller"],
            r"C:\Users\analyst\AppData\Local\Chat\Update.exe"
        );
    }

    #[test]
    fn dates_and_icons_are_read_only_where_they_are_what_they_seem() {
        assert_eq!(day("20261130").as_deref(), Some("2026-11-30"));
        assert_eq!(day(" 20261130 ").as_deref(), Some("2026-11-30"));
        assert_eq!(day("20261330"), None);
        assert_eq!(day("11/30/2026"), None);
        assert_eq!(day(""), None);
        let windows = Some(r"C:\Windows");
        assert_eq!(
            icon_file(r#""C:\a b\c.exe",-101"#, windows).as_deref(),
            Some(r"C:\a b\c.exe")
        );
        assert_eq!(
            icon_file(r"%SystemRoot%\system32\x.dll,3", windows).as_deref(),
            Some(r"C:\Windows\system32\x.dll")
        );
        // A comma in a folder's name is not the number of an icon.
        assert_eq!(
            icon_file(r"C:\a,b\c.ico", windows).as_deref(),
            Some(r"C:\a,b\c.ico")
        );
        assert_eq!(icon_file("  ", windows), None);
        assert!(is_file_name("MsiExec.exe") && is_file_name(r"C:\Tools\remove"));
        assert!(!is_file_name("\u{1f30}\u{7}") && !is_file_name(""));
    }
}
