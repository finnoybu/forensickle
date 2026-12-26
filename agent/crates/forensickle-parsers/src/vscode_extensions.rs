//! `vscode_extensions`: the extensions of VS Code and the editors built on
//! it (VSCodium, Cursor, Windsurf, Trae, Antigravity, code-server), and of
//! the servers they install on a machine they work on remotely. An
//! extension runs with the person's rights whenever the editor starts, and
//! a planted or poisoned one is a known way in.
//!
//! Each editor lists what it installed in `extensions/extensions.json`:
//! the extension, version, where from (`gallery`, a `vsix` file), when,
//! and its publisher. Each extension is a folder with a `package.json`.
//! Both are read, and a folder the list does not name is given too: one
//! copied in by hand (`listed` false), or an old version not yet removed
//! (`obsolete`, from `extensions/.obsolete`).
//!
//! One row for each extension folder or listed extension:
//!   edition             `vscode`, `vscode_insiders`, `vscodium`,
//!                       `cursor`, `windsurf`, `trae`, `antigravity`,
//!                       `code_server`, or a server (`vscode_server`...)
//!   extension           `publisher.name`
//!   uuid                the gallery's id
//!   version
//!   display_name        as its manifest gives it (`%name%` is a key to
//!                       its translations)
//!   publisher           as its manifest gives it
//!   publisher_name      the publisher's name in the gallery
//!   publisher_id        the gallery's id for the publisher
//!   installed           when it was installed, UTC epoch ms
//!   source              `gallery`, `vsix` or `resource`
//!   prerelease          a pre-release version
//!   target_platform     the platform the build is for
//!   listed              named in `extensions.json`
//!   obsolete            removed, its folder awaiting deletion
//!   folder              the extension's folder
//!   main                the script the editor runs (`browser` for the web)
//!   activation_events   when it is started: `*` is at every start
//!   metadata            the list's entry for it, as stored
//!   error               what could not be read

use std::collections::{BTreeMap, BTreeSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, text_of};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "edition",
    "extension",
    "uuid",
    "version",
    "display_name",
    "publisher",
    "publisher_name",
    "publisher_id",
    "installed",
    "source",
    "prerelease",
    "target_platform",
    "listed",
    "obsolete",
    "folder",
    "main",
    "activation_events",
    "metadata",
    "error",
];

/// The edition, by the folder its extensions are under.
fn edition(dir: &str) -> &'static str {
    const EDITIONS: [(&str, &str); 12] = [
        ("/.vscode-server-insiders/", "vscode_server_insiders"),
        ("/.vscode-server/", "vscode_server"),
        ("/.cursor-server/", "cursor_server"),
        ("/.windsurf-server/", "windsurf_server"),
        ("/.vscode-insiders/", "vscode_insiders"),
        ("/.vscode-oss/", "vscodium"),
        ("/.vscode/", "vscode"),
        ("/.cursor/", "cursor"),
        ("/.windsurf/", "windsurf"),
        ("/.trae/", "trae"),
        ("/.antigravity/", "antigravity"),
        ("/code-server/", "code_server"),
    ];
    let dir = format!("{dir}/");
    EDITIONS
        .iter()
        .find(|(mark, _)| dir.contains(mark))
        .map_or("other", |(_, name)| name)
}

fn put(entry: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    entry.insert(key.into(), value.into());
}

fn text(value: &Value, keys: &[&str]) -> Option<String> {
    let mut at = value;
    for key in keys {
        at = at.get(key)?;
    }
    at.as_str().map(str::to_string)
}

/// The folders of one editor's extensions: the list, the obsolete marks
/// and each folder's manifest.
#[derive(Default)]
struct Folder<'a> {
    list: Option<&'a SourceFile>,
    obsolete: Option<&'a SourceFile>,
    manifests: BTreeMap<String, &'a SourceFile>,
}

fn json_of(source: &SourceFile) -> Result<Value, String> {
    let text = text_of(source).map_err(|e| e.to_string())?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())
}

fn manifest(entry: &mut Map<String, Value>, value: &Value) {
    let name = text(value, &["name"]);
    let publisher = text(value, &["publisher"]);
    if entry["extension"].is_null() {
        if let (Some(publisher), Some(name)) = (&publisher, &name) {
            put(entry, "extension", format!("{publisher}.{name}"));
        }
    }
    if entry["version"].is_null() {
        put(entry, "version", json!(text(value, &["version"])));
    }
    put(entry, "display_name", json!(text(value, &["displayName"])));
    put(entry, "publisher", json!(publisher));
    put(
        entry,
        "main",
        json!(text(value, &["main"]).or_else(|| text(value, &["browser"]))),
    );
    put(
        entry,
        "activation_events",
        value
            .get("activationEvents")
            .cloned()
            .unwrap_or(Value::Null),
    );
}

fn listed(entry: &mut Map<String, Value>, item: &Value) {
    put(entry, "extension", json!(text(item, &["identifier", "id"])));
    let metadata = item.get("metadata").cloned().unwrap_or(Value::Null);
    // An extension installed at a version asked for has its id only in
    // the metadata.
    let uuid = text(item, &["identifier", "uuid"]).or_else(|| text(&metadata, &["id"]));
    put(entry, "uuid", json!(uuid));
    put(entry, "version", json!(text(item, &["version"])));
    put(
        entry,
        "publisher_name",
        json!(text(&metadata, &["publisherDisplayName"])),
    );
    put(
        entry,
        "publisher_id",
        json!(text(&metadata, &["publisherId"])),
    );
    put(
        entry,
        "installed",
        json!(metadata.get("installedTimestamp").and_then(Value::as_i64)),
    );
    put(entry, "source", json!(text(&metadata, &["source"])));
    put(
        entry,
        "prerelease",
        json!(metadata.get("isPreReleaseVersion").and_then(Value::as_bool)),
    );
    put(
        entry,
        "target_platform",
        json!(text(&metadata, &["targetPlatform"])),
    );
    put(entry, "listed", true);
    put(entry, "metadata", metadata);
}

/// The folder an entry of the list names, by name.
fn folder_of(item: &Value) -> Option<String> {
    text(item, &["relativeLocation"]).or_else(|| {
        text(item, &["location", "path"])
            .or_else(|| text(item, &["location", "fsPath"]))
            .map(|path| {
                // A Windows path, where the list gives one, is written
                // with either slash.
                let path = path.trim_end_matches(['/', '\\']);
                path.rsplit(['/', '\\'])
                    .next()
                    .unwrap_or_default()
                    .to_string()
            })
    })
}

fn read_folder(dir: &str, folder: &Folder, out: &mut Vec<Value>) {
    let mut errors_of_list = None;
    let items: Vec<Value> = match folder.list.map(json_of) {
        Some(Ok(Value::Array(items))) => items,
        Some(Ok(_)) => {
            errors_of_list = Some("the list is not a JSON array".to_string());
            Vec::new()
        }
        Some(Err(why)) => {
            errors_of_list = Some(why);
            Vec::new()
        }
        None => Vec::new(),
    };
    let obsolete: BTreeSet<String> = folder
        .obsolete
        .and_then(|source| json_of(source).ok())
        .and_then(|value| value.as_object().map(|map| map.keys().cloned().collect()))
        .unwrap_or_default();
    let mut seen = BTreeSet::new();
    let new = |source: &SourceFile, name: &str| {
        let mut entry = begin(source, FIELDS);
        put(&mut entry, "edition", edition(dir));
        put(&mut entry, "folder", format!("{dir}/{name}"));
        put(&mut entry, "listed", false);
        put(&mut entry, "obsolete", obsolete.contains(name));
        entry
    };
    for item in &items {
        let Some(name) = folder_of(item) else {
            continue;
        };
        seen.insert(name.clone());
        let manifest_source = folder.manifests.get(&name);
        let source = manifest_source
            .copied()
            .or(folder.list)
            .expect("listed from the list");
        let mut entry = new(source, &name);
        listed(&mut entry, item);
        if let Some(manifest_source) = manifest_source {
            match json_of(manifest_source) {
                Ok(value) => manifest(&mut entry, &value),
                Err(why) => put(&mut entry, "error", format!("package.json: {why}")),
            }
        }
        out.push(Value::Object(entry));
    }
    for (name, source) in &folder.manifests {
        if seen.contains(name) {
            continue;
        }
        let mut entry = new(source, name);
        match json_of(source) {
            Ok(value) => manifest(&mut entry, &value),
            Err(why) => put(&mut entry, "error", format!("package.json: {why}")),
        }
        out.push(Value::Object(entry));
    }
    if let (Some(why), Some(list)) = (errors_of_list, folder.list) {
        let mut entry = begin(list, FIELDS);
        put(&mut entry, "edition", edition(dir));
        put(&mut entry, "error", why);
        out.push(Value::Object(entry));
    }
}

pub struct VsCodeExtensions;

impl Parser for VsCodeExtensions {
    fn artifact_id(&self) -> &'static str {
        "vscode_extensions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        crate::drive_paths::with_slashes(sources, &["folder"], read_all)
    }
}

fn read_all(sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
    let mut folders: BTreeMap<String, Folder> = BTreeMap::new();
    for source in sources {
        let path = source.original_path.as_str();
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        match name {
            "extensions.json" => folders.entry(dir.to_string()).or_default().list = Some(source),
            ".obsolete" => folders.entry(dir.to_string()).or_default().obsolete = Some(source),
            "package.json" => {
                let (root, extension) = dir.rsplit_once('/').unwrap_or(("", dir));
                folders
                    .entry(root.to_string())
                    .or_default()
                    .manifests
                    .insert(extension.to_string(), source);
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (dir, folder) in &folders {
        read_folder(dir, folder, &mut out);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = "/home/ada/.vscode/extensions";

    fn source(path: &str, text: &str) -> SourceFile {
        SourceFile::from_bytes(path, text.as_bytes().to_vec())
    }

    #[test]
    fn listed_planted_and_obsolete_extensions() {
        let list = r#"[{"identifier":{"id":"redhat.vscode-yaml"},"version":"2.0.0",
            "location":{"$mid":1,"path":"/home/ada/.vscode/extensions/redhat.vscode-yaml-2.0.0","scheme":"file"},"relativeLocation":"redhat.vscode-yaml-2.0.0",
            "metadata":{"id":"2061917f-f76a-458a-8da9-f162de22b97e","installedTimestamp":1798077218642,"source":"gallery","publisherId":"eed56242","publisherDisplayName":"Red Hat","isPreReleaseVersion":false,"targetPlatform":"undefined"}}]"#;
        let entries = VsCodeExtensions
            .parse(&[
                source(&format!("{DIR}/extensions.json"), list),
                source(&format!("{DIR}/.obsolete"), r#"{"ms-python.python-2026.14.0-linux-x64":true}"#),
                source(
                    &format!("{DIR}/redhat.vscode-yaml-2.0.0/package.json"),
                    r#"{"name":"vscode-yaml","publisher":"redhat","version":"2.0.0","displayName":"YAML","main":"./dist/extension","activationEvents":["onLanguage:yaml"]}"#,
                ),
                source(
                    &format!("{DIR}/lab.helper-0.0.1/package.json"),
                    "\u{feff}{\"name\":\"helper\",\"publisher\":\"lab\",\"version\":\"0.0.1\",\"main\":\"./extension.js\",\"activationEvents\":[\"*\"]}",
                ),
                source(
                    &format!("{DIR}/ms-python.python-2026.14.0-linux-x64/package.json"),
                    r#"{"name":"python","publisher":"ms-python","version":"2026.14.0"}"#,
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("vscode_extensions", FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let yaml = &entries[0];
        assert_eq!(yaml["edition"], "vscode");
        assert_eq!(yaml["extension"], "redhat.vscode-yaml");
        assert_eq!(yaml["uuid"], "2061917f-f76a-458a-8da9-f162de22b97e");
        assert_eq!(yaml["publisher_name"], "Red Hat");
        assert_eq!(yaml["publisher"], "redhat");
        assert_eq!(yaml["installed"], 1798077218642i64);
        assert_eq!(yaml["source"], "gallery");
        assert_eq!(yaml["listed"], true);
        assert_eq!(yaml["name"], "package.json");
        assert_eq!(yaml["main"], "./dist/extension");
        let planted = entries
            .iter()
            .find(|e| e["extension"] == "lab.helper")
            .unwrap();
        assert_eq!(planted["listed"], false);
        assert_eq!(planted["obsolete"], false);
        assert_eq!(planted["activation_events"], json!(["*"]));
        assert_eq!(planted["installed"], Value::Null);
        let old = entries
            .iter()
            .find(|e| e["version"] == "2026.14.0")
            .unwrap();
        assert_eq!(old["obsolete"], true);
        assert_eq!(old["listed"], false);
    }

    #[test]
    fn editions_by_folder() {
        assert_eq!(
            edition("/home/ada/.vscode-server/extensions"),
            "vscode_server"
        );
        assert_eq!(edition("/home/ada/.vscode-oss/extensions"), "vscodium");
        assert_eq!(edition("/home/ada/.cursor/extensions"), "cursor");
        assert_eq!(
            edition("/home/ada/.local/share/code-server/extensions"),
            "code_server"
        );
    }

    #[test]
    fn a_windows_profiles_extensions_are_read_and_named_as_windows_names_them() {
        let dir = r"C:\Users\ada\.cursor\extensions";
        let entries = VsCodeExtensions
            .parse(&[
                source(
                    &format!(r"{dir}\extensions.json"),
                    r#"[{"identifier":{"id":"lab.listed"},"version":"1.0.0",
                        "location":{"$mid":1,"fsPath":"c:\\Users\\ada\\.cursor\\extensions\\lab.listed-1.0.0",
                        "path":"/c:/Users/ada/.cursor/extensions/lab.listed-1.0.0","scheme":"file"}}]"#,
                ),
                source(
                    &format!(r"{dir}\lab.listed-1.0.0\package.json"),
                    r#"{"name":"listed","publisher":"lab","version":"1.0.0"}"#,
                ),
                source(
                    &format!(r"{dir}\lab.planted-0.0.1\package.json"),
                    r#"{"name":"planted","publisher":"lab","version":"0.0.1"}"#,
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("vscode_extensions", FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let listed = entries.iter().find(|e| e["listed"] == true).unwrap();
        assert_eq!(listed["edition"], "cursor");
        assert_eq!(listed["username"], "ada");
        assert_eq!(listed["folder"], format!(r"{dir}\lab.listed-1.0.0"));
        let planted = entries.iter().find(|e| e["listed"] == false).unwrap();
        assert_eq!(planted["folder"], format!(r"{dir}\lab.planted-0.0.1"));
        assert!(planted["path"]
            .as_str()
            .unwrap()
            .starts_with(r"C:\Users\ada\"));
    }
}
