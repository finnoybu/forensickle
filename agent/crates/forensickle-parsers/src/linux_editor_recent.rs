//! `editor_recent_files`: what editors and office programs remember, of
//! their own accord, of the files and folders a person worked on. These
//! lists are kept by the program and not by the desktop, so they stay
//! when the desktop's own list of recent files is cleared.
//!
//! LibreOffice keeps the list behind its Recent Documents menu in its
//! settings, `registrymodifications.xcu`. Visual Studio Code and the
//! editors built from it (VSCodium, Cursor, Windsurf) keep, under
//! `User` in their settings folder: the list behind Open Recent, in a
//! small database; each folder ever opened, with a folder of state for
//! it that holds the files opened there and those left open; the window
//! last used; and under `History` a copy of a file each time it was
//! saved, with when.
//!
//! One entry for each thing remembered:
//!   application     `LibreOffice`, `Visual Studio Code`, or for an
//!                   editor built from it the name of its settings
//!                   folder
//!   record          `recent` (a program's list of recent documents),
//!                   and for Visual Studio Code also `workspace` (a
//!                   folder it keeps state for), `opened_file` (a file
//!                   opened in a folder), `open_editor` (a file left
//!                   open there), `window` (a window as last used),
//!                   `known_folder` (a folder it has opened at any
//!                   time) and `saved_version` (a copy kept when a
//!                   file was saved)
//!   order           the place in the program's list, from 0 for the
//!                   first, which is the latest used
//!   target_type     `file`, `folder` or `workspace`
//!   uri             the address as the program writes it
//!   target_path     where that is on the machine, for a `file://`
//!                   address
//!   title           LibreOffice's title for the document
//!   file_type       the form LibreOffice opened it as (`Text`,
//!                   `writer8`, `calc8`)
//!   pinned, read_only
//!                   LibreOffice's: kept at the top of the menu, and
//!                   opened without leave to change it
//!   workspace       the folder a Visual Studio Code record belongs to
//!   timestamp       UTC epoch ms: when a saved version was kept
//!   saved_copy      where that copy is
//!   details         what else the record gives
//!   error           what could not be read
//!
//! Only saved versions carry a time of their own. For the rest, the
//! times of the file read (and for a folder's state, of that folder)
//! say when the program last wrote it.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::linux_histories::percent_decoded;
use crate::mac_startup::{begin, failed, text_of};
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
    "application",
    "record",
    "order",
    "target_type",
    "uri",
    "target_path",
    "title",
    "file_type",
    "pinned",
    "read_only",
    "workspace",
    "timestamp",
    "saved_copy",
    "details",
    "error",
];

const RECENT_KEY: &str = "history.recentlyOpenedPathsList";
const OPENED_KEY: &str = "history.entries";
const EDITORS_KEY: &str = "memento/workbench.parts.editor";

pub struct EditorRecentFiles;

impl Parser for EditorRecentFiles {
    fn artifact_id(&self) -> &'static str {
        "editor_recent_files"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        crate::drive_paths::with_slashes(sources, &["saved_copy"], read_all)
    }
}

fn read_all(sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
    let mut entries = Vec::new();
    for source in sources {
        let path = source.original_path.as_str();
        if crate::sqlite::is_side_file(path) || path.ends_with(".backup") {
            continue;
        }
        let read = if path.ends_with("registrymodifications.xcu") {
            libreoffice(source, &mut entries)?
        } else if path.ends_with("/globalStorage/storage.json") {
            windows(source, &mut entries)?
        } else if path.ends_with("/globalStorage/state.vscdb") {
            recent_list(sources, source, &mut entries)?
        } else if path.ends_with("/workspace.json") {
            workspace(source, &mut entries)?
        } else if path.ends_with("/state.vscdb") {
            opened(sources, source, &mut entries)?
        } else if path.ends_with("/entries.json") {
            saved_versions(source, &mut entries)?
        } else {
            Ok(())
        };
        if let Err(why) = read {
            entries.push(failed(source, FIELDS, why));
        }
    }
    Ok(entries)
}

type Read = Result<Result<(), String>, ParseError>;

/// An entry for one thing a program remembers, with its address.
fn remembered(
    source: &SourceFile,
    application: &str,
    record: &str,
    uri: &str,
) -> Map<String, Value> {
    let mut entry = begin(source, FIELDS);
    entry.insert("application".into(), json!(application));
    entry.insert("record".into(), json!(record));
    entry.insert("uri".into(), json!(uri));
    entry.insert("target_path".into(), json!(path_of(uri)));
    entry
}

/// Where a `file://` address is on the machine. A Windows address is
/// `file:///c%3A/Users/...` for a file on a drive and
/// `file://server/share/...` for one on another machine, and is given as
/// Windows writes the path.
fn path_of(uri: &str) -> Option<String> {
    let path = percent_decoded(uri.strip_prefix("file://")?);
    let bytes = path.as_bytes();
    let drive = |at: usize| {
        bytes.get(at).is_some_and(u8::is_ascii_alphabetic) && bytes.get(at + 1) == Some(&b':')
    };
    Some(if bytes.first() == Some(&b'/') && drive(1) {
        path[1..].replace('/', "\\")
    } else if drive(0) {
        path.replace('/', "\\")
    } else if !path.is_empty() && bytes[0] != b'/' {
        format!("\\\\{}", path.replace('/', "\\"))
    } else {
        path
    })
}

// ---------------------------------------------------------- LibreOffice

/// An attribute by its name alone, whatever prefix it is written with.
fn attribute<'a>(node: roxmltree::Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|attribute| attribute.name() == name)
        .map(|attribute| attribute.value())
}

/// A property of a node of the settings, by name: its value's text.
fn property<'a>(node: roxmltree::Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.children()
        .find(|child| child.has_tag_name("prop") && attribute(*child, "name") == Some(name))?
        .children()
        .find(|child| child.has_tag_name("value"))?
        .text()
}

fn libreoffice(source: &SourceFile, entries: &mut Vec<Value>) -> Read {
    let text = text_of(source)?;
    let document = match roxmltree::Document::parse(&text) {
        Ok(document) => document,
        Err(why) => return Ok(Err(format!("not read: {why}"))),
    };
    // Each list is written twice over: its documents by address, and
    // the order they are in, by place.
    let mut found: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut places: Vec<(String, String, u64)> = Vec::new();
    for item in document
        .root_element()
        .children()
        .filter(|node| node.has_tag_name("item"))
    {
        let path = attribute(item, "path").unwrap_or_default();
        let Some(list) = crate::log_lines::between(path, "HistoryInfo['", "']") else {
            continue;
        };
        for node in item.children().filter(|node| node.has_tag_name("node")) {
            let Some(name) = attribute(node, "name") else {
                continue;
            };
            if path.ends_with("/OrderList") {
                if let (Ok(place), Some(uri)) =
                    (name.parse::<u64>(), property(node, "HistoryItemRef"))
                {
                    places.push((list.to_string(), uri.to_string(), place));
                }
            } else if path.ends_with("/ItemList") {
                let mut entry = remembered(source, "LibreOffice", "recent", name);
                entry.insert("target_type".into(), json!("file"));
                entry.insert("title".into(), json!(property(node, "Title")));
                entry.insert("file_type".into(), json!(property(node, "Filter")));
                for (field, name) in [("pinned", "Pinned"), ("read_only", "ReadOnly")] {
                    let flag = property(node, name).and_then(|text| text.parse::<bool>().ok());
                    entry.insert(field.into(), json!(flag));
                }
                // The list behind the menu is `PickList`; another is named.
                if list != "PickList" {
                    entry.insert("details".into(), json!({"list": list}));
                }
                found.push((list.to_string(), entry));
            }
        }
    }
    // In the order of the menu, and a document in no order after them.
    let mut ready: Vec<(String, u64, Map<String, Value>)> = found
        .into_iter()
        .map(|(list, entry)| {
            let place = places
                .iter()
                .find(|(of, uri, _)| *of == list && entry["uri"] == uri.as_str())
                .map(|(_, _, place)| *place);
            (list, place.unwrap_or(u64::MAX), entry)
        })
        .collect();
    ready.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    for (_, place, mut entry) in ready {
        entry.insert("order".into(), json!((place != u64::MAX).then_some(place)));
        entries.push(Value::Object(entry));
    }
    Ok(Ok(()))
}

// --------------------------------------------------- Visual Studio Code

/// The program a file of settings is of, from the folder its `User`
/// folder is in.
fn editor_of(path: &str) -> String {
    let folder = path
        .split_once("/User/")
        .and_then(|(before, _)| before.rsplit('/').next())
        .unwrap_or_default();
    match folder {
        "Code" => "Visual Studio Code".into(),
        "Code - Insiders" => "Visual Studio Code Insiders".into(),
        other => other.to_string(),
    }
}

/// A folder or a workspace as the editor writes one down: what kind,
/// and its address.
fn place_of(value: &Value) -> Option<(&'static str, &str)> {
    let text = |key: &str| value.get(key).and_then(Value::as_str);
    if let Some(uri) = text("folderUri").or_else(|| text("folder")) {
        return Some(("folder", uri));
    }
    if let Some(uri) = text("fileUri") {
        return Some(("file", uri));
    }
    let workspace = value
        .get("workspace")
        .or_else(|| value.get("workspaceIdentifier"))?;
    let uri = workspace
        .as_str()
        .or_else(|| workspace.get("configPath").and_then(Value::as_str))
        .or_else(|| workspace.get("configURIPath").and_then(Value::as_str))?;
    Some(("workspace", uri))
}

/// `storage.json`: the windows as last used, and every folder opened.
fn windows(source: &SourceFile, entries: &mut Vec<Value>) -> Read {
    let stored = match serde_json::from_str::<Value>(&text_of(source)?) {
        Ok(stored) => stored,
        Err(why) => return Ok(Err(format!("not read: {why}"))),
    };
    let editor = editor_of(&source.original_path);
    let state = &stored["windowsState"];
    let open = state["openedWindows"].as_array();
    let last = state
        .get("lastActiveWindow")
        .map(|window| ("last_active", window));
    for (which, window) in last
        .into_iter()
        .chain(open.into_iter().flatten().map(|window| ("open", window)))
    {
        let Some((kind, uri)) = place_of(window) else {
            continue;
        };
        let mut entry = remembered(source, &editor, "window", uri);
        entry.insert("target_type".into(), json!(kind));
        let mut details = json!({"window": which});
        if let Some(remote) = window
            .get("remoteAuthority")
            .filter(|remote| remote.is_string())
        {
            details["remote"] = remote.clone();
        }
        entry.insert("details".into(), details);
        entries.push(Value::Object(entry));
    }
    if let Some(known) = stored["profileAssociations"]["workspaces"].as_object() {
        for (uri, profile) in known {
            let mut entry = remembered(source, &editor, "known_folder", uri);
            entry.insert(
                "target_type".into(),
                json!(if uri.ends_with(".code-workspace") {
                    "workspace"
                } else {
                    "folder"
                }),
            );
            entry.insert("details".into(), json!({"profile": profile}));
            entries.push(Value::Object(entry));
        }
    }
    Ok(Ok(()))
}

/// The values kept under the keys asked for, in a database of state.
fn kept(
    sources: &[SourceFile],
    source: &SourceFile,
    keys: &[&str],
) -> Result<Result<Vec<(String, String)>, String>, ParseError> {
    let opened = match crate::sqlite::open_beside(sources, source)? {
        Ok(opened) => opened,
        Err(why) => return Ok(Err(why)),
    };
    let mut found = Vec::new();
    let read = opened.rows("ItemTable", &mut |_, row| {
        if let Some(key) = row.string("key").filter(|key| keys.contains(&key.as_str())) {
            if let Some(value) = row.string("value") {
                found.push((key, value));
            }
        }
        Ok(())
    });
    Ok(read.map(|()| found))
}

/// The list behind Open Recent.
fn recent_list(sources: &[SourceFile], source: &SourceFile, entries: &mut Vec<Value>) -> Read {
    let found = match kept(sources, source, &[RECENT_KEY])? {
        Ok(found) => found,
        Err(why) => return Ok(Err(why)),
    };
    let editor = editor_of(&source.original_path);
    for (_, value) in found {
        let Ok(list) = serde_json::from_str::<Value>(&value) else {
            return Ok(Err(
                "the list of recent files is not written as it should be".into(),
            ));
        };
        for (place, item) in list["entries"].as_array().into_iter().flatten().enumerate() {
            let Some((kind, uri)) = place_of(item) else {
                continue;
            };
            let mut entry = remembered(source, &editor, "recent", uri);
            entry.insert("order".into(), json!(place));
            entry.insert("target_type".into(), json!(kind));
            let mut details = Map::new();
            for (name, key) in [("label", "label"), ("remote", "remoteAuthority")] {
                if let Some(value) = item.get(key).filter(|value| value.is_string()) {
                    details.insert(name.into(), value.clone());
                }
            }
            if !details.is_empty() {
                entry.insert("details".into(), Value::Object(details));
            }
            entries.push(Value::Object(entry));
        }
    }
    Ok(Ok(()))
}

/// The folder a folder of state is for, from the `workspace.json` in it.
fn workspace_of(text: &str) -> Option<(&'static str, String)> {
    let stored = serde_json::from_str::<Value>(text).ok()?;
    place_of(&stored).map(|(kind, uri)| (kind, uri.to_string()))
}

fn workspace(source: &SourceFile, entries: &mut Vec<Value>) -> Read {
    let Some((kind, uri)) = workspace_of(&text_of(source)?) else {
        return Ok(Err("not read: the file names no folder or workspace".into()));
    };
    let mut entry = remembered(source, &editor_of(&source.original_path), "workspace", &uri);
    entry.insert("target_type".into(), json!(kind));
    entry.insert("workspace".into(), json!(path_of(&uri).unwrap_or(uri)));
    entries.push(Value::Object(entry));
    Ok(Ok(()))
}

/// Every file an editor part holds open, wherever in its layout.
fn open_editors(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(editors) = map.get("editors").and_then(Value::as_array) {
                for editor in editors {
                    // What is open is written as text within the text.
                    let held = editor
                        .get("value")
                        .and_then(Value::as_str)
                        .and_then(|text| serde_json::from_str::<Value>(text).ok());
                    let resource = held.as_ref().map(|held| &held["resourceJSON"]);
                    let uri = resource.and_then(|resource| {
                        resource["external"].as_str().map(String::from).or_else(|| {
                            resource["fsPath"]
                                .as_str()
                                .map(|path| format!("file://{path}"))
                        })
                    });
                    found.extend(uri);
                }
            }
            for below in map.values() {
                open_editors(below, found);
            }
        }
        Value::Array(list) => {
            for below in list {
                open_editors(below, found);
            }
        }
        _ => {}
    }
}

/// A folder's state: the files opened in it, and those left open.
fn opened(sources: &[SourceFile], source: &SourceFile, entries: &mut Vec<Value>) -> Read {
    let found = match kept(sources, source, &[OPENED_KEY, EDITORS_KEY])? {
        Ok(found) => found,
        Err(why) => return Ok(Err(why)),
    };
    let editor = editor_of(&source.original_path);
    // The folder is named by the file beside this one.
    let beside = source
        .original_path
        .rsplit_once('/')
        .map(|(folder, _)| format!("{folder}/workspace.json"));
    let folder = match sources
        .iter()
        .find(|other| Some(&other.original_path) == beside.as_ref())
    {
        Some(other) => workspace_of(&text_of(other)?).map(|(_, uri)| path_of(&uri).unwrap_or(uri)),
        None => None,
    };
    for (key, value) in found {
        let Ok(stored) = serde_json::from_str::<Value>(&value) else {
            continue;
        };
        let (record, uris) = if key == OPENED_KEY {
            let uris = stored
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| item["editor"]["resource"].as_str().map(String::from))
                .collect();
            ("opened_file", uris)
        } else {
            let mut uris = Vec::new();
            open_editors(&stored, &mut uris);
            ("open_editor", uris)
        };
        for (place, uri) in uris.iter().enumerate() {
            let mut entry = remembered(source, &editor, record, uri);
            entry.insert("order".into(), json!(place));
            entry.insert("target_type".into(), json!("file"));
            entry.insert("workspace".into(), json!(folder));
            entries.push(Value::Object(entry));
        }
    }
    Ok(Ok(()))
}

/// The copies kept of one file, each time it was saved.
fn saved_versions(source: &SourceFile, entries: &mut Vec<Value>) -> Read {
    let stored = match serde_json::from_str::<Value>(&text_of(source)?) {
        Ok(stored) => stored,
        Err(why) => return Ok(Err(format!("not read: {why}"))),
    };
    let Some(uri) = stored["resource"].as_str() else {
        return Ok(Err(
            "not read: the file names no file it is the history of".into()
        ));
    };
    let editor = editor_of(&source.original_path);
    let folder = source
        .original_path
        .rsplit_once('/')
        .map_or("", |(folder, _)| folder);
    for version in stored["entries"].as_array().into_iter().flatten() {
        let mut entry = remembered(source, &editor, "saved_version", uri);
        entry.insert("target_type".into(), json!("file"));
        entry.insert(
            "timestamp".into(),
            json!(version["timestamp"].as_i64().filter(|time| *time > 0)),
        );
        entry.insert(
            "saved_copy".into(),
            json!(version["id"].as_str().map(|id| format!("{folder}/{id}"))),
        );
        if let Some(why) = version.get("source").filter(|why| !why.is_null()) {
            entry.insert("details".into(), json!({"source": why}));
        }
        entries.push(Value::Object(entry));
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::{build, Value as Cell};

    fn read(sources: Vec<SourceFile>) -> Vec<Value> {
        EditorRecentFiles.parse(&sources).unwrap()
    }

    fn file(path: &str, text: &str) -> SourceFile {
        SourceFile::from_bytes(path, text.as_bytes().to_vec())
    }

    fn state(items: &[(&str, &str)]) -> Vec<u8> {
        build::database(&[(
            "ItemTable",
            "CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)",
            items
                .iter()
                .enumerate()
                .map(|(index, (key, value))| {
                    (
                        index as i64 + 1,
                        vec![Cell::Text((*key).into()), Cell::Text((*value).into())],
                    )
                })
                .collect(),
        )])
    }

    #[test]
    fn the_recent_documents_of_libreoffice() {
        let list = "/org.openoffice.Office.Histories/Histories/org.openoffice.Office.Histories:HistoryInfo['PickList']";
        let settings = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<oor:items xmlns:oor="http://openoffice.org/2001/registry" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="FirstRun" oor:op="fuse"><value>false</value></prop></item>
<item oor:path="{list}/ItemList"><node oor:name="file:///home/ada/Documents/a%20letter.odt" oor:op="replace"><prop oor:name="Title" oor:op="fuse"><value>a letter</value></prop><prop oor:name="Filter" oor:op="fuse"><value>writer8</value></prop><prop oor:name="Pinned" oor:op="fuse"><value xsi:nil="true"/></prop><prop oor:name="ReadOnly" oor:op="fuse"><value>false</value></prop><prop oor:name="Thumbnail" oor:op="fuse"><value>iVBORw0KGgo=</value></prop></node></item>
<item oor:path="{list}/ItemList"><node oor:name="file:///home/ada/Documents/plan.ods" oor:op="replace"><prop oor:name="Title" oor:op="fuse"><value>plan</value></prop><prop oor:name="Filter" oor:op="fuse"><value>calc8</value></prop><prop oor:name="Pinned" oor:op="fuse"><value>true</value></prop><prop oor:name="ReadOnly" oor:op="fuse"><value>true</value></prop></node></item>
<item oor:path="{list}/OrderList"><node oor:name="0" oor:op="replace"><prop oor:name="HistoryItemRef" oor:op="fuse"><value>file:///home/ada/Documents/plan.ods</value></prop></node></item>
<item oor:path="{list}/OrderList"><node oor:name="1" oor:op="replace"><prop oor:name="HistoryItemRef" oor:op="fuse"><value>file:///home/ada/Documents/a%20letter.odt</value></prop></node></item>
</oor:items>"#
        );
        let entries = read(vec![file(
            "/home/ada/.config/libreoffice/4/user/registrymodifications.xcu",
            &settings,
        )]);
        assert_eq!(entries.len(), 2, "{entries:#?}");
        let first = &entries[0];
        assert_eq!(first["application"], "LibreOffice");
        assert_eq!(first["record"], "recent");
        assert_eq!(first["order"], 0);
        assert_eq!(first["target_path"], "/home/ada/Documents/plan.ods");
        assert_eq!(first["title"], "plan");
        assert_eq!(first["file_type"], "calc8");
        assert_eq!(first["pinned"], true);
        assert_eq!(first["read_only"], true);
        let second = &entries[1];
        assert_eq!(second["order"], 1);
        assert_eq!(second["uri"], "file:///home/ada/Documents/a%20letter.odt");
        assert_eq!(second["target_path"], "/home/ada/Documents/a letter.odt");
        assert_eq!(second["pinned"], Value::Null);
        assert_eq!(second["read_only"], false);
        assert_eq!(second["details"], Value::Null);
        let broken = read(vec![file(
            "/home/ada/.config/libreoffice/4/user/registrymodifications.xcu",
            "<oor:items",
        )]);
        assert!(broken[0]["error"].as_str().unwrap().contains("not read"));
    }

    #[test]
    fn what_an_editor_keeps_of_folders_and_files() {
        let user = "/home/ada/.config/Code/User";
        let recent = r#"{"entries":[{"folderUri":"file:///home/ada/work/site"},
            {"fileUri":"file:///home/ada/notes%20a.txt","label":"notes"},
            {"workspace":{"id":"1a2b","configPath":"file:///home/ada/work/all.code-workspace"}},
            {"folderUri":"vscode-remote://ssh-remote%2Bbox/srv/app","remoteAuthority":"ssh-remote+box"}]}"#;
        let storage = r#"{"windowsState":{"lastActiveWindow":{"folder":"file:///home/ada/work/site","uiState":{"mode":1}},
            "openedWindows":[{"workspaceIdentifier":{"id":"1a2b","configURIPath":"file:///home/ada/work/all.code-workspace"}}]},
            "profileAssociations":{"workspaces":{"file:///home/ada/work/site":"__default__profile__"}}}"#;
        let parts = json!({"editorpart.state": {"serializedGrid": {"root": {"type": "branch", "data": [
            {"type": "leaf", "data": {"id": 0, "editors": [
                {"id": "workbench.editors.files.fileEditorInput",
                 "value": "{\"resourceJSON\":{\"fsPath\":\"/home/ada/work/site/index.html\",\"external\":\"file:///home/ada/work/site/index.html\",\"scheme\":\"file\"},\"encoding\":\"utf8\"}"},
                {"id": "workbench.editors.files.fileEditorInput",
                 "value": "{\"resourceJSON\":{\"fsPath\":\"/home/ada/work/site/a.css\"}}"}
            ]}}]}}}})
        .to_string();
        let opened =
            r#"[{"editor":{"resource":"file:///home/ada/work/site/index.html"}},{"editor":{}}]"#;
        let history = r#"{"version":1,"resource":"file:///home/ada/work/site/index.html","entries":[
            {"id":"Ab1c.html","timestamp":1772615411500},
            {"id":"Zx9y.html","source":"Undo","timestamp":1772615471000}]}"#;
        let entries = read(vec![
            SourceFile::from_bytes(
                format!("{user}/globalStorage/state.vscdb"),
                state(&[("theme", "dark"), (RECENT_KEY, recent)]),
            ),
            file(&format!("{user}/globalStorage/state.vscdb.backup"), "x"),
            file(&format!("{user}/globalStorage/storage.json"), storage),
            file(
                &format!("{user}/workspaceStorage/9f8e/workspace.json"),
                r#"{"folder":"file:///home/ada/work/site"}"#,
            ),
            SourceFile::from_bytes(
                format!("{user}/workspaceStorage/9f8e/state.vscdb"),
                state(&[(OPENED_KEY, opened), (EDITORS_KEY, &parts)]),
            ),
            file(&format!("{user}/History/-5c1d/entries.json"), history),
        ]);
        let of = |record: &str| -> Vec<&Value> {
            entries
                .iter()
                .filter(|entry| entry["record"] == record)
                .collect()
        };
        assert!(
            entries.iter().all(|entry| entry["error"].is_null()),
            "{entries:#?}"
        );
        assert!(entries
            .iter()
            .all(|entry| entry["application"] == "Visual Studio Code"));
        let recent = of("recent");
        assert_eq!(recent.len(), 4);
        assert_eq!(recent[0]["target_type"], "folder");
        assert_eq!(recent[0]["target_path"], "/home/ada/work/site");
        assert_eq!(recent[0]["order"], 0);
        assert_eq!(recent[1]["target_type"], "file");
        assert_eq!(recent[1]["target_path"], "/home/ada/notes a.txt");
        assert_eq!(recent[1]["details"]["label"], "notes");
        assert_eq!(recent[2]["target_type"], "workspace");
        assert_eq!(
            recent[2]["target_path"],
            "/home/ada/work/all.code-workspace"
        );
        assert_eq!(recent[3]["target_path"], Value::Null);
        assert_eq!(recent[3]["details"]["remote"], "ssh-remote+box");
        let windows = of("window");
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0]["details"]["window"], "last_active");
        assert_eq!(windows[0]["target_path"], "/home/ada/work/site");
        assert_eq!(windows[1]["target_type"], "workspace");
        assert_eq!(windows[1]["details"]["window"], "open");
        let known = of("known_folder");
        assert_eq!(known.len(), 1);
        assert_eq!(known[0]["details"]["profile"], "__default__profile__");
        let workspaces = of("workspace");
        assert_eq!(workspaces.len(), 1);
        assert_eq!(workspaces[0]["workspace"], "/home/ada/work/site");
        let files = of("opened_file");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["target_path"], "/home/ada/work/site/index.html");
        assert_eq!(files[0]["workspace"], "/home/ada/work/site");
        let open = of("open_editor");
        assert_eq!(open.len(), 2);
        assert_eq!(open[0]["target_path"], "/home/ada/work/site/index.html");
        assert_eq!(open[1]["target_path"], "/home/ada/work/site/a.css");
        assert_eq!(open[1]["order"], 1);
        let saved = of("saved_version");
        assert_eq!(saved.len(), 2);
        assert_eq!(saved[0]["timestamp"], 1_772_615_411_500_i64);
        assert_eq!(
            saved[0]["saved_copy"],
            "/home/ada/.config/Code/User/History/-5c1d/Ab1c.html"
        );
        assert_eq!(saved[0]["details"], Value::Null);
        assert_eq!(saved[1]["details"]["source"], "Undo");
    }

    #[test]
    fn an_editor_built_from_it_is_named_for_its_folder() {
        let entries = read(vec![
            file(
                "/home/ada/.config/VSCodium/User/workspaceStorage/9f8e/workspace.json",
                r#"{"workspace":"file:///home/ada/work/all.code-workspace"}"#,
            ),
            file(
                "/home/ada/.config/VSCodium/User/workspaceStorage/0000/workspace.json",
                "{}",
            ),
            SourceFile::from_bytes(
                "/home/ada/.config/VSCodium/User/globalStorage/state.vscdb",
                b"not a database".to_vec(),
            ),
        ]);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["application"], "VSCodium");
        assert_eq!(entries[0]["target_type"], "workspace");
        assert!(entries[1]["error"].as_str().unwrap().contains("no folder"));
        assert!(entries[2]["error"].is_string());
    }

    #[test]
    fn a_windows_address_is_given_as_windows_writes_the_path() {
        assert_eq!(
            path_of("file:///c%3A/Users/ada/work/a%20b.txt").as_deref(),
            Some(r"c:\Users\ada\work\a b.txt")
        );
        assert_eq!(
            path_of("file:///C:/Users/ada/plan.ods").as_deref(),
            Some(r"C:\Users\ada\plan.ods")
        );
        assert_eq!(
            path_of("file://fileserver/share/plan.ods").as_deref(),
            Some(r"\\fileserver\share\plan.ods")
        );
        assert_eq!(
            path_of("file:///home/ada/plan.ods").as_deref(),
            Some("/home/ada/plan.ods")
        );
        assert_eq!(path_of("vscode-remote://ssh-remote+lab/home/ada"), None);
    }

    #[test]
    fn a_windows_profiles_editor_files_are_read() {
        let user = r"C:\Users\ada\AppData\Roaming\Code\User";
        let entries = EditorRecentFiles
            .parse(&[
                SourceFile::from_bytes(
                    format!(r"{user}\workspaceStorage\9f8e\workspace.json"),
                    br#"{"folder":"file:///d%3A/dev/site"}"#.to_vec(),
                ),
                SourceFile::from_bytes(
                    format!(r"{user}\History\-5c1d\entries.json"),
                    br#"{"version":1,"resource":"file:///d%3A/dev/site/index.html","entries":[{"id":"Ab1c.html","timestamp":1709285400000}]}"#.to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("editor_recent_files", FIELDS, &entries);
        let folder = entries.iter().find(|e| e["record"] == "workspace").unwrap();
        assert_eq!(folder["application"], "Visual Studio Code");
        assert_eq!(folder["username"], "ada");
        assert_eq!(folder["target_path"], r"d:\dev\site");
        assert_eq!(
            folder["path"],
            format!(r"{user}\workspaceStorage\9f8e\workspace.json")
        );
        let saved = entries
            .iter()
            .find(|e| e["record"] == "saved_version")
            .unwrap();
        assert_eq!(saved["target_path"], r"d:\dev\site\index.html");
        assert_eq!(saved["timestamp"], 1_709_285_400_000i64);
        assert_eq!(
            saved["saved_copy"],
            format!(r"{user}\History\-5c1d\Ab1c.html")
        );
    }
}
