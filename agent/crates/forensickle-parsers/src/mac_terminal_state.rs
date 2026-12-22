//! What was on the screen in each Terminal window when Terminal was last
//! left: the saved state macOS keeps so that Terminal can come back as
//! it was, read with the keys the state's own list holds.
//!
//! `terminal_saved_state`: for each person, `windows.plist` in
//! `Library/Saved Application State/com.apple.Terminal.savedState` lists
//! the windows, each with a key; `data.data` beside it holds, for each
//! window, a record encrypted with that key (AES-128 in CBC mode with a
//! zero IV) whose contents are a keyed archive of the window: its title,
//! and for each tab the folder it was in, its profile, and every line of
//! text the tab was showing, scrollback included. The text is given as
//! it was kept, since it is what the person saw and typed.
//!
//! One entry for each tab of each window.
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                        the `data.data` file
//!   window_id            the window's number in the list
//!   window_title
//!   tab                  the tab's place in the window, from 0
//!   selected             true for the tab in front
//!   session_id           the tab's own identifier
//!   working_directory    the folder the tab was in, as a path
//!   profile              the tab's settings profile
//!   lines                how many lines of text the tab held
//!   text                 the lines, each ended with a line break
//!   error

use std::collections::HashMap;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, KeyInit};
use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::lnk::bytes_of;
use crate::login_items::Archive;
use crate::mac_startup::{begin, failed};
use crate::plist::{self, Plist};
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
    "window_id",
    "window_title",
    "tab",
    "selected",
    "session_id",
    "working_directory",
    "profile",
    "lines",
    "text",
    "error",
];

/// Decrypts `data` with `key` in CBC mode from a zero IV, as the saved
/// state is kept. The data's length must be whole blocks.
fn decrypted(data: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if key.len() != 16 || data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let cipher = aes::Aes128::new_from_slice(key).ok()?;
    let mut out = data.to_vec();
    let mut before = [0u8; 16];
    for block in out.chunks_exact_mut(16) {
        let stored: [u8; 16] = block.try_into().ok()?;
        cipher.decrypt_block(GenericArray::from_mut_slice(block));
        for (byte, mask) in block.iter_mut().zip(before) {
            *byte ^= mask;
        }
        before = stored;
    }
    Some(out)
}

fn be32(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// A decrypted record: four bytes, the length and name of what it holds,
/// `rchv`, and the length and bytes of a keyed archive.
fn archive_in(decrypted: &[u8]) -> Option<(String, &[u8])> {
    let name_length = be32(decrypted, 4)?;
    let name = decrypted.get(8..8 + name_length)?;
    let at = 8 + name_length;
    if decrypted.get(at..at + 4)? != b"rchv" {
        return None;
    }
    let length = be32(decrypted, at + 4)?;
    let bytes = decrypted.get(at + 8..at + 8 + length)?;
    Some((String::from_utf8_lossy(name).into_owned(), bytes))
}

/// The records of `data.data`: each window's number and its encrypted
/// bytes, from a header of `NSCR1000`, the number and the length.
fn records(data: &[u8]) -> Vec<(u64, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 16 <= data.len() {
        let Some(length) = be32(data, at + 12) else {
            break;
        };
        let window = be32(data, at + 8).unwrap_or(0) as u64;
        if length < 16 || at + length > data.len() {
            break;
        }
        if &data[at..at + 8] == b"NSCR1000" {
            out.push((window, &data[at + 16..at + length]));
        }
        at += length;
    }
    out
}

/// A value of a dictionary in the archive by its key: a dictionary is
/// kept as two lists, of keys and of values, or as a plain dictionary.
fn member<'a>(archive: &Archive<'a>, object: &'a Plist, name: &str) -> Option<&'a Plist> {
    if let Some(found) = archive.field(object, name) {
        return Some(found);
    }
    archive
        .named(Some(object))
        .into_iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
}

fn member_text<'a>(archive: &Archive<'a>, object: &'a Plist, name: &str) -> Option<&'a str> {
    member(archive, object, name)?.text()
}

/// A tab's text: the lines it held, each ended with a line break.
fn text_of(archive: &Archive<'_>, tab: &Plist) -> (usize, String) {
    let lines = ["Tab Contents v2", "Tab Contents"]
        .iter()
        .find_map(|name| member(archive, tab, name))
        .map(|array| archive.members(Some(array)))
        .unwrap_or_default();
    let mut text = String::new();
    let mut count = 0;
    for line in lines {
        let bytes = match line {
            Plist::Data(bytes) => bytes.as_slice(),
            Plist::Text(text) => text.as_bytes(),
            _ => continue,
        };
        count += 1;
        text.push_str(&String::from_utf8_lossy(bytes));
        if !text.ends_with('\n') {
            text.push('\n');
        }
    }
    (count, text)
}

/// A folder's path from the address Terminal keeps for it.
fn folder_of(archive: &Archive<'_>, tab: &Plist) -> Option<String> {
    let url = [
        "Tab Working Directory URL String",
        "Tab Working Directory URL",
    ]
    .iter()
    .find_map(|name| member_text(archive, tab, name))?;
    let path = url.strip_prefix("file://").unwrap_or(url);
    Some(crate::linux_files::percent(path.trim_end_matches('/')))
}

pub struct TerminalSavedState;

impl TerminalSavedState {
    /// The tabs of every window in one `data.data`, with the keys its
    /// `windows.plist` holds.
    fn read(
        source: &SourceFile,
        data: &[u8],
        keys: &HashMap<u64, Vec<u8>>,
        entries: &mut Vec<Value>,
    ) {
        for (window, encrypted) in records(data) {
            let Some(key) = keys.get(&window) else {
                let mut entry = begin(source, FIELDS);
                entry.insert("window_id".into(), json!(window));
                entry.insert(
                    "error".into(),
                    json!("the list of windows holds no key for this window"),
                );
                entries.push(Value::Object(entry));
                continue;
            };
            let Some(plain) = decrypted(encrypted, key) else {
                let mut entry = begin(source, FIELDS);
                entry.insert("window_id".into(), json!(window));
                entry.insert(
                    "error".into(),
                    json!("this window's record could not be decrypted with its key"),
                );
                entries.push(Value::Object(entry));
                continue;
            };
            let Some((name, bytes)) = archive_in(&plain) else {
                continue;
            };
            if name != "_NSWindow" {
                continue;
            }
            let Ok(list) = plist::read(bytes) else {
                continue;
            };
            let (Some(top), Some(objects)) = (list.get("$top"), list.get("$objects")) else {
                continue;
            };
            let archive = Archive {
                objects: objects.list(),
            };
            let title = archive.text(top, "NSTitle").map(str::to_string);
            let Some(state) = member(&archive, top, "TTWindowState") else {
                // A window of Terminal's that is no terminal: a panel.
                continue;
            };
            let tabs = member(&archive, state, "Window Settings")
                .map(|array| archive.members(Some(array)))
                .unwrap_or_default();
            for (index, tab) in tabs.into_iter().enumerate() {
                let mut entry = begin(source, FIELDS);
                entry.insert("window_id".into(), json!(window));
                entry.insert("window_title".into(), json!(title));
                entry.insert("tab".into(), json!(index));
                entry.insert(
                    "selected".into(),
                    json!(member(&archive, tab, "TabSelected").and_then(Plist::boolean)),
                );
                entry.insert(
                    "session_id".into(),
                    json!(member_text(&archive, tab, "Tab Session ID")),
                );
                entry.insert("working_directory".into(), json!(folder_of(&archive, tab)));
                entry.insert(
                    "profile".into(),
                    json!(
                        member_text(&archive, tab, "Tab Settings Name").or_else(|| member(
                            &archive,
                            tab,
                            "Tab Settings"
                        )
                        .and_then(|settings| member_text(&archive, settings, "name")))
                    ),
                );
                let (lines, text) = text_of(&archive, tab);
                entry.insert("lines".into(), json!(lines));
                entry.insert("text".into(), json!(text));
                entries.push(Value::Object(entry));
            }
        }
    }
}

impl Parser for TerminalSavedState {
    fn artifact_id(&self) -> &'static str {
        "terminal_saved_state"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // A current macOS keeps every application's state in folders named
        // by an identifier, with a file beside them that says whose each
        // is. Only Terminal's is read here.
        let applications = crate::mac_saved_state::applications(sources);
        let terminals = |folder: &str| {
            crate::mac_saved_state::application_of(folder, &applications).0
                == Some("com.apple.Terminal")
        };
        // The list of windows and its keys, by the folder each is in.
        let mut keys: HashMap<String, HashMap<u64, Vec<u8>>> = HashMap::new();
        let mut list_errors: Vec<Value> = Vec::new();
        for source in sources {
            if !source.original_path.ends_with("/windows.plist") {
                continue;
            }
            let folder = source
                .original_path
                .rsplit_once('/')
                .map(|(folder, _)| folder.to_string())
                .unwrap_or_default();
            if !terminals(&folder) {
                continue;
            }
            match plist::read(&bytes_of(source)?) {
                Ok(list) => {
                    let found = keys.entry(folder).or_default();
                    for window in list.list() {
                        if let (Some(id), Some(Plist::Data(key))) = (
                            window.get("NSWindowID").and_then(Plist::integer),
                            window.get("NSDataKey"),
                        ) {
                            found.insert(id as u64, key.clone());
                        }
                    }
                }
                Err(why) => list_errors.push(failed(source, FIELDS, why)),
            }
        }
        let mut entries = list_errors;
        for source in sources {
            if !source.original_path.ends_with("/data.data") {
                continue;
            }
            let folder = source
                .original_path
                .rsplit_once('/')
                .map(|(folder, _)| folder)
                .unwrap_or_default();
            if !terminals(folder) {
                continue;
            }
            match keys.get(folder) {
                Some(keys) => Self::read(source, &bytes_of(source)?, keys, &mut entries),
                None => entries.push(failed(
                    source,
                    FIELDS,
                    "no list of windows was collected beside it, so its keys are not known",
                )),
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text};
    use aes::cipher::BlockEncrypt;

    fn encrypted(plain: &[u8], key: &[u8; 16]) -> Vec<u8> {
        let cipher = aes::Aes128::new_from_slice(key).unwrap();
        let mut padded = plain.to_vec();
        let fill = 16 - padded.len() % 16;
        padded.extend(std::iter::repeat(fill as u8).take(fill));
        let mut before = [0u8; 16];
        for block in padded.chunks_exact_mut(16) {
            for (byte, mask) in block.iter_mut().zip(before) {
                *byte ^= mask;
            }
            cipher.encrypt_block(GenericArray::from_mut_slice(block));
            before.copy_from_slice(block);
        }
        padded
    }

    /// A window's keyed archive: its title and one tab with two lines.
    fn window_archive() -> Vec<u8> {
        let mut objects: Vec<Plist> = vec![text("$null")];
        let mut add = |value: Plist| -> Plist {
            objects.push(value);
            Plist::Uid(objects.len() as u64 - 1)
        };
        let line_a = add(Plist::Data(b"$ ls\n".to_vec()));
        let line_b = add(Plist::Data(b"notes.txt".to_vec()));
        let lines = add(dict(&[("NS.objects", Plist::List(vec![line_a, line_b]))]));
        let folder = add(text("file:///Users/ada/Documents/Work%20Files/"));
        let profile = add(text("Basic"));
        let session = add(text("A1B2"));
        let key_contents = add(text("Tab Contents v2"));
        let key_folder = add(text("Tab Working Directory URL String"));
        let key_profile = add(text("Tab Settings Name"));
        let key_session = add(text("Tab Session ID"));
        let key_selected = add(text("TabSelected"));
        let tab = add(dict(&[
            (
                "NS.keys",
                Plist::List(vec![
                    key_contents,
                    key_folder,
                    key_profile,
                    key_session,
                    key_selected,
                ]),
            ),
            (
                "NS.objects",
                Plist::List(vec![lines, folder, profile, session, Plist::Bool(true)]),
            ),
        ]));
        let tabs = add(dict(&[("NS.objects", Plist::List(vec![tab]))]));
        let key_settings = add(text("Window Settings"));
        let state = add(dict(&[
            ("NS.keys", Plist::List(vec![key_settings])),
            ("NS.objects", Plist::List(vec![tabs])),
        ]));
        let title = add(text("Work Files — -bash — 80×24"));
        binary(&dict(&[
            ("$version", Plist::Integer(100_000)),
            ("$archiver", text("NSKeyedArchiver")),
            (
                "$top",
                dict(&[("NSTitle", title), ("TTWindowState", state)]),
            ),
            ("$objects", Plist::List(objects)),
        ]))
    }

    fn record(window: u32, archive: &[u8], key: &[u8; 16]) -> Vec<u8> {
        let mut plain = vec![0, 0, 0, 2];
        plain.extend((9u32).to_be_bytes());
        plain.extend(b"_NSWindow");
        plain.extend(b"rchv");
        plain.extend((archive.len() as u32).to_be_bytes());
        plain.extend(archive);
        let body = encrypted(&plain, key);
        let mut out = b"NSCR1000".to_vec();
        out.extend(window.to_be_bytes());
        out.extend((16 + body.len() as u32).to_be_bytes());
        out.extend(body);
        out
    }

    #[test]
    fn each_tab_is_given_with_its_folder_and_its_text() {
        let key = [7u8; 16];
        let list = binary(&Plist::List(vec![
            dict(&[
                ("NSWindowID", Plist::Integer(3)),
                ("NSDataKey", Plist::Data(key.to_vec())),
            ]),
            dict(&[
                ("NSWindowID", Plist::Integer(9)),
                ("NSDataKey", Plist::Data([1u8; 16].to_vec())),
            ]),
        ]));
        let mut data = record(3, &window_archive(), &key);
        // A record of a window the list has no key for.
        data.extend(record(4, &window_archive(), &[2u8; 16]));
        let folder = "/Users/ada/Library/Saved Application State/com.apple.Terminal.savedState";
        let entries = TerminalSavedState
            .parse(&[
                SourceFile::from_bytes(format!("{folder}/windows.plist"), list),
                SourceFile::from_bytes(format!("{folder}/data.data"), data),
                SourceFile::from_bytes(
                    "/Users/bob/Library/Saved Application State/com.apple.Terminal.savedState/data.data",
                    b"NSCR1000".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields(
            "terminal_saved_state",
            TerminalSavedState.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 3, "{entries:#?}");
        let tab = &entries[0];
        assert_eq!(
            (
                &tab["window_id"],
                &tab["tab"],
                &tab["selected"],
                &tab["username"]
            ),
            (&json!(3), &json!(0), &json!(true), &json!("ada"))
        );
        assert_eq!(tab["window_title"], "Work Files — -bash — 80×24");
        assert_eq!(tab["working_directory"], "/Users/ada/Documents/Work Files");
        assert_eq!(
            (&tab["profile"], &tab["session_id"]),
            (&json!("Basic"), &json!("A1B2"))
        );
        assert_eq!(
            (&tab["lines"], &tab["text"]),
            (&json!(2), &json!("$ ls\nnotes.txt\n"))
        );
        assert!(entries[1]["error"].as_str().unwrap().contains("no key"));
        assert!(entries[2]["error"]
            .as_str()
            .unwrap()
            .contains("no list of windows"));
    }

    #[test]
    fn the_pieces_are_read_as_kept() {
        let key = [3u8; 16];
        let plain = b"0123456789abcdef0123456789abcdef";
        let data = encrypted(plain, &key);
        assert_eq!(&decrypted(&data, &key).unwrap()[..32], plain);
        assert!(decrypted(&data[..15], &key).is_none());
        assert!(records(b"NSCR1000\0\0\0\x05\0\0\0\x08").is_empty());
        assert!(archive_in(b"\0\0\0\0\0\0\0\x01Xnope").is_none());
    }
}
