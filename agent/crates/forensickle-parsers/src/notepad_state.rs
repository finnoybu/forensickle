//! What Windows 11's Notepad keeps of its open tabs and windows.
//!
//! Notepad restores its tabs when it is opened again, text that was never
//! saved included. It keeps them under its package's `LocalState`: a file
//! for each tab in `TabState`, and the arrangement of each window's tabs
//! in `WindowState`. The layout was worked out and published by ogmini
//! (Notepad-State-Library).
//!
//! # `notepad_tabs`
//!
//! One entry for each file in `TabState`. A tab has a file named for its
//! identifier, which holds the text, and may have two more ending `.0.bin`
//! and `.1.bin`, which hold only where the cursor was and how the tab was
//! set.
//!
//!   source               the file
//!   file_created, file_modified, file_accessed
//!                        its own times, UTC epoch ms
//!   user, user_sid       whose profile it is in
//!   tab_id               the tab's identifier, from the file's name
//!   kind                 unsaved: text never saved to a file
//!                        saved: a tab for a file on disk
//!                        state: one of the two smaller files
//!   sequence             a count Notepad raises as it rewrites the file
//!   file_path            for a saved tab, the file it is of
//!   saved_time           when that file was last written, UTC epoch ms,
//!                        as Notepad recorded it
//!   saved_length         the length of the file's text, in characters
//!   saved_sha256         the SHA-256 Notepad recorded for the file
//!   encoding             ANSI, UTF-16 LE, UTF-16 BE, UTF-8 BOM or UTF-8
//!   line_ending          CRLF, CR or LF
//!   selection_start, selection_end
//!                        where the cursor or the selection was
//!   word_wrap, right_to_left, show_unicode
//!                        how the tab was set
//!   content              the text in the tab: for an unsaved tab all of
//!                        it; for a saved tab the text with changes not
//!                        yet saved, where there are any
//!   content_length       its length in characters
//!   unsaved              true if the tab had changes not saved to a file
//!   changes              what was typed or deleted since the text above
//!                        was written, in order: for each, `position`, how
//!                        many characters were `deleted`, the text `added`
//!                        and `checksum_ok`
//!   bin_size             for a state file, the size it records for the
//!                        tab's main file
//!   checksum_ok          whether the file's own checksum matches. A saved
//!                        tab can hold the file's path and no more: the
//!                        fields after it are then empty
//!   error                where the file stops making sense
//!
//! # `notepad_windows`
//!
//! One entry for each file in `WindowState`.
//!
//!   sequence, checksum_ok, error
//!                        as above
//!   tabs                 the identifiers of the window's tabs, in order
//!   active_tab           which of them was in front, counted from 0
//!   top_left, bottom_right, size
//!                        where the window was on the screen and how large,
//!                        each as two numbers

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::hive::filetime_ms;
use crate::lnk::bytes_of;
use crate::mft::guid;
use crate::psreadline::username_from_path;
use crate::{ParseError, Parser, SourceFile};

pub struct NotepadTabs;
pub struct NotepadWindows;

const TAB_FIELDS: [&str; 27] = [
    "source",
    "file_created",
    "file_modified",
    "file_accessed",
    "user",
    "user_sid",
    "tab_id",
    "kind",
    "sequence",
    "file_path",
    "saved_time",
    "saved_length",
    "saved_sha256",
    "encoding",
    "line_ending",
    "selection_start",
    "selection_end",
    "word_wrap",
    "right_to_left",
    "show_unicode",
    "content",
    "content_length",
    "unsaved",
    "changes",
    "checksum_ok",
    "bin_size",
    "error",
];

const WINDOW_FIELDS: [&str; 14] = [
    "source",
    "file_created",
    "file_modified",
    "file_accessed",
    "user",
    "user_sid",
    "sequence",
    "tabs",
    "active_tab",
    "top_left",
    "bottom_right",
    "size",
    "checksum_ok",
    "error",
];

/// The checksum Notepad puts after each part of a file (CRC-32). Event
/// logs use the same one.
pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (!(crc & 1)).wrapping_add(1));
        }
    }
    !crc
}

/// Reads a file from its start, keeping its place.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, count: usize, what: &str) -> Result<&'a [u8], String> {
        let end = self
            .at
            .checked_add(count)
            .filter(|&end| end <= self.data.len())
            .ok_or_else(|| format!("{what} runs past the end of the file at {}", self.at))?;
        let held = &self.data[self.at..end];
        self.at = end;
        Ok(held)
    }

    fn byte(&mut self, what: &str) -> Result<u8, String> {
        Ok(self.bytes(1, what)?[0])
    }

    /// A number written seven bits to a byte, lowest first, with the top
    /// bit set on every byte but the last.
    fn number(&mut self, what: &str) -> Result<u64, String> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte(what)?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(format!("{what} is not a number at {}", self.at))
    }

    /// Text of a given number of characters, two bytes each.
    fn text(&mut self, characters: u64, what: &str) -> Result<String, String> {
        let count = usize::try_from(characters)
            .ok()
            .and_then(|count| count.checked_mul(2))
            .ok_or_else(|| format!("{what} is too long"))?;
        let held = self.bytes(count, what)?;
        let units: Vec<u16> = held
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        Ok(String::from_utf16_lossy(&units))
    }

    /// The four bytes of a checksum, and whether they are that of the
    /// bytes from `from` to here.
    fn checksum(&mut self, from: usize, what: &str) -> Result<bool, String> {
        let computed = crc32(&self.data[from..self.at]);
        let stored = self.bytes(4, what)?;
        Ok(stored == computed.to_be_bytes())
    }
}

fn blank(source: &SourceFile, fields: &[&str]) -> Map<String, Value> {
    let mut entry: Map<String, Value> = fields
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("file_created".into(), json!(source.created));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("file_accessed".into(), json!(source.accessed));
    entry.insert(
        "user".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry
}

/// A file's name without its folder.
fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or_default()
}

/// Whether a file is in the folder named, whatever the case.
fn in_folder(path: &str, folder: &str) -> bool {
    let mut parts = path.rsplit(['\\', '/']);
    parts.next();
    parts
        .next()
        .is_some_and(|parent| parent.eq_ignore_ascii_case(folder))
}

/// Where the cursor was and how the tab was set: the part every kind of
/// tab file has.
fn settings(reader: &mut Reader, entry: &mut Map<String, Value>) -> Result<(), String> {
    let start = reader.number("the selection's start")?;
    entry.insert("selection_start".into(), json!(start));
    let end = reader.number("the selection's end")?;
    entry.insert("selection_end".into(), json!(end));
    for field in ["word_wrap", "right_to_left", "show_unicode"] {
        let set = reader.byte(field)?;
        entry.insert(field.into(), json!(set != 0));
    }
    // Settings added since, which are not read.
    let more = reader.number("the count of further settings")?;
    let more = usize::try_from(more).map_err(|_| "too many further settings".to_string())?;
    reader.bytes(more, "the further settings")?;
    Ok(())
}

/// The text in a tab, whether it had unsaved changes, and the checksum of
/// everything from `from`.
fn content(reader: &mut Reader, from: usize, entry: &mut Map<String, Value>) -> Result<(), String> {
    let length = reader.number("the text's length")?;
    entry.insert("content_length".into(), json!(length));
    let text = reader.text(length, "the text")?;
    entry.insert("content".into(), json!(text));
    let unsaved = reader.byte("the unsaved flag")?;
    entry.insert("unsaved".into(), json!(unsaved != 0));
    let ok = reader.checksum(from, "the checksum")?;
    entry.insert("checksum_ok".into(), json!(ok));
    Ok(())
}

/// `state` is true for one of a tab's two smaller files, which are told by
/// their names.
fn read_tab(data: &[u8], state: bool, entry: &mut Map<String, Value>) -> Result<(), String> {
    let mut reader = Reader { data, at: 0 };
    if reader.bytes(2, "the signature")? != b"NP" {
        return Err("the file does not begin NP".into());
    }
    let sequence = reader.number("the sequence number")?;
    entry.insert("sequence".into(), json!(sequence));
    let kind_at = reader.at;
    let kind = reader.number("the kind of file")?;
    match (state, kind) {
        (false, 0) => {
            entry.insert("kind".into(), json!("unsaved"));
            reader.byte("the byte after the kind")?;
            settings(&mut reader, entry)?;
            content(&mut reader, kind_at, entry)?;
        }
        (false, 1) => {
            entry.insert("kind".into(), json!("saved"));
            let length = reader.number("the path's length")?;
            let path = reader.text(length, "the path")?;
            entry.insert("file_path".into(), json!(path));
            let saved = reader.number("the saved length")?;
            entry.insert("saved_length".into(), json!(saved));
            let encoding = reader.byte("the encoding")?;
            entry.insert(
                "encoding".into(),
                json!(match encoding {
                    // Nothing recorded.
                    0 => None,
                    1 => Some("ANSI".to_string()),
                    2 => Some("UTF-16 LE".to_string()),
                    3 => Some("UTF-16 BE".to_string()),
                    4 => Some("UTF-8 BOM".to_string()),
                    5 => Some("UTF-8".to_string()),
                    other => Some(other.to_string()),
                }),
            );
            let ending = reader.byte("the line ending")?;
            entry.insert(
                "line_ending".into(),
                json!(match ending {
                    0 => None,
                    1 => Some("CRLF".to_string()),
                    2 => Some("CR".to_string()),
                    3 => Some("LF".to_string()),
                    other => Some(other.to_string()),
                }),
            );
            let ticks = reader.number("the saved time")?;
            entry.insert(
                "saved_time".into(),
                json!((ticks != 0).then(|| filetime_ms(ticks))),
            );
            let hash = reader.bytes(32, "the saved file's hash")?;
            entry.insert(
                "saved_sha256".into(),
                json!(hash
                    .iter()
                    .any(|&b| b != 0)
                    .then(|| hash.iter().map(|b| format!("{b:02x}")).collect::<String>())),
            );
            reader.bytes(2, "the bytes after the hash")?;
            // A tab can end here, with nothing recorded of the cursor or
            // the text: for one, a tab whose file was never read. It is
            // told by the checksum, which then covers the file to here.
            let ends_here = data.len() == reader.at + 4
                && data[reader.at..] == crc32(&data[kind_at..reader.at]).to_be_bytes();
            if ends_here {
                reader.at = data.len();
                entry.insert("checksum_ok".into(), json!(true));
            } else {
                settings(&mut reader, entry)?;
                content(&mut reader, kind_at, entry)?;
            }
        }
        _ => {
            // One of the two smaller files, or a file whose kind is not
            // known and is read as one: the number where the kind would
            // be is a length, and the checksum covers the sequence too.
            entry.insert("kind".into(), json!("state"));
            reader.byte("the byte after the length")?;
            let size = reader.number("the size of the tab's file")?;
            entry.insert("bin_size".into(), json!(size));
            settings(&mut reader, entry)?;
            let ok = reader.checksum(2, "the checksum")?;
            entry.insert("checksum_ok".into(), json!(ok));
        }
    }
    // What was typed or deleted since, each change with its own checksum.
    let mut changes = Vec::new();
    let result = (|| -> Result<(), String> {
        while reader.at < data.len() {
            let from = reader.at;
            let position = reader.number("a change's position")?;
            let deleted = reader.number("a change's deleted count")?;
            let added = reader.number("a change's added count")?;
            let text = reader.text(added, "a change's text")?;
            let ok = reader.checksum(from, "a change's checksum")?;
            changes.push(json!({
                "position": position,
                "deleted": deleted,
                "added": text,
                "checksum_ok": ok,
            }));
        }
        Ok(())
    })();
    entry.insert("changes".into(), Value::Array(changes));
    result
}

fn read_window(data: &[u8], entry: &mut Map<String, Value>) -> Result<(), String> {
    let mut reader = Reader { data, at: 0 };
    if reader.bytes(2, "the signature")? != b"NP" {
        return Err("the file does not begin NP".into());
    }
    let sequence = reader.number("the sequence number")?;
    entry.insert("sequence".into(), json!(sequence));
    reader.number("the length the checksum covers")?;
    reader.byte("the byte after the length")?;
    let count = reader.number("the count of tabs")?;
    let mut tabs = Vec::new();
    let result = (|| -> Result<(), String> {
        for _ in 0..count {
            tabs.push(json!(guid(reader.bytes(16, "a tab's identifier")?)));
        }
        Ok(())
    })();
    entry.insert("tabs".into(), Value::Array(tabs));
    result?;
    let active = reader.number("the active tab")?;
    entry.insert("active_tab".into(), json!(active));
    for field in ["top_left", "bottom_right", "size"] {
        let pair = reader.bytes(8, field)?;
        let x = i32::from_le_bytes(pair[..4].try_into().unwrap_or_default());
        let y = i32::from_le_bytes(pair[4..].try_into().unwrap_or_default());
        entry.insert(field.into(), json!([x, y]));
    }
    reader.byte("the byte before the checksum")?;
    let ok = reader.checksum(2, "the checksum")?;
    entry.insert("checksum_ok".into(), json!(ok));
    Ok(())
}

impl Parser for NotepadTabs {
    fn artifact_id(&self) -> &'static str {
        "notepad_tabs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &TAB_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources
            .iter()
            .filter(|source| in_folder(&source.original_path, "TabState"))
        {
            let mut entry = blank(source, &TAB_FIELDS);
            let name = file_name(&source.original_path);
            entry.insert("tab_id".into(), json!(name.split('.').next()));
            let read = bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|data| {
                    let lower = name.to_ascii_lowercase();
                    let state = lower.ends_with(".0.bin") || lower.ends_with(".1.bin");
                    read_tab(&data, state, &mut entry)
                });
            entry.insert("error".into(), json!(read.err()));
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

impl Parser for NotepadWindows {
    fn artifact_id(&self) -> &'static str {
        "notepad_windows"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &WINDOW_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources
            .iter()
            .filter(|source| in_folder(&source.original_path, "WindowState"))
        {
            let mut entry = blank(source, &WINDOW_FIELDS);
            let read = bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|data| read_window(&data, &mut entry));
            entry.insert("error".into(), json!(read.err()));
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 133_537_248_000_000_000;
    const T_MS: i64 = 1_709_251_200_000;
    const STATE: &str = r"C:\Users\analyst\AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState";
    const TAB: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

    fn number(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// Appends the checksum of what `file` holds from `from`.
    fn seal(file: &mut Vec<u8>, from: usize) {
        let sum = crc32(&file[from..]);
        file.extend_from_slice(&sum.to_be_bytes());
    }

    fn settings_bytes(start: u64, end: u64) -> Vec<u8> {
        let mut out = number(start);
        out.extend(number(end));
        out.extend([1, 0, 0]); // word wrap on
        out.extend(number(1)); // one further setting
        out.push(0);
        out
    }

    fn change(position: u64, deleted: u64, added: &str) -> Vec<u8> {
        let mut out = number(position);
        out.extend(number(deleted));
        out.extend(number(added.encode_utf16().count() as u64));
        out.extend(wide(added));
        seal(&mut out, 0);
        out
    }

    #[test]
    fn the_checksum_is_the_usual_crc32() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn a_number_is_read_seven_bits_to_a_byte() {
        let bytes = number(T);
        let mut reader = Reader {
            data: &bytes,
            at: 0,
        };
        assert_eq!(reader.number("n"), Ok(T));
        assert_eq!(reader.at, bytes.len());
    }

    #[test]
    fn text_never_saved_is_read_with_what_was_typed_since() {
        let text = "meet at the north gate\r9pm";
        let mut file = b"NP".to_vec();
        file.extend(number(3));
        file.extend(number(0));
        file.push(1);
        file.extend(settings_bytes(4, 4));
        file.extend(number(text.encode_utf16().count() as u64));
        file.extend(wide(text));
        file.push(1);
        seal(&mut file, 3);
        file.extend(change(26, 0, "!"));
        file.extend(change(0, 4, ""));
        let source = SourceFile::from_bytes(format!(r"{STATE}\TabState\{TAB}.bin"), file);
        let entries = NotepadTabs.parse(&[source]).unwrap();
        crate::assert_declared_fields("notepad_tabs", &TAB_FIELDS, &entries);
        let tab = &entries[0];
        assert_eq!(tab["error"], Value::Null);
        assert_eq!(tab["user"], "analyst");
        assert_eq!(tab["tab_id"], TAB);
        assert_eq!(tab["kind"], "unsaved");
        assert_eq!(tab["sequence"], 3);
        assert_eq!(tab["content"], text);
        assert_eq!(tab["content_length"], 26);
        assert_eq!(tab["unsaved"], true);
        assert_eq!(tab["selection_start"], 4);
        assert_eq!(tab["word_wrap"], true);
        assert_eq!(tab["right_to_left"], false);
        assert_eq!(tab["checksum_ok"], true);
        assert_eq!(tab["file_path"], Value::Null);
        assert_eq!(
            tab["changes"],
            json!([
                {"position": 26, "deleted": 0, "added": "!", "checksum_ok": true},
                {"position": 0, "deleted": 4, "added": "", "checksum_ok": true},
            ])
        );
    }

    #[test]
    fn a_tab_for_a_file_gives_the_file_and_when_it_was_saved() {
        let path = r"C:\Users\analyst\Documents\notes.txt";
        let mut file = b"NP".to_vec();
        file.extend(number(0));
        file.extend(number(1));
        file.extend(number(path.encode_utf16().count() as u64));
        file.extend(wide(path));
        file.extend(number(120));
        file.push(5); // UTF-8
        file.push(1); // CRLF
        file.extend(number(T));
        file.extend([0xab; 32]);
        file.extend([0, 1]);
        file.extend(settings_bytes(0, 7));
        file.extend(number(0));
        file.push(0);
        seal(&mut file, 3);
        let source = SourceFile::from_bytes(format!(r"{STATE}\TabState\{TAB}.bin"), file);
        let entries = NotepadTabs.parse(&[source]).unwrap();
        crate::assert_declared_fields("notepad_tabs", &TAB_FIELDS, &entries);
        let tab = &entries[0];
        assert_eq!(tab["error"], Value::Null);
        assert_eq!(tab["kind"], "saved");
        assert_eq!(tab["file_path"], path);
        assert_eq!(tab["saved_time"], T_MS);
        assert_eq!(tab["saved_length"], 120);
        assert_eq!(tab["saved_sha256"], "ab".repeat(32));
        assert_eq!(tab["encoding"], "UTF-8");
        assert_eq!(tab["line_ending"], "CRLF");
        assert_eq!(tab["selection_end"], 7);
        assert_eq!(tab["content"], "");
        assert_eq!(tab["unsaved"], false);
        assert_eq!(tab["checksum_ok"], true);
        assert_eq!(tab["changes"], json!([]));
    }

    #[test]
    fn a_saved_tab_that_ends_after_the_file_is_read_as_far_as_it_goes() {
        let path = r"D:\Downloads\BOOK_BLOCK";
        let mut file = b"NP".to_vec();
        file.extend(number(0));
        file.extend(number(1));
        file.extend(number(path.encode_utf16().count() as u64));
        file.extend(wide(path));
        file.extend([0u8; 4]); // length, encoding, line ending, time
        file.extend([0u8; 32]);
        file.extend([0, 0]);
        seal(&mut file, 3);
        let source = SourceFile::from_bytes(format!(r"{STATE}\TabState\{TAB}.bin"), file);
        let entries = NotepadTabs.parse(&[source]).unwrap();
        crate::assert_declared_fields("notepad_tabs", &TAB_FIELDS, &entries);
        let tab = &entries[0];
        assert_eq!(tab["error"], Value::Null);
        assert_eq!(tab["kind"], "saved");
        assert_eq!(tab["file_path"], path);
        assert_eq!(tab["saved_time"], Value::Null);
        assert_eq!(tab["encoding"], Value::Null);
        assert_eq!(tab["line_ending"], Value::Null);
        assert_eq!(tab["saved_sha256"], Value::Null);
        assert_eq!(tab["checksum_ok"], true);
        assert_eq!(tab["content"], Value::Null);
        assert_eq!(tab["selection_start"], Value::Null);
        assert_eq!(tab["changes"], json!([]));
    }

    #[test]
    fn a_state_file_and_a_damaged_one_are_entries_too() {
        let mut state = b"NP".to_vec();
        state.extend(number(9));
        let mut body = vec![0u8];
        body.extend(number(57));
        body.extend(settings_bytes(2, 2));
        state.extend(number(body.len() as u64));
        state.extend(body);
        seal(&mut state, 2);
        let state = SourceFile::from_bytes(format!(r"{STATE}\TabState\{TAB}.0.bin"), state);

        // An unsaved tab that stops in the middle of its text, and one
        // whose checksum is wrong.
        let mut cut = b"NP".to_vec();
        cut.extend(number(1));
        cut.extend(number(0));
        cut.push(1);
        cut.extend(settings_bytes(0, 0));
        cut.extend(number(40));
        cut.extend(wide("only this much"));
        let cut = SourceFile::from_bytes(format!(r"{STATE}\TabState\cut.bin"), cut);
        let other = SourceFile::from_bytes(format!(r"{STATE}\TabState\not.bin"), b"XX".to_vec());
        // A file from the other folder is not a tab.
        let window = SourceFile::from_bytes(format!(r"{STATE}\WindowState\w.0.bin"), vec![]);

        let entries = NotepadTabs.parse(&[state, cut, other, window]).unwrap();
        crate::assert_declared_fields("notepad_tabs", &TAB_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["error"], Value::Null);
        assert_eq!(entries[0]["kind"], "state");
        assert_eq!(entries[0]["tab_id"], TAB);
        assert_eq!(entries[0]["sequence"], 9);
        assert_eq!(entries[0]["bin_size"], 57);
        assert_eq!(entries[0]["selection_start"], 2);
        assert_eq!(entries[0]["checksum_ok"], true);
        assert_eq!(entries[1]["kind"], "unsaved");
        assert_eq!(entries[1]["content_length"], 40);
        assert_eq!(entries[1]["content"], Value::Null);
        assert!(entries[1]["error"].as_str().unwrap().contains("the text"));
        assert!(entries[2]["error"].as_str().unwrap().contains("NP"));
    }

    #[test]
    fn a_window_lists_its_tabs_and_where_it_was() {
        let mut file = b"NP".to_vec();
        file.extend(number(4));
        let mut body = vec![0u8];
        body.extend(number(2));
        body.extend([
            0x3c, 0x2d, 0x1e, 0x0f, 0x5a, 0x4b, 0x78, 0x69, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2,
            0xe1, 0xf0,
        ]);
        body.extend([0x11; 16]);
        body.extend(number(1));
        for value in [100i32, -20, 900, 620, 800, 640] {
            body.extend(value.to_le_bytes());
        }
        body.push(0);
        file.extend(number(body.len() as u64));
        file.extend(body);
        seal(&mut file, 2);
        let source = SourceFile::from_bytes(format!(r"{STATE}\WindowState\{TAB}.1.bin"), file);
        let entries = NotepadWindows.parse(&[source]).unwrap();
        crate::assert_declared_fields("notepad_windows", &WINDOW_FIELDS, &entries);
        let window = &entries[0];
        assert_eq!(window["error"], Value::Null);
        assert_eq!(window["sequence"], 4);
        assert_eq!(
            window["tabs"],
            json!([TAB, "11111111-1111-1111-1111-111111111111"])
        );
        assert_eq!(window["active_tab"], 1);
        assert_eq!(window["top_left"], json!([100, -20]));
        assert_eq!(window["bottom_right"], json!([900, 620]));
        assert_eq!(window["size"], json!([800, 640]));
        assert_eq!(window["checksum_ok"], true);
    }
}
