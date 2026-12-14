//! OneDrive's own logs: what the sync program did, line by line.
//!
//! OneDrive writes a running log of its work for each account it syncs
//! (`logs\Personal`, `logs\Business1` and so on, under the user's
//! profile): files it uploaded, downloaded, renamed and deleted, folders
//! it scanned, errors it met. It keeps days to weeks of them. The logs
//! are binary (`.odl`, and `.odlgz`, `.odlsent` and `.aodl` once packed or
//! sent), and each line names the place in OneDrive's code that wrote it
//! and carries that line's values.
//!
//! Names of files and folders are not written in the clear. Current
//! versions encrypt each with a key kept in `general.keystore` in the
//! same folder; versions before 2022 wrote a made-up word instead and
//! kept the list of them in `ObfuscationStringMap.txt`. Both are read
//! here when they are beside the log, and the names put back. A log whose
//! key is gone keeps its lines, with the names as they are stored.
//!
//! One entry for each line of each log. Entry fields:
//!   source, username, user_sid   the log, and whose profile it is in
//!   account            the folder the log is in under `logs`: `Personal`,
//!                      `Business1`, `Common`, `ListSync\Business1` and so on
//!   onedrive_version, os_version
//!                      as the log's first lines give them
//!   index              the line's place in its log, from 1
//!   timestamp          when it was written, UTC epoch ms
//!   code_file, function
//!                      the place in OneDrive's code that wrote the line
//!   flags              a number OneDrive keeps with the line
//!   params             the line's text values, in order, names put back
//!   names_restored     how many words of them were put back from the key
//!                      or the list
//!   error              why a log could not be read, or where it stops
//!                      making sense
//!
//! A line's values are stored one after another with no account of what
//! kind each is. The text among them is found by its length and reported;
//! numbers kept as bytes are not, and neither is text of one character,
//! which cannot be told from a number.

use std::collections::HashMap;
use std::io::Read;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, KeyInit};
use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::timeline::base64;
use crate::{ParseError, Parser, SourceFile};

pub struct OneDriveLogs;

const FIELDS: [&str; 15] = [
    "source",
    "username",
    "user_sid",
    "account",
    "onedrive_version",
    "os_version",
    "index",
    "timestamp",
    "code_file",
    "function",
    "flags",
    "params",
    "names_restored",
    "error",
    "odl_version",
];

const KEYSTORE: &str = "general.keystore";
const WORD_LIST: &str = "ObfuscationStringMap.txt";

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

/// Text from a file that may be two bytes to a character, as Windows
/// writes these, or one.
fn text_of(bytes: &[u8]) -> String {
    let bytes = bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes);
    let wide = bytes.len() >= 4 && bytes[1] == 0 && bytes[3] == 0 && bytes[0] != 0;
    if wide {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes))
            .into_owned()
    }
}

/// What puts the names back in a folder's logs.
#[derive(Default)]
struct Names {
    key: Vec<u8>,
    /// True if the names were encrypted four bytes to a character.
    four_bytes: bool,
    words: HashMap<String, String>,
}

impl Names {
    fn with_keystore(mut self, file: &[u8]) -> Self {
        let Ok(Value::Array(keys)) = serde_json::from_str::<Value>(text_of(file).trim()) else {
            return self;
        };
        if let Some(key) = keys.first().and_then(|first| first["Key"].as_str()) {
            self.four_bytes = key.ends_with("\\u0000\\u0000");
            self.key = base64(key).unwrap_or_default();
        }
        self
    }

    fn with_word_list(mut self, file: &[u8]) -> Self {
        // A word, a tab, what it stands for. The newest are first, and a
        // value may run over several lines.
        let mut last: Option<String> = None;
        for line in text_of(file).lines() {
            match line.split_once('\t') {
                Some((word, value)) if !value.contains('\t') => {
                    last = (!self.words.contains_key(word)).then(|| word.to_string());
                    if last.is_some() {
                        self.words.insert(word.to_string(), value.to_string());
                    }
                }
                _ => {
                    if let Some(value) = last.as_ref().and_then(|word| self.words.get_mut(word)) {
                        value.push('\n');
                        value.push_str(line);
                    }
                }
            }
        }
        self
    }

    /// A word decrypted with the folder's key, if it is one that was
    /// encrypted with it.
    fn decrypted(&self, word: &str) -> Option<String> {
        if !matches!(self.key.len(), 16 | 24 | 32) || word.len() < 22 || word.len() % 4 == 1 {
            return None;
        }
        let mut data = base64(word)?;
        if data.is_empty() || data.len() % 16 != 0 {
            return None;
        }
        // Each block is decrypted, then combined with the block before it
        // as encrypted; the first with nothing.
        let mut before = [0u8; 16];
        for block in data.chunks_exact_mut(16) {
            let stored: [u8; 16] = block.try_into().ok()?;
            let cell = GenericArray::from_mut_slice(block);
            match self.key.len() {
                16 => aes::Aes128::new_from_slice(&self.key)
                    .ok()?
                    .decrypt_block(cell),
                24 => aes::Aes192::new_from_slice(&self.key)
                    .ok()?
                    .decrypt_block(cell),
                _ => aes::Aes256::new_from_slice(&self.key)
                    .ok()?
                    .decrypt_block(cell),
            }
            for (byte, mask) in block.iter_mut().zip(before) {
                *byte ^= mask;
            }
            before = stored;
        }
        // The last byte says how many bytes were added to fill the block.
        let added = *data.last()? as usize;
        if !(1..=16).contains(&added)
            || data[data.len() - added..]
                .iter()
                .any(|b| *b as usize != added)
        {
            return None;
        }
        data.truncate(data.len() - added);
        let text = if self.four_bytes {
            if data.len() % 4 != 0 {
                return None;
            }
            data.chunks_exact(4)
                .map(|c| char::from_u32(u32::from_le_bytes([c[0], c[1], c[2], c[3]])))
                .collect::<Option<String>>()?
        } else {
            if data.len() % 2 != 0 {
                return None;
            }
            let units: Vec<u16> = data
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16(&units).ok()?
        };
        Some(text)
    }

    /// A value with each word that stands for a name put back. Words are
    /// what lies between the marks a path or an address is written with.
    fn restore(&self, value: &str, restored: &mut u64) -> String {
        if self.key.is_empty() && self.words.is_empty() {
            return value.to_string();
        }
        const MARKS: &str = ":\\.@%#&*|{}!?<>;~()/\"'";
        let mut out = String::with_capacity(value.len());
        let mut word = String::new();
        let mut flush = |word: &mut String, out: &mut String| {
            if word.is_empty() {
                return;
            }
            match self
                .decrypted(word)
                .or_else(|| self.words.get(word.as_str()).cloned())
            {
                Some(name) => {
                    *restored += 1;
                    out.push_str(&name);
                }
                None => out.push_str(word),
            }
            word.clear();
        };
        for c in value.chars() {
            if MARKS.contains(c) {
                flush(&mut word, &mut out);
                out.push(c);
            } else {
                word.push(c);
            }
        }
        flush(&mut word, &mut out);
        out
    }
}

/// A length, then that many bytes of text.
fn counted(data: &[u8], at: usize) -> Option<(String, usize)> {
    let size = u32_at(data, at)? as usize;
    let text = data.get(at + 4..at + 4 + size)?;
    Some((String::from_utf8_lossy(text).into_owned(), at + 4 + size))
}

/// The text among a line's values. Each text is a length and that many
/// bytes, but so is nothing else, and numbers lie between them: so a
/// length is believed if what follows is four or more ordinary characters,
/// or two or three letters and digits (`GET`, `PNG`, `600`). One character
/// alone cannot be told from a number and is not taken.
fn texts(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 4 <= data.len() {
        let size = u32_at(data, at).unwrap_or(0) as usize;
        let text = (size >= 2)
            .then(|| data.get(at + 4..at + 4 + size))
            .flatten()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .filter(|text| {
                if size < 4 {
                    text.bytes().all(|b| b.is_ascii_alphanumeric())
                } else {
                    !text
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
                }
            });
        match text {
            Some(text) => {
                out.push(text.trim_end_matches(['\r', '\n']).to_string());
                at += 4 + size;
            }
            None => at += 1,
        }
    }
    out
}

fn blank(source: &SourceFile) -> Map<String, Value> {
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
    entry.insert("account".into(), json!(account_of(&source.original_path)));
    entry
}

/// The folders a log is in under OneDrive's `logs` folder: `Personal`, or
/// `ListSync\Business1`. Its own folder alone if it is nowhere under one.
fn account_of(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split(['\\', '/']).collect();
    let folders = &parts[..parts.len().saturating_sub(1)];
    let under = folders
        .iter()
        .rposition(|part| part.eq_ignore_ascii_case("logs"))
        .map_or(folders.len().saturating_sub(1), |logs| logs + 1);
    Some(folders.get(under..)?.join("\\")).filter(|account| !account.is_empty())
}

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

fn folder_of(path: &str) -> String {
    path.rsplit_once(['\\', '/'])
        .map_or("", |(folder, _)| folder)
        .to_ascii_lowercase()
}

fn named(source: &SourceFile, name: &str) -> bool {
    source
        .original_path
        .rsplit(['\\', '/'])
        .next()
        .is_some_and(|file| file.eq_ignore_ascii_case(name))
}

fn is_log(source: &SourceFile) -> bool {
    let lower = source.original_path.to_ascii_lowercase();
    [".odl", ".odlgz", ".odlsent", ".aodl"]
        .iter()
        .any(|ending| lower.ends_with(ending))
}

/// Reads one log, giving each line to `sink`. Returns how many, or why the
/// log could not be read.
fn read(source: &SourceFile, names: &Names, sink: &mut Sink<'_>) -> Result<u64, ParseError> {
    let file = bytes_of(source)?;
    let stopped = |reason: String, sink: &mut Sink<'_>| {
        let mut entry = blank(source);
        entry.insert("error".into(), json!(reason));
        sink(Value::Object(entry))
    };
    if file.is_empty() {
        return Ok(0);
    }
    if !file.starts_with(b"EBFGONED") || file.len() < 0x100 {
        stopped(
            "the file does not begin as a OneDrive log does".to_string(),
            sink,
        )?;
        return Ok(0);
    }
    let version = u32_at(&file, 8).unwrap_or(0);
    let header_text = |from: usize| {
        let text = &file[from..from + 0x40];
        let end = text.iter().position(|b| *b == 0).unwrap_or(text.len());
        Some(String::from_utf8_lossy(&text[..end]).into_owned()).filter(|t| !t.is_empty())
    };
    let (onedrive_version, os_version) = (header_text(28), header_text(92));
    if !matches!(version, 2 | 3) {
        stopped(
            format!("the log is of a version this does not read ({version})"),
            sink,
        )?;
        return Ok(0);
    }
    // The lines follow, packed with gzip or as they are.
    let unpacked;
    let body: &[u8] = if file[0x100..].starts_with(&[0x1F, 0x8B]) {
        let mut out = Vec::new();
        // What unpacks before a packed log breaks off is still read.
        let _ = flate2::read::MultiGzDecoder::new(&file[0x100..]).read_to_end(&mut out);
        unpacked = out;
        &unpacked
    } else {
        &file[0x100..]
    };
    let head = if version == 2 { 56 } else { 32 };
    let (mut at, mut index) = (0usize, 0u64);
    while at + head <= body.len() {
        if body[at..at + 4] != [0xCC, 0xDD, 0xEE, 0xFF] {
            // The end of what was written, where nothing follows but
            // zeros; anything else is damage.
            if body[at..].iter().any(|b| *b != 0) {
                stopped(
                    format!("after line {index} the log is not a line where one should begin"),
                    sink,
                )?;
            }
            break;
        }
        let timestamp = u64::from_le_bytes(body[at + 8..at + 16].try_into().unwrap_or_default());
        let (size, context) = if version == 2 {
            (u32_at(body, at + 48).unwrap_or(0) as usize, 0)
        } else {
            let context = u16_at(body, at + 4).unwrap_or(0) as usize;
            // A line with no context of its own has 24 bytes before its
            // values all the same.
            let before = if context == 0 { 24 } else { context };
            (u32_at(body, at + 24).unwrap_or(0) as usize, before)
        };
        if size <= 4 {
            // A line with nothing in it is where writing stopped, unless
            // something follows it: then lines may be going unread.
            let after = body.get(at + head..).unwrap_or(&[]);
            if after.iter().any(|b| *b != 0) {
                stopped(
                    format!(
                        "after line {index} there is an empty line, and reading stopped there: \
                         the {} bytes after it were not read",
                        after.len()
                    ),
                    sink,
                )?;
            }
            break;
        }
        let Some(data) = body.get(at + head..at + head + size) else {
            stopped(
                format!("line {} runs past the end of the log", index + 1),
                sink,
            )?;
            break;
        };
        at += head + size;
        index += 1;
        let data = data.get(context..).unwrap_or(&[]);
        let mut entry = blank(source);
        entry.insert("odl_version".into(), json!(version));
        entry.insert("onedrive_version".into(), json!(onedrive_version));
        entry.insert("os_version".into(), json!(os_version));
        entry.insert("index".into(), json!(index));
        entry.insert(
            "timestamp".into(),
            json!((timestamp > 0).then_some(timestamp)),
        );
        let mut restored = 0u64;
        if let Some((code_file, next)) = counted(data, 0) {
            entry.insert("code_file".into(), json!(code_file));
            entry.insert("flags".into(), json!(u32_at(data, next)));
            if let Some((function, next)) = counted(data, next + 4) {
                entry.insert("function".into(), json!(function));
                let params: Vec<String> = texts(data.get(next..).unwrap_or(&[]))
                    .iter()
                    .map(|text| names.restore(text, &mut restored))
                    .collect();
                if !params.is_empty() {
                    entry.insert("params".into(), json!(params));
                }
            }
        }
        entry.insert("names_restored".into(), json!(restored));
        sink(Value::Object(entry))?;
    }
    Ok(index)
}

impl Parser for OneDriveLogs {
    fn artifact_id(&self) -> &'static str {
        "onedrive_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        // The files are the same on a Mac; only the folder differs.
        &[Platform::Windows, Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    fn beside(&self) -> &'static [&'static str] {
        &[KEYSTORE, WORD_LIST]
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        self.parse_each(sources, &mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn parse_each(&self, sources: &[SourceFile], sink: &mut Sink<'_>) -> Result<Value, ParseError> {
        // The key and the list of words for each folder that has them.
        let mut names: HashMap<String, Names> = HashMap::new();
        for source in sources {
            let folder = folder_of(&source.original_path);
            if named(source, KEYSTORE) {
                let had = names.remove(&folder).unwrap_or_default();
                names.insert(folder, had.with_keystore(&bytes_of(source)?));
            } else if named(source, WORD_LIST) {
                let had = names.remove(&folder).unwrap_or_default();
                names.insert(folder, had.with_word_list(&bytes_of(source)?));
            }
        }
        let none = Names::default();
        let (mut logs, mut lines) = (0u64, 0u64);
        // Whatever else is in the folders (settings, lists, other logs) is
        // not a log of this kind and is passed over.
        for source in sources.iter().filter(|source| is_log(source)) {
            let names = names
                .get(&folder_of(&source.original_path))
                .unwrap_or(&none);
            lines += read(source, names, sink)?;
            logs += 1;
        }
        Ok(json!({ "logs": logs, "lines": lines }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_that_stops_at_an_empty_line_with_more_after_it_says_so() {
        let mut file = header(3);
        file.extend(line_v3(MARCH_MS, &[], &data("a.cpp", "First", &[])));
        // A line that says it holds nothing, and a whole line after it.
        let mut empty = vec![0xCC, 0xDD, 0xEE, 0xFF];
        empty.extend([0u8; 28]);
        file.extend(&empty);
        let lost = line_v3(MARCH_MS + 9, &[], &data("b.cpp", "Second", &[]));
        file.extend(&lost);
        let source = SourceFile::from_bytes(format!(r"{FOLDER}\SyncEngine-made-up.odl"), file);
        let entries = OneDriveLogs.parse(&[source]).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["function"], "First");
        let said = entries[1]["error"].as_str().unwrap();
        assert!(said.contains("after line 1"), "{said}");
        assert!(said.contains(&format!("{} bytes", lost.len())), "{said}");

        // An empty line with nothing after it is the end, and no fault.
        let mut file = header(3);
        file.extend(line_v3(MARCH_MS, &[], &data("a.cpp", "First", &[])));
        file.extend(&empty);
        file.extend([0u8; 128]);
        let source = SourceFile::from_bytes(format!(r"{FOLDER}\SyncEngine-made-up.odl"), file);
        let entries = OneDriveLogs.parse(&[source]).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].is_null());
    }
    use aes::cipher::BlockEncrypt;
    use std::io::Write;

    const KEY: [u8; 32] = [7; 32];
    const FOLDER: &str = r"C:\Users\ada\AppData\Local\Microsoft\OneDrive\logs\Personal";
    /// 2024-03-01 00:00:00 UTC.
    const MARCH_MS: u64 = 1_709_251_200_000;

    /// A name as OneDrive writes one: two bytes to a character, filled to
    /// whole blocks, each block combined with the one before and
    /// encrypted, then written with the web's 64 characters.
    fn encrypted(name: &str) -> String {
        let mut data: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let fill = 16 - data.len() % 16;
        data.extend(std::iter::repeat_n(fill as u8, fill));
        let cipher = aes::Aes256::new_from_slice(&KEY).unwrap();
        let mut before = [0u8; 16];
        for block in data.chunks_exact_mut(16) {
            for (byte, mask) in block.iter_mut().zip(before) {
                *byte ^= mask;
            }
            cipher.encrypt_block(GenericArray::from_mut_slice(block));
            before.copy_from_slice(block);
        }
        const LETTERS: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let bits =
                chunk.iter().fold(0u32, |all, b| (all << 8) | *b as u32) << (8 * (3 - chunk.len()));
            for index in 0..=chunk.len() {
                out.push(LETTERS[(bits >> (18 - 6 * index)) as usize & 63] as char);
            }
        }
        out
    }

    fn counted_text(text: &str) -> Vec<u8> {
        let mut out = (text.len() as u32).to_le_bytes().to_vec();
        out.extend(text.as_bytes());
        out
    }

    /// A line's data: where in the code, a number, and its values.
    fn data(code_file: &str, function: &str, values: &[u8]) -> Vec<u8> {
        let mut out = counted_text(code_file);
        out.extend(9u32.to_le_bytes());
        out.extend(counted_text(function));
        out.extend(values);
        out
    }

    fn header(version: u32) -> Vec<u8> {
        let mut out = vec![0u8; 0x100];
        out[..8].copy_from_slice(b"EBFGONED");
        out[8..12].copy_from_slice(&version.to_le_bytes());
        out[28..38].copy_from_slice(b"24.201.100");
        out[92..102].copy_from_slice(b"10.0.26100");
        out
    }

    fn line_v3(time: u64, context: &[u8], data: &[u8]) -> Vec<u8> {
        // With no context of its own a line still has 24 bytes there.
        let before = if context.is_empty() {
            vec![0u8; 24]
        } else {
            context.to_vec()
        };
        let mut out = vec![0xCC, 0xDD, 0xEE, 0xFF];
        out.extend((context.len() as u16).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(time.to_le_bytes());
        out.extend([0u8; 8]);
        out.extend(((before.len() + data.len()) as u32).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(before);
        out.extend(data);
        out
    }

    fn line_v2(time: u64, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0xCC, 0xDD, 0xEE, 0xFF, 0, 0, 0, 0];
        out.extend(time.to_le_bytes());
        out.extend([0u8; 28]);
        out.extend(1u32.to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(data);
        out
    }

    fn keystore() -> SourceFile {
        // AAAA... is not the key: 32 sevens are "BwcH" over and over.
        let text = r#"[{"Key":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","Version":1}]"#;
        let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        SourceFile::from_bytes(format!(r"{FOLDER}\general.keystore"), wide)
    }

    fn log() -> SourceFile {
        let mut values = counted_text(&format!(
            r"C:\Users\ada\OneDrive\{}.docx",
            encrypted("merger plan")
        ));
        // A number among the values, a short word, and what is too short
        // or too odd to tell from a number.
        values.extend(77u32.to_le_bytes());
        values.extend(counted_text("PUT"));
        values.extend(counted_text("x"));
        values.extend(counted_text("a&"));
        values.extend(counted_text("uploaded"));
        let mut body = line_v3(
            MARCH_MS,
            &[],
            &data("SyncEngine.cpp", "UploadFile", &values),
        );
        body.extend(line_v3(
            MARCH_MS + 5,
            &[1; 40],
            &data("cache.cpp", "Find", &[]),
        ));
        // What was written ends; the rest of the file is empty.
        body.extend([0u8; 64]);
        let mut file = header(3);
        file.extend(body);
        SourceFile::from_bytes(
            format!(r"{FOLDER}\SyncEngine-2024-03-01.0000.1.1.odl"),
            file,
        )
    }

    #[test]
    fn each_line_is_an_entry_with_the_names_put_back_from_the_folders_key() {
        let entries = OneDriveLogs.parse(&[log(), keystore()]).unwrap();
        assert_eq!(entries.len(), 2);
        let mut declared = FIELDS.to_vec();
        declared.sort_unstable();
        for entry in &entries {
            let mut reported: Vec<&str> = entry
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            reported.sort_unstable();
            assert_eq!(reported, declared);
            assert_eq!(entry["error"], Value::Null);
        }
        let first = &entries[0];
        assert_eq!(first["username"], "ada");
        assert_eq!(first["account"], "Personal");
        assert_eq!(
            account_of(r"C:\Users\ada\AppData\Local\Microsoft\OneDrive\logs\ListSync\Common\a.odl")
                .as_deref(),
            Some(r"ListSync\Common")
        );
        assert_eq!(
            account_of(r"D:\kept\Personal\a.odl").as_deref(),
            Some("Personal")
        );
        assert_eq!(first["odl_version"], 3);
        assert_eq!(first["onedrive_version"], "24.201.100");
        assert_eq!(first["os_version"], "10.0.26100");
        assert_eq!(first["index"], 1);
        assert_eq!(first["timestamp"], MARCH_MS);
        assert_eq!(first["code_file"], "SyncEngine.cpp");
        assert_eq!(first["function"], "UploadFile");
        assert_eq!(first["flags"], 9);
        assert_eq!(
            first["params"],
            json!([r"C:\Users\ada\OneDrive\merger plan.docx", "PUT", "uploaded"])
        );
        assert_eq!(first["names_restored"], 1);
        let second = &entries[1];
        assert_eq!(
            (&second["index"], &second["function"]),
            (&json!(2), &json!("Find"))
        );
        assert_eq!(second["params"], Value::Null);

        // Without the key the lines are the same, the name as stored.
        let alone = OneDriveLogs.parse(&[log()]).unwrap();
        assert_eq!(alone[0]["names_restored"], 0);
        assert!(alone[0]["params"][0].as_str().unwrap().ends_with(".docx"));
        assert_ne!(alone[0]["params"], first["params"]);
        // A key in another folder is not this folder's.
        let mut elsewhere = keystore();
        elsewhere.original_path = elsewhere.original_path.replace("Personal", "Business1");
        assert_eq!(
            OneDriveLogs.parse(&[log(), elsewhere]).unwrap()[0]["names_restored"],
            0
        );
    }

    #[test]
    fn older_logs_packed_logs_and_the_list_of_words_are_read() {
        let values = counted_text(r"C:\Users\ada\OneDrive\Qwertyuiop.docx");
        let body = line_v2(MARCH_MS, &data("SyncEngine.cpp", "Rename", &values));
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        packed.write_all(&body).unwrap();
        let mut file = header(2);
        file.extend(packed.finish().unwrap());
        let log = SourceFile::from_bytes(format!(r"{FOLDER}\SyncEngine-1.odlgz"), file);
        // The newest meaning of a word is first; a value can run on.
        let list = "Qwertyuiop\tbudget\nQwertyuiop\told name\nother\tfirst line\nsecond line\n";
        let words = SourceFile::from_bytes(
            format!(r"{FOLDER}\ObfuscationStringMap.txt"),
            list.as_bytes().to_vec(),
        );
        let mut given = 0;
        let summary = OneDriveLogs
            .parse_each(&[log.clone(), words.clone()], &mut |entry| {
                given += 1;
                assert_eq!(entry["odl_version"], 2);
                assert_eq!(entry["timestamp"], MARCH_MS);
                assert_eq!(
                    entry["params"],
                    json!([r"C:\Users\ada\OneDrive\budget.docx"])
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(given, 1);
        assert_eq!(summary, json!({ "logs": 1, "lines": 1 }));
        let names = Names::default().with_word_list(list.as_bytes());
        assert_eq!(names.words["other"], "first line\nsecond line");
        assert!(OneDriveLogs.streamed());
        assert_eq!(
            OneDriveLogs.beside(),
            ["general.keystore", "ObfuscationStringMap.txt"]
        );
    }

    #[test]
    fn what_is_not_a_log_is_passed_over_and_damage_is_said_and_never_a_panic() {
        let settings =
            SourceFile::from_bytes(format!(r"{FOLDER}\telemetryCache.otc"), b"junk".to_vec());
        assert!(OneDriveLogs
            .parse(&[settings, keystore()])
            .unwrap()
            .is_empty());
        let junk = SourceFile::from_bytes(format!(r"{FOLDER}\a.odl"), b"junk".to_vec());
        let entries = OneDriveLogs.parse(&[junk]).unwrap();
        assert!(entries[0]["error"].is_string());
        let empty = SourceFile::from_bytes(format!(r"{FOLDER}\b.odl"), Vec::new());
        assert!(OneDriveLogs.parse(&[empty]).unwrap().is_empty());

        let whole = bytes_of(&log()).unwrap();
        for end in 0..whole.len() {
            let cut = SourceFile::from_bytes(format!(r"{FOLDER}\c.odl"), whole[..end].to_vec());
            let _ = OneDriveLogs.parse(&[cut, keystore()]).unwrap();
        }
        for at in 0x100..whole.len() {
            for byte in [0xFF, 0x00] {
                let mut wild = whole.clone();
                wild[at] = byte;
                let source = SourceFile::from_bytes(format!(r"{FOLDER}\d.odl"), wild);
                let _ = OneDriveLogs.parse(&[source, keystore()]).unwrap();
            }
        }
        // Words that are not names stay as they are.
        let names = Names::default().with_keystore(&bytes_of(&keystore()).unwrap());
        let mut restored = 0;
        assert_eq!(
            names.restore("AAAAAAAAAAAAAAAAAAAAAAAA and so on", &mut restored),
            "AAAAAAAAAAAAAAAAAAAAAAAA and so on"
        );
        assert_eq!(restored, 0);
    }
}
