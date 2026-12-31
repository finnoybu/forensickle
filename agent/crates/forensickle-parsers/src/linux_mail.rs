//! The mail Thunderbird keeps (`mail_messages`), which it keeps the same
//! way on Linux, Windows and macOS. On a Mac the artifact is Apple's Mail
//! as well, read from its own index (`mac_contacts.rs`); `MacMail` below
//! gives each of the two its sources.
//!
//! Thunderbird stores each folder of each account as one file in mbox
//! form, in its profile: `ImapMail/<server>/` for an account whose mail
//! stays on a server (the copies kept to read without a connection),
//! `Mail/<server>/` for one fetched by POP and for `Local Folders`. A
//! folder inside another is in a folder named after it with `.sbd`
//! added.
//!
//! A message begins at a line that starts `From `, and its headers run
//! to the first empty line. Thunderbird adds a header of its own,
//! `X-Mozilla-Status`, four hexadecimal digits of flags: 1 read, 2
//! replied to, 4 starred, 8 removed, 0x1000 forwarded. It keeps that
//! header current only in folders it owns (POP and `Local Folders`).
//! For a folder of a server's, the flags that are current are in the
//! index beside the file (`.msf`, in Mork form), a row for each message
//! the folder holds now, with where in the file the message begins. So
//! the index is read too: a message's flags are taken from its row
//! there, and a message in the file with no row is one removed from
//! the folder whose text has not yet been compacted away. It is given,
//! with `deleted` true.
//!
//! One entry for each message:
//!   source               the folder's file
//!   username, user_sid
//!   message_id           the message's own id, from its headers
//!   subject
//!   summary              the first words of the message's text
//!   sender, sender_name  from `From`
//!   recipients, cc       the addresses in `To` and in `Cc`
//!   date_sent            UTC epoch ms, from `Date`
//!   date_received        UTC epoch ms, from the newest `Received`
//!   mailbox              the account's folder and the folder within
//!                        it, as `ImapMail/mail.example/INBOX`
//!   read, flagged, deleted, replied, forwarded
//!                        from Thunderbird's flags; empty where the
//!                        message has none
//!   tags                 the labels the person gave it
//!   attachments          the names of the files attached
//!   size                 the message's length in the file, in bytes
//!   offset               where in the file it begins
//!   error
//!
//! Headers written in another character set or folded over lines are
//! given decoded. The body is read only for `summary`.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::mac_databases::blank;
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "message_id",
    "subject",
    "summary",
    "sender",
    "sender_name",
    "recipients",
    "cc",
    "date_sent",
    "date_received",
    "mailbox",
    "read",
    "flagged",
    "deleted",
    "replied",
    "forwarded",
    "tags",
    "attachments",
    "size",
    "offset",
    "error",
];

/// The most of a message's headers and of its body that is kept to read.
const HEADERS_MOST: usize = 256 << 10;
const BODY_MOST: usize = 64 << 10;
/// How many characters of the text `summary` gives.
const SUMMARY: usize = 300;

pub struct ThunderbirdMail;

/// A file's name, from a path written the way either kind of system
/// writes one.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or_default()
}

/// The account's folder and the folder within it, from a file's path:
/// what follows the profile, without the `.sbd` of folders inside others.
/// It is written with `/` whichever way the path is written, so that a
/// folder has one name on every system.
fn mailbox_of(path: &str) -> Option<String> {
    let path = &path.replace('\\', "/");
    let at = ["/ImapMail/", "/Mail/"]
        .iter()
        .filter_map(|mark| path.rfind(mark))
        .max()?;
    let parts: Vec<&str> = path[at + 1..]
        .split('/')
        .map(|part| part.strip_suffix(".sbd").unwrap_or(part))
        .collect();
    Some(parts.join("/"))
}

/// Whether a file of a mail folder is not itself a folder of messages.
fn beside(path: &str) -> bool {
    let name = file_name(path);
    [".msf", ".dat", ".json", ".sqlite", ".html", ".tmp"]
        .iter()
        .any(|ending| name.ends_with(ending))
        || name.starts_with('.')
}

fn hex(c: u8) -> Option<u8> {
    char::from(c).to_digit(16).map(|digit| digit as u8)
}

/// Text written as quoted-printable; in a header `_` is a space.
fn quoted_printable(text: &[u8], header: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        match text[at] {
            b'=' => match (text.get(at + 1), text.get(at + 2)) {
                (Some(high), Some(low)) if hex(*high).is_some() && hex(*low).is_some() => {
                    out.push(hex(*high).expect("checked") << 4 | hex(*low).expect("checked"));
                    at += 3;
                }
                // A line broken to keep it short.
                (Some(b'\r'), Some(b'\n')) => at += 3,
                (Some(b'\n'), _) => at += 2,
                _ => {
                    out.push(b'=');
                    at += 1;
                }
            },
            b'_' if header => {
                out.push(b' ');
                at += 1;
            }
            byte => {
                out.push(byte);
                at += 1;
            }
        }
    }
    out
}

fn base64(text: &[u8]) -> Vec<u8> {
    let clean: String = text
        .iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| char::from(*byte))
        .collect();
    crate::timeline::base64(&clean).unwrap_or_default()
}

/// Bytes in the character set named, as text: UTF-8 unless it is one of
/// the one-byte sets, which are read a byte a character.
fn in_charset(bytes: &[u8], charset: &str) -> String {
    let charset = charset.to_ascii_lowercase();
    if charset.starts_with("iso-8859") || charset == "windows-1252" || charset == "latin1" {
        bytes.iter().map(|byte| char::from(*byte)).collect()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// A header's value with its encoded words (`=?charset?B?...?=`) read.
fn decoded(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    let mut after_word = false;
    while let Some(start) = rest.find("=?") {
        let word = || -> Option<(String, usize)> {
            let inside = &rest[start + 2..];
            let (charset, inside) = inside.split_once('?')?;
            let (kind, inside) = inside.split_once('?')?;
            let end = inside.find("?=")?;
            let bytes = match kind {
                "B" | "b" => base64(inside[..end].as_bytes()),
                "Q" | "q" => quoted_printable(inside[..end].as_bytes(), true),
                _ => return None,
            };
            // A language may follow the character set, after `*`.
            let charset = charset.split('*').next().unwrap_or(charset);
            let length = 2 + charset.len() + 1 + kind.len() + 1 + end + 2;
            Some((in_charset(&bytes, charset), start + length))
        };
        let between = &rest[..start];
        match word() {
            Some((text, end)) => {
                // Space between two encoded words is not part of the text.
                if !(after_word && between.trim().is_empty()) {
                    out.push_str(between);
                }
                out.push_str(&text);
                rest = &rest[end.min(rest.len())..];
                after_word = true;
            }
            None => {
                out.push_str(&rest[..start + 2]);
                rest = &rest[start + 2..];
                after_word = false;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The addresses of a header, each with the name written beside it.
fn addresses(value: &str) -> Vec<(Option<String>, String)> {
    let mut found = Vec::new();
    let mut part = String::new();
    let (mut quoted, mut angled) = (false, false);
    let mut parts = Vec::new();
    for c in value.chars() {
        match c {
            '"' => quoted = !quoted,
            '<' if !quoted => angled = true,
            '>' if !quoted => angled = false,
            ',' | ';' if !quoted && !angled => {
                parts.push(std::mem::take(&mut part));
                continue;
            }
            _ => {}
        }
        part.push(c);
    }
    parts.push(part);
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (name, address) = match (part.rfind('<'), part.rfind('>')) {
            (Some(open), Some(close)) if open < close => {
                (part[..open].trim(), part[open + 1..close].trim())
            }
            _ => ("", part),
        };
        let name = decoded(name.trim_matches('"').trim());
        found.push(((!name.is_empty()).then_some(name), address.to_string()));
    }
    found
}

/// A date as mail writes it, `Sat, 26 Dec 2026 18:25:40 -0500`, as UTC
/// epoch ms.
fn mail_date(value: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let value = value.split('(').next()?.trim();
    let value = value.split_once(',').map_or(value, |(_, rest)| rest);
    let mut words = value.split_whitespace();
    let day: u32 = words.next()?.parse().ok()?;
    let month = words.next()?.to_ascii_lowercase();
    let month = MONTHS.iter().position(|name| month.starts_with(name))? + 1;
    let year: i64 = words.next()?.parse().ok()?;
    let year = match year {
        0..=49 => year + 2000,
        50..=99 => year + 1900,
        _ => year,
    };
    let clock = words.next()?;
    let clock = if clock.matches(':').count() == 1 {
        format!("{clock}:00")
    } else {
        clock.to_string()
    };
    let zone = match words.next().unwrap_or("+0000") {
        zone if zone.len() == 5 && zone.starts_with(['+', '-']) => {
            format!("{}:{}", &zone[..3], &zone[3..])
        }
        "EST" | "CDT" => "-05:00".into(),
        "EDT" => "-04:00".into(),
        "CST" => "-06:00".into(),
        "MST" | "PDT" => "-07:00".into(),
        "MDT" => "-06:00".into(),
        "PST" => "-08:00".into(),
        _ => "+00:00".into(),
    };
    crate::ai_tools::written_time(&format!("{year:04}-{month:02}-{day:02}T{clock}{zone}"))
}

/// The headers of a message or of a part of one: each name in small
/// letters, with its value unfolded. One named more than once is there
/// more than once, in the order written.
fn headers_of(text: &str) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = headers.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    headers
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(known, _)| known == name)
        .map(|(_, value)| value.as_str())
}

/// One setting of a header such as `Content-Type`: `name=value` after a
/// `;`, with or without quotes.
fn setting(value: &str, name: &str) -> Option<String> {
    value.split(';').skip(1).find_map(|part| {
        let (key, value) = part.split_once('=')?;
        let key = key.trim().to_ascii_lowercase();
        (key == name || key == format!("{name}*")).then(|| decoded(value.trim().trim_matches('"')))
    })
}

/// What a message's body gives: the first words of its text, and the
/// names of the files attached.
fn body_of(headers: &[(String, String)], body: &[u8], depth: u8) -> (Option<String>, Vec<String>) {
    let kind = header(headers, "content-type").unwrap_or("text/plain");
    let lower = kind.to_ascii_lowercase();
    let mut attached = Vec::new();
    let name = header(headers, "content-disposition")
        .and_then(|value| setting(value, "filename"))
        .or_else(|| setting(kind, "name"));
    if let Some(name) = name {
        attached.push(name);
        return (None, attached);
    }
    if lower.starts_with("multipart/") && depth < 4 {
        let Some(boundary) = setting(kind, "boundary") else {
            return (None, attached);
        };
        let text = String::from_utf8_lossy(body);
        let mut summary = None;
        for part in text.split(&format!("--{boundary}")).skip(1) {
            if part.starts_with("--") {
                break;
            }
            let part = part.trim_start_matches(['\r', '\n']);
            let (head, rest) = part
                .split_once("\n\n")
                .or_else(|| part.split_once("\r\n\r\n"))
                .unwrap_or((part, ""));
            let (words, files) = body_of(&headers_of(head), rest.as_bytes(), depth + 1);
            summary = summary.or(words);
            attached.extend(files);
        }
        return (summary, attached);
    }
    if !lower.starts_with("text/plain") {
        return (None, attached);
    }
    let bytes = match header(headers, "content-transfer-encoding")
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("base64") => base64(body),
        Some("quoted-printable") => quoted_printable(body, false),
        _ => body.to_vec(),
    };
    let text = in_charset(&bytes, &setting(kind, "charset").unwrap_or_default());
    let words: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(SUMMARY)
        .collect();
    ((!words.is_empty()).then_some(words), attached)
}

/// What a folder's index says of the messages the folder holds now:
/// for each, by where it is kept, its flags and its labels. Where it is
/// kept is where in the folder's file it begins, in decimal, or for a
/// folder kept a file to a message the name of its file.
type Index = HashMap<String, (u32, Option<String>)>;

/// The folder a file of one message is in, where the folder is kept a
/// file to a message (Thunderbird's "file per message"): each message
/// is a file in the folder's `cur`, and the folder's index is beside the
/// folder, as it is beside a folder's file. `None` for any other file.
fn one_message_folder(path: &str) -> Option<&str> {
    let (folder_and_cur, name) = path.rsplit_once(['/', '\\'])?;
    let (folder, cur) = folder_and_cur.rsplit_once(['/', '\\'])?;
    (cur == "cur" && !name.is_empty() && mailbox_of(folder).is_some()).then_some(folder)
}

/// The scope of the rows that are messages, and the kind of the table
/// that lists the messages a folder holds.
const MESSAGES: &str = "ns:msg:db:row:scope:msgs:all";
const LISTED: &str = "ns:msg:db:table:kind:msgs";

/// A reader of a Mork file, as far as a folder's index needs: its two
/// dictionaries (names of columns, and values), its rows with the cells
/// last written to each, and which rows the table of messages lists.
#[derive(Default)]
struct Mork<'a> {
    text: &'a [u8],
    at: usize,
    columns: HashMap<String, String>,
    values: HashMap<String, String>,
    rows: HashMap<(String, String), HashMap<String, String>>,
    listed: HashSet<String>,
}

impl Mork<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    /// Passes space, comments and the marks that open and close a group
    /// of changes.
    fn space(&mut self) {
        while let Some(byte) = self.peek() {
            if byte.is_ascii_whitespace() {
                self.at += 1;
            } else if self.text[self.at..].starts_with(b"//") {
                while self.peek().is_some_and(|byte| byte != b'\n') {
                    self.at += 1;
                }
            } else if byte == b'@' {
                self.at += 1;
                while self.peek().is_some_and(|byte| byte != b'@') {
                    self.at += 1;
                }
                self.at += 1;
            } else {
                break;
            }
        }
    }

    /// Text up to one of these bytes, which is left unread.
    fn word(&mut self, ends: &[u8]) -> String {
        let from = self.at;
        while self
            .peek()
            .is_some_and(|byte| !ends.contains(&byte) && !byte.is_ascii_whitespace())
        {
            self.at += 1;
        }
        String::from_utf8_lossy(&self.text[from..self.at]).into_owned()
    }

    /// A name of the columns' dictionary, from `^80` or a bare letter.
    fn named(&self, word: &str) -> String {
        let word = word.split(':').next().unwrap_or(word);
        match word.strip_prefix('^') {
            Some(id) => self.columns.get(id).cloned().unwrap_or_default(),
            None => word.to_string(),
        }
    }

    /// One cell, `(key=value)` or `(key^id)`: its key as written, and
    /// its value, looked up where it is given by id.
    fn cell(&mut self) -> (String, String) {
        self.at += 1;
        let key = self.word(b"^=)").trim_start_matches('^').to_string();
        let key = if key.is_empty() && self.peek() == Some(b'^') {
            self.at += 1;
            self.word(b"^=)")
        } else {
            key
        };
        // A long cell is broken before its `=`.
        while self.peek().is_some_and(|byte| byte.is_ascii_whitespace()) {
            self.at += 1;
        }
        let value = match self.peek() {
            Some(b'^') => {
                self.at += 1;
                let word = self.word(b")");
                // An id is of the values unless `:c` says it is of the
                // columns' names: the two are numbered apart.
                let (id, of) = word.split_once(':').unwrap_or((&word, ""));
                let found = if of == "c" {
                    self.columns.get(id)
                } else {
                    self.values.get(id)
                };
                found.cloned().unwrap_or_default()
            }
            Some(b'=') => {
                self.at += 1;
                let mut bytes = Vec::new();
                while let Some(byte) = self.peek() {
                    self.at += 1;
                    match byte {
                        b')' => {
                            self.at -= 1;
                            break;
                        }
                        b'\\' => match self.peek() {
                            // A line broken inside a value.
                            Some(b'\n') => self.at += 1,
                            Some(b'\r') => self.at += 2,
                            Some(next) => {
                                bytes.push(next);
                                self.at += 1;
                            }
                            None => {}
                        },
                        b'$' => {
                            let pair = self.text.get(self.at..self.at + 2);
                            match pair.and_then(|pair| Some(hex(pair[0])? << 4 | hex(pair[1])?)) {
                                Some(byte) => {
                                    bytes.push(byte);
                                    self.at += 2;
                                }
                                None => bytes.push(b'$'),
                            }
                        }
                        byte => bytes.push(byte),
                    }
                }
                String::from_utf8_lossy(&bytes).into_owned()
            }
            _ => String::new(),
        };
        while self.peek().is_some_and(|byte| byte != b')') {
            self.at += 1;
        }
        self.at += 1;
        (key, value)
    }

    /// A dictionary, `< ... >`: of values, or of columns' names where
    /// it says so with `<(a=c)>`.
    fn dictionary(&mut self) {
        self.at += 1;
        let mut columns = false;
        loop {
            self.space();
            match self.peek() {
                Some(b'<') => {
                    let from = self.at;
                    while self.peek().is_some_and(|byte| byte != b'>') {
                        self.at += 1;
                    }
                    columns = self.text[from..self.at].ends_with(b"(a=c)");
                    self.at += 1;
                }
                Some(b'(') => {
                    let (key, value) = self.cell();
                    if columns {
                        self.columns.insert(key, value);
                    } else {
                        self.values.insert(key, value);
                    }
                }
                Some(b'>') | None => break,
                Some(_) => self.at += 1,
            }
        }
        self.at += 1;
    }

    /// A row, `[id:scope (cell)...]`, in the scope given where it names
    /// none. `-` before the id is a row written afresh. Gives the row's
    /// id, its scope, and whether it had cells.
    fn row(&mut self, scope: &str) -> (String, String, bool) {
        self.at += 1;
        self.space();
        let afresh = self.peek() == Some(b'-');
        self.at += usize::from(afresh);
        let word = self.word(b"(]");
        let (id, scope) = match word.split_once(':') {
            Some((id, scope)) => (id.to_string(), self.named(scope)),
            None => (word, scope.to_string()),
        };
        let mut cells = HashMap::new();
        loop {
            self.space();
            match self.peek() {
                Some(b'(') => {
                    let (key, value) = self.cell();
                    let name = self.columns.get(&key).cloned().unwrap_or(key);
                    cells.insert(name, value);
                }
                Some(b']') | None => break,
                Some(_) => self.at += 1,
            }
        }
        self.at += 1;
        let had = !cells.is_empty();
        if had {
            let row = self.rows.entry((scope.clone(), id.clone())).or_default();
            if afresh {
                row.clear();
            }
            row.extend(cells);
        }
        (id, scope, had)
    }

    /// A table, `{id:scope {(k^kind)...} rows}`. Of the table that lists
    /// a folder's messages, which rows it lists is kept: a row after
    /// `-`, or one named with `-` and no cells, is taken off the list.
    fn table(&mut self) {
        self.at += 1;
        self.space();
        let word = self.word(b"{[");
        let scope = word
            .split_once(':')
            .map_or_else(String::new, |(_, scope)| self.named(scope));
        let mut lists = false;
        let mut off = false;
        loop {
            self.space();
            match self.peek() {
                Some(b'{') => {
                    self.at += 1;
                    loop {
                        self.space();
                        match self.peek() {
                            Some(b'(') => {
                                let (key, value) = self.cell();
                                lists |= key == "k" && value == LISTED;
                            }
                            Some(b'}') | None => break,
                            Some(_) => self.at += 1,
                        }
                    }
                    self.at += 1;
                }
                Some(b'[') => {
                    let minus = self.text.get(self.at + 1) == Some(&b'-');
                    let (id, _, had) = self.row(&scope);
                    if lists && (off || (minus && !had)) {
                        self.listed.remove(&id);
                    } else if lists {
                        self.listed.insert(id);
                    }
                    off = false;
                }
                Some(b'-') => {
                    off = true;
                    self.at += 1;
                }
                Some(b'}') | None => break,
                Some(_) => {
                    let id = self.word(b"{[}");
                    let id = id.split(':').next().unwrap_or(&id).to_string();
                    if lists && off {
                        self.listed.remove(&id);
                    } else if lists && !id.is_empty() {
                        self.listed.insert(id);
                    } else if id.is_empty() {
                        self.at += 1;
                    }
                    off = false;
                }
            }
        }
        self.at += 1;
    }
}

/// A folder's index, read. Nothing where it is not one.
fn index_of(text: &[u8]) -> Option<Index> {
    if !text.starts_with(b"// <!-- <mdb:mork") {
        return None;
    }
    let mut mork = Mork {
        text,
        ..Mork::default()
    };
    loop {
        mork.space();
        match mork.peek() {
            Some(b'<') => mork.dictionary(),
            Some(b'{') => mork.table(),
            Some(b'[') => {
                mork.row("");
            }
            Some(_) => mork.at += 1,
            None => break,
        }
    }
    if mork.columns.is_empty() {
        return None;
    }
    let mut index = Index::new();
    for ((scope, id), cells) in &mork.rows {
        if scope != MESSAGES || !mork.listed.contains(id) {
            continue;
        }
        // Where the message is kept: where it begins in the folder's
        // file, in decimal, or the name of its own file; or in the older
        // column where it begins, in hexadecimal.
        let kept = cells
            .get("storeToken")
            .filter(|token| !token.is_empty())
            .cloned()
            .or_else(|| {
                u64::from_str_radix(cells.get("msgOffset")?, 16)
                    .ok()
                    .map(|offset| offset.to_string())
            });
        let Some(kept) = kept else { continue };
        let flags = cells
            .get("flags")
            .and_then(|flags| u32::from_str_radix(flags, 16).ok())
            .unwrap_or(0);
        let tags = cells
            .get("keywords")
            .filter(|tags| !tags.is_empty())
            .cloned();
        index.insert(kept, (flags, tags));
    }
    Some(index)
}

/// One message as it is being read out of a folder's file.
#[derive(Default)]
struct Message {
    offset: u64,
    /// For a message that is a file of its own, the file's name: what
    /// the index knows it by. It has no place in a file to give.
    file: Option<String>,
    size: u64,
    head: Vec<u8>,
    body: Vec<u8>,
    in_body: bool,
}

fn entry_of(
    source: &SourceFile,
    mailbox: &Option<String>,
    index: Option<&Index>,
    message: &Message,
) -> Value {
    let mut entry = blank(source, FIELDS);
    let headers = headers_of(&String::from_utf8_lossy(&message.head));
    let said = |name: &str| header(&headers, name).map(decoded);
    entry.insert("mailbox".into(), json!(mailbox));
    if message.file.is_none() {
        entry.insert("offset".into(), json!(message.offset));
    }
    entry.insert("size".into(), json!(message.size));
    entry.insert(
        "message_id".into(),
        json!(said("message-id").map(|id| id.trim_matches(['<', '>']).to_string())),
    );
    entry.insert("subject".into(), json!(said("subject")));
    if let Some((name, address)) = header(&headers, "from")
        .map(addresses)
        .and_then(|found| found.into_iter().next())
    {
        entry.insert("sender".into(), json!(address));
        entry.insert("sender_name".into(), json!(name));
    }
    for (field, name) in [("recipients", "to"), ("cc", "cc")] {
        let found: Vec<String> = headers
            .iter()
            .filter(|(known, _)| known == name)
            .flat_map(|(_, value)| addresses(value))
            .map(|(_, address)| address)
            .collect();
        if !found.is_empty() {
            entry.insert(field.into(), json!(found));
        }
    }
    entry.insert(
        "date_sent".into(),
        json!(header(&headers, "date").and_then(mail_date)),
    );
    // The newest is written first; its time follows the last `;`.
    entry.insert(
        "date_received".into(),
        json!(header(&headers, "received")
            .and_then(|value| value.rsplit_once(';'))
            .and_then(|(_, date)| mail_date(date))),
    );
    // The index is what is current. A message it has no row for has
    // been removed from the folder.
    let written =
        header(&headers, "x-mozilla-status").and_then(|flags| u32::from_str_radix(flags, 16).ok());
    let (flags, tags) = match index {
        Some(index) => match index.get(
            message
                .file
                .clone()
                .unwrap_or_else(|| message.offset.to_string())
                .as_str(),
        ) {
            Some((flags, tags)) => (Some(*flags), tags.clone()),
            None => (Some(written.unwrap_or(0) | 0x8), None),
        },
        None => (written, None),
    };
    let tags = tags.or_else(|| header(&headers, "x-mozilla-keys").map(str::to_string));
    if let Some(flags) = flags {
        for (field, bit) in [
            ("read", 0x1),
            ("replied", 0x2),
            ("flagged", 0x4),
            ("deleted", 0x8),
            ("forwarded", 0x1000),
        ] {
            entry.insert(field.into(), json!(flags & bit != 0));
        }
    }
    if let Some(tags) = tags.filter(|tags| !tags.trim().is_empty()) {
        let tags: Vec<&str> = tags.split_whitespace().collect();
        entry.insert("tags".into(), json!(tags));
    }
    let (summary, attached) = body_of(&headers, &message.body, 0);
    entry.insert("summary".into(), json!(summary));
    if !attached.is_empty() {
        entry.insert("attachments".into(), json!(attached));
    }
    if headers.is_empty() {
        entry.insert("error".into(), json!("the message has no headers"));
    }
    Value::Object(entry)
}

impl Parser for ThunderbirdMail {
    fn artifact_id(&self) -> &'static str {
        "mail_messages"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux, Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    /// A folder's file is read with the index beside it.
    fn together(&self) -> bool {
        true
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        self.parse_each(sources, &mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn parse_each(
        &self,
        sources: &[SourceFile],
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError> {
        let (mut folders, mut messages, mut removed) = (0u64, 0u64, 0u64);
        // The index of each folder kept a file to a message, read once.
        let mut indexes: HashMap<String, Option<Index>> = HashMap::new();
        let index_beside = |folder: &str| {
            let beside = format!("{folder}.msf");
            sources
                .iter()
                .find(|other| other.original_path == beside)
                .and_then(|other| other.whole().ok())
                .and_then(|text| index_of(&text))
        };
        for source in sources {
            if beside(&source.original_path) {
                continue;
            }
            let io = |error| ParseError::Io {
                path: source.original_path.clone(),
                source: error,
            };
            if let Some(folder) = one_message_folder(&source.original_path) {
                if !indexes.contains_key(folder) {
                    folders += 1;
                    indexes.insert(folder.to_string(), index_beside(folder));
                }
                let mut message = Message {
                    file: Some(file_name(&source.original_path).to_string()),
                    ..Message::default()
                };
                let mut reader = BufReader::new(source.open().map_err(io)?);
                let mut line = Vec::new();
                loop {
                    line.clear();
                    let read = reader.read_until(b'\n', &mut line).map_err(io)?;
                    if read == 0 {
                        break;
                    }
                    message.size += read as u64;
                    if message.in_body {
                        if message.body.len() < BODY_MOST {
                            message.body.extend(&line);
                        }
                    } else if line == b"\n" || line == b"\r\n" {
                        message.in_body = true;
                    } else if message.head.len() < HEADERS_MOST {
                        message.head.extend(&line);
                    }
                }
                let entry = entry_of(
                    source,
                    &mailbox_of(folder),
                    indexes[folder].as_ref(),
                    &message,
                );
                messages += 1;
                removed += u64::from(entry["deleted"] == true);
                sink(entry)?;
                continue;
            }
            let mut reader = BufReader::new(source.open().map_err(io)?);
            let mailbox = mailbox_of(&source.original_path);
            let beside = format!("{}.msf", source.original_path);
            let index = sources
                .iter()
                .find(|other| other.original_path == beside)
                .and_then(|other| other.whole().ok())
                .and_then(|text| index_of(&text));
            let mut line = Vec::new();
            let mut at = 0u64;
            let mut message: Option<Message> = None;
            let mut give = |message: Message| -> Result<(), ParseError> {
                let entry = entry_of(source, &mailbox, index.as_ref(), &message);
                messages += 1;
                removed += u64::from(entry["deleted"] == true);
                sink(entry)
            };
            loop {
                line.clear();
                let read = reader.read_until(b'\n', &mut line).map_err(io)?;
                if read == 0 {
                    break;
                }
                // A file that does not begin as a folder of messages
                // does is something else kept beside them.
                if at == 0 && !line.starts_with(b"From ") {
                    break;
                }
                if line.starts_with(b"From ") {
                    if let Some(done) = message.take() {
                        give(done)?;
                    }
                    if at == 0 {
                        folders += 1;
                    }
                    message = Some(Message {
                        offset: at,
                        ..Message::default()
                    });
                } else if let Some(message) = &mut message {
                    if message.in_body {
                        if message.body.len() < BODY_MOST {
                            message.body.extend(&line);
                        }
                    } else if line == b"\n" || line == b"\r\n" {
                        message.in_body = true;
                    } else if message.head.len() < HEADERS_MOST {
                        message.head.extend(&line);
                    }
                }
                at += read as u64;
                if let Some(message) = &mut message {
                    message.size = at - message.offset;
                }
            }
            if let Some(done) = message.take() {
                give(done)?;
            }
        }
        Ok(json!({"folders": folders, "messages": messages, "removed": removed}))
    }
}

/// The mail a Mac holds: what Apple's Mail has indexed, and Thunderbird's
/// folders. One artifact has one parser on a system, so this one gives
/// each reader the sources that are its own, told apart by where they
/// are, and gives the entries of both with the same fields. Thunderbird
/// says more of a message than Mail's index does (`cc`, `replied`,
/// `forwarded`, `tags`, `attachments`, `offset`); those are empty in an
/// entry from Mail.
pub struct MacMail;

/// Whether a source is Apple's Mail's.
fn apples(path: &str) -> bool {
    path.contains("/Library/Mail/")
}

impl Parser for MacMail {
    fn artifact_id(&self) -> &'static str {
        "mail_messages"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    /// Mail's index is read with the files written beside it, and a
    /// folder of Thunderbird's with its own index.
    fn together(&self) -> bool {
        true
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        self.parse_each(sources, &mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn parse_each(
        &self,
        sources: &[SourceFile],
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError> {
        let (mail, thunderbird): (Vec<SourceFile>, Vec<SourceFile>) = sources
            .iter()
            .cloned()
            .partition(|source| apples(&source.original_path));
        let mut indexed = 0u64;
        if !mail.is_empty() {
            for mut entry in crate::mac_contacts::MailMessages.parse(&mail)? {
                if let Some(fields) = entry.as_object_mut() {
                    for field in FIELDS {
                        fields.entry(*field).or_insert(Value::Null);
                    }
                }
                indexed += 1;
                sink(entry)?;
            }
        }
        let read = ThunderbirdMail.parse_each(&thunderbird, sink)?;
        Ok(json!({
            "indexed_by_mail": indexed,
            "thunderbird_folders": read["folders"],
            "thunderbird_messages": read["messages"],
            "thunderbird_removed": read["removed"],
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOLDER: &str = "From - Wed Mar  4 09:10:11 2026\n\
X-Mozilla-Status: 0005\n\
X-Mozilla-Status2: 00000000\n\
X-Mozilla-Keys: $label1 work\n\
Received: from relay.example by mail.example with esmtp;\n\
\tWed, 04 Mar 2026 04:10:12 -0500\n\
Received: from sender.example by relay.example; Wed, 04 Mar 2026 09:10:10 +0000\n\
Message-ID: <abc.123@sender.example>\n\
Date: Wed, 4 Mar 2026 04:10:11 -0500\n\
From: =?UTF-8?Q?Ad=C3=A9le_Example?= <adele@sender.example>\n\
To: \"Example, Ada\" <ada@mail.example>, grace@mail.example\n\
Cc: Team <team@mail.example>\n\
Subject: =?UTF-8?B?UXVhcnRlcmx5IGZpZ3VyZXMg4pyT?=\n\
\x20=?UTF-8?Q?_and_more?=\n\
Content-Type: multipart/mixed; boundary=\"b1\"\n\
\n\
--b1\n\
Content-Type: text/plain; charset=UTF-8\n\
Content-Transfer-Encoding: quoted-printable\n\
\n\
The figures are attached, Ad=C3=A9le.\n\
>From here on nothing matters.\n\
--b1\n\
Content-Type: text/csv\n\
Content-Disposition: attachment; filename=\"figures.csv\"\n\
\n\
quarter,total\n\
--b1--\n\
\n\
From - Wed Mar  4 09:20:00 2026\n\
X-Mozilla-Status: 0009\n\
From: ada@mail.example\n\
To: grace@mail.example\n\
Subject: Lunch?\n\
Date: Wed, 04 Mar 2026 09:20:00 +0000\n\
\n\
Are you free at noon?\n";

    #[test]
    fn each_message_of_a_folder_with_its_flags() {
        let path = "/home/ada/.thunderbird/x1y2.default/ImapMail/mail.example/INBOX.sbd/Projects";
        let mut entries = Vec::new();
        let summary = ThunderbirdMail
            .parse_each(
                &[
                    SourceFile::from_bytes(path, FOLDER.as_bytes().to_vec()),
                    SourceFile::from_bytes(format!("{path}.msf"), b"// <!-- <mdb:mork".to_vec()),
                    SourceFile::from_bytes(
                        "/home/ada/.thunderbird/x1y2.default/Mail/Local Folders/Trash",
                        Vec::new(),
                    ),
                ],
                &mut |entry| {
                    entries.push(entry);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(summary, json!({"folders": 1, "messages": 2, "removed": 1}));
        let first = &entries[0];
        assert_eq!(first["username"], "ada");
        assert_eq!(first["mailbox"], "ImapMail/mail.example/INBOX/Projects");
        assert_eq!(first["message_id"], "abc.123@sender.example");
        assert_eq!(first["subject"], "Quarterly figures \u{2713} and more");
        assert_eq!(first["sender"], "adele@sender.example");
        assert_eq!(first["sender_name"], "Ad\u{e9}le Example");
        assert_eq!(
            first["recipients"],
            json!(["ada@mail.example", "grace@mail.example"])
        );
        assert_eq!(first["cc"], json!(["team@mail.example"]));
        assert_eq!(first["date_sent"], 1_772_615_411_000_i64);
        assert_eq!(first["date_received"], 1_772_615_412_000_i64);
        assert_eq!(first["read"], true);
        assert_eq!(first["flagged"], true);
        assert_eq!(first["deleted"], false);
        assert_eq!(first["replied"], false);
        assert_eq!(first["tags"], json!(["$label1", "work"]));
        assert_eq!(
            first["summary"],
            "The figures are attached, Ad\u{e9}le. >From here on nothing matters."
        );
        assert_eq!(first["attachments"], json!(["figures.csv"]));
        assert_eq!(first["offset"], 0);
        let second = &entries[1];
        assert_eq!(second["subject"], "Lunch?");
        assert_eq!(second["deleted"], true);
        assert_eq!(second["read"], true);
        assert_eq!(second["sender_name"], Value::Null);
        assert_eq!(second["summary"], "Are you free at noon?");
        assert_eq!(second["date_received"], Value::Null);
        assert_eq!(
            second["offset"].as_u64().unwrap() + second["size"].as_u64().unwrap(),
            FOLDER.len() as u64
        );
    }

    #[test]
    fn a_folder_on_windows_is_read_as_one_on_linux_is() {
        // The same folder as Windows keeps it: the path written with
        // backslashes, and each line ended the way Windows ends one.
        let path = r"C:\Users\ada\AppData\Roaming\Thunderbird\Profiles\x1y2.default\ImapMail\mail.example\INBOX.sbd\Projects";
        let folder = FOLDER.replace('\n', "\r\n");
        let mut entries = Vec::new();
        let summary = ThunderbirdMail
            .parse_each(
                &[
                    SourceFile::from_bytes(path, folder.as_bytes().to_vec()),
                    SourceFile::from_bytes(format!("{path}.msf"), b"// <!-- <mdb:mork".to_vec()),
                    SourceFile::from_bytes(
                        r"C:\Users\ada\AppData\Roaming\Thunderbird\Profiles\x1y2.default\Mail\Local Folders\msgFilterRules.dat",
                        b"version=\"9\"\r\n".to_vec(),
                    ),
                ],
                &mut |entry| {
                    entries.push(entry);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(summary, json!({"folders": 1, "messages": 2, "removed": 1}));
        crate::assert_declared_fields("mail_messages", ThunderbirdMail.fields(), &entries);
        let first = &entries[0];
        assert_eq!(first["source"], path);
        assert_eq!(first["username"], "ada");
        assert_eq!(first["mailbox"], "ImapMail/mail.example/INBOX/Projects");
        assert_eq!(first["message_id"], "abc.123@sender.example");
        assert_eq!(first["subject"], "Quarterly figures \u{2713} and more");
        assert_eq!(first["sender_name"], "Ad\u{e9}le Example");
        assert_eq!(
            first["recipients"],
            json!(["ada@mail.example", "grace@mail.example"])
        );
        assert_eq!(first["date_sent"], 1_772_615_411_000_i64);
        assert_eq!(first["date_received"], 1_772_615_412_000_i64);
        assert_eq!(
            (&first["read"], &first["flagged"]),
            (&json!(true), &json!(true))
        );
        assert_eq!(first["deleted"], false);
        assert_eq!(first["tags"], json!(["$label1", "work"]));
        assert_eq!(
            first["summary"],
            "The figures are attached, Ad\u{e9}le. >From here on nothing matters."
        );
        assert_eq!(first["attachments"], json!(["figures.csv"]));
        let second = &entries[1];
        assert_eq!(second["subject"], "Lunch?");
        assert_eq!(second["deleted"], true);
        assert_eq!(second["summary"], "Are you free at noon?");
        assert_eq!(
            second["offset"].as_u64().unwrap() + second["size"].as_u64().unwrap(),
            folder.len() as u64
        );
        assert!(ThunderbirdMail.platforms().contains(&Platform::Windows));
    }

    #[test]
    fn a_mac_has_the_mail_of_both_programs_with_the_same_fields() {
        let folder = "/Users/ada/Library/Thunderbird/Profiles/x1y2.default/Mail/Local Folders/Kept";
        // Mail's index here is not a database, which its reader says in an
        // entry of its own: enough to see whose sources went to whom.
        let index = "/Users/ada/Library/Mail/V10/MailData/Envelope Index";
        let mut entries = Vec::new();
        let summary = MacMail
            .parse_each(
                &[
                    SourceFile::from_bytes(index, b"not a database".to_vec()),
                    SourceFile::from_bytes(folder, FOLDER.as_bytes().to_vec()),
                ],
                &mut |entry| {
                    entries.push(entry);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            summary,
            json!({"indexed_by_mail": 1, "thunderbird_folders": 1,
                   "thunderbird_messages": 2, "thunderbird_removed": 1})
        );
        crate::assert_declared_fields("mail_messages", MacMail.fields(), &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["source"], index);
        assert!(entries[0]["error"].is_string());
        assert_eq!(entries[0]["cc"], Value::Null);
        assert_eq!(entries[1]["source"], folder);
        assert_eq!(entries[1]["username"], "ada");
        assert_eq!(entries[1]["mailbox"], "Mail/Local Folders/Kept");
        assert_eq!(entries[1]["cc"], json!(["team@mail.example"]));
        // Each on its own, and neither.
        let alone = MacMail
            .parse(&[SourceFile::from_bytes(folder, FOLDER.as_bytes().to_vec())])
            .unwrap();
        assert_eq!(alone.len(), 2);
        assert!(MacMail.parse(&[]).unwrap().is_empty());
        // The one parser a Mac has for the artifact is this one.
        assert_eq!(
            crate::lookup("mail_messages", Platform::Macos).map(|p| p.fields().len()),
            Some(FIELDS.len())
        );
        assert!(crate::lookup("mail_messages", Platform::Windows).is_some());
    }

    #[test]
    fn a_folder_kept_a_file_to_a_message() {
        let profile = r"C:\Users\ada\AppData\Roaming\Thunderbird\Profiles\x1y2.default";
        let folder = format!(r"{profile}\ImapMail\mail.example\INBOX");
        let (kept, gone) = ("1772615400.M1P2Q1.host.eml", "1772615460.M2P2Q2.host.eml");
        let moved = format!(
            r"{profile}\ImapMail\mail.example\INBOX.sbd\Projects\cur\1772615520.M3P2Q3.host.eml"
        );
        // Thunderbird writes its flags into the file as well; the index
        // has the file that is current as answered and labelled, and no
        // row for the other.
        let message = |subject: &str| {
            format!(
                "X-Mozilla-Status: 0001\r\nX-Mozilla-Status2: 00000000\r\n\
From: Sam <sam@mail.example>\r\nTo: ada@mail.example\r\n\
Subject: {subject}\r\nDate: Wed, 04 Mar 2026 09:10:00 +0000\r\n\r\nHello there.\r\n"
            )
        };
        let index = format!(
            "// <!-- <mdb:mork:z v=\"1.4\"/> -->\n\
< <(a=c)> // (f=iso-8859-1)\n\
  (80=ns:msg:db:row:scope:msgs:all)(88=flags)(96=ns:msg:db:table:kind:msgs)\n\
  (BF=keywords)(C4=storeToken)>\n\
<(91={kept})>\n\
{{1:^80 {{(k^96:c)(s=9)}} \n\
  [1(^88=3)(^C4^91)(^BF=work)]}}\n"
        );
        let entries = ThunderbirdMail
            .parse(&[
                SourceFile::from_bytes(
                    format!(r"{folder}\cur\{kept}"),
                    message("kept").into_bytes(),
                ),
                SourceFile::from_bytes(
                    format!(r"{folder}\cur\{gone}"),
                    message("gone").into_bytes(),
                ),
                SourceFile::from_bytes(format!("{folder}.msf"), index.into_bytes()),
                SourceFile::from_bytes(moved.clone(), message("moved").into_bytes()),
            ])
            .unwrap();
        let told: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e["mailbox"].as_str().unwrap(),
                    e["subject"].as_str().unwrap(),
                    e["read"].as_bool().unwrap(),
                    e["replied"].as_bool().unwrap(),
                    e["deleted"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            told,
            [
                ("ImapMail/mail.example/INBOX", "kept", true, true, false),
                ("ImapMail/mail.example/INBOX", "gone", true, false, true),
                // No index beside it: the flags in the file are taken.
                (
                    "ImapMail/mail.example/INBOX/Projects",
                    "moved",
                    true,
                    false,
                    false
                ),
            ]
        );
        assert_eq!(entries[0]["tags"], json!(["work"]));
        assert_eq!(entries[0]["offset"], Value::Null);
        assert_eq!(entries[0]["summary"], "Hello there.");
        assert_eq!(entries[0]["size"], message("kept").len());
        assert_eq!(entries[2]["source"], json!(moved));
        // A file of the folder's own is not taken for one that is in it.
        assert!(one_message_folder(&format!(r"{folder}\tmp\{kept}")).is_none());
        assert!(one_message_folder(&format!(r"{profile}\prefs.js")).is_none());
    }

    #[test]
    fn the_index_beside_a_folder_says_what_is_current() {
        let folder = "From - Wed Mar  4 09:10:11 2026\n\
X-Mozilla-Status: 0001\n\
Subject: kept\n\
\n\
one\n\
From - Wed Mar  4 09:10:12 2026\n\
X-Mozilla-Status: 0001\n\
Subject: removed\n\
\n\
two\n\
From - Wed Mar  4 09:10:13 2026\n\
X-Mozilla-Status: 0001\n\
Subject: answered\n\
\n\
three\n";
        let second = folder.find("From - Wed Mar  4 09:10:12").unwrap();
        let third = folder.find("From - Wed Mar  4 09:10:13").unwrap();
        // Three rows listed; then the second taken off the list, and the
        // third written afresh as replied to and labelled.
        let index = format!(
            "// <!-- <mdb:mork:z v=\"1.4\"/> -->\n\
< <(a=c)> // (f=iso-8859-1)\n\
  (80=ns:msg:db:row:scope:msgs:all)(88=flags)(96=ns:msg:db:table:kind:msgs)\n\
  (97=ns:msg:db:table:kind:thread)(BF=keywords)(C4=storeToken)(81=subject)>\n\
<(90=a \\) b $C3$A9)(96\n\
    =abc.123@sender.example)(91={second})(92={third})>\n\
{{1:^80 {{(k^96:c)(s=9)}} \n\
  [1(^88=1)(^81^90)(^C4=0)(^BF=)]\n\
  [2(^88=81)(^C4^91)]\n\
  [3(^88=81)(^C4^92)]}}\n\
{{2:^80 {{(k^97:c)(s=9)2:m }} 2 }}\n\
@$${{16{{@\n\
{{1:^80 {{(k^96:c)(s=9)}} -\n\
  [-2]}}\n\
@$$}}16}}@\n\
@$${{19{{@\n\
[-3:^80(^88=83)(^C4^92)(^BF=$label1 work)]\n\
@$$}}19}}@\n"
        );
        let path = "/home/ada/.thunderbird/x1y2.default/ImapMail/mail.example/INBOX";
        let entries = ThunderbirdMail
            .parse(&[
                SourceFile::from_bytes(path, folder.as_bytes().to_vec()),
                SourceFile::from_bytes(format!("{path}.msf"), index.into_bytes()),
            ])
            .unwrap();
        let told: Vec<_> = entries
            .iter()
            .map(|e| (e["subject"].as_str().unwrap(), &e["deleted"], &e["replied"]))
            .collect();
        assert_eq!(
            told,
            [
                ("kept", &json!(false), &json!(false)),
                ("removed", &json!(true), &json!(false)),
                ("answered", &json!(false), &json!(true)),
            ]
        );
        assert_eq!(entries[2]["tags"], json!(["$label1", "work"]));
        assert_eq!(entries[0]["tags"], Value::Null);
    }

    #[test]
    fn dates_as_mail_writes_them() {
        assert_eq!(
            mail_date("Sat, 26 Dec 2026 18:25:40 -0500"),
            Some(1_798_327_540_000)
        );
        assert_eq!(mail_date("4 Mar 26 09:10 GMT"), Some(1_772_615_400_000));
        assert_eq!(
            mail_date("Wed, 04 Mar 2026 09:10:11 +0000 (UTC)"),
            Some(1_772_615_411_000)
        );
        assert_eq!(mail_date("soon"), None);
    }
}
