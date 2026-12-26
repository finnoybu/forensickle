//! Reading a log a line at a time, whether it is compressed with gzip or
//! not, and the helpers the parsers of servers' own logs share.

use std::io::{BufRead, BufReader};

use serde_json::{json, Map, Value};

use crate::{ParseError, SourceFile};

pub(crate) type Entry = Map<String, Value>;

/// What reads one file of a log: it is given each line, and puts the
/// records those lines complete in `out`. A record can run over several
/// lines, so a line often completes the record before it.
pub(crate) trait Lines {
    fn line(&mut self, number: u64, text: &str, new: &dyn Fn(u64) -> Entry, out: &mut Vec<Entry>);
    /// The file has ended: what is still held goes to `out`.
    fn end(&mut self, out: &mut Vec<Entry>);
}

pub(crate) fn put(entry: &mut Entry, key: &str, value: impl Into<Value>) {
    entry.insert(key.into(), value.into());
}

/// Adds a line to text an entry already holds, or starts it.
pub(crate) fn add_line(entry: &mut Entry, key: &str, line: &str) {
    let joined = match entry.get(key).and_then(Value::as_str) {
        Some(held) => format!("{held}\n{line}"),
        None => line.to_string(),
    };
    put(entry, key, joined);
}

/// Files a value under `details`, where what has no column of its own is
/// kept.
pub(crate) fn detail(entry: &mut Entry, key: &str, value: impl Into<Value>) {
    let held = entry.entry("details").or_insert(Value::Null);
    if !held.is_object() {
        *held = json!({});
    }
    if let Some(map) = held.as_object_mut() {
        map.insert(key.into(), value.into());
    }
}

/// True where an entry says it could not be read.
pub(crate) fn failed(entry: &Entry) -> bool {
    entry.get("error").is_some_and(|error| !error.is_null())
}

/// `2026-12-23 10:00:00`, with `T` between or more after: where a line
/// starts with a date and a time, how long the two are with the seconds.
pub(crate) fn dated(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 19
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && matches!(bytes[10], b' ' | b'T')
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[..4].iter().all(u8::is_ascii_digit)
}

/// An address and port written as one, `192.0.2.7:4022` or
/// `[2001:db8::7]:4022`, apart.
pub(crate) fn host_port(text: &str) -> (&str, Option<u64>) {
    match text.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => (
            host.trim_start_matches('[').trim_end_matches(']'),
            port.parse().ok(),
        ),
        _ => (text, None),
    }
}

/// What is between `open` and the next `close` after it.
pub(crate) fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let rest = &text[text.find(open)? + open.len()..];
    Some(&rest[..rest.find(close)?])
}

/// Gives each line of a source to `each`, with its number from 1 and
/// without its line end, undoing gzip where the file starts as gzip
/// does. The inner error is a file that could not be read, or could be
/// read only part of the way; the outer one is what `each` returned.
pub(crate) fn each_line(
    source: &SourceFile,
    each: &mut dyn FnMut(u64, &str) -> Result<(), ParseError>,
) -> Result<Result<(), String>, ParseError> {
    let opened = match source.open() {
        Ok(opened) => opened,
        Err(why) => return Ok(Err(why.to_string())),
    };
    let mut reader = BufReader::new(opened);
    let gzip = reader
        .fill_buf()
        .map(|head| head.starts_with(&[0x1f, 0x8b]))
        .unwrap_or(false);
    let mut reader: Box<dyn BufRead + '_> = if gzip {
        Box::new(BufReader::new(flate2::read::MultiGzDecoder::new(reader)))
    } else {
        Box::new(reader)
    };
    let mut raw = Vec::new();
    let mut number = 0u64;
    loop {
        raw.clear();
        match reader.read_until(b'\n', &mut raw) {
            Ok(0) => return Ok(Ok(())),
            Ok(_) => {}
            Err(why) => return Ok(Err(why.to_string())),
        }
        number += 1;
        let text = String::from_utf8_lossy(&raw);
        each(number, text.trim_end_matches(['\n', '\r']))?;
    }
}

/// Reads one log file with `reader`, giving each record to `sink`.
/// Returns how many records there were and how many of them could not
/// be read. A file that cannot be read gives an entry made by `new`
/// that says so.
pub(crate) fn read_log(
    source: &SourceFile,
    reader: &mut dyn Lines,
    new: &dyn Fn(u64) -> Entry,
    sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
) -> Result<(u64, u64), ParseError> {
    let mut out = Vec::new();
    let (mut records, mut unread) = (0u64, 0u64);
    let mut give = |out: &mut Vec<Entry>| -> Result<(), ParseError> {
        for entry in out.drain(..) {
            records += 1;
            if failed(&entry) {
                unread += 1;
            }
            sink(Value::Object(entry))?;
        }
        Ok(())
    };
    let read = each_line(source, &mut |number, text| {
        if text.trim().is_empty() {
            return Ok(());
        }
        reader.line(number, text, new, &mut out);
        give(&mut out)
    })?;
    reader.end(&mut out);
    give(&mut out)?;
    if let Err(why) = read {
        let mut entry = new(0);
        put(&mut entry, "line", Value::Null);
        put(&mut entry, "error", why);
        out.push(entry);
        give(&mut out)?;
    }
    Ok((records, unread))
}

/// The error a line in no form read here is given.
pub(crate) const NO_FORM: &str = "the line is in no form read here";

/// What the readers below all do with a record they hold when the next
/// one starts.
pub(crate) fn flush(pending: &mut Option<Entry>, out: &mut Vec<Entry>) {
    if let Some(entry) = pending.take() {
        out.push(entry);
    }
}
