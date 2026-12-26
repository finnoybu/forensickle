//! A browser's cache: the pages, pictures, scripts and downloads it kept
//! so as not to fetch them again, each with its address, when it was
//! fetched and what the server answered. It outlasts the history: clearing
//! the one does not have to clear the other.
//!
//! What is here reads one cached thing from the bytes of its file. The
//! files are found by the collector of `browser_cache`, which reads them
//! where they are: there are thousands, and they hold the pages and
//! pictures themselves, so they are not copied into a package.
//!
//! **Chrome, Edge, Brave, Opera and others** (Chromium), on macOS and
//! Linux, keep each thing in a file named for a hash of its key, with `_0`
//! after it (the "simple" cache). Little-endian:
//!
//!   24 bytes: a mark, the version, how long the key is, a hash of it
//!   the key
//!   the body, as it was received (it may still be compressed)
//!   24 bytes that end the body
//!   what is known of the answer, as Chromium writes its own records: a
//!   length, flags, when it was asked for and answered, the headers, the
//!   certificates, the server's address
//!   the SHA-256 of the key, if a flag says so
//!   24 bytes that end the file: a mark, flags, a checksum, and how long
//!   what is known of the answer is
//!
//! A thing fetched in pieces (a film played from the middle) has its
//! pieces in a second file, with `_s` after the name. When each was last
//! used is in an index for the whole cache, `index-dir/the-real-index`.
//!
//! The key is `<credentials>/<upload>/<address>`, or with `_dk_` before
//! the address the site in the address bar, the site of the frame, and the
//! address, with spaces between: a thing is kept apart for each site it was
//! used on. So the key says on which site something was seen.
//!
//! **Firefox** keeps each in a file under `cache2/entries`. The body comes
//! first; what is known of it is at the end, big-endian:
//!
//!   a checksum, then two bytes for each 256 KB of the body
//!   the version, how often it was fetched, when last, when it was stored,
//!   a number for how it is used, when it is out of date, how long the key
//!   is, and flags
//!   the key, then names and values, each ending in a zero: among them the
//!   server's answer and how it was asked for
//!   from version 4 the version again, then how long the body is
//!
//! **On Windows** Chromium keeps its cache the older way, in blocks: an
//! `index` that is a table of addresses, files of blocks of one size each
//! (`data_0` to `data_3`, and more as they fill) and a file apiece for
//! what is too large for a block (`f_000001`). An address names a file
//! and a block in it, or one of the files apiece. Each thing has a record
//! of 256 bytes with its key and the address of each of its streams: the
//! first is what is known of the answer, in the form given above, the
//! second the body. A thing fetched in pieces has a record for each piece,
//! whose key begins `Range_`. A full cache drops what it holds of a thing
//! and keeps its record, which is then given with its address and when it
//! was last used and nothing else. See [`chromium_blocks`].
//!
//! The layouts are as the browsers' own source has them. The first two
//! were checked against the caches of a Mac, and the blocks against the
//! caches of Chrome, Edge, Brave and Opera on Windows 11.

use serde_json::{json, Map, Value};

use crate::browser::chromium_time;

/// The fields the bytes of a cached thing give, in order.
pub const CACHE_FIELDS: [&str; 24] = [
    "url",
    "top_site",
    "frame_site",
    "method",
    "status",
    "content_type",
    "content_encoding",
    "content_length",
    "body_size",
    "body_sha256",
    "in_pieces",
    "recompressed",
    "request_time",
    "response_time",
    "last_used",
    "entry_modified",
    "expiry_time",
    "fetch_count",
    "server_date",
    "last_modified",
    "server_address",
    "server_port",
    "response_headers",
    "cache_key",
];

const BEGINS: u64 = 0xfcfb_6d1b_a772_5c30;
const ENDS: u64 = 0xf4fa_6f45_970d_41d8;
const PIECE: u64 = 0xeb97_bf01_6553_676b;
const INDEX: u64 = 0x656e_7465_7220_796f;

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?))
}

fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    let raw = bytes.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(raw.try_into().ok()?))
}

/// Chromium's own record format: values one after another, each beginning
/// at a multiple of four.
struct Record<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Record<'a> {
    fn number(&mut self) -> Option<u32> {
        let value = le32(self.bytes, self.at)?;
        self.at += 4;
        Some(value)
    }

    fn long(&mut self) -> Option<i64> {
        let value = le64(self.bytes, self.at)?;
        self.at += 8;
        Some(value as i64)
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(length)?;
        let value = self.bytes.get(self.at..end)?;
        self.at = end.checked_next_multiple_of(4)?;
        Some(value)
    }

    fn text(&mut self) -> Option<&'a [u8]> {
        let length = self.number()? as usize;
        self.take(length)
    }
}

fn blank() -> Map<String, Value> {
    CACHE_FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A date as a server writes it (`Fri, 01 Mar 2024 00:00:00 GMT`, or with
/// `01-Mar-2024` as it was once done), in milliseconds since 1970.
fn server_time(text: &str) -> Option<i64> {
    let mut parts = text.split_once(", ")?.1.split([' ', '-']);
    let day: i64 = parts.next()?.parse().ok()?;
    let month = parts.next()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|name| *name == month)? as i64
        + 1;
    let year: i64 = parts.next()?.parse().ok()?;
    let mut clock = parts.next()?.split(':').map(|part| part.parse::<i64>());
    let mut next = || clock.next()?.ok();
    let (hour, minute, second) = (next()?, next()?, next()?);
    let sane = (1601..=9999).contains(&year)
        && (1..=31).contains(&day)
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..=60).contains(&second);
    if !sane || parts.next() != Some("GMT") {
        return None;
    }
    // Days since 1970, with the year begun in March.
    let year = if month <= 2 { year - 1 } else { year };
    let (era, of_era) = (year.div_euclid(400), year.rem_euclid(400));
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000)
}

/// What the server answered: the line with the status, then its headers.
fn answer<'a>(entry: &mut Map<String, Value>, mut lines: impl Iterator<Item = &'a [u8]>) {
    let status = lines.next().map(text).unwrap_or_default();
    let code = status.split(' ').nth(1).and_then(|s| s.parse::<u16>().ok());
    entry.insert("status".into(), json!(code));
    let mut headers = Vec::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let line = text(line);
        let (name, value) = line.split_once(':').unwrap_or((&line, ""));
        let value = value.trim();
        let name = name.trim().to_ascii_lowercase();
        // A cookie signs its holder in. The browsers do not keep one here;
        // where something has, it is said to be there and not given.
        if name == "set-cookie" {
            headers.push(format!("{name}: (not given)"));
            continue;
        }
        let field = match name.as_str() {
            "content-type" => Some(("content_type", json!(value))),
            "content-encoding" => Some(("content_encoding", json!(value))),
            "content-length" => Some(("content_length", json!(value.parse::<u64>().ok()))),
            "date" => Some(("server_date", json!(server_time(value)))),
            "last-modified" => Some(("last_modified", json!(server_time(value)))),
            _ => None,
        };
        if let Some((field, value)) = field {
            entry.insert(field.into(), value);
        }
        headers.push(format!("{name}: {value}"));
    }
    entry.insert("response_headers".into(), json!(headers));
}

fn body(entry: &mut Map<String, Value>, bytes: &[u8]) {
    use sha2::Digest;
    entry.insert("body_size".into(), json!(bytes.len()));
    if !bytes.is_empty() {
        let digest = sha2::Sha256::digest(bytes);
        let digest = forensickle_core::hash::hex(&digest);
        entry.insert("body_sha256".into(), json!(digest));
    }
}

/// The address in a Chromium key, and the sites before it.
fn chromium_key(entry: &mut Map<String, Value>, key: &str) {
    entry.insert("cache_key".into(), json!(key));
    let mut parts = key.splitn(3, '/');
    let (credentials, upload, rest) = (parts.next(), parts.next(), parts.next());
    let is_number = |part: Option<&str>| {
        part.is_some_and(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
    };
    // Older versions put nothing, or the one number, before the address.
    let rest = match rest {
        Some(rest) if is_number(credentials) && is_number(upload) => {
            if upload != Some("0") {
                // Kept apart by what was sent, which only a form has.
                entry.insert("method".into(), json!("POST"));
            }
            rest
        }
        _ if is_number(credentials) => key.split_once('/').map_or(key, |(_, rest)| rest),
        _ => key,
    };
    let Some(sites) = rest.strip_prefix("_dk_") else {
        entry.insert("url".into(), json!(rest));
        return;
    };
    let sites = sites.strip_prefix("s_").unwrap_or(sites);
    let sites = sites.strip_prefix("cn_").unwrap_or(sites);
    let (sites, url) = sites.rsplit_once(' ').unwrap_or(("", sites));
    entry.insert("url".into(), json!(url));
    let mut sites = sites.split(' ').filter(|site| !site.is_empty());
    entry.insert("top_site".into(), json!(sites.next()));
    entry.insert("frame_site".into(), json!(sites.next()));
}

/// What is known of the answer, of a Chromium entry.
fn chromium_answer(entry: &mut Map<String, Value>, bytes: &[u8]) -> Option<()> {
    let length = le32(bytes, 0)? as usize;
    let mut record = Record {
        bytes: bytes.get(4..4usize.checked_add(length)?)?,
        at: 0,
    };
    let flags = record.number()?;
    let more = if flags & (1 << 31) != 0 {
        record.number()?
    } else {
        0
    };
    let asked = record.long()?;
    let answered = record.long()?;
    entry.insert("request_time".into(), json!(chromium_time(Some(asked))));
    entry.insert("response_time".into(), json!(chromium_time(Some(answered))));
    if more & (1 << 2) != 0 {
        // When it was first answered, before it was last asked whether it
        // had changed: the body is from then.
        record.long()?;
    }
    if more & (1 << 4) != 0 {
        entry.insert("recompressed".into(), json!(true));
    }
    answer(entry, record.text()?.split(|&c| c == 0));
    // Passed over to reach the server's address: the certificates, and
    // numbers about the connection.
    if flags & (1 << 8) != 0 {
        for _ in 0..record.number()?.min(64) {
            record.text()?;
        }
    }
    for flag in [10, 9, 16] {
        if flags & (1 << flag) != 0 {
            record.number()?;
        }
    }
    if flags & (1 << 20) != 0 {
        // Certificate timestamps, no longer written, whose length is not
        // given: nothing after them can be found.
        return Some(());
    }
    if flags & (1 << 11) != 0 {
        // A hash of the headers that the answer depended on: which kind it
        // is and then 32 bytes or 16, or from older versions just the 16.
        let from = record.at;
        let length = match record.number()? {
            1 => 32,
            0 => 16,
            _ => {
                record.at = from;
                16
            }
        };
        record.take(length)?;
    }
    let address = record.text()?;
    if !address.is_empty() {
        let port = record.take(2)?;
        let address = text(address);
        let plain = address.trim_matches(['[', ']']);
        plain.parse::<std::net::IpAddr>().ok()?;
        entry.insert("server_address".into(), json!(plain));
        entry.insert(
            "server_port".into(),
            json!(u16::from_le_bytes([port[0], port[1]])),
        );
    }
    Some(())
}

/// A thing in a Chromium cache, from the file that ends `_0`. Where the
/// file cannot be read to its end, what was read of it is given with why.
pub fn chromium_entry(bytes: &[u8]) -> (Map<String, Value>, Option<String>) {
    let mut entry = blank();
    if le64(bytes, 0) != Some(BEGINS) {
        return (entry, Some("not an entry of a browser's cache".into()));
    }
    let key = le32(bytes, 12)
        .and_then(|length| 24usize.checked_add(length as usize))
        .and_then(|end| Some((bytes.get(24..end)?, end)));
    let Some((key, start)) = key else {
        return (entry, Some("the entry is cut short".into()));
    };
    chromium_key(&mut entry, &text(key));
    let unfinished = "the entry was not finished, or is damaged";
    // From the end back: the mark, the hash of the key, what is known of
    // the answer, the mark that ends the body.
    let read = (|| {
        let end = bytes.len().checked_sub(24)?;
        if le64(bytes, end)? != ENDS {
            return None;
        }
        let hash = if le32(bytes, end + 8)? & 2 != 0 {
            32
        } else {
            0
        };
        let answer_end = end.checked_sub(hash)?;
        let answer_start = answer_end.checked_sub(le32(bytes, end + 16)? as usize)?;
        let body_end = answer_start.checked_sub(24)?;
        if le64(bytes, body_end)? != ENDS {
            return None;
        }
        Some((
            bytes.get(start..body_end)?,
            bytes.get(answer_start..answer_end)?,
        ))
    })();
    let Some((held, answer)) = read else {
        return (entry, Some(unfinished.into()));
    };
    body(&mut entry, held);
    let error = chromium_answer(&mut entry, answer)
        .is_none()
        .then(|| "what is known of the answer could not be read to its end".to_string());
    (entry, error)
}

/// How many bytes the file of a Chromium entry that was fetched in pieces
/// holds of it. `None` if it is not such a file.
pub fn chromium_pieces(bytes: &[u8]) -> Option<u64> {
    if le64(bytes, 0)? != BEGINS {
        return None;
    }
    let mut at = 24usize.checked_add(le32(bytes, 12)? as usize)?;
    let mut held = 0u64;
    while le64(bytes, at) == Some(PIECE) {
        let length = le64(bytes, at + 16)?;
        held = held.checked_add(length)?;
        at = at.checked_add(32)?.checked_add(length.try_into().ok()?)?;
    }
    Some(held)
}

/// When each thing in a Chromium cache was last used, by the name its
/// files begin with, from the cache's index.
pub fn chromium_index(bytes: &[u8]) -> Option<Vec<(String, i64)>> {
    if le64(bytes, 8)? != INDEX {
        return None;
    }
    let count = usize::try_from(le64(bytes, 20)?).ok()?;
    // The mark, the version, the count, the size of the cache and why the
    // index was written, after eight bytes for the record itself.
    let entries = bytes.get(40..)?;
    if count > entries.len() / 24 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for entry in entries.chunks_exact(24).take(count) {
        let time = chromium_time(Some(le64(entry, 8)? as i64));
        if let Some(time) = time {
            out.push((format!("{:016x}", le64(entry, 0)?), time));
        }
    }
    Some(out)
}

// ------------------------------------------------- Chromium, in blocks

/// The mark an older Chromium cache's `index` begins with, and how far
/// into the file its table of addresses is.
const BLOCK_INDEX: u32 = 0xc103_cac3;
const BLOCK_TABLE: usize = 368;
/// Where the blocks of a `data_` file begin.
const BLOCK_DATA: usize = 8192;
/// The most entries read from one cache: far more than a browser keeps.
const BLOCK_MOST: usize = 4_000_000;

/// Where an address of an older Chromium cache points: a run of blocks in
/// a `data_` file, or a file of its own.
enum Place {
    Blocks {
        file: String,
        at: usize,
        length: usize,
    },
    Own(String),
}

fn place(address: u32) -> Option<Place> {
    if address & 0x8000_0000 == 0 {
        return None;
    }
    let size = match (address >> 28) & 7 {
        0 => return Some(Place::Own(format!("f_{:06x}", address & 0x0fff_ffff))),
        1 => 36,
        2 => 256,
        3 => 1024,
        4 => 4096,
        _ => return None,
    };
    let blocks = ((address >> 24) & 3) as usize + 1;
    Some(Place::Blocks {
        file: format!("data_{}", (address >> 16) & 0xff),
        at: BLOCK_DATA + (address & 0xffff) as usize * size,
        length: blocks * size,
    })
}

/// The files of one cache, each read once where it is a `data_` file.
struct Blocks<'a> {
    read: &'a mut dyn FnMut(&str) -> Option<Vec<u8>>,
    held: std::collections::HashMap<String, Option<Vec<u8>>>,
}

impl Blocks<'_> {
    /// What is at an address, and the file it is in: all of it, or its
    /// first `length` bytes.
    fn at(&mut self, address: u32, length: Option<usize>) -> Option<(Vec<u8>, String)> {
        match place(address)? {
            Place::Own(file) => {
                let mut bytes = (self.read)(&file)?;
                if let Some(length) = length {
                    if bytes.len() < length {
                        return None;
                    }
                    bytes.truncate(length);
                }
                Some((bytes, file))
            }
            Place::Blocks {
                file,
                at,
                length: whole,
            } => {
                let read = &mut self.read;
                let data = self
                    .held
                    .entry(file.clone())
                    .or_insert_with(|| read(&file))
                    .as_ref()?;
                let length = length.unwrap_or(whole);
                if length > whole {
                    return None;
                }
                Some((data.get(at..at.checked_add(length)?)?.to_vec(), file))
            }
        }
    }
}

/// What one record of an older Chromium cache says of itself.
struct BlockRecord {
    next: u32,
    used: u32,
    key: String,
    sizes: [usize; 2],
    places: [u32; 2],
    flags: u32,
    /// 1 where the browser has dropped what it held and kept the record.
    state: u32,
    file: String,
}

fn block_record(blocks: &mut Blocks<'_>, address: u32) -> Option<BlockRecord> {
    // A record is in the file of 256-byte blocks, or of 1024.
    if !matches!((address >> 28) & 7, 2 | 3) {
        return None;
    }
    let (bytes, file) = blocks.at(address, None)?;
    let length = usize::try_from(le32(&bytes, 32)? as i32).ok()?;
    let long = le32(&bytes, 36)?;
    let key = if long != 0 {
        if length > 4 * 1024 * 1024 {
            return None;
        }
        blocks.at(long, Some(length))?.0
    } else {
        bytes.get(96..96usize.checked_add(length)?)?.to_vec()
    };
    let size = |at: usize| Some(usize::try_from(le32(&bytes, at)? as i32).unwrap_or(0));
    Some(BlockRecord {
        next: le32(&bytes, 4)?,
        used: le32(&bytes, 8)?,
        key: text(&key),
        sizes: [size(40)?, size(44)?],
        places: [le32(&bytes, 56)?, le32(&bytes, 60)?],
        flags: le32(&bytes, 72)?,
        state: le32(&bytes, 20)?,
        file,
    })
}

/// The thing a piece of something fetched in pieces is a piece of: its
/// key is `Range_`, the key of the whole, and two numbers.
fn piece_of(key: &str) -> Option<&str> {
    let mut parts = key.strip_prefix("Range_")?.rsplitn(3, ':');
    let (_, _, whole) = (parts.next()?, parts.next()?, parts.next()?);
    Some(whole)
}

/// Every thing in a Chromium cache of the older kind, which Chromium
/// still keeps on Windows: an `index`, files of blocks (`data_0` to
/// `data_3`) and a file apiece for what is too large for a block
/// (`f_000001`). `read` gives a file of the cache whole, by its name.
/// `each` is given each thing, why it could not all be read, and the name
/// of the file it is in: the file of its body where that has one of its
/// own, and otherwise the file of blocks its record is in.
///
/// The `index` holds a table of addresses. Each leads to a record of 256
/// bytes (little-endian): a hash, the address of the next record that
/// shares the table's place, the address of when it was last used, the
/// state (1 for a thing the browser dropped to make room, whose record it
/// keeps), the length of the key and where it is if it is long, the length
/// and the address of each of four streams, flags, and the key. The first stream
/// is what is known of the answer, as the newer cache keeps it; the
/// second is the body.
pub fn chromium_blocks<E>(
    read: &mut dyn FnMut(&str) -> Option<Vec<u8>>,
    each: &mut dyn FnMut(Map<String, Value>, Option<String>, &str) -> Result<(), E>,
) -> Result<Result<(), String>, E> {
    let Some(index) = read("index") else {
        return Ok(Err("the cache's index could not be read".into()));
    };
    if le32(&index, 0) != Some(BLOCK_INDEX) {
        return Ok(Err("the cache's index is not one a browser wrote".into()));
    }
    let table = index.get(BLOCK_TABLE..).unwrap_or_default();
    let mut blocks = Blocks {
        read,
        held: std::collections::HashMap::new(),
    };
    // Every record, by following each place of the table to its end.
    let mut records = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut pieces: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for slot in table.chunks_exact(4) {
        let mut address = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]);
        while address != 0 && seen.len() < BLOCK_MOST && seen.insert(address) {
            let Some(record) = block_record(&mut blocks, address) else {
                break;
            };
            address = record.next;
            // A piece is counted for the thing it is a piece of.
            if record.flags & 2 != 0 {
                if let Some(whole) = piece_of(&record.key) {
                    *pieces.entry(whole.to_string()).or_default() += record.sizes[1] as u64;
                }
                continue;
            }
            records.push(record);
        }
    }
    for record in records {
        let mut entry = blank();
        let mut error = None;
        chromium_key(&mut entry, &record.key);
        if let Some((times, _)) = blocks.at(record.used, Some(16)) {
            // A time that is not of this century was never written.
            let time = |at: usize| {
                chromium_time(le64(&times, at).map(|time| time as i64))
                    .filter(|time| (946_684_800_000..4_102_444_800_000).contains(time))
            };
            entry.insert("last_used".into(), json!(time(0)));
            entry.insert("entry_modified".into(), json!(time(8)));
        }
        let mut file = record.file.clone();
        if record.flags & 1 != 0 {
            entry.insert("in_pieces".into(), json!(true));
            entry.insert(
                "body_size".into(),
                json!(pieces.get(&record.key).copied().unwrap_or(0)),
            );
        } else if record.sizes[1] == 0 {
            entry.insert("body_size".into(), json!(0));
        } else {
            match blocks.at(record.places[1], Some(record.sizes[1])) {
                Some((held, in_file)) => {
                    body(&mut entry, &held);
                    if in_file.starts_with("f_") {
                        file = in_file;
                    }
                }
                None => {
                    entry.insert("body_size".into(), json!(record.sizes[1]));
                    error = Some("the body could not be read".to_string());
                }
            }
        }
        let answer = match record.sizes[0] {
            0 => None,
            size => blocks.at(record.places[0], Some(size)),
        };
        match answer {
            Some((answer, _)) => {
                if chromium_answer(&mut entry, &answer).is_none() && error.is_none() {
                    error = Some("what is known of the answer could not be read to its end".into());
                }
            }
            // A full cache drops what it holds of a thing to make room and
            // keeps the record, to know the thing if it is fetched again.
            None if record.state == 1 => {
                error = Some(
                    "the browser dropped this to make room: its address and when it was last \
                     used are all that is left"
                        .into(),
                );
            }
            None if error.is_none() => {
                error = Some("what is known of the answer is not there".into());
            }
            None => {}
        }
        each(entry, error, &file)?;
    }
    Ok(Ok(()))
}

/// Whether a file is the `index` of a Chromium cache of the older kind.
pub fn is_chromium_block_index(bytes: &[u8]) -> bool {
    le32(bytes, 0) == Some(BLOCK_INDEX)
}

/// `%xx` undone.
fn unescaped(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let pair = bytes
            .get(at + 1..at + 3)
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match (bytes[at], pair) {
            (b'%', Some(byte)) => {
                out.push(byte);
                at += 3;
            }
            (byte, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The address in a Firefox key, after marks that each end in a comma and
/// a colon, and the site it is kept apart for.
fn firefox_key(entry: &mut Map<String, Value>, key: &str) {
    entry.insert("cache_key".into(), json!(key));
    // The marks are escaped, so the first colon ends them.
    let (marks, url) = key.split_once(':').unwrap_or(("", key));
    entry.insert("url".into(), json!(url));
    // Kept as `(https,example.com)`, with a port after it where it is not
    // the usual one.
    let site = marks
        .split(',')
        .find_map(|mark| mark.strip_prefix("O^"))
        .and_then(|origin| {
            origin
                .split('&')
                .find_map(|part| part.strip_prefix("partitionKey="))
        })
        .map(unescaped);
    if let Some(site) = site {
        let parts: Vec<&str> = site
            .trim_start_matches('(')
            .trim_end_matches(')')
            .split(',')
            .collect();
        let said = match parts.as_slice() {
            [scheme, host, port, ..] if port.bytes().all(|c| c.is_ascii_digit()) => {
                format!("{scheme}://{host}:{port}")
            }
            [scheme, host, ..] => format!("{scheme}://{host}"),
            _ => site.clone(),
        };
        entry.insert("top_site".into(), json!(said));
    }
}

/// A thing in a Firefox cache, from its file.
pub fn firefox_entry(bytes: &[u8]) -> (Map<String, Value>, Option<String>) {
    let mut entry = blank();
    let damaged = || Some("the entry was not finished, or is damaged".to_string());
    let Some(last) = bytes.len().checked_sub(4) else {
        return (entry, damaged());
    };
    let word = be32(bytes, last).unwrap_or_default();
    // From version 4 the version is said before the length.
    let (tail, length) = match last.checked_sub(4) {
        Some(at) if be32(bytes, at) == Some(4) => {
            if word & 0x8000_0000 != 0 {
                return (
                    entry,
                    Some("the entry is encrypted by the browser and cannot be read".into()),
                );
            }
            (at, word as usize)
        }
        _ => (last, word as usize),
    };
    // A checksum, then one of two bytes for each part of the body.
    let Some(header) = (length <= tail)
        .then(|| length + 4 + length.div_ceil(256 * 1024) * 2)
        .filter(|header| header + 28 <= tail)
    else {
        return (entry, damaged());
    };
    let number = |n: usize| be32(bytes, header + n * 4).unwrap_or_default();
    let version = number(0);
    if !(1..=4).contains(&version) {
        return (
            entry,
            Some(format!(
                "the entry is of a version that is not known ({version})"
            )),
        );
    }
    let start = header + if version == 1 { 28 } else { 32 };
    let key = start
        .checked_add(number(6) as usize)
        .filter(|end| *end < tail)
        .and_then(|end| Some((bytes.get(start..end)?, bytes.get(end + 1..tail)?)));
    let Some((key, values)) = key else {
        return (entry, damaged());
    };
    let seconds = |n: usize| match number(n) {
        // No time, and one that never comes.
        0 | u32::MAX => Value::Null,
        time => json!(i64::from(time) * 1000),
    };
    entry.insert("fetch_count".into(), json!(number(1)));
    entry.insert("last_used".into(), seconds(2));
    entry.insert("entry_modified".into(), seconds(3));
    entry.insert("expiry_time".into(), seconds(5));
    firefox_key(&mut entry, &text(key));
    body(&mut entry, &bytes[..length]);
    let mut values = values.split(|&c| c == 0);
    while let (Some(name), Some(value)) = (values.next(), values.next()) {
        match name {
            b"request-method" => {
                entry.insert("method".into(), json!(text(value)));
            }
            b"response-head" => answer(
                &mut entry,
                value
                    .split(|&c| c == b'\n')
                    .map(|line| line.strip_suffix(b"\r").unwrap_or(line)),
            ),
            b"peer-ip-address" => {
                entry.insert("server_address".into(), json!(text(value)));
            }
            b"peer-port" => {
                entry.insert("server_port".into(), json!(text(value).parse::<u16>().ok()));
            }
            _ => {}
        }
    }
    (entry, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: i64 = 1_709_251_200_000;
    const HEADERS: &str = "HTTP/1.1 200\0Content-Type: text/html\0content-length:4\0\
                           date: Fri, 01 Mar 2024 00:00:00 GMT\0set-cookie: id=made-up\0\0";

    /// As a newer version writes it, with the key's hash, or an older one.
    fn chromium(key: &str, held: &[u8], newer: bool) -> Vec<u8> {
        let record = answer_record(newer);

        let mut out = BEGINS.to_le_bytes().to_vec();
        out.extend(5u32.to_le_bytes());
        out.extend((key.len() as u32).to_le_bytes());
        out.extend([0; 8]);
        out.extend(key.as_bytes());
        out.extend(held);
        let end = |out: &mut Vec<u8>, flags: u32, size: usize| {
            out.extend(ENDS.to_le_bytes());
            out.extend(flags.to_le_bytes());
            out.extend([0; 4]);
            out.extend((size as u32).to_le_bytes());
            out.extend([0; 4]);
        };
        end(&mut out, 1, 0);
        out.extend((record.len() as u32).to_le_bytes());
        out.extend(&record);
        if newer {
            out.extend([9; 32]);
        }
        end(&mut out, if newer { 3 } else { 1 }, record.len() + 4);
        out
    }

    /// What is known of an answer, as Chromium writes it.
    fn answer_record(newer: bool) -> Vec<u8> {
        let mut record = Vec::new();
        let put = |record: &mut Vec<u8>, bytes: &[u8]| {
            record.extend((bytes.len() as u32).to_le_bytes());
            record.extend(bytes);
            record.resize(record.len().next_multiple_of(4), 0);
        };
        let micros = |ms: i64| ((ms + 11_644_473_600_000) * 1000).to_le_bytes();
        let flags = 3u32 | 1 << 8 | 1 << 10 | 1 << 11 | 1 << 16 | 1 << 31;
        record.extend(flags.to_le_bytes());
        record.extend((1u32 << 2).to_le_bytes());
        record.extend(micros(MARCH));
        record.extend(micros(MARCH + 250));
        record.extend(micros(MARCH));
        put(&mut record, HEADERS.as_bytes());
        record.extend(2u32.to_le_bytes());
        put(&mut record, b"a certificate");
        put(&mut record, b"another");
        record.extend([0; 8]);
        if newer {
            record.extend(1u32.to_le_bytes());
            record.extend([7; 32]);
        } else {
            record.extend([7; 16]);
        }
        put(&mut record, b"192.0.2.7");
        record.extend([0xbb, 0x01, 0, 0]);
        record
    }

    #[test]
    fn a_chromium_entry_gives_its_address_its_site_and_the_answer() {
        for newer in [true, false] {
            let file = chromium(
                "1/0/_dk_s_https://example.com https://example.org https://cdn.example.net/a?b=1",
                b"body",
                newer,
            );
            let (entry, error) = chromium_entry(&file);
            assert_eq!(error, None);
            assert_eq!(entry["url"], "https://cdn.example.net/a?b=1");
            assert_eq!(entry["top_site"], "https://example.com");
            assert_eq!(entry["frame_site"], "https://example.org");
            assert_eq!(entry["status"], 200);
            assert_eq!(entry["content_type"], "text/html");
            assert_eq!(entry["content_length"], 4);
            assert_eq!(entry["body_size"], 4);
            assert_eq!(
                entry["body_sha256"],
                "230d8358dc8e8890b4c58deeb62912ee2f20357ae92a5cc861b98e68fe31acb5"
            );
            assert_eq!(entry["request_time"], MARCH);
            assert_eq!(entry["response_time"], MARCH + 250);
            assert_eq!(entry["server_date"], MARCH);
            assert_eq!(entry["server_address"], "192.0.2.7");
            assert_eq!(entry["server_port"], 443);
            // A cookie is said to be there, and is not given.
            let headers = entry["response_headers"].to_string();
            assert!(headers.contains("set-cookie: (not given)") && !headers.contains("made-up"));
        }
        // Kept for a form, and from before sites were kept apart.
        let (entry, _) = chromium_entry(&chromium("1/77/https://example.com/send", b"", true));
        assert_eq!(entry["url"], "https://example.com/send");
        assert_eq!(entry["method"], "POST");
        assert_eq!(entry["top_site"], Value::Null);
        assert_eq!(entry["body_sha256"], Value::Null);
        let (entry, _) = chromium_entry(&chromium("https://example.com/a/b", b"", true));
        assert_eq!(entry["url"], "https://example.com/a/b");
    }

    #[test]
    fn an_entry_cut_short_anywhere_gives_what_there_is_and_why() {
        let whole = chromium("1/0/https://example.com/", b"body", true);
        for length in 0..whole.len() {
            let (entry, error) = chromium_entry(&whole[..length]);
            assert!(error.is_some(), "{length}");
            if length >= 24 + 24 {
                assert_eq!(entry["url"], "https://example.com/");
            }
        }
        let whole = firefox(4, "a,:https://example.com/", b"body");
        for length in 0..whole.len() {
            let _ = firefox_entry(&whole[..length]);
        }
        assert!(firefox_entry(b"").1.is_some());
    }

    #[test]
    fn the_pieces_and_the_index_are_read() {
        let mut file = BEGINS.to_le_bytes().to_vec();
        file.extend(9u32.to_le_bytes());
        file.extend(3u32.to_le_bytes());
        file.extend([0; 8]);
        file.extend(b"key");
        for length in [5u64, 2] {
            file.extend(PIECE.to_le_bytes());
            file.extend(0u64.to_le_bytes());
            file.extend(length.to_le_bytes());
            file.extend([0; 8]);
            file.extend(vec![1; length as usize]);
        }
        assert_eq!(chromium_pieces(&file), Some(7));
        assert_eq!(chromium_pieces(b"something else"), None);

        let mut index = vec![0; 8];
        index.extend(INDEX.to_le_bytes());
        index.extend(9u32.to_le_bytes());
        index.extend(1u64.to_le_bytes());
        index.extend([0; 12]);
        index.extend(0x00ab_u64.to_le_bytes());
        index.extend(((MARCH + 11_644_473_600_000) * 1000).to_le_bytes());
        index.extend(0u64.to_le_bytes());
        assert_eq!(
            chromium_index(&index),
            Some(vec![("00000000000000ab".to_string(), MARCH)])
        );
        // One that says it has more than it could is not read.
        index[20] = 200;
        assert_eq!(chromium_index(&index), None);
    }

    fn firefox(version: u32, key: &str, held: &[u8]) -> Vec<u8> {
        let mut out = held.to_vec();
        out.extend([0; 4]);
        out.resize(out.len() + held.len().div_ceil(256 * 1024) * 2, 0);
        let seconds = (MARCH / 1000) as u32;
        for number in [
            version,
            3,
            seconds,
            seconds - 60,
            0,
            u32::MAX,
            key.len() as u32,
        ] {
            out.extend(number.to_be_bytes());
        }
        if version > 1 {
            out.extend([0; 4]);
        }
        out.extend(key.as_bytes());
        out.push(0);
        for (name, value) in [
            ("request-method", "GET"),
            (
                "response-head",
                "HTTP/2 404 \r\ncontent-type: image/png\r\n\
                 last-modified: Fri, 01 Mar 2024 00:00:00 GMT\r\n",
            ),
            ("peer-ip-address", "2001:db8::1"),
            ("peer-port", "443"),
        ] {
            out.extend(name.as_bytes());
            out.push(0);
            out.extend(value.as_bytes());
            out.push(0);
        }
        if version == 4 {
            out.extend(4u32.to_be_bytes());
        }
        out.extend((held.len() as u32).to_be_bytes());
        out
    }

    #[test]
    fn a_firefox_entry_is_read_in_each_version() {
        let key = "O^userContextId=5&partitionKey=%28https%2Cexample.com%29,a,:https://cdn.example.net/x:y";
        // One body is longer than the part a checksum is for.
        for (version, size) in [(1, 4), (2, 4), (3, 300_000), (4, 300_000)] {
            let (entry, error) = firefox_entry(&firefox(version, key, &vec![b'x'; size]));
            assert_eq!(error, None, "version {version}");
            assert_eq!(entry["url"], "https://cdn.example.net/x:y");
            assert_eq!(entry["top_site"], "https://example.com");
            assert_eq!(entry["method"], "GET");
            assert_eq!(entry["status"], 404);
            assert_eq!(entry["content_type"], "image/png");
            assert_eq!(entry["body_size"], size);
            assert_eq!(entry["fetch_count"], 3);
            assert_eq!(entry["last_used"], MARCH);
            assert_eq!(entry["entry_modified"], MARCH - 60_000);
            assert_eq!(entry["expiry_time"], Value::Null);
            assert_eq!(entry["last_modified"], MARCH);
            assert_eq!(entry["server_address"], "2001:db8::1");
            assert_eq!(entry["server_port"], 443);
        }
        let mut locked = firefox(4, key, b"body");
        let last = locked.len() - 4;
        locked[last] |= 0x80;
        assert!(firefox_entry(&locked).1.unwrap().contains("encrypted"));
    }

    #[test]
    fn a_servers_date_is_read_and_anything_else_is_none() {
        assert_eq!(server_time("Fri, 01 Mar 2024 00:00:00 GMT"), Some(MARCH));
        assert_eq!(
            server_time("Thu, 29 Feb 2024 23:59:59 GMT"),
            Some(MARCH - 1000)
        );
        assert_eq!(server_time("Friday, 01-Mar-2024 00:00:00 GMT"), Some(MARCH));
        assert_eq!(server_time("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        for other in [
            "",
            "-1",
            "Fri, 01 Mar 2024",
            "Fri, 99 Mar 2024 00:00:00 GMT",
            "Fri, 01 Mar 2024 00:00:00 EST",
        ] {
            assert_eq!(server_time(other), None, "{other}");
        }
    }

    /// A cache of the older kind: its files by name.
    fn block_cache() -> std::collections::HashMap<&'static str, Vec<u8>> {
        let answer = {
            let record = answer_record(true);
            let mut out = (record.len() as u32).to_le_bytes().to_vec();
            out.extend(record);
            out
        };
        let micros = |ms: i64| ((ms + 11_644_473_600_000) * 1000).to_le_bytes();
        // A record: the next one, its key, the body's length and place,
        // and its flags.
        let record = |next: u32, key: &str, body: (u32, u32), flags: u32| {
            let mut out = vec![0u8; 256];
            out[4..8].copy_from_slice(&next.to_le_bytes());
            out[8..12].copy_from_slice(&0x9000_0000u32.to_le_bytes());
            out[32..36].copy_from_slice(&(key.len() as u32).to_le_bytes());
            out[40..44].copy_from_slice(&(answer.len() as u32).to_le_bytes());
            out[44..48].copy_from_slice(&body.0.to_le_bytes());
            out[56..60].copy_from_slice(&0xb002_0000u32.to_le_bytes());
            out[60..64].copy_from_slice(&body.1.to_le_bytes());
            out[72..76].copy_from_slice(&flags.to_le_bytes());
            out[96..96 + key.len()].copy_from_slice(key.as_bytes());
            out
        };
        let film = "1/0/https://example.com/film.mp4";
        let mut data_1 = vec![0u8; BLOCK_DATA];
        // In its own file; in pieces; two pieces of it; one whose body's
        // file is gone.
        data_1.extend(record(
            0xa001_0001,
            "1/0/_dk_https://example.com https://example.com https://example.com/a.js",
            (4, 0x8000_0001),
            0,
        ));
        data_1.extend(record(0, film, (0, 0), 1));
        data_1.extend(record(
            0xa001_0003,
            &format!("Range_{film}:1f:0"),
            (100, 0),
            2,
        ));
        data_1.extend(record(0, &format!("Range_{film}:1f:1"), (50, 0), 2));
        data_1.extend(record(
            0xa001_0005,
            "1/0/https://example.com/gone.png",
            (9, 0x8000_0002),
            0,
        ));
        // One the browser dropped: its record, and nothing it held.
        let mut dropped = record(0, "1/0/https://example.com/dropped.css", (0, 0), 0);
        dropped[20..24].copy_from_slice(&1u32.to_le_bytes());
        dropped[40..44].copy_from_slice(&0u32.to_le_bytes());
        data_1.extend(dropped);
        let mut data_0 = vec![0u8; BLOCK_DATA];
        data_0.extend(micros(MARCH + 1000));
        data_0.extend(micros(MARCH + 500));
        data_0.extend([0; 20]);
        let mut data_2 = vec![0u8; BLOCK_DATA];
        data_2.extend(&answer);
        data_2.resize(BLOCK_DATA + 1024, 0);
        let mut index = BLOCK_INDEX.to_le_bytes().to_vec();
        index.resize(BLOCK_TABLE, 0);
        for address in [0xa001_0000u32, 0, 0xa001_0002, 0xa001_0004, 0x1234] {
            index.extend(address.to_le_bytes());
        }
        [
            ("index", index),
            ("data_0", data_0),
            ("data_1", data_1),
            ("data_2", data_2),
            ("f_000001", b"body".to_vec()),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn a_cache_kept_in_blocks_gives_each_thing_its_answer_and_its_body() {
        let files = block_cache();
        let mut found = Vec::new();
        let read = chromium_blocks::<()>(
            &mut |name| files.get(name).cloned(),
            &mut |entry, error, file| {
                found.push((entry, error, file.to_string()));
                Ok(())
            },
        );
        assert_eq!(read, Ok(Ok(())));
        assert_eq!(found.len(), 4);
        let (script, error, file) = &found[0];
        assert_eq!(*error, None);
        assert_eq!(file, "f_000001");
        assert_eq!(script["url"], "https://example.com/a.js");
        assert_eq!(script["top_site"], "https://example.com");
        assert_eq!(script["status"], 200);
        assert_eq!(script["content_type"], "text/html");
        assert_eq!(script["body_size"], 4);
        assert_eq!(
            script["body_sha256"],
            "230d8358dc8e8890b4c58deeb62912ee2f20357ae92a5cc861b98e68fe31acb5"
        );
        assert_eq!(script["request_time"], MARCH);
        assert_eq!(script["last_used"], MARCH + 1000);
        assert_eq!(script["entry_modified"], MARCH + 500);
        assert_eq!(script["server_address"], "192.0.2.7");
        // Something fetched in pieces is as much as its pieces come to.
        let (film, error, file) = &found[1];
        assert_eq!(*error, None);
        assert_eq!(file, "data_1");
        assert_eq!(film["url"], "https://example.com/film.mp4");
        assert_eq!(film["in_pieces"], true);
        assert_eq!(film["body_size"], 150);
        assert!(film["body_sha256"].is_null());
        // A body whose file is gone is said to be so, with what is known.
        let (gone, error, _) = &found[2];
        assert_eq!(error.as_deref(), Some("the body could not be read"));
        assert_eq!(gone["body_size"], 9);
        assert_eq!(gone["status"], 200);
        let (dropped, error, _) = &found[3];
        assert!(error
            .as_deref()
            .unwrap()
            .starts_with("the browser dropped this"));
        assert_eq!(dropped["url"], "https://example.com/dropped.css");
        assert_eq!(dropped["last_used"], MARCH + 1000);
        assert!(dropped["status"].is_null());
    }

    #[test]
    fn what_is_not_a_cache_kept_in_blocks_is_said_not_to_be() {
        let nothing = |_: Map<String, Value>, _: Option<String>, _: &str| Ok::<(), ()>(());
        let read = chromium_blocks(&mut |_| None, &mut { nothing });
        assert!(read.unwrap().is_err());
        let read = chromium_blocks(&mut |_| Some(b"something else".to_vec()), &mut { nothing });
        assert!(read.unwrap().is_err());
        assert!(is_chromium_block_index(&BLOCK_INDEX.to_le_bytes()));
        assert!(!is_chromium_block_index(b"x"));
    }
}
