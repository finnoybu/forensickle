//! The files of a LevelDB store, read for every record they hold.
//!
//! LevelDB is the key and value store the Chromium browser engine keeps
//! its web storage in (`Local Storage`, `Session Storage`, `IndexedDB`),
//! and with it every app built on that engine. The format is published
//! with its source (`doc/log_format.md`, `doc/table_format.md`).
//!
//! A store is a folder. What was written last is in a log (`*.log`), in
//! the order it was written. Older records are in tables (`*.ldb`, or
//! `*.sst` from older versions), sorted by key. Nothing is changed in
//! place: a new value for a key is a new record with a higher sequence
//! number, and removing a key writes a record that says so. Records that
//! were replaced or removed stay in the files until the store tidies
//! itself, so they are given here too, each with its sequence number:
//! for one key, the record with the highest number is the one in force.
//!
//! The other files of the folder (`MANIFEST-*`, `CURRENT`, `LOCK`, `LOG`)
//! say which tables are in use and hold no records, and are not read:
//! every log and table present is read for what it holds.
//!
//! A log is a run of blocks of 32,768 bytes. Each holds pieces: a checksum
//! (4 bytes), a length (2), a kind (1) and that many bytes. A kind of 1 is
//! a whole batch, and 2, 3 and 4 are the first, middle and last pieces of
//! one that crosses blocks. A batch is the sequence number of its first
//! record (8 bytes), the number of records (4), then each record: 1 and a
//! key and a value, or 0 and a key that was removed. Keys and values are
//! each a length, as a varint, then the bytes.
//!
//! A table ends with 48 bytes that say where its index is and close with
//! a fixed number. The index names each block of records. A block is its
//! bytes, then one byte for how they are packed (0 as they are, 1 Snappy)
//! and a checksum. Inside, each record gives how many bytes of its key
//! it shares with the one before, how many are its own and the length of
//! its value, then those bytes; the block closes with a list of restart
//! points and their count. A key in a table ends with 8 bytes that hold
//! the sequence number (the upper 7) and whether it is a value or a
//! removal (the lowest: 1 or 0).
//!
//! Checksums are not checked: what can be read is given, and a file that
//! cannot be read to its end is said to be so.

/// Why a file could not be read, or not to its end.
#[derive(Debug, PartialEq, Clone, Copy)]
pub struct Corrupt(pub &'static str);

/// One record of a store.
#[derive(Debug, PartialEq)]
pub struct Record {
    pub key: Vec<u8>,
    /// What the key was given, or nothing where the record removes it.
    pub value: Option<Vec<u8>>,
    /// The order it was written in, across the whole store.
    pub sequence: u64,
}

/// Which of a store's files hold records.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Kind {
    Log,
    Table,
}

/// What kind of file `path` is, by its name. None for the files of a
/// store that hold no records.
pub fn kind(path: &str) -> Option<Kind> {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let (stem, extension) = name.rsplit_once('.')?;
    if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match extension.to_ascii_lowercase().as_str() {
        "log" => Some(Kind::Log),
        "ldb" | "sst" => Some(Kind::Table),
        _ => None,
    }
}

/// Gives every record of the file `data`, which is of `kind`. An error
/// says the file could not be read to its end; what came before it has
/// been given.
pub fn records(data: &[u8], kind: Kind, give: &mut dyn FnMut(Record)) -> Result<(), Corrupt> {
    match kind {
        Kind::Log => log(data, give),
        Kind::Table => table(data, give),
    }
}

const BLOCK: usize = 32_768;
const HEADER: usize = 7;
const MAGIC: u64 = 0xdb47_7524_8b80_fb57;
const FOOTER: usize = 48;

/// A number written seven bits to a byte, lowest first, the top bit of
/// each byte saying another follows.
pub fn varint(data: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *data.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// `length` bytes of `data` from `at`, which is moved past them.
fn take<'a>(data: &'a [u8], at: &mut usize, length: u64) -> Option<&'a [u8]> {
    let end = at.checked_add(usize::try_from(length).ok()?)?;
    let bytes = data.get(*at..end)?;
    *at = end;
    Some(bytes)
}

fn log(data: &[u8], give: &mut dyn FnMut(Record)) -> Result<(), Corrupt> {
    let mut problem = None;
    // The pieces so far of a batch that crosses blocks.
    let mut pending: Option<Vec<u8>> = None;
    for block in data.chunks(BLOCK) {
        let mut at = 0;
        while at + HEADER <= block.len() {
            let length = usize::from(u16::from_le_bytes([block[at + 4], block[at + 5]]));
            let kind = block[at + 6];
            // Space set aside and not yet written.
            if kind == 0 && length == 0 {
                break;
            }
            let Some(piece) = block.get(at + HEADER..at + HEADER + length) else {
                problem.get_or_insert(Corrupt("a piece of the log runs past its block"));
                pending = None;
                break;
            };
            at += HEADER + length;
            let whole = match (kind, pending.take()) {
                (1, _) => Some(piece.to_vec()),
                (2, _) => {
                    pending = Some(piece.to_vec());
                    None
                }
                (3, Some(mut begun)) => {
                    begun.extend_from_slice(piece);
                    pending = Some(begun);
                    None
                }
                (4, Some(mut begun)) => {
                    begun.extend_from_slice(piece);
                    Some(begun)
                }
                _ => {
                    problem.get_or_insert(Corrupt("a piece of the log is out of place"));
                    None
                }
            };
            if let Some(whole) = whole {
                if let Err(e) = batch(&whole, give) {
                    problem.get_or_insert(e);
                }
            }
        }
    }
    problem.map_or(Ok(()), Err)
}

fn batch(data: &[u8], give: &mut dyn FnMut(Record)) -> Result<(), Corrupt> {
    const SHORT: Corrupt = Corrupt("a batch of the log ends before its records do");
    let first = data.get(..8).ok_or(SHORT)?;
    let first = u64::from_le_bytes(first.try_into().unwrap_or_default());
    let count = data.get(8..12).ok_or(SHORT)?;
    let count = u32::from_le_bytes(count.try_into().unwrap_or_default());
    let mut at = 12;
    for number in 0..u64::from(count) {
        let tag = *data.get(at).ok_or(SHORT)?;
        at += 1;
        let length = varint(data, &mut at).ok_or(SHORT)?;
        let key = take(data, &mut at, length).ok_or(SHORT)?.to_vec();
        let value = match tag {
            0 => None,
            1 => {
                let length = varint(data, &mut at).ok_or(SHORT)?;
                Some(take(data, &mut at, length).ok_or(SHORT)?.to_vec())
            }
            _ => return Err(Corrupt("a record of the log is of no known kind")),
        };
        give(Record {
            key,
            value,
            sequence: first.wrapping_add(number),
        });
    }
    Ok(())
}

fn table(data: &[u8], give: &mut dyn FnMut(Record)) -> Result<(), Corrupt> {
    let footer = data
        .len()
        .checked_sub(FOOTER)
        .and_then(|start| data.get(start..))
        .ok_or(Corrupt("too short to be a table"))?;
    let magic = u64::from_le_bytes(footer[FOOTER - 8..].try_into().unwrap_or_default());
    if magic != MAGIC {
        return Err(Corrupt("it does not end as a table does"));
    }
    const FOOT: Corrupt = Corrupt("the end of the table does not say where its index is");
    let mut at = 0;
    // The first pair is of a block that describes the table, not read.
    for _ in 0..2 {
        varint(footer, &mut at).ok_or(FOOT)?;
    }
    let offset = varint(footer, &mut at).ok_or(FOOT)?;
    let size = varint(footer, &mut at).ok_or(FOOT)?;
    let index = block(data, offset, size)?;
    let mut problem = None;
    entries(&index, &mut |_, place| {
        let mut at = 0;
        let found = varint(place, &mut at)
            .zip(varint(place, &mut at))
            .ok_or(Corrupt(
                "the index of the table names a block that cannot be found",
            ))
            .and_then(|(offset, size)| block(data, offset, size))
            .and_then(|held| {
                entries(&held, &mut |key, value| {
                    let Some(split) = key.len().checked_sub(8) else {
                        return;
                    };
                    let tail = u64::from_le_bytes(key[split..].try_into().unwrap_or_default());
                    let value = match tail & 0xff {
                        0 => None,
                        1 => Some(value.to_vec()),
                        _ => return,
                    };
                    give(Record {
                        key: key[..split].to_vec(),
                        value,
                        sequence: tail >> 8,
                    });
                })
            });
        if let Err(e) = found {
            problem.get_or_insert(e);
        }
    })?;
    problem.map_or(Ok(()), Err)
}

/// The block of `size` bytes at `offset`, unpacked.
fn block(data: &[u8], offset: u64, size: u64) -> Result<std::borrow::Cow<'_, [u8]>, Corrupt> {
    const MISSING: Corrupt = Corrupt("a block of the table is not all in the file");
    let mut at = usize::try_from(offset).map_err(|_| MISSING)?;
    let held = take(data, &mut at, size).ok_or(MISSING)?;
    match data.get(at) {
        Some(0) => Ok(held.into()),
        Some(1) => Ok(unsnap(held)?.into()),
        Some(_) => Err(Corrupt("a block of the table is packed in a way not known")),
        None => Err(MISSING),
    }
}

/// Gives each key and value of a block, whole.
fn entries(block: &[u8], give: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Corrupt> {
    const SHAPE: Corrupt = Corrupt("a block of the table is not laid out as one");
    let count = block
        .len()
        .checked_sub(4)
        .and_then(|at| block.get(at..))
        .ok_or(SHAPE)?;
    let count = u32::from_le_bytes(count.try_into().unwrap_or_default()) as usize;
    let end = count
        .checked_mul(4)
        .and_then(|restarts| (block.len() - 4).checked_sub(restarts))
        .ok_or(SHAPE)?;
    let held = &block[..end];
    let mut key: Vec<u8> = Vec::new();
    let mut at = 0;
    while at < held.len() {
        let shared = varint(held, &mut at).ok_or(SHAPE)?;
        let own = varint(held, &mut at).ok_or(SHAPE)?;
        let length = varint(held, &mut at).ok_or(SHAPE)?;
        let shared = usize::try_from(shared).map_err(|_| SHAPE)?;
        if shared > key.len() {
            return Err(SHAPE);
        }
        key.truncate(shared);
        key.extend_from_slice(take(held, &mut at, own).ok_or(SHAPE)?);
        let value = take(held, &mut at, length).ok_or(SHAPE)?;
        give(&key, value);
    }
    Ok(())
}

/// The most a packed run of bytes is taken to unpack to. A block of a
/// table is a few thousand bytes, or one record however long it is.
const MOST_UNPACKED: u64 = 1 << 30;

/// Unpacks bytes packed as Snappy (`format_description.txt` in its
/// source): the unpacked length as a varint, then runs that are either
/// bytes to copy out or a place earlier in the output to repeat from.
pub fn unsnap(data: &[u8]) -> Result<Vec<u8>, Corrupt> {
    const SHORT: Corrupt = Corrupt("packed bytes end before they are unpacked");
    let mut at = 0;
    let length = varint(data, &mut at).ok_or(SHORT)?;
    if length > MOST_UNPACKED {
        return Err(Corrupt(
            "packed bytes say they unpack to more than is taken",
        ));
    }
    let length = length as usize;
    let mut out: Vec<u8> = Vec::with_capacity(length.min(1 << 24));
    let number = |at: &mut usize, bytes: u64| -> Result<usize, Corrupt> {
        let held = take(data, at, bytes).ok_or(SHORT)?;
        Ok(held
            .iter()
            .rev()
            .fold(0usize, |value, byte| value << 8 | usize::from(*byte)))
    };
    while out.len() < length {
        let tag = *data.get(at).ok_or(SHORT)?;
        at += 1;
        let upper = usize::from(tag >> 2);
        let (count, back) = match tag & 3 {
            0 => {
                let count = match upper {
                    60..=63 => number(&mut at, (upper - 59) as u64)? + 1,
                    _ => upper + 1,
                };
                out.extend_from_slice(take(data, &mut at, count as u64).ok_or(SHORT)?);
                continue;
            }
            1 => (
                (upper & 7) + 4,
                (usize::from(tag >> 5) << 8) | number(&mut at, 1)?,
            ),
            2 => (upper + 1, number(&mut at, 2)?),
            _ => (upper + 1, number(&mut at, 4)?),
        };
        if back == 0 || back > out.len() {
            return Err(Corrupt("packed bytes repeat from before their start"));
        }
        // One byte at a time: what is repeated may run into what it adds.
        for _ in 0..count {
            out.push(out[out.len() - back]);
        }
    }
    if out.len() != length {
        return Err(Corrupt("packed bytes unpack to more than they say"));
    }
    Ok(out)
}

/// Made-up stores, for the tests here and of what reads a store.
#[cfg(test)]
pub mod made_up {
    use super::{BLOCK, FOOTER, HEADER, MAGIC};

    pub fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while value >= 0x80 {
            out.push(value as u8 | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
        out
    }

    /// A log holding one batch whose first record has sequence `first`.
    /// A record with no value is a removal.
    pub fn log(first: u64, records: &[(&[u8], Option<&[u8]>)]) -> Vec<u8> {
        let mut batch = first.to_le_bytes().to_vec();
        batch.extend((records.len() as u32).to_le_bytes());
        for (key, value) in records {
            batch.push(u8::from(value.is_some()));
            batch.extend(varint(key.len() as u64));
            batch.extend(*key);
            if let Some(value) = value {
                batch.extend(varint(value.len() as u64));
                batch.extend(*value);
            }
        }
        let mut out = Vec::new();
        let mut left = &batch[..];
        let mut begun = false;
        loop {
            let room = BLOCK - out.len() % BLOCK;
            if room < HEADER {
                out.extend(std::iter::repeat_n(0, room));
                continue;
            }
            let length = left.len().min(room - HEADER);
            let last = length == left.len();
            let kind = match (begun, last) {
                (false, true) => 1,
                (false, false) => 2,
                (true, false) => 3,
                (true, true) => 4,
            };
            out.extend([0; 4]);
            out.extend((length as u16).to_le_bytes());
            out.push(kind);
            out.extend(&left[..length]);
            left = &left[length..];
            begun = true;
            if last {
                return out;
            }
        }
    }

    /// One block: its records, each sharing what it can with the key
    /// before, then one restart point.
    fn block(records: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut before: &[u8] = &[];
        for (key, value) in records {
            let shared = key.iter().zip(before).take_while(|(a, b)| a == b).count();
            out.extend(varint(shared as u64));
            out.extend(varint((key.len() - shared) as u64));
            out.extend(varint(value.len() as u64));
            out.extend(&key[shared..]);
            out.extend(value);
            before = key;
        }
        out.extend(0u32.to_le_bytes());
        out.extend(1u32.to_le_bytes());
        out
    }

    /// Bytes packed as Snappy, as one run to copy out.
    pub fn snapped(data: &[u8]) -> Vec<u8> {
        let mut out = varint(data.len() as u64);
        for run in data.chunks(60) {
            out.push(((run.len() - 1) as u8) << 2);
            out.extend(run);
        }
        out
    }

    /// A record of a table: its key, its sequence number and its value.
    pub type Row<'a> = (&'a [u8], u64, Option<&'a [u8]>);

    /// A table of one block of records, packed or not. Each record is a
    /// key, its sequence number and its value; none is a removal.
    pub fn table(records: &[Row<'_>], packed: bool) -> Vec<u8> {
        let held: Vec<(Vec<u8>, Vec<u8>)> = records
            .iter()
            .map(|(key, sequence, value)| {
                let mut whole = key.to_vec();
                whole.extend((sequence << 8 | u64::from(value.is_some())).to_le_bytes());
                (whole, value.unwrap_or_default().to_vec())
            })
            .collect();
        let mut out = block(&held);
        if packed {
            out = snapped(&out);
        }
        let size = out.len();
        out.push(u8::from(packed));
        out.extend([0; 4]);
        let mut place = varint(0);
        place.extend(varint(size as u64));
        let index = block(&[(b"z".to_vec(), place)]);
        let index_at = out.len();
        out.extend(&index);
        out.extend([0; 5]);
        let mut footer = varint(0);
        footer.extend(varint(0));
        footer.extend(varint(index_at as u64));
        footer.extend(varint(index.len() as u64));
        footer.resize(FOOTER - 8, 0);
        footer.extend(MAGIC.to_le_bytes());
        out.extend(footer);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(data: &[u8], kind: Kind) -> (Vec<Record>, Result<(), Corrupt>) {
        let mut found = Vec::new();
        let result = records(data, kind, &mut |record| found.push(record));
        (found, result)
    }

    #[test]
    fn files_that_hold_records_are_known_by_name() {
        assert_eq!(kind("C:\\store\\000003.log"), Some(Kind::Log));
        assert_eq!(kind("/store/000005.ldb"), Some(Kind::Table));
        assert_eq!(kind("000007.SST"), Some(Kind::Table));
        assert_eq!(kind("C:\\store\\MANIFEST-000001"), None);
        assert_eq!(kind("C:\\store\\LOG.old"), None);
        assert_eq!(kind("C:\\store\\notes.log"), None);
    }

    #[test]
    fn a_log_gives_its_records_in_order_with_what_was_removed() {
        let long = vec![b'x'; 70_000];
        let data = made_up::log(
            40,
            &[
                (b"one", Some(b"first")),
                (b"two", Some(&long)),
                (b"one", None),
            ],
        );
        // The long value takes the batch across three blocks.
        assert!(data.len() > 2 * BLOCK);
        let (found, result) = all(&data, Kind::Log);
        assert_eq!(result, Ok(()));
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].key, b"one");
        assert_eq!(found[0].value.as_deref(), Some(&b"first"[..]));
        assert_eq!(found[0].sequence, 40);
        assert_eq!(found[1].value.as_ref().map(Vec::len), Some(70_000));
        assert_eq!(found[2].value, None);
        assert_eq!(found[2].sequence, 42);
    }

    #[test]
    fn a_log_cut_short_gives_what_came_before() {
        let mut data = made_up::log(1, &[(b"kept", Some(b"yes"))]);
        let cut = made_up::log(2, &[(b"lost", Some(b"no"))]);
        data.extend(&cut[..cut.len() - 1]);
        let (found, result) = all(&data, Kind::Log);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key, b"kept");
        assert!(result.is_err());
    }

    #[test]
    fn a_table_gives_its_records_packed_or_not() {
        let records: [made_up::Row<'_>; 3] = [
            (b"key-alpha", 7, Some(b"a value")),
            (b"key-beta", 9, None),
            (b"key-beta", 8, Some(b"before it was removed")),
        ];
        for packed in [false, true] {
            let (found, result) = all(&made_up::table(&records, packed), Kind::Table);
            assert_eq!(result, Ok(()));
            assert_eq!(found.len(), 3);
            assert_eq!(found[0].key, b"key-alpha");
            assert_eq!(found[0].sequence, 7);
            assert_eq!(found[0].value.as_deref(), Some(&b"a value"[..]));
            assert_eq!(found[1].key, b"key-beta");
            assert_eq!(found[1].value, None);
            assert_eq!(found[2].sequence, 8);
        }
    }

    #[test]
    fn something_that_is_not_a_table_is_refused() {
        assert!(all(b"short", Kind::Table).1.is_err());
        assert!(all(&[0; 100], Kind::Table).1.is_err());
    }

    #[test]
    fn packed_bytes_are_unpacked_with_what_they_repeat() {
        // Three bytes to copy out, then eight repeated from three back.
        assert_eq!(
            unsnap(&[11, 0x08, b'a', b'b', b'c', 0x11, 3]).unwrap(),
            b"abcabcabcab"
        );
        // A repeat with its distance in two bytes.
        assert_eq!(
            unsnap(&[6, 0x08, b'a', b'b', b'c', 0x0a, 3, 0]).unwrap(),
            b"abcabc"
        );
        assert!(unsnap(&[4, 0x11, 3]).is_err());
        assert!(unsnap(&[9, 0x08, b'a']).is_err());
        let long: Vec<u8> = (0..200u8).collect();
        assert_eq!(unsnap(&made_up::snapped(&long)).unwrap(), long);
    }
}
