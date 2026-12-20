//! The two files RPM kept its packages in before `rpmdb.sqlite`, read as
//! far as the header of each package. `linux_rpm` reads the headers.
//!
//! `Packages` is a hash table of Berkeley DB: Red Hat 8 and before, and
//! SUSE. Its first page says how long a page is, how many buckets there
//! are, and where each group of buckets starts. A bucket is a page, with
//! more chained to it as it fills, of pairs: a package's number, and its
//! header. A header is nearly always too long for a page, so the pair has
//! the first of a chain of pages that hold it. All numbers are in the byte
//! order of the machine that wrote the file.
//!
//! `Packages.db` is RPM's own form, `ndb`: newer SUSE. It starts with a
//! list of slots, each with a package's number and where its header is, in
//! blocks of 16 bytes. Little-endian.

use std::io::{Read, SeekFrom};

use crate::ReadSeek;

/// The most bytes RPM itself takes for a package's header: its tags and
/// its data at their limits.
const MOST: usize = 8 + 0xFFFF * 16 + 0x0FFF_FFFF;

type File<'a> = Box<dyn ReadSeek + 'a>;

/// What is given for each package: its number, and its header or why it
/// could not be read.
type Each<'e> = &'e mut dyn FnMut(u32, Result<Vec<u8>, String>);

/// The bytes at a place in the file; fewer than asked for is an error.
fn at(file: &mut File<'_>, place: u64, size: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    file.seek(SeekFrom::Start(place))
        .and_then(|_| file.take(size as u64).read_to_end(&mut out))
        .map_err(|e| format!("cannot read the database: {e}"))?;
    if out.len() < size {
        return Err("the database is cut short".into());
    }
    Ok(out)
}

/// Reads `Packages` or `Packages.db`, whichever the file turns out to be.
/// Packages are given in the order of their numbers, which RPM hands out as
/// it installs. An error says what part of the file could not be searched.
pub(crate) fn headers(mut file: File<'_>, each: Each<'_>) -> Result<(), String> {
    let start = at(&mut file, 0, 512)?;
    if start.starts_with(b"RpmP") {
        return ndb(file, &start, each);
    }
    Berkeley::open(file, &start)?.headers(each)
}

// ----------------------------------------------------------- Berkeley DB

const HASH_MAGIC: u32 = 0x0006_1561;
/// The bytes before what a page holds.
const PAGE_HEADER: usize = 26;
/// The kinds of page: pairs, in no order or sorted, and a part of a value.
const PAIRS: [u8; 2] = [2, 13];
const OVERFLOW: u8 = 7;
/// The kinds of item: held in the page, and held in a chain of others.
const HERE: u8 = 1;
const ELSEWHERE: u8 = 3;

struct Berkeley<'a> {
    file: File<'a>,
    big_endian: bool,
    page_size: usize,
    last_page: u32,
    last_bucket: u32,
    /// What to add to a bucket's number for its page, for each doubling of
    /// the table.
    groups: Vec<u32>,
}

/// Where a package's header is.
enum Held {
    Here(Vec<u8>),
    From { page: u32, size: usize },
}

impl<'a> Berkeley<'a> {
    fn open(file: File<'a>, start: &[u8]) -> Result<Self, String> {
        let magic: [u8; 4] = start[12..16].try_into().unwrap_or_default();
        let big_endian = if u32::from_le_bytes(magic) == HASH_MAGIC {
            false
        } else if u32::from_be_bytes(magic) == HASH_MAGIC {
            true
        } else {
            return Err("not a form of RPM's database that is known".into());
        };
        let mut out = Berkeley {
            file,
            big_endian,
            page_size: 0,
            last_page: 0,
            last_bucket: 0,
            groups: Vec::new(),
        };
        out.page_size = out.u32(start, 20) as usize;
        if !out.page_size.is_power_of_two() || !(512..=65_536).contains(&out.page_size) {
            return Err("the database's page size is not one Berkeley DB has".into());
        }
        // RPM uses neither; with either, a page is laid out another way.
        if start[24] != 0 || start[26] & 1 != 0 {
            return Err("the database is encrypted or has checksums, which RPM never uses".into());
        }
        out.last_page = out.u32(start, 32);
        out.last_bucket = out.u32(start, 72);
        out.groups = (0..32).map(|n| out.u32(start, 96 + n * 4)).collect();
        Ok(out)
    }

    fn u16(&self, bytes: &[u8], at: usize) -> usize {
        let Some(Ok(raw)) = bytes.get(at..at + 2).map(<[u8; 2]>::try_from) else {
            return 0;
        };
        usize::from(if self.big_endian {
            u16::from_be_bytes(raw)
        } else {
            u16::from_le_bytes(raw)
        })
    }

    fn u32(&self, bytes: &[u8], at: usize) -> u32 {
        let Some(Ok(raw)) = bytes.get(at..at + 4).map(<[u8; 4]>::try_from) else {
            return 0;
        };
        if self.big_endian {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        }
    }

    fn page(&mut self, number: u32) -> Result<Vec<u8>, String> {
        if number == 0 || number > self.last_page {
            return Err(format!("page {number} is not in the database"));
        }
        at(
            &mut self.file,
            u64::from(number) * self.page_size as u64,
            self.page_size,
        )
    }

    fn headers(mut self, each: Each<'_>) -> Result<(), String> {
        let mut found: Vec<(u32, Held)> = Vec::new();
        let mut wrong: Vec<String> = Vec::new();
        // Each page is read once: a chain that comes back to itself ends.
        let mut seen = std::collections::HashSet::new();
        if self.last_bucket > self.last_page {
            return Err("the database says it has more buckets than pages".into());
        }
        for bucket in 0..=self.last_bucket {
            // The group is how often the table doubled to reach the bucket.
            let group = (32 - bucket.leading_zeros()) as usize;
            let first = self.groups.get(group).copied().unwrap_or_default();
            let mut next = bucket.wrapping_add(first);
            while next != 0 {
                if !seen.insert(next) {
                    wrong.push(format!("page {next} is reached twice"));
                    break;
                }
                match self.page(next) {
                    Ok(page) => {
                        next = self.u32(&page, 16);
                        if !self.pairs(&page, &mut found) {
                            wrong.push(format!(
                                "the page of bucket {bucket} is not one of packages"
                            ));
                            break;
                        }
                    }
                    Err(why) => {
                        wrong.push(why);
                        break;
                    }
                }
            }
        }
        found.sort_by_key(|(number, _)| *number);
        for (number, held) in found {
            let header = match held {
                Held::Here(bytes) => Ok(bytes),
                Held::From { page, size } => self.chain(page, size),
            };
            each(number, header);
        }
        match wrong.len() {
            0 => Ok(()),
            1 => Err(format!("part of the database is damaged: {}", wrong[0])),
            more => Err(format!(
                "part of the database is damaged: {}, and {} more like it",
                wrong[0],
                more - 1
            )),
        }
    }

    /// Adds the packages a page of pairs names. False for another kind of
    /// page; one never used is empty.
    fn pairs(&self, page: &[u8], found: &mut Vec<(u32, Held)>) -> bool {
        let kind = page[25];
        if kind == 0 {
            return true;
        }
        if !PAIRS.contains(&kind) {
            return false;
        }
        // Items are written from the end of the page back, and an item ends
        // where the one before it starts.
        let item = |index: usize| {
            let from = self.u16(page, PAGE_HEADER + index * 2);
            let to = match index {
                0 => page.len(),
                _ => self.u16(page, PAGE_HEADER + (index - 1) * 2),
            };
            page.get(from..to).filter(|item| !item.is_empty())
        };
        let mut whole = true;
        for pair in 0..self.u16(page, 20) / 2 {
            let (Some(key), Some(value)) = (item(pair * 2), item(pair * 2 + 1)) else {
                whole = false;
                continue;
            };
            if key[0] != HERE || key.len() != 5 {
                whole = false;
                continue;
            }
            let number = self.u32(key, 1);
            // Number 0 is RPM's own note of the last number given out.
            if number == 0 {
                continue;
            }
            match value[0] {
                HERE => found.push((number, Held::Here(value[1..].to_vec()))),
                ELSEWHERE if value.len() >= 12 => found.push((
                    number,
                    Held::From {
                        page: self.u32(value, 4),
                        size: self.u32(value, 8) as usize,
                    },
                )),
                _ => whole = false,
            }
        }
        whole
    }

    /// A value kept in a chain of pages.
    fn chain(&mut self, first: u32, size: usize) -> Result<Vec<u8>, String> {
        if size > MOST {
            return Err("the header is longer than RPM would write".into());
        }
        let mut out = Vec::new();
        let mut next = first;
        // Every page adds something, so the size asked for ends the loop.
        while out.len() < size {
            let page = self.page(next)?;
            let held = self.u16(&page, 22);
            let part = page.get(PAGE_HEADER..PAGE_HEADER + held);
            match part {
                Some(part) if page[25] == OVERFLOW && held > 0 => out.extend_from_slice(part),
                _ => return Err(format!("page {next} is not part of a package's header")),
            }
            next = self.u32(&page, 16);
        }
        out.truncate(size);
        Ok(out)
    }
}

// ------------------------------------------------------------------- ndb

const BLOCK: u64 = 16;
const SLOT_PAGE: usize = 4096;

fn le32(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .and_then(|raw| raw.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn ndb(mut file: File<'_>, start: &[u8], each: Each<'_>) -> Result<(), String> {
    let version = le32(start, 4);
    if version != 0 {
        return Err(format!(
            "version {version} of the database's form is not known"
        ));
    }
    let pages = le32(start, 12) as usize;
    let length = file
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("cannot read the database: {e}"))?;
    if pages == 0 || (pages * SLOT_PAGE) as u64 > length {
        return Err("the database is cut short".into());
    }
    let slots = at(&mut file, 0, pages * SLOT_PAGE)?;
    let mut found: Vec<(u32, u32)> = Vec::new();
    let mut damaged = 0;
    // The file's own header is where the first two slots would be.
    for slot in slots.chunks_exact(16).skip(2) {
        if &slot[..4] != b"Slot" {
            damaged += 1;
        } else if le32(slot, 4) != 0 {
            found.push((le32(slot, 4), le32(slot, 8)));
        }
    }
    found.sort_unstable();
    for (number, block) in found {
        each(number, blob(&mut file, number, block));
    }
    match damaged {
        0 => Ok(()),
        some => Err(format!(
            "part of the database is damaged: {some} places in its list of packages are not \
             ones RPM would write"
        )),
    }
}

fn blob(file: &mut File<'_>, number: u32, block: u32) -> Result<Vec<u8>, String> {
    let place = u64::from(block) * BLOCK;
    let head = at(file, place, 16)?;
    if &head[..4] != b"BlbS" || le32(&head, 4) != number {
        return Err("another thing is where its header should be".into());
    }
    let size = le32(&head, 12) as usize;
    if size > MOST {
        return Err("the header is longer than RPM would write".into());
    }
    at(file, place + 16, size)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const PAGE: usize = 512;

    /// A `Packages` with these headers, numbered from 1: two buckets, the
    /// second with a page chained to it, and a long header in pages of its
    /// own.
    pub(crate) fn berkeley(headers: &[Vec<u8>], big_endian: bool) -> Vec<u8> {
        let n32 = |n: usize| {
            let n = n as u32;
            if big_endian {
                n.to_be_bytes()
            } else {
                n.to_le_bytes()
            }
        };
        let n16 = |n: usize| {
            let n = n as u16;
            if big_endian {
                n.to_be_bytes()
            } else {
                n.to_le_bytes()
            }
        };
        let page = |next: usize, kind: u8| {
            let mut page = vec![0u8; PAGE];
            page[16..20].copy_from_slice(&n32(next));
            page[25] = kind;
            page
        };
        let mut pages = vec![page(0, 8), page(0, 13), page(3, 2), page(0, 13)];
        let mut held: [Vec<Vec<u8>>; 3] = Default::default();
        let key = |number: usize| [&[HERE][..], &n32(number)].concat();
        held[0].extend([key(0), [&[HERE][..], &n32(headers.len())].concat()]);
        for (index, header) in headers.iter().enumerate() {
            let value = if header.len() < 100 {
                [&[HERE][..], header].concat()
            } else {
                let first = pages.len();
                let parts: Vec<&[u8]> = header.chunks(PAGE - PAGE_HEADER).collect();
                for (at, part) in parts.iter().enumerate() {
                    let last = at + 1 == parts.len();
                    let mut one = page(if last { 0 } else { pages.len() + 1 }, OVERFLOW);
                    one[22..24].copy_from_slice(&n16(part.len()));
                    one[PAGE_HEADER..PAGE_HEADER + part.len()].copy_from_slice(part);
                    pages.push(one);
                }
                [&[ELSEWHERE, 0, 0, 0][..], &n32(first), &n32(header.len())].concat()
            };
            // The last go first, so that order is not the file's.
            held[2 - index % 3].extend([key(index + 1), value]);
        }
        for (page, items) in pages[1..4].iter_mut().zip(held) {
            let mut end = PAGE;
            page[20..22].copy_from_slice(&n16(items.len()));
            for (index, item) in items.iter().enumerate() {
                end -= item.len();
                page[end..end + item.len()].copy_from_slice(item);
                let at = PAGE_HEADER + index * 2;
                page[at..at + 2].copy_from_slice(&n16(end));
            }
        }
        let last = pages.len() - 1;
        for (place, value) in [
            (12, HASH_MAGIC as usize),
            (16, 9),
            (20, PAGE),
            (32, last),
            (72, 1),
            (96, 1),
            (100, 1),
        ] {
            pages[0][place..place + 4].copy_from_slice(&n32(value));
        }
        pages.concat()
    }

    /// A `Packages.db` with these headers, numbered from 1, with a slot
    /// between each two that is not in use.
    pub(crate) fn ndb_file(headers: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; SLOT_PAGE];
        out[..4].copy_from_slice(b"RpmP");
        out[12..16].copy_from_slice(&1u32.to_le_bytes());
        for slot in out.chunks_exact_mut(16).skip(2) {
            slot[..4].copy_from_slice(b"Slot");
        }
        for (index, header) in headers.iter().enumerate() {
            let slot = 32 + (headers.len() - index) * 32;
            let number = (index as u32 + 1).to_le_bytes();
            let block = (out.len() / 16) as u32;
            out[slot + 4..slot + 8].copy_from_slice(&number);
            out[slot + 8..slot + 12].copy_from_slice(&block.to_le_bytes());
            out.extend(b"BlbS");
            out.extend(number);
            out.extend([0; 4]);
            out.extend((header.len() as u32).to_le_bytes());
            out.extend(header);
            out.resize(out.len().next_multiple_of(16) + 16, 0);
        }
        out
    }

    type Read = (Vec<(u32, Result<Vec<u8>, String>)>, Result<(), String>);

    fn read(bytes: &[u8]) -> Read {
        let mut out = Vec::new();
        let ended = headers(
            Box::new(std::io::Cursor::new(bytes)),
            &mut |number, held| out.push((number, held)),
        );
        (out, ended)
    }

    fn made() -> Vec<Vec<u8>> {
        (1..=5u8)
            .map(|n| vec![n; usize::from(n) * 400 - 350])
            .collect()
    }

    #[test]
    fn every_header_of_either_form_is_read_in_the_order_of_its_number() {
        let headers = made();
        let all: Vec<_> = (1..).zip(headers.iter().cloned().map(Ok)).collect();
        for file in [
            berkeley(&headers, false),
            berkeley(&headers, true),
            ndb_file(&headers),
        ] {
            assert_eq!(read(&file), (all.clone(), Ok(())));
        }
    }

    #[test]
    fn what_is_damaged_is_said_and_the_rest_is_read() {
        let headers = made();
        // A header's chain leads to a page of another kind.
        let mut file = berkeley(&headers, false);
        file[4 * PAGE + 25] = 13;
        let (found, ended) = read(&file);
        assert!(found[1].1.as_ref().unwrap_err().contains("page 4"));
        assert_eq!(found.iter().filter(|(_, held)| held.is_ok()).count(), 4);
        assert_eq!(ended, Ok(()));
        // A bucket's chain comes back to itself.
        let mut file = berkeley(&headers, false);
        file[3 * PAGE + 16] = 2;
        let (found, ended) = read(&file);
        assert_eq!(found.len(), 5);
        assert!(ended.unwrap_err().contains("page 2 is reached twice"));
        // Another header is where a slot points.
        let mut file = ndb_file(&headers);
        file[SLOT_PAGE + 4] = 9;
        let (found, ended) = read(&file);
        assert!(found[0].1.is_err());
        assert_eq!(found.iter().filter(|(_, held)| held.is_ok()).count(), 4);
        assert_eq!(ended, Ok(()));
        assert!(read(&[0; 600]).1.unwrap_err().contains("not a form"));
        assert!(read(b"short").1.unwrap_err().contains("cut short"));
    }

    #[test]
    fn a_damaged_file_never_panics_or_runs_on() {
        for file in [berkeley(&made(), false), ndb_file(&made())] {
            for at in 0..file.len() {
                for value in [0, 0xFF, file[at] ^ 0x10] {
                    let mut bad = file.clone();
                    bad[at] = value;
                    let _ = read(&bad);
                }
            }
            for size in (0..file.len()).step_by(37) {
                let _ = read(&file[..size]);
            }
        }
    }
}
