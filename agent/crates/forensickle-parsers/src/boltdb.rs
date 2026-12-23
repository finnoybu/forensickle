//! A reader of BoltDB (bbolt) files: the key-value store Go programs keep
//! their state in, Podman's `bolt_state.db` among them. Read only, and from
//! the bytes alone.
//!
//! The file is pages of the size its meta page gives. Pages 0 and 1 are
//! the two meta pages, written in turn; the one with the higher
//! transaction number and a good checksum is the current one, and names
//! the page the root bucket begins on. A bucket is a B+ tree of branch
//! and leaf pages; a small bucket is kept inline, its one leaf page in
//! its parent's value. A value too large for a page runs on into the
//! pages after it (its `overflow` count). Numbers are little-endian, as
//! written on the machines this is read for.

const BRANCH: u16 = 0x01;
const LEAF: u16 = 0x02;
const META: u16 = 0x04;
const MAGIC: u32 = 0xED0C_DAED;
/// A leaf element that is a bucket.
const BUCKET: u32 = 0x01;
/// A page header: id, flags, count, overflow.
const HEADER: usize = 16;
/// How deep buckets and pages may go before the file is taken to be
/// broken: a page that leads back to itself is not followed for ever.
const DEPTH: usize = 64;

pub(crate) struct Bolt<'a> {
    data: &'a [u8],
    page_size: usize,
    root: u64,
    /// The transaction the meta page in use was written by. Nothing reads
    /// it yet but the tests, which check the newer meta page is the one used.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) txid: u64,
}

/// A bucket: where its tree begins, or its one leaf page inline.
#[derive(Clone, Copy)]
pub(crate) enum Bucket<'a> {
    Page(u64),
    Inline(&'a [u8]),
}

pub(crate) enum Item<'a> {
    Value(&'a [u8]),
    Bucket(Bucket<'a>),
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// FNV-1a, 64 bits: what the meta page's checksum is of.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

impl<'a> Bolt<'a> {
    pub(crate) fn open(data: &'a [u8]) -> Result<Self, String> {
        // A meta page: its header, then magic, version, page size, flags,
        // the root bucket (page, sequence), the freelist's page, the next
        // page, the transaction and the checksum of what comes before it.
        let meta = |at: usize| -> Option<(usize, u64, u64)> {
            let flags = u16_at(data, at + 8)?;
            if flags & META == 0 || u32_at(data, at + 16)? != MAGIC {
                return None;
            }
            let checksum = u64_at(data, at + 72)?;
            if fnv(data.get(at + 16..at + 72)?) != checksum {
                return None;
            }
            let page_size = u32_at(data, at + 24)? as usize;
            Some((page_size, u64_at(data, at + 32)?, u64_at(data, at + 64)?))
        };
        let first = meta(0);
        let page_size = first
            .map(|(size, ..)| size)
            .or_else(|| u32_at(data, 24).map(|size| size as usize))
            .filter(|size| (512..=65536).contains(size))
            .ok_or("not a BoltDB file: its first page is not a meta page")?;
        let second = meta(page_size);
        let (_, root, txid) = match (first, second) {
            (Some(a), Some(b)) => {
                if b.2 > a.2 {
                    b
                } else {
                    a
                }
            }
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => return Err("neither of its meta pages is whole".into()),
        };
        Ok(Bolt {
            data,
            page_size,
            root,
            txid,
        })
    }

    pub(crate) fn root(&self) -> Bucket<'a> {
        Bucket::Page(self.root)
    }

    /// A page by its number, with the pages it runs on into.
    fn page(&self, id: u64) -> Result<&'a [u8], String> {
        let start = usize::try_from(id)
            .ok()
            .and_then(|id| id.checked_mul(self.page_size))
            .filter(|start| *start < self.data.len())
            .ok_or_else(|| format!("page {id} is past the end of the file"))?;
        let overflow = u32_at(self.data, start + 12).unwrap_or(0) as usize;
        let end = overflow
            .checked_add(1)
            .and_then(|pages| pages.checked_mul(self.page_size))
            .and_then(|length| start.checked_add(length))
            .map_or(self.data.len(), |end| end.min(self.data.len()));
        Ok(&self.data[start..end])
    }

    /// Every key in a bucket, in order, with its value or bucket.
    pub(crate) fn items(&self, bucket: Bucket<'a>) -> Result<Vec<(&'a [u8], Item<'a>)>, String> {
        let mut out = Vec::new();
        match bucket {
            Bucket::Inline(page) => self.walk(page, 0, &mut out)?,
            Bucket::Page(id) => self.walk(self.page(id)?, 0, &mut out)?,
        }
        Ok(out)
    }

    /// The value or bucket under a key.
    pub(crate) fn get(&self, bucket: Bucket<'a>, key: &[u8]) -> Result<Option<Item<'a>>, String> {
        Ok(self
            .items(bucket)?
            .into_iter()
            .find(|(name, _)| *name == key)
            .map(|(_, item)| item))
    }

    /// The bucket under a key, if it is one.
    pub(crate) fn bucket(
        &self,
        bucket: Bucket<'a>,
        key: &[u8],
    ) -> Result<Option<Bucket<'a>>, String> {
        Ok(match self.get(bucket, key)? {
            Some(Item::Bucket(inner)) => Some(inner),
            _ => None,
        })
    }

    fn walk(
        &self,
        page: &'a [u8],
        depth: usize,
        out: &mut Vec<(&'a [u8], Item<'a>)>,
    ) -> Result<(), String> {
        if depth > DEPTH {
            return Err("its pages go deeper than a BoltDB file can".into());
        }
        let flags = u16_at(page, 8).ok_or("a page is cut short")?;
        let count = u16_at(page, 10).ok_or("a page is cut short")? as usize;
        let short = || "a page's element is past its end".to_string();
        for index in 0..count {
            let at = HEADER + index * 16;
            if flags & BRANCH != 0 {
                // pos, key size, the page the keys from this one on are in
                let child = u64_at(page, at + 8).ok_or_else(short)?;
                self.walk(self.page(child)?, depth + 1, out)?;
            } else if flags & LEAF != 0 {
                let kind = u32_at(page, at).ok_or_else(short)?;
                let pos = u32_at(page, at + 4).ok_or_else(short)? as usize;
                let key_size = u32_at(page, at + 8).ok_or_else(short)? as usize;
                let value_size = u32_at(page, at + 12).ok_or_else(short)? as usize;
                let key_at = at + pos;
                let key = page.get(key_at..key_at + key_size).ok_or_else(short)?;
                let value_at = key_at + key_size;
                let value = page
                    .get(value_at..value_at + value_size)
                    .ok_or_else(short)?;
                let item = if kind & BUCKET != 0 {
                    let root = u64_at(value, 0).ok_or_else(short)?;
                    Item::Bucket(if root == 0 {
                        Bucket::Inline(value.get(16..).ok_or_else(short)?)
                    } else {
                        Bucket::Page(root)
                    })
                } else {
                    Item::Value(value)
                };
                out.push((key, item));
            } else {
                return Err(format!(
                    "a page of a bucket is neither branch nor leaf (flags {flags:#x})"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod build {
    //! A small BoltDB file, made the way bbolt lays one out, for tests.

    use super::*;

    pub(crate) const PAGE: usize = 4096;

    /// A value, or a bucket of its own items kept inline.
    pub(crate) enum Entry {
        Value(Vec<u8>),
        Inline(Vec<(Vec<u8>, Entry)>),
    }

    fn header(page: &mut Vec<u8>, id: u64, flags: u16, count: u16, overflow: u32) {
        page.extend_from_slice(&id.to_le_bytes());
        page.extend_from_slice(&flags.to_le_bytes());
        page.extend_from_slice(&count.to_le_bytes());
        page.extend_from_slice(&overflow.to_le_bytes());
    }

    /// A leaf page of these items: elements, then keys and values.
    pub(crate) fn leaf(id: u64, items: &[(Vec<u8>, Entry)]) -> Vec<u8> {
        let mut page = Vec::new();
        header(&mut page, id, LEAF, items.len() as u16, 0);
        let mut tail = Vec::new();
        let base = HEADER + items.len() * 16;
        for (index, (key, entry)) in items.iter().enumerate() {
            let at = HEADER + index * 16;
            let (kind, value) = match entry {
                Entry::Value(value) => (0u32, value.clone()),
                Entry::Inline(inner) => {
                    let mut value = vec![0u8; 16];
                    value.extend(leaf(0, inner));
                    (BUCKET, value)
                }
            };
            let pos = base + tail.len() - at;
            page.extend_from_slice(&kind.to_le_bytes());
            page.extend_from_slice(&(pos as u32).to_le_bytes());
            page.extend_from_slice(&(key.len() as u32).to_le_bytes());
            page.extend_from_slice(&(value.len() as u32).to_le_bytes());
            tail.extend_from_slice(key);
            tail.extend_from_slice(&value);
        }
        page.extend(tail);
        page
    }

    /// A file of two meta pages (the second newer), a branch page at 2
    /// pointing at the leaf pages given from 3 on, each padded to a page
    /// (or run on, with its overflow count, where larger).
    pub(crate) fn file(leaves: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, txid) in [(0u64, 1u64), (1, 2)] {
            let mut page = Vec::new();
            header(&mut page, id, META, 0, 0);
            page.extend_from_slice(&MAGIC.to_le_bytes());
            page.extend_from_slice(&2u32.to_le_bytes());
            page.extend_from_slice(&(PAGE as u32).to_le_bytes());
            page.extend_from_slice(&0u32.to_le_bytes());
            page.extend_from_slice(&2u64.to_le_bytes()); // root bucket's page
            page.extend_from_slice(&0u64.to_le_bytes()); // sequence
            page.extend_from_slice(&0u64.to_le_bytes()); // freelist
            page.extend_from_slice(&0u64.to_le_bytes()); // next page
            page.extend_from_slice(&txid.to_le_bytes());
            let checksum = fnv(&page[16..72]);
            page.extend_from_slice(&checksum.to_le_bytes());
            page.resize(PAGE, 0);
            out.extend(page);
        }
        let mut branch = Vec::new();
        header(&mut branch, 2, BRANCH, leaves.len() as u16, 0);
        for _ in 0..leaves.len() {
            branch.extend_from_slice(&0u32.to_le_bytes());
            branch.extend_from_slice(&0u32.to_le_bytes());
            branch.extend_from_slice(&0u64.to_le_bytes()); // set below
        }
        branch.resize(PAGE, 0);
        out.extend(branch);
        let mut next = 3u64;
        for (index, mut page) in leaves.into_iter().enumerate() {
            let pages = page.len().div_ceil(PAGE).max(1);
            page[0..8].copy_from_slice(&next.to_le_bytes());
            page[12..16].copy_from_slice(&((pages - 1) as u32).to_le_bytes());
            page.resize(pages * PAGE, 0);
            let at = 2 * PAGE + HEADER + index * 16 + 8;
            out[at..at + 8].copy_from_slice(&next.to_le_bytes());
            out.extend(page);
            next += pages as u64;
        }
        out
    }

    pub(crate) fn value(text: &str) -> Entry {
        Entry::Value(text.as_bytes().to_vec())
    }

    pub(crate) fn key(text: &str) -> Vec<u8> {
        text.as_bytes().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    #[test]
    fn buckets_inline_and_on_pages_large_values_and_branches() {
        let large = "x".repeat(PAGE * 2 + 100);
        let first = leaf(
            0,
            &[
                (key("a"), value("1")),
                (
                    key("b"),
                    Entry::Inline(vec![
                        (key("inner"), value("2")),
                        (key("large"), value(&large)),
                    ]),
                ),
            ],
        );
        let second = leaf(0, &[(key("c"), value("3"))]);
        let bytes = file(vec![first, second]);
        let bolt = Bolt::open(&bytes).unwrap();
        assert_eq!(bolt.txid, 2);
        let items = bolt.items(bolt.root()).unwrap();
        let keys: Vec<&[u8]> = items.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, vec![&b"a"[..], b"b", b"c"]);
        let inner = bolt.bucket(bolt.root(), b"b").unwrap().unwrap();
        match bolt.get(inner, b"large").unwrap() {
            Some(Item::Value(v)) => assert_eq!(v.len(), large.len()),
            _ => panic!("no large value"),
        }
        match bolt.get(bolt.root(), b"c").unwrap() {
            Some(Item::Value(v)) => assert_eq!(v, b"3"),
            _ => panic!("no c"),
        }
    }

    #[test]
    fn a_broken_meta_page_falls_back_to_the_other() {
        let mut bytes = file(vec![leaf(0, &[(key("a"), value("1"))])]);
        // Spoil the newer meta page's checksum.
        bytes[PAGE + 72] ^= 0xff;
        let bolt = Bolt::open(&bytes).unwrap();
        assert_eq!(bolt.txid, 1);
        assert_eq!(bolt.items(bolt.root()).unwrap().len(), 1);
        assert!(Bolt::open(b"not a database at all, and much too short").is_err());
    }
}
