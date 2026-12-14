//! ESE databases: the storage engine Windows uses for its own records.
//!
//! The Extensible Storage Engine (once called Jet Blue) is built into
//! Windows, and Windows keeps a good deal of what it remembers in it: how
//! much each program used the network and the processor (SRUM), what was
//! fetched through its web cache, what its search indexed, who connected
//! to a server's roles. Each is one file of equal pages.
//!
//! A table is a tree of pages. The pages at the bottom hold the rows; each
//! row has a key and a record. A record has three parts: columns of fixed
//! size at offsets the table's definition gives, columns of variable size
//! found through a list of where each ends, and "tagged" columns, each
//! present only in the rows that have it, found through a list of column
//! numbers. A value too large for its row is kept apart in a second tree
//! (the table's long values) and the row holds only its number. Values can
//! be stored compressed, and a tagged column can hold several values.
//!
//! The first table, the catalog, lists every table with the page its tree
//! starts on, and every column with its number, type and place.
//!
//! Only reading is done, and only what is needed to list a table's rows.
//! The engine writes changes to log files first and into the database
//! later; a database copied while its owner is running is "dirty", and its
//! newest changes are in those logs, which are not replayed here. Rows
//! marked deleted are passed over. Values compressed with the two newest
//! schemes (XPRESS9 and XPRESS10) are reported as not readable.

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};

use crate::ReadSeek;

/// One value of a row.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Integer(i64),
    Real(f64),
    Text(String),
    Binary(Vec<u8>),
}

/// The kinds of column, by the engine's numbers.
pub(crate) mod kind {
    pub const BIT: u32 = 1;
    pub const UNSIGNED_BYTE: u32 = 2;
    pub const SHORT: u32 = 3;
    pub const LONG: u32 = 4;
    pub const CURRENCY: u32 = 5;
    pub const SINGLE: u32 = 6;
    pub const DOUBLE: u32 = 7;
    pub const DATE_TIME: u32 = 8;
    pub const TEXT: u32 = 10;
    pub const LONG_TEXT: u32 = 12;
    pub const UNSIGNED_LONG: u32 = 14;
    pub const LONG_LONG: u32 = 15;
    pub const UNSIGNED_SHORT: u32 = 17;
}

#[derive(Debug, Clone)]
struct Column {
    id: u32,
    name: String,
    kind: u32,
    size: usize,
    /// Where a fixed column is in the record.
    offset: usize,
    /// 1200 for text two bytes to a character; anything else is one.
    code_page: u32,
}

#[derive(Debug, Clone, Default)]
struct Table {
    name: String,
    root: u32,
    long_values: Option<u32>,
    template: Option<String>,
    columns: Vec<Column>,
}

pub(crate) struct Database<'a> {
    file: RefCell<Box<dyn ReadSeek + 'a>>,
    page_size: usize,
    pages: u32,
    /// True if the owner had not finished writing when the file was copied.
    dirty: bool,
    tables: Vec<Table>,
    /// What the database is called where damage in it is spoken of: the
    /// path of its file.
    name: String,
}

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// One entry of a page: its key, and what is stored under the key.
struct Node {
    key: Vec<u8>,
    data: Vec<u8>,
}

/// A page, as far as walking a tree needs it.
struct Page {
    flags: u32,
    /// The entries, without the page's own first one.
    nodes: Vec<Node>,
}

const ROOT: u32 = 0x1;
const LEAF: u32 = 0x2;

impl<'a> Database<'a> {
    #[cfg(test)]
    pub(crate) fn open(file: Box<dyn ReadSeek + 'a>) -> Result<Self, String> {
        Self::open_named(file, "")
    }

    /// Opens a database. `name` is what it is called in the notes of
    /// damage found in it (see `walk`): the path of its file.
    pub(crate) fn open_named(mut file: Box<dyn ReadSeek + 'a>, name: &str) -> Result<Self, String> {
        let mut header = [0u8; 668];
        let io = |e: std::io::Error| format!("cannot read the database: {e}");
        file.seek(SeekFrom::Start(0)).map_err(io)?;
        let read = read_up_to(&mut file, &mut header).map_err(io)?;
        if read < 240 || u32_at(&header, 4) != Some(0x89AB_CDEF) {
            return Err("not an ESE database: it does not begin as one".to_string());
        }
        let page_size = u32_at(&header, 236).unwrap_or(0) as usize;
        // Before the size was recorded, it was always 4096.
        let page_size = if page_size == 0 { 4096 } else { page_size };
        if !matches!(page_size, 2048 | 4096 | 8192 | 16384 | 32768) {
            return Err(format!("a page size a database cannot have ({page_size})"));
        }
        let length = file.seek(SeekFrom::End(0)).map_err(io)?;
        let mut database = Database {
            file: RefCell::new(file),
            page_size,
            // The first two pages are the header and its copy.
            pages: (length / page_size as u64).saturating_sub(2) as u32,
            dirty: u32_at(&header, 52) == Some(2),
            tables: Vec::new(),
            name: name.to_string(),
        };
        database.tables = database.catalog()?;
        Ok(database)
    }

    /// True if the database was copied before its owner finished writing:
    /// its newest changes are then in log files and not in it.
    pub(crate) fn dirty(&self) -> bool {
        self.dirty
    }

    pub(crate) fn has_table(&self, name: &str) -> bool {
        self.table(name).is_some()
    }

    /// The names of the tables, in the order the catalog lists them.
    pub(crate) fn table_names(&self) -> Vec<&str> {
        self.tables
            .iter()
            .map(|table| table.name.as_str())
            .collect()
    }

    fn table(&self, name: &str) -> Option<&Table> {
        self.tables
            .iter()
            .find(|table| table.name.eq_ignore_ascii_case(name))
    }

    /// The columns of a table, its own and those of the table it is made
    /// from.
    fn columns(&self, table: &Table) -> Vec<Column> {
        let mut columns = Vec::new();
        if let Some(template) = table.template.as_deref().and_then(|name| self.table(name)) {
            if !std::ptr::eq(template, table) {
                columns.extend(template.columns.iter().cloned());
            }
        }
        columns.extend(table.columns.iter().cloned());
        columns
    }

    /// Gives each row of a table to `each`.
    pub(crate) fn rows(
        &self,
        name: &str,
        each: &mut dyn FnMut(&Row<'_, '_>) -> Result<(), String>,
    ) -> Result<(), String> {
        let table = self
            .table(name)
            .ok_or_else(|| format!("the database has no table {name}"))?;
        let columns = self.columns(table);
        self.walk(
            table.root,
            &format!("table {name}"),
            &mut |node, new_format| {
                each(&Row {
                    database: self,
                    table,
                    columns: &columns,
                    data: &node.data,
                    new_format,
                })
            },
        )
    }

    fn page_bytes(&self, number: u32) -> Result<Vec<u8>, String> {
        if number == 0 || number > self.pages {
            return Err(format!("page {number} is not in the database"));
        }
        let mut page = vec![0u8; self.page_size];
        let mut file = self.file.borrow_mut();
        file.seek(SeekFrom::Start((number as u64 + 1) * self.page_size as u64))
            .and_then(|_| read_up_to(&mut *file, &mut page))
            .map_err(|e| format!("cannot read page {number}: {e}"))?;
        Ok(page)
    }

    fn page(&self, number: u32) -> Result<Page, String> {
        let raw = self.page_bytes(number)?;
        // Pages of 16 KiB and up have a longer header, and keep an entry's
        // flags in the entry and not in the list of entries.
        let small = self.page_size <= 8192;
        let start = if small { 40 } else { 80 };
        let flags = u32_at(&raw, 36).unwrap_or(0);
        let used = u16_at(&raw, 32).unwrap_or(0);
        let count = u16_at(&raw, 34).unwrap_or(0) & 0x0FFF;
        let body = raw.get(start..start + used).unwrap_or(&[]);
        let mask = if small { 0x1FFF } else { 0x7FFF };
        let entry = |index: usize| -> Option<(&[u8], u8)> {
            let at = self.page_size.checked_sub((index + 1) * 4)?;
            let size = u16_at(&raw, at)?;
            let offset = u16_at(&raw, at + 2)?;
            let data = body.get(offset & mask..(offset & mask) + (size & mask))?;
            let flags = if small {
                (offset >> 13) as u8
            } else {
                data.get(1).map_or(0, |byte| byte >> 5)
            };
            Some((data, flags))
        };
        // The first entry is the page's own: on the top page of a tree a
        // description of the tree, elsewhere what its keys all begin with.
        let prefix: &[u8] = if flags & ROOT != 0 {
            &[]
        } else {
            entry(0).map_or(&[], |(data, _)| data)
        };
        let mut nodes = Vec::new();
        for index in 1..count {
            let Some((data, entry_flags)) = entry(index) else {
                continue;
            };
            // Marked deleted and not yet cleared away.
            if entry_flags & 0x2 != 0 && flags & LEAF != 0 {
                continue;
            }
            let mut at = 0;
            let mut key = Vec::new();
            if entry_flags & 0x4 != 0 {
                let shared = u16_at(data, 0).unwrap_or(0) & 0x1FFF;
                key.extend_from_slice(prefix.get(..shared.min(prefix.len())).unwrap_or(&[]));
                key.resize(shared, 0);
                at = 2;
            }
            let Some(own) = u16_at(data, at).map(|size| size & 0x1FFF) else {
                continue;
            };
            let Some(rest) = data.get(at + 2..) else {
                continue;
            };
            let own = own.min(rest.len());
            key.extend_from_slice(&rest[..own]);
            nodes.push(Node {
                key,
                data: rest[own..].to_vec(),
            });
        }
        Ok(Page { flags, nodes })
    }

    /// Every entry on the bottom pages of a tree, in order, with whether
    /// its page is of the format tagged columns are read in.
    ///
    /// A page that cannot be read, or that the tree reaches a second
    /// time, costs what is on it and below it and nothing else: it is
    /// passed over, the rest of the tree is read, and how many pages were
    /// passed over is said in the parse's notes (see `notes`), under
    /// `what`, the tree's name. Only a tree whose top page cannot be read
    /// is an error, since nothing of it can then be given.
    fn walk(
        &self,
        root: u32,
        what: &str,
        each: &mut dyn FnMut(&Node, bool) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut stack = vec![root];
        let mut seen = HashSet::new();
        let mut lost: Vec<String> = Vec::new();
        while let Some(number) = stack.pop() {
            if !seen.insert(number) {
                lost.push(format!("page {number} is reached twice"));
                continue;
            }
            let page = match self.page(number) {
                Ok(page) => page,
                Err(e) if number == root => return Err(e),
                Err(e) => {
                    lost.push(e);
                    continue;
                }
            };
            if page.flags & LEAF != 0 {
                for node in &page.nodes {
                    each(node, page.flags & 0x2000 != 0)?;
                }
            } else {
                let below: Vec<u32> = page
                    .nodes
                    .iter()
                    .filter_map(|node| u32_at(&node.data, 0))
                    .collect();
                stack.extend(below.into_iter().rev());
            }
        }
        if let Some(first) = lost.first() {
            let place = if self.name.is_empty() {
                what.to_string()
            } else {
                format!("{}: {what}", self.name)
            };
            crate::notes::add(format!(
                "{place}: {} of its pages could not be read (the first: {first}); what the \
                 others hold is given",
                lost.len()
            ));
        }
        Ok(())
    }

    /// The tables and their columns, from the catalog on page 4.
    fn catalog(&self) -> Result<Vec<Table>, String> {
        let mut tables: Vec<(u32, Table)> = Vec::new();
        self.walk(4, "the list of tables", &mut |node, _| {
            let data = &node.data;
            let (Some(owner), Some(what), Some(id), Some(value)) = (
                u32_at(data, 4),
                u16_at(data, 8),
                u32_at(data, 10),
                u32_at(data, 14),
            ) else {
                return Ok(());
            };
            // The catalog's own variable columns: the name is the first,
            // the table a table is made from the third.
            let last_fixed = data[0] as usize;
            let last_variable = data[1] as usize;
            let offsets = u16_at(data, 2).unwrap_or(0);
            let count = last_variable.saturating_sub(127);
            let variable = |index: usize| -> Option<&[u8]> {
                if index >= count {
                    return None;
                }
                let end = u16_at(data, offsets + index * 2)?;
                if end & 0x8000 != 0 {
                    return None;
                }
                let from = if index == 0 {
                    0
                } else {
                    u16_at(data, offsets + (index - 1) * 2)? & 0x7FFF
                };
                let base = offsets + count * 2;
                data.get(base + from..base + end)
            };
            let text = |bytes: &[u8]| bytes.iter().map(|&b| b as char).collect::<String>();
            let name = variable(0).map(text).unwrap_or_default();
            let fixed = |column: usize, at: usize| {
                (last_fixed >= column)
                    .then(|| u32_at(data, 4 + at))
                    .flatten()
            };
            match what {
                1 => tables.push((
                    id,
                    Table {
                        name,
                        root: value,
                        template: variable(2).map(text).filter(|name| !name.is_empty()),
                        ..Table::default()
                    },
                )),
                2 | 4 => {
                    let Some((_, table)) = tables.iter_mut().rev().find(|(id, _)| *id == owner)
                    else {
                        return Ok(());
                    };
                    if what == 4 {
                        table.long_values = Some(value);
                    } else {
                        table.columns.push(Column {
                            id,
                            name,
                            kind: value,
                            size: fixed(5, 14).unwrap_or(0) as usize,
                            code_page: fixed(7, 22).unwrap_or(0),
                            offset: (last_fixed >= 9)
                                .then(|| u16_at(data, 4 + 27))
                                .flatten()
                                .unwrap_or(0),
                        });
                    }
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(tables.into_iter().map(|(_, table)| table).collect())
    }

    /// A value kept apart from its row, by the number the row holds.
    fn long_value(&self, table: &Table, number: &[u8]) -> Result<Vec<u8>, String> {
        let root = table
            .long_values
            .ok_or("the table has no long values to look the value up in")?;
        // The tree's keys are the number, most significant byte first, and
        // for each piece of the value the place in it the piece begins.
        let wanted: Vec<u8> = number.iter().rev().copied().collect();
        let mut stack = vec![root];
        let mut seen = HashSet::new();
        let mut size: Option<usize> = None;
        let mut pieces: Vec<(usize, Vec<u8>)> = Vec::new();
        while let Some(page_number) = stack.pop() {
            if !seen.insert(page_number) {
                break;
            }
            let page = self.page(page_number)?;
            if page.flags & LEAF != 0 {
                for node in page.nodes {
                    if !node.key.starts_with(&wanted) {
                        continue;
                    }
                    if node.key.len() == wanted.len() {
                        size = u32_at(&node.data, 4).map(|size| size as usize);
                    } else if node.key.len() == wanted.len() + 4 {
                        let at = u32::from_be_bytes(node.key[wanted.len()..].try_into().unwrap());
                        pieces.push((at as usize, node.data));
                    }
                }
            } else {
                // Each entry's key is the highest below it; the last has
                // none. Only the pages that can hold the number are read.
                let mut below = Vec::new();
                for node in &page.nodes {
                    let Some(child) = u32_at(&node.data, 0) else {
                        continue;
                    };
                    let prefix = &node.key[..node.key.len().min(wanted.len())];
                    if node.key.is_empty() || prefix >= wanted.as_slice() {
                        below.push(child);
                        if !node.key.is_empty() && prefix > wanted.as_slice() {
                            break;
                        }
                    }
                }
                stack.extend(below.into_iter().rev());
            }
        }
        let size = size.ok_or("the value kept apart from its row was not found")?;
        pieces.sort_by_key(|(at, _)| *at);
        let mut out = Vec::with_capacity(size.min(1 << 24));
        // A value with a piece missing is not given short as though it
        // were whole: it is an error, and said in the parse's notes.
        let short = |why: String| {
            let place = if self.name.is_empty() {
                format!("table {}", table.name)
            } else {
                format!("{}: table {}", self.name, table.name)
            };
            crate::notes::add(format!(
                "{place}: a value kept apart from its row could not be put together ({why}); \
                 it is left out"
            ));
            format!("the value kept apart from its row is not whole: {why}")
        };
        for (index, (at, piece)) in pieces.iter().enumerate() {
            let until = pieces.get(index + 1).map_or(size, |(next, _)| *next);
            // A piece shorter than its share of the value is compressed.
            if piece.len() == until.saturating_sub(*at) {
                out.extend_from_slice(piece);
            } else {
                out.extend(decompress(piece).map_err(|e| {
                    short(format!(
                        "the piece at {at} is neither its share of the value nor compressed: {e}"
                    ))
                })?);
            }
        }
        if out.len() != size {
            return Err(short(format!(
                "{} bytes of it were found and it is {size} bytes long",
                out.len()
            )));
        }
        Ok(out)
    }
}

fn read_up_to(file: &mut dyn Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// A stored value as it was before the engine compressed it. The first
/// byte's top five bits say how.
fn decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let Some(first) = data.first() else {
        return Ok(Vec::new());
    };
    match first >> 3 {
        // Seven bits to a character, packed end to end.
        scheme @ (1 | 2) => {
            let mut out = Vec::new();
            let (mut held, mut bits) = (0u32, 0u32);
            // The low three bits are how much of the last byte is used.
            let total = (data.len() - 1).saturating_sub(1) * 8 + (first & 7) as usize + 1;
            let mut taken = 0;
            for byte in &data[1..] {
                held |= (*byte as u32) << bits;
                bits += 8;
                while bits >= 7 && taken + 7 <= total {
                    out.push((held & 0x7F) as u8);
                    if scheme == 2 {
                        out.push(0);
                    }
                    held >>= 7;
                    bits -= 7;
                    taken += 7;
                }
            }
            Ok(out)
        }
        3 => xpress(data.get(3..).unwrap_or(&[]), u16_at(data, 1).unwrap_or(0)),
        4 => Err("the value was scrubbed from the database".to_string()),
        5 | 6 => Err("the value is compressed in a way this does not read yet".to_string()),
        _ => Ok(data.to_vec()),
    }
}

/// The plain form of Microsoft's Xpress compression: runs of literal bytes
/// and of copies from what came before, told apart by a bit each.
fn xpress(data: &[u8], size: usize) -> Result<Vec<u8>, String> {
    let short = || "a compressed value ends before it should".to_string();
    let mut out: Vec<u8> = Vec::with_capacity(size);
    let (mut at, mut flags, mut left) = (0usize, 0u32, 0u32);
    // Where a length's second half-byte is waiting to be used.
    let mut half: Option<usize> = None;
    while out.len() < size {
        if left == 0 {
            flags = u32_at(data, at).ok_or_else(short)?;
            at += 4;
            left = 32;
        }
        left -= 1;
        if flags & (1 << left) == 0 {
            out.push(*data.get(at).ok_or_else(short)?);
            at += 1;
            continue;
        }
        let pair = u16_at(data, at).ok_or_else(short)?;
        at += 2;
        let distance = (pair >> 3) + 1;
        let mut length = pair & 7;
        if length == 7 {
            let nibble = match half.take() {
                Some(shared) => (data[shared] >> 4) as usize,
                None => {
                    half = Some(at);
                    at += 1;
                    (*data.get(at - 1).ok_or_else(short)? & 0x0F) as usize
                }
            };
            length = nibble;
            if length == 15 {
                length = *data.get(at).ok_or_else(short)? as usize;
                at += 1;
                if length == 255 {
                    length = u16_at(data, at).ok_or_else(short)?;
                    at += 2;
                    if length == 0 {
                        length = u32_at(data, at).ok_or_else(short)? as usize;
                        at += 4;
                    }
                    if length < 15 + 7 {
                        return Err("a compressed value is damaged".to_string());
                    }
                    length -= 15 + 7;
                }
                length += 15;
            }
            length += 7;
        }
        length += 3;
        if distance > out.len() {
            return Err("a compressed value copies from before its start".to_string());
        }
        for _ in 0..length.min(size - out.len()) {
            out.push(out[out.len() - distance]);
        }
    }
    Ok(out)
}

/// One row, read by the names of its table's columns.
pub(crate) struct Row<'r, 'a> {
    database: &'r Database<'a>,
    table: &'r Table,
    columns: &'r [Column],
    data: &'r [u8],
    new_format: bool,
}

impl Row<'_, '_> {
    fn column(&self, name: &str) -> Option<&Column> {
        self.columns
            .iter()
            .find(|column| column.name.eq_ignore_ascii_case(name))
    }

    /// The bytes of each value a column holds in this row: none if it is
    /// empty, several for a column that holds several.
    fn raw(&self, column: &Column) -> Result<Vec<Vec<u8>>, String> {
        let data = self.data;
        if data.len() < 4 {
            return Ok(Vec::new());
        }
        let last_fixed = data[0] as u32;
        let last_variable = data[1] as u32;
        let offsets = u16_at(data, 2).unwrap_or(0);
        if column.id < 128 {
            if column.id > last_fixed {
                return Ok(Vec::new());
            }
            // One bit for each fixed column says whether it is empty.
            let bitmap = offsets.saturating_sub((last_fixed as usize).div_ceil(8));
            let Some(bit) = (column.id as usize).checked_sub(1) else {
                return Ok(Vec::new());
            };
            if data
                .get(bitmap + bit / 8)
                .is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
            {
                return Ok(Vec::new());
            }
            let at = column.offset;
            return Ok(data
                .get(at..at + column.size)
                .map(|value| vec![value.to_vec()])
                .unwrap_or_default());
        }
        let count = last_variable.saturating_sub(127) as usize;
        let variable_data = offsets + count * 2;
        if column.id < 256 {
            let index = column.id as usize - 128;
            if index >= count {
                return Ok(Vec::new());
            }
            let Some(end) = u16_at(data, offsets + index * 2) else {
                return Ok(Vec::new());
            };
            if end & 0x8000 != 0 {
                return Ok(Vec::new());
            }
            let from = if index == 0 {
                0
            } else {
                u16_at(data, offsets + (index - 1) * 2).unwrap_or(0) & 0x7FFF
            };
            return Ok(data
                .get(variable_data + from..variable_data + end)
                .map(|value| vec![value.to_vec()])
                .unwrap_or_default());
        }

        // The tagged columns begin where the variable ones end: a list of
        // (column, place) pairs, then the values.
        let tagged_start = variable_data
            + if count == 0 {
                0
            } else {
                u16_at(data, offsets + (count - 1) * 2).unwrap_or(0) & 0x7FFF
            };
        let Some(tagged) = data.get(tagged_start..).filter(|tagged| tagged.len() >= 4) else {
            return Ok(Vec::new());
        };
        if !self.new_format {
            return Err(
                "the row's tagged columns are in an older format this does not read".into(),
            );
        }
        let small = self.database.page_size <= 8192;
        let mask = if small { 0x1FFF } else { 0x7FFF };
        let entries = (u16_at(tagged, 2).unwrap_or(0) & mask) / 4;
        for index in 0..entries {
            let (Some(id), Some(place)) =
                (u16_at(tagged, index * 4), u16_at(tagged, index * 4 + 2))
            else {
                break;
            };
            if id as u32 != column.id {
                continue;
            }
            let from = place & mask;
            let until = if index + 1 < entries {
                u16_at(tagged, (index + 1) * 4 + 2).unwrap_or(0) & mask
            } else {
                tagged.len()
            };
            let Some(mut value) = tagged.get(from..until.max(from)) else {
                return Ok(Vec::new());
            };
            // A byte of flags comes first: always on large pages, where
            // the place says so on small ones.
            let mut flags = 0u8;
            if !small || place & 0x4000 != 0 {
                flags = value.first().copied().unwrap_or(0);
                value = value.get(1..).unwrap_or(&[]);
            }
            let empty = if small {
                place & 0x2000 != 0
            } else {
                flags & 0x20 != 0
            };
            if empty {
                return Ok(Vec::new());
            }
            return self.tagged_values(value, flags);
        }
        Ok(Vec::new())
    }

    /// The values in a tagged column's bytes, by what its flags say: kept
    /// apart, compressed, or several values together.
    fn tagged_values(&self, value: &[u8], flags: u8) -> Result<Vec<Vec<u8>>, String> {
        const COMPRESSED: u8 = 0x02;
        const APART: u8 = 0x04;
        const SEVERAL: u8 = 0x08;
        const TWO: u8 = 0x10;
        let mut values: Vec<Vec<u8>> = if flags & TWO != 0 {
            // The first value's size, then the two values.
            let first = value.first().copied().unwrap_or(0) as usize;
            let rest = value.get(1..).unwrap_or(&[]);
            let first = first.min(rest.len());
            vec![rest[..first].to_vec(), rest[first..].to_vec()]
        } else if flags & SEVERAL != 0 {
            // A list of where each value begins, then the values.
            let count = (u16_at(value, 0).unwrap_or(0) & 0x7FFF) / 2;
            let mut out = Vec::with_capacity(count);
            for index in 0..count {
                let Some(from) = u16_at(value, index * 2) else {
                    break;
                };
                let until = if index + 1 < count {
                    u16_at(value, (index + 1) * 2).unwrap_or(0) & 0x7FFF
                } else {
                    value.len()
                };
                let piece = value.get(from & 0x7FFF..until).unwrap_or(&[]);
                out.push(if from & 0x8000 != 0 {
                    self.database.long_value(self.table, piece)?
                } else {
                    piece.to_vec()
                });
            }
            out
        } else if flags & APART != 0 {
            vec![self.database.long_value(self.table, value)?]
        } else {
            vec![value.to_vec()]
        };
        if flags & COMPRESSED != 0 && flags & APART == 0 {
            if let Some(first) = values.first_mut() {
                *first = decompress(first)?;
            }
        }
        Ok(values)
    }

    fn decode(&self, column: &Column, raw: &[u8]) -> Value {
        let integer = |signed: bool| -> Value {
            let mut bytes = [0u8; 8];
            let size = raw.len().min(8);
            bytes[..size].copy_from_slice(&raw[..size]);
            let value = i64::from_le_bytes(bytes);
            let shift = 64 - 8 * size as u32;
            Value::Integer(if signed && shift < 64 {
                (value << shift) >> shift
            } else {
                value
            })
        };
        match column.kind {
            kind::BIT | kind::UNSIGNED_BYTE | kind::UNSIGNED_LONG | kind::UNSIGNED_SHORT => {
                integer(false)
            }
            kind::SHORT | kind::LONG | kind::CURRENCY | kind::LONG_LONG | kind::DATE_TIME => {
                integer(true)
            }
            kind::SINGLE if raw.len() >= 4 => {
                Value::Real(f32::from_le_bytes(raw[..4].try_into().unwrap()) as f64)
            }
            kind::DOUBLE if raw.len() >= 8 => {
                Value::Real(f64::from_le_bytes(raw[..8].try_into().unwrap()))
            }
            kind::TEXT | kind::LONG_TEXT => Value::Text(if column.code_page == 1200 {
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
                    .trim_end_matches('\0')
                    .to_string()
            } else {
                raw.iter()
                    .take_while(|b| **b != 0)
                    .map(|&b| b as char)
                    .collect()
            }),
            _ => Value::Binary(raw.to_vec()),
        }
    }

    /// Every value the column holds in this row.
    pub(crate) fn values(&self, name: &str) -> Result<Vec<Value>, String> {
        let Some(column) = self.column(name) else {
            return Ok(Vec::new());
        };
        Ok(self
            .raw(column)?
            .iter()
            .map(|raw| self.decode(column, raw))
            .collect())
    }

    /// The column's value, or its first if it holds several. A value that
    /// cannot be read is given as none.
    pub(crate) fn value(&self, name: &str) -> Option<Value> {
        self.values(name).ok()?.into_iter().next()
    }

    pub(crate) fn integer(&self, name: &str) -> Option<i64> {
        match self.value(name)? {
            Value::Integer(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn text(&self, name: &str) -> Option<String> {
        match self.value(name)? {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn binary(&self, name: &str) -> Option<Vec<u8>> {
        match self.value(name)? {
            Value::Binary(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// A column that holds a date as the engine's own kind does: days since
    /// 30 December 1899, with the time as the fraction. As UTC epoch ms.
    pub(crate) fn ole_time(&self, name: &str) -> Option<i64> {
        let days = f64::from_bits(self.integer(name)? as u64);
        (days.is_finite() && days > 0.0).then(|| ((days - 25_569.0) * 86_400_000.0).round() as i64)
    }

    /// The names of the table's columns, with the engine's number for each
    /// one's kind.
    pub(crate) fn column_names(&self) -> Vec<(&str, u32)> {
        self.columns
            .iter()
            .map(|column| (column.name.as_str(), column.kind))
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod build {
    //! A database for tests: 4096-byte pages, every table's rows on one
    //! page, values kept apart on one more. Real databases, with trees of
    //! pages, large pages and compressed values, were read while this was
    //! written; what is here is enough to test the parsers that use it.
    use super::*;

    /// A column to create: its number (below 128 fixed, below 256
    /// variable, else tagged), name, kind and size.
    pub(crate) type ColumnOf = (u32, &'static str, u32, usize);

    /// A table to create, with each row as its columns' bytes in order
    /// (`None` for empty).
    pub(crate) struct TableOf {
        pub(crate) name: &'static str,
        pub(crate) columns: Vec<ColumnOf>,
        pub(crate) rows: Vec<Vec<Option<Vec<u8>>>>,
    }

    const PAGE: usize = 4096;

    fn page(nodes: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; PAGE];
        let mut body = vec![0u8; 16];
        let mut tags = vec![(16u16, 0u16)];
        for node in nodes {
            // No part of the key is shared: its size, then nothing.
            tags.push((node.len() as u16 + 2, body.len() as u16));
            body.extend([0, 0]);
            body.extend(node);
        }
        out[40..40 + body.len()].copy_from_slice(&body);
        out[32..34].copy_from_slice(&(body.len() as u16).to_le_bytes());
        out[34..36].copy_from_slice(&(tags.len() as u16).to_le_bytes());
        out[36..40].copy_from_slice(&(ROOT | LEAF | 0x2000).to_le_bytes());
        for (index, (size, offset)) in tags.iter().enumerate() {
            let at = PAGE - (index + 1) * 4;
            out[at..at + 2].copy_from_slice(&size.to_le_bytes());
            out[at + 2..at + 4].copy_from_slice(&offset.to_le_bytes());
        }
        out
    }

    /// Where each fixed column of a table is in its records.
    fn fixed_offsets(columns: &[ColumnOf]) -> Vec<usize> {
        let mut at = 4;
        columns
            .iter()
            .map(|(id, _, _, size)| {
                let here = at;
                if *id < 128 {
                    at += size;
                }
                here
            })
            .collect()
    }

    fn record(columns: &[ColumnOf], row: &[Option<Vec<u8>>]) -> Vec<u8> {
        let offsets = fixed_offsets(columns);
        let last_fixed = columns
            .iter()
            .map(|c| c.0)
            .filter(|id| *id < 128)
            .max()
            .unwrap_or(0);
        let last_variable = columns
            .iter()
            .map(|c| c.0)
            .filter(|id| (128..256).contains(id))
            .max()
            .unwrap_or(127);
        let fixed_end = columns
            .iter()
            .zip(&offsets)
            .filter(|(c, _)| c.0 < 128)
            .map(|(c, at)| at + c.3)
            .max()
            .unwrap_or(4);
        let mut out = vec![0u8; fixed_end];
        let mut empty = vec![0u8; (last_fixed as usize).div_ceil(8)];
        let (mut ends, mut variable) = (Vec::new(), Vec::new());
        let (mut tags, mut tagged) = (Vec::new(), Vec::new());
        // A row given fewer values than there are columns has the rest
        // empty.
        let values = row.iter().chain(std::iter::repeat(&None));
        for ((column, at), value) in columns.iter().zip(&offsets).zip(values) {
            match (column.0, value) {
                (id, Some(value)) if id < 128 => out[*at..*at + column.3].copy_from_slice(value),
                (id, None) if id < 128 => empty[(id as usize - 1) / 8] |= 1 << ((id - 1) % 8),
                (id, value) if id < 256 => {
                    variable.extend(value.iter().flatten());
                    let end = variable.len() as u16 | if value.is_none() { 0x8000 } else { 0 };
                    ends.extend(end.to_le_bytes());
                }
                (id, Some(value)) => {
                    tags.push((id as u16, tagged.len() as u16));
                    tagged.extend(value);
                }
                _ => {}
            }
        }
        out[0] = last_fixed as u8;
        out[1] = last_variable as u8;
        out.extend(&empty);
        let variable_offsets = out.len() as u16;
        out[2..4].copy_from_slice(&variable_offsets.to_le_bytes());
        out.extend(&ends);
        out.extend(&variable);
        let list = tags.len() as u16 * 4;
        for (id, at) in &tags {
            out.extend(id.to_le_bytes());
            // Every tagged value here begins with its byte of flags.
            out.extend(((list + at) | 0x4000).to_le_bytes());
        }
        out.extend(&tagged);
        out
    }

    /// A tagged value with its flags in front.
    pub(crate) fn tagged(flags: u8, value: &[u8]) -> Option<Vec<u8>> {
        let mut out = vec![flags];
        out.extend(value);
        Some(out)
    }

    /// A row of the catalog: who it belongs to, what it is, its number,
    /// and the three numbers and the name that say the rest.
    fn listed(
        owner: u32,
        what: u16,
        id: u32,
        value: u32,
        size: u32,
        offset: u16,
        name: &str,
    ) -> Vec<u8> {
        let mut out = vec![0u8; 33];
        out[0] = 9;
        out[1] = 128;
        out[4..8].copy_from_slice(&owner.to_le_bytes());
        out[8..10].copy_from_slice(&what.to_le_bytes());
        out[10..14].copy_from_slice(&id.to_le_bytes());
        out[14..18].copy_from_slice(&value.to_le_bytes());
        out[18..22].copy_from_slice(&size.to_le_bytes());
        // Text two bytes to a character.
        out[26..30].copy_from_slice(&1200u32.to_le_bytes());
        out[31..33].copy_from_slice(&offset.to_le_bytes());
        out.extend([0, 0]);
        out[2..4].copy_from_slice(&35u16.to_le_bytes());
        out.extend((name.len() as u16).to_le_bytes());
        out.extend(name.as_bytes());
        out
    }

    /// A database of the tables given. `apart` are values kept apart from
    /// their rows, for the first table: each a number and its bytes.
    pub(crate) fn database(tables: &[TableOf], apart: &[(u32, Vec<u8>)], dirty: bool) -> Vec<u8> {
        let mut header = vec![0u8; PAGE];
        header[4..8].copy_from_slice(&0x89AB_CDEFu32.to_le_bytes());
        header[52..56].copy_from_slice(&(if dirty { 2u32 } else { 3 }).to_le_bytes());
        header[236..240].copy_from_slice(&(PAGE as u32).to_le_bytes());
        // The header, its copy, then pages 1 to 3, which nothing here uses.
        let mut out = header.clone();
        out.extend(&header);
        out.extend(vec![0u8; PAGE * 3]);
        let apart_page = 5 + tables.len() as u32;
        let mut catalog = Vec::new();
        let mut pages = Vec::new();
        for (index, table) in tables.iter().enumerate() {
            let owner = index as u32 + 10;
            catalog.push(listed(owner, 1, owner, 5 + index as u32, 0, 0, table.name));
            let offsets = fixed_offsets(&table.columns);
            for (column, at) in table.columns.iter().zip(&offsets) {
                catalog.push(listed(
                    owner,
                    2,
                    column.0,
                    column.2,
                    column.3 as u32,
                    *at as u16,
                    column.1,
                ));
            }
            if index == 0 && !apart.is_empty() {
                catalog.push(listed(owner, 4, 0, apart_page, 0, 0, "LV"));
            }
            let rows: Vec<Vec<u8>> = table
                .rows
                .iter()
                .map(|row| record(&table.columns, row))
                .collect();
            pages.push(page(&rows));
        }
        out.extend(page(&catalog));
        for table_page in pages {
            out.extend(table_page);
        }
        // Each value kept apart: an entry under its number giving its
        // size, then its bytes in one piece under the number and zero.
        let mut nodes = Vec::new();
        for (number, bytes) in apart {
            let key = number.to_be_bytes();
            let mut head = (key.len() as u16).to_le_bytes().to_vec();
            head.extend(key);
            head.extend(1u32.to_le_bytes());
            head.extend((bytes.len() as u32).to_le_bytes());
            let mut piece = 8u16.to_le_bytes().to_vec();
            piece.extend(key);
            piece.extend(0u32.to_be_bytes());
            piece.extend(bytes);
            nodes.push(head);
            nodes.push(piece);
        }
        if !apart.is_empty() {
            out.extend(keyed_page(&nodes));
        }
        out
    }

    /// A page whose entries bring their own keys.
    fn keyed_page(nodes: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; PAGE];
        let mut body = vec![0u8; 16];
        let mut tags = vec![(16u16, 0u16)];
        for node in nodes {
            tags.push((node.len() as u16, body.len() as u16));
            body.extend(node);
        }
        out[40..40 + body.len()].copy_from_slice(&body);
        out[32..34].copy_from_slice(&(body.len() as u16).to_le_bytes());
        out[34..36].copy_from_slice(&(tags.len() as u16).to_le_bytes());
        out[36..40].copy_from_slice(&(ROOT | LEAF | 0x2000 | 0x80).to_le_bytes());
        for (index, (size, offset)) in tags.iter().enumerate() {
            let at = PAGE - (index + 1) * 4;
            out[at..at + 2].copy_from_slice(&size.to_le_bytes());
            out[at + 2..at + 4].copy_from_slice(&offset.to_le_bytes());
        }
        out
    }

    pub(crate) fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_value_with_a_piece_missing_is_an_error_and_not_a_short_value() {
        let mut raw = sample();
        // The one piece of the value numbered 9: its key is the number and
        // where in the value the piece begins. Under another number it is
        // no longer this value's.
        let piece = [8, 0, 0, 0, 0, 9, 0, 0, 0, 0];
        let at = raw
            .windows(piece.len())
            .position(|window| window == piece)
            .expect("the piece is in the database");
        raw[at + 5] = 7;
        let (read, said) = crate::notes::taking(|| {
            let database = Database::open_named(Box::new(Cursor::new(&raw)), "SRUDB.dat").unwrap();
            let mut read = Vec::new();
            database
                .rows("things", &mut |row| {
                    read.push((row.integer("Id"), row.values("Apart")));
                    Ok(())
                })
                .unwrap();
            read
        });
        assert_eq!(read[0].0, Some(7));
        let error = read[0].1.as_ref().unwrap_err();
        assert!(
            error.contains("0 bytes of it were found and it is 23 bytes long"),
            "{error}"
        );
        // The row that has no such value is not touched by it.
        assert_eq!(read[1].1, Ok(Vec::new()));
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("SRUDB.dat: table things: a value kept apart"));
    }

    /// `raw` with the tree on page `top` given a second level: its top
    /// page now points to a copy of what it held, to a page that is not in
    /// the database, and to another copy.
    fn with_a_missing_page(raw: &[u8], top: usize) -> Vec<u8> {
        const PAGE: usize = 4096;
        let mut out = raw.to_vec();
        let held = raw[(top + 1) * PAGE..(top + 2) * PAGE].to_vec();
        let first = (out.len() / PAGE - 1) as u32;
        out.extend(&held);
        out.extend(&held);
        // An entry of a page above the bottom: no key, and the page below.
        let mut branch = vec![0u8; PAGE];
        let mut body = vec![0u8; 16];
        let mut tags = vec![(16u16, 0u16)];
        for below in [first, 9_999, first + 1] {
            tags.push((6, body.len() as u16));
            body.extend([0, 0]);
            body.extend(below.to_le_bytes());
        }
        branch[40..40 + body.len()].copy_from_slice(&body);
        branch[32..34].copy_from_slice(&(body.len() as u16).to_le_bytes());
        branch[34..36].copy_from_slice(&(tags.len() as u16).to_le_bytes());
        branch[36..40].copy_from_slice(&ROOT.to_le_bytes());
        for (index, (size, offset)) in tags.iter().enumerate() {
            let at = PAGE - (index + 1) * 4;
            branch[at..at + 2].copy_from_slice(&size.to_le_bytes());
            branch[at + 2..at + 4].copy_from_slice(&offset.to_le_bytes());
        }
        out[(top + 1) * PAGE..(top + 2) * PAGE].copy_from_slice(&branch);
        out
    }

    #[test]
    fn a_page_that_cannot_be_read_costs_only_what_is_on_it() {
        let ids = |database: &Database| {
            let mut ids = Vec::new();
            database
                .rows("things", &mut |row| {
                    ids.push(row.integer("Id"));
                    Ok(())
                })
                .unwrap();
            ids
        };
        // A page of the table: the rows of the pages either side of it
        // are given, and the loss is said.
        let raw = with_a_missing_page(&sample(), 5);
        let (found, said) = crate::notes::taking(|| {
            let database = Database::open_named(Box::new(Cursor::new(&raw)), "SRUDB.dat").unwrap();
            ids(&database)
        });
        assert_eq!(found, [Some(7), Some(8), Some(7), Some(8)]);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("SRUDB.dat: table things: 1 of its pages could not be read"));
        assert!(said[0].contains("page 9999 is not in the database"));

        // A page of the list of tables: the tables the other pages list
        // are still there.
        let raw = with_a_missing_page(&sample(), 4);
        let (found, said) = crate::notes::taking(|| {
            let database = Database::open_named(Box::new(Cursor::new(&raw)), "SRUDB.dat").unwrap();
            assert_eq!(database.table_names(), ["things", "things"]);
            ids(&database)
        });
        assert_eq!(found, [Some(7), Some(8)]);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("SRUDB.dat: the list of tables: 1 of its pages"));
    }
    use std::io::Cursor;

    fn sample() -> Vec<u8> {
        use build::{tagged, wide, TableOf};
        // "aaaaaaaaaa" as the engine packs seven bits to a character of text
        // that has two bytes to each: the
        // first byte says so, and that the last byte is used in full.
        let mut packed = vec![(2 << 3) | 5];
        let mut bits = 0u128;
        for index in 0..10 {
            bits |= (b'a' as u128) << (index * 7);
        }
        packed.extend(&bits.to_le_bytes()[..9]);
        build::database(
            &[TableOf {
                name: "things",
                columns: vec![
                    (1, "Id", kind::LONG, 4),
                    (2, "When", kind::DATE_TIME, 8),
                    (3, "Small", kind::SHORT, 2),
                    (128, "Name", kind::TEXT, 0),
                    (129, "Note", kind::TEXT, 0),
                    (256, "Blob", 11, 0),
                    (257, "Packed", kind::LONG_TEXT, 0),
                    (258, "Several", kind::LONG, 0),
                    (259, "Apart", 11, 0),
                ],
                rows: vec![
                    vec![
                        Some(7i32.to_le_bytes().to_vec()),
                        Some(45_000.5f64.to_le_bytes().to_vec()),
                        Some((-2i16).to_le_bytes().to_vec()),
                        Some(wide("first")),
                        None,
                        tagged(0, &[1, 2, 3]),
                        tagged(0x02, &packed),
                        // Two values: the first's size, then both.
                        tagged(0x10 | 0x08, &[4, 1, 0, 0, 0, 2, 0, 0, 0]),
                        tagged(0x04, &9u32.to_le_bytes()),
                    ],
                    vec![
                        Some(8i32.to_le_bytes().to_vec()),
                        None,
                        None,
                        None,
                        Some(wide("only a note")),
                    ],
                ],
            }],
            &[(9, b"kept apart from its row".to_vec())],
            true,
        )
    }

    #[test]
    fn rows_are_read_by_column_name_whatever_kind_of_column() {
        let raw = sample();
        let database = Database::open(Box::new(Cursor::new(&raw))).unwrap();
        assert!(database.dirty());
        assert_eq!(database.table_names(), vec!["things"]);
        let mut rows = Vec::new();
        database
            .rows("things", &mut |row| {
                rows.push((
                    row.integer("id"),
                    row.ole_time("When"),
                    row.integer("Small"),
                    row.text("Name"),
                    row.text("Note"),
                    row.binary("Blob"),
                    row.text("Packed"),
                    row.values("Several").unwrap(),
                    row.binary("Apart"),
                    row.integer("Missing"),
                ));
                Ok(())
            })
            .unwrap();
        assert_eq!(rows.len(), 2);
        let first = &rows[0];
        assert_eq!(first.0, Some(7));
        // Day 45,000.5 is noon on 15 March 2023.
        assert_eq!(first.1, Some(1_678_881_600_000));
        assert_eq!(first.2, Some(-2));
        assert_eq!(first.3.as_deref(), Some("first"));
        assert_eq!(first.4, None);
        assert_eq!(first.5, Some(vec![1, 2, 3]));
        assert_eq!(first.6.as_deref(), Some("aaaaaaaaaa"));
        assert_eq!(first.7, vec![Value::Integer(1), Value::Integer(2)]);
        assert_eq!(first.8.as_deref(), Some(&b"kept apart from its row"[..]));
        assert_eq!(first.9, None);
        let second = &rows[1];
        assert_eq!((second.0, second.1, second.2), (Some(8), None, None));
        assert_eq!(second.3, None);
        assert_eq!(second.4.as_deref(), Some("only a note"));
        assert_eq!(second.5, None);
        assert!(database.rows("other", &mut |_| Ok(())).is_err());
    }

    #[test]
    fn compressed_values_come_back_as_they_were() {
        // Literals, then a copy of the three before, then more literals:
        // the first 32 flags say which, most significant first.
        let mut packed = vec![3 << 3, 9, 0];
        packed.extend(0b0001_0000_0000_0000_0000_0000_0000_0000u32.to_le_bytes());
        packed.extend(b"abc");
        // Three back, length 3 (the least there is).
        packed.extend((((3 - 1) << 3) as u16).to_le_bytes());
        packed.extend(b"xyz");
        assert_eq!(decompress(&packed).unwrap(), b"abcabcxyz");
        assert_eq!(decompress(b"").unwrap(), b"");
        assert!(decompress(&[5 << 3, 1, 2]).is_err());
        assert!(decompress(&[3 << 3, 9, 0, 0xFF]).is_err());
        // Two characters, two bytes each when unpacked.
        let wide = [(2 << 3) | 5, b'h' | (b'i' << 7), b'i' >> 1];
        assert_eq!(decompress(&wide).unwrap(), b"h\0i\0");
    }

    #[test]
    fn damage_is_an_error_and_never_a_panic() {
        assert!(Database::open(Box::new(Cursor::new(b"not a database".to_vec()))).is_err());
        let raw = sample();
        let read_all = |data: &[u8]| {
            if let Ok(database) = Database::open(Box::new(Cursor::new(data.to_vec()))) {
                for name in database.table_names() {
                    let _ = database.rows(name, &mut |row| {
                        for (column, _) in row.column_names() {
                            let _ = row.values(column);
                        }
                        Ok(())
                    });
                }
            }
        };
        for end in (0..raw.len()).step_by(997) {
            read_all(&raw[..end]);
        }
        // Every byte of the catalog, the table and the values kept apart.
        for at in 5 * 4096..raw.len() {
            if raw[at] == 0 && at % 7 != 0 {
                continue;
            }
            for byte in [0xFF, 0x00, 0x7F] {
                let mut wild = raw.clone();
                wild[at] = byte;
                read_all(&wild);
            }
        }
    }

    /// Prints a table of a database named in the environment, for looking
    /// at a real one while writing a parser:
    /// `ESE_FILE=... [ESE_TABLE=...] [ESE_ROWS=5] cargo test ese::tests::dump -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn dump() {
        let path = std::env::var("ESE_FILE").expect("ESE_FILE");
        let file = std::fs::File::open(&path).unwrap();
        let database = Database::open(Box::new(file)).unwrap();
        println!(
            "page size {}, dirty {}",
            database.page_size,
            database.dirty()
        );
        let wanted = std::env::var("ESE_TABLE").ok();
        let limit: usize = std::env::var("ESE_ROWS")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(3);
        for name in database.table_names() {
            if wanted
                .as_deref()
                .is_some_and(|wanted| !wanted.eq_ignore_ascii_case(name))
            {
                continue;
            }
            let mut count = 0usize;
            let mut failed = 0usize;
            let outcome = database.rows(name, &mut |row| {
                if count < limit {
                    let shown: Vec<String> = row
                        .column_names()
                        .iter()
                        .filter_map(|(column, _)| match row.values(column) {
                            Ok(values) if values.is_empty() => None,
                            Ok(values) => Some(format!("{column}={values:?}")),
                            Err(reason) => Some(format!("{column}=!{reason}")),
                        })
                        .collect();
                    println!(
                        "  {}",
                        shown.join(" | ").chars().take(1500).collect::<String>()
                    );
                }
                for (column, _) in row.column_names() {
                    failed += row.values(column).is_err() as usize;
                }
                count += 1;
                Ok(())
            });
            println!("{name}: {count} rows, {failed} unreadable values, {outcome:?}");
        }
    }
}
