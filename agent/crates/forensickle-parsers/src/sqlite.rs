//! SQLite database files: what browsers and Windows itself keep history in.
//!
//! A database is a file of equal pages. Each table is a tree of pages: the
//! pages at the bottom hold the rows, each row a record of typed values
//! with a number of its own, and the pages above say which page holds
//! which rows. The first page lists the tables, each with the page its
//! tree starts on and the statement that created it, which is where the
//! names of its columns come from.
//!
//! A program that has a database open does not write its changes into it
//! at once. It appends the changed pages to a second file beside it, the
//! write-ahead log (`-wal`), and copies them into the database later. So
//! the newest rows, which are the ones an investigation most wants, are
//! often only in the log. What is read here is the database as the program
//! itself would see it: each page from the log where the log has a
//! committed copy of it, from the database file where it has not.
//!
//! Other programs keep the older way: before changing a page, the page as
//! it was is copied to a journal beside the database (`-journal`), and the
//! journal is cleared when the change is complete. A journal that still
//! holds pages is a change that was never completed, part of which is in
//! the database file. The pages are read from the journal, as SQLite puts
//! them back before it reads, so that what is reported is what was there
//! and not what was half written.
//!
//! A row holds only the columns its table had when the row was written. A
//! column added to the table later is, for that row, the default the column
//! was added with, and that is what is given for it. A column whose value is
//! worked out from others each time it is read is not in the row at all.
//!
//! `parity/check_sqlite_reader.py` holds this reader against SQLite itself,
//! on any database and on databases it makes.
//!
//! Only reading is done, and only what is needed to list a table's rows.
//! Not read: rows deleted and not yet overwritten, the older copies of
//! pages a log still holds, and tables kept without row numbers.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};

use crate::{ParseError, ReadSeek, SourceFile};

/// One value of a row.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    pub(crate) fn integer(&self) -> Option<i64> {
        match self {
            Value::Integer(value) => Some(*value),
            // A whole number kept as a real one is still that number.
            Value::Real(value) if value.fract() == 0.0 => Some(*value as i64),
            _ => None,
        }
    }

    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn blob(&self) -> Option<&[u8]> {
        match self {
            Value::Blob(bytes) => Some(bytes),
            _ => None,
        }
    }
}

/// What is done with each row found: its number and its values.
type EachRecord<'f> = dyn FnMut(i64, &[Value]) -> Result<(), String> + 'f;

/// What a walk of a tree comes to next: a page, or a row that a page of
/// pointers held between two of the pages below it.
enum Next {
    Page(u32),
    Row(Vec<u8>),
}

/// A table the database lists.
#[derive(Debug, Clone)]
struct Table {
    name: String,
    root: u32,
    columns: Vec<String>,
    /// The column that is the row's own number, which a record leaves empty.
    row_number: Option<usize>,
    /// What each column is in a row written before the column was added.
    defaults: Vec<Option<Value>>,
}

pub(crate) struct Database<'a> {
    file: RefCell<Box<dyn ReadSeek + 'a>>,
    page_size: usize,
    /// How much of each page is the database's to use.
    usable: usize,
    /// 1 for UTF-8, 2 and 3 for the two orders of UTF-16.
    encoding: u32,
    pages: u32,
    wal: Vec<u8>,
    /// Where in the log the newest committed copy of a page is.
    in_wal: HashMap<u32, usize>,
    journal: Vec<u8>,
    /// Where in an unfinished rollback journal a page is as it was before
    /// the change that was never completed.
    in_journal: HashMap<u32, usize>,
    tables: Vec<Table>,
}

fn be16(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// A number written in one to nine bytes, seven bits to a byte.
fn varint(data: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for index in 0..9 {
        let byte = *data.get(at + index)?;
        if index == 8 {
            return Some(((value << 8) | byte as u64, 9));
        }
        value = (value << 7) | (byte & 0x7F) as u64;
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

/// The log's running check over a stretch of bytes, eight at a time.
fn checksum(data: &[u8], big_endian: bool, mut sums: (u32, u32)) -> (u32, u32) {
    for pair in data.chunks_exact(8) {
        let word = |bytes: &[u8]| {
            let bytes: [u8; 4] = bytes.try_into().unwrap();
            if big_endian {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            }
        };
        sums.0 = sums.0.wrapping_add(word(&pair[..4])).wrapping_add(sums.1);
        sums.1 = sums.1.wrapping_add(word(&pair[4..])).wrapping_add(sums.0);
    }
    sums
}

/// The pages a log holds a committed copy of, each with where its newest
/// copy starts, and how many pages the database has after the last commit.
fn committed(wal: &[u8], page_size: usize) -> (HashMap<u32, usize>, Option<u32>) {
    let mut found = HashMap::new();
    let mut size = None;
    let magic = be32(wal, 0).unwrap_or(0);
    if wal.len() < 32 || magic & 0xFFFF_FFFE != 0x377F_0682 {
        return (found, size);
    }
    if be32(wal, 8) != Some(page_size as u32) {
        return (found, size);
    }
    let big_endian = magic & 1 == 1;
    let salts = &wal[16..24];
    let mut sums = checksum(&wal[..24], big_endian, (0, 0));
    if (be32(wal, 24), be32(wal, 28)) != (Some(sums.0), Some(sums.1)) {
        return (found, size);
    }
    // Frames since the last commit are not yet part of the database.
    let mut pending: Vec<(u32, usize)> = Vec::new();
    let mut at = 32;
    while let Some(frame) = wal.get(at..at + 24 + page_size) {
        // A frame left from before the log was last restarted has other
        // salts, or does not continue the check: the log ends before it.
        if &frame[8..16] != salts {
            break;
        }
        sums = checksum(&frame[..8], big_endian, sums);
        sums = checksum(&frame[24..], big_endian, sums);
        if (be32(frame, 16), be32(frame, 20)) != (Some(sums.0), Some(sums.1)) {
            break;
        }
        let page = be32(frame, 0).unwrap_or(0);
        pending.push((page, at + 24));
        let after_commit = be32(frame, 4).unwrap_or(0);
        if after_commit != 0 {
            found.extend(pending.drain(..));
            size = Some(after_commit);
        }
        at += 24 + page_size;
    }
    (found, size)
}

/// A statement with its comments taken out: `-- to the end of the line`
/// and `/* between these */`, where they are not inside quotes. A comment
/// may hold a comma, a bracket or a quote, any of which would be taken
/// for part of the statement.
fn without_comments(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut letters = sql.chars().peekable();
    let mut quote = None::<char>;
    while let Some(c) = letters.next() {
        match quote {
            Some(q) => {
                out.push(c);
                if c == q || (q == '[' && c == ']') {
                    quote = None;
                }
            }
            None => match (c, letters.peek()) {
                ('-', Some('-')) => {
                    for skipped in letters.by_ref() {
                        if skipped == '\n' {
                            break;
                        }
                    }
                    out.push('\n');
                }
                ('/', Some('*')) => {
                    letters.next();
                    let mut last = ' ';
                    for skipped in letters.by_ref() {
                        if last == '*' && skipped == '/' {
                            break;
                        }
                        last = skipped;
                    }
                    out.push(' ');
                }
                _ => {
                    if matches!(c, '"' | '\'' | '`' | '[') {
                        quote = Some(c);
                    }
                    out.push(c);
                }
            },
        }
    }
    out
}

/// A piece of the definition of a column or of a rule about a table.
#[derive(Debug, Clone, PartialEq)]
enum Token {
    /// A bare word: a name, a type, a keyword, a number.
    Word(String),
    /// What is between quotes or square brackets, with a doubled quote
    /// inside it put back as one.
    Quoted(char, String),
    /// What is between round brackets.
    Group(String),
}

impl Token {
    /// A bare word in capitals, to be compared with a keyword.
    fn keyword(&self) -> Option<String> {
        match self {
            Token::Word(word) => Some(word.to_ascii_uppercase()),
            _ => None,
        }
    }

    fn is(&self, keyword: &str) -> bool {
        matches!(self, Token::Word(word) if word.eq_ignore_ascii_case(keyword))
    }
}

/// A definition taken apart. However it is spaced or broken over lines,
/// and whatever its strings and bracketed expressions hold, a keyword is
/// found only where it is one.
fn tokens(text: &str) -> Vec<Token> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        match c {
            c if c.is_whitespace() => at += 1,
            '\'' | '"' | '`' => {
                let mut inner = String::new();
                at += 1;
                while at < chars.len() {
                    if chars[at] == c {
                        if chars.get(at + 1) == Some(&c) {
                            inner.push(c);
                            at += 2;
                            continue;
                        }
                        break;
                    }
                    inner.push(chars[at]);
                    at += 1;
                }
                at += 1;
                out.push(Token::Quoted(c, inner));
            }
            '[' => {
                let end = chars[at..]
                    .iter()
                    .position(|c| *c == ']')
                    .map_or(chars.len(), |end| at + end);
                out.push(Token::Quoted('[', chars[at + 1..end].iter().collect()));
                at = end + 1;
            }
            '(' => {
                let (mut depth, mut quote, mut end) = (0i32, None::<char>, chars.len());
                for (index, c) in chars.iter().enumerate().skip(at) {
                    match quote {
                        Some(q) if *c == q => quote = None,
                        Some(_) => {}
                        None => match c {
                            '\'' | '"' | '`' => quote = Some(*c),
                            '(' => depth += 1,
                            ')' => {
                                depth -= 1;
                                if depth == 0 {
                                    end = index;
                                    break;
                                }
                            }
                            _ => {}
                        },
                    }
                }
                out.push(Token::Group(chars[at + 1..end].iter().collect()));
                at = end + 1;
            }
            _ => {
                let mut word = String::new();
                while at < chars.len() {
                    let c = chars[at];
                    if c.is_whitespace() || matches!(c, '(' | ')' | '[' | '"' | '`') {
                        break;
                    }
                    if c == '\'' {
                        // `x'0a1b'` is bytes written out, and one word.
                        if !word.eq_ignore_ascii_case("x") {
                            break;
                        }
                        word.push(c);
                        at += 1;
                        while at < chars.len() && chars[at] != '\'' {
                            word.push(chars[at]);
                            at += 1;
                        }
                        if at < chars.len() {
                            word.push('\'');
                            at += 1;
                        }
                        break;
                    }
                    word.push(c);
                    at += 1;
                }
                if word.is_empty() {
                    // A bracket that closes nothing.
                    at += 1;
                } else {
                    out.push(Token::Word(word));
                }
            }
        }
    }
    out
}

/// A statement's parts between the commas that are not inside brackets or
/// quotes.
fn top_level_parts(body: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut quote, mut start) = (0i32, None::<char>, 0);
    for (at, c) in body.char_indices() {
        match quote {
            Some(q) => {
                if c == q || (q == '[' && c == ']') {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' | '`' | '[' => quote = Some(c),
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    parts.push(&body[start..at]);
                    start = at + 1;
                }
                _ => {}
            },
        }
    }
    parts.push(&body[start..]);
    parts
}

/// How a column takes a value, from the type it was declared with, by
/// SQLite's own rules.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Affinity {
    Integer,
    Text,
    Blob,
    Real,
    Numeric,
}

fn affinity(declared: &str) -> Affinity {
    let declared = declared.to_ascii_uppercase();
    let has = |part: &str| declared.contains(part);
    if has("INT") {
        Affinity::Integer
    } else if has("CHAR") || has("CLOB") || has("TEXT") {
        Affinity::Text
    } else if has("BLOB") || declared.trim().is_empty() {
        Affinity::Blob
    } else if has("REAL") || has("FLOA") || has("DOUB") {
        Affinity::Real
    } else {
        Affinity::Numeric
    }
}

/// The value a `DEFAULT` gives, where it is a plain one: a number, a
/// string, bytes, NULL, TRUE or FALSE, bare or in brackets. One that has
/// to be worked out (a time of the moment, an expression) is not known
/// here and gives nothing.
fn default_value(token: &Token) -> Option<Value> {
    match token {
        Token::Quoted('\'' | '"', text) => Some(Value::Text(text.clone())),
        Token::Quoted(..) => None,
        Token::Group(inside) => match tokens(inside).as_slice() {
            [one] => default_value(one),
            _ => None,
        },
        Token::Word(word) => {
            let upper = word.to_ascii_uppercase();
            match upper.as_str() {
                "NULL" => return Some(Value::Null),
                "TRUE" => return Some(Value::Integer(1)),
                "FALSE" => return Some(Value::Integer(0)),
                _ => {}
            }
            if let Some(hex) = upper
                .strip_prefix("X'")
                .and_then(|rest| rest.strip_suffix('\''))
            {
                if hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                return (0..hex.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).ok())
                    .collect::<Option<Vec<u8>>>()
                    .map(Value::Blob);
            }
            let (sign, digits) = match upper.strip_prefix('-') {
                Some(rest) => (-1i64, rest),
                None => (1, upper.strip_prefix('+').unwrap_or(&upper)),
            };
            if let Some(hex) = digits.strip_prefix("0X") {
                return i64::from_str_radix(hex, 16)
                    .ok()
                    .map(|value| Value::Integer(sign * value));
            }
            if !digits.starts_with(|c: char| c.is_ascii_digit() || c == '.') {
                return None;
            }
            match digits.parse::<i64>() {
                Ok(value) => Some(Value::Integer(sign * value)),
                Err(_) => digits
                    .parse::<f64>()
                    .ok()
                    .map(|value| Value::Real(sign as f64 * value)),
            }
        }
    }
}

/// A number with no sign before it, as it was written.
fn number_as_written(token: &Token) -> Option<String> {
    match token {
        Token::Word(word) => {
            let plain = word.starts_with(|c: char| c.is_ascii_digit() || c == '.')
                && !word.to_ascii_uppercase().starts_with("0X")
                && word.parse::<f64>().is_ok();
            plain.then(|| word.clone())
        }
        Token::Group(inside) => match tokens(inside).as_slice() {
            [one] => number_as_written(one),
            _ => None,
        },
        Token::Quoted(..) => None,
    }
}

/// A default as the column would hold it: a number given to a column of
/// text is text, and text that is a number given to a column of numbers
/// is that number.
fn held_as(value: Value, affinity: Affinity) -> Value {
    match (affinity, value) {
        (Affinity::Text, Value::Integer(number)) => Value::Text(number.to_string()),
        (Affinity::Text, Value::Real(number)) => Value::Text(format!("{number:?}")),
        (Affinity::Integer | Affinity::Numeric | Affinity::Real, Value::Text(text)) => {
            let trimmed = text.trim();
            match (trimmed.parse::<i64>(), trimmed.parse::<f64>()) {
                (Ok(number), _) if affinity == Affinity::Real => Value::Real(number as f64),
                (Ok(number), _) => Value::Integer(number),
                (_, Ok(number))
                    if trimmed.starts_with(|c: char| c.is_ascii_digit() || "+-.".contains(c)) =>
                {
                    if affinity != Affinity::Real && number.fract() == 0.0 && number.abs() < 9.0e15
                    {
                        Value::Integer(number as i64)
                    } else {
                        Value::Real(number)
                    }
                }
                _ => Value::Text(text),
            }
        }
        (Affinity::Real, Value::Integer(number)) => Value::Real(number as f64),
        (Affinity::Integer | Affinity::Numeric, Value::Real(number))
            if number.fract() == 0.0 && number.abs() < 9.0e15 =>
        {
            Value::Integer(number as i64)
        }
        (_, value) => value,
    }
}

/// What the statement that created a table says of its rows.
#[derive(Debug, Default)]
struct Shape {
    /// The columns a record holds, in the order it holds them.
    columns: Vec<String>,
    /// Which of them is the row's own number.
    row_number: Option<usize>,
    /// What each column is where a record is too short to hold it: a
    /// column added to the table after the row was written has no value in
    /// the row, and SQLite gives the column's default.
    defaults: Vec<Option<Value>>,
}

/// A table's columns, from the statement that created it.
fn shape(sql: &str) -> Shape {
    let sql = &without_comments(sql);
    // The first round bracket that is not inside a quoted name.
    let mut quote = None::<char>;
    let open = sql.char_indices().find_map(|(at, c)| match quote {
        Some(q) => {
            if c == q || (q == '[' && c == ']') {
                quote = None;
            }
            None
        }
        None if matches!(c, '"' | '\'' | '`' | '[') => {
            quote = Some(c);
            None
        }
        None => (c == '(').then_some(at),
    });
    let Some(open) = open else {
        return Shape::default();
    };
    let body = &sql[open + 1..sql.rfind(')').unwrap_or(sql.len()).max(open + 1)];

    struct Column {
        name: String,
        integer: bool,
        default: Option<Value>,
    }
    let name_of = |token: &Token| match token {
        Token::Word(word) => Some(word.clone()),
        Token::Quoted(_, inner) => Some(inner.clone()),
        Token::Group(_) => None,
    };
    let key_follows = |pair: &[Token]| pair[0].is("PRIMARY") && pair[1].is("KEY");
    let mut columns: Vec<Column> = Vec::new();
    let mut row_number = None;
    let mut keyed: Option<String> = None;
    // The key's columns in order, as a rule about the table gives them, or
    // the one column declared as the key.
    let mut key_list: Option<Vec<String>> = None;
    let mut key_column: Option<String> = None;
    for part in top_level_parts(body) {
        let pieces = tokens(part);
        let Some(first) = pieces.first() else {
            continue;
        };
        // A rule about the table, not a column. One naming a single column
        // as the key can make that column the row's number.
        let rule = first.keyword().is_some_and(|word| {
            matches!(
                word.as_str(),
                "PRIMARY" | "UNIQUE" | "CHECK" | "FOREIGN" | "CONSTRAINT"
            )
        });
        if rule {
            let key = pieces
                .windows(2)
                .position(key_follows)
                .and_then(|at| pieces.get(at + 2));
            if let Some(Token::Group(inside)) = key {
                let list: Vec<String> = top_level_parts(inside)
                    .into_iter()
                    .filter_map(|column| tokens(column).first().and_then(name_of))
                    .map(|name| name.to_ascii_lowercase())
                    .collect();
                if let [one] = list.as_slice() {
                    keyed = Some(one.clone());
                }
                key_list = Some(list);
            }
            continue;
        }
        let Some(name) = name_of(first).filter(|name| !name.is_empty()) else {
            continue;
        };
        let rest = &pieces[1..];
        // The type is what comes before the first rule about the column.
        const RULES: [&str; 11] = [
            "CONSTRAINT",
            "PRIMARY",
            "NOT",
            "NULL",
            "UNIQUE",
            "CHECK",
            "DEFAULT",
            "COLLATE",
            "REFERENCES",
            "GENERATED",
            "AS",
        ];
        let type_ends = rest
            .iter()
            .position(|token| {
                token
                    .keyword()
                    .is_some_and(|word| RULES.contains(&word.as_str()))
            })
            .unwrap_or(rest.len());
        let declared: Vec<String> = rest[..type_ends]
            .iter()
            .filter_map(Token::keyword)
            .collect();
        // A column whose value is worked out from the others each time it
        // is read is not in the record at all, unless it is declared
        // STORED.
        let worked_out = rest
            .windows(2)
            .any(|pair| pair[0].is("AS") && matches!(pair[1], Token::Group(_)));
        if worked_out && !rest.iter().any(|token| token.is("STORED")) {
            continue;
        }
        // Only a column declared exactly INTEGER and as the key is the
        // row's own number.
        let integer = declared.first().is_some_and(|word| word == "INTEGER");
        let is_key = rest.windows(2).any(key_follows);
        if integer && is_key {
            row_number = Some(columns.len());
        }
        if is_key {
            key_column = Some(name.to_ascii_lowercase());
        }
        let held = affinity(&declared.join(" "));
        let default = rest
            .iter()
            .position(|token| token.is("DEFAULT"))
            .and_then(|at| rest.get(at + 1))
            .and_then(|token| match number_as_written(token) {
                // A column of text given a number holds the number as it
                // was written, `1e3` and not `1000.0`.
                Some(written) if held == Affinity::Text => Some(Value::Text(written)),
                _ => default_value(token).map(|value| held_as(value, held)),
            });
        columns.push(Column {
            name,
            integer,
            default,
        });
    }
    // A table declared WITHOUT ROWID is kept in order of its key, and each
    // of its records has the key's columns first.
    let after = &sql[sql.rfind(')').unwrap_or(0)..];
    if after.to_ascii_uppercase().contains("WITHOUT") {
        let key: Vec<String> = match &key_list {
            Some(list) => list.clone(),
            None => key_column.into_iter().collect(),
        };
        let mut order: Vec<usize> = key
            .iter()
            .filter_map(|wanted| {
                columns
                    .iter()
                    .position(|column| column.name.to_ascii_lowercase() == *wanted)
            })
            .collect();
        for index in 0..columns.len() {
            if !order.contains(&index) {
                order.push(index);
            }
        }
        return Shape {
            columns: order.iter().map(|at| columns[*at].name.clone()).collect(),
            row_number: None,
            defaults: order
                .iter()
                .map(|at| columns[*at].default.clone())
                .collect(),
        };
    }
    if row_number.is_none() {
        if let Some(keyed) = keyed {
            row_number = columns
                .iter()
                .position(|column| column.integer && column.name.to_ascii_lowercase() == keyed);
        }
    }
    Shape {
        defaults: columns
            .iter()
            .map(|column| column.default.clone())
            .collect(),
        columns: columns.into_iter().map(|column| column.name).collect(),
        row_number,
    }
}

/// The names of a table's columns and which is the row's own number.
#[cfg(test)]
fn columns(sql: &str) -> (Vec<String>, Option<usize>) {
    let shape = shape(sql);
    (shape.columns, shape.row_number)
}

/// A rollback journal that was not finished with: the pages it holds as
/// they were before a change that was never completed, each with where it
/// starts, and how many pages the database had before that change.
///
/// A program that changes a database not kept with a write-ahead log
/// first copies each page it is about to change into a journal beside the
/// database (`-journal`), and clears the journal when the change is
/// complete. A journal still holding pages means the change was not
/// completed, and the database file holds part of it. SQLite itself puts
/// the pages back before reading, and so is done here: read without it,
/// the database shows a change that never happened.
fn held_back(journal: &[u8], page_size: usize) -> (HashMap<u32, usize>, Option<u32>) {
    const MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    let mut found = HashMap::new();
    let mut size = None;
    let mut at = 0usize;
    // A journal can hold several stretches, each with a header of its own.
    while journal.get(at..at + 8) == Some(&MAGIC[..]) {
        let count = be32(journal, at + 8).unwrap_or(0);
        let nonce = be32(journal, at + 12).unwrap_or(0);
        let sector = match be32(journal, at + 20) {
            Some(0) | None => 512,
            Some(sector) => sector as usize,
        };
        if be32(journal, at + 24).is_some_and(|stated| stated != 0 && stated as usize != page_size)
        {
            break;
        }
        if size.is_none() {
            size = be32(journal, at + 16);
        }
        let record = 4 + page_size + 4;
        let mut next = at + sector;
        // A count of all ones says the stretch runs to the end of the file.
        let most = if count == u32::MAX {
            journal.len().saturating_sub(next) / record
        } else {
            count as usize
        };
        let mut read = 0;
        while read < most {
            let Some(held) = journal.get(next..next + record) else {
                break;
            };
            let page = be32(held, 0).unwrap_or(0);
            let data = &held[4..4 + page_size];
            // The check is the header's number and every 200th byte.
            let mut sum = nonce;
            let mut index = page_size as i64 - 200;
            while index > 0 {
                sum = sum.wrapping_add(data[index as usize] as u32);
                index -= 200;
            }
            if page == 0 || be32(held, 4 + page_size) != Some(sum) {
                // What follows was never written whole.
                let size = size.filter(|_| !found.is_empty());
                return (found, size);
            }
            // The first copy of a page is the page as it was to begin with.
            found.entry(page).or_insert(next + 4);
            next += record;
            read += 1;
        }
        if count == u32::MAX || sector == 0 {
            break;
        }
        // The next header, if there is one, begins on the next sector.
        at = next.div_ceil(sector) * sector;
    }
    let size = size.filter(|_| !found.is_empty());
    (found, size)
}

/// True for a file kept beside a database and read with it, not as a
/// database of its own: its write-ahead log, that log's index, or its
/// rollback journal.
pub(crate) fn is_side_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with("-wal") || lower.ends_with("-shm") || lower.ends_with("-journal")
}

/// Opens the database a source is, with what is beside it among the
/// sources: its write-ahead log, or the journal of a change to it that was
/// not completed. The outer error is a file that could not be read; the
/// inner one is a file that is not a database that can be read.
pub(crate) fn open_beside<'a>(
    sources: &'a [SourceFile],
    source: &'a SourceFile,
) -> Result<Result<Database<'a>, String>, ParseError> {
    let beside = |ending: &str| {
        let path = format!("{}{ending}", source.original_path);
        sources
            .iter()
            .find(|s| s.original_path.eq_ignore_ascii_case(&path))
            .map(crate::lnk::bytes_of)
            .transpose()
    };
    let wal = beside("-wal")?;
    let journal = beside("-journal")?;
    let file = source.open().map_err(|e| ParseError::Io {
        path: source.original_path.clone(),
        source: e,
    })?;
    Ok(Database::open_with(file, wal, journal))
}

impl<'a> Database<'a> {
    /// Opens a database, with its write-ahead log if it has one.
    #[cfg(test)]
    pub(crate) fn open(file: Box<dyn ReadSeek + 'a>, wal: Option<Vec<u8>>) -> Result<Self, String> {
        Self::open_with(file, wal, None)
    }

    /// Opens a database with the files kept beside it: its write-ahead
    /// log, or the rollback journal of a change that was not completed.
    pub(crate) fn open_with(
        mut file: Box<dyn ReadSeek + 'a>,
        wal: Option<Vec<u8>>,
        journal: Option<Vec<u8>>,
    ) -> Result<Self, String> {
        let mut header = [0u8; 100];
        let read = file
            .seek(SeekFrom::Start(0))
            .and_then(|_| read_up_to(&mut file, &mut header))
            .map_err(|e| format!("cannot read the database: {e}"))?;
        if read < 100 || &header[..16] != b"SQLite format 3\0" {
            return Err("not a SQLite database: it does not begin as one".to_string());
        }
        let page_size = match be16(&header, 16).unwrap_or(0) {
            1 => 65536,
            size if size >= 512 && size.is_power_of_two() => size,
            other => return Err(format!("a page size a database cannot have ({other})")),
        };
        let reserved = header[20] as usize;
        if page_size - reserved < 480 {
            return Err("pages with too little of them left to use".to_string());
        }
        let length = file
            .seek(SeekFrom::End(0))
            .map_err(|e| format!("cannot read the database: {e}"))?;
        let wal = wal.unwrap_or_default();
        let (in_wal, after_commit) = committed(&wal, page_size);
        let on_disk = length.div_ceil(page_size as u64) as u32;
        // A database kept with a log has no journal, and the other way
        // about; where a log was used, a journal is left alone.
        let journal = journal.filter(|_| in_wal.is_empty()).unwrap_or_default();
        let (in_journal, before_change) = held_back(&journal, page_size);
        let mut database = Database {
            file: RefCell::new(file),
            page_size,
            usable: page_size - reserved,
            encoding: be32(&header, 56).unwrap_or(1),
            // Put back, the database is as long as it was before the
            // change: pages the change added are not part of it.
            pages: match before_change {
                Some(before) if before > 0 => before,
                _ => after_commit.unwrap_or(on_disk).max(on_disk),
            },
            wal,
            in_wal,
            journal,
            in_journal,
            tables: Vec::new(),
        };
        // The first page's own copy in the log may say more than the file.
        if let Ok(first) = database.page(1) {
            database.encoding = be32(&first, 56).unwrap_or(1);
        }
        // The list of tables is itself a table, on the first page.
        let mut listed = Vec::new();
        database.walk(1, &mut |_, values| {
            let text = |index: usize| values.get(index).and_then(Value::text);
            if text(0) == Some("table") {
                if let (Some(name), Some(root)) = (text(1), values.get(3).and_then(Value::integer))
                {
                    let shape = shape(text(4).unwrap_or(""));
                    listed.push(Table {
                        name: name.to_string(),
                        root: root as u32,
                        columns: shape.columns,
                        row_number: shape.row_number,
                        defaults: shape.defaults,
                    });
                }
            }
            Ok(())
        })?;
        database.tables = listed;
        Ok(database)
    }

    /// True if the log beside the database held pages that were used.
    #[cfg(test)]
    pub(crate) fn used_wal(&self) -> bool {
        !self.in_wal.is_empty()
    }

    /// True if a change that was never completed was put back from the
    /// journal beside the database.
    #[cfg(test)]
    pub(crate) fn put_back(&self) -> bool {
        !self.in_journal.is_empty()
    }

    pub(crate) fn has_table(&self, name: &str) -> bool {
        self.table(name).is_some()
    }

    fn table(&self, name: &str) -> Option<&Table> {
        self.tables
            .iter()
            .find(|table| table.name.eq_ignore_ascii_case(name))
    }

    /// The names of every table, in the order the database lists them.
    pub(crate) fn table_names(&self) -> Vec<String> {
        self.tables.iter().map(|table| table.name.clone()).collect()
    }

    /// Gives each row of a table to `each`, as its number and its values by
    /// column name. A column added after a row was written is not in that
    /// row, and has the default it was added with.
    pub(crate) fn rows(
        &self,
        name: &str,
        each: &mut dyn FnMut(i64, &Row<'_>) -> Result<(), String>,
    ) -> Result<(), String> {
        let table = self
            .table(name)
            .ok_or_else(|| format!("the database has no table {name}"))?;
        if table.root == 0 {
            return Ok(());
        }
        self.walk(table.root, &mut |number, values| {
            each(
                number,
                &Row {
                    table,
                    number,
                    values,
                },
            )
        })
    }

    fn page(&self, number: u32) -> Result<Vec<u8>, String> {
        if number == 0 || number > self.pages {
            return Err(format!("page {number} is not in the database"));
        }
        if let Some(&at) = self.in_wal.get(&number) {
            if let Some(page) = self.wal.get(at..at + self.page_size) {
                return Ok(page.to_vec());
            }
        }
        if let Some(&at) = self.in_journal.get(&number) {
            if let Some(page) = self.journal.get(at..at + self.page_size) {
                return Ok(page.to_vec());
            }
        }
        let mut page = vec![0u8; self.page_size];
        let mut file = self.file.borrow_mut();
        file.seek(SeekFrom::Start((number as u64 - 1) * self.page_size as u64))
            .and_then(|_| read_up_to(&mut *file, &mut page))
            .map_err(|e| format!("cannot read page {number}: {e}"))?;
        Ok(page)
    }

    /// Every row under a page of a table's tree, in order.
    fn walk(&self, root: u32, each: &mut EachRecord<'_>) -> Result<(), String> {
        // Pages still to visit, last first. A tree that points back into
        // itself would never end, so each page is visited once.
        let mut stack = vec![Next::Page(root)];
        let mut seen = std::collections::HashSet::new();
        while let Some(next) = stack.pop() {
            let number = match next {
                Next::Page(number) => number,
                Next::Row(payload) => {
                    each(0, &self.record(&payload))?;
                    continue;
                }
            };
            if !seen.insert(number) {
                return Err(format!(
                    "page {number} is reached twice: the table is damaged"
                ));
            }
            let page = self.page(number)?;
            let start = if number == 1 { 100 } else { 0 };
            let kind = page[start];
            let cells = be16(&page, start + 3).unwrap_or(0);
            match kind {
                // A page of rows.
                0x0D => {
                    for index in 0..cells {
                        let Some(at) = be16(&page, start + 8 + index * 2) else {
                            break;
                        };
                        let (Some((size, used)), true) = (varint(&page, at), at >= start + 8)
                        else {
                            continue;
                        };
                        let Some((row, more)) = varint(&page, at + used) else {
                            continue;
                        };
                        let payload =
                            self.payload(&page, at + used + more, size as usize, false)?;
                        each(row as i64, &self.record(&payload))?;
                    }
                }
                // A page of rows of a table kept in order of its key: the
                // rows have no numbers.
                0x0A => {
                    for index in 0..cells {
                        let Some(at) = be16(&page, start + 8 + index * 2) else {
                            break;
                        };
                        let (Some((size, used)), true) = (varint(&page, at), at >= start + 8)
                        else {
                            continue;
                        };
                        let payload = self.payload(&page, at + used, size as usize, true)?;
                        each(0, &self.record(&payload))?;
                    }
                }
                // And a page of pointers in such a table, which holds a
                // row between each two pages below it.
                0x02 => {
                    let mut below = Vec::with_capacity(cells * 2 + 1);
                    for index in 0..cells {
                        let Some(at) = be16(&page, start + 12 + index * 2) else {
                            break;
                        };
                        let (Some(child), Some((size, used))) =
                            (be32(&page, at), varint(&page, at + 4))
                        else {
                            continue;
                        };
                        below.push(Next::Page(child));
                        below.push(Next::Row(self.payload(
                            &page,
                            at + 4 + used,
                            size as usize,
                            true,
                        )?));
                    }
                    below.extend(be32(&page, start + 8).map(Next::Page));
                    stack.extend(below.into_iter().rev());
                }
                // A page of pointers to pages below it.
                0x05 => {
                    let mut below = Vec::with_capacity(cells + 1);
                    for index in 0..cells {
                        if let Some(child) =
                            be16(&page, start + 12 + index * 2).and_then(|at| be32(&page, at))
                        {
                            below.push(child);
                        }
                    }
                    below.extend(be32(&page, start + 8));
                    stack.extend(below.into_iter().rev().map(Next::Page));
                }
                // An empty page where a table was created and never used.
                0x00 if cells == 0 => {}
                other => {
                    return Err(format!(
                        "page {number} is not part of a table (it is of kind 0x{other:02x})"
                    ))
                }
            }
        }
        Ok(())
    }

    /// A row's record: what is on the page, then what spilled onto others.
    fn payload(&self, page: &[u8], at: usize, size: usize, keyed: bool) -> Result<Vec<u8>, String> {
        let usable = self.usable;
        // A table kept in order of its key keeps less of a row on its page.
        let largest = if keyed {
            (usable - 12) * 64 / 255 - 23
        } else {
            usable - 35
        };
        let local = if size <= largest {
            size
        } else {
            let smallest = (usable - 12) * 32 / 255 - 23;
            let fitted = smallest + (size - smallest) % (usable - 4);
            if fitted <= largest {
                fitted
            } else {
                smallest
            }
        };
        let mut out = page
            .get(at..at + local)
            .ok_or("a row runs past the end of its page")?
            .to_vec();
        if local < size {
            let mut next = be32(page, at + local).unwrap_or(0);
            let mut steps = 0u32;
            while next != 0 && out.len() < size {
                steps += 1;
                if steps > self.pages {
                    return Err("a row's pages lead back to themselves".to_string());
                }
                let more = self.page(next)?;
                let take = (size - out.len()).min(usable - 4);
                out.extend_from_slice(&more[4..4 + take]);
                next = be32(&more, 0).unwrap_or(0);
            }
        }
        Ok(out)
    }

    /// The values of a record: a header saying what kind each is and how
    /// long, then the values one after another.
    fn record(&self, payload: &[u8]) -> Vec<Value> {
        let mut values = Vec::new();
        let Some((header, used)) = varint(payload, 0) else {
            return values;
        };
        let header = (header as usize).min(payload.len());
        let (mut kind_at, mut at) = (used, header);
        while kind_at < header {
            let Some((kind, used)) = varint(payload, kind_at) else {
                break;
            };
            kind_at += used;
            let size = match kind {
                0 | 8 | 9 => 0,
                1 => 1,
                2 => 2,
                3 => 3,
                4 => 4,
                5 => 6,
                6 | 7 => 8,
                kind if kind >= 12 => ((kind - 12) / 2) as usize,
                _ => break,
            };
            let Some(raw) = payload.get(at..at + size) else {
                break;
            };
            at += size;
            values.push(match kind {
                0 => Value::Null,
                8 => Value::Integer(0),
                9 => Value::Integer(1),
                1..=6 => {
                    // Whole numbers are stored in as few bytes as hold them,
                    // most significant first, and may be negative.
                    let mut value = if raw[0] & 0x80 != 0 { -1i64 } else { 0 };
                    for byte in raw {
                        value = (value << 8) | *byte as i64;
                    }
                    Value::Integer(value)
                }
                7 => Value::Real(f64::from_be_bytes(raw.try_into().unwrap())),
                kind if kind % 2 == 0 => Value::Blob(raw.to_vec()),
                _ => Value::Text(self.text(raw)),
            });
        }
        values
    }

    fn text(&self, raw: &[u8]) -> String {
        match self.encoding {
            2 | 3 => {
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|pair| {
                        if self.encoding == 2 {
                            u16::from_le_bytes([pair[0], pair[1]])
                        } else {
                            u16::from_be_bytes([pair[0], pair[1]])
                        }
                    })
                    .collect();
                String::from_utf16_lossy(&units)
            }
            _ => String::from_utf8_lossy(raw).into_owned(),
        }
    }
}

/// Reads until the buffer is full or the file ends. A database's last page
/// is not always written out to its end.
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

/// One row, read by the names of its table's columns.
pub(crate) struct Row<'r> {
    table: &'r Table,
    number: i64,
    values: &'r [Value],
}

impl Row<'_> {
    fn value(&self, column: &str) -> Option<&Value> {
        let index = self
            .table
            .columns
            .iter()
            .position(|name| name.eq_ignore_ascii_case(column))?;
        // A row written before the column was added does not hold it.
        self.values
            .get(index)
            .or_else(|| self.table.defaults.get(index)?.as_ref())
    }

    /// The names of the table's columns, in their order.
    pub(crate) fn columns(&self) -> impl Iterator<Item = &str> {
        self.table.columns.iter().map(String::as_str)
    }

    /// A whole number. The column that is the row's own number is stored
    /// empty and read from the row.
    pub(crate) fn integer(&self, column: &str) -> Option<i64> {
        let index = self
            .table
            .columns
            .iter()
            .position(|name| name.eq_ignore_ascii_case(column))?;
        match self.values.get(index) {
            Some(Value::Null) | None if self.table.row_number == Some(index) => Some(self.number),
            Some(value) => value.integer(),
            None => self.table.defaults.get(index)?.as_ref()?.integer(),
        }
    }

    pub(crate) fn text(&self, column: &str) -> Option<String> {
        match self.value(column)? {
            Value::Text(text) => Some(text.clone()),
            // A column of text sometimes holds a number written as one.
            Value::Integer(number) => Some(number.to_string()),
            Value::Real(number) => Some(number.to_string()),
            _ => None,
        }
    }

    pub(crate) fn blob(&self, column: &str) -> Option<&[u8]> {
        self.value(column)?.blob()
    }

    /// A column's value as it is stored, whatever kind it is.
    pub(crate) fn cell(&self, column: &str) -> Option<&Value> {
        self.value(column)
    }

    /// Text, whether the column holds it as text or as the bytes of text.
    pub(crate) fn string(&self, column: &str) -> Option<String> {
        match self.value(column)? {
            Value::Blob(bytes) => String::from_utf8(bytes.clone()).ok(),
            _ => self.text(column),
        }
    }
}

#[cfg(test)]
pub(crate) mod build {
    //! A database for tests, written a page at a time: every table's rows
    //! on one page, which is all the tests here need. Databases made by
    //! SQLite itself, with trees and logs, are read in the tests of the
    //! parsers that use this.
    use super::*;

    pub(crate) fn varint_bytes(mut value: u64) -> Vec<u8> {
        let mut out = vec![(value & 0x7F) as u8];
        value >>= 7;
        while value > 0 {
            out.insert(0, (value & 0x7F) as u8 | 0x80);
            value >>= 7;
        }
        out
    }

    pub(crate) fn record(values: &[Value]) -> Vec<u8> {
        let (mut kinds, mut body) = (Vec::new(), Vec::new());
        for value in values {
            match value {
                Value::Null => kinds.extend(varint_bytes(0)),
                Value::Integer(number) => {
                    kinds.extend(varint_bytes(6));
                    body.extend(number.to_be_bytes());
                }
                Value::Real(number) => {
                    kinds.extend(varint_bytes(7));
                    body.extend(number.to_be_bytes());
                }
                Value::Text(text) => {
                    kinds.extend(varint_bytes(13 + 2 * text.len() as u64));
                    body.extend(text.as_bytes());
                }
                Value::Blob(bytes) => {
                    kinds.extend(varint_bytes(12 + 2 * bytes.len() as u64));
                    body.extend(bytes);
                }
            }
        }
        let mut out = varint_bytes(kinds.len() as u64 + 1);
        out.extend(kinds);
        out.extend(body);
        out
    }

    /// A page of rows, each given with its number.
    pub(crate) fn leaf(page_size: usize, first: bool, rows: &[(i64, Vec<Value>)]) -> Vec<u8> {
        let mut page = vec![0u8; page_size];
        let start = if first { 100 } else { 0 };
        page[start] = 0x0D;
        page[start + 3..start + 5].copy_from_slice(&(rows.len() as u16).to_be_bytes());
        let mut end = page_size;
        for (index, (number, values)) in rows.iter().enumerate() {
            let body = record(values);
            let mut cell = varint_bytes(body.len() as u64);
            cell.extend(varint_bytes(*number as u64));
            cell.extend(body);
            end -= cell.len();
            page[end..end + cell.len()].copy_from_slice(&cell);
            let pointer = start + 8 + index * 2;
            page[pointer..pointer + 2].copy_from_slice(&(end as u16).to_be_bytes());
        }
        page[start + 5..start + 7].copy_from_slice(&(end as u16).to_be_bytes());
        page
    }

    /// A page of the rows of a table kept in order of its key: no row has
    /// a number.
    pub(crate) fn keyed_leaf(page_size: usize, rows: &[Vec<Value>]) -> Vec<u8> {
        let mut page = vec![0u8; page_size];
        page[0] = 0x0A;
        page[3..5].copy_from_slice(&(rows.len() as u16).to_be_bytes());
        let mut end = page_size;
        for (index, values) in rows.iter().enumerate() {
            let body = record(values);
            let mut cell = varint_bytes(body.len() as u64);
            cell.extend(body);
            end -= cell.len();
            page[end..end + cell.len()].copy_from_slice(&cell);
            page[8 + index * 2..10 + index * 2].copy_from_slice(&(end as u16).to_be_bytes());
        }
        page[5..7].copy_from_slice(&(end as u16).to_be_bytes());
        page
    }

    /// A table to write: its name, its creating statement and its rows.
    pub(crate) type TableOf<'a> = (&'a str, &'a str, Vec<(i64, Vec<Value>)>);

    /// A database of the tables given, each as its creating statement and
    /// its rows.
    pub(crate) fn database(tables: &[TableOf<'_>]) -> Vec<u8> {
        const PAGE: usize = 4096;
        let listed: Vec<(i64, Vec<Value>)> = tables
            .iter()
            .enumerate()
            .map(|(index, (name, sql, _))| {
                (
                    index as i64 + 1,
                    vec![
                        Value::Text("table".into()),
                        Value::Text(name.to_string()),
                        Value::Text(name.to_string()),
                        Value::Integer(index as i64 + 2),
                        Value::Text(sql.to_string()),
                    ],
                )
            })
            .collect();
        let mut out = leaf(PAGE, true, &listed);
        out[..16].copy_from_slice(b"SQLite format 3\0");
        out[16..18].copy_from_slice(&(PAGE as u16).to_be_bytes());
        out[18] = 1;
        out[19] = 1;
        out[21..24].copy_from_slice(&[64, 32, 32]);
        out[28..32].copy_from_slice(&(tables.len() as u32 + 1).to_be_bytes());
        out[56..60].copy_from_slice(&1u32.to_be_bytes());
        for (_, sql, rows) in tables {
            if sql.to_ascii_uppercase().contains("WITHOUT ROWID") {
                let rows: Vec<Vec<Value>> = rows.iter().map(|(_, row)| row.clone()).collect();
                out.extend(keyed_leaf(PAGE, &rows));
            } else {
                out.extend(leaf(PAGE, false, rows));
            }
        }
        out
    }

    /// A log holding one committed copy of a page.
    pub(crate) fn wal(page_number: u32, page: &[u8], pages_after: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(0x377F_0682u32.to_be_bytes());
        out.extend(3_007_000u32.to_be_bytes());
        out.extend((page.len() as u32).to_be_bytes());
        out.extend(0u32.to_be_bytes());
        out.extend([1, 2, 3, 4, 5, 6, 7, 8]);
        let sums = checksum(&out, false, (0, 0));
        out.extend(sums.0.to_be_bytes());
        out.extend(sums.1.to_be_bytes());
        let mut frame = Vec::new();
        frame.extend(page_number.to_be_bytes());
        frame.extend(pages_after.to_be_bytes());
        frame.extend([1, 2, 3, 4, 5, 6, 7, 8]);
        let sums = checksum(&frame[..8], false, sums);
        let sums = checksum(page, false, sums);
        frame.extend(sums.0.to_be_bytes());
        frame.extend(sums.1.to_be_bytes());
        out.extend(frame);
        out.extend(page);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const NOTES: &str = "CREATE TABLE notes(id INTEGER PRIMARY KEY, title LONGVARCHAR, \
                         size INTEGER DEFAULT 0 NOT NULL, body BLOB, score REAL, added TEXT)";

    fn sample() -> Vec<u8> {
        build::database(&[(
            "notes",
            NOTES,
            vec![
                (
                    1,
                    vec![
                        Value::Null,
                        Value::Text("first".into()),
                        Value::Integer(-5),
                        Value::Blob(vec![b'{', b'}']),
                        Value::Real(2.5),
                    ],
                ),
                (7, vec![Value::Null, Value::Text("second".into())]),
            ],
        )])
    }

    fn open(data: &[u8], wal: Option<Vec<u8>>) -> Result<Database<'_>, String> {
        Database::open(Box::new(Cursor::new(data)), wal)
    }

    #[test]
    fn a_table_kept_in_order_of_its_key_is_read_through_its_tree() {
        // The key's columns come first in each record, whatever order the
        // table declares them in.
        let sql = "CREATE TABLE pairs (note TEXT, item INTEGER NOT NULL, part INTEGER NOT NULL, \
                   PRIMARY KEY (item ASC, part)) WITHOUT ROWID";
        let row = |item: i64, part: i64, note: &str| {
            vec![
                Value::Integer(item),
                Value::Integer(part),
                Value::Text(note.into()),
            ]
        };
        let mut data = build::database(&[("pairs", sql, vec![])]);
        // The table's own page becomes one of pointers: a page of rows, a
        // row, and a page of rows after it.
        let mut top = vec![0u8; 4096];
        top[0] = 0x02;
        top[3..5].copy_from_slice(&1u16.to_be_bytes());
        top[8..12].copy_from_slice(&4u32.to_be_bytes());
        let body = build::record(&row(2, 1, "between"));
        let mut cell = 3u32.to_be_bytes().to_vec();
        cell.extend(build::varint_bytes(body.len() as u64));
        cell.extend(body);
        let at = 4096 - cell.len();
        top[at..].copy_from_slice(&cell);
        top[12..14].copy_from_slice(&(at as u16).to_be_bytes());
        data.truncate(4096);
        data.extend(top);
        data.extend(build::keyed_leaf(
            4096,
            &[row(1, 1, "first"), row(1, 2, "second")],
        ));
        data.extend(build::keyed_leaf(4096, &[row(3, 1, "last")]));
        data[28..32].copy_from_slice(&4u32.to_be_bytes());

        let database = open(&data, None).unwrap();
        let mut seen = Vec::new();
        database
            .rows("pairs", &mut |_, row| {
                seen.push((row.integer("item"), row.integer("part"), row.text("note")));
                Ok(())
            })
            .unwrap();
        let notes: Vec<&str> = seen.iter().filter_map(|row| row.2.as_deref()).collect();
        assert_eq!(notes, ["first", "second", "between", "last"]);
        assert_eq!((seen[1].0, seen[1].1), (Some(1), Some(2)));
        // Cut anywhere, it is an error or fewer rows, never a panic.
        for end in (0..data.len()).step_by(499) {
            if let Ok(database) = open(&data[..end], None) {
                let _ = database.rows("pairs", &mut |_, _| Ok(()));
            }
        }
    }

    #[test]
    fn rows_are_read_by_column_name_and_the_row_number_fills_its_column() {
        let raw = sample();
        let database = open(&raw, None).unwrap();
        assert!(database.has_table("NOTES") && !database.has_table("other"));
        assert!(!database.used_wal());
        let mut seen = Vec::new();
        database
            .rows("notes", &mut |number, row| {
                seen.push((
                    number,
                    row.integer("id"),
                    row.text("title"),
                    row.integer("size"),
                    row.blob("body").map(<[u8]>::to_vec),
                    row.string("body"),
                    row.text("added"),
                ));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            seen,
            vec![
                (
                    1,
                    Some(1),
                    Some("first".to_string()),
                    Some(-5),
                    Some(vec![b'{', b'}']),
                    Some("{}".to_string()),
                    None,
                ),
                // Written before the later columns existed: `size` is the
                // default it was added with, and the rest have none.
                (
                    7,
                    Some(7),
                    Some("second".to_string()),
                    Some(0),
                    None,
                    None,
                    None
                ),
            ]
        );
        assert!(database.rows("other", &mut |_, _| Ok(())).is_err());
    }

    #[test]
    fn a_page_the_log_has_committed_is_read_from_the_log() {
        let raw = sample();
        let newer = build::leaf(
            4096,
            false,
            &[(9, vec![Value::Null, Value::Text("from the log".into())])],
        );
        let wal = build::wal(2, &newer, 2);
        let database = open(&raw, Some(wal.clone())).unwrap();
        assert!(database.used_wal());
        let mut titles = Vec::new();
        database
            .rows("notes", &mut |_, row| {
                titles.push(row.text("title").unwrap());
                Ok(())
            })
            .unwrap();
        assert_eq!(titles, vec!["from the log"]);

        // A frame that fails its check, or was never committed, is not used.
        let mut damaged = wal.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 0xFF;
        assert!(!open(&raw, Some(damaged)).unwrap().used_wal());
        assert!(!open(&raw, Some(build::wal(2, &newer, 0)))
            .unwrap()
            .used_wal());
    }

    #[test]
    fn column_names_come_from_the_creating_statement() {
        let (names, key) = columns(
            "CREATE TABLE \"visits\"(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,\
             [visit time] INTEGER, `from` INTEGER, note VARCHAR(10,2) DEFAULT 'a,b', \
             UNIQUE(url, id), FOREIGN KEY(url) REFERENCES urls(id))",
        );
        assert_eq!(names, vec!["id", "url", "visit time", "from", "note"]);
        assert_eq!(key, Some(0));
        let (names, key) = columns("CREATE TABLE t(a TEXT, b INTEGER, PRIMARY KEY(b))");
        assert_eq!((names.len(), key), (2, Some(1)));
        // A key that is not a whole number, or is of two columns, is not
        // the row's number.
        assert_eq!(columns("CREATE TABLE t(a TEXT PRIMARY KEY, b INT)").1, None);
        assert_eq!(
            columns("CREATE TABLE t(a INTEGER, b INTEGER, PRIMARY KEY(a, b))").1,
            None
        );
        assert_eq!(columns("CREATE TABLE t(a INT PRIMARY KEY)").1, None);
        // A comment after a comma is not the next column's name, and what
        // is in a comment is not part of the statement.
        let (names, key) = columns(
            "CREATE TABLE t (\n\tid INTEGER PRIMARY KEY, -- the row's (own), number\n\ta TEXT DEFAULT '--', /* was b, c */\n\tb BOOLEAN -- last\n)",
        );
        assert_eq!(names, ["id", "a", "b"]);
        assert_eq!(key, Some(0));
        assert_eq!(without_comments("a '--' b -- c"), "a '--' b \n");
    }

    /// Databases made by SQLite itself (`tests/data/make_sqlite_fixtures.py`),
    /// and what SQLite reads from them.
    const SHAPES: &[u8] = include_bytes!("../tests/data/shapes.sqlite");
    const UNFINISHED: &[u8] = include_bytes!("../tests/data/unfinished.sqlite");
    const UNFINISHED_JOURNAL: &[u8] = include_bytes!("../tests/data/unfinished.sqlite-journal");

    fn made(data: &'static [u8], journal: Option<&[u8]>) -> Database<'static> {
        Database::open_with(
            Box::new(Cursor::new(data)),
            None,
            journal.map(<[u8]>::to_vec),
        )
        .unwrap()
    }

    /// Every row of a table, each as its values in the order asked for.
    fn all(database: &Database<'_>, table: &str, columns: &[&str]) -> Vec<Vec<Value>> {
        let mut out = Vec::new();
        database
            .rows(table, &mut |_, row| {
                out.push(
                    columns
                        .iter()
                        .map(|column| row.value(column).cloned().unwrap_or(Value::Null))
                        .collect(),
                );
                Ok(())
            })
            .unwrap();
        out
    }

    fn text(value: &str) -> Value {
        Value::Text(value.to_string())
    }

    #[test]
    fn a_row_written_before_a_column_was_added_has_the_columns_default() {
        let database = made(SHAPES, None);
        let columns = [
            "name",
            "count",
            "label",
            "ratio",
            "below",
            "flag",
            "bytes",
            "bracketed",
            "as_text",
            "as_number",
            "empty",
            "plain",
            "quoted",
        ];
        let rows = all(&database, "grown", &columns);
        // As SQLite reads them: the two rows written first hold only their
        // names, and every other column is what it was added with.
        let defaults = |name: &str| {
            vec![
                text(name),
                Value::Integer(7),
                text("none, yet"),
                Value::Real(1.5),
                Value::Integer(-3),
                Value::Integer(1),
                Value::Blob(vec![0x0a, 0x1b]),
                Value::Integer(12),
                text("5"),
                Value::Integer(9),
                Value::Null,
                Value::Null,
                text("it's"),
            ]
        };
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], defaults("first"));
        assert_eq!(rows[1], defaults("second"));
        // A row written after has what was written.
        assert_eq!(
            rows[2],
            vec![
                text("third"),
                Value::Integer(1),
                text("set"),
                Value::Real(2.5),
                Value::Integer(4),
                Value::Integer(0),
                Value::Blob(vec![0xff]),
                Value::Integer(2),
                text("six"),
                Value::Integer(3),
                text("full"),
                text("p"),
                text("q"),
            ]
        );
        // The ways of reading a value agree.
        database
            .rows("grown", &mut |number, row| {
                assert_eq!(row.integer("id"), Some(number));
                if number < 3 {
                    assert_eq!(row.integer("count"), Some(7));
                    assert_eq!(row.text("label").as_deref(), Some("none, yet"));
                    assert_eq!(row.text("plain"), None);
                }
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn a_column_worked_out_when_read_does_not_shift_the_ones_after_it() {
        let database = made(SHAPES, None);
        // `area` and `short` are not in the row; `kept` is.
        assert_eq!(
            all(&database, "worked", &["width", "height", "kept", "note"]),
            vec![vec![
                Value::Integer(3),
                Value::Integer(4),
                Value::Integer(7),
                text("after")
            ]]
        );
        database
            .rows("worked", &mut |_, row| {
                assert_eq!(
                    row.columns().collect::<Vec<_>>(),
                    ["id", "width", "height", "kept", "note"]
                );
                assert_eq!(row.value("area"), None);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn the_rows_number_is_found_however_its_key_is_declared() {
        let database = made(SHAPES, None);
        for table in ["spaced", "noted", "ruled"] {
            let mut seen = Vec::new();
            database
                .rows(table, &mut |number, row| {
                    seen.push((number, row.integer("id"), row.text("name")));
                    Ok(())
                })
                .unwrap();
            assert_eq!(
                seen,
                [
                    (1, Some(1), Some("one".to_string())),
                    (2, Some(2), Some("two".to_string()))
                ],
                "{table}"
            );
        }
    }

    #[test]
    fn a_keyword_inside_a_name_or_a_string_is_not_a_keyword() {
        let database = made(SHAPES, None);
        assert_eq!(
            all(
                &database,
                "tricky",
                &["primary key", "note", "as (x)", "last"]
            ),
            vec![vec![
                text("a"),
                text("PRIMARY KEY, (x)"),
                Value::Integer(2),
                text("z")
            ]]
        );
    }

    #[test]
    fn a_change_that_was_never_completed_is_put_back_from_the_journal() {
        let states = |database: &Database<'_>| {
            let mut count: HashMap<String, usize> = HashMap::new();
            let mut numbers = Vec::new();
            database
                .rows("entries", &mut |number, row| {
                    *count.entry(row.text("state").unwrap()).or_default() += 1;
                    numbers.push(number);
                    Ok(())
                })
                .map(|()| (count, numbers))
        };
        // As SQLite reads it: the two hundred rows as they were.
        let database = made(UNFINISHED, Some(UNFINISHED_JOURNAL));
        assert!(database.put_back());
        let (count, numbers) = states(&database).unwrap();
        assert_eq!(count, HashMap::from([("as it was".to_string(), 200)]));
        assert_eq!(numbers, (1..=200).collect::<Vec<i64>>());
        // Every row whole: the text each was written with.
        let rows = all(&database, "entries", &["filler"]);
        for (at, row) in rows.iter().enumerate() {
            assert_eq!(row[0], text(&format!("{at:04}{}", ".".repeat(116))));
        }

        // Without the journal the file shows what never happened, which is
        // why the journal is collected and read.
        let alone = made(UNFINISHED, None);
        assert!(!alone.put_back());
        let half_made = states(&alone)
            .map(|(count, _)| count.contains_key("changed"))
            .unwrap_or(true);
        assert!(half_made);
    }

    #[test]
    fn a_journal_that_is_not_one_changes_nothing() {
        let whole = |journal: Option<&[u8]>| all(&made(SHAPES, journal), "spaced", &["id", "name"]);
        let expected = whole(None);
        // Cleared when its change was completed, emptied, or junk.
        let mut cleared = UNFINISHED_JOURNAL.to_vec();
        cleared[..28].fill(0);
        for journal in [
            &cleared[..],
            &[][..],
            b"left over",
            &UNFINISHED_JOURNAL[..40],
        ] {
            let database = made(SHAPES, Some(journal));
            assert!(!database.put_back());
            assert_eq!(whole(Some(journal)), expected);
        }
        // One for a database of another page size is not this database's.
        let mut other = UNFINISHED_JOURNAL.to_vec();
        other[24..28].copy_from_slice(&4096u32.to_be_bytes());
        assert!(!made(UNFINISHED, Some(&other)).put_back());
        // A page whose check does not hold was never written whole, and
        // nothing from it on is used. (The check is of a few bytes of the
        // page, as SQLite's is; this is one of them.)
        let mut torn = UNFINISHED_JOURNAL.to_vec();
        torn[512 + 4 + 312] ^= 0xff;
        let database = made(UNFINISHED, Some(&torn));
        assert!(!database.put_back());
        // Cut short anywhere, it is never a panic.
        for end in (0..UNFINISHED_JOURNAL.len()).step_by(97) {
            let database = made(UNFINISHED, Some(&UNFINISHED_JOURNAL[..end]));
            let _ = database.rows("entries", &mut |_, _| Ok(()));
        }
    }

    /// Writes out every row of a database as the reader reads it, for
    /// `parity/check_sqlite_reader.py` to hold against what SQLite reads
    /// from the same file:
    ///
    /// ```text
    /// set FORENSICKLE_SQLITE=path\to\database
    /// cargo test -p forensickle-parsers --lib written_out_for_comparison -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "reads the database named in FORENSICKLE_SQLITE"]
    fn written_out_for_comparison() {
        use serde_json::json;
        let path = std::env::var("FORENSICKLE_SQLITE").expect("FORENSICKLE_SQLITE");
        let beside = |ending: &str| std::fs::read(format!("{path}{ending}")).ok();
        let file = std::fs::File::open(&path).unwrap();
        let database =
            Database::open_with(Box::new(file), beside("-wal"), beside("-journal")).unwrap();
        for table in &database.tables {
            println!(
                "ROW {}",
                json!({"table": table.name, "columns": table.columns, "keyed": table.row_number.is_some()})
            );
            let read = database.rows(&table.name, &mut |number, row| {
                let values: Vec<serde_json::Value> = table
                    .columns
                    .iter()
                    .enumerate()
                    .map(|(at, column)| {
                        if table.row_number == Some(at) {
                            return json!(row.integer(column));
                        }
                        match row.value(column) {
                            None | Some(Value::Null) => json!(null),
                            Some(Value::Integer(value)) => json!(value),
                            Some(Value::Real(value)) => json!({"real": format!("{value:?}")}),
                            Some(Value::Text(value)) => json!(value),
                            Some(Value::Blob(value)) => json!({
                                "blob": value.iter().map(|b| format!("{b:02x}")).collect::<String>()
                            }),
                        }
                    })
                    .collect();
                println!(
                    "ROW {}",
                    json!({"table": table.name, "number": number, "values": values})
                );
                Ok(())
            });
            if let Err(why) = read {
                println!("ROW {}", json!({"table": table.name, "stopped": why}));
            }
        }
    }

    #[test]
    fn numbers_of_every_width_are_read() {
        assert_eq!(varint(&[0x7F], 0), Some((127, 1)));
        assert_eq!(varint(&[0x81, 0x00], 0), Some((128, 2)));
        assert_eq!(varint(&[0xFF; 9], 0), Some((u64::MAX, 9)));
        assert_eq!(build::varint_bytes(300), vec![0x82, 0x2C]);
        let database_bytes = sample();
        let database = open(&database_bytes, None).unwrap();
        // One, two, three, four and six bytes, the last negative.
        let payload = [
            6, 1, 2, 3, 4, 5, 0x7F, 0x01, 0x00, 0x01, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ];
        assert_eq!(
            database.record(&payload),
            vec![
                Value::Integer(127),
                Value::Integer(256),
                Value::Integer(65536),
                Value::Integer(0x7FFF_FFFF),
                Value::Integer(-1),
            ]
        );
    }

    #[test]
    fn damage_is_an_error_and_never_a_panic() {
        assert!(open(b"not a database", None).is_err());
        let raw = sample();
        for end in (0..raw.len()).step_by(61) {
            if let Ok(database) = open(&raw[..end], None) {
                let _ = database.rows("notes", &mut |_, _| Ok(()));
            }
        }
        for at in (16..raw.len()).step_by(3) {
            for byte in [0xFF, 0x00] {
                let mut wild = raw.clone();
                wild[at] = byte;
                if let Ok(database) = open(&wild, None) {
                    let _ = database.rows("notes", &mut |_, _| Ok(()));
                };
            }
        }
    }
}
