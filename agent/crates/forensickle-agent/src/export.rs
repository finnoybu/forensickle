//! A table of the report, written as a file a spreadsheet or another tool
//! can read: comma-separated (`.csv`) or tab-separated (`.tsv`).
//!
//! The file holds the investigator's view of the table: the rows that pass
//! the search and the filters, every one of them and not only those on the
//! page in view, in the order they are sorted, with the columns that are
//! shown, in the order they are shown.
//!
//! Each value is written as the table shows it, so that the file can be
//! checked against the report. The page writes the same file itself for the
//! rows it holds (`viewer.html`, "export"); the rules here and there are
//! the same, and each is tested against the same examples:
//!
//! - The file is UTF-8 and begins with a byte order mark. Without one, some
//!   spreadsheet programs read it in the machine's own code page and garble
//!   every name outside ASCII without saying so.
//! - `.csv` follows RFC 4180: a value holding a comma, a quote or a line
//!   break is quoted, a quote inside it is doubled, and rows end with CRLF.
//! - `.tsv` has no quoting, so a tab is written as `\t`, a line break as
//!   `\n` or `\r`, and a backslash as `\\`. One row stays one line, and the
//!   value can be had back. Rows end with CRLF there too.
//! - A value is written exactly as collected, whatever it begins with. A
//!   spreadsheet program reads text beginning with `=`, `+`, `-` or `@` as
//!   a formula, and the text comes from the machine examined, so whoever
//!   exports may ask for such text to be written with a single quote
//!   before it. Numbers, times and booleans are never changed: they cannot
//!   be formulas, and a negative number must stay a number.

use std::io::{self, Write};

use serde_json::Value;

/// What a file begins with, so that it is read as UTF-8.
pub const MARK: &[u8] = b"\xEF\xBB\xBF";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Csv,
    Tsv,
}

impl Format {
    /// The format a request names, if it names one.
    pub fn named(name: &str) -> Option<Format> {
        match name {
            "csv" => Some(Format::Csv),
            "tsv" => Some(Format::Tsv),
            _ => None,
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Format::Csv => "csv",
            Format::Tsv => "tsv",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Format::Csv => "text/csv; charset=utf-8",
            Format::Tsv => "text/tab-separated-values; charset=utf-8",
        }
    }
}

/// How a file is being written.
#[derive(Clone, Copy, Debug)]
pub struct How {
    pub format: Format,
    /// Whether text a spreadsheet program would read as a formula is
    /// written with a single quote before it.
    pub neutralise: bool,
}

/// One value of a row, as the table shows it.
pub struct Cell {
    pub text: String,
    /// Whether it is text, which is all that could be read as a formula.
    pub textual: bool,
}

impl Cell {
    pub fn text(text: impl Into<String>) -> Cell {
        Cell {
            text: text.into(),
            textual: true,
        }
    }

    pub fn plain(text: impl Into<String>) -> Cell {
        Cell {
            text: text.into(),
            textual: false,
        }
    }
}

/// Writes one value.
fn field(out: &mut Vec<u8>, value: &Cell, how: How) {
    let quote = how.neutralise
        && value.textual
        && matches!(
            value.text.as_bytes().first(),
            Some(b'=' | b'+' | b'-' | b'@')
        );
    match how.format {
        Format::Csv => {
            let quoted = value
                .text
                .bytes()
                .any(|c| matches!(c, b',' | b'"' | b'\r' | b'\n'));
            if quoted {
                out.push(b'"');
            }
            if quote {
                out.push(b'\'');
            }
            for c in value.text.bytes() {
                if c == b'"' {
                    out.push(b'"');
                }
                out.push(c);
            }
            if quoted {
                out.push(b'"');
            }
        }
        Format::Tsv => {
            if quote {
                out.push(b'\'');
            }
            for c in value.text.bytes() {
                match c {
                    b'\\' => out.extend_from_slice(b"\\\\"),
                    b'\t' => out.extend_from_slice(b"\\t"),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    b'\r' => out.extend_from_slice(b"\\r"),
                    c => out.push(c),
                }
            }
        }
    }
}

/// Writes one row, and the end of its line.
pub fn row(out: &mut Vec<u8>, values: &[Cell], how: How) {
    for (n, value) in values.iter().enumerate() {
        if n > 0 {
            out.push(match how.format {
                Format::Csv => b',',
                Format::Tsv => b'\t',
            });
        }
        field(out, value, how);
    }
    out.extend_from_slice(b"\r\n");
}

/// The first row: the columns' names, as the table heads them. They are
/// the program's own names for its fields, so none is ever changed.
pub fn heading(out: &mut Vec<u8>, columns: &[&str], how: How) {
    let names: Vec<Cell> = columns.iter().map(|name| Cell::plain(*name)).collect();
    row(out, &names, how);
}

/// A time as the table shows it: `2024-03-01 00:00:00.000`, in UTC, from
/// milliseconds since 1970. One no calendar can show is written as the
/// number it is, as the page does.
pub fn time(ms: i64) -> String {
    // The furthest either way that a date in a browser can be.
    if ms.unsigned_abs() > 8_640_000_000_000_000 {
        return ms.to_string();
    }
    let days = ms.div_euclid(86_400_000);
    let within = ms.rem_euclid(86_400_000);
    // The date of a day counted from 1970, by Howard Hinnant's
    // `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year}-{month:02}-{day:02} {:02}:{:02}:{:02}.{:03}",
        within / 3_600_000,
        within / 60_000 % 60,
        within / 1000 % 60,
        within % 1000
    )
}

/// A number that is not whole, as a browser writes it: the fewest digits
/// that give the same number back, and an exponent only where a browser
/// uses one (`1e+21`, `1.5e-7`).
pub fn number(real: f64) -> String {
    if real == 0.0 {
        return "0".to_string();
    }
    if !real.is_finite() {
        return if real.is_nan() {
            "NaN".to_string()
        } else if real > 0.0 {
            "Infinity".to_string()
        } else {
            "-Infinity".to_string()
        };
    }
    let size = real.abs();
    if (1e-6..1e21).contains(&size) {
        return format!("{real}");
    }
    let written = format!("{real:e}");
    match written.split_once('e') {
        Some((digits, exponent)) if !exponent.starts_with('-') => format!("{digits}e+{exponent}"),
        _ => written,
    }
}

/// A number, whole or not, as the table shows it.
fn any_number(number_: &serde_json::Number) -> String {
    match (number_.as_i64(), number_.as_u64(), number_.as_f64()) {
        (Some(whole), _, _) => whole.to_string(),
        (_, Some(whole), _) => whole.to_string(),
        (_, _, Some(real)) => number(real),
        _ => number_.to_string(),
    }
}

/// A list or an object as the table shows one inside a value: as JSON with
/// nothing between its parts, the way a browser writes it.
fn json(out: &mut String, value: &Value) {
    match value {
        Value::Number(n) => out.push_str(&any_number(n)),
        Value::Array(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                json(out, item);
            }
            out.push(']');
        }
        Value::Object(fields) => {
            out.push('{');
            for (n, (name, held)) in fields.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(name.clone()).to_string());
                out.push(':');
                json(out, held);
            }
            out.push('}');
        }
        // Text, true, false and null are written by both the same way.
        other => out.push_str(&other.to_string()),
    }
}

/// A list or an object held in one value, as the table shows it: a list as
/// its items with `, ` between them, an object as JSON. `times` says the
/// list's numbers are times, and are shown as times.
pub fn nested(value: &Value, times: bool) -> String {
    let item = |item: &Value| match item {
        Value::String(text) => text.clone(),
        Value::Number(n) => match n.as_i64().filter(|_| times) {
            Some(ms) => time(ms),
            None => match n.as_f64().filter(|_| times) {
                // A time with a part of a millisecond: a browser drops it.
                Some(real) if real.abs() <= 8.64e15 => time(real.trunc() as i64),
                _ => any_number(n),
            },
        },
        Value::Array(_) | Value::Object(_) => {
            let mut out = String::new();
            json(&mut out, item);
            out
        }
        other => other.to_string(),
    };
    match value {
        Value::Array(items) => items.iter().map(item).collect::<Vec<_>>().join(", "),
        other => {
            let mut out = String::new();
            json(&mut out, other);
            out
        }
    }
}

/// A body sent a piece at a time (`Transfer-Encoding: chunked`), for a file
/// whose size is not known until it has all been written. A body that is
/// not ended with [`Chunked::finish`] is one the browser knows to be cut
/// short, and it keeps no file of it.
pub struct Chunked<W: Write> {
    to: W,
    held: Vec<u8>,
}

impl<W: Write> Chunked<W> {
    /// How much is gathered before a piece is sent.
    const PIECE: usize = 64 * 1024;

    pub fn new(to: W) -> Chunked<W> {
        Chunked {
            to,
            held: Vec::with_capacity(Self::PIECE + 4096),
        }
    }

    /// Where the next rows are written.
    pub fn held(&mut self) -> &mut Vec<u8> {
        &mut self.held
    }

    /// Sends what is held, once there is a piece's worth of it.
    pub fn sent_if_full(&mut self) -> io::Result<()> {
        if self.held.len() >= Self::PIECE {
            self.send()?;
        }
        Ok(())
    }

    fn send(&mut self) -> io::Result<()> {
        if !self.held.is_empty() {
            write!(self.to, "{:X}\r\n", self.held.len())?;
            self.to.write_all(&self.held)?;
            self.to.write_all(b"\r\n")?;
            self.held.clear();
        }
        Ok(())
    }

    /// Sends the last of it, and says that it is all there.
    pub fn finish(mut self) -> io::Result<()> {
        self.send()?;
        self.to.write_all(b"0\r\n\r\n")?;
        self.to.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn written(values: &[Cell], format: Format, neutralise: bool) -> String {
        let mut out = Vec::new();
        row(&mut out, values, How { format, neutralise });
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_csv_value_is_quoted_only_where_it_must_be() {
        let values = [
            Cell::text("plain"),
            Cell::text("a,b"),
            Cell::text("say \"hi\""),
            Cell::text("two\r\nlines"),
            Cell::text(""),
            Cell::text(" spaced "),
            Cell::plain("-5"),
        ];
        assert_eq!(
            written(&values, Format::Csv, false),
            "plain,\"a,b\",\"say \"\"hi\"\"\",\"two\r\nlines\",, spaced ,-5\r\n"
        );
    }

    #[test]
    fn a_tsv_value_stays_on_one_line_and_can_be_had_back() {
        let values = [
            Cell::text("a\tb"),
            Cell::text("two\r\nlines"),
            Cell::text(r"C:\Users\ada"),
            Cell::text("a,b \"c\""),
        ];
        assert_eq!(
            written(&values, Format::Tsv, false),
            "a\\tb\ttwo\\r\\nlines\tC:\\\\Users\\\\ada\ta,b \"c\"\r\n"
        );
    }

    #[test]
    fn text_is_written_as_collected_unless_formulas_are_to_be_neutralised() {
        let values = [
            Cell::text("=1+1"),
            Cell::text("+a"),
            Cell::text("-a"),
            Cell::text("@a"),
            Cell::text("a=1"),
            Cell::plain("-5"),
            Cell::text("=a,\"b\""),
        ];
        assert_eq!(
            written(&values, Format::Csv, false),
            "=1+1,+a,-a,@a,a=1,-5,\"=a,\"\"b\"\"\"\r\n"
        );
        assert_eq!(
            written(&values, Format::Csv, true),
            "'=1+1,'+a,'-a,'@a,a=1,-5,\"'=a,\"\"b\"\"\"\r\n"
        );
        assert_eq!(
            written(&values, Format::Tsv, true),
            "'=1+1\t'+a\t'-a\t'@a\ta=1\t-5\t'=a,\"b\"\r\n"
        );
    }

    #[test]
    fn the_first_row_names_the_columns() {
        let mut out = Vec::new();
        let how = How {
            format: Format::Csv,
            neutralise: true,
        };
        heading(&mut out, &["path", "size", "-odd"], how);
        assert_eq!(out, b"path,size,-odd\r\n");
    }

    #[test]
    fn a_time_is_written_as_the_table_shows_it() {
        assert_eq!(time(0), "1970-01-01 00:00:00.000");
        assert_eq!(time(1_709_251_200_500), "2024-03-01 00:00:00.500");
        assert_eq!(time(1_709_164_799_999), "2024-02-28 23:59:59.999");
        assert_eq!(time(951_782_400_000), "2000-02-29 00:00:00.000");
        assert_eq!(time(-1), "1969-12-31 23:59:59.999");
        assert_eq!(time(253_402_300_799_999), "9999-12-31 23:59:59.999");
        assert_eq!(time(9_000_000_000_000_000), "9000000000000000");
    }

    #[test]
    fn a_number_is_written_as_a_browser_writes_it() {
        assert_eq!(number(0.1), "0.1");
        assert_eq!(number(-2.5), "-2.5");
        assert_eq!(number(5.0), "5");
        assert_eq!(number(-0.0), "0");
        assert_eq!(number(1e21), "1e+21");
        assert_eq!(number(1.5e300), "1.5e+300");
        assert_eq!(
            number(123_456_789_012_345_680_000.0),
            "123456789012345680000"
        );
        assert_eq!(number(0.000001), "0.000001");
        assert_eq!(number(0.00000015), "1.5e-7");
        assert_eq!(number(-1e-7), "-1e-7");
    }

    #[test]
    fn a_list_or_an_object_is_written_as_the_table_shows_it() {
        assert_eq!(nested(&json!(["a", "b"]), false), "a, b");
        assert_eq!(nested(&json!([]), false), "");
        assert_eq!(
            nested(&json!([1, 2.5, true, null, "x"]), false),
            "1, 2.5, true, null, x"
        );
        assert_eq!(
            nested(&json!([{"b": 1, "a": "q\"\n"}, [1, [2.0]]]), false),
            "{\"a\":\"q\\\"\\n\",\"b\":1}, [1,[2]]"
        );
        assert_eq!(
            nested(&json!({"name": "ada", "n": 1e21}), false),
            "{\"n\":1e+21,\"name\":\"ada\"}"
        );
        assert_eq!(
            nested(&json!([1_709_251_200_000i64, 0]), true),
            "2024-03-01 00:00:00.000, 1970-01-01 00:00:00.000"
        );
        assert_eq!(
            nested(&json!([1_709_251_200_000i64]), false),
            "1709251200000"
        );
    }

    #[test]
    fn a_body_in_pieces_ends_only_when_it_is_finished() {
        let mut sent = Vec::new();
        let mut body = Chunked::new(&mut sent);
        body.held().extend_from_slice(b"abc");
        body.sent_if_full().unwrap();
        body.held().extend_from_slice(&[b'x'; 70_000]);
        body.sent_if_full().unwrap();
        body.held().extend_from_slice(b"end");
        body.finish().unwrap();
        let text = String::from_utf8(sent).unwrap();
        assert!(text.starts_with("11173\r\nabcxxx"));
        assert!(text.ends_with("xxx\r\n3\r\nend\r\n0\r\n\r\n"));
    }
}
