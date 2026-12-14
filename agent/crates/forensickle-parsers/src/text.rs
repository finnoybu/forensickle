//! Text that is not guaranteed to be valid UTF-8, or to be UTF-8 at all.
//!
//! Windows programs write text files as UTF-8 or as UTF-16, in either byte
//! order, with or without a mark at the start to say which. What a file
//! is, is told here from its first bytes: by its mark, and where it has
//! none, by where its zero bytes fall. Text in the Latin alphabet written
//! as UTF-16 has a zero in every other byte, and UTF-8 has none.

use std::io::{BufRead, BufReader, Read};

use crate::{ParseError, SourceFile};

/// How a file's text is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

/// How many bytes from the start are looked at where there is no mark.
const LOOKED_AT: usize = 512;

/// How the text that begins with `start` is written, and how many bytes
/// its mark takes up (none where it has no mark).
pub fn encoding_of(start: &[u8]) -> (Encoding, usize) {
    match start {
        [0xEF, 0xBB, 0xBF, ..] => return (Encoding::Utf8, 3),
        [0xFF, 0xFE, ..] => return (Encoding::Utf16Le, 2),
        [0xFE, 0xFF, ..] => return (Encoding::Utf16Be, 2),
        _ => {}
    }
    let pairs = start[..start.len().min(LOOKED_AT)].chunks_exact(2);
    let count = pairs.len();
    let (mut low_first, mut high_first) = (0, 0);
    for pair in pairs {
        match (pair[0], pair[1]) {
            (0, 0) => {}
            (_, 0) => low_first += 1,
            (0, _) => high_first += 1,
            _ => {}
        }
    }
    // More than half its characters with a zero on the same side. One
    // character is not enough to go by.
    if count >= 2 && low_first * 2 > count {
        (Encoding::Utf16Le, 0)
    } else if count >= 2 && high_first * 2 > count {
        (Encoding::Utf16Be, 0)
    } else {
        (Encoding::Utf8, 0)
    }
}

fn utf16(bytes: &[u8], encoding: Encoding) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| match encoding {
            Encoding::Utf16Be => u16::from_be_bytes([pair[0], pair[1]]),
            _ => u16::from_le_bytes([pair[0], pair[1]]),
        })
        .collect();
    String::from_utf16_lossy(&units)
}

/// The text of a whole file, whichever way it is written, without its
/// mark. What is not valid is replaced, never treated as an error.
pub fn decode(bytes: &[u8]) -> String {
    let (encoding, mark) = encoding_of(bytes);
    let rest = &bytes[mark..];
    match encoding {
        Encoding::Utf8 => String::from_utf8_lossy(rest).into_owned(),
        wide => utf16(rest, wide),
    }
}

/// The lines of a text file, one at a time, whichever way it is written.
pub struct Lines<R: Read> {
    reader: BufReader<R>,
    encoding: Option<Encoding>,
    raw: Vec<u8>,
}

impl<R: Read> Lines<R> {
    pub fn new(reader: R) -> Self {
        Lines {
            reader: BufReader::new(reader),
            encoding: None,
            raw: Vec::new(),
        }
    }

    /// Puts the next line in `text`, without its ending, and says whether
    /// the whole line was read: `Some(false)` where it ran to `limit`
    /// bytes with no end, in which case `text` holds what was read of it.
    /// `None` at the end of the file.
    pub fn next(&mut self, limit: usize, text: &mut String) -> std::io::Result<Option<bool>> {
        let encoding = match self.encoding {
            Some(encoding) => encoding,
            None => {
                let (encoding, mark) = encoding_of(self.reader.fill_buf()?);
                self.reader.consume(mark);
                self.encoding = Some(encoding);
                encoding
            }
        };
        self.raw.clear();
        text.clear();
        let whole = if encoding == Encoding::Utf8 {
            let taken = (&mut self.reader)
                .take(limit as u64)
                .read_until(b'\n', &mut self.raw)?;
            if taken == 0 {
                return Ok(None);
            }
            text.push_str(&String::from_utf8_lossy(&self.raw));
            self.raw.ends_with(b"\n") || self.raw.len() < limit
        } else {
            // Two bytes to a unit: a line ends at the unit that is a line
            // feed, which is not every byte that looks like one.
            let feed: [u8; 2] = match encoding {
                Encoding::Utf16Be => [0, b'\n'],
                _ => [b'\n', 0],
            };
            let mut ended = false;
            let mut pair = [0u8; 2];
            while self.raw.len() < limit {
                match self.reader.read_exact(&mut pair) {
                    Ok(()) => {}
                    // The end of the file, or half a unit left over.
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        ended = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
                self.raw.extend_from_slice(&pair);
                if pair == feed {
                    ended = true;
                    break;
                }
            }
            if self.raw.is_empty() {
                return Ok(None);
            }
            text.push_str(&utf16(&self.raw, encoding));
            ended
        };
        let kept = text.trim_end_matches(['\n', '\r']).len();
        text.truncate(kept);
        Ok(Some(whole))
    }
}

/// Calls `each(line_number, text)` for every line of the source. Line
/// numbers start at 1. The line ending is removed, a leading byte-order
/// mark is dropped, a file written as UTF-16 is read as that, and what is
/// not valid text is replaced, never treated as an error.
pub fn for_each_line(
    source: &SourceFile,
    mut each: impl FnMut(u64, &str),
) -> Result<(), ParseError> {
    let io = |e| ParseError::Io {
        path: source.original_path.clone(),
        source: e,
    };
    let mut lines = Lines::new(source.open().map_err(io)?);
    let mut text = String::new();
    let mut line_no = 0u64;
    while lines.next(usize::MAX, &mut text).map_err(io)?.is_some() {
        line_no += 1;
        each(line_no, &text);
    }
    Ok(())
}

/// A source for tests, held in memory as the agent holds one.
#[cfg(test)]
pub fn temp_source(_tag: &str, original_path: &str, content: &[u8]) -> SourceFile {
    SourceFile::from_bytes(original_path, content.to_vec())
}

/// Text written each of the four ways UTF-16 can be: either byte order,
/// with and without its mark.
#[cfg(test)]
pub fn as_utf16(text: &str) -> Vec<Vec<u8>> {
    let little: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let big: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    vec![
        [&[0xFF, 0xFE][..], &little].concat(),
        [&[0xFE, 0xFF][..], &big].concat(),
        little,
        big,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_read_whichever_way_it_is_written() {
        let said = "first line\r\n\u{010a}\u{0a0a} caf\u{e9} \u{1f600}\r\nlast";
        let mut ways = as_utf16(said);
        ways.push(said.as_bytes().to_vec());
        ways.push([&[0xEF, 0xBB, 0xBF][..], said.as_bytes()].concat());
        for bytes in ways {
            assert_eq!(decode(&bytes), said);
            let source = temp_source("t", "t.txt", &bytes);
            let mut lines = Vec::new();
            for_each_line(&source, |number, line| {
                lines.push((number, line.to_string()))
            })
            .unwrap();
            // A character with a line feed for one of its bytes does not
            // end a line.
            assert_eq!(
                lines,
                [
                    (1, "first line".to_string()),
                    (2, "\u{010a}\u{0a0a} caf\u{e9} \u{1f600}".to_string()),
                    (3, "last".to_string()),
                ]
            );
        }
    }

    #[test]
    fn what_is_not_utf16_is_not_taken_for_it() {
        assert_eq!(encoding_of(b"plain text"), (Encoding::Utf8, 0));
        assert_eq!(encoding_of(&[0u8; 64]), (Encoding::Utf8, 0));
        assert_eq!(encoding_of(b""), (Encoding::Utf8, 0));
        assert_eq!(encoding_of(b"a\0"), (Encoding::Utf8, 0));
        // Half a unit left over at the end is dropped, and nothing more.
        assert_eq!(decode(&[0xFF, 0xFE, b'a', 0, b'b']), "a");
    }

    #[test]
    fn a_line_without_end_is_cut_at_the_limit_and_said_to_be() {
        for bytes in [vec![b'x'; 100], b"x\0".repeat(100)] {
            let mut lines = Lines::new(&bytes[..]);
            let mut text = String::new();
            assert_eq!(lines.next(40, &mut text).unwrap(), Some(false));
            assert!(text.starts_with("xxxx"));
            let mut lines = Lines::new(&bytes[..]);
            assert_eq!(lines.next(1000, &mut text).unwrap(), Some(true));
            assert_eq!(lines.next(1000, &mut text).unwrap(), None);
        }
    }
}
