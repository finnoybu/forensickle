//! Line reading for text artifacts that are not guaranteed to be valid UTF-8.

use std::io::{BufRead, BufReader};

use crate::{ParseError, SourceFile};

/// Calls `each(line_number, text)` for every line of the source. Line
/// numbers start at 1. The line ending is removed, a leading byte-order mark
/// is dropped, and invalid UTF-8 is replaced, never treated as an error.
pub fn for_each_line(
    source: &SourceFile,
    mut each: impl FnMut(u64, &str),
) -> Result<(), ParseError> {
    let io = |e| ParseError::Io {
        path: source.original_path.clone(),
        source: e,
    };
    let mut reader = BufReader::new(source.open().map_err(io)?);
    let mut buf = Vec::new();
    let mut line_no = 0u64;
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf).map_err(io)? == 0 {
            return Ok(());
        }
        line_no += 1;
        let text = String::from_utf8_lossy(&buf);
        let mut text = text.trim_end_matches(['\n', '\r']);
        if line_no == 1 {
            text = text.trim_start_matches('\u{feff}');
        }
        each(line_no, text);
    }
}

/// A source for tests, held in memory as the agent holds one.
#[cfg(test)]
pub fn temp_source(_tag: &str, original_path: &str, content: &[u8]) -> SourceFile {
    SourceFile::from_bytes(original_path, content.to_vec())
}
