//! Hosts file: static hostname-to-address mappings that override DNS.
//!
//! Entry fields:
//!   source     path of the hosts file on the endpoint
//!   line       1-based line number
//!   ip         the address column
//!   hostnames  every name mapped to it on that line
//!   comment    trailing `# ...` text on the line, if any
//!   raw        the line as written, trimmed

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::text::for_each_line;
use crate::{ParseError, Parser, SourceFile};

pub struct HostsFile;

impl Parser for HostsFile {
    fn artifact_id(&self) -> &'static str {
        "hosts_file"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &["source", "line", "ip", "hostnames", "comment", "raw"]
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            for_each_line(source, |line_no, text| {
                entries.extend(parse_line(text, line_no, &source.original_path));
            })?;
        }
        Ok(entries)
    }
}

fn parse_line(line: &str, line_no: u64, source: &str) -> Option<Value> {
    let raw = line.trim();
    let (mapping, comment) = match raw.split_once('#') {
        Some((before, after)) => (before, Some(after.trim())),
        None => (raw, None),
    };
    let mut columns = mapping.split_whitespace();
    let ip = columns.next()?;
    let hostnames: Vec<&str> = columns.collect();
    if hostnames.is_empty() {
        return None;
    }
    Some(json!({
        "source": source,
        "line": line_no,
        "ip": ip,
        "hostnames": hostnames,
        "comment": comment.filter(|c| !c.is_empty()),
        "raw": raw,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_saved_as_utf16_reads_as_its_utf8_copy_does() {
        let text = "# local names\r\n127.0.0.1   localhost\r\n\
                    10.0.0.5\tevil.example.com login.example.com # caf\u{e9}\r\n";
        let plain = parse_text(text.as_bytes());
        assert_eq!(plain.len(), 2);
        for bytes in crate::text::as_utf16(text) {
            assert_eq!(parse_text(&bytes), plain);
        }
    }

    fn parse_text(text: &[u8]) -> Vec<Value> {
        let source = crate::text::temp_source("hosts", "/etc/hosts", text);
        let entries = HostsFile.parse(std::slice::from_ref(&source)).unwrap();
        crate::assert_declared_fields("hosts_file", HostsFile.fields(), &entries);
        entries
    }

    #[test]
    fn parses_mappings_and_skips_comments_and_blanks() {
        let entries = parse_text(
            b"# Copyright (c) Microsoft\r\n\r\n127.0.0.1   localhost\r\n\
              ::1 localhost ip6-localhost  # loopback\r\n\
              10.0.0.5\tevil.example.com login.example.com\r\n\
              # 0.0.0.0 commented.out\r\n",
        );
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["line"], 3);
        assert_eq!(entries[0]["ip"], "127.0.0.1");
        assert_eq!(entries[0]["hostnames"], json!(["localhost"]));
        assert_eq!(entries[0]["comment"], Value::Null);
        assert_eq!(
            entries[1]["hostnames"],
            json!(["localhost", "ip6-localhost"])
        );
        assert_eq!(entries[1]["comment"], "loopback");
        assert_eq!(entries[2]["line"], 5);
        assert_eq!(
            entries[2]["hostnames"],
            json!(["evil.example.com", "login.example.com"])
        );
        assert_eq!(entries[2]["source"], "/etc/hosts");
    }

    #[test]
    fn tolerates_a_bom_a_missing_final_newline_and_invalid_utf8() {
        let entries = parse_text(b"\xef\xbb\xbf192.168.1.1 router\n10.1.1.1 caf\xe9.local");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["ip"], "192.168.1.1");
        assert_eq!(entries[1]["ip"], "10.1.1.1");
    }

    #[test]
    fn an_address_with_no_hostname_is_not_an_entry() {
        assert!(parse_text(b"10.0.0.1\n   \n").is_empty());
    }

    #[test]
    fn a_missing_source_is_an_error_not_an_empty_result() {
        let sources = [SourceFile::new("/etc/hosts", "/definitely/not/here")];
        assert!(matches!(
            HostsFile.parse(&sources),
            Err(ParseError::Io { .. })
        ));
    }
}
