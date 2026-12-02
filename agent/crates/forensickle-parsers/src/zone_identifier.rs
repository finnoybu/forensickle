//! Zone.Identifier: the mark Windows puts on a file that came from
//! somewhere else.
//!
//! When a browser, a mail program or Explorer saves a file from the
//! internet or another machine, it attaches a second, hidden stream of
//! data to the file, named `Zone.Identifier`. The stream is a few lines of
//! text saying which security zone the file came from and, on current
//! Windows, the address it was downloaded from and the page that linked to
//! it. It stays with the file when the file is renamed or moved on the
//! same kind of drive. So it answers, for a file found on a machine:
//! was this downloaded, from where, and by way of which page.
//!
//! The file table (`mft_system`, `mft_data`) shows the same text for every
//! file on a drive. This artifact reads the stream directly for the files
//! in each user's Downloads and Desktop folders, folders inside them
//! included, and for deleted files still in a recycle bin, and hashes the
//! file each is attached to.
//!
//! One entry for each stream. Entry fields:
//!   path                the stream: the file's path, then
//!                       `:Zone.Identifier`
//!   file_path, name     the file the stream is attached to, and its name
//!   username, user_sid  the profile it was found in
//!   file_created, file_modified, file_accessed, file_changed
//!                       the file's times
//!   stream_size         the size of the stream in bytes
//!   zone_id             the zone's number
//!   zone                its name: local_machine, intranet, trusted,
//!                       internet or restricted
//!   referrer_url        the page that linked to the download
//!   host_url            the address the file came from
//!   host_ip_address     the address of the machine it came from, where
//!                       Windows records one
//!   last_writer_package the packaged app that wrote the file, if one did
//!   app_zone_id         a zone number an application set for itself
//!   contents            the stream's whole text
//! and `on_disk_*`: the file at `file_path` now, see `ON_DISK_FIELDS`.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::lnk::{bytes_of, file_fields, USER_FILE_HASH_LIMIT};
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

pub struct ZoneIdentifier;

const FIELDS: [&str; 28] = [
    "path",
    "file_path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "stream_size",
    "zone_id",
    "zone",
    "referrer_url",
    "host_url",
    "host_ip_address",
    "last_writer_package",
    "app_zone_id",
    "contents",
    "on_disk_found",
    "on_disk_size",
    "on_disk_modified",
    "on_disk_created",
    "on_disk_accessed",
    "on_disk_changed",
    "on_disk_md5",
    "on_disk_sha1",
    "on_disk_sha256",
    "on_disk_unchanged",
];

const STREAM: &str = ":Zone.Identifier";

/// The stream's text, whichever way it was written. Some programs write
/// the terminator of their text into the stream with it; that is dropped.
fn text(data: &[u8]) -> String {
    decoded(data).replace('\0', "")
}

fn decoded(data: &[u8]) -> String {
    if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    String::from_utf8_lossy(data).into_owned()
}

fn zone_name(id: i64) -> Option<&'static str> {
    Some(match id {
        0 => "local_machine",
        1 => "intranet",
        2 => "trusted",
        3 => "internet",
        4 => "restricted",
        _ => return None,
    })
}

impl Parser for ZoneIdentifier {
    fn artifact_id(&self) -> &'static str {
        "zone_identifier"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = file_fields(source);
            let stream = &source.original_path;
            let file = match stream.len().checked_sub(STREAM.len()) {
                Some(at)
                    if stream.is_char_boundary(at) && stream[at..].eq_ignore_ascii_case(STREAM) =>
                {
                    &stream[..at]
                }
                _ => stream.as_str(),
            };
            entry.insert("file_path".into(), json!(file));
            entry.insert(
                "name".into(),
                json!(file.rsplit(['\\', '/']).next().unwrap_or_default()),
            );
            let size = entry.remove("file_size").unwrap_or_default();
            entry.insert("stream_size".into(), size);

            let contents = text(&bytes_of(source)?);
            // `Name=value` lines; the section headings are passed over.
            let value = |wanted: &str| -> Option<String> {
                contents.lines().find_map(|line| {
                    let (name, value) = line.split_once('=')?;
                    name.trim()
                        .eq_ignore_ascii_case(wanted)
                        .then(|| value.trim().to_string())
                })
            };
            let zone_id = value("ZoneId").and_then(|id| id.parse::<i64>().ok());
            entry.insert("zone_id".into(), json!(zone_id));
            entry.insert("zone".into(), json!(zone_id.and_then(zone_name)));
            entry.insert("referrer_url".into(), json!(value("ReferrerUrl")));
            entry.insert("host_url".into(), json!(value("HostUrl")));
            entry.insert("host_ip_address".into(), json!(value("HostIpAddress")));
            entry.insert(
                "last_writer_package".into(),
                json!(value("LastWriterPackageFamilyName")),
            );
            entry.insert(
                "app_zone_id".into(),
                json!(value("AppZoneId").and_then(|id| id.parse::<i64>().ok())),
            );
            entry.insert("contents".into(), json!(contents));
            blank_on_disk(&mut entry);
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "file_path",
                modified: None,
                size: None,
                sha1: None,
                packages: false,
                hash_limit: Some(USER_FILE_HASH_LIMIT),
                size_low_32: false,
            }],
            ..crate::Endpoint::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_says_where_the_file_came_from() {
        let text = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.org/downloads\r\n\
                    HostUrl=https://cdn.example.org/tool.zip?x=1&y=2\r\n";
        let mut downloaded = SourceFile::from_bytes(
            "C:\\Users\\ada\\Downloads\\tool.zip:Zone.Identifier",
            text.as_bytes().to_vec(),
        );
        downloaded.size = Some(text.len() as u64);
        // A terminator written into the stream is not part of an address.
        let ended = SourceFile::from_bytes(
            "D:\\Users\\ada\\Downloads\\bill.pdf:Zone.Identifier",
            b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.org/\0".to_vec(),
        );
        let entries = ZoneIdentifier.parse(&[ended]).unwrap();
        assert_eq!(entries[0]["host_url"], "https://example.org/");
        assert_eq!(entries[0]["username"], "ada");
        downloaded.user_sid = Some("S-1-5-21-9".to_string());
        // Written two bytes to a character, by a packaged app, with no address.
        let mut wide = vec![0xFF, 0xFE];
        wide.extend(
            "[ZoneTransfer]\r\nZoneId=2\r\nLastWriterPackageFamilyName=Contoso.App_abc\r\nAppZoneId=4\r\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        let entries = ZoneIdentifier
            .parse(&[
                downloaded,
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\Desktop\\a.b\\note.txt:Zone.Identifier",
                    wide,
                ),
                SourceFile::from_bytes(
                    "C:\\Users\\ada\\Desktop\\odd:Zone.Identifier",
                    b"\xff\x00junk".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("zone_identifier", ZoneIdentifier.fields(), &entries);

        assert_eq!(
            entries[0]["file_path"],
            "C:\\Users\\ada\\Downloads\\tool.zip"
        );
        assert_eq!(entries[0]["name"], "tool.zip");
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["user_sid"], "S-1-5-21-9");
        assert_eq!(entries[0]["stream_size"], text.len());
        assert_eq!(entries[0]["zone_id"], 3);
        assert_eq!(entries[0]["zone"], "internet");
        assert_eq!(entries[0]["referrer_url"], "https://example.org/downloads");
        assert_eq!(
            entries[0]["host_url"],
            "https://cdn.example.org/tool.zip?x=1&y=2"
        );
        assert_eq!(entries[0]["contents"], text);
        assert_eq!(entries[0]["on_disk_found"], Value::Null);

        assert_eq!(entries[1]["name"], "note.txt");
        assert_eq!(entries[1]["zone"], "trusted");
        assert_eq!(entries[1]["host_url"], Value::Null);
        assert_eq!(entries[1]["last_writer_package"], "Contoso.App_abc");
        assert_eq!(entries[1]["app_zone_id"], 4);

        assert_eq!(entries[2]["zone_id"], Value::Null);
        assert_eq!(entries[2]["zone"], Value::Null);
    }
}
