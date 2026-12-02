//! The Recycle Bin: what was deleted, from where, when and by whom.
//!
//! When a user deletes a file in Explorer, Windows moves it into a hidden
//! folder on the same drive, `$Recycle.Bin`, under a folder named with the
//! user's SID. The file is renamed to `$R` and six random characters, and
//! beside it Windows writes a small `$I` file with the same six characters
//! saying what the file was: its full path, its size and when it was
//! deleted. So each `$I` file is a deletion: who (the folder), what and
//! from where (the path), when, and, while the bin has not been emptied,
//! the deleted content itself in the `$R` file.
//!
//! A `$I` file whose `$R` file is gone is still evidence: the content was
//! restored or the bin was emptied, and the record was left behind.
//!
//! One entry for each `$I` file. Entry fields:
//!   path, name          the `$I` file
//!   user_sid            the account that deleted it: the folder the file
//!                       is in
//!   file_created, file_modified, file_accessed, file_changed, file_size
//!                       the `$I` file's own
//!   format              1 for Windows Vista to 8.1, 2 for Windows 10 on
//!   deleted_path        where the file or folder was
//!   deleted_name        its name
//!   deleted_size        its size in bytes: for a folder, of everything in
//!                       it
//!   deleted_time        when it was deleted, UTC epoch ms
//!   content_path        where its content would be: the `$R` file or
//!                       folder beside the `$I` file
//!   error               why the file could not be read, if it could not
//! and `content_*`: what is at `content_path` now, see `ON_DISK_FIELDS`.
//! `content_found` false means the content is no longer in the bin.
//! `content_unchanged` compares the size the `$I` file records.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::hive::filetime_ms;
use crate::lnk::{bytes_of, file_fields, USER_FILE_HASH_LIMIT};
use crate::{blank_lookup, OnDisk, ParseError, Parser, SourceFile};

pub struct RecycleBin;

const FIELDS: [&str; 25] = [
    "path",
    "name",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "format",
    "deleted_path",
    "deleted_name",
    "deleted_size",
    "deleted_time",
    "content_path",
    "error",
    "content_found",
    "content_size",
    "content_modified",
    "content_created",
    "content_accessed",
    "content_changed",
    "content_md5",
    "content_sha1",
    "content_sha256",
    "content_unchanged",
];

/// What a `$I` file says.
#[derive(Debug, PartialEq)]
struct Deleted {
    format: u64,
    size: u64,
    at: Option<i64>,
    path: String,
}

fn record(data: &[u8]) -> Result<Deleted, String> {
    let number = |at: usize| -> Option<u64> {
        Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
    };
    let (Some(format), Some(size), Some(ticks)) = (number(0), number(8), number(16)) else {
        return Err(format!(
            "the file is {} bytes, too short to be a record of a deletion",
            data.len()
        ));
    };
    // The first format keeps the path in 520 bytes; the second says how
    // many characters it is.
    let path = match format {
        1 => data.get(24..).map(|rest| &rest[..rest.len().min(520)]),
        2 => data.get(24..28).and_then(|count| {
            let chars = u32::from_le_bytes(count.try_into().ok()?) as usize;
            let rest = &data[28..];
            Some(&rest[..rest.len().min(chars.saturating_mul(2))])
        }),
        other => return Err(format!("a format this does not know ({other})")),
    }
    .ok_or("the file ends before the path")?;
    let units: Vec<u16> = path
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    Ok(Deleted {
        format,
        size,
        at: (ticks != 0).then(|| filetime_ms(ticks)),
        path: String::from_utf16_lossy(&units),
    })
}

impl Parser for RecycleBin {
    fn artifact_id(&self) -> &'static str {
        "recycle_bin"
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
            entry.remove("username");
            // The folder a `$I` file is in is named with the SID of the
            // account whose bin it is.
            let mut parts = source.original_path.rsplit(['\\', '/']);
            let name = parts.next().unwrap_or_default();
            let folder = parts.next().filter(|folder| folder.starts_with("S-"));
            entry.insert("user_sid".into(), json!(folder));
            // `$IABC123.txt` goes with `$RABC123.txt`.
            let content = name
                .get(..2)
                .filter(|start| start.eq_ignore_ascii_case("$I"))
                .map(|_| {
                    let folder = &source.original_path[..source.original_path.len() - name.len()];
                    format!("{folder}$R{}", &name[2..])
                });
            let found = record(&bytes_of(source)?);
            let deleted = found.as_ref().ok();
            entry.insert("format".into(), json!(deleted.map(|d| d.format)));
            entry.insert("deleted_path".into(), json!(deleted.map(|d| &d.path)));
            entry.insert(
                "deleted_name".into(),
                json!(deleted.and_then(|d| d.path.rsplit('\\').next())),
            );
            entry.insert("deleted_size".into(), json!(deleted.map(|d| d.size)));
            entry.insert("deleted_time".into(), json!(deleted.and_then(|d| d.at)));
            entry.insert("content_path".into(), json!(content));
            entry.insert("error".into(), json!(found.as_ref().err()));
            blank_lookup(&mut entry, "content");
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "content",
                path: "content_path",
                modified: None,
                size: Some("deleted_size"),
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
    use crate::lnk::build::{wide, MARCH_MS, MARCH_TICKS};

    fn second_format(path: &str, size: u64) -> Vec<u8> {
        let mut raw = 2u64.to_le_bytes().to_vec();
        raw.extend(size.to_le_bytes());
        raw.extend(MARCH_TICKS.to_le_bytes());
        raw.extend((path.encode_utf16().count() as u32 + 1).to_le_bytes());
        raw.extend(wide(path));
        raw.extend([0, 0]);
        raw
    }

    #[test]
    fn each_record_says_what_was_deleted_by_whom_and_where_its_content_is() {
        let mut first = 1u64.to_le_bytes().to_vec();
        first.extend(77u64.to_le_bytes());
        first.extend(MARCH_TICKS.to_le_bytes());
        let mut name = wide("D:\\old\\plan.docx");
        name.resize(520, 0);
        first.extend(name);

        let bin = "C:\\$Recycle.Bin\\S-1-5-21-1-2-3-1001\\";
        let entries = RecycleBin
            .parse(&[
                SourceFile::from_bytes(
                    format!("{bin}$IABC123.txt"),
                    second_format("C:\\Users\\ada\\Desktop\\secret.txt", 5_000_000_000),
                ),
                SourceFile::from_bytes(format!("{bin}$IXYZ789.docx"), first),
                SourceFile::from_bytes(format!("{bin}$IBAD000"), vec![9u8; 30]),
                SourceFile::from_bytes(format!("{bin}$ISHORT1"), vec![2u8; 5]),
            ])
            .unwrap();
        crate::assert_declared_fields("recycle_bin", RecycleBin.fields(), &entries);

        assert_eq!(entries[0]["name"], "$IABC123.txt");
        assert_eq!(entries[0]["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(entries[0]["format"], 2);
        assert_eq!(
            entries[0]["deleted_path"],
            "C:\\Users\\ada\\Desktop\\secret.txt"
        );
        assert_eq!(entries[0]["deleted_name"], "secret.txt");
        assert_eq!(entries[0]["deleted_size"], 5_000_000_000u64);
        assert_eq!(entries[0]["deleted_time"], MARCH_MS);
        assert_eq!(entries[0]["content_path"], format!("{bin}$RABC123.txt"));
        assert_eq!(entries[0]["content_found"], Value::Null);
        assert_eq!(entries[0]["error"], Value::Null);

        assert_eq!(entries[1]["format"], 1);
        assert_eq!(entries[1]["deleted_path"], "D:\\old\\plan.docx");
        assert_eq!(entries[1]["deleted_size"], 77);
        assert_eq!(entries[1]["content_path"], format!("{bin}$RXYZ789.docx"));

        assert!(entries[2]["error"].is_string());
        assert_eq!(entries[2]["deleted_path"], Value::Null);
        assert!(entries[3]["error"].is_string());
    }

    #[test]
    fn a_record_cut_short_gives_what_it_holds_and_never_panics() {
        let whole = second_format("C:\\a\\b.txt", 9);
        for end in 0..whole.len() {
            let _ = record(&whole[..end]);
        }
        assert_eq!(record(&whole[..34]).unwrap().path, "C:\\");
        // A count far past the end.
        let mut wild = whole.clone();
        wild[24..28].copy_from_slice(&[0xFF; 4]);
        assert_eq!(record(&wild).unwrap().path, "C:\\a\\b.txt");
    }
}
