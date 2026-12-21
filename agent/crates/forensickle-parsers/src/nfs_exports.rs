//! The folders a machine serves over NFS: its exports file.
//!
//! `nfs_exports`: `/etc/exports` on macOS and Linux. macOS writes each
//! line as the folders exported, then options beginning with `-`
//! (`-ro`, `-maproot=nobody`, `-network 192.0.2.0 -mask ...`). Linux
//! writes one folder, then each client allowed with its options in
//! parentheses (`192.0.2.0/24(rw,sync)`); a line without a client
//! lets everyone in. One entry for each folder of each line.
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!   line                 the line's number, from 1
//!   share                the folder exported
//!   options              the rest of the line, as written
//!   clients              on Linux, each client the folder is let out
//!                        to, with its options
//!   read_only            true where the line allows reading alone:
//!                        `-ro` or `-o` on macOS, `ro` for every client
//!                        on Linux
//!   error

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::mac_startup::{begin, text_of};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "line",
    "share",
    "options",
    "clients",
    "read_only",
    "error",
];

/// The shares of one line, each with the line's options, its clients and
/// whether it is read-only.
fn read_line(line: &str) -> Vec<(String, String, Vec<String>, Option<bool>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Vec::new();
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    let shares: Vec<String> = words
        .iter()
        .take_while(|word| word.starts_with('/'))
        .map(|word| word.to_string())
        .collect();
    if shares.is_empty() {
        return Vec::new();
    }
    let rest = &words[shares.len()..];
    let options = rest.join(" ");
    let mac_form = rest.iter().any(|word| word.starts_with('-'));
    let (clients, read_only) = if mac_form {
        (
            Vec::new(),
            Some(rest.iter().any(|word| *word == "-ro" || *word == "-o")),
        )
    } else {
        let clients: Vec<String> = rest.iter().map(|word| word.to_string()).collect();
        let read_only = if clients.is_empty() {
            None
        } else {
            Some(clients.iter().all(|client| {
                let options = client
                    .split_once('(')
                    .map(|(_, rest)| rest.trim_end_matches(')'))
                    .unwrap_or("");
                options.split(',').any(|option| option.trim() == "ro")
            }))
        };
        (clients, read_only)
    };
    shares
        .into_iter()
        .map(|share| (share, options.clone(), clients.clone(), read_only))
        .collect()
}

pub struct NfsExports;

impl Parser for NfsExports {
    fn artifact_id(&self) -> &'static str {
        "nfs_exports"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = text_of(source)?;
            for (index, line) in text.lines().enumerate() {
                for (share, options, clients, read_only) in read_line(line) {
                    let mut entry = begin(source, FIELDS);
                    entry.insert("line".into(), json!(index + 1));
                    entry.insert("share".into(), json!(share));
                    entry.insert("options".into(), json!(options));
                    entry.insert("clients".into(), json!(clients));
                    entry.insert("read_only".into(), json!(read_only));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_exported_folder_is_an_entry_in_either_form() {
        let mac = "# exports\n/Users/Shared /Volumes/Data/Pub -ro -network 192.0.2.0 -mask 255.255.255.0\n/srv/scratch -maproot=nobody\n";
        let linux = "/srv/nfs 192.0.2.0/24(rw,sync) 198.51.100.7(ro)\n/srv/docs 192.0.2.0/24(ro,sync)\n/srv/open\n";
        let entries = NfsExports
            .parse(&[
                SourceFile::from_bytes("/etc/exports", mac.as_bytes().to_vec()),
                SourceFile::from_bytes("/etc/exports", linux.as_bytes().to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("nfs_exports", NfsExports.fields(), &entries);
        assert_eq!(entries.len(), 6);
        assert_eq!(
            (
                &entries[0]["share"],
                &entries[0]["read_only"],
                &entries[0]["line"]
            ),
            (&json!("/Users/Shared"), &json!(true), &json!(2))
        );
        assert_eq!(
            (&entries[1]["share"], &entries[1]["options"]),
            (
                &json!("/Volumes/Data/Pub"),
                &json!("-ro -network 192.0.2.0 -mask 255.255.255.0")
            )
        );
        assert_eq!(entries[2]["read_only"], false);
        assert_eq!(
            (&entries[3]["clients"], &entries[3]["read_only"]),
            (
                &json!(["192.0.2.0/24(rw,sync)", "198.51.100.7(ro)"]),
                &json!(false)
            )
        );
        assert_eq!(entries[4]["read_only"], true);
        assert_eq!(entries[5]["read_only"], Value::Null);
    }
}
