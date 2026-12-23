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
//!                        `-ro` or `-o` on macOS; on Linux, every client
//!                        not given `rw`, which is Linux's default.
//!                        Empty where the line does not settle it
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

/// Options only macOS's exports file has, by their name after the `-`.
/// `-ro` is in both, and means the same in both.
const MAC_ONLY: &[&str] = &[
    "alldirs",
    "maproot",
    "mapall",
    "network",
    "mask",
    "sec",
    "o",
    "32bitclients",
    "fspath",
    "fsuuid",
    "offline",
];

/// The line's words, with a folder written in double quotes kept whole
/// and its quotes taken off.
fn words_of(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Whether one client's options, or the line's defaults where it gives
/// none, let it only read. Linux lets a client only read unless it is
/// given `rw`.
fn reads_only(options: &[&str]) -> bool {
    match options.iter().rev().find(|o| **o == "rw" || **o == "ro") {
        Some(found) => *found == "ro",
        None => true,
    }
}

/// The shares of one line, each with the line's options, its clients and
/// whether it is read-only. Empty where the line does not settle it: a
/// client given no options is read-only on Linux and may write on macOS,
/// and a line in neither form's own words could be either.
fn read_line(line: &str) -> Vec<(String, String, Vec<String>, Option<bool>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Vec::new();
    }
    let words = words_of(line);
    let shares: Vec<String> = words
        .iter()
        .take_while(|word| word.starts_with('/'))
        .cloned()
        .collect();
    if shares.is_empty() {
        return Vec::new();
    }
    let rest = &words[shares.len()..];
    let options = rest.join(" ");
    // The options written with a dash, by name: `-maproot=nobody` is
    // `maproot`, Linux's `-sync,no_subtree_check` is two.
    let dashed: Vec<&str> = rest
        .iter()
        .filter_map(|word| word.strip_prefix('-'))
        .flat_map(|word| word.split(','))
        .map(|option| option.split('=').next().unwrap_or_default())
        .collect();
    let mac = dashed.iter().any(|name| MAC_ONLY.contains(name));
    let linux = rest.iter().any(|word| word.contains('('))
        || dashed
            .iter()
            .any(|name| *name != "ro" && !MAC_ONLY.contains(name));
    let clients: Vec<String> = rest
        .iter()
        .filter(|word| !word.starts_with('-'))
        .cloned()
        .collect();
    let (clients, read_only) = if mac && !linux {
        // macOS's hosts and networks follow its options, which can take
        // a word of their own (`-network 192.0.2.0`): not told apart.
        (
            Vec::new(),
            Some(dashed.iter().any(|n| *n == "ro" || *n == "o")),
        )
    } else if linux {
        let defaults: Vec<&str> = dashed.clone();
        let read_only = if clients.is_empty() {
            Some(reads_only(&defaults))
        } else {
            Some(clients.iter().all(|client| match client.split_once('(') {
                Some((_, given)) => {
                    let given: Vec<&str> = given
                        .trim_end_matches(')')
                        .split(',')
                        .map(str::trim)
                        .collect();
                    let mut all = defaults.clone();
                    all.extend(given);
                    reads_only(&all)
                }
                None => reads_only(&defaults),
            }))
        };
        (clients, read_only)
    } else {
        // Only `-ro`, or no options at all: `-ro` reads only in both.
        let read_only = dashed.contains(&"ro").then_some(true);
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
            let mut lines = text.lines().enumerate();
            while let Some((index, first)) = lines.next() {
                // A backslash at the end carries a line over.
                let mut line = first.trim_end().to_string();
                while line.ends_with('\\') {
                    line.pop();
                    match lines.next() {
                        Some((_, more)) => line = format!("{} {}", line.trim_end(), more.trim()),
                        None => break,
                    }
                }
                for (share, options, clients, read_only) in read_line(&line) {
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

    #[test]
    fn a_linux_client_not_given_rw_only_reads() {
        let text = "/srv/a 192.0.2.1(sync) 192.0.2.2\n\
                    /srv/b -rw,sync 192.0.2.3 192.0.2.4(ro)\n\
                    /srv/c -sync,no_subtree_check 192.0.2.5\n\
                    \"/srv/with space\" 192.0.2.6(rw)\n\
                    /srv/d 192.0.2.7(rw) \\\n    192.0.2.8(rw)\n\
                    /srv/e host1\n";
        let entries = NfsExports
            .parse(&[SourceFile::from_bytes(
                "/etc/exports",
                text.as_bytes().to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("nfs_exports", NfsExports.fields(), &entries);
        let seen: Vec<_> = entries
            .iter()
            .map(|e| (e["share"].as_str().unwrap(), e["read_only"].clone()))
            .collect();
        assert_eq!(
            seen,
            [
                // Neither client is given rw: both only read.
                ("/srv/a", json!(true)),
                // rw by default, but the second client is given ro.
                ("/srv/b", json!(false)),
                ("/srv/c", json!(true)),
                ("/srv/with space", json!(false)),
                ("/srv/d", json!(false)),
                // A bare client reads only on Linux and may write on macOS.
                ("/srv/e", Value::Null),
            ]
        );
        assert_eq!(entries[1]["clients"], json!(["192.0.2.3", "192.0.2.4(ro)"]));
        assert_eq!(
            entries[4]["clients"],
            json!(["192.0.2.7(rw)", "192.0.2.8(rw)"])
        );
        assert_eq!(entries[4]["line"], 5);
    }
}
