//! Startup folders: what Windows runs when a user signs in, because it was
//! put in a folder.
//!
//! Anything in a user's Startup folder is opened when that user signs in,
//! and anything in the one all users share is opened for each of them. It
//! is the oldest way to make a program start by itself and needs no
//! rights to use, so it is a usual place for something unwanted to
//! arrange to come back. Most of what is there is shortcuts; a program,
//! script or document put there directly is opened just the same.
//!
//! One entry for each file in a Startup folder. Entry fields:
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                       the file. `username` is empty for the folder all
//!                       users share
//!   scope               `user` or `all_users`
//!   kind                `shortcut`, `settings` for the `desktop.ini`
//!                       Windows keeps there (it is not run), or `file`
//!   binary              what is run: a shortcut's target, or the file
//!                       itself
//! for a shortcut, the fields of `lnk::LINK_FIELDS` (`arguments` is what
//! the target is run with), and `on_disk_*` for the file at `binary` now.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::lnk::{self, Link, FILE_FIELDS, LINK_FIELDS};
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

pub struct StartupFolders;

const FIELDS: [&str; 64] = {
    let mut fields = [""; 64];
    let groups: [&[&str]; 4] = [
        &FILE_FIELDS,
        &["scope", "kind", "binary"],
        &LINK_FIELDS,
        &crate::ON_DISK_FIELDS,
    ];
    let (mut at, mut group) = (0, 0);
    while group < groups.len() {
        let mut index = 0;
        while index < groups[group].len() {
            fields[at] = groups[group][index];
            at += 1;
            index += 1;
        }
        group += 1;
    }
    fields
};

impl Parser for StartupFolders {
    fn artifact_id(&self) -> &'static str {
        "startup_folders"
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
            let mut entry = lnk::file_fields(source);
            let name = entry["name"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let scope = if entry["username"].is_null() {
                "all_users"
            } else {
                "user"
            };
            let (kind, link, binary) = if name.ends_with(".lnk") {
                let link = lnk::read(&lnk::bytes_of(source)?);
                let target = link.target_path.clone();
                ("shortcut", link, target)
            } else if name == "desktop.ini" {
                ("settings", Link::default(), None)
            } else {
                ("file", Link::default(), Some(source.original_path.clone()))
            };
            entry.insert("scope".into(), json!(scope));
            entry.insert("kind".into(), json!(kind));
            entry.insert("binary".into(), json!(binary));
            link.insert(&mut entry);
            blank_on_disk(&mut entry);
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "binary",
                modified: None,
                size: None,
                sha1: None,
                packages: false,
                hash_limit: None,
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
    fn everything_in_a_startup_folder_is_an_entry_with_what_it_runs() {
        let user =
            "C:\\Users\\ada\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\";
        let all = "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\";
        let entries = StartupFolders
            .parse(&[
                SourceFile::from_bytes(format!("{user}Notes.lnk"), lnk::build::shortcut()),
                SourceFile::from_bytes(format!("{user}desktop.ini"), b"[.ShellClassInfo]".to_vec()),
                SourceFile::from_bytes(format!("{all}updater.vbs"), b"WScript.Echo 1".to_vec()),
                SourceFile::from_bytes(format!("{all}broken.LNK"), b"nothing".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("startup_folders", StartupFolders.fields(), &entries);

        assert_eq!(entries[0]["scope"], "user");
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["kind"], "shortcut");
        assert_eq!(entries[0]["binary"], "C:\\Users\\ada\\notes.txt");
        assert_eq!(entries[0]["arguments"], "/quiet");

        assert_eq!(entries[1]["kind"], "settings");
        assert_eq!(entries[1]["binary"], Value::Null);

        assert_eq!(entries[2]["scope"], "all_users");
        assert_eq!(entries[2]["kind"], "file");
        assert_eq!(entries[2]["binary"], format!("{all}updater.vbs"));
        assert_eq!(entries[2]["flags"], Value::Null);

        assert_eq!(entries[3]["kind"], "shortcut");
        assert_eq!(entries[3]["binary"], Value::Null);
        assert!(entries[3]["error"].is_string());
    }
}
