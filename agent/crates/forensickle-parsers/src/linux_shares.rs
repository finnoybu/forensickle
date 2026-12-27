//! What a Linux machine shares with Samba.
//!
//! `shares` on Linux, from `/etc/samba/smb.conf` and from the shares a
//! user has made of their own folders, which Samba keeps a file each
//! for under `/var/lib/samba/usershares`.
//!
//! One entry for each section of `smb.conf` and one for each user share:
//!   record       `server` for `[global]`, `share` for any other section,
//!                `user_share` for a user's own
//!   line         where the section begins in `smb.conf`
//!   share_name   the section's name, or the user share's. `homes` gives
//!                each user their home folder, `printers` every printer
//!   share_path   the folder shared (`path`, or `directory`)
//!   comment      `comment`; for `[global]`, `server string`
//!   read_only    whether it may only be read, from `read only` or from
//!                `writable`, `writeable` or `write ok`, which say the
//!                opposite; null where the section does not say
//!   guest_access whether it may be used without signing in (`guest ok`
//!                or `public`)
//!   browseable   whether it is listed to those who ask (`browseable` or
//!                `browsable`)
//!   printable    whether it is a printer
//!   settings     every setting of the section as written, by name; for
//!                a user share, the lines of its file
//!
//! A setting is named without regard to capitals or spaces, as Samba
//! reads it, and a line ending in `\` goes on in the next. What a
//! section does not say it takes from `[global]` or from Samba's
//! defaults: that is not worked out here, so a null is "not said".

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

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
    "record",
    "line",
    "share_name",
    "share_path",
    "comment",
    "read_only",
    "guest_access",
    "browseable",
    "printable",
    "settings",
    "error",
];

/// A setting's name as Samba compares it: no capitals, no spaces.
fn plain(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

fn yes(value: &str) -> Option<bool> {
    match value.trim().to_lowercase().as_str() {
        "yes" | "true" | "1" | "y" => Some(true),
        "no" | "false" | "0" | "n" => Some(false),
        _ => None,
    }
}

/// The sections of `smb.conf`: the line each begins on, its name and its
/// settings in order.
fn sections(text: &str) -> Vec<(usize, String, Vec<(String, String)>)> {
    let mut out: Vec<(usize, String, Vec<(String, String)>)> = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((index, first)) = lines.next() {
        let mut line = first.trim().to_string();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        while line.ends_with('\\') {
            line.pop();
            match lines.next() {
                Some((_, more)) => line.push_str(more.trim()),
                None => break,
            }
        }
        if line.starts_with('[') && line.ends_with(']') {
            out.push((
                index + 1,
                line[1..line.len() - 1].trim().to_string(),
                Vec::new(),
            ));
            continue;
        }
        if let (Some((key, value)), Some(section)) = (line.split_once('='), out.last_mut()) {
            section
                .2
                .push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    out
}

/// What the settings say of the share, a later one over an earlier.
fn describe(settings: &[(String, String)], entry: &mut Map<String, Value>, global: bool) {
    let mut kept = Map::new();
    for (key, value) in settings {
        kept.insert(key.clone(), json!(value));
        match plain(key).as_str() {
            "path" | "directory" => {
                entry.insert("share_path".into(), json!(value));
            }
            "comment" if !global => {
                entry.insert("comment".into(), json!(value));
            }
            "serverstring" if global => {
                entry.insert("comment".into(), json!(value));
            }
            "readonly" => {
                entry.insert("read_only".into(), json!(yes(value)));
            }
            "writable" | "writeable" | "writeok" => {
                entry.insert("read_only".into(), json!(yes(value).map(|may| !may)));
            }
            // A user share's file spells it `guest_ok`.
            "guestok" | "guest_ok" | "public" => {
                entry.insert("guest_access".into(), json!(yes(value)));
            }
            "browseable" | "browsable" => {
                entry.insert("browseable".into(), json!(yes(value)));
            }
            "printable" | "printok" => {
                entry.insert("printable".into(), json!(yes(value)));
            }
            _ => {}
        }
    }
    entry.insert("settings".into(), Value::Object(kept));
}

pub struct LinuxShares;

impl Parser for LinuxShares {
    fn artifact_id(&self) -> &'static str {
        "shares"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = text_of(source)?;
            if source.original_path.contains("/usershares/") {
                // `key=value` lines under a `#VERSION` line, no sections.
                let settings: Vec<(String, String)> = text
                    .lines()
                    .filter(|line| !line.starts_with('#'))
                    .filter_map(|line| line.split_once('='))
                    .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
                    .collect();
                let mut entry = begin(source, FIELDS);
                entry.insert("record".into(), json!("user_share"));
                describe(&settings, &mut entry, false);
                let said = |name: &str| {
                    settings
                        .iter()
                        .find(|(key, _)| key == name)
                        .map(|(_, value)| value.clone())
                };
                let name = said("sharename")
                    .or_else(|| source.original_path.rsplit('/').next().map(str::to_string));
                entry.insert("share_name".into(), json!(name));
                entries.push(Value::Object(entry));
                continue;
            }
            for (line, name, settings) in sections(&text) {
                let global = name.eq_ignore_ascii_case("global");
                let mut entry = begin(source, FIELDS);
                entry.insert(
                    "record".into(),
                    json!(if global { "server" } else { "share" }),
                );
                entry.insert("line".into(), json!(line));
                entry.insert("share_name".into(), json!(name));
                describe(&settings, &mut entry, global);
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(path: &str, text: &str) -> SourceFile {
        SourceFile::from_bytes(path, text.as_bytes().to_vec())
    }

    #[test]
    fn each_section_is_a_share_and_global_is_the_server() {
        let text = "# a comment\n[global]\n   workgroup = EXAMPLE\n   server string = %h files\n; another\n\n[homes]\n   comment = Home folders\n   browseable = no\n   read only = no\n\n[Projects]\n   Path = /srv/projects\n   Guest OK = Yes\n   writeable = yes\n   valid users = ada, \\\n      grace\n[scans]\n   directory = /srv/scans\n   public = no\n   printable = no\n";
        let entries = LinuxShares
            .parse(&[source("/etc/samba/smb.conf", text)])
            .unwrap();
        crate::assert_declared_fields("shares", FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        let server = &entries[0];
        assert_eq!(server["record"], "server");
        assert_eq!(server["line"], 2);
        assert_eq!(server["comment"], "%h files");
        assert_eq!(server["settings"]["workgroup"], "EXAMPLE");
        let homes = &entries[1];
        assert_eq!(homes["record"], "share");
        assert_eq!(homes["share_name"], "homes");
        assert_eq!(homes["comment"], "Home folders");
        assert_eq!(homes["browseable"], false);
        assert_eq!(homes["read_only"], false);
        assert_eq!(homes["share_path"], Value::Null);
        let projects = &entries[2];
        assert_eq!(projects["line"], 12);
        assert_eq!(projects["share_path"], "/srv/projects");
        assert_eq!(projects["guest_access"], true);
        assert_eq!(projects["read_only"], false);
        assert_eq!(projects["settings"]["valid users"], "ada, grace");
        assert_eq!(projects["browseable"], Value::Null);
        let scans = &entries[3];
        assert_eq!(scans["share_path"], "/srv/scans");
        assert_eq!(scans["guest_access"], false);
        assert_eq!(scans["printable"], false);
        assert_eq!(scans["read_only"], Value::Null);
    }

    #[test]
    fn a_users_own_share_is_read_from_its_file() {
        let text = "#VERSION 2\npath=/home/ada/shared\ncomment=for the team\nusershare_acl=S-1-1-0:R\nguest_ok=y\nsharename=TeamFiles\n";
        let entries = LinuxShares
            .parse(&[source("/var/lib/samba/usershares/teamfiles", text)])
            .unwrap();
        crate::assert_declared_fields("shares", FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let share = &entries[0];
        assert_eq!(share["record"], "user_share");
        assert_eq!(share["share_name"], "TeamFiles");
        assert_eq!(share["share_path"], "/home/ada/shared");
        assert_eq!(share["comment"], "for the team");
        assert_eq!(share["guest_access"], true);
        assert_eq!(share["settings"]["usershare_acl"], "S-1-1-0:R");
        assert_eq!(share["line"], Value::Null);
    }
}
