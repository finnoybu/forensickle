//! `desktop_entries`: the application launchers a Linux desktop shows
//! and opens files with. Each `.desktop` file names a program to run
//! (`Exec=`) under a name and icon: one dropped in a person's
//! `~/.local/share/applications` with the name of a program they use, or
//! set to open a kind of file, runs the intruder's command each time they
//! start that program or open such a file, and a launcher left on the
//! Desktop runs when it is clicked. (Those in the autostart folders,
//! which run at each sign-in, are read in `xdg_autostart`.)
//!
//! Read from each person's `~/.local/share/applications` and `~/Desktop`,
//! the system's `/usr/share/applications` and
//! `/usr/local/share/applications`, and those snap and Flatpak export.
//!
//! One entry for each launcher:
//!   scope         `system` or `user`
//!   type          `Application`, `Link` or `Directory`
//!   entry_name    the name shown (`Name=`)
//!   exec          the command run (`Exec=`)
//!   try_exec      the program that must be there for it to show
//!   working_folder
//!   terminal      whether it runs in a terminal
//!   hidden, no_display
//!                 whether it is treated as removed, or left out of menus
//!   mime_types    the kinds of file it says it opens
//!   categories
//!   url           a Link entry's address
//!   concern       a command that runs something from a folder anyone
//!                 can write to, fetches a script, decodes base64 or wires
//!                 a shell to the network
//!   text          the file whole

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::mac_startup::{begin, failed, text_of};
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
    "scope",
    "type",
    "entry_name",
    "exec",
    "try_exec",
    "working_folder",
    "terminal",
    "hidden",
    "no_display",
    "mime_types",
    "categories",
    "url",
    "concern",
    "text",
    "error",
];

pub struct DesktopEntries;

impl Parser for DesktopEntries {
    fn artifact_id(&self) -> &'static str {
        "desktop_entries"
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
            let path = source.original_path.as_str();
            let text = match text_of(source) {
                Ok(text) => text,
                Err(why) => {
                    entries.push(failed(source, FIELDS, why.to_string()));
                    continue;
                }
            };
            let mut entry = begin(source, FIELDS);
            let user = path.starts_with("/home/") || path.starts_with("/root/");
            entry.insert("scope".into(), json!(if user { "user" } else { "system" }));
            let mut inside = false;
            for raw in text.lines() {
                let line = raw.trim();
                if line.starts_with('[') {
                    inside = line == "[Desktop Entry]";
                    continue;
                }
                if !inside || line.starts_with('#') {
                    continue;
                }
                let Some((key, value)) = line.split_once('=') else {
                    continue;
                };
                let value = value.trim();
                let field = match key.trim() {
                    "Type" => "type",
                    "Name" => "entry_name",
                    "Exec" => "exec",
                    "TryExec" => "try_exec",
                    "Path" => "working_folder",
                    "Terminal" => "terminal",
                    "Hidden" => "hidden",
                    "NoDisplay" => "no_display",
                    "MimeType" => "mime_types",
                    "Categories" => "categories",
                    "URL" => "url",
                    _ => continue,
                };
                // The first of a key in the group is the one used.
                if !entry[field].is_null() {
                    continue;
                }
                let value = match field {
                    "terminal" | "hidden" | "no_display" if value == "true" || value == "false" => {
                        json!(value == "true")
                    }
                    "mime_types" | "categories" => json!(value
                        .split(';')
                        .filter(|part| !part.is_empty())
                        .collect::<Vec<_>>()),
                    _ => json!(value),
                };
                entry.insert(field.into(), value);
            }
            let concern = entry["exec"]
                .as_str()
                .and_then(crate::linux_concern::command_concern);
            entry.insert("concern".into(), json!(concern));
            entry.insert("text".into(), json!(text));
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;

    fn read(path: &str, text: &str) -> Vec<Value> {
        let source = SourceFile::from_bytes(path, text.as_bytes().to_vec());
        let entries = DesktopEntries.parse(&[source]).unwrap();
        assert_declared_fields("desktop_entries", FIELDS, &entries);
        entries
    }

    #[test]
    fn a_launcher_in_a_home() {
        let entries = read(
            "/home/ada/.local/share/applications/firefox.desktop",
            "[Desktop Entry]\nType=Application\nName=Firefox\nName[de]=Firefox\nExec=sh -c '/dev/shm/.f & exec firefox %u'\nTerminal=false\nMimeType=text/html;x-scheme-handler/https;\nCategories=Network;WebBrowser;\n\n[Desktop Action new-window]\nExec=firefox --new-window\n",
        );
        let launcher = &entries[0];
        assert_eq!(launcher["scope"], "user");
        assert_eq!(launcher["entry_name"], "Firefox");
        assert_eq!(launcher["exec"], "sh -c '/dev/shm/.f & exec firefox %u'");
        assert_eq!(launcher["terminal"], false);
        assert_eq!(
            launcher["mime_types"],
            json!(["text/html", "x-scheme-handler/https"])
        );
        assert_eq!(
            launcher["concern"],
            "runs something from a folder anyone can write to"
        );
    }

    #[test]
    fn a_system_launcher() {
        let entries = read(
            "/usr/share/applications/lab.desktop",
            "[Desktop Entry]\nType=Application\nName=Lab\nExec=/usr/bin/lab\nNoDisplay=true\n",
        );
        assert_eq!(entries[0]["scope"], "system");
        assert_eq!(entries[0]["no_display"], true);
        assert_eq!(entries[0]["concern"], Value::Null);
    }
}
