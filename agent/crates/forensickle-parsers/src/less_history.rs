//! What was searched for and run from the `less` pager: its history
//! file, kept for each person.
//!
//! `less_history`: `.lesshst` in a person's home folder, or `lesshst`
//! under `.local/state`, on macOS and Linux. The file begins
//! `.less-history-file:` and has sections: `.search` with each pattern
//! searched for, `.shell` with each command run from the pager with `!`,
//! and `.mark` with each mark set (`--save-marks`), written
//! `m <letter> <screen line> <byte position> <file>`.
//! Each is on a line beginning with a double quote, newest last; `less`
//! keeps the most recent hundred of each.
//!
//! One entry for each line of each section.
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                        the history file
//!   section              `search`, `shell` or `mark`
//!   position             the line's place in its section, from 0;
//!                        the last is the newest
//!   value                the pattern or the command; for a mark, the
//!                        file, as mac_apt gives it
//!   mark, line, file_position, file
//!                        of a mark: its letter, the line of the screen
//!                        it was on, where it is in the file (bytes from
//!                        its start) and which file
//!   error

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
    "section",
    "position",
    "value",
    "mark",
    "line",
    "file_position",
    "file",
    "error",
];

const FIRST_LINE: &str = ".less-history-file:";

pub struct LessHistory;

impl LessHistory {
    fn read(source: &SourceFile, text: &str) -> Result<Vec<Value>, String> {
        let mut lines = text.lines();
        if !lines
            .next()
            .is_some_and(|first| first.starts_with(FIRST_LINE))
        {
            return Err("not a less history file: it does not begin as one".to_string());
        }
        let mut entries = Vec::new();
        let mut section: Option<&str> = None;
        let mut position = 0usize;
        for line in lines {
            if let Some(name) = line.strip_prefix('.') {
                section = Some(name.trim());
                position = 0;
                continue;
            }
            let Some(section) = section else {
                continue;
            };
            let mut entry = begin(source, FIELDS);
            entry.insert("section".into(), json!(section));
            entry.insert("position".into(), json!(position));
            match section {
                "mark" => {
                    // `m <letter> <screen line> <byte position> <file>`, as
                    // less writes it; read without the first space too.
                    let Some(rest) = line.strip_prefix('m') else {
                        continue;
                    };
                    let mut parts = rest.trim_start().splitn(4, ' ');
                    entry.insert("mark".into(), json!(parts.next()));
                    entry.insert(
                        "line".into(),
                        json!(parts.next().and_then(|n| n.parse::<i64>().ok())),
                    );
                    entry.insert(
                        "file_position".into(),
                        json!(parts.next().and_then(|n| n.parse::<i64>().ok())),
                    );
                    let file = parts.next();
                    entry.insert("value".into(), json!(file));
                    entry.insert("file".into(), json!(file));
                }
                _ => {
                    let Some(value) = line.strip_prefix('"') else {
                        continue;
                    };
                    entry.insert("value".into(), json!(value));
                }
            }
            position += 1;
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

impl Parser for LessHistory {
    fn artifact_id(&self) -> &'static str {
        "less_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            match Self::read(source, &text_of(source)?) {
                Ok(read) => entries.extend(read),
                Err(why) => entries.push(failed(source, FIELDS, why)),
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_search_command_and_mark_is_an_entry() {
        let text = ".less-history-file:\n.search\n\"password\n\"BEGIN RSA\n.shell\n\"cat /etc/shadow\n.mark\nma 12 0 /var/log/auth.log\nm b 1 694 /etc/services\n";
        let entries = LessHistory
            .parse(&[
                SourceFile::from_bytes("/Users/ada/.lesshst", text.as_bytes().to_vec()),
                SourceFile::from_bytes("/home/bob/.lesshst", b"nothing\n".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("less_history", LessHistory.fields(), &entries);
        assert_eq!(entries.len(), 6);
        assert_eq!(
            (
                &entries[0]["section"],
                &entries[0]["position"],
                &entries[0]["value"],
                &entries[0]["username"]
            ),
            (
                &json!("search"),
                &json!(0),
                &json!("password"),
                &json!("ada")
            )
        );
        assert_eq!(
            (&entries[1]["position"], &entries[1]["value"]),
            (&json!(1), &json!("BEGIN RSA"))
        );
        assert_eq!(
            (&entries[2]["section"], &entries[2]["value"]),
            (&json!("shell"), &json!("cat /etc/shadow"))
        );
        let mark = &entries[3];
        assert_eq!(
            (
                &mark["section"],
                &mark["mark"],
                &mark["line"],
                &mark["file"]
            ),
            (
                &json!("mark"),
                &json!("a"),
                &json!(12),
                &json!("/var/log/auth.log")
            )
        );
        // As less 668 writes it, with a space after the `m`.
        let mark = &entries[4];
        assert_eq!(
            (&mark["mark"], &mark["line"], &mark["file_position"]),
            (&json!("b"), &json!(1), &json!(694))
        );
        assert_eq!(
            (&mark["file"], &mark["value"]),
            (&json!("/etc/services"), &json!("/etc/services"))
        );
        assert!(entries[5]["error"].is_string());
    }
}
