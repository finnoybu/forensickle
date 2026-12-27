//! Shell history: the commands a person typed at a prompt.
//!
//! Each shell keeps the commands typed into it in a file in the user's
//! own folder, so that they can be called back. What it keeps beside the
//! command depends on the shell and on how it is set up:
//!
//!   bash   one command to a line. With `HISTTIMEFORMAT` set, a line
//!          `#1700000000` before each command gives when it was run.
//!   zsh    one command to a line, or with `EXTENDED_HISTORY` set
//!          `: 1700000000:12;command`: when it was started and for how
//!          many seconds it ran. A command of several lines ends each
//!          line but the last with a backslash. zsh writes some bytes of
//!          text that is not ASCII in a form of its own, undone here.
//!   fish   `- cmd: command` and under it `when: 1700000000`.
//!   sh     `.sh_history` and `.history`: one command to a line.
//!   ash    `.ash_history` (BusyBox's shell, as on Alpine): the same.
//!
//! On macOS, Terminal also keeps a history for each window it restores,
//! in `.zsh_sessions` or `.bash_sessions`, named for the session.
//!
//! A history is the person's own file: they can edit it, empty it, or
//! tell the shell to keep none. A command missing from it may still have
//! been run, and most shells write the file only when they exit.
//!
//! One entry for each command. Entry fields:
//!   path, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                       the history file. `username` is `root` for the
//!                       one in root's own folder
//!   shell               `bash`, `zsh`, `fish` or `sh`, by the file's name
//!   session             for a session's file, the session's name
//!   session_ended       when Terminal saved the session, which it does
//!                       as the window closes or the Mac shuts down:
//!                       the time in the `.session` file beside the
//!                       history, where there is one
//!   line                the line the command begins on, counted from 1
//!   command             as typed; several lines for one that had them
//!   time                when it was run, where the file says
//!   elapsed_seconds     how long it ran, where zsh noted it
//!
//! Times are UTC epoch milliseconds.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{ParseError, Parser, SourceFile};

pub struct ShellHistory;

const FIELDS: [&str; 15] = [
    "path",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "shell",
    "session",
    "session_ended",
    "line",
    "command",
    "time",
    "elapsed_seconds",
];

/// Whose folder a path is in: the name after `Users` or `home` (or
/// `/var/home`, where Fedora's atomic editions keep homes), or `root` for
/// root's own.
pub(crate) fn unix_user(path: &str) -> Option<&str> {
    if path.starts_with("/var/root/") || path.starts_with("/root/") {
        return Some("root");
    }
    let path = path
        .strip_prefix("/var")
        .filter(|rest| rest.starts_with("/home/"))
        .unwrap_or(path);
    let mut parts = path.split('/').skip(1);
    match parts.next()? {
        "Users" | "home" => parts.next().filter(|name| !name.is_empty()),
        _ => None,
    }
}

/// The shell and the session a history file is of, by where it is.
fn kind(path: &str) -> (&'static str, Option<&str>) {
    let mut parts = path.rsplit('/');
    let name = parts.next().unwrap_or_default();
    let folder = parts.next().unwrap_or_default();
    let session = || name.split('.').next().filter(|session| !session.is_empty());
    match (folder, name) {
        (".zsh_sessions", _) => ("zsh", session()),
        (".bash_sessions", _) => ("bash", session()),
        (_, ".zsh_history") => ("zsh", None),
        (_, ".bash_history") => ("bash", None),
        (_, "fish_history" | ".fish_history") => ("fish", None),
        (_, ".ash_history") => ("ash", None),
        _ => ("sh", None),
    }
}

/// When Terminal saved a session, from the file it wrote to say so when
/// the session is restored: `echo Restored session: "$(/bin/date -r
/// 1700000000)"`. The time is the only number of its length in it.
fn saved(text: &str) -> Option<i64> {
    text.split(|c: char| !c.is_ascii_digit()).find_map(seconds)
}

/// The folder and the session a file in a sessions folder is of, if it is
/// the file that says when the session was saved.
fn session_file(path: &str) -> Option<(&str, &str)> {
    let (folder, name) = path.rsplit_once('/')?;
    let session = name.strip_suffix(".session")?;
    (folder.ends_with("/.zsh_sessions") || folder.ends_with("/.bash_sessions"))
        .then_some((folder, session))
}

/// zsh's own form for some bytes, undone: a marker, then the byte with
/// one bit turned.
fn unmeta(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut bytes = bytes.iter();
    while let Some(byte) = bytes.next() {
        match (byte, bytes.as_slice().first()) {
            (0x83, Some(next)) => {
                out.push(next ^ 0x20);
                bytes.next();
            }
            _ => out.push(*byte),
        }
    }
    out
}

/// `1700000000`, where a history gives a time, as epoch milliseconds.
fn seconds(text: &str) -> Option<i64> {
    let ok = (9..=11).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    ok.then(|| text.parse::<i64>().ok())
        .flatten()
        .map(|s| s * 1000)
}

/// One command found in a file.
#[derive(Default)]
struct Command {
    line: usize,
    text: String,
    time: Option<i64>,
    elapsed: Option<i64>,
}

fn fish(text: &str) -> Vec<Command> {
    let mut out: Vec<Command> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if let Some(command) = line.strip_prefix("- cmd: ") {
            out.push(Command {
                line: index + 1,
                // fish writes a line break inside a command as `\n`.
                text: command.replace("\\n", "\n").replace("\\\\", "\\"),
                ..Command::default()
            });
        } else if let (Some(when), Some(last)) =
            (line.trim().strip_prefix("when: "), out.last_mut())
        {
            last.time = seconds(when.trim());
        }
    }
    out
}

fn lines(text: &str, zsh: bool) -> Vec<Command> {
    // bash with times on: every command has a line `#<seconds>` before it.
    let stamped = !zsh
        && text.lines().any(|line| {
            line.strip_prefix('#')
                .is_some_and(|rest| seconds(rest).is_some())
        });
    let mut out: Vec<Command> = Vec::new();
    let mut pending: Option<i64> = None;
    let mut open = false;
    for (index, line) in text.lines().enumerate() {
        if stamped {
            if let Some(time) = line.strip_prefix('#').and_then(seconds) {
                pending = Some(time);
                open = false;
                continue;
            }
        }
        // More of the command before: after a backslash in zsh, and in
        // bash up to the next time.
        if open {
            if let Some(last) = out.last_mut() {
                last.text.push('\n');
                last.text
                    .push_str(line.strip_suffix('\\').filter(|_| zsh).unwrap_or(line));
                open = if zsh { line.ends_with('\\') } else { true };
                continue;
            }
        }
        if line.trim().is_empty() {
            continue;
        }
        let mut command = Command {
            line: index + 1,
            time: pending.take(),
            ..Command::default()
        };
        let mut body = line;
        if zsh {
            // `: <start>:<elapsed>;<command>`
            let extended = line.strip_prefix(": ").and_then(|rest| {
                let (head, body) = rest.split_once(';')?;
                let (start, elapsed) = head.split_once(':')?;
                Some((
                    seconds(start.trim())?,
                    elapsed.trim().parse::<i64>().ok(),
                    body,
                ))
            });
            if let Some((start, elapsed, rest)) = extended {
                command.time = Some(start);
                command.elapsed = elapsed;
                body = rest;
            }
            open = body.ends_with('\\');
            body = body.strip_suffix('\\').unwrap_or(body);
        } else {
            open = stamped;
        }
        command.text = body.to_string();
        out.push(command);
    }
    out
}

impl Parser for ShellHistory {
    fn artifact_id(&self) -> &'static str {
        "shell_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // When each session was saved, by its folder and its name.
        let mut ended: std::collections::HashMap<(&str, &str), i64> =
            std::collections::HashMap::new();
        for source in sources {
            let Some(of) = session_file(&source.original_path) else {
                continue;
            };
            let bytes = source.whole().map_err(|error| ParseError::Io {
                path: source.original_path.clone(),
                source: error,
            })?;
            if let Some(time) = saved(&String::from_utf8_lossy(&bytes)) {
                ended.insert(of, time);
            }
        }
        let mut entries = Vec::new();
        for source in sources {
            let path = source.original_path.as_str();
            if session_file(path).is_some() {
                continue;
            }
            let bytes = source.whole().map_err(|error| ParseError::Io {
                path: path.to_string(),
                source: error,
            })?;
            let (shell, session) = kind(path);
            let session_ended = session.and_then(|session| {
                let (folder, _) = path.rsplit_once('/')?;
                ended.get(&(folder, session)).copied()
            });
            let text = match shell {
                "zsh" => String::from_utf8_lossy(&unmeta(&bytes)).into_owned(),
                _ => String::from_utf8_lossy(&bytes).into_owned(),
            };
            let commands = match shell {
                "fish" => fish(&text),
                _ => lines(&text, shell == "zsh"),
            };
            for command in commands {
                let mut entry = Map::new();
                entry.insert("path".into(), json!(path));
                entry.insert("username".into(), json!(unix_user(path)));
                entry.insert("user_sid".into(), json!(source.user_sid));
                entry.insert("file_created".into(), json!(source.created));
                entry.insert("file_modified".into(), json!(source.modified));
                entry.insert("file_accessed".into(), json!(source.accessed));
                entry.insert("file_changed".into(), json!(source.changed));
                entry.insert("file_size".into(), json!(source.size));
                entry.insert("shell".into(), json!(shell));
                entry.insert("session".into(), json!(session));
                entry.insert("session_ended".into(), json!(session_ended));
                entry.insert("line".into(), json!(command.line));
                entry.insert("command".into(), json!(command.text));
                entry.insert("time".into(), json!(command.time));
                entry.insert("elapsed_seconds".into(), json!(command.elapsed));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_is_found_in_each_place_homes_are_kept() {
        assert_eq!(unix_user("/home/ada/.bash_history"), Some("ada"));
        assert_eq!(unix_user("/var/home/ada/.bash_history"), Some("ada"));
        assert_eq!(unix_user("/Users/ada/.zsh_history"), Some("ada"));
        assert_eq!(unix_user("/root/.bash_history"), Some("root"));
        assert_eq!(unix_user("/var/lib/postgresql/.bash_history"), None);
    }

    fn read(path: &str, content: &[u8]) -> Vec<Value> {
        let entries = ShellHistory
            .parse(&[SourceFile::from_bytes(path, content.to_vec())])
            .unwrap();
        crate::assert_declared_fields("shell_history", ShellHistory.fields(), &entries);
        entries
    }

    #[test]
    fn zsh_gives_times_where_it_kept_them_and_joins_a_command_of_several_lines() {
        let mut content = b": 1709251200:12;make test\nls -la\n\n: 1709251260:0;echo one \\\ntwo\\\nthree\necho caf".to_vec();
        // An e with an accent, as zsh writes its two bytes.
        content.extend([0x83, 0xc3 ^ 0x20, 0x83, 0xa9 ^ 0x20, b'\n']);
        let entries = read("/Users/ada/.zsh_history", &content);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["shell"], "zsh");
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["command"], "make test");
        assert_eq!(entries[0]["time"], 1_709_251_200_000i64);
        assert_eq!(entries[0]["elapsed_seconds"], 12);
        assert_eq!(entries[1]["command"], "ls -la");
        assert_eq!(entries[1]["time"], Value::Null);
        assert_eq!(entries[1]["line"], 2);
        assert_eq!(entries[2]["command"], "echo one \ntwo\nthree");
        assert_eq!(entries[2]["line"], 4);
        assert_eq!(entries[3]["command"], "echo caf\u{e9}");
        assert_eq!(entries[3]["line"], 7);
    }

    #[test]
    fn bash_reads_the_time_before_a_command_when_there_is_one() {
        let plain = read("/home/ada/.bash_history", b"cd /tmp\n#not a time\nwhoami\n");
        assert_eq!(plain.len(), 3);
        assert_eq!(plain[0]["shell"], "bash");
        assert_eq!(plain[0]["username"], "ada");
        assert_eq!(plain[1]["command"], "#not a time");
        assert_eq!(plain[2]["time"], Value::Null);

        let timed = read(
            "/var/root/.bash_history",
            b"#1709251200\ncd /tmp\n#1709251260\nfor f in *; do\necho $f\ndone\n#1709251300\nwhoami\n",
        );
        assert_eq!(timed.len(), 3);
        assert_eq!(timed[0]["username"], "root");
        assert_eq!(timed[0]["command"], "cd /tmp");
        assert_eq!(timed[0]["time"], 1_709_251_200_000i64);
        assert_eq!(timed[1]["command"], "for f in *; do\necho $f\ndone");
        assert_eq!(timed[1]["line"], 4);
        assert_eq!(timed[2]["command"], "whoami");
        assert_eq!(timed[2]["time"], 1_709_251_300_000i64);
    }

    #[test]
    fn fish_sessions_and_other_shells_are_each_read_as_what_they_are() {
        let fish = read(
            "/Users/ada/.local/share/fish/fish_history",
            b"- cmd: git status\n  when: 1709251200\n  paths:\n    - notes.txt\n- cmd: echo a\\nb\n  when: 1709251260\n",
        );
        assert_eq!(fish.len(), 2);
        assert_eq!(fish[0]["shell"], "fish");
        assert_eq!(fish[0]["command"], "git status");
        assert_eq!(fish[0]["time"], 1_709_251_200_000i64);
        assert_eq!(fish[1]["command"], "echo a\nb");
        assert_eq!(fish[1]["line"], 5);

        let session = read("/Users/ada/.zsh_sessions/0A1B2C3D-0000.history", b"pwd\n");
        assert_eq!(session[0]["shell"], "zsh");
        assert_eq!(session[0]["session"], "0A1B2C3D-0000");

        assert_eq!(session[0]["session_ended"], Value::Null);

        // The file beside a session's history says when it was saved; it
        // gives no command of its own, and is no other session's.
        let both = ShellHistory
            .parse(&[
                SourceFile::from_bytes(
                    "/Users/ada/.zsh_sessions/0A1B2C3D-0000.session",
                    b"echo Restored session: \"$(/bin/date -r 1709251200)\"\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    "/Users/ada/.zsh_sessions/0A1B2C3D-0000.history",
                    b"pwd\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    "/Users/ada/.zsh_sessions/FFFF0000-1111.history",
                    b"ls\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    "/Users/bob/.zsh_sessions/0A1B2C3D-0000.history",
                    b"id\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("shell_history", ShellHistory.fields(), &both);
        assert_eq!(both.len(), 3);
        assert_eq!(both[0]["command"], "pwd");
        assert_eq!(both[0]["session_ended"], 1_709_251_200_000i64);
        assert_eq!(both[1]["session_ended"], Value::Null);
        assert_eq!(both[2]["session_ended"], Value::Null);

        let other = read("/root/.sh_history", b"uname -a\n");
        assert_eq!(other[0]["shell"], "sh");
        let ash = read("/root/.ash_history", b"apk add curl\n");
        assert_eq!(ash[0]["shell"], "ash");
        assert_eq!(ash[0]["command"], "apk add curl");
        assert_eq!(other[0]["username"], "root");
        assert_eq!(other[0]["session"], Value::Null);
        assert!(read("/Users/ada/.bash_history", b"").is_empty());
    }
}
