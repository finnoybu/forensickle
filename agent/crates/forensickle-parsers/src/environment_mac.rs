//! Environment variables on macOS and Linux, as the files that set them
//! say.
//!
//! Neither keeps one list of them. A program started from a shell is
//! given what the shell's start-up files set, and those are read here:
//! the machine's in `/etc` and each person's in their home folder. The
//! search path is put together by `path_helper` from `/etc/paths` and
//! the files in `/etc/paths.d`, one folder to a line.
//!
//! On Linux the files a desktop session's scripts are in are read too,
//! and those PAM and systemd take variables from, which are not a
//! shell's (see `linux_environment`).
//!
//! They decide where programs are looked for, and a number of them make
//! a program load code it was not written to
//! (`DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`,
//! a folder put first in `PATH`). So they are both a setting worth
//! knowing and a way of staying on a machine.
//!
//! A start-up file is a program, and is not run here. What is read is
//! each line that plainly sets, exports or removes a variable, and each
//! line that hands the matter to something else: another file read in,
//! or a command whose output is run. Those are given so that it is seen
//! that more is set than is shown. A line inside an `if` is given like
//! any other, whether or not it would be reached.
//!
//! One entry for each such line. Entry fields:
//!   source, username   the file, and whose it is; no one's for the
//!                      machine's
//!   file_modified      when the file was last written, UTC epoch ms
//!   scope              `machine` or `user`
//!   shell              `zsh`, `bash`, `sh`, `csh`, `fish`, `launchd`,
//!                      `path_helper` for the lists of folders, or
//!                      `pam` or `systemd` for the files those read
//!   line               the line's number in the file
//!   action             `set`, `export` (an existing variable passed on,
//!                      with no value given), `unset`, `path entry`,
//!                      `reads file`, or `runs command`. In PAM's and
//!                      systemd's files also `set by default` (a
//!                      `DEFAULT` of `pam_env.conf`, used where its
//!                      `OVERRIDE` is empty) and `ignored` (a line the
//!                      program would not take)
//!   name               the variable; `PATH` or `MANPATH` for an entry
//!                      of a list of folders
//!   value              what it is set to, as written: a reference to
//!                      another variable (`$PATH`) is not followed
//!   exported           whether the line passes it on to programs
//!                      started from the shell, where the line says
//!   statement          the line as written
//!
//! What a launch agent or daemon is given is in its own property list,
//! and is with the launch items; what a systemd service is given is in
//! its unit.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::linux_environment::{pam_conf, pam_environment, systemd};
use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::{ParseError, Parser, SourceFile};

pub struct EnvironmentFiles;

const FIELDS: [&str; 11] = [
    "source",
    "username",
    "file_modified",
    "scope",
    "shell",
    "line",
    "action",
    "name",
    "value",
    "exported",
    "statement",
];

/// The longest file read as a start-up file: more is not one.
const LARGEST: usize = 4 * 1024 * 1024;

pub(crate) struct Found {
    pub(crate) action: &'static str,
    pub(crate) name: Option<String>,
    pub(crate) value: Option<String>,
    exported: Option<bool>,
}

/// What kind of file a path is: its shell, and the variable its lines
/// are folders of where it is a list of folders.
fn kind(path: &str) -> (&'static str, Option<&'static str>) {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or_default();
    if path.contains("/etc/paths.d/") || name == "paths" {
        ("path_helper", Some("PATH"))
    } else if path.contains("/etc/manpaths.d/") || name == "manpaths" {
        ("path_helper", Some("MANPATH"))
    } else if name == "launchd.conf" {
        ("launchd", None)
    } else if path.ends_with("/etc/default/locale")
        || matches!(name, "environment" | "pam_env.conf" | ".pam_environment")
    {
        ("pam", None)
    } else if path.contains("/environment.d/") || name == "locale.conf" {
        ("systemd", None)
    } else if name.ends_with(".csh")
        || matches!(
            name,
            "csh.cshrc" | "csh.login" | ".cshrc" | ".tcshrc" | ".login"
        )
    {
        ("csh", None)
    } else if name.ends_with(".fish") {
        ("fish", None)
    } else if name.contains("zsh") || name.starts_with(".zprofile") || name == ".zlogin" {
        ("zsh", None)
    } else if name.contains("bash") {
        ("bash", None)
    } else if name == "zprofile" || name == "zlogin" {
        ("zsh", None)
    } else {
        ("sh", None)
    }
}

/// A line cut into statements at `;`, `&&` and `||` that stand outside
/// quotes, with a comment at its end left off.
fn statements(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut now = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let mut chars = line.chars().peekable();
    let mut before = ' ';
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some(_), '\\') | (None, '\\') => {
                now.push(c);
                if let Some(next) = chars.next() {
                    now.push(next);
                }
                before = c;
                continue;
            }
            (Some(_), _) => {}
            (None, '\'' | '"' | '`') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth = depth.saturating_sub(1),
            (None, '#') if before.is_whitespace() => break,
            (None, ';') if depth == 0 => {
                out.push(std::mem::take(&mut now));
                before = c;
                continue;
            }
            (None, '&' | '|') if depth == 0 && chars.peek() == Some(&c) => {
                chars.next();
                out.push(std::mem::take(&mut now));
                before = c;
                continue;
            }
            _ => {}
        }
        now.push(c);
        before = c;
    }
    out.push(now);
    out.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// A statement cut into words at spaces that stand outside quotes and
/// brackets. The quotes are kept.
fn words(statement: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut now = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let mut chars = statement.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (_, '\\') => {
                now.push(c);
                if let Some(next) = chars.next() {
                    now.push(next);
                }
                continue;
            }
            (Some(_), _) => {}
            (None, '\'' | '"' | '`') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth = depth.saturating_sub(1),
            (None, _) if c.is_whitespace() && depth == 0 => {
                if !now.is_empty() {
                    out.push(std::mem::take(&mut now));
                }
                continue;
            }
            _ => {}
        }
        now.push(c);
    }
    if !now.is_empty() {
        out.push(now);
    }
    out
}

/// A value without the one pair of quotes around the whole of it.
fn unquoted(value: &str) -> String {
    let bytes = value.as_bytes();
    let whole = bytes.len() >= 2
        && matches!(bytes[0], b'"' | b'\'')
        && bytes[bytes.len() - 1] == bytes[0]
        && !value[1..value.len() - 1].contains(bytes[0] as char);
    if whole {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    }
}

pub(crate) fn is_name(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A word that sets a variable: `NAME=value` or `NAME+=value`.
fn assignment(word: &str) -> Option<(String, String)> {
    let (name, value) = word.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    is_name(name).then(|| (name.to_string(), unquoted(value)))
}

pub(crate) fn found(
    action: &'static str,
    name: Option<&str>,
    value: Option<String>,
    exported: Option<bool>,
) -> Found {
    Found {
        action,
        name: name.map(str::to_string),
        value,
        exported,
    }
}

/// What one statement does to the environment, if anything.
fn read(statement: &str, shell: &str) -> Vec<Found> {
    let words = words(statement);
    let Some(first) = words.first().map(String::as_str) else {
        return Vec::new();
    };
    let rest = &words[1..];
    let joined = |from: &[String]| unquoted(&from.join(" "));
    match first {
        "export" | "typeset" | "declare" | "readonly" | "local" => {
            let flags: String = rest
                .iter()
                .take_while(|w| w.starts_with('-'))
                .flat_map(|w| w.chars())
                .collect();
            let exported = first == "export" || flags.contains('x');
            rest.iter()
                .filter(|w| !w.starts_with('-'))
                .filter_map(|word| match assignment(word) {
                    Some((name, value)) => {
                        Some(found("set", Some(&name), Some(value), Some(exported)))
                    }
                    None if exported && is_name(word) => {
                        Some(found("export", Some(word), None, Some(true)))
                    }
                    None => None,
                })
                .collect()
        }
        "unset" | "unsetenv" => rest
            .iter()
            .filter(|w| is_name(w))
            .map(|name| found("unset", Some(name), None, None))
            .collect(),
        "setenv" if rest.first().is_some_and(|n| is_name(n)) => {
            vec![found(
                "set",
                Some(&rest[0]),
                Some(joined(&rest[1..])),
                Some(true),
            )]
        }
        "launchctl" if rest.first().is_some_and(|w| w == "setenv") && rest.len() >= 2 => {
            vec![found(
                "set",
                Some(&rest[1]),
                Some(joined(&rest[2..])),
                Some(true),
            )]
        }
        "launchctl" if rest.first().is_some_and(|w| w == "unsetenv") && rest.len() >= 2 => {
            vec![found("unset", Some(&rest[1]), None, None)]
        }
        "set" if shell == "fish" => {
            let flags: String = rest
                .iter()
                .take_while(|w| w.starts_with('-'))
                .flat_map(|w| w.trim_start_matches('-').chars().chain([' ']))
                .collect();
            let named: Vec<&String> = rest.iter().skip_while(|w| w.starts_with('-')).collect();
            let Some(name) = named.first().filter(|n| is_name(n)) else {
                return Vec::new();
            };
            let erase = flags.split(' ').any(|f| f == "erase" || f == "e")
                || (!flags.contains("export") && flags.contains('e') && !flags.contains("ex"));
            if erase {
                return vec![found("unset", Some(name), None, None)];
            }
            let exported = flags.contains("export") || flags.replace("erase", "").contains('x');
            let value: Vec<String> = named[1..].iter().map(|w| unquoted(w)).collect();
            vec![found(
                "set",
                Some(name),
                Some(value.join(" ")),
                Some(exported),
            )]
        }
        "source" | "." if !rest.is_empty() => {
            vec![found("reads file", None, Some(joined(rest)), None)]
        }
        "eval" if !rest.is_empty() => {
            vec![found("runs command", None, Some(joined(rest)), None)]
        }
        // A variable set and nothing else: with a command after it, it
        // is set for that command alone and is no setting of the shell.
        _ if words.iter().all(|word| assignment(word).is_some()) => words
            .iter()
            .filter_map(|word| assignment(word))
            .map(|(name, value)| found("set", Some(&name), Some(value), Some(false)))
            .collect(),
        _ => Vec::new(),
    }
}

impl Parser for EnvironmentFiles {
    fn artifact_id(&self) -> &'static str {
        "environment_vars"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let path = source.original_path.as_str();
            let bytes = bytes_of(source)?;
            if bytes.len() > LARGEST || bytes.contains(&0) {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            let (shell, list) = kind(path);
            let username = username_from_path(path);
            let mut push = |line: usize, statement: &str, found: Found| {
                let mut entry = Map::new();
                entry.insert("source".into(), json!(path));
                entry.insert("username".into(), json!(username));
                entry.insert("file_modified".into(), json!(source.modified));
                let scope = if username.is_some() {
                    "user"
                } else {
                    "machine"
                };
                entry.insert("scope".into(), json!(scope));
                entry.insert("shell".into(), json!(shell));
                entry.insert("line".into(), json!(line));
                entry.insert("action".into(), json!(found.action));
                entry.insert("name".into(), json!(found.name));
                entry.insert("value".into(), json!(found.value));
                entry.insert("exported".into(), json!(found.exported));
                entry.insert("statement".into(), json!(statement));
                entries.push(Value::Object(entry));
            };
            let others = match shell {
                "pam"
                    if path.ends_with("environment") && !path.ends_with(".pam_environment")
                        || path.ends_with("/locale") =>
                {
                    Some(pam_environment(&text))
                }
                "pam" => Some(pam_conf(&text)),
                "systemd" => Some(systemd(&text)),
                _ => None,
            };
            if let Some(others) = others {
                for (line, statement, found) in others {
                    push(line, &statement, found);
                }
                continue;
            }
            // A line that ends in a backslash goes on in the next.
            let mut whole = String::new();
            let mut began = 0;
            for (index, line) in text.lines().enumerate() {
                if let Some(variable) = list {
                    let folder = line.trim();
                    if !folder.is_empty() && !folder.starts_with('#') {
                        let entry = found(
                            "path entry",
                            Some(variable),
                            Some(folder.to_string()),
                            Some(true),
                        );
                        push(index + 1, folder, entry);
                    }
                    continue;
                }
                if whole.is_empty() {
                    began = index + 1;
                }
                if let Some(more) = line.strip_suffix('\\') {
                    whole.push_str(more);
                    continue;
                }
                whole.push_str(line);
                let line = std::mem::take(&mut whole);
                if line.trim_start().starts_with('#') {
                    continue;
                }
                for statement in statements(&line) {
                    // What stands after `then`, `do` and the like is a
                    // statement like any other.
                    let mut bare = statement.as_str();
                    for lead in ["then ", "else ", "do ", "{ "] {
                        bare = bare.strip_prefix(lead).unwrap_or(bare).trim_start();
                    }
                    // So is what stands after a `case`'s pattern.
                    if let Some((pattern, after)) = bare.split_once(')') {
                        if !pattern.contains(['(', ' ', '"', '\'', '=']) {
                            bare = after.trim_start();
                        }
                    }
                    for found in read(bare, shell) {
                        push(began, &statement, found);
                    }
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;

    fn read_file(path: &str, text: &str) -> Vec<Value> {
        let entries = EnvironmentFiles
            .parse(&[SourceFile::from_bytes(path, text.as_bytes().to_vec())])
            .unwrap();
        assert_declared_fields("environment_vars", EnvironmentFiles.fields(), &entries);
        entries
    }

    fn short(entry: &Value) -> (String, String, String) {
        let text = |key: &str| entry[key].as_str().unwrap_or("-").to_string();
        (text("action"), text("name"), text("value"))
    }

    #[test]
    fn a_shells_file_gives_each_line_that_sets_a_variable() {
        let entries = read_file(
            "/Users/ada/.zprofile",
            "# export HIDDEN=1\n\
             export PATH=\"/opt/tools/bin:$PATH\"   # tools first\n\
             EDITOR=vi\n\
             export EDITOR\n\
             if [ -z \"$LANG\" ]; then export LANG=C.UTF-8; fi\n\
             typeset -x DYLD_INSERT_LIBRARIES=/tmp/a.dylib\n\
             unset HISTFILE\n\
             eval \"$(/opt/tools/bin/thing shellenv)\"\n\
             source ~/.secrets && A=1 B='two words'\n\
             FOO=1 make all\n\
             export LONG=one\\\n\
             two\n\
             echo \"export NOT=this\"\n\
             path+=(/opt/more)\n",
        );
        let got: Vec<_> = entries.iter().map(short).collect();
        let want = [
            ("set", "PATH", "/opt/tools/bin:$PATH"),
            ("set", "EDITOR", "vi"),
            ("export", "EDITOR", "-"),
            ("set", "LANG", "C.UTF-8"),
            ("set", "DYLD_INSERT_LIBRARIES", "/tmp/a.dylib"),
            ("unset", "HISTFILE", "-"),
            ("runs command", "-", "$(/opt/tools/bin/thing shellenv)"),
            ("reads file", "-", "~/.secrets"),
            ("set", "A", "1"),
            ("set", "B", "two words"),
            ("set", "LONG", "onetwo"),
            ("set", "path", "(/opt/more)"),
        ];
        let want: Vec<_> = want
            .iter()
            .map(|(a, n, v)| (a.to_string(), n.to_string(), v.to_string()))
            .collect();
        assert_eq!(got, want);
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["scope"], "user");
        assert_eq!(entries[0]["shell"], "zsh");
        assert_eq!(entries[0]["line"], 2);
        assert_eq!(entries[0]["exported"], true);
        assert_eq!(
            entries[0]["statement"],
            "export PATH=\"/opt/tools/bin:$PATH\""
        );
        assert_eq!(entries[1]["exported"], false);
        assert_eq!(entries[3]["line"], 5);
        assert_eq!(entries[10]["line"], 11);
    }

    #[test]
    fn the_lists_of_folders_and_other_shells_are_read() {
        let entries = read_file(
            "/etc/paths.d/40-tools",
            "/opt/tools/bin\n\n# no\n/Applications/A B.app/bin\n",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["scope"], "machine");
        assert_eq!(entries[0]["username"], Value::Null);
        assert_eq!(entries[0]["shell"], "path_helper");
        assert_eq!(
            short(&entries[1]),
            (
                "path entry".into(),
                "PATH".into(),
                "/Applications/A B.app/bin".into()
            )
        );
        assert_eq!(entries[1]["line"], 4);
        assert_eq!(
            read_file("/etc/manpaths", "/usr/share/man\n")[0]["name"],
            "MANPATH"
        );

        let fish = read_file(
            "/Users/ada/.config/fish/config.fish",
            "set -gx EDITOR vi\nset -l temp 1\nset -e OLD\nset --export A 'b c'\n",
        );
        let got: Vec<_> = fish.iter().map(short).collect();
        assert_eq!(got[0], ("set".into(), "EDITOR".into(), "vi".into()));
        assert_eq!(fish[0]["exported"], true);
        assert_eq!(fish[1]["exported"], false);
        assert_eq!(got[2], ("unset".into(), "OLD".into(), "-".into()));
        assert_eq!(got[3], ("set".into(), "A".into(), "b c".into()));
        assert_eq!(fish[3]["exported"], true);
        assert_eq!(fish[0]["shell"], "fish");

        let launchd = read_file(
            "/etc/launchd.conf",
            "setenv JAVA_HOME /opt/java\nlaunchctl setenv X \"a b\"\nlimit maxfiles 1 2\n",
        );
        assert_eq!(launchd.len(), 2);
        assert_eq!(launchd[0]["shell"], "launchd");
        assert_eq!(
            short(&launchd[0]),
            ("set".into(), "JAVA_HOME".into(), "/opt/java".into())
        );
        assert_eq!(short(&launchd[1]), ("set".into(), "X".into(), "a b".into()));
        assert_eq!(read_file("/etc/bashrc", "PS1='x'\n")[0]["shell"], "bash");
        assert_eq!(read_file("/etc/profile", "A=1\n")[0]["shell"], "sh");

        // Linux's own, and what follows a pattern of a `case`.
        let shell = |path: &str, text: &str| read_file(path, text)[0]["shell"].clone();
        assert_eq!(shell("/etc/environment", "A=1\n"), "pam");
        assert_eq!(shell("/etc/default/locale", "LANG=C\n"), "pam");
        assert_eq!(shell("/etc/environment.d/10-a.conf", "A=1\n"), "systemd");
        assert_eq!(shell("/etc/profile.d/a.csh", "setenv A 1\n"), "csh");
        let own = read_file(
            "/home/ada/.pam_environment",
            "LD_PRELOAD OVERRIDE=/tmp/a.so\n",
        );
        assert_eq!(
            short(&own[0]),
            ("set".into(), "LD_PRELOAD".into(), "/tmp/a.so".into())
        );
        assert_eq!(own[0]["username"], "ada");
        let case = read_file(
            "/home/ada/.bashrc",
            "case \"$TERM\" in\n  xterm|*-256color) export A=yes;;\nesac\n",
        );
        assert_eq!(case.len(), 1);
        assert_eq!(short(&case[0]), ("set".into(), "A".into(), "yes".into()));

        // What is not text is not read as a start-up file.
        assert!(read_file("/Users/ada/.zshrc", "A=1\u{0}\n").is_empty());
    }
}
