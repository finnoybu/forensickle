//! The files on Linux that set environment variables and are not a
//! shell's: those PAM and systemd read. Each is read as the program it is
//! for reads it, which is not as a shell would. `environment_mac` reads
//! the shells' files and puts all of them into entries.
//!
//! PAM (`pam_env`) reads, as a session begins, `/etc/environment` and
//! `/etc/default/locale` (`NAME=value`) and `pam_env.conf` (`NAME
//! DEFAULT=value OVERRIDE=value`, the second winning where it is not
//! empty). A `#` ends a line wherever it is, inside quotes too.
//!
//! systemd reads `environment.d` for each person's services, and
//! `locale.conf`. There `#` and `;` start a comment only at the start of
//! a line, and a quoted value can go over several.

use crate::environment_mac::{found, is_name, Found};

/// What one line gives: its number, the line as written, what it does.
pub(crate) type Said = (usize, String, Found);

fn ignored() -> Found {
    found("ignored", None, None, None)
}

/// PAM's lines: without what follows a `#`, the next one joined to one
/// that ends in a backslash.
fn pam_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut whole = String::new();
    let mut began = 0;
    for (index, line) in text.lines().enumerate() {
        if whole.is_empty() {
            began = index + 1;
        }
        let said = line.split('#').next().unwrap_or_default().trim_start();
        if let Some(more) = said.strip_suffix('\\') {
            whole.push_str(more);
            continue;
        }
        whole.push_str(said);
        let said = std::mem::take(&mut whole);
        if !said.trim().is_empty() {
            out.push((began, said));
        }
    }
    if !whole.trim().is_empty() {
        out.push((began, whole));
    }
    out
}

/// `/etc/environment`: `NAME=value`, with or without `export`. A name
/// alone removes the variable.
pub(crate) fn pam_environment(text: &str) -> Vec<Said> {
    pam_lines(text)
        .into_iter()
        .map(|(line, statement)| {
            let bare = statement.strip_prefix("export ").unwrap_or(&statement);
            let (name, value) = match bare.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (bare.trim_end(), None),
            };
            // Unlike a shell, PAM takes a name that starts with a digit.
            let named =
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            let what = match value {
                _ if !named => ignored(),
                None => found("unset", Some(name), None, None),
                Some(value) => {
                    let quotes = ['"', '\''];
                    let value = match value.strip_prefix(quotes) {
                        Some(rest) => rest.strip_suffix(quotes).unwrap_or(rest),
                        None => value,
                    };
                    found("set", Some(name), Some(value.to_string()), Some(true))
                }
            };
            (line, statement.trim_end().to_string(), what)
        })
        .collect()
}

/// The options of a line of `pam_env.conf`, or nothing where it would
/// not be taken.
fn pam_options(mut rest: &str) -> Option<Vec<(&'static str, String)>> {
    let mut out = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Some(out);
        }
        let (action, after) = if let Some(after) = rest.strip_prefix("DEFAULT=") {
            ("set by default", after)
        } else {
            ("set", rest.strip_prefix("OVERRIDE=")?)
        };
        let (value, after) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"')?,
            None => after.split_at(after.find(char::is_whitespace).unwrap_or(after.len())),
        };
        out.push((action, value.to_string()));
        rest = after;
    }
}

/// `pam_env.conf` and `~/.pam_environment`.
pub(crate) fn pam_conf(text: &str) -> Vec<Said> {
    let mut out = Vec::new();
    for (line, statement) in pam_lines(text) {
        let statement = statement.trim().to_string();
        let (name, rest) = statement
            .split_once(char::is_whitespace)
            .unwrap_or((&statement, ""));
        match pam_options(rest) {
            None => out.push((line, statement.clone(), ignored())),
            // With no options the line goes to PAM as it is, which sets
            // a variable where it has an `=` and removes one where not.
            Some(options) if options.is_empty() => {
                let what = match name.split_once('=') {
                    Some((name, value)) => {
                        found("set", Some(name), Some(value.to_string()), Some(true))
                    }
                    None => found("unset", Some(name), None, None),
                };
                out.push((line, statement.clone(), what));
            }
            Some(options) => {
                for (action, value) in options {
                    out.push((
                        line,
                        statement.clone(),
                        found(action, Some(name), Some(value), Some(true)),
                    ));
                }
            }
        }
    }
    out
}

/// A value as systemd reads it from just after the `=`, and how many
/// bytes of the text it took, the end of its line included.
fn systemd_value(text: &str) -> (String, usize) {
    let mut value = String::new();
    // Quotes count only where nothing unquoted has come before them.
    let mut plain = false;
    let mut quote: Option<char> = None;
    // Spaces at the end of a value are not part of it.
    let mut kept = 0;
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some('"'), '\\') => match chars.next() {
                Some((_, '\n')) | None => {}
                Some((_, next)) => {
                    if !matches!(next, '"' | '\\' | '`' | '$') {
                        value.push('\\');
                    }
                    value.push(next);
                }
            },
            (Some(_), _) => value.push(c),
            (None, '\n') => {
                value.truncate(kept);
                return (value, at + 1);
            }
            (None, '\\') => {
                plain = true;
                if let Some((_, next)) = chars.next().filter(|(_, next)| *next != '\n') {
                    value.push(next);
                }
            }
            (None, '"' | '\'') if !plain => quote = Some(c),
            (None, _) if c.is_whitespace() => {
                if plain {
                    value.push(c);
                }
                continue;
            }
            (None, _) => {
                plain = true;
                value.push(c);
            }
        }
        kept = value.len();
    }
    value.truncate(kept);
    (value, text.len())
}

/// `environment.d/*.conf` and `locale.conf`. A reference to another
/// variable (`${PATH}`) is not followed.
pub(crate) fn systemd(text: &str) -> Vec<Said> {
    let text = text.replace("\r\n", "\n");
    let mut out = Vec::new();
    let mut at = 0;
    let mut line = 1;
    while at < text.len() {
        let rest = &text[at..];
        let end = rest.find('\n').map_or(rest.len(), |n| n + 1);
        let first = rest[..end].trim();
        let mut took = end;
        if !first.is_empty() && !first.starts_with(['#', ';']) {
            let what = match rest[..end].split_once('=') {
                Some((name, _)) => {
                    let (value, used) = systemd_value(&rest[name.len() + 1..]);
                    took = name.len() + 1 + used;
                    match name.trim() {
                        name if is_name(name) => found("set", Some(name), Some(value), Some(true)),
                        _ => ignored(),
                    }
                }
                None => ignored(),
            };
            out.push((line, rest[..took].trim().to_string(), what));
        }
        line += rest[..took].matches('\n').count();
        at += took;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn short(said: &[Said]) -> Vec<(usize, &str, &str, &str)> {
        said.iter()
            .map(|(line, _, f)| {
                (
                    *line,
                    f.action,
                    f.name.as_deref().unwrap_or("-"),
                    f.value.as_deref().unwrap_or("-"),
                )
            })
            .collect()
    }

    // What is expected here is what pam_env 1.7.0 and systemd 257 gave for
    // the same lines.

    #[test]
    fn pams_environment_file_is_read_as_pam_reads_it() {
        let said = pam_environment(
            "# no\nB=\"two words\"\nexport D=4\nE=x#y\nF=\"q # in\"\nG=\nH\nI = spaced\n\
             K=one\\\ntwo\nL=\"un\nM=a\"b\"c\n1N=num\nO-P=dash\nS=\"x\" y\nexport  T=1\n",
        );
        assert_eq!(
            short(&said),
            [
                (2, "set", "B", "two words"),
                (3, "set", "D", "4"),
                (4, "set", "E", "x"),
                (5, "set", "F", "q "),
                (6, "set", "G", ""),
                (7, "unset", "H", "-"),
                (8, "ignored", "-", "-"),
                (9, "set", "K", "onetwo"),
                (11, "set", "L", "un"),
                (12, "set", "M", "a\"b\"c"),
                (13, "set", "1N", "num"),
                (14, "ignored", "-", "-"),
                (15, "set", "S", "x\" y"),
                (16, "ignored", "-", "-"),
            ]
        );
        assert_eq!(said[6].1, "I = spaced");
    }

    #[test]
    fn pams_settings_give_the_default_and_the_override() {
        let said = pam_conf(
            "CB DEFAULT=\"two words\" OVERRIDE=${A}\nCE\nCF\tDEFAULT=x#y\n\
             CG DEFAULT=long \\\n  OVERRIDE=next\nCH DEFAULT=\"h # i\"\nCI WRONG=x\nCL=eq\n",
        );
        assert_eq!(
            short(&said),
            [
                (1, "set by default", "CB", "two words"),
                (1, "set", "CB", "${A}"),
                (2, "unset", "CE", "-"),
                (3, "set by default", "CF", "x"),
                (4, "set by default", "CG", "long"),
                (4, "set", "CG", "next"),
                (6, "ignored", "-", "-"),
                (7, "ignored", "-", "-"),
                (8, "set", "CL", "eq"),
            ]
        );
    }

    #[test]
    fn systemds_files_are_read_as_systemd_reads_them() {
        let said = systemd(
            "# no\n; no\nSA=1 # trailing  \nSC='single $SA'\nexport SD=4\nSF=${SA}/more\n\
             SI = spaced\nSK=one\\\ntwo\nSL=\"multi\nline\"\nSM=a\"b\"c\nSO=a\\ b\n\
             SR=\"x\" y\nwords\nSZ=\"never closed\n",
        );
        assert_eq!(
            short(&said),
            [
                (3, "set", "SA", "1 # trailing"),
                (4, "set", "SC", "single $SA"),
                (5, "ignored", "-", "-"),
                (6, "set", "SF", "${SA}/more"),
                (7, "set", "SI", "spaced"),
                (8, "set", "SK", "onetwo"),
                (10, "set", "SL", "multi\nline"),
                (12, "set", "SM", "a\"b\"c"),
                (13, "set", "SO", "a b"),
                (14, "set", "SR", "xy"),
                (15, "ignored", "-", "-"),
                (16, "set", "SZ", "never closed\n"),
            ]
        );
        assert_eq!(said[6].1, "SL=\"multi\nline\"");
    }
}
