//! `sysctl_config`: the kernel settings written to be set at each start,
//! from `/etc/sysctl.conf` and the `sysctl.d` folders, which
//! systemd-sysctl (or `sysctl --system`) applies early in boot.
//!
//! The order is that of `sysctl.d(5)`: the `.conf` files of
//! `/etc/sysctl.d`, `/run/sysctl.d`, `/usr/local/lib/sysctl.d` and
//! `/usr/lib/sysctl.d` (or `/lib/sysctl.d`) are taken together in the
//! order of their names, a file of `/etc` replacing one of the same name
//! further down; `/etc/sysctl.conf` comes last. A later setting of a key
//! wins.
//!
//! One entry for each setting:
//!   line                in its file, from 1
//!   key                 with `.` between its parts, as `sysctl` names it
//!                       (a key written with `/` is turned round)
//!   value               as written
//!   ignore_errors       true for a line with `-` before it, which may
//!                       fail without a word
//!   excluded            true for a key with `-` before it and no value:
//!                       kept out of a `*` setting above it, not set
//!   order               the setting's place in the order all are applied
//!                       in, from 1; empty for a file replaced
//!   in_effect           true for the last setting of its key: the value
//!                       the kernel is given at start
//!   overridden_by       the file of the same name that replaces this one
//!   error               what could not be read
//!
//! `/etc/sysctl.conf` is passed over where a file of the folders has the
//! same bytes: `/etc/sysctl.d/99-sysctl.conf` is a link to it on most
//! systems. So is a file of `/lib/sysctl.d` with the same bytes as the
//! one of `/usr/lib/sysctl.d`, where `/lib` is a link to `/usr/lib`.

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
    "line",
    "key",
    "value",
    "ignore_errors",
    "order",
    "in_effect",
    "excluded",
    "overridden_by",
    "error",
];

const FOLDERS: &[&str] = &[
    "/etc/sysctl.d/",
    "/run/sysctl.d/",
    "/usr/local/lib/sysctl.d/",
    "/usr/lib/sysctl.d/",
    "/lib/sysctl.d/",
];

fn weight(path: &str) -> usize {
    FOLDERS
        .iter()
        .position(|folder| path.starts_with(folder))
        .map_or(FOLDERS.len(), |at| at.min(3))
}

/// A key as sysctl names it: where `/` comes before any `.`, the two are
/// swapped (`net/ipv4/conf/eth0.10/rp_filter`).
fn key_of(written: &str) -> String {
    let slash = written.find('/');
    let dot = written.find('.');
    match (slash, dot) {
        (Some(s), Some(d)) if s < d => swap(written),
        (Some(_), None) => swap(written),
        _ => written.to_string(),
    }
}

fn swap(written: &str) -> String {
    written
        .chars()
        .map(|c| match c {
            '/' => '.',
            '.' => '/',
            c => c,
        })
        .collect()
}

struct Setting {
    source: usize,
    line: usize,
    key: String,
    /// None for a line with no `=`: with `-`, a key kept out of a `*`
    /// setting above it.
    value: Option<String>,
    ignore: bool,
}

pub struct SysctlConfig;

impl Parser for SysctlConfig {
    fn artifact_id(&self) -> &'static str {
        "sysctl_config"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let name_of = |path: &str| path.rsplit('/').next().unwrap_or(path).to_string();
        let mut texts: Vec<Option<String>> = Vec::new();
        let mut entries = Vec::new();
        for source in sources {
            match text_of(source) {
                Ok(text) => texts.push(Some(text)),
                Err(why) => {
                    let mut entry = begin(source, FIELDS);
                    entry.insert("error".into(), json!(why.to_string()));
                    entries.push(Value::Object(entry));
                    texts.push(None);
                }
            }
        }
        // `/lib/sysctl.d` through a link to `/usr/lib`: read once.
        for index in 0..sources.len() {
            if let Some(rest) = sources[index].original_path.strip_prefix("/lib/sysctl.d/") {
                let twin = format!("/usr/lib/sysctl.d/{rest}");
                if let Some(other) = sources.iter().position(|s| s.original_path == twin) {
                    if texts[other].is_some() && texts[other] == texts[index] {
                        texts[index] = None;
                    }
                }
            }
        }
        // The file in effect for each name, and the order they are read in.
        let in_folders = |path: &str| weight(path) < FOLDERS.len();
        let winner = |index: usize| -> Option<usize> {
            let path = &sources[index].original_path;
            let name = name_of(path);
            (0..sources.len())
                .filter(|&other| {
                    texts[other].is_some()
                        && in_folders(&sources[other].original_path)
                        && name_of(&sources[other].original_path) == name
                })
                .min_by_key(|&other| (weight(&sources[other].original_path), other))
        };
        let mut order: Vec<usize> = (0..sources.len())
            .filter(|&i| texts[i].is_some() && in_folders(&sources[i].original_path))
            .filter(|&i| winner(i) == Some(i))
            .collect();
        order.sort_by_key(|&i| name_of(&sources[i].original_path));
        // `/etc/sysctl.conf` last, unless a file of the folders already
        // gave its bytes.
        for (i, source) in sources.iter().enumerate() {
            if source.original_path == "/etc/sysctl.conf" && texts[i].is_some() {
                let twin = order.iter().any(|&o| texts[o] == texts[i]);
                if !twin {
                    order.push(i);
                }
            }
        }
        let mut settings: Vec<Setting> = Vec::new();
        for &index in &order {
            let text = texts[index].as_deref().unwrap_or_default();
            for (number, raw) in text.lines().enumerate() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                let (ignore, line) = match line.strip_prefix('-') {
                    Some(rest) => (true, rest.trim_start()),
                    None => (false, line),
                };
                let (key, value) = match line.split_once('=') {
                    Some((key, value)) => (key.trim(), Some(value.trim().to_string())),
                    None => (line, None),
                };
                settings.push(Setting {
                    source: index,
                    line: number + 1,
                    key: key_of(key),
                    value,
                    ignore,
                });
            }
        }
        let last_of = |key: &str| {
            settings
                .iter()
                .rposition(|s| s.key == key && s.value.is_some())
        };
        for (at, setting) in settings.iter().enumerate() {
            let mut entry = begin(&sources[setting.source], FIELDS);
            put(&mut entry, "line", json!(setting.line));
            put(&mut entry, "key", json!(setting.key));
            put(&mut entry, "value", json!(setting.value));
            put(&mut entry, "ignore_errors", json!(setting.ignore));
            describe_bare(&mut entry, setting.ignore, setting.value.is_none());
            put(&mut entry, "order", json!(at + 1));
            put(
                &mut entry,
                "in_effect",
                json!(last_of(&setting.key) == Some(at)),
            );
            entries.push(Value::Object(entry));
        }
        // The settings of files replaced or passed over, in effect in none.
        for (index, source) in sources.iter().enumerate() {
            let Some(text) = texts[index].as_deref() else {
                continue;
            };
            if order.contains(&index) {
                continue;
            }
            let replaced_by = winner(index).map(|w| sources[w].original_path.clone());
            for (number, raw) in text.lines().enumerate() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                let (ignore, line) = match line.strip_prefix('-') {
                    Some(rest) => (true, rest.trim_start()),
                    None => (false, line),
                };
                let (key, value) = match line.split_once('=') {
                    Some((key, value)) => (key, Some(value.trim())),
                    None => (line, None),
                };
                let mut entry = begin(source, FIELDS);
                put(&mut entry, "line", json!(number + 1));
                put(&mut entry, "key", json!(key_of(key.trim())));
                put(&mut entry, "value", json!(value));
                put(&mut entry, "ignore_errors", json!(ignore));
                describe_bare(&mut entry, ignore, value.is_none());
                put(&mut entry, "in_effect", json!(false));
                put(&mut entry, "overridden_by", json!(replaced_by));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

/// A line with no `=`: with `-` before it, a key kept out of a `*`
/// setting above it; without, a line systemd-sysctl does not take.
fn describe_bare(entry: &mut Map<String, Value>, ignore: bool, bare: bool) {
    put(entry, "excluded", json!(ignore && bare));
    if bare && !ignore {
        put(entry, "error", json!("the line has no `=`"));
    }
}

fn put(entry: &mut Map<String, Value>, key: &str, value: Value) {
    entry.insert(key.into(), value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_in_the_order_applied_with_the_one_in_effect() {
        let entries = SysctlConfig
            .parse(&[
                SourceFile::from_bytes(
                    "/usr/lib/sysctl.d/50-default.conf",
                    b"# made up\nkernel.core_pattern = core\n-net.ipv4.conf.all.rp_filter = 2\nnet.ipv4.conf.*.accept_redirects = 0\n-net.ipv4.conf.lo.accept_redirects\n"
                        .to_vec(),
                ),
                SourceFile::from_bytes(
                    "/usr/lib/sysctl.d/10-lab.conf",
                    b"kernel.yama.ptrace_scope=1\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    "/lib/sysctl.d/10-lab.conf",
                    b"kernel.yama.ptrace_scope=1\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    "/etc/sysctl.d/10-lab.conf",
                    b"kernel/yama/ptrace_scope = 0\nnet/ipv4/conf/eth0.10/forwarding = 1\n"
                        .to_vec(),
                ),
                SourceFile::from_bytes(
                    "/etc/sysctl.d/99-sysctl.conf",
                    b"kernel.core_pattern = |/tmp/.x %p\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    "/etc/sysctl.conf",
                    b"kernel.core_pattern = |/tmp/.x %p\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("sysctl_config", FIELDS, &entries);
        let got: Vec<(String, String, Value, bool)> = entries
            .iter()
            .map(|e| {
                (
                    e["path"].as_str().unwrap().to_string(),
                    e["key"].as_str().unwrap().to_string(),
                    e["order"].clone(),
                    e["in_effect"].as_bool().unwrap(),
                )
            })
            .collect();
        let want = [
            (
                "/etc/sysctl.d/10-lab.conf",
                "kernel.yama.ptrace_scope",
                json!(1),
                true,
            ),
            (
                "/etc/sysctl.d/10-lab.conf",
                "net.ipv4.conf.eth0/10.forwarding",
                json!(2),
                true,
            ),
            (
                "/usr/lib/sysctl.d/50-default.conf",
                "kernel.core_pattern",
                json!(3),
                false,
            ),
            (
                "/usr/lib/sysctl.d/50-default.conf",
                "net.ipv4.conf.all.rp_filter",
                json!(4),
                true,
            ),
            (
                "/usr/lib/sysctl.d/50-default.conf",
                "net.ipv4.conf.*.accept_redirects",
                json!(5),
                true,
            ),
            (
                "/usr/lib/sysctl.d/50-default.conf",
                "net.ipv4.conf.lo.accept_redirects",
                json!(6),
                false,
            ),
            (
                "/etc/sysctl.d/99-sysctl.conf",
                "kernel.core_pattern",
                json!(7),
                true,
            ),
            (
                "/usr/lib/sysctl.d/10-lab.conf",
                "kernel.yama.ptrace_scope",
                Value::Null,
                false,
            ),
            (
                "/etc/sysctl.conf",
                "kernel.core_pattern",
                Value::Null,
                false,
            ),
        ];
        let want: Vec<(String, String, Value, bool)> = want
            .iter()
            .map(|(a, b, c, d)| (a.to_string(), b.to_string(), c.clone(), *d))
            .collect();
        assert_eq!(got, want);
        assert_eq!(entries[3]["ignore_errors"], true);
        assert_eq!(entries[5]["excluded"], true);
        assert_eq!(entries[5]["value"], Value::Null);
        assert_eq!(entries[3]["excluded"], false);
        assert_eq!(entries[6]["value"], "|/tmp/.x %p");
        assert_eq!(entries[7]["overridden_by"], "/etc/sysctl.d/10-lab.conf");
        assert_eq!(entries[8]["overridden_by"], Value::Null);
    }
}
