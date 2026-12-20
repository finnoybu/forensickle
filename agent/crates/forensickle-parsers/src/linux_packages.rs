//! What software a Linux machine has, and what was done to it.
//!
//! `installed_packages`: one entry for each package dpkg's database
//! holds, from `/var/lib/dpkg/status`, the copy dpkg keeps of it as it
//! was before its last change (`status-old`), and the daily copies in
//! `/var/backups` (`dpkg.status.0`, `dpkg.status.1.gz`, ...), so that a
//! package removed since can still be seen.
//!   database        `status`, `status-old` or `backup`
//!   package, version, architecture, source
//!   status          as written: what was asked for, a flag, and the
//!                   state (`install ok installed`)
//!   wanted          `install`, `hold`, `deinstall`, `purge`, `unknown`
//!   state           `installed`, `config-files` (removed, its settings
//!                   left), `half-installed`, `unpacked`, ...
//!   maintainer, section, priority, homepage
//!   installed_size  in KiB, as dpkg counts it
//!   essential, protected
//!                   true where dpkg says so
//!   summary         the description's first line
//!   description     the whole of it
//!   depends, pre_depends, recommends, suggests, conflicts, breaks,
//!   replaces, provides
//!                   as written
//!   conffiles       the settings files the package put in place, each
//!                   with the MD5 it had then (`path`, `md5`, and
//!                   `obsolete` where dpkg marks it so): a file that no
//!                   longer has that hash was changed after
//!   other_fields    every other field, by name
//! and for each package RPM's database holds
//! (`/var/lib/rpm/rpmdb.sqlite`, with its write-ahead log, or the older
//! `Packages` and `Packages.db`), with
//! `database` `rpm`, the same fields where RPM has them (`version` is
//! `epoch:version-release`, `section` RPM's group, `maintainer` its
//! packager, `source` its source package, `replaces` what it obsoletes),
//! and:
//!   vendor, license, build_host, build_time
//!   installed_time  when it was put in place, which dpkg does not keep
//!   installed_bytes its size
//!   signed          whether it carries a signature. The signature is
//!                   not checked: `signing_key` and `signed_time` are
//!                   what it says of itself
//!   file_count      how many files it has. Their names and hashes are
//!                   in the database, and are not given here
//!   conffiles       its settings files, each with the hash it came with
//!                   (`path`, the hash by the name of its kind, and
//!                   `kept_if_changed`)
//!   scripts         what it runs as it is installed or removed: `when`,
//!                   `program` and `text`
//! A key given to RPM is a package too, named `gpg-pubkey`. A part of the
//! database that is damaged gives one entry that says so, and the rest is
//! read.
//!
//! `package_manager_logs`: one entry for each thing done.
//! - `apt_history` (`/var/log/apt/history.log`, older parts beside it,
//!   compressed): for each run of apt, an entry for each package it
//!   installed, upgraded, downgraded, reinstalled, removed or purged,
//!   with the run's `command_line`, `requested_by` (the user, as
//!   `name (uid)`), `time_local` (its start), `end_local` and
//!   `run_error`. A run that changed no package is one entry.
//! - `dpkg` (`/var/log/dpkg.log` and its older parts): one entry for
//!   each line: `action` (`install`, `upgrade`, `remove`, `purge`,
//!   `configure`, `trigproc`, `status`, `startup`, `conffile`), with
//!   what the line gives of `package`, `architecture`, `old_version`,
//!   `version`, `state` and `conffile`.
//! - `dnf_history` (`/var/lib/dnf/history.sqlite`, with its write-ahead
//!   log): an entry for each package of each transaction, with its
//!   `transaction` number, `time` and `end_time` (UTC), `command_line`
//!   (what was given to dnf), `requested_by` (the user's number),
//!   `transaction_state` and `comment`, and the package's `action`,
//!   `reason` (`user`, `dependency`, `weak_dependency`, `group`, ...),
//!   `state` and `repository`. A transaction that changed no package, or
//!   that dnf kept the `output` of, has an entry of its own.
//! - `dnf5_history` (`/usr/lib/sysimage/libdnf5/transaction_history.sqlite`,
//!   Fedora): the same, by the names dnf 5 keeps in it. Two things differ.
//!   A package's own `state` is `started` even where the transaction went
//!   well, so go by `transaction_state` (`ok`, `error`, `started`). And
//!   what an upgrade took the place of is told by the name: `old_version`
//!   is that of the package of the same name the transaction replaced.
//! - `yum_history` (`/var/lib/yum/history/history-<date>.sqlite`, Red Hat
//!   7 and before): the same, with `return_code`, the package's `checksum`,
//!   and `run_error` (the errors yum kept). yum writes the command without
//!   its own name. `action` is in dnf's words, and `state` is `done`,
//!   `not_done`, or `skipped` for a package left out. `transaction_state`
//!   is `unfinished` where no end was written. `repository` is where that
//!   version of the package last came from. The packages yum itself ran
//!   with are not given.
//! - `zypp_history` (`/var/log/zypp/history`, SUSE): one entry for each
//!   line, its time with no zone (`time_local`). `action` is zypper's word:
//!   `command`, `install` (an upgrade too: the version before is not
//!   written), `remove`, `patch`, and for a repository `radd`, `rremove`,
//!   `ralias` (renamed) and `rurl`. `requested_by` is `user@machine`, on a
//!   package only where somebody asked for it: `automatic` is true where
//!   it is empty. `command_line` of a package is that of the last
//!   `command` before it, which zypper writes at the start of each run. A
//!   patch has its `severity`, `category`, `old_state` and `state`. What a
//!   package's scripts said has an entry of its own (`action` `output`),
//!   before the package's line, or with no such line where it failed.
//! - `yum`, `dnf` (`dnf.log`), `dnf_rpm` (`dnf.rpm.log`), `dnf5`
//!   (`dnf5.log`, with its `process_id`): one entry for each line, with
//!   its `time` and `level`, and where it says what was
//!   done to a package, `action`, `package`, `architecture` and
//!   `version` or `old_version`. yum writes no year: its time is only in
//!   `time_text`.
//!
//! Older parts compressed with gzip or xz are read.
//! Fields of every entry: `log`, `line`, `time`, `time_local`,
//! `time_text`, `text` (the line or lines as written).
//!
//! apt and dpkg write the machine's own clock time with no zone, so
//! `time` (UTC) is empty for them and `time_local` gives it as
//! `2024-03-01 09:30:00`.

use std::collections::BTreeMap;
use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::file_fields;
use crate::{ParseError, Parser, SourceFile};

macro_rules! fields {
    ($name:ident: $($own:literal),* $(,)?) => {
        pub(crate) const $name: &[&str] = &[
            "path", "name", "username", "user_sid", "file_created", "file_modified",
            "file_accessed", "file_changed", "file_size",
            $($own,)*
            "error",
        ];
    };
}

pub(crate) fn begin(source: &SourceFile, fields: &[&str]) -> Map<String, Value> {
    let mut entry = file_fields(source);
    for field in fields {
        entry.entry((*field).to_string()).or_insert(Value::Null);
    }
    entry
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

/// A source's text, its gzip compression undone where it has it.
pub(crate) fn plain_text(source: &SourceFile) -> Result<Result<String, String>, ParseError> {
    let bytes = source.whole().map_err(|error| ParseError::Io {
        path: source.original_path.clone(),
        source: error,
    })?;
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut plain = Vec::new();
        return Ok(flate2::read::MultiGzDecoder::new(&bytes[..])
            .read_to_end(&mut plain)
            .map(|_| String::from_utf8_lossy(&plain).into_owned())
            .map_err(|error| format!("its gzip compression could not be undone: {error}")));
    }
    if bytes.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        let mut plain = Vec::new();
        return Ok(lzma_rs::xz_decompress(&mut &bytes[..], &mut plain)
            .map(|_| String::from_utf8_lossy(&plain).into_owned())
            .map_err(|error| format!("its xz compression could not be undone: {error}")));
    }
    if bytes.starts_with(b"BZh") {
        return Ok(Err("compressed with bzip2, which is not read here".into()));
    }
    Ok(Ok(String::from_utf8_lossy(&bytes).into_owned()))
}

// ------------------------------------------------------------- packages

fields!(PACKAGE_FIELDS:
    "database", "package", "version", "architecture", "source", "status", "wanted", "state",
    "maintainer", "section", "priority", "homepage", "installed_size", "essential",
    "protected", "summary", "description", "depends", "pre_depends", "recommends",
    "suggests", "conflicts", "breaks", "replaces", "provides", "conffiles", "other_fields",
    "vendor", "license", "build_host", "build_time", "installed_time", "installed_bytes",
    "signed", "signing_key", "signed_time", "file_count", "scripts",
);

pub struct InstalledPackages;

impl Parser for InstalledPackages {
    fn artifact_id(&self) -> &'static str {
        "installed_packages"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        PACKAGE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = file_name(&source.original_path);
            if crate::sqlite::is_side_file(name) {
                continue;
            }
            if matches!(name, "rpmdb.sqlite" | "Packages" | "Packages.db") {
                crate::linux_rpm::packages(sources, source, &mut entries)?;
                continue;
            }
            let database = if name == "status" {
                "status"
            } else if name == "status-old" {
                "status-old"
            } else {
                "backup"
            };
            let text = match plain_text(source)? {
                Ok(text) => text,
                Err(why) => {
                    let mut entry = begin(source, PACKAGE_FIELDS);
                    entry.insert("database".into(), json!(database));
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            for paragraph in paragraphs(&text) {
                entries.push(Value::Object(package(source, database, paragraph)));
            }
        }
        Ok(entries)
    }
}

/// The paragraphs of a file of dpkg's kind: each its fields in order,
/// the lines that continue a field joined to it with `\n`.
fn paragraphs(text: &str) -> Vec<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            if !fields.is_empty() {
                out.push(std::mem::take(&mut fields));
            }
            continue;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = fields.last_mut() {
                value.push('\n');
                value.push_str(&line[1..]);
            }
            continue;
        }
        // The value as dpkg keeps it: the space after the colon is not
        // part of it, but space at its end is.
        let (key, value) = line.split_once(':').unwrap_or((line, ""));
        fields.push((key.trim().to_string(), value.trim_start().to_string()));
    }
    if !fields.is_empty() {
        out.push(fields);
    }
    out
}

fn package(
    source: &SourceFile,
    database: &str,
    fields: Vec<(String, String)>,
) -> Map<String, Value> {
    let mut entry = begin(source, PACKAGE_FIELDS);
    entry.insert("database".into(), json!(database));
    let mut other = BTreeMap::new();
    for (key, value) in fields {
        let own = match key.to_ascii_lowercase().as_str() {
            "package" => "package",
            "version" => "version",
            "architecture" => "architecture",
            "source" => "source",
            "maintainer" => "maintainer",
            "section" => "section",
            "priority" => "priority",
            "homepage" => "homepage",
            "depends" => "depends",
            "pre-depends" => "pre_depends",
            "recommends" => "recommends",
            "suggests" => "suggests",
            "conflicts" => "conflicts",
            "breaks" => "breaks",
            "replaces" => "replaces",
            "provides" => "provides",
            "status" => {
                let words: Vec<&str> = value.split_whitespace().collect();
                entry.insert("wanted".into(), json!(words.first()));
                entry.insert("state".into(), json!(words.get(2)));
                "status"
            }
            "installed-size" => {
                let size = value.trim().parse::<u64>().ok();
                entry.insert("installed_size".into(), json!(size));
                if size.is_none() {
                    other.insert(key, value);
                }
                continue;
            }
            "essential" | "protected" => {
                entry.insert(
                    key.to_ascii_lowercase(),
                    json!(value.trim().eq_ignore_ascii_case("yes")),
                );
                continue;
            }
            "description" => {
                let summary = value.lines().next().unwrap_or_default().to_string();
                entry.insert("summary".into(), json!(summary));
                // A line of only `.` stands for an empty one.
                let whole: Vec<&str> = value
                    .lines()
                    .map(|line| if line.trim() == "." { "" } else { line })
                    .collect();
                entry.insert("description".into(), json!(whole.join("\n")));
                continue;
            }
            "conffiles" => {
                let files: Vec<Value> = value
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .map(|line| {
                        let words: Vec<&str> = line.split_whitespace().collect();
                        json!({
                            "path": words.first(),
                            "md5": words.get(1),
                            "obsolete": words[2.min(words.len())..].contains(&"obsolete"),
                        })
                    })
                    .collect();
                entry.insert("conffiles".into(), json!(files));
                continue;
            }
            _ => {
                other.insert(key, value);
                continue;
            }
        };
        entry.insert(own.into(), json!(value));
    }
    if !other.is_empty() {
        entry.insert("other_fields".into(), json!(other));
    }
    entry
}

// ----------------------------------------------------------------- logs

fields!(LOG_FIELDS:
    "log", "line", "time", "time_local", "time_text", "end_local", "action", "package",
    "architecture", "old_version", "version", "automatic", "state", "conffile",
    "command_line", "requested_by", "run_error", "text", "level", "transaction", "end_time",
    "transaction_state", "comment", "reason", "repository", "output", "process_id",
    "return_code", "checksum", "url", "old_repository", "severity", "category", "old_state",
    "user_data",
);

pub struct PackageManagerLogs;

impl Parser for PackageManagerLogs {
    fn artifact_id(&self) -> &'static str {
        "package_manager_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        LOG_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = file_name(&source.original_path);
            if crate::sqlite::is_side_file(name) {
                continue;
            }
            if matches!(name, "history.sqlite" | "transaction_history.sqlite") {
                crate::linux_rpm::history(sources, source, &mut entries)?;
                continue;
            }
            if name.starts_with("history-") && name.ends_with(".sqlite") {
                crate::linux_package_history::yum(sources, source, &mut entries)?;
                continue;
            }
            let log = if name.starts_with("history.log") {
                "apt_history"
            } else if name.starts_with("history") {
                "zypp_history"
            } else if name.starts_with("dpkg.log") {
                "dpkg"
            } else if name.starts_with("yum") {
                "yum"
            } else if name.starts_with("dnf.rpm") {
                "dnf_rpm"
            } else if name.starts_with("dnf5") {
                "dnf5"
            } else if name.starts_with("dnf") {
                "dnf"
            } else {
                "other"
            };
            let text = match plain_text(source)? {
                Ok(text) => text,
                Err(why) => {
                    let mut entry = begin(source, LOG_FIELDS);
                    entry.insert("log".into(), json!(log));
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            match log {
                "apt_history" => apt_history(source, &text, &mut entries),
                "dpkg" => dpkg_log(source, &text, &mut entries),
                "zypp_history" => {
                    crate::linux_package_history::zypp(source, &text, &mut entries);
                }
                _ => {
                    for (at, line) in text.lines().enumerate() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        let mut entry = begin(source, LOG_FIELDS);
                        entry.insert("log".into(), json!(log));
                        entry.insert("line".into(), json!(at + 1));
                        entry.insert("text".into(), json!(line));
                        crate::linux_rpm::log_line(&mut entry, line);
                        entries.push(Value::Object(entry));
                    }
                }
            }
        }
        Ok(entries)
    }
}

/// `2024-03-01  09:30:00` as apt writes it, as `2024-03-01 09:30:00`.
pub(crate) fn local(text: &str) -> Option<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let [date, time] = words[..] else {
        return None;
    };
    let date_ok = date.len() == 10 && date.as_bytes()[4] == b'-' && date.as_bytes()[7] == b'-';
    let time_ok = time.len() == 8 && time.as_bytes()[2] == b':' && time.as_bytes()[5] == b':';
    (date_ok && time_ok).then(|| format!("{date} {time}"))
}

/// The packages of one of apt's lists:
/// `name:arch (1.0), other:arch (1.0, 1.1), more:arch (2.0, automatic)`.
fn package_list(list: &str) -> Vec<(String, Option<String>, Vec<String>)> {
    let mut out = Vec::new();
    let mut rest = list.trim();
    while !rest.is_empty() {
        let (item, after) = match rest.find(')') {
            Some(close) => (&rest[..=close], &rest[close + 1..]),
            None => (rest, ""),
        };
        rest = after.trim_start_matches([',', ' ']);
        let (name, inside) = match item.split_once('(') {
            Some((name, inside)) => (name.trim(), inside.trim_end_matches(')')),
            None => (item.trim(), ""),
        };
        let (package, architecture) = match name.split_once(':') {
            Some((package, arch)) => (package.to_string(), Some(arch.to_string())),
            None => (name.to_string(), None),
        };
        let parts = inside
            .split(',')
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect();
        out.push((package, architecture, parts));
    }
    out
}

fn apt_history(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    // One run of apt: the line it starts on and its fields.
    let mut runs: Vec<(usize, Vec<(String, String)>)> = Vec::new();
    let mut open: Option<(usize, Vec<(String, String)>)> = None;
    for (at, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            if let Some(run) = open.take() {
                runs.push(run);
            }
            continue;
        }
        let (key, value) = line.split_once(':').unwrap_or((line, ""));
        let run = open.get_or_insert_with(|| (at + 1, Vec::new()));
        run.1
            .push((key.trim().to_string(), value.trim().to_string()));
    }
    runs.extend(open);
    for (line, fields) in runs {
        let get = |name: &str| {
            fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        };
        let start = get("Start-Date");
        let run = |entry: &mut Map<String, Value>| {
            entry.insert("log".into(), json!("apt_history"));
            entry.insert("line".into(), json!(line));
            entry.insert("time_text".into(), json!(start));
            entry.insert("time_local".into(), json!(start.as_deref().and_then(local)));
            entry.insert(
                "end_local".into(),
                json!(get("End-Date").as_deref().and_then(local)),
            );
            entry.insert("command_line".into(), json!(get("Commandline")));
            entry.insert("requested_by".into(), json!(get("Requested-By")));
            entry.insert("run_error".into(), json!(get("Error")));
            let written: Vec<String> = fields
                .iter()
                .map(|(key, value)| format!("{key}: {value}"))
                .collect();
            entry.insert("text".into(), json!(written.join("\n")));
        };
        let mut any = false;
        for (key, value) in &fields {
            let action = match key.as_str() {
                "Install" => "install",
                "Upgrade" => "upgrade",
                "Downgrade" => "downgrade",
                "Reinstall" => "reinstall",
                "Remove" => "remove",
                "Purge" => "purge",
                _ => continue,
            };
            for (package, architecture, parts) in package_list(value) {
                any = true;
                let automatic = parts.iter().any(|part| part == "automatic");
                let versions: Vec<&String> =
                    parts.iter().filter(|part| *part != "automatic").collect();
                let (old, new) = match versions[..] {
                    [old, new] => (Some(old), Some(new)),
                    [one] if matches!(action, "remove" | "purge") => (Some(one), None),
                    [one] => (None, Some(one)),
                    _ => (None, None),
                };
                let mut entry = begin(source, LOG_FIELDS);
                run(&mut entry);
                entry.insert("action".into(), json!(action));
                entry.insert("package".into(), json!(package));
                entry.insert("architecture".into(), json!(architecture));
                entry.insert("old_version".into(), json!(old));
                entry.insert("version".into(), json!(new));
                entry.insert("automatic".into(), json!(automatic));
                entries.push(Value::Object(entry));
            }
        }
        if !any {
            let mut entry = begin(source, LOG_FIELDS);
            run(&mut entry);
            entries.push(Value::Object(entry));
        }
    }
}

/// A package as dpkg writes it, `name:arch`, as its name and architecture.
fn name_and_arch(word: &str) -> (Option<String>, Option<String>) {
    match word.split_once(':') {
        Some((name, arch)) => (Some(name.to_string()), Some(arch.to_string())),
        None => (Some(word.to_string()), None),
    }
}

/// A version as dpkg writes it, `<none>` for none.
fn version(word: Option<&&str>) -> Option<String> {
    word.filter(|word| **word != "<none>")
        .map(|word| word.to_string())
}

fn dpkg_log(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    for (at, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut entry = begin(source, LOG_FIELDS);
        entry.insert("log".into(), json!("dpkg"));
        entry.insert("line".into(), json!(at + 1));
        entry.insert("text".into(), json!(line));
        let stamp = line.get(..19).and_then(local);
        let Some(stamp) = stamp else {
            entries.push(Value::Object(entry));
            continue;
        };
        entry.insert("time_text".into(), json!(&line[..19]));
        entry.insert("time_local".into(), json!(stamp));
        let words: Vec<&str> = line[19..].split_whitespace().collect();
        let action = words.first().copied();
        entry.insert("action".into(), json!(action));
        match action {
            Some("install" | "upgrade" | "remove" | "purge" | "configure" | "trigproc") => {
                let (package, arch) = words.get(1).map(|w| name_and_arch(w)).unwrap_or_default();
                entry.insert("package".into(), json!(package));
                entry.insert("architecture".into(), json!(arch));
                entry.insert("old_version".into(), json!(version(words.get(2))));
                entry.insert("version".into(), json!(version(words.get(3))));
            }
            Some("status") => {
                entry.insert("state".into(), json!(words.get(1)));
                let (package, arch) = words.get(2).map(|w| name_and_arch(w)).unwrap_or_default();
                entry.insert("package".into(), json!(package));
                entry.insert("architecture".into(), json!(arch));
                entry.insert("version".into(), json!(version(words.get(3))));
            }
            Some("conffile") => {
                entry.insert("conffile".into(), json!(words.get(1)));
                entry.insert("state".into(), json!(words.get(2)));
            }
            _ => {}
        }
        entries.push(Value::Object(entry));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn source(path: &str, bytes: &[u8]) -> SourceFile {
        SourceFile::from_bytes(path, bytes.to_vec())
    }

    const STATUS: &str = "Package: example\n\
        Status: install ok installed\n\
        Priority: optional\n\
        Section: utils\n\
        Installed-Size: 120\n\
        Maintainer: Ada Example <ada@example.org>\n\
        Architecture: amd64\n\
        Source: example-src (1.0-1)\n\
        Version: 1.0-1+b1\n\
        Depends: libc6 (>= 2.34)\n\
        Conffiles:\n \
        /etc/example.conf 0123456789abcdef0123456789abcdef\n \
        /etc/old.conf fedcba9876543210fedcba9876543210 obsolete\n\
        Description: an example tool \n \
        It does example things.\n \
        .\n \
        Second paragraph.\n\
        X-Custom: kept\n\
        \n\
        Package: gone\n\
        Status: deinstall ok config-files\n\
        Architecture: all\n\
        Version: 2.0\n\
        Essential: yes\n";

    #[test]
    fn each_package_of_dpkgs_database_is_an_entry() {
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        packed.write_all(STATUS.as_bytes()).unwrap();
        let packed = packed.finish().unwrap();
        let entries = InstalledPackages
            .parse(&[
                source("/var/lib/dpkg/status", STATUS.as_bytes()),
                source("/var/backups/dpkg.status.1.gz", &packed),
                source("/var/lib/rpm/Packages", b"\0\0\0\0"),
            ])
            .unwrap();
        crate::assert_declared_fields("installed_packages", PACKAGE_FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        let first = &entries[0];
        assert_eq!(first["database"], "status");
        assert_eq!(first["package"], "example");
        assert_eq!(first["version"], "1.0-1+b1");
        assert_eq!(first["wanted"], "install");
        assert_eq!(first["state"], "installed");
        assert_eq!(first["installed_size"], 120);
        assert_eq!(first["source"], "example-src (1.0-1)");
        assert_eq!(first["summary"], "an example tool ");
        assert_eq!(
            first["description"],
            "an example tool \nIt does example things.\n\nSecond paragraph."
        );
        assert_eq!(first["conffiles"][0]["path"], "/etc/example.conf");
        assert_eq!(first["conffiles"][0]["obsolete"], false);
        assert_eq!(first["conffiles"][1]["obsolete"], true);
        assert_eq!(first["other_fields"]["X-Custom"], "kept");
        assert_eq!(first["essential"], Value::Null);
        assert_eq!(entries[1]["state"], "config-files");
        assert_eq!(entries[1]["wanted"], "deinstall");
        assert_eq!(entries[1]["essential"], true);
        assert_eq!(entries[2]["database"], "backup");
        assert_eq!(entries[2]["package"], "example");
        assert_eq!(entries[4]["database"], "rpm");
        assert!(entries[4]["error"].as_str().unwrap().contains("cut short"));
    }

    #[test]
    fn apts_history_gives_each_package_of_each_run() {
        let history = "\n\
            Start-Date: 2024-03-01  09:30:00\n\
            Commandline: apt-get install example\n\
            Requested-By: ada (1000)\n\
            Install: example:amd64 (1.0-1), libexample:amd64 (1.0-1, automatic)\n\
            Upgrade: other:amd64 (1.0, 1.1)\n\
            End-Date: 2024-03-01  09:30:05\n\
            \n\
            Start-Date: 2024-03-02  10:00:00\n\
            Commandline: apt-get purge gone\n\
            Purge: gone:all (2.0)\n\
            Error: Sub-process /usr/bin/dpkg returned an error code (1)\n\
            End-Date: 2024-03-02  10:00:01\n\
            \n\
            Start-Date: 2024-03-03  11:00:00\n\
            Commandline: apt-get update\n\
            End-Date: 2024-03-03  11:00:01\n";
        let entries = PackageManagerLogs
            .parse(&[source("/var/log/apt/history.log", history.as_bytes())])
            .unwrap();
        crate::assert_declared_fields("package_manager_logs", LOG_FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0]["log"], "apt_history");
        assert_eq!(entries[0]["line"], 2);
        assert_eq!(entries[0]["time_local"], "2024-03-01 09:30:00");
        assert_eq!(entries[0]["time"], Value::Null);
        assert_eq!(entries[0]["end_local"], "2024-03-01 09:30:05");
        assert_eq!(entries[0]["requested_by"], "ada (1000)");
        assert_eq!(entries[0]["action"], "install");
        assert_eq!(entries[0]["package"], "example");
        assert_eq!(entries[0]["architecture"], "amd64");
        assert_eq!(entries[0]["version"], "1.0-1");
        assert_eq!(entries[0]["automatic"], false);
        assert_eq!(entries[1]["automatic"], true);
        assert_eq!(entries[2]["action"], "upgrade");
        assert_eq!(entries[2]["old_version"], "1.0");
        assert_eq!(entries[2]["version"], "1.1");
        assert_eq!(entries[3]["action"], "purge");
        assert_eq!(entries[3]["old_version"], "2.0");
        assert_eq!(entries[3]["version"], Value::Null);
        assert!(entries[3]["run_error"]
            .as_str()
            .unwrap()
            .contains("error code"));
        assert_eq!(entries[4]["action"], Value::Null);
        assert_eq!(entries[4]["command_line"], "apt-get update");
    }

    #[test]
    fn dpkgs_log_gives_each_line_with_what_it_did() {
        let log = "2024-03-01 09:30:01 startup archives unpack\n\
            2024-03-01 09:30:02 install example:amd64 <none> 1.0-1\n\
            2024-03-01 09:30:02 status half-installed example:amd64 1.0-1\n\
            2024-03-01 09:30:03 upgrade other:amd64 1.0 1.1\n\
            2024-03-01 09:30:04 conffile /etc/example.conf keep\n\
            2024-03-01 09:30:05 remove gone:all 2.0 <none>\n\
            not a dated line\n";
        let entries = PackageManagerLogs
            .parse(&[
                source("/var/log/dpkg.log", log.as_bytes()),
                source(
                    "/var/log/yum.log",
                    b"Mar 01 09:30:00 Installed: x-1.0.x86_64\n",
                ),
                source("/var/log/dpkg.log.2.xz", b"\xfd7zXZ\0rest"),
            ])
            .unwrap();
        crate::assert_declared_fields("package_manager_logs", LOG_FIELDS, &entries);
        assert_eq!(entries.len(), 9);
        assert_eq!(entries[0]["action"], "startup");
        assert_eq!(entries[1]["action"], "install");
        assert_eq!(entries[1]["old_version"], Value::Null);
        assert_eq!(entries[1]["version"], "1.0-1");
        assert_eq!(entries[1]["time_local"], "2024-03-01 09:30:02");
        assert_eq!(entries[2]["state"], "half-installed");
        assert_eq!(entries[2]["package"], "example");
        assert_eq!(entries[3]["old_version"], "1.0");
        assert_eq!(entries[4]["conffile"], "/etc/example.conf");
        assert_eq!(entries[4]["state"], "keep");
        assert_eq!(entries[5]["old_version"], "2.0");
        assert_eq!(entries[5]["version"], Value::Null);
        assert_eq!(entries[6]["action"], Value::Null);
        assert_eq!(entries[6]["text"], "not a dated line");
        assert_eq!(entries[7]["log"], "yum");
        assert!(entries[8]["error"]
            .as_str()
            .unwrap()
            .contains("xz compression could not be undone"));
    }
}
