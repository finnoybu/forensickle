//! Who has an account on a Linux machine, and who signed in to it.
//!
//! `local_accounts`: one entry for each account, from `/etc/passwd` and
//! `/etc/shadow` read together and matched by name. An account in one
//! and not the other is an entry of its own, which is itself worth
//! knowing.
//!   account_name, uid, gid
//!   full_name           the first part of the comment field (GECOS)
//!   gecos               the comment field as written
//!   home_directory, shell
//!   system_account      true for a number under 1000 or for `nobody`
//!   password_state      `set`, `locked` (a hash kept behind `!`),
//!                       `none` (no password will match: `*`, `!`,
//!                       `!!`), `empty` (no password is asked for) or
//!                       `in_passwd` (the hash is in `/etc/passwd`
//!                       itself, as before shadow files)
//!   password_hash       the hash as stored, without a locking `!`
//!   hash_type           from the hash's prefix: `yescrypt`,
//!                       `sha512crypt`, `sha256crypt`, `bcrypt`,
//!                       `md5crypt`, `scrypt`, `gost-yescrypt`, `des`
//!   password_last_set   UTC epoch ms, from the days field; 0 there
//!                       means the password must be changed
//!   min_days, max_days, warn_days, inactive_days
//!   expires             UTC epoch ms the account expires
//!   in_passwd, in_shadow
//!                       which of the two files the account is in
//!   copy                `current`, or `previous` for an entry of the
//!                       copies the tools that change accounts keep
//!                       before each change (`/etc/passwd-`,
//!                       `/etc/shadow-`)
//!   matches_current     of a `previous` entry, whether the current
//!                       files have the same entry: false for an account
//!                       added, removed or changed since
//!
//! `local_groups`: one entry for each group, from `/etc/group` and
//! `/etc/gshadow` the same way: `name`, `gid`, `members`,
//! `administrators` (from gshadow), `password_state`,
//! `password_hash`, `system_group`, `in_group`, `in_gshadow`, and
//! `copy` and `matches_current` for `/etc/group-` and `/etc/gshadow-`.
//!
//! `login_records`: who signed in and when, from each place Linux keeps
//! it. One entry for each record:
//!   log                 `wtmp` (every sign-in, sign-out and start of
//!                       the machine), `btmp` (failed sign-ins), `utmp`
//!                       (who is signed in now), `lastlog` (each user's
//!                       last sign-in), `wtmpdb` and `lastlog2` (the
//!                       SQLite stores that replace those from util-linux
//!                       2.40 and wtmpdb, as on Debian 13)
//!   index               the record's place in its file, from 0, or its
//!                       row number in a database
//!   type                `boot_time`, `user_process` (a sign-in),
//!                       `dead_process` (its end), `login_process`,
//!                       `init_process`, `run_level`, `new_time`,
//!                       `old_time`, `accounting` or `empty`
//!   user, uid           who; a `lastlog` record has only the number
//!   terminal, terminal_id
//!   host                where from, as the record has it
//!   address             the address the record holds, as text
//!   pid, session
//!   termination, exit_status
//!                       how the process ended, in a `dead_process`
//!   time                UTC epoch ms
//!   logout_time         UTC epoch ms, in `wtmpdb`, which keeps the two
//!                       in one row
//!   time_usec, logout_time_usec
//!                       the same in microseconds since 1970, as the
//!                       file has them, where it keeps microseconds
//!                       (the files of the `utmp` kind and `wtmpdb`)
//!   service             the PAM service, in `wtmpdb` and `lastlog2`
//!
//! The files of the `utmp` kind (`wtmp`, `btmp`, `utmp`) and `lastlog`
//! are written by the C library as its own structures, and those are not
//! the same on every processor. On x86_64 a record of the `utmp` kind is
//! 384 bytes, with the session and the time in 32-bit numbers, and one of
//! `lastlog` is 292. On ARM64 the session and the time are 64-bit: 400
//! bytes and 296. Nothing in a file says which it is, so each file is
//! read the way more of its records make sense: see `utmp_layout`.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::{bytes_of, file_fields};
use crate::sqlite::{open_beside, Row};
use crate::{ParseError, Parser, SourceFile};

macro_rules! fields {
    ($name:ident: $($own:literal),* $(,)?) => {
        const $name: &[&str] = &[
            "path", "name", "username", "user_sid", "file_created", "file_modified",
            "file_accessed", "file_changed", "file_size",
            $($own,)*
            "error",
        ];
    };
}

const MS_PER_DAY: i64 = 86_400_000;

/// An entry for a source, every field present and empty.
fn begin(source: &SourceFile, fields: &[&str]) -> Map<String, Value> {
    let mut entry = file_fields(source);
    for field in fields {
        entry.entry((*field).to_string()).or_insert(Value::Null);
    }
    entry
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

/// A colon-separated file's lines that say something, as their fields.
fn records(bytes: &[u8]) -> Vec<Vec<String>> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split(':').map(str::to_string).collect())
        .collect()
}

fn number(text: Option<&String>) -> Option<i64> {
    text?.trim().parse().ok()
}

/// What a password field says, and the hash in it.
fn password(field: &str, shadow: bool) -> (&'static str, Option<String>) {
    match field {
        "" => ("empty", None),
        "x" if !shadow => ("none", None),
        "*" | "!" | "!!" | "!*" => ("none", None),
        _ if field.starts_with('!') => ("locked", Some(field.trim_start_matches('!').to_string())),
        _ if field.starts_with('*') => ("none", Some(field.to_string())),
        _ if shadow => ("set", Some(field.to_string())),
        _ => ("in_passwd", Some(field.to_string())),
    }
}

/// The kind of hash, from its `$id$` prefix.
fn hash_type(hash: &str) -> Option<&'static str> {
    let id = hash
        .strip_prefix('$')
        .and_then(|rest| rest.split('$').next());
    Some(match id {
        Some("y") => "yescrypt",
        Some("gy") => "gost-yescrypt",
        Some("7") => "scrypt",
        Some("6") => "sha512crypt",
        Some("5") => "sha256crypt",
        Some("2a" | "2b" | "2x" | "2y") => "bcrypt",
        Some("1") => "md5crypt",
        Some(_) => return None,
        None if hash.len() == 13 => "des",
        None => return None,
    })
}

/// The two files of a pair among the sources: the main one and its
/// shadow.
fn pair<'a>(
    sources: &'a [SourceFile],
    main: &str,
    shadow: &str,
) -> (Option<&'a SourceFile>, Option<&'a SourceFile>) {
    let find = |name: &str| sources.iter().find(|s| file_name(&s.original_path) == name);
    (find(main), find(shadow))
}

/// The file columns, which differ between the current files and their
/// copies however alike the entries are.
const FILE_COLUMNS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "copy",
    "matches_current",
];

/// The current entries marked `current`, then the entries of the copies
/// kept before the last change (`/etc/passwd-` and the like) marked
/// `previous`, each with whether the current files have the same entry
/// for the same name: an account added, removed or changed since shows
/// as false.
fn with_previous(current: Vec<Value>, previous: Vec<Value>, key: &str) -> Vec<Value> {
    let alike = |a: &Value, b: &Value| {
        let (Some(a), Some(b)) = (a.as_object(), b.as_object()) else {
            return false;
        };
        a.iter()
            .filter(|(column, _)| !FILE_COLUMNS.contains(&column.as_str()))
            .all(|(column, value)| b.get(column) == Some(value))
    };
    let mut entries = Vec::with_capacity(current.len() + previous.len());
    for mut entry in previous {
        let same = current
            .iter()
            .find(|now| now.get(key) == entry.get(key))
            .is_some_and(|now| alike(now, &entry));
        if let Some(entry) = entry.as_object_mut() {
            entry.insert("copy".into(), json!("previous"));
            entry.insert("matches_current".into(), json!(same));
        }
        entries.push(entry);
    }
    let mut out: Vec<Value> = current
        .into_iter()
        .map(|mut entry| {
            if let Some(entry) = entry.as_object_mut() {
                entry.insert("copy".into(), json!("current"));
            }
            entry
        })
        .collect();
    out.extend(entries);
    out
}

// ------------------------------------------------------------- accounts

fields!(ACCOUNT_FIELDS:
    "account_name", "uid", "gid", "full_name", "gecos", "home_directory", "shell",
    "system_account", "password_state", "password_hash", "hash_type",
    "password_last_set", "min_days", "max_days", "warn_days", "inactive_days",
    "expires", "in_passwd", "in_shadow", "copy", "matches_current",
);

pub struct LinuxAccounts;

impl Parser for LinuxAccounts {
    fn artifact_id(&self) -> &'static str {
        "local_accounts"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        ACCOUNT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let (current, current_shadow) = pair(sources, "passwd", "shadow");
        let (previous, previous_shadow) = pair(sources, "passwd-", "shadow-");
        Ok(with_previous(
            read_accounts(current, current_shadow)?,
            read_accounts(previous, previous_shadow)?,
            "account_name",
        ))
    }
}

/// The entries of one pair of files: the current, or the copies kept
/// before the last change.
fn read_accounts(
    passwd: Option<&SourceFile>,
    shadow: Option<&SourceFile>,
) -> Result<Vec<Value>, ParseError> {
    let shadow_rows: Vec<Vec<String>> = match shadow {
        Some(source) => records(&bytes_of(source)?),
        None => Vec::new(),
    };
    let mut shadowed: BTreeMap<&str, &Vec<String>> = BTreeMap::new();
    for row in &shadow_rows {
        shadowed.entry(row[0].as_str()).or_insert(row);
    }
    let mut entries = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    if let Some(source) = passwd {
        for row in records(&bytes_of(source)?) {
            let mut entry = begin(source, ACCOUNT_FIELDS);
            let get = |i: usize| row.get(i).cloned();
            let name = row[0].clone();
            let uid = number(row.get(2));
            let gecos = get(4);
            entry.insert("account_name".into(), json!(name));
            entry.insert("uid".into(), json!(uid));
            entry.insert("gid".into(), json!(number(row.get(3))));
            entry.insert(
                "full_name".into(),
                json!(gecos
                    .as_deref()
                    .and_then(|g| g.split(',').next())
                    .filter(|n| !n.is_empty())),
            );
            entry.insert("gecos".into(), json!(gecos));
            entry.insert("home_directory".into(), json!(get(5)));
            entry.insert("shell".into(), json!(get(6)));
            entry.insert(
                "system_account".into(),
                json!(uid.map(|u| u < 1000 || u == 65534)),
            );
            entry.insert("in_passwd".into(), json!(true));
            entry.insert(
                "in_shadow".into(),
                json!(shadowed.contains_key(name.as_str())),
            );
            let (state, hash) = password(row.get(1).map_or("", String::as_str), false);
            if state != "none" || row.get(1).map(String::as_str) != Some("x") {
                entry.insert("password_state".into(), json!(state));
                entry.insert(
                    "hash_type".into(),
                    json!(hash.as_deref().and_then(hash_type)),
                );
                entry.insert("password_hash".into(), json!(hash));
            }
            if let Some(row) = shadowed.get(name.as_str()) {
                shadow_fields(&mut entry, row);
            }
            if row.len() < 7 {
                entry.insert(
                    "error".into(),
                    json!(format!("the line has {} fields, not 7", row.len())),
                );
            }
            seen.push(name);
            entries.push(Value::Object(entry));
        }
    }
    if let Some(source) = shadow {
        for row in &shadow_rows {
            if seen.contains(&row[0]) {
                continue;
            }
            let mut entry = begin(source, ACCOUNT_FIELDS);
            entry.insert("account_name".into(), json!(row[0]));
            entry.insert("in_passwd".into(), json!(false));
            entry.insert("in_shadow".into(), json!(true));
            shadow_fields(&mut entry, row);
            entries.push(Value::Object(entry));
        }
    }
    Ok(entries)
}

/// What a line of `/etc/shadow` adds to an account.
fn shadow_fields(entry: &mut Map<String, Value>, row: &[String]) {
    let (state, hash) = password(row.get(1).map_or("", String::as_str), true);
    entry.insert("password_state".into(), json!(state));
    entry.insert(
        "hash_type".into(),
        json!(hash.as_deref().and_then(hash_type)),
    );
    entry.insert("password_hash".into(), json!(hash));
    let days = |i: usize| number(row.get(i));
    entry.insert(
        "password_last_set".into(),
        json!(days(2).map(|d| d * MS_PER_DAY)),
    );
    entry.insert("min_days".into(), json!(days(3)));
    entry.insert("max_days".into(), json!(days(4)));
    entry.insert("warn_days".into(), json!(days(5)));
    entry.insert("inactive_days".into(), json!(days(6)));
    entry.insert("expires".into(), json!(days(7).map(|d| d * MS_PER_DAY)));
}

// --------------------------------------------------------------- groups

fields!(GROUP_FIELDS:
    "group_name", "gid", "members", "administrators", "password_state",
    "password_hash", "system_group", "in_group", "in_gshadow", "copy",
    "matches_current",
);

pub struct LinuxGroups;

fn names(field: Option<&String>) -> Vec<&str> {
    field
        .map(|f| {
            f.split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

impl Parser for LinuxGroups {
    fn artifact_id(&self) -> &'static str {
        "local_groups"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        GROUP_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let (current, current_shadow) = pair(sources, "group", "gshadow");
        let (previous, previous_shadow) = pair(sources, "group-", "gshadow-");
        Ok(with_previous(
            read_groups(current, current_shadow)?,
            read_groups(previous, previous_shadow)?,
            "group_name",
        ))
    }
}

/// The entries of one pair of files: the current, or the copies kept
/// before the last change.
fn read_groups(
    group: Option<&SourceFile>,
    gshadow: Option<&SourceFile>,
) -> Result<Vec<Value>, ParseError> {
    let shadow_rows: Vec<Vec<String>> = match gshadow {
        Some(source) => records(&bytes_of(source)?),
        None => Vec::new(),
    };
    let mut shadowed: BTreeMap<&str, &Vec<String>> = BTreeMap::new();
    for row in &shadow_rows {
        shadowed.entry(row[0].as_str()).or_insert(row);
    }
    let shadow_fields = |entry: &mut Map<String, Value>, row: &Vec<String>| {
        let (state, hash) = password(row.get(1).map_or("", String::as_str), true);
        entry.insert("password_state".into(), json!(state));
        entry.insert("password_hash".into(), json!(hash));
        entry.insert("administrators".into(), json!(names(row.get(2))));
    };
    let mut entries = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    if let Some(source) = group {
        for row in records(&bytes_of(source)?) {
            let mut entry = begin(source, GROUP_FIELDS);
            let gid = number(row.get(2));
            entry.insert("group_name".into(), json!(row[0]));
            entry.insert("gid".into(), json!(gid));
            entry.insert("members".into(), json!(names(row.get(3))));
            entry.insert(
                "system_group".into(),
                json!(gid.map(|g| g < 1000 || g == 65534)),
            );
            entry.insert("in_group".into(), json!(true));
            entry.insert(
                "in_gshadow".into(),
                json!(shadowed.contains_key(row[0].as_str())),
            );
            if let Some(shadow) = shadowed.get(row[0].as_str()) {
                shadow_fields(&mut entry, shadow);
            }
            if row.len() < 4 {
                entry.insert(
                    "error".into(),
                    json!(format!("the line has {} fields, not 4", row.len())),
                );
            }
            seen.push(row[0].clone());
            entries.push(Value::Object(entry));
        }
    }
    if let Some(source) = gshadow {
        for row in &shadow_rows {
            if seen.contains(&row[0]) {
                continue;
            }
            let mut entry = begin(source, GROUP_FIELDS);
            entry.insert("group_name".into(), json!(row[0]));
            entry.insert("members".into(), json!(names(row.get(3))));
            entry.insert("in_group".into(), json!(false));
            entry.insert("in_gshadow".into(), json!(true));
            shadow_fields(&mut entry, row);
            entries.push(Value::Object(entry));
        }
    }
    Ok(entries)
}

// --------------------------------------------------------------- logins

fields!(LOGIN_FIELDS:
    "log", "index", "type", "user", "uid", "terminal", "terminal_id", "host",
    "address", "pid", "session", "termination", "exit_status", "time",
    "logout_time", "time_usec", "logout_time_usec", "service",
);

/// How a processor's C library lays out a record of the `utmp` kind. The
/// kind of record, the process, the terminal, the user, the host and how
/// the process ended are in the same places in both; what follows them is
/// not.
#[derive(Debug, PartialEq, Eq)]
struct UtmpLayout {
    record: usize,
    /// Whether the session and the two halves of the time are 64-bit.
    wide: bool,
    seconds_at: usize,
    micros_at: usize,
    address_at: usize,
}

/// x86_64, and the others that keep 32-bit numbers here so that 32-bit
/// programs on them can read the same files.
const UTMP_NARROW: UtmpLayout = UtmpLayout {
    record: 384,
    wide: false,
    seconds_at: 340,
    micros_at: 344,
    address_at: 348,
};

/// ARM64, and the others with no such history.
const UTMP_WIDE: UtmpLayout = UtmpLayout {
    record: 400,
    wide: true,
    seconds_at: 344,
    micros_at: 352,
    address_at: 360,
};

/// One record of `lastlog`, its time, terminal and host: the time is
/// 32-bit on x86_64 and 64-bit on ARM64.
struct LastlogLayout {
    record: usize,
    wide: bool,
    terminal_at: usize,
    host_at: usize,
}

const LASTLOG_NARROW: LastlogLayout = LastlogLayout {
    record: 292,
    wide: false,
    terminal_at: 4,
    host_at: 36,
};

const LASTLOG_WIDE: LastlogLayout = LastlogLayout {
    record: 296,
    wide: true,
    terminal_at: 8,
    host_at: 40,
};

/// 1990 and 2100 in seconds since 1970: no sign-in was recorded outside
/// them.
const SENSIBLE_SECONDS: std::ops::Range<i64> = 631_152_000..4_102_444_800;

pub struct LoginRecords;

impl Parser for LoginRecords {
    fn artifact_id(&self) -> &'static str {
        "login_records"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        LOGIN_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        // wtmpdb's database is in `/var/log` on Debian and in
        // `/var/lib/wtmpdb` on openSUSE, and Debian links the second to
        // the first. The same database by both names is read once.
        let mut databases_read: Vec<Vec<u8>> = Vec::new();
        for source in sources {
            let name = file_name(&source.original_path);
            if crate::sqlite::is_side_file(name) {
                continue;
            }
            let kind = log_kind(name);
            if kind == "wtmpdb" {
                if let Ok(bytes) = crate::lnk::bytes_of(source) {
                    if databases_read.contains(&bytes) {
                        continue;
                    }
                    databases_read.push(bytes);
                }
            }
            match kind {
                "wtmpdb" | "lastlog2" => database(sources, source, kind, &mut entries)?,
                "lastlog" => lastlog(source, &mut entries)?,
                _ => utmp(source, kind, &mut entries)?,
            }
        }
        Ok(entries)
    }
}

/// Which kind of log a file is, by its name.
fn log_kind(name: &str) -> &'static str {
    if name.starts_with("wtmp.db") {
        "wtmpdb"
    } else if name.starts_with("lastlog2") {
        "lastlog2"
    } else if name.starts_with("lastlog") {
        "lastlog"
    } else if name.starts_with("btmp") {
        "btmp"
    } else if name.starts_with("utmp") {
        "utmp"
    } else {
        "wtmp"
    }
}

/// Text in a fixed-size field, up to its first zero.
fn fixed(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[..end]).into_owned();
    (!text.is_empty()).then_some(text)
}

fn i16_at(bytes: &[u8], at: usize) -> i16 {
    i16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn i32_at(bytes: &[u8], at: usize) -> i32 {
    i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or_default())
}

fn i64_at(bytes: &[u8], at: usize) -> i64 {
    i64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or_default())
}

/// A number that is 64-bit in the wide layouts and 32-bit in the narrow.
fn number_at(bytes: &[u8], at: usize, wide: bool) -> i64 {
    if wide {
        i64_at(bytes, at)
    } else {
        i64::from(i32_at(bytes, at))
    }
}

/// How many of a file's whole records make sense read one way, and how
/// many there are. Read the wrong way the records do not start where
/// they should, and a kind of record or a time that cannot be turns up
/// within a few of them.
fn utmp_fit(bytes: &[u8], layout: &UtmpLayout) -> (usize, usize) {
    let mut sensible = 0;
    let mut whole = 0;
    for record in bytes.chunks_exact(layout.record) {
        whole += 1;
        let seconds = number_at(record, layout.seconds_at, layout.wide);
        let micros = number_at(record, layout.micros_at, layout.wide);
        if (0..=9).contains(&i16_at(record, 0))
            && (seconds == 0 || SENSIBLE_SECONDS.contains(&seconds))
            && (0..1_000_000).contains(&micros)
        {
            sensible += 1;
        }
    }
    (sensible, whole)
}

/// Which of two ways of reading a file fits it better: the one that makes
/// sense of the greater share of its records, then the one whose records
/// fill the file exactly, then the first, which is x86_64's.
fn better_fit(narrow: (usize, usize), wide: (usize, usize), length: usize, sizes: [usize; 2]) -> bool {
    // Shares compared without dividing: a/b against c/d as a*d against c*b.
    let share = |fit: (usize, usize)| (fit.0, fit.1.max(1));
    let (n, w) = (share(narrow), share(wide));
    match (w.0 * n.1).cmp(&(n.0 * w.1)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => length % sizes[1] == 0 && length % sizes[0] != 0,
    }
}

/// The layout a file of the `utmp` kind was written in.
fn utmp_layout(bytes: &[u8]) -> &'static UtmpLayout {
    let wide = better_fit(
        utmp_fit(bytes, &UTMP_NARROW),
        utmp_fit(bytes, &UTMP_WIDE),
        bytes.len(),
        [UTMP_NARROW.record, UTMP_WIDE.record],
    );
    if wide {
        &UTMP_WIDE
    } else {
        &UTMP_NARROW
    }
}

/// As `utmp_fit`, for `lastlog`: of the records that are not empty, how
/// many have a time that can be and a terminal and host that are text.
fn lastlog_fit(bytes: &[u8], layout: &LastlogLayout) -> (usize, usize) {
    let text = |field: &[u8]| {
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        field[..end].iter().all(|b| b.is_ascii_graphic() || *b == b' ')
    };
    let mut sensible = 0;
    let mut used = 0;
    for record in bytes.chunks_exact(layout.record) {
        if record.iter().all(|&b| b == 0) {
            continue;
        }
        used += 1;
        if SENSIBLE_SECONDS.contains(&number_at(record, 0, layout.wide))
            && text(&record[layout.terminal_at..layout.host_at])
            && text(&record[layout.host_at..])
        {
            sensible += 1;
        }
    }
    (sensible, used)
}

/// The layout a `lastlog` was written in.
fn lastlog_layout(bytes: &[u8]) -> &'static LastlogLayout {
    let wide = better_fit(
        lastlog_fit(bytes, &LASTLOG_NARROW),
        lastlog_fit(bytes, &LASTLOG_WIDE),
        bytes.len(),
        [LASTLOG_NARROW.record, LASTLOG_WIDE.record],
    );
    if wide {
        &LASTLOG_WIDE
    } else {
        &LASTLOG_NARROW
    }
}

fn utmp_type(kind: i16) -> String {
    match kind {
        0 => "empty".into(),
        1 => "run_level".into(),
        2 => "boot_time".into(),
        3 => "new_time".into(),
        4 => "old_time".into(),
        5 => "init_process".into(),
        6 => "login_process".into(),
        7 => "user_process".into(),
        8 => "dead_process".into(),
        9 => "accounting".into(),
        other => format!("type_{other}"),
    }
}

/// wtmpdb numbers its records' kinds its own way.
fn wtmpdb_type(kind: i64) -> String {
    match kind {
        0 => "empty".into(),
        1 => "boot_time".into(),
        2 => "run_level".into(),
        3 => "user_process".into(),
        other => format!("type_{other}"),
    }
}

/// The address a record holds: IPv4 in the first four bytes with the
/// rest zero, or else IPv6.
fn address(bytes: &[u8]) -> Option<String> {
    if bytes.iter().all(|&b| b == 0) {
        return None;
    }
    if bytes[4..].iter().all(|&b| b == 0) {
        return Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string());
    }
    let octets: [u8; 16] = bytes.try_into().ok()?;
    Some(Ipv6Addr::from(octets).to_string())
}

fn utmp(source: &SourceFile, kind: &str, entries: &mut Vec<Value>) -> Result<(), ParseError> {
    let bytes = bytes_of(source)?;
    let layout = utmp_layout(&bytes);
    for (index, record) in bytes.chunks(layout.record).enumerate() {
        let mut entry = begin(source, LOGIN_FIELDS);
        entry.insert("log".into(), json!(kind));
        entry.insert("index".into(), json!(index));
        if record.len() < layout.record {
            entry.insert(
                "error".into(),
                json!(format!(
                    "the last {} bytes are not a whole record of {}",
                    record.len(),
                    layout.record
                )),
            );
            entries.push(Value::Object(entry));
            break;
        }
        let ut_type = i16_at(record, 0);
        let seconds = number_at(record, layout.seconds_at, layout.wide);
        let micros = number_at(record, layout.micros_at, layout.wide);
        entry.insert("type".into(), json!(utmp_type(ut_type)));
        entry.insert("pid".into(), json!(i32_at(record, 4)));
        entry.insert("terminal".into(), json!(fixed(&record[8..40])));
        entry.insert("terminal_id".into(), json!(fixed(&record[40..44])));
        entry.insert("user".into(), json!(fixed(&record[44..76])));
        entry.insert("host".into(), json!(fixed(&record[76..332])));
        if ut_type == 8 {
            entry.insert("termination".into(), json!(i16_at(record, 332)));
            entry.insert("exit_status".into(), json!(i16_at(record, 334)));
        }
        entry.insert(
            "session".into(),
            json!(number_at(record, 336, layout.wide)),
        );
        entry.insert(
            "time".into(),
            json!((seconds != 0 || micros != 0)
                .then_some(seconds.saturating_mul(1000).saturating_add(micros / 1000))),
        );
        entry.insert(
            "time_usec".into(),
            json!((seconds != 0 || micros != 0)
                .then_some(seconds.saturating_mul(1_000_000).saturating_add(micros))),
        );
        entry.insert(
            "address".into(),
            json!(address(&record[layout.address_at..layout.address_at + 16])),
        );
        entries.push(Value::Object(entry));
    }
    Ok(())
}

fn lastlog(source: &SourceFile, entries: &mut Vec<Value>) -> Result<(), ParseError> {
    let bytes = bytes_of(source)?;
    let layout = lastlog_layout(&bytes);
    for (uid, record) in bytes.chunks(layout.record).enumerate() {
        if record.len() < layout.record {
            let mut entry = begin(source, LOGIN_FIELDS);
            entry.insert("log".into(), json!("lastlog"));
            entry.insert("index".into(), json!(uid));
            entry.insert(
                "error".into(),
                json!(format!(
                    "the last {} bytes are not a whole record of {}",
                    record.len(),
                    layout.record
                )),
            );
            entries.push(Value::Object(entry));
            break;
        }
        // The file has a place for every user number; one never used is
        // zeros.
        let seconds = number_at(record, 0, layout.wide);
        if seconds == 0 && record.iter().all(|&b| b == 0) {
            continue;
        }
        let mut entry = begin(source, LOGIN_FIELDS);
        entry.insert("log".into(), json!("lastlog"));
        entry.insert("index".into(), json!(uid));
        entry.insert("uid".into(), json!(uid));
        entry.insert("type".into(), json!("user_process"));
        entry.insert("time".into(), json!(seconds.saturating_mul(1000)));
        entry.insert(
            "terminal".into(),
            json!(fixed(&record[layout.terminal_at..layout.host_at])),
        );
        entry.insert("host".into(), json!(fixed(&record[layout.host_at..])));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

/// A time in microseconds, as the SQLite stores keep them.
fn usec(row: &Row<'_>, column: &str) -> Option<i64> {
    row.integer(column).filter(|t| *t != 0)
}

fn database(
    sources: &[SourceFile],
    source: &SourceFile,
    kind: &str,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    let failed = |why: String| {
        let mut entry = begin(source, LOGIN_FIELDS);
        entry.insert("log".into(), json!(kind));
        entry.insert("error".into(), json!(why));
        Value::Object(entry)
    };
    let database = match open_beside(sources, source)? {
        Ok(database) => database,
        Err(why) => {
            entries.push(failed(why));
            return Ok(());
        }
    };
    let mut rows = Vec::new();
    let read = if kind == "wtmpdb" {
        database.rows("wtmp", &mut |number, row| {
            let mut entry = begin(source, LOGIN_FIELDS);
            entry.insert("log".into(), json!(kind));
            entry.insert("index".into(), json!(row.integer("ID").unwrap_or(number)));
            entry.insert("type".into(), json!(row.integer("Type").map(wtmpdb_type)));
            entry.insert("user".into(), json!(row.text("User")));
            let login = usec(row, "Login");
            let logout = usec(row, "Logout");
            entry.insert("time".into(), json!(login.map(|t| t.div_euclid(1000))));
            entry.insert(
                "logout_time".into(),
                json!(logout.map(|t| t.div_euclid(1000))),
            );
            entry.insert("time_usec".into(), json!(login));
            entry.insert("logout_time_usec".into(), json!(logout));
            entry.insert("terminal".into(), json!(row.text("TTY")));
            entry.insert("host".into(), json!(row.text("RemoteHost")));
            entry.insert("service".into(), json!(row.text("Service")));
            rows.push(Value::Object(entry));
            Ok(())
        })
    } else {
        database.rows("Lastlog2", &mut |number, row| {
            let mut entry = begin(source, LOGIN_FIELDS);
            entry.insert("log".into(), json!(kind));
            entry.insert("index".into(), json!(number));
            entry.insert("type".into(), json!("user_process"));
            entry.insert("user".into(), json!(row.text("Name")));
            // lastlog2 keeps seconds, not microseconds.
            entry.insert(
                "time".into(),
                json!(row.integer("Time").filter(|t| *t != 0).map(|t| t * 1000)),
            );
            entry.insert("terminal".into(), json!(row.text("TTY")));
            entry.insert("host".into(), json!(row.text("RemoteHost")));
            entry.insert("service".into(), json!(row.text("Service")));
            rows.push(Value::Object(entry));
            Ok(())
        })
    };
    entries.extend(rows);
    if let Err(why) = read {
        entries.push(failed(why));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database as build_database;
    use crate::sqlite::Value as V;

    fn source(path: &str, bytes: &[u8]) -> SourceFile {
        SourceFile::from_bytes(path, bytes.to_vec())
    }

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
        daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
        nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
        ada:x:1000:1000:Ada Example,,,:/home/ada:/bin/bash\n\
        old:$1$salt$hash:1001:1001::/home/old:/bin/sh\n\
        open::1002:1002::/home/open:/bin/sh\n";
    const SHADOW: &str = "root:*:20000:0:99999:7:::\n\
        daemon:*:20000:0:99999:7:::\n\
        nobody:*:20000:0:99999:7:::\n\
        ada:$y$j9T$salt$hashvalue:20400:0:99999:7:::\n\
        open::20400::::::\n\
        hidden:!$6$salt$hashvalue:20401:0:99999:7::20500:\n";

    #[test]
    fn an_account_is_read_from_both_files_and_one_in_shadow_alone_is_given_too() {
        let entries = LinuxAccounts
            .parse(&[
                source("/etc/passwd", PASSWD.as_bytes()),
                source("/etc/shadow", SHADOW.as_bytes()),
            ])
            .unwrap();
        crate::assert_declared_fields("local_accounts", ACCOUNT_FIELDS, &entries);
        let by = |name: &str| entries.iter().find(|e| e["account_name"] == name).unwrap();
        assert_eq!(entries.len(), 7);

        let ada = by("ada");
        assert_eq!(ada["uid"], 1000);
        assert_eq!(ada["full_name"], "Ada Example");
        assert_eq!(ada["gecos"], "Ada Example,,,");
        assert_eq!(ada["shell"], "/bin/bash");
        assert_eq!(ada["system_account"], false);
        assert_eq!(ada["password_state"], "set");
        assert_eq!(ada["hash_type"], "yescrypt");
        assert_eq!(ada["password_hash"], "$y$j9T$salt$hashvalue");
        assert_eq!(ada["password_last_set"], 20400 * MS_PER_DAY);
        assert_eq!(ada["max_days"], 99999);
        assert_eq!(ada["expires"], Value::Null);
        assert_eq!(ada["path"], "/etc/passwd");

        assert_eq!(by("root")["password_state"], "none");
        assert_eq!(by("root")["system_account"], true);
        assert_eq!(by("nobody")["system_account"], true);
        assert_eq!(by("old")["password_state"], "in_passwd");
        assert_eq!(by("old")["hash_type"], "md5crypt");
        assert_eq!(by("old")["in_shadow"], false);
        assert_eq!(by("open")["password_state"], "empty");

        let hidden = by("hidden");
        assert_eq!(hidden["in_passwd"], false);
        assert_eq!(hidden["in_shadow"], true);
        assert_eq!(hidden["password_state"], "locked");
        assert_eq!(hidden["password_hash"], "$6$salt$hashvalue");
        assert_eq!(hidden["hash_type"], "sha512crypt");
        assert_eq!(hidden["expires"], 20500 * MS_PER_DAY);
        assert_eq!(hidden["path"], "/etc/shadow");
    }

    #[test]
    fn without_a_shadow_file_the_accounts_are_still_given() {
        let entries = LinuxAccounts
            .parse(&[source("/etc/passwd", PASSWD.as_bytes())])
            .unwrap();
        assert_eq!(entries.len(), 6);
        assert!(entries.iter().all(|e| e["in_shadow"] == false));
    }

    #[test]
    fn the_copies_before_the_last_change_show_what_changed() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nada:x:1000:1000:Ada:/home/ada:/bin/bash\n";
        let old_passwd = "root:x:0:0:root:/root:/bin/bash\nada:x:1000:1000:Ada:/home/ada:/bin/sh\n";
        let group = "sudo:x:27:ada,mallory\n";
        let old_group = "sudo:x:27:ada\n";
        let accounts = LinuxAccounts
            .parse(&[
                source("/etc/passwd", passwd.as_bytes()),
                source("/etc/passwd-", old_passwd.as_bytes()),
            ])
            .unwrap();
        crate::assert_declared_fields("local_accounts", ACCOUNT_FIELDS, &accounts);
        let find = |copy: &str, name: &str| {
            accounts
                .iter()
                .find(|e| e["copy"] == copy && e["account_name"] == name)
                .unwrap()
                .clone()
        };
        assert_eq!(accounts.len(), 4);
        assert_eq!(find("current", "ada")["matches_current"], Value::Null);
        assert_eq!(find("previous", "root")["matches_current"], true);
        assert_eq!(find("previous", "ada")["matches_current"], false);
        assert_eq!(find("previous", "ada")["shell"], "/bin/sh");
        assert_eq!(find("previous", "ada")["path"], "/etc/passwd-");
        let groups = LinuxGroups
            .parse(&[
                source("/etc/group", group.as_bytes()),
                source("/etc/group-", old_group.as_bytes()),
            ])
            .unwrap();
        crate::assert_declared_fields("local_groups", GROUP_FIELDS, &groups);
        let old = groups.iter().find(|e| e["copy"] == "previous").unwrap();
        assert_eq!(old["matches_current"], false);
        assert_eq!(old["members"], json!(["ada"]));
    }

    #[test]
    fn a_group_has_its_members_and_from_gshadow_its_administrators() {
        let group = "root:x:0:\nsudo:x:27:ada,grace\nada:x:1000:\n";
        let gshadow = "root:*::\nsudo:*:grace:ada,grace\nada:!::\nlonely:!::ada\n";
        let entries = LinuxGroups
            .parse(&[
                source("/etc/group", group.as_bytes()),
                source("/etc/gshadow", gshadow.as_bytes()),
            ])
            .unwrap();
        crate::assert_declared_fields("local_groups", GROUP_FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[1]["group_name"], "sudo");
        assert_eq!(entries[1]["gid"], 27);
        assert_eq!(entries[1]["members"], json!(["ada", "grace"]));
        assert_eq!(entries[1]["administrators"], json!(["grace"]));
        assert_eq!(entries[1]["system_group"], true);
        assert_eq!(entries[2]["system_group"], false);
        assert_eq!(entries[3]["group_name"], "lonely");
        assert_eq!(entries[3]["in_group"], false);
        assert_eq!(entries[3]["members"], json!(["ada"]));
    }

    const MARCH_S: i32 = 1_709_251_200;

    fn utmp_record(
        kind: i16,
        pid: i32,
        line: &str,
        id: &str,
        user: &str,
        host: &str,
        addr: [u8; 16],
    ) -> Vec<u8> {
        let mut r = vec![0u8; UTMP_NARROW.record];
        r[0..2].copy_from_slice(&kind.to_le_bytes());
        r[4..8].copy_from_slice(&pid.to_le_bytes());
        r[8..8 + line.len()].copy_from_slice(line.as_bytes());
        r[40..40 + id.len()].copy_from_slice(id.as_bytes());
        r[44..44 + user.len()].copy_from_slice(user.as_bytes());
        r[76..76 + host.len()].copy_from_slice(host.as_bytes());
        r[336..340].copy_from_slice(&7i32.to_le_bytes());
        r[340..344].copy_from_slice(&MARCH_S.to_le_bytes());
        r[344..348].copy_from_slice(&250_999i32.to_le_bytes());
        r[348..364].copy_from_slice(&addr);
        r
    }

    #[test]
    fn each_record_of_wtmp_is_an_entry_with_its_address() {
        let mut v4 = [0u8; 16];
        v4[..4].copy_from_slice(&[192, 0, 2, 10]);
        let v6: [u8; 16] = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
        let mut bytes = utmp_record(2, 0, "~", "~~", "reboot", "6.12.0", [0; 16]);
        bytes.extend(utmp_record(
            7,
            4242,
            "pts/0",
            "ts/0",
            "ada",
            "192.0.2.10",
            v4,
        ));
        bytes.extend(utmp_record(
            7,
            4243,
            "pts/1",
            "ts/1",
            "ada",
            "2001:db8::1",
            v6,
        ));
        let mut dead = utmp_record(8, 4242, "pts/0", "ts/0", "", "", [0; 16]);
        dead[332..334].copy_from_slice(&0i16.to_le_bytes());
        dead[334..336].copy_from_slice(&1i16.to_le_bytes());
        bytes.extend(dead);
        bytes.extend([1, 2, 3]);
        let entries = LoginRecords
            .parse(&[source("/var/log/wtmp", &bytes)])
            .unwrap();
        crate::assert_declared_fields("login_records", LOGIN_FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0]["type"], "boot_time");
        assert_eq!(entries[0]["user"], "reboot");
        assert_eq!(entries[0]["address"], Value::Null);
        assert_eq!(entries[1]["log"], "wtmp");
        assert_eq!(entries[1]["type"], "user_process");
        assert_eq!(entries[1]["pid"], 4242);
        assert_eq!(entries[1]["terminal"], "pts/0");
        assert_eq!(entries[1]["terminal_id"], "ts/0");
        assert_eq!(entries[1]["user"], "ada");
        assert_eq!(entries[1]["address"], "192.0.2.10");
        assert_eq!(entries[1]["session"], 7);
        assert_eq!(entries[1]["time"], i64::from(MARCH_S) * 1000 + 250);
        assert_eq!(
            entries[1]["time_usec"],
            i64::from(MARCH_S) * 1_000_000 + 250_999
        );
        assert_eq!(entries[1]["termination"], Value::Null);
        assert_eq!(entries[2]["address"], "2001:db8::1");
        assert_eq!(entries[3]["type"], "dead_process");
        assert_eq!(entries[3]["user"], Value::Null);
        assert_eq!(entries[3]["exit_status"], 1);
        assert!(entries[4]["error"].as_str().unwrap().contains("3 bytes"));

        let failed = LoginRecords
            .parse(&[source("/var/log/btmp.1", &bytes[..UTMP_NARROW.record])])
            .unwrap();
        assert_eq!(failed[0]["log"], "btmp");
    }

    /// A record as ARM64's C library writes it: the session and the time
    /// in 64-bit numbers, so everything after them is further on.
    fn wide_utmp_record(kind: i16, pid: i32, line: &str, user: &str, host: &str, addr: [u8; 16]) -> Vec<u8> {
        let mut r = vec![0u8; UTMP_WIDE.record];
        r[0..2].copy_from_slice(&kind.to_le_bytes());
        r[4..8].copy_from_slice(&pid.to_le_bytes());
        r[8..8 + line.len()].copy_from_slice(line.as_bytes());
        r[44..44 + user.len()].copy_from_slice(user.as_bytes());
        r[76..76 + host.len()].copy_from_slice(host.as_bytes());
        r[336..344].copy_from_slice(&7i64.to_le_bytes());
        r[344..352].copy_from_slice(&i64::from(MARCH_S).to_le_bytes());
        r[352..360].copy_from_slice(&250_999i64.to_le_bytes());
        r[360..376].copy_from_slice(&addr);
        r
    }

    #[test]
    fn a_wtmp_written_on_arm64_is_read_in_its_own_layout() {
        let mut v4 = [0u8; 16];
        v4[..4].copy_from_slice(&[192, 0, 2, 10]);
        let mut bytes = wide_utmp_record(2, 0, "~", "reboot", "6.12.0", [0; 16]);
        bytes.extend(wide_utmp_record(7, 4242, "pts/0", "ada", "192.0.2.10", v4));
        let mut dead = wide_utmp_record(8, 4242, "pts/0", "", "", [0; 16]);
        dead[334..336].copy_from_slice(&1i16.to_le_bytes());
        bytes.extend(dead);
        assert_eq!(utmp_layout(&bytes), &UTMP_WIDE);
        let entries = LoginRecords
            .parse(&[source("/var/log/wtmp", &bytes)])
            .unwrap();
        crate::assert_declared_fields("login_records", LOGIN_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["type"], "boot_time");
        assert_eq!(entries[1]["type"], "user_process");
        assert_eq!(entries[1]["user"], "ada");
        assert_eq!(entries[1]["terminal"], "pts/0");
        assert_eq!(entries[1]["host"], "192.0.2.10");
        assert_eq!(entries[1]["address"], "192.0.2.10");
        assert_eq!(entries[1]["session"], 7);
        assert_eq!(entries[1]["time"], i64::from(MARCH_S) * 1000 + 250);
        assert_eq!(
            entries[1]["time_usec"],
            i64::from(MARCH_S) * 1_000_000 + 250_999
        );
        assert_eq!(entries[2]["type"], "dead_process");
        assert_eq!(entries[2]["exit_status"], 1);
        assert_eq!(entries[2]["error"], Value::Null);

        // What is left over is measured against the layout the file is in.
        bytes.extend([1, 2, 3]);
        let entries = LoginRecords
            .parse(&[source("/var/log/wtmp", &bytes)])
            .unwrap();
        assert!(entries[3]["error"].as_str().unwrap().contains("of 400"));
    }

    #[test]
    fn the_layout_is_told_from_what_the_records_hold() {
        // x86_64's, in every size of file, is still read as x86_64's.
        let narrow = utmp_record(7, 4242, "pts/0", "ts/0", "ada", "192.0.2.10", [0; 16]);
        let wide = wide_utmp_record(7, 4242, "pts/0", "ada", "192.0.2.10", [0; 16]);
        for count in [1, 2, 24, 25, 26, 50] {
            assert_eq!(utmp_layout(&narrow.repeat(count)), &UTMP_NARROW, "{count} narrow");
            assert_eq!(utmp_layout(&wide.repeat(count)), &UTMP_WIDE, "{count} wide");
        }
        // 25 of one are as long as 24 of the other: length does not say.
        assert_eq!(narrow.repeat(25).len(), wide.repeat(24).len());
        // A file with nothing in it, or nothing whole, is not an error.
        assert_eq!(utmp_layout(&[]), &UTMP_NARROW);
        assert_eq!(utmp_layout(&[0; 100]), &UTMP_NARROW);
        // A file of zeros, as one is before anything is written to it,
        // fits both: the size that fills it decides.
        assert_eq!(utmp_layout(&[0; 400]), &UTMP_WIDE);
        assert_eq!(utmp_layout(&[0; 384]), &UTMP_NARROW);
    }

    #[test]
    fn a_lastlog_written_on_arm64_is_read_in_its_own_layout() {
        let record = LASTLOG_WIDE.record;
        let mut bytes = vec![0u8; record * 1001];
        // The first user's record starts where it does in either layout.
        bytes[0..8].copy_from_slice(&i64::from(MARCH_S - 60).to_le_bytes());
        bytes[8..12].copy_from_slice(b"tty1");
        let at = record * 1000;
        bytes[at..at + 8].copy_from_slice(&i64::from(MARCH_S).to_le_bytes());
        bytes[at + 8..at + 13].copy_from_slice(b"pts/0");
        bytes[at + 40..at + 50].copy_from_slice(b"192.0.2.10");
        let entries = LoginRecords
            .parse(&[source("/var/log/lastlog", &bytes)])
            .unwrap();
        crate::assert_declared_fields("login_records", LOGIN_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["uid"], 0);
        assert_eq!(entries[0]["terminal"], "tty1");
        assert_eq!(entries[1]["uid"], 1000);
        assert_eq!(entries[1]["time"], i64::from(MARCH_S) * 1000);
        assert_eq!(entries[1]["terminal"], "pts/0");
        assert_eq!(entries[1]["host"], "192.0.2.10");
        assert!(entries.iter().all(|e| e["error"].is_null()));

        // Only the first user has signed in: the record reads the same
        // both ways, and the file's length is what tells them apart.
        let only_root = &bytes[..record];
        let entries = LoginRecords
            .parse(&[source("/var/log/lastlog", only_root)])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["terminal"], "tty1");
        assert_eq!(entries[0]["error"], Value::Null);
    }

    #[test]
    fn lastlog_gives_only_the_users_who_have_signed_in_by_number() {
        let mut bytes = vec![0u8; LASTLOG_NARROW.record * 1001];
        let at = LASTLOG_NARROW.record * 1000;
        bytes[at..at + 4].copy_from_slice(&MARCH_S.to_le_bytes());
        bytes[at + 4..at + 9].copy_from_slice(b"pts/0");
        bytes[at + 36..at + 46].copy_from_slice(b"192.0.2.10");
        let entries = LoginRecords
            .parse(&[source("/var/log/lastlog", &bytes)])
            .unwrap();
        crate::assert_declared_fields("login_records", LOGIN_FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["log"], "lastlog");
        assert_eq!(entries[0]["uid"], 1000);
        assert_eq!(entries[0]["time"], i64::from(MARCH_S) * 1000);
        assert_eq!(entries[0]["time_usec"], Value::Null);
        assert_eq!(entries[0]["terminal"], "pts/0");
        assert_eq!(entries[0]["host"], "192.0.2.10");
    }

    fn t(text: &str) -> V {
        V::Text(text.into())
    }

    #[test]
    fn the_sqlite_stores_give_a_row_each() {
        let login = i64::from(MARCH_S) * 1_000_000 + 5;
        let wtmpdb = build_database(&[(
            "wtmp",
            "CREATE TABLE wtmp(ID INTEGER PRIMARY KEY, Type INTEGER, User TEXT NOT NULL, Login INTEGER, Logout INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT) STRICT",
            vec![
                (1, vec![V::Null, V::Integer(1), t("reboot"), V::Integer(login), V::Integer(0), t("~"), t("6.12.0"), V::Null]),
                (2, vec![V::Null, V::Integer(3), t("ada"), V::Integer(login), V::Integer(login + 60_000_000), t("pts/0"), t("192.0.2.10"), t("sshd")]),
            ],
        )]);
        let lastlog2 = build_database(&[(
            "Lastlog2",
            "CREATE TABLE Lastlog2(Name TEXT PRIMARY KEY, Time INTEGER NOT NULL, TTY TEXT, RemoteHost TEXT, Service TEXT)",
            vec![(1, vec![t("ada"), V::Integer(i64::from(MARCH_S)), t("pts/0"), t("192.0.2.10"), t("sshd")])],
        )]);
        let entries = LoginRecords
            .parse(&[
                source("/var/log/wtmp.db", &wtmpdb),
                source("/var/lib/lastlog/lastlog2.db", &lastlog2),
                source("/var/log/wtmp.db-journal", b"ignored"),
            ])
            .unwrap();
        crate::assert_declared_fields("login_records", LOGIN_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["log"], "wtmpdb");
        assert_eq!(entries[0]["type"], "boot_time");
        assert_eq!(entries[0]["logout_time"], Value::Null);
        assert_eq!(entries[1]["index"], 2);
        assert_eq!(entries[1]["type"], "user_process");
        assert_eq!(entries[1]["time"], i64::from(MARCH_S) * 1000);
        assert_eq!(
            entries[1]["logout_time"],
            i64::from(MARCH_S) * 1000 + 60_000
        );
        assert_eq!(entries[1]["time_usec"], login);
        assert_eq!(entries[1]["logout_time_usec"], login + 60_000_000);
        assert_eq!(entries[0]["logout_time_usec"], Value::Null);
        assert_eq!(entries[1]["service"], "sshd");
        assert_eq!(entries[2]["log"], "lastlog2");
        assert_eq!(entries[2]["user"], "ada");
        assert_eq!(entries[2]["time"], i64::from(MARCH_S) * 1000);
    }

    #[test]
    fn wtmpdb_by_its_two_names_is_read_once() {
        let login = i64::from(MARCH_S) * 1_000_000;
        let wtmpdb = build_database(&[(
            "wtmp",
            "CREATE TABLE wtmp(ID INTEGER PRIMARY KEY, Type INTEGER, User TEXT NOT NULL, Login INTEGER, Logout INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT) STRICT",
            vec![(1, vec![V::Null, V::Integer(3), t("ada"), V::Integer(login), V::Null, t("pts/0"), t("192.0.2.10"), t("sshd")])],
        )]);
        let entries = LoginRecords
            .parse(&[
                source("/var/log/wtmp.db", &wtmpdb),
                source("/var/lib/wtmpdb/wtmp.db", &wtmpdb),
            ])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["path"], "/var/log/wtmp.db");
        // Where only openSUSE's is, it is read.
        let entries = LoginRecords
            .parse(&[source("/var/lib/wtmpdb/wtmp.db", &wtmpdb)])
            .unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn a_database_that_cannot_be_read_is_an_entry_saying_so() {
        let entries = LoginRecords
            .parse(&[source("/var/log/wtmp.db", b"not a database")])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].is_string());
    }
}
