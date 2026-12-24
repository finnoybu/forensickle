//! RPM's database and dnf's own history: the parts of
//! `installed_packages` and `package_manager_logs` that Red Hat's kind of
//! Linux has. `linux_packages` says what the fields are.
//!
//! RPM keeps one header for each package, in the table `Packages` of
//! `rpmdb.sqlite`, or in an older file (see `rpm_files`). A header is the number of its tags and the size of its
//! data, big-endian; 16 bytes for each tag (its number, the kind of its
//! values, where they start, how many there are); then the data.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::linux_packages::{begin, LOG_FIELDS, PACKAGE_FIELDS};
use crate::sqlite::{open_beside, Database};
use crate::{ParseError, SourceFile};

/// The most tags, and bytes of data, RPM itself takes in a header.
const MOST_TAGS: usize = 0xFFFF;
const MOST_DATA: usize = 0x0FFF_FFFF;

struct Header<'a> {
    /// What each tag is: the kind of its values, where they start in the
    /// data, and how many there are.
    tags: BTreeMap<u32, (u32, usize, usize)>,
    data: &'a [u8],
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

impl<'a> Header<'a> {
    fn read(blob: &'a [u8]) -> Result<Self, String> {
        let short = || "the package's header is cut short".to_string();
        let count = be32(blob, 0).ok_or_else(short)? as usize;
        let size = be32(blob, 4).ok_or_else(short)? as usize;
        if count > MOST_TAGS || size > MOST_DATA {
            return Err("the package's header is not one RPM would write".into());
        }
        let start = 8 + count * 16;
        let data = blob.get(start..start + size).ok_or_else(short)?;
        let mut tags = BTreeMap::new();
        for index in 0..count {
            let at = 8 + index * 16;
            let part = |n: usize| be32(blob, at + n * 4).unwrap_or_default();
            // A tag added as the package was installed can repeat one of
            // the package's own, with the same value.
            tags.entry(part(0))
                .or_insert((part(1), part(2) as usize, part(3) as usize));
        }
        Ok(Header { tags, data })
    }

    fn numbers(&self, tag: u32) -> Vec<u64> {
        let Some(&(kind, start, count)) = self.tags.get(&tag) else {
            return Vec::new();
        };
        let width = match kind {
            1 | 2 => 1,
            3 => 2,
            4 => 4,
            5 => 8,
            _ => return Vec::new(),
        };
        let bytes = self.data.get(start..).unwrap_or_default();
        bytes
            .chunks_exact(width)
            .take(count)
            .map(|value| value.iter().fold(0, |sum, b| sum << 8 | u64::from(*b)))
            .collect()
    }

    fn number(&self, tag: u32) -> Option<u64> {
        self.numbers(tag).first().copied()
    }

    fn texts(&self, tag: u32) -> Vec<String> {
        let Some(&(kind, start, count)) = self.tags.get(&tag) else {
            return Vec::new();
        };
        if !matches!(kind, 6 | 8 | 9) {
            return Vec::new();
        }
        let bytes = self.data.get(start..).unwrap_or_default();
        bytes
            .split(|b| *b == 0)
            // One text has one value here, its first language's.
            .take(if kind == 6 { 1 } else { count })
            .map(|text| String::from_utf8_lossy(text).into_owned())
            .collect()
    }

    fn text(&self, tag: u32) -> Option<String> {
        self.texts(tag).into_iter().next()
    }

    fn bytes(&self, tag: u32) -> Option<&'a [u8]> {
        match *self.tags.get(&tag)? {
            (7, start, count) => self.data.get(start..start.checked_add(count)?),
            _ => None,
        }
    }

    /// What the package asks of others or gives them, as RPM writes it:
    /// `name >= version`.
    fn relations(&self, [names, flags, versions]: [u32; 3]) -> Option<String> {
        let names = self.texts(names);
        let (flags, versions) = (self.numbers(flags), self.texts(versions));
        let all: Vec<String> = names
            .iter()
            .enumerate()
            .map(|(at, name)| {
                let flag = flags.get(at).copied().unwrap_or_default();
                let mut said = String::new();
                for (bit, sign) in [(2, '<'), (4, '>'), (8, '=')] {
                    if flag & bit != 0 {
                        said.push(sign);
                    }
                }
                match versions.get(at).filter(|version| !version.is_empty()) {
                    Some(version) if !said.is_empty() => format!("{name} {said} {version}"),
                    _ => name.clone(),
                }
            })
            .collect();
        (!all.is_empty()).then(|| all.join(", "))
    }
}

/// `epoch:version-release`, with no epoch where the package has none.
pub(crate) fn full_version(epoch: Option<u64>, version: &str, release: &str) -> String {
    match epoch {
        Some(epoch) => format!("{epoch}:{version}-{release}"),
        None => format!("{version}-{release}"),
    }
}

/// What an OpenPGP signature says of itself: the key's id and when it was
/// made, in seconds. The signature is not checked.
fn signature(packet: &[u8]) -> Option<(Option<String>, Option<u64>)> {
    let first = *packet.first()?;
    // The packet's length, in the old form or the new.
    let (kind, body) = if first & 0x40 == 0 {
        let skip = match first & 3 {
            0 => 2,
            1 => 3,
            2 => 5,
            _ => 1,
        };
        (first >> 2 & 0xF, packet.get(skip..)?)
    } else {
        let skip = match *packet.get(1)? {
            0..=191 => 2,
            192..=223 => 3,
            _ => 6,
        };
        (first & 0x3F, packet.get(skip..)?)
    };
    if kind != 2 {
        return None;
    }
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    match *body.first()? {
        // Version 3 has both at fixed places.
        3 => Some((body.get(7..15).map(hex), be32(body, 3).map(u64::from))),
        4 => {
            let (mut key, mut made) = (None, None);
            let mut rest = body.get(4..)?;
            // What is signed for, then what is not.
            for _ in 0..2 {
                let size = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?) as usize;
                let mut parts = rest.get(2..2 + size)?;
                rest = rest.get(2 + size..)?;
                while let Some(&lead) = parts.first() {
                    let (skip, length): (usize, usize) = match lead {
                        0..=191 => (1, lead as usize),
                        192..=254 => (
                            2,
                            ((lead as usize - 192) << 8) + *parts.get(1)? as usize + 192,
                        ),
                        255 => (5, be32(parts, 1)? as usize),
                    };
                    let part = parts.get(skip..skip.checked_add(length)?)?;
                    parts = &parts[skip + length..];
                    match part.first().map(|kind| kind & 0x7F) {
                        Some(2) => made = made.or(be32(part, 1).map(u64::from)),
                        Some(16) => key = key.or(part.get(1..9).map(hex)),
                        // A fingerprint, which ends with the id.
                        Some(33) if part.len() == 22 => {
                            key = key.or(part.get(14..22).map(hex));
                        }
                        _ => {}
                    }
                }
            }
            Some((key, made))
        }
        _ => Some((None, None)),
    }
}

/// The scripts a package runs: when, the tag of its text, and the tag of
/// the program that runs it.
const SCRIPTS: &[(&str, u32, u32)] = &[
    ("before_install", 1023, 1085),
    ("after_install", 1024, 1086),
    ("before_remove", 1025, 1087),
    ("after_remove", 1026, 1088),
    ("verify", 1079, 1091),
    ("before_transaction", 1151, 1153),
    ("after_transaction", 1152, 1154),
    ("before_remove_transaction", 5104, 5106),
    ("after_remove_transaction", 5105, 5107),
];

fn package(entry: &mut Map<String, Value>, header: &Header<'_>) {
    let mut set = |name: &str, value: Value| {
        entry.insert(name.into(), value);
    };
    let time = |tag| header.number(tag).map(|seconds| seconds * 1000);
    set("package", json!(header.text(1000)));
    if let (Some(version), Some(release)) = (header.text(1001), header.text(1002)) {
        set(
            "version",
            json!(full_version(header.number(1003), &version, &release)),
        );
    }
    set("architecture", json!(header.text(1022)));
    set("source", json!(header.text(1044)));
    set("state", json!("installed"));
    set("maintainer", json!(header.text(1015)));
    set("vendor", json!(header.text(1011)));
    set("license", json!(header.text(1014)));
    set("section", json!(header.text(1016)));
    set("homepage", json!(header.text(1020)));
    set("summary", json!(header.text(1004)));
    set("description", json!(header.text(1005)));
    set("installed_time", json!(time(1008)));
    set("build_time", json!(time(1006)));
    set("build_host", json!(header.text(1007)));
    // RPM counts bytes, dpkg KiB: each field is what its name says.
    set(
        "installed_bytes",
        json!(header.number(5009).or_else(|| header.number(1009))),
    );
    for (name, tags) in [
        ("depends", [1049, 1048, 1050]),
        ("provides", [1047, 1112, 1113]),
        ("conflicts", [1054, 1053, 1055]),
        ("replaces", [1090, 1114, 1115]),
        ("recommends", [5046, 5048, 5047]),
        ("suggests", [5049, 5051, 5050]),
    ] {
        set(name, json!(header.relations(tags)));
    }

    // Signatures: RSA or DSA over the header, then those over the whole
    // package, then the newer list of them, kept in base64.
    let mut signed = None;
    for tag in [268, 267, 262, 259] {
        signed = signed.or_else(|| header.bytes(tag).and_then(signature));
    }
    for text in header.texts(278) {
        signed = signed.or_else(|| crate::timeline::base64(&text).and_then(|b| signature(&b)));
    }
    let (key, made) = signed.clone().unwrap_or_default();
    set("signed", json!(signed.is_some()));
    set("signing_key", json!(key));
    set("signed_time", json!(made.map(|seconds| seconds * 1000)));

    // The files: each its name and the place of its folder in a list.
    let folders = header.texts(1118);
    let names = header.texts(1117);
    let digests = header.texts(1035);
    let flags = header.numbers(1037);
    let algorithm = match header.number(5011) {
        None | Some(1) => "md5",
        Some(2) => "sha1",
        Some(8) => "sha256",
        Some(9) => "sha384",
        Some(10) => "sha512",
        Some(11) => "sha224",
        Some(_) => "digest",
    };
    let mut settings = Vec::new();
    for (at, folder) in header.numbers(1116).into_iter().enumerate() {
        // 1: a settings file; 16: left alone if it was changed.
        let flag = flags.get(at).copied().unwrap_or_default();
        if flag & 1 == 0 {
            continue;
        }
        let folder = folders.get(folder as usize).map_or("", String::as_str);
        let name = names.get(at).map_or("", String::as_str);
        let digest = digests.get(at).filter(|digest| !digest.is_empty());
        let mut file = Map::new();
        file.insert("path".into(), json!(format!("{folder}{name}")));
        file.insert(algorithm.into(), json!(digest));
        file.insert("kept_if_changed".into(), json!(flag & 16 != 0));
        settings.push(Value::Object(file));
    }
    set("file_count", json!(names.len()));
    if !settings.is_empty() {
        set("conffiles", json!(settings));
    }
    let scripts: Vec<Value> = SCRIPTS
        .iter()
        .filter_map(|(when, text, program)| {
            let (text, program) = (header.text(*text), header.texts(*program));
            (text.is_some() || !program.is_empty())
                .then(|| json!({ "when": when, "program": program.join(" "), "text": text }))
        })
        .collect();
    if !scripts.is_empty() {
        set("scripts", json!(scripts));
    }
}

/// An entry for each package of RPM's database: `rpmdb.sqlite`, or one of
/// the files it was kept in before.
/// Each package's header in an RPM database, by its number, from
/// `rpmdb.sqlite` or the older `Packages` and `Packages.db`. The outer
/// error is a source that cannot be opened; the inner, one that cannot be
/// read as a database.
pub(crate) fn each_header(
    sources: &[SourceFile],
    source: &SourceFile,
    give: &mut dyn FnMut(i64, Result<&[u8], String>),
) -> Result<Result<(), String>, ParseError> {
    Ok(if source.original_path.ends_with(".sqlite") {
        open_beside(sources, source)?.and_then(|database| {
            database.rows("Packages", &mut |number, row| {
                let held = row.blob("blob");
                give(
                    number,
                    held.ok_or_else(|| "its row holds no header".to_string()),
                );
                Ok(())
            })
        })
    } else {
        let file = source.open().map_err(|e| ParseError::Io {
            path: source.original_path.clone(),
            source: e,
        })?;
        crate::rpm_files::headers(file, &mut |number, held| {
            give(
                i64::from(number),
                held.as_deref().map_err(|why| why.clone()),
            );
        })
    })
}

/// The keys imported into an RPM database: each `gpg-pubkey` package's
/// description, which is the key in armour, with the package's number.
pub(crate) fn imported_keys(
    sources: &[SourceFile],
    source: &SourceFile,
) -> Result<Result<Vec<(i64, Result<String, String>)>, String>, ParseError> {
    let mut found = Vec::new();
    let read = each_header(
        sources,
        source,
        &mut |number, held| match held.and_then(Header::read) {
            Ok(header) if header.text(1000).as_deref() == Some("gpg-pubkey") => {
                found.push((
                    number,
                    header
                        .text(1005)
                        .ok_or_else(|| "the key's package holds no key".to_string()),
                ));
            }
            Ok(_) => {}
            Err(why) => found.push((number, Err(why))),
        },
    )?;
    Ok(read.map(|()| found))
}

/// A file an RPM package put in place, as its header records it.
#[derive(Debug, Clone)]
pub struct PackagedFile {
    pub package: String,
    pub path: String,
    /// The digest recorded, in lower-case hex; empty for a file with none
    /// (a folder, a link).
    pub digest: String,
    /// RPM's number for the digest's algorithm: 1 MD5, 2 SHA-1, 8
    /// SHA-256, 9 SHA-384, 10 SHA-512.
    pub algorithm: u64,
    /// The file's mode as recorded, with its kind.
    pub mode: u64,
    pub config: bool,
    pub doc: bool,
    pub ghost: bool,
    /// False where the package says the file's content is not to be
    /// checked (`%verify(not md5)`), as for `/etc/passwd`.
    pub verify_digest: bool,
    /// RPM's state for the file: 0 installed; 1 replaced by another
    /// package's; 2 not installed (left out, as documentation can be); 3
    /// shared over the network; 4 of the wrong architecture.
    pub state: u64,
    /// The size, owner and group, time (Unix seconds) and link target
    /// recorded.
    pub size: Option<u64>,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub modified: Option<u64>,
    pub link_target: Option<String>,
}

/// Each file of each package in an RPM database, from its header's
/// lists: the names (folder and base name), digests, modes, flags and
/// states.
pub(crate) fn packaged_files(
    sources: &[SourceFile],
    source: &SourceFile,
) -> Result<Result<Vec<PackagedFile>, String>, ParseError> {
    let mut found = Vec::new();
    let read = each_header(sources, source, &mut |_, held| {
        let Ok(header) = held.and_then(Header::read) else {
            return;
        };
        let Some(package) = header.text(1000) else {
            return;
        };
        if package == "gpg-pubkey" {
            return;
        }
        let label = match (header.text(1001), header.text(1002)) {
            (Some(version), Some(release)) => format!(
                "{package}-{}",
                full_version(header.number(1003), &version, &release)
            ),
            _ => package,
        };
        let (bases, folders, indexes) =
            (header.texts(1117), header.texts(1118), header.numbers(1116));
        let (digests, modes, flags, states) = (
            header.texts(1035),
            header.numbers(1030),
            header.numbers(1037),
            header.numbers(1029),
        );
        let algorithm = header.number(5011).unwrap_or(1);
        let verify = header.numbers(1045);
        let sizes = {
            let long = header.numbers(5008);
            if long.is_empty() {
                header.numbers(1028)
            } else {
                long
            }
        };
        let (owners, groups, times, links) = (
            header.texts(1039),
            header.texts(1040),
            header.numbers(1034),
            header.texts(1036),
        );
        for (n, base) in bases.iter().enumerate() {
            let folder = indexes
                .get(n)
                .and_then(|i| folders.get(*i as usize))
                .map(String::as_str)
                .unwrap_or("");
            let flag = flags.get(n).copied().unwrap_or(0);
            found.push(PackagedFile {
                package: label.clone(),
                path: format!("{folder}{base}"),
                digest: digests.get(n).cloned().unwrap_or_default(),
                algorithm,
                mode: modes.get(n).copied().unwrap_or(0),
                config: flag & 1 != 0,
                doc: flag & 2 != 0,
                ghost: flag & 64 != 0,
                // RPMVERIFY_FILEDIGEST; with no flags recorded, all are
                // checked.
                verify_digest: verify.get(n).is_none_or(|flags| flags & 1 != 0),
                state: states.get(n).copied().unwrap_or(0),
                size: sizes.get(n).copied(),
                owner: owners.get(n).cloned(),
                group: groups.get(n).cloned(),
                modified: times.get(n).copied(),
                link_target: links.get(n).filter(|l| !l.is_empty()).cloned(),
            });
        }
    })?;
    Ok(read.map(|()| found))
}

pub(crate) fn packages(
    sources: &[SourceFile],
    source: &SourceFile,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    let start = || {
        let mut entry = begin(source, PACKAGE_FIELDS);
        entry.insert("database".into(), json!("rpm"));
        entry
    };
    let mut give = |number: i64, held: Result<&[u8], String>| {
        let mut entry = start();
        match held.and_then(Header::read) {
            Ok(header) => package(&mut entry, &header),
            Err(why) => {
                entry.insert("error".into(), json!(format!("package {number}: {why}")));
            }
        }
        entries.push(Value::Object(entry));
    };
    if let Err(why) = each_header(sources, source, &mut give)? {
        let mut entry = start();
        entry.insert("error".into(), json!(why));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

// -------------------------------------------------------- dnf's history

fn named(number: i64, names: &[&str]) -> String {
    usize::try_from(number)
        .ok()
        .and_then(|at| names.get(at))
        .map_or_else(|| number.to_string(), |name| name.to_string())
}

const ACTIONS: &[&str] = &[
    "unknown",
    "install",
    "downgrade",
    "downgraded",
    "obsolete",
    "obsoleted",
    "upgrade",
    "upgraded",
    "remove",
    "reinstall",
    "reinstalled",
    "reason_change",
];
const REASONS: &[&str] = &[
    "unknown",
    "dependency",
    "user",
    "clean",
    "weak_dependency",
    "group",
];
const STATES: &[&str] = &["unknown", "done", "error"];

struct Item {
    number: i64,
    transaction: i64,
    item: i64,
    repository: Option<i64>,
    action: String,
    reason: String,
    state: String,
}

/// The names dnf 5 keeps for its numbers, in a table of their own.
fn names(database: &Database, table: &str) -> Result<BTreeMap<i64, String>, String> {
    let mut names = BTreeMap::new();
    if database.has_table(table) {
        database.rows(table, &mut |number, row| {
            if let Some(name) = row.text("name") {
                names.insert(row.integer("id").unwrap_or(number), name);
            }
            Ok(())
        })?;
    }
    Ok(names)
}

/// What a number stands for, as dnf 5 names it (`Reason Change`, given as
/// `reason_change`).
fn worded(number: i64, names: &BTreeMap<i64, String>) -> String {
    names.get(&number).map_or_else(
        || number.to_string(),
        |name| name.to_lowercase().replace(' ', "_"),
    )
}

struct Thing {
    name: Option<String>,
    version: Option<String>,
    architecture: Option<String>,
}

/// An entry for each package of each of dnf's transactions, from
/// `/var/lib/dnf/history.sqlite` or dnf 5's `transaction_history.sqlite`,
/// and one for each transaction that changed no package or that dnf kept
/// the output of.
pub(crate) fn history(
    sources: &[SourceFile],
    source: &SourceFile,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    let five = source.original_path.ends_with("transaction_history.sqlite");
    let log = if five { "dnf5_history" } else { "dnf_history" };
    let read = open_beside(sources, source)?.and_then(|database| {
        let actions = names(&database, "trans_item_action")?;
        let reasons = names(&database, "trans_item_reason")?;
        let item_states = names(&database, "trans_item_state")?;
        let states = names(&database, "trans_state")?;
        let packages = names(&database, "pkg_name")?;
        let architectures = names(&database, "arch")?;
        let mut items: BTreeMap<i64, Vec<Item>> = BTreeMap::new();
        database.rows("trans_item", &mut |number, row| {
            let get = |name: &str| row.integer(name);
            let transaction = get("trans_id").unwrap_or_default();
            let word = |old: &str, new: &str, known: &[&str], kept: &BTreeMap<i64, String>| {
                if five {
                    worded(get(new).unwrap_or_default(), kept)
                } else {
                    named(get(old).unwrap_or_default(), known)
                }
            };
            items.entry(transaction).or_default().push(Item {
                number: get("id").unwrap_or(number),
                transaction,
                item: get("item_id").unwrap_or_default(),
                repository: get("repo_id"),
                action: word("action", "action_id", ACTIONS, &actions),
                reason: word("reason", "reason_id", REASONS, &reasons),
                state: word("state", "state_id", STATES, &item_states),
            });
            Ok(())
        })?;
        let mut things: BTreeMap<i64, Thing> = BTreeMap::new();
        database.rows("rpm", &mut |number, row| {
            // An epoch of 0 stands for none.
            let epoch = row.integer("epoch").filter(|epoch| *epoch > 0);
            let part = |name: &str| row.text(name).unwrap_or_default();
            things.insert(
                row.integer("item_id").unwrap_or(number),
                Thing {
                    name: row
                        .text("name")
                        .or_else(|| packages.get(&row.integer("name_id")?).cloned()),
                    version: Some(full_version(
                        epoch.map(|epoch| epoch as u64),
                        &part("version"),
                        &part("release"),
                    )),
                    architecture: row
                        .text("arch")
                        .or_else(|| architectures.get(&row.integer("arch_id")?).cloned()),
                },
            );
            Ok(())
        })?;
        // Groups and environments of packages, which `@` marks.
        for (table, id) in [
            ("comps_group", "groupid"),
            ("comps_environment", "environmentid"),
        ] {
            if database.has_table(table) {
                database.rows(table, &mut |number, row| {
                    things.insert(
                        row.integer("item_id").unwrap_or(number),
                        Thing {
                            name: row.text(id).map(|id| format!("@{id}")),
                            version: None,
                            architecture: None,
                        },
                    );
                    Ok(())
                })?;
            }
        }
        let mut repositories = BTreeMap::new();
        database.rows("repo", &mut |number, row| {
            repositories.insert(row.integer("id").unwrap_or(number), row.text("repoid"));
            Ok(())
        })?;
        let mut replaced: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
        if database.has_table("item_replaced_by") {
            database.rows("item_replaced_by", &mut |_, row| {
                if let (Some(old), Some(new)) = (
                    row.integer("trans_item_id"),
                    row.integer("by_trans_item_id"),
                ) {
                    replaced.entry(new).or_default().push(old);
                }
                Ok(())
            })?;
        }
        // dnf 5 has a table for this too, and was seen to leave it empty.
        // What took the place of what is then told by the name: a package
        // put in place of one the same transaction replaced.
        if five && replaced.is_empty() {
            for changes in items.values() {
                for new in changes {
                    if !matches!(new.action.as_str(), "upgrade" | "downgrade" | "reinstall") {
                        continue;
                    }
                    let Some(thing) = things.get(&new.item) else {
                        continue;
                    };
                    let same: Vec<(&Item, &Thing)> = changes
                        .iter()
                        .filter(|old| old.action == "replaced")
                        .filter_map(|old| Some((old, things.get(&old.item)?)))
                        .filter(|(_, old)| old.name.is_some() && old.name == thing.name)
                        .collect();
                    let alike = |old: &Thing| old.architecture == thing.architecture;
                    let any_alike = same.iter().any(|(_, old)| alike(old));
                    let olds = same
                        .iter()
                        .filter(|(_, old)| alike(old) || !any_alike)
                        .map(|(old, _)| old.number)
                        .collect();
                    replaced.insert(new.number, olds);
                }
            }
        }
        let mut output: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        if database.has_table("console_output") {
            database.rows("console_output", &mut |_, row| {
                let transaction = row.integer("trans_id").unwrap_or_default();
                output
                    .entry(transaction)
                    .or_default()
                    .push(row.text("line").unwrap_or_default());
                Ok(())
            })?;
        }
        let by_number: BTreeMap<i64, i64> = items
            .values()
            .flatten()
            .map(|item| (item.number, item.item))
            .collect();

        let change = |mut entry: Map<String, Value>, item: &Item| {
            let thing = things.get(&item.item);
            let name = thing.and_then(|thing| thing.name.clone());
            let version = thing.and_then(|thing| thing.version.clone());
            // The version of the same package that this one took the
            // place of.
            let before: Vec<String> = replaced
                .get(&item.number)
                .into_iter()
                .flatten()
                .filter_map(|old| things.get(by_number.get(old)?))
                .filter(|old| old.name == name)
                .filter_map(|old| old.version.clone())
                .collect();
            // What is taken away is the old version.
            let gone = matches!(
                item.action.as_str(),
                "downgraded" | "obsoleted" | "upgraded" | "remove" | "reinstalled" | "replaced"
            );
            let (old, new) = if gone {
                (version, None)
            } else {
                ((!before.is_empty()).then(|| before.join(", ")), version)
            };
            for (field, value) in [
                ("action", json!(item.action)),
                ("package", json!(name)),
                (
                    "architecture",
                    json!(thing.and_then(|thing| thing.architecture.clone())),
                ),
                ("old_version", json!(old)),
                ("version", json!(new)),
                ("reason", json!(item.reason)),
                (
                    "automatic",
                    json!(matches!(
                        item.reason.as_str(),
                        "dependency" | "weak_dependency"
                    )),
                ),
                ("state", json!(item.state)),
                (
                    "repository",
                    json!(item
                        .repository
                        .and_then(|id| repositories.get(&id).cloned().flatten())),
                ),
            ] {
                entry.insert(field.into(), value);
            }
            if thing.is_none() {
                entry.insert(
                    "error".into(),
                    json!("the history names no package for this change"),
                );
            }
            Value::Object(entry)
        };

        database.rows("trans", &mut |number, row| {
            let id = row.integer("id").unwrap_or(number);
            let seconds = |name: &str| {
                row.integer(name)
                    .filter(|seconds| *seconds > 0)
                    .map(|seconds| seconds.saturating_mul(1000))
            };
            // -1, or the same with no sign, where nobody was signed in.
            let user = row
                .integer("user_id")
                .filter(|user| *user >= 0 && *user != 0xFFFF_FFFF);
            let state = if five {
                row.integer("state_id").map(|state| worded(state, &states))
            } else {
                row.integer("state").map(|state| named(state, STATES))
            };
            let command = row.text(if five { "description" } else { "cmdline" });
            let mut entry = begin(source, LOG_FIELDS);
            for (field, value) in [
                ("log", json!(log)),
                ("transaction", json!(id)),
                ("time", json!(seconds("dt_begin"))),
                ("end_time", json!(seconds("dt_end"))),
                ("command_line", json!(command)),
                ("requested_by", json!(user.map(|user| user.to_string()))),
                ("transaction_state", json!(state)),
                (
                    "comment",
                    json!(row.text("comment").filter(|text| !text.is_empty())),
                ),
            ] {
                entry.insert(field.into(), value);
            }
            let changes = items.remove(&id).unwrap_or_default();
            let said = output.remove(&id);
            if changes.is_empty() || said.is_some() {
                let mut whole = entry.clone();
                whole.insert("output".into(), json!(said.map(|lines| lines.join("\n"))));
                entries.push(Value::Object(whole));
            }
            for item in &changes {
                entries.push(change(entry.clone(), item));
            }
            Ok(())
        })?;
        // Changes whose transaction's own row is gone.
        for item in items.values().flatten() {
            let mut entry = begin(source, LOG_FIELDS);
            entry.insert("log".into(), json!(log));
            entry.insert("transaction".into(), json!(item.transaction));
            entries.push(change(entry, item));
        }
        Ok(())
    });
    if let Err(why) = read {
        let mut entry = begin(source, LOG_FIELDS);
        entry.insert("log".into(), json!(log));
        entry.insert("error".into(), json!(why));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

// ----------------------------------------------------------- dnf's logs

/// What dnf and yum say they did, as they write it, and what it is.
const DONE: &[(&str, &str)] = &[
    ("Installed", "install"),
    ("Upgrade", "upgrade"),
    ("Updated", "upgrade"),
    ("Upgraded", "upgraded"),
    ("Cleanup", "upgraded"),
    ("Downgrade", "downgrade"),
    ("Downgraded", "downgraded"),
    ("Reinstall", "reinstall"),
    ("Reinstalled", "reinstalled"),
    ("Obsoleted", "obsoleted"),
    ("Erase", "remove"),
    ("Erased", "remove"),
    ("Removed", "remove"),
];

/// `name-epoch:version-release.arch` as its three parts. yum puts the
/// epoch before the name.
fn parts_of(label: &str) -> Option<(String, String, String)> {
    let (rest, arch) = label.rsplit_once('.')?;
    let (rest, release) = rest.rsplit_once('-')?;
    let (name, version) = rest.rsplit_once('-')?;
    let (name, epoch) = match name.split_once(':') {
        Some((epoch, name)) if epoch.bytes().all(|b| b.is_ascii_digit()) => {
            (name, format!("{epoch}:"))
        }
        _ => (name, String::new()),
    };
    (!name.is_empty() && !arch.contains(char::is_whitespace)).then(|| {
        (
            name.to_string(),
            format!("{epoch}{version}-{release}"),
            arch.to_string(),
        )
    })
}

/// What a line of `dnf.log`, `dnf.rpm.log` or `yum.log` gives beside its
/// text.
pub(crate) fn log_line(entry: &mut Map<String, Value>, line: &str) {
    let mut said = line;
    let words: Vec<&str> = line.splitn(3, ' ').collect();
    let dated = words.first().and_then(|stamp| {
        let time = stamp.get(10..11).filter(|t| *t == "T")?;
        (!time.is_empty()).then(|| with_zone(stamp))?
    });
    if let Some(time) = dated {
        entry.insert("time".into(), json!(time));
        entry.insert("time_text".into(), json!(words[0]));
        let mut level = words.get(1).copied();
        said = words.get(2).copied().unwrap_or_default();
        // dnf 5 puts its process's number, as `[1234]`, before the level.
        let process = level
            .and_then(|word| word.strip_prefix('[')?.strip_suffix(']'))
            .and_then(|number| number.parse::<u64>().ok());
        if process.is_some() {
            entry.insert("process_id".into(), json!(process));
            let (next, rest) = said.split_once(' ').unwrap_or((said, ""));
            level = Some(next);
            said = rest;
        }
        entry.insert("level".into(), json!(level));
    } else if line.get(6..7) == Some(" ") && line.get(9..10) == Some(":") {
        // yum's `Mar 01 09:30:00`, with no year.
        if let (Some(stamp), Some(rest)) = (line.get(..15), line.get(16..)) {
            entry.insert("time_text".into(), json!(stamp));
            said = rest;
        }
    }
    let Some((did, label)) = said.trim().split_once(": ") else {
        return;
    };
    let Some((_, action)) = DONE.iter().find(|(word, _)| *word == did) else {
        return;
    };
    let Some((name, version, arch)) = parts_of(label.trim()) else {
        return;
    };
    let gone = matches!(
        *action,
        "upgraded" | "downgraded" | "reinstalled" | "obsoleted" | "remove"
    );
    entry.insert("action".into(), json!(action));
    entry.insert("package".into(), json!(name));
    entry.insert("architecture".into(), json!(arch));
    let field = if gone { "old_version" } else { "version" };
    entry.insert(field.into(), json!(version));
}

/// `2024-03-01T09:30:00+0100`, to UTC epoch milliseconds. yum and older
/// dnf write `Z`.
fn with_zone(stamp: &str) -> Option<i64> {
    let (clock, zone) = match stamp.get(19..) {
        Some(zone) if zone.starts_with(['+', '-']) => (&stamp[..19], zone),
        Some("Z") => return crate::wer::iso_time(stamp),
        _ => return None,
    };
    let digits = zone[1..].replace(':', "");
    if digits.len() != 4 {
        return None;
    }
    let digits: i64 = digits.parse().ok()?;
    let minutes = digits / 100 * 60 + digits % 100;
    let minutes = if zone.starts_with('-') {
        -minutes
    } else {
        minutes
    };
    Some(crate::wer::iso_time(clock)? - minutes * 60_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux_packages::{InstalledPackages, PackageManagerLogs};
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;
    use crate::Parser;

    /// 2024-03-01 09:30:00 UTC.
    const MARCH: i64 = 1_709_285_400;

    fn t(text: &str) -> V {
        V::Text(text.into())
    }

    enum Tag {
        Numbers(&'static [u32]),
        Text(&'static str),
        Texts(&'static [&'static str]),
        Bytes(Vec<u8>),
    }

    fn header(tags: &[(u32, Tag)]) -> Vec<u8> {
        let (mut index, mut data) = (Vec::new(), Vec::new());
        for (tag, value) in tags {
            while matches!(value, Tag::Numbers(_)) && data.len() % 4 != 0 {
                data.push(0);
            }
            let at = data.len() as u32;
            let (kind, count) = match value {
                Tag::Numbers(numbers) => {
                    numbers.iter().for_each(|n| data.extend(n.to_be_bytes()));
                    (4, numbers.len())
                }
                Tag::Text(text) => {
                    data.extend(text.bytes().chain([0]));
                    (6, 1)
                }
                Tag::Texts(texts) => {
                    for text in *texts {
                        data.extend(text.bytes().chain([0]));
                    }
                    (8, texts.len())
                }
                Tag::Bytes(bytes) => {
                    data.extend(bytes);
                    (7, bytes.len())
                }
            };
            for part in [*tag, kind, at, count as u32] {
                index.extend(part.to_be_bytes());
            }
        }
        let mut out = (tags.len() as u32).to_be_bytes().to_vec();
        out.extend((data.len() as u32).to_be_bytes());
        out.extend(index);
        out.extend(data);
        out
    }

    /// A version 4 signature: made at a time, by a key.
    fn signed() -> Vec<u8> {
        let mut body = vec![4, 0, 1, 8, 0, 6, 5, 2];
        body.extend((MARCH as u32).to_be_bytes());
        body.extend([0, 10, 9, 16, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0]);
        let mut out = vec![0x88, body.len() as u8];
        out.extend(body);
        out
    }

    #[test]
    fn each_package_of_rpms_database_is_an_entry() {
        let example = header(&[
            (268, Tag::Bytes(signed())),
            (1000, Tag::Text("example")),
            (1001, Tag::Text("2.0")),
            (1002, Tag::Text("1.el10")),
            (1003, Tag::Numbers(&[1])),
            (1008, Tag::Numbers(&[MARCH as u32])),
            (1009, Tag::Numbers(&[2048])),
            (1022, Tag::Text("x86_64")),
            (1024, Tag::Text("echo done")),
            (1086, Tag::Texts(&["/bin/sh"])),
            (1035, Tag::Texts(&["", "00ff"])),
            (1037, Tag::Numbers(&[0, 17])),
            (1048, Tag::Numbers(&[12, 0])),
            (1049, Tag::Texts(&["libexample", "/bin/sh"])),
            (1050, Tag::Texts(&["1.0", ""])),
            (1116, Tag::Numbers(&[0, 1])),
            (1117, Tag::Texts(&["example", "example.conf"])),
            (1118, Tag::Texts(&["/usr/bin/", "/etc/"])),
            (5011, Tag::Numbers(&[8])),
        ]);
        let plain = header(&[
            (1000, Tag::Text("plain")),
            (1001, Tag::Text("1")),
            (1002, Tag::Text("1")),
        ]);
        let file = database(&[(
            "Packages",
            "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)",
            vec![
                (1, vec![V::Null, V::Blob(example.clone())]),
                (2, vec![V::Null, V::Blob(plain)]),
                (3, vec![V::Null, V::Blob(example[..40].to_vec())]),
            ],
        )]);
        let entries = InstalledPackages
            .parse(&[
                SourceFile::from_bytes("/var/lib/rpm/rpmdb.sqlite", file),
                SourceFile::from_bytes("/var/lib/rpm/rpmdb.sqlite-wal", Vec::new()),
            ])
            .unwrap();
        crate::assert_declared_fields("installed_packages", PACKAGE_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let first = &entries[0];
        assert_eq!(first["database"], "rpm");
        assert_eq!(first["package"], "example");
        assert_eq!(first["version"], "1:2.0-1.el10");
        assert_eq!(first["installed_time"], MARCH * 1000);
        assert_eq!(first["installed_bytes"], 2048);
        assert_eq!(first["depends"], "libexample >= 1.0, /bin/sh");
        assert_eq!(first["signed"], true);
        assert_eq!(first["signing_key"], "0102030405060708");
        assert_eq!(first["signed_time"], MARCH * 1000);
        assert_eq!(first["file_count"], 2);
        assert_eq!(
            first["conffiles"],
            json!([{"path": "/etc/example.conf", "sha256": "00ff", "kept_if_changed": true}])
        );
        assert_eq!(
            first["scripts"],
            json!([{"when": "after_install", "program": "/bin/sh", "text": "echo done"}])
        );
        assert_eq!(entries[1]["version"], "1-1");
        assert_eq!(entries[1]["signed"], false);
        assert!(entries[2]["error"]
            .as_str()
            .unwrap()
            .contains("package 3: the package's header is cut short"));
    }

    #[test]
    fn the_older_forms_of_rpms_database_give_the_same_entries() {
        let named = |name| {
            header(&[
                (1000, Tag::Text(name)),
                (1001, Tag::Text("1")),
                (1002, Tag::Text("2.el8")),
            ])
        };
        let held = [named("example"), vec![0; 3], named("other")];
        for (name, file) in [
            ("Packages", crate::rpm_files::tests::berkeley(&held, false)),
            ("Packages.db", crate::rpm_files::tests::ndb_file(&held)),
        ] {
            let path = format!("/var/lib/rpm/{name}");
            let entries = InstalledPackages
                .parse(&[SourceFile::from_bytes(path, file)])
                .unwrap();
            crate::assert_declared_fields("installed_packages", PACKAGE_FIELDS, &entries);
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[0]["database"], "rpm");
            assert_eq!(entries[0]["package"], "example");
            assert_eq!(entries[0]["version"], "1-2.el8");
            let why = entries[1]["error"].as_str().unwrap();
            assert!(why.contains("package 2: the package's header is cut short"));
            assert_eq!(entries[2]["package"], "other");
        }
    }

    #[test]
    fn dnf_5s_history_gives_each_package_by_the_names_it_keeps() {
        let i = V::Integer;
        let named = |names: &[&str]| -> Vec<(i64, Vec<V>)> {
            (1..)
                .zip(names)
                .map(|(id, name)| (id, vec![V::Null, t(name)]))
                .collect()
        };
        let file = database(&[
            ("trans_state", "CREATE TABLE trans_state(id INTEGER PRIMARY KEY, name TEXT)", named(&["Started", "Ok", "Error"])),
            ("trans_item_state", "CREATE TABLE trans_item_state(id INTEGER PRIMARY KEY, name TEXT)", named(&["Started", "Ok", "Error"])),
            ("trans_item_action", "CREATE TABLE trans_item_action(id INTEGER PRIMARY KEY, name TEXT)", named(&["Install", "Upgrade", "Downgrade", "Reinstall", "Remove", "Replaced", "Reason Change"])),
            ("trans_item_reason", "CREATE TABLE trans_item_reason(id INTEGER PRIMARY KEY, name TEXT)", named(&["Dependency", "User", "Clean", "Weak Dependency"])),
            ("pkg_name", "CREATE TABLE pkg_name(id INTEGER PRIMARY KEY, name TEXT)", named(&["example", "old-example"])),
            ("arch", "CREATE TABLE arch(id INTEGER PRIMARY KEY, name TEXT)", named(&["noarch", "x86_64"])),
            ("repo", "CREATE TABLE repo(id INTEGER PRIMARY KEY, repoid TEXT)", vec![(1, vec![V::Null, t("updates")])]),
            ("trans", "CREATE TABLE trans(id INTEGER PRIMARY KEY, dt_begin INTEGER, dt_end INTEGER, user_id INTEGER, description TEXT, comment TEXT, state_id INTEGER)", vec![
                (1, vec![V::Null, i(MARCH), i(MARCH + 5), i(1000), t("dnf upgrade example"), t(""), i(2)]),
                (2, vec![V::Null, i(MARCH + 60), V::Null, i(1000), t("dnf mark dependency example"), t("by hand"), i(3)]),
            ]),
            ("trans_item", "CREATE TABLE trans_item(id INTEGER PRIMARY KEY, trans_id INTEGER, item_id INTEGER, repo_id INTEGER, action_id INTEGER, reason_id INTEGER, state_id INTEGER)", vec![
                (1, vec![V::Null, i(1), i(2), i(1), i(2), i(2), i(1)]),
                (2, vec![V::Null, i(1), i(1), i(1), i(6), i(2), i(1)]),
                (3, vec![V::Null, i(1), i(3), i(1), i(6), i(4), i(1)]),
                (4, vec![V::Null, i(2), i(2), i(1), i(7), i(1), i(9)]),
            ]),
            ("rpm", "CREATE TABLE rpm(item_id INTEGER, name_id INTEGER, epoch INTEGER, version TEXT, release TEXT, arch_id INTEGER)", vec![
                (1, vec![i(1), i(1), i(0), t("1.0"), t("1"), i(2)]),
                (2, vec![i(2), i(1), i(0), t("1.1"), t("1"), i(2)]),
                (3, vec![i(3), i(2), i(3), t("0.9"), t("1"), i(1)]),
            ]),
        ]);
        let entries = PackageManagerLogs
            .parse(&[
                SourceFile::from_bytes(
                    "/usr/lib/sysimage/libdnf5/transaction_history.sqlite",
                    file,
                ),
                SourceFile::from_bytes(
                    "/var/log/dnf5.log",
                    b"2024-03-01T09:30:00+0000 [42] INFO DNF5 finished\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("package_manager_logs", LOG_FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0]["log"], "dnf5_history");
        assert_eq!(entries[0]["command_line"], "dnf upgrade example");
        assert_eq!(entries[0]["transaction_state"], "ok");
        assert_eq!(entries[0]["state"], "started");
        assert_eq!(entries[0]["action"], "upgrade");
        assert_eq!(entries[0]["package"], "example");
        assert_eq!(entries[0]["architecture"], "x86_64");
        assert_eq!(entries[0]["old_version"], "1.0-1");
        assert_eq!(entries[0]["version"], "1.1-1");
        assert_eq!(entries[0]["repository"], "updates");
        assert_eq!(entries[1]["action"], "replaced");
        assert_eq!(entries[1]["old_version"], "1.0-1");
        assert_eq!(entries[1]["version"], Value::Null);
        assert_eq!(entries[2]["package"], "old-example");
        assert_eq!(entries[2]["old_version"], "3:0.9-1");
        assert_eq!(entries[2]["automatic"], true);
        assert_eq!(entries[3]["action"], "reason_change");
        assert_eq!(entries[3]["comment"], "by hand");
        assert_eq!(entries[3]["transaction_state"], "error");
        // A number the database has no name for.
        assert_eq!(entries[3]["state"], "9");
        assert_eq!(entries[4]["log"], "dnf5");
        assert_eq!(entries[4]["time"], MARCH * 1000);
        assert_eq!(entries[4]["process_id"], 42);
        assert_eq!(entries[4]["level"], "INFO");
    }

    #[test]
    fn dnfs_history_gives_each_package_of_each_transaction() {
        let i = V::Integer;
        let file = database(&[
            ("trans", "CREATE TABLE trans(id INTEGER PRIMARY KEY, dt_begin INTEGER, dt_end INTEGER, user_id INTEGER, cmdline TEXT, state INTEGER, comment TEXT)", vec![
                (1, vec![V::Null, i(MARCH), i(MARCH + 5), i(1000), t("install example"), i(1), t("")]),
                (2, vec![V::Null, i(MARCH + 60), V::Null, i(0xFFFF_FFFF), t("upgrade"), i(2), t("by hand")]),
            ]),
            ("trans_item", "CREATE TABLE trans_item(id INTEGER PRIMARY KEY, trans_id INTEGER, item_id INTEGER, repo_id INTEGER, action INTEGER, reason INTEGER, state INTEGER)", vec![
                (1, vec![V::Null, i(1), i(1), i(1), i(1), i(2), i(1)]),
                (2, vec![V::Null, i(1), i(3), i(1), i(1), i(1), i(1)]),
                (3, vec![V::Null, i(3), i(2), i(1), i(6), i(2), i(1)]),
                (4, vec![V::Null, i(3), i(1), i(1), i(7), i(2), i(1)]),
            ]),
            ("rpm", "CREATE TABLE rpm(item_id INTEGER, name TEXT, epoch INTEGER, version TEXT, release TEXT, arch TEXT)", vec![
                (1, vec![i(1), t("example"), i(0), t("1.0"), t("1"), t("x86_64")]),
                (2, vec![i(2), t("example"), i(1), t("1.1"), t("1"), t("x86_64")]),
                (3, vec![i(3), t("libexample"), i(0), t("1.0"), t("1"), t("x86_64")]),
            ]),
            ("repo", "CREATE TABLE repo(id INTEGER PRIMARY KEY, repoid TEXT)", vec![(1, vec![V::Null, t("baseos")])]),
            ("item_replaced_by", "CREATE TABLE item_replaced_by(trans_item_id INTEGER, by_trans_item_id INTEGER)", vec![(1, vec![i(4), i(3)])]),
            ("console_output", "CREATE TABLE console_output(id INTEGER PRIMARY KEY, trans_id INTEGER, file_descriptor INTEGER, line TEXT)", vec![(1, vec![V::Null, i(2), i(2), t("it failed")])]),
        ]);
        let entries = PackageManagerLogs
            .parse(&[SourceFile::from_bytes("/var/lib/dnf/history.sqlite", file)])
            .unwrap();
        crate::assert_declared_fields("package_manager_logs", LOG_FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0]["package"], "example");
        assert_eq!(entries[0]["time"], MARCH * 1000);
        assert_eq!(entries[0]["end_time"], (MARCH + 5) * 1000);
        assert_eq!(entries[0]["requested_by"], "1000");
        assert_eq!(entries[0]["reason"], "user");
        assert_eq!(entries[0]["repository"], "baseos");
        assert_eq!(entries[1]["automatic"], true);
        assert_eq!(entries[2]["output"], "it failed");
        assert_eq!(entries[2]["transaction_state"], "error");
        assert_eq!(entries[2]["requested_by"], Value::Null);
        assert_eq!(entries[2]["comment"], "by hand");
        // Their transaction's row is gone: they are still given.
        assert_eq!(entries[3]["transaction"], 3);
        assert_eq!(entries[3]["action"], "upgrade");
        assert_eq!(entries[3]["old_version"], "1.0-1");
        assert_eq!(entries[3]["version"], "1:1.1-1");
        assert_eq!(entries[4]["action"], "upgraded");
        assert_eq!(entries[4]["old_version"], "1.0-1");
        assert_eq!(entries[4]["version"], Value::Null);
    }

    #[test]
    fn a_log_line_says_what_was_done_to_which_package() {
        let log = "2024-03-01T10:30:00+0100 SUBDEBUG Installed: lib-ex-1:2.0-1.el10.x86_64\n\
            2024-03-01T09:30:00Z SUBDEBUG Erase: gone-1.0-2.noarch\n\
            2024-03-01T09:30:00+0000 INFO --- logging initialized ---\n\
            Created symlink, with no time\n";
        let entries = PackageManagerLogs
            .parse(&[
                SourceFile::from_bytes("/var/log/dnf.rpm.log", log.as_bytes().to_vec()),
                SourceFile::from_bytes(
                    "/var/log/yum.log",
                    b"Mar 01 09:30:00 Installed: 1:x-1.0-1.x86_64\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("package_manager_logs", LOG_FIELDS, &entries);
        assert_eq!(entries[0]["log"], "dnf_rpm");
        assert_eq!(entries[0]["time"], MARCH * 1000);
        assert_eq!(entries[0]["package"], "lib-ex");
        assert_eq!(entries[0]["version"], "1:2.0-1.el10");
        assert_eq!(entries[1]["time"], MARCH * 1000);
        assert_eq!(entries[1]["action"], "remove");
        assert_eq!(entries[1]["old_version"], "1.0-2");
        assert_eq!(entries[2]["level"], "INFO");
        assert_eq!(entries[2]["action"], Value::Null);
        assert_eq!(entries[3]["time"], Value::Null);
        assert_eq!(entries[4]["time_text"], "Mar 01 09:30:00");
        assert_eq!(entries[4]["package"], "x");
        assert_eq!(entries[4]["version"], "1:1.0-1");
    }
}
