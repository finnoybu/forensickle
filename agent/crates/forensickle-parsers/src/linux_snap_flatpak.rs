//! Programs installed outside the system's own packages: snaps and
//! Flatpak applications. Neither is in dpkg's or RPM's database, so a
//! list of installed packages made from those alone misses them.
//!
//! `snap_packages`, from snapd's state, `/var/lib/snapd/state.json`: one
//! entry for each revision of each snap the machine holds. snapd keeps
//! the revision before the current one, so there are often two.
//!   snap            the snap's name
//!   revision        the revision: a number from the store, or `x1`
//!                   and up for one installed from a file
//!   current         whether this is the revision in use
//!   active          whether the snap is switched on at all
//!   version         the version the snap gives itself, from the
//!                   `meta/snap.yaml` of that revision where it is
//!                   mounted
//!   snap_id         the store's id for the snap; none for one
//!                   installed from a file
//!   type            `app`, `base`, `snapd`, `os`, `gadget`, `kernel`
//!   channel         the channel the snap follows for updates
//!   revision_channel
//!                   the channel this revision came from
//!   confinement     `strict`, `classic` (not confined: it sees the
//!                   whole machine), `devmode` or `jailmode`
//!   base            the base snap it runs on
//!   last_refresh    UTC epoch ms: when the snap was last installed
//!                   or updated
//!   title, summary  the store's words for it
//!   details         the store's links for it, and whether it was
//!                   installed in try mode
//!
//! `snap_changes`, from the same file: one entry for each change snapd
//! still remembers (an install, a removal, an update it made by itself):
//!   change_id       snapd's number for the change
//!   kind            `install-snap`, `remove-snap`, `refresh-snap`,
//!                   `auto-refresh`, `revert-snap`, `seed`...
//!   summary         the change in snapd's words
//!   status          `Done`, `Error`, `Undone`, `Doing`, `Hold`..., as
//!                   `snap changes` shows it: worked out from the
//!                   change's tasks where the change does not say
//!   spawned, ready  UTC epoch ms: when the change was asked for and
//!                   when it ended
//!   snaps           the snaps the change names
//!   task_count      how many tasks the change was made of
//!   packages        each snap revision the change fetched: its name,
//!                   revision, version, channel, size, the address it
//!                   was downloaded from and its SHA3-384
//!   log             what the tasks logged, each line after the task
//!                   it is from: where an error is explained
//!
//! `flatpak_packages`, from the Flatpak installation of the machine
//! (`/var/lib/flatpak`) and of each person (`~/.local/share/flatpak`):
//!   record          `app` or `runtime` (something installed),
//!                   `remote` (a source set up to install from) or
//!                   `override` (permissions changed on this machine)
//!   installation    `system` or `user`
//!   application     the id of what is installed or overridden
//!   arch, branch, commit
//!                   which build of it
//!   origin          the remote it was installed from; for a remote,
//!                   its name
//!   installed       UTC epoch ms: when this build was put in place
//!   runtime, sdk, command
//!                   what an app runs on and what it starts
//!   permissions     what the app is let reach, as its own metadata
//!                   asks or as an override changes it: `shared`,
//!                   `sockets`, `devices`, `filesystems`, and the
//!                   names it may use on the session and system bus
//!   url, title      a remote's address and name
//!   details         what else a remote's settings say, and the
//!                   languages a partial install holds, where the
//!                   build's folder says so
//!
//! All three end with `error`: what could not be read.

use std::collections::{BTreeMap, HashMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::ai_tools::written_time;
use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed, text_of};
use crate::{ParseError, Parser, SourceFile};

const FILE: [&str; 9] = [
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
];

const SNAP_FIELDS: &[&str] = &[
    FILE[0],
    FILE[1],
    FILE[2],
    FILE[3],
    FILE[4],
    FILE[5],
    FILE[6],
    FILE[7],
    FILE[8],
    "snap",
    "revision",
    "current",
    "active",
    "version",
    "snap_id",
    "type",
    "channel",
    "revision_channel",
    "confinement",
    "base",
    "last_refresh",
    "title",
    "summary",
    "details",
    "error",
];

const CHANGE_FIELDS: &[&str] = &[
    FILE[0],
    FILE[1],
    FILE[2],
    FILE[3],
    FILE[4],
    FILE[5],
    FILE[6],
    FILE[7],
    FILE[8],
    "change_id",
    "kind",
    "summary",
    "status",
    "spawned",
    "ready",
    "snaps",
    "task_count",
    "packages",
    "log",
    "error",
];

const FLATPAK_FIELDS: &[&str] = &[
    FILE[0],
    FILE[1],
    FILE[2],
    FILE[3],
    FILE[4],
    FILE[5],
    FILE[6],
    FILE[7],
    FILE[8],
    "record",
    "installation",
    "application",
    "arch",
    "branch",
    "commit",
    "origin",
    "installed",
    "runtime",
    "sdk",
    "command",
    "permissions",
    "url",
    "title",
    "details",
    "error",
];

/// snapd's state, read, or why it could not be.
fn state_of(source: &SourceFile) -> Result<Result<Value, String>, ParseError> {
    Ok(match serde_json::from_slice::<Value>(&bytes_of(source)?) {
        Ok(state) if state.is_object() => Ok(state),
        Ok(_) => Err("not read: the file is not snapd's state".into()),
        Err(why) => Err(format!("not read: {why}")),
    })
}

fn is_state(source: &SourceFile) -> bool {
    source.original_path.ends_with("/state.json")
}

fn time(value: &Value) -> Option<i64> {
    value.as_str().and_then(written_time)
}

// ----------------------------------------------------------- snap_packages

pub struct SnapPackages;

impl Parser for SnapPackages {
    fn artifact_id(&self) -> &'static str {
        "snap_packages"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        SNAP_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // The version each mounted revision gives itself, by snap and
        // revision. `current` is a link to one of the others.
        let mut versions: HashMap<(String, String), String> = HashMap::new();
        for source in sources {
            let Some(folder) = source.original_path.strip_suffix("/meta/snap.yaml") else {
                continue;
            };
            let mut parts = folder.rsplit('/');
            let (Some(revision), Some(snap)) = (parts.next(), parts.next()) else {
                continue;
            };
            if revision == "current" {
                continue;
            }
            if let Some(version) = yaml_value(&text_of(source)?, "version") {
                versions.insert((snap.to_string(), revision.to_string()), version);
            }
        }
        let mut entries = Vec::new();
        for source in sources.iter().filter(|source| is_state(source)) {
            let state = match state_of(source)? {
                Ok(state) => state,
                Err(why) => {
                    entries.push(failed(source, SNAP_FIELDS, why));
                    continue;
                }
            };
            let Some(snaps) = state["data"]["snaps"].as_object() else {
                continue;
            };
            for (name, held) in snaps {
                let current = held["current"].as_str();
                let confinement = ["classic", "devmode", "jailmode"]
                    .into_iter()
                    .find(|flag| held[*flag] == true)
                    .unwrap_or("strict");
                for revision in held["sequence"].as_array().into_iter().flatten() {
                    let number = revision["revision"].as_str();
                    let mut entry = begin(source, SNAP_FIELDS);
                    entry.insert("snap".into(), json!(name));
                    entry.insert("revision".into(), json!(number));
                    entry.insert(
                        "current".into(),
                        json!(number.is_some() && number == current),
                    );
                    entry.insert("active".into(), json!(held["active"] == true));
                    entry.insert(
                        "version".into(),
                        json!(number.and_then(|number| {
                            versions.get(&(name.clone(), number.to_string()))
                        })),
                    );
                    entry.insert("snap_id".into(), revision["snap-id"].clone());
                    entry.insert("type".into(), held["type"].clone());
                    entry.insert("channel".into(), held["channel"].clone());
                    entry.insert("revision_channel".into(), revision["channel"].clone());
                    entry.insert("confinement".into(), json!(confinement));
                    entry.insert("base".into(), held["base"].clone());
                    entry.insert(
                        "last_refresh".into(),
                        json!(time(&held["last-refresh-time"])),
                    );
                    entry.insert("title".into(), revision["title"].clone());
                    entry.insert("summary".into(), revision["summary"].clone());
                    let mut details = Map::new();
                    if revision["links"].is_object() {
                        details.insert("links".into(), revision["links"].clone());
                    }
                    if held["try"] == true {
                        details.insert("try_mode".into(), json!(true));
                    }
                    if !details.is_empty() {
                        entry.insert("details".into(), Value::Object(details));
                    }
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

/// A value at the top of a YAML file, by its key: one written on the
/// key's own line, with any quotes around it taken off.
fn yaml_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let value = line.strip_prefix(key)?.strip_prefix(':')?.trim();
        let value = value
            .strip_prefix('\'')
            .and_then(|rest| rest.strip_suffix('\''))
            .or_else(|| {
                value
                    .strip_prefix('"')
                    .and_then(|rest| rest.strip_suffix('"'))
            })
            .unwrap_or(value);
        (!value.is_empty()).then(|| value.to_string())
    })
}

// ------------------------------------------------------------ snap_changes

pub struct SnapChanges;

/// snapd's numbers for where a change or a task stands.
const STATUS: [&str; 11] = [
    "Default", "Hold", "Do", "Doing", "Done", "Abort", "Undo", "Undoing", "Undone", "Error", "Wait",
];

/// Where a change stands, from its tasks: the order snapd itself looks
/// in when a change does not say.
fn status_of(change: &Value, tasks: &[&Value]) -> Option<&'static str> {
    let named = |value: &Value| {
        value
            .as_u64()
            .and_then(|number| STATUS.get(number as usize))
            .copied()
    };
    match named(&change["status"]) {
        Some("Default") | None => {}
        said => return said,
    }
    let held: Vec<&str> = tasks
        .iter()
        .filter_map(|task| named(&task["status"]))
        .collect();
    [
        "Undoing", "Undo", "Abort", "Doing", "Do", "Wait", "Error", "Undone", "Done", "Hold",
    ]
    .into_iter()
    .find(|status| held.contains(status))
}

impl Parser for SnapChanges {
    fn artifact_id(&self) -> &'static str {
        "snap_changes"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        CHANGE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources.iter().filter(|source| is_state(source)) {
            let state = match state_of(source)? {
                Ok(state) => state,
                Err(why) => {
                    entries.push(failed(source, CHANGE_FIELDS, why));
                    continue;
                }
            };
            let Some(changes) = state["changes"].as_object() else {
                continue;
            };
            // In the order snapd numbered them.
            let mut ordered: Vec<(&String, &Value)> = changes.iter().collect();
            ordered.sort_by_key(|(id, _)| (id.parse::<u64>().unwrap_or(u64::MAX), id.as_str()));
            for (id, change) in ordered {
                let tasks: Vec<&Value> = change["task-ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|task| state["tasks"].get(task.as_str()?))
                    .collect();
                let mut entry = begin(source, CHANGE_FIELDS);
                entry.insert("change_id".into(), json!(id));
                entry.insert("kind".into(), change["kind"].clone());
                entry.insert("summary".into(), change["summary"].clone());
                entry.insert("status".into(), json!(status_of(change, &tasks)));
                entry.insert("spawned".into(), json!(time(&change["spawn-time"])));
                entry.insert("ready".into(), json!(time(&change["ready-time"])));
                entry.insert("snaps".into(), change["data"]["snap-names"].clone());
                entry.insert("task_count".into(), json!(tasks.len()));
                // Each revision fetched, once: every task of it says the same.
                let mut packages: BTreeMap<(String, String), Value> = BTreeMap::new();
                let mut log = Vec::new();
                for task in &tasks {
                    let setup = &task["data"]["snap-setup"];
                    let side = &setup["side-info"];
                    if let Some(name) = side["name"].as_str() {
                        let revision = side["revision"].as_str().unwrap_or_default();
                        packages
                            .entry((name.to_string(), revision.to_string()))
                            .or_insert_with(|| {
                                json!({
                                    "name": name,
                                    "revision": side["revision"],
                                    "version": setup["version"],
                                    "channel": setup["channel"],
                                    "type": setup["type"],
                                    "size": setup["download-info"]["size"],
                                    "download_url": setup["download-info"]["download-url"],
                                    "sha3_384": setup["download-info"]["sha3-384"],
                                })
                            });
                    }
                    for line in task["log"].as_array().into_iter().flatten() {
                        if let Some(line) = line.as_str() {
                            let of = task["summary"].as_str().unwrap_or_default();
                            log.push(format!("{of}: {line}"));
                        }
                    }
                }
                if !packages.is_empty() {
                    entry.insert(
                        "packages".into(),
                        Value::Array(packages.into_values().collect()),
                    );
                }
                if !log.is_empty() {
                    entry.insert("log".into(), json!(log));
                }
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

// -------------------------------------------------------- flatpak_packages

pub struct FlatpakPackages;

/// A settings file of sections, each of keys and values.
fn sections(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut found: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            found.push((name.to_string(), Vec::new()));
        } else if let (Some((key, value)), Some((_, keys))) =
            (line.split_once('='), found.last_mut())
        {
            if !line.starts_with('#') {
                keys.push((key.trim().to_string(), value.trim().to_string()));
            }
        }
    }
    found
}

/// What an app is let reach, from the sections of its metadata or of
/// an override that say so. A list is written with `;` between.
fn permissions_of(file: &[(String, Vec<(String, String)>)]) -> Option<Value> {
    let mut held = Map::new();
    for (section, keys) in file {
        match section.as_str() {
            "Context" => {
                for (key, value) in keys {
                    let list: Vec<&str> =
                        value.split(';').filter(|item| !item.is_empty()).collect();
                    held.insert(key.clone(), json!(list));
                }
            }
            "Session Bus Policy" | "System Bus Policy" | "Environment" => {
                let name = section.to_ascii_lowercase().replace(' ', "_");
                let pairs: Map<String, Value> = keys
                    .iter()
                    .map(|(key, value)| (key.clone(), json!(value)))
                    .collect();
                held.insert(name, Value::Object(pairs));
            }
            _ => {}
        }
    }
    (!held.is_empty()).then_some(Value::Object(held))
}

/// Where in a Flatpak installation a file is: the installation, and the
/// path within it.
fn within(path: &str) -> Option<(&'static str, Vec<&str>)> {
    let (before, rest) = path.rsplit_once("/flatpak/")?;
    let installation = if before.ends_with("/.local/share") {
        "user"
    } else {
        "system"
    };
    Some((installation, rest.split('/').collect()))
}

/// The first two texts of a `deploy` file: the remote the build came
/// from, and its commit. The rest of the file is not read.
fn deployed(bytes: &[u8]) -> Option<(String, String)> {
    let mut texts = bytes.splitn(3, |byte| *byte == 0);
    let origin = std::str::from_utf8(texts.next()?).ok()?;
    let commit = std::str::from_utf8(texts.next()?).ok()?;
    let sound = !origin.is_empty()
        && origin.len() < 256
        && commit.len() == 64
        && commit.bytes().all(|byte| byte.is_ascii_hexdigit());
    sound.then(|| (origin.to_string(), commit.to_string()))
}

impl Parser for FlatpakPackages {
    fn artifact_id(&self) -> &'static str {
        "flatpak_packages"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FLATPAK_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // Where each build was installed from, by its folder.
        // That file is written when the build is put in place, so its
        // time is the install's: a build's other files keep no time.
        let mut origins: HashMap<&str, (Option<(String, String)>, Option<i64>)> = HashMap::new();
        for source in sources {
            if let Some(folder) = source.original_path.strip_suffix("/deploy") {
                origins.insert(folder, (deployed(&bytes_of(source)?), source.modified));
            }
        }
        // `active` is a link to the build in use, so the same build can
        // come by its own folder, by the link, or by both: those by
        // their own folder first, and each build once.
        let through_link = |source: &&SourceFile| source.original_path.contains("/active/");
        let ordered = sources
            .iter()
            .filter(|source| !through_link(source))
            .chain(sources.iter().filter(through_link));
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for source in ordered {
            let path = source.original_path.as_str();
            let Some((installation, parts)) = within(path) else {
                continue;
            };
            let new = |record: &str| {
                let mut entry = begin(source, FLATPAK_FIELDS);
                entry.insert("record".into(), json!(record));
                entry.insert("installation".into(), json!(installation));
                entry
            };
            match parts.as_slice() {
                [kind @ ("app" | "runtime"), id, arch, branch, build, "metadata"] => {
                    let folder = path.strip_suffix("/metadata").unwrap_or(path);
                    let beside = origins.get(folder);
                    // A partial install names what it holds after the commit.
                    let (commit, part) = match build.split_once('-') {
                        _ if *build == "active" => (
                            beside.and_then(|(said, _)| {
                                said.as_ref().map(|(_, commit)| commit.as_str())
                            }),
                            None,
                        ),
                        Some((commit, part)) => (Some(commit), Some(part)),
                        None => (Some(*build), None),
                    };
                    let root = path.rsplit_once("/flatpak/").map_or("", |(root, _)| root);
                    let branch_of = format!("{root}/{kind}/{id}/{arch}/{branch}");
                    // Through the link with nothing to say which build it
                    // is: the one in use, which is already given if any is.
                    let again = match commit {
                        Some(commit) => !seen.insert(format!("{branch_of}/{commit}")),
                        None => seen.contains(&branch_of),
                    };
                    seen.insert(branch_of);
                    if again {
                        continue;
                    }
                    let file = sections(&text_of(source)?);
                    let said = |key: &str| {
                        file.iter()
                            .filter(|(section, _)| section == "Application" || section == "Runtime")
                            .flat_map(|(_, keys)| keys)
                            .find(|(name, _)| name == key)
                            .map(|(_, value)| value.clone())
                    };
                    let mut entry = new(kind);
                    entry.insert("application".into(), json!(id));
                    entry.insert("arch".into(), json!(arch));
                    entry.insert("branch".into(), json!(branch));
                    entry.insert("commit".into(), json!(commit));
                    if let Some(part) = part {
                        entry.insert("details".into(), json!({"subpaths": part}));
                    }
                    match beside {
                        Some((Some((origin, _)), installed)) => {
                            entry.insert("origin".into(), json!(origin));
                            entry.insert("installed".into(), json!(installed));
                        }
                        Some((None, _)) => {
                            entry.insert(
                                "error".into(),
                                json!("the file beside this that says where it was installed from could not be read"),
                            );
                        }
                        None => {}
                    }
                    entry.insert("runtime".into(), json!(said("runtime")));
                    entry.insert("sdk".into(), json!(said("sdk")));
                    entry.insert("command".into(), json!(said("command")));
                    entry.insert("permissions".into(), json!(permissions_of(&file)));
                    entries.push(Value::Object(entry));
                }
                ["repo", "config"] => {
                    for (section, keys) in sections(&text_of(source)?) {
                        let Some(name) = section
                            .strip_prefix("remote \"")
                            .and_then(|rest| rest.strip_suffix('"'))
                        else {
                            continue;
                        };
                        let mut entry = new("remote");
                        entry.insert("origin".into(), json!(name));
                        let mut details = Map::new();
                        for (key, value) in keys {
                            match key.as_str() {
                                "url" => entry.insert("url".into(), json!(value)),
                                "xa.title" => entry.insert("title".into(), json!(value)),
                                _ => details.insert(key.clone(), json!(value)),
                            };
                        }
                        if !details.is_empty() {
                            entry.insert("details".into(), Value::Object(details));
                        }
                        entries.push(Value::Object(entry));
                    }
                }
                ["overrides", id] => {
                    let mut entry = new("override");
                    // The file named `global` is for every app.
                    entry.insert("application".into(), json!(id));
                    entry.insert(
                        "permissions".into(),
                        json!(permissions_of(&sections(&text_of(source)?))),
                    );
                    entries.push(Value::Object(entry));
                }
                _ => {}
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, text: &str) -> SourceFile {
        SourceFile::from_bytes(path, text.as_bytes().to_vec())
    }

    fn state() -> String {
        json!({
            "data": {
                "auth": {"users": [{"id": 1, "macaroon": "kept out of the results"}]},
                "snaps": {
                    "editor": {
                        "type": "app",
                        "sequence": [
                            {"name": "editor", "snap-id": "Ab1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV", "revision": "122"},
                            {"name": "editor", "snap-id": "Ab1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV", "revision": "146",
                             "channel": "stable", "title": "Editor", "summary": "An editor",
                             "links": {"website": ["https://editor.example"]}}
                        ],
                        "active": true,
                        "current": "146",
                        "channel": "latest/stable",
                        "classic": true,
                        "last-refresh-time": "2026-03-04T04:10:11.993284461-05:00",
                        "base": "core24"
                    },
                    "tool": {
                        "type": "app",
                        "sequence": [{"name": "tool", "revision": "x1"}],
                        "active": false,
                        "current": "x1",
                        "devmode": true,
                        "try": true
                    }
                }
            },
            "changes": {
                "10": {"id": "10", "kind": "remove-snap", "summary": "Remove \"tool\" snap", "status": 0,
                       "data": {"snap-names": ["tool"]}, "task-ids": ["31", "32"],
                       "spawn-time": "2026-03-04T09:20:00Z", "ready-time": "2026-03-04T09:20:02Z"},
                "9": {"id": "9", "kind": "install-snap", "summary": "Install \"editor\" snap", "status": 0,
                      "data": {"snap-names": ["editor"]}, "task-ids": ["21", "22", "23"],
                      "spawn-time": "2026-03-04T04:10:00.5-05:00", "ready-time": "2026-03-04T04:10:12-05:00"},
                "11": {"id": "11", "kind": "refresh-snap", "summary": "Refresh \"editor\" snap", "status": 1,
                       "task-ids": []}
            },
            "tasks": {
                "21": {"kind": "download-snap", "summary": "Download snap \"editor\" (146)", "status": 4,
                       "data": {"snap-setup": {"channel": "stable", "type": "app", "version": "1.2",
                           "download-info": {"download-url": "https://store.example/editor_146.snap", "size": 20480, "sha3-384": "b07b"},
                           "side-info": {"name": "editor", "revision": "146"}}}},
                "22": {"kind": "mount-snap", "summary": "Mount snap \"editor\" (146)", "status": 4,
                       "data": {"snap-setup": {"channel": "stable", "version": "1.2",
                           "side-info": {"name": "editor", "revision": "146"}}}},
                "23": {"kind": "link-snap", "summary": "Make snap \"editor\" (146) available", "status": 4},
                "31": {"kind": "stop-snap-services", "summary": "Stop snap \"tool\" services", "status": 8},
                "32": {"kind": "unlink-snap", "summary": "Make snap \"tool\" unavailable", "status": 9,
                       "log": ["2026-03-04T09:20:01Z ERROR cannot unlink: busy"]}
            }
        })
        .to_string()
    }

    #[test]
    fn each_revision_of_each_snap() {
        let entries = SnapPackages
            .parse(&[
                file("/var/lib/snapd/state.json", &state()),
                file(
                    "/snap/editor/146/meta/snap.yaml",
                    "name: editor\nversion: '1.2'\nsummary: An editor\napps:\n  editor:\n    version: no\n",
                ),
                file("/snap/editor/current/meta/snap.yaml", "version: wrong\n"),
            ])
            .unwrap();
        assert_eq!(entries.len(), 3, "{entries:#?}");
        let old = &entries[0];
        assert_eq!(old["snap"], "editor");
        assert_eq!(old["revision"], "122");
        assert_eq!(old["current"], false);
        assert_eq!(old["version"], Value::Null);
        let now = &entries[1];
        assert_eq!(now["revision"], "146");
        assert_eq!(now["current"], true);
        assert_eq!(now["active"], true);
        assert_eq!(now["version"], "1.2");
        assert_eq!(now["snap_id"], "Ab1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV");
        assert_eq!(now["channel"], "latest/stable");
        assert_eq!(now["revision_channel"], "stable");
        assert_eq!(now["confinement"], "classic");
        assert_eq!(now["base"], "core24");
        assert_eq!(now["last_refresh"], 1_772_615_411_993_i64);
        assert_eq!(now["title"], "Editor");
        assert_eq!(
            now["details"]["links"]["website"][0],
            "https://editor.example"
        );
        let tried = &entries[2];
        assert_eq!(tried["revision"], "x1");
        assert_eq!(tried["snap_id"], Value::Null);
        assert_eq!(tried["active"], false);
        assert_eq!(tried["confinement"], "devmode");
        assert_eq!(tried["details"]["try_mode"], true);
        // Nothing of who is signed in to the store is given.
        assert!(!serde_json::to_string(&entries)
            .unwrap()
            .contains("kept out"));
    }

    #[test]
    fn each_change_with_what_it_fetched_and_logged() {
        let entries = SnapChanges
            .parse(&[file("/var/lib/snapd/state.json", &state())])
            .unwrap();
        assert_eq!(entries.len(), 3);
        let install = &entries[0];
        assert_eq!(install["change_id"], "9");
        assert_eq!(install["kind"], "install-snap");
        assert_eq!(install["status"], "Done");
        assert_eq!(install["spawned"], 1_772_615_400_500_i64);
        assert_eq!(install["ready"], 1_772_615_412_000_i64);
        assert_eq!(install["snaps"], json!(["editor"]));
        assert_eq!(install["task_count"], 3);
        assert_eq!(install["packages"].as_array().unwrap().len(), 1);
        let fetched = &install["packages"][0];
        assert_eq!(fetched["name"], "editor");
        assert_eq!(fetched["revision"], "146");
        assert_eq!(fetched["version"], "1.2");
        assert_eq!(fetched["size"], 20480);
        assert_eq!(
            fetched["download_url"],
            "https://store.example/editor_146.snap"
        );
        assert_eq!(fetched["sha3_384"], "b07b");
        assert_eq!(install["log"], Value::Null);
        let remove = &entries[1];
        assert_eq!(remove["change_id"], "10");
        assert_eq!(remove["status"], "Error");
        assert_eq!(
            remove["log"],
            json!([
                "Make snap \"tool\" unavailable: 2026-03-04T09:20:01Z ERROR cannot unlink: busy"
            ])
        );
        assert_eq!(remove["packages"], Value::Null);
        // A change that says where it stands is taken at its word.
        assert_eq!(entries[2]["status"], "Hold");
        assert_eq!(entries[2]["spawned"], Value::Null);
        let broken = SnapChanges
            .parse(&[file("/var/lib/snapd/state.json", "{")])
            .unwrap();
        assert!(broken[0]["error"].as_str().unwrap().contains("not read"));
    }

    #[test]
    fn what_flatpak_has_installed_and_from_where() {
        let app = "/var/lib/flatpak/app/org.example.Editor/x86_64/stable";
        let commit = "00516a24d410ad62ed3e955fa5deb5af221ab6b181ed5549103f3670d10d2fca";
        let metadata = "[Application]\nname=org.example.Editor\nruntime=org.example.Platform/x86_64/51\n\
                        sdk=org.example.Sdk/x86_64/51\ncommand=editor\n\n[Context]\nshared=ipc;network;\n\
                        sockets=wayland;\nfilesystems=home;\n\n[Session Bus Policy]\norg.example.Keys=talk\n\n\
                        [Extension org.example.Editor.Locale]\ndirectory=share/runtime/locale\n";
        let mut deploy = format!("flathub\0{commit}\0").into_bytes();
        deploy.extend([0, 0, 0, 0, 0, 0x4d, 0x88, 0]);
        let pack = "/var/lib/flatpak/runtime/org.example.Pack/x86_64/1";
        let locale =
            "/home/ada/.local/share/flatpak/runtime/org.example.Editor.Locale/x86_64/stable";
        let entries = FlatpakPackages
            .parse(&[
                file(&format!("{app}/{commit}/metadata"), metadata),
                SourceFile::from_bytes(format!("{app}/{commit}/deploy"), deploy),
                file(&format!("{app}/active/metadata"), metadata),
                file(&format!("{pack}/active/metadata"), "[Runtime]\nname=org.example.Pack\n"),
                SourceFile::from_bytes(
                    format!("{pack}/active/deploy"),
                    format!("other\0{commit}\0").into_bytes(),
                ),
                file(
                    &format!("{locale}/{commit}-en/metadata"),
                    "[Runtime]\nname=org.example.Editor.Locale\n",
                ),
                SourceFile::from_bytes(format!("{locale}/{commit}-en/deploy"), b"cut".to_vec()),
                file(
                    "/var/lib/flatpak/repo/config",
                    "[core]\nrepo_version=1\n\n[remote \"flathub\"]\nurl=https://flathub.example/repo/\n\
                     xa.title=Flathub\ngpg-verify=true\n",
                ),
                file(
                    "/home/ada/.local/share/flatpak/overrides/org.example.Editor",
                    "[Context]\nsockets=ssh-auth;\nfilesystems=home;!host;\n",
                ),
            ])
            .unwrap();
        assert_eq!(entries.len(), 5, "{entries:#?}");
        // One the collector reached only through the link to it.
        let linked = &entries[4];
        assert_eq!(linked["application"], "org.example.Pack");
        assert_eq!(linked["commit"], commit);
        assert_eq!(linked["origin"], "other");
        let editor = &entries[0];
        assert_eq!(editor["record"], "app");
        assert_eq!(editor["installation"], "system");
        assert_eq!(editor["application"], "org.example.Editor");
        assert_eq!(editor["arch"], "x86_64");
        assert_eq!(editor["branch"], "stable");
        assert_eq!(editor["commit"], commit);
        assert_eq!(editor["origin"], "flathub");
        assert_eq!(editor["runtime"], "org.example.Platform/x86_64/51");
        assert_eq!(editor["command"], "editor");
        assert_eq!(
            editor["permissions"],
            json!({"shared": ["ipc", "network"], "sockets": ["wayland"], "filesystems": ["home"],
                   "session_bus_policy": {"org.example.Keys": "talk"}})
        );
        let part = &entries[1];
        assert_eq!(part["record"], "runtime");
        assert_eq!(part["installation"], "user");
        assert_eq!(part["commit"], commit);
        assert_eq!(part["details"]["subpaths"], "en");
        assert_eq!(part["origin"], Value::Null);
        assert!(part["error"]
            .as_str()
            .unwrap()
            .contains("could not be read"));
        let remote = &entries[2];
        assert_eq!(remote["record"], "remote");
        assert_eq!(remote["origin"], "flathub");
        assert_eq!(remote["url"], "https://flathub.example/repo/");
        assert_eq!(remote["title"], "Flathub");
        assert_eq!(remote["details"]["gpg-verify"], "true");
        let changed = &entries[3];
        assert_eq!(changed["record"], "override");
        assert_eq!(changed["installation"], "user");
        assert_eq!(changed["application"], "org.example.Editor");
        assert_eq!(
            changed["permissions"],
            json!({"sockets": ["ssh-auth"], "filesystems": ["home", "!host"]})
        );
    }
}
