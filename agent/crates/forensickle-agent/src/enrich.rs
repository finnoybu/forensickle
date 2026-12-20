//! Looking up, on the endpoint, the files that parsed entries name.
//!
//! Artifacts such as Shimcache and Amcache record a path and say nothing
//! about the file's contents, or only what they were when Windows looked.
//! While the agent is on the endpoint it can go to each path and record
//! what is there now: whether a file exists, its size, its modified time
//! and its hashes, which is what lets an analyst look the file up elsewhere.
//!
//! What is found describes the file at that path at collection time. It is
//! not necessarily the file the artifact recorded: the file may have been
//! replaced since. `on_disk_unchanged` says whether what the artifact
//! recorded still matches, wherever the artifact recorded enough to tell.
//!
//! This is done here and not in a parser because a parser never touches the
//! endpoint: the same parser reads an uploaded hive on a server, where there
//! is no disk to look at and these fields stay empty.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use forensickle_core::{hash, time};
use forensickle_parsers::{Endpoint, OnDisk};
use serde_json::{json, Value};

/// A SHA-1 Windows records for a file covers only its start once the file
/// is larger than about 31 MiB, so it is compared for smaller files only.
const HASHED_WHOLE_BELOW: u64 = 31_000_000;

/// What was found at one path.
#[derive(Clone)]
struct Found {
    size: u64,
    modified: Option<i64>,
    created: Option<i64>,
    accessed: Option<i64>,
    changed: Option<i64>,
    hashes: Option<hash::FileHashes>,
    /// True if a folder is at the path, not a file. A folder has no size
    /// and no hashes.
    folder: bool,
    /// True if the file was not hashed because it is larger than the
    /// lookup that found it allows.
    too_large: bool,
    /// True if the file's contents are held by a cloud service and not on
    /// the disk: it is described from its directory entry and not read.
    cloud_only: bool,
}

/// What a lookup has to say for the manifest: what went wrong or was left
/// out (`problems`), and how to read what it filled in (`notes`).
#[derive(Debug, Default)]
pub struct Said {
    pub problems: Vec<String>,
    pub notes: Vec<String>,
}

impl Said {
    fn and(&mut self, more: Said) {
        self.problems.extend(more.problems);
        self.notes.extend(more.notes);
    }
}

/// `1 path`, `2 paths`.
fn counted(count: usize, one: &str) -> String {
    format!("{count} {one}{}", if count == 1 { "" } else { "s" })
}

/// Adds to parsed entries what only the endpoint can: the files they name
/// as they are now, whether a service is running, and the words behind a
/// name stored as a reference. Returns what to say of it in the manifest.
pub fn apply(entries: &mut [Value], endpoint: &Endpoint) -> Said {
    let mut notes = Said::default();
    // First, so that a file lookup can use the drive paths this fills in.
    if !endpoint.volume_paths.is_empty() {
        if let Some(volumes) = forensickle_live::volumes() {
            notes.and(drive_paths(entries, endpoint.volume_paths, &volumes));
        }
    }
    // Only this machine's own drives are looked on: a path on any other
    // letter (a network drive, say) would reach another machine.
    let local: Option<Vec<String>> = (!endpoint.files.is_empty())
        .then(forensickle_live::volumes)
        .flatten()
        .map(|volumes| {
            volumes
                .into_iter()
                .map(|v| v.letter.to_ascii_uppercase())
                .collect()
        });
    for spec in endpoint.files {
        let stores = spec.packages.then(Stores::here).flatten();
        notes.and(apply_with(entries, spec, stores.as_ref(), local.as_deref()));
    }
    if !endpoint.texts.is_empty() {
        resolve_texts(entries, endpoint.texts, forensickle_live::indirect_text);
    }
    // After the references are resolved: for a service's name, what the
    // service manager shows is the last word.
    if endpoint.services {
        if let Some(states) = forensickle_live::service_states() {
            notes.and(service_states(entries, states));
        }
    }
    notes
}

/// Fills in whether each service in the control set in use is running.
fn service_states(
    entries: &mut [Value],
    states: Result<HashMap<String, forensickle_live::ServiceStatus>, String>,
) -> Said {
    let states = match states {
        Ok(states) => states,
        Err(reason) => {
            return Said {
                problems: vec![format!("{reason}, so no service has its state")],
                notes: Vec::new(),
            }
        }
    };
    let (mut asked, mut known) = (0u32, 0u32);
    for entry in entries.iter_mut() {
        // Only the control set in use describes what is loaded now, and a
        // deleted service is not one the service manager still has.
        if entry["current_control_set"] != true || entry["deleted"] != false {
            continue;
        }
        let Some(name) = entry["name"].as_str().map(str::to_lowercase) else {
            continue;
        };
        asked += 1;
        let (Some(status), Some(object)) = (states.get(&name), entry.as_object_mut()) else {
            continue;
        };
        known += 1;
        object.insert("state".into(), json!(status.state_name()));
        if !status.display_name.is_empty() && object.contains_key("display_name_text") {
            object.insert("display_name_text".into(), json!(status.display_name));
        }
        object.insert(
            "process_id".into(),
            json!((status.process_id != 0).then_some(status.process_id)),
        );
        object.insert("controls_accepted".into(), json!(status.controls_accepted));
    }
    Said {
        problems: Vec::new(),
        notes: vec![format!(
            "the service manager was asked about the {asked} entries in the control set in use \
             and knows {known} of them; state is as it was at collection time"
        )],
    }
}

/// Where a path starts with a volume, finds the drive that volume is on
/// this machine and puts the path with its drive letter in the field beside
/// it.
fn drive_paths(
    entries: &mut [Value],
    fields: &[(&str, &str)],
    volumes: &[forensickle_live::Volume],
) -> Said {
    let mut notes = Vec::new();
    for (from, to) in fields {
        let (mut named, mut placed) = (0u32, 0u32);
        for entry in entries.iter_mut() {
            let Some(recorded) = entry[*from].as_str() else {
                continue;
            };
            named += 1;
            let path = drive_path(recorded, volumes);
            if let (Some(path), Some(object)) = (path, entry.as_object_mut()) {
                placed += 1;
                object.insert(to.to_string(), json!(path));
            }
        }
        notes.push(format!(
            "{named} paths in {from} name a volume; {placed} are on a volume this machine has a \
             drive letter for now, and are given with it in {to}"
        ));
    }
    Said {
        problems: Vec::new(),
        notes,
    }
}

/// A path recorded with its volume, as a path on one of this machine's
/// drives. The volume is named by its serial number
/// (`\VOLUME{01dc5c6b9f965acb-709f9e16}\X`) or by its device
/// (`\DEVICE\HARDDISKVOLUME2\X`).
fn drive_path(recorded: &str, volumes: &[forensickle_live::Volume]) -> Option<String> {
    let upper = recorded.to_ascii_uppercase();
    if upper.starts_with(r"\VOLUME{") {
        let end = recorded.find('}')?;
        let serial = recorded[..end].rsplit('-').next()?;
        let serial = u32::from_str_radix(serial, 16).ok()?;
        let volume = volumes.iter().find(|volume| volume.serial == serial)?;
        return Some(format!("{}{}", volume.letter, &recorded[end + 1..]));
    }
    volumes.iter().find_map(|volume| {
        let device = volume.device.to_ascii_uppercase();
        let rest = upper.strip_prefix(&device)?;
        (!device.is_empty() && rest.starts_with('\\'))
            .then(|| format!("{}{}", volume.letter, &recorded[device.len()..]))
    })
}

/// Where a name is stored as a reference into a file, asks `resolve` for
/// the words and puts them in the field beside it. Each distinct reference
/// is resolved once. What the parser already worked out stays if the
/// reference cannot be resolved.
fn resolve_texts(
    entries: &mut [Value],
    fields: &[(&str, &str)],
    resolve: impl Fn(&str) -> Option<String>,
) {
    let mut seen: HashMap<String, Option<String>> = HashMap::new();
    for entry in entries.iter_mut() {
        for (from, to) in fields {
            let Some(stored) = entry[*from].as_str().filter(|s| s.starts_with('@')) else {
                continue;
            };
            let text = seen
                .entry(stored.to_string())
                .or_insert_with(|| resolve(stored))
                .clone();
            if let (Some(text), Some(object)) = (text, entry.as_object_mut()) {
                object.insert(to.to_string(), json!(text));
            }
        }
    }
}

/// `local` is the letters of this machine's own drives (`C:`); a path on
/// any other is not looked for. `None` where they are not known: then every
/// drive path is.
fn apply_with(
    entries: &mut [Value],
    spec: &OnDisk,
    stores: Option<&Stores>,
    local: Option<&[String]>,
) -> Said {
    let mut elsewhere = 0u32;
    let field = |suffix: &str| format!("{}_{suffix}", spec.prefix);
    let mut packages: HashMap<String, Installed> = HashMap::new();
    let (mut found_count, mut unreadable, mut too_large, mut cloud_only, mut folders) =
        (0u32, 0u32, 0u32, 0u32, 0u32);
    // First what each entry names, so that the files can be read together;
    // then what was found is written into the entries.
    let mut named: Vec<Option<(Option<PathBuf>, Option<Installed>)>> = Vec::new();
    for entry in entries.iter() {
        named.push(None);
        let Some(path) = entry.get(spec.path).and_then(Value::as_str) else {
            continue;
        };
        // Windows sometimes records a path with the prefix that switches off
        // its own path handling. It names the same file.
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        // An ordinary path on a drive, or a packaged app. Anything else
        // Windows wrote in the path's place is not a file to look for.
        let (target, package) = if is_drive_path(path) {
            let letter = path[..2].to_ascii_uppercase();
            if local.is_some_and(|local| !local.contains(&letter)) {
                elsewhere += 1;
                continue;
            }
            (Some(PathBuf::from(path)), None)
        } else if cfg!(not(windows)) && path.starts_with('/') && !path.contains('\t') {
            // A whole path as macOS and Linux write one. A volume another
            // machine serves is not looked on, as a network drive is not.
            let target = PathBuf::from(path);
            if forensickle_core::cloud::on_a_local_volume(&target) == Some(false) {
                elsewhere += 1;
                continue;
            }
            (Some(target), None)
        } else if let (Some(stores), Some(wanted)) = (stores, Wanted::of(entry)) {
            let installed = packages
                .entry(wanted.key())
                .or_insert_with(|| stores.find(&wanted))
                .clone();
            // The manifest stands for an installed package the way the file
            // stands for an ordinary entry.
            let manifest = installed.path.as_ref().map(|dir| dir.join(MANIFEST));
            (manifest, Some(installed))
        } else {
            continue;
        };
        *named.last_mut().unwrap() = Some((target, package));
    }
    let key = |target: &Path| target.display().to_string().to_lowercase();
    let (seen, stall) = look_all(
        named
            .iter()
            .flatten()
            .filter_map(|(target, _)| target.as_deref()),
        spec.hash_limit,
    );
    for (entry, named) in entries.iter_mut().zip(named) {
        let Some((target, package)) = named else {
            continue;
        };
        // Not in what was seen at all: the lookup was stopped before it got
        // to this file, so nothing is said of it either way.
        if target
            .as_ref()
            .is_some_and(|target| !seen.contains_key(&key(target)))
        {
            continue;
        }
        let found = target
            .as_ref()
            .and_then(|target| seen.get(&key(target)).cloned().flatten());
        let Some(object) = entry.as_object_mut() else {
            continue;
        };
        let packaged = package.is_some();
        if let Some(installed) = package {
            let folder = installed.path.as_ref().map(|p| p.display().to_string());
            object.insert("package_installed".into(), json!(folder.is_some()));
            object.insert("package_install_path".into(), json!(folder));
            object.insert(
                "package_installed_versions".into(),
                json!(installed.versions.map(|v| v.join("; "))),
            );
        }
        match found {
            None => {
                object.insert(field("found"), json!(false));
            }
            Some(found) => {
                found_count += 1;
                too_large += found.too_large as u32;
                folders += found.folder as u32;
                cloud_only += found.cloud_only as u32;
                unreadable += (found.hashes.is_none()
                    && !found.folder
                    && !found.too_large
                    && !found.cloud_only) as u32;
                // What the cache recorded about a packaged app is not about
                // its manifest, so there is nothing to compare.
                let unchanged = if packaged {
                    None
                } else {
                    unchanged(object, spec, &found)
                };
                object.insert(field("found"), json!(true));
                object.insert(field("size"), json!((!found.folder).then_some(found.size)));
                object.insert(field("modified"), json!(found.modified));
                object.insert(field("created"), json!(found.created));
                object.insert(field("accessed"), json!(found.accessed));
                object.insert(field("changed"), json!(found.changed));
                let hashes = found.hashes.as_ref();
                object.insert(field("md5"), json!(hashes.map(|h| &h.md5)));
                object.insert(field("sha1"), json!(hashes.map(|h| &h.sha1)));
                object.insert(field("sha256"), json!(hashes.map(|h| &h.sha256)));
                object.insert(field("unchanged"), json!(unchanged));
            }
        }
    }
    // A lookup that was stopped is a problem; the rest say how to read
    // what was filled in.
    let mut problems: Vec<String> = stall.into_iter().collect();
    let mut notes: Vec<String> = Vec::new();
    if !seen.is_empty() {
        notes.push(format!(
            "{} in {} looked up on this machine; a file{} was found at {}. The {} fields \
             describe each file as it is now, which may not be as it was when the entry was \
             recorded",
            counted(seen.len(), "distinct path"),
            spec.path,
            if seen.values().flatten().any(|f| f.folder) {
                " or folder"
            } else {
                ""
            },
            seen.values().filter(|f| f.is_some()).count(),
            spec.prefix,
        ));
    }
    if unreadable > 0 {
        problems.push(format!(
            "{unreadable} of the {found_count} entries whose file was found could not have it \
             hashed (in use or access denied)"
        ));
    }
    if elsewhere > 0 {
        notes.push(format!(
            "{elsewhere} entries name a file on a drive that is not one of this machine's own \
             (a network drive, say). It was not looked for, so as not to reach another machine; \
             their {}_found is empty",
            spec.prefix
        ));
    }
    if folders > 0 {
        notes.push(format!(
            "{folders} of the {found_count} entries whose path was found name a folder, not a \
             file: {}_found is true for a folder, and it has no size or hash of its own, so \
             those fields are empty",
            spec.prefix
        ));
    }
    if cloud_only > 0 {
        notes.push(format!(
            "{cloud_only} of the {found_count} entries whose file was found name a file whose \
             contents are held by a cloud service and not on this disk. Its size and times are \
             from its directory entry; it was not read or hashed, since reading it would have \
             the service download it"
        ));
    }
    if let (Some(limit), true) = (spec.hash_limit, too_large > 0) {
        notes.push(format!(
            "{too_large} of the {found_count} entries whose file was found name a file larger \
             than {} MiB, which was not hashed",
            limit / (1024 * 1024)
        ));
    }
    if !packages.is_empty() {
        notes.push(format!(
            "{} distinct packaged app versions named by the entries were looked up on this \
             machine; {} are installed now. For those, the on_disk fields describe the \
             package's {MANIFEST}",
            packages.len(),
            packages.values().filter(|p| p.path.is_some()).count(),
        ));
    }
    if let Some(Err(reason)) = stores.map(|s| s.listing.as_ref()) {
        if !packages.is_empty() {
            problems.push(format!(
                "{} could not be listed ({reason}), so package_installed_versions is empty \
                 for every entry",
                stores
                    .map(|s| s.apps.display().to_string())
                    .unwrap_or_default(),
            ));
        }
    }
    Said { problems, notes }
}

/// The file in a package's folder that describes it.
const MANIFEST: &str = "AppxManifest.xml";

/// The packaged app an entry names, from its `package_*` fields.
struct Wanted {
    name: String,
    version: String,
    architecture: String,
    resource_id: String,
    publisher_id: String,
}

impl Wanted {
    fn of(entry: &Value) -> Option<Wanted> {
        let text = |field: &str| entry.get(field).and_then(Value::as_str).map(str::to_string);
        Some(Wanted {
            name: text("package_name").filter(|name| !name.is_empty())?,
            version: text("package_version")?,
            architecture: text("package_architecture")?,
            resource_id: text("package_resource_id").unwrap_or_default(),
            publisher_id: text("package_publisher_id")?,
        })
    }

    fn key(&self) -> String {
        format!(
            "{}_{}_{}_{}_{}",
            self.name, self.version, self.architecture, self.resource_id, self.publisher_id
        )
        .to_lowercase()
    }
}

/// What was found out about one packaged app version.
#[derive(Clone)]
struct Installed {
    /// The folder this version is installed in, if it is.
    path: Option<PathBuf>,
    /// The folders of every installed version of the package; `None` if
    /// they could not be listed.
    versions: Option<Vec<String>>,
}

/// The two folders Windows installs packages into, and what is in the
/// first of them. Packages installed anywhere else (another drive, or a
/// developer's own folder) are not found here.
struct Stores {
    /// `Program Files\WindowsApps`: one folder for each version, named
    /// name_version_architecture_resource_publisher.
    apps: PathBuf,
    /// The folders in `apps`, or why they could not be listed.
    listing: Result<Vec<String>, String>,
    /// The packages in `Windows\SystemApps` and its `SxS` folder. Each has
    /// one folder, usually but not always named name_publisher, so its
    /// name and version are taken from its manifest.
    system: Vec<SystemApp>,
}

struct SystemApp {
    folder: PathBuf,
    name: String,
    version: String,
}

impl Stores {
    /// The folders on this machine, or `None` where there are none.
    fn here() -> Option<Stores> {
        let programs =
            std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles"))?;
        let windows = std::env::var_os("SystemRoot")?;
        Some(Stores::at(
            Path::new(&programs).join("WindowsApps"),
            Path::new(&windows).join("SystemApps"),
        ))
    }

    fn at(apps: PathBuf, system: PathBuf) -> Stores {
        let listing = std::fs::read_dir(&apps)
            .map(|entries| {
                let mut names: Vec<String> = entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.path().is_dir())
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                names
            })
            .map_err(|e| e.to_string());
        let system = [system.clone(), system.join("SxS")]
            .iter()
            .filter_map(|parent| std::fs::read_dir(parent).ok())
            .flat_map(|entries| entries.filter_map(Result::ok))
            .filter_map(|entry| {
                let folder = entry.path();
                let mut manifest = String::new();
                std::io::Read::read_to_string(
                    &mut forensickle_core::last_access::open(&folder.join(MANIFEST)).ok()?,
                    &mut manifest,
                )
                .ok()?;
                Some(SystemApp {
                    name: identity(&manifest, "Name")?,
                    version: identity(&manifest, "Version")?,
                    folder,
                })
            })
            .collect();
        Stores {
            apps,
            listing,
            system,
        }
    }

    fn find(&self, wanted: &Wanted) -> Installed {
        // The cache records the kind of processor the program was built
        // for. A package holding it is named for that, or is "neutral".
        let mut path = [wanted.architecture.as_str(), "neutral"]
            .iter()
            .map(|architecture| {
                self.apps.join(format!(
                    "{}_{}_{}_{}_{}",
                    wanted.name,
                    wanted.version,
                    architecture,
                    wanted.resource_id,
                    wanted.publisher_id
                ))
            })
            .find(|folder| folder.is_dir());

        let mut versions = self.listing.as_ref().ok().map(|names| {
            names
                .iter()
                .filter(|folder| {
                    let parts: Vec<&str> = folder.split('_').collect();
                    // A folder whose resource is "~" holds a bundle's own
                    // description, not a version of the app.
                    parts.len() == 5
                        && parts[0].eq_ignore_ascii_case(&wanted.name)
                        && parts[4].eq_ignore_ascii_case(&wanted.publisher_id)
                        && parts[3] != "~"
                })
                .cloned()
                .collect::<Vec<_>>()
        });

        let publisher = format!("_{}", wanted.publisher_id).to_lowercase();
        for app in &self.system {
            let folder = app.folder.display().to_string();
            if !app.name.eq_ignore_ascii_case(&wanted.name)
                || !folder.to_lowercase().ends_with(&publisher)
            {
                continue;
            }
            if path.is_none() && app.version == wanted.version {
                path = Some(app.folder.clone());
            }
            versions
                .get_or_insert_with(Vec::new)
                .push(format!("{folder} (version {})", app.version));
        }
        Installed { path, versions }
    }
}

/// One attribute of a package manifest's `Identity` element: its `Name`
/// or its `Version`.
fn identity(manifest: &str, attribute: &str) -> Option<String> {
    let element = &manifest[manifest.find("<Identity")?..];
    let element = &element[..element.find('>')?];
    let assigned = format!("{attribute}=");
    // The attribute itself, not the end of some longer attribute's name.
    let at = element
        .match_indices(&assigned)
        .find(|(at, _)| element[..*at].ends_with(char::is_whitespace))?
        .0;
    let value = &element[at + assigned.len()..];
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let value = &value[1..];
    Some(value[..value.find(quote)?].to_string())
}

/// `C:\...`: a drive letter, a colon and a separator.
fn is_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
        && !path.contains('\t')
}

// What has been found at each path so far in this collection, by the path
// in lower case. The artifacts name the same programs over and over (the
// execution records all point at what ran), and a file is read and hashed
// once for all of them: they then agree, and the reading is not repeated.
//
// A collection has one, shared by every thread that works on it; each such
// thread is told which (`join_collection`). So two collections in one
// process (as in the tests) do not share what they found.
#[derive(Clone, Default)]
pub struct Looked(std::sync::Arc<std::sync::Mutex<HashMap<String, Option<Found>>>>);

thread_local! {
    static LOOKED: std::cell::RefCell<Option<Looked>> = const { std::cell::RefCell::new(None) };
}

/// Forgets what earlier collections found. Called when one starts, on the
/// thread that starts it; what it gives back is handed to any other thread
/// that works on the same collection.
pub fn start_collection() -> Looked {
    let looked = Looked::default();
    join_collection(looked.clone());
    looked
}

/// Has this thread look files up for the collection `looked` belongs to.
pub fn join_collection(looked: Looked) {
    LOOKED.with(|mine| *mine.borrow_mut() = Some(looked));
}

/// What this thread's collection has found so far, if it is in one.
fn looked() -> Option<Looked> {
    LOOKED.with(|mine| mine.borrow().clone())
}

/// How many files are read at once. Hashing is the work, and a disk that
/// is not a spinning one serves several readers as fast as one.
const READERS: usize = 8;

/// What is at each of `paths` now, by the path in lower case. Those not
/// yet looked up in this collection are read, several at a time. A file
/// larger than `hash_limit` is not hashed.
/// What is at each path, by the path in lower case. A path missing from
/// the map was not looked for (the lookup was stopped); the note says so.
fn look_all<'a>(
    paths: impl Iterator<Item = &'a Path>,
    hash_limit: Option<u64>,
) -> (HashMap<String, Option<Found>>, Option<String>) {
    let mut wanted: HashMap<String, &Path> = HashMap::new();
    for path in paths {
        wanted
            .entry(path.display().to_string().to_lowercase())
            .or_insert(path);
    }
    let mut out = HashMap::new();
    let mut fresh: Vec<(String, &Path)> = Vec::new();
    let collection = looked();
    {
        let known = collection.as_ref().map(|looked| {
            looked
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        });
        for (key, path) in wanted {
            match known.as_ref().and_then(|known| known.get(&key)) {
                // A file an earlier lookup found too large to hash is read
                // again if this one allows it.
                Some(Some(found))
                    if found.too_large && hash_limit.is_none_or(|limit| found.size <= limit) =>
                {
                    fresh.push((key, path))
                }
                Some(found) => {
                    out.insert(key, found.clone());
                }
                None => fresh.push((key, path)),
            }
        }
    }
    // Read on threads of their own: one blocked on a file that gives no
    // more of itself is stopped after `STALL_LIMIT` with nothing more read
    // (see `watch`), and what it had not got to is left not looked for.
    let watch = crate::watch::Watch::start(
        "looking up the files the entries name",
        crate::package::stall_limit(),
    );
    let jobs: std::sync::Arc<Vec<(String, PathBuf)>> = std::sync::Arc::new(
        fresh
            .iter()
            .map(|(key, path)| (key.clone(), path.to_path_buf()))
            .collect(),
    );
    let next = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (tell, told) = std::sync::mpsc::channel::<(String, Option<Found>)>();
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, READERS)
        .min(jobs.len().max(1));
    for _ in 0..workers {
        let (jobs, next, tell, watch) = (jobs.clone(), next.clone(), tell.clone(), watch.clone());
        let started = std::thread::Builder::new()
            .name("forensickle-lookup".into())
            .spawn(move || {
                watch.join_here();
                loop {
                    let at = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((key, path)) = jobs.get(at) else {
                        return;
                    };
                    if watch.stopped()
                        || tell
                            .send((key.clone(), look(path, hash_limit, &watch)))
                            .is_err()
                    {
                        return;
                    }
                    watch.moved();
                }
            });
        if started.is_err() {
            break;
        }
    }
    drop(tell);
    let mut read: Vec<(String, Option<Found>)> = Vec::new();
    loop {
        match told.recv_timeout(std::time::Duration::from_millis(250)) {
            Ok(one) => read.push(one),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                crate::watch::keep_alive();
                if watch.stopped() {
                    break;
                }
            }
        }
    }
    let stall = watch.stopped().then(|| {
        format!(
            "{}; {} of {} files were not looked for, and those entries' lookup fields are \
             empty",
            watch.stall(),
            jobs.len().saturating_sub(read.len()),
            jobs.len()
        )
    });
    // A lookup cut short is not kept for the rest of the collection.
    let collection = if stall.is_some() { None } else { collection };
    let mut known = collection.as_ref().map(|looked| {
        looked
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    });
    for (key, found) in read {
        if let Some(known) = known.as_mut() {
            known.insert(key.clone(), found.clone());
        }
        out.insert(key, found);
    }
    drop(known);
    (out, stall)
}

/// What is at `path` now, or `None` if nothing is there.
fn look(
    path: &Path,
    hash_limit: Option<u64>,
    watch: &std::sync::Arc<crate::watch::Watch>,
) -> Option<Found> {
    // A file a cloud service holds is described from its directory entry,
    // without opening it (see `forensickle_core::cloud`).
    if forensickle_core::cloud::is_cloud_only(path) {
        let entry = forensickle_core::cloud::entry(path)?;
        return Some(Found {
            folder: false,
            too_large: false,
            cloud_only: true,
            size: entry.size,
            modified: entry.modified,
            created: entry.created,
            accessed: entry.accessed,
            changed: None,
            hashes: None,
        });
    }
    let metadata = std::fs::metadata(path).ok()?;
    let folder = metadata.is_dir();
    let too_large = !folder && hash_limit.is_some_and(|limit| metadata.len() > limit);
    Some(Found {
        folder,
        too_large,
        cloud_only: false,
        size: metadata.len(),
        modified: metadata.modified().ok().map(time::epoch_ms),
        created: metadata.created().ok().map(time::epoch_ms),
        accessed: metadata.accessed().ok().map(time::epoch_ms),
        changed: forensickle_core::filetimes::changed(path),
        // Found but not readable is still found.
        hashes: (!folder && !too_large)
            .then(|| {
                forensickle_core::cloud::open(path)
                    .and_then(|file| hash::hash_reader_all(watch.reader(file)))
                    .ok()
            })
            .flatten(),
    })
}

/// Whether what the artifact recorded about the file still holds. `None`
/// when the artifact recorded nothing that can be checked.
fn unchanged(entry: &serde_json::Map<String, Value>, spec: &OnDisk, found: &Found) -> Option<bool> {
    let recorded = |field: Option<&str>| {
        field
            .and_then(|name| entry.get(name))
            .filter(|v| !v.is_null())
    };
    let mut verdict = None;
    let mut check = |same: bool| verdict = Some(verdict.unwrap_or(true) && same);
    if let Some(modified) = recorded(spec.modified).and_then(Value::as_i64) {
        check(found.modified == Some(modified));
    }
    // A folder has no size of its own to compare.
    if let (Some(size), false) = (recorded(spec.size).and_then(Value::as_u64), found.folder) {
        let now = if spec.size_low_32 {
            found.size & 0xFFFF_FFFF
        } else {
            found.size
        };
        check(now == size);
    }
    if let (Some(sha1), Some(hashes)) = (recorded(spec.sha1).and_then(Value::as_str), &found.hashes)
    {
        if found.size < HASHED_WHOLE_BELOW {
            check(hashes.sha1.eq_ignore_ascii_case(sha1));
        }
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: OnDisk = OnDisk {
        path: "path",
        modified: Some("last_modified"),
        size: Some("size"),
        sha1: Some("sha1"),
        packages: true,
        hash_limit: None,
        size_low_32: false,
        prefix: "on_disk",
    };

    fn blank(path: &str) -> Value {
        let mut entry = json!({"path": path, "last_modified": null, "size": null, "sha1": null});
        forensickle_parsers::blank_on_disk(entry.as_object_mut().unwrap());
        entry
    }

    #[test]
    fn only_ordinary_drive_paths_are_looked_for() {
        assert!(is_drive_path(r"C:\Windows\System32\cmd.exe"));
        assert!(is_drive_path("d:/tools/x.exe"));
        assert!(!is_drive_path("00000009\t0001\tMicrosoft.Store"));
        assert!(!is_drive_path(r"\\server\share\x.exe"));
        assert!(!is_drive_path(r"SYSVOL\Windows\x.exe"));
        assert!(!is_drive_path(""));
    }

    #[test]
    fn what_was_recorded_is_checked_against_what_is_there() {
        let found = Found {
            size: 3,
            created: None,
            accessed: None,
            changed: None,
            modified: Some(1_000),
            hashes: hash::hash_reader_all(&b"abc"[..]).ok(),
            folder: false,
            too_large: false,
            cloud_only: false,
        };
        let entry = |value: Value| value.as_object().unwrap().clone();
        let sha1 = "A9993E364706816ABA3E25717850C26C9CD0D89D";
        // Nothing recorded: nothing to say.
        assert_eq!(unchanged(&entry(json!({})), &SPEC, &found), None);
        assert_eq!(
            unchanged(&entry(json!({"last_modified": 1_000})), &SPEC, &found),
            Some(true)
        );
        assert_eq!(
            unchanged(&entry(json!({"last_modified": 999})), &SPEC, &found),
            Some(false)
        );
        assert_eq!(
            unchanged(&entry(json!({"size": 3, "sha1": sha1})), &SPEC, &found),
            Some(true)
        );
        assert_eq!(
            unchanged(&entry(json!({"size": 3, "sha1": "00"})), &SPEC, &found),
            Some(false)
        );
        assert_eq!(
            unchanged(&entry(json!({"size": 4, "sha1": sha1})), &SPEC, &found),
            Some(false)
        );
        // A recorded hash of a large file covers only its start.
        let large = Found {
            size: 40_000_000,
            ..found.clone()
        };
        assert_eq!(
            unchanged(
                &entry(json!({"size": 40_000_000u64, "sha1": "00"})),
                &SPEC,
                &large
            ),
            Some(true)
        );
        assert_eq!(
            unchanged(&entry(json!({"sha1": "00"})), &SPEC, &large),
            None
        );
    }

    #[test]
    fn many_files_are_read_together_and_each_once_in_a_collection() {
        let dir = std::env::temp_dir().join(format!("forensickle-looked-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files: Vec<PathBuf> = (0..40)
            .map(|n| {
                let file = dir.join(format!("f{n}.bin"));
                std::fs::write(&file, vec![n as u8; 1000 + n]).unwrap();
                file
            })
            .collect();
        let gone = dir.join("gone.bin");
        let all = || files.iter().map(PathBuf::as_path).chain([gone.as_path()]);

        start_collection();
        let first = look_all(all(), None).0;
        assert_eq!(first.len(), 41);
        for (n, file) in files.iter().enumerate() {
            let found = first[&file.display().to_string().to_lowercase()]
                .as_ref()
                .unwrap();
            assert_eq!(found.size, 1000 + n as u64);
            let expected = hash::hash_reader_all(&vec![n as u8; 1000 + n][..]).unwrap();
            assert_eq!(found.hashes.as_ref(), Some(&expected));
        }
        assert!(first[&gone.display().to_string().to_lowercase()].is_none());

        // Within a collection a file is not read again: what the first
        // artifact found is what the rest are given, even if it has gone.
        std::fs::remove_file(&files[3]).unwrap();
        let again = look_all(all(), None).0;
        assert!(again[&files[3].display().to_string().to_lowercase()].is_some());
        // A new collection looks afresh.
        start_collection();
        let later = look_all(all(), None).0;
        assert!(later[&files[3].display().to_string().to_lowercase()].is_none());
        assert!(later[&files[4].display().to_string().to_lowercase()].is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_folder_is_found_and_a_file_past_the_limit_is_found_but_not_hashed() {
        let dir = std::env::temp_dir().join(format!("forensickle-limit-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("inner")).unwrap();
        let small = dir.join("small.bin");
        let large = dir.join("large.bin");
        std::fs::write(&small, vec![1u8; 100]).unwrap();
        std::fs::write(&large, vec![2u8; 5000]).unwrap();
        let inner = dir.join("inner");
        let all = || [small.as_path(), large.as_path(), inner.as_path()].into_iter();
        let key = |path: &Path| path.display().to_string().to_lowercase();

        start_collection();
        let limited = look_all(all(), Some(1000)).0;
        let found = |path: &Path| limited[&key(path)].clone().unwrap();
        assert!(found(&small).hashes.is_some());
        assert!(found(&large).hashes.is_none());
        assert!(found(&large).too_large);
        assert_eq!(found(&large).size, 5000);
        assert!(found(&inner).folder);
        assert!(found(&inner).hashes.is_none());
        assert!(!found(&inner).too_large);

        // A later lookup with no limit reads the large file after all, and
        // one with a limit is then given those hashes.
        let whole = look_all(all(), None).0;
        assert!(whole[&key(&large)].as_ref().unwrap().hashes.is_some());
        let after = look_all(all(), Some(1000)).0;
        assert!(after[&key(&large)].as_ref().unwrap().hashes.is_some());

        // The low half of a size is all a shortcut records.
        let spec = OnDisk {
            size_low_32: true,
            ..SPEC
        };
        let big = Found {
            size: 0x1_0000_0064,
            ..found(&small)
        };
        let entry = json!({"size": 100}).as_object().unwrap().clone();
        assert_eq!(unchanged(&entry, &spec, &big), Some(true));
        assert_eq!(unchanged(&entry, &SPEC, &big), Some(false));
        // A folder's size is not compared.
        assert_eq!(unchanged(&entry, &SPEC, &found(&inner)), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_on_a_drive_not_this_machines_own_is_not_looked_for() {
        // No file is touched: the drive is not among those given as local.
        let mut entries = vec![blank(r"Z:\share\tool.exe"), blank(r"Q:\x.exe")];
        let notes = apply_with(&mut entries, &SPEC, None, Some(&["C:".to_string()])).notes;
        assert!(entries[0]["on_disk_found"].is_null());
        assert!(entries[1]["on_disk_found"].is_null());
        assert!(
            notes
                .iter()
                .any(|n| n.starts_with("2 entries name a file on a drive that is not")),
            "{notes:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_whole_path_as_macos_and_linux_write_one_is_looked_up() {
        let dir = std::env::temp_dir().join(format!("forensickle-posix-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("report.pdf");
        std::fs::write(&file, b"abc").unwrap();
        let folder = dir.join("Helper.app");
        std::fs::create_dir(&folder).unwrap();
        let mut entries = vec![
            blank(&file.display().to_string()),
            blank(&dir.join("gone.pdf").display().to_string()),
            blank("Downloads/report.pdf"),
            blank(&folder.display().to_string()),
        ];
        let said = apply_with(&mut entries, &SPEC, None, None);
        std::fs::remove_dir_all(&dir).unwrap();
        // A folder at the path is found, with no size or hash, and the
        // notes say so; it is not an unreadable file.
        assert_eq!(entries[3]["on_disk_found"], true);
        assert!(entries[3]["on_disk_size"].is_null());
        assert!(entries[3]["on_disk_sha256"].is_null());
        assert!(entries[3]["on_disk_modified"].is_i64());
        assert!(
            said.notes
                .iter()
                .any(|n| n.starts_with("1 of the 2 entries whose path was found name a folder")),
            "{:?}",
            said.notes
        );
        assert!(said.problems.is_empty(), "{:?}", said.problems);
        assert_eq!(entries[0]["on_disk_found"], true);
        assert_eq!(entries[0]["on_disk_size"], 3);
        assert_eq!(
            entries[0]["on_disk_sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(entries[1]["on_disk_found"], false);
        // Not a whole path: there is nowhere to look.
        assert!(entries[2]["on_disk_found"].is_null());
    }

    #[test]
    fn entries_get_what_is_at_their_path_and_each_path_is_read_once() {
        let dir = std::env::temp_dir().join(format!("forensickle-enrich-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("present.exe");
        std::fs::write(&file, b"abc").unwrap();
        let present = file.display().to_string();
        let missing = dir.join("gone.exe").display().to_string();
        if !is_drive_path(&present) {
            // Paths here have no drive letter; the lookup is for Windows.
            std::fs::remove_dir_all(&dir).unwrap();
            return;
        }
        let mut entries = vec![
            blank(&present),
            blank(&missing),
            blank(&present.to_uppercase()),
            blank("a\tb"),
            blank(&format!(r"\\?\{present}")),
        ];
        let notes = apply_with(&mut entries, &SPEC, None, None).notes;
        assert_eq!(entries[4]["on_disk_sha1"], entries[0]["on_disk_sha1"]);
        assert_eq!(entries[0]["on_disk_found"], true);
        assert_eq!(entries[0]["on_disk_size"], 3);
        assert_eq!(
            entries[0]["on_disk_sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(entries[0]["on_disk_unchanged"], Value::Null);
        assert_eq!(entries[1]["on_disk_found"], false);
        assert_eq!(entries[1]["on_disk_sha256"], Value::Null);
        assert_eq!(entries[2]["on_disk_md5"], entries[0]["on_disk_md5"]);
        assert_eq!(
            entries[3]["on_disk_found"],
            Value::Null,
            "not a path, not looked for"
        );
        assert!(
            notes[0].starts_with("2 distinct paths in path looked up"),
            "{notes:?}"
        );
        // The times the file system keeps, beside the hashes.
        for time in ["on_disk_modified", "on_disk_created", "on_disk_accessed"] {
            assert!(
                entries[0][time].as_i64().unwrap() > 1_600_000_000_000,
                "{time}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn packaged(version: &str, architecture: &str) -> Value {
        let mut entry = json!({
            "path": "00000009\t0001\t0002\t8664\tContoso.App\tabc123\t",
            "last_modified": null,
            "package_name": "Contoso.App",
            "package_version": version,
            "package_architecture": architecture,
            "package_resource_id": "",
            "package_publisher_id": "abc123",
        });
        let object = entry.as_object_mut().unwrap();
        forensickle_parsers::blank_on_disk(object);
        forensickle_parsers::blank_package_install(object);
        entry
    }

    #[test]
    fn a_manifest_gives_the_packages_name_and_version() {
        let manifest = "<?xml version=\"1.0\"?>\n<Package>\n  <Identity Name=\"A.B\" \
            MinVersion=\"9.9.9.9\"\n    Version=\"10.0.26100.4768\" Publisher=\"CN=X\"/>\n\
            <Dependencies Version=\"1.0\"/></Package>";
        assert_eq!(
            identity(manifest, "Version").as_deref(),
            Some("10.0.26100.4768")
        );
        assert_eq!(identity(manifest, "Name").as_deref(), Some("A.B"));
        assert_eq!(identity("<Package/>", "Version"), None);
        assert_eq!(identity("<Identity Name=\"A\"/>", "Version"), None);
    }

    #[test]
    fn packaged_apps_are_looked_up_where_windows_installs_them() {
        let dir = std::env::temp_dir().join(format!("forensickle-packages-{}", std::process::id()));
        let (apps, system) = (dir.join("WindowsApps"), dir.join("SystemApps"));
        let folder = |parent: &Path, name: &str, manifest: &str| {
            std::fs::create_dir_all(parent.join(name)).unwrap();
            std::fs::write(parent.join(name).join(MANIFEST), manifest).unwrap();
        };
        folder(&apps, "Contoso.App_2.0.0.0_x64__abc123", "abc");
        folder(&apps, "Contoso.App_1.0.0.0_neutral__abc123", "old");
        folder(&apps, "Contoso.App_2026.1.0.0_neutral_~_abc123", "bundle");
        folder(
            &apps,
            "Contoso.Apple_2.0.0.0_x64__abc123",
            "another package",
        );
        folder(
            &system,
            "Shell_abc123",
            "<Identity Name='Contoso.Shell' Version='5.0.0.1'/>",
        );
        folder(
            &system.join("SxS"),
            "Contoso.Side_abc123",
            "<Identity Name=\"Contoso.Side\" Version=\"7.0.0.0\"/>",
        );
        let stores = Stores::at(apps.clone(), system.clone());
        let shell_now = format!(
            "{} (version 5.0.0.1)",
            system.join("Shell_abc123").display()
        );
        let mut side = packaged("7.0.0.0", "x64");
        side["package_name"] = json!("Contoso.Side");
        let mut entries = vec![side];
        apply_with(&mut entries, &SPEC, Some(&stores), None);
        assert_eq!(
            entries[0]["package_install_path"],
            system
                .join("SxS")
                .join("Contoso.Side_abc123")
                .display()
                .to_string()
        );

        let mut shell = packaged("5.0.0.1", "x64");
        shell["package_name"] = json!("Contoso.Shell");
        let mut stale_shell = shell.clone();
        stale_shell["package_version"] = json!("4.0.0.0");
        let mut entries = vec![
            packaged("2.0.0.0", "x64"),
            packaged("1.0.0.0", "x64"),
            packaged("3.0.0.0", "x64"),
            shell,
            stale_shell,
        ];
        let notes = apply_with(&mut entries, &SPEC, Some(&stores), None).notes;

        let both = "Contoso.App_1.0.0.0_neutral__abc123; Contoso.App_2.0.0.0_x64__abc123";
        // Installed, under the architecture the cache recorded.
        assert_eq!(entries[0]["package_installed"], true);
        assert_eq!(
            entries[0]["package_install_path"],
            apps.join("Contoso.App_2.0.0.0_x64__abc123")
                .display()
                .to_string()
        );
        assert_eq!(entries[0]["package_installed_versions"], both);
        assert_eq!(entries[0]["on_disk_found"], true);
        assert_eq!(
            entries[0]["on_disk_sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(entries[0]["on_disk_unchanged"], Value::Null);
        // Installed, in a package that is not for one kind of processor.
        assert_eq!(entries[1]["package_installed"], true);
        // Updated since: this version is gone, and the others are named.
        assert_eq!(entries[2]["package_installed"], false);
        assert_eq!(entries[2]["package_install_path"], Value::Null);
        assert_eq!(entries[2]["package_installed_versions"], both);
        assert_eq!(entries[2]["on_disk_found"], false);
        // A system app's version is in its manifest, not its folder's name.
        assert_eq!(entries[3]["package_installed"], true);
        assert_eq!(entries[3]["package_installed_versions"], shell_now.as_str());
        assert_eq!(entries[4]["package_installed"], false);
        assert_eq!(entries[4]["package_installed_versions"], shell_now.as_str());
        assert!(
            notes
                .iter()
                .any(|n| n.starts_with("5 distinct packaged app versions")
                    && n.contains("; 3 are installed now")),
            "{notes:?}"
        );

        // Folders that cannot be listed: a version can still be found by
        // its own name, and the list is left empty with the reason given.
        let unlisted = Stores {
            listing: Err("access denied".into()),
            ..Stores::at(apps, dir.join("none"))
        };
        let mut entries = vec![packaged("2.0.0.0", "x64")];
        let notes = apply_with(&mut entries, &SPEC, Some(&unlisted), None).problems;
        assert_eq!(entries[0]["package_installed"], true);
        assert_eq!(entries[0]["package_installed_versions"], Value::Null);
        assert!(notes
            .iter()
            .any(|n| n.contains("could not be listed (access denied)")));

        // Parsed away from the endpoint, nobody looks.
        let mut entries = vec![packaged("2.0.0.0", "x64")];
        apply_with(&mut entries, &SPEC, None, None);
        assert_eq!(entries[0]["package_installed"], Value::Null);
        assert_eq!(entries[0]["on_disk_found"], Value::Null);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_second_file_is_looked_up_under_its_own_prefix() {
        let dir = std::env::temp_dir().join(format!("forensickle-host-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("host.exe");
        std::fs::write(&file, b"abc").unwrap();
        let host = OnDisk {
            prefix: "host",
            path: "host_program",
            modified: None,
            size: None,
            sha1: None,
            packages: false,
            hash_limit: None,
            size_low_32: false,
        };
        let mut entries = vec![json!({"host_program": file.display().to_string()})];
        if is_drive_path(entries[0]["host_program"].as_str().unwrap()) {
            apply_with(&mut entries, &host, None, None);
            assert_eq!(entries[0]["host_found"], true);
            assert_eq!(entries[0]["host_size"], 3);
            assert_eq!(entries[0]["on_disk_found"], Value::Null);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn services_in_use_get_their_state_and_others_are_left_alone() {
        let service = |name: &str, current: bool, deleted: bool| {
            json!({"name": name, "current_control_set": current, "deleted": deleted,
                   "state": null, "process_id": null, "controls_accepted": null,
                   "display_name_text": null})
        };
        let mut entries = vec![
            service("Spooler", true, false),
            service("disk", true, false),
            service("Unknown", true, false),
            service("Spooler", false, false),
            service("Gone", true, true),
        ];
        let status = |state, process_id| forensickle_live::ServiceStatus {
            display_name: if state == 4 {
                "Print Spooler".into()
            } else {
                String::new()
            },
            state,
            process_id,
            controls_accepted: 5,
        };
        let states = HashMap::from([
            ("spooler".to_string(), status(4, 1234)),
            ("disk".to_string(), status(1, 0)),
            ("gone".to_string(), status(4, 9)),
        ]);
        let notes = service_states(&mut entries, Ok(states)).notes;
        assert_eq!(entries[0]["state"], "running");
        assert_eq!(entries[0]["process_id"], 1234);
        assert_eq!(entries[0]["controls_accepted"], 5);
        assert_eq!(entries[0]["display_name_text"], "Print Spooler");
        assert_eq!(entries[1]["display_name_text"], Value::Null);
        assert_eq!(entries[1]["state"], "stopped");
        assert_eq!(entries[1]["process_id"], Value::Null);
        // Not known to the service manager, another control set, deleted.
        for untouched in &entries[2..] {
            assert_eq!(untouched["state"], Value::Null);
        }
        assert!(
            notes[0].contains("3 entries") && notes[0].contains("knows 2"),
            "{notes:?}"
        );
        let notes = service_states(&mut entries, Err("access denied".into())).problems;
        assert_eq!(notes, ["access denied, so no service has its state"]);
    }

    #[test]
    fn a_path_on_a_volume_becomes_a_path_on_the_drive_that_volume_is() {
        let volumes = [
            forensickle_live::Volume {
                letter: "C:".into(),
                serial: 0x709f_9e16,
                device: r"\Device\HarddiskVolume3".into(),
                file_system: "NTFS".into(),
            },
            forensickle_live::Volume {
                letter: "D:".into(),
                serial: 0x8e25_7d6d,
                device: r"\Device\HarddiskVolume30".into(),
                file_system: "NTFS".into(),
            },
        ];
        let mut entries = vec![
            json!({"p": r"\VOLUME{01dc5c6b9f965acb-709f9e16}\WINDOWS\SYSTEM32\CMD.EXE", "f": null}),
            json!({"p": r"\VOLUME{01dc5bed257614d4-8e257d6d}\DEV\A.EXE", "f": null}),
            // A stick that is no longer plugged in.
            json!({"p": r"\VOLUME{0000000000000000-5cc6a6e2}\TOOL.EXE", "f": null}),
            // As Windows 8.1 and earlier record it; volume 3 is not volume 30.
            json!({"p": r"\DEVICE\HARDDISKVOLUME3\WINDOWS\NOTEPAD.EXE", "f": null}),
            json!({"p": r"\DEVICE\HARDDISKVOLUME30\X.EXE", "f": null}),
            json!({"p": r"\DEVICE\HARDDISKVOLUME9\X.EXE", "f": null}),
            json!({"p": null, "f": null}),
            json!({"p": r"\VOLUME{broken", "f": null}),
        ];
        let notes = drive_paths(&mut entries, &[("p", "f")], &volumes).notes;
        let placed: Vec<&Value> = entries.iter().map(|e| &e["f"]).collect();
        assert_eq!(placed[0], r"C:\WINDOWS\SYSTEM32\CMD.EXE");
        assert_eq!(placed[1], r"D:\DEV\A.EXE");
        assert_eq!(placed[2], &Value::Null);
        assert_eq!(placed[3], r"C:\WINDOWS\NOTEPAD.EXE");
        assert_eq!(placed[4], r"D:\X.EXE");
        assert_eq!(placed[5], &Value::Null);
        assert_eq!(placed[6], &Value::Null);
        assert_eq!(placed[7], &Value::Null);
        assert!(
            notes[0].starts_with("7 paths in p name a volume; 4 are on"),
            "{notes:?}"
        );
    }

    #[test]
    fn references_are_resolved_once_and_plain_text_is_left_alone() {
        let mut entries = vec![
            json!({"display_name": "@x.dll,-1", "display_name_text": null}),
            json!({"display_name": "@x.dll,-1", "display_name_text": null}),
            json!({"display_name": "Plain", "display_name_text": "Plain"}),
            json!({"display_name": "@gone.inf,%k%;Fallback", "display_name_text": "Fallback"}),
            json!({"display_name": null, "display_name_text": null}),
        ];
        let calls = std::cell::Cell::new(0);
        resolve_texts(
            &mut entries,
            &[("display_name", "display_name_text")],
            |stored| {
                calls.set(calls.get() + 1);
                (stored == "@x.dll,-1").then(|| "Print Spooler".to_string())
            },
        );
        assert_eq!(entries[0]["display_name_text"], "Print Spooler");
        assert_eq!(entries[1]["display_name_text"], "Print Spooler");
        assert_eq!(entries[2]["display_name_text"], "Plain");
        // Not resolved: what the parser worked out stays.
        assert_eq!(entries[3]["display_name_text"], "Fallback");
        assert_eq!(entries[4]["display_name_text"], Value::Null);
        assert_eq!(
            calls.get(),
            2,
            "each distinct reference is asked about once"
        );
    }
}
