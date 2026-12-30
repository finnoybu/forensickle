//! Standalone collection: run a profile once and write a single package.
//!
//! The package is a zip written in one pass. Sources are streamed from the
//! endpoint straight into it and hashed on the way, so nothing is staged on
//! the endpoint's disk and the only file created is the package itself, at
//! the location the operator chose.
//!
//! The work is shared between several lanes that go forward at the same
//! time (see `collect_on`). One writes the package; the others write beside
//! it, and what they wrote is moved into the package, compressed as it is,
//! when all are done, and the files beside it are removed. The tables NTFS
//! keeps of a whole drive (`$MFT`, the journals) have lanes of their own,
//! in which a table is kept while it is parsed and its entries are
//! compressed as the parser hands them over.
//!
//! Layout:
//!   manifest.json             identity, boot history, profile, and the outcome
//!                             per artifact
//!   collection.log            what the agent did, step by step, with times
//!   report.html               the report, made from the manifest and log; it
//!                             reads the results from the package when the
//!                             reader picks it (see `view::packed`). Not
//!                             evidence: it is made from what is.
//!   results/<artifact>.json   one result envelope per parsed artifact
//!   results/<artifact>.<n>.jsonl  the entries of an artifact with too many
//!                             to hold at once, one to a line, a file for
//!                             each source
//!   sources/<folder>/<name>   collected source files, each under its own
//!                             name, in a folder named for the folder it
//!                             was in on the endpoint (see `layout`). The
//!                             manifest says where each one was, and
//!                             `extract` puts them back there, for tools
//!                             that expect the original folder layout

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::watch::Moving;
use forensickle_core::envelope::read_method;
use forensickle_core::plan::{resolve, ArtifactSetting, ParseOn, Profile, RunMode};
use forensickle_core::profiles::Profiles;
use forensickle_core::registry::{PlatformConfig, SourceType};
use forensickle_core::snapshot::{self, Snapshot};
use forensickle_core::space::{self, Guarded};
use forensickle_core::{
    hash, paths, time, History, Identity, Platform, Registry, ResultEnvelope, SourceRecord,
};
use forensickle_parsers::{Content, SourceFile};

use crate::layout;
use serde::Serialize;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

pub const MANIFEST_VERSION: u32 = 2;

/// The agent's own account of the run, inside the package.
pub const LOG_NAME: &str = "collection.log";

#[derive(Debug, Serialize)]
pub struct Manifest {
    pub manifest_version: u32,
    /// A GUID for this one run. Two collections never share one, whatever
    /// machine they came from, so a tenant can never confuse them.
    pub collection_id: String,
    pub agent_version: &'static str,
    /// The commit the agent was built from, whether its source had been
    /// changed since, and when it was built.
    pub agent_build: forensickle_core::build::Build,
    pub mode: &'static str,
    pub identity: Identity,
    /// The machine's boot history as its own logs record it. A tenant
    /// checks that each package continues the last one's history; one that
    /// does not came from a different machine with the same instance ID.
    pub history: History,
    /// Whether the agent ran as Administrator or root. A run that did not
    /// is incomplete: see the notes on each artifact. Null if unknown.
    pub elevated: Option<bool>,
    /// On macOS, whether the system had given the agent Full Disk Access.
    /// A run without it was refused what macOS protects even from root:
    /// see the notes on each artifact. Absent where it could not be told
    /// or the system has no such thing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_disk_access: Option<bool>,
    /// Whether the machine keeps files' last-access times, as the
    /// collection found it set. Where it does, a source whose
    /// `read_method` is `file` may have had that time set by being read.
    /// Null where the system has no such setting or it could not be read.
    pub last_access: Option<forensickle_core::last_access::LastAccess>,
    pub profile_name: String,
    /// The files the profile asked for by pattern, as the definitions the
    /// collection worked from, so a package says what was asked for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asked: Vec<forensickle_core::registry::ArtifactDefinition>,
    /// UTC epoch milliseconds.
    pub started: i64,
    pub finished: i64,
    /// Present and true when the run was stopped before every artifact in
    /// the profile had been collected. The artifacts listed are complete;
    /// the rest were never started.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cancelled: bool,
    /// Where in the package the agent's log of the run is.
    pub log: &'static str,
    /// Where in the package its report is. The report is made from the
    /// manifest, the log and the results, and is not itself evidence.
    pub report: &'static str,
    pub artifacts: BTreeMap<String, Outcome>,
}

/// What a collection reports while it runs, for whoever is watching.
#[cfg_attr(not(feature = "gui"), allow(dead_code))]
pub enum Progress<'a> {
    /// About to start `artifact`, number `index` of `total`, counting from 1.
    Starting {
        artifact: &'a str,
        index: usize,
        total: usize,
    },
    /// `artifact` is done.
    Finished {
        artifact: &'a str,
        outcome: &'a Outcome,
        index: usize,
        total: usize,
    },
}

#[derive(Debug, Serialize)]
pub struct Outcome {
    /// parsed | collected | parsed_and_collected | no_sources |
    /// parser_not_ported | collector_not_ported | kept_by_macos | error
    pub status: &'static str,
    pub parse_on: ParseOn,
    pub entries: Option<usize>,
    pub result_path: Option<String>,
    pub source_files: Vec<SourceRecord>,
    /// What went wrong or was left out: unreadable files, patterns that
    /// could not be expanded, work that was stopped, a parse that failed.
    /// These are what an investigator has to weigh before relying on the
    /// artifact.
    pub messages: Vec<String>,
    /// How to read what is there: what the agent did by its own rules and
    /// what the results do and do not say (a place passed over because it
    /// could hold nothing, what a lookup found, a file too large to hash,
    /// an artifact no parser reads yet). Nothing here went wrong.
    pub notes: Vec<String>,
    pub duration_ms: i64,
    /// True when some of the artifact's work was stopped because it had got
    /// no further for `STALL_LIMIT` (see `watch`): what it gathered before
    /// is kept, and its notes say what was stopped. Left out when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
}

pub struct Run {
    pub package_path: PathBuf,
    pub manifest: Manifest,
}

type Zip = ZipWriter<Moving<Guarded<BufWriter<File>>>>;

/// A file of the package, in `folder`: writing to it stops before it
/// takes the last of the drive's room.
fn package_file(path: &Path, folder: &Path) -> io::Result<Zip> {
    Ok(ZipWriter::new(Moving::new(Guarded::new(
        BufWriter::new(File::create(path)?),
        folder,
    ))))
}

fn zip_err(e: zip::result::ZipError) -> io::Error {
    io::Error::other(e)
}

fn options() -> SimpleFileOptions {
    // large_file: a single event log or $MFT can pass 4 GiB.
    SimpleFileOptions::default().large_file(true)
}

fn safe_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.trim_matches('.').is_empty() {
        "unnamed".to_string()
    } else {
        cleaned
    }
}

/// The sources already written to the package, by package path, with the
/// hash and size of each. Two artifacts can name the same file; it is kept
/// once when both read the same bytes.
struct Written {
    ignore_case: bool,
    entries: HashMap<String, (String, String, u64)>,
    /// The lane this is, and the package paths every lane of the collection
    /// has taken, each with the lane that took it. Lanes are given work
    /// that shares no source, so that they never want the same path; if a
    /// file turns up that was not foreseen, the second lane to reach it
    /// keeps its reading to one side and never writes over the first's.
    lane: usize,
    claims: Claims,
}

/// What every lane of a collection has taken between them.
#[derive(Default)]
struct Taken {
    /// Package paths, each with the lane that took it.
    paths: HashMap<String, usize>,
    /// The name each folder of the endpoint has in the package, by that
    /// name, with the folder it stands for.
    folders: HashMap<String, String>,
}

type Claims = std::sync::Arc<std::sync::Mutex<Taken>>;

impl Written {
    #[cfg(test)]
    fn new(platform: Platform) -> Self {
        Written::for_lane(platform, 0, Claims::default())
    }

    fn for_lane(platform: Platform, lane: usize, claims: Claims) -> Self {
        Written {
            lane,
            claims,
            // Windows paths differ in case from one source to the next and
            // would land on one another when the package is extracted there.
            ignore_case: platform == Platform::Windows,
            entries: HashMap::new(),
        }
    }

    fn key(&self, entry: &str) -> String {
        if self.ignore_case {
            entry.to_lowercase()
        } else {
            entry.to_string()
        }
    }

    fn get(&self, entry: &str) -> Option<&(String, String, u64)> {
        self.entries.get(&self.key(entry))
    }

    /// Where the file at `original_path` goes in the package:
    /// `sources/<folder>/<name>`, the folder named by the start of the
    /// hash of the folder it was in (see `layout`). Two folders whose
    /// hashes start alike are told apart by more of the hash, so that no
    /// two folders of the endpoint are ever one folder of the package.
    fn stored(&self, original_path: &str) -> String {
        let (folder, name) = layout::folder_key(original_path, self.ignore_case);
        let hash = layout::folder_hash(&folder);
        let mut claims = self
            .claims
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut digits = layout::FOLDER_DIGITS;
        loop {
            let named = &hash[..digits.min(hash.len())];
            match claims.folders.get(named) {
                Some(taken) if *taken != folder && digits < hash.len() => digits += 8,
                Some(_) => return format!("sources/{named}/{name}"),
                None => {
                    claims.folders.insert(named.to_string(), folder);
                    return format!("sources/{named}/{name}");
                }
            }
        }
    }

    /// A path in the package nothing has been written to yet, for a file
    /// from `mirrored`: that path itself, or one to the side of it where an
    /// earlier reading of the file is already there.
    fn free(&self, mirrored: &str, artifact_id: &str) -> String {
        // Free here, and not taken by another lane. Taking it is done in
        // the same breath as finding it free.
        let mut claims = self
            .claims
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut mine = |entry: &str| {
            self.get(entry).is_none()
                && *claims.paths.entry(self.key(entry)).or_insert(self.lane) == self.lane
        };
        if mine(mirrored) {
            return mirrored.to_string();
        }
        let aside = format!(
            "sources_reread/{artifact_id}/{}",
            mirrored.strip_prefix("sources/").unwrap_or(mirrored)
        );
        let mut entry = aside.clone();
        let mut number = 2;
        while !mine(&entry) {
            entry = format!("{aside}.{number}");
            number += 1;
        }
        entry
    }

    /// Where a reading of a file belongs: where the package already holds
    /// the same bytes (`Err`), or a free path to write it to (`Ok`).
    fn place(&self, mirrored: &str, artifact_id: &str, sha256: &str) -> Result<String, String> {
        let aside = self.free(mirrored, artifact_id);
        let held = |entry: &str| {
            self.get(entry)
                .filter(|(_, held, _)| held == sha256)
                .map(|(first, _, _)| first.clone())
        };
        let aside_base = format!(
            "sources_reread/{artifact_id}/{}",
            mirrored.strip_prefix("sources/").unwrap_or(mirrored)
        );
        match held(mirrored).or_else(|| held(&aside_base)) {
            Some(first) => Err(first),
            None => Ok(aside),
        }
    }

    fn add(&mut self, entry: &str, sha256: &str, size: u64) {
        self.entries
            .entry(self.key(entry))
            .or_insert_with(|| (entry.to_string(), sha256.to_string(), size));
    }
}

/// A source's timestamps on the endpoint, UTC epoch milliseconds.
#[derive(Clone, Copy)]
struct Times {
    modified: Option<i64>,
    created: Option<i64>,
    accessed: Option<i64>,
    changed: Option<i64>,
}

/// One reading of a source that more than one artifact uses.
struct Reading {
    snapshot: Rc<Snapshot>,
    read_from_volume: bool,
    /// As they stood before the source was first opened.
    times: Times,
}

/// The sources more than one artifact in this collection will read. Each is
/// read once, when the first artifact reaches it, and that reading is handed
/// to the rest, so they all work from the same bytes at the same moment and
/// the file is read and hashed a single time. A reading is let go as soon as
/// the last artifact that wants it has had it.
struct Shared {
    ignore_case: bool,
    /// How many artifacts have yet to use each source.
    uses: HashMap<String, u32>,
    held: HashMap<String, Reading>,
}

impl Shared {
    /// Works out which sources are named more than once by the artifacts
    /// this profile will run.
    #[cfg(test)]
    fn plan(registry: &Registry, profile: &Profile, platform: Platform) -> Self {
        Shared::of(&sources_named(registry, profile, platform), platform)
    }

    /// From what each artifact names (see `sources_named`).
    fn of(named: &[(String, Vec<String>)], platform: Platform) -> Self {
        let mut shared = Shared {
            ignore_case: platform == Platform::Windows,
            uses: HashMap::new(),
            held: HashMap::new(),
        };
        for (_, sources) in named {
            for source in sources {
                *shared.uses.entry(source.clone()).or_default() += 1;
            }
        }
        shared.uses.retain(|_, uses| *uses > 1);
        shared
    }
}

/// The sources each artifact this profile will run names, as they are on
/// this machine now: every pattern written out. Paths are in lower case
/// where the platform does not tell case apart.
fn sources_named(
    registry: &Registry,
    profile: &Profile,
    platform: Platform,
) -> Vec<(String, Vec<String>)> {
    let mut named = Vec::new();
    {
        let shared = Shared {
            ignore_case: platform == Platform::Windows,
            uses: HashMap::new(),
            held: HashMap::new(),
        };
        for (artifact_id, setting) in &profile.artifacts {
            let Some((def, config)) = registry
                .get(artifact_id)
                .and_then(|d| Some((d, d.platform(platform)?)))
            else {
                continue;
            };
            if resolve(def, *setting, RunMode::Standalone).is_noop()
                || !matches!(
                    config.source_type,
                    SourceType::File
                        | SourceType::RegistryHive
                        | SourceType::SqliteDatabase
                        | SourceType::EseDatabase
                )
            {
                continue;
            }
            let sources =
                paths::expand_all_but(&on_every_drive(&config.source_paths), &config.skip_folders)
                    .paths
                    .iter()
                    .map(|path| shared.key(&path.display().to_string()))
                    .collect();
            named.push((artifact_id.clone(), sources));
        }
    }
    named
}

/// Sorts artifacts into groups that share no source with one another.
/// Two artifacts that name the same file are in the same group, and so is
/// anything that shares a file with either. A group is worked through by
/// one lane, in order, so each shared file is still read once and kept
/// once; different groups can be worked on at the same time. The largest
/// groups come first.
fn groups_sharing_nothing<'a>(
    wanted: &[(&'a String, ArtifactSetting)],
    named: &[(String, Vec<String>)],
) -> Vec<Vec<(&'a String, ArtifactSetting)>> {
    // Each artifact starts as a group of its own; naming a source another
    // names joins the two groups.
    let mut group: Vec<usize> = (0..wanted.len()).collect();
    fn head(group: &mut [usize], mut at: usize) -> usize {
        while group[at] != at {
            group[at] = group[group[at]];
            at = group[at];
        }
        at
    }
    let mut first_to_name: HashMap<&str, usize> = HashMap::new();
    for (index, (id, _)) in wanted.iter().enumerate() {
        let Some((_, sources)) = named.iter().find(|(named, _)| named == *id) else {
            continue;
        };
        for source in sources {
            match first_to_name.get(source.as_str()) {
                Some(&other) => {
                    let (a, b) = (head(&mut group, index), head(&mut group, other));
                    group[a.max(b)] = a.min(b);
                }
                None => {
                    first_to_name.insert(source, index);
                }
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<(&String, ArtifactSetting)>> = BTreeMap::new();
    for (index, item) in wanted.iter().enumerate() {
        groups
            .entry(head(&mut group, index))
            .or_default()
            .push(*item);
    }
    let mut groups: Vec<_> = groups.into_values().collect();
    groups.sort_by_key(|group| std::cmp::Reverse(group.len()));
    groups
}

/// The time allowed an artifact from which it is taken to be a long one.
const LONG: u64 = 1800;

/// Puts the groups holding an artifact allowed a long time before the
/// others, and leaves the order otherwise as it was. A lane takes the
/// next group when it has finished one, so what takes longest has to be
/// started first: begun last, it would go on alone after every other
/// lane was done, and the collection would take that much longer.
fn longest_first(groups: &mut [Group], allowed: &dyn Fn(&str) -> u64) {
    groups.sort_by_key(|group| !group.iter().any(|(id, _)| allowed(id) >= LONG));
}

impl Shared {
    fn key(&self, path: &str) -> String {
        if self.ignore_case {
            path.to_lowercase()
        } else {
            path.to_string()
        }
    }

    fn wants(&self, path: &str) -> bool {
        self.uses.contains_key(&self.key(path))
    }

    fn get(&self, path: &str) -> Option<&Reading> {
        self.held.get(&self.key(path))
    }

    fn keep(&mut self, path: &str, reading: Reading) {
        self.held.insert(self.key(path), reading);
    }

    /// One artifact has finished with `path`.
    fn used(&mut self, path: &str) {
        let key = self.key(path);
        if let Some(uses) = self.uses.get_mut(&key) {
            *uses -= 1;
            if *uses == 0 {
                self.uses.remove(&key);
                self.held.remove(&key);
            }
        }
    }
}

/// What one artifact leaves for the next.
struct State {
    written: Written,
    shared: Shared,
    log: Log,
    /// The ESE databases brought up to date from their logs so far.
    recovery: crate::recover::Recovery,
}

/// `collect_watched` with nobody watching and nothing to stop it.
#[cfg(test)]
pub fn collect(
    registry: &Registry,
    profile: &Profile,
    identity: &Identity,
    history: History,
    output_dir: &Path,
) -> io::Result<Run> {
    let never = std::sync::atomic::AtomicBool::new(false);
    collect_watched(
        registry,
        profile,
        identity,
        history,
        output_dir,
        &mut |_| {},
        &never,
    )
}

/// As `collect`, telling `watch` as each artifact starts and finishes, and
/// stopping before the next artifact once `cancel` is set. A cancelled run
/// still leaves a valid package holding what was finished, marked as such.
pub fn collect_watched(
    registry: &Registry,
    profile: &Profile,
    identity: &Identity,
    history: History,
    output_dir: &Path,
    watch: &mut dyn FnMut(Progress),
    cancel: &std::sync::atomic::AtomicBool,
) -> io::Result<Run> {
    let cores = std::thread::available_parallelism().map_or(1, |cores| cores.get());
    collect_on(
        registry, profile, identity, history, output_dir, watch, cancel, cores,
    )
}

/// A name in `folder` for a package called `base`, that no package there
/// has and none being written there will have: `base.zip`, or with a
/// number after it where that is taken. Names are stamped to the second,
/// and a second collection in the same second must not replace the first.
fn free_name(folder: &Path, base: &str) -> String {
    (1u32..)
        .map(|n| match n {
            1 => format!("{base}.zip"),
            n => format!("{base}-{n}.zip"),
        })
        .find(|name| {
            !folder.join(name).exists() && !folder.join(format!("{name}.partial")).exists()
        })
        .expect("there is always a next number")
}

/// Whether no program has `path` open: it can be opened with no other use
/// of it allowed. Only Windows can be asked this way; elsewhere nothing
/// is known, and the answer is no.
fn not_in_use(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(path)
            .is_ok()
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// What the log says of Windows' backup right, which turns it on: with it a
/// file whose permissions refuse administrators (one kept for the SYSTEM
/// account alone) is still read. Nothing elsewhere than on Windows.
fn backup_said(held: Option<bool>) -> Option<&'static str> {
    match held? {
        true => Some(
            "the backup right is held: a file whose permissions refuse administrators \
             is read with it",
        ),
        false => Some(
            "the backup right is not held, so a file whose permissions refuse \
             administrators is not read",
        ),
    }
}

/// Removes what a collection that was ended before it finished left in
/// `folder`: unfinished packages (`.partial`), working files beside them,
/// and folders a database was recovered in. Each is removed only if no
/// program has it open, since another collection may be writing to the
/// same folder; what is left is named. Returns what to say in the log.
fn clear_leftovers(folder: &Path) -> Vec<String> {
    let mine = format!("_{}_", std::process::id());
    let mut said = Vec::new();
    let Ok(entries) = std::fs::read_dir(folder) else {
        return said;
    };
    for path in entries.flatten().map(|entry| entry.path()) {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let is_dir = path.is_dir();
        let unfinished = !is_dir
            && ((name.starts_with("forensickle_") && name.ends_with(".partial"))
                || (name.starts_with(".forensickle-") && name.ends_with(".tmp")));
        let recovery =
            is_dir && name.starts_with("forensickle_ese_") && !name[15..].starts_with(&mine);
        if !unfinished && !recovery {
            continue;
        }
        let free = if is_dir {
            files_under(&path).iter().all(|file| not_in_use(file))
        } else {
            not_in_use(&path)
        };
        let removed = free
            && if is_dir {
                std::fs::remove_dir_all(&path).is_ok()
            } else {
                std::fs::remove_file(&path).is_ok()
            };
        said.push(if removed {
            format!("removed {name}, left in the output folder by a collection that did not finish")
        } else {
            format!(
                "{name} was left in the output folder by a collection that did not finish, or \
                 belongs to one under way; it is not removed"
            )
        });
    }
    said.sort();
    said
}

/// Every file in `folder`, however deep.
fn files_under(folder: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut waiting = vec![folder.to_path_buf()];
    while let Some(next) = waiting.pop() {
        for path in std::fs::read_dir(&next)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
        {
            if path.is_dir() {
                waiting.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

/// As `collect_watched`, on a machine with `cores` processors: how many
/// lanes the work is shared between follows from it (see `lanes_for`).
///
/// A collection is not started on a drive already down to its reserve.
/// One that ends in an error, whatever the error, takes its unfinished
/// files with it: a package under a temporary name is of no use to
/// anyone, and where the error was want of room they are what is using
/// it.
#[allow(clippy::too_many_arguments)]
fn collect_on(
    registry: &Registry,
    profile: &Profile,
    identity: &Identity,
    history: History,
    output_dir: &Path,
    watch: &mut dyn FnMut(Progress),
    cancel: &std::sync::atomic::AtomicBool,
    cores: usize,
) -> io::Result<Run> {
    std::fs::create_dir_all(output_dir)?;
    space::check(output_dir)?;
    // What the profile asks to be looked for in shadow copies as well.
    forensickle_live::look_in_shadow_copies(
        profile
            .files
            .iter()
            .filter(|file| file.shadow_copies)
            .map(|file| (file.name.clone(), file.patterns.clone()))
            .collect(),
    );
    let listed = |folder: &Path| -> Vec<PathBuf> {
        std::fs::read_dir(folder)
            .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
            .unwrap_or_default()
    };
    let before = listed(output_dir);
    let run = collect_run(
        registry, profile, identity, history, output_dir, watch, cancel, cores,
    );
    if run.is_err() {
        let working = format!(".forensickle-{}-", std::process::id());
        for path in listed(output_dir) {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let unfinished = name.ends_with(".partial")
                || (name.starts_with(&working) && name.ends_with(".tmp"));
            if unfinished && !before.contains(&path) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    run
}

#[allow(clippy::too_many_arguments)]
fn collect_run(
    registry: &Registry,
    profile: &Profile,
    identity: &Identity,
    history: History,
    output_dir: &Path,
    watch: &mut dyn FnMut(Progress),
    cancel: &std::sync::atomic::AtomicBool,
    cores: usize,
) -> io::Result<Run> {
    let platform = Platform::current();
    let started = time::epoch_ms_now();
    let collection_id = forensickle_core::guid::new_guid(started).map_err(io::Error::other)?;
    std::fs::create_dir_all(output_dir)?;

    // Before this collection makes files of its own: what an earlier one
    // that was ended left behind.
    let leftovers = clear_leftovers(output_dir);
    let file_name = free_name(
        output_dir,
        &format!(
            "forensickle_{}_{}",
            safe_name(&identity.hostname),
            time::utc_stamp(started)
        ),
    );
    let package_path = output_dir.join(&file_name);
    // Written under a temporary name so an interrupted run can never be
    // mistaken for a complete package.
    let partial_path = output_dir.join(format!("{file_name}.partial"));
    let mut zip = package_file(&partial_path, output_dir)?;

    let profiles = Profiles::load();
    let shared = SharedTables::default();
    let host = Host {
        identity,
        platform,
        profiles: &profiles,
        work_dir: output_dir,
        shared: &shared,
    };
    let mut log = Log::default();
    log.line(format!(
        "Forensickle agent {} on {} ({}), collection {collection_id}",
        forensickle_core::build::describe(),
        identity.hostname,
        platform.as_str()
    ));
    // Profiles kept somewhere other than the usual folder are searched
    // too; one that cannot be is said here, once, and not in every
    // per-user artifact's notes.
    for note in paths::profile_notes(&profiles, &|name| std::env::var(name).ok()) {
        log.line(note);
    }
    log.line(format!(
        "profile '{}', {} artifact(s); {}; writing to {}",
        profile.name,
        profile.artifacts.len(),
        match forensickle_core::privilege::is_elevated() {
            Some(true) => "elevated",
            Some(false) => "not elevated",
            None => "elevation unknown",
        },
        output_dir.display()
    ));
    if forensickle_core::privilege::full_disk_access() == Some(false) {
        log.line(forensickle_core::privilege::NEEDS_DISK_ACCESS);
    }
    if let Some(said) = backup_said(forensickle_core::privilege::backup()) {
        log.line(said);
    }
    for said in leftovers {
        log.line(said);
    }
    if let Some(free) = space::free(output_dir) {
        log.line(format!(
            "{} free on the drive written to; {} of it is always left free",
            space::size(free),
            space::size(space::RESERVE)
        ));
    }
    // What will actually run: an artifact asked for nothing is passed over.
    let wanted: Vec<(&String, ArtifactSetting)> = profile
        .artifacts
        .iter()
        .filter(|(id, setting)| {
            registry
                .get(id)
                .filter(|def| def.platform(platform).is_some())
                .is_none_or(|def| !resolve(def, **setting, RunMode::Standalone).is_noop())
        })
        .map(|(id, setting)| (id, *setting))
        .collect();
    let total = wanted.len();
    // Several lanes, worked at the same time. The tables NTFS keeps of a
    // whole drive take longer than everything else together and share no
    // source with anything, so they have lanes of their own. The rest are
    // sorted into groups that share no source with one another, and each
    // lane takes the next group and works through it in order: a file two
    // artifacts name is still read once and kept once.
    let named = sources_named(registry, profile, platform);
    let (tables, others): (Vec<_>, Vec<_>) = wanted.into_iter().partition(|(id, _)| {
        registry
            .get(id)
            .and_then(|def| def.platform(platform))
            .is_some_and(|config| config.source_type == SourceType::NtfsArtifact)
    });
    let mut others = groups_sharing_nothing(&others, &named);
    longest_first(&mut others, &|id| {
        registry.get(id).map_or(0, |def| def.timeout)
    });
    // The file tables are shared out a drive at a time, and put back
    // together as the artifacts they are. Each drive's table is read from
    // the disk the drive is on, so two on one disk are not read at once
    // unless the disk is one that does not mind.
    let mut table_work = Tables {
        waiting: Vec::new(),
        busy: HashMap::new(),
        settled: std::collections::HashSet::new(),
        running: 0,
        tables: Vec::new(),
    };
    for (id, setting) in &tables {
        let Some((def, config)) = registry
            .get(id)
            .and_then(|def| Some((def, def.platform(platform)?)))
        else {
            continue;
        };
        let task = resolve(def, *setting, RunMode::Standalone);
        let mut notes = Vec::new();
        let paths = ntfs_paths(&config.source_paths, &mut notes);
        for (index, path) in paths.iter().enumerate() {
            let (disk, at_once, said) = disk_of(path);
            log.line(format!("{}: {said}", path.display()));
            table_work.waiting.push(Unit {
                table: table_work.tables.len(),
                number: index + 1,
                path: path.clone(),
                disk,
                at_once,
                after: None,
            });
        }
        table_work.tables.push(Table {
            id,
            config,
            parse_on: task.parse_on,
            collect_source: task.collect_source,
            left: paths.len(),
            done: Vec::new(),
            began: None,
            notes,
        });
    }
    // A drive whose file table and folders' indexes are both read: the
    // table's copy is kept for the indexes, which wait for it.
    let tables_read: std::collections::HashSet<String> = table_work
        .waiting
        .iter()
        .filter(|unit| names_file(&unit.path, "$MFT"))
        .map(|unit| drive_of(&unit.path))
        .collect();
    for unit in &mut table_work.waiting {
        let drive = drive_of(&unit.path);
        if names_file(&unit.path, "$I30") && tables_read.contains(&drive) {
            shared.want(drive.clone());
            unit.after = Some(drive);
        }
    }
    let (table_lanes, other_lanes) = lanes_for(cores, table_work.waiting.len(), others.len());
    log.line(format!(
        "{} lane(s) for the {} file table(s) and {} for the {} group(s) of other artifacts \
         that share no source",
        table_lanes,
        table_work.waiting.len(),
        other_lanes,
        others.len()
    ));
    let tables = TableWork {
        state: std::sync::Mutex::new(table_work),
        turn: std::sync::Condvar::new(),
    };
    let others = std::sync::Mutex::new(std::collections::VecDeque::from(others));
    // One lane writes the package itself. Each of the others writes beside
    // it, and what it wrote is moved into the package, as it is, when all
    // are done. A lane for the tables writes two files: entries in one
    // and, written at the same time as they are parsed, the tables
    // themselves in the other.
    let beside = |what: String| output_dir.join(format!("{file_name}.{what}.partial"));
    let mut sides: Vec<(PathBuf, Zip)> = Vec::new();
    let mut names: Vec<String> = (1..other_lanes).map(|n| format!("lane-{n}")).collect();
    for n in 0..table_lanes {
        names.extend([format!("tables-{n}"), format!("tables-{n}-kept")]);
    }
    for name in names {
        let path = beside(name);
        match package_file(&path, output_dir) {
            Ok(writer) => sides.push((path, writer)),
            Err(e) => {
                for (made, writer) in sides.drain(..) {
                    drop(writer);
                    let _ = std::fs::remove_file(made);
                }
                return Err(e);
            }
        }
    }
    let side_paths: Vec<PathBuf> = sides.iter().map(|(path, _)| path.clone()).collect();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let common = Common {
        registry,
        host: &host,
        cancel,
        stop: &stop,
        named: &named,
        claims: Claims::default(),
        looked: crate::enrich::start_collection(),
    };
    let mut artifacts = BTreeMap::new();
    let ran = std::thread::scope(|scope| {
        let (tell, told) = std::sync::mpsc::channel::<Told>();
        let (common, tables, others) = (&common, &tables, &others);
        let mut lanes = Vec::new();
        let mut side = sides.iter_mut().map(|(_, zip)| zip);
        let mut package = Some(&mut zip);
        for lane in 0..other_lanes {
            let zip = package
                .take()
                .or_else(|| side.next())
                .expect("a file for each lane");
            let tell = tell.clone();
            lanes.push(scope.spawn(move || run_lane(lane, others, zip, None, common, tell)));
        }
        for lane in 0..table_lanes {
            let (zip, kept) = (side.next(), side.next());
            let zip = zip.expect("a file for each lane");
            let tell = tell.clone();
            lanes.push(scope.spawn(move || {
                run_table_lane(other_lanes + lane, tables, zip, kept, common, tell)
            }));
        }
        drop(tell);
        // Whoever is watching hears of each start and finish as it happens.
        let mut done = 0;
        for message in told {
            match message {
                Told::Starting(artifact) => {
                    watch(Progress::Starting {
                        artifact: &artifact,
                        index: (done + 1).min(total).max(1),
                        total,
                    });
                }
                Told::Finished(artifact, outcome) => {
                    done += 1;
                    watch(Progress::Finished {
                        artifact: &artifact,
                        outcome: &outcome,
                        index: done,
                        total,
                    });
                    artifacts.insert(artifact, *outcome);
                }
            }
        }
        lanes
            .into_iter()
            .map(|lane| {
                lane.join().unwrap_or_else(|_| {
                    Err(io::Error::other(
                        "a part of the collection stopped unexpectedly",
                    ))
                })
            })
            .collect::<Vec<_>>()
    });
    // Whatever happened, nothing is left beside the package.
    let tidy = || {
        for path in &side_paths {
            let _ = std::fs::remove_file(path);
        }
    };
    let mut cancelled = false;
    for lane in ran {
        match lane {
            Ok((lines, stopped)) => {
                log.0.extend(lines.0);
                cancelled |= stopped;
            }
            Err(e) => {
                drop(sides);
                tidy();
                return Err(e);
            }
        }
    }
    // A table artifact none of whose drives was read (it names none), or
    // not all of them (the collection was stopped), is put together from
    // what there is.
    {
        let mut state = tables
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for table in &mut state.tables {
            if artifacts.contains_key(table.id) || (table.began.is_none() && table.left > 0) {
                continue;
            }
            let mut pieces = std::mem::take(&mut table.done);
            if pieces.is_empty() {
                let nothing = Outcome {
                    status: "no_sources",
                    parse_on: table.parse_on,
                    entries: None,
                    result_path: None,
                    source_files: Vec::new(),
                    messages: Vec::new(),
                    notes: Vec::new(),
                    duration_ms: 0,
                    incomplete: false,
                };
                pieces.push((
                    0,
                    Piece {
                        outcome: nothing,
                        parts: Vec::new(),
                        count: 0,
                        summary: serde_json::Value::Null,
                        parsed_any: false,
                    },
                ));
            }
            let mut notes = std::mem::take(&mut table.notes);
            if table.left > 0 {
                notes.push(format!(
                    "the collection was stopped before {} of its sources had been read",
                    table.left
                ));
            }
            let began = table.began.unwrap_or_else(time::epoch_ms_now);
            let made = table_outcome(
                &mut zip,
                table.id,
                &host,
                table.collect_source,
                pieces,
                notes,
                began,
            );
            match made {
                Ok(mut outcome) => {
                    log_outcome(&mut log, table.id, &mut outcome);
                    artifacts.insert(table.id.clone(), outcome);
                }
                Err(e) => {
                    drop(state);
                    drop(sides);
                    tidy();
                    return Err(e);
                }
            }
        }
    }
    // The log is in the order things happened, whichever lane they
    // happened in. Its lines begin with the time, so sorting them sorts
    // that; lines of the same millisecond keep the order they were in.
    log.0.sort_by(|a, b| a.get(..24).cmp(&b.get(..24)));
    if !sides.is_empty() {
        let began = std::time::Instant::now();
        let moved = (|| -> io::Result<u64> {
            let mut bytes = 0;
            for (path, writer) in sides {
                let mut inner = writer.finish().map_err(zip_err)?;
                inner.flush()?;
                drop(inner);
                bytes += std::fs::metadata(&path)?.len();
                let archive = zip::ZipArchive::new(io::BufReader::new(File::open(&path)?))
                    .map_err(zip_err)?;
                zip.merge_archive(archive).map_err(zip_err)?;
                // Let go of as it is moved, so that the most ever beside
                // the package is what the lanes wrote.
                let _ = std::fs::remove_file(&path);
            }
            Ok(bytes)
        })();
        tidy();
        log.line(format!(
            "{} bytes written beside the package by the other lanes moved into it as they were \
             written, in {:.1} s",
            moved?,
            began.elapsed().as_secs_f64()
        ));
    }

    let manifest = Manifest {
        manifest_version: MANIFEST_VERSION,
        collection_id,
        agent_version: forensickle_core::build::VERSION,
        agent_build: forensickle_core::build::build(),
        mode: "standalone",
        identity: identity.clone(),
        history,
        elevated: forensickle_core::privilege::is_elevated(),
        full_disk_access: forensickle_core::privilege::full_disk_access(),
        last_access: forensickle_core::last_access::now(),
        profile_name: profile.name.clone(),
        asked: profile
            .asked(Platform::current())
            .into_iter()
            .map(|(definition, _)| definition)
            .collect(),
        started,
        finished: time::epoch_ms_now(),
        cancelled,
        log: LOG_NAME,
        report: crate::view::REPORT_NAME,
        artifacts,
    };
    // What the collection cost the endpoint at its most, for whoever has
    // to judge whether a machine can spare it.
    if let Some(peak) = forensickle_live::peak_memory() {
        log.line(format!(
            "the most memory held at one time: {}",
            space::size(peak)
        ));
    }
    log.line(if cancelled {
        "collection stopped before every artifact was collected"
    } else {
        "collection finished"
    });
    zip.start_file(LOG_NAME, options()).map_err(zip_err)?;
    zip.write_all(log.text().as_bytes())?;
    zip.start_file("manifest.json", options())
        .map_err(zip_err)?;
    serde_json::to_writer_pretty(&mut zip, &manifest).map_err(io::Error::other)?;
    // The report goes in last, as it is made from the manifest and the log.
    let described = serde_json::to_value(&manifest).map_err(io::Error::other)?;
    zip.start_file(crate::view::REPORT_NAME, options())
        .map_err(zip_err)?;
    zip.write_all(crate::view::packed(&described, &log.text(), &file_name, registry).as_bytes())?;

    let mut inner = zip.finish().map_err(zip_err)?;
    inner.flush()?;
    inner.get_ref().get_ref().get_ref().sync_all()?;
    drop(inner);
    std::fs::rename(&partial_path, &package_path)?;
    Ok(Run {
        package_path,
        manifest,
    })
}

/// What a lane says to whoever is watching the collection.
enum Told {
    Starting(String),
    Finished(String, Box<Outcome>),
}

/// Says in the log what an artifact came to: each source, each note, and
/// the outcome.
fn log_outcome(log: &mut Log, artifact_id: &str, outcome: &mut Outcome) {
    let refused = outcome.messages.iter().any(|said| said.contains(REFUSED));
    let had_access = refused && forensickle_core::privilege::full_disk_access() == Some(true);
    outcome.messages = sealed_folders(std::mem::take(&mut outcome.messages), had_access);
    if kept_by_macos(outcome) {
        outcome.status = KEPT_BY_MACOS;
    }
    // Work stopped anywhere in the artifact says so in its notes.
    if outcome
        .messages
        .iter()
        .any(|message| message.contains(crate::watch::STALL_MARK))
    {
        outcome.incomplete = true;
    }
    for source in &outcome.source_files {
        log.line(format!(
            "{artifact_id}: source {} ({} bytes, SHA-256 {}){}{}",
            source.original_path,
            source.size,
            source.sha256,
            if source.read_from_volume {
                ", read from the volume"
            } else {
                ""
            },
            match &source.package_path {
                Some(kept) => format!(", kept as {kept}"),
                None => ", not kept".to_string(),
            }
        ));
    }
    for message in &outcome.messages {
        log.line(format!("{artifact_id}: problem: {message}"));
    }
    for note in &outcome.notes {
        log.line(format!("{artifact_id}: note: {note}"));
    }
    // The most memory held up to here: it only ever rises, so the artifact
    // it rose at is the one that cost it (or one that ran beside it).
    log.line(format!(
        "{artifact_id}: finished, {}{} in {:.1} s{}",
        outcome.status,
        match outcome.entries {
            Some(entries) => format!(", {entries} entries"),
            None => String::new(),
        },
        outcome.duration_ms as f64 / 1000.0,
        match forensickle_live::peak_memory() {
            Some(peak) => format!("; most memory held so far {}", space::size(peak)),
            None => String::new(),
        }
    ));
}

/// One table of one drive: the unit the file tables are shared out in.
struct Unit {
    /// Which of the collection's table artifacts it is part of.
    table: usize,
    /// The number of its file of entries: its place among the artifact's
    /// sources, so that a drive has the same number on every run.
    number: usize,
    path: PathBuf,
    /// The physical disk it is read from, as far as that is known, and how
    /// many tables may be read from that disk at once.
    disk: String,
    at_once: usize,
    /// The drive whose file table must have been read before this is
    /// begun: for the folders' indexes, which are found from the copy of
    /// that table (see `SharedTables`).
    after: Option<String>,
}

/// A table artifact being put together from its drives.
struct Table<'a> {
    id: &'a String,
    config: &'a PlatformConfig,
    parse_on: ParseOn,
    collect_source: bool,
    /// Drives not yet finished.
    left: usize,
    done: Vec<(usize, Piece)>,
    /// When its first drive was begun.
    began: Option<i64>,
    /// What was found out while its sources were listed.
    notes: Vec<String>,
}

struct Tables<'a> {
    waiting: Vec<Unit>,
    /// How many tables are being read from each disk now.
    busy: HashMap<String, usize>,
    /// The drives whose file table has been read (or could not be).
    settled: std::collections::HashSet<String>,
    /// How many tables are being worked on now, read or not.
    running: usize,
    tables: Vec<Table<'a>>,
}

/// The file tables' work, and a bell for a lane waiting on a disk.
struct TableWork<'a> {
    state: std::sync::Mutex<Tables<'a>>,
    turn: std::sync::Condvar,
}

/// The disk a table is read from, named so that two tables on one disk
/// have the same name, and how many may be read from it at once: one from
/// a disk that seeks (two readers there only get in each other's way), two
/// from one that does not. Where the disk cannot be learned, the volume
/// stands for it and is read one table at a time.
fn disk_of(path: &Path) -> (String, usize, String) {
    match forensickle_core::rawread::disks_under(path) {
        Some(disks) => {
            let numbers: Vec<String> = disks.numbers.iter().map(u32::to_string).collect();
            let name = format!("disk {}", numbers.join("+"));
            let (at_once, kind) = match disks.seeks {
                Some(false) => (
                    2,
                    "which does not seek, so two tables are read from it at once",
                ),
                Some(true) => (1, "which seeks, so one table is read from it at a time"),
                None => (
                    1,
                    "which does not say whether it seeks, so one table is read from it at a time",
                ),
            };
            let said = format!("on {name}, {kind}");
            (name, at_once, said)
        }
        None => {
            let volume = match path.components().next() {
                Some(std::path::Component::Prefix(prefix)) => {
                    prefix.as_os_str().to_string_lossy().to_uppercase()
                }
                _ => path.display().to_string(),
            };
            let said = "on a disk that could not be learned, so one table is read from the volume at a time".to_string();
            (volume, 1, said)
        }
    }
}

/// Takes tables from `work` until there are none it may start, writing
/// each drive's to `zip` (and the table itself to `kept` while it is
/// parsed). The lane that finishes an artifact's last drive puts the
/// artifact together.
fn run_table_lane(
    lane: usize,
    work: &TableWork,
    zip: &mut Zip,
    kept: Option<&mut Zip>,
    common: &Common,
    tell: std::sync::mpsc::Sender<Told>,
) -> io::Result<(Log, bool)> {
    let done = run_tables(lane, work, zip, kept, common, tell);
    if done.is_err() {
        common
            .stop
            .store(true, std::sync::atomic::Ordering::Relaxed);
        work.turn.notify_all();
    }
    done
}

fn run_tables(
    lane: usize,
    work: &TableWork,
    zip: &mut Zip,
    mut kept: Option<&mut Zip>,
    common: &Common,
    tell: std::sync::mpsc::Sender<Told>,
) -> io::Result<(Log, bool)> {
    use std::sync::atomic::Ordering::Relaxed;
    let host = common.host;
    let mut log = Log::default();
    let mut written = Written::for_lane(host.platform, lane, common.claims.clone());
    let lock = || {
        work.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    };
    loop {
        // The next table whose disk is free. If all that are left are on
        // disks in use, wait for one of those to be let go.
        let taken = {
            let mut state = lock();
            loop {
                if common.cancel.load(Relaxed) || common.stop.load(Relaxed) {
                    return Ok((log, common.cancel.load(Relaxed)));
                }
                let disk_free =
                    |unit: &Unit| state.busy.get(&unit.disk).copied().unwrap_or(0) < unit.at_once;
                let mut free = state.waiting.iter().position(|unit| {
                    disk_free(unit)
                        && unit
                            .after
                            .as_ref()
                            .is_none_or(|drive| state.settled.contains(drive))
                });
                // Nothing is being worked on that could settle what the rest
                // wait for: they wait no longer.
                if free.is_none() && state.running == 0 {
                    free = state.waiting.iter().position(disk_free);
                }
                if let Some(at) = free {
                    let unit = state.waiting.remove(at);
                    *state.busy.entry(unit.disk.clone()).or_default() += 1;
                    state.running += 1;
                    let table = &mut state.tables[unit.table];
                    let first = table.began.is_none();
                    table.began.get_or_insert_with(time::epoch_ms_now);
                    let task = (table.id, table.config, table.parse_on, table.collect_source);
                    break Some((unit, first, task));
                }
                if state.waiting.is_empty() {
                    break None;
                }
                state = work
                    .turn
                    .wait_timeout(state, std::time::Duration::from_millis(250))
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .0;
            }
        };
        let Some((unit, first, (id, config, parse_on, collect_source))) = taken else {
            return Ok((log, false));
        };
        if first {
            let _ = tell.send(Told::Starting(id.to_string()));
            log.line(format!("{id}: started"));
        }
        let fresh = Outcome {
            status: "no_sources",
            parse_on,
            entries: None,
            result_path: None,
            source_files: Vec::new(),
            messages: Vec::new(),
            notes: Vec::new(),
            duration_ms: 0,
            incomplete: false,
        };
        // The disk is let go once the table has been read from it, while
        // what was read is still being parsed and written: the next table
        // on that disk need not wait for that.
        let released = std::cell::Cell::new(false);
        let is_file_table = names_file(&unit.path, "$MFT");
        let release = || {
            if released.replace(true) {
                return;
            }
            let mut state = lock();
            if let Some(busy) = state.busy.get_mut(&unit.disk) {
                *busy = busy.saturating_sub(1);
            }
            if is_file_table {
                state.settled.insert(drive_of(&unit.path));
            }
            work.turn.notify_all();
        };
        // A fault in the work on one drive's table is that artifact's
        // error, as it is for the artifacts worked on in groups (see
        // `run_groups`). The other drives and the other tables are still
        // read, and the package still has its manifest.
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ntfs_piece(
                zip,
                kept.as_deref_mut(),
                id,
                config,
                parse_on,
                collect_source,
                host,
                &mut log,
                &mut written,
                fresh,
                false,
                Some((unit.path.clone(), unit.number)),
                &release,
            )
        }));
        let piece = match ran {
            Ok(piece) => piece,
            Err(fault) => {
                let mut outcome = faulted(parse_on, &*fault);
                // An artifact of several drives says which one it was.
                for message in &mut outcome.messages {
                    *message = format!("{}: {message}", unit.path.display());
                }
                log.line(format!("{id}: {}", outcome.messages.join("; ")));
                Ok(Piece {
                    outcome,
                    parts: Vec::new(),
                    count: 0,
                    summary: serde_json::Value::Null,
                    parsed_any: false,
                })
            }
        };
        // The disk is let go whatever came of it.
        release();
        let whole = {
            let mut state = lock();
            state.running -= 1;
            work.turn.notify_all();
            let table = &mut state.tables[unit.table];
            table.done.push((unit.number, piece?));
            table.left -= 1;
            (table.left == 0).then(|| {
                (
                    std::mem::take(&mut table.done),
                    std::mem::take(&mut table.notes),
                    table.began.unwrap_or_else(time::epoch_ms_now),
                )
            })
        };
        if let Some((pieces, notes, began)) = whole {
            let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                table_outcome(zip, id, host, collect_source, pieces, notes, began)
            }));
            let mut outcome = match ran {
                Ok(outcome) => outcome?,
                Err(fault) => faulted(parse_on, &*fault),
            };
            log_outcome(&mut log, id, &mut outcome);
            let _ = tell.send(Told::Finished(id.to_string(), Box::new(outcome)));
        }
    }
}

/// One table artifact from its drives' pieces, in the order of the drives.
fn table_outcome(
    zip: &mut Zip,
    id: &str,
    host: &Host,
    collect_source: bool,
    mut pieces: Vec<(usize, Piece)>,
    notes: Vec<String>,
    began: i64,
) -> io::Result<Outcome> {
    pieces.sort_by_key(|(number, _)| *number);
    let pieces = pieces.into_iter().map(|(_, piece)| piece).collect();
    let mut outcome = ntfs_finish(zip, id, host, collect_source, pieces)?;
    // What was found out while the sources were listed comes first.
    let (passed_over, wrong): (Vec<String>, Vec<String>) = notes
        .into_iter()
        .partition(|note| note.ends_with(PASSED_OVER));
    outcome.messages.splice(0..0, wrong);
    outcome.notes.splice(0..0, passed_over);
    if outcome.source_files.is_empty() && went_wrong(&outcome.messages) {
        outcome.status = "error";
    }
    outcome.duration_ms = time::epoch_ms_now() - began;
    Ok(outcome)
}

/// The outcome of an artifact the work on which stopped with a fault in
/// the agent itself (a panic), with what the fault said.
fn faulted(parse_on: ParseOn, fault: &(dyn std::any::Any + Send)) -> Outcome {
    let said = fault
        .downcast_ref::<&str>()
        .map(|said| said.to_string())
        .or_else(|| fault.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "no reason was given".to_string());
    Outcome {
        status: "error",
        parse_on,
        entries: None,
        result_path: None,
        source_files: Vec::new(),
        messages: vec![format!(
            "the agent failed while working on this artifact ({said}); what the package \
             holds of it, if anything, is not complete. This is a fault in the agent and \
             not in the machine it was run on"
        )],
        notes: Vec::new(),
        duration_ms: 0,
        incomplete: true,
    }
}

/// What every lane of a collection is given.
struct Common<'a> {
    registry: &'a Registry,
    host: &'a Host<'a>,
    /// Set by whoever asked for the collection, to stop it.
    cancel: &'a std::sync::atomic::AtomicBool,
    /// Set by a lane that could not write, to stop the others.
    stop: &'a std::sync::atomic::AtomicBool,
    /// The sources each artifact names (see `sources_named`).
    named: &'a [(String, Vec<String>)],
    claims: Claims,
    looked: crate::enrich::Looked,
}

/// A group of artifacts one lane works through, in order.
type Group<'a> = Vec<(&'a String, ArtifactSetting)>;

/// How many lanes work on the file tables and how many on the rest, on a
/// machine with this many processors. A lane for the tables keeps three
/// busy (keeping a table, parsing it, compressing what was parsed) and any
/// other lane one or two: so one lane for the tables for every four
/// processors, up to four, and one, two or three for the rest. Never more
/// lanes than there is work for.
fn lanes_for(cores: usize, tables: usize, other_groups: usize) -> (usize, usize) {
    let for_tables = (cores / 4).clamp(1, 4);
    let for_others = match cores {
        0..=3 => 1,
        4..=7 => 2,
        _ => 3,
    };
    (for_tables.min(tables), for_others.min(other_groups).max(1))
}

/// Takes groups from `work` until there are none, working through each in
/// order and writing to `zip`. Gives back its log and whether it was
/// stopped before the end. `kept` is a second package that sources may be
/// put in while they are being parsed (see `run_ntfs`).
fn run_lane(
    lane: usize,
    work: &std::sync::Mutex<std::collections::VecDeque<Group>>,
    zip: &mut Zip,
    kept: Option<&mut Zip>,
    common: &Common,
    tell: std::sync::mpsc::Sender<Told>,
) -> io::Result<(Log, bool)> {
    let done = run_groups(lane, work, zip, kept, common, tell);
    if done.is_err() {
        common
            .stop
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
    done
}

fn run_groups(
    lane: usize,
    work: &std::sync::Mutex<std::collections::VecDeque<Group>>,
    zip: &mut Zip,
    mut kept: Option<&mut Zip>,
    common: &Common,
    tell: std::sync::mpsc::Sender<Told>,
) -> io::Result<(Log, bool)> {
    use std::sync::atomic::Ordering::Relaxed;
    let Common {
        registry,
        host,
        cancel,
        stop,
        ..
    } = *common;
    let platform = host.platform;
    // A file several artifacts name is looked up once in a collection,
    // whichever lane comes to it first.
    crate::enrich::join_collection(common.looked.clone());
    let mut state = State {
        written: Written::for_lane(platform, lane, common.claims.clone()),
        shared: Shared::of(common.named, platform),
        log: Log::default(),
        recovery: crate::recover::Recovery::new(),
    };
    let mut stopped = false;
    let next = || {
        work.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    };
    let wanted = std::iter::from_fn(next).flatten();
    for (artifact_id, setting) in wanted {
        let artifact_id: &str = artifact_id;
        // Asked to stop, or the other lane could not write the package.
        if cancel.load(Relaxed) || stop.load(Relaxed) {
            stopped = cancel.load(Relaxed);
            break;
        }
        let _ = tell.send(Told::Starting(artifact_id.to_string()));
        let t0 = time::epoch_ms_now();
        state.log.line(format!("{artifact_id}: started"));
        let mut outcome = match registry
            .get(artifact_id)
            .and_then(|d| Some((d, d.platform(platform)?)))
        {
            None => Outcome {
                status: "error",
                parse_on: ParseOn::None,
                entries: None,
                result_path: None,
                source_files: Vec::new(),
                messages: vec![format!("not a known artifact on {}", platform.as_str())],
                notes: Vec::new(),
                duration_ms: 0,
                incomplete: false,
            },
            Some((def, config)) => {
                let task = resolve(def, setting, RunMode::Standalone);
                // A fault in the work on one artifact is that artifact's
                // error. The others are still collected, and the package
                // still has its manifest.
                let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_artifact(
                        zip,
                        kept.as_deref_mut(),
                        artifact_id,
                        config,
                        task.parse_on,
                        task.collect_source,
                        host,
                        &mut state,
                    )
                }));
                match ran {
                    Ok(outcome) => outcome?,
                    Err(fault) => faulted(task.parse_on, &*fault),
                }
            }
        };
        outcome.duration_ms = time::epoch_ms_now() - t0;
        log_outcome(&mut state.log, artifact_id, &mut outcome);
        let _ = tell.send(Told::Finished(artifact_id.to_string(), Box::new(outcome)));
    }
    Ok((state.log, stopped))
}

/// What every artifact needs to know about the machine it runs on.
#[derive(Clone, Copy)]
struct Host<'a> {
    identity: &'a Identity,
    platform: Platform,
    profiles: &'a Profiles,
    /// Where a source too large for memory is copied while it is parsed:
    /// the folder the package is being written to.
    work_dir: &'a Path,
    /// Copies of drives' file tables, kept for the folders' indexes.
    shared: &'a SharedTables,
}

/// A drive's file table, read once for its own artifact and given again to
/// the artifact that reads every folder's index (`ntfs_indexes`), which
/// needs the whole table to find the folders. Reading the table a second
/// time from the volume costs as long as the first: on a large spinning
/// disk, the better part of a minute.
#[derive(Default)]
struct SharedTables {
    /// The drives whose table is wanted again, as `C:`.
    wanted: std::sync::Mutex<std::collections::HashSet<String>>,
    copies: std::sync::Mutex<HashMap<String, std::sync::Arc<Snapshot>>>,
}

impl SharedTables {
    fn want(&self, drive: String) {
        self.wanted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(drive);
    }

    fn wanted(&self, drive: &str) -> bool {
        self.wanted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(drive)
    }

    /// Keeps a drive's table, if it is wanted again.
    fn offer(&self, drive: String, copy: std::sync::Arc<Snapshot>) {
        if self.wanted(&drive) {
            self.copies
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(drive, copy);
        }
    }

    /// The copy of a drive's table, for the one who wanted it: once.
    fn take(&self, drive: &str) -> Option<std::sync::Arc<Snapshot>> {
        self.copies
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(drive)
    }
}

/// The drive a path is on, as `C:`.
fn drive_of(path: &Path) -> String {
    path.to_string_lossy()
        .trim_start_matches(r"\\?\")
        .chars()
        .take(2)
        .collect::<String>()
        .to_uppercase()
}

/// Whether a path names a drive's file table, or every folder's index.
fn names_file(path: &Path, name: &str) -> bool {
    path.to_string_lossy()
        .rsplit(['\\', '/'])
        .next()
        .is_some_and(|last| last.eq_ignore_ascii_case(name))
}

/// Reads a kept copy of a file table, holding on to it while it is read.
struct SharedRead {
    _copy: std::sync::Arc<Snapshot>,
    inner: Box<dyn io::Read>,
}

impl io::Read for SharedRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

/// The bytes of a copy held in memory, as something to read from.
struct HeldBytes(std::sync::Arc<Vec<u8>>);

impl AsRef<[u8]> for HeldBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

fn read_copy(copy: std::sync::Arc<Snapshot>) -> io::Result<Box<dyn io::Read>> {
    let inner: Box<dyn io::Read> = match &copy.held {
        snapshot::Held::Memory(bytes) => Box::new(io::Cursor::new(HeldBytes(bytes.clone()))),
        snapshot::Held::Spilled(path) => {
            Box::new(io::BufReader::with_capacity(1 << 20, File::open(path)?))
        }
    };
    Ok(Box::new(SharedRead { _copy: copy, inner }))
}

/// Runs one artifact. Only a failure to write the package itself is returned
/// as an error; anything wrong with the artifact is recorded in its outcome
/// so one unreadable source never stops the rest of the collection.
#[allow(clippy::too_many_arguments)]
fn run_artifact(
    zip: &mut Zip,
    kept: Option<&mut Zip>,
    artifact_id: &str,
    config: &PlatformConfig,
    parse_on: ParseOn,
    collect_source: bool,
    host: &Host,
    state: &mut State,
) -> io::Result<Outcome> {
    run_sources(
        zip,
        kept,
        artifact_id,
        config,
        parse_on,
        collect_source,
        host,
        state,
        None,
    )
}

/// `run_artifact`, or the same for the files `given` where the artifact
/// found its files as it ran and no pattern names them.
#[allow(clippy::too_many_arguments)]
fn run_sources(
    zip: &mut Zip,
    kept: Option<&mut Zip>,
    artifact_id: &str,
    config: &PlatformConfig,
    parse_on: ParseOn,
    collect_source: bool,
    host: &Host,
    state: &mut State,
    given: Option<Vec<PathBuf>>,
) -> io::Result<Outcome> {
    if config.source_type == SourceType::LiveData {
        return run_live(
            zip,
            artifact_id,
            config,
            parse_on,
            collect_source,
            host,
            state,
        );
    }
    let State {
        written,
        shared,
        log,
        recovery,
    } = state;
    let Host {
        identity,
        platform,
        profiles,
        work_dir,
        ..
    } = *host;
    #[cfg(test)]
    if artifact_id == "planted_fault" {
        panic!("planted for the test");
    }
    let mut outcome = Outcome {
        status: "no_sources",
        parse_on,
        entries: None,
        result_path: None,
        source_files: Vec::new(),
        messages: Vec::new(),
        notes: Vec::new(),
        duration_ms: 0,
        incomplete: false,
    };

    // Reading the sources: stopped if it gets no further (see `watch`).
    let reading = crate::watch::Watch::start(
        format!("reading the sources of {artifact_id}"),
        stall_limit(),
    );
    let _current = crate::watch::set_current(&reading);
    if config.source_type == SourceType::NtfsArtifact {
        return run_ntfs(
            zip,
            kept,
            artifact_id,
            config,
            parse_on,
            collect_source,
            host,
            log,
            written,
            outcome,
            false,
        );
    }
    // Ordinary files with more entries than should be held at once (event
    // logs) are worked through one at a time in the same way.
    if matches!(
        config.source_type,
        SourceType::File | SourceType::EseDatabase | SourceType::SqliteDatabase
    ) && parse_on == ParseOn::Endpoint
        && parser_for(config, artifact_id, platform).is_some_and(|p| p.streamed() && !p.together())
    {
        return run_ntfs(
            zip,
            None,
            artifact_id,
            config,
            parse_on,
            collect_source,
            host,
            log,
            written,
            outcome,
            true,
        );
    }
    // A registry hive is a file. What is special about it is that Windows
    // keeps it locked, which reading from the volume gets past. A SQLite
    // database is a file too, held open by the program that owns it, and
    // collected with the log of changes beside it.
    if !matches!(
        config.source_type,
        SourceType::File
            | SourceType::RegistryHive
            | SourceType::SqliteDatabase
            | SourceType::EseDatabase
    ) {
        outcome.status = "collector_not_ported";
        let kind = serde_json::to_value(config.source_type).unwrap_or_default();
        outcome.notes.push(format!(
            "source type '{}' needs a collection method the Rust agent does not have yet",
            kind.as_str().unwrap_or("unknown")
        ));
        return Ok(outcome);
    }

    let expansion = match given {
        // Paths as found: none of them is a pattern.
        Some(paths) => paths::Expansion {
            paths,
            unresolved: Vec::new(),
        },
        None => paths::expand_all_but(&on_every_drive(&config.source_paths), &config.skip_folders),
    };
    sort_said(&mut outcome, expansion.unresolved);

    // Whether anything here will parse these sources decides how they are
    // read: once into a snapshot if so, straight into the package if not.
    let parser = (parse_on == ParseOn::Endpoint)
        .then(|| parser_for(config, artifact_id, platform))
        .flatten();
    let mut readable = Vec::new();
    let mut snapshots = Vec::new();
    for path in &expansion.paths {
        // Skip directories a wildcard matched. A path whose metadata cannot
        // be read is kept: the read below fails and the failure is recorded.
        // A file a cloud service holds is not opened at all, not even for
        // its times: that alone can have some services fetch it.
        if forensickle_core::cloud::is_cloud_only(path) {
            let said = format!(
                "cannot read {}: {}",
                path.display(),
                forensickle_core::cloud::NOT_READ
            );
            log.line(said.clone());
            outcome.messages.push(said);
            continue;
        }
        // Where a link points, as it says it. On macOS and Linux only:
        // Windows is not yet tried with links and paths of other kinds,
        // which it passes over as before.
        let link_target = path
            .symlink_metadata()
            .ok()
            .filter(|m| !cfg!(windows) && m.file_type().is_symlink())
            .and_then(|_| std::fs::read_link(path).ok())
            .map(|target| target.display().to_string());
        let unread = match path.metadata() {
            Ok(m) if m.is_dir() => continue,
            Ok(m) if write_only_kernel_file(path, &m) => continue,
            Ok(m) if cfg!(windows) && !m.is_file() => continue,
            Ok(m) => special_kind(&m),
            Err(e) if e.kind() == io::ErrorKind::NotFound && link_target.is_some() => {
                Some("link_to_nothing")
            }
            Err(_) => None,
        };
        if let Some(kind) = unread {
            // Recorded, not opened: a device can give bytes without end
            // (`/dev/zero`) or wait for ever (a fifo), and what it is says
            // what matters (a unit masked by a link to `/dev/null`).
            let original_path = path.display().to_string();
            let own = path.symlink_metadata().ok();
            let of = |time: io::Result<std::time::SystemTime>| time.ok().map(time::epoch_ms);
            let modified = own.as_ref().and_then(|m| of(m.modified()));
            let created = own.as_ref().and_then(|m| of(m.created()));
            let accessed = own.as_ref().and_then(|m| of(m.accessed()));
            let changed = forensickle_core::filetimes::changed(path);
            let user_sid = profiles.sid_for(&original_path).map(str::to_string);
            let pointing = link_target
                .as_deref()
                .map(|target| format!(", a link to {target}"))
                .unwrap_or_default();
            log.line(format!(
                "{original_path}: {kind}{pointing}: recorded, not opened"
            ));
            outcome.source_files.push(SourceRecord {
                original_path: original_path.clone(),
                size: 0,
                sha256: String::new(),
                modified,
                created,
                accessed,
                changed,
                user_sid: user_sid.clone(),
                read_from_volume: false,
                read_method: None,
                starts_at: None,
                link_target,
                kind: Some(kind.to_string()),
                preserved: false,
                package_path: None,
            });
            // The parser is given it as empty, so that it is in the
            // results as well as in the list of sources.
            if parser.is_some() {
                readable.push(SourceFile {
                    original_path,
                    content: Content::Bytes(std::sync::Arc::new(Vec::new())),
                    created,
                    modified,
                    accessed,
                    changed,
                    size: Some(0),
                    user_sid,
                });
            }
            continue;
        }
        let original_path = path.display().to_string();
        let is_shared = shared.wants(&original_path);
        let reused = shared.get(&original_path).map(|reading| {
            (
                reading.snapshot.clone(),
                reading.read_from_volume,
                reading.times,
            )
        });
        let Times {
            modified,
            created,
            accessed,
            changed,
        } = match &reused {
            // As they stood before the first artifact opened the source.
            Some((_, _, times)) => *times,
            None => {
                let metadata = path.metadata().ok();
                let of = |time: io::Result<std::time::SystemTime>| time.ok().map(time::epoch_ms);
                Times {
                    modified: metadata.as_ref().and_then(|m| of(m.modified())),
                    created: metadata.as_ref().and_then(|m| of(m.created())),
                    // Read before the file is opened, so the agent's own
                    // read is not what it reports.
                    accessed: metadata.as_ref().and_then(|m| of(m.accessed())),
                    changed: forensickle_core::filetimes::changed(path),
                }
            }
        };
        let user_sid = profiles.sid_for(&original_path).map(str::to_string);
        let mut package_path = None;
        let mut read_from_volume = false;
        // Set when this artifact was handed a reading an earlier one took.
        let mut shared_reading = false;
        // Where the package already holds this same reading.
        let mut already_kept: Option<String> = None;
        let mut snapshot: Option<Rc<Snapshot>> = None;
        // A file an earlier artifact already put in the package is written
        // to one side first, and kept only if this read differs from that one.
        let mirrored = written.stored(&original_path);
        let earlier = written.get(&mirrored).cloned();
        let entry = collect_source.then(|| written.free(&mirrored, artifact_id));
        // A file another program has locked part of opens the ordinary way
        // and then fails part-way through; it is then read again, whole,
        // from the volume, as a file that cannot be opened at all is.
        let hashed = (|| -> io::Result<(String, u64)> {
            for attempt in 0..2 {
                let opener: Opener = if attempt == 0 {
                    open_source
                } else {
                    open_source_from_volume
                };
                let tried: io::Result<(String, u64)> = {
                    if is_shared {
                        // Read once for every artifact that uses it: taken by the first
                        // to get here and handed to the rest.
                        let taken = match reused.clone() {
                            Some((taken, from_volume, _)) => {
                                read_from_volume = from_volume;
                                shared_reading = true;
                                Ok(taken)
                            }
                            None => opener(path).and_then(|(source, from_volume)| {
                                read_from_volume = from_volume;
                                let taken = Rc::new(Snapshot::take(
                                    source,
                                    snapshot::MEMORY_LIMIT,
                                    work_dir,
                                )?);
                                shared.keep(
                                    &original_path,
                                    Reading {
                                        snapshot: taken.clone(),
                                        read_from_volume: from_volume,
                                        times: Times {
                                            modified,
                                            created,
                                            accessed,
                                            changed,
                                        },
                                    },
                                );
                                Ok(taken)
                            }),
                        };
                        shared.used(&original_path);
                        taken.and_then(|taken| {
                            match (&earlier, collect_source) {
                                // The same reading is already in the package.
                                (Some((first, sha256, _)), true) if *sha256 == taken.sha256 => {
                                    already_kept = Some(first.clone());
                                }
                                (_, true) => {
                                    let entry = entry.as_deref().unwrap_or(&mirrored);
                                    zip.start_file(entry, options()).map_err(zip_err)?;
                                    package_path = Some(entry.to_string());
                                    taken.write_to(&mut *zip)?;
                                }
                                _ => {}
                            }
                            let result = (taken.sha256.clone(), taken.size);
                            if parser.is_some() {
                                snapshot = Some(taken);
                            }
                            Ok(result)
                        })
                    } else {
                        opener(path).and_then(|(source, from_volume)| {
                            read_from_volume = from_volume;
                            if parser.is_some() {
                                // Read once. The hash, the copy that is kept and the
                                // parser all work from these same bytes.
                                let taken =
                                    Snapshot::take(source, snapshot::MEMORY_LIMIT, work_dir)?;
                                if let Some(entry) = &entry {
                                    zip.start_file(entry.as_str(), options()).map_err(zip_err)?;
                                    package_path = Some(entry.clone());
                                    taken.write_to(&mut *zip)?;
                                }
                                let result = (taken.sha256.clone(), taken.size);
                                snapshot = Some(Rc::new(taken));
                                Ok(result)
                            } else if let Some(entry) = &entry {
                                // Nothing will parse it here, so it goes straight into
                                // the package in one pass and is never held.
                                zip.start_file(entry.as_str(), options()).map_err(zip_err)?;
                                package_path = Some(entry.clone());
                                hash::copy_and_hash(source, &mut *zip)
                            } else {
                                hash::hash_reader(source)
                            }
                        })
                    }
                };
                match tried {
                    Err(e)
                        if attempt == 0
                            && forensickle_core::rawread::is_locked(&e)
                            && !read_from_volume
                            && reused.is_none() =>
                    {
                        // Nothing of the failed read is left in the package.
                        if package_path.take().is_some() {
                            zip.abort_file().map_err(zip_err)?;
                        }
                        log.line(format!(
                            "{original_path}: another program has locked part of it ({e}), so \
                             it is read again from the volume"
                        ));
                    }
                    other => return other,
                }
            }
            unreachable!("the second attempt always returns")
        })();
        match hashed {
            Ok((sha256, size)) => {
                if already_kept.is_some() {
                    package_path = already_kept;
                } else if let (Some(entry), Some((first, first_sha256, first_size))) =
                    (&package_path, &earlier)
                {
                    if *first_sha256 == sha256 && *first_size == size {
                        zip.abort_file().map_err(zip_err)?;
                        package_path = Some(first.clone());
                    } else {
                        outcome.notes.push(format!(
                            "{original_path} changed since an earlier artifact collected it; \
                             this read is kept as {entry}"
                        ));
                    }
                } else if let Some(entry) = &package_path {
                    written.add(entry, &sha256, size);
                }
                outcome.source_files.push(SourceRecord {
                    original_path: original_path.clone(),
                    size,
                    sha256,
                    modified,
                    created,
                    accessed,
                    changed,
                    user_sid: user_sid.clone(),
                    read_from_volume,
                    read_method: read_method(read_from_volume),
                    starts_at: None,
                    link_target,
                    kind: None,
                    preserved: package_path.is_some(),
                    package_path,
                });
                // How a source was read is in its record (and so in the
                // report's list of sources); the telling of it is for the
                // log.
                if shared_reading {
                    log.line(format!(
                        "{original_path}: read once for this collection; {artifact_id} uses \
                         the reading an earlier artifact took"
                    ));
                } else if read_from_volume {
                    log.line(format!(
                        "{original_path}: locked by the system, so read from the volume"
                    ));
                }
                if let Some(taken) = snapshot {
                    let content = match &taken.held {
                        snapshot::Held::Memory(bytes) => Content::Bytes(bytes.clone()),
                        snapshot::Held::Spilled(file) => {
                            outcome.notes.push(format!(
                                "{original_path} is too large to hold in memory and was copied \
                                 to a temporary file in {} while it was parsed",
                                work_dir.display()
                            ));
                            Content::File(file.clone())
                        }
                    };
                    readable.push(SourceFile {
                        original_path,
                        content,
                        created,
                        modified,
                        accessed,
                        changed,
                        size: Some(size),
                        user_sid,
                    });
                    // Kept until the parser has run; a temporary file is
                    // removed when this is dropped.
                    snapshots.push(taken);
                }
            }
            Err(e) => {
                // Drop a half-written entry so the package never holds a
                // truncated source. If the package itself is failing (a full
                // disk, say), this fails too and the run stops.
                if package_path.is_some() {
                    zip.abort_file().map_err(zip_err)?;
                }
                outcome
                    .messages
                    .push(format!("cannot read {original_path}: {e}"));
            }
        }
    }

    if let Some(error) = &profiles.error {
        if !outcome.source_files.is_empty() {
            outcome
                .messages
                .push(format!("account SIDs not resolved: {error}"));
        }
    }

    // An ESE database copied while in use is brought up to date from its
    // logs before it is parsed (see `recover`). The logs are sources too.
    if config.source_type == SourceType::EseDatabase && parser.is_some() {
        let hashes: Vec<(&SourceFile, &str)> = readable
            .iter()
            .filter_map(|source| {
                outcome
                    .source_files
                    .iter()
                    .find(|record| record.original_path == source.original_path)
                    .map(|record| (source, record.sha256.as_str()))
            })
            .collect();
        let recovered = recovery.recover(&hashes, work_dir, &open_source);
        for line in &recovered.log {
            log.line(line);
        }
        outcome.messages.extend(recovered.messages);
        outcome.notes.extend(recovered.notes);
        for copied in recovered.logs {
            let mirrored = written.stored(&copied.original_path);
            let mut package_path = None;
            if collect_source {
                match written.place(&mirrored, artifact_id, &copied.sha256) {
                    Err(first) => {
                        package_path = Some(first);
                    }
                    Ok(entry) => {
                        zip.start_file(entry.as_str(), options()).map_err(zip_err)?;
                        io::copy(&mut File::open(&copied.local)?, &mut *zip)?;
                        written.add(&entry, &copied.sha256, copied.size);
                        package_path = Some(entry);
                    }
                }
            }
            outcome.source_files.push(SourceRecord {
                original_path: copied.original_path,
                size: copied.size,
                sha256: copied.sha256,
                modified: None,
                created: None,
                accessed: None,
                changed: None,
                user_sid: None,
                read_from_volume: copied.read_from_volume,
                read_method: read_method(copied.read_from_volume),
                starts_at: None,
                link_target: None,
                kind: None,
                preserved: package_path.is_some(),
                package_path,
            });
        }
        for source in &mut readable {
            if let Some(local) = recovered.files.get(&source.original_path) {
                source.content = Content::File(local.clone());
            }
        }
    }

    if outcome.source_files.is_empty() {
        if went_wrong(&outcome.messages) {
            outcome.status = "error";
        }
        return Ok(outcome);
    }
    outcome.status = "collected";

    if parse_on == ParseOn::Endpoint {
        match parser {
            None => {
                outcome
                    .notes
                    .push("no Rust parser for this artifact yet".to_string());
                if !collect_source {
                    outcome.status = "parser_not_ported";
                }
            }
            // More entries than should be held at once (a whole registry):
            // they go into the package as they are read, one to a line.
            Some(parser) if parser.streamed() => {
                let began = std::time::Instant::now();
                match write_streamed(zip, artifact_id, identity, parser, &readable, &outcome)? {
                    Err(e) => {
                        outcome.messages.push(format!("parse failed: {e}"));
                        if !collect_source {
                            outcome.status = "error";
                        }
                    }
                    Ok((result_path, count, notes)) => {
                        log.line(format!(
                            "{artifact_id}: {count} entries written in {:.1} s",
                            began.elapsed().as_secs_f64()
                        ));
                        for note in notes {
                            log.line(format!("{artifact_id}: {note}"));
                            outcome.messages.push(note);
                        }
                        outcome.entries = Some(count as usize);
                        outcome.result_path = Some(result_path);
                        outcome.status = if collect_source {
                            "parsed_and_collected"
                        } else {
                            "parsed"
                        };
                    }
                }
            }
            Some(parser) => match parse_watched(artifact_id, parser, &readable)? {
                Err(e) => {
                    outcome.messages.push(e);
                    if !collect_source {
                        outcome.status = "error";
                    }
                }
                Ok((mut entries, said)) => {
                    outcome.messages.extend(said);
                    outcome.notes.extend(parser.remarks(&readable, &entries));
                    let looked = crate::enrich::apply(&mut entries, &parser.endpoint());
                    outcome.messages.extend(looked.problems);
                    outcome.notes.extend(looked.notes);
                    let sources = outcome.source_files.clone();
                    write_result(zip, artifact_id, identity, sources, entries, &mut outcome)?;
                    outcome.status = if collect_source {
                        "parsed_and_collected"
                    } else {
                        "parsed"
                    };
                }
            },
        }
    }
    Ok(outcome)
}

/// The files NTFS keeps for itself: its file table and its journals. Nobody
/// can open them the ordinary way, so they are read from the volume, and
/// they change all the time, so each is read once: into a working copy
/// beside the package, which is hashed, parsed, put in the package if the
/// profile keeps sources, and then removed. One table is worked on at a
/// time, so the working folder never holds more than the largest.
///
/// A table has an entry for every file on its drive. They go into the
/// package as they are read, one to a line, in a file for each table.
#[allow(clippy::too_many_arguments)]
fn run_ntfs(
    zip: &mut Zip,
    kept: Option<&mut Zip>,
    artifact_id: &str,
    config: &PlatformConfig,
    parse_on: ParseOn,
    collect_source: bool,
    host: &Host,
    log: &mut Log,
    written: &mut Written,
    outcome: Outcome,
    ordinary_files: bool,
) -> io::Result<Outcome> {
    let piece = ntfs_piece(
        zip,
        kept,
        artifact_id,
        config,
        parse_on,
        collect_source,
        host,
        log,
        written,
        outcome,
        ordinary_files,
        None,
        &|| {},
    )?;
    ntfs_finish(zip, artifact_id, host, collect_source, vec![piece])
}

/// What working through some of an artifact's sources came to: all of
/// them, or the one table of one drive.
struct Piece {
    outcome: Outcome,
    /// The files of entries written, in order.
    parts: Vec<String>,
    count: u64,
    summary: serde_json::Value,
    /// Set once a source has been parsed, entries or none.
    parsed_any: bool,
}

/// Puts the pieces of one artifact together, in the order given, and
/// writes its result: one artifact, however its sources were shared out.
fn ntfs_finish(
    zip: &mut Zip,
    artifact_id: &str,
    host: &Host,
    collect_source: bool,
    pieces: Vec<Piece>,
) -> io::Result<Outcome> {
    let mut pieces = pieces.into_iter();
    let Some(Piece {
        mut outcome,
        mut parts,
        mut count,
        mut summary,
        mut parsed_any,
    }) = pieces.next()
    else {
        return Err(io::Error::other("an artifact with nothing done for it"));
    };
    for piece in pieces {
        // What one drive's part lacks, the whole lacks.
        outcome.incomplete |= piece.outcome.incomplete;
        outcome.source_files.extend(piece.outcome.source_files);
        for message in piece.outcome.messages {
            // What is said of the artifact as a whole is said once.
            if !outcome.messages.contains(&message) {
                outcome.messages.push(message);
            }
        }
        for note in piece.outcome.notes {
            if !outcome.notes.contains(&note) {
                outcome.notes.push(note);
            }
        }
        parts.extend(piece.parts);
        count += piece.count;
        add_counts(&mut summary, piece.summary);
        parsed_any |= piece.parsed_any;
    }
    if outcome.source_files.is_empty() {
        if went_wrong(&outcome.messages) {
            outcome.status = "error";
        }
        return Ok(outcome);
    }
    outcome.status = "collected";
    if parsed_any {
        let result_path = format!("results/{artifact_id}.json");
        let mut envelope = ResultEnvelope::new(
            artifact_id,
            host.identity,
            ParseOn::Endpoint,
            time::epoch_ms_now(),
            outcome.source_files.clone(),
            Vec::new(),
        );
        envelope.entries_files = parts;
        envelope.entry_count = Some(count);
        with_event_messages(artifact_id, &mut summary);
        envelope.summary = summary;
        zip.start_file(result_path.as_str(), options())
            .map_err(zip_err)?;
        serde_json::to_writer_pretty(&mut *zip, &envelope).map_err(io::Error::other)?;
        outcome.entries = Some(count as usize);
        outcome.result_path = Some(result_path);
        outcome.status = if collect_source {
            "parsed_and_collected"
        } else {
            "parsed"
        };
    }
    Ok(outcome)
}

/// Works through an artifact's sources, or (`only`) the one given, whose
/// file of entries is given that number.
#[allow(clippy::too_many_arguments)]
/// What a path that is neither a folder nor an ordinary file is, for its
/// record; nothing for an ordinary file.
/// A file of the kernel's that no one can read, only write to, such as
/// `/proc/sys/fs/binfmt_misc/register`: a wildcard matches it, but it is
/// a way to give the kernel orders, with nothing in it to read.
#[cfg(unix)]
fn write_only_kernel_file(path: &Path, metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    (path.starts_with("/proc") || path.starts_with("/sys"))
        && metadata.is_file()
        && metadata.permissions().mode() & 0o444 == 0
}

#[cfg(not(unix))]
fn write_only_kernel_file(_: &Path, _: &std::fs::Metadata) -> bool {
    false
}

fn special_kind(metadata: &std::fs::Metadata) -> Option<&'static str> {
    if metadata.is_file() || metadata.is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let kind = metadata.file_type();
        if kind.is_char_device() {
            return Some("character_device");
        }
        if kind.is_block_device() {
            return Some("block_device");
        }
        if kind.is_fifo() {
            return Some("fifo");
        }
        if kind.is_socket() {
            return Some("socket");
        }
    }
    Some("other")
}

fn ntfs_piece(
    zip: &mut Zip,
    mut kept: Option<&mut Zip>,
    artifact_id: &str,
    config: &PlatformConfig,
    parse_on: ParseOn,
    collect_source: bool,
    host: &Host,
    log: &mut Log,
    written: &mut Written,
    mut outcome: Outcome,
    ordinary_files: bool,
    only: Option<(PathBuf, usize)>,
    read_done: &dyn Fn(),
) -> io::Result<Piece> {
    #[cfg(test)]
    if only
        .as_ref()
        .is_some_and(|(path, _)| path.to_string_lossy().contains("planted-fault"))
    {
        panic!("planted for the test");
    }
    let parser = (parse_on == ParseOn::Endpoint)
        .then(|| parser_for(config, artifact_id, host.platform))
        .flatten();
    if parser.is_none() && parse_on == ParseOn::Endpoint {
        outcome
            .notes
            .push("no Rust parser for this artifact yet".to_string());
    }
    // Reading the tables: stopped if it gets no further (see `watch`).
    let reading = crate::watch::Watch::start(
        format!("reading the sources of {artifact_id}"),
        stall_limit(),
    );
    let _current = crate::watch::set_current(&reading);
    let seconds = |began: std::time::Instant| began.elapsed().as_secs_f64();
    let mut parts: Vec<String> = Vec::new();
    // Set once a source has been parsed, entries or none.
    let mut parsed_any = false;
    let mut count = 0u64;
    let mut summary = serde_json::Value::Null;
    let found = if let Some((path, _)) = &only {
        vec![path.clone()]
    } else if ordinary_files {
        let expansion =
            paths::expand_all_but(&on_every_drive(&config.source_paths), &config.skip_folders);
        sort_said(&mut outcome, expansion.unresolved);
        expansion
            .paths
            .into_iter()
            .filter(|path| !path.metadata().is_ok_and(|m| !m.is_file()))
            .collect()
    } else {
        let mut said = Vec::new();
        let paths = ntfs_paths(&config.source_paths, &mut said);
        sort_said(&mut outcome, said);
        paths
    };
    // A database's log (the file named as it is with `-wal` after) is read
    // with its database, not as a source of its own. So is the journal of
    // a change to it that was not completed (`-journal`).
    // So is a file the parser says it reads beside each source (the key a
    // folder of logs is to be read with).
    let beside: &[&str] = parser.map_or(&[], |parser| parser.beside());
    let is_log = |path: &Path| {
        let lower = path.to_string_lossy().to_ascii_lowercase();
        lower.ends_with("-wal")
            || lower.ends_with("-journal")
            || path.file_name().is_some_and(|name| {
                beside
                    .iter()
                    .any(|wanted| name.to_string_lossy().eq_ignore_ascii_case(wanted))
            })
    };
    let logs: Vec<PathBuf> = if ordinary_files {
        found.iter().filter(|path| is_log(path)).cloned().collect()
    } else {
        Vec::new()
    };
    // Each is recorded as a source once, however many sources it is read
    // beside.
    let mut recorded: Vec<PathBuf> = Vec::new();
    for path in found {
        if logs.contains(&path) {
            continue;
        }
        let original_path = path.display().to_string();
        // An ordinary file's times, read before it is opened. NTFS keeps no
        // meaningful times for its own files.
        let times = if ordinary_files {
            let metadata = path.metadata().ok();
            let of = |time: io::Result<std::time::SystemTime>| time.ok().map(time::epoch_ms);
            Times {
                modified: metadata.as_ref().and_then(|m| of(m.modified())),
                created: metadata.as_ref().and_then(|m| of(m.created())),
                accessed: metadata.as_ref().and_then(|m| of(m.accessed())),
                changed: forensickle_core::filetimes::changed(&path),
            }
        } else {
            Times {
                modified: None,
                created: None,
                accessed: None,
                changed: None,
            }
        };
        // Every folder's index needs the drive's whole file table: the copy
        // kept from reading it for its own artifact, where there is one.
        let kept_table = (!ordinary_files && names_file(&path, "$I30"))
            .then(|| host.shared.take(&drive_of(&path)))
            .flatten();
        let opened = if ordinary_files {
            open_source(&path).map(|(reader, from_volume)| (reader, from_volume, 0))
        } else if let Some(copy) = kept_table {
            log.line(format!(
                "{original_path}: the folders are found in the copy of the drive's file table \
                 already read, not by reading the table again"
            ));
            read_copy(copy)
                .and_then(|table| forensickle_core::ntfs_index::open_with_table(&path, table))
                .map(|reader| (crate::watch::watched(reader), true, 0))
        } else {
            open_ntfs(&path)
        };
        let (reader, read_from_volume, skipped) = match opened {
            Ok(opened) => opened,
            // A drive formatted some other way (a memory stick, as a rule)
            // has no such file, which is not a failure to read one.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // A file table every NTFS volume has; a change journal
                // only where one has been turned on.
                let why = if original_path.to_ascii_lowercase().ends_with("$mft") {
                    "the drive is not formatted as NTFS, so it has none"
                } else {
                    "the drive keeps none (it has not been turned on there, or the drive is \
                     not formatted as NTFS)"
                };
                outcome
                    .messages
                    .push(format!("{original_path} is not there: {why}"));
                continue;
            }
            Err(e) => {
                outcome
                    .messages
                    .push(format!("cannot read {original_path}: {e}"));
                continue;
            }
        };
        if !ordinary_files || read_from_volume {
            log.line(format!(
                "{original_path}: opened, {}",
                if read_from_volume {
                    "read from the volume because Windows does not let it be opened"
                } else {
                    "as an ordinary file"
                }
            ));
        }
        if skipped > 0 {
            log.line(format!(
                "{original_path}: the first {skipped} bytes have no place on the volume (they \
                 were given back to it) and hold nothing, so reading starts after them"
            ));
        }
        let mut package_path = None;
        let began = std::time::Instant::now();
        let (sha256, size) = match parser {
            // Nothing here will parse it, so there is no call for a copy:
            // it goes straight into the package, or is only hashed.
            None => {
                let read = if collect_source {
                    let entry = written.free(&written.stored(&original_path), artifact_id);
                    zip.start_file(entry.as_str(), options()).map_err(zip_err)?;
                    package_path = Some(entry);
                    hash::copy_and_hash(reader, &mut *zip)
                } else {
                    hash::hash_reader(reader)
                };
                read_done();
                match read {
                    Ok(read) => {
                        if let Some(entry) = &package_path {
                            written.add(entry, &read.0, read.1);
                        }
                        read
                    }
                    Err(e) => {
                        if package_path.is_some() {
                            zip.abort_file().map_err(zip_err)?;
                        }
                        outcome
                            .messages
                            .push(format!("cannot read {original_path}: {e}"));
                        continue;
                    }
                }
            }
            Some(parser) => {
                let taken = Snapshot::take(reader, snapshot::MEMORY_LIMIT, host.work_dir)
                    .map(std::sync::Arc::new);
                // A drive's file table is kept for the folders' indexes, if
                // they are being read, before the disk is let go: it is
                // read from the beginning, all of it.
                if let Ok(taken) = &taken {
                    // Said before the copy is handed on, so that the log
                    // has the read before any use another lane makes of
                    // it.
                    log.line(format!(
                        "{original_path}: {} bytes read in {:.1} s, SHA-256 {}; working copy {}",
                        taken.size,
                        seconds(began),
                        taken.sha256,
                        match taken.spilled_to() {
                            Some(file) => format!("at {}", file.display()),
                            None => "held in memory".to_string(),
                        }
                    ));
                    if !ordinary_files && skipped == 0 && names_file(&path, "$MFT") {
                        host.shared.offer(drive_of(&path), taken.clone());
                    }
                }
                read_done();
                let taken = match taken {
                    Ok(taken) => taken,
                    Err(e) => {
                        outcome.messages.push(format!(
                            "cannot copy {original_path} to the working folder {}: {e}",
                            host.work_dir.display()
                        ));
                        continue;
                    }
                };
                // From here the work is shared out. Keeping a source,
                // parsing it and compressing what was parsed each take
                // about as long as the others on a large table, and none
                // waits on another: so the source is kept (where there is
                // a second package to keep it in) while it is parsed, and
                // the entries are compressed as they are handed over.
                let side = kept.as_deref_mut();
                let whole: &mut Zip = &mut *zip;
                let taken: &Snapshot = &taken;
                let stopped = || io::Error::other("a part of the collection stopped unexpectedly");
                let read = std::thread::scope(|scope| -> io::Result<(String, u64)> {
                    let zip = whole;
                    let mut keeping = None;
                    // Kept only where that leaves the drive its reserve:
                    // the working copy is on it already, and a table can
                    // be as large again.
                    let room = !collect_source || space::room_for(host.work_dir, taken.size);
                    if !room {
                        let said = format!(
                            "{original_path}: read and parsed, and not kept in the package: \
                             keeping its {} would leave the drive {} is on with less than {} \
                             free",
                            space::size(taken.size),
                            host.work_dir.display(),
                            space::size(space::RESERVE)
                        );
                        log.line(said.clone());
                        outcome.messages.push(said);
                    }
                    if collect_source && room {
                        let began = std::time::Instant::now();
                        // Another artifact may have kept this file already.
                        match written.place(
                            &written.stored(&original_path),
                            artifact_id,
                            &taken.sha256,
                        ) {
                            Err(first) => {
                                log.line(format!(
                                    "{original_path}: already in the package as {first}, with \
                                 the same contents"
                                ));
                                package_path = Some(first);
                            }
                            Ok(entry) => {
                                written.add(&entry, &taken.sha256, taken.size);
                                match side {
                                    Some(side) => {
                                        let name = entry.clone();
                                        let keeper = scope.spawn(move || -> io::Result<()> {
                                            side.start_file(name.as_str(), options())
                                                .map_err(zip_err)?;
                                            taken.write_to(&mut *side)
                                        });
                                        keeping = Some((keeper, entry.clone(), began));
                                    }
                                    None => {
                                        zip.start_file(entry.as_str(), options())
                                            .map_err(zip_err)?;
                                        taken.write_to(&mut *zip)?;
                                        log.line(format!(
                                        "{original_path}: kept in the package as {entry}, {:.1} s",
                                        seconds(began)
                                    ));
                                    }
                                }
                                package_path = Some(entry);
                            }
                        }
                    }
                    let source = SourceFile {
                        original_path: original_path.clone(),
                        content: match &taken.held {
                            snapshot::Held::Memory(bytes) => Content::Bytes(bytes.clone()),
                            snapshot::Held::Spilled(file) => Content::File(file.clone()),
                        },
                        created: times.created,
                        modified: times.modified,
                        accessed: times.accessed,
                        changed: times.changed,
                        size: Some(taken.size),
                        user_sid: None,
                    };
                    let mut sources = vec![source];
                    // The log beside a database, where there is one: copied,
                    // hashed and kept as the database was, and given to the
                    // parser with it. It is held until the parse is over.
                    let mut log_held = Vec::new();
                    let mut wanted = vec![
                        PathBuf::from(format!("{original_path}-wal")),
                        PathBuf::from(format!("{original_path}-journal")),
                    ];
                    if let Some(folder) = path.parent() {
                        wanted.extend(beside.iter().map(|name| folder.join(name)));
                    }
                    for log_path in wanted {
                        // Named as the folder's listing names it.
                        let Some(log_path) = logs
                            .iter()
                            .find(|known| {
                                known
                                    .to_string_lossy()
                                    .eq_ignore_ascii_case(&log_path.to_string_lossy())
                            })
                            .cloned()
                        else {
                            continue;
                        };
                        let first_time = !recorded.contains(&log_path);
                        let log_name = log_path.display().to_string();
                        let copied = open_source(&log_path).and_then(|(reader, from_volume)| {
                            Snapshot::take(reader, snapshot::MEMORY_LIMIT, host.work_dir)
                                .map(|taken| (taken, from_volume))
                        });
                        match copied {
                            Ok((log_taken, from_volume)) => {
                                let mut kept = None;
                                if collect_source && first_time {
                                    match written.place(
                                        &written.stored(&log_name),
                                        artifact_id,
                                        &log_taken.sha256,
                                    ) {
                                        Err(first) => kept = Some(first),
                                        Ok(entry) => {
                                            zip.start_file(entry.as_str(), options())
                                                .map_err(zip_err)?;
                                            log_taken.write_to(&mut *zip)?;
                                            written.add(&entry, &log_taken.sha256, log_taken.size);
                                            kept = Some(entry);
                                        }
                                    }
                                }
                                if first_time {
                                    log.line(format!(
                                        "{log_name}: {} bytes read, SHA-256 {}; read with the \
                                     source beside it",
                                        log_taken.size, log_taken.sha256
                                    ));
                                }
                                sources.push(SourceFile {
                                    original_path: log_name.clone(),
                                    content: match &log_taken.held {
                                        snapshot::Held::Memory(bytes) => {
                                            Content::Bytes(bytes.clone())
                                        }
                                        snapshot::Held::Spilled(file) => {
                                            Content::File(file.clone())
                                        }
                                    },
                                    created: None,
                                    modified: None,
                                    accessed: None,
                                    changed: None,
                                    size: Some(log_taken.size),
                                    user_sid: None,
                                });
                                if first_time {
                                    recorded.push(log_path.clone());
                                    outcome.source_files.push(SourceRecord {
                                        original_path: log_name,
                                        size: log_taken.size,
                                        sha256: log_taken.sha256.clone(),
                                        modified: None,
                                        created: None,
                                        accessed: None,
                                        changed: None,
                                        user_sid: None,
                                        read_from_volume: from_volume,
                                        read_method: read_method(from_volume),
                                        starts_at: None,
                                        link_target: None,
                                        kind: None,
                                        preserved: kept.is_some(),
                                        package_path: kept,
                                    });
                                }
                                log_held.push(log_taken);
                            }
                            Err(e) => outcome
                                .messages
                                .push(format!("cannot read {log_name}: {e}")),
                        }
                    }
                    let number = only.as_ref().map_or(parts.len() + 1, |(_, number)| *number);
                    let part = format!("results/{artifact_id}.{number}.jsonl");
                    zip.start_file(part.as_str(), options()).map_err(zip_err)?;
                    let began = std::time::Instant::now();
                    // What is parsed goes a piece at a time to a thread that
                    // compresses it into the package; a few pieces may wait.
                    let (pieces, incoming) = std::sync::mpsc::sync_channel::<Vec<u8>>(4);
                    let writer = scope.spawn(move || {
                        let mut spent = std::time::Duration::ZERO;
                        let mut wrote = Ok(());
                        // After a failure the rest is taken and dropped, so
                        // the parser is never left waiting to hand over.
                        for piece in incoming {
                            if wrote.is_ok() {
                                let write_began = std::time::Instant::now();
                                wrote = zip.write_all(&piece);
                                spent += write_began.elapsed();
                            }
                        }
                        (zip, wrote, spent)
                    });
                    let mut written = 0u64;
                    // Entries are gathered a megabyte at a time: handed over
                    // piece by piece as they are put into words, each small
                    // piece costs more to compress than it holds.
                    let mut pending: Vec<u8> = Vec::with_capacity(PENDING + 64 * 1024);
                    // The parser runs on a thread of its own and hands its
                    // entries over here; one that hands over nothing more
                    // for `STALL_LIMIT` is stopped (see `watch`), and what
                    // it gave before is kept.
                    let parsing = crate::watch::Watch::start(
                        format!("parsing {original_path}"),
                        stall_limit(),
                    );
                    let owned = sources.clone();
                    let ran = crate::watch::run_watched(
                        &parsing,
                        move |give: &mut dyn FnMut(
                            serde_json::Value,
                        ) -> Result<
                            (),
                            forensickle_parsers::ParseError,
                        >| {
                            forensickle_parsers::notes::taking(|| parser.parse_each(&owned, give))
                        },
                        || {
                            forensickle_parsers::ParseError::Malformed(
                                "the parse was stopped".into(),
                            )
                        },
                        &mut |entry| {
                            serde_json::to_writer(&mut pending, &entry)
                                .map_err(io::Error::other)?;
                            pending.push(b'\n');
                            written += 1;
                            if pending.len() < PENDING {
                                return Ok(());
                            }
                            let full = std::mem::replace(
                                &mut pending,
                                Vec::with_capacity(PENDING + 64 * 1024),
                            );
                            pieces.send(full).map_err(|_| stopped())
                        },
                    );
                    drop(pieces);
                    let (zip, wrote, writing) = writer.join().map_err(|_| stopped())?;
                    // A package that cannot be written to ends the run.
                    wrote?;
                    let result = match ran? {
                        crate::watch::Parsed::Done((result, said)) => {
                            for note in said {
                                log.line(format!("{original_path}: {note}"));
                                outcome.messages.push(note);
                            }
                            result
                        }
                        stopped_early => {
                            let why = match stopped_early {
                                crate::watch::Parsed::Stalled(e) => format!("parsing {e}"),
                                _ => "parsing stopped unexpectedly (the parser failed)".to_string(),
                            };
                            let said = format!(
                                "{original_path}: {why}; the {written} entries it gave before \
                                 that are in {part}"
                            );
                            log.line(said.clone());
                            outcome.messages.push(said);
                            // What it gave is kept, and said to be all there is.
                            Ok(serde_json::Value::Null)
                        }
                    };
                    match result {
                        // A source with nothing in it (most event logs on a
                        // machine have never been written to) gets no file of
                        // entries.
                        Ok(counts) if written == 0 => {
                            parsed_any = true;
                            zip.abort_file().map_err(zip_err)?;
                            log.line(format!("{original_path}: no entries"));
                            add_counts(&mut summary, counts);
                        }
                        Ok(counts) => {
                            parsed_any = true;
                            zip.write_all(&pending)?;
                            log.line(format!(
                                "{original_path}: {written} entries written to {part} in {:.1} s, \
                             of which {:.1} s compressing them into the package",
                                seconds(began),
                                writing.as_secs_f64()
                            ));
                            parts.push(part);
                            count += written;
                            add_counts(&mut summary, counts);
                        }
                        Err(e) => {
                            // No half a result is left in the package.
                            zip.abort_file().map_err(zip_err)?;
                            outcome
                                .messages
                                .push(format!("{original_path}: parse failed: {e}"));
                        }
                    }
                    drop(log_held);
                    if let Some((keeper, entry, began)) = keeping {
                        keeper.join().map_err(|_| stopped())??;
                        log.line(format!(
                            "{original_path}: kept as {entry}, {:.1} s, while it was parsed",
                            seconds(began)
                        ));
                    }
                    Ok((taken.sha256.clone(), taken.size))
                })?;
                if let Some(file) = taken.spilled_to() {
                    log.line(format!("{}: working copy removed", file.display()));
                }
                read
            }
        };
        outcome.source_files.push(SourceRecord {
            original_path,
            size,
            sha256,
            modified: times.modified,
            created: times.created,
            accessed: times.accessed,
            changed: times.changed,
            user_sid: None,
            read_from_volume,
            read_method: read_method(read_from_volume),
            starts_at: (skipped > 0).then_some(skipped),
            link_target: None,
            kind: None,
            preserved: package_path.is_some(),
            package_path,
        });
    }

    Ok(Piece {
        outcome,
        parts,
        count,
        summary,
        parsed_any,
    })
}

/// Adds one table's counts to the counts so far.
fn add_counts(total: &mut serde_json::Value, more: serde_json::Value) {
    let serde_json::Value::Object(more) = more else {
        return;
    };
    if !total.is_object() {
        *total = serde_json::Value::Object(Default::default());
    }
    for (name, value) in more {
        // Counts kept by name, such as of each kind of event, are added
        // name by name.
        if value.is_object() {
            add_counts(&mut total[&name], value);
            continue;
        }
        let sum = total[&name].as_u64().unwrap_or(0) + value.as_u64().unwrap_or(0);
        total[&name] = sum.into();
    }
}

/// Adds to the event logs' summary the message template of each kind of
/// event read, as this machine's providers give them, for the report to
/// fill each event's values into. Only on Windows, and only while
/// collecting: the templates are the machine's own, and a package parsed
/// elsewhere would get another machine's.
fn with_event_messages(artifact_id: &str, summary: &mut serde_json::Value) {
    if artifact_id != "event_logs" {
        return;
    }
    let kinds: Vec<forensickle_live::event_messages::EventKind> = summary["kinds"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, _)| forensickle_live::event_messages::EventKind::from_key(key))
        .collect();
    let Some((found, missing)) = forensickle_live::event_messages::event_messages(&kinds) else {
        return;
    };
    summary["kinds_with_message"] = found.len().into();
    summary["kinds_without_message"] = missing.into();
    summary["messages"] = found.into();
}

/// How much of a large result is gathered before it is handed to the
/// package.
const PENDING: usize = 1 << 20;

/// What the agent did, as it did it: every source it opened, how it was
/// read, its size and hash, how long each step took, and what went wrong.
/// It is written into the package as `collection.log`, so that how the
/// evidence was gathered can be examined with the evidence.
#[derive(Default)]
pub struct Log(Vec<String>);

impl Log {
    pub fn line(&mut self, text: impl AsRef<str>) {
        self.0.push(format!(
            "{}  {}",
            time::utc_iso(time::epoch_ms_now()),
            text.as_ref()
        ));
    }

    fn text(&self) -> String {
        let mut text = self.0.join("\n");
        text.push('\n');
        text
    }
}

/// The patterns with `%ALLDRIVES%` written out once for each drive of this
/// machine: what every drive has one of, as each has a recycle bin. Where
/// the drives cannot be listed, the one Windows is on stands for them.
fn on_every_drive(patterns: &[String]) -> Vec<String> {
    const TOKEN: &str = "%ALLDRIVES%";
    let mut out = Vec::new();
    let mut letters: Option<Vec<String>> = None;
    for pattern in patterns {
        let Some(at) = pattern.to_ascii_uppercase().find(TOKEN) else {
            out.push(pattern.clone());
            continue;
        };
        let letters = letters.get_or_insert_with(|| {
            let found: Vec<String> = forensickle_live::volumes()
                .unwrap_or_default()
                .into_iter()
                .map(|volume| volume.letter)
                .collect();
            if found.is_empty() {
                vec![std::env::var("SYSTEMDRIVE").unwrap_or_else(|_| "C:".to_string())]
            } else {
                found
            }
        });
        for letter in letters.iter() {
            out.push(format!(
                "{}{letter}{}",
                &pattern[..at],
                &pattern[at + TOKEN.len()..]
            ));
        }
    }
    out
}

/// The parser for an artifact: the one of its name, or, for a file a
/// profile asked for, the one its definition's module names (a reader
/// for its kind).
fn parser_for(
    config: &PlatformConfig,
    artifact_id: &str,
    platform: Platform,
) -> Option<&'static dyn forensickle_parsers::Parser> {
    forensickle_parsers::lookup(artifact_id, platform)
        .or_else(|| forensickle_parsers::lookup(&config.module, platform))
}

/// How a note ends that says a place was left alone because it could have
/// held nothing: an explanation, not something that went wrong.
const PASSED_OVER: &str = " and was passed over";

/// Folders macOS keeps from every program but its own, whatever rights
/// the program has: root is refused, and so is one with Full Disk Access.
const SEALED_FOLDERS: [&str; 2] = [
    "/private/var/db/CoreDuet/Knowledge",
    // Where macOS 27 keeps each user's permissions database.
    "/private/var/containers/Data/ProtectedSystem",
];

/// Folders that have been refused to root with Full Disk Access (the first
/// two on macOS 12 and 27, the second from last on 27, the last on 12, and
/// XProtect's on 14 and 15), and are by
/// that sign kept the same way. It has not been proved, so only what was
/// seen is said of them, and only where the collection had Full Disk
/// Access: without it, granting it may be all that is needed. Each is the
/// end of a folder's path, since some are in a folder of each person's
/// with a name of its own.
const REFUSED_FOLDERS: [&str; 5] = [
    "/var/networkd/db",
    // Where macOS 14 and 15 keep XProtect's events once XProtect has
    // brought itself up to date. A later macOS lets it be read.
    "/var/protected/xprotect/db",
    "/com.apple.ScreenTimeAgent/Store",
    "/var/db/ConfigurationProfiles/Store",
    "/com.apple.QuickLook.thumbnailcache",
];

/// How macOS's "operation not permitted" ends a message.
const REFUSED: &str = "(os error 1)";

/// The outcome of an artifact none of whose sources could be read, for
/// the one reason that macOS keeps them from every program. It is not an
/// error: nothing went wrong that the collection or the person running
/// it could have put right, and what is there can be had only from an
/// image of the disk.
const KEPT_BY_MACOS: &str = "kept_by_macos";

/// How a message begins that `sealed_folders` wrote for a folder macOS
/// keeps to itself.
const KEPT_STARTS: [&str; 2] = ["macOS keeps ", "macOS refused "];

/// True if an artifact came to an error only because macOS kept every
/// source of it: nothing was read, and each thing that went wrong is a
/// folder `sealed_folders` has said is kept. One other failure among them
/// leaves it an error.
fn kept_by_macos(outcome: &Outcome) -> bool {
    outcome.status == "error"
        && outcome.source_files.is_empty()
        && !outcome.messages.is_empty()
        && outcome
            .messages
            .iter()
            .all(|message| KEPT_STARTS.iter().any(|start| message.starts_with(start)))
}

/// The folder in `REFUSED_FOLDERS` a message names, by its whole path.
fn refused_folder(message: &str) -> Option<&str> {
    let path = message.find('/')?;
    REFUSED_FOLDERS.iter().find_map(|folder| {
        let end = message.find(folder)? + folder.len();
        message[end..]
            .starts_with(['/', ':'])
            .then(|| &message[path..end])
    })
}

/// Says once, and in words that tell a reader what to do, that a folder
/// macOS keeps from every program was refused. Each file in it is refused
/// with the same bare error, which reads as if granting something would
/// help; nothing would.
fn sealed_folders(messages: Vec<String>, had_access: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for message in messages {
        let sealed = SEALED_FOLDERS.iter().find(|folder| {
            (message.contains(&format!("{folder}/")) || message.contains(&format!("{folder}:")))
                && message.contains(REFUSED)
        });
        let message = match sealed {
            Some(folder) => format!(
                "macOS keeps {folder} from every program but its own, with Full Disk Access \
                 or without, so nothing in it was read. What it holds can be had only from \
                 an image of the disk"
            ),
            None => match refused_folder(&message) {
                Some(folder) if had_access && message.contains(REFUSED) => format!(
                    "macOS refused {folder} although the collection had Full Disk Access, so \
                     what was refused in it was not read. macOS keeps some folders from every \
                     program but its own; what they hold can be had only from an image of the disk"
                ),
                _ => message,
            },
        };
        if !out.contains(&message) {
            out.push(message);
        }
    }
    out
}

/// Puts what was said while an artifact's sources were listed where it
/// belongs: a place passed over is a note, anything else went wrong.
fn sort_said(outcome: &mut Outcome, said: impl IntoIterator<Item = String>) {
    for one in said {
        if one.ends_with(PASSED_OVER) {
            outcome.notes.push(one);
        } else {
            outcome.messages.push(one);
        }
    }
}

/// True if any of an artifact's notes says something failed. With no
/// sources read, that makes its outcome an error; notes that only explain
/// why there was nothing to read do not.
fn went_wrong(messages: &[String]) -> bool {
    messages
        .iter()
        .any(|message| !message.ends_with(PASSED_OVER))
}

/// What `%OTHERDRIVES%` stands for among `volumes`: `rest` on each drive
/// that is not `system` and is formatted as NTFS, and a note for each
/// drive passed over.
fn other_drives(
    volumes: &[forensickle_live::Volume],
    system: &str,
    rest: &str,
) -> (Vec<PathBuf>, Vec<String>) {
    let mut paths = Vec::new();
    let mut notes = Vec::new();
    for volume in volumes {
        if volume.letter.eq_ignore_ascii_case(system) {
            continue;
        }
        if volume.file_system.eq_ignore_ascii_case("NTFS") {
            paths.push(PathBuf::from(format!("{}{rest}", volume.letter)));
        } else {
            let format = if volume.file_system.is_empty() {
                "in a way Windows does not name".to_string()
            } else {
                format!("as {}", volume.file_system)
            };
            notes.push(format!(
                "{} is formatted {format}, not NTFS, so it has nothing for this artifact{PASSED_OVER}",
                volume.letter
            ));
        }
    }
    (paths, notes)
}

/// The paths an NTFS artifact names. `%OTHERDRIVES%` stands for every drive
/// but the one Windows is on that is formatted as NTFS; a drive formatted
/// any other way has none of what these artifacts read, and is passed over
/// with a note saying so.
fn ntfs_paths(patterns: &[String], messages: &mut Vec<String>) -> Vec<PathBuf> {
    let system = std::env::var("SYSTEMDRIVE").unwrap_or_else(|_| "C:".to_string());
    let mut out = Vec::new();
    for pattern in patterns {
        let upper = pattern.to_ascii_uppercase();
        if let Some(at) = upper.find("%OTHERDRIVES%") {
            let rest = &pattern[at + "%OTHERDRIVES%".len()..];
            let volumes = forensickle_live::volumes().unwrap_or_default();
            let (paths, notes) = other_drives(&volumes, &system, rest);
            out.extend(paths);
            messages.extend(notes);
            continue;
        }
        let env = |name: &str| std::env::var(name).ok();
        match paths::candidate_patterns(pattern, Platform::current(), &env) {
            Ok(candidates) => out.extend(candidates.into_iter().map(PathBuf::from)),
            Err(reason) => messages.push(format!("{pattern}: {reason}")),
        }
    }
    out
}

/// Opens one of NTFS's own files. Windows refuses to open them for
/// reading, so they are read from the volume; anywhere a file of that name
/// can be opened the ordinary way (a copy, in a test), it is.
///
/// The last value is how much of the file's start was passed over because
/// it has no place on the volume: all but the end of a change journal.
fn open_ntfs(path: &Path) -> io::Result<(Box<dyn io::Read>, bool, u64)> {
    // Each read counts towards the work's watch (see `watch`).
    open_ntfs_plain(path)
        .map(|(reader, from_volume, skipped)| (crate::watch::watched(reader), from_volume, skipped))
}

fn open_ntfs_plain(path: &Path) -> io::Result<(Box<dyn io::Read>, bool, u64)> {
    // Every folder's index, gathered from the volume (`$I30` at its root
    // names them all; there is no such file).
    if forensickle_core::ntfs_index::names_indexes(path) {
        return forensickle_core::ntfs_index::open(path).map(|reader| (reader, true, 0));
    }
    match forensickle_core::cloud::open(path) {
        Ok(file) => Ok((Box::new(file), false, 0)),
        // A file a cloud service holds is never read, from the volume either:
        // what is there is not its contents.
        Err(refused) if forensickle_core::cloud::refused(&refused) => Err(refused),
        Err(ordinary) => match forensickle_core::rawread::open_past_empty_start(path) {
            Ok((raw, skipped)) => Ok((raw, true, skipped)),
            Err(raw) if cfg!(windows) => Err(io::Error::new(
                raw.kind(),
                format!("{ordinary}; and reading it from the volume failed: {raw}"),
            )),
            Err(_) => Err(ordinary),
        },
    }
}

/// Opens a source for reading. A file the system holds locked is read from
/// its volume instead; the second value says when that happened. A file
/// whose contents a cloud service holds is refused (see
/// `forensickle_core::cloud`): reading it would have it downloaded.
fn open_source(path: &Path) -> io::Result<(Box<dyn io::Read>, bool)> {
    // Each read counts towards the work's watch (see `watch`).
    open_source_plain(path)
        .map(|(reader, from_volume)| (crate::watch::watched(reader), from_volume))
}

/// A way of opening a source: the reader, and whether it reads the volume.
type Opener = fn(&Path) -> io::Result<(Box<dyn io::Read>, bool)>;

/// Opens a source to be read from its volume, whatever the file system
/// would allow: for a file another program has locked part of.
fn open_source_from_volume(path: &Path) -> io::Result<(Box<dyn io::Read>, bool)> {
    if forensickle_core::cloud::is_cloud_only(path) {
        return Err(io::Error::other(forensickle_core::cloud::CloudOnly));
    }
    forensickle_core::rawread::open(path).map(|raw| (crate::watch::watched(raw), true))
}

fn open_source_plain(path: &Path) -> io::Result<(Box<dyn io::Read>, bool)> {
    match forensickle_core::cloud::open(path) {
        Ok(file) => Ok((Box::new(file), false)),
        Err(error) if forensickle_core::rawread::is_locked(&error) => {
            let raw = forensickle_core::rawread::open(path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("the file is locked, and reading it from the volume failed: {e}"),
                )
            })?;
            Ok((raw, true))
        }
        // A file NTFS keeps for itself, which no one may open: the file
        // table of a shadow copy, kept by `shadow_copy_files`.
        Err(error) if forensickle_core::rawread::system_file(path).is_some() => {
            let raw = forensickle_core::rawread::open(path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("{error}; and reading it from the volume failed: {e}"),
                )
            })?;
            Ok((raw, true))
        }
        Err(error) => Err(error),
    }
}

/// Writes one result envelope into the package and records it on the outcome.
fn write_result(
    zip: &mut Zip,
    artifact_id: &str,
    identity: &Identity,
    source_files: Vec<SourceRecord>,
    entries: Vec<serde_json::Value>,
    outcome: &mut Outcome,
) -> io::Result<()> {
    let result_path = format!("results/{artifact_id}.json");
    let envelope = ResultEnvelope::new(
        artifact_id,
        identity,
        ParseOn::Endpoint,
        time::epoch_ms_now(),
        source_files,
        entries,
    );
    zip.start_file(result_path.as_str(), options())
        .map_err(zip_err)?;
    serde_json::to_writer_pretty(&mut *zip, &envelope).map_err(io::Error::other)?;
    outcome.entries = Some(envelope.entries.len());
    outcome.result_path = Some(result_path);
    Ok(())
}

/// What `write_streamed` wrote: the result's path, how many entries, and
/// what there is to note: that the parser was stopped before it finished,
/// and whatever it said it could not read.
type Streamed = (String, u64, Vec<String>);

/// Parses sources already read, writing the entries to the package as the
/// parser hands them over: one file of lines, and a result that names it.
/// Gives back the result's path and how many entries there are, or why the
/// parse failed; only a package that cannot be written to is an error.
fn write_streamed(
    zip: &mut Zip,
    artifact_id: &str,
    identity: &Identity,
    parser: &'static dyn forensickle_parsers::Parser,
    sources: &[SourceFile],
    outcome: &Outcome,
) -> io::Result<Result<Streamed, String>> {
    if parser.divided() {
        return write_divided(zip, artifact_id, identity, parser, sources, outcome);
    }
    let part = format!("results/{artifact_id}.1.jsonl");
    zip.start_file(part.as_str(), options()).map_err(zip_err)?;
    let mut count = 0u64;
    let mut pending: Vec<u8> = Vec::with_capacity(PENDING + 64 * 1024);
    // The parser runs on a thread of its own and hands its entries over
    // here; one that hands over nothing more for `STALL_LIMIT` is stopped
    // (see `watch`), and what it gave before is kept.
    let parsing = crate::watch::Watch::start(format!("parsing {artifact_id}"), stall_limit());
    let owned = sources.to_vec();
    // Three threads share the work, as they do for the file tables: the
    // parser's, this one, which puts the entries into words, and one that
    // compresses them into the package a piece at a time. A few pieces
    // may wait for it. Compressing is the slowest of the three for a
    // result of many gigabytes, and so has a thread to itself.
    let stopped = || io::Error::other("a part of the collection stopped unexpectedly");
    let (ran, wrote) = std::thread::scope(|scope| {
        let (pieces, incoming) = std::sync::mpsc::sync_channel::<Vec<u8>>(4);
        let package = &mut *zip;
        let writer = scope.spawn(move || {
            let mut wrote = Ok(());
            // After a failure the rest is taken and dropped, so the
            // parser is never left waiting to hand over.
            for piece in incoming {
                if wrote.is_ok() {
                    wrote = package.write_all(&piece);
                }
            }
            wrote
        });
        let ran = crate::watch::run_watched(
            &parsing,
            move |give: &mut dyn FnMut(
                serde_json::Value,
            )
                -> Result<(), forensickle_parsers::ParseError>| {
                forensickle_parsers::notes::taking(|| parser.parse_each(&owned, give))
            },
            || forensickle_parsers::ParseError::Malformed("the parse was stopped".into()),
            &mut |entry| {
                serde_json::to_writer(&mut pending, &entry).map_err(io::Error::other)?;
                pending.push(b'\n');
                count += 1;
                if pending.len() < PENDING {
                    return Ok(());
                }
                let full = std::mem::replace(&mut pending, Vec::with_capacity(PENDING + 64 * 1024));
                pieces.send(full).map_err(|_| stopped())
            },
        );
        drop(pieces);
        let wrote = writer.join().unwrap_or_else(|_| Err(stopped()));
        (ran, wrote)
    });
    // A package that cannot be written to ends the run.
    wrote?;
    let ran = ran?;
    let (mut summary, notes) = match ran {
        crate::watch::Parsed::Done((Ok(summary), said)) => (summary, said),
        crate::watch::Parsed::Done((Err(e), _)) => {
            // No half a result is left in the package.
            zip.abort_file().map_err(zip_err)?;
            return Ok(Err(e.to_string()));
        }
        crate::watch::Parsed::Stalled(e) => (
            serde_json::Value::Null,
            vec![format!(
                "parsing {e}; the {count} entries it gave before that are in the package"
            )],
        ),
        crate::watch::Parsed::Failed => (
            serde_json::Value::Null,
            vec![format!(
                "parsing stopped unexpectedly (the parser failed); the {count} entries it gave \
                 before that are in the package"
            )],
        ),
    };
    let mut parts = Vec::new();
    if count == 0 {
        zip.abort_file().map_err(zip_err)?;
    } else {
        zip.write_all(&pending)?;
        parts.push(part);
    }
    with_event_messages(artifact_id, &mut summary);
    let result_path =
        write_parts_result(zip, artifact_id, identity, outcome, parts, count, summary)?;
    Ok(Ok((result_path, count, notes)))
}

/// Writes the result that names the files a streamed artifact's entries
/// are in, and gives back its path.
fn write_parts_result(
    zip: &mut Zip,
    artifact_id: &str,
    identity: &Identity,
    outcome: &Outcome,
    parts: Vec<String>,
    count: u64,
    summary: serde_json::Value,
) -> io::Result<String> {
    let result_path = format!("results/{artifact_id}.json");
    let mut envelope = ResultEnvelope::new(
        artifact_id,
        identity,
        ParseOn::Endpoint,
        time::epoch_ms_now(),
        outcome.source_files.clone(),
        Vec::new(),
    );
    envelope.entries_files = parts;
    envelope.entry_count = Some(count);
    envelope.summary = summary;
    zip.start_file(result_path.as_str(), options())
        .map_err(zip_err)?;
    serde_json::to_writer_pretty(&mut *zip, &envelope).map_err(io::Error::other)?;
    Ok(result_path)
}

/// One part of a divided parse, ready for the package.
struct PackedPart {
    /// A package of its own in memory, holding the entries as its one
    /// file, already compressed.
    packed: Vec<u8>,
    count: u64,
    notes: Vec<String>,
    summary: serde_json::Value,
}

/// Does one part of a divided parse: its entries read, put into words and
/// compressed, all on the calling thread. A part that fails keeps what it
/// gave before that, and says so.
fn pack_part(
    worker: &mut dyn forensickle_parsers::PartWorker,
    index: usize,
    watch: &crate::watch::Watch,
) -> io::Result<PackedPart> {
    let mut own = ZipWriter::new(io::Cursor::new(Vec::new()));
    own.start_file("entries", options()).map_err(zip_err)?;
    let mut pending: Vec<u8> = Vec::with_capacity(PENDING + 64 * 1024);
    let mut count = 0u64;
    let mut wrote: io::Result<()> = Ok(());
    let (ran, mut notes) = forensickle_parsers::notes::taking(|| {
        worker.part(index, &mut |entry| {
            let stop =
                || forensickle_parsers::ParseError::Malformed("the parse was stopped".into());
            if let Err(e) = serde_json::to_writer(&mut pending, &entry) {
                wrote = Err(io::Error::other(e));
                return Err(stop());
            }
            pending.push(b'\n');
            count += 1;
            if pending.len() >= PENDING {
                if watch.stopped() {
                    return Err(stop());
                }
                watch.moved();
                wrote = own.write_all(&pending);
                pending.clear();
                if wrote.is_err() {
                    return Err(stop());
                }
            }
            Ok(())
        })
    });
    wrote?;
    own.write_all(&pending)?;
    let summary = ran.unwrap_or_else(|e| {
        notes.push(format!(
            "a part could not be parsed: {e}; the {count} entries it gave before that are in the \
             package"
        ));
        serde_json::Value::Null
    });
    Ok(PackedPart {
        packed: own.finish().map_err(zip_err)?.into_inner(),
        count,
        notes,
        summary,
    })
}

/// As `write_streamed`, for a parser whose work is in parts: each is read,
/// put into words and compressed on one of several threads, and goes into
/// the package as a file of entries of its own, in the parts' own order.
/// Only compressed parts wait their turn, and no more of them than twice
/// the threads.
fn write_divided(
    zip: &mut Zip,
    artifact_id: &str,
    identity: &Identity,
    parser: &'static dyn forensickle_parsers::Parser,
    sources: &[SourceFile],
    outcome: &Outcome,
) -> io::Result<Result<Streamed, String>> {
    type Summed = (serde_json::Value, Vec<String>);
    let parsing = crate::watch::Watch::start(format!("parsing {artifact_id}"), stall_limit());
    let owned = sources.to_vec();
    let watch = parsing.clone();
    let mut count = 0u64;
    let mut parts = Vec::new();
    let ran = crate::watch::run_watched(
        &parsing,
        move |give: &mut dyn FnMut(PackedPart) -> Result<(), String>| -> Result<Summed, String> {
            let divided = parser
                .apart(&owned)
                .ok_or("the parser has no parts")?
                .map_err(|e| e.to_string())?;
            pack_parts(&*divided, &watch, give)
        },
        || "the parse was stopped".to_string(),
        &mut |part: PackedPart| {
            if part.count == 0 {
                return Ok(());
            }
            let name = format!("results/{artifact_id}.{}.jsonl", parts.len() + 1);
            let mut packed = zip::ZipArchive::new(io::Cursor::new(part.packed)).map_err(zip_err)?;
            let entries = packed.by_index_raw(0).map_err(zip_err)?;
            zip.raw_copy_file_rename(entries, name.as_str())
                .map_err(zip_err)?;
            count += part.count;
            parts.push(name);
            Ok(())
        },
    )?;
    let (mut summary, notes) = match ran {
        crate::watch::Parsed::Done(Ok(done)) => done,
        crate::watch::Parsed::Done(Err(e)) if count == 0 => return Ok(Err(e)),
        crate::watch::Parsed::Done(Err(e)) => (
            serde_json::Value::Null,
            vec![format!(
                "parsing failed: {e}; the {count} entries it gave before that are in the package"
            )],
        ),
        crate::watch::Parsed::Stalled(e) => (
            serde_json::Value::Null,
            vec![format!(
                "parsing {e}; the {count} entries it gave before that are in the package"
            )],
        ),
        crate::watch::Parsed::Failed => (
            serde_json::Value::Null,
            vec![format!(
                "parsing stopped unexpectedly (the parser failed); the {count} entries it gave \
                 before that are in the package"
            )],
        ),
    };
    with_event_messages(artifact_id, &mut summary);
    let result_path =
        write_parts_result(zip, artifact_id, identity, outcome, parts, count, summary)?;
    Ok(Ok((result_path, count, notes)))
}

/// Does the parts of a divided parse on several threads and gives them, in
/// order, to `give`. Returns the summary of them all, and what was said of
/// any.
fn pack_parts(
    divided: &dyn forensickle_parsers::Apart,
    watch: &std::sync::Arc<crate::watch::Watch>,
    give: &mut dyn FnMut(PackedPart) -> Result<(), String>,
) -> Result<(serde_json::Value, Vec<String>), String> {
    use std::sync::{Condvar, Mutex, PoisonError};

    struct Turn {
        /// The next part nobody has begun.
        next: usize,
        /// How many have been given.
        given: usize,
        /// Nothing more is to be begun.
        over: bool,
    }
    let all = divided.parts();
    let threads = std::thread::available_parallelism()
        .map_or(1, |cores| cores.get())
        .min(all.max(1));
    let turn = Mutex::new(Turn {
        next: 0,
        given: 0,
        over: false,
    });
    let moved_on = Condvar::new();
    let lock = || turn.lock().unwrap_or_else(PoisonError::into_inner);
    // Ends the waiting of every thread, however the work ends.
    let end = || {
        lock().over = true;
        moved_on.notify_all();
    };
    std::thread::scope(|scope| {
        let (hand, done) = std::sync::mpsc::channel::<(usize, Result<PackedPart, String>)>();
        for _ in 0..threads {
            let hand = hand.clone();
            let (lock, moved_on) = (&lock, &moved_on);
            scope.spawn(move || {
                watch.join_here();
                let _current = crate::watch::set_current(watch);
                let mut worker = divided.worker();
                loop {
                    let index = {
                        let mut turn = lock();
                        while !turn.over && turn.next < all && turn.next >= turn.given + 2 * threads
                        {
                            turn = moved_on.wait(turn).unwrap_or_else(PoisonError::into_inner);
                        }
                        if turn.over || turn.next >= all {
                            return;
                        }
                        turn.next += 1;
                        turn.next - 1
                    };
                    // A fault in one part costs that part. What the thread
                    // had looked up may be half made, so it starts afresh.
                    let part = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        pack_part(&mut *worker, index, watch)
                    }));
                    let part = match part {
                        Ok(part) => part.map_err(|e| e.to_string()),
                        Err(_) => {
                            worker = divided.worker();
                            Ok(PackedPart {
                                packed: Vec::new(),
                                count: 0,
                                notes: vec![format!(
                                    "part {} of {all} is missing: the parser failed on it",
                                    index + 1
                                )],
                                summary: serde_json::Value::Null,
                            })
                        }
                    };
                    if hand.send((index, part)).is_err() {
                        return;
                    }
                }
            });
        }
        drop(hand);
        let mut waiting = BTreeMap::new();
        let mut summaries = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        let mut failed = None;
        'taking: for (index, part) in done {
            waiting.insert(index, part);
            while let Some(part) = waiting.remove(&summaries.len()) {
                let given = part.and_then(|mut part| {
                    summaries.push(std::mem::take(&mut part.summary));
                    for note in std::mem::take(&mut part.notes) {
                        if !notes.contains(&note) {
                            notes.push(note);
                        }
                    }
                    give(part)
                });
                if let Err(e) = given {
                    failed = Some(e);
                    break 'taking;
                }
                lock().given = summaries.len();
                moved_on.notify_all();
            }
        }
        end();
        match failed {
            Some(e) => Err(e),
            None => Ok((divided.summary(summaries), notes)),
        }
    })
}

/// How long a parser that gives all its entries at once (and so has no
/// progress to count while it works) is given before it is stopped. The
/// slowest such parse seen takes seconds; this is for one that has lost its
/// way in a damaged file.
pub const PARSE_LIMIT: std::time::Duration = std::time::Duration::from_secs(900);
const _: () = assert!(PARSE_LIMIT.as_secs() == 3 * STALL_LIMIT.as_secs());

/// Runs a parser that gives all its entries at once on a thread of its
/// own, stopped after `PARSE_LIMIT` (see `watch`). The error is a note for
/// the outcome.
fn parse_watched(
    artifact_id: &str,
    parser: &'static dyn forensickle_parsers::Parser,
    sources: &[SourceFile],
) -> io::Result<Result<(Vec<serde_json::Value>, Vec<String>), String>> {
    let parsing = crate::watch::Watch::start(format!("parsing {artifact_id}"), stall_limit() * 3);
    let owned = sources.to_vec();
    let ran = crate::watch::run_watched(
        &parsing,
        // With the entries, what the parser said it could not read (see
        // `forensickle_parsers::notes`), taken on the thread it ran on.
        move |_: &mut dyn FnMut(()) -> Result<(), ()>| {
            forensickle_parsers::notes::taking(|| parser.parse(&owned))
        },
        || (),
        &mut |()| Ok(()),
    )?;
    Ok(match ran {
        crate::watch::Parsed::Done((Ok(entries), said)) => Ok((entries, said)),
        crate::watch::Parsed::Done((Err(e), _)) => Err(format!("parse failed: {e}")),
        crate::watch::Parsed::Stalled(e) => {
            Err(format!("parsing {e}; nothing it found is in the package"))
        }
        crate::watch::Parsed::Failed => Err(
            "parsing stopped unexpectedly (the parser failed); nothing it found is in the package"
                .to_string(),
        ),
    })
}

/// How long any part of a collection may go without getting anywhere
/// before it is stopped: a call into the system that has not answered, a
/// file that has given no more of itself, a parser that has handed over
/// nothing more. Slow work that is getting somewhere is never stopped.
pub const STALL_LIMIT: std::time::Duration = std::time::Duration::from_secs(300);

#[cfg(test)]
thread_local! {
    /// A shorter limit for a test, on its own thread.
    pub static TEST_STALL_LIMIT: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
}

/// `STALL_LIMIT`, or in a test the limit the test set.
pub fn stall_limit() -> std::time::Duration {
    #[cfg(test)]
    if let Some(limit) = TEST_STALL_LIMIT.with(std::cell::Cell::get) {
        return limit;
    }
    STALL_LIMIT
}

/// Why work run with `answer_within` gave nothing.
#[derive(Debug, PartialEq, Eq)]
enum Unanswered {
    /// It had not finished within the time given, and was left to itself.
    Late,
    /// It stopped without an answer (it panicked).
    Failed,
}

/// Runs `work` on a thread of its own and waits for it at most `limit`.
/// Work that has not finished by then is left running and its answer, if
/// it ever comes, is dropped: a call into the system cannot be taken back,
/// but the collection does not wait on it.
fn answer_within<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
    limit: std::time::Duration,
) -> Result<T, Unanswered> {
    let (tell, told) = std::sync::mpsc::channel();
    let started = std::thread::Builder::new()
        .name("forensickle-live".into())
        .spawn(move || {
            let _ = tell.send(work());
        });
    if started.is_err() {
        return Err(Unanswered::Failed);
    }
    match told.recv_timeout(limit) {
        Ok(answer) => Ok(answer),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(Unanswered::Late),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(Unanswered::Failed),
    }
}

/// Live state has no source file: it is read from the running system and
/// exists only as its parsed result. A call that does not answer within
/// `STALL_LIMIT` is left, and the artifact said to have failed.
fn run_live(
    zip: &mut Zip,
    artifact_id: &str,
    config: &PlatformConfig,
    parse_on: ParseOn,
    collect_source: bool,
    host: &Host,
    state: &mut State,
) -> io::Result<Outcome> {
    let Host {
        identity, platform, ..
    } = *host;
    let mut outcome = Outcome {
        status: "no_sources",
        parse_on,
        entries: None,
        result_path: None,
        source_files: Vec::new(),
        messages: Vec::new(),
        notes: Vec::new(),
        duration_ms: 0,
        incomplete: false,
    };
    // An artifact that finds its files as it runs has to run to find them,
    // whether or not what it reads of them is wanted.
    let keeping = collect_source && config.keeps_found_files;
    if parse_on != ParseOn::Endpoint && !keeping {
        outcome.notes.push(
            "live data has no source to collect; it is only captured when parsed on the endpoint"
                .to_string(),
        );
        return Ok(outcome);
    }
    let collector = forensickle_live::lookup(artifact_id, platform);
    #[cfg(test)]
    let collector = collector.or_else(|| tests::planted_collector(artifact_id));
    match collector {
        None => {
            outcome.status = "collector_not_ported";
            outcome
                .notes
                .push("no Rust collector for this live artifact yet".to_string());
        }
        // A collector with too many entries to hold writes them as it
        // makes them. One that finds files has to be asked for them once
        // it is done, so it is not run this way.
        Some(collector) if collector.streamed() && parse_on == ParseOn::Endpoint && !keeping => {
            write_live_streamed(zip, artifact_id, identity, collector, &mut outcome)?;
        }
        Some(collector) => match answer_within(
            move || {
                collector.collect().map(|entries| {
                    let found = keeping.then(|| collector.found_files(&entries)).flatten();
                    (entries, found)
                })
            },
            STALL_LIMIT,
        ) {
            Err(Unanswered::Late) => {
                outcome.status = "error";
                outcome.messages.push(format!(
                    "the system had not answered after {} s, so this artifact was left; nothing \
                     of it is in the package",
                    STALL_LIMIT.as_secs()
                ));
            }
            Err(Unanswered::Failed) => {
                outcome.status = "error";
                outcome.messages.push(
                    "reading it stopped unexpectedly; nothing of it is in the package".into(),
                );
            }
            Ok(Err(e)) => {
                outcome.status = "error";
                outcome.messages.push(e.to_string());
            }
            Ok(Ok((entries, found))) => {
                let mut records = Vec::new();
                if let Some(found) = found {
                    let wanted = found.len();
                    let files = with_room(found, host.work_dir, &mut outcome.messages);
                    if !files.is_empty() {
                        let as_files = PlatformConfig {
                            source_paths: Vec::new(),
                            module: config.module.clone(),
                            source_type: SourceType::File,
                            keeps_found_files: false,
                            skip_folders: Vec::new(),
                        };
                        let copied = run_sources(
                            zip,
                            None,
                            artifact_id,
                            &as_files,
                            ParseOn::None,
                            true,
                            host,
                            state,
                            Some(files),
                        )?;
                        outcome.messages.extend(copied.messages);
                        outcome.notes.extend(copied.notes);
                        outcome.incomplete |= copied.incomplete;
                        records = copied.source_files;
                    }
                    if wanted > 0 {
                        let size: u64 = records.iter().map(|record| record.size).sum();
                        // All of them kept is how it should be; fewer is not.
                        let said = format!(
                            "{} of the {wanted} file(s) found are kept in the package: {}",
                            records.len(),
                            space::size(size)
                        );
                        if records.len() == wanted {
                            outcome.notes.push(said);
                        } else {
                            outcome.messages.push(said);
                        }
                    }
                    outcome.source_files = records.clone();
                }
                let kept_some = !outcome.source_files.is_empty();
                if parse_on == ParseOn::Endpoint {
                    write_result(zip, artifact_id, identity, records, entries, &mut outcome)?;
                    outcome.status = if kept_some {
                        "parsed_and_collected"
                    } else {
                        "parsed"
                    };
                } else if kept_some {
                    outcome.status = "collected";
                }
            }
        },
    }
    Ok(outcome)
}

/// Runs a collector that hands its entries over one at a time, writing
/// them to the package as they come: one file of lines and a result that
/// names it, as `write_streamed` leaves for a parser. A collector that
/// hands nothing over for `STALL_LIMIT`, or fails, leaves nothing of the
/// artifact in the package, as one that answers all at once does.
fn write_live_streamed(
    zip: &mut Zip,
    artifact_id: &str,
    identity: &Identity,
    collector: &'static dyn forensickle_live::LiveCollector,
    outcome: &mut Outcome,
) -> io::Result<()> {
    let part = format!("results/{artifact_id}.1.jsonl");
    zip.start_file(part.as_str(), options()).map_err(zip_err)?;
    let mut count = 0u64;
    let mut pending: Vec<u8> = Vec::with_capacity(PENDING + 64 * 1024);
    let collecting = crate::watch::Watch::start(format!("collecting {artifact_id}"), stall_limit());
    let ran = crate::watch::run_watched(
        &collecting,
        move |give: &mut dyn FnMut(
            serde_json::Value,
        ) -> Result<(), forensickle_live::LiveError>| { collector.collect_each(give) },
        || forensickle_live::LiveError::Failed("the collecting was stopped".into()),
        &mut |entry| {
            serde_json::to_writer(&mut pending, &entry).map_err(io::Error::other)?;
            pending.push(b'\n');
            count += 1;
            if pending.len() >= PENDING {
                zip.write_all(&pending)?;
                pending.clear();
            }
            Ok(())
        },
    )?;
    let failed = match ran {
        crate::watch::Parsed::Done(Ok(())) => None,
        crate::watch::Parsed::Done(Err(e)) => Some(e.to_string()),
        crate::watch::Parsed::Stalled(_) => Some(format!(
            "the system had not answered after {} s, so this artifact was left; nothing of it \
             is in the package",
            stall_limit().as_secs()
        )),
        crate::watch::Parsed::Failed => {
            Some("reading it stopped unexpectedly; nothing of it is in the package".into())
        }
    };
    if let Some(why) = failed {
        // No half a result is left in the package.
        zip.abort_file().map_err(zip_err)?;
        outcome.status = "error";
        outcome.messages.push(why);
        return Ok(());
    }
    let mut parts = Vec::new();
    if count == 0 {
        zip.abort_file().map_err(zip_err)?;
    } else {
        zip.write_all(&pending)?;
        parts.push(part);
    }
    let result_path = format!("results/{artifact_id}.json");
    let mut envelope = ResultEnvelope::new(
        artifact_id,
        identity,
        ParseOn::Endpoint,
        time::epoch_ms_now(),
        Vec::new(),
        Vec::new(),
    );
    envelope.entries_files = parts;
    envelope.entry_count = Some(count);
    zip.start_file(result_path.as_str(), options())
        .map_err(zip_err)?;
    serde_json::to_writer_pretty(&mut *zip, &envelope).map_err(io::Error::other)?;
    outcome.entries = Some(count as usize);
    outcome.result_path = Some(result_path);
    outcome.status = "parsed";
    Ok(())
}

/// Of the files an artifact found, those that can be kept and leave the
/// reserve free on the drive the package is written to, taken in the order
/// found. There is no ceiling on the size of one file. Each one left out
/// is named in `messages`, with its size.
fn with_room(found: Vec<String>, work_dir: &Path, messages: &mut Vec<String>) -> Vec<PathBuf> {
    let free = room_left(work_dir);
    let mut taken: u64 = 0;
    let mut files = Vec::new();
    for path in found {
        // A file NTFS keeps for itself (a copy's file table) cannot be
        // asked its size the ordinary way.
        let size = std::fs::metadata(&path)
            .map(|m| m.len())
            .or_else(|_| forensickle_core::rawread::length(Path::new(&path)))
            .unwrap_or(0);
        let after = taken.saturating_add(size);
        if free.is_some_and(|free| after.saturating_add(space::RESERVE) > free) {
            messages.push(format!(
                "{path} ({}) is not kept: with it, less than the reserve of {} would be left \
                 free on the drive the package is written to",
                space::size(size),
                space::size(space::RESERVE)
            ));
            continue;
        }
        taken = after;
        files.push(PathBuf::from(path));
    }
    files
}

/// The bytes free where the package is written, as `space::free` gives
/// them. A test can say how many there are.
fn room_left(work_dir: &Path) -> Option<u64> {
    #[cfg(test)]
    if let Some(said) = *tests::ROOM_LEFT.lock().unwrap() {
        if work_dir.to_string_lossy().contains("found-files") {
            return Some(said);
        }
    }
    space::free(work_dir)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_folder_macos_keeps_from_everything_is_said_once_and_plainly() {
        let said = sealed_folders(vec![
            "cannot read /private/var/db/CoreDuet/Knowledge/knowledgeC.db: Operation not permitted (os error 1)".to_string(),
            "cannot read /private/var/db/CoreDuet/Knowledge/knowledgeC.db-wal: Operation not permitted (os error 1)".to_string(),
            "cannot read /Users/ada/Library/Safari/History.db: Operation not permitted (os error 1)".to_string(),
            "cannot list /private/var/containers/Data/ProtectedSystem: Operation not permitted (os error 1)".to_string(),
            "cannot read /private/var/db/CoreDuet/Knowledge/knowledgeC.db: No such file or directory (os error 2)".to_string(),
        ], true);
        assert_eq!(said.len(), 4, "{said:?}");
        assert!(
            said[2].starts_with("macOS keeps /private/var/containers/Data/ProtectedSystem from")
        );
        assert!(said[0].starts_with("macOS keeps /private/var/db/CoreDuet/Knowledge from"));
        assert!(said[1].contains("History.db"));
        assert!(said[3].contains("os error 2"));
    }

    #[test]
    fn an_artifact_macos_kept_every_source_of_is_kept_and_not_an_error() {
        let refused = |messages: &[&str]| Outcome {
            status: "error",
            parse_on: ParseOn::Endpoint,
            entries: None,
            result_path: None,
            source_files: Vec::new(),
            messages: sealed_folders(messages.iter().map(|m| m.to_string()).collect(), true),
            notes: Vec::new(),
            duration_ms: 0,
            incomplete: false,
        };
        let usage =
            "cannot read /var/networkd/db/netusage.sqlite: Operation not permitted (os error 1)";
        let knowledge =
            "cannot list /private/var/db/CoreDuet/Knowledge: Operation not permitted (os error 1)";
        assert!(kept_by_macos(&refused(&[usage])));
        assert!(kept_by_macos(&refused(&[usage, knowledge])));
        // One other failure among them, and it is an error still.
        let other = "cannot read /var/networkd/db/netusage.sqlite: Input/output error (os error 5)";
        assert!(!kept_by_macos(&refused(&[usage, other])));
        // Without Full Disk Access, granting it may be all that is needed.
        let mut without = refused(&[]);
        without.messages = sealed_folders(vec![usage.to_string()], false);
        assert!(!kept_by_macos(&without));
        // Nothing said is nothing found, and something read is not this.
        assert!(!kept_by_macos(&refused(&[])));
        let mut read = refused(&[usage]);
        read.status = "parsed";
        assert!(!kept_by_macos(&read));
    }

    #[test]
    fn a_folder_refused_with_full_disk_access_is_said_plainly_and_without_it_as_it_was() {
        let store = "/private/var/folders/ab/made_up/0/com.apple.ScreenTimeAgent/Store";
        let refused = vec![
            "cannot read /var/networkd/db/netusage.sqlite: Operation not permitted (os error 1)".to_string(),
            "cannot read /var/networkd/db/netusage.sqlite-wal: Operation not permitted (os error 1)".to_string(),
            format!("cannot read {store}/RMAdminStore-Local.sqlite: Operation not permitted (os error 1)"),
            "cannot list /var/db/ConfigurationProfiles/Store: Operation not permitted (os error 1)".to_string(),
            "cannot read /var/networkd/db/netusage.sqlite: Input/output error (os error 5)".to_string(),
            "cannot list /var/networkd/dbother: Operation not permitted (os error 1)".to_string(),
            "cannot read /var/folders/ab/made_up/C/com.apple.QuickLook.thumbnailcache/index.sqlite: Operation not permitted (os error 1)".to_string(),
        ];
        let said = sealed_folders(refused.clone(), true);
        assert_eq!(said.len(), 6, "{said:?}");
        assert!(said[5].starts_with(
            "macOS refused /var/folders/ab/made_up/C/com.apple.QuickLook.thumbnailcache although"
        ));
        assert!(said[0].starts_with("macOS refused /var/networkd/db although"));
        assert!(said[1].starts_with(&format!("macOS refused {store} although")));
        assert!(said[2].starts_with("macOS refused /var/db/ConfigurationProfiles/Store although"));
        assert_eq!(said[3..5], refused[4..6]);
        // Nothing read is still not nothing there.
        assert!(went_wrong(&said[..1]));
        assert_eq!(sealed_folders(refused.clone(), false), refused);
    }

    use super::*;

    #[test]
    fn the_log_says_whether_the_backup_right_is_held() {
        assert_eq!(backup_said(None), None);
        assert!(backup_said(Some(true))
            .unwrap()
            .starts_with("the backup right is held"));
        assert!(backup_said(Some(false))
            .unwrap()
            .starts_with("the backup right is not held"));
    }

    /// Stands in for a collector that finds files as it runs: it "finds"
    /// what the test has said is there.
    struct Planted;
    static PLANTED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    pub(super) static ROOM_LEFT: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

    impl forensickle_live::LiveCollector for Planted {
        fn artifact_id(&self) -> &'static str {
            "finds_files"
        }
        fn platforms(&self) -> &'static [Platform] {
            &[]
        }
        fn fields(&self) -> &'static [&'static str] {
            &["path"]
        }
        fn collect(&self) -> Result<Vec<Value>, forensickle_live::LiveError> {
            Ok(PLANTED
                .lock()
                .unwrap()
                .iter()
                .map(|path| serde_json::json!({ "path": path }))
                .collect())
        }
        fn found_files(&self, entries: &[Value]) -> Option<Vec<String>> {
            Some(
                entries
                    .iter()
                    .filter_map(|entry| entry["path"].as_str().map(str::to_string))
                    .collect(),
            )
        }
    }

    /// A collector that hands its entries over one at a time: as many as
    /// `HANDED` says, and then an error if `HANDS_FAIL` is set.
    struct HandsOver;
    static HANDED: std::sync::Mutex<u64> = std::sync::Mutex::new(0);
    static HANDS_FAIL: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

    impl forensickle_live::LiveCollector for HandsOver {
        fn artifact_id(&self) -> &'static str {
            "hands_over"
        }
        fn platforms(&self) -> &'static [Platform] {
            &[]
        }
        fn fields(&self) -> &'static [&'static str] {
            &["number"]
        }
        fn streamed(&self) -> bool {
            true
        }
        fn collect(&self) -> Result<Vec<Value>, forensickle_live::LiveError> {
            unreachable!("a collector that hands its entries over is asked for them that way")
        }
        fn collect_each(
            &self,
            sink: &mut dyn FnMut(Value) -> Result<(), forensickle_live::LiveError>,
        ) -> Result<(), forensickle_live::LiveError> {
            for number in 0..*HANDED.lock().unwrap() {
                sink(serde_json::json!({ "number": number }))?;
            }
            if *HANDS_FAIL.lock().unwrap() {
                return Err(forensickle_live::LiveError::Failed(
                    "it could not be read".into(),
                ));
            }
            Ok(())
        }
    }

    pub(super) fn planted_collector(
        artifact_id: &str,
    ) -> Option<&'static dyn forensickle_live::LiveCollector> {
        match artifact_id {
            "finds_files" => Some(&Planted as &dyn forensickle_live::LiveCollector),
            "hands_over" => Some(&HandsOver as &dyn forensickle_live::LiveCollector),
            _ => None,
        }
    }

    /// A collector that hands its entries over has them written as lines,
    /// with a result that names the file and counts them. One with nothing
    /// to hand over leaves a result and no file of lines, and one that
    /// fails part-way leaves nothing of itself in the package.
    #[test]
    fn a_live_artifact_that_hands_its_entries_over_is_written_as_they_come() {
        let fx = fixture("hands-over");
        let definition: forensickle_core::ArtifactDefinition =
            serde_json::from_value(serde_json::json!({
                "artifact_id": "hands_over", "display_name": "hands_over", "category": "Test",
                "can_parse": true, "can_retain": false,
                "platforms": { Platform::current().as_str(): { "source_type": "live_data" } }
            }))
            .unwrap();
        let registry = Registry::from_definitions(vec![definition]).unwrap();
        let profile = Profile {
            name: "hands".into(),
            artifacts: [(
                "hands_over".to_string(),
                ArtifactSetting {
                    parse: true,
                    collect: Collect::None,
                    parse_location: None,
                },
            )]
            .into_iter()
            .collect(),
            files: Vec::new(),
        };
        let lines = "results/hands_over.1.jsonl";
        let result = "results/hands_over.json";

        *HANDED.lock().unwrap() = 5000;
        let run = collect_package(&registry, &profile, &fx, "some");
        let outcome = &run.manifest.artifacts["hands_over"];
        assert_eq!(outcome.status, "parsed", "{:?}", outcome.messages);
        assert_eq!(outcome.entries, Some(5000));
        assert_eq!(outcome.result_path.as_deref(), Some(result));
        let held = read_entry(&run.package_path, lines);
        let numbers: Vec<u64> = std::str::from_utf8(&held)
            .unwrap()
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line).unwrap()["number"]
                    .as_u64()
                    .unwrap()
            })
            .collect();
        assert_eq!(numbers, (0..5000).collect::<Vec<u64>>());
        let envelope: Value =
            serde_json::from_slice(&read_entry(&run.package_path, result)).unwrap();
        assert_eq!(envelope["entries_files"], serde_json::json!([lines]));
        assert_eq!(envelope["entry_count"], 5000);

        *HANDED.lock().unwrap() = 0;
        let run = collect_package(&registry, &profile, &fx, "none");
        let outcome = &run.manifest.artifacts["hands_over"];
        assert_eq!(outcome.status, "parsed");
        assert_eq!(outcome.entries, Some(0));
        let names = entry_names(&run.package_path);
        assert!(names.iter().any(|name| name == result));
        assert!(!names.iter().any(|name| name == lines));

        *HANDED.lock().unwrap() = 3;
        *HANDS_FAIL.lock().unwrap() = true;
        let run = collect_package(&registry, &profile, &fx, "failed");
        *HANDS_FAIL.lock().unwrap() = false;
        let outcome = &run.manifest.artifacts["hands_over"];
        assert_eq!(outcome.status, "error");
        assert_eq!(outcome.messages, ["it could not be read"]);
        assert!(outcome.result_path.is_none());
        let names = entry_names(&run.package_path);
        assert!(!names.iter().any(|name| name == result || name == lines));
    }

    /// The files an artifact finds as it runs are kept when a profile asks
    /// for them, each with its hash; one there is no room for is named and
    /// left; and a profile that does not ask keeps none.
    #[test]
    fn the_files_a_live_artifact_finds_are_kept_when_asked_for() {
        let fx = fixture("found-files");
        let mail = fx.dir.join("mail");
        std::fs::create_dir_all(&mail).unwrap();
        // A name with characters a pattern would take as its own.
        let first = mail.join("made-up [archive] 100%.pst");
        let second = mail.join("made-up.ost");
        std::fs::write(&first, vec![7u8; 3000]).unwrap();
        std::fs::write(&second, vec![9u8; 5000]).unwrap();
        *PLANTED.lock().unwrap() = vec![first.display().to_string(), second.display().to_string()];
        let definition: forensickle_core::ArtifactDefinition =
            serde_json::from_value(serde_json::json!({
                "artifact_id": "finds_files", "display_name": "finds_files", "category": "Test",
                "can_parse": true, "can_retain": true,
                "platforms": { Platform::current().as_str(): {
                    "source_type": "live_data", "keeps_found_files": true } }
            }))
            .unwrap();
        let registry = Registry::from_definitions(vec![definition]).unwrap();
        let profile = |parse, collect| Profile {
            name: "found".into(),
            artifacts: [(
                "finds_files".to_string(),
                ArtifactSetting {
                    parse,
                    collect,
                    parse_location: None,
                },
            )]
            .into_iter()
            .collect(),
            files: Vec::new(),
        };
        let run_with = |parse, collect, out: &str| {
            collect_package(&registry, &profile(parse, collect), &fx, out)
        };

        // Asked for: both are kept, and are what was on the disk.
        let run = run_with(true, Collect::Upload, "asked");
        let outcome = &run.manifest.artifacts["finds_files"];
        assert_eq!(
            outcome.status, "parsed_and_collected",
            "{:?}",
            outcome.messages
        );
        assert_eq!(outcome.entries, Some(2));
        assert_eq!(outcome.source_files.len(), 2);
        let sizes: Vec<u64> = outcome.source_files.iter().map(|s| s.size).collect();
        assert_eq!(sizes, vec![3000, 5000]);
        for (record, bytes) in outcome.source_files.iter().zip([7u8, 9u8]) {
            let held = read_entry(&run.package_path, record.package_path.as_ref().unwrap());
            assert_eq!(held.len() as u64, record.size);
            assert!(held.iter().all(|b| *b == bytes));
            assert_eq!(record.sha256.len(), 64);
        }
        assert!(
            outcome
                .notes
                .iter()
                .any(|m| m.starts_with("2 of the 2 file(s) found are kept in the package")),
            "{:?}",
            outcome.messages
        );

        // Not asked for: read, and nothing kept.
        let run = run_with(true, Collect::None, "not-asked");
        let outcome = &run.manifest.artifacts["finds_files"];
        assert_eq!(outcome.status, "parsed");
        assert!(outcome.source_files.is_empty());

        // Kept and not read: the files, and no result.
        let run = run_with(false, Collect::Upload, "kept-only");
        let outcome = &run.manifest.artifacts["finds_files"];
        assert_eq!(outcome.status, "collected", "{:?}", outcome.messages);
        assert_eq!(outcome.source_files.len(), 2);
        assert!(outcome.result_path.is_none());

        // Room for the first and not for both: the second is named and left.
        *ROOM_LEFT.lock().unwrap() = Some(space::RESERVE + 4000);
        let run = run_with(true, Collect::Upload, "no-room");
        *ROOM_LEFT.lock().unwrap() = None;
        let outcome = &run.manifest.artifacts["finds_files"];
        assert_eq!(outcome.source_files.len(), 1);
        assert_eq!(outcome.source_files[0].size, 3000);
        assert!(
            outcome
                .messages
                .iter()
                .any(|m| m.contains("made-up.ost") && m.contains("is not kept")),
            "{:?}",
            outcome.messages
        );
        assert!(outcome
            .messages
            .iter()
            .any(|m| m.starts_with("1 of the 2 file(s) found are kept")));
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    fn collect_package(registry: &Registry, profile: &Profile, fx: &Fixture, out: &str) -> Run {
        collect(
            registry,
            profile,
            &fx.identity,
            History::default(),
            &fx.dir.join(out),
        )
        .unwrap()
    }
    use forensickle_core::plan::{ArtifactSetting, Collect};
    use serde_json::Value;
    use std::io::Read;

    struct Fixture {
        dir: PathBuf,
        registry: Registry,
        identity: Identity,
    }

    #[test]
    fn a_call_that_does_not_answer_is_left_and_said_to_be_late() {
        let quick = answer_within(|| 7, std::time::Duration::from_secs(5));
        assert_eq!(quick, Ok(7));
        let began = std::time::Instant::now();
        let slow = answer_within(
            || std::thread::sleep(std::time::Duration::from_secs(30)),
            std::time::Duration::from_millis(200),
        );
        assert_eq!(slow, Err(Unanswered::Late));
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
        let broken = answer_within(
            || -> u8 { panic!("a collector fell over") },
            std::time::Duration::from_secs(5),
        );
        assert_eq!(broken, Err(Unanswered::Failed));
    }

    #[test]
    fn counts_kept_by_name_are_added_name_by_name() {
        let mut total = serde_json::json!({"events": 2, "kinds": {"A|1|0|": 2}});
        add_counts(
            &mut total,
            serde_json::json!({"events": 3, "kinds": {"A|1|0|": 1, "B|7||16384": 4}}),
        );
        assert_eq!(
            total,
            serde_json::json!({"events": 5, "kinds": {"A|1|0|": 3, "B|7||16384": 4}})
        );
        // Other artifacts' summaries are left as they are.
        let mut other = serde_json::json!({"kinds": {"A|1|0|": 1}});
        with_event_messages("prefetch", &mut other);
        assert!(other.get("messages").is_none());
    }

    #[test]
    fn only_other_drives_formatted_as_ntfs_are_read_for_their_tables() {
        let volume = |letter: &str, format: &str| forensickle_live::Volume {
            letter: letter.into(),
            serial: 1,
            device: String::new(),
            file_system: format.into(),
        };
        let volumes = [
            volume("C:", "NTFS"),
            volume("D:", "exFAT"),
            volume("E:", "NTFS"),
            volume("F:", ""),
        ];
        let (paths, notes) = other_drives(&volumes, "c:", "\\$MFT");
        assert_eq!(paths, vec![PathBuf::from("E:\\$MFT")]);
        assert_eq!(notes.len(), 2);
        assert!(notes[0].starts_with("D: is formatted as exFAT, not NTFS"));
        assert!(notes[1].starts_with("F: is formatted in a way Windows does not name"));
        // Such notes explain; they are not failures.
        assert!(!went_wrong(&notes));
        assert!(!went_wrong(&[]));
        let mut with_failure = notes.clone();
        with_failure.push("cannot read E:\\$MFT: access is denied".to_string());
        assert!(went_wrong(&with_failure));
    }

    /// A registry with one real artifact pointed at a file we control, one
    /// whose source does not exist, and one with no Rust parser.
    fn fixture(name: &str) -> Fixture {
        // A folder of its own for each test, whatever name it gives: tests
        // run side by side, and two that shared one removed each other's
        // files.
        static MADE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "forensickle-pkg-{name}-{}-{}",
            std::process::id(),
            MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(
            dir.join("etc/hosts"),
            "127.0.0.1 localhost\n10.9.8.7 c2.example.net\n",
        )
        .unwrap();
        std::fs::write(dir.join("etc/other.conf"), "x=1\n").unwrap();

        let platform = Platform::current().as_str();
        let def = |id: &str, file: &str| {
            serde_json::from_value(serde_json::json!({
                "artifact_id": id, "display_name": id, "category": "Test",
                "can_parse": true, "can_retain": true, "parse_location": "client",
                "platforms": { platform: {
                    "source_paths": [format!("{}/etc/{file}", dir.display())],
                    "source_type": "file" } }
            }))
            .unwrap()
        };
        let registry = Registry::from_definitions(vec![
            def("hosts_file", "hosts"),
            def("dns_config", "missing"),
            def("unported_log", "other.conf"),
        ])
        .unwrap();
        Fixture {
            dir,
            registry,
            identity: Identity::detect("tenant-test"),
        }
    }

    fn profile(collect: Collect) -> Profile {
        let setting = ArtifactSetting {
            parse: true,
            collect,
            parse_location: None,
        };
        Profile {
            name: "test".into(),
            artifacts: ["hosts_file", "dns_config", "unported_log"]
                .into_iter()
                .map(|id| (id.to_string(), setting))
                .collect(),
            files: Vec::new(),
        }
    }

    fn read_entry(path: &Path, name: &str) -> Vec<u8> {
        let mut archive = zip::ZipArchive::new(File::open(path).unwrap()).unwrap();
        let mut buf = Vec::new();
        archive
            .by_name(name)
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        buf
    }

    fn entry_names(path: &Path) -> Vec<String> {
        let archive = zip::ZipArchive::new(File::open(path).unwrap()).unwrap();
        let mut names: Vec<String> = archive
            .file_names()
            .map(|name| name.unwrap().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_source_is_stored_under_its_name_in_a_folder_named_for_its_own() {
        let written = Written::new(Platform::Windows);
        let folder = &layout::folder_hash("c/windows/system32/config")[..16];
        assert_eq!(
            written.stored(r"C:\Windows\System32\config\SAM"),
            format!("sources/{folder}/SAM")
        );
        // What lay beside it is beside it, however the folder was spelled.
        assert_eq!(
            written.stored(r"\\?\c:\WINDOWS\system32\CONFIG\SAM.LOG1"),
            format!("sources/{folder}/SAM.LOG1")
        );
        // The same name in another folder is in another folder.
        assert_ne!(
            written.stored(r"C:\Users\ada\NTUSER.DAT"),
            written.stored(r"C:\Users\bob\NTUSER.DAT")
        );
        // A stream's name cannot hide, and a long path is no longer a long
        // name.
        assert!(written
            .stored(r"C:\a\b.txt:secret")
            .ends_with("/b.txt_secret"));
        let deep = format!(
            r"C:\{}\x.jsonl",
            "folder\\".repeat(60).trim_end_matches('\\')
        );
        assert_eq!(
            written.stored(&deep).len(),
            "sources/".len() + 16 + "/x.jsonl".len()
        );
    }

    #[test]
    fn two_folders_whose_hashes_start_alike_are_told_apart() {
        let written = Written::new(Platform::Linux);
        let hash = layout::folder_hash("etc");
        // Another folder is already known by the digits `etc` would take.
        written
            .claims
            .lock()
            .unwrap()
            .folders
            .insert(hash[..16].to_string(), "somewhere/else".to_string());
        let stored = written.stored("/etc/hosts");
        assert_eq!(stored, format!("sources/{}/hosts", &hash[..24]));
        // And it is found there again, by any lane.
        let other = Written::for_lane(Platform::Linux, 1, written.claims.clone());
        assert_eq!(
            other.stored("/etc/passwd"),
            format!("sources/{}/passwd", &hash[..24])
        );
    }

    /// Three artifacts that all read the hosts file: one with a parser, two
    /// without.
    #[test]
    fn a_source_several_artifacts_use_is_read_once_and_kept_once() {
        let fx = fixture("shared");
        let platform = Platform::current().as_str();
        let hosts = fx.dir.join("etc/hosts");
        let def = |id: &str| {
            serde_json::from_value(serde_json::json!({
                "artifact_id": id, "display_name": id, "category": "Test",
                "can_parse": true, "can_retain": true, "parse_location": "client",
                "platforms": { platform: {
                    "source_paths": [hosts.display().to_string()],
                    "source_type": "file" } }
            }))
            .unwrap()
        };
        let registry = Registry::from_definitions(vec![
            def("dns_config"),
            def("hosts_file"),
            def("unported_log"),
        ])
        .unwrap();
        let shared = Shared::plan(&registry, &profile(Collect::Upload), Platform::current());
        assert_eq!(shared.uses.values().copied().collect::<Vec<_>>(), [3]);

        let run = collect(
            &registry,
            &profile(Collect::Upload),
            &fx.identity,
            History::default(),
            &fx.dir.join("out"),
        )
        .unwrap();

        let sources: Vec<String> = entry_names(&run.package_path)
            .into_iter()
            .filter(|name| name.starts_with("sources"))
            .collect();
        assert_eq!(sources.len(), 1, "kept once: {sources:?}");
        let records: Vec<&SourceRecord> = ["dns_config", "hosts_file", "unported_log"]
            .iter()
            .map(|id| &run.manifest.artifacts[*id].source_files[0])
            .collect();
        for record in &records {
            assert!(record.preserved);
            assert_eq!(record.package_path.as_deref(), Some(sources[0].as_str()));
            assert_eq!(record.sha256, records[0].sha256);
            assert_eq!(record.accessed, records[0].accessed);
        }
        // The first artifact read it; the others were handed that reading,
        // which the log says.
        let log = String::from_utf8(read_entry(&run.package_path, LOG_NAME)).unwrap();
        let handed = |id: &str| {
            log.lines().any(|line| {
                line.contains("read once for this collection")
                    && line.contains(&format!("; {id} uses"))
            })
        };
        assert!(!handed("dns_config"));
        assert!(handed("hosts_file") && handed("unported_log"));
        // The parser was given the shared reading.
        assert_eq!(run.manifest.artifacts["hosts_file"].entries, Some(2));

        // A source only one artifact names is not held for anyone.
        let alone = Shared::plan(&fx.registry, &profile(Collect::Upload), Platform::current());
        assert!(alone.uses.is_empty());
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    /// A link is recorded with where it points, and a path that is not an
    /// ordinary file (a link to `/dev/null`, a fifo, a link to nothing) is
    /// recorded without being opened: a fifo opened would wait for ever.
    #[cfg(unix)]
    #[test]
    fn links_and_paths_that_are_not_files_are_recorded_and_not_opened() {
        use std::os::unix::fs::symlink;
        let fx = fixture("special");
        let units = fx.dir.join("etc/units");
        std::fs::create_dir_all(units.join("folder.service")).unwrap();
        std::fs::write(units.join("real.service"), "[Unit]\nDescription=Real\n").unwrap();
        symlink("/dev/null", units.join("masked.service")).unwrap();
        symlink("real.service", units.join("linked.service")).unwrap();
        symlink(units.join("gone"), units.join("gone.service")).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(units.join("pipe.service"))
            .status()
            .unwrap();
        assert!(made.success());
        let platform = Platform::current().as_str();
        let registry =
            Registry::from_definitions(vec![serde_json::from_value(serde_json::json!({
                "artifact_id": "systemd_services", "display_name": "units", "category": "Test",
                "can_parse": true, "can_retain": true, "parse_location": "client",
                "platforms": { platform: {
                    "source_paths": [format!("{}/*.service", units.display())],
                    "source_type": "file" } }
            }))
            .unwrap()])
            .unwrap();
        let profile = Profile {
            name: "special".into(),
            artifacts: [(
                "systemd_services".to_string(),
                ArtifactSetting {
                    parse: true,
                    collect: Collect::Upload,
                    parse_location: None,
                },
            )]
            .into_iter()
            .collect(),
            files: Vec::new(),
        };
        let run = collect(
            &registry,
            &profile,
            &fx.identity,
            History::default(),
            &fx.dir.join("out"),
        )
        .unwrap();
        let outcome = &run.manifest.artifacts["systemd_services"];
        let record = |name: &str| {
            outcome
                .source_files
                .iter()
                .find(|r| r.original_path.ends_with(&format!("/{name}")))
                .unwrap_or_else(|| panic!("{name} not recorded: {:?}", outcome.source_files))
        };
        // The folder a wildcard matched is passed over, as before.
        assert_eq!(outcome.source_files.len(), 5, "{:?}", outcome.source_files);
        let real = record("real.service");
        assert_eq!(
            (real.kind.as_deref(), real.link_target.as_deref()),
            (None, None)
        );
        assert!(real.preserved);
        let linked = record("linked.service");
        assert_eq!(linked.link_target.as_deref(), Some("real.service"));
        assert_eq!(linked.kind, None);
        assert_eq!(linked.sha256, real.sha256);
        let masked = record("masked.service");
        assert_eq!(masked.kind.as_deref(), Some("character_device"));
        assert_eq!(masked.link_target.as_deref(), Some("/dev/null"));
        assert_eq!((masked.size, masked.sha256.as_str()), (0, ""));
        assert!(!masked.preserved && masked.read_method.is_none());
        assert!(masked.modified.is_some());
        let gone = record("gone.service");
        assert_eq!(gone.kind.as_deref(), Some("link_to_nothing"));
        assert!(gone.link_target.as_deref().unwrap().ends_with("/gone"));
        assert_eq!(record("pipe.service").kind.as_deref(), Some("fifo"));
        let log = String::from_utf8(read_entry(&run.package_path, LOG_NAME)).unwrap();
        assert!(log
            .lines()
            .any(|l| l.contains("masked.service: character_device, a link to /dev/null")));
        // On Linux the unit parser has each of them: the masked one as a
        // unit with no settings.
        if cfg!(target_os = "linux") {
            assert_eq!(
                outcome.status, "parsed_and_collected",
                "{:?}",
                outcome.messages
            );
            assert_eq!(outcome.entries, Some(5));
        }
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    /// A fault in the agent while it works on one artifact is that
    /// artifact's error, and the rest of the collection is as it would
    /// have been.
    #[test]
    fn a_fault_in_one_artifact_is_its_error_and_the_others_are_collected() {
        let fx = fixture("fault");
        let platform = Platform::current().as_str();
        let hosts = fx.dir.join("etc/hosts");
        let def = |id: &str| {
            serde_json::from_value(serde_json::json!({
                "artifact_id": id, "display_name": id, "category": "Test",
                "can_parse": true, "can_retain": true, "parse_location": "client",
                "platforms": { platform: {
                    "source_paths": [hosts.display().to_string()],
                    "source_type": "file" } }
            }))
            .unwrap()
        };
        let registry =
            Registry::from_definitions(vec![def("hosts_file"), def("planted_fault")]).unwrap();
        let setting = ArtifactSetting {
            parse: true,
            collect: Collect::Upload,
            parse_location: None,
        };
        let profile = Profile {
            name: "fault".into(),
            artifacts: ["planted_fault", "hosts_file"]
                .iter()
                .map(|id| (id.to_string(), setting))
                .collect(),
            files: Vec::new(),
        };
        let run = collect(
            &registry,
            &profile,
            &fx.identity,
            History::default(),
            &fx.dir.join("out"),
        )
        .unwrap();
        let failed = &run.manifest.artifacts["planted_fault"];
        assert_eq!(failed.status, "error");
        assert!(failed.incomplete);
        assert!(
            failed.messages[0].contains("planted for the test"),
            "{:?}",
            failed.messages
        );
        // The other artifact, and the package itself, are whole.
        let hosts = &run.manifest.artifacts["hosts_file"];
        assert_eq!(hosts.entries, Some(2));
        assert!(hosts.source_files[0].preserved);
        // Opened in the ordinary way, and the package says so, with what
        // the machine does to a file's last-access time when it is.
        assert_eq!(hosts.source_files[0].read_method.as_deref(), Some("file"));
        assert_eq!(
            run.manifest.last_access.is_some(),
            cfg!(windows),
            "{:?}",
            run.manifest.last_access
        );
        let written: serde_json::Value =
            serde_json::from_slice(&read_entry(&run.package_path, "manifest.json")).unwrap();
        assert!(written.get("last_access").is_some());
        assert_eq!(
            written["artifacts"]["hosts_file"]["source_files"][0]["read_method"],
            "file"
        );
        assert!(entry_names(&run.package_path).contains(&"manifest.json".to_string()));
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    /// The same for the lanes that read each drive's file table: a fault
    /// on one drive is said of the artifact, and the other drives and the
    /// other artifacts are as they would have been.
    #[test]
    fn a_fault_on_one_drives_table_is_its_error_and_the_rest_is_collected() {
        let fx = fixture("table_fault");
        let platform = Platform::current().as_str();
        let table = small_file_table();
        let names = ["d-mft", "planted-fault-mft", "f-mft"];
        for name in names {
            std::fs::write(fx.dir.join(name), &table).unwrap();
        }
        let paths: Vec<String> = names
            .iter()
            .map(|name| format!("{}/{name}", fx.dir.display()))
            .collect();
        let hosts = fx.dir.join("etc/hosts");
        let registry = Registry::from_definitions(vec![
            serde_json::from_value(serde_json::json!({
                "artifact_id": "mft_data", "display_name": "MFT", "category": "Test",
                "can_parse": true, "can_retain": true, "parse_location": "client",
                "platforms": { platform: {
                    "source_paths": paths, "source_type": "ntfs_artifact" } }
            }))
            .unwrap(),
            serde_json::from_value(serde_json::json!({
                "artifact_id": "hosts_file", "display_name": "hosts", "category": "Test",
                "can_parse": true, "can_retain": true, "parse_location": "client",
                "platforms": { platform: {
                    "source_paths": [hosts.display().to_string()],
                    "source_type": "file" } }
            }))
            .unwrap(),
        ])
        .unwrap();
        let setting = ArtifactSetting {
            parse: true,
            collect: Collect::Upload,
            parse_location: None,
        };
        let profile = Profile {
            name: "table_fault".into(),
            artifacts: ["mft_data", "hosts_file"]
                .iter()
                .map(|id| (id.to_string(), setting))
                .collect(),
            files: Vec::new(),
        };
        let run = collect(
            &registry,
            &profile,
            &fx.identity,
            History::default(),
            &fx.dir.join("out"),
        )
        .unwrap();
        let tables = &run.manifest.artifacts["mft_data"];
        assert!(tables.incomplete);
        let said: Vec<&String> = tables
            .messages
            .iter()
            .filter(|message| message.contains("planted for the test"))
            .collect();
        assert_eq!(said.len(), 1, "{:?}", tables.messages);
        assert!(said[0].contains("planted-fault-mft"), "{said:?}");
        // The drives either side of it were read.
        let read: Vec<&str> = tables
            .source_files
            .iter()
            .map(|source| source.original_path.rsplit('/').next().unwrap())
            .collect();
        assert_eq!(read, ["d-mft", "f-mft"]);
        // The file table has a parser on Windows alone. Elsewhere the
        // drives either side are kept all the same, and nothing is parsed.
        if forensickle_parsers::lookup("mft_data", Platform::current()).is_some() {
            assert_eq!(tables.status, "parsed_and_collected");
            assert!(tables.entries.is_some_and(|entries| entries > 0));
        } else {
            assert_eq!(tables.status, "collected");
        }
        // The other artifact, and the package itself, are whole.
        assert_eq!(run.manifest.artifacts["hosts_file"].entries, Some(2));
        assert!(entry_names(&run.package_path).contains(&"manifest.json".to_string()));
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    /// A file two artifacts read is kept for whichever is asked to keep
    /// it. No definition can have a file held back from another artifact
    /// that names it, and one that has a file always says it can be kept.
    #[test]
    fn a_file_is_kept_for_any_artifact_that_names_it() {
        let fx = fixture("named_twice");
        let platform = Platform::current().as_str();
        let def = |id: &str, file: &str| {
            serde_json::from_value(serde_json::json!({
                "artifact_id": id, "display_name": id, "category": "Test",
                "can_parse": true, "can_retain": true, "parse_location": "client",
                "platforms": { platform: {
                    "source_paths": [format!("{}/etc/{file}", fx.dir.display())],
                    "source_type": "file" } }
            }))
            .unwrap()
        };
        // `unported_log` names every file of the folder and `hosts_file` one of
        // them. Only `unported_log` is asked for.
        let registry =
            Registry::from_definitions(vec![def("hosts_file", "hosts"), def("unported_log", "*")])
                .unwrap();
        let setting = ArtifactSetting {
            parse: true,
            collect: Collect::Upload,
            parse_location: None,
        };
        let profile = Profile {
            name: "named_twice".into(),
            artifacts: [("unported_log".to_string(), setting)]
                .into_iter()
                .collect(),
            files: Vec::new(),
        };
        let run = collect(
            &registry,
            &profile,
            &fx.identity,
            History::default(),
            &fx.dir.join("out"),
        )
        .unwrap();
        let records = &run.manifest.artifacts["unported_log"].source_files;
        assert_eq!(records.len(), 2);
        for record in records {
            assert!(record.preserved, "{}", record.original_path);
            assert!(record.package_path.is_some(), "{}", record.original_path);
            assert_eq!(record.sha256.len(), 64);
        }
        let kept = entry_names(&run.package_path)
            .into_iter()
            .filter(|name| name.starts_with("sources"))
            .count();
        assert_eq!(kept, 2);
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    #[test]
    fn a_file_two_artifacts_name_is_kept_once_unless_it_changed() {
        let mut written = Written::new(Platform::Windows);
        written.add("sources/C/Windows/x", "aa", 1);
        let (first, sha256, size) = written.get("sources/C/WINDOWS/x").unwrap();
        assert_eq!(
            (first.as_str(), sha256.as_str(), *size),
            ("sources/C/Windows/x", "aa", 1)
        );
        assert!(Written::new(Platform::Linux)
            .get("sources/etc/hosts")
            .is_none());
    }

    #[test]
    fn artifacts_that_share_a_source_are_worked_on_by_one_lane() {
        let ids: Vec<String> = ["bam", "hosts", "run_keys", "services", "srum", "srum_vfu"]
            .iter()
            .map(|id| id.to_string())
            .collect();
        let setting = ArtifactSetting {
            parse: true,
            collect: Collect::None,
            parse_location: None,
        };
        let wanted: Vec<(&String, ArtifactSetting)> = ids.iter().map(|id| (id, setting)).collect();
        let names = |files: &[&str]| files.iter().map(|file| file.to_string()).collect();
        let named: Vec<(String, Vec<String>)> = vec![
            ("bam".into(), names(&["system"])),
            ("hosts".into(), names(&["hosts"])),
            // Shares one hive with `bam` and another with `services`.
            ("run_keys".into(), names(&["software", "ntuser"])),
            ("services".into(), names(&["system", "software"])),
            ("srum".into(), names(&["srudb"])),
            ("srum_vfu".into(), names(&["srudb"])),
        ];
        let groups: Vec<Vec<&str>> = groups_sharing_nothing(&wanted, &named)
            .iter()
            .map(|group| group.iter().map(|(id, _)| id.as_str()).collect())
            .collect();
        // The largest first, each in the order the profile has it.
        assert_eq!(
            groups,
            [
                vec!["bam", "run_keys", "services"],
                vec!["srum", "srum_vfu"],
                vec!["hosts"]
            ]
        );
        // An artifact nothing is known of is a group of its own.
        let alone = groups_sharing_nothing(&wanted[..2], &[]);
        assert_eq!(alone.len(), 2);

        // What is allowed a long time is started first, and the rest
        // keep their order.
        let mut ordered = groups_sharing_nothing(&wanted, &named);
        longest_first(&mut ordered, &|id| if id == "hosts" { 1800 } else { 300 });
        let first: Vec<&str> = ordered.iter().map(|group| group[0].0.as_str()).collect();
        assert_eq!(first, ["hosts", "bam", "srum"]);
    }

    #[test]
    fn many_lanes_leave_one_package_with_every_source_once_and_as_it_was_read() {
        let fx = fixture("many");
        let table = small_file_table();
        std::fs::write(fx.dir.join("mft"), &table).unwrap();
        std::fs::write(fx.dir.join("mft2"), &table[..1024]).unwrap();
        let definition =
            |id: &str, file: &str, kind: &str| -> forensickle_core::ArtifactDefinition {
                serde_json::from_value(serde_json::json!({
                    "artifact_id": id, "display_name": id, "category": "Test",
                    "can_parse": false, "can_retain": true, "parse_location": "client",
                    "platforms": { Platform::current().as_str(): {
                        "source_paths": [format!("{}/{file}", fx.dir.display())],
                        "source_type": kind } }
                }))
                .unwrap()
            };
        // Eight ordinary artifacts, two of them naming one file, and two
        // file tables.
        let mut definitions = vec![
            definition("mft_data", "mft2", "ntfs_artifact"),
            definition("mft_system", "mft", "ntfs_artifact"),
        ];
        let mut contents = BTreeMap::new();
        for n in 0..8 {
            let file = if n == 7 {
                "f6".to_string()
            } else {
                format!("f{n}")
            };
            let bytes = format!("what file {file} holds\n").repeat(n.min(6) + 1);
            std::fs::write(fx.dir.join(&file), &bytes).unwrap();
            definitions.push(definition(&format!("a{n}"), &file, "file"));
            contents.insert(format!("a{n}"), bytes.into_bytes());
        }
        contents.insert("mft_data".into(), table[..1024].to_vec());
        contents.insert("mft_system".into(), table.clone());
        let registry = Registry::from_definitions(definitions).unwrap();
        let profile = Profile {
            name: "many".into(),
            artifacts: contents
                .keys()
                .map(|id| {
                    let setting = ArtifactSetting {
                        parse: false,
                        collect: Collect::Upload,
                        parse_location: None,
                    };
                    (id.clone(), setting)
                })
                .collect(),
            files: Vec::new(),
        };
        let out = fx.dir.join("out");
        let never = std::sync::atomic::AtomicBool::new(false);
        let run = collect_on(
            &registry,
            &profile,
            &fx.identity,
            History::default(),
            &out,
            &mut |_| {},
            &never,
            16,
        )
        .unwrap();
        let log = String::from_utf8(read_entry(&run.package_path, LOG_NAME)).unwrap();
        assert!(
            log.contains("2 lane(s) for the 2 file table(s) and 3 for the 7 group(s)"),
            "{log}"
        );
        assert_eq!(run.manifest.artifacts.len(), 10);
        let mut kept = Vec::new();
        for (id, bytes) in &contents {
            let source = &run.manifest.artifacts[id].source_files[0];
            let path = source.package_path.clone().unwrap();
            assert_eq!(&read_entry(&run.package_path, &path), bytes, "{id}");
            assert_eq!(
                source.sha256,
                hash::hash_reader(&bytes[..]).unwrap().0,
                "{id}"
            );
            kept.push(path);
        }
        // The file two artifacts name is in the package once, and both
        // say where; nothing is in it twice, and nothing was put aside.
        assert_eq!(
            run.manifest.artifacts["a6"].source_files[0].package_path,
            run.manifest.artifacts["a7"].source_files[0].package_path
        );
        let names = entry_names(&run.package_path);
        let mut unique = names.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(names.len(), unique.len(), "{names:?}");
        assert!(
            !names.iter().any(|name| name.starts_with("sources_reread/")),
            "{names:?}"
        );
        assert_eq!(
            names
                .iter()
                .filter(|name| name.starts_with("sources/"))
                .count(),
            9
        );
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
    }

    /// Windows only: the parsers of both are for Windows.
    #[cfg(windows)]
    #[test]
    fn the_folders_indexes_are_found_from_the_copy_of_the_table_already_read() {
        let fx = fixture("shared");
        let table = small_file_table();
        std::fs::write(fx.dir.join("$MFT"), &table).unwrap();
        let definition = |id: &str, file: &str| -> forensickle_core::ArtifactDefinition {
            serde_json::from_value(serde_json::json!({
                "artifact_id": id, "display_name": id, "category": "Test",
                "can_parse": true, "can_retain": true, "parse_location": "client",
                "platforms": { Platform::current().as_str(): {
                    "source_paths": [format!("{}/{file}", fx.dir.display())],
                    "source_type": "ntfs_artifact" } }
            }))
            .unwrap()
        };
        let registry = Registry::from_definitions(vec![
            definition("ntfs_indexes", "$I30"),
            definition("mft_system", "$MFT"),
        ])
        .unwrap();
        let profile = Profile {
            name: "shared".into(),
            artifacts: ["ntfs_indexes", "mft_system"]
                .iter()
                .map(|id| {
                    let setting = ArtifactSetting {
                        parse: true,
                        collect: Collect::Upload,
                        parse_location: None,
                    };
                    (id.to_string(), setting)
                })
                .collect(),
            files: Vec::new(),
        };
        let out = fx.dir.join("out");
        let never = std::sync::atomic::AtomicBool::new(false);
        let run = collect_on(
            &registry,
            &profile,
            &fx.identity,
            History::default(),
            &out,
            &mut |_| {},
            &never,
            16,
        )
        .unwrap();
        let log = String::from_utf8(read_entry(&run.package_path, LOG_NAME)).unwrap();
        let read = log
            .find(&format!("$MFT: {} bytes read", table.len()))
            .unwrap_or_else(|| panic!("the table read:\n{log}"));
        let found = log
            .find("the folders are found in the copy of the drive's file table")
            .unwrap_or_else(|| panic!("the indexes use the copy:\n{log}"));
        // The lanes' lines are put together by their times, which are to
        // the millisecond: two lanes' lines of one millisecond are not in
        // any order, so it is the times that are held to.
        let time_of = |at: usize| &log[log[..at].rfind('\n').map_or(0, |line| line + 1)..][..24];
        assert!(
            time_of(read) <= time_of(found),
            "the table is read first:\n{log}"
        );
        // The table was read once, from the drive.
        assert_eq!(log.matches("$MFT: opened").count(), 1, "{log}");
        assert_eq!(
            run.manifest.artifacts["mft_system"].status,
            "parsed_and_collected"
        );
        // Nothing is left beside the package: the copy went with its last
        // reader.
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
    }

    #[test]
    fn paths_say_their_drive_and_name() {
        assert_eq!(drive_of(Path::new(r"c:\$MFT")), "C:");
        assert_eq!(drive_of(Path::new(r"\\?\D:\$I30")), "D:");
        assert!(names_file(Path::new(r"C:\$Extend\$MFT"), "$mft"));
        assert!(!names_file(Path::new(r"C:\$MFTMirr"), "$MFT"));
        assert!(names_file(Path::new("/tmp/x/$I30"), "$I30"));
    }

    #[test]
    fn the_tables_of_several_drives_are_one_artifact_in_the_order_of_the_drives() {
        let fx = fixture("drives");
        let table = small_file_table();
        // Three "drives", the middle one with no table to read.
        let names = ["d-mft", "e-mft", "f-mft"];
        std::fs::write(fx.dir.join("d-mft"), &table).unwrap();
        std::fs::write(fx.dir.join("f-mft"), &table[..2048]).unwrap();
        let paths: Vec<String> = names
            .iter()
            .map(|name| format!("{}/{name}", fx.dir.display()))
            .collect();
        let registry =
            Registry::from_definitions(vec![serde_json::from_value(serde_json::json!({
                "artifact_id": "mft_data", "display_name": "MFT", "category": "Test",
                "can_parse": true, "can_retain": true, "parse_location": "client",
                "platforms": { Platform::current().as_str(): {
                    "source_paths": paths, "source_type": "ntfs_artifact" } }
            }))
            .unwrap()])
            .unwrap();
        let profile = Profile {
            name: "drives".into(),
            artifacts: [(
                "mft_data".to_string(),
                ArtifactSetting {
                    parse: true,
                    collect: Collect::Upload,
                    parse_location: None,
                },
            )]
            .into_iter()
            .collect(),
            files: Vec::new(),
        };
        let out = fx.dir.join("out");
        let never = std::sync::atomic::AtomicBool::new(false);
        let mut heard = Vec::new();
        let run = collect_on(
            &registry,
            &profile,
            &fx.identity,
            History::default(),
            &out,
            &mut |progress| {
                heard.push(match progress {
                    Progress::Starting { .. } => "start",
                    Progress::Finished { .. } => "finish",
                })
            },
            &never,
            16,
        )
        .unwrap();
        let log = String::from_utf8(read_entry(&run.package_path, LOG_NAME)).unwrap();
        assert!(log.contains("3 lane(s) for the 3 file table(s)"), "{log}");
        // One artifact, begun once and finished once, whatever lane read
        // which drive; its sources in the order of the drives.
        assert_eq!(heard, ["start", "finish"]);
        assert_eq!(run.manifest.artifacts.len(), 1);
        let outcome = &run.manifest.artifacts["mft_data"];
        let read: Vec<&str> = outcome
            .source_files
            .iter()
            .map(|source| source.original_path.rsplit('/').next().unwrap())
            .collect();
        assert_eq!(read, ["d-mft", "f-mft"]);
        // The drive with no table is said once, and so is anything said
        // of the artifact as a whole, however many drives said it.
        let said = |what: &str| outcome.messages.iter().filter(|m| m.contains(what)).count();
        assert_eq!(said("e-mft"), 1, "{:?}", outcome.messages);
        assert_eq!(outcome.messages.len(), 1, "{:?}", outcome.messages);
        // That nothing here reads the tables yet is a note, not a problem.
        assert_eq!(
            outcome.notes.len(),
            if cfg!(windows) { 0 } else { 1 },
            "{:?}",
            outcome.notes
        );
        assert_eq!(log.matches("mft_data: started").count(), 1, "{log}");
        assert_eq!(log.matches("mft_data: finished").count(), 1, "{log}");
        for source in &outcome.source_files {
            let kept = source.package_path.as_ref().unwrap();
            let (sha256, _) = hash::hash_reader(&read_entry(&run.package_path, kept)[..]).unwrap();
            assert_eq!(sha256, source.sha256);
        }
        // Where the tables are parsed (on Windows), each drive's entries
        // are in the file numbered for the drive: 1 and 3, with no 2.
        if cfg!(windows) {
            let envelope: Value =
                serde_json::from_slice(&read_entry(&run.package_path, "results/mft_data.json"))
                    .unwrap();
            assert_eq!(
                envelope["entries_files"],
                serde_json::json!(["results/mft_data.1.jsonl", "results/mft_data.3.jsonl"])
            );
        }
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
    }

    #[test]
    fn a_package_never_takes_the_name_of_another() {
        let fx = fixture("names");
        let out = fx.dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        assert_eq!(
            free_name(&out, "forensickle_LAB_20240301T000000Z"),
            "forensickle_LAB_20240301T000000Z.zip"
        );
        // One finished and one being written have the first two names.
        std::fs::write(out.join("forensickle_LAB_20240301T000000Z.zip"), b"").unwrap();
        std::fs::write(
            out.join("forensickle_LAB_20240301T000000Z-2.zip.partial"),
            b"",
        )
        .unwrap();
        assert_eq!(
            free_name(&out, "forensickle_LAB_20240301T000000Z"),
            "forensickle_LAB_20240301T000000Z-3.zip"
        );
        std::fs::remove_dir_all(&out).unwrap();

        // Two collections one after the other into one folder, in the same
        // second or not: both packages are there.
        let run = || {
            collect(
                &fx.registry,
                &profile(Collect::None),
                &fx.identity,
                History::default(),
                &out,
            )
            .unwrap()
        };
        let (first, second) = (run(), run());
        assert_ne!(first.package_path, second.package_path);
        assert!(first.package_path.exists() && second.package_path.exists());
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2);
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    #[test]
    fn a_collection_asked_to_stop_leaves_a_package_and_nothing_else() {
        let fx = fixture("stopped");
        let out = fx.dir.join("out");
        // Asked before the first artifact, as Ctrl-C at the command line
        // or the window's button asks: nothing is started.
        let stop = std::sync::atomic::AtomicBool::new(true);
        let run = collect_watched(
            &fx.registry,
            &profile(Collect::Upload),
            &fx.identity,
            History::default(),
            &out,
            &mut |_| {},
            &stop,
        )
        .unwrap();
        assert!(run.manifest.cancelled);
        let left: Vec<PathBuf> = std::fs::read_dir(&out)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert_eq!(left, [run.package_path.clone()]);
        let log = String::from_utf8(read_entry(&run.package_path, LOG_NAME)).unwrap();
        assert!(log.contains("collection stopped before every artifact was collected"));
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    #[test]
    fn what_an_ended_collection_left_is_removed_by_the_next() {
        let fx = fixture("leftovers");
        let out = fx.dir.join("out");
        let recovery = out.join("forensickle_ese_4000000000_1");
        std::fs::create_dir_all(recovery.join("as_read")).unwrap();
        std::fs::write(recovery.join("as_read").join("SRUDB.dat"), b"x").unwrap();
        let partial = out.join("forensickle_LAB_20240301T000000Z.zip.partial");
        let lane = out.join("forensickle_LAB_20240301T000000Z.zip.lane-1.partial");
        let working = out.join(".forensickle-4000000000-7.tmp");
        // One that a collection under way still has open, and a file that
        // is nothing to do with any collection.
        let busy = out.join("forensickle_LAB_20240302T000000Z.zip.partial");
        let other = out.join("notes.txt");
        for path in [&partial, &lane, &working, &busy, &other] {
            std::fs::write(path, b"x").unwrap();
        }
        let held = File::open(&busy).unwrap();

        let run = collect(
            &fx.registry,
            &profile(Collect::None),
            &fx.identity,
            History::default(),
            &out,
        )
        .unwrap();
        let log = String::from_utf8(read_entry(&run.package_path, LOG_NAME)).unwrap();
        assert!(other.exists() && busy.exists());
        // Only Windows can say that no program has a file open; elsewhere
        // what is found is named and left.
        if cfg!(windows) {
            for path in [&partial, &lane, &working, &recovery] {
                assert!(!path.exists(), "{} is still there", path.display());
            }
            assert_eq!(log.matches("removed ").count(), 4, "{log}");
        }
        assert!(
            log.contains(
                "forensickle_LAB_20240302T000000Z.zip.partial was left in the output folder"
            ),
            "{log}"
        );
        assert!(!log.contains("notes.txt"));
        drop(held);
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    /// Gives an entry for each line of each source, or fails on a source
    /// that says to.
    struct Lines;

    impl forensickle_parsers::Parser for Lines {
        fn artifact_id(&self) -> &'static str {
            "lines"
        }
        fn platforms(&self) -> &'static [Platform] {
            &[Platform::Windows, Platform::Linux, Platform::Macos]
        }
        fn fields(&self) -> &'static [&'static str] {
            &["line"]
        }
        fn parse(&self, _: &[SourceFile]) -> Result<Vec<Value>, forensickle_parsers::ParseError> {
            unreachable!("entries are asked for one at a time")
        }
        fn streamed(&self) -> bool {
            true
        }
        fn parse_each(
            &self,
            sources: &[SourceFile],
            sink: &mut dyn FnMut(Value) -> Result<(), forensickle_parsers::ParseError>,
        ) -> Result<Value, forensickle_parsers::ParseError> {
            let mut lines = 0;
            for source in sources {
                let mut text = String::new();
                io::Read::read_to_string(&mut source.open().unwrap(), &mut text).unwrap();
                for line in text.lines() {
                    if line == "fail" {
                        return Err(forensickle_parsers::ParseError::Malformed("told to".into()));
                    }
                    // A part of the source that cannot be read: said, and
                    // the rest gone on with.
                    if line == "damaged" {
                        forensickle_parsers::notes::add("a part could not be read");
                        continue;
                    }
                    // Lost its way: hands over nothing more, and never ends.
                    if line == "hang" {
                        loop {
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }
                    }
                    sink(serde_json::json!({ "line": line }))?;
                    lines += 1;
                }
            }
            Ok(serde_json::json!({ "lines": lines }))
        }
    }

    #[test]
    fn sources_already_read_can_be_parsed_an_entry_at_a_time() {
        let fx = fixture("streamed");
        let path = fx.dir.join("streamed.zip");
        let outcome = Outcome {
            status: "collected",
            parse_on: ParseOn::Endpoint,
            entries: None,
            result_path: None,
            source_files: Vec::new(),
            messages: Vec::new(),
            notes: Vec::new(),
            duration_ms: 0,
            incomplete: false,
        };
        let source = |text: &str| SourceFile::from_bytes("a", text.as_bytes().to_vec());
        let mut zip = package_file(&path, &fx.dir).unwrap();
        let mut run = |id: &str, sources: &[SourceFile]| {
            write_streamed(&mut zip, id, &fx.identity, &Lines, sources, &outcome).unwrap()
        };
        let many = "one\ntwo\nthree\n".repeat(200_000);
        assert_eq!(
            run("some", &[source("one\ntwo\n"), source("three\n")]),
            Ok(("results/some.json".to_string(), 3, Vec::new()))
        );
        // What a parser says it could not read comes back with its count.
        assert_eq!(
            run("part", &[source("one\ndamaged\ntwo\n")]),
            Ok((
                "results/part.json".to_string(),
                2,
                vec!["a part could not be read".to_string()]
            ))
        );
        assert_eq!(run("many", &[source(&many)]).unwrap().1, 600_000);
        assert_eq!(run("none", &[source("")]).unwrap().1, 0);
        assert_eq!(
            run("bad", &[source("one\nfail\n")]),
            Err("told to".to_string())
        );
        // A parser that gives two entries and then gets no further is
        // stopped; the two are kept, and the note says what happened.
        TEST_STALL_LIMIT.with(|limit| limit.set(Some(std::time::Duration::from_millis(400))));
        let (result, count, note) = run("stuck", &[source("one\ntwo\nhang\nthree\n")]).unwrap();
        TEST_STALL_LIMIT.with(|limit| limit.set(None));
        assert_eq!((result.as_str(), count), ("results/stuck.json", 2));
        let note = note.join("; ");
        assert!(note.contains(crate::watch::STALL_MARK), "{note}");
        assert!(
            note.contains("the 2 entries it gave before that are in the package"),
            "{note}"
        );
        zip.finish().unwrap().flush().unwrap();

        let names = entry_names(&path);
        let envelope = |id: &str| -> Value {
            serde_json::from_slice(&read_entry(&path, &format!("results/{id}.json"))).unwrap()
        };
        assert_eq!(
            read_entry(&path, "results/some.1.jsonl")
                .iter()
                .filter(|b| **b == b'\n')
                .count(),
            3
        );
        assert_eq!(
            envelope("some")["entries_files"],
            serde_json::json!(["results/some.1.jsonl"])
        );
        assert_eq!(envelope("some")["entry_count"], 3);
        assert_eq!(envelope("some")["summary"]["lines"], 3);
        // What the stopped parser gave is in the package, and only that.
        assert_eq!(
            read_entry(&path, "results/stuck.1.jsonl"),
            b"{\"line\":\"one\"}\n{\"line\":\"two\"}\n"
        );
        assert_eq!(envelope("stuck")["entry_count"], 2);
        // Larger than is gathered before it is handed to the package.
        let lines = read_entry(&path, "results/many.1.jsonl");
        assert_eq!(lines.iter().filter(|b| **b == b'\n').count(), 600_000);
        assert!(lines.ends_with(b"{\"line\":\"three\"}\n"));
        // Nothing parsed is a result with no file of entries; a parse that
        // failed leaves nothing at all.
        assert_eq!(envelope("none")["entry_count"], 0);
        assert!(envelope("none")["entries_files"].is_null());
        assert!(
            !names
                .iter()
                .any(|name| name.contains("none.1") || name.contains("bad")),
            "{names:?}"
        );
    }

    /// `Lines`, with each source a part of its own.
    struct Divided;

    struct Sources<'a>(&'a [SourceFile]);

    impl forensickle_parsers::Apart for Sources<'_> {
        fn parts(&self) -> usize {
            self.0.len()
        }
        fn worker(&self) -> Box<dyn forensickle_parsers::PartWorker + '_> {
            Box::new(Sources(self.0))
        }
        fn summary(&self, parts: Vec<Value>) -> Value {
            let lines = parts.iter().filter_map(|part| part["lines"].as_u64());
            serde_json::json!({ "lines": lines.sum::<u64>() })
        }
    }

    impl forensickle_parsers::PartWorker for Sources<'_> {
        fn part(
            &mut self,
            index: usize,
            sink: &mut dyn FnMut(Value) -> Result<(), forensickle_parsers::ParseError>,
        ) -> Result<Value, forensickle_parsers::ParseError> {
            use forensickle_parsers::Parser;
            let source = &self.0[index];
            assert_ne!(source.original_path, "panics");
            // The first take longest, so that later parts are done before.
            std::thread::sleep(std::time::Duration::from_millis(40 / (index as u64 + 1)));
            Lines.parse_each(std::slice::from_ref(source), sink)
        }
    }

    impl forensickle_parsers::Parser for Divided {
        fn artifact_id(&self) -> &'static str {
            "divided"
        }
        fn platforms(&self) -> &'static [Platform] {
            Lines.platforms()
        }
        fn fields(&self) -> &'static [&'static str] {
            Lines.fields()
        }
        fn parse(&self, _: &[SourceFile]) -> Result<Vec<Value>, forensickle_parsers::ParseError> {
            unreachable!("entries are asked for a part at a time")
        }
        fn streamed(&self) -> bool {
            true
        }
        fn divided(&self) -> bool {
            true
        }
        fn apart<'a>(
            &self,
            sources: &'a [SourceFile],
        ) -> Option<Result<Box<dyn forensickle_parsers::Apart + 'a>, forensickle_parsers::ParseError>>
        {
            Some(Ok(Box::new(Sources(sources))))
        }
    }

    #[test]
    fn parts_done_side_by_side_are_in_the_package_in_their_own_order() {
        let fx = fixture("divided");
        let path = fx.dir.join("divided.zip");
        let outcome = Outcome {
            status: "collected",
            parse_on: ParseOn::Endpoint,
            entries: None,
            result_path: None,
            source_files: Vec::new(),
            messages: Vec::new(),
            notes: Vec::new(),
            duration_ms: 0,
            incomplete: false,
        };
        let source =
            |name: &str, text: &str| SourceFile::from_bytes(name, text.as_bytes().to_vec());
        let mut zip = package_file(&path, &fx.dir).unwrap();
        let mut run = |id: &str, sources: &[SourceFile]| {
            write_streamed(&mut zip, id, &fx.identity, &Divided, sources, &outcome).unwrap()
        };
        // Many more parts than threads, one of them of several megabytes
        // and every tenth with nothing in it.
        let many: Vec<SourceFile> = (0..200)
            .map(|index| match index {
                3 => source("a", &"three\n".repeat(400_000)),
                _ if index % 10 == 0 => source("a", ""),
                _ => source("a", &format!("{index}\n{index}\n")),
            })
            .collect();
        assert_eq!(
            run("many", &many),
            Ok(("results/many.json".to_string(), 400_358, Vec::new()))
        );
        // A part that fails, and one the parser breaks down on, cost
        // themselves; the rest is there.
        let (_, count, notes) = run(
            "some",
            &[
                source("a", "one\ndamaged\nfail\n"),
                source("panics", "two\n"),
                source("a", "three\n"),
            ],
        )
        .unwrap();
        assert_eq!((count, notes.len()), (2, 3), "{notes:?}");
        assert!(notes.iter().any(|note| note.contains("told to")));
        assert!(notes.iter().any(|note| note.starts_with("part 2 of 3")));
        assert_eq!(run("none", &[]).unwrap().1, 0);
        zip.finish().unwrap().flush().unwrap();

        let envelope = |id: &str| -> Value {
            serde_json::from_slice(&read_entry(&path, &format!("results/{id}.json"))).unwrap()
        };
        let all = |id: &str| -> Vec<u8> {
            let parts = envelope(id)["entries_files"].as_array().unwrap().clone();
            parts
                .iter()
                .flat_map(|part| read_entry(&path, part.as_str().unwrap()))
                .collect()
        };
        let mut expected = Vec::new();
        for index in (0..200).filter(|index| index % 10 != 0) {
            let (line, times) = match index {
                3 => ("three".to_string(), 400_000),
                _ => (index.to_string(), 2),
            };
            for _ in 0..times {
                expected.extend(format!("{{\"line\":\"{line}\"}}\n").into_bytes());
            }
        }
        assert!(all("many") == expected);
        assert_eq!(
            envelope("many")["entries_files"].as_array().unwrap().len(),
            180
        );
        assert_eq!(envelope("many")["summary"]["lines"], 400_358);
        assert_eq!(all("some"), b"{\"line\":\"one\"}\n{\"line\":\"three\"}\n");
        assert!(envelope("none")["entries_files"].is_null());
    }

    /// The unified log's parser, as if its work were not in parts.
    struct Whole(&'static dyn forensickle_parsers::Parser);

    impl forensickle_parsers::Parser for Whole {
        fn artifact_id(&self) -> &'static str {
            self.0.artifact_id()
        }
        fn platforms(&self) -> &'static [Platform] {
            self.0.platforms()
        }
        fn fields(&self) -> &'static [&'static str] {
            self.0.fields()
        }
        fn parse(
            &self,
            sources: &[SourceFile],
        ) -> Result<Vec<Value>, forensickle_parsers::ParseError> {
            self.0.parse(sources)
        }
        fn streamed(&self) -> bool {
            true
        }
        fn parse_each(
            &self,
            sources: &[SourceFile],
            sink: &mut dyn FnMut(Value) -> Result<(), forensickle_parsers::ParseError>,
        ) -> Result<Value, forensickle_parsers::ParseError> {
            self.0.parse_each(sources, sink)
        }
    }

    /// Writes the logs in the folder `FS_LOGS` (holding `diagnostics` and
    /// `uuidtext`) to a package in the folder `FS_OUT`, whole and in
    /// parts, and prints how long each took.
    #[test]
    #[ignore]
    fn real_logs_whole_and_in_parts() {
        let out = PathBuf::from(std::env::var("FS_OUT").unwrap());
        let mut folders = vec![PathBuf::from(std::env::var("FS_LOGS").unwrap())];
        let mut sources = Vec::new();
        while let Some(folder) = folders.pop() {
            for item in std::fs::read_dir(folder).into_iter().flatten().flatten() {
                let path = item.path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    sources.push(SourceFile::new(path.to_string_lossy(), &path));
                }
            }
        }
        sources.sort_by(|one, other| one.original_path.cmp(&other.original_path));
        let outcome = Outcome {
            status: "collected",
            parse_on: ParseOn::Endpoint,
            entries: None,
            result_path: None,
            source_files: Vec::new(),
            messages: Vec::new(),
            notes: Vec::new(),
            duration_ms: 0,
            incomplete: false,
        };
        let fx = fixture("real_logs");
        let log = *forensickle_parsers::all()
            .iter()
            .find(|parser| parser.artifact_id() == "unified_log")
            .unwrap();
        let whole: &'static Whole = Box::leak(Box::new(Whole(log)));
        let ways: [(&str, &'static dyn forensickle_parsers::Parser); 2] =
            [("parts", log), ("whole", whole)];
        for (name, parser) in ways {
            let mut zip = package_file(&out.join(format!("{name}.zip")), &out).unwrap();
            let began = std::time::Instant::now();
            let wrote = write_streamed(
                &mut zip,
                "unified_log",
                &fx.identity,
                parser,
                &sources,
                &outcome,
            );
            let (_, count, notes) = wrote.unwrap().unwrap();
            println!("{name}: {count} entries, {notes:?}, {:?}", began.elapsed());
            zip.finish().unwrap().flush().unwrap();
        }
    }

    #[test]
    fn a_small_machine_has_fewer_lanes_and_no_lane_is_without_work() {
        assert_eq!(lanes_for(2, 5, 40), (1, 1));
        assert_eq!(lanes_for(4, 5, 40), (1, 2));
        assert_eq!(lanes_for(8, 5, 40), (2, 3));
        assert_eq!(lanes_for(16, 5, 40), (4, 3));
        assert_eq!(lanes_for(64, 30, 40), (4, 3));
        assert_eq!(lanes_for(16, 1, 2), (1, 2));
        // No file tables asked for; and nothing else asked for.
        assert_eq!(lanes_for(16, 0, 40), (0, 3));
        assert_eq!(lanes_for(16, 3, 0), (3, 1));
    }

    #[test]
    fn a_path_one_lane_has_taken_is_not_given_to_another() {
        let claims = Claims::default();
        let first = Written::for_lane(Platform::Windows, 0, claims.clone());
        let second = Written::for_lane(Platform::Windows, 1, claims);
        let file = "sources/C/Logs/a.log";
        assert_eq!(first.free(file, "one"), file);
        // Asked again by the lane that has it, it is still that lane's.
        assert_eq!(first.free(file, "one"), file);
        // Another lane is sent to one side, whatever the case of the name.
        assert_eq!(
            second.free("sources/C/LOGS/a.log", "two"),
            "sources_reread/two/C/LOGS/a.log"
        );
    }

    #[test]
    fn no_two_readings_are_given_the_same_place_in_the_package() {
        let mut written = Written::new(Platform::Windows);
        let file = "sources/C/Logs/a.log";
        // Nothing there yet: it goes where it was on the endpoint.
        assert_eq!(written.place(file, "one", "aa"), Ok(file.to_string()));
        written.add(file, "aa", 1);
        // The same bytes again, from any artifact, are already kept.
        assert_eq!(written.place(file, "two", "aa"), Err(file.to_string()));
        // Different bytes go to one side, under the artifact that read them.
        let aside = "sources_reread/two/C/Logs/a.log";
        assert_eq!(written.place(file, "two", "bb"), Ok(aside.to_string()));
        written.add(aside, "bb", 1);
        assert_eq!(written.place(file, "two", "bb"), Err(aside.to_string()));
        // And a third reading by the same artifact still gets its own.
        assert_eq!(written.place(file, "two", "cc"), Ok(format!("{aside}.2")));
        assert_eq!(written.free(file, "two"), format!("{aside}.2"));
    }

    #[test]
    fn parse_only_run_records_hashes_but_preserves_no_source() {
        let fx = fixture("parse");
        let out = fx.dir.join("out");
        let run = collect(
            &fx.registry,
            &profile(Collect::None),
            &fx.identity,
            History::default(),
            &out,
        )
        .unwrap();

        assert_eq!(
            entry_names(&run.package_path),
            vec![
                "collection.log",
                "manifest.json",
                "report.html",
                "results/hosts_file.json"
            ]
        );
        assert_eq!(
            std::fs::read_dir(&out).unwrap().count(),
            1,
            "only the package is left behind"
        );

        let hosts = &run.manifest.artifacts["hosts_file"];
        assert_eq!(hosts.status, "parsed");
        assert_eq!(hosts.entries, Some(2));
        assert!(!hosts.source_files[0].preserved);
        assert_eq!(
            hosts.source_files[0].sha256,
            hash::hash_file(&fx.dir.join("etc/hosts")).unwrap().0
        );
        assert_eq!(run.manifest.artifacts["dns_config"].status, "no_sources");
        assert_eq!(
            run.manifest.artifacts["unported_log"].status,
            "parser_not_ported"
        );

        let envelope: Value =
            serde_json::from_slice(&read_entry(&run.package_path, "results/hosts_file.json"))
                .unwrap();
        assert_eq!(envelope["schema_version"], 2);
        assert_eq!(envelope["identity"]["tenant_id"], "tenant-test");
        assert_eq!(envelope["entries"][1]["hostnames"][0], "c2.example.net");
        assert_eq!(envelope["source_files"][0]["preserved"], false);

        let manifest: Value =
            serde_json::from_slice(&read_entry(&run.package_path, "manifest.json")).unwrap();
        assert_eq!(manifest["mode"], "standalone");
        // The report inside is made from this manifest and says where it is.
        assert_eq!(manifest["report"], "report.html");
        let report = String::from_utf8(read_entry(&run.package_path, "report.html")).unwrap();
        assert!(report.contains(r#""packed":true"#));
        assert!(report.contains(manifest["collection_id"].as_str().unwrap()));
        assert!(
            !report.contains("c2.example.net"),
            "no results are in the report"
        );
        assert_eq!(
            manifest["artifacts"]["hosts_file"]["result_path"],
            "results/hosts_file.json"
        );
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    /// A file table of seven records: the root folder in the sixth and one
    /// file, `evidence.txt`, in the seventh.
    fn small_file_table() -> Vec<u8> {
        fn name(parent: u64, name: &str) -> Vec<u8> {
            let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let mut content = vec![0u8; 66];
            content[0..8].copy_from_slice(&(parent | parent << 48).to_le_bytes());
            content[64] = (wide.len() / 2) as u8;
            content[65] = 3;
            content.extend(wide);
            let mut raw = vec![0u8; (0x18 + content.len()).div_ceil(8) * 8];
            raw[0..4].copy_from_slice(&0x30u32.to_le_bytes());
            let whole = raw.len() as u32;
            raw[4..8].copy_from_slice(&whole.to_le_bytes());
            raw[16..20].copy_from_slice(&(content.len() as u32).to_le_bytes());
            raw[20..22].copy_from_slice(&0x18u16.to_le_bytes());
            raw[0x18..0x18 + content.len()].copy_from_slice(&content);
            raw
        }
        fn record(entry: u32, flags: u16, attribute: &[u8]) -> Vec<u8> {
            let mut raw = vec![0u8; 1024];
            raw[0..4].copy_from_slice(b"FILE");
            raw[4..6].copy_from_slice(&0x30u16.to_le_bytes());
            raw[6..8].copy_from_slice(&3u16.to_le_bytes());
            raw[0x10..0x12].copy_from_slice(&(entry as u16).to_le_bytes());
            raw[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
            raw[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
            raw[0x1c..0x20].copy_from_slice(&1024u32.to_le_bytes());
            raw[0x2c..0x30].copy_from_slice(&entry.to_le_bytes());
            raw[0x38..0x38 + attribute.len()].copy_from_slice(attribute);
            let end = 0x38 + attribute.len();
            raw[end..end + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            raw[0x18..0x1c].copy_from_slice(&(end as u32 + 8).to_le_bytes());
            raw
        }
        let mut table = vec![0u8; 7 * 1024];
        table[..1024].copy_from_slice(&record(0, 1, &name(5, "$MFT")));
        table[5 * 1024..6 * 1024].copy_from_slice(&record(5, 3, &name(5, ".")));
        table[6 * 1024..].copy_from_slice(&record(6, 1, &name(5, "evidence.txt")));
        table
    }

    #[test]
    fn a_file_table_is_parsed_a_line_at_a_time_and_kept_only_if_asked() {
        let fx = fixture("ntfs");
        let table = small_file_table();
        std::fs::write(fx.dir.join("mft"), &table).unwrap();
        let registry =
            Registry::from_definitions(vec![serde_json::from_value(serde_json::json!({
                "artifact_id": "mft_system", "display_name": "MFT", "category": "Test",
                "can_parse": true, "can_retain": true, "parse_location": "client",
                "platforms": { Platform::current().as_str(): {
                    "source_paths": [format!("{}/mft", fx.dir.display())],
                    "source_type": "ntfs_artifact" } }
            }))
            .unwrap()])
            .unwrap();
        let (sha256, size) = hash::hash_reader(&table[..]).unwrap();
        for collect_source in [false, true] {
            let profile = Profile {
                name: "ntfs".into(),
                artifacts: [(
                    "mft_system".to_string(),
                    ArtifactSetting {
                        parse: true,
                        collect: if collect_source {
                            Collect::Upload
                        } else {
                            Collect::None
                        },
                        parse_location: None,
                    },
                )]
                .into_iter()
                .collect(),
                files: Vec::new(),
            };
            let out = fx.dir.join(format!("out-{collect_source}"));
            let run = collect(&registry, &profile, &fx.identity, History::default(), &out).unwrap();
            let outcome = &run.manifest.artifacts["mft_system"];
            let source = &outcome.source_files[0];
            // What was done is in the log, in the package.
            let log = String::from_utf8(read_entry(&run.package_path, LOG_NAME)).unwrap();
            assert_eq!(run.manifest.log, LOG_NAME);
            assert!(log.contains("mft_system: started"), "{log}");
            assert!(log.contains(&format!("SHA-256 {sha256}")), "{log}");
            assert!(log.trim_end().ends_with("collection finished"), "{log}");
            // No working copy is left beside the package.
            let left: Vec<_> = std::fs::read_dir(&out)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(left.len(), 1, "{left:?}");
            assert_eq!(
                (source.sha256.as_str(), source.size),
                (sha256.as_str(), size)
            );
            assert_eq!(source.preserved, collect_source);
            if let Some(kept) = &source.package_path {
                assert_eq!(read_entry(&run.package_path, kept), table);
            }
            // The parser is for Windows; anywhere else the table is only
            // hashed, or kept.
            if !cfg!(windows) {
                assert_eq!(outcome.entries, None);
                continue;
            }
            assert_eq!(
                outcome.status,
                if collect_source {
                    "parsed_and_collected"
                } else {
                    "parsed"
                }
            );
            assert_eq!(outcome.entries, Some(3));
            let lines = read_entry(&run.package_path, "results/mft_system.1.jsonl");
            let entries: Vec<Value> = std::str::from_utf8(&lines)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(entries.len(), 3);
            assert!(entries[2]["path"]
                .as_str()
                .unwrap()
                .ends_with(r"\evidence.txt"));
            let envelope: Value =
                serde_json::from_slice(&read_entry(&run.package_path, "results/mft_system.json"))
                    .unwrap();
            assert_eq!(envelope["entries"], serde_json::json!([]));
            assert_eq!(
                envelope["entries_files"],
                serde_json::json!(["results/mft_system.1.jsonl"])
            );
            assert_eq!(envelope["entry_count"], 3);
            assert_eq!(envelope["summary"]["records"], 3);
            assert_eq!(envelope["source_files"][0]["sha256"], sha256);
            assert!(outcome.messages.is_empty(), "{:?}", outcome.messages);
        }
    }

    /// A table can be larger than 4 GiB, and a zip records such a size
    /// apart from the others. Moving an entry from one package to another
    /// has to carry that across; a library that did not once left the
    /// package saying the table was 4 GiB less one byte. Slow, so it is
    /// run when asked for: `cargo test --release -- --ignored larger`.
    #[test]
    #[ignore]
    fn an_entry_larger_than_four_gigabytes_keeps_its_size_when_moved() {
        let fx = fixture("large");
        let (side_path, whole_path) = (fx.dir.join("side.zip"), fx.dir.join("whole.zip"));
        let size: u64 = (1 << 32) + 12_345;
        let mut side = package_file(&side_path, &std::env::temp_dir()).unwrap();
        side.start_file("sources/E/$MFT", options()).unwrap();
        let block = vec![7u8; 1 << 20];
        let mut left = size;
        while left > 0 {
            let now = left.min(block.len() as u64) as usize;
            side.write_all(&block[..now]).unwrap();
            left -= now as u64;
        }
        side.finish().unwrap().flush().unwrap();

        let mut whole = package_file(&whole_path, &std::env::temp_dir()).unwrap();
        whole.start_file("first", options()).unwrap();
        whole.write_all(b"before").unwrap();
        let archive =
            zip::ZipArchive::new(io::BufReader::new(File::open(&side_path).unwrap())).unwrap();
        whole.merge_archive(archive).unwrap();
        whole.start_file("last", options()).unwrap();
        whole.write_all(b"after").unwrap();
        whole.finish().unwrap().flush().unwrap();

        let mut archive =
            zip::ZipArchive::new(io::BufReader::new(File::open(&whole_path).unwrap())).unwrap();
        let mut entry = archive.by_name("sources/E/$MFT").unwrap();
        assert_eq!(entry.size(), size);
        // Read to its end: the reader checks what it read against the
        // checksum the entry carries.
        assert_eq!(io::copy(&mut entry, &mut io::sink()).unwrap(), size);
        drop(entry);
        assert_eq!(read_entry(&whole_path, "first"), b"before");
        assert_eq!(read_entry(&whole_path, "last"), b"after");
        println!("{}", whole_path.display());
    }

    #[test]
    fn the_file_tables_are_worked_on_beside_the_rest_and_end_up_in_one_package() {
        let fx = fixture("lanes");
        let table = small_file_table();
        std::fs::write(fx.dir.join("mft"), &table).unwrap();
        std::fs::write(fx.dir.join("hosts"), "10.0.0.5 files.example\n").unwrap();
        let definition =
            |id: &str, file: &str, kind: &str| -> forensickle_core::ArtifactDefinition {
                serde_json::from_value(serde_json::json!({
                    "artifact_id": id, "display_name": id, "category": "Test",
                    "can_parse": true, "can_retain": true, "parse_location": "client",
                    "platforms": { Platform::current().as_str(): {
                        "source_paths": [format!("{}/{file}", fx.dir.display())],
                        "source_type": kind } }
                }))
                .unwrap()
            };
        let registry = Registry::from_definitions(vec![
            definition("hosts_file", "hosts", "file"),
            definition("mft_system", "mft", "ntfs_artifact"),
        ])
        .unwrap();
        let setting = ArtifactSetting {
            parse: true,
            collect: Collect::Upload,
            parse_location: None,
        };
        let profile = Profile {
            name: "lanes".into(),
            artifacts: [("hosts_file", setting), ("mft_system", setting)]
                .into_iter()
                .map(|(id, setting)| (id.to_string(), setting))
                .collect(),
            files: Vec::new(),
        };
        let out = fx.dir.join("out");
        let mut heard = Vec::new();
        let never = std::sync::atomic::AtomicBool::new(false);
        let run = collect_watched(
            &registry,
            &profile,
            &fx.identity,
            History::default(),
            &out,
            &mut |progress| {
                heard.push(match progress {
                    Progress::Starting { index, total, .. } => ("start", index, total),
                    Progress::Finished { index, total, .. } => ("finish", index, total),
                })
            },
            &never,
        )
        .unwrap();
        // Both are in the one package, each with its source kept, and
        // nothing is left beside it.
        assert_eq!(run.manifest.artifacts.len(), 2);
        for (id, bytes) in [
            ("hosts_file", &b"10.0.0.5 files.example\n"[..]),
            ("mft_system", &table[..]),
        ] {
            let kept = run.manifest.artifacts[id].source_files[0]
                .package_path
                .clone()
                .unwrap();
            assert_eq!(read_entry(&run.package_path, &kept), bytes, "{id}");
        }
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
        // Whoever watched heard two starts and two finishes, counted to 2.
        assert_eq!(
            heard.iter().filter(|(what, ..)| *what == "start").count(),
            2
        );
        let finishes: Vec<usize> = heard
            .iter()
            .filter(|(what, ..)| *what == "finish")
            .map(|(_, index, _)| *index)
            .collect();
        assert_eq!(finishes, [1, 2]);
        assert!(heard
            .iter()
            .all(|(_, index, total)| *total == 2 && (1..=2).contains(index)));
        // The log is one account, in the order things happened.
        let log = String::from_utf8(read_entry(&run.package_path, LOG_NAME)).unwrap();
        let times: Vec<&str> = log.lines().map(|line| &line[..24]).collect();
        assert!(times.windows(2).all(|pair| pair[0] <= pair[1]), "{log}");
        assert!(log.contains("hosts_file: finished") && log.contains("mft_system: finished"));
        assert!(log.contains("moved into it as they were written"), "{log}");
        assert!(log.trim_end().ends_with("collection finished"), "{log}");
    }

    #[test]
    fn live_artifacts_are_captured_as_results_with_no_source_files() {
        let fx = fixture("live");
        let live = |id: &str| -> forensickle_core::ArtifactDefinition {
            serde_json::from_value(serde_json::json!({
                "artifact_id": id, "display_name": id, "category": "Test", "can_parse": true, "can_retain": true,
                "platforms": { Platform::current().as_str(): { "source_type": "live_data" } }
            }))
            .unwrap()
        };
        let registry =
            Registry::from_definitions(vec![live("process_list"), live("no_collector_yet")])
                .unwrap();
        let setting = |parse| ArtifactSetting {
            parse,
            collect: Collect::Upload,
            parse_location: None,
        };
        let profile = Profile {
            name: "live".into(),
            artifacts: [
                ("process_list".to_string(), setting(true)),
                ("no_collector_yet".to_string(), setting(true)),
            ]
            .into_iter()
            .collect(),
            files: Vec::new(),
        };
        let run = collect(
            &registry,
            &profile,
            &fx.identity,
            History::default(),
            &fx.dir.join("out"),
        )
        .unwrap();

        let processes = &run.manifest.artifacts["process_list"];
        assert_eq!(processes.status, "parsed");
        assert!(processes.entries.unwrap() > 0);
        assert!(processes.source_files.is_empty());
        let envelope: Value =
            serde_json::from_slice(&read_entry(&run.package_path, "results/process_list.json"))
                .unwrap();
        let me = std::process::id();
        assert!(envelope["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["pid"] == me));

        assert_eq!(
            run.manifest.artifacts["no_collector_yet"].status,
            "collector_not_ported"
        );
        assert_eq!(
            entry_names(&run.package_path),
            vec![
                "collection.log",
                "manifest.json",
                "report.html",
                "results/process_list.json"
            ]
        );
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    /// A file another program has locked opens, and then fails when read.
    /// It is read again from the volume, whole, and said to have been.
    #[cfg(windows)]
    #[test]
    fn a_file_another_program_has_locked_is_read_from_the_volume() {
        if forensickle_core::privilege::is_elevated() != Some(true) {
            eprintln!("skipped: reading from the volume needs Administrator");
            return;
        }
        let fx = fixture("locked");
        let hosts = fx.dir.join("etc/hosts");
        let holder = File::options().read(true).write(true).open(&hosts).unwrap();
        holder.lock().unwrap();
        // As another program sees it: it opens, and a read fails.
        let mut buf = [0u8; 8];
        let refused = io::Read::read(&mut File::open(&hosts).unwrap(), &mut buf).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(33), "{refused}");

        let run = collect(
            &fx.registry,
            &profile(Collect::Upload),
            &fx.identity,
            History::default(),
            &fx.dir.join("out"),
        )
        .unwrap();
        holder.unlock().unwrap();
        drop(holder);

        let outcome = &run.manifest.artifacts["hosts_file"];
        assert_eq!(
            outcome.status, "parsed_and_collected",
            "{:?}",
            outcome.messages
        );
        assert_eq!(outcome.entries, Some(2));
        let record = &outcome.source_files[0];
        assert!(record.read_from_volume);
        assert_eq!(record.read_method.as_deref(), Some("volume"));
        let packaged = read_entry(&run.package_path, record.package_path.as_ref().unwrap());
        assert_eq!(packaged, std::fs::read(&hosts).unwrap());
        assert_eq!(hash::hash_reader(&packaged[..]).unwrap().0, record.sha256);
        let log = String::from_utf8(read_entry(&run.package_path, LOG_NAME)).unwrap();
        assert!(log.contains("has locked part of it"), "{log}");
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    #[test]
    fn collected_sources_are_byte_identical_and_match_their_recorded_hash() {
        let fx = fixture("collect");
        let run = collect(
            &fx.registry,
            &profile(Collect::Upload),
            &fx.identity,
            History::default(),
            &fx.dir.join("out"),
        )
        .unwrap();

        let hosts = &run.manifest.artifacts["hosts_file"];
        assert_eq!(hosts.status, "parsed_and_collected");
        let record = &hosts.source_files[0];
        assert!(record.preserved);
        assert_eq!(
            record.package_path.as_deref(),
            Some(
                format!(
                    "sources/{}/hosts",
                    &layout::folder_hash(
                        &layout::folder_key(&record.original_path, cfg!(windows)).0
                    )[..16]
                )
                .as_str()
            )
        );
        assert!(record.package_path.as_ref().unwrap().ends_with("/hosts"));
        let packaged = read_entry(&run.package_path, record.package_path.as_ref().unwrap());
        assert_eq!(packaged, std::fs::read(fx.dir.join("etc/hosts")).unwrap());
        assert_eq!(hash::hash_reader(&packaged[..]).unwrap().0, record.sha256);
        assert_eq!(record.size, packaged.len() as u64);

        // No parser yet, but the source is still preserved for later.
        let unported = &run.manifest.artifacts["unported_log"];
        assert_eq!(unported.status, "collected");
        assert!(unported.source_files[0].preserved);
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }
}
