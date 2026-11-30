//! Standalone collection: run a profile once and write a single package.
//!
//! The package is a zip written in one pass. Sources are streamed from the
//! endpoint straight into it and hashed on the way, so nothing is staged on
//! the endpoint's disk and the only file created is the package itself, at
//! the location the operator chose.
//!
//! Layout:
//!   manifest.json             identity, boot history, profile, and the outcome
//!                             per artifact
//!   results/<artifact>.json   one result envelope per parsed artifact
//!   sources/<original path>   collected source files, each at the path it
//!                             had on the endpoint (`C:\Windows\x` is
//!                             `sources/C/Windows/x`), so tools that expect
//!                             the original folder layout can be pointed at
//!                             an extracted package

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use forensickle_core::plan::{resolve, ParseOn, Profile, RunMode};
use forensickle_core::profiles::Profiles;
use forensickle_core::registry::{PlatformConfig, SourceType};
use forensickle_core::snapshot::{self, Snapshot};
use forensickle_core::{
    hash, paths, time, History, Identity, Platform, Registry, ResultEnvelope, SourceRecord,
};
use forensickle_parsers::{Content, SourceFile};
use serde::Serialize;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

pub const MANIFEST_VERSION: u32 = 2;

#[derive(Debug, Serialize)]
pub struct Manifest {
    pub manifest_version: u32,
    /// A GUID for this one run. Two collections never share one, whatever
    /// machine they came from, so a tenant can never confuse them.
    pub collection_id: String,
    pub agent_version: &'static str,
    pub mode: &'static str,
    pub identity: Identity,
    /// The machine's boot history as its own logs record it. A tenant
    /// checks that each package continues the last one's history; one that
    /// does not came from a different machine with the same instance ID.
    pub history: History,
    /// Whether the agent ran as Administrator or root. A run that did not
    /// is incomplete: see the notes on each artifact. Null if unknown.
    pub elevated: Option<bool>,
    pub profile_name: String,
    /// UTC epoch milliseconds.
    pub started: i64,
    pub finished: i64,
    /// Present and true when the run was stopped before every artifact in
    /// the profile had been collected. The artifacts listed are complete;
    /// the rest were never started.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cancelled: bool,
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
    /// parser_not_ported | collector_not_ported | error
    pub status: &'static str,
    pub parse_on: ParseOn,
    pub entries: Option<usize>,
    pub result_path: Option<String>,
    pub source_files: Vec<SourceRecord>,
    /// Anything the investigator should know: unreadable files, patterns
    /// that could not be expanded, work that was skipped and why.
    pub messages: Vec<String>,
    pub duration_ms: i64,
}

pub struct Run {
    pub package_path: PathBuf,
    pub manifest: Manifest,
}

type Zip = ZipWriter<BufWriter<File>>;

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

/// Where a source goes inside the package: under `sources/`, at the path it
/// had on the endpoint. A drive letter becomes a folder (`C:\Windows\x` is
/// `sources/C/Windows/x`) and a network path sits under `UNC/`. Names are
/// kept as they are apart from characters a file name cannot hold.
fn mirror(original_path: &str) -> String {
    let unified = original_path.replace('\\', "/");
    let (prefix, rest) = match unified.strip_prefix("//") {
        // `\\?\C:\x` and `\\.\C:\x` are local paths; anything else that
        // starts with two separators names a server.
        Some(rest) => match rest.strip_prefix("?/").or_else(|| rest.strip_prefix("./")) {
            Some(local) => ("", local),
            None => ("UNC/", rest),
        },
        None => ("", unified.as_str()),
    };
    let mut entry = format!("sources/{prefix}");
    for part in rest.split('/') {
        let part = part.trim_end_matches(':');
        if part.is_empty() || part == "." {
            continue;
        }
        let cleaned: String = part
            .chars()
            .map(|c| {
                if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        // A name of dots alone would climb out of the package when extracted.
        if cleaned.chars().all(|c| c == '.') {
            entry.push('_');
        } else {
            entry.push_str(&cleaned);
        }
        entry.push('/');
    }
    entry.pop();
    entry
}

/// The sources already written to the package, by package path, with the
/// hash and size of each. Two artifacts can name the same file; it is kept
/// once when both read the same bytes.
struct Written {
    ignore_case: bool,
    entries: HashMap<String, (String, String, u64)>,
}

impl Written {
    fn new(platform: Platform) -> Self {
        Written {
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
    fn plan(registry: &Registry, profile: &Profile, platform: Platform) -> Self {
        let mut shared = Shared {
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
                    SourceType::File | SourceType::RegistryHive
                )
            {
                continue;
            }
            for path in paths::expand_all(&config.source_paths).paths {
                let key = shared.key(&path.display().to_string());
                *shared.uses.entry(key).or_default() += 1;
            }
        }
        shared.uses.retain(|_, uses| *uses > 1);
        shared
    }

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
}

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
    let platform = Platform::current();
    let started = time::epoch_ms_now();
    let collection_id = forensickle_core::guid::new_guid(started).map_err(io::Error::other)?;
    std::fs::create_dir_all(output_dir)?;

    let file_name = format!(
        "forensickle_{}_{}.zip",
        safe_name(&identity.hostname),
        time::utc_stamp(started)
    );
    let package_path = output_dir.join(&file_name);
    // Written under a temporary name so an interrupted run can never be
    // mistaken for a complete package.
    let partial_path = output_dir.join(format!("{file_name}.partial"));
    let mut zip = ZipWriter::new(BufWriter::new(File::create(&partial_path)?));

    let profiles = Profiles::load();
    let host = Host {
        identity,
        platform,
        profiles: &profiles,
        work_dir: output_dir,
    };
    let mut state = State {
        written: Written::new(platform),
        shared: Shared::plan(registry, profile, platform),
    };
    let mut artifacts = BTreeMap::new();
    // What will actually run: an artifact asked for nothing is passed over.
    let total = profile
        .artifacts
        .iter()
        .filter(|(id, setting)| {
            registry
                .get(id)
                .filter(|def| def.platform(platform).is_some())
                .is_none_or(|def| !resolve(def, **setting, RunMode::Standalone).is_noop())
        })
        .count();
    let mut index = 0;
    let mut cancelled = false;
    for (artifact_id, setting) in &profile.artifacts {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        if registry
            .get(artifact_id)
            .and_then(|def| Some((def, def.platform(platform)?)))
            .is_some_and(|(def, _)| resolve(def, *setting, RunMode::Standalone).is_noop())
        {
            continue;
        }
        index += 1;
        watch(Progress::Starting {
            artifact: artifact_id,
            index,
            total,
        });
        let t0 = time::epoch_ms_now();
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
                duration_ms: 0,
            },
            Some((def, config)) => {
                let task = resolve(def, *setting, RunMode::Standalone);
                if task.is_noop() {
                    continue;
                }
                run_artifact(
                    &mut zip,
                    artifact_id,
                    config,
                    task.parse_on,
                    task.collect_source,
                    &host,
                    &mut state,
                )?
            }
        };
        outcome.duration_ms = time::epoch_ms_now() - t0;
        watch(Progress::Finished {
            artifact: artifact_id,
            outcome: &outcome,
            index,
            total,
        });
        artifacts.insert(artifact_id.clone(), outcome);
    }

    let manifest = Manifest {
        manifest_version: MANIFEST_VERSION,
        collection_id,
        agent_version: env!("CARGO_PKG_VERSION"),
        mode: "standalone",
        identity: identity.clone(),
        history,
        elevated: forensickle_core::privilege::is_elevated(),
        profile_name: profile.name.clone(),
        started,
        finished: time::epoch_ms_now(),
        cancelled,
        artifacts,
    };
    zip.start_file("manifest.json", options())
        .map_err(zip_err)?;
    serde_json::to_writer_pretty(&mut zip, &manifest).map_err(io::Error::other)?;

    let mut inner = zip.finish().map_err(zip_err)?;
    inner.flush()?;
    inner.get_ref().sync_all()?;
    drop(inner);
    std::fs::rename(&partial_path, &package_path)?;
    Ok(Run {
        package_path,
        manifest,
    })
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
}

/// Runs one artifact. Only a failure to write the package itself is returned
/// as an error; anything wrong with the artifact is recorded in its outcome
/// so one unreadable source never stops the rest of the collection.
fn run_artifact(
    zip: &mut Zip,
    artifact_id: &str,
    config: &PlatformConfig,
    parse_on: ParseOn,
    collect_source: bool,
    host: &Host,
    state: &mut State,
) -> io::Result<Outcome> {
    let State { written, shared } = state;
    let Host {
        identity,
        platform,
        profiles,
        work_dir,
    } = *host;
    let mut outcome = Outcome {
        status: "no_sources",
        parse_on,
        entries: None,
        result_path: None,
        source_files: Vec::new(),
        messages: Vec::new(),
        duration_ms: 0,
    };

    if config.source_type == SourceType::LiveData {
        return run_live(zip, artifact_id, identity, platform, outcome);
    }
    // A registry hive is a file. What is special about it is that Windows
    // keeps it locked, which reading from the volume gets past.
    if !matches!(
        config.source_type,
        SourceType::File | SourceType::RegistryHive
    ) {
        outcome.status = "collector_not_ported";
        let kind = serde_json::to_value(config.source_type).unwrap_or_default();
        outcome.messages.push(format!(
            "source type '{}' needs a collection method the Rust agent does not have yet",
            kind.as_str().unwrap_or("unknown")
        ));
        return Ok(outcome);
    }

    let expansion = paths::expand_all(&config.source_paths);
    outcome.messages.extend(expansion.unresolved);

    // Whether anything here will parse these sources decides how they are
    // read: once into a snapshot if so, straight into the package if not.
    let parser = (parse_on == ParseOn::Endpoint)
        .then(|| forensickle_parsers::lookup(artifact_id, platform))
        .flatten();
    let mut readable = Vec::new();
    let mut snapshots = Vec::new();
    for path in &expansion.paths {
        // Skip directories a wildcard matched. A path whose metadata cannot
        // be read is kept: the read below fails and the failure is recorded.
        if path.metadata().is_ok_and(|m| !m.is_file()) {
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
        let mirrored = mirror(&original_path);
        let earlier = written.get(&mirrored).cloned();
        let entry = collect_source.then(|| match &earlier {
            Some(_) => format!(
                "sources_reread/{artifact_id}/{}",
                &mirrored["sources/".len()..]
            ),
            None => mirrored.clone(),
        });
        let hashed = if is_shared {
            // Read once for every artifact that uses it: taken by the first
            // to get here and handed to the rest.
            let taken = match reused {
                Some((taken, from_volume, _)) => {
                    read_from_volume = from_volume;
                    shared_reading = true;
                    Ok(taken)
                }
                None => open_source(path).and_then(|(source, from_volume)| {
                    read_from_volume = from_volume;
                    let taken = Rc::new(Snapshot::take(source, snapshot::MEMORY_LIMIT, work_dir)?);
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
            open_source(path).and_then(|(source, from_volume)| {
                read_from_volume = from_volume;
                if parser.is_some() {
                    // Read once. The hash, the copy that is kept and the
                    // parser all work from these same bytes.
                    let taken = Snapshot::take(source, snapshot::MEMORY_LIMIT, work_dir)?;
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
        };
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
                        outcome.messages.push(format!(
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
                    preserved: package_path.is_some(),
                    package_path,
                });
                if shared_reading {
                    outcome.messages.push(format!(
                        "{original_path} was read once for this collection; this is the same \
                         reading an earlier artifact used"
                    ));
                } else if read_from_volume {
                    outcome.messages.push(format!(
                        "{original_path} is locked by the system and was read from the volume"
                    ));
                }
                if let Some(taken) = snapshot {
                    let content = match &taken.held {
                        snapshot::Held::Memory(bytes) => Content::Bytes(bytes.clone()),
                        snapshot::Held::Spilled(file) => {
                            outcome.messages.push(format!(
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

    if outcome.source_files.is_empty() {
        if !outcome.messages.is_empty() {
            outcome.status = "error";
        }
        return Ok(outcome);
    }
    outcome.status = "collected";

    if parse_on == ParseOn::Endpoint {
        match parser {
            None => {
                outcome
                    .messages
                    .push("no Rust parser for this artifact yet".to_string());
                if !collect_source {
                    outcome.status = "parser_not_ported";
                }
            }
            Some(parser) => match parser.parse(&readable) {
                Err(e) => {
                    outcome.messages.push(format!("parse failed: {e}"));
                    if !collect_source {
                        outcome.status = "error";
                    }
                }
                Ok(mut entries) => {
                    if let Some(spec) = parser.on_disk() {
                        outcome
                            .messages
                            .extend(crate::enrich::apply(&mut entries, &spec));
                    }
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

/// Opens a source for reading. A file the system holds locked is read from
/// its volume instead; the second value says when that happened.
fn open_source(path: &Path) -> io::Result<(Box<dyn io::Read>, bool)> {
    match File::open(path) {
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

/// Live state has no source file: it is read from the running system and
/// exists only as its parsed result.
fn run_live(
    zip: &mut Zip,
    artifact_id: &str,
    identity: &Identity,
    platform: Platform,
    mut outcome: Outcome,
) -> io::Result<Outcome> {
    if outcome.parse_on != ParseOn::Endpoint {
        outcome.messages.push(
            "live data has no source to collect; it is only captured when parsed on the endpoint"
                .to_string(),
        );
        return Ok(outcome);
    }
    match forensickle_live::lookup(artifact_id, platform) {
        None => {
            outcome.status = "collector_not_ported";
            outcome
                .messages
                .push("no Rust collector for this live artifact yet".to_string());
        }
        Some(collector) => match collector.collect() {
            Err(e) => {
                outcome.status = "error";
                outcome.messages.push(e.to_string());
            }
            Ok(entries) => {
                write_result(
                    zip,
                    artifact_id,
                    identity,
                    Vec::new(),
                    entries,
                    &mut outcome,
                )?;
                outcome.status = "parsed";
            }
        },
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensickle_core::plan::{ArtifactSetting, Collect};
    use serde_json::Value;
    use std::io::Read;

    struct Fixture {
        dir: PathBuf,
        registry: Registry,
        identity: Identity,
    }

    /// A registry with one real artifact pointed at a file we control, one
    /// whose source does not exist, and one with no Rust parser.
    fn fixture(name: &str) -> Fixture {
        let dir =
            std::env::temp_dir().join(format!("forensickle-pkg-{name}-{}", std::process::id()));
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
            def("syslog", "other.conf"),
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
            artifacts: ["hosts_file", "dns_config", "syslog"]
                .into_iter()
                .map(|id| (id.to_string(), setting))
                .collect(),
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
        let mut names: Vec<String> = archive.file_names().map(String::from).collect();
        names.sort();
        names
    }

    #[test]
    fn sources_keep_the_path_they_had_on_the_endpoint() {
        assert_eq!(
            mirror(r"C:\Windows\System32\config\SAM"),
            "sources/C/Windows/System32/config/SAM"
        );
        assert_eq!(
            mirror(r"C:\Users\Sam Smith\NTUSER.DAT"),
            "sources/C/Users/Sam Smith/NTUSER.DAT"
        );
        assert_eq!(mirror("/etc/hosts"), "sources/etc/hosts");
        assert_eq!(mirror(r"\\?\C:\$MFT"), "sources/C/$MFT");
        assert_eq!(
            mirror(r"\\server\share\a.txt"),
            "sources/UNC/server/share/a.txt"
        );
        // Nothing can climb out of the package or hide a stream name.
        assert_eq!(mirror("/a/../../b"), "sources/a/_/_/b");
        assert_eq!(mirror(r"C:\a\b.txt:secret"), "sources/C/a/b.txt_secret");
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
        let registry =
            Registry::from_definitions(vec![def("dns_config"), def("hosts_file"), def("syslog")])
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
        let records: Vec<&SourceRecord> = ["dns_config", "hosts_file", "syslog"]
            .iter()
            .map(|id| &run.manifest.artifacts[*id].source_files[0])
            .collect();
        for record in &records {
            assert!(record.preserved);
            assert_eq!(record.package_path.as_deref(), Some(sources[0].as_str()));
            assert_eq!(record.sha256, records[0].sha256);
            assert_eq!(record.accessed, records[0].accessed);
        }
        // The first artifact read it; the others were handed that reading.
        let handed = |id: &str| {
            run.manifest.artifacts[id]
                .messages
                .iter()
                .any(|m| m.contains("read once for this collection"))
        };
        assert!(!handed("dns_config"));
        assert!(handed("hosts_file") && handed("syslog"));
        // The parser was given the shared reading.
        assert_eq!(run.manifest.artifacts["hosts_file"].entries, Some(2));

        // A source only one artifact names is not held for anyone.
        let alone = Shared::plan(&fx.registry, &profile(Collect::Upload), Platform::current());
        assert!(alone.uses.is_empty());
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
            vec!["manifest.json", "results/hosts_file.json"]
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
        assert_eq!(run.manifest.artifacts["syslog"].status, "parser_not_ported");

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
        assert_eq!(
            manifest["artifacts"]["hosts_file"]["result_path"],
            "results/hosts_file.json"
        );
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }

    #[test]
    fn live_artifacts_are_captured_as_results_with_no_source_files() {
        let fx = fixture("live");
        let live = |id: &str| -> forensickle_core::ArtifactDefinition {
            serde_json::from_value(serde_json::json!({
                "artifact_id": id, "display_name": id, "category": "Test", "can_parse": true,
                "platforms": { Platform::current().as_str(): { "source_type": "live_data" } }
            }))
            .unwrap()
        };
        let registry =
            Registry::from_definitions(vec![live("process_list"), live("handles")]).unwrap();
        let setting = |parse| ArtifactSetting {
            parse,
            collect: Collect::Upload,
            parse_location: None,
        };
        let profile = Profile {
            name: "live".into(),
            artifacts: [
                ("process_list".to_string(), setting(true)),
                ("handles".to_string(), setting(true)),
            ]
            .into_iter()
            .collect(),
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
            run.manifest.artifacts["handles"].status,
            "collector_not_ported"
        );
        assert_eq!(
            entry_names(&run.package_path),
            vec!["manifest.json", "results/process_list.json"]
        );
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
            Some(mirror(&record.original_path).as_str())
        );
        assert!(record
            .package_path
            .as_ref()
            .unwrap()
            .ends_with("/etc/hosts"));
        let packaged = read_entry(&run.package_path, record.package_path.as_ref().unwrap());
        assert_eq!(packaged, std::fs::read(fx.dir.join("etc/hosts")).unwrap());
        assert_eq!(hash::hash_reader(&packaged[..]).unwrap().0, record.sha256);
        assert_eq!(record.size, packaged.len() as u64);

        // No parser yet, but the source is still preserved for later.
        let syslog = &run.manifest.artifacts["syslog"];
        assert_eq!(syslog.status, "collected");
        assert!(syslog.source_files[0].preserved);
        std::fs::remove_dir_all(&fx.dir).unwrap();
    }
}
