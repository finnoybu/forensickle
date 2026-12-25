//! What the shadow copies add: the files a package kept from shadow
//! copies, read with the parsers of the artifacts they belong to.
//!
//! `shadow_copy_files` keeps a file from a copy where it differs from the
//! file on the volume or is gone from it, and says of every other file in
//! a copy which kept file, or the file on the volume, it is the same as.
//! That is enough to say what each file an artifact reads was in each
//! copy. This puts those files before the artifact's own parser, copy by
//! copy, and writes what comes of it.
//!
//! Most of what an older hive or log holds is on the volume still, so an
//! entry is written once and not once for each copy:
//!
//!   - the copies are read from the latest made to the earliest, and an
//!     entry already written from a later copy is not written again. An
//!     entry therefore names the latest copy that holds it: it went from
//!     the volume, or changed, after that copy was made;
//!   - where the package also kept the artifact's files as they are on
//!     the volume, those are read first, and an entry that is among them
//!     is marked `also_now` and left out unless everything is asked for.
//!     Where the package did not keep them, `also_now` is empty and every
//!     entry is written, since nothing says which are new.
//!
//! Two entries are the same when everything the parser reports of them is
//! the same, how the hive had to be read (`hive_state`) aside.
//!
//! A copy is passed over for an artifact when none of the artifact's files
//! in it could be found in the package, or when all of them are files
//! already read for a later copy or for the volume.
//!
//! One file for each artifact, JSON with an entry to a line, each entry
//! as the parser gives it with three fields more:
//!   shadow_copy          the number of the copy
//!   shadow_copy_created  when the copy was made, UTC epoch ms
//!   also_now             whether the entry is on the volume too: true,
//!                        false, or empty where the package cannot say
//!
//! Nothing is collected and the package is not changed.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::{BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};

use forensickle_core::{Platform, Registry};
use forensickle_parsers::SourceFile;
use serde::Deserialize;
use serde_json::Value;

/// The artifact whose result says what each copy held.
const SURVEY: &str = "shadow_copy_files";

/// Artifacts left out unless named: each has an entry for every record of
/// every log, or every key of a hive, in every copy.
const LARGE: [&str; 3] = ["event_logs", "registry_system", "registry_user"];

/// What to read.
#[derive(Default)]
pub struct Wanted {
    /// Only these artifacts; all that the kept files belong to if empty.
    pub artifacts: Vec<String>,
    /// Also the large artifacts, and the entries that are on the volume
    /// too.
    pub all: bool,
}

/// What one artifact came to.
#[derive(Default, Debug, PartialEq)]
pub struct Counts {
    /// Copies whose files were read.
    pub copies: usize,
    /// Entries written.
    pub written: u64,
    /// Entries found that are on the volume too. `None` where the package
    /// did not keep the artifact's files as they are on the volume.
    pub also_now: Option<u64>,
    /// What went wrong reading a copy, if anything did.
    pub errors: Vec<String>,
}

/// What was made.
#[derive(Default, Debug)]
pub struct Made {
    pub by_artifact: BTreeMap<String, Counts>,
    /// Large artifacts passed over, not having been named.
    pub left_out: Vec<String>,
    /// Files a copy held that the package has no copy of to read.
    pub not_in_package: usize,
}

/// The part of a result that says which files were kept.
#[derive(Deserialize)]
struct Kept {
    #[serde(default)]
    source_files: Vec<KeptFile>,
}

#[derive(Deserialize)]
struct KeptFile {
    #[serde(default)]
    original_path: String,
    #[serde(default)]
    package_path: Option<String>,
}

/// One file as a copy held it.
struct Held {
    /// Where it is on the volume, as written.
    path: String,
    shadow_path: String,
    keep: bool,
    same_as_copy: Option<u64>,
    same_as_now: bool,
}

/// Every copy's files, and where in the package each can be read.
struct Survey {
    /// By copy number: when made, and its files by path in lower case.
    copies: BTreeMap<u64, (Option<i64>, HashMap<String, Held>)>,
    /// A kept file's path in its copy, in lower case, to its place in the
    /// package.
    from_copies: HashMap<String, String>,
    /// A file's path on the volume, in lower case, to the place in the
    /// package of the file as it is now, as written.
    from_volume: HashMap<String, (String, String)>,
}

impl Survey {
    /// Where in the package the file at `path` is as copy `number` held
    /// it, and whether that is the file as it is on the volume now.
    fn place(&self, number: u64, path: &str) -> Option<(&str, bool)> {
        let mut number = number;
        // A file is the same as in a later copy, which may say the same
        // of a later one still.
        for _ in 0..=self.copies.len() {
            let held = self.copies.get(&number)?.1.get(path)?;
            if held.keep {
                let place = self.from_copies.get(&held.shadow_path.to_lowercase())?;
                return Some((place, false));
            }
            if held.same_as_now {
                return Some((&self.from_volume.get(path)?.1, true));
            }
            number = held.same_as_copy?;
        }
        None
    }
}

/// Whether the path `path` is one the source pattern `pattern` names.
/// Both are Windows paths; a pattern is written as a definition's
/// `source_paths` are, with `%SYSTEMROOT%` and the like for folders, `*`
/// for any run of characters in a name and `**` for any folders.
fn fits(pattern: &str, path: &str) -> bool {
    let lower = pattern.to_lowercase().replace('/', "\\");
    let mut written = String::new();
    let mut rest = lower.as_str();
    if let Some(after) = rest.strip_prefix('~') {
        written.push_str(r"?:\users\*");
        rest = after;
    }
    while let Some(start) = rest.find('%') {
        written.push_str(&rest[..start]);
        let Some(length) = rest[start + 1..].find('%') else {
            return false;
        };
        written.push_str(match &rest[start + 1..start + 1 + length] {
            "systemroot" | "windir" => r"?:\windows",
            "systemdrive" | "homedrive" => "?:",
            "userprofile" => r"?:\users\*",
            "localappdata" => r"?:\users\*\appdata\local",
            "appdata" => r"?:\users\*\appdata\roaming",
            "programdata" | "allusersprofile" => r"?:\programdata",
            "public" => r"?:\users\public",
            "programfiles" => r"?:\program files",
            "programfiles(x86)" => r"?:\program files (x86)",
            _ => return false,
        });
        rest = &rest[start + length + 2..];
    }
    written.push_str(rest);
    let lower_path = path.to_lowercase().replace('/', "\\");
    let wanted: Vec<&str> = written.split('\\').filter(|p| !p.is_empty()).collect();
    let names: Vec<&str> = lower_path.split('\\').filter(|p| !p.is_empty()).collect();
    fits_from(&wanted, &names)
}

fn fits_from(wanted: &[&str], names: &[&str]) -> bool {
    match wanted.split_first() {
        None => names.is_empty(),
        Some((&"**", rest)) => (0..=names.len()).any(|skip| fits_from(rest, &names[skip..])),
        Some((first, rest)) => names.split_first().is_some_and(|(name, after)| {
            forensickle_core::paths::wildcard_match(first, name, false) && fits_from(rest, after)
        }),
    }
}

/// An entry as text to tell it from another by, how its hive was read
/// left out.
fn told(entry: &Value) -> u128 {
    let mut entry = entry.clone();
    if let Some(object) = entry.as_object_mut() {
        object.remove("hive_state");
    }
    let text = entry.to_string();
    let half = |seed: u8| {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        seed.hash(&mut hasher);
        text.hash(&mut hasher);
        hasher.finish()
    };
    (u128::from(half(1)) << 64) | u128::from(half(2))
}

/// The entries of a result in a package: in the result itself, or in the
/// files it names.
fn entries_of<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    artifact: &str,
) -> Result<(Vec<Value>, Vec<KeptFile>), String> {
    let name = format!("results/{artifact}.json");
    let mut text = String::new();
    archive
        .by_name(&name)
        .map_err(|_| {
            format!(
                "the package has no result for '{artifact}': it was not collected with that \
                 artifact"
            )
        })?
        .read_to_string(&mut text)
        .map_err(|e| format!("{name} cannot be read: {e}"))?;
    let mut result: Value =
        serde_json::from_str(&text).map_err(|e| format!("{name} is not a result: {e}"))?;
    let kept: Vec<KeptFile> = serde_json::from_value(result["source_files"].take())
        .map_err(|e| format!("{name} does not list its files: {e}"))?;
    let mut entries = match result["entries"].take() {
        Value::Array(entries) => entries,
        _ => Vec::new(),
    };
    let files: Vec<String> = result["entries_files"]
        .as_array()
        .map(|files| {
            files
                .iter()
                .filter_map(|file| file.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    for file in files {
        let mut text = String::new();
        archive
            .by_name(&file)
            .map_err(|e| format!("{file} is not in the package: {e}"))?
            .read_to_string(&mut text)
            .map_err(|e| format!("{file} cannot be read: {e}"))?;
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            entries.push(
                serde_json::from_str(line).map_err(|e| format!("{file} is not entries: {e}"))?,
            );
        }
    }
    Ok((entries, kept))
}

fn survey_of<R: Read + Seek>(archive: &mut zip::ZipArchive<R>) -> Result<Survey, String> {
    let (entries, kept) = entries_of(archive, SURVEY)?;
    let mut survey = Survey {
        copies: BTreeMap::new(),
        from_copies: HashMap::new(),
        from_volume: HashMap::new(),
    };
    for file in kept {
        if let Some(place) = file.package_path {
            survey
                .from_copies
                .insert(file.original_path.to_lowercase(), place);
        }
    }
    for entry in &entries {
        let (Some(number), Some(path), Some(shadow_path)) = (
            entry["copy_number"].as_u64(),
            entry["path"].as_str(),
            entry["shadow_path"].as_str(),
        ) else {
            continue;
        };
        let copy = survey
            .copies
            .entry(number)
            .or_insert_with(|| (entry["copy_created"].as_i64(), HashMap::new()));
        copy.1.insert(
            path.to_lowercase(),
            Held {
                path: path.to_string(),
                shadow_path: shadow_path.to_string(),
                keep: entry["keep"] == true,
                same_as_copy: entry["same_as_copy"].as_u64(),
                same_as_now: entry["state"] == "same as the file now",
            },
        );
    }
    // The files as they are on the volume, where any other artifact of
    // the package kept them.
    let results: Vec<String> = archive
        .file_names()
        .filter_map(|name| name.ok())
        .map(|name| name.to_string())
        .filter(|name| name.starts_with("results/") && name.ends_with(".json"))
        .filter(|name| *name != format!("results/{SURVEY}.json"))
        .collect();
    for name in results {
        let Ok(file) = archive.by_name(&name) else {
            continue;
        };
        let Ok(kept) = serde_json::from_reader::<_, Kept>(BufReader::new(file)) else {
            continue;
        };
        for file in kept.source_files {
            if let Some(place) = file.package_path {
                survey
                    .from_volume
                    .entry(file.original_path.to_lowercase())
                    .or_insert((file.original_path, place));
            }
        }
    }
    Ok(survey)
}

/// Files of the package written out to be read, each once, and removed
/// when this is dropped.
struct Work {
    folder: PathBuf,
    written: HashMap<String, PathBuf>,
}

impl Work {
    fn file<R: Read + Seek>(
        &mut self,
        archive: &mut zip::ZipArchive<R>,
        place: &str,
    ) -> Result<PathBuf, String> {
        if let Some(path) = self.written.get(place) {
            return Ok(path.clone());
        }
        std::fs::create_dir_all(&self.folder)
            .map_err(|e| format!("cannot make {}: {e}", self.folder.display()))?;
        let path = self.folder.join(format!("{}.bin", self.written.len()));
        let mut from = archive
            .by_name(place)
            .map_err(|e| format!("{place} is not in the package: {e}"))?;
        let mut to =
            File::create(&path).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        std::io::copy(&mut from, &mut to)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        self.written.insert(place.to_string(), path.clone());
        Ok(path)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        for path in self.written.values() {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir(&self.folder);
    }
}

/// Reads what `package` kept from shadow copies and writes a file for
/// each artifact under the folder `output`.
pub fn read(
    package: &Path,
    output: &Path,
    wanted: &Wanted,
    say: &mut dyn FnMut(&str),
) -> Result<Made, String> {
    let file =
        File::open(package).map_err(|e| format!("cannot open {}: {e}", package.display()))?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file))
        .map_err(|e| format!("{} is not a Forensickle package: {e}", package.display()))?;
    let registry = Registry::embedded().map_err(|e| e.to_string())?;
    read_from(&mut archive, &registry, output, wanted, say)
}

fn read_from<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    registry: &Registry,
    output: &Path,
    wanted: &Wanted,
    say: &mut dyn FnMut(&str),
) -> Result<Made, String> {
    let survey = survey_of(archive)?;
    for artifact in &wanted.artifacts {
        if forensickle_parsers::lookup(artifact, Platform::Windows).is_none() {
            return Err(format!("there is no Windows parser for '{artifact}'"));
        }
    }
    std::fs::create_dir_all(output)
        .map_err(|e| format!("cannot make {}: {e}", output.display()))?;
    let mut work = Work {
        folder: output.join(format!(".reading-{}", std::process::id())),
        written: HashMap::new(),
    };
    let mut made = Made::default();
    // The latest copy first.
    let mut order: Vec<u64> = survey.copies.keys().copied().collect();
    order.sort_by_key(|number| std::cmp::Reverse((survey.copies[number].0, *number)));

    let mut definitions: Vec<_> = registry.for_platform(Platform::Windows).collect();
    definitions.sort_by(|a, b| a.artifact_id.cmp(&b.artifact_id));
    for definition in definitions {
        let artifact = definition.artifact_id.as_str();
        if !wanted.artifacts.is_empty() && !wanted.artifacts.iter().any(|a| a == artifact) {
            continue;
        }
        let Some(parser) = forensickle_parsers::lookup(artifact, Platform::Windows) else {
            continue;
        };
        let Some(patterns) = definition
            .platform(Platform::Windows)
            .map(|config| &config.source_paths)
            .filter(|patterns| !patterns.is_empty())
        else {
            continue;
        };
        let reads = |path: &str| patterns.iter().any(|pattern| fits(pattern, path));
        // Only an artifact a kept file belongs to has anything to add.
        let any_kept = survey
            .copies
            .values()
            .any(|(_, files)| files.iter().any(|(path, held)| held.keep && reads(path)));
        if !any_kept {
            continue;
        }
        if LARGE.contains(&artifact) && !wanted.all && wanted.artifacts.is_empty() {
            made.left_out.push(artifact.to_string());
            continue;
        }

        let mut counts = Counts::default();
        let path = output.join(format!("{artifact}.jsonl"));
        let file =
            File::create(&path).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        let mut out = BufWriter::new(file);
        // What has been read already: the sets of files, and the entries.
        let mut read_already: HashSet<Vec<String>> = HashSet::new();
        let mut seen: HashSet<u128> = HashSet::new();

        // The artifact's files as they are on the volume, if kept.
        let mut now: Vec<(&str, &str)> = survey
            .from_volume
            .iter()
            .filter(|(path, _)| reads(path))
            .map(|(_, (written, place))| (written.as_str(), place.as_str()))
            .collect();
        now.sort();
        let on_volume = if now.is_empty() {
            None
        } else {
            let mut sources = Vec::new();
            for (original, place) in &now {
                sources.push(SourceFile::new(*original, work.file(archive, place)?));
            }
            let mut found = HashSet::new();
            forensickle_parsers::notes::take();
            let read = parser.parse_each(&sources, &mut |entry| {
                found.insert(told(&entry));
                Ok(())
            });
            forensickle_parsers::notes::take();
            match read {
                Ok(_) => {
                    read_already.insert(now.iter().map(|(_, place)| place.to_string()).collect());
                    counts.also_now = Some(0);
                    Some(found)
                }
                Err(e) => {
                    counts.errors.push(format!("the files on the volume: {e}"));
                    None
                }
            }
        };

        for number in &order {
            let (created, files) = &survey.copies[number];
            let mut paths: Vec<&Held> = files
                .iter()
                .filter(|(path, _)| reads(path))
                .map(|(_, held)| held)
                .collect();
            paths.sort_by(|a, b| a.path.cmp(&b.path));
            let mut places: Vec<(&str, &str)> = Vec::new();
            let mut from_copy = false;
            for held in paths {
                match survey.place(*number, &held.path.to_lowercase()) {
                    Some((place, is_now)) => {
                        from_copy |= !is_now;
                        // The path as the volume's own file spells it, where
                        // that file is in the package: an entry names the
                        // file it is from, and the same entry from a copy
                        // must not look different for the path's letter case.
                        let spelled = survey
                            .from_volume
                            .get(&held.path.to_lowercase())
                            .map_or(held.path.as_str(), |(written, _)| written.as_str());
                        places.push((spelled, place));
                    }
                    None => made.not_in_package += 1,
                }
            }
            let set: Vec<String> = places.iter().map(|(_, place)| place.to_string()).collect();
            // Nothing of this copy's own, or all of it read before.
            if !from_copy || !read_already.insert(set) {
                continue;
            }
            let mut sources = Vec::new();
            for (original, place) in &places {
                sources.push(SourceFile::new(*original, work.file(archive, place)?));
            }
            let mut failed = None;
            forensickle_parsers::notes::take();
            let read = parser.parse_each(&sources, &mut |mut entry| {
                let mark = told(&entry);
                if !seen.insert(mark) {
                    return Ok(());
                }
                let also_now = on_volume.as_ref().map(|now| now.contains(&mark));
                if also_now == Some(true) {
                    counts.also_now = counts.also_now.map(|count| count + 1);
                    if !wanted.all {
                        return Ok(());
                    }
                }
                if let Some(object) = entry.as_object_mut() {
                    object.insert("shadow_copy".into(), Value::from(*number));
                    object.insert("shadow_copy_created".into(), Value::from(*created));
                    object.insert("also_now".into(), Value::from(also_now));
                }
                let written = serde_json::to_writer(&mut out, &entry)
                    .map_err(std::io::Error::other)
                    .and_then(|()| out.write_all(b"\n"));
                if let Err(e) = written {
                    failed = Some(e.to_string());
                    return Err(forensickle_parsers::ParseError::Malformed(e.to_string()));
                }
                counts.written += 1;
                Ok(())
            });
            forensickle_parsers::notes::take();
            if let Some(e) = failed {
                return Err(format!("cannot write {}: {e}", path.display()));
            }
            match read {
                Ok(_) => counts.copies += 1,
                Err(e) => counts.errors.push(format!("copy {number}: {e}")),
            }
        }
        out.flush()
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        drop(out);
        say(&format!(
            "{artifact}: {} entries from {} copies{}",
            counts.written,
            counts.copies,
            match counts.also_now {
                Some(count) if wanted.all => format!(", {count} of them on the volume too"),
                Some(count) => format!(", and {count} left out as on the volume too"),
                None => String::new(),
            }
        ));
        made.by_artifact.insert(artifact.to_string(), counts);
    }
    Ok(made)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    #[test]
    fn a_pattern_names_a_path_whatever_its_case_or_its_drive() {
        let hive = r"%SYSTEMROOT%\System32\config\SOFTWARE";
        assert!(fits(hive, r"C:\Windows\System32\config\SOFTWARE"));
        assert!(fits(hive, r"d:\windows\system32\CONFIG\software"));
        assert!(!fits(hive, r"C:\Windows\System32\config\SOFTWARE.LOG1"));
        assert!(fits(
            r"%USERPROFILE%\NTUSER.DAT",
            r"C:\Users\ada\NTUSER.DAT"
        ));
        assert!(!fits(
            r"%USERPROFILE%\NTUSER.DAT",
            r"C:\Users\ada\x\NTUSER.DAT"
        ));
        assert!(fits(
            r"%SYSTEMROOT%\Prefetch\*.pf",
            r"C:\Windows\Prefetch\A.EXE-1.pf"
        ));
        assert!(fits(
            r"~\Documents\**\*.txt",
            r"C:\Users\ada\Documents\a\b\c.txt"
        ));
        assert!(fits(
            r"~\Documents\**\*.txt",
            r"C:\Users\ada\Documents\c.txt"
        ));
        // A folder this does not know the place of names nothing.
        assert!(!fits(r"%NOWHERE%\a", r"C:\a"));
    }

    const HOSTS: &str = r"C:\Windows\System32\drivers\etc\hosts";

    fn copy_path(number: u64) -> String {
        format!(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy{number}\Windows\System32\drivers\etc\hosts"
        )
    }

    /// A package: the survey's entries, the files kept from copies by
    /// copy number, and the file as it is on the volume if kept.
    fn package(
        held: &[(u64, &str, Option<u64>)],
        kept: &[(u64, &str)],
        now: Option<&str>,
    ) -> zip::ZipArchive<Cursor<Vec<u8>>> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let mut put = |name: &str, text: &str| {
            writer
                .start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(text.as_bytes()).unwrap();
        };
        let entries: Vec<Value> = held
            .iter()
            .map(|(number, state, same_as)| {
                json!({
                    "copy_number": number,
                    "copy_created": 1_000 * number,
                    "path": HOSTS,
                    "shadow_path": copy_path(*number),
                    "state": state,
                    "same_as_copy": same_as,
                    "keep": kept.iter().any(|(kept, _)| kept == number),
                })
            })
            .collect();
        let sources: Vec<Value> = kept
            .iter()
            .map(|(number, _)| {
                json!({
                    "original_path": copy_path(*number),
                    "package_path": format!("sources/copy{number}/hosts"),
                })
            })
            .collect();
        put(
            "results/shadow_copy_files.json",
            &json!({"entries": entries, "source_files": sources}).to_string(),
        );
        for (number, text) in kept {
            put(&format!("sources/copy{number}/hosts"), text);
        }
        if let Some(text) = now {
            put(
                "results/hosts_file.json",
                &json!({
                    "entries": [],
                    // Spelled as the collector spells the Windows folder,
                    // which is not how a shadow copy's path spells it.
                    "source_files": [{
                        "original_path": HOSTS.replace("Windows", "WINDOWS"),
                        "package_path": "sources/now/hosts",
                    }],
                })
                .to_string(),
            );
            put("sources/now/hosts", text);
        }
        drop(put);
        zip::ZipArchive::new(writer.finish().unwrap()).unwrap()
    }

    fn output(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fs-shadow-{}-{name}", std::process::id()))
    }

    fn lines(folder: &Path, artifact: &str) -> Vec<Value> {
        std::fs::read_to_string(folder.join(format!("{artifact}.jsonl")))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn an_entry_is_written_once_from_the_latest_copy_that_holds_it() {
        // Copy 3 is as the volume is now. Copy 2 had a line more. Copy 1
        // was as copy 2.
        let mut archive = package(
            &[
                (3, "same as the file now", None),
                (2, "differs from the file now", None),
                (1, "same as in a later copy", Some(2)),
            ],
            &[(2, "192.0.2.1 here.example\n192.0.2.7 gone.example\n")],
            Some("192.0.2.1 here.example\n"),
        );
        let registry = Registry::embedded().unwrap();
        let folder = output("once");
        let made = read_from(
            &mut archive,
            &registry,
            &folder,
            &Wanted::default(),
            &mut |_| {},
        )
        .unwrap();
        let counts = &made.by_artifact["hosts_file"];
        assert_eq!(counts.errors, Vec::<String>::new());
        // Only copy 2 has files of its own to read.
        assert_eq!(counts.copies, 1);
        assert_eq!(counts.also_now, Some(1));
        assert_eq!(counts.written, 1);
        let written = lines(&folder, "hosts_file");
        assert_eq!(written.len(), 1);
        assert_eq!(written[0]["shadow_copy"], 2);
        assert_eq!(written[0]["shadow_copy_created"], 2_000);
        assert_eq!(written[0]["also_now"], false);
        assert!(written[0].to_string().contains("gone.example"));

        // Asked for everything, the entry on the volume too is written.
        let wanted = Wanted {
            all: true,
            ..Wanted::default()
        };
        read_from(&mut archive, &registry, &folder, &wanted, &mut |_| {}).unwrap();
        let written = lines(&folder, "hosts_file");
        assert_eq!(written.len(), 2);
        assert!(written.iter().any(|entry| entry["also_now"] == true));
        // Nothing is left behind of the files written out to be read.
        let left: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["hosts_file.jsonl"]);
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_package_without_the_volumes_files_cannot_say_what_is_new() {
        let mut archive = package(
            &[
                (2, "differs from the file now", None),
                (1, "differs from the file now", None),
            ],
            &[
                (2, "192.0.2.1 here.example\n"),
                (1, "192.0.2.1 here.example\n192.0.2.7 gone.example\n"),
            ],
            None,
        );
        let registry = Registry::embedded().unwrap();
        let folder = output("unknown");
        let made = read_from(
            &mut archive,
            &registry,
            &folder,
            &Wanted::default(),
            &mut |_| {},
        )
        .unwrap();
        let counts = &made.by_artifact["hosts_file"];
        assert_eq!(counts.copies, 2);
        assert_eq!(counts.also_now, None);
        // The line both copies have is written once, from the later.
        let written = lines(&folder, "hosts_file");
        let told: Vec<(u64, bool)> = written
            .iter()
            .map(|entry| {
                (
                    entry["shadow_copy"].as_u64().unwrap(),
                    entry.to_string().contains("gone.example"),
                )
            })
            .collect();
        assert_eq!(told, [(2, false), (1, true)]);
        assert!(written.iter().all(|entry| entry["also_now"].is_null()));
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_package_without_the_survey_says_so() {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file("manifest.json", zip::write::SimpleFileOptions::default())
            .unwrap();
        let mut archive = zip::ZipArchive::new(writer.finish().unwrap()).unwrap();
        let registry = Registry::embedded().unwrap();
        let error = read_from(
            &mut archive,
            &registry,
            &output("none"),
            &Wanted::default(),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(error.contains("shadow_copy_files"), "{error}");
    }
}
