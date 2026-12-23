//! A package, written out as files.
//!
//! Inside a package each source is under its own name in a folder named
//! for the folder it was in (see `layout`), which keeps every name short.
//! Extracting puts each source back at the path it had on the endpoint,
//! under `sources/` in the folder asked for (`C:\Windows\x` is
//! `sources/C/Windows/x`), so that a tool which expects the original
//! layout can be pointed at it. Everything else in the package is written
//! beside it under the name it has there.
//!
//! Each source is hashed as it is written and the hash compared with the
//! one the manifest records for it. One that differs is still written,
//! and is named in what `extract` returns: the caller reports it and the
//! command fails.
//!
//! Each source is then given the times the manifest records for it on the
//! endpoint: when it was last modified and last accessed and, on Windows,
//! when it was created. A tool pointed at the extracted folder that shows
//! file times then shows the endpoint's, and not the moment of
//! extracting. The time a file's record last changed cannot be set by a
//! program and is left as the file system gives it; the manifest has it.
//! A time the manifest does not have is left as it is. A file whose times
//! cannot be set is still written, and is said.
//!
//! A path on an endpoint can be longer than Windows takes by default.
//! The folder extracted to is made a full path first, which on Windows is
//! in the form that has no such limit, and each part of a source's path is
//! added to it one at a time.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};

use forensickle_core::hash;
use serde_json::Value;

use crate::layout;

/// What was written.
#[derive(Debug, Default)]
pub struct Extracted {
    /// The sources written, and how many bytes they came to.
    pub sources: u64,
    pub source_bytes: u64,
    /// Everything else: the manifest, the log, the report, the results.
    pub others: u64,
    /// Sources given the times the manifest records for them.
    pub timed: u64,
    /// Sources whose hash, as written, is not the one the manifest
    /// records: where each was written, with both hashes.
    pub differing: Vec<String>,
    /// Anything else to be told: a file in the package the manifest does
    /// not list, a source put to one side because another had its place.
    pub notes: Vec<String>,
}

/// What the manifest says of one kept file.
struct Listed {
    original_path: String,
    sha256: String,
    /// The times it had on the endpoint, in UTC epoch milliseconds.
    modified: Option<i64>,
    accessed: Option<i64>,
    /// Set on Windows only: elsewhere a program cannot set it.
    #[cfg_attr(not(windows), allow(dead_code))]
    created: Option<i64>,
}

fn system_time(epoch_ms: i64) -> std::time::SystemTime {
    let span = std::time::Duration::from_millis(epoch_ms.unsigned_abs());
    if epoch_ms >= 0 {
        std::time::UNIX_EPOCH + span
    } else {
        std::time::UNIX_EPOCH - span
    }
}

/// Gives a file just written the times its source had. Whether any was
/// set: none is where the manifest has none.
fn set_times(file: &File, source: &Listed) -> std::io::Result<bool> {
    let mut times = std::fs::FileTimes::new();
    let mut any = false;
    if let Some(modified) = source.modified {
        times = times.set_modified(system_time(modified));
        any = true;
    }
    if let Some(accessed) = source.accessed {
        times = times.set_accessed(system_time(accessed));
        any = true;
    }
    #[cfg(windows)]
    if let Some(created) = source.created {
        use std::os::windows::fs::FileTimesExt;
        times = times.set_created(system_time(created));
        any = true;
    }
    if any {
        file.set_times(times)?;
    }
    Ok(any)
}

/// Where a kept file goes when extracted. One at `sources/...` goes to
/// the path it had on the endpoint. A second reading of a file, kept to
/// one side under `sources_reread/<artifact>/`, goes to the same path
/// under that folder, with the number the package gave it if it has one.
fn restored(package_path: &str, original_path: &str) -> String {
    let original = layout::original(original_path);
    let Some(rest) = package_path.strip_prefix("sources_reread/") else {
        return original;
    };
    let artifact = rest.split('/').next().unwrap_or_default();
    let at = original.strip_prefix("sources/").unwrap_or(&original);
    // A third reading and later ones end in `.2`, `.3`, ...
    let own_name = at.rsplit('/').next().unwrap_or_default();
    let stored_name = package_path.rsplit('/').next().unwrap_or_default();
    let number = stored_name
        .strip_prefix(own_name)
        .filter(|rest| {
            rest.strip_prefix('.')
                .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        })
        .unwrap_or_default();
    format!("sources_reread/{artifact}/{at}{number}")
}

/// `to` with the parts of `entry` added one at a time. `entry` is a path
/// inside a package or one made by `layout`, with `/` between its parts;
/// a part that could climb out of `to` is replaced.
fn under(to: &Path, entry: &str) -> PathBuf {
    let mut path = to.to_path_buf();
    for part in entry.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => path.push("_"),
            part => path.push(part.replace(':', "_")),
        }
    }
    path
}

/// Writes the package at `package` out under `to`, which must not exist
/// or must be empty. `say` is told how far it has got.
pub fn extract(package: &Path, to: &Path, say: &mut dyn FnMut(&str)) -> Result<Extracted, String> {
    let file =
        File::open(package).map_err(|e| format!("cannot open {}: {e}", package.display()))?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file))
        .map_err(|e| format!("{} is not a Forensickle package: {e}", package.display()))?;
    let manifest: Value = {
        let entry = archive
            .by_name("manifest.json")
            .map_err(|e| format!("{} is not a Forensickle package: {e}", package.display()))?;
        serde_json::from_reader(BufReader::new(entry))
            .map_err(|e| format!("{}: its manifest cannot be read: {e}", package.display()))?
    };
    let Some(artifacts) = manifest.get("artifacts").and_then(Value::as_object) else {
        return Err(format!(
            "{} is not a Forensickle package: its manifest lists no artifacts",
            package.display()
        ));
    };

    // Each kept file, by where it is in the package. Two artifacts that
    // read the same file name the same place.
    let mut listed: HashMap<String, Listed> = HashMap::new();
    for outcome in artifacts.values() {
        for source in outcome["source_files"].as_array().into_iter().flatten() {
            let (Some(package_path), Some(original_path)) = (
                source["package_path"].as_str(),
                source["original_path"].as_str(),
            ) else {
                continue;
            };
            listed
                .entry(package_path.to_string())
                .or_insert_with(|| Listed {
                    original_path: original_path.to_string(),
                    sha256: source["sha256"].as_str().unwrap_or_default().to_string(),
                    modified: source["modified"].as_i64(),
                    accessed: source["accessed"].as_i64(),
                    created: source["created"].as_i64(),
                });
        }
    }

    match std::fs::read_dir(to) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err(format!(
                    "{} is not empty: extract to a folder that is empty or not yet there",
                    to.display()
                ));
            }
        }
        Err(_) => {
            std::fs::create_dir_all(to).map_err(|e| format!("cannot make {}: {e}", to.display()))?
        }
    }
    // The full path: on Windows, in the form that takes a path of any
    // length.
    let to = std::fs::canonicalize(to).map_err(|e| format!("{}: {e}", to.display()))?;

    let mut done = Extracted::default();
    // Places given out, in small letters: a file system that takes no
    // notice of case must not be handed two names it reads as one.
    let mut given: HashSet<String> = HashSet::new();
    // Every name the package holds.
    let mut held: HashSet<String> = HashSet::new();
    let total = archive.len();
    for index in 0..total {
        let mut entry = archive
            .by_index(index)
            .map_err(|e| format!("{}: entry {index}: {e}", package.display()))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry
            .name()
            .map_err(|e| format!("{}: entry {index}: {e}", package.display()))?
            .into_owned();
        held.insert(name.clone());
        let source = listed.get(&name);
        let is_source = name.starts_with("sources/") || name.starts_with("sources_reread/");
        let mut place = match source {
            Some(source) => restored(&name, &source.original_path),
            // Not something the manifest lists as kept: it is written,
            // apart from the sources, and said.
            None if is_source => {
                done.notes.push(format!(
                    "{name} is in the package and not in its manifest: written under unlisted/"
                ));
                format!("unlisted/{name}")
            }
            None => name.clone(),
        };
        if !given.insert(place.to_lowercase()) {
            let mut number = 2;
            while !given.insert(format!("{place}.{number}").to_lowercase()) {
                number += 1;
            }
            let aside = format!("{place}.{number}");
            done.notes.push(format!(
                "{name}: {place} was already written, so this is {aside}"
            ));
            place = aside;
        }
        let path = under(&to, &place);
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)
                .map_err(|e| format!("cannot make {}: {e}", folder.display()))?;
        }
        // Never over a file that is already there.
        let out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        let mut out = BufWriter::new(out);
        let (sha256, size) =
            hash::copy_and_hash(&mut entry, &mut out).map_err(|e| format!("{name}: {e}"))?;
        let out = out
            .into_inner()
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        match source {
            Some(source) => {
                done.sources += 1;
                done.source_bytes += size;
                // Last, once nothing more is written to it: writing is
                // what sets a file's times.
                match set_times(&out, source) {
                    Ok(true) => done.timed += 1,
                    Ok(false) => {}
                    Err(e) => done.notes.push(format!(
                        "{place}: written, but its times could not be set ({e})"
                    )),
                }
                if !source.sha256.eq_ignore_ascii_case(&sha256) {
                    done.differing.push(format!(
                        "{place}: written with SHA-256 {sha256}, and the manifest records {}",
                        source.sha256
                    ));
                }
            }
            None => done.others += 1,
        }
        if (index + 1) % 1000 == 0 {
            say(&format!("{} of {total} files written", index + 1));
        }
    }
    // What the manifest says was kept and the package does not hold.
    let mut missing: Vec<&String> = listed
        .keys()
        .filter(|path| !held.contains(path.as_str()))
        .collect();
    missing.sort();
    for path in missing {
        done.differing.push(format!(
            "{path}: the manifest says it was kept, and it is not in the package"
        ));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_source_is_given_the_times_it_had_on_the_endpoint() {
        let dir = scratch("times");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("made_up.zip");
        // 2021-03-04 05:06:07.089 UTC, and a day and two days before.
        let modified = 1_614_834_367_089i64;
        let (accessed, created) = (modified - 86_400_000, modified - 2 * 86_400_000);
        let manifest = serde_json::json!({"artifacts": {"made_up": {"source_files": [
            {"original_path": r"C:\made-up\timed.txt", "package_path": "sources/00/timed.txt",
             "preserved": true, "sha256": sha(b"timed"),
             "modified": modified, "accessed": accessed, "created": created},
            {"original_path": r"C:\made-up\untimed.txt", "package_path": "sources/00/untimed.txt",
             "preserved": true, "sha256": sha(b"untimed"),
             "modified": null, "accessed": null, "created": null},
        ]}}});
        let mut zip = zip::ZipWriter::new(File::create(&path).unwrap());
        for (name, bytes) in [
            ("manifest.json", manifest.to_string().into_bytes()),
            ("sources/00/timed.txt", b"timed".to_vec()),
            ("sources/00/untimed.txt", b"untimed".to_vec()),
        ] {
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(&bytes).unwrap();
        }
        zip.finish().unwrap();

        let began = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
        let to = dir.join("out");
        let done = extract(&path, &to, &mut |_| {}).unwrap();
        assert!(done.differing.is_empty(), "{:?}", done.differing);
        assert!(done.notes.is_empty(), "{:?}", done.notes);
        assert_eq!((done.sources, done.timed), (2, 1));
        let to = std::fs::canonicalize(&to).unwrap();
        let timed = std::fs::metadata(under(&to, "sources/C/made-up/timed.txt")).unwrap();
        assert_eq!(timed.modified().unwrap(), system_time(modified));
        assert_eq!(timed.accessed().unwrap(), system_time(accessed));
        #[cfg(windows)]
        assert_eq!(timed.created().unwrap(), system_time(created));
        // Its bytes are still what the manifest says.
        assert_eq!(
            std::fs::read(under(&to, "sources/C/made-up/timed.txt")).unwrap(),
            b"timed"
        );
        // With no time recorded, the file keeps the time it was written.
        let untimed = std::fs::metadata(under(&to, "sources/C/made-up/untimed.txt")).unwrap();
        assert!(untimed.modified().unwrap() >= began);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    use zip::write::SimpleFileOptions;

    fn sha(bytes: &[u8]) -> String {
        hash::hash_reader(bytes).unwrap().0
    }

    /// A package with made-up contents: `files` are `(package path,
    /// original path, bytes, the hash the manifest is to record)`.
    fn package(dir: &Path, files: &[(&str, &str, &[u8], Option<&str>)], extra: &[&str]) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join("made_up.zip");
        let mut zip = zip::ZipWriter::new(File::create(&path).unwrap());
        let records: Vec<Value> = files
            .iter()
            .map(|(package_path, original_path, bytes, recorded)| {
                serde_json::json!({
                    "original_path": original_path,
                    "package_path": package_path,
                    "preserved": true,
                    "sha256": recorded.map(str::to_string).unwrap_or_else(|| sha(bytes)),
                })
            })
            .collect();
        let manifest = serde_json::json!({
            "artifacts": { "made_up": { "source_files": records } }
        });
        zip.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(manifest.to_string().as_bytes()).unwrap();
        zip.start_file("results/made_up.json", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"{}").unwrap();
        for (package_path, _, bytes, _) in files {
            zip.start_file(*package_path, SimpleFileOptions::default())
                .unwrap();
            zip.write_all(bytes).unwrap();
        }
        for name in extra {
            zip.start_file(*name, SimpleFileOptions::default()).unwrap();
            zip.write_all(b"x").unwrap();
        }
        zip.finish().unwrap();
        path
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "forensickle-extract-{name}-{}",
            forensickle_core::guid::new_guid(forensickle_core::time::epoch_ms_now()).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn every_source_goes_back_where_it_was_and_is_checked() {
        let dir = scratch("back");
        // A folder deep enough that the path is far past 260 characters.
        let deep = format!(r"C:\Users\ada\{}", ["a-made-up-folder-name"; 20].join(r"\"));
        let long = format!(r"{deep}\session.jsonl");
        let package = package(
            &dir,
            &[
                (
                    "sources/0123456789abcdef/SAM",
                    r"C:\Windows\System32\config\SAM",
                    b"hive",
                    None,
                ),
                (
                    "sources/0123456789abcdef/SAM.LOG1",
                    r"C:\Windows\System32\config\SAM.LOG1",
                    b"log",
                    None,
                ),
                (
                    "sources/fedcba9876543210/session.jsonl",
                    &long,
                    b"said",
                    None,
                ),
                (
                    "sources_reread/made_up/0123456789abcdef/SAM",
                    r"C:\Windows\System32\config\SAM",
                    b"hive later",
                    None,
                ),
                (
                    "sources_reread/made_up/0123456789abcdef/SAM.2",
                    r"C:\Windows\System32\config\SAM",
                    b"hive later still",
                    None,
                ),
            ],
            &[],
        );
        let to = dir.join("out");
        let done = extract(&package, &to, &mut |_| {}).unwrap();
        assert_eq!(done.sources, 5);
        assert_eq!(done.others, 2);
        assert!(done.differing.is_empty(), "{:?}", done.differing);
        assert!(done.notes.is_empty(), "{:?}", done.notes);
        let to = std::fs::canonicalize(&to).unwrap();
        let read = |entry: &str| std::fs::read(under(&to, entry)).unwrap();
        assert_eq!(read("sources/C/Windows/System32/config/SAM"), b"hive");
        assert_eq!(read("sources/C/Windows/System32/config/SAM.LOG1"), b"log");
        assert_eq!(read(&layout::original(&long)), b"said");
        assert!(layout::original(&long).len() > 400);
        assert_eq!(
            read("sources_reread/made_up/C/Windows/System32/config/SAM"),
            b"hive later"
        );
        assert_eq!(
            read("sources_reread/made_up/C/Windows/System32/config/SAM.2"),
            b"hive later still"
        );
        assert_eq!(read("manifest.json")[0], b'{');
        assert_eq!(read("results/made_up.json"), b"{}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_does_not_agree_with_the_manifest_is_said() {
        let dir = scratch("differs");
        let wrong = "00".repeat(32);
        let package = package(
            &dir,
            &[
                (
                    "sources/0123456789abcdef/hosts",
                    "/etc/hosts",
                    b"changed",
                    Some(wrong.as_str()),
                ),
                (
                    "sources/0123456789abcdef/passwd",
                    "/etc/passwd",
                    b"same",
                    None,
                ),
            ],
            &["sources/0123456789abcdef/stray", "sources/../climbs"],
        );
        let to = dir.join("out");
        let done = extract(&package, &to, &mut |_| {}).unwrap();
        assert_eq!(done.sources, 2);
        assert_eq!(done.differing.len(), 1);
        assert!(done.differing[0].starts_with("sources/etc/hosts: written with SHA-256"));
        // What the manifest does not list is written apart, and nothing
        // is written outside the folder asked for.
        assert_eq!(done.notes.len(), 2);
        let to = std::fs::canonicalize(&to).unwrap();
        assert!(under(&to, "unlisted/sources/0123456789abcdef/stray").is_file());
        assert!(under(&to, "unlisted/sources/_/climbs").is_file());
        assert!(!dir.join("climbs").exists());

        // A folder with something in it is left alone.
        let refused = extract(&package, &to, &mut |_| {}).unwrap_err();
        assert!(refused.contains("is not empty"), "{refused}");
        // And a file that is not a package is refused.
        std::fs::write(dir.join("not.zip"), b"not a zip").unwrap();
        assert!(extract(&dir.join("not.zip"), &dir.join("other"), &mut |_| {}).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_the_manifest_lists_and_the_package_lacks_is_said() {
        let dir = scratch("lacks");
        let package = package(
            &dir,
            &[("sources/0123456789abcdef/hosts", "/etc/hosts", b"x", None)],
            &[],
        );
        // The same manifest, in a package without the file.
        let bare = dir.join("bare.zip");
        let mut from = zip::ZipArchive::new(File::open(&package).unwrap()).unwrap();
        let mut zip = zip::ZipWriter::new(File::create(&bare).unwrap());
        zip.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        std::io::copy(&mut from.by_name("manifest.json").unwrap(), &mut zip).unwrap();
        zip.finish().unwrap();
        let done = extract(&bare, &dir.join("out"), &mut |_| {}).unwrap();
        assert_eq!(done.sources, 0);
        assert_eq!(done.differing.len(), 1);
        assert!(done.differing[0].contains("not in the package"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
