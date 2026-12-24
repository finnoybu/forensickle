//! `package_file_changes`: each file a package put in place whose
//! content is no longer what the package recorded, or which is gone, as
//! `debsums` and `rpm -V` find them.
//!
//! - dpkg: each file of each package's `md5sums` list in
//!   `/var/lib/dpkg/info`, and each settings file of the `Conffiles` of
//!   `/var/lib/dpkg/status`, hashed with MD5. A file another package has
//!   diverted (`dpkg-divert`) is checked where it was moved to.
//! - RPM: each regular file the packages in its database record as
//!   installed, hashed with the package's own algorithm (SHA-256 on
//!   current systems). Files RPM left out (documentation not installed,
//!   another architecture's), `%ghost` files and those another package
//!   replaced are passed over, as `rpm -V` passes them over, and so are
//!   files whose package says their content is not to be checked
//!   (`%verify(not md5)`, as for `/etc/passwd`).
//!
//! Only the files that differ or are gone are given: a machine has
//! hundreds of thousands that match.
//!
//!   manager             `dpkg` or `rpm`
//!   package             the package, with its version for RPM
//!   path
//!   status              `changed`, `missing`, `link` (the package put a
//!                       file there and there is now a link, not
//!                       followed), `not_a_file` (a folder or the like is
//!                       there now), or `unreadable` (could not be read
//!                       to be hashed)
//!   link_target         where such a link points
//!   config_file         true for a settings file, which is expected to
//!                       be changed
//!   documentation       true for a file RPM marks as documentation
//!   algorithm           `md5`, `sha256` and the like
//!   expected, actual    the digest recorded, and the file's now
//!   size, modified, changed
//!                       of the file now: bytes, and UTC epoch ms
//!   error               why a file could not be read

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "manager",
    "package",
    "path",
    "status",
    "link_target",
    "config_file",
    "documentation",
    "algorithm",
    "expected",
    "actual",
    "size",
    "modified",
    "changed",
    "error",
];

/// A file to check.
#[derive(Debug, Clone)]
struct Check {
    manager: &'static str,
    package: String,
    path: String,
    algorithm: &'static str,
    expected: String,
    config: bool,
    doc: bool,
}

/// dpkg's diversions: where each diverted path now is, unless the package
/// that diverted it is the one checking it.
pub(crate) fn diversions(text: &str) -> HashMap<String, (String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    lines
        .chunks_exact(3)
        .map(|three| {
            (
                three[0].to_string(),
                (three[1].to_string(), three[2].to_string()),
            )
        })
        .collect()
}

/// Where a package's copy of a file is: moved to where a diversion says,
/// unless the package is the one that made it (a local diversion, `:`,
/// moves every package's copy).
fn diverted(path: &str, package: &str, diversions: &HashMap<String, (String, String)>) -> String {
    match diversions.get(path) {
        Some((to, by)) if by != package => to.clone(),
        _ => path.to_string(),
    }
}

/// The checks for dpkg's packages, from the folder of its database.
fn dpkg_checks(root: &Path) -> Vec<Check> {
    let info = root.join("info");
    let diversions = std::fs::read_to_string(root.join("diversions"))
        .map(|text| diversions(&text))
        .unwrap_or_default();
    let mut checks = Vec::new();
    let mut lists: Vec<PathBuf> = std::fs::read_dir(&info)
        .map(|listing| listing.flatten().map(|item| item.path()).collect())
        .unwrap_or_default();
    lists.sort();
    for list in lists {
        let name = list.file_name().unwrap_or_default().to_string_lossy();
        let Some(package) = name.strip_suffix(".md5sums") else {
            continue;
        };
        let package = package.split(':').next().unwrap_or(package).to_string();
        let Ok(text) = std::fs::read_to_string(&list) else {
            continue;
        };
        for line in text.lines() {
            let Some((sum, path)) = line.split_once("  ") else {
                continue;
            };
            let path = format!("/{}", path.trim_start_matches('/'));
            checks.push(Check {
                manager: "dpkg",
                path: diverted(&path, &package, &diversions),
                package: package.clone(),
                algorithm: "md5",
                expected: sum.trim().to_lowercase(),
                config: false,
                doc: false,
            });
        }
    }
    // Settings files: in the status database, under each installed
    // package's `Conffiles`, ` /path sum`, with `obsolete` after one the
    // package no longer has.
    if let Ok(status) = std::fs::read_to_string(root.join("status")) {
        for stanza in status.split("\n\n") {
            let mut package = None;
            let mut installed = false;
            let mut in_conffiles = false;
            let mut files = Vec::new();
            for line in stanza.lines() {
                if let Some(rest) = line.strip_prefix("Package: ") {
                    package = Some(rest.trim().to_string());
                    in_conffiles = false;
                } else if let Some(rest) = line.strip_prefix("Status: ") {
                    installed = rest.trim().ends_with(" installed");
                    in_conffiles = false;
                } else if line.starts_with("Conffiles:") {
                    in_conffiles = true;
                } else if in_conffiles && line.starts_with(' ') {
                    let words: Vec<&str> = line.split_whitespace().collect();
                    if let [path, sum, ..] = words[..] {
                        if words.len() == 2 && sum.len() == 32 {
                            files.push((path.to_string(), sum.to_lowercase()));
                        }
                    }
                } else {
                    in_conffiles = false;
                }
            }
            if let (Some(package), true) = (package, installed) {
                for (path, sum) in files {
                    checks.push(Check {
                        manager: "dpkg",
                        path: diverted(&path, &package, &diversions),
                        package: package.clone(),
                        algorithm: "md5",
                        expected: sum,
                        config: true,
                        doc: false,
                    });
                }
            }
        }
    }
    checks
}

fn rpm_algorithm(number: u64) -> Option<&'static str> {
    Some(match number {
        1 => "md5",
        2 => "sha1",
        8 => "sha256",
        9 => "sha384",
        10 => "sha512",
        _ => return None,
    })
}

fn rpm_checks(database: &Path) -> Result<Vec<Check>, String> {
    let files = forensickle_parsers::rpm_packaged_files(database)?;
    Ok(files
        .into_iter()
        .filter(|file| {
            file.mode & 0o170000 == 0o100000 && !file.ghost && file.state == 0 && file.verify_digest
        })
        .filter(|file| !file.digest.is_empty())
        .filter_map(|file| {
            Some(Check {
                manager: "rpm",
                package: file.package,
                path: file.path,
                algorithm: rpm_algorithm(file.algorithm)?,
                expected: file.digest.to_lowercase(),
                config: file.config,
                doc: file.doc,
            })
        })
        .collect())
}

/// When a file was last written and when its record last changed, in
/// UTC epoch ms.
#[cfg(unix)]
fn times(about: &std::fs::Metadata) -> (Option<i64>, Option<i64>) {
    use std::os::unix::fs::MetadataExt;
    (
        Some(epoch_ms(about.mtime(), about.mtime_nsec())),
        Some(epoch_ms(about.ctime(), about.ctime_nsec())),
    )
}

#[cfg(not(unix))]
fn times(_: &std::fs::Metadata) -> (Option<i64>, Option<i64>) {
    (None, None)
}

fn epoch_ms(seconds: i64, nanoseconds: i64) -> i64 {
    seconds * 1000 + nanoseconds / 1_000_000
}

/// An entry for a file that is not as recorded; nothing for one that is.
fn check(item: &Check) -> Option<Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|f| (f.to_string(), Value::Null))
        .collect();
    let mut put = |name: &str, value: Value| {
        entry.insert(name.into(), value);
    };
    put("manager", json!(item.manager));
    put("package", json!(item.package));
    put("path", json!(item.path));
    put("config_file", json!(item.config));
    put("documentation", json!(item.doc));
    put("algorithm", json!(item.algorithm));
    put("expected", json!(item.expected));
    let path = Path::new(&item.path);
    match std::fs::symlink_metadata(path) {
        Ok(about) if about.file_type().is_symlink() => {
            put("status", json!("link"));
            let target = std::fs::read_link(path).map(|to| to.display().to_string());
            put("link_target", json!(target.ok()));
            return Some(Value::Object(entry));
        }
        Ok(about) if !about.is_file() => {
            put("status", json!("not_a_file"));
            return Some(Value::Object(entry));
        }
        _ => {}
    }
    let about = match std::fs::metadata(path) {
        Ok(about) => about,
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => {
            put("status", json!("missing"));
            return Some(Value::Object(entry));
        }
        Err(why) => {
            put("status", json!("unreadable"));
            put("error", json!(why.to_string()));
            return Some(Value::Object(entry));
        }
    };
    let actual = match forensickle_core::hash::file_digest(path, item.algorithm)? {
        Ok(actual) => actual,
        Err(why) => {
            put("status", json!("unreadable"));
            put("error", json!(why.to_string()));
            return Some(Value::Object(entry));
        }
    };
    if actual == item.expected {
        return None;
    }
    put("status", json!("changed"));
    put("actual", json!(actual));
    put("size", json!(about.len()));
    let (modified, changed) = times(&about);
    put("modified", json!(modified));
    put("changed", json!(changed));
    Some(Value::Object(entry))
}

/// Checks each file, on as many threads as the machine has, and gives
/// the entries in the order of the checks.
fn run(checks: &[Check]) -> Vec<Value> {
    let next = AtomicUsize::new(0);
    let found: Mutex<Vec<(usize, Value)>> = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let at = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = checks.get(at) else { break };
                if let Some(entry) = check(item) {
                    found.lock().unwrap().push((at, entry));
                }
            });
        }
    });
    let mut found = found.into_inner().unwrap();
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().map(|(_, entry)| entry).collect()
}

pub(crate) const RPM_DATABASES: [&str; 5] = [
    "/var/lib/rpm/rpmdb.sqlite",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/var/lib/rpm/Packages.db",
    "/usr/lib/sysimage/rpm/Packages.db",
    "/var/lib/rpm/Packages",
];

pub struct PackageFileChanges;

impl LiveCollector for PackageFileChanges {
    fn artifact_id(&self) -> &'static str {
        "package_file_changes"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut checks = Vec::new();
        let mut entries = Vec::new();
        let dpkg = Path::new("/var/lib/dpkg");
        if dpkg.join("status").exists() {
            checks.extend(dpkg_checks(dpkg));
        }
        // The first RPM database there is; `/var/lib/rpm` is often a link
        // to `/usr/lib/sysimage/rpm`.
        if let Some(database) = RPM_DATABASES.iter().map(Path::new).find(|p| p.exists()) {
            match rpm_checks(database) {
                Ok(found) => checks.extend(found),
                Err(why) => {
                    let mut entry: Map<String, Value> = FIELDS
                        .iter()
                        .map(|f| (f.to_string(), Value::Null))
                        .collect();
                    entry.insert("manager".into(), json!("rpm"));
                    entry.insert("path".into(), json!(database.display().to_string()));
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                }
            }
        }
        entries.extend(run(&checks));
        Ok(entries)
    }
}

// Unix only: the fixture writes package lists that name files by
// absolute Unix paths under the temp folder, which on Windows is a
// drive path that cannot be written that way.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn changed_and_missing_files_are_given_and_diversions_followed() {
        let root = std::env::temp_dir().join(format!("fs-dpkg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let files = root.join("files");
        std::fs::create_dir_all(root.join("db/info")).unwrap();
        std::fs::create_dir_all(&files).unwrap();
        // md5("hello\n") and md5("bye\n").
        let hello = "b1946ac92492d2347c6235b4d2611184";
        std::fs::write(files.join("same"), "hello\n").unwrap();
        std::fs::write(files.join("edited"), "changed\n").unwrap();
        std::fs::write(files.join("moved.distrib"), "hello\n").unwrap();
        std::fs::write(files.join("conf"), "local\n").unwrap();
        let f = files.display().to_string();
        let f = f.trim_start_matches('/');
        std::fs::write(
            root.join("db/info/lab:amd64.md5sums"),
            format!(
                "{hello}  {f}/same\n{hello}  {f}/edited\n{hello}  {f}/gone\n{hello}  {f}/moved\n"
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("db/diversions"),
            format!("/{f}/moved\n/{f}/moved.distrib\nother\n"),
        )
        .unwrap();
        std::fs::write(
            root.join("db/status"),
            format!(
                "Package: lab\nStatus: install ok installed\nConffiles:\n /{f}/conf {hello}\n /{f}/old {hello} obsolete\n\nPackage: removed\nStatus: deinstall ok config-files\nConffiles:\n /{f}/x {hello}\n"
            ),
        )
        .unwrap();
        let checks = dpkg_checks(&root.join("db"));
        assert_eq!(checks.len(), 5);
        let found = run(&checks);
        std::fs::remove_dir_all(&root).unwrap();
        forensickle_parsers::assert_declared_fields("package_file_changes", FIELDS, &found);
        let by = |end: &str| {
            found
                .iter()
                .find(|e| e["path"].as_str().unwrap().ends_with(end))
                .unwrap_or_else(|| panic!("{end} not found"))
                .clone()
        };
        assert_eq!(found.len(), 3);
        assert_eq!(by("/edited")["status"], "changed");
        assert_eq!(by("/edited")["package"], "lab");
        assert_eq!(by("/gone")["status"], "missing");
        assert_eq!(by("/conf")["config_file"], true);
        // md5("local\n").
        assert_eq!(by("/conf")["actual"], "5bff9cec94f5ab89567a1d0a24c1bfa9");
        // The diverted file is checked where it was moved to, and matches.
        assert!(found
            .iter()
            .all(|e| !e["path"].as_str().unwrap().contains("moved")));
    }
}
