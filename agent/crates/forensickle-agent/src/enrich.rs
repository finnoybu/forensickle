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
use forensickle_parsers::OnDisk;
use serde_json::{json, Value};

/// A SHA-1 Windows records for a file covers only its start once the file
/// is larger than about 31 MiB, so it is compared for smaller files only.
const HASHED_WHOLE_BELOW: u64 = 31_000_000;

/// What was found at one path.
#[derive(Clone)]
struct Found {
    size: u64,
    modified: Option<i64>,
    hashes: Option<hash::FileHashes>,
}

/// Fills the `on_disk_*` fields of every entry that names a path, and the
/// `package_install_*` fields of every entry that names a packaged app.
/// Each distinct path is looked at once. Returns notes for the manifest.
pub fn apply(entries: &mut [Value], spec: &OnDisk) -> Vec<String> {
    let stores = spec.packages.then(Stores::here).flatten();
    apply_with(entries, spec, stores.as_ref())
}

fn apply_with(entries: &mut [Value], spec: &OnDisk, stores: Option<&Stores>) -> Vec<String> {
    let mut seen: HashMap<String, Option<Found>> = HashMap::new();
    let mut packages: HashMap<String, Installed> = HashMap::new();
    let (mut found_count, mut unreadable) = (0u32, 0u32);
    for entry in entries.iter_mut() {
        let Some(path) = entry.get(spec.path).and_then(Value::as_str) else {
            continue;
        };
        // Windows sometimes records a path with the prefix that switches off
        // its own path handling. It names the same file.
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        // An ordinary path on a drive, or a packaged app. Anything else
        // Windows wrote in the path's place is not a file to look for.
        let (target, package) = if is_drive_path(path) {
            (Some(PathBuf::from(path)), None)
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
        let found = target.as_ref().and_then(|target| {
            seen.entry(target.display().to_string().to_lowercase())
                .or_insert_with(|| look(target))
                .clone()
        });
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
                object.insert("on_disk_found".into(), json!(false));
            }
            Some(found) => {
                found_count += 1;
                unreadable += found.hashes.is_none() as u32;
                // What the cache recorded about a packaged app is not about
                // its manifest, so there is nothing to compare.
                let unchanged = if packaged {
                    None
                } else {
                    unchanged(object, spec, &found)
                };
                object.insert("on_disk_found".into(), json!(true));
                object.insert("on_disk_size".into(), json!(found.size));
                object.insert("on_disk_modified".into(), json!(found.modified));
                let hashes = found.hashes.as_ref();
                object.insert("on_disk_md5".into(), json!(hashes.map(|h| &h.md5)));
                object.insert("on_disk_sha1".into(), json!(hashes.map(|h| &h.sha1)));
                object.insert("on_disk_sha256".into(), json!(hashes.map(|h| &h.sha256)));
                object.insert("on_disk_unchanged".into(), json!(unchanged));
            }
        }
    }
    let mut notes = Vec::new();
    if !seen.is_empty() {
        notes.push(format!(
            "{} distinct paths named by the entries were looked up on this machine; a file was \
             found at {}. The on_disk fields describe those files as they are now, which is not \
             necessarily as they were when the entry was recorded",
            seen.len(),
            seen.values().filter(|f| f.is_some()).count(),
        ));
    }
    if unreadable > 0 {
        notes.push(format!(
            "{unreadable} of the {found_count} entries whose file was found could not have it \
             hashed (in use or access denied)"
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
            notes.push(format!(
                "{} could not be listed ({reason}), so package_installed_versions is empty \
                 for every entry",
                stores
                    .map(|s| s.apps.display().to_string())
                    .unwrap_or_default(),
            ));
        }
    }
    notes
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
                let manifest = std::fs::read_to_string(folder.join(MANIFEST)).ok()?;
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

/// What is at `path` now, or `None` if no file is there.
fn look(path: &Path) -> Option<Found> {
    let metadata = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
    Some(Found {
        size: metadata.len(),
        modified: metadata.modified().ok().map(time::epoch_ms),
        // Found but not readable is still found.
        hashes: hash::hash_file_all(path).ok(),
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
    if let Some(size) = recorded(spec.size).and_then(Value::as_u64) {
        check(found.size == size);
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
            modified: Some(1_000),
            hashes: hash::hash_reader_all(&b"abc"[..]).ok(),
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
        let notes = apply(&mut entries, &SPEC);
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
        assert!(notes[0].starts_with("2 distinct paths"), "{notes:?}");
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
        apply_with(&mut entries, &SPEC, Some(&stores));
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
        let notes = apply_with(&mut entries, &SPEC, Some(&stores));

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
        let notes = apply_with(&mut entries, &SPEC, Some(&unlisted));
        assert_eq!(entries[0]["package_installed"], true);
        assert_eq!(entries[0]["package_installed_versions"], Value::Null);
        assert!(notes
            .iter()
            .any(|n| n.contains("could not be listed (access denied)")));

        // Parsed away from the endpoint, nobody looks.
        let mut entries = vec![packaged("2.0.0.0", "x64")];
        apply_with(&mut entries, &SPEC, None);
        assert_eq!(entries[0]["package_installed"], Value::Null);
        assert_eq!(entries[0]["on_disk_found"], Value::Null);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
