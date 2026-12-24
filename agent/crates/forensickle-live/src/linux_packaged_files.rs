//! `package_files`: every file each installed package put in place, as
//! its package manager records it (osquery's `deb_package_files` and
//! `rpm_package_files`, `dpkg -L` and `rpm -ql`). Beside the file listing
//! it says which files no package owns, the usual way to find what was
//! added to the system's own folders by hand; and it says which package
//! a file came from.
//!
//! - dpkg: each package's `.list` in `/var/lib/dpkg/info`, with the MD5
//!   its `.md5sums` records, settings files from the `Conffiles` of
//!   `/var/lib/dpkg/status`, and where `dpkg-divert` moved a file.
//! - RPM: each file the packages in its database record, with its kind,
//!   permissions, size, owner, group, time, link target, digest and flags.
//!
//! Hundreds of thousands of entries, so it is for the full profile.
//!
//!   manager             `dpkg` or `rpm`
//!   package             the package (with its version for RPM, and its
//!                       architecture for a dpkg package of several)
//!   path
//!   kind, mode          RPM's: `file`, `folder`, `link`...; the
//!                       permissions in octal
//!   size, owner, group, modified   as RPM records them (UTC epoch ms)
//!   link_target         what a link leads to, as RPM records it
//!   algorithm, digest   the digest recorded (`md5` for dpkg)
//!   config_file, documentation, ghost
//!                       a settings file; documentation (RPM); a file
//!                       the package owns but did not put in place (RPM)
//!   state               RPM's: `installed`, `replaced` (by another
//!                       package's), `not_installed` (left out, as
//!                       documentation can be), `net_shared`,
//!                       `wrong_architecture`
//!   diverted_to         where `dpkg-divert` moved the file, for another
//!                       package's copy to take its place

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::linux_package_files::{diversions, RPM_DATABASES};
use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "manager",
    "package",
    "path",
    "kind",
    "mode",
    "size",
    "owner",
    "group",
    "modified",
    "link_target",
    "algorithm",
    "digest",
    "config_file",
    "documentation",
    "ghost",
    "state",
    "diverted_to",
];

fn blank() -> Map<String, Value> {
    FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect()
}

/// Each installed package's settings files, from dpkg's status database.
fn conffiles(status: &str) -> HashMap<String, Vec<(String, String)>> {
    let mut out = HashMap::new();
    for stanza in status.split("\n\n") {
        let mut package = None;
        let mut architecture = None;
        let mut in_conffiles = false;
        let mut files = Vec::new();
        for line in stanza.lines() {
            if let Some(rest) = line.strip_prefix("Package: ") {
                package = Some(rest.trim().to_string());
                in_conffiles = false;
            } else if let Some(rest) = line.strip_prefix("Architecture: ") {
                architecture = Some(rest.trim().to_string());
                in_conffiles = false;
            } else if line.starts_with("Conffiles:") {
                in_conffiles = true;
            } else if in_conffiles && line.starts_with(' ') {
                let words: Vec<&str> = line.split_whitespace().collect();
                if let [path, sum, ..] = words[..] {
                    files.push((path.to_string(), sum.to_lowercase()));
                }
            } else {
                in_conffiles = false;
            }
        }
        if let Some(package) = package {
            out.insert(package.clone(), files.clone());
            if let Some(architecture) = architecture {
                out.insert(format!("{package}:{architecture}"), files);
            }
        }
    }
    out
}

/// dpkg's packages' files, from the folder of its database.
fn dpkg_files(root: &Path) -> Vec<Value> {
    let info = root.join("info");
    let diversions = std::fs::read_to_string(root.join("diversions"))
        .map(|text| diversions(&text))
        .unwrap_or_default();
    let conffiles = std::fs::read_to_string(root.join("status"))
        .map(|text| conffiles(&text))
        .unwrap_or_default();
    let mut lists: Vec<PathBuf> = std::fs::read_dir(&info)
        .map(|listing| listing.flatten().map(|item| item.path()).collect())
        .unwrap_or_default();
    lists.sort();
    let mut out = Vec::new();
    for list in lists {
        let name = list.file_name().unwrap_or_default().to_string_lossy();
        let Some(package) = name.strip_suffix(".list") else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(&list) else {
            continue;
        };
        let sums: HashMap<String, String> =
            std::fs::read_to_string(info.join(format!("{package}.md5sums")))
                .unwrap_or_default()
                .lines()
                .filter_map(|line| line.split_once("  "))
                .map(|(sum, path)| {
                    (
                        format!("/{}", path.trim_start_matches('/')),
                        sum.trim().to_lowercase(),
                    )
                })
                .collect();
        let settings: HashMap<&str, &str> = conffiles
            .get(package)
            .or_else(|| conffiles.get(package.split(':').next().unwrap_or(package)))
            .map(|files| {
                files
                    .iter()
                    .map(|(p, s)| (p.as_str(), s.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        let bare = package.split(':').next().unwrap_or(package);
        for path in text.lines() {
            if path.is_empty() || path == "/." {
                continue;
            }
            let mut entry = blank();
            entry.insert("manager".into(), json!("dpkg"));
            entry.insert("package".into(), json!(package));
            entry.insert("path".into(), json!(path));
            let setting = settings.get(path);
            let digest = sums
                .get(path)
                .map(String::as_str)
                .or(setting.copied().filter(|s| s.len() == 32));
            if let Some(digest) = digest {
                entry.insert("algorithm".into(), json!("md5"));
                entry.insert("digest".into(), json!(digest));
            }
            entry.insert("config_file".into(), json!(setting.is_some()));
            if let Some((to, by)) = diversions.get(path) {
                if by != bare {
                    entry.insert("diverted_to".into(), json!(to));
                }
            }
            out.push(Value::Object(entry));
        }
    }
    out
}

fn kind(mode: u64) -> &'static str {
    match mode & 0o170000 {
        0o100000 => "file",
        0o040000 => "folder",
        0o120000 => "link",
        0o140000 => "socket",
        0o010000 => "pipe",
        0o020000 | 0o060000 => "device",
        _ => "other",
    }
}

fn rpm_files(database: &Path) -> Result<Vec<Value>, String> {
    let files = forensickle_parsers::rpm_packaged_files(database)?;
    Ok(files
        .into_iter()
        .map(|file| {
            let mut entry = blank();
            entry.insert("manager".into(), json!("rpm"));
            entry.insert("package".into(), json!(file.package));
            entry.insert("path".into(), json!(file.path));
            entry.insert("kind".into(), json!(kind(file.mode)));
            entry.insert("mode".into(), json!(format!("{:o}", file.mode & 0o7777)));
            entry.insert("size".into(), json!(file.size));
            entry.insert("owner".into(), json!(file.owner));
            entry.insert("group".into(), json!(file.group));
            entry.insert(
                "modified".into(),
                json!(file.modified.map(|seconds| seconds as i64 * 1000)),
            );
            entry.insert("link_target".into(), json!(file.link_target));
            if !file.digest.is_empty() {
                let algorithm = match file.algorithm {
                    1 => "md5".to_string(),
                    2 => "sha1".to_string(),
                    8 => "sha256".to_string(),
                    9 => "sha384".to_string(),
                    10 => "sha512".to_string(),
                    other => other.to_string(),
                };
                entry.insert("algorithm".into(), json!(algorithm));
                entry.insert("digest".into(), json!(file.digest.to_lowercase()));
            }
            entry.insert("config_file".into(), json!(file.config));
            entry.insert("documentation".into(), json!(file.doc));
            entry.insert("ghost".into(), json!(file.ghost));
            let state = match file.state {
                0 => "installed".to_string(),
                1 => "replaced".to_string(),
                2 => "not_installed".to_string(),
                3 => "net_shared".to_string(),
                4 => "wrong_architecture".to_string(),
                other => other.to_string(),
            };
            entry.insert("state".into(), json!(state));
            Value::Object(entry)
        })
        .collect())
}

pub struct PackageFiles;

impl LiveCollector for PackageFiles {
    fn artifact_id(&self) -> &'static str {
        "package_files"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut out = Vec::new();
        let dpkg = Path::new("/var/lib/dpkg");
        if dpkg.join("status").exists() {
            out.extend(dpkg_files(dpkg));
        }
        if let Some(database) = RPM_DATABASES.iter().map(Path::new).find(|p| p.exists()) {
            match rpm_files(database) {
                Ok(found) => out.extend(found),
                Err(why) => {
                    if out.is_empty() {
                        return Err(LiveError::Failed(format!("{}: {why}", database.display())));
                    }
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpkg_lists_sums_settings_and_diversions() {
        let dir = std::env::temp_dir().join(format!("fsk-pkf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("info")).unwrap();
        std::fs::write(
            dir.join("info/lab-tool.list"),
            "/.\n/usr\n/usr/bin\n/usr/bin/lab\n/etc/lab.conf\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("info/lab-tool.md5sums"),
            "0123456789abcdef0123456789abcdef  usr/bin/lab\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("status"),
            "Package: lab-tool\nStatus: install ok installed\nArchitecture: amd64\nConffiles:\n /etc/lab.conf fedcba9876543210fedcba9876543210\n\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("diversions"),
            "/usr/bin/lab\n/usr/bin/lab.distrib\nother-tool\n",
        )
        .unwrap();
        let entries = dpkg_files(&dir);
        assert_eq!(entries.len(), 4);
        let find = |path: &str| entries.iter().find(|e| e["path"] == path).unwrap();
        let tool = find("/usr/bin/lab");
        assert_eq!(tool["package"], "lab-tool");
        assert_eq!(tool["digest"], "0123456789abcdef0123456789abcdef");
        assert_eq!(tool["diverted_to"], "/usr/bin/lab.distrib");
        assert_eq!(tool["config_file"], false);
        let settings = find("/etc/lab.conf");
        assert_eq!(settings["config_file"], true);
        assert_eq!(settings["digest"], "fedcba9876543210fedcba9876543210");
        assert_eq!(find("/usr")["digest"], Value::Null);
        assert_eq!(tool.as_object().unwrap().len(), FIELDS.len());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(kind(0o100755), "file");
        assert_eq!(kind(0o120777), "link");
    }
}
