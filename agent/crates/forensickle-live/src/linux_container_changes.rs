//! `container_file_changes`: the files each container has added, changed
//! or deleted since it was made from its image, as `docker diff` and
//! `podman diff` list them. A container's changes live in its own
//! writable layer, on top of the image's; a tool dropped in it, a program
//! replaced, a crontab added or a log removed shows here, running or
//! stopped, whether or not its logs say anything.
//!
//! Read from the storage of Docker (`overlay2` under `/var/lib/docker`)
//! and Podman (`overlay` under `/var/lib/containers/storage`, and each
//! user's `~/.local/share/containers/storage` for rootless containers):
//! each container's writable layer is walked, and each thing in it is
//! looked for in the image's layers beneath.
//!
//! One entry for each thing in a container's writable layer:
//!   engine              `docker` or `podman`
//!   container_id, container_name, image
//!   change              `added` (not in the image), `changed` (in the
//!                       image too: replaced, or a folder something in it
//!                       changed), `deleted` (in the image, deleted in the
//!                       container: the layer keeps a mark in its place)
//!   path                where it is in the container
//!   kind                `file`, `folder`, `link`, `socket`, `pipe`,
//!                       `device`
//!   size, modified, changed   as the layer has them, UTC epoch ms
//!   mode, owner_id, group_id   the permissions and owner numbers, as
//!                       in the container
//!   link_target         what a link leads to
//!   opaque              a folder that hides the image's folder of the
//!                       same name (it was deleted and made again); what
//!                       it hides of the image's is given as deleted
//!   program             whether the file is a program by its first bytes
//!   sha256              of a file up to 64 MB
//!   layer               the writable layer's folder on the host
//!   by_engine           true for what the engine made itself, as places
//!                       to mount the container's name, addresses and
//!                       secrets on (`/etc/hosts`, `/etc/resolv.conf`,
//!                       `/run/.containerenv`, `/run/secrets`), and for
//!                       the folders every container has something
//!                       mounted on (`/run`, `/dev`, `/proc`, `/sys`);
//!                       `docker diff` and `podman diff` leave these out
//!
//! Needs root, or the user's own storage for rootless containers.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::path::{Path, PathBuf};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "engine",
    "container_id",
    "container_name",
    "image",
    "change",
    "path",
    "kind",
    "size",
    "modified",
    "changed",
    "mode",
    "owner_id",
    "group_id",
    "link_target",
    "opaque",
    "program",
    "sha256",
    "layer",
    "by_engine",
];

/// What the engines make in a container's layer as places to mount
/// their own files on (names, addresses, secrets), and the folders every
/// container has something mounted on, which `diff` leaves out. Only
/// these paths themselves, and what is in `/run/secrets`.
const ENGINE_MADE: &[&str] = &[
    "/etc/hostname",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/.dockerenv",
    "/run/.containerenv",
    "/run/secrets",
    "/run",
    "/dev",
    "/dev/shm",
    "/proc",
    "/sys",
];

const HASH_LIMIT: u64 = 64 * 1024 * 1024;
const MOST_PER_CONTAINER: usize = 200_000;

/// A container's writable layer and the image's layers beneath it,
/// highest first.
struct Container {
    engine: &'static str,
    id: String,
    name: Option<String>,
    image: Option<String>,
    upper: PathBuf,
    lower: Vec<PathBuf>,
}

/// The layers named in an overlay `lower` file (`l/ABC:l/DEF`), relative
/// to the storage folder, each a link to a layer's `diff`.
fn lower_layers(root: &Path, text: &str) -> Vec<PathBuf> {
    text.trim()
        .split(':')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let link = root.join(part);
            std::fs::canonicalize(&link).unwrap_or(link)
        })
        .collect()
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Docker's containers, from `/var/lib/docker`.
fn docker(root: &Path) -> Vec<Container> {
    let mut out = Vec::new();
    let Ok(items) = std::fs::read_dir(root.join("containers")) else {
        return out;
    };
    for item in items.flatten() {
        let id = item.file_name().to_string_lossy().into_owned();
        let config = read_json(&item.path().join("config.v2.json"));
        let driver = config
            .as_ref()
            .and_then(|c| c["Driver"].as_str())
            .unwrap_or("overlay2");
        if driver != "overlay2" {
            continue;
        }
        let mount = root.join(format!("image/overlay2/layerdb/mounts/{id}/mount-id"));
        let Ok(mount) = std::fs::read_to_string(mount) else {
            continue;
        };
        let layer = root.join("overlay2").join(mount.trim());
        let lower = std::fs::read_to_string(layer.join("lower"))
            .map(|text| lower_layers(&root.join("overlay2"), &text))
            .unwrap_or_default();
        out.push(Container {
            engine: "docker",
            id,
            name: config
                .as_ref()
                .and_then(|c| c["Name"].as_str())
                .map(|n| n.trim_start_matches('/').to_string()),
            image: config.as_ref().and_then(|c| {
                c["Config"]["Image"]
                    .as_str()
                    .or_else(|| c["Image"].as_str())
                    .map(str::to_string)
            }),
            upper: layer.join("diff"),
            lower,
        });
    }
    out
}

/// Podman's containers, from a `containers/storage` folder.
fn podman(root: &Path) -> Vec<Container> {
    let mut out = Vec::new();
    let Some(Value::Array(containers)) =
        read_json(&root.join("overlay-containers/containers.json"))
    else {
        return out;
    };
    let images = read_json(&root.join("overlay-images/images.json"));
    let image_name = |id: &str| -> Option<String> {
        images.as_ref()?.as_array()?.iter().find_map(|image| {
            (image["id"].as_str() == Some(id)).then(|| {
                image["names"][0]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| id.to_string())
            })
        })
    };
    for container in containers {
        let (Some(id), Some(layer)) = (container["id"].as_str(), container["layer"].as_str())
        else {
            continue;
        };
        let folder = root.join("overlay").join(layer);
        let lower = std::fs::read_to_string(folder.join("lower"))
            .map(|text| lower_layers(&root.join("overlay"), &text))
            .unwrap_or_default();
        let image = container["image"].as_str();
        out.push(Container {
            engine: "podman",
            id: id.to_string(),
            name: container["names"][0].as_str().map(str::to_string),
            image: image.and_then(image_name).or(image.map(str::to_string)),
            upper: folder.join("diff"),
            lower,
        });
    }
    out
}

/// Whether a folder is opaque: overlay marks one with an attribute.
#[cfg(target_os = "linux")]
fn opaque(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    ["trusted.overlay.opaque", "user.overlay.opaque"]
        .iter()
        .any(|attribute| {
            let attribute = std::ffi::CString::new(*attribute).unwrap();
            let mut value = [0u8; 4];
            // SAFETY: the name and the buffer are ours, and the size given.
            let read = unsafe {
                libc::lgetxattr(
                    name.as_ptr(),
                    attribute.as_ptr(),
                    value.as_mut_ptr().cast(),
                    value.len(),
                )
            };
            read > 0 && value[0] == b'y'
        })
}

#[cfg(not(target_os = "linux"))]
fn opaque(_path: &Path) -> bool {
    false
}

#[cfg(unix)]
fn describe(container: &Container, inside: &str, path: &Path) -> Option<Map<String, Value>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let about = std::fs::symlink_metadata(path).ok()?;
    let kind = about.file_type();
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert((*field).to_string(), Value::Null);
    }
    entry.insert("engine".into(), json!(container.engine));
    entry.insert("container_id".into(), json!(container.id));
    entry.insert("container_name".into(), json!(container.name));
    entry.insert("image".into(), json!(container.image));
    entry.insert("path".into(), json!(inside));
    entry.insert("layer".into(), json!(container.upper.display().to_string()));
    // A deletion is a character device numbered 0, 0 in its place.
    let whiteout = kind.is_char_device() && about.rdev() == 0;
    let in_image = container
        .lower
        .iter()
        .any(|layer| std::fs::symlink_metadata(layer.join(inside.trim_start_matches('/'))).is_ok());
    let change = if whiteout {
        "deleted"
    } else if in_image {
        "changed"
    } else {
        "added"
    };
    entry.insert("change".into(), json!(change));
    if whiteout {
        return Some(entry);
    }
    let name = if kind.is_dir() {
        "folder"
    } else if kind.is_symlink() {
        "link"
    } else if kind.is_socket() {
        "socket"
    } else if kind.is_fifo() {
        "pipe"
    } else if kind.is_char_device() || kind.is_block_device() {
        "device"
    } else {
        "file"
    };
    entry.insert("kind".into(), json!(name));
    entry.insert("size".into(), json!(about.len()));
    entry.insert(
        "modified".into(),
        json!(about.mtime() * 1000 + about.mtime_nsec() / 1_000_000),
    );
    entry.insert(
        "changed".into(),
        json!(about.ctime() * 1000 + about.ctime_nsec() / 1_000_000),
    );
    entry.insert("mode".into(), json!(format!("{:o}", about.mode() & 0o7777)));
    entry.insert("owner_id".into(), json!(about.uid()));
    entry.insert("group_id".into(), json!(about.gid()));
    if kind.is_symlink() {
        entry.insert(
            "link_target".into(),
            json!(std::fs::read_link(path)
                .ok()
                .map(|t| t.display().to_string())),
        );
    }
    if kind.is_dir() {
        entry.insert("opaque".into(), json!(opaque(path)));
    }
    if kind.is_file() {
        let mut head = [0u8; 4];
        let read = std::fs::File::open(path).and_then(|mut file| {
            use std::io::Read;
            file.read(&mut head)
        });
        if let Ok(n) = read {
            entry.insert(
                "program".into(),
                json!(crate::file_listing::is_program(&head[..n])),
            );
        }
        if about.len() <= HASH_LIMIT {
            if let Ok(hashes) = forensickle_core::hash::hash_file_all(path) {
                entry.insert("sha256".into(), json!(hashes.sha256));
            }
        }
    }
    Some(entry)
}

/// What an opaque folder hides: each thing the image has in the folder
/// of that name that the layer does not, deleted.
#[cfg(unix)]
fn hidden(container: &Container, inside: &str, folder: &Path, out: &mut Vec<Value>) {
    let mut names = std::collections::BTreeSet::new();
    for layer in &container.lower {
        if let Ok(items) = std::fs::read_dir(layer.join(inside.trim_start_matches('/'))) {
            names.extend(items.flatten().map(|item| item.file_name()));
        }
    }
    for name in names {
        if std::fs::symlink_metadata(folder.join(&name)).is_ok() {
            continue;
        }
        let mut entry = Map::new();
        for field in FIELDS {
            entry.insert((*field).to_string(), Value::Null);
        }
        entry.insert("engine".into(), json!(container.engine));
        entry.insert("container_id".into(), json!(container.id));
        entry.insert("container_name".into(), json!(container.name));
        entry.insert("image".into(), json!(container.image));
        entry.insert("change".into(), json!("deleted"));
        entry.insert(
            "path".into(),
            json!(format!("{inside}/{}", name.to_string_lossy())),
        );
        entry.insert("layer".into(), json!(container.upper.display().to_string()));
        out.push(Value::Object(entry));
    }
}

#[cfg(unix)]
fn changes(container: &Container, out: &mut Vec<Value>) {
    let mut waiting = vec![(container.upper.clone(), String::new())];
    let mut made = 0;
    while let Some((folder, inside)) = waiting.pop() {
        let Ok(items) = std::fs::read_dir(&folder) else {
            continue;
        };
        let mut items: Vec<_> = items.flatten().collect();
        items.sort_by_key(|item| item.file_name());
        for item in items {
            made += 1;
            if made > MOST_PER_CONTAINER {
                return;
            }
            let path = item.path();
            let inside = format!("{inside}/{}", item.file_name().to_string_lossy());
            if let Some(entry) = describe(container, &inside, &path) {
                let hides = entry["opaque"] == true;
                out.push(Value::Object(entry));
                if hides {
                    hidden(container, &inside, &path, out);
                }
            }
            if item.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                waiting.push((path, inside));
            }
        }
    }
}

/// Marks what the engine made.
fn mark_engine_made(entries: &mut [Value]) {
    for entry in entries {
        let path = entry["path"].as_str().unwrap_or("");
        let made = ENGINE_MADE.contains(&path) || path.starts_with("/run/secrets/");
        entry["by_engine"] = json!(made);
    }
}

/// Every storage folder of each engine: the system's and each user's.
fn storages() -> Vec<(&'static str, PathBuf)> {
    let mut out = vec![
        ("docker", PathBuf::from("/var/lib/docker")),
        ("podman", PathBuf::from("/var/lib/containers/storage")),
    ];
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let mut homes: Vec<String> = passwd
        .lines()
        .filter_map(|line| line.split(':').nth(5).map(str::to_string))
        .filter(|home| home.len() > 1)
        .collect();
    homes.sort();
    homes.dedup();
    for home in homes {
        out.push((
            "podman",
            Path::new(&home).join(".local/share/containers/storage"),
        ));
        out.push(("docker", Path::new(&home).join(".local/share/docker")));
    }
    out
}

pub struct ContainerFileChanges;

impl LiveCollector for ContainerFileChanges {
    fn artifact_id(&self) -> &'static str {
        "container_file_changes"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    #[cfg(unix)]
    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut out = Vec::new();
        for (engine, root) in storages() {
            if !root.is_dir() {
                continue;
            }
            let containers = if engine == "docker" {
                docker(&root)
            } else {
                podman(&root)
            };
            for container in containers {
                let start = out.len();
                changes(&container, &mut out);
                mark_engine_made(&mut out[start..]);
            }
        }
        Ok(out)
    }

    #[cfg(not(unix))]
    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        Err(LiveError::Failed("containers here are Linux's".into()))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn added_changed_and_deleted() {
        let dir = std::env::temp_dir().join(format!("fsk-ccd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let image = dir.join("image");
        let upper = dir.join("upper");
        std::fs::create_dir_all(image.join("etc")).unwrap();
        std::fs::create_dir_all(image.join("var/log")).unwrap();
        std::fs::write(image.join("etc/passwd"), b"root:x:0:0::/root:/bin/sh\n").unwrap();
        std::fs::write(image.join("var/log/app.log"), b"x").unwrap();
        std::fs::create_dir_all(upper.join("etc")).unwrap();
        std::fs::create_dir_all(upper.join("tmp")).unwrap();
        std::fs::write(
            upper.join("etc/passwd"),
            b"root:x:0:0::/root:/bin/sh\nlab:x:0:0::/:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(upper.join("tmp/kworker"), [0x7f, b'E', b'L', b'F', 2, 1]).unwrap();
        let container = Container {
            engine: "docker",
            id: "abc".into(),
            name: Some("lab".into()),
            image: Some("alpine:3".into()),
            upper: upper.clone(),
            lower: vec![image.clone()],
        };
        let mut out = Vec::new();
        std::fs::create_dir_all(upper.join("run")).unwrap();
        std::fs::write(upper.join("run/.containerenv"), b"").unwrap();
        changes(&container, &mut out);
        mark_engine_made(&mut out);
        let find = |path: &str| out.iter().find(|e| e["path"] == path).cloned().unwrap();
        assert_eq!(find("/etc")["change"], "changed");
        assert_eq!(find("/etc")["kind"], "folder");
        assert_eq!(find("/etc/passwd")["change"], "changed");
        assert_eq!(find("/tmp")["change"], "added");
        assert_eq!(find("/run")["by_engine"], true);
        assert_eq!(find("/run/.containerenv")["by_engine"], true);
        assert_eq!(find("/etc")["by_engine"], false);
        assert_eq!(find("/tmp/kworker")["by_engine"], false);
        let tool = find("/tmp/kworker");
        assert_eq!(tool["change"], "added");
        assert_eq!(tool["program"], true);
        assert_eq!(tool["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(tool["container_name"], "lab");
        assert_eq!(tool.as_object().unwrap().len(), FIELDS.len());
        let _ = std::fs::remove_dir_all(&dir);

        let root = Path::new("/nonexistent-storage");
        assert_eq!(
            lower_layers(root, "l/AAA:l/BBB\n"),
            vec![root.join("l/AAA"), root.join("l/BBB")]
        );
    }
}
