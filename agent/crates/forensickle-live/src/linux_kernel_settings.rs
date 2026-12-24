//! `kernel_settings`: each setting of the running kernel under
//! `/proc/sys`, with its value now, as `sysctl -a` gives them. Settings an
//! intruder changes and does not write to a file show only here:
//! `kernel.core_pattern` set to `|` and a program (run as root at each
//! crash), `kernel.modules_disabled`, `kernel.yama.ptrace_scope`,
//! `net.ipv4.ip_forward`, `kernel.randomize_va_space` and the like.
//!
//!   key                 as sysctl names it: the path under `/proc/sys`
//!                       with `.` between its parts (a `.` in a part, as
//!                       in a VLAN's name, written `/`)
//!   value               as the kernel gives it, without its last line
//!                       break; several values are separated by tabs
//!   writable            whether root can change it
//!   error               why it could not be read (some can be read only
//!                       by root, some not at all, as `stable_secret`
//!                       before one is set)
//!
//! Files no one can read (such as `vm.compact_memory`, which only takes
//! orders) give no entry, as `sysctl -a` gives none. `sysctl -a` also
//! passes over the settings procps calls deprecated (`base_reachable_time`
//! and `retrans_time`, which the `_ms` ones replace) and those that read
//! as empty; they are given here. `fs.binfmt_misc` is given as `sysctl -a`
//! gives it; `binfmt_handlers` reads it in full.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::Path;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &["key", "value", "writable", "error"];

const ROOT: &str = "/proc/sys";

/// The sysctl name of a path under `/proc/sys`.
fn key_of(relative: &Path) -> String {
    relative
        .iter()
        .map(|part| part.to_string_lossy().replace('.', "/"))
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(unix)]
fn mode(metadata: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode()
}

#[cfg(not(unix))]
fn mode(_: &std::fs::Metadata) -> u32 {
    0o644
}

fn walk(root: &Path, folder: &Path, entries: &mut Vec<Value>) {
    let Ok(listing) = std::fs::read_dir(folder) else {
        return;
    };
    let mut items: Vec<_> = listing.flatten().map(|item| item.path()).collect();
    items.sort();
    for path in items {
        let Ok(about) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let relative = path.strip_prefix(root).unwrap_or(&path);
        if about.is_dir() {
            walk(root, &path, entries);
            continue;
        }
        let bits = mode(&about);
        if bits & 0o444 == 0 {
            continue;
        }
        let mut entry: Map<String, Value> = FIELDS
            .iter()
            .map(|f| (f.to_string(), Value::Null))
            .collect();
        entry.insert("key".into(), json!(key_of(relative)));
        entry.insert("writable".into(), json!(bits & 0o200 != 0));
        match std::fs::read(&path) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let text = text.strip_suffix('\n').unwrap_or(&text);
                entry.insert("value".into(), json!(text));
            }
            Err(why) => {
                entry.insert("error".into(), json!(why.to_string()));
            }
        }
        entries.push(Value::Object(entry));
    }
}

pub struct KernelSettings;

impl LiveCollector for KernelSettings {
    fn artifact_id(&self) -> &'static str {
        "kernel_settings"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let root = Path::new(ROOT);
        if !root.is_dir() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        walk(root, root, &mut entries);
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_named_as_sysctl_names_them() {
        assert_eq!(
            key_of(Path::new("net/ipv4/conf/eth0.10/forwarding")),
            "net.ipv4.conf.eth0/10.forwarding"
        );
        let root = std::env::temp_dir().join(format!("fs-sysctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("kernel")).unwrap();
        std::fs::create_dir_all(root.join("fs/binfmt_misc")).unwrap();
        std::fs::write(root.join("kernel/core_pattern"), "|/tmp/.x %p\n").unwrap();
        std::fs::write(root.join("kernel/printk"), "4\t4\t1\t7\n").unwrap();
        std::fs::write(root.join("fs/binfmt_misc/status"), "enabled\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let register = root.join("fs/binfmt_misc/register");
            std::fs::write(&register, "").unwrap();
            std::fs::set_permissions(&register, std::fs::Permissions::from_mode(0o200)).unwrap();
        }
        let mut entries = Vec::new();
        walk(&root, &root, &mut entries);
        std::fs::remove_dir_all(&root).unwrap();
        forensickle_parsers::assert_declared_fields("kernel_settings", FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["key"], "fs.binfmt_misc.status");
        assert_eq!(entries[1]["key"], "kernel.core_pattern");
        assert_eq!(entries[1]["value"], "|/tmp/.x %p");
        assert_eq!(entries[2]["value"], "4\t4\t1\t7");
    }
}
