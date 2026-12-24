//! `boot_files`: every file the machine starts from, hashed. That is
//! everything in `/boot` (kernels, initramfs images, GRUB and its modules)
//! and on the EFI System Partition (the loaders the firmware runs: shim,
//! GRUB, systemd-boot, and anything else put there).
//!
//! A bootkit replaces or adds one of these files, or an initramfs is
//! rebuilt with a hook of an intruder's in it. They are rarely looked at
//! once installed, `file_listing` hashes only programs and does not go
//! into the EFI partition, which is a volume of its own, and package
//! checks do not cover an initramfs, which is built on the machine. Here
//! each file has its hashes whatever it is, so that one can be compared
//! with what the vendor ships or with another machine's.
//!
//! One entry for each file, folder and link, with the fields of
//! `file_listing`, every file hashed (up to the same ceiling), and:
//!   role          what the file is for: `kernel`, `initramfs`,
//!                 `microcode`, `kernel_info` (System.map, config,
//!                 symvers), `grub_module`, `grub_asset` (fonts,
//!                 themes), `config`, `efi_program`, or `other`
//!   volume        `boot` (the /boot folder) or `efi` (the EFI System
//!                 Partition)
//!   file_system   the file system it is on: `ext4`, `xfs`, `vfat`

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::path::{Path, PathBuf};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const EXTRA: &[&str] = &["role", "volume", "file_system"];

fn fields() -> &'static [&'static str] {
    static FIELDS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    FIELDS.get_or_init(|| {
        crate::file_listing::FIELDS
            .iter()
            .chain(EXTRA)
            .copied()
            .collect()
    })
}

/// What a file in /boot or on the EFI partition is for, by its name.
fn role(path: &str, efi: bool) -> &'static str {
    let name = path.rsplit('/').next().unwrap_or(path);
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".efi") {
        return "efi_program";
    }
    if lower.contains("ucode") {
        return "microcode";
    }
    if !efi
        && ["vmlinuz", "vmlinux", "bzimage", "kernel-"]
            .iter()
            .any(|p| lower.starts_with(p))
    {
        return "kernel";
    }
    if ["initrd", "initramfs"].iter().any(|p| lower.starts_with(p)) {
        return "initramfs";
    }
    if ["system.map", "config-", "symvers", "abi-", "retpoline-"]
        .iter()
        .any(|p| lower.starts_with(p))
    {
        return "kernel_info";
    }
    let in_grub = path.contains("/grub/") || path.contains("/grub2/");
    if in_grub
        && [".mod", ".lst", ".o", ".img"]
            .iter()
            .any(|s| lower.ends_with(s))
    {
        return "grub_module";
    }
    if in_grub
        && [".pf2", ".png", ".jpg", ".tga", ".txt"]
            .iter()
            .any(|s| lower.ends_with(s))
    {
        return "grub_asset";
    }
    if lower.ends_with(".cfg")
        || lower.ends_with(".conf")
        || lower.ends_with(".csv")
        || lower == "grubenv"
    {
        return "config";
    }
    "other"
}

/// The mount points under or at /boot, and /efi, with their file system
/// types, deepest first.
fn mounts(table: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = table
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let (_, point, kind) = (parts.next()?, parts.next()?, parts.next()?);
            let point = point.replace("\\040", " ");
            // systemd's automount placeholder sits under the real mount.
            if kind == "autofs" {
                return None;
            }
            let wanted = point == "/boot"
                || point.starts_with("/boot/")
                || point == "/efi"
                || point.starts_with("/efi/");
            wanted.then(|| (point, kind.to_string()))
        })
        .collect();
    out.sort_by_key(|(point, _)| std::cmp::Reverse(point.len()));
    out
}

/// The file system type a path is on, and whether it is an EFI
/// partition (FAT mounted for the firmware).
fn volume_of(path: &str, mounts: &[(String, String)], root: &str) -> (String, bool) {
    for (point, kind) in mounts {
        if path == point || path.starts_with(&format!("{point}/")) {
            let efi = kind == "vfat" || kind == "msdos";
            return (kind.clone(), efi);
        }
    }
    (root.to_string(), false)
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 24 {
        return;
    }
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<PathBuf> = read.flatten().map(|item| item.path()).collect();
    items.sort();
    for path in items {
        let is_dir = std::fs::symlink_metadata(&path)
            .map(|about| about.is_dir())
            .unwrap_or(false);
        out.push(path.clone());
        if is_dir {
            walk(&path, depth + 1, out);
        }
    }
}

fn root_type(table: &str) -> String {
    table
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let (_, point, kind) = (parts.next()?, parts.next()?, parts.next()?);
            (point == "/").then(|| kind.to_string())
        })
        .last()
        .unwrap_or_default()
}

fn boot_files(roots: &[&Path], table: &str) -> Vec<Value> {
    let mounts = mounts(table);
    let root = root_type(table);
    let mut paths = Vec::new();
    for top in roots {
        if top.is_dir() {
            walk(top, 0, &mut paths);
        }
    }
    let mut out = Vec::new();
    for path in paths {
        let Ok(about) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let mut entry: Map<String, Value> = crate::file_listing::describe(&path, &about);
        for field in EXTRA {
            entry.insert((*field).to_string(), Value::Null);
        }
        let text = path.display().to_string();
        let (kind, efi) = volume_of(&text, &mounts, &root);
        entry.insert("volume".into(), json!(if efi { "efi" } else { "boot" }));
        entry.insert("file_system".into(), json!(kind));
        if about.is_file() {
            entry.insert("role".into(), json!(role(&text, efi)));
            if entry["sha256"].is_null() && about.len() <= crate::file_listing::HASH_LIMIT {
                match forensickle_core::hash::hash_file_all(&path) {
                    Ok(hashes) => {
                        entry.insert("md5".into(), json!(hashes.md5));
                        entry.insert("sha1".into(), json!(hashes.sha1));
                        entry.insert("sha256".into(), json!(hashes.sha256));
                    }
                    Err(why) => {
                        entry.insert("error".into(), json!(format!("cannot hash: {why}")));
                    }
                }
            }
        }
        out.push(Value::Object(entry));
    }
    out
}

pub struct BootFiles;

impl LiveCollector for BootFiles {
    fn artifact_id(&self) -> &'static str {
        "boot_files"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        fields()
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let table = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
        // /efi is walked on its own only when it is not inside /boot.
        let mut roots = vec![Path::new("/boot")];
        if Path::new("/efi").is_dir() {
            roots.push(Path::new("/efi"));
        }
        Ok(boot_files(&roots, &table))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn roles_by_name() {
        assert_eq!(role("/boot/vmlinuz-6.1.0-lab", false), "kernel");
        assert_eq!(role("/boot/initrd.img-6.1.0-lab", false), "initramfs");
        assert_eq!(role("/boot/initramfs-6.1.0.img", false), "initramfs");
        assert_eq!(role("/boot/intel-ucode.img", false), "microcode");
        assert_eq!(role("/boot/System.map-6.1.0-lab", false), "kernel_info");
        assert_eq!(role("/boot/grub/x86_64-efi/ext2.mod", false), "grub_module");
        assert_eq!(role("/boot/grub/fonts/unicode.pf2", false), "grub_asset");
        assert_eq!(role("/boot/grub/grub.cfg", false), "config");
        assert_eq!(role("/boot/efi/EFI/lab/shimx64.efi", true), "efi_program");
        assert_eq!(role("/boot/efi/EFI/lab/BOOTX64.CSV", true), "config");
        assert_eq!(role("/boot/efi/EFI/lab/kernel-x", true), "other");
    }

    #[test]
    fn every_file_hashed_with_its_volume() {
        let dir = std::env::temp_dir().join(format!("fsk-bootf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("efi/EFI/lab")).unwrap();
        std::fs::write(dir.join("vmlinuz-6.1.0-lab"), b"not really a kernel").unwrap();
        std::fs::write(dir.join("efi/EFI/lab/grubx64.efi"), b"MZ lab").unwrap();
        let top = dir.display().to_string();
        let table = format!("/dev/vda1 / ext4 rw 0 0\n/dev/vda15 {top}/efi vfat rw 0 0\n");
        // The test's folder stands in for /boot: mounts() only keeps
        // points under /boot, so name it directly.
        let mounts = vec![(format!("{top}/efi"), "vfat".to_string())];
        assert_eq!(
            volume_of(&format!("{top}/efi/EFI/x"), &mounts, "ext4").1,
            true
        );
        let entries = boot_files(&[dir.as_path()], &table);
        let _ = std::fs::remove_dir_all(&dir);
        for entry in &entries {
            assert_eq!(entry.as_object().unwrap().len(), fields().len());
        }
        let kernel = entries
            .iter()
            .find(|e| e["name"] == "vmlinuz-6.1.0-lab")
            .unwrap();
        assert_eq!(kernel["role"], "kernel");
        assert_eq!(kernel["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(kernel["file_system"], "ext4");
        let folder = entries.iter().find(|e| e["name"] == "EFI").unwrap();
        assert_eq!(folder["role"], Value::Null);
        assert_eq!(folder["sha256"], Value::Null);
    }

    #[test]
    fn mount_points_under_boot() {
        let table = "/dev/vda1 / ext4 rw 0 0\n/dev/vda16 /boot ext4 rw 0 0\nsystemd-1 /boot/efi autofs rw 0 0\n/dev/vda15 /boot/efi vfat rw 0 0\n/dev/sdb1 /mnt vfat rw 0 0\n";
        let found = mounts(table);
        assert_eq!(found[0], ("/boot/efi".to_string(), "vfat".to_string()));
        assert_eq!(found.len(), 2);
        assert_eq!(
            volume_of("/boot/efi/EFI/x.efi", &found, "ext4"),
            ("vfat".into(), true)
        );
        assert_eq!(
            volume_of("/boot/grub/grub.cfg", &found, "ext4"),
            ("ext4".into(), false)
        );
        assert_eq!(root_type(table), "ext4");
    }
}
