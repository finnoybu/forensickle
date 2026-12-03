//! The drivers the kernel has loaded at the moment of collection.
//!
//! A driver runs inside the kernel, where nothing is kept from it. That
//! makes a driver the way to hide a program, switch off a security
//! product, or read any process's memory, and a legitimate driver with a
//! flaw is as useful for that as a malicious one.
//!
//! The registry says which drivers are set to load, and the `services`
//! artifact reports that. This is what the kernel actually has loaded,
//! from the kernel's own list, which also holds what has no service key
//! at all: the kernel itself, the libraries it loads, and a driver whose
//! key was removed after it was started. Each file is hashed and its
//! signature checked.
//!
//! Entry fields:
//!   name               the file's name
//!   path               the file, as an ordinary path
//!   kernel_path        the path as the kernel has it
//!                      (`\SystemRoot\System32\drivers\x.sys`)
//!   load_order         its place in the order they were loaded, from 0
//!   base               where in memory it is loaded, in hexadecimal
//!   size               how much memory it takes, in bytes
//!   md5, sha1, sha256  of the file as it is on disk now
//!   signature_status and the other signature fields
//!                      whether Windows trusts the file's signature and
//!                      who signed it, as for a running program
//!
//! The file is examined as it is on disk at collection. That is the file
//! the driver was loaded from only if it has not been replaced since.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::exe::{self, Facts};
use crate::{LiveCollector, LiveError};

pub struct Drivers;

const OWN: [&str; 6] = ["name", "path", "kernel_path", "load_order", "base", "size"];

/// A module as the kernel lists it.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    pub kernel_path: String,
    pub base: u64,
    pub size: u32,
    pub load_order: u16,
}

fn fields() -> &'static [&'static str] {
    static ALL: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    ALL.get_or_init(|| OWN.iter().chain(exe::FIELDS.iter()).copied().collect())
}

impl LiveCollector for Drivers {
    fn artifact_id(&self) -> &'static str {
        "drivers"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        fields()
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            let loaded = crate::win_drivers::loaded()
                .map_err(|e| LiveError::Failed(format!("cannot list loaded drivers: {e}")))?;
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let paths: Vec<String> = loaded
                .iter()
                .map(|module| ordinary_path(&module.kernel_path, &root))
                .collect();
            let facts = exe::examine(paths.iter().map(String::as_str));
            Ok(entries(&loaded, &paths, &facts))
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "loaded drivers are only listed on Windows".into(),
        ))
    }
}

/// The kernel's path for a file as an ordinary one, given where Windows
/// is. The kernel names most by `\SystemRoot`, some by `\??\` and a drive,
/// a few by a path with no drive at all, and one or two by name alone.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn ordinary_path(kernel_path: &str, system_root: &str) -> String {
    let lower = kernel_path.to_ascii_lowercase();
    let drive = system_root.get(..2).unwrap_or("C:");
    if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        return format!(
            r"{system_root}\{}",
            &kernel_path[kernel_path.len() - rest.len()..]
        );
    }
    if lower.starts_with(r"\??\") {
        return kernel_path[4..].to_string();
    }
    if kernel_path.as_bytes().get(1) == Some(&b':') {
        return kernel_path.to_string();
    }
    if kernel_path.starts_with('\\') {
        return format!("{drive}{kernel_path}");
    }
    format!(r"{system_root}\System32\drivers\{kernel_path}")
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn entries(
    loaded: &[Loaded],
    paths: &[String],
    facts: &std::collections::HashMap<String, Facts>,
) -> Vec<Value> {
    let unknown = Facts::default();
    let mut rows: Vec<(&Loaded, &String)> = loaded.iter().zip(paths).collect();
    rows.sort_by_key(|(module, _)| module.load_order);
    rows.into_iter()
        .map(|(module, path)| {
            let mut entry = Map::new();
            entry.insert(
                "name".into(),
                json!(path.rsplit(['\\', '/']).next().unwrap_or(path)),
            );
            entry.insert("path".into(), json!(path));
            entry.insert("kernel_path".into(), json!(module.kernel_path));
            entry.insert("load_order".into(), json!(module.load_order));
            entry.insert(
                "base".into(),
                json!((module.base != 0).then(|| format!("0x{:016x}", module.base))),
            );
            entry.insert("size".into(), json!(module.size));
            facts
                .get(path.as_str())
                .unwrap_or(&unknown)
                .write(&mut entry, "");
            Value::Object(entry)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kernels_paths_become_ordinary_ones() {
        let root = r"D:\Windows";
        assert_eq!(
            ordinary_path(r"\SystemRoot\system32\ntoskrnl.exe", root),
            r"D:\Windows\system32\ntoskrnl.exe"
        );
        assert_eq!(
            ordinary_path(r"\systemroot\System32\drivers\Example.sys", root),
            r"D:\Windows\System32\drivers\Example.sys"
        );
        assert_eq!(
            ordinary_path(r"\??\C:\Program Files\Vendor\driver.sys", root),
            r"C:\Program Files\Vendor\driver.sys"
        );
        assert_eq!(
            ordinary_path(r"\Windows\System32\drivers\x.sys", root),
            r"D:\Windows\System32\drivers\x.sys"
        );
        assert_eq!(
            ordinary_path("bare.sys", root),
            r"D:\Windows\System32\drivers\bare.sys"
        );
        assert_eq!(ordinary_path(r"E:\x\y.sys", root), r"E:\x\y.sys");
    }

    #[test]
    fn each_loaded_module_is_an_entry_in_the_order_it_was_loaded() {
        let loaded = [
            Loaded {
                kernel_path: r"\SystemRoot\System32\drivers\second.sys".into(),
                base: 0xffff_f800_1234_0000,
                size: 0x20000,
                load_order: 1,
            },
            Loaded {
                kernel_path: r"\SystemRoot\system32\ntoskrnl.exe".into(),
                base: 0,
                size: 0x100_0000,
                load_order: 0,
            },
        ];
        let paths: Vec<String> = loaded
            .iter()
            .map(|module| ordinary_path(&module.kernel_path, r"C:\Windows"))
            .collect();
        let entries = entries(&loaded, &paths, &std::collections::HashMap::new());
        forensickle_parsers::assert_declared_fields("drivers", fields(), &entries);
        assert_eq!(entries[0]["name"], "ntoskrnl.exe");
        assert_eq!(entries[0]["load_order"], 0);
        // Someone who is not an administrator is not told where.
        assert_eq!(entries[0]["base"], Value::Null);
        assert_eq!(
            entries[1]["path"],
            r"C:\Windows\System32\drivers\second.sys"
        );
        assert_eq!(
            entries[1]["kernel_path"],
            r"\SystemRoot\System32\drivers\second.sys"
        );
        assert_eq!(entries[1]["base"], "0xfffff80012340000");
        assert_eq!(entries[1]["size"], 0x20000);
        assert_eq!(entries[1]["sha256"], Value::Null);
    }

    /// The kernel is always loaded, first, from a file Windows signs.
    #[cfg(windows)]
    #[test]
    fn the_kernel_itself_is_listed_first_hashed_and_trusted() {
        let entries = Drivers.collect().unwrap();
        forensickle_parsers::assert_declared_fields("drivers", fields(), &entries);
        assert!(entries.len() > 50, "only {} modules", entries.len());
        let kernel = &entries[0];
        assert_eq!(
            kernel["name"]
                .as_str()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("ntoskrnl.exe")
        );
        assert!(kernel["sha256"].is_string(), "{kernel}");
        assert_eq!(kernel["signature_status"], "trusted");
    }
}
