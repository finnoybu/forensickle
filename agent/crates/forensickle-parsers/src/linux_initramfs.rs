//! `initramfs_config`: what goes into the initramfs, the small system the
//! kernel runs as root before the real one is mounted. It is built on the
//! machine, from settings and hook scripts, each time a kernel is
//! installed or the image is rebuilt: a hook of an intruder's is copied
//! into every image built after it, and runs at every start, before any
//! security software.
//!
//! Read from the three builders Linux distributions use:
//! - dracut (Red Hat, Fedora, SUSE, and Debian as an option): its
//!   settings (`/etc/dracut.conf`, `/etc/dracut.conf.d`,
//!   `/usr/lib/dracut/dracut.conf.d`) and its modules
//!   (`/usr/lib/dracut/modules.d`), each a folder of scripts
//! - initramfs-tools (Debian, Ubuntu): its settings
//!   (`/etc/initramfs-tools/initramfs.conf`, `conf.d`), the kernel
//!   modules it is told to add (`modules`), and its hooks and boot
//!   scripts, in `/etc/initramfs-tools` and `/usr/share/initramfs-tools`,
//!   with the `init` it runs and its function library
//! - mkinitcpio (Arch): `/etc/mkinitcpio.conf` and its presets, and its
//!   hooks in `/etc/initcpio` and `/usr/lib/initcpio`
//!
//! One entry for each setting, kernel module named, and script:
//!   program       `dracut`, `initramfs-tools` or `mkinitcpio`
//!   form          `setting`, `kernel_module` (a module the image is told
//!                 to hold), or `script` (a hook, a boot script, or a
//!                 file of a dracut module)
//!   setting       a setting's name; a kernel module's name; a script's
//!                 name
//!   value         a setting's value as stored; a module's arguments
//!   module        for a script, the dracut module (`90crypt`) or the
//!                 stage of start (`init-top`) it belongs to
//!   concern       for the kernel options dracut is told to build in, as
//!                 `boot_config` marks them
//!   line          the line a setting or module is on
//!   sha256        a script's hash

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed, file_name};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "program",
    "form",
    "setting",
    "value",
    "module",
    "concern",
    "line",
    "sha256",
    "error",
];

pub struct InitramfsConfig;

fn program_of(path: &str) -> &'static str {
    if path.contains("dracut") {
        "dracut"
    } else if path.contains("initcpio") {
        "mkinitcpio"
    } else {
        "initramfs-tools"
    }
}

/// What kind of file a source is.
enum Kind {
    Settings,
    Modules,
    Script,
}

fn kind_of(path: &str) -> Kind {
    let name = file_name(path);
    if path == "/etc/initramfs-tools/modules"
        || path == "/usr/share/initramfs-tools/modules"
        || path.starts_with("/usr/share/initramfs-tools/modules.d/")
    {
        Kind::Modules
    } else if path == "/etc/dracut.conf"
        || path.starts_with("/etc/dracut.conf.d/")
        || path.starts_with("/usr/lib/dracut/dracut.conf.d/")
        || (!path.contains("/dracut/modules.d/") && path.contains("/conf.d/"))
        || path.contains("/conf-hooks.d/")
        || name == "initramfs.conf"
        || name == "update-initramfs.conf"
        || name == "mkinitcpio.conf"
        || path.starts_with("/etc/mkinitcpio.conf.d/")
        || name.ends_with(".preset")
    {
        Kind::Settings
    } else {
        Kind::Script
    }
}

/// For a script: the dracut module or the stage of start it is in.
fn module_of(path: &str) -> Option<String> {
    for marker in [
        "/dracut/modules.d/",
        "/initramfs-tools/scripts/",
        "/initcpio/",
    ] {
        if let Some((_, rest)) = path.split_once(marker) {
            let first = rest.split('/').next().unwrap_or_default();
            if rest.contains('/') {
                return Some(first.to_string());
            }
        }
    }
    None
}

/// `NAME=value` and `NAME+=value` lines, with shell quotes taken off.
fn settings(text: &str) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let said = raw.trim();
        if said.is_empty() || said.starts_with('#') {
            continue;
        }
        let said = said.strip_prefix("export ").unwrap_or(said);
        let Some((name, value)) = said.split_once('=') else {
            continue;
        };
        let name = name.trim().trim_end_matches('+');
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let value = value.trim();
        let value = if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            &value[1..value.len() - 1]
        } else {
            value
        };
        out.push((index + 1, name.to_string(), value.to_string()));
    }
    out
}

impl Parser for InitramfsConfig {
    fn artifact_id(&self) -> &'static str {
        "initramfs_config"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let path = source.original_path.as_str();
            let program = program_of(path);
            let bytes = match bytes_of(source) {
                Ok(bytes) => bytes,
                Err(why) => {
                    let mut entry = failed(source, FIELDS, why.to_string());
                    entry["program"] = json!(program);
                    entries.push(entry);
                    continue;
                }
            };
            let row = |form: &str| -> Map<String, Value> {
                let mut entry = begin(source, FIELDS);
                entry.insert("program".into(), json!(program));
                entry.insert("form".into(), json!(form));
                entry
            };
            match kind_of(path) {
                Kind::Script => {
                    let mut entry = row("script");
                    entry.insert("setting".into(), json!(file_name(path)));
                    entry.insert("module".into(), json!(module_of(path)));
                    entry.insert(
                        "sha256".into(),
                        json!(forensickle_core::hash::hex(&Sha256::digest(&bytes))),
                    );
                    entries.push(Value::Object(entry));
                }
                Kind::Settings => {
                    let text = String::from_utf8_lossy(&bytes);
                    for (line, name, value) in settings(&text) {
                        let mut entry = row("setting");
                        let concern = (name == "kernel_cmdline")
                            .then(|| crate::linux_boot::concern(&value, false))
                            .flatten();
                        entry.insert("setting".into(), json!(name));
                        entry.insert("value".into(), json!(value));
                        entry.insert("concern".into(), json!(concern));
                        entry.insert("line".into(), json!(line));
                        entries.push(Value::Object(entry));
                    }
                }
                Kind::Modules => {
                    let text = String::from_utf8_lossy(&bytes);
                    for (index, raw) in text.lines().enumerate() {
                        let said = raw.trim();
                        if said.is_empty() || said.starts_with('#') {
                            continue;
                        }
                        let (module, arguments) = said
                            .split_once(char::is_whitespace)
                            .map(|(m, a)| (m, Some(a.trim())))
                            .unwrap_or((said, None));
                        let mut entry = row("kernel_module");
                        entry.insert("setting".into(), json!(module));
                        entry.insert("value".into(), json!(arguments));
                        entry.insert("line".into(), json!(index + 1));
                        entries.push(Value::Object(entry));
                    }
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;

    fn read(path: &str, text: &str) -> Vec<Value> {
        let source = SourceFile::from_bytes(path, text.as_bytes().to_vec());
        let entries = InitramfsConfig.parse(&[source]).unwrap();
        assert_declared_fields("initramfs_config", FIELDS, &entries);
        entries
    }

    #[test]
    fn dracut_settings_and_module_scripts() {
        let entries = read(
            "/etc/dracut.conf.d/90-lab.conf",
            "# lab\nadd_dracutmodules+=\" lab-net \"\ninstall_items+=\" /usr/local/bin/lab \"\nkernel_cmdline=\"rd.break audit=0\"\nhostonly='no'\n",
        );
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["program"], "dracut");
        assert_eq!(entries[0]["setting"], "add_dracutmodules");
        assert_eq!(entries[0]["value"], " lab-net ");
        assert_eq!(entries[0]["line"], 2);
        assert_eq!(
            entries[2]["concern"],
            "the initramfs stops at a shell; auditing is turned off"
        );
        assert_eq!(entries[3]["value"], "no");

        let named = read(
            "/usr/lib/dracut/modules.d/01lab/lab-dracut.conf",
            "[Service]\nX=1\n",
        );
        assert_eq!(named[0]["form"], "script");

        let script = read(
            "/usr/lib/dracut/modules.d/99lab/module-setup.sh",
            "#!/bin/bash\ninstall() { inst_hook pre-pivot 99 \"$moddir/lab.sh\"; }\n",
        );
        assert_eq!(script[0]["form"], "script");
        assert_eq!(script[0]["module"], "99lab");
        assert_eq!(script[0]["setting"], "module-setup.sh");
        assert_eq!(script[0]["sha256"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn initramfs_tools_modules_hooks_and_settings() {
        let modules = read(
            "/etc/initramfs-tools/modules",
            "# modules\nlab_driver\nloop max_loop=8\n",
        );
        assert_eq!(modules.len(), 2);
        assert_eq!(modules[0]["form"], "kernel_module");
        assert_eq!(modules[1]["setting"], "loop");
        assert_eq!(modules[1]["value"], "max_loop=8");
        assert_eq!(modules[0]["program"], "initramfs-tools");

        let hook = read(
            "/etc/initramfs-tools/hooks/lab",
            "#!/bin/sh\ncopy_exec /usr/local/bin/lab\n",
        );
        assert_eq!(hook[0]["form"], "script");
        assert_eq!(hook[0]["module"], Value::Null);
        let boot = read(
            "/usr/share/initramfs-tools/scripts/init-top/lab",
            "#!/bin/sh\n",
        );
        assert_eq!(boot[0]["module"], "init-top");

        let conf = read(
            "/etc/initramfs-tools/initramfs.conf",
            "MODULES=most\nBUSYBOX=auto\n",
        );
        assert_eq!(conf.len(), 2);
        assert_eq!(conf[0]["form"], "setting");
    }

    #[test]
    fn mkinitcpio() {
        let conf = read(
            "/etc/mkinitcpio.conf",
            "MODULES=()\nHOOKS=(base udev autodetect lab filesystems)\n",
        );
        assert_eq!(conf[1]["program"], "mkinitcpio");
        assert_eq!(conf[1]["value"], "(base udev autodetect lab filesystems)");
        let hook = read("/etc/initcpio/hooks/lab", "run_hook() { :; }\n");
        assert_eq!(hook[0]["form"], "script");
        assert_eq!(hook[0]["module"], "hooks");
    }
}
