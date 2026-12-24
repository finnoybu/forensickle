//! `boot_config`: how a Linux machine starts its kernel, and with what
//! options. The boot loader's settings decide which kernel and initramfs
//! run and what the kernel is told: a menu entry added to start an
//! intruder's kernel, `init=` pointing at a program of their choosing, or
//! options that turn off SELinux, AppArmor, auditing or the check of a
//! module's signature are set here, before anything on the running system
//! can see them.
//!
//! Read from:
//! - GRUB's settings: `/etc/default/grub` and `/etc/default/grub.d`,
//!   from which `grub-mkconfig` writes the menu
//! - the menu it wrote, and the files GRUB reads beside it:
//!   `/boot/grub/grub.cfg`, `/boot/grub2/grub.cfg`, the EFI partition's
//!   `grub.cfg`, `custom.cfg` and `user.cfg`
//! - GRUB's environment block (`grubenv`): the entry it starts next, and
//!   on Red Hat 8 the kernel's options
//! - the scripts `grub-mkconfig` runs (`/etc/grub.d`), with their hash
//! - Boot Loader Specification entries (`/boot/loader/entries`), which
//!   GRUB on Red Hat and Fedora and systemd-boot read, and systemd-boot's
//!   `loader.conf`
//! - `/etc/kernel/cmdline`, the options a unified kernel image is built
//!   with, and `/proc/cmdline`, the options the running kernel was started
//!   with
//!
//! One entry for each setting, menu entry and script:
//!   program       `grub`, `systemd-boot` or `kernel`
//!   form          `setting` (a setting in a settings file),
//!                 `menu_entry` (something the menu can start),
//!                 `environment` (a value in grubenv), `password` (a
//!                 user GRUB asks for a password), `script` (a script in
//!                 /etc/grub.d), `command_line` (a kernel command line)
//!   setting       the setting's or variable's name; the user, for a
//!                 password
//!   value         as stored; a password's hash as stored
//!   title         a menu entry's title, with the submenus it is in
//!                 (`Advanced options for Debian GNU/Linux>Debian ...`)
//!   kernel, initrd
//!                 what a menu entry starts
//!   options       the options it gives the kernel
//!   concern       for kernel options that open the machine: SELinux,
//!                 AppArmor or auditing turned off, modules let in
//!                 unsigned, a program started in place of init, a root
//!                 shell left on a console; for the running kernel also a
//!                 start in single-user or emergency mode
//!   line          the line it is on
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
    "title",
    "kernel",
    "initrd",
    "options",
    "concern",
    "line",
    "sha256",
    "error",
];

pub struct BootConfig;

/// What a set of kernel options does to open the machine. `running` adds
/// the starts that are ordinary as menu entries (recovery, single user)
/// but say something when the running kernel was started that way.
pub(crate) fn concern(options: &str, running: bool) -> Option<String> {
    let mut said: Vec<&str> = Vec::new();
    for option in options.split_whitespace() {
        let (key, value) = option.split_once('=').unwrap_or((option, ""));
        let value = value.trim_matches('"');
        let what = match key {
            "init" | "rdinit" if !value.ends_with("/systemd") && !value.is_empty() => {
                Some("a program is started in place of init")
            }
            "selinux" if value == "0" => Some("SELinux is turned off"),
            "enforcing" if value == "0" => Some("SELinux only reports"),
            "apparmor" if value == "0" => Some("AppArmor is turned off"),
            "security" if value == "none" || value.is_empty() => {
                Some("no security module is loaded")
            }
            "audit" if value == "0" => Some("auditing is turned off"),
            "module.sig_enforce" if value == "0" => Some("modules need not be signed"),
            "ima_appraise" if value == "off" || value == "fix" || value == "log" => {
                Some("IMA does not enforce")
            }
            "systemd.debug_shell" | "systemd.debug-shell" if value != "0" && value != "false" => {
                Some("a root shell is left on a console")
            }
            "systemd.mask" => Some("units are masked from the command line"),
            "rd.break" | "rd.shell" if value != "0" => Some("the initramfs stops at a shell"),
            "single" | "emergency" | "s" | "S" | "1" if running && value.is_empty() => {
                Some("started in single-user or emergency mode")
            }
            "systemd.unit"
                if running && (value.starts_with("rescue") || value.starts_with("emergency")) =>
            {
                Some("started in single-user or emergency mode")
            }
            _ => None,
        };
        if let Some(what) = what {
            if !said.contains(&what) {
                said.push(what);
            }
        }
    }
    (!said.is_empty()).then(|| said.join("; "))
}

/// Words as GRUB's shell-like language splits them.
fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            (Some(_), c) => word.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            (None, c) if c.is_whitespace() => {
                if started || !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (None, c) => word.push(c),
        }
    }
    if started || !word.is_empty() {
        out.push(word);
    }
    out
}

/// A shell `NAME=value` line's value, with its quotes taken off.
fn assigned(value: &str) -> String {
    words(value).join(" ")
}

struct Rows<'a> {
    source: &'a SourceFile,
    program: &'static str,
    out: Vec<Value>,
}

impl Rows<'_> {
    fn row(&mut self, form: &str, line: Option<usize>) -> &mut Map<String, Value> {
        let mut entry = begin(self.source, FIELDS);
        entry.insert("program".into(), json!(self.program));
        entry.insert("form".into(), json!(form));
        entry.insert("line".into(), json!(line));
        self.out.push(Value::Object(entry));
        self.out.last_mut().unwrap().as_object_mut().unwrap()
    }

    fn setting(&mut self, form: &str, name: &str, value: &str, line: usize, options: bool) {
        let concern = options.then(|| concern(value, false)).flatten();
        let entry = self.row(form, Some(line));
        entry.insert("setting".into(), json!(name));
        entry.insert("value".into(), json!(value));
        entry.insert("concern".into(), json!(concern));
    }
}

/// `/etc/default/grub` and the files of `grub.d`: shell assignments.
fn grub_settings(rows: &mut Rows, text: &str) {
    for (index, raw) in text.lines().enumerate() {
        let said = raw.trim();
        if said.is_empty() || said.starts_with('#') {
            continue;
        }
        let said = said.strip_prefix("export ").unwrap_or(said);
        let Some((name, value)) = said.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            continue;
        }
        let value = assigned(value);
        let options = name.starts_with("GRUB_CMDLINE_LINUX");
        rows.setting("setting", name, &value, index + 1, options);
    }
}

/// A menu GRUB reads: its entries, with the submenus they are in, and the
/// settings and passwords set at its top.
fn grub_menu(rows: &mut Rows, text: &str) {
    struct Entry {
        title: String,
        line: usize,
        kernel: Option<String>,
        initrd: Vec<String>,
        options: Option<String>,
    }
    // What each open brace is: a submenu's title, an entry, or another
    // block (a function).
    enum Block {
        Submenu(String),
        Entry(Entry),
        Other,
    }
    let mut blocks: Vec<Block> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let said = raw.trim();
        if said.is_empty() || said.starts_with('#') {
            continue;
        }
        let parts = words(said);
        let Some(command) = parts.first().map(String::as_str) else {
            continue;
        };
        let opens = said.ends_with('{');
        match command {
            "menuentry" | "submenu" if opens => {
                let title = parts.get(1).cloned().unwrap_or_default();
                if command == "submenu" {
                    blocks.push(Block::Submenu(title));
                } else {
                    blocks.push(Block::Entry(Entry {
                        title,
                        line: index + 1,
                        kernel: None,
                        initrd: Vec::new(),
                        options: None,
                    }));
                }
            }
            "}" => match blocks.pop() {
                Some(Block::Entry(entry)) => {
                    let mut title: Vec<&str> = blocks
                        .iter()
                        .filter_map(|b| match b {
                            Block::Submenu(t) => Some(t.as_str()),
                            _ => None,
                        })
                        .collect();
                    title.push(&entry.title);
                    let concern = entry.options.as_deref().and_then(|o| concern(o, false));
                    let row = rows.row("menu_entry", Some(entry.line));
                    row.insert("title".into(), json!(title.join(">")));
                    row.insert("kernel".into(), json!(entry.kernel));
                    row.insert(
                        "initrd".into(),
                        json!((!entry.initrd.is_empty()).then(|| entry.initrd.join(" "))),
                    );
                    row.insert("options".into(), json!(entry.options));
                    row.insert("concern".into(), json!(concern));
                }
                _ => {}
            },
            "linux" | "linux16" | "linuxefi" | "multiboot" | "multiboot2" | "chainloader" => {
                if let Some(Block::Entry(entry)) = blocks.last_mut() {
                    entry.kernel = parts.get(1).cloned();
                    // The options as written, after the kernel's path.
                    let after = said
                        .split_once(char::is_whitespace)
                        .map(|(_, rest)| rest.trim())
                        .unwrap_or("");
                    let options = after
                        .split_once(char::is_whitespace)
                        .map(|(_, rest)| rest.trim().to_string())
                        .unwrap_or_default();
                    entry.options = Some(options);
                }
            }
            "initrd" | "initrd16" | "initrdefi" => {
                if let Some(Block::Entry(entry)) = blocks.last_mut() {
                    entry.initrd.extend(parts[1..].iter().cloned());
                }
            }
            "set" if blocks.is_empty() => {
                if let Some((name, value)) = parts.get(1).and_then(|p| p.split_once('=')) {
                    if matches!(
                        name,
                        "default" | "timeout" | "timeout_style" | "superusers" | "fallback"
                    ) {
                        rows.setting("setting", name, value, index + 1, false);
                    }
                }
            }
            "password" | "password_pbkdf2" => {
                let user = parts.get(1).cloned().unwrap_or_default();
                let value = parts.get(2).cloned().unwrap_or_default();
                let row = rows.row("password", Some(index + 1));
                row.insert("setting".into(), json!(user));
                row.insert("value".into(), json!(value));
            }
            // RHEL's user.cfg keeps the root password's hash this way.
            _ if command.starts_with("GRUB2_PASSWORD=") => {
                let row = rows.row("password", Some(index + 1));
                row.insert("setting".into(), json!("root"));
                row.insert(
                    "value".into(),
                    json!(command.trim_start_matches("GRUB2_PASSWORD=")),
                );
            }
            _ if opens => blocks.push(Block::Other),
            _ => {}
        }
    }
}

/// GRUB's environment block: `name=value` lines, padded with `#`.
fn grub_environment(rows: &mut Rows, text: &str) {
    for (index, raw) in text.lines().enumerate() {
        if raw.starts_with('#') || raw.trim().is_empty() {
            continue;
        }
        if let Some((name, value)) = raw.split_once('=') {
            let options = name == "kernelopts";
            rows.setting("environment", name, value, index + 1, options);
        }
    }
}

/// A Boot Loader Specification entry: `key value` lines.
fn loader_entry(rows: &mut Rows, text: &str) {
    let (mut title, mut kernel, mut options) = (None, None, Vec::new());
    let mut initrd = Vec::new();
    let mut first = None;
    for (index, raw) in text.lines().enumerate() {
        let said = raw.trim();
        if said.is_empty() || said.starts_with('#') {
            continue;
        }
        first.get_or_insert(index + 1);
        let (key, value) = said
            .split_once(char::is_whitespace)
            .map(|(k, v)| (k, v.trim()))
            .unwrap_or((said, ""));
        match key {
            "title" => title = Some(value.to_string()),
            "linux" | "efi" | "uki" => kernel = Some(value.to_string()),
            "initrd" => initrd.push(value.to_string()),
            "options" => options.push(value.to_string()),
            _ => {}
        }
    }
    let options = (!options.is_empty()).then(|| options.join(" "));
    let concern = options.as_deref().and_then(|o| concern(o, false));
    let row = rows.row("menu_entry", first);
    row.insert("title".into(), json!(title));
    row.insert("kernel".into(), json!(kernel));
    row.insert(
        "initrd".into(),
        json!((!initrd.is_empty()).then(|| initrd.join(" "))),
    );
    row.insert("options".into(), json!(options));
    row.insert("concern".into(), json!(concern));
}

/// systemd-boot's `loader.conf`: `key value` lines.
fn loader_settings(rows: &mut Rows, text: &str) {
    for (index, raw) in text.lines().enumerate() {
        let said = raw.trim();
        if said.is_empty() || said.starts_with('#') {
            continue;
        }
        let (key, value) = said
            .split_once(char::is_whitespace)
            .map(|(k, v)| (k, v.trim()))
            .unwrap_or((said, ""));
        rows.setting("setting", key, value, index + 1, false);
    }
}

impl Parser for BootConfig {
    fn artifact_id(&self) -> &'static str {
        "boot_config"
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
            let name = file_name(path);
            let program = if path.contains("/loader/") {
                "systemd-boot"
            } else if path == "/proc/cmdline" || path == "/etc/kernel/cmdline" {
                "kernel"
            } else {
                "grub"
            };
            let bytes = match bytes_of(source) {
                Ok(bytes) => bytes,
                Err(why) => {
                    entries.push(failed(source, FIELDS, why.to_string()));
                    continue;
                }
            };
            let text = String::from_utf8_lossy(&bytes);
            let mut rows = Rows {
                source,
                program,
                out: Vec::new(),
            };
            if path.starts_with("/etc/grub.d/") {
                let row = rows.row("script", None);
                row.insert("setting".into(), json!(name));
                row.insert(
                    "sha256".into(),
                    json!(forensickle_core::hash::hex(&Sha256::digest(&bytes))),
                );
            } else if program == "kernel" {
                let options = text.trim().to_string();
                let concern = concern(&options, path == "/proc/cmdline");
                let row = rows.row("command_line", Some(1));
                row.insert("options".into(), json!(options));
                row.insert("concern".into(), json!(concern));
            } else if name == "grubenv" {
                grub_environment(&mut rows, &text);
            } else if path.contains("/loader/entries/") {
                loader_entry(&mut rows, &text);
            } else if name == "loader.conf" {
                loader_settings(&mut rows, &text);
            } else if path.starts_with("/etc/default/") {
                grub_settings(&mut rows, &text);
            } else {
                grub_menu(&mut rows, &text);
            }
            entries.extend(rows.out);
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
        let entries = BootConfig.parse(&[source]).unwrap();
        assert_declared_fields("boot_config", FIELDS, &entries);
        entries
    }

    #[test]
    fn grub_settings_with_kernel_options() {
        let entries = read(
            "/etc/default/grub",
            "GRUB_DEFAULT=0\nGRUB_TIMEOUT=5\n# a note\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\nGRUB_CMDLINE_LINUX=\"audit=0 init=/tmp/.x\"\n",
        );
        assert_eq!(entries.len(), 4);
        let find = |s: &str| entries.iter().find(|e| e["setting"] == s).unwrap();
        assert_eq!(find("GRUB_CMDLINE_LINUX_DEFAULT")["value"], "quiet splash");
        assert_eq!(find("GRUB_CMDLINE_LINUX_DEFAULT")["concern"], Value::Null);
        let opened = find("GRUB_CMDLINE_LINUX");
        assert_eq!(
            opened["concern"],
            "auditing is turned off; a program is started in place of init"
        );
        assert_eq!(opened["line"], 5);
        assert_eq!(opened["form"], "setting");
    }

    #[test]
    fn a_menu_with_submenus_and_a_password() {
        let entries = read(
            "/boot/grub/grub.cfg",
            "set default=\"0\"\nset superusers=\"root\"\npassword_pbkdf2 root grub.pbkdf2.sha512.10000.AA.BB\nfunction load_video {\n  insmod all_video\n}\nmenuentry 'Lab Linux' --class os $menuentry_id_option 'lab-simple' {\n\tload_video\n\tlinux\t/boot/vmlinuz-6.1 root=UUID=1234 ro quiet\n\tinitrd\t/boot/initrd.img-6.1\n}\nsubmenu 'Advanced options for Lab Linux' {\n\tmenuentry 'Lab Linux, with Linux 6.1 (recovery mode)' {\n\t\tlinux\t/boot/vmlinuz-6.1 root=UUID=1234 ro single\n\t\tinitrd\t/boot/intel-ucode.img /boot/initrd.img-6.1\n\t}\n\tmenuentry 'Lab Linux, quiet' {\n\t\tlinux16 /boot/vmlinuz-6.1 root=UUID=1234 ro selinux=0\n\t}\n}\n",
        );
        let menu: Vec<&Value> = entries
            .iter()
            .filter(|e| e["form"] == "menu_entry")
            .collect();
        assert_eq!(menu.len(), 3);
        assert_eq!(menu[0]["title"], "Lab Linux");
        assert_eq!(menu[0]["kernel"], "/boot/vmlinuz-6.1");
        assert_eq!(menu[0]["options"], "root=UUID=1234 ro quiet");
        assert_eq!(menu[0]["initrd"], "/boot/initrd.img-6.1");
        assert_eq!(
            menu[1]["title"],
            "Advanced options for Lab Linux>Lab Linux, with Linux 6.1 (recovery mode)"
        );
        assert_eq!(menu[1]["concern"], Value::Null);
        assert_eq!(
            menu[1]["initrd"],
            "/boot/intel-ucode.img /boot/initrd.img-6.1"
        );
        assert_eq!(menu[2]["concern"], "SELinux is turned off");
        let password = entries.iter().find(|e| e["form"] == "password").unwrap();
        assert_eq!(password["setting"], "root");
        assert_eq!(password["value"], "grub.pbkdf2.sha512.10000.AA.BB");
        assert!(entries
            .iter()
            .any(|e| e["setting"] == "superusers" && e["value"] == "root"));
    }

    #[test]
    fn loader_entries_environment_and_command_lines() {
        let entries = read(
            "/boot/loader/entries/lab-6.1.conf",
            "title Lab Linux (6.1)\nversion 6.1\nlinux /vmlinuz-6.1\ninitrd /initramfs-6.1.img\noptions root=UUID=1234 ro module.sig_enforce=0\n",
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["program"], "systemd-boot");
        assert_eq!(entries[0]["title"], "Lab Linux (6.1)");
        assert_eq!(entries[0]["concern"], "modules need not be signed");

        let entries = read(
            "/boot/grub2/grubenv",
            "# GRUB Environment Block\nsaved_entry=lab-6.1\nkernelopts=root=UUID=1234 ro\n######\n",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["form"], "environment");
        assert_eq!(entries[0]["value"], "lab-6.1");

        let running = read(
            "/proc/cmdline",
            "BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro single\n",
        );
        assert_eq!(running[0]["form"], "command_line");
        assert_eq!(
            running[0]["concern"],
            "started in single-user or emergency mode"
        );
        let script = read("/etc/grub.d/40_custom", "#!/bin/sh\nexec tail -n +3 $0\n");
        assert_eq!(script[0]["form"], "script");
        assert_eq!(script[0]["setting"], "40_custom");
        assert_eq!(script[0]["sha256"].as_str().unwrap().len(), 64);
    }
}
