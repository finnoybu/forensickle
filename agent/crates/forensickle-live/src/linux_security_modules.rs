//! `security_modules`: the kernel's security modules and what they are
//! set to: which modules are loaded (`/sys/kernel/security/lsm`); for
//! SELinux, whether it enforces now and whether it is set to at start,
//! the policy, each boolean, and each policy module with its priority;
//! for AppArmor, each profile loaded and its mode, the profiles turned
//! off or put in complain mode at start, and the processes it confines.
//!
//! Turning these down is a step most intrusions on a hardened server
//! take: `setenforce 0`, a boolean turned on to let a web server run
//! programs, a policy module that makes a domain permissive, an
//! AppArmor profile disabled. The state now is set against what the
//! files say, so a change made only to the running system shows.
//!
//! One entry for each module, setting, boolean, policy module, profile
//! or confined process:
//!   module      `lsm`, `selinux` or `apparmor`
//!   form        `lsm` (a loaded module), `setting`, `boolean`,
//!               `policy_module`, `profile`, `disabled_profile`,
//!               `complain_profile` (forced into complain mode at
//!               start) or `process`
//!   name        the module's, setting's, boolean's, policy module's or
//!               profile's name; for a process, its profile or label
//!   value       a setting's value; a boolean `on` or `off`; a policy
//!               module's language; an LSM's place in the order
//!   mode        an AppArmor profile's or process's mode (`enforce`,
//!               `complain`, `kill`, `unconfined` and the rest)
//!   attach      the programs an AppArmor profile attaches to
//!   hash        the hash of an AppArmor profile's compiled policy
//!               (SHA-256, or SHA-1 on older kernels)
//!   priority    a policy module's priority: 100 for the distribution's,
//!               400 for those added with `semodule -i`
//!   enabled     whether a policy module is enabled; a boolean's state
//!               after the pending changes are committed
//!   local       a boolean set with `semanage boolean` (kept in
//!               `booleans.local`), or a policy module at priority 400
//!   pid, process  a confined process's id and name
//!   concern     SELinux not enforcing now though set to at start, or
//!               set not to enforce; a policy module that makes a
//!               domain permissive
//!   path        the file it was read from

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::Path;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "module", "form", "name", "value", "mode", "attach", "hash", "priority", "enabled", "local",
    "pid", "process", "concern", "path", "error",
];

pub struct SecurityModules;

fn read(root: &Path, relative: &str) -> Option<String> {
    std::fs::read_to_string(root.join(relative))
        .ok()
        .map(|s| s.trim_end_matches(['\n', '\0']).to_string())
}

fn row(module: &str, form: &str, name: &str, path: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert((*field).into(), Value::Null);
    }
    entry.insert("module".into(), json!(module));
    entry.insert("form".into(), json!(form));
    entry.insert("name".into(), json!(name));
    entry.insert("path".into(), json!(path));
    entry
}

fn sorted_names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .map(|list| {
            list.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn lsm(root: &Path, entries: &mut Vec<Value>) {
    let path = "/sys/kernel/security/lsm";
    let Some(list) = read(root, &path[1..]) else {
        return;
    };
    for (place, name) in list.split(',').filter(|n| !n.is_empty()).enumerate() {
        let mut entry = row("lsm", "lsm", name, path);
        entry.insert("value".into(), json!(place + 1));
        entries.push(Value::Object(entry));
    }
}

/// `KEY=value` settings of `/etc/selinux/config`.
fn selinux_config(root: &Path) -> Vec<(String, String)> {
    read(root, "etc/selinux/config")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with('#') {
                return None;
            }
            let (k, v) = l.split_once('=')?;
            Some((k.trim().to_string(), v.trim().trim_matches('"').to_string()))
        })
        .collect()
}

fn selinux(root: &Path, entries: &mut Vec<Value>) {
    let fs = root.join("sys/fs/selinux");
    let config = selinux_config(root);
    let live = fs.join("enforce").exists();
    if !live && config.is_empty() {
        return;
    }
    let setting = |name: &str, value: Option<String>, path: &str, concern: Option<&str>| {
        let mut entry = row("selinux", "setting", name, path);
        entry.insert("value".into(), json!(value));
        entry.insert("concern".into(), json!(concern));
        Value::Object(entry)
    };
    let mode_now = if live {
        match read(root, "sys/fs/selinux/enforce").as_deref() {
            Some("1") => Some("enforcing"),
            Some("0") => Some("permissive"),
            _ => None,
        }
    } else {
        Some("disabled")
    };
    let configured = config
        .iter()
        .find(|(k, _)| k == "SELINUX")
        .map(|(_, v)| v.to_ascii_lowercase());
    let concern_now = match (mode_now, configured.as_deref()) {
        (Some("permissive"), Some("enforcing")) => {
            Some("not enforcing now, though set to enforce at start (setenforce 0)")
        }
        (Some("disabled"), Some("enforcing" | "permissive")) => {
            Some("not running, though set to run at start")
        }
        _ => None,
    };
    entries.push(setting(
        "mode",
        mode_now.map(str::to_string),
        "/sys/fs/selinux/enforce",
        concern_now,
    ));
    for (key, value) in &config {
        let concern = (key == "SELINUX"
            && matches!(
                value.to_ascii_lowercase().as_str(),
                "permissive" | "disabled"
            ))
        .then_some("set not to enforce at start");
        entries.push(setting(
            key,
            Some(value.clone()),
            "/etc/selinux/config",
            concern,
        ));
    }
    if live {
        for (name, file) in [
            ("policy_version", "policyvers"),
            ("mls", "mls"),
            ("deny_unknown", "deny_unknown"),
            ("reject_unknown", "reject_unknown"),
            ("checkreqprot", "checkreqprot"),
        ] {
            if let Some(value) = read(root, &format!("sys/fs/selinux/{file}")) {
                entries.push(setting(
                    name,
                    Some(value),
                    &format!("/sys/fs/selinux/{file}"),
                    None,
                ));
            }
        }
    }
    let policy = config
        .iter()
        .find(|(k, _)| k == "SELINUXTYPE")
        .map(|(_, v)| v.clone());
    // The policy store: under /var/lib/selinux since policycoreutils 2.7,
    // under /etc/selinux before (RHEL 7).
    let store = policy.as_ref().map(|p| {
        let newer = format!("var/lib/selinux/{p}/active");
        if root.join(&newer).is_dir() {
            newer
        } else {
            format!("etc/selinux/{p}/active")
        }
    });
    // Booleans set with `semanage boolean -m`.
    let local: Vec<String> = store
        .as_ref()
        .and_then(|s| read(root, &format!("{s}/booleans.local")))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split('=').next().map(|n| n.trim().to_string()))
        .filter(|n| !n.is_empty() && !n.starts_with('#'))
        .collect();
    for name in sorted_names(&fs.join("booleans")) {
        let path = format!("/sys/fs/selinux/booleans/{name}");
        let text = read(root, &path[1..]).unwrap_or_default();
        let mut words = text.split_whitespace();
        let current = words.next();
        let pending = words.next();
        let mut entry = row("selinux", "boolean", &name, &path);
        entry.insert(
            "value".into(),
            json!(current.map(|c| if c == "1" { "on" } else { "off" })),
        );
        entry.insert("enabled".into(), json!(pending.map(|p| p == "1")));
        entry.insert("local".into(), json!(local.contains(&name)));
        entries.push(Value::Object(entry));
    }
    let Some(store) = store else {
        return;
    };
    let modules = root.join(&store).join("modules");
    let disabled: Vec<String> = sorted_names(&modules.join("disabled"));
    for priority in sorted_names(&modules) {
        let Ok(number) = priority.parse::<i64>() else {
            continue;
        };
        for name in sorted_names(&modules.join(&priority)) {
            let relative = format!("{store}/modules/{priority}/{name}");
            let mut entry = row("selinux", "policy_module", &name, &format!("/{relative}"));
            entry.insert(
                "value".into(),
                json!(read(root, &format!("{relative}/lang_ext"))),
            );
            entry.insert("priority".into(), json!(number));
            entry.insert("enabled".into(), json!(!disabled.contains(&name)));
            entry.insert("local".into(), json!(number == 400));
            // `semanage permissive -a` adds `permissive_<type>`; the
            // distribution's own `permissivedomains` is marked only where
            // it was replaced by hand.
            let permissive =
                name.starts_with("permissive_") || (name == "permissivedomains" && number >= 400);
            entry.insert(
                "concern".into(),
                json!(permissive.then_some(
                    "makes a domain permissive: what it is denied is logged, not stopped"
                )),
            );
            entries.push(Value::Object(entry));
        }
    }
}

/// A label as the kernel writes it, `name (mode)`, in its two parts.
fn label_and_mode(text: &str) -> (String, Option<String>) {
    let text = text.trim();
    match text.rsplit_once(" (") {
        Some((name, mode)) if mode.ends_with(')') => (
            name.to_string(),
            Some(mode.trim_end_matches(')').to_string()),
        ),
        _ => (text.to_string(), None),
    }
}

fn apparmor(root: &Path, entries: &mut Vec<Value>) {
    let enabled = read(root, "sys/module/apparmor/parameters/enabled");
    let profiles = read(root, "sys/kernel/security/apparmor/profiles");
    let has_files = root.join("etc/apparmor.d").is_dir();
    if enabled.is_none() && profiles.is_none() && !has_files {
        return;
    }
    if let Some(value) = &enabled {
        let mut entry = row(
            "apparmor",
            "setting",
            "enabled",
            "/sys/module/apparmor/parameters/enabled",
        );
        entry.insert("value".into(), json!(value));
        entries.push(Value::Object(entry));
    }
    for (name, file) in [
        ("mode", "mode"),
        ("audit", "audit"),
        ("lock_policy", "lock_policy"),
    ] {
        if let Some(value) = read(root, &format!("sys/module/apparmor/parameters/{file}")) {
            let path = format!("/sys/module/apparmor/parameters/{file}");
            let mut entry = row("apparmor", "setting", name, &path);
            entry.insert("value".into(), json!(value));
            entries.push(Value::Object(entry));
        }
    }
    // Each loaded profile's attachment and hash, by name.
    let mut loaded = std::collections::HashMap::new();
    let policy = "sys/kernel/security/apparmor/policy/profiles";
    for folder in sorted_names(&root.join(policy)) {
        let base = format!("{policy}/{folder}");
        let Some(name) = read(root, &format!("{base}/name")) else {
            continue;
        };
        let hash =
            read(root, &format!("{base}/sha256")).or_else(|| read(root, &format!("{base}/sha1")));
        loaded.insert(name, (read(root, &format!("{base}/attach")), hash));
    }
    for line in profiles.as_deref().unwrap_or("").lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (name, mode) = label_and_mode(line);
        let mut entry = row(
            "apparmor",
            "profile",
            &name,
            "/sys/kernel/security/apparmor/profiles",
        );
        entry.insert("mode".into(), json!(mode));
        if let Some((attach, hash)) = loaded.get(&name) {
            entry.insert("attach".into(), json!(attach));
            entry.insert("hash".into(), json!(hash));
        }
        entries.push(Value::Object(entry));
    }
    for (folder, form) in [
        ("disable", "disabled_profile"),
        ("force-complain", "complain_profile"),
    ] {
        for name in sorted_names(&root.join("etc/apparmor.d").join(folder)) {
            let path = format!("/etc/apparmor.d/{folder}/{name}");
            let mut entry = row("apparmor", form, &name, &path);
            if let Ok(target) = std::fs::read_link(root.join(&path[1..])) {
                entry.insert("value".into(), json!(target.to_string_lossy()));
            }
            entries.push(Value::Object(entry));
        }
    }
    // The processes a profile confines.
    let mut pids: Vec<u32> = std::fs::read_dir(root.join("proc"))
        .map(|list| {
            list.flatten()
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    pids.sort_unstable();
    for pid in pids {
        let label = read(root, &format!("proc/{pid}/attr/apparmor/current"))
            .or_else(|| read(root, &format!("proc/{pid}/attr/current")));
        let Some(label) = label else {
            continue;
        };
        let (name, mode) = label_and_mode(&label);
        // An SELinux context, or a process no profile confines.
        if name == "unconfined" || name.is_empty() || (mode.is_none() && name.contains(':')) {
            continue;
        }
        let mut entry = row(
            "apparmor",
            "process",
            &name,
            &format!("/proc/{pid}/attr/current"),
        );
        entry.insert("mode".into(), json!(mode));
        entry.insert("pid".into(), json!(pid));
        entry.insert(
            "process".into(),
            json!(read(root, &format!("proc/{pid}/comm"))),
        );
        entries.push(Value::Object(entry));
    }
}

fn collect_from(root: &Path) -> Vec<Value> {
    let mut entries = Vec::new();
    lsm(root, &mut entries);
    selinux(root, &mut entries);
    apparmor(root, &mut entries);
    entries
}

impl LiveCollector for SecurityModules {
    fn artifact_id(&self) -> &'static str {
        "security_modules"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        Ok(collect_from(Path::new("/")))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn put(root: &Path, relative: &str, text: &str) {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn selinux_and_apparmor_as_the_kernel_shows_them() {
        let root = std::env::temp_dir().join(format!("fs-lsm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        put(
            &root,
            "sys/kernel/security/lsm",
            "lockdown,capability,yama,selinux,apparmor",
        );
        put(&root, "sys/fs/selinux/enforce", "0");
        put(&root, "sys/fs/selinux/policyvers", "33");
        put(&root, "sys/fs/selinux/booleans/httpd_execmem", "1 1");
        put(&root, "sys/fs/selinux/booleans/ssh_sysadm_login", "0 0");
        put(
            &root,
            "etc/selinux/config",
            "# lab\nSELINUX=enforcing\nSELINUXTYPE=targeted\n",
        );
        let store = "var/lib/selinux/targeted/active";
        put(
            &root,
            &format!("{store}/booleans.local"),
            "httpd_execmem=1\n",
        );
        put(&root, &format!("{store}/modules/100/base/lang_ext"), "pp");
        put(
            &root,
            &format!("{store}/modules/100/sandbox/lang_ext"),
            "pp",
        );
        put(
            &root,
            &format!("{store}/modules/400/permissive_httpd_t/lang_ext"),
            "cil",
        );
        put(&root, &format!("{store}/modules/disabled/sandbox"), "");
        put(&root, "sys/module/apparmor/parameters/enabled", "Y");
        put(
            &root,
            "sys/kernel/security/apparmor/profiles",
            "/usr/sbin/cupsd (enforce)\nlab-tool (complain)\n",
        );
        put(&root, "etc/apparmor.d/disable/usr.sbin.rsyslogd", "");
        let cupsd = "sys/kernel/security/apparmor/policy/profiles/usr.sbin.cupsd.3";
        put(&root, &format!("{cupsd}/name"), "/usr/sbin/cupsd\n");
        put(&root, &format!("{cupsd}/attach"), "/usr/sbin/cupsd\n");
        put(&root, &format!("{cupsd}/sha256"), "00ff\n");
        put(&root, "proc/42/attr/current", "/usr/sbin/cupsd (enforce)\n");
        put(&root, "proc/42/comm", "cupsd\n");
        put(&root, "proc/7/attr/current", "unconfined\n");
        let entries = collect_from(&root);
        std::fs::remove_dir_all(&root).unwrap();
        forensickle_parsers::assert_declared_fields("security_modules", FIELDS, &entries);
        let find = |form: &str, name: &str| {
            entries
                .iter()
                .find(|e| e["form"] == form && e["name"] == name)
                .unwrap_or_else(|| panic!("{form} {name}"))
        };
        assert_eq!(find("lsm", "selinux")["value"], 4);
        let mode = find("setting", "mode");
        assert_eq!(mode["value"], "permissive");
        assert_eq!(
            mode["concern"],
            "not enforcing now, though set to enforce at start (setenforce 0)"
        );
        assert_eq!(find("setting", "SELINUX")["concern"], Value::Null);
        assert_eq!(find("setting", "policy_version")["value"], "33");
        let boolean = find("boolean", "httpd_execmem");
        assert_eq!(boolean["value"], "on");
        assert_eq!(boolean["local"], true);
        assert_eq!(find("boolean", "ssh_sysadm_login")["local"], false);
        assert_eq!(find("policy_module", "sandbox")["enabled"], false);
        let permissive = find("policy_module", "permissive_httpd_t");
        assert_eq!(permissive["priority"], 400);
        assert_eq!(permissive["local"], true);
        assert_eq!(permissive["value"], "cil");
        assert!(permissive["concern"]
            .as_str()
            .unwrap()
            .starts_with("makes a domain permissive"));
        assert_eq!(find("profile", "lab-tool")["mode"], "complain");
        let cupsd = find("profile", "/usr/sbin/cupsd");
        assert_eq!(cupsd["attach"], "/usr/sbin/cupsd");
        assert_eq!(cupsd["hash"], "00ff");
        assert_eq!(
            find("disabled_profile", "usr.sbin.rsyslogd")["module"],
            "apparmor"
        );
        let process = find("process", "/usr/sbin/cupsd");
        assert_eq!(process["pid"], 42);
        assert_eq!(process["process"], "cupsd");
        assert_eq!(process["mode"], "enforce");
        assert_eq!(entries.iter().filter(|e| e["form"] == "process").count(), 1);

        // RHEL 7 keeps the store under /etc/selinux.
        let root = std::env::temp_dir().join(format!("fs-lsm7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        put(&root, "sys/fs/selinux/enforce", "1");
        put(
            &root,
            "etc/selinux/config",
            "SELINUX=enforcing\nSELINUXTYPE=targeted\n",
        );
        put(
            &root,
            "etc/selinux/targeted/active/modules/100/rpm/lang_ext",
            "pp",
        );
        put(
            &root,
            "etc/selinux/targeted/active/modules/100/permissivedomains/lang_ext",
            "cil",
        );
        let old = collect_from(&root);
        std::fs::remove_dir_all(&root).unwrap();
        let modules: Vec<_> = old
            .iter()
            .filter(|e| e["form"] == "policy_module")
            .collect();
        assert_eq!(modules.len(), 2);
        assert!(modules.iter().all(|e| e["concern"].is_null()));
    }
}
