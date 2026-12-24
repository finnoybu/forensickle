//! `kernel_hooks`: where the running kernel's functions are hooked, and
//! the modules that own kernel code. Rootkits loaded as kernel modules
//! (Diamorphine, Reptile, PUMAKIT and their kind) hook system calls and
//! kernel functions through ftrace and kprobes, and hide themselves from
//! the list of modules; the tracing files still show the hooks, and the
//! hidden module's functions still show among those ftrace can trace.
//! This is what UAC's `ftrace` artifacts read.
//!
//! One entry for each line, by `record`:
//! - `ftrace_hook`: each function with an ftrace callback attached now
//!   (`enabled_functions`): `function`, its `module`, and the rest as
//!   written in `detail` (the count, flags, trampoline and owner, and the
//!   lines that follow it).
//! - `ftrace_touched`: each function that has had a callback at any time
//!   since the kernel started (`touched_functions`, kernel 6.4 on).
//! - `kprobe_event`, `uprobe_event`: each probe defined through tracefs
//!   (`kprobe_events`, `uprobe_events`): `kind` (`p` at entry, `r` at
//!   return), `event` (group/name), `target` (a function, or a program
//!   and offset), `arguments`.
//! - `kprobe`: each kprobe registered, by tracefs or by a module
//!   (`/sys/kernel/debug/kprobes/list`, where debugfs is mounted):
//!   `target`, `kind`, the owning `module`, and flags in `detail`.
//! - `module_code`: each module that owns kernel code: the functions
//!   ftrace can trace in it (`ftrace_functions`), its symbols in
//!   `/proc/kallsyms` (`kallsyms_symbols`), and whether `/proc/modules`
//!   (`in_proc_modules`) and `/sys/module` (`in_sys_module`) list it. A
//!   module with code that neither lists may have been hidden. `bpf` and
//!   `__builtin__...` are the kernel's names for code that is no module's
//!   (BPF programs, ftrace's trampolines), and `detail` says so.
//!
//! Needs root, and tracefs (`/sys/kernel/tracing`, or under debugfs).

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "record",
    "function",
    "module",
    "kind",
    "event",
    "target",
    "arguments",
    "detail",
    "ftrace_functions",
    "kallsyms_symbols",
    "in_proc_modules",
    "in_sys_module",
    "source",
];

fn entry(record: &str, source: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert((*field).to_string(), Value::Null);
    }
    entry.insert("record".into(), json!(record));
    entry.insert("source".into(), json!(source));
    entry
}

/// `function [module] (count) flags...`, with the lines after it that
/// begin with a tab joined into its detail.
fn hooked_functions(text: &str, record: &str, source: &str) -> Vec<Value> {
    let mut out: Vec<Map<String, Value>> = Vec::new();
    for line in text.lines() {
        if line.starts_with('\t') || line.starts_with(' ') {
            if let Some(last) = out.last_mut() {
                let detail = last["detail"].as_str().unwrap_or("").to_string();
                last.insert("detail".into(), json!(format!("{detail}\n{}", line.trim())));
            }
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let mut one = entry(record, source);
        let (function, rest) = line.split_once(' ').unwrap_or((line, ""));
        one.insert("function".into(), json!(function));
        let rest = rest.trim_start();
        let rest = match rest
            .strip_prefix('[')
            .and_then(|after| after.split_once(']'))
        {
            Some((module, after)) => {
                one.insert("module".into(), json!(module));
                after.trim_start()
            }
            None => rest,
        };
        one.insert(
            "detail".into(),
            json!((!rest.is_empty()).then(|| rest.trim_end().to_string())),
        );
        out.push(one);
    }
    out.into_iter().map(Value::Object).collect()
}

/// `p[:[group/]event] target [args]` or `r[maxactive][:...]`.
fn probe_events(text: &str, record: &str, source: &str) -> Vec<Value> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut one = entry(record, source);
            let mut words = line.split_whitespace();
            let head = words.next().unwrap_or("");
            let (kind, event) = head.split_once(':').unwrap_or((head, ""));
            one.insert("kind".into(), json!(kind));
            one.insert("event".into(), json!((!event.is_empty()).then_some(event)));
            one.insert("target".into(), json!(words.next()));
            let arguments: Vec<&str> = words.collect();
            one.insert(
                "arguments".into(),
                json!((!arguments.is_empty()).then(|| arguments.join(" "))),
            );
            one.insert("detail".into(), json!(line));
            Value::Object(one)
        })
        .collect()
}

/// `address type symbol+offset [module] [flags]...`.
fn kprobe_list(text: &str, source: &str) -> Vec<Value> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut one = entry("kprobe", source);
            let words: Vec<&str> = line.split_whitespace().collect();
            one.insert("kind".into(), json!(words.get(1)));
            one.insert("target".into(), json!(words.get(2)));
            let mut flags = Vec::new();
            let rest = words.get(3..).map(|w| w.join(" ")).unwrap_or_default();
            for group in rest.split('[').skip(1) {
                let inner = group.split(']').next().unwrap_or("").trim();
                if !inner.is_empty() && inner.chars().all(|c| c.is_ascii_uppercase()) {
                    flags.push(inner.to_string());
                } else if !inner.is_empty() {
                    one.insert("module".into(), json!(inner));
                }
            }
            one.insert(
                "detail".into(),
                json!((!flags.is_empty()).then(|| flags.join(" "))),
            );
            Value::Object(one)
        })
        .collect()
}

/// The modules named in brackets in a column of a symbol list, counted.
fn modules_in(text: &str, column: usize) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for line in text.lines() {
        if let Some(word) = line.split_whitespace().nth(column) {
            if let Some(module) = word.strip_prefix('[').and_then(|w| w.strip_suffix(']')) {
                *counts.entry(module.to_string()).or_default() += 1;
            }
        }
    }
    counts
}

fn module_code(
    ftrace: &BTreeMap<String, u64>,
    kallsyms: &BTreeMap<String, u64>,
    loaded: &BTreeSet<String>,
    in_sys: &dyn Fn(&str) -> bool,
) -> Vec<Value> {
    let names: BTreeSet<&String> = ftrace.keys().chain(kallsyms.keys()).collect();
    names
        .into_iter()
        .map(|name| {
            let mut one = entry("module_code", "/proc/kallsyms");
            one.insert("module".into(), json!(name));
            one.insert("ftrace_functions".into(), json!(ftrace.get(name)));
            one.insert("kallsyms_symbols".into(), json!(kallsyms.get(name)));
            one.insert("in_proc_modules".into(), json!(loaded.contains(name)));
            one.insert("in_sys_module".into(), json!(in_sys(name)));
            // Names the kernel gives code that is not a module's.
            let own = if name == "bpf" {
                Some("not a module: the code of BPF programs")
            } else if name.starts_with("__builtin__") {
                Some("not a module: the kernel's own code (trampolines)")
            } else {
                None
            };
            one.insert("detail".into(), json!(own));
            Value::Object(one)
        })
        .collect()
}

fn tracefs() -> Option<&'static str> {
    ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .into_iter()
        .find(|dir| std::path::Path::new(&format!("{dir}/available_filter_functions")).exists())
}

pub struct KernelHooks;

impl LiveCollector for KernelHooks {
    fn artifact_id(&self) -> &'static str {
        "kernel_hooks"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let Some(dir) = tracefs() else {
            return Err(LiveError::Failed(
                "tracefs is not mounted, or cannot be read (root is needed)".into(),
            ));
        };
        let read = |name: &str| std::fs::read_to_string(format!("{dir}/{name}")).ok();
        let mut out = Vec::new();
        if let Some(text) = read("enabled_functions") {
            out.extend(hooked_functions(
                &text,
                "ftrace_hook",
                &format!("{dir}/enabled_functions"),
            ));
        }
        if let Some(text) = read("touched_functions") {
            out.extend(hooked_functions(
                &text,
                "ftrace_touched",
                &format!("{dir}/touched_functions"),
            ));
        }
        if let Some(text) = read("kprobe_events") {
            out.extend(probe_events(
                &text,
                "kprobe_event",
                &format!("{dir}/kprobe_events"),
            ));
        }
        if let Some(text) = read("uprobe_events") {
            out.extend(probe_events(
                &text,
                "uprobe_event",
                &format!("{dir}/uprobe_events"),
            ));
        }
        let list = "/sys/kernel/debug/kprobes/list";
        if let Ok(text) = std::fs::read_to_string(list) {
            out.extend(kprobe_list(&text, list));
        }
        let ftrace = read("available_filter_functions")
            .map(|text| modules_in(&text, 1))
            .unwrap_or_default();
        let kallsyms = std::fs::read_to_string("/proc/kallsyms")
            .map(|text| modules_in(&text, 3))
            .unwrap_or_default();
        let loaded: BTreeSet<String> = std::fs::read_to_string("/proc/modules")
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.split_whitespace().next().map(str::to_string))
            .collect();
        let in_sys = |name: &str| std::path::Path::new(&format!("/sys/module/{name}")).exists();
        out.extend(module_code(&ftrace, &kallsyms, &loaded, &in_sys));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_probes_and_modules() {
        let hooked = hooked_functions(
            "bpf_lsm_file_open (1) R   D   M \ttramp: ftrace_regs_caller+0x0/0x65 (call_direct_funcs+0x0/0x20)\n\tdirect-->bpf_trampoline_6442506801+0x0/0xf1\n__x64_sys_getdents64 [lab_rk] (1) R  \ttramp: 0xffffffffc0a01000 (lab_hook+0x0/0x30 [lab_rk])\n",
            "ftrace_hook",
            "t",
        );
        assert_eq!(hooked.len(), 2);
        assert_eq!(hooked[0]["function"], "bpf_lsm_file_open");
        assert_eq!(hooked[0]["module"], Value::Null);
        assert!(hooked[0]["detail"]
            .as_str()
            .unwrap()
            .ends_with("direct-->bpf_trampoline_6442506801+0x0/0xf1"));
        assert_eq!(hooked[1]["module"], "lab_rk");

        let probes = probe_events(
            "p:kprobes/lab do_sys_openat2 dfd=%di\nr:lab/ret vfs_read\n",
            "kprobe_event",
            "t",
        );
        assert_eq!(probes[0]["kind"], "p");
        assert_eq!(probes[0]["event"], "kprobes/lab");
        assert_eq!(probes[0]["target"], "do_sys_openat2");
        assert_eq!(probes[0]["arguments"], "dfd=%di");
        assert_eq!(probes[1]["arguments"], Value::Null);
        let uprobe = probe_events(
            "p:uprobes/lab /usr/bin/bash:0x4245c0\n",
            "uprobe_event",
            "t",
        );
        assert_eq!(uprobe[0]["target"], "/usr/bin/bash:0x4245c0");

        let list = kprobe_list(
            "ffffffff8f8c3a40  k  do_sys_openat2+0x0    [FTRACE]\nffffffffc0a01020  r  vfs_read+0x0  [lab_rk] [DISABLED][FTRACE]\n",
            "l",
        );
        assert_eq!(list[0]["target"], "do_sys_openat2+0x0");
        assert_eq!(list[0]["detail"], "FTRACE");
        assert_eq!(list[1]["module"], "lab_rk");
        assert_eq!(list[1]["kind"], "r");

        let ftrace = modules_in("a\nb [ext4]\nc [ext4]\nd [lab_rk]\ne [bpf]\n", 1);
        let kallsyms = modules_in("0 t a\n0 t b\t[ext4]\n0 t e [ext4]\n", 3);
        let loaded: BTreeSet<String> = ["ext4".to_string()].into();
        let modules = module_code(&ftrace, &kallsyms, &loaded, &|name| name == "ext4");
        assert_eq!(modules.len(), 3);
        let bpf = modules.iter().find(|m| m["module"] == "bpf").unwrap();
        assert!(bpf["detail"].as_str().unwrap().starts_with("not a module"));
        let ext4 = modules.iter().find(|m| m["module"] == "ext4").unwrap();
        assert_eq!(ext4["ftrace_functions"], 2);
        assert_eq!(ext4["kallsyms_symbols"], 2);
        let hidden = modules.iter().find(|m| m["module"] == "lab_rk").unwrap();
        assert_eq!(hidden["in_proc_modules"], false);
        assert_eq!(hidden["in_sys_module"], false);
        assert_eq!(hidden["kallsyms_symbols"], Value::Null);
        assert_eq!(hidden["detail"], Value::Null);
    }
}
