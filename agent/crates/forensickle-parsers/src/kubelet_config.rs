//! `kubelet_config`: the settings of a Kubernetes node's kubelet, and of
//! k3s and RKE2, which run it. The kubelet runs every pod on the node, and
//! its settings say who may ask it to: a kubelet that lets anonymous
//! requests in, or allows every request, lets anyone who reaches its port
//! run commands in any container on the node. Its settings also say where
//! it finds static pods (`kubernetes_manifests` reads those).
//!
//! Read from:
//! - the kubelet's configuration file: kubeadm's
//!   `/var/lib/kubelet/config.yaml`, EKS's
//!   `/etc/kubernetes/kubelet/kubelet-config.json`, and the drop-in folders
//!   (`/etc/kubernetes/kubelet.conf.d`, k3s's and RKE2's
//!   `agent/etc/kubelet.conf.d`)
//! - its command-line flags as set in files: kubeadm's
//!   `/var/lib/kubelet/kubeadm-flags.env`, `/etc/default/kubelet`,
//!   `/etc/sysconfig/kubelet`
//! - k3s's and RKE2's own settings (`/etc/rancher/{k3s,rke2}/config.yaml`
//!   and `config.yaml.d`), with each `kubelet-arg` given as a flag of the
//!   kubelet's too; and the environment files their services read
//!   (`k3s.service.env`, `/etc/default/rke2-server` and the like)
//!
//! One entry for each setting:
//!   program             `kubelet`, `k3s` or `rke2`
//!   form                `config` (a configuration file), `flag` (a
//!                       command-line flag), `environment` (a variable of
//!                       a service's environment file)
//!   setting             the setting: a dotted path in a configuration
//!                       file (`authentication.anonymous.enabled`), a flag
//!                       (`--anonymous-auth`), or a variable's name
//!   value               as stored, as text (a list or object as JSON); tokens and
//!                       passwords too, as everywhere
//!   concern             for the few settings that open the node, what
//!                       they do: anonymous requests let in, every request
//!                       allowed, the unauthenticated read-only port, pods
//!                       fetched from a web address, the admin kubeconfig
//!                       readable by every user
//!   line                the line, for flags and environment files

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::linux_credentials::yaml;
use crate::mac_startup::{begin, text_of};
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
    "concern",
    "line",
    "error",
];

pub struct KubeletConfig;

/// What a setting does, where it opens the node.
fn concern(program: &str, setting: &str, value: &Value) -> Option<&'static str> {
    let text = match value {
        Value::String(text) => text.trim().to_ascii_lowercase(),
        other => other.to_string(),
    };
    let flag = setting.trim_start_matches('-');
    match (program, flag) {
        ("kubelet", "authentication.anonymous.enabled" | "anonymous-auth") if text == "true" => {
            Some("anonymous requests to the kubelet are let in")
        }
        ("kubelet", "authorization.mode" | "authorization-mode")
            if text.contains("alwaysallow") =>
        {
            Some("the kubelet allows every request it lets in")
        }
        ("kubelet", "readOnlyPort" | "read-only-port") if text != "0" && !text.is_empty() => {
            Some("the kubelet's read-only port answers without authentication")
        }
        ("kubelet", "staticPodURL" | "manifest-url") if !text.is_empty() => {
            Some("the kubelet runs pods fetched from a web address")
        }
        ("k3s" | "rke2", "write-kubeconfig-mode") => {
            let mode = u32::from_str_radix(text.trim_matches('"'), 8).ok()?;
            (mode & 0o004 != 0).then_some("the admin kubeconfig is readable by every user")
        }
        _ => None,
    }
}

/// Every setting in an object, by its dotted path; lists, empty objects,
/// and objects whose keys have dots of their own (`evictionHard`'s
/// `imagefs.available`) are values.
fn flatten(prefix: &str, value: &Value, out: &mut Vec<(String, Value)>) {
    match value {
        Value::Object(map)
            if !map.is_empty() && (prefix.is_empty() || !map.keys().any(|k| k.contains('.'))) =>
        {
            for (key, inner) in map {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                flatten(&path, inner, out);
            }
        }
        other => out.push((prefix.to_string(), other.clone())),
    }
}

/// Words as a shell would split them.
fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    for c in text.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => word.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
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

/// Each flag in a command line: `--name=value`, `--name value`, or
/// `--name` alone.
fn flags(line: &str) -> Vec<(String, Value)> {
    let parts = words(line);
    let mut out = Vec::new();
    let mut at = 0;
    while at < parts.len() {
        let part = &parts[at];
        at += 1;
        if !part.starts_with('-') {
            continue;
        }
        let name = if part.starts_with("--") {
            part.clone()
        } else {
            format!("-{}", part.trim_start_matches('-'))
        };
        match name.split_once('=') {
            Some((name, value)) => out.push((name.to_string(), json!(value))),
            None => match parts.get(at) {
                Some(next) if !next.starts_with('-') => {
                    out.push((name, json!(next)));
                    at += 1;
                }
                _ => out.push((name, Value::Null)),
            },
        }
    }
    out
}

fn program_of(path: &str) -> &'static str {
    if path.contains("rke2") {
        "rke2"
    } else if path.contains("k3s") {
        "k3s"
    } else {
        "kubelet"
    }
}

impl Parser for KubeletConfig {
    fn artifact_id(&self) -> &'static str {
        "kubelet_config"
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
            let row =
                |program: &str, form: &str, setting: &str, value: Value, line: Option<usize>| {
                    let mut entry: Map<String, Value> = begin(source, FIELDS);
                    entry.insert("program".into(), json!(program));
                    entry.insert("form".into(), json!(form));
                    entry.insert("setting".into(), json!(setting));
                    entry.insert("concern".into(), json!(concern(program, setting, &value)));
                    entry.insert("value".into(), value);
                    entry.insert("line".into(), json!(line));
                    Value::Object(entry)
                };
            let failed = |why: String| {
                let mut entry = begin(source, FIELDS);
                entry.insert("program".into(), json!(program_of(path)));
                entry.insert("error".into(), json!(why));
                Value::Object(entry)
            };
            let text = match text_of(source) {
                Ok(text) => text,
                Err(why) => {
                    entries.push(failed(why.to_string()));
                    continue;
                }
            };
            let program = program_of(path);
            let rancher_settings = path.starts_with("/etc/rancher/");
            let is_config = path.ends_with(".yaml")
                || path.ends_with(".yml")
                || path.ends_with(".json")
                || path.contains("kubelet.conf.d/");
            if is_config {
                let read = if path.ends_with(".json") {
                    serde_json::from_str(&text).map_err(|why| why.to_string())
                } else {
                    yaml(&text)
                };
                let document = match read {
                    Ok(document) => document,
                    Err(why) => {
                        entries.push(failed(why));
                        continue;
                    }
                };
                let mut settings = Vec::new();
                flatten("", &document, &mut settings);
                for (setting, value) in settings {
                    if setting.is_empty() {
                        continue;
                    }
                    if rancher_settings {
                        let args: Vec<&Value> = match &value {
                            Value::Array(items) if setting == "kubelet-arg" => {
                                items.iter().collect()
                            }
                            Value::String(_) if setting == "kubelet-arg" => vec![&value],
                            _ => Vec::new(),
                        };
                        entries.push(row(program, "config", &setting, value.clone(), None));
                        for arg in args {
                            let arg = arg.as_str().unwrap_or("");
                            for (flag, value) in
                                flags(&format!("--{}", arg.trim_start_matches('-')))
                            {
                                entries.push(row("kubelet", "flag", &flag, value, None));
                            }
                        }
                    } else {
                        entries.push(row("kubelet", "config", &setting, value, None));
                    }
                }
                continue;
            }
            // A flags or environment file: `NAME="value"` lines.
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
                let value = words(value).join(" ");
                if name.starts_with("KUBELET_") {
                    entries.push(row(
                        "kubelet",
                        "environment",
                        name,
                        json!(value),
                        Some(index + 1),
                    ));
                    for (flag, value) in flags(&value) {
                        entries.push(row("kubelet", "flag", &flag, value, Some(index + 1)));
                    }
                } else {
                    entries.push(row(
                        program,
                        "environment",
                        name,
                        json!(value),
                        Some(index + 1),
                    ));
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
        let entries = KubeletConfig.parse(&[source]).unwrap();
        assert_declared_fields("kubelet_config", FIELDS, &entries);
        entries
    }

    fn find<'a>(entries: &'a [Value], setting: &str) -> &'a Value {
        entries
            .iter()
            .find(|e| e["setting"] == setting)
            .unwrap_or_else(|| panic!("no {setting}"))
    }

    #[test]
    fn a_kubelet_configuration_file() {
        let entries = read(
            "/var/lib/kubelet/config.yaml",
            "apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: true
  webhook:
    enabled: false
authorization:
  mode: AlwaysAllow
readOnlyPort: 10255
staticPodPath: /etc/kubernetes/manifests
clusterDNS:
- 10.96.0.10
crashLoopBackOff: {}
evictionHard:
  imagefs.available: 15%
",
        );
        let anonymous = find(&entries, "authentication.anonymous.enabled");
        assert_eq!(anonymous["value"], "true");
        assert_eq!(anonymous["program"], "kubelet");
        assert_eq!(anonymous["form"], "config");
        assert!(anonymous["concern"].as_str().unwrap().contains("anonymous"));
        assert!(find(&entries, "authorization.mode")["concern"].is_string());
        assert!(find(&entries, "readOnlyPort")["concern"].is_string());
        assert_eq!(find(&entries, "staticPodPath")["concern"], Value::Null);
        assert_eq!(find(&entries, "clusterDNS")["value"], json!(["10.96.0.10"]));
        assert_eq!(find(&entries, "crashLoopBackOff")["value"], json!({}));
        assert_eq!(
            find(&entries, "evictionHard")["value"],
            json!({"imagefs.available": "15%"})
        );
        assert_eq!(
            find(&entries, "authentication.webhook.enabled")["value"],
            "false"
        );
    }

    #[test]
    fn flags_files_and_k3s_settings() {
        let entries = read(
            "/var/lib/kubelet/kubeadm-flags.env",
            "KUBELET_KUBEADM_ARGS=\"--container-runtime-endpoint=unix:///run/containerd/containerd.sock --pod-infra-container-image=registry.example.invalid/pause:3.9 --anonymous-auth=true --read-only-port 0\"\n",
        );
        assert_eq!(
            find(&entries, "KUBELET_KUBEADM_ARGS")["form"],
            "environment"
        );
        let anonymous = find(&entries, "--anonymous-auth");
        assert_eq!(anonymous["form"], "flag");
        assert_eq!(anonymous["value"], "true");
        assert!(anonymous["concern"].is_string());
        assert_eq!(anonymous["line"], 1);
        assert_eq!(find(&entries, "--read-only-port")["value"], "0");
        assert_eq!(find(&entries, "--read-only-port")["concern"], Value::Null);

        let entries = read(
            "/etc/rancher/k3s/config.yaml",
            "write-kubeconfig-mode: \"0644\"\ntoken: lab-token-example\nkubelet-arg:\n  - \"read-only-port=10255\"\n  - \"manifest-url=https://example.invalid/pods.yaml\"\n",
        );
        let mode = find(&entries, "write-kubeconfig-mode");
        assert_eq!(mode["program"], "k3s");
        assert!(mode["concern"].is_string());
        assert_eq!(find(&entries, "token")["value"], "lab-token-example");
        assert_eq!(find(&entries, "kubelet-arg")["program"], "k3s");
        let port = find(&entries, "--read-only-port");
        assert_eq!(port["program"], "kubelet");
        assert_eq!(port["value"], "10255");
        assert!(port["concern"].is_string());
        assert!(find(&entries, "--manifest-url")["concern"].is_string());

        let entries = read(
            "/etc/systemd/system/k3s.service.env",
            "K3S_TOKEN='lab-token-example'\nK3S_URL=https://192.0.2.10:6443\n",
        );
        assert_eq!(find(&entries, "K3S_TOKEN")["value"], "lab-token-example");
        assert_eq!(find(&entries, "K3S_URL")["program"], "k3s");

        let entries = read(
            "/etc/kubernetes/kubelet/kubelet-config.json",
            "{\"kind\":\"KubeletConfiguration\",\"authentication\":{\"anonymous\":{\"enabled\":false}}}",
        );
        assert_eq!(
            find(&entries, "authentication.anonymous.enabled")["concern"],
            Value::Null
        );
    }
}
