//! `kubernetes_manifests`: the manifests a Kubernetes node runs or
//! applies without asking the cluster: the kubelet's static pods
//! (`/etc/kubernetes/manifests`, as kubeadm sets it, and k3s's and RKE2's
//! `agent/pod-manifests`), which the kubelet starts itself and restarts
//! if they are deleted through the cluster; and the folder of manifests
//! k3s and RKE2 apply to the cluster each time they start
//! (`server/manifests`). Either is a way to keep a container running on a
//! node, as root and with the node's network if it asks.
//!
//! One entry for each document of each file (YAML files may hold several,
//! separated by `---`; JSON is read too):
//!   applied_by          `kubelet` (a static pod) or `k3s` / `rke2` (an
//!                       object applied to the cluster at start)
//!   document            the document's place in its file, from 0
//!   api_version, kind, namespace, object_name
//!   images              the image of each container, init containers
//!                       first, of a Pod or what makes Pods
//!   commands            each container's command and arguments, joined
//!                       with spaces
//!   privileged          true if a container asks to be privileged
//!   host_network, host_pid, host_ipc
//!                       whether the pods share the node's network,
//!                       processes or IPC
//!   host_paths          the node's folders and files the pods mount
//!   spec                the document's `spec` as written (for a k3s
//!                       `HelmChart`, the chart, its repository and its
//!                       values)
//!   skipped             true for a manifest k3s or RKE2 will not apply,
//!                       as a file of its name with `.skip` after it is
//!                       beside it (`traefik.yaml.skip`)
//!   error               what could not be read

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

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
    "applied_by",
    "document",
    "api_version",
    "kind",
    "namespace",
    "object_name",
    "images",
    "commands",
    "privileged",
    "host_network",
    "host_pid",
    "host_ipc",
    "host_paths",
    "spec",
    "skipped",
    "error",
];

fn applied_by(path: &str) -> &'static str {
    if path.contains("/server/manifests/") {
        if path.contains("/rke2/") {
            "rke2"
        } else {
            "k3s"
        }
    } else {
        "kubelet"
    }
}

/// The documents of a file: JSON, or YAML split at each `---`.
fn documents(text: &str) -> Vec<Result<Value, String>> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        return vec![serde_json::from_str(trimmed).map_err(|why| why.to_string())];
    }
    let mut parts = vec![String::new()];
    for line in text.lines() {
        if line.trim_end() == "---" || line.starts_with("--- ") {
            parts.push(String::new());
        } else {
            let last = parts.last_mut().expect("one part at least");
            last.push_str(line);
            last.push('\n');
        }
    }
    parts
        .iter()
        .filter(|part| {
            part.lines()
                .any(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        })
        .map(|part| crate::linux_credentials::yaml(part))
        .collect()
}

/// The pod template of an object: a Pod's own spec, or the template of
/// what makes Pods.
fn pod_spec(object: &Value) -> Option<&Value> {
    let spec = object.get("spec")?;
    match object["kind"].as_str()? {
        "Pod" => Some(spec),
        "CronJob" => spec.pointer("/jobTemplate/spec/template/spec"),
        _ => spec.pointer("/template/spec"),
    }
}

/// A flag as written: YAML read here gives `true` as text.
fn yes(value: &Value) -> bool {
    value.as_bool() == Some(true) || value.as_str() == Some("true")
}

fn words(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            })
            .collect(),
        // A list written in flow style, `["sh", "-c", "..."]`, which the
        // YAML reader gives as written.
        Value::String(text) if text.starts_with('[') && text.ends_with(']') => {
            match serde_json::from_str::<Value>(text) {
                Ok(list @ Value::Array(_)) => words(&list),
                _ => text[1..text.len() - 1]
                    .split(',')
                    .map(|word| {
                        word.trim()
                            .trim_matches(|c| c == '"' || c == '\'')
                            .to_string()
                    })
                    .filter(|word| !word.is_empty())
                    .collect(),
            }
        }
        Value::String(text) => vec![text.clone()],
        _ => Vec::new(),
    }
}

fn describe(object: &Value, entry: &mut Map<String, Value>) {
    let mut put = |name: &str, value: Value| {
        entry.insert(name.into(), value);
    };
    let meta = &object["metadata"];
    put("api_version", object["apiVersion"].clone());
    put("kind", object["kind"].clone());
    put("namespace", meta["namespace"].clone());
    put("object_name", meta["name"].clone());
    put("spec", object.get("spec").cloned().unwrap_or(Value::Null));
    let Some(spec) = pod_spec(object) else {
        return;
    };
    let containers: Vec<&Value> = ["initContainers", "containers"]
        .iter()
        .filter_map(|key| spec[*key].as_array())
        .flatten()
        .collect();
    let images: Vec<Value> = containers.iter().map(|c| c["image"].clone()).collect();
    let commands: Vec<String> = containers
        .iter()
        .map(|c| {
            let mut all = words(&c["command"]);
            all.extend(words(&c["args"]));
            all.join(" ")
        })
        .filter(|line| !line.is_empty())
        .collect();
    let privileged = containers
        .iter()
        .any(|c| yes(&c["securityContext"]["privileged"]));
    let host_paths: Vec<Value> = spec["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|volume| volume.pointer("/hostPath/path").cloned())
        .collect();
    put("images", json!(images));
    put("commands", json!(commands));
    put("privileged", json!(privileged));
    put("host_network", json!(yes(&spec["hostNetwork"])));
    put("host_pid", json!(yes(&spec["hostPID"])));
    put("host_ipc", json!(yes(&spec["hostIPC"])));
    put("host_paths", json!(host_paths));
}

pub struct KubernetesManifests;

impl Parser for KubernetesManifests {
    fn artifact_id(&self) -> &'static str {
        "kubernetes_manifests"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let skips: Vec<&str> = sources
            .iter()
            .filter_map(|source| source.original_path.strip_suffix(".skip"))
            .collect();
        for source in sources {
            if source.original_path.ends_with(".skip") {
                continue;
            }
            let by = applied_by(&source.original_path);
            let skipped = by != "kubelet" && skips.contains(&source.original_path.as_str());
            let text = match text_of(source) {
                Ok(text) => text,
                Err(why) => {
                    let mut entry = begin(source, FIELDS);
                    entry.insert("applied_by".into(), json!(by));
                    entry.insert("error".into(), json!(why.to_string()));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            for (index, document) in documents(&text).into_iter().enumerate() {
                let mut entry = begin(source, FIELDS);
                entry.insert("applied_by".into(), json!(by));
                entry.insert("document".into(), json!(index));
                if by != "kubelet" {
                    entry.insert("skipped".into(), json!(skipped));
                }
                match document {
                    Ok(object) if object.is_object() => describe(&object, &mut entry),
                    Ok(_) => {
                        entry.insert("error".into(), json!("the document is not an object"));
                    }
                    Err(why) => {
                        entry.insert("error".into(), json!(why));
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATIC_POD: &str = "\
apiVersion: v1
kind: Pod
metadata:
  name: node-helper
  namespace: kube-system
spec:
  hostNetwork: true
  hostPID: true
  containers:
  - name: helper
    image: example.invalid/helper:1
    command:
    - /bin/sh
    - -c
    args: [\"sleep 3600\"]
    securityContext:
      privileged: true
  volumes:
  - name: root
    hostPath:
      path: /
";

    const DEPLOY: &str = "\
# made up
apiVersion: v1
kind: ServiceAccount
metadata:
  name: lab
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: lab
  namespace: default
spec:
  template:
    spec:
      initContainers:
      - name: init
        image: example.invalid/init:2
      containers:
      - name: main
        image: example.invalid/main:3
---
";

    #[test]
    fn each_document_is_an_entry_with_what_its_pods_ask_of_the_node() {
        let entries = KubernetesManifests
            .parse(&[
                SourceFile::from_bytes("/etc/kubernetes/manifests/helper.yaml", STATIC_POD.as_bytes().to_vec()),
                SourceFile::from_bytes("/var/lib/rancher/k3s/server/manifests/lab.yaml", DEPLOY.as_bytes().to_vec()),
                SourceFile::from_bytes(
                    "/var/lib/rancher/rke2/agent/pod-manifests/x.json",
                    br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"j"},"spec":{"containers":[{"image":"example.invalid/j","command":["run"]}]}}"#.to_vec(),
                ),
                SourceFile::from_bytes("/etc/kubernetes/manifests/broken.yaml", b"\tkind: Pod\n".to_vec()),
                SourceFile::from_bytes("/var/lib/rancher/k3s/server/manifests/lab.yaml.skip", Vec::new()),
            ])
            .unwrap();
        crate::assert_declared_fields("kubernetes_manifests", FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        let pod = &entries[0];
        assert_eq!(pod["applied_by"], "kubelet");
        assert_eq!(pod["object_name"], "node-helper");
        assert_eq!(pod["images"], json!(["example.invalid/helper:1"]));
        assert_eq!(pod["commands"], json!(["/bin/sh -c sleep 3600"]));
        assert_eq!(pod["privileged"], true);
        assert_eq!(pod["host_network"], true);
        assert_eq!(pod["host_pid"], true);
        assert_eq!(pod["host_ipc"], false);
        assert_eq!(pod["host_paths"], json!(["/"]));
        assert_eq!(entries[1]["applied_by"], "k3s");
        assert_eq!(entries[1]["kind"], "ServiceAccount");
        assert_eq!(entries[1]["images"], Value::Null);
        assert_eq!(entries[2]["document"], 1);
        assert_eq!(entries[2]["skipped"], true);
        assert_eq!(pod["skipped"], Value::Null);
        assert_eq!(
            entries[2]["images"],
            json!(["example.invalid/init:2", "example.invalid/main:3"])
        );
        assert_eq!(entries[3]["commands"], json!(["run"]));
        assert!(entries[4]["error"].is_string());
    }
}
