//! containerd's containers, read from the files containerd keeps, so that a
//! stopped container, or one on a machine where containerd is not running,
//! is read all the same. containerd is what runs the containers of most
//! Kubernetes nodes (k3s and RKE2 included, under `/var/lib/rancher`), and
//! Docker's too; a container started with `ctr` or `nerdctl`, which
//! `kubectl` and `docker` do not show, is kept here alongside the rest.
//!
//! Entry fields, by `record`.
//!
//! `container`: one for each container in containerd's database
//! (`io.containerd.metadata.v1.bolt/meta.db`, BoltDB), in each of its
//! namespaces (`k8s.io` for Kubernetes, `moby` for Docker, `default` for
//! `ctr`): `namespace`, `container_id`, `image` (as asked for), `created`
//! and `updated` (UTC epoch ms), `labels`, `runtime`, `snapshotter`, and
//! from the runtime spec it was started with: `command` (the program and
//! its arguments), `env` (as set, secrets included), `user` (`uid:gid`),
//! `working_dir`, `hostname`, `capabilities` (those it had), `mounts`
//! (each with source, destination and options), and `network_mode` and
//! `pid_mode`: `host` where it shares the host's, `shared` where it joins
//! another's (a pod's), `own` where it has its own (for Kubernetes, as the
//! kubelet asked). `spec` is the runtime spec whole.
//!
//! For a container Kubernetes made, what the kubelet asked for
//! (`config`, whole): `container_name`, `attempt` (how many times it had
//! been restarted), `pod_id`, `pod_name`, `pod_namespace`, `pod_uid`,
//! `image_id`, `privileged`, `annotations`, `log_path`; and from the
//! state file containerd keeps beside it (`io.containerd.grpc.v1.cri/
//! containers/<id>/status`, `status` whole): `started`, `finished`,
//! `created` (as the runtime interface has it, a moment after
//! containerd's), `state` (`created`, `running`, `exited`, as last
//! written: a machine switched off leaves its last state), `pid`,
//! `exit_code`, `reason` and `status_message` as written (`crictl` shows
//! `Completed` or `Error` where none was). A state file whose container is no longer in the
//! database is given on its own.
//!
//! `sandbox`: one for each pod's sandbox (the container that holds the
//! pod's namespaces): `pod_id`, `pod_name`, `pod_namespace`, `pod_uid`,
//! `hostname`, `labels`, `annotations`, `privileged`, `network_mode` and
//! `pid_mode` (`host` for `hostNetwork` and `hostPID`), `log_path` (the
//! pod's log folder), `created`, `config` whole; and
//! `applied_configuration`, the pod as `kubectl apply` was given it,
//! where it was.
//!
//! `image`: one for each image name in each namespace: `namespace`,
//! `image_name`, `digest`, `created`, `updated`, `labels`.
//!
//! `log`: one for each line a pod's container wrote
//! (`/var/log/pods/<namespace>_<pod>_<uid>/<container>/<attempt>.log`, and
//! the older ones the kubelet rotated, gzip undone): `pod_namespace`,
//! `pod_name`, `pod_uid`, `container_name`, `attempt`, `container_id`
//! (where the container is still in the database), `line`, `stream`,
//! `time`, `time_text` (as written, to the nanosecond), `partial` (the
//! line goes on in the next entry), `message`. A pod's folder is removed
//! when the pod is.
//!
//! Times are UTC epoch ms.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::boltdb::{Bolt, Bucket, Item};
use crate::lnk::file_fields;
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
    "record",
    "namespace",
    "container_id",
    "container_name",
    "attempt",
    "pod_id",
    "pod_name",
    "pod_namespace",
    "pod_uid",
    "image",
    "image_id",
    "image_name",
    "digest",
    "created",
    "updated",
    "started",
    "finished",
    "state",
    "pid",
    "exit_code",
    "reason",
    "status_message",
    "command",
    "user",
    "working_dir",
    "hostname",
    "env",
    "labels",
    "annotations",
    "applied_configuration",
    "privileged",
    "network_mode",
    "pid_mode",
    "capabilities",
    "mounts",
    "runtime",
    "snapshotter",
    "log_path",
    "line",
    "stream",
    "time",
    "time_text",
    "partial",
    "message",
    "config",
    "spec",
    "status",
    "error",
];

/// How much of a rotated log is read once its gzip is undone.
const LOG_LIMIT: u64 = 256 * 1024 * 1024;

pub struct ContainerdContainers;

impl Parser for ContainerdContainers {
    fn artifact_id(&self) -> &'static str {
        "containerd_containers"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        // The state files, by container.
        let mut states: BTreeMap<String, (&SourceFile, Value)> = BTreeMap::new();
        for source in sources {
            let path = source.original_path.as_str();
            if file_name(path) != "status" {
                continue;
            }
            let id = path.rsplit('/').nth(1).unwrap_or_default().to_string();
            let read = source
                .whole()
                .map_err(|error| format!("could not be read: {error}"))
                .and_then(|bytes| {
                    serde_json::from_slice::<Value>(&bytes)
                        .map_err(|error| format!("not JSON: {error}"))
                });
            match read {
                Ok(value) => {
                    states.insert(id, (source, value));
                }
                Err(why) => {
                    let mut entry = begin(source, Some("container"));
                    entry.insert("container_id".into(), json!(id));
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                }
            }
        }
        // Each container's log, so that a pod's log names its container.
        let mut logs: BTreeMap<String, String> = BTreeMap::new();
        for source in sources
            .iter()
            .filter(|s| file_name(&s.original_path) == "meta.db")
        {
            let read = source
                .whole()
                .map_err(|error| format!("could not be read: {error}"))
                .and_then(|bytes| database(source, &bytes, &mut states, &mut logs, &mut entries));
            if let Err(why) = read {
                let mut entry = begin(source, None);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        for (id, (source, value)) in states {
            let mut entry = begin(source, Some("container"));
            entry.insert("container_id".into(), json!(id));
            state(&value, &mut entry);
            entries.push(Value::Object(entry));
        }
        for source in sources {
            let path = source.original_path.as_str();
            if path.contains("/pods/") && file_name(path).contains(".log") {
                pod_log(source, &logs, &mut entries);
            }
        }
        Ok(entries)
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

fn begin(source: &SourceFile, record: Option<&str>) -> Map<String, Value> {
    let mut entry = file_fields(source);
    for field in FIELDS {
        entry.entry((*field).to_string()).or_insert(Value::Null);
    }
    entry.insert("record".into(), json!(record));
    entry
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A time as Go writes one (`time.MarshalBinary`): a version, seconds
/// since the year 1, nanoseconds and the zone's offset, big-endian.
fn go_time(bytes: &[u8]) -> Option<i64> {
    if !matches!(bytes.first(), Some(1 | 2)) || bytes.len() < 15 {
        return None;
    }
    let seconds = i64::from_be_bytes(bytes[1..9].try_into().ok()?);
    let nanos = i64::from(u32::from_be_bytes(bytes[9..13].try_into().ok()?));
    // A time never set is the year 1.
    if seconds <= 0 {
        return None;
    }
    Some((seconds - 62_135_596_800) * 1000 + nanos / 1_000_000)
}

fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some(value);
        }
    }
    None
}

/// A protobuf `Any`: its type and its value.
fn any(bytes: &[u8]) -> Option<(String, &[u8])> {
    let mut at = 0;
    let mut kind = None;
    let mut value: &[u8] = &[];
    while at < bytes.len() {
        let key = varint(bytes, &mut at)?;
        match key & 7 {
            0 => {
                varint(bytes, &mut at)?;
            }
            2 => {
                let length = usize::try_from(varint(bytes, &mut at)?).ok()?;
                let field = bytes.get(at..at.checked_add(length)?)?;
                at += length;
                match key >> 3 {
                    1 => kind = Some(text(field)),
                    2 => value = field,
                    _ => {}
                }
            }
            _ => return None,
        }
    }
    Some((kind?, value))
}

/// The JSON an `Any` holds, as containerd keeps its specs and the
/// Kubernetes interface's records.
fn any_json(bytes: &[u8]) -> Option<Value> {
    let (_, value) = any(bytes)?;
    serde_json::from_slice(value).ok()
}

/// A bucket's values as text, by key.
fn strings(bolt: &Bolt<'_>, bucket: Option<Bucket<'_>>) -> Value {
    let mut out = Map::new();
    if let Some(bucket) = bucket {
        for (key, item) in bolt.items(bucket).unwrap_or_default() {
            if let Item::Value(value) = item {
                out.insert(text(key), json!(text(value)));
            }
        }
    }
    if out.is_empty() {
        Value::Null
    } else {
        Value::Object(out)
    }
}

/// A container's or sandbox's own keys.
struct Held<'a> {
    values: BTreeMap<&'a [u8], &'a [u8]>,
    buckets: BTreeMap<&'a [u8], Bucket<'a>>,
}

fn held<'a>(bolt: &Bolt<'a>, bucket: Bucket<'a>) -> Result<Held<'a>, String> {
    let mut values = BTreeMap::new();
    let mut buckets = BTreeMap::new();
    for (key, item) in bolt.items(bucket)? {
        match item {
            Item::Value(value) => {
                values.insert(key, value);
            }
            Item::Bucket(inner) => {
                buckets.insert(key, inner);
            }
        }
    }
    Ok(Held { values, buckets })
}

impl<'a> Held<'a> {
    fn value(&self, key: &str) -> Option<&'a [u8]> {
        self.values.get(key.as_bytes()).copied()
    }

    fn text(&self, key: &str) -> Option<String> {
        self.value(key).filter(|v| !v.is_empty()).map(text)
    }

    fn bucket(&self, key: &str) -> Option<Bucket<'a>> {
        self.buckets.get(key.as_bytes()).copied()
    }

    /// The Kubernetes interface's record kept in an extension.
    fn extension(&self, bolt: &Bolt<'a>, names: &[&str]) -> Option<Value> {
        let bucket = self.bucket("extensions")?;
        names
            .iter()
            .find_map(|name| match bolt.get(bucket, name.as_bytes()).ok()?? {
                Item::Value(value) => any_json(value),
                Item::Bucket(_) => None,
            })
    }
}

/// What containerd's database holds.
fn database(
    source: &SourceFile,
    bytes: &[u8],
    states: &mut BTreeMap<String, (&SourceFile, Value)>,
    logs: &mut BTreeMap<String, String>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let bolt = Bolt::open(bytes)?;
    let v1 = bolt
        .bucket(bolt.root(), b"v1")?
        .ok_or("not containerd's database: it has no v1")?;
    for (namespace, item) in bolt.items(v1)? {
        let Item::Bucket(spaces) = item else {
            continue; // the schema's version
        };
        let namespace = text(namespace);
        let mut sandboxes = BTreeSet::new();
        if let Some(containers) = bolt.bucket(spaces, b"containers")? {
            for (id, item) in bolt.items(containers)? {
                let Item::Bucket(bucket) = item else { continue };
                let id = text(id);
                let mut entry = begin(source, Some("container"));
                entry.insert("namespace".into(), json!(namespace));
                match held(&bolt, bucket) {
                    Ok(container) => {
                        let labels = strings(&bolt, container.bucket("labels"));
                        let kind = labels.get("io.cri-containerd.kind").and_then(Value::as_str);
                        if kind == Some("sandbox") {
                            sandboxes.insert(id.clone());
                            sandbox(&bolt, &container, &id, labels, &mut entry);
                        } else {
                            one(&bolt, &container, &id, labels, &mut entry);
                            if let Some(path) = entry.get("log_path").and_then(Value::as_str) {
                                logs.insert(path.to_string(), id.clone());
                            }
                            if let Some((_, value)) = states.remove(&id) {
                                state(&value, &mut entry);
                            }
                        }
                    }
                    Err(why) => {
                        entry.insert("container_id".into(), json!(id));
                        entry.insert("error".into(), json!(why));
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
        // containerd 2 keeps each sandbox again on its own.
        if let Some(bucket) = bolt.bucket(spaces, b"sandboxes")? {
            for (id, item) in bolt.items(bucket)? {
                let Item::Bucket(bucket) = item else { continue };
                let id = text(id);
                if sandboxes.contains(&id) {
                    continue;
                }
                let mut entry = begin(source, Some("sandbox"));
                entry.insert("namespace".into(), json!(namespace));
                match held(&bolt, bucket) {
                    Ok(held) => {
                        let labels = strings(&bolt, held.bucket("labels"));
                        sandbox(&bolt, &held, &id, labels, &mut entry);
                    }
                    Err(why) => {
                        entry.insert("pod_id".into(), json!(id));
                        entry.insert("error".into(), json!(why));
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
        if let Some(images) = bolt.bucket(spaces, b"images")? {
            for (name, item) in bolt.items(images)? {
                let Item::Bucket(bucket) = item else { continue };
                let mut entry = begin(source, Some("image"));
                entry.insert("namespace".into(), json!(namespace));
                entry.insert("image_name".into(), json!(text(name)));
                match held(&bolt, bucket) {
                    Ok(image) => {
                        entry.insert(
                            "created".into(),
                            json!(image.value("createdat").and_then(go_time)),
                        );
                        entry.insert(
                            "updated".into(),
                            json!(image.value("updatedat").and_then(go_time)),
                        );
                        entry.insert("labels".into(), strings(&bolt, image.bucket("labels")));
                        if let Some(target) = image.bucket("target") {
                            let target = held(&bolt, target)?;
                            entry.insert("digest".into(), json!(target.text("digest")));
                        }
                    }
                    Err(why) => {
                        entry.insert("error".into(), json!(why));
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
    }
    Ok(())
}

/// What a container's and a sandbox's runtime spec say.
fn spec(held: &Held<'_>, entry: &mut Map<String, Value>) {
    entry.insert(
        "created".into(),
        json!(held.value("createdat").and_then(go_time)),
    );
    entry.insert(
        "updated".into(),
        json!(held.value("updatedat").and_then(go_time)),
    );
    entry.insert("snapshotter".into(), json!(held.text("snapshotter")));
    let Some(spec) = held.value("spec").and_then(any_json) else {
        return;
    };
    let process = &spec["process"];
    entry.insert("command".into(), process["args"].clone());
    entry.insert("env".into(), process["env"].clone());
    let user = &process["user"];
    if let (Some(uid), Some(gid)) = (user["uid"].as_u64(), user["gid"].as_u64()) {
        entry.insert("user".into(), json!(format!("{uid}:{gid}")));
    } else if user.is_object() {
        // A uid of 0 is left out of the spec.
        let uid = user["uid"].as_u64().unwrap_or(0);
        let gid = user["gid"].as_u64().unwrap_or(0);
        entry.insert("user".into(), json!(format!("{uid}:{gid}")));
    }
    entry.insert("working_dir".into(), process["cwd"].clone());
    entry.insert("hostname".into(), spec["hostname"].clone());
    entry.insert(
        "capabilities".into(),
        process["capabilities"]["effective"].clone(),
    );
    entry.insert("mounts".into(), spec["mounts"].clone());
    if let Some(spaces) = spec["linux"]["namespaces"].as_array() {
        for (kind, field) in [("network", "network_mode"), ("pid", "pid_mode")] {
            let found = spaces.iter().find(|space| space["type"] == kind);
            let mode = match found {
                None => "host",
                Some(space) if space["path"].as_str().is_some_and(|p| !p.is_empty()) => "shared",
                Some(_) => "own",
            };
            entry.insert(field.into(), json!(mode));
        }
    }
    entry.insert("spec".into(), spec);
}

fn runtime(bolt: &Bolt<'_>, held: &Held<'_>, entry: &mut Map<String, Value>) {
    if let Some(bucket) = held.bucket("runtime") {
        if let Ok(runtime) = self::held(bolt, bucket) {
            entry.insert("runtime".into(), json!(runtime.text("name")));
        }
    }
}

/// The Kubernetes labels containerd copies onto what it runs for a pod.
fn pod_labels(labels: &Value, entry: &mut Map<String, Value>) {
    for (label, field) in [
        ("io.kubernetes.pod.name", "pod_name"),
        ("io.kubernetes.pod.namespace", "pod_namespace"),
        ("io.kubernetes.pod.uid", "pod_uid"),
        ("io.kubernetes.container.name", "container_name"),
    ] {
        if let Some(value) = labels.get(label) {
            entry.insert(field.into(), value.clone());
        }
    }
}

fn one(bolt: &Bolt<'_>, held: &Held<'_>, id: &str, labels: Value, entry: &mut Map<String, Value>) {
    entry.insert("container_id".into(), json!(id));
    entry.insert("image".into(), json!(held.text("image")));
    entry.insert("pod_id".into(), json!(held.text("sandboxid")));
    pod_labels(&labels, entry);
    entry.insert("labels".into(), labels);
    runtime(bolt, held, entry);
    spec(held, entry);
    let Some(config) = held.extension(bolt, &["io.cri-containerd.container.metadata"]) else {
        return;
    };
    let metadata = &config["Metadata"];
    let asked = &metadata["Config"];
    if let Some(name) = asked["metadata"]["name"].as_str() {
        entry.insert("container_name".into(), json!(name));
    }
    entry.insert(
        "attempt".into(),
        json!(asked["metadata"]["attempt"].as_u64().unwrap_or(0)),
    );
    if let Some(sandbox) = metadata["SandboxID"].as_str() {
        entry.insert("pod_id".into(), json!(sandbox));
    }
    if entry["image"].is_null() {
        entry.insert(
            "image".into(),
            asked["image"]["user_specified_image"].clone(),
        );
    }
    entry.insert("image_id".into(), metadata["ImageRef"].clone());
    entry.insert(
        "privileged".into(),
        json!(asked["linux"]["security_context"]["privileged"]
            .as_bool()
            .unwrap_or(false)),
    );
    entry.insert("annotations".into(), asked["annotations"].clone());
    entry.insert("log_path".into(), metadata["LogPath"].clone());
    modes(&asked["linux"]["security_context"], false, entry);
    entry.insert("config".into(), config);
}

/// How the kubelet asked for a pod's or container's namespaces: in the
/// pod's (0), its own (1), the host's (2) or another container's (3).
/// A pod's own namespace is `own` for the pod, `shared` for its
/// containers.
fn modes(context: &Value, pod: bool, entry: &mut Map<String, Value>) {
    for (key, field) in [("network", "network_mode"), ("pid", "pid_mode")] {
        let mode = match context["namespace_options"][key].as_u64().unwrap_or(0) {
            0 if pod => "own",
            0 | 3 => "shared",
            1 => "own",
            2 => "host",
            _ => continue,
        };
        entry.insert(field.into(), json!(mode));
    }
}

fn sandbox(
    bolt: &Bolt<'_>,
    held: &Held<'_>,
    id: &str,
    labels: Value,
    entry: &mut Map<String, Value>,
) {
    entry.insert("record".into(), json!("sandbox"));
    entry.insert("pod_id".into(), json!(id));
    entry.insert("image".into(), json!(held.text("image")));
    pod_labels(&labels, entry);
    entry.insert("labels".into(), labels);
    runtime(bolt, held, entry);
    spec(held, entry);
    let Some(config) = held.extension(bolt, &["io.cri-containerd.sandbox.metadata", "metadata"])
    else {
        return;
    };
    let asked = &config["Metadata"]["Config"];
    let about = &asked["metadata"];
    for (key, field) in [
        ("name", "pod_name"),
        ("namespace", "pod_namespace"),
        ("uid", "pod_uid"),
    ] {
        if let Some(value) = about[key].as_str() {
            entry.insert(field.into(), json!(value));
        }
    }
    if let Some(hostname) = asked["hostname"].as_str() {
        entry.insert("hostname".into(), json!(hostname));
    }
    let annotations = asked["annotations"].clone();
    if let Some(applied) = annotations["kubectl.kubernetes.io/last-applied-configuration"].as_str()
    {
        entry.insert(
            "applied_configuration".into(),
            serde_json::from_str(applied).unwrap_or_else(|_| json!(applied)),
        );
    }
    entry.insert("annotations".into(), annotations);
    entry.insert(
        "privileged".into(),
        json!(asked["linux"]["security_context"]["privileged"]
            .as_bool()
            .unwrap_or(false)),
    );
    entry.insert("log_path".into(), asked["log_directory"].clone());
    modes(&asked["linux"]["security_context"], true, entry);
    entry.insert("config".into(), config);
}

/// A nanosecond time from the state file, 0 for none.
fn nanos(value: &Value) -> Option<i64> {
    value.as_i64().filter(|n| *n > 0).map(|n| n / 1_000_000)
}

/// What a container's state file says.
fn state(value: &Value, entry: &mut Map<String, Value>) {
    let started = nanos(&value["StartedAt"]);
    let finished = nanos(&value["FinishedAt"]);
    // When the runtime interface made it, a moment after containerd's
    // record of it: what `crictl` gives.
    if let Some(created) = nanos(&value["CreatedAt"]) {
        entry.insert("created".into(), json!(created));
    }
    entry.insert("started".into(), json!(started));
    entry.insert("finished".into(), json!(finished));
    let state = if finished.is_some() {
        "exited"
    } else if started.is_some() {
        "running"
    } else {
        "created"
    };
    entry.insert("state".into(), json!(state));
    entry.insert(
        "pid".into(),
        json!(value["Pid"].as_i64().filter(|pid| *pid > 0)),
    );
    if finished.is_some() {
        entry.insert("exit_code".into(), value["ExitCode"].clone());
    }
    let words = |key: &str| {
        value[key]
            .as_str()
            .filter(|t| !t.is_empty())
            .map(str::to_string)
    };
    entry.insert("reason".into(), json!(words("Reason")));
    entry.insert("status_message".into(), json!(words("Message")));
    entry.insert("status".into(), value.clone());
}

/// A pod's container's log, as the kubelet keeps it.
fn pod_log(source: &SourceFile, logs: &BTreeMap<String, String>, entries: &mut Vec<Value>) {
    let path = source.original_path.as_str();
    let mut parts = path.rsplit('/');
    let name = parts.next().unwrap_or_default();
    let container = parts.next();
    let pod = parts.next().unwrap_or_default();
    // `<namespace>_<pod>_<uid>`: neither a namespace nor a pod's name may
    // hold `_`.
    let mut pod_parts = pod.splitn(3, '_');
    let (namespace, pod_name, uid) = (pod_parts.next(), pod_parts.next(), pod_parts.next());
    let attempt = name.split('.').next().and_then(|n| n.parse::<u64>().ok());
    // The log it was rotated from is named in the container's record.
    let current = path
        .find(".log")
        .map(|end| &path[..end + 4])
        .unwrap_or(path);
    let id = logs.get(current);
    let start = |entry: &mut Map<String, Value>| {
        entry.insert("pod_namespace".into(), json!(namespace));
        entry.insert("pod_name".into(), json!(pod_name));
        entry.insert("pod_uid".into(), json!(uid));
        entry.insert("container_name".into(), json!(container));
        entry.insert("attempt".into(), json!(attempt));
        entry.insert("container_id".into(), json!(id));
    };
    let bytes = source
        .whole()
        .map_err(|error| format!("could not be read: {error}"));
    let bytes = bytes.and_then(|bytes| {
        if name.ends_with(".gz") {
            let mut out = Vec::new();
            flate2::read::MultiGzDecoder::new(&bytes[..])
                .take(LOG_LIMIT)
                .read_to_end(&mut out)
                .map_err(|error| format!("its gzip could not be undone: {error}"))?;
            Ok(out)
        } else {
            Ok(bytes.into_owned())
        }
    });
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(why) => {
            let mut entry = begin(source, Some("log"));
            start(&mut entry);
            entry.insert("error".into(), json!(why));
            entries.push(Value::Object(entry));
            return;
        }
    };
    for (at, line) in bytes.split(|b| *b == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let mut entry = begin(source, Some("log"));
        start(&mut entry);
        entry.insert("line".into(), json!(at + 1));
        crate::podman::log_line(&String::from_utf8_lossy(line), &mut entry);
        entries.push(Value::Object(entry));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boltdb::build::{file, key, leaf, value, Entry};

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const POD: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const GONE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const UID: &str = "7205d79f-831a-499d-92f9-febba0b94494";
    const ROOT: &str = "/var/lib/containerd";

    fn any_of(kind: &str, value: &Value) -> Entry {
        let body = value.to_string().into_bytes();
        let mut out = Vec::new();
        for (field, bytes) in [(1u8, kind.as_bytes()), (2, &body[..])] {
            out.push(field << 3 | 2);
            let mut length = bytes.len();
            loop {
                let byte = (length & 0x7f) as u8;
                length >>= 7;
                if length == 0 {
                    out.push(byte);
                    break;
                }
                out.push(byte | 0x80);
            }
            out.extend_from_slice(bytes);
        }
        Entry::Value(out)
    }

    /// 2024-03-01T10:20:30.250Z as Go writes it.
    fn when() -> Entry {
        let mut out = vec![1u8];
        out.extend((1_709_288_430i64 + 62_135_596_800).to_be_bytes());
        out.extend(250_000_000u32.to_be_bytes());
        out.extend((-1i16).to_be_bytes());
        Entry::Value(out)
    }

    fn inline(items: Vec<(&str, Entry)>) -> Entry {
        Entry::Inline(items.into_iter().map(|(k, v)| (key(k), v)).collect())
    }

    fn meta_db() -> Vec<u8> {
        let spec = json!({
            "process": {
                "user": {"gid": 1000, "uid": 0},
                "args": ["sh", "-c", "id; sleep 3600"],
                "env": ["PATH=/usr/bin", "LAB_TOKEN=made-up"],
                "cwd": "/",
                "capabilities": {"effective": ["CAP_SYS_ADMIN"]}
            },
            "mounts": [{"destination": "/host", "type": "bind", "source": "/", "options": ["rbind"]}],
            "linux": {"namespaces": [{"type": "pid"}, {"type": "network", "path": "/proc/42/ns/net"}]}
        });
        let config = json!({"Version": "v1", "Metadata": {
            "ID": ID, "SandboxID": POD, "ImageRef": "sha256:abc",
            "LogPath": format!("/var/log/pods/default_lab-priv_{UID}/shell/1.log"),
            "Config": {
                "metadata": {"name": "shell", "attempt": 1},
                "image": {"user_specified_image": "docker.io/library/alpine:3"},
                "annotations": {"io.kubernetes.container.hash": "cf45eb83"},
                "linux": {"security_context": {"privileged": true, "namespace_options": {"pid": 1}}}
            }
        }});
        let host_spec = json!({
            "process": {"user": {}, "args": ["/pause"], "cwd": "/"},
            "hostname": "lab-priv",
            "linux": {"namespaces": [{"type": "ipc"}, {"type": "mount"}]}
        });
        let applied = json!({"kind": "Pod", "spec": {"hostPID": true}}).to_string();
        let sandbox_config = json!({"Version": "v1", "Metadata": {
            "ID": POD,
            "Config": {
                "metadata": {"name": "lab-priv", "uid": UID, "namespace": "default"},
                "hostname": "lab-priv",
                "log_directory": format!("/var/log/pods/default_lab-priv_{UID}"),
                "labels": {"app": "lab-priv"},
                "annotations": {"kubectl.kubernetes.io/last-applied-configuration": applied},
                "linux": {"security_context": {"privileged": true, "namespace_options": {"network": 2, "pid": 2}}}
            }
        }});
        let pod_labels = || {
            vec![
                ("io.kubernetes.pod.name", value("lab-priv")),
                ("io.kubernetes.pod.namespace", value("default")),
                ("io.kubernetes.pod.uid", value(UID)),
            ]
        };
        let mut container_labels = pod_labels();
        container_labels.push(("io.cri-containerd.kind", value("container")));
        container_labels.push(("io.kubernetes.container.name", value("shell")));
        let mut sandbox_labels = pod_labels();
        sandbox_labels.push(("io.cri-containerd.kind", value("sandbox")));
        let k8s = inline(vec![
            (
                "containers",
                inline(vec![
                    (
                        ID,
                        inline(vec![
                            ("createdat", when()),
                            (
                                "extensions",
                                inline(vec![(
                                    "io.cri-containerd.container.metadata",
                                    any_of(
                                        "github.com/containerd/cri/pkg/store/container/Metadata",
                                        &config,
                                    ),
                                )]),
                            ),
                            ("image", value("docker.io/library/alpine:3")),
                            ("labels", inline(container_labels)),
                            (
                                "runtime",
                                inline(vec![("name", value("io.containerd.runc.v2"))]),
                            ),
                            ("sandboxid", value(POD)),
                            ("snapshotter", value("overlayfs")),
                            (
                                "spec",
                                any_of(
                                    "types.containerd.io/opencontainers/runtime-spec/1/Spec",
                                    &spec,
                                ),
                            ),
                            ("updatedat", when()),
                        ]),
                    ),
                    (
                        POD,
                        inline(vec![
                            ("createdat", when()),
                            (
                                "extensions",
                                inline(vec![(
                                    "io.cri-containerd.sandbox.metadata",
                                    any_of(
                                        "github.com/containerd/cri/pkg/store/sandbox/Metadata",
                                        &sandbox_config,
                                    ),
                                )]),
                            ),
                            ("image", value("docker.io/rancher/mirrored-pause:3.10")),
                            ("labels", inline(sandbox_labels)),
                            (
                                "spec",
                                any_of(
                                    "types.containerd.io/opencontainers/runtime-spec/1/Spec",
                                    &host_spec,
                                ),
                            ),
                        ]),
                    ),
                ]),
            ),
            (
                "images",
                inline(vec![(
                    "docker.io/library/alpine:3",
                    inline(vec![
                        ("createdat", when()),
                        (
                            "labels",
                            inline(vec![("io.cri-containerd.image", value("managed"))]),
                        ),
                        ("target", inline(vec![("digest", value("sha256:deacde"))])),
                    ]),
                )]),
            ),
            (
                "sandboxes",
                inline(vec![(
                    POD,
                    inline(vec![(
                        "extensions",
                        inline(vec![("metadata", any_of("x", &sandbox_config))]),
                    )]),
                )]),
            ),
        ]);
        let lab = inline(vec![(
            "containers",
            inline(vec![(
                "lab-ctr",
                inline(vec![
                    ("image", value("docker.io/library/alpine:3")),
                    (
                        "spec",
                        any_of(
                            "x",
                            &json!({"process": {"user": {}, "args": ["sleep", "600"], "env": ["CTR_NOTE=made-up"]},
                                    "linux": {"namespaces": [{"type": "pid"}]}}),
                        ),
                    ),
                ]),
            )]),
        )]);
        let root = vec![(
            key("v1"),
            Entry::Inline(vec![
                (key("k8s.io"), k8s),
                (key("lab"), lab),
                (key("version"), Entry::Value(vec![8])),
            ]),
        )];
        file(vec![leaf(0, &root)])
    }

    fn read(files: Vec<(String, Vec<u8>)>) -> Vec<Value> {
        let sources: Vec<SourceFile> = files
            .into_iter()
            .map(|(path, bytes)| SourceFile::from_bytes(&path, bytes))
            .collect();
        let entries = ContainerdContainers.parse(&sources).unwrap();
        crate::assert_declared_fields("containerd_containers", FIELDS, &entries);
        entries
    }

    fn of<'a>(entries: &'a [Value], record: &str) -> Vec<&'a Value> {
        entries.iter().filter(|e| e["record"] == record).collect()
    }

    #[test]
    fn containers_sandboxes_images_states_and_logs() {
        let status = |exit: i64| {
            json!({"Version": "v1", "Pid": 4242, "CreatedAt": 1_709_288_430_000_000_000i64,
                   "StartedAt": 1_709_288_431_000_000_000i64, "FinishedAt": 1_709_288_432_000_000_000i64,
                   "ExitCode": exit, "Reason": "Error", "Message": ""})
            .to_string()
            .into_bytes()
        };
        let log = "2024-03-01T10:20:31.000000001Z stdout F about to fail\n2024-03-01T10:20:31.5Z stderr P oo\n";
        let mut rotated = Vec::new();
        {
            use std::io::Write;
            let mut encoder =
                flate2::write::GzEncoder::new(&mut rotated, flate2::Compression::default());
            encoder
                .write_all(b"2024-03-01T09:00:00Z stdout F earlier\n")
                .unwrap();
            encoder.finish().unwrap();
        }
        let pods = format!("/var/log/pods/default_lab-priv_{UID}/shell");
        let entries = read(vec![
            (
                format!("{ROOT}/io.containerd.metadata.v1.bolt/meta.db"),
                meta_db(),
            ),
            (
                format!("{ROOT}/io.containerd.grpc.v1.cri/containers/{ID}/status"),
                status(7),
            ),
            (
                format!("{ROOT}/io.containerd.grpc.v1.cri/containers/{GONE}/status"),
                status(0),
            ),
            (format!("{pods}/1.log"), log.as_bytes().to_vec()),
            (format!("{pods}/1.log.20240301-090000.gz"), rotated),
        ]);
        for entry in &entries {
            assert_eq!(entry["error"], Value::Null, "{entry}");
        }
        let containers = of(&entries, "container");
        assert_eq!(containers.len(), 3);
        let shell = containers.iter().find(|c| c["container_id"] == ID).unwrap();
        assert_eq!(shell["namespace"], "k8s.io");
        assert_eq!(shell["container_name"], "shell");
        assert_eq!(shell["attempt"], 1);
        assert_eq!(shell["pod_id"], POD);
        assert_eq!(shell["pod_name"], "lab-priv");
        assert_eq!(shell["pod_uid"], UID);
        assert_eq!(shell["image"], "docker.io/library/alpine:3");
        assert_eq!(shell["image_id"], "sha256:abc");
        assert_eq!(shell["created"], 1_709_288_430_000i64);
        assert_eq!(shell["updated"], 1_709_288_430_250i64);
        assert_eq!(shell["started"], 1_709_288_431_000i64);
        assert_eq!(shell["finished"], 1_709_288_432_000i64);
        assert_eq!(shell["state"], "exited");
        assert_eq!(shell["exit_code"], 7);
        assert_eq!(shell["reason"], "Error");
        assert_eq!(shell["status_message"], Value::Null);
        assert_eq!(shell["pid"], 4242);
        assert_eq!(shell["command"], json!(["sh", "-c", "id; sleep 3600"]));
        assert_eq!(shell["env"][1], "LAB_TOKEN=made-up");
        assert_eq!(shell["user"], "0:1000");
        assert_eq!(shell["privileged"], true);
        assert_eq!(shell["capabilities"], json!(["CAP_SYS_ADMIN"]));
        assert_eq!(shell["mounts"][0]["source"], "/");
        assert_eq!(shell["network_mode"], "shared");
        assert_eq!(shell["pid_mode"], "own");
        assert_eq!(shell["runtime"], "io.containerd.runc.v2");
        assert_eq!(shell["snapshotter"], "overlayfs");
        assert_eq!(
            shell["annotations"]["io.kubernetes.container.hash"],
            "cf45eb83"
        );
        let ctr = containers
            .iter()
            .find(|c| c["container_id"] == "lab-ctr")
            .unwrap();
        assert_eq!(ctr["namespace"], "lab");
        assert_eq!(ctr["env"], json!(["CTR_NOTE=made-up"]));
        assert_eq!(ctr["network_mode"], "host");
        assert_eq!(ctr["user"], "0:0");
        assert_eq!(ctr["privileged"], Value::Null);
        let gone = containers
            .iter()
            .find(|c| c["container_id"] == GONE)
            .unwrap();
        assert_eq!(gone["exit_code"], 0);
        assert_eq!(gone["image"], Value::Null);

        let sandboxes = of(&entries, "sandbox");
        assert_eq!(sandboxes.len(), 1, "kept twice, given once");
        let pod = sandboxes[0];
        assert_eq!(pod["pod_id"], POD);
        assert_eq!(pod["pod_name"], "lab-priv");
        assert_eq!(pod["pod_namespace"], "default");
        assert_eq!(pod["hostname"], "lab-priv");
        assert_eq!(pod["network_mode"], "host");
        assert_eq!(pod["pid_mode"], "host");
        assert_eq!(pod["privileged"], true);
        assert_eq!(pod["labels"]["io.kubernetes.pod.uid"], UID);
        assert_eq!(pod["applied_configuration"]["spec"]["hostPID"], true);
        assert_eq!(pod["user"], "0:0");

        let images = of(&entries, "image");
        assert_eq!(images.len(), 1);
        assert_eq!(images[0]["image_name"], "docker.io/library/alpine:3");
        assert_eq!(images[0]["digest"], "sha256:deacde");
        assert_eq!(images[0]["created"], 1_709_288_430_250i64);

        let logs = of(&entries, "log");
        assert_eq!(logs.len(), 3);
        for line in &logs {
            assert_eq!(line["container_id"], ID);
            assert_eq!(line["pod_name"], "lab-priv");
            assert_eq!(line["pod_namespace"], "default");
            assert_eq!(line["container_name"], "shell");
            assert_eq!(line["attempt"], 1);
        }
        assert_eq!(logs[0]["message"], "about to fail");
        assert_eq!(logs[0]["time_text"], "2024-03-01T10:20:31.000000001Z");
        assert_eq!(logs[1]["stream"], "stderr");
        assert_eq!(logs[1]["partial"], true);
        assert_eq!(logs[2]["message"], "earlier");
    }

    #[test]
    fn a_file_not_containerd_s_is_said_so() {
        let entries = read(vec![
            (
                format!("{ROOT}/io.containerd.metadata.v1.bolt/meta.db"),
                vec![0; 100],
            ),
            (
                format!("{ROOT}/io.containerd.grpc.v1.cri/containers/{ID}/status"),
                b"{".to_vec(),
            ),
        ]);
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| !e["error"].is_null()));
    }
}
