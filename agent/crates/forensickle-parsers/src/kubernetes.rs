//! What a Kubernetes cluster holds (`kubernetes_objects`): every object
//! the cluster's API server has stored, read from its store on a control
//! plane node, so that it is read with the cluster stopped, and so that
//! what has since been changed or deleted is read too. The store keeps a
//! revision for each change, and the last state of an object deleted,
//! until it is compacted.
//!
//! The stores read: k3s's SQLite database (kine,
//! `/var/lib/rancher/k3s/server/db/state.db`), and etcd's BoltDB database
//! (`member/snap/db`: kubeadm's `/var/lib/etcd`, RKE2's, and k3s's when it
//! runs etcd).
//!
//! One entry for each revision kept: `store` (`kine` or `etcd`),
//! `revision`, `create_revision` (the revision the object was made at),
//! `prev_revision` (kine) or `version` (etcd: the object's own count of
//! changes), `action` (`create`, `update` or `delete`), `latest` (it is
//! the newest revision kept of its key: an object that still exists, unless
//! it is a delete), `lease` (a lease's number, for what expires, such as
//! events), `key` (`/registry/<resource>/<namespace>/<name>`), `resource`.
//! A delete gives the object as it was when deleted.
//!
//! From the object: `api_version`, `kind`, `namespace`, `object_name`,
//! `generate_name`, `uid`, `created` (its `creationTimestamp`),
//! `deletion_time` (when its deletion was asked for), `labels`,
//! `annotations` (kubectl's `last-applied-configuration` among them),
//! `owners`, `finalizers`, and `managers`: each program that set its
//! fields, how and when (`kubectl-create`, `kubectl-client-side-apply`,
//! `kube-controller-manager`, ...).
//!
//! By kind: a Secret's `secret_type` and `data` (as stored: text where it
//! is text, `binary_data` in base64 where it is not); a ConfigMap's `data`
//! and `binary_data`; for a Pod, and for what makes Pods (Deployment,
//! ReplicaSet, StatefulSet, DaemonSet, Job, CronJob and its `schedule`,
//! ReplicationController, PodTemplate), `pod_spec`: its containers (init
//! and ephemeral ones too, which `kubectl debug` adds) with image,
//! command, arguments, environment, security context and mounts, its
//! volumes (a path of the node's among them), service account, node, and
//! whether it shares the node's network, processes or IPC; and a Pod's
//! `phase`, `pod_ip`, `host_ip` and `start_time`; a Role's or
//! ClusterRole's `rules`; a RoleBinding's or ClusterRoleBinding's
//! `subjects` and `role_ref`; an Event's `reason`, `message`,
//! `involved_object`, `event_type`, `event_count`, `first_seen`,
//! `last_seen` and `reporting_component`.
//!
//! Every object's value is given whole: `value` where it is JSON (custom
//! resources, k3s's own), otherwise `raw`, the stored bytes in base64
//! (Kubernetes' protobuf). An object encrypted at rest is given as `raw`
//! with an error naming how it was encrypted.
//!
//! Times are UTC epoch ms. The store keeps no time of its own for a
//! revision: the times are the object's.

use std::collections::BTreeMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::boltdb::{Bolt, Item};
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
    "store",
    "revision",
    "create_revision",
    "prev_revision",
    "version",
    "action",
    "latest",
    "lease",
    "key",
    "resource",
    "api_version",
    "kind",
    "namespace",
    "object_name",
    "generate_name",
    "uid",
    "created",
    "deletion_time",
    "labels",
    "annotations",
    "owners",
    "finalizers",
    "managers",
    "secret_type",
    "data",
    "binary_data",
    "pod_spec",
    "schedule",
    "phase",
    "pod_ip",
    "host_ip",
    "start_time",
    "rules",
    "subjects",
    "role_ref",
    "reason",
    "message",
    "involved_object",
    "event_type",
    "event_count",
    "first_seen",
    "last_seen",
    "reporting_component",
    "value",
    "raw",
    "error",
];

pub struct KubernetesObjects;

impl Parser for KubernetesObjects {
    fn artifact_id(&self) -> &'static str {
        "kubernetes_objects"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let databases: Vec<SourceFile> = sources
            .iter()
            .filter(|s| file_name(&s.original_path).starts_with("state.db"))
            .cloned()
            .collect();
        for (source, opened) in crate::browser::databases(&databases)? {
            let read = opened.and_then(|database| kine(source, &database));
            match read {
                Ok(mut found) => entries.append(&mut found),
                Err(why) => entries.push(failed(source, why)),
            }
        }
        for source in sources
            .iter()
            .filter(|s| file_name(&s.original_path) == "db")
        {
            let read = source
                .whole()
                .map_err(|error| format!("could not be read: {error}"))
                .and_then(|bytes| etcd(source, &bytes));
            match read {
                Ok(mut found) => entries.append(&mut found),
                Err(why) => entries.push(failed(source, why)),
            }
        }
        Ok(entries)
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

fn begin(source: &SourceFile) -> Map<String, Value> {
    let mut entry = file_fields(source);
    for field in FIELDS {
        entry.entry((*field).to_string()).or_insert(Value::Null);
    }
    entry
}

fn failed(source: &SourceFile, why: String) -> Value {
    let mut entry = begin(source);
    entry.insert("error".into(), json!(why));
    Value::Object(entry)
}

/// The resource a key is of: `pods`, or `<group>/<resource>` for one
/// outside Kubernetes' own groups.
fn resource(key: &str) -> Option<String> {
    let mut parts = key.strip_prefix("/registry/")?.split('/');
    let first = parts.next()?;
    if first.contains('.') {
        Some(format!("{first}/{}", parts.next()?))
    } else {
        Some(first.to_string())
    }
}

/// Marks the newest revision kept of each key.
fn mark_latest(entries: &mut [Value]) {
    let mut newest: BTreeMap<String, (i64, usize)> = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let (Some(key), Some(revision)) = (entry["key"].as_str(), entry["revision"].as_i64())
        else {
            continue;
        };
        let slot = newest.entry(key.to_string()).or_insert((revision, index));
        if revision >= slot.0 {
            *slot = (revision, index);
        }
    }
    for entry in entries.iter_mut() {
        if entry["revision"].is_i64() {
            entry["latest"] = json!(false);
        }
    }
    for (_, index) in newest.into_values() {
        entries[index]["latest"] = json!(true);
    }
}

// ----------------------------------------------------------------- kine

fn kine(source: &SourceFile, database: &crate::sqlite::Database<'_>) -> Result<Vec<Value>, String> {
    if !database.has_table("kine") {
        return Err("not k3s's database: it has no kine table".into());
    }
    let mut entries = Vec::new();
    database.rows("kine", &mut |number, row| {
        let mut entry = begin(source);
        entry.insert("store".into(), json!("kine"));
        let revision = row.integer("id").unwrap_or(number);
        entry.insert("revision".into(), json!(revision));
        entry.insert(
            "create_revision".into(),
            json!(row.integer("create_revision")),
        );
        entry.insert("prev_revision".into(), json!(row.integer("prev_revision")));
        let lease = row.integer("lease").filter(|l| *l != 0);
        entry.insert("lease".into(), json!(lease));
        let key = row.text("name");
        let deleted = row.integer("deleted").unwrap_or(0) != 0;
        let action = if deleted {
            "delete"
        } else if row.integer("created").unwrap_or(0) != 0 {
            "create"
        } else {
            "update"
        };
        entry.insert("action".into(), json!(action));
        entry.insert("resource".into(), json!(key.as_deref().and_then(resource)));
        entry.insert("key".into(), json!(key));
        // A delete keeps the object as it was in its old value.
        let value = if deleted {
            row.blob("old_value").or_else(|| row.blob("value"))
        } else {
            row.blob("value").or_else(|| row.blob("old_value"))
        };
        if let Some(value) = value.filter(|v| !v.is_empty()) {
            object(value, &mut entry);
        }
        entries.push(Value::Object(entry));
        Ok(())
    })?;
    mark_latest(&mut entries);
    Ok(entries)
}

// ----------------------------------------------------------------- etcd

fn etcd(source: &SourceFile, bytes: &[u8]) -> Result<Vec<Value>, String> {
    let bolt = Bolt::open(bytes)?;
    let keys = bolt
        .bucket(bolt.root(), b"key")?
        .ok_or("not etcd's database: it has no key bucket")?;
    let mut entries = Vec::new();
    // The value each key last had, for its delete.
    let mut last: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (revision, item) in bolt.items(keys)? {
        let Item::Value(value) = item else { continue };
        let mut entry = begin(source);
        entry.insert("store".into(), json!("etcd"));
        // `<main revision>_<sub revision>`, both big-endian, and `t` for a
        // delete.
        let main = revision
            .get(..8)
            .and_then(|b| b.try_into().ok())
            .map(|b: [u8; 8]| i64::from_be_bytes(b));
        let tombstone = revision.len() == 18 && revision[17] == b't';
        entry.insert("revision".into(), json!(main));
        let Some(kv) = Msg::parse(value) else {
            entry.insert("error".into(), json!("its key and value could not be read"));
            entries.push(Value::Object(entry));
            continue;
        };
        let key = kv.bytes(1).unwrap_or_default().to_vec();
        let key_text = String::from_utf8_lossy(&key).into_owned();
        entry.insert("resource".into(), json!(resource(&key_text)));
        entry.insert("key".into(), json!(key_text));
        let number = |field| kv.number(field).map(|n| n as i64).filter(|n| *n != 0);
        entry.insert("create_revision".into(), json!(number(2)));
        entry.insert("version".into(), json!(number(4)));
        entry.insert("lease".into(), json!(number(6)));
        let action = if tombstone {
            "delete"
        } else if number(4) == Some(1) {
            "create"
        } else {
            "update"
        };
        entry.insert("action".into(), json!(action));
        if tombstone {
            if let Some(value) = last.get(&key) {
                object(value, &mut entry);
            }
        } else {
            let value = kv.bytes(5).unwrap_or_default();
            if !value.is_empty() {
                object(value, &mut entry);
            }
            last.insert(key, value.to_vec());
        }
        entries.push(Value::Object(entry));
    }
    mark_latest(&mut entries);
    Ok(entries)
}

// ------------------------------------------------------------- protobuf

#[derive(Clone, Copy)]
enum Wire<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

/// A protobuf message's fields, in order.
struct Msg<'a>(Vec<(u64, Wire<'a>)>);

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

impl<'a> Msg<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let mut fields = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let key = varint(bytes, &mut at)?;
            let wire = match key & 7 {
                0 => Wire::Number(varint(bytes, &mut at)?),
                1 => {
                    let b = bytes.get(at..at + 8)?;
                    at += 8;
                    Wire::Number(u64::from_le_bytes(b.try_into().ok()?))
                }
                5 => {
                    let b = bytes.get(at..at + 4)?;
                    at += 4;
                    Wire::Number(u64::from(u32::from_le_bytes(b.try_into().ok()?)))
                }
                2 => {
                    let length = usize::try_from(varint(bytes, &mut at)?).ok()?;
                    let b = bytes.get(at..at.checked_add(length)?)?;
                    at += length;
                    Wire::Bytes(b)
                }
                _ => return None,
            };
            fields.push((key >> 3, wire));
        }
        Some(Msg(fields))
    }

    fn all_bytes(&self, field: u64) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.0.iter().filter_map(move |(number, wire)| match wire {
            Wire::Bytes(b) if *number == field => Some(*b),
            _ => None,
        })
    }

    fn bytes(&self, field: u64) -> Option<&'a [u8]> {
        self.all_bytes(field).last()
    }

    fn text(&self, field: u64) -> Option<String> {
        self.bytes(field)
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }

    /// Text that is not empty: proto2 keeps an empty text that JSON
    /// leaves out.
    fn word(&self, field: u64) -> Option<String> {
        self.text(field).filter(|t| !t.is_empty())
    }

    fn texts(&self, field: u64) -> Vec<String> {
        self.all_bytes(field)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect()
    }

    fn number(&self, field: u64) -> Option<u64> {
        self.0.iter().rev().find_map(|(number, wire)| match wire {
            Wire::Number(n) if *number == field => Some(*n),
            _ => None,
        })
    }

    fn flag(&self, field: u64) -> Option<bool> {
        self.number(field).map(|n| n != 0)
    }

    fn msg(&self, field: u64) -> Option<Msg<'a>> {
        self.bytes(field).and_then(Msg::parse)
    }

    fn msgs(&self, field: u64) -> Vec<Msg<'a>> {
        self.all_bytes(field).filter_map(Msg::parse).collect()
    }

    /// A map of text to text.
    fn map(&self, field: u64) -> Value {
        let mut out = Map::new();
        for pair in self.msgs(field) {
            out.insert(
                pair.text(1).unwrap_or_default(),
                json!(pair.text(2).unwrap_or_default()),
            );
        }
        if out.is_empty() {
            Value::Null
        } else {
            Value::Object(out)
        }
    }

    /// A time (`Time` or `MicroTime`): seconds and nanoseconds.
    fn time(&self, field: u64) -> Option<i64> {
        let time = self.msg(field)?;
        let seconds = time.number(1).unwrap_or(0) as i64;
        let nanos = time.number(2).unwrap_or(0) as i64;
        if seconds == 0 && nanos == 0 {
            return None;
        }
        Some(seconds * 1000 + nanos / 1_000_000)
    }
}

/// Sets `key` where `value` is something.
fn put(out: &mut Map<String, Value>, key: &str, value: Value) {
    let empty = match &value {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(items) => items.is_empty(),
        Value::String(text) => text.is_empty(),
        _ => false,
    };
    if !empty {
        out.insert(key.into(), value);
    }
}

// --------------------------------------------------------------- objects

/// What a stored value says.
fn object(value: &[u8], entry: &mut Map<String, Value>) {
    if let Some(rest) = value.strip_prefix(b"k8s:enc:") {
        let how: String = String::from_utf8_lossy(rest)
            .split(':')
            .take(2)
            .collect::<Vec<_>>()
            .join(":");
        entry.insert("raw".into(), json!(crate::unified_log::base64(value)));
        entry.insert(
            "error".into(),
            json!(format!("encrypted at rest ({how}): given as stored")),
        );
        return;
    }
    if let Some(body) = value.strip_prefix(b"k8s\0") {
        entry.insert("raw".into(), json!(crate::unified_log::base64(value)));
        let read = Msg::parse(body).and_then(|unknown| {
            let meta = unknown.msg(1)?;
            Some((meta.text(1), meta.text(2), unknown.bytes(2)))
        });
        let Some((api_version, kind, raw)) = read else {
            entry.insert("error".into(), json!("its protobuf could not be read"));
            return;
        };
        entry.insert("api_version".into(), json!(api_version));
        entry.insert("kind".into(), json!(kind));
        match raw.and_then(Msg::parse) {
            Some(object) => typed(kind.as_deref().unwrap_or_default(), &object, entry),
            None => {
                entry.insert("error".into(), json!("its protobuf could not be read"));
            }
        }
        return;
    }
    match serde_json::from_slice::<Value>(value) {
        Ok(parsed) => {
            if parsed.is_object() {
                json_object(&parsed, entry);
            }
            entry.insert("value".into(), parsed);
        }
        Err(_) => match std::str::from_utf8(value) {
            Ok(text) => {
                entry.insert("value".into(), json!(text));
            }
            Err(_) => {
                entry.insert("raw".into(), json!(crate::unified_log::base64(value)));
            }
        },
    }
}

/// What an object kept as JSON says of itself.
fn json_object(object: &Value, entry: &mut Map<String, Value>) {
    let meta = &object["metadata"];
    let time = |value: &Value| crate::docker::time(value);
    for (field, value) in [
        ("api_version", object["apiVersion"].clone()),
        ("kind", object["kind"].clone()),
        ("namespace", meta["namespace"].clone()),
        ("object_name", meta["name"].clone()),
        ("generate_name", meta["generateName"].clone()),
        ("uid", meta["uid"].clone()),
        ("created", json!(time(&meta["creationTimestamp"]))),
        ("deletion_time", json!(time(&meta["deletionTimestamp"]))),
        ("labels", meta["labels"].clone()),
        ("annotations", meta["annotations"].clone()),
        ("owners", meta["ownerReferences"].clone()),
        ("finalizers", meta["finalizers"].clone()),
    ] {
        let mut one = Map::new();
        put(&mut one, field, value);
        entry.extend(one);
    }
    if let Some(managers) = meta["managedFields"].as_array() {
        let managers: Vec<Value> = managers
            .iter()
            .map(|m| {
                let mut out = Map::new();
                put(&mut out, "manager", m["manager"].clone());
                put(&mut out, "operation", m["operation"].clone());
                put(&mut out, "time", json!(time(&m["time"])));
                put(&mut out, "subresource", m["subresource"].clone());
                Value::Object(out)
            })
            .collect();
        entry.insert("managers".into(), json!(managers));
    }
}

/// `ObjectMeta`, field 1 of every object.
fn metadata(meta: &Msg<'_>, entry: &mut Map<String, Value>) {
    entry.insert("object_name".into(), json!(meta.word(1)));
    entry.insert("generate_name".into(), json!(meta.word(2)));
    entry.insert("namespace".into(), json!(meta.word(3)));
    entry.insert("uid".into(), json!(meta.word(5)));
    entry.insert("created".into(), json!(meta.time(8)));
    entry.insert("deletion_time".into(), json!(meta.time(9)));
    entry.insert("labels".into(), meta.map(11));
    entry.insert("annotations".into(), meta.map(12));
    let owners: Vec<Value> = meta
        .msgs(13)
        .iter()
        .map(|owner| {
            let mut out = Map::new();
            put(&mut out, "apiVersion", json!(owner.word(5)));
            put(&mut out, "kind", json!(owner.word(1)));
            put(&mut out, "name", json!(owner.word(3)));
            put(&mut out, "uid", json!(owner.word(4)));
            put(&mut out, "controller", json!(owner.flag(6)));
            Value::Object(out)
        })
        .collect();
    if !owners.is_empty() {
        entry.insert("owners".into(), json!(owners));
    }
    let finalizers = meta.texts(14);
    if !finalizers.is_empty() {
        entry.insert("finalizers".into(), json!(finalizers));
    }
    let managers: Vec<Value> = meta
        .msgs(17)
        .iter()
        .map(|m| {
            let mut out = Map::new();
            put(&mut out, "manager", json!(m.word(1)));
            put(&mut out, "operation", json!(m.word(2)));
            put(&mut out, "time", json!(m.time(4)));
            put(&mut out, "subresource", json!(m.word(8)));
            Value::Object(out)
        })
        .collect();
    if !managers.is_empty() {
        entry.insert("managers".into(), json!(managers));
    }
}

/// Text where the bytes are text, otherwise to `binary` in base64.
fn split_data(pairs: Vec<Msg<'_>>, text: &mut Map<String, Value>, binary: &mut Map<String, Value>) {
    for pair in pairs {
        let name = pair.text(1).unwrap_or_default();
        let value = pair.bytes(2).unwrap_or_default();
        match std::str::from_utf8(value) {
            Ok(value) => {
                text.insert(name, json!(value));
            }
            Err(_) => {
                binary.insert(name, json!(crate::unified_log::base64(value)));
            }
        }
    }
}

fn object_or_null(map: Map<String, Value>) -> Value {
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

fn typed(kind: &str, object: &Msg<'_>, entry: &mut Map<String, Value>) {
    if let Some(meta) = object.msg(1) {
        metadata(&meta, entry);
    }
    match kind {
        "Secret" => {
            let (mut text, mut binary) = (Map::new(), Map::new());
            split_data(object.msgs(2), &mut text, &mut binary);
            split_data(object.msgs(4), &mut text, &mut binary);
            entry.insert("data".into(), object_or_null(text));
            entry.insert("binary_data".into(), object_or_null(binary));
            entry.insert("secret_type".into(), json!(object.word(3)));
        }
        "ConfigMap" => {
            entry.insert("data".into(), object.map(2));
            let mut binary = Map::new();
            for pair in object.msgs(3) {
                binary.insert(
                    pair.text(1).unwrap_or_default(),
                    json!(crate::unified_log::base64(
                        pair.bytes(2).unwrap_or_default()
                    )),
                );
            }
            entry.insert("binary_data".into(), object_or_null(binary));
        }
        "Pod" => {
            if let Some(spec) = object.msg(2) {
                entry.insert("pod_spec".into(), pod_spec(&spec));
            }
            if let Some(status) = object.msg(3) {
                entry.insert("phase".into(), json!(status.word(1)));
                entry.insert("host_ip".into(), json!(status.word(5)));
                entry.insert("pod_ip".into(), json!(status.word(6)));
                entry.insert("start_time".into(), json!(status.time(7)));
            }
        }
        "Deployment" | "ReplicaSet" | "StatefulSet" | "ReplicationController" => {
            template(object.msg(2).and_then(|spec| spec.msg(3)), entry);
        }
        "DaemonSet" => template(object.msg(2).and_then(|spec| spec.msg(2)), entry),
        "PodTemplate" => template(object.msg(2), entry),
        "Job" => template(object.msg(2).and_then(|spec| spec.msg(6)), entry),
        "CronJob" => {
            let spec = object.msg(2);
            entry.insert(
                "schedule".into(),
                json!(spec.as_ref().and_then(|s| s.text(1))),
            );
            template(
                spec.and_then(|s| s.msg(5))
                    .and_then(|job| job.msg(2))
                    .and_then(|job| job.msg(6)),
                entry,
            );
        }
        "Role" | "ClusterRole" => {
            let rules: Vec<Value> = object
                .msgs(2)
                .iter()
                .map(|rule| {
                    let mut out = Map::new();
                    put(&mut out, "verbs", json!(rule.texts(1)));
                    put(&mut out, "apiGroups", json!(rule.texts(2)));
                    put(&mut out, "resources", json!(rule.texts(3)));
                    put(&mut out, "resourceNames", json!(rule.texts(4)));
                    put(&mut out, "nonResourceURLs", json!(rule.texts(5)));
                    Value::Object(out)
                })
                .collect();
            entry.insert("rules".into(), json!(rules));
        }
        "RoleBinding" | "ClusterRoleBinding" => {
            let subjects: Vec<Value> = object
                .msgs(2)
                .iter()
                .map(|subject| {
                    let mut out = Map::new();
                    put(&mut out, "kind", json!(subject.word(1)));
                    put(&mut out, "apiGroup", json!(subject.word(2)));
                    put(&mut out, "name", json!(subject.word(3)));
                    put(&mut out, "namespace", json!(subject.word(4)));
                    Value::Object(out)
                })
                .collect();
            entry.insert("subjects".into(), json!(subjects));
            if let Some(role) = object.msg(3) {
                let mut out = Map::new();
                put(&mut out, "apiGroup", json!(role.word(1)));
                put(&mut out, "kind", json!(role.word(2)));
                put(&mut out, "name", json!(role.word(3)));
                entry.insert("role_ref".into(), Value::Object(out));
            }
        }
        "Event" => {
            if let Some(about) = object.msg(2) {
                let mut out = Map::new();
                put(&mut out, "kind", json!(about.word(1)));
                put(&mut out, "namespace", json!(about.word(2)));
                put(&mut out, "name", json!(about.word(3)));
                put(&mut out, "uid", json!(about.word(4)));
                put(&mut out, "apiVersion", json!(about.word(5)));
                put(&mut out, "fieldPath", json!(about.word(7)));
                entry.insert("involved_object".into(), Value::Object(out));
            }
            entry.insert("reason".into(), json!(object.word(3)));
            entry.insert("message".into(), json!(object.word(4)));
            entry.insert("first_seen".into(), json!(object.time(6)));
            entry.insert("last_seen".into(), json!(object.time(7)));
            entry.insert(
                "event_count".into(),
                json!(object.number(8).filter(|n| *n != 0)),
            );
            entry.insert("event_type".into(), json!(object.word(9)));
            let component = object
                .text(14)
                .filter(|t| !t.is_empty())
                .or_else(|| object.msg(5).and_then(|source| source.text(1)));
            entry.insert("reporting_component".into(), json!(component));
            if entry["first_seen"].is_null() {
                entry.insert("first_seen".into(), json!(object.time(10)));
            }
        }
        _ => {}
    }
}

/// A `PodTemplateSpec`: its spec, field 2.
fn template(spec: Option<Msg<'_>>, entry: &mut Map<String, Value>) {
    if let Some(pod) = spec.and_then(|template| template.msg(2)) {
        entry.insert("pod_spec".into(), pod_spec(&pod));
    }
}

/// A `PodSpec`, named as `kubectl` names its fields.
fn pod_spec(spec: &Msg<'_>) -> Value {
    let mut out = Map::new();
    put(&mut out, "serviceAccountName", json!(spec.word(8)));
    put(&mut out, "nodeName", json!(spec.word(10)));
    for (field, name) in [(11, "hostNetwork"), (12, "hostPID"), (13, "hostIPC")] {
        if spec.flag(field) == Some(true) {
            out.insert(name.into(), json!(true));
        }
    }
    put(&mut out, "restartPolicy", json!(spec.word(3)));
    let containers =
        |field| -> Value { json!(spec.msgs(field).iter().map(container).collect::<Vec<_>>()) };
    put(&mut out, "initContainers", containers(20));
    put(&mut out, "containers", containers(2));
    let ephemeral: Vec<Value> = spec
        .msgs(34)
        .iter()
        .map(|one| {
            let mut value = one.msg(1).map(|c| container(&c)).unwrap_or(json!({}));
            if let Some(target) = one.text(2) {
                value["targetContainerName"] = json!(target);
            }
            value
        })
        .collect();
    put(&mut out, "ephemeralContainers", json!(ephemeral));
    let volumes: Vec<Value> = spec.msgs(1).iter().map(volume).collect();
    put(&mut out, "volumes", json!(volumes));
    Value::Object(out)
}

fn container(one: &Msg<'_>) -> Value {
    let mut out = Map::new();
    put(&mut out, "name", json!(one.word(1)));
    put(&mut out, "image", json!(one.word(2)));
    put(&mut out, "command", json!(one.texts(3)));
    put(&mut out, "args", json!(one.texts(4)));
    put(&mut out, "workingDir", json!(one.word(5)));
    let env: Vec<Value> = one
        .msgs(7)
        .iter()
        .map(|var| {
            let mut out = Map::new();
            put(&mut out, "name", json!(var.word(1)));
            put(&mut out, "value", json!(var.word(2)));
            if let Some(from) = var.msg(3) {
                // A key of a ConfigMap (3) or Secret (4).
                for (field, kind) in [(3, "configMapKeyRef"), (4, "secretKeyRef")] {
                    if let Some(selector) = from.msg(field) {
                        out.insert(
                            "valueFrom".into(),
                            json!({kind: {
                                "name": selector.msg(1).and_then(|r| r.text(1)),
                                "key": selector.text(2),
                            }}),
                        );
                    }
                }
                if let Some(field) = from.msg(1) {
                    out.insert(
                        "valueFrom".into(),
                        json!({"fieldRef": {"fieldPath": field.text(2)}}),
                    );
                }
            }
            Value::Object(out)
        })
        .collect();
    put(&mut out, "env", json!(env));
    if let Some(context) = one.msg(15) {
        let mut security = Map::new();
        if let Some(privileged) = context.flag(2) {
            security.insert("privileged".into(), json!(privileged));
        }
        if let Some(user) = context.number(4) {
            security.insert("runAsUser".into(), json!(user as i64));
        }
        if let Some(group) = context.number(8) {
            security.insert("runAsGroup".into(), json!(group as i64));
        }
        if let Some(escalate) = context.flag(7) {
            security.insert("allowPrivilegeEscalation".into(), json!(escalate));
        }
        if let Some(capabilities) = context.msg(1) {
            let mut caps = Map::new();
            put(&mut caps, "add", json!(capabilities.texts(1)));
            put(&mut caps, "drop", json!(capabilities.texts(2)));
            if !caps.is_empty() {
                security.insert("capabilities".into(), Value::Object(caps));
            }
        }
        put(&mut out, "securityContext", Value::Object(security));
    }
    let mounts: Vec<Value> = one
        .msgs(9)
        .iter()
        .map(|mount| {
            let mut out = Map::new();
            put(&mut out, "name", json!(mount.word(1)));
            put(&mut out, "mountPath", json!(mount.word(3)));
            if mount.flag(2) == Some(true) {
                out.insert("readOnly".into(), json!(true));
            }
            put(&mut out, "subPath", json!(mount.word(4)));
            Value::Object(out)
        })
        .collect();
    put(&mut out, "volumeMounts", json!(mounts));
    Value::Object(out)
}

fn volume(one: &Msg<'_>) -> Value {
    let mut out = Map::new();
    put(&mut out, "name", json!(one.word(1)));
    if let Some(source) = one.msg(2) {
        if let Some(host) = source.msg(1) {
            let mut path = Map::new();
            put(&mut path, "path", json!(host.word(1)));
            put(&mut path, "type", json!(host.word(2)));
            out.insert("hostPath".into(), Value::Object(path));
        }
        if let Some(secret) = source.msg(6) {
            out.insert("secret".into(), json!({"secretName": secret.text(1)}));
        }
        if let Some(claim) = source.msg(10) {
            out.insert(
                "persistentVolumeClaim".into(),
                json!({"claimName": claim.text(1)}),
            );
        }
        if let Some(map) = source.msg(19) {
            out.insert(
                "configMap".into(),
                json!({"name": map.msg(1).and_then(|r| r.text(1))}),
            );
        }
        if source.bytes(2).is_some() {
            out.insert("emptyDir".into(), json!({}));
        }
        if source.bytes(26).is_some() {
            out.insert("projected".into(), json!({}));
        }
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as Cell;

    fn leb(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    /// A protobuf field of bytes.
    fn field(number: u64, bytes: &[u8]) -> Vec<u8> {
        let mut out = leb(number << 3 | 2);
        out.extend(leb(bytes.len() as u64));
        out.extend_from_slice(bytes);
        out
    }

    fn number(number: u64, value: u64) -> Vec<u8> {
        let mut out = leb(number << 3);
        out.extend(leb(value));
        out
    }

    fn pair(key: &str, value: &[u8]) -> Vec<u8> {
        [field(1, key.as_bytes()), field(2, value)].concat()
    }

    fn time(seconds: u64) -> Vec<u8> {
        number(1, seconds)
    }

    fn meta(name: &str) -> Vec<u8> {
        [
            field(1, name.as_bytes()),
            field(3, b"default"),
            field(5, b"7205d79f-831a-499d-92f9-febba0b94494"),
            field(8, &time(1_709_288_430)),
            field(11, &pair("app", b"lab")),
            field(
                17,
                &[
                    field(1, b"kubectl-create"),
                    field(2, b"Update"),
                    field(4, &time(1_709_288_430)),
                ]
                .concat(),
            ),
        ]
        .concat()
    }

    /// As the API server stores an object: `k8s\0`, then `Unknown`.
    fn stored(api_version: &str, kind: &str, object: &[u8]) -> Vec<u8> {
        let type_meta = [field(1, api_version.as_bytes()), field(2, kind.as_bytes())].concat();
        let mut out = b"k8s\0".to_vec();
        out.extend([field(1, &type_meta), field(2, object)].concat());
        out
    }

    fn secret() -> Vec<u8> {
        stored(
            "v1",
            "Secret",
            &[
                field(1, &meta("lab-secret")),
                field(2, &pair("password", b"made-up-pass")),
                field(2, &pair("key", &[0xff, 0x00])),
                field(3, b"Opaque"),
            ]
            .concat(),
        )
    }

    fn pod() -> Vec<u8> {
        let context = [field(1, &field(1, b"SYS_ADMIN")), number(2, 1)].concat();
        let container = [
            field(1, b"shell"),
            field(2, b"docker.io/library/alpine:3"),
            field(3, b"sh"),
            field(3, b"-c"),
            field(3, b"id; sleep 3600"),
            field(7, &[field(1, b"LAB_TOKEN"), field(2, b"made-up")].concat()),
            field(9, &[field(1, b"host"), field(3, b"/host")].concat()),
            field(15, &context),
        ]
        .concat();
        let volume = [field(1, b"host"), field(2, &field(1, &field(1, b"/")))].concat();
        let ephemeral = field(1, &[field(1, b"debugger"), field(2, b"busybox")].concat());
        let spec = [
            field(1, &volume),
            field(2, &container),
            field(8, b"default"),
            field(10, b"node-1"),
            number(11, 1),
            number(12, 1),
            number(13, 0),
            field(34, &[ephemeral, field(2, b"shell")].concat()),
        ]
        .concat();
        let status = [
            field(1, b"Running"),
            field(5, b"192.0.2.10"),
            field(6, b"192.0.2.10"),
            field(7, &time(1_709_288_431)),
        ]
        .concat();
        stored(
            "v1",
            "Pod",
            &[
                field(1, &meta("lab-priv")),
                field(2, &spec),
                field(3, &status),
            ]
            .concat(),
        )
    }

    fn binding() -> Vec<u8> {
        stored(
            "rbac.authorization.k8s.io/v1",
            "ClusterRoleBinding",
            &[
                field(1, &[field(1, b"lab-admin")].concat()),
                field(
                    2,
                    &[
                        field(1, b"ServiceAccount"),
                        field(3, b"default"),
                        field(4, b"default"),
                    ]
                    .concat(),
                ),
                field(
                    3,
                    &[
                        field(1, b"rbac.authorization.k8s.io"),
                        field(2, b"ClusterRole"),
                        field(3, b"cluster-admin"),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        )
    }

    fn event() -> Vec<u8> {
        stored(
            "v1",
            "Event",
            &[
                field(1, &meta("lab-priv.18f3260c2fd3b7e9")),
                field(
                    2,
                    &[
                        field(1, b"Pod"),
                        field(2, b"default"),
                        field(3, b"lab-priv"),
                    ]
                    .concat(),
                ),
                field(3, b"Scheduled"),
                field(4, b"Successfully assigned default/lab-priv to node-1"),
                field(6, &time(1_709_288_430)),
                field(7, &time(1_709_288_431)),
                number(8, 2),
                field(9, b"Normal"),
                field(14, b"default-scheduler"),
            ]
            .concat(),
        )
    }

    fn kine_rows() -> Vec<u8> {
        let row = |id: i64,
                   name: &str,
                   created: i64,
                   deleted: i64,
                   create: i64,
                   prev: i64,
                   value: Option<Vec<u8>>,
                   old: Option<Vec<u8>>| {
            (
                id,
                vec![
                    Cell::Null,
                    Cell::Text(name.into()),
                    Cell::Integer(created),
                    Cell::Integer(deleted),
                    Cell::Integer(create),
                    Cell::Integer(prev),
                    Cell::Integer(0),
                    value.map_or(Cell::Null, Cell::Blob),
                    old.map_or(Cell::Null, Cell::Blob),
                ],
            )
        };
        let addon = br#"{"kind":"Addon","apiVersion":"k3s.cattle.io/v1","metadata":{"name":"lab","namespace":"kube-system","creationTimestamp":"2024-03-01T10:20:30Z"}}"#.to_vec();
        database(&[(
            "kine",
            "CREATE TABLE kine (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, created INTEGER, deleted INTEGER, create_revision INTEGER, prev_revision INTEGER, lease INTEGER, value BLOB, old_value BLOB)",
            vec![
                row(10, "/registry/secrets/default/lab-secret", 1, 0, 0, 0, Some(secret()), None),
                row(11, "/registry/pods/default/lab-priv", 1, 0, 0, 0, Some(pod()), None),
                row(12, "/registry/clusterrolebindings/lab-admin", 1, 0, 0, 0, Some(binding()), None),
                row(13, "/registry/events/default/lab-priv.18f3260c2fd3b7e9", 1, 0, 0, 0, Some(event()), None),
                row(14, "/registry/pods/default/lab-priv", 0, 1, 11, 11, None, Some(pod())),
                row(15, "/registry/k3s.cattle.io/addons/kube-system/lab", 1, 0, 0, 0, Some(addon), None),
                row(16, "/registry/secrets/default/sealed", 1, 0, 0, 0, Some(b"k8s:enc:aescbc:v1:key1:\x01\x02".to_vec()), None),
            ],
        )])
    }

    fn read(files: Vec<(&str, Vec<u8>)>) -> Vec<Value> {
        let sources: Vec<SourceFile> = files
            .into_iter()
            .map(|(path, bytes)| SourceFile::from_bytes(path, bytes))
            .collect();
        let entries = KubernetesObjects.parse(&sources).unwrap();
        crate::assert_declared_fields("kubernetes_objects", FIELDS, &entries);
        entries
    }

    fn check(entries: &[Value], store: &str) {
        let find = |key: &str, action: &str| {
            entries
                .iter()
                .find(|e| e["key"] == key && e["action"] == action)
                .unwrap_or_else(|| panic!("{key} {action}"))
                .clone()
        };
        let secret = find("/registry/secrets/default/lab-secret", "create");
        assert_eq!(secret["store"], store);
        assert_eq!(secret["error"], Value::Null);
        assert_eq!(secret["kind"], "Secret");
        assert_eq!(secret["api_version"], "v1");
        assert_eq!(secret["resource"], "secrets");
        assert_eq!(secret["object_name"], "lab-secret");
        assert_eq!(secret["namespace"], "default");
        assert_eq!(secret["uid"], "7205d79f-831a-499d-92f9-febba0b94494");
        assert_eq!(secret["created"], 1_709_288_430_000i64);
        assert_eq!(secret["labels"], json!({"app": "lab"}));
        assert_eq!(
            secret["managers"],
            json!([{"manager": "kubectl-create", "operation": "Update", "time": 1_709_288_430_000i64}])
        );
        assert_eq!(secret["data"], json!({"password": "made-up-pass"}));
        assert_eq!(secret["binary_data"], json!({"key": "/wA="}));
        assert_eq!(secret["secret_type"], "Opaque");
        assert_eq!(secret["latest"], true);
        assert!(secret["raw"].as_str().unwrap().starts_with("azhz"));

        let pod = find("/registry/pods/default/lab-priv", "create");
        assert_eq!(pod["latest"], false);
        let spec = &pod["pod_spec"];
        assert_eq!(spec["hostNetwork"], true);
        assert_eq!(spec["hostPID"], true);
        assert_eq!(spec["hostIPC"], Value::Null);
        assert_eq!(spec["nodeName"], "node-1");
        assert_eq!(spec["serviceAccountName"], "default");
        let shell = &spec["containers"][0];
        assert_eq!(shell["image"], "docker.io/library/alpine:3");
        assert_eq!(shell["command"], json!(["sh", "-c", "id; sleep 3600"]));
        assert_eq!(
            shell["env"],
            json!([{"name": "LAB_TOKEN", "value": "made-up"}])
        );
        assert_eq!(
            shell["securityContext"],
            json!({"privileged": true, "capabilities": {"add": ["SYS_ADMIN"]}})
        );
        assert_eq!(
            shell["volumeMounts"],
            json!([{"name": "host", "mountPath": "/host"}])
        );
        assert_eq!(
            spec["volumes"],
            json!([{"name": "host", "hostPath": {"path": "/"}}])
        );
        assert_eq!(
            spec["ephemeralContainers"],
            json!([{"name": "debugger", "image": "busybox", "targetContainerName": "shell"}])
        );
        assert_eq!(pod["phase"], "Running");
        assert_eq!(pod["pod_ip"], "192.0.2.10");
        assert_eq!(pod["start_time"], 1_709_288_431_000i64);
        let gone = find("/registry/pods/default/lab-priv", "delete");
        assert_eq!(gone["latest"], true);
        assert_eq!(gone["object_name"], "lab-priv", "the object as it was");
        assert_eq!(gone["pod_spec"], pod["pod_spec"]);

        let binding = find("/registry/clusterrolebindings/lab-admin", "create");
        assert_eq!(binding["namespace"], Value::Null);
        assert_eq!(
            binding["subjects"],
            json!([{"kind": "ServiceAccount", "name": "default", "namespace": "default"}])
        );
        assert_eq!(binding["role_ref"]["name"], "cluster-admin");

        let event = find(
            "/registry/events/default/lab-priv.18f3260c2fd3b7e9",
            "create",
        );
        assert_eq!(event["reason"], "Scheduled");
        assert_eq!(event["event_type"], "Normal");
        assert_eq!(event["event_count"], 2);
        assert_eq!(
            event["involved_object"],
            json!({"kind": "Pod", "namespace": "default", "name": "lab-priv"})
        );
        assert_eq!(event["first_seen"], 1_709_288_430_000i64);
        assert_eq!(event["last_seen"], 1_709_288_431_000i64);
        assert_eq!(event["reporting_component"], "default-scheduler");

        let addon = find("/registry/k3s.cattle.io/addons/kube-system/lab", "create");
        assert_eq!(addon["resource"], "k3s.cattle.io/addons");
        assert_eq!(addon["kind"], "Addon");
        assert_eq!(addon["object_name"], "lab");
        assert_eq!(addon["created"], 1_709_288_430_000i64);
        assert_eq!(addon["value"]["metadata"]["namespace"], "kube-system");
    }

    #[test]
    fn k3s_s_database_gives_each_revision_and_what_was_deleted() {
        let entries = read(vec![(
            "/var/lib/rancher/k3s/server/db/state.db",
            kine_rows(),
        )]);
        assert_eq!(entries.len(), 7);
        check(&entries, "kine");
        let gone = entries.iter().find(|e| e["action"] == "delete").unwrap();
        assert_eq!(gone["revision"], 14);
        assert_eq!(gone["create_revision"], 11);
        assert_eq!(gone["prev_revision"], 11);
        let sealed = entries
            .iter()
            .find(|e| e["key"] == "/registry/secrets/default/sealed")
            .unwrap();
        assert_eq!(
            sealed["error"],
            "encrypted at rest (aescbc:v1): given as stored"
        );
        assert!(sealed["raw"].is_string());
    }

    #[test]
    fn etcd_s_database_gives_each_revision_and_what_was_deleted() {
        use crate::boltdb::build::{file, key, leaf, Entry};
        let revision = |main: u64, tombstone: bool| {
            let mut out = main.to_be_bytes().to_vec();
            out.push(b'_');
            out.extend(0u64.to_be_bytes());
            if tombstone {
                out.push(b't');
            }
            out
        };
        let kv = |name: &str, create: u64, modified: u64, version: u64, value: &[u8]| {
            let mut out = field(1, name.as_bytes());
            out.extend(number(2, create));
            out.extend(number(3, modified));
            out.extend(number(4, version));
            if !value.is_empty() {
                out.extend(field(5, value));
            }
            Entry::Value(out)
        };
        let addon = br#"{"kind":"Addon","apiVersion":"k3s.cattle.io/v1","metadata":{"name":"lab","namespace":"kube-system","creationTimestamp":"2024-03-01T10:20:30Z"}}"#;
        let keys = vec![
            (
                revision(2, false),
                kv("/registry/secrets/default/lab-secret", 2, 2, 1, &secret()),
            ),
            (
                revision(3, false),
                kv("/registry/pods/default/lab-priv", 3, 3, 1, &pod()),
            ),
            (
                revision(4, false),
                kv(
                    "/registry/clusterrolebindings/lab-admin",
                    4,
                    4,
                    1,
                    &binding(),
                ),
            ),
            (
                revision(5, false),
                kv(
                    "/registry/events/default/lab-priv.18f3260c2fd3b7e9",
                    5,
                    5,
                    1,
                    &event(),
                ),
            ),
            (
                revision(6, true),
                kv("/registry/pods/default/lab-priv", 0, 0, 0, b""),
            ),
            (
                revision(7, false),
                kv(
                    "/registry/k3s.cattle.io/addons/kube-system/lab",
                    7,
                    7,
                    1,
                    addon,
                ),
            ),
        ];
        let root = vec![
            (key("key"), Entry::Inline(keys)),
            (key("meta"), Entry::Inline(vec![])),
        ];
        let entries = read(vec![(
            "/var/lib/etcd/member/snap/db",
            file(vec![leaf(0, &root)]),
        )]);
        assert_eq!(entries.len(), 6);
        check(&entries, "etcd");
        let gone = entries.iter().find(|e| e["action"] == "delete").unwrap();
        assert_eq!(gone["revision"], 6);
        let secret = entries.iter().find(|e| e["kind"] == "Secret").unwrap();
        assert_eq!(secret["version"], 1);
        assert_eq!(secret["create_revision"], 2);
    }

    #[test]
    fn a_file_not_a_store_is_said_so() {
        let entries = read(vec![
            (
                "/var/lib/rancher/k3s/server/db/state.db",
                database(&[("other", "CREATE TABLE other (a)", vec![])]),
            ),
            ("/var/lib/etcd/member/snap/db", vec![0; 64]),
        ]);
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e["error"].is_string()));
    }
}
