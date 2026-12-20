//! Podman's containers, pods, volumes and images on Linux, read from the
//! files Podman keeps (`/var/lib/containers/storage`, and the same under a
//! person's `~/.local/share/containers/storage` for those they ran
//! themselves), so that a stopped container, or one on a machine where
//! Podman is not running, is read all the same. Podman is the container
//! engine Red Hat's systems, Fedora and their kin ship in place of Docker.
//!
//! Entry fields, by `record`.
//!
//! `container`: one for each container in Podman's database (`db.sql`):
//! `container_id`, `container_name`, `pod_id`, `pod_name`, `image` (as
//! asked for), `image_id`; `created`, `started`, `finished` (UTC epoch
//! ms); `state` (`created`, `running`, `stopped`, `exited`, ...),
//! `running`, `pid`, `exit_code`; `create_command`, the command the
//! container was made with, as typed (`podman run ...`); `command` (the
//! program and its arguments as it ran), `user`, `working_dir`,
//! `hostname`, `env` (as set, secrets included), `labels`; how the host
//! let it run: `privileged`, `network_mode`, `pid_mode` (`host` where it
//! shares the host's processes), `capabilities` (those it had),
//! `devices`, `mounts` (each with source, destination and options),
//! `port_bindings`, `networks`; `log_driver`, `log_path`; and `config` and
//! `container_state`, the two records whole, so that nothing they say is
//! lost.
//!
//! `exit`: each exit Podman recorded (`ContainerExitCode`): `container_id`,
//! `finished`, `exit_code`, and `removed` true where the container is no
//! longer in the database. Podman keeps these for a while after a
//! container is removed, so a removed container can still be seen to have
//! run, and when it ended.
//!
//! `pod`: `pod_id`, `pod_name`, `created`, `create_command`, `labels`, and
//! `config` whole. `volume`: `volume_name`, `created`, `mount_point`,
//! `driver`, and `config` whole.
//!
//! `storage_container`: each container the storage library keeps a
//! filesystem for (`<driver>-containers/containers.json`): `container_id`,
//! `container_name` (and any other names in `names`), `image_id`,
//! `image`, `created`. Read whatever Podman's own database is; an older
//! Podman's BoltDB database (`bolt_state.db`) is not read, and these are
//! then the containers that can be seen.
//!
//! `image`: one for each name an image is known by
//! (`<driver>-images/images.json`): `image_name`, `image_id`, `digest`,
//! `created`, and `names` (every name it has had).
//!
//! `log`: one for each line a container wrote, where it was told to keep
//! its own log (`--log-driver k8s-file`, `userdata/ctr.log`; the default
//! is the systemd journal): `container_id`, `line`, `stream`, `time`,
//! `time_text` (as written, to the nanosecond), `partial` (the line goes
//! on in the next entry), `message`.

use std::collections::{BTreeMap, BTreeSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::docker::time;
use crate::lnk::file_fields;
use crate::sqlite::Database;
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
    "container_id",
    "container_name",
    "names",
    "pod_id",
    "pod_name",
    "image",
    "image_id",
    "image_name",
    "digest",
    "volume_name",
    "created",
    "started",
    "finished",
    "state",
    "running",
    "removed",
    "pid",
    "exit_code",
    "create_command",
    "command",
    "user",
    "working_dir",
    "hostname",
    "env",
    "labels",
    "privileged",
    "network_mode",
    "pid_mode",
    "capabilities",
    "devices",
    "mounts",
    "port_bindings",
    "networks",
    "mount_point",
    "driver",
    "log_driver",
    "log_path",
    "line",
    "stream",
    "time",
    "time_text",
    "partial",
    "message",
    "config",
    "container_state",
    "error",
];

pub struct PodmanContainers;

impl Parser for PodmanContainers {
    fn artifact_id(&self) -> &'static str {
        "podman_containers"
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
            .filter(|s| file_name(&s.original_path).starts_with("db.sql"))
            .cloned()
            .collect();
        for (source, opened) in crate::browser::databases(&databases)? {
            let read =
                opened.and_then(|database| database_entries(source, &database, &mut entries));
            if let Err(why) = read {
                let mut entry = begin(source, None);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        for source in sources {
            let path = source.original_path.as_str();
            let name = file_name(path);
            let read = if name == "containers.json" {
                json_of(source).map(|value| storage_containers(source, &value, &mut entries))
            } else if name == "images.json" {
                json_of(source).map(|value| images(source, &value, &mut entries))
            } else if name.starts_with("ctr.log") {
                log(source, &mut entries);
                Ok(())
            } else {
                Ok(())
            };
            if let Err(why) = read {
                let mut entry = begin(source, None);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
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

fn json_of(source: &SourceFile) -> Result<Value, String> {
    let bytes = source
        .whole()
        .map_err(|error| format!("could not be read: {error}"))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("not JSON: {error}"))
}

/// Podman's states, by the number it keeps.
fn state_name(number: i64) -> Option<&'static str> {
    Some(match number {
        0 => "unknown",
        1 => "configured",
        2 => "created",
        3 => "running",
        4 => "stopped",
        5 => "paused",
        6 => "exited",
        7 => "removing",
        8 => "stopping",
        _ => return None,
    })
}

/// A list of strings, or null where there are none.
fn strings(value: &Value) -> Value {
    match value.as_array() {
        Some(items) if !items.is_empty() => value.clone(),
        _ => Value::Null,
    }
}

fn database_entries(
    source: &SourceFile,
    database: &Database<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let mut pods: BTreeMap<String, String> = BTreeMap::new();
    if database.has_table("PodConfig") {
        database.rows("PodConfig", &mut |_, row| {
            let config: Value = row
                .string("JSON")
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or(Value::Null);
            let mut entry = begin(source, Some("pod"));
            entry.insert("pod_id".into(), json!(row.string("ID")));
            entry.insert("pod_name".into(), json!(row.string("Name")));
            if let (Some(id), Some(name)) = (row.string("ID"), row.string("Name")) {
                pods.insert(id, name);
            }
            entry.insert("created".into(), json!(time(&config["created"])));
            entry.insert("create_command".into(), strings(&config["CreateCommand"]));
            entry.insert("labels".into(), config["labels"].clone());
            entry.insert("config".into(), config);
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    let mut states: BTreeMap<String, (Option<i64>, Option<i64>, Value)> = BTreeMap::new();
    if database.has_table("ContainerState") {
        database.rows("ContainerState", &mut |_, row| {
            if let Some(id) = row.string("ID") {
                let state = row
                    .string("JSON")
                    .and_then(|text| serde_json::from_str(&text).ok())
                    .unwrap_or(Value::Null);
                states.insert(id, (row.integer("State"), row.integer("ExitCode"), state));
            }
            Ok(())
        })?;
    }
    let mut known = BTreeSet::new();
    database.rows("ContainerConfig", &mut |_, row| {
        let id = row.string("ID");
        known.extend(id.clone());
        let config: Value = row
            .string("JSON")
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or(Value::Null);
        let (number, exit, state) = id
            .as_ref()
            .and_then(|id| states.get(id))
            .cloned()
            .unwrap_or((None, None, Value::Null));
        let mut entry = begin(source, Some("container"));
        entry.insert("container_id".into(), json!(id));
        entry.insert("container_name".into(), json!(row.string("Name")));
        let pod = row.string("PodID").filter(|pod| !pod.is_empty());
        entry.insert(
            "pod_name".into(),
            json!(pod.as_ref().and_then(|p| pods.get(p))),
        );
        entry.insert("pod_id".into(), json!(pod));
        entry.insert("image".into(), config["rootfsImageName"].clone());
        entry.insert("image_id".into(), config["rootfsImageID"].clone());
        entry.insert("created".into(), json!(time(&config["createdTime"])));
        entry.insert("started".into(), json!(time(&state["startedTime"])));
        entry.insert("finished".into(), json!(time(&state["finishedTime"])));
        // The state is in the record; the column beside it was seen to say 1
        // whatever the state.
        let number = state["state"].as_i64().or(number);
        entry.insert("state".into(), json!(number.and_then(state_name)));
        entry.insert("running".into(), json!(number.map(|n| n == 3)));
        entry.insert(
            "pid".into(),
            json!(state["pid"].as_i64().filter(|p| *p > 0)),
        );
        let exited = state["exited"].as_bool() == Some(true);
        entry.insert(
            "exit_code".into(),
            json!(state["exitCode"]
                .as_i64()
                .or(exit)
                .filter(|_| exited || state["exitCode"].is_i64())),
        );
        entry.insert("create_command".into(), strings(&config["CreateCommand"]));
        let spec = &config["spec"];
        let process = &spec["process"];
        entry.insert("command".into(), strings(&process["args"]));
        entry.insert("env".into(), strings(&process["env"]));
        entry.insert("working_dir".into(), process["cwd"].clone());
        entry.insert(
            "user".into(),
            json!(process["user"]["uid"]
                .as_i64()
                .map(|uid| format!("{uid}:{}", process["user"]["gid"].as_i64().unwrap_or(0)))),
        );
        entry.insert("hostname".into(), spec["hostname"].clone());
        entry.insert(
            "labels".into(),
            match &spec["annotations"] {
                Value::Object(map) if !map.is_empty() => Value::Object(map.clone()),
                _ => Value::Null,
            },
        );
        entry.insert("privileged".into(), json!(config["privileged"].as_bool()));
        entry.insert("network_mode".into(), config["networkMode"].clone());
        // Without a process namespace of its own, it sees the host's.
        let namespaces = spec["linux"]["namespaces"].as_array();
        entry.insert(
            "pid_mode".into(),
            json!(namespaces.map(|spaces| {
                if spaces.iter().any(|s| s["type"] == "pid") {
                    "private"
                } else {
                    "host"
                }
            })),
        );
        entry.insert(
            "capabilities".into(),
            strings(&process["capabilities"]["effective"]),
        );
        let devices: Vec<Value> = spec["linux"]["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| d["path"].as_str().map(|p| json!(p)))
            .collect();
        entry.insert(
            "devices".into(),
            if devices.is_empty() {
                Value::Null
            } else {
                json!(devices)
            },
        );
        let mounts: Vec<Value> = spec["mounts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| {
                !matches!(
                    m["type"].as_str(),
                    Some("proc" | "sysfs" | "devpts" | "mqueue" | "cgroup" | "tmpfs")
                ) || m["source"].as_str().is_some_and(|s| s.starts_with('/'))
            })
            .map(|m| {
                json!({
                    "source": m["source"],
                    "destination": m["destination"],
                    "type": m["type"],
                    "options": m["options"],
                })
            })
            .collect();
        entry.insert("mounts".into(), json!(mounts));
        entry.insert("port_bindings".into(), strings(&config["newPortMappings"]));
        entry.insert("networks".into(), strings(&config["orderedNetworks"]));
        entry.insert("log_driver".into(), config["logDriver"].clone());
        entry.insert("log_path".into(), config["logPath"].clone());
        entry.insert("config".into(), config);
        entry.insert("container_state".into(), state);
        entries.push(Value::Object(entry));
        Ok(())
    })?;
    if database.has_table("ContainerExitCode") {
        database.rows("ContainerExitCode", &mut |_, row| {
            let id = row.string("ID");
            let mut entry = begin(source, Some("exit"));
            entry.insert(
                "removed".into(),
                json!(id.as_ref().map(|id| !known.contains(id))),
            );
            entry.insert("container_id".into(), json!(id));
            entry.insert(
                "finished".into(),
                json!(row.integer("Timestamp").map(|s| s * 1000)),
            );
            entry.insert("exit_code".into(), json!(row.integer("ExitCode")));
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    if database.has_table("VolumeConfig") {
        database.rows("VolumeConfig", &mut |_, row| {
            let config: Value = row
                .string("JSON")
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or(Value::Null);
            let mut entry = begin(source, Some("volume"));
            entry.insert("volume_name".into(), json!(row.string("Name")));
            entry.insert("created".into(), json!(time(&config["createdAt"])));
            entry.insert("mount_point".into(), config["mountPoint"].clone());
            entry.insert("driver".into(), config["volumeDriver"].clone());
            entry.insert("labels".into(), config["labels"].clone());
            entry.insert("config".into(), config);
            entries.push(Value::Object(entry));
            Ok(())
        })?;
    }
    Ok(())
}

/// The storage library's list of containers.
fn storage_containers(source: &SourceFile, value: &Value, entries: &mut Vec<Value>) {
    for container in value.as_array().into_iter().flatten() {
        let mut entry = begin(source, Some("storage_container"));
        entry.insert("container_id".into(), container["id"].clone());
        entry.insert("container_name".into(), container["names"][0].clone());
        entry.insert("names".into(), strings(&container["names"]));
        entry.insert("image_id".into(), container["image"].clone());
        let metadata: Value = container["metadata"]
            .as_str()
            .and_then(|text| serde_json::from_str(text).ok())
            .unwrap_or(Value::Null);
        entry.insert(
            "image".into(),
            json!(metadata["image-name"].as_str().filter(|n| !n.is_empty())),
        );
        entry.insert("created".into(), json!(time(&container["created"])));
        entries.push(Value::Object(entry));
    }
}

/// The storage library's list of images: an entry for each name.
fn images(source: &SourceFile, value: &Value, entries: &mut Vec<Value>) {
    for image in value.as_array().into_iter().flatten() {
        let names: Vec<Value> = image["names"].as_array().cloned().unwrap_or_default();
        let every = if names.is_empty() {
            vec![Value::Null]
        } else {
            names
        };
        for name in every {
            let mut entry = begin(source, Some("image"));
            entry.insert("image_name".into(), name);
            entry.insert("image_id".into(), image["id"].clone());
            entry.insert("digest".into(), image["digest"].clone());
            entry.insert("created".into(), json!(time(&image["created"])));
            entry.insert("names".into(), strings(&image["names-history"]));
            entries.push(Value::Object(entry));
        }
    }
}

/// A container's own log, as conmon writes it: `<time> <stream> <P|F>
/// <text>` on each line.
fn log(source: &SourceFile, entries: &mut Vec<Value>) {
    // `.../overlay-containers/<id>/userdata/ctr.log`
    let id = source.original_path.rsplit('/').nth(2).map(str::to_string);
    let bytes = match source.whole() {
        Ok(bytes) => bytes,
        Err(error) => {
            let mut entry = begin(source, Some("log"));
            entry.insert("error".into(), json!(format!("could not be read: {error}")));
            entries.push(Value::Object(entry));
            return;
        }
    };
    for (at, line) in bytes.split(|b| *b == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(line);
        let mut parts = text.splitn(4, ' ');
        let mut entry = begin(source, Some("log"));
        entry.insert("container_id".into(), json!(id));
        entry.insert("line".into(), json!(at + 1));
        let (stamp, stream, tag, message) =
            (parts.next(), parts.next(), parts.next(), parts.next());
        match (stamp, stream, tag) {
            (Some(stamp), Some(stream @ ("stdout" | "stderr")), Some(tag @ ("P" | "F"))) => {
                entry.insert("time".into(), json!(time(&json!(stamp))));
                entry.insert("time_text".into(), json!(stamp));
                entry.insert("stream".into(), json!(stream));
                entry.insert("partial".into(), json!(tag == "P"));
                entry.insert("message".into(), json!(message.unwrap_or_default()));
            }
            _ => {
                entry.insert("message".into(), json!(text));
                entry.insert("error".into(), json!("not in conmon's form"));
            }
        }
        entries.push(Value::Object(entry));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as Cell;

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const GONE: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const STORE: &str = "/var/lib/containers/storage";

    fn text(value: &str) -> Cell {
        Cell::Text(value.into())
    }

    fn read(files: Vec<(String, Vec<u8>)>) -> Vec<Value> {
        let sources: Vec<SourceFile> = files
            .into_iter()
            .map(|(path, bytes)| SourceFile::from_bytes(&path, bytes))
            .collect();
        let entries = PodmanContainers.parse(&sources).unwrap();
        crate::assert_declared_fields("podman_containers", FIELDS, &entries);
        entries
    }

    fn of<'a>(entries: &'a [Value], record: &str) -> Vec<&'a Value> {
        entries.iter().filter(|e| e["record"] == record).collect()
    }

    #[test]
    fn each_container_is_given_with_how_it_was_made_and_ran() {
        let config = json!({
            "id": ID, "name": "web",
            "CreateCommand": ["podman", "run", "-d", "--name", "web", "-e", "TOKEN=example-secret", "example/web:1"],
            "rootfsImageID": "abc", "rootfsImageName": "example/web:1",
            "createdTime": "2024-03-01T09:30:00.123456789Z",
            "privileged": true, "networkMode": "host",
            "newPortMappings": [{"host_ip": "127.0.0.1", "host_port": 8088, "container_port": 80, "protocol": "tcp"}],
            "logDriver": "k8s-file", "logPath": format!("{STORE}/overlay-containers/{ID}/userdata/ctr.log"),
            "spec": {
                "hostname": "web",
                "process": {"args": ["sh", "-c", "serve"], "env": ["TOKEN=example-secret"], "cwd": "/",
                            "user": {"uid": 0, "gid": 0},
                            "capabilities": {"effective": ["CAP_SYS_ADMIN"]}},
                "mounts": [{"destination": "/data", "type": "bind", "source": "/srv/share", "options": ["ro"]},
                           {"destination": "/proc", "type": "proc", "source": "proc"}],
                "linux": {"namespaces": [{"type": "mount"}, {"type": "network"}],
                          "devices": [{"path": "/dev/fuse"}]}
            }
        });
        let state = json!({"state": 6, "startedTime": "2024-03-01T09:30:01Z",
                           "finishedTime": "2024-03-01T09:31:00Z", "exitCode": 3, "exited": true});
        let pod = json!({"id": "p1", "name": "lab-pod", "created": "2024-03-01T09:29:00Z",
                         "CreateCommand": ["podman", "pod", "create"]});
        let db = database(&[
            (
                "PodConfig",
                "CREATE TABLE PodConfig(ID TEXT, Name TEXT, JSON TEXT)",
                vec![(1, vec![text("p1"), text("lab-pod"), text(&pod.to_string())])],
            ),
            (
                "ContainerConfig",
                "CREATE TABLE ContainerConfig(ID TEXT, Name TEXT, PodID TEXT, JSON TEXT)",
                vec![(
                    1,
                    vec![text(ID), text("web"), text("p1"), text(&config.to_string())],
                )],
            ),
            (
                "ContainerState",
                "CREATE TABLE ContainerState(ID TEXT, State INTEGER, ExitCode INTEGER, JSON TEXT)",
                vec![(
                    1,
                    vec![
                        text(ID),
                        Cell::Integer(6),
                        Cell::Integer(3),
                        text(&state.to_string()),
                    ],
                )],
            ),
            (
                "ContainerExitCode",
                "CREATE TABLE ContainerExitCode(ID TEXT, Timestamp INTEGER, ExitCode INTEGER)",
                vec![
                    (
                        1,
                        vec![text(ID), Cell::Integer(1_709_285_460), Cell::Integer(3)],
                    ),
                    (
                        2,
                        vec![text(GONE), Cell::Integer(1_709_285_000), Cell::Integer(0)],
                    ),
                ],
            ),
            (
                "VolumeConfig",
                "CREATE TABLE VolumeConfig(Name TEXT, StorageID TEXT, JSON TEXT)",
                vec![(
                    1,
                    vec![
                        text("lab-vol"),
                        Cell::Null,
                        text(
                            r#"{"mountPoint":"/v","createdAt":"2024-03-01T09:00:00Z","volumeDriver":"local"}"#,
                        ),
                    ],
                )],
            ),
        ]);
        let entries = read(vec![(format!("{STORE}/db.sql"), db)]);
        let container = of(&entries, "container")[0];
        assert_eq!(container["container_name"], "web");
        assert_eq!(container["pod_name"], "lab-pod");
        assert_eq!(container["state"], "exited");
        assert_eq!(container["running"], false);
        assert_eq!(container["exit_code"], 3);
        assert_eq!(container["created"], 1_709_285_400_123_i64);
        assert_eq!(container["finished"], 1_709_285_460_000_i64);
        assert_eq!(container["create_command"][7], "example/web:1");
        assert_eq!(container["env"], json!(["TOKEN=example-secret"]));
        assert_eq!(container["privileged"], true);
        assert_eq!(container["pid_mode"], "host");
        assert_eq!(container["capabilities"], json!(["CAP_SYS_ADMIN"]));
        assert_eq!(container["devices"], json!(["/dev/fuse"]));
        assert_eq!(container["mounts"].as_array().unwrap().len(), 1);
        assert_eq!(container["mounts"][0]["source"], "/srv/share");
        assert_eq!(container["port_bindings"][0]["host_port"], 8088);
        assert_eq!(container["user"], "0:0");
        let exits = of(&entries, "exit");
        assert_eq!(
            (&exits[0]["removed"], &exits[1]["removed"]),
            (&json!(false), &json!(true))
        );
        assert_eq!(exits[1]["finished"], 1_709_285_000_000_i64);
        assert_eq!(of(&entries, "pod")[0]["create_command"][1], "pod");
        let volume = of(&entries, "volume")[0];
        assert_eq!(
            (&volume["volume_name"], &volume["mount_point"]),
            (&json!("lab-vol"), &json!("/v"))
        );
    }

    #[test]
    fn the_storage_lists_and_a_containers_own_log_are_read() {
        let containers = json!([{"id": ID, "names": ["web"], "image": "abc",
            "metadata": "{\"image-name\":\"example/web:1\",\"name\":\"web\"}",
            "created": "2024-03-01T09:30:00Z"}]);
        let images = json!([{"id": "abc", "digest": "sha256:def", "names": ["example/web:1", "example/web:latest"],
            "names-history": ["example/web:1"], "created": "2024-02-01T00:00:00Z"}]);
        let log = "2024-03-01T09:30:01.123456789+00:00 stdout F started\n\
2024-03-01T09:30:02.000000000+01:00 stderr P a long \n\
2024-03-01T09:30:02.000000001+01:00 stderr F line\n\
garbage\n";
        let entries = read(vec![
            (
                format!("{STORE}/overlay-containers/containers.json"),
                containers.to_string().into_bytes(),
            ),
            (
                format!("{STORE}/overlay-images/images.json"),
                images.to_string().into_bytes(),
            ),
            (
                format!("{STORE}/overlay-containers/{ID}/userdata/ctr.log"),
                log.as_bytes().to_vec(),
            ),
        ]);
        let stored = of(&entries, "storage_container")[0];
        assert_eq!(
            (&stored["container_name"], &stored["image"]),
            (&json!("web"), &json!("example/web:1"))
        );
        assert_eq!(stored["created"], 1_709_285_400_000_i64);
        let images = of(&entries, "image");
        assert_eq!(images.len(), 2);
        assert_eq!(images[1]["image_name"], "example/web:latest");
        let lines = of(&entries, "log");
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["container_id"], ID);
        assert_eq!(lines[0]["time"], 1_709_285_401_123_i64);
        assert_eq!(lines[0]["message"], "started");
        assert_eq!(lines[1]["partial"], true);
        assert_eq!(lines[1]["time"], 1_709_281_802_000_i64);
        assert_eq!(lines[1]["message"], "a long ");
        assert!(lines[3]["error"].is_string());
    }
}
