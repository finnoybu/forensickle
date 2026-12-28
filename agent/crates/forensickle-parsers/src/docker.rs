//! Docker's containers on Linux and Windows, read from the files the
//! Docker engine keeps for each (`/var/lib/docker/containers/<id>/`, and
//! the same under a user's `~/.local/share/docker` for rootless Docker;
//! on Windows `C:\ProgramData\docker\containers\<id>\`, for Windows
//! containers; Docker Desktop's Linux containers are inside the disk of
//! its own virtual machine and are not read), so that a
//! container removed from the engine's view but still on disk, or one on
//! a machine whose engine does not run, is read all the same.
//!
//! Entry fields, by `record`.
//!
//! `container`: one for each container, from `config.v2.json` and
//! `hostconfig.json` together: `container_id`, `container_name`, `image`
//! (as asked for), `image_id`; `created`, `started`, `finished` (UTC
//! epoch ms); `running`, `pid`, `exit_code`, `state_error`,
//! `oom_killed`, `restart_count`; `command` (the program and its
//! arguments), `entrypoint`, `user`, `working_dir`, `hostname`, `env` (as
//! set, secrets included), `labels`; how the host let it run, from
//! `hostconfig.json`: `privileged`, `network_mode`, `pid_mode`,
//! `cap_add`, `security_opt`, `devices`, `binds`, `port_bindings`,
//! `restart_policy`; `mounts` (each with its source, destination,
//! whether it is written to, and kind), `networks` (each with its name,
//! address, hardware address and gateway), `log_path`; and `config` and
//! `host_config`, the two files whole, so that nothing they say is lost.
//!
//! `log`: one for each line a container wrote, from its `<id>-json.log`
//! and the older parts beside it (gzip ones included): `container_id`,
//! `line`, `stream` (`stdout` or `stderr`), `time` (UTC epoch ms),
//! `time_text` (as written, to the nanosecond), `message`.
//!
//! `image`: one for each name an image is known by, from
//! `image/<driver>/repositories.json`: `image_name`, `image_id`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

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
    "container_id",
    "container_name",
    "image",
    "image_id",
    "image_name",
    "created",
    "started",
    "finished",
    "running",
    "pid",
    "exit_code",
    "state_error",
    "oom_killed",
    "restart_count",
    "command",
    "entrypoint",
    "user",
    "working_dir",
    "hostname",
    "env",
    "labels",
    "privileged",
    "network_mode",
    "pid_mode",
    "cap_add",
    "security_opt",
    "devices",
    "binds",
    "port_bindings",
    "restart_policy",
    "mounts",
    "networks",
    "log_path",
    "config",
    "host_config",
    "line",
    "stream",
    "time",
    "time_text",
    "message",
    "error",
];

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

pub struct DockerContainers;

impl Parser for DockerContainers {
    fn artifact_id(&self) -> &'static str {
        "docker_containers"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux, Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    /// A container's host settings are read with its settings, from the
    /// same folder: the two make one container.
    fn beside(&self) -> &'static [&'static str] {
        &["hostconfig.json"]
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        self.parse_each(sources, &mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn parse_each(&self, sources: &[SourceFile], sink: &mut Sink<'_>) -> Result<Value, ParseError> {
        crate::drive_paths::with_slashes_each(sources, &[], sink, read_each)
    }
}

fn read_each(sources: &[SourceFile], sink: &mut Sink<'_>) -> Result<Value, ParseError> {
    {
        let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
        // Each container's two settings files, by its folder.
        let mut settings: BTreeMap<String, (Option<&SourceFile>, Option<&SourceFile>)> =
            BTreeMap::new();
        for source in sources {
            let (folder, name) = folder_and_name(&source.original_path);
            match name {
                "config.v2.json" => {
                    settings.entry(folder.to_string()).or_default().0 = Some(source)
                }
                "hostconfig.json" => {
                    settings.entry(folder.to_string()).or_default().1 = Some(source)
                }
                _ => {}
            }
        }
        for (config, host) in settings.values() {
            // `hostconfig.json` is given beside every source of its folder
            // (see `beside`), a log too: with no settings file in the same
            // call it makes a container only when it is the source itself.
            let Some(source) = config
                .or_else(|| host.filter(|h| sources.first().is_some_and(|s| std::ptr::eq(*h, s))))
            else {
                continue;
            };
            sink(Value::Object(container(source, *config, *host)))?;
            *counts.entry("container").or_default() += 1;
        }
        for source in sources {
            let (folder, name) = folder_and_name(&source.original_path);
            if name == "repositories.json" {
                for entry in images(source) {
                    sink(entry)?;
                    *counts.entry("image").or_default() += 1;
                }
            } else if name.contains("-json.log") {
                let id = folder.rsplit('/').next().unwrap_or_default().to_string();
                let read = log(source, &id, sink)?;
                *counts.entry("log").or_default() += read;
            }
        }
        Ok(json!(counts))
    }
}

fn folder_and_name(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn begin(source: &SourceFile, record: &str) -> Map<String, Value> {
    let mut entry = file_fields(source);
    for field in FIELDS {
        entry.entry((*field).to_string()).or_insert(Value::Null);
    }
    entry.insert("record".into(), json!(record));
    entry
}

/// A source's JSON, or why it is not.
fn json_of(source: &SourceFile) -> Result<Value, String> {
    let bytes = source
        .whole()
        .map_err(|error| format!("{} could not be read: {error}", source.original_path))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("{} is not JSON: {error}", source.original_path))
}

/// A time Docker writes, in ms; its "never" (`0001-01-01...`) is none.
pub(crate) fn time(value: &Value) -> Option<i64> {
    let text = value.as_str()?;
    if text.starts_with("0001-01-01") {
        return None;
    }
    crate::ai_tools::written_time(text)
}

fn container(
    source: &SourceFile,
    config: Option<&SourceFile>,
    host: Option<&SourceFile>,
) -> Map<String, Value> {
    let mut entry = begin(source, "container");
    let mut errors = Vec::new();
    let config = config.map(json_of).transpose().unwrap_or_else(|why| {
        errors.push(why);
        None
    });
    let host = host.map(json_of).transpose().unwrap_or_else(|why| {
        errors.push(why);
        None
    });
    if let Some(c) = &config {
        let state = &c["State"];
        let inner = &c["Config"];
        let mut command = Vec::new();
        if let Some(path) = c["Path"].as_str() {
            command.push(json!(path));
        }
        if let Some(args) = c["Args"].as_array() {
            command.extend(args.iter().cloned());
        }
        let mounts: Vec<Value> = c["MountPoints"]
            .as_object()
            .map(|points| {
                points
                    .values()
                    .map(|m| {
                        json!({
                            "source": m["Source"],
                            "destination": m["Destination"],
                            "read_write": m["RW"],
                            "type": m["Type"],
                            "name": m["Name"],
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let networks: Vec<Value> = c["NetworkSettings"]["Networks"]
            .as_object()
            .map(|nets| {
                nets.iter()
                    .map(|(name, n)| {
                        json!({
                            "name": name,
                            "address": n["IPAddress"],
                            "mac_address": n["MacAddress"],
                            "gateway": n["Gateway"],
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let set = |entry: &mut Map<String, Value>, field: &str, value: &Value| {
            if !value.is_null() {
                entry.insert(field.into(), value.clone());
            }
        };
        set(&mut entry, "container_id", &c["ID"]);
        let name = c["Name"].as_str().map(|n| n.trim_start_matches('/'));
        entry.insert("container_name".into(), json!(name));
        set(&mut entry, "image", &inner["Image"]);
        set(&mut entry, "image_id", &c["Image"]);
        entry.insert("created".into(), json!(time(&c["Created"])));
        entry.insert("started".into(), json!(time(&state["StartedAt"])));
        entry.insert("finished".into(), json!(time(&state["FinishedAt"])));
        set(&mut entry, "running", &state["Running"]);
        set(&mut entry, "pid", &state["Pid"]);
        set(&mut entry, "exit_code", &state["ExitCode"]);
        if state["Error"].as_str().is_some_and(|e| !e.is_empty()) {
            set(&mut entry, "state_error", &state["Error"]);
        }
        set(&mut entry, "oom_killed", &state["OOMKilled"]);
        set(&mut entry, "restart_count", &c["RestartCount"]);
        entry.insert("command".into(), json!(command));
        set(&mut entry, "entrypoint", &inner["Entrypoint"]);
        set(&mut entry, "user", &inner["User"]);
        set(&mut entry, "working_dir", &inner["WorkingDir"]);
        set(&mut entry, "hostname", &inner["Hostname"]);
        set(&mut entry, "env", &inner["Env"]);
        set(&mut entry, "labels", &inner["Labels"]);
        entry.insert("mounts".into(), json!(mounts));
        entry.insert("networks".into(), json!(networks));
        set(&mut entry, "log_path", &c["LogPath"]);
    }
    if let Some(h) = &host {
        let set = |entry: &mut Map<String, Value>, field: &str, value: &Value| {
            if !value.is_null() {
                entry.insert(field.into(), value.clone());
            }
        };
        set(&mut entry, "privileged", &h["Privileged"]);
        set(&mut entry, "network_mode", &h["NetworkMode"]);
        set(&mut entry, "pid_mode", &h["PidMode"]);
        set(&mut entry, "cap_add", &h["CapAdd"]);
        set(&mut entry, "security_opt", &h["SecurityOpt"]);
        set(&mut entry, "devices", &h["Devices"]);
        set(&mut entry, "binds", &h["Binds"]);
        set(&mut entry, "port_bindings", &h["PortBindings"]);
        set(&mut entry, "restart_policy", &h["RestartPolicy"]);
    }
    entry.insert("config".into(), config.unwrap_or(Value::Null));
    entry.insert("host_config".into(), host.unwrap_or(Value::Null));
    if !errors.is_empty() {
        entry.insert("error".into(), json!(errors.join("; ")));
    }
    entry
}

fn images(source: &SourceFile) -> Vec<Value> {
    let value = match json_of(source) {
        Ok(value) => value,
        Err(why) => {
            let mut entry = begin(source, "image");
            entry.insert("error".into(), json!(why));
            return vec![Value::Object(entry)];
        }
    };
    let mut out = Vec::new();
    if let Some(repositories) = value["Repositories"].as_object() {
        for names in repositories.values() {
            for (name, id) in names.as_object().into_iter().flatten() {
                let mut entry = begin(source, "image");
                entry.insert("image_name".into(), json!(name));
                entry.insert("image_id".into(), id.clone());
                out.push(Value::Object(entry));
            }
        }
    }
    out
}

/// A container's log: a JSON object on each line. Returns how many.
fn log(source: &SourceFile, id: &str, sink: &mut Sink<'_>) -> Result<u64, ParseError> {
    let io = |e| ParseError::Io {
        path: source.original_path.clone(),
        source: e,
    };
    let mut head = [0u8; 2];
    let mut opened = source.open().map_err(io)?;
    let got = opened.read(&mut head).map_err(io)?;
    let reopened = source.open().map_err(io)?;
    let reader: Box<dyn BufRead> = if got == 2 && head == [0x1f, 0x8b] {
        Box::new(BufReader::new(flate2::read::MultiGzDecoder::new(reopened)))
    } else {
        Box::new(BufReader::new(reopened))
    };
    let mut count = 0;
    for (at, line) in reader.split(b'\n').enumerate() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                let mut entry = begin(source, "log");
                entry.insert("container_id".into(), json!(id));
                entry.insert("error".into(), json!(format!("read stopped: {error}")));
                sink(Value::Object(entry))?;
                count += 1;
                break;
            }
        };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let mut entry = begin(source, "log");
        entry.insert("container_id".into(), json!(id));
        entry.insert("line".into(), json!(at + 1));
        match serde_json::from_slice::<Value>(&line) {
            Ok(value) => {
                entry.insert("stream".into(), value["stream"].clone());
                entry.insert("time".into(), json!(time(&value["time"])));
                entry.insert("time_text".into(), value["time"].clone());
                let message = value["log"].as_str().map(|m| {
                    // The line's end: `\r\n` from a Windows container.
                    m.strip_suffix("\r\n")
                        .or_else(|| m.strip_suffix('\n'))
                        .unwrap_or(m)
                });
                entry.insert("message".into(), json!(message));
            }
            Err(error) => {
                entry.insert("message".into(), json!(String::from_utf8_lossy(&line)));
                entry.insert("error".into(), json!(format!("not JSON: {error}")));
            }
        }
        sink(Value::Object(entry))?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn source(path: &str, bytes: &[u8]) -> SourceFile {
        SourceFile::from_bytes(path, bytes.to_vec())
    }

    #[test]
    fn the_containers_where_windows_keeps_them() {
        let dir = format!(r"C:\ProgramData\docker\containers\{ID}");
        let config = json!({
            "ID": ID, "Name": "/lab-web", "Created": "2026-12-28T18:43:50.5Z",
            "Image": "sha256:abc", "Path": "cmd", "Args": ["/c", "ping -t localhost"],
            "Driver": "windowsfilter", "OS": "windows",
            "State": {"Running": true, "Pid": 4321, "ExitCode": 0,
                      "StartedAt": "2026-12-28T18:43:52Z", "FinishedAt": "0001-01-01T00:00:00Z"},
            "Config": {"Image": "mcr.microsoft.com/windows/nanoserver:ltsc2022",
                       "Env": ["LAB_MARKER=lab-only-192.0.2.7"]},
            "MountPoints": {"c:\\share": {"Source": "c:\\lab\\dshare", "Destination": "c:\\share", "RW": true, "Type": "bind"}},
            "NetworkSettings": {"Networks": {"nat": {"IPAddress": "192.0.2.42", "Gateway": "192.0.2.1", "MacAddress": "00:15:5d:00:00:01"}}},
            "LogPath": format!(r"{dir}\{ID}-json.log")
        });
        let host = json!({"Binds": ["C:\\lab\\dshare:C:\\share"], "Isolation": "process",
                          "NetworkMode": "nat", "PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": "8088"}]}});
        let log = "{\"log\":\"made-up line one \\r\\n\",\"stream\":\"stdout\",\"time\":\"2026-12-28T18:44:00.9962513Z\"}\n";
        let repositories = r#"{"Repositories":{"mcr.microsoft.com/windows/nanoserver":{"mcr.microsoft.com/windows/nanoserver:ltsc2022":"sha256:def"}}}"#;
        let sources = [
            source(
                &format!(r"{dir}\config.v2.json"),
                config.to_string().as_bytes(),
            ),
            source(
                &format!(r"{dir}\hostconfig.json"),
                host.to_string().as_bytes(),
            ),
            source(&format!(r"{dir}\{ID}-json.log"), log.as_bytes()),
            source(
                r"C:\ProgramData\docker\image\windowsfilter\repositories.json",
                repositories.as_bytes(),
            ),
        ];
        let entries = DockerContainers.parse(&sources).unwrap();
        crate::assert_declared_fields("docker_containers", FIELDS, &entries);
        let c = entries.iter().find(|e| e["record"] == "container").unwrap();
        assert_eq!(c["container_name"], "lab-web");
        assert_eq!(c["path"], format!(r"{dir}\config.v2.json"));
        assert_eq!(c["running"], true);
        assert_eq!(c["host_config"]["Isolation"], "process");
        assert_eq!(c["mounts"][0]["source"], "c:\\lab\\dshare");
        assert_eq!(c["networks"][0]["address"], "192.0.2.42");
        let line = entries.iter().find(|e| e["record"] == "log").unwrap();
        assert_eq!(line["container_id"], ID);
        assert_eq!(line["message"], "made-up line one ");
        assert_eq!(line["path"], format!(r"{dir}\{ID}-json.log"));
        let image = entries.iter().find(|e| e["record"] == "image").unwrap();
        assert_eq!(
            image["image_name"],
            "mcr.microsoft.com/windows/nanoserver:ltsc2022"
        );
    }

    #[test]
    fn each_container_is_given_with_how_it_ran_and_what_it_wrote() {
        let dir = format!("/var/lib/docker/containers/{ID}");
        let config = json!({
            "ID": ID, "Name": "/web", "Created": "2024-03-01T09:30:00.123456789Z",
            "Image": "sha256:abc", "Path": "/bin/sh", "Args": ["-c", "serve"],
            "State": {"Running": false, "Pid": 0, "ExitCode": 137, "Error": "",
                      "StartedAt": "2024-03-01T09:30:01Z", "FinishedAt": "0001-01-01T00:00:00Z",
                      "OOMKilled": true},
            "RestartCount": 2,
            "Config": {"Image": "example/web:1", "Env": ["TOKEN=example-secret"], "User": "",
                       "Entrypoint": null, "Labels": {"tier": "front"}},
            "MountPoints": {"/data": {"Source": "/srv/data", "Destination": "/data", "RW": true, "Type": "bind"}},
            "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.2", "MacAddress": "02:42:ac:11:00:02", "Gateway": "172.17.0.1"}}},
            "LogPath": format!("{dir}/{ID}-json.log")
        });
        let host = json!({"Privileged": true, "NetworkMode": "host", "Binds": ["/:/host"],
                          "CapAdd": ["SYS_ADMIN"], "RestartPolicy": {"Name": "always"}});
        let log = "{\"log\":\"hello\\n\",\"stream\":\"stdout\",\"time\":\"2024-03-01T09:30:02.000000001Z\"}\n\
                   not json\n";
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        packed
            .write_all(
                b"{\"log\":\"older\\n\",\"stream\":\"stderr\",\"time\":\"2024-02-01T00:00:00Z\"}\n",
            )
            .unwrap();
        let packed = packed.finish().unwrap();
        let repositories =
            json!({"Repositories": {"example/web": {"example/web:1": "sha256:abc"}}});
        let entries = DockerContainers
            .parse(&[
                source(
                    &format!("{dir}/config.v2.json"),
                    config.to_string().as_bytes(),
                ),
                source(
                    &format!("{dir}/hostconfig.json"),
                    host.to_string().as_bytes(),
                ),
                source(&format!("{dir}/{ID}-json.log"), log.as_bytes()),
                source(&format!("{dir}/{ID}-json.log.1.gz"), &packed),
                source(
                    "/var/lib/docker/image/overlay2/repositories.json",
                    repositories.to_string().as_bytes(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("docker_containers", FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        let c = &entries[0];
        assert_eq!(c["record"], "container");
        assert_eq!(c["container_id"], ID);
        assert_eq!(c["container_name"], "web");
        assert_eq!(c["image"], "example/web:1");
        assert_eq!(c["created"], 1_709_285_400_123i64);
        assert_eq!(c["finished"], Value::Null);
        assert_eq!(c["exit_code"], 137);
        assert_eq!(c["oom_killed"], true);
        assert_eq!(c["state_error"], Value::Null);
        assert_eq!(c["command"], json!(["/bin/sh", "-c", "serve"]));
        assert_eq!(c["env"], json!(["TOKEN=example-secret"]));
        assert_eq!(c["mounts"][0]["source"], "/srv/data");
        assert_eq!(c["networks"][0]["address"], "172.17.0.2");
        assert_eq!(c["privileged"], true);
        assert_eq!(c["binds"], json!(["/:/host"]));
        assert_eq!(c["cap_add"], json!(["SYS_ADMIN"]));
        assert_eq!(c["host_config"]["NetworkMode"], "host");
        assert_eq!(c["config"]["RestartCount"], 2);
        assert_eq!(entries[1]["record"], "log");
        assert_eq!(entries[1]["container_id"], ID);
        assert_eq!(entries[1]["message"], "hello");
        assert_eq!(entries[1]["stream"], "stdout");
        assert_eq!(entries[1]["time_text"], "2024-03-01T09:30:02.000000001Z");
        assert!(entries[2]["error"]
            .as_str()
            .unwrap()
            .starts_with("not JSON"));
        assert_eq!(entries[3]["message"], "older");
        assert_eq!(entries[3]["stream"], "stderr");
        assert_eq!(entries[4]["record"], "image");
        assert_eq!(entries[4]["image_name"], "example/web:1");
        assert_eq!(entries[4]["image_id"], "sha256:abc");

        // As a collection gives them: a log with the host settings of its
        // folder beside it makes no container of them.
        let log_call = DockerContainers
            .parse(&[
                source(&format!("{dir}/{ID}-json.log"), log.as_bytes()),
                source(
                    &format!("{dir}/hostconfig.json"),
                    host.to_string().as_bytes(),
                ),
            ])
            .unwrap();
        assert!(log_call.iter().all(|e| e["record"] == "log"));
        let alone = DockerContainers
            .parse(&[source(
                &format!("{dir}/hostconfig.json"),
                host.to_string().as_bytes(),
            )])
            .unwrap();
        assert_eq!(alone.len(), 1);
        assert_eq!(alone[0]["privileged"], true);
    }
}
