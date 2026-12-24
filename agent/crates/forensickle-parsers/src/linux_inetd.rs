//! `inetd_services`: the services xinetd or inetd start when someone
//! connects to a port. Few machines run either now, which is what makes a
//! service here worth a look: a line in `inetd.conf` or a file in
//! `/etc/xinetd.d` that starts a shell on a port is one of the oldest
//! backdoors on Unix, and is still used.
//!
//! Read from `/etc/xinetd.conf` and `/etc/xinetd.d/*` (blocks of
//! `name = value` settings, one for each service), and `/etc/inetd.conf`
//! and `/etc/inetd.d/*` (one line for each service).
//!
//! One entry for each service:
//!   program       `xinetd` or `inetd`
//!   service       the service's name, as in /etc/services, or the
//!                 block's name (`defaults` for xinetd's defaults)
//!   disabled      whether xinetd is told not to start it (`disable =
//!                 yes`); inetd has no such setting, a line that is not
//!                 commented out is on
//!   socket_type, protocol, wait, port
//!   user, group   whom the server runs as
//!   server        the program started on a connection
//!   server_args   its arguments
//!   redirect      for xinetd, where the connection is passed on to,
//!                 where it is
//!   only_from, no_access
//!                 the addresses xinetd lets in or keeps out
//!   settings      every setting of an xinetd block, as written
//!   concern       a service whose server is a shell, or whose command
//!                 line runs something from a folder anyone can write to,
//!                 fetches a script, or wires a shell to the network
//!   line          the line it starts on

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, failed, text_of};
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
    "service",
    "disabled",
    "socket_type",
    "protocol",
    "wait",
    "port",
    "user",
    "group",
    "server",
    "server_args",
    "redirect",
    "only_from",
    "no_access",
    "settings",
    "concern",
    "line",
    "error",
];

pub struct InetdServices;

const SHELLS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "ash", "busybox",
];

fn concern(server: Option<&str>, args: Option<&str>) -> Option<String> {
    let mut said = Vec::new();
    if let Some(server) = server {
        let base = server.rsplit('/').next().unwrap_or(server);
        // tcpd checks the address, then starts its first argument.
        let base = if base == "tcpd" {
            let real = args.and_then(|a| a.split_whitespace().next()).unwrap_or("");
            real.rsplit('/').next().unwrap_or(real)
        } else {
            base
        };
        if SHELLS.contains(&base) {
            said.push("starts a shell for whoever connects".to_string());
        }
    }
    let whole = format!("{} {}", server.unwrap_or(""), args.unwrap_or(""));
    if let Some(more) = crate::linux_concern::command_concern(whole.trim()) {
        said.push(more);
    }
    (!said.is_empty()).then(|| said.join("; "))
}

fn xinetd(text: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    let mut current: Option<(usize, String, Map<String, Value>, Vec<String>)> = None;
    for (index, raw) in text.lines().enumerate() {
        let said = raw.split('#').next().unwrap_or("").trim();
        if said.is_empty() {
            continue;
        }
        if said == "{" {
            continue;
        }
        if said == "}" {
            if let Some((line, service, mut entry, settings)) = current.take() {
                let server = entry
                    .get("server")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let args = entry
                    .get("server_args")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                entry.insert("program".into(), json!("xinetd"));
                entry.insert("service".into(), json!(service));
                entry.insert("settings".into(), json!(settings));
                entry.insert("line".into(), json!(line));
                entry.insert(
                    "concern".into(),
                    json!(concern(server.as_deref(), args.as_deref())),
                );
                entry.entry("disabled").or_insert(json!(false));
                row(entry);
            }
            continue;
        }
        if current.is_none() {
            let mut words = said.split_whitespace();
            let first = words.next().unwrap_or("");
            if first == "service" || first == "defaults" {
                let name = if first == "defaults" {
                    "defaults".to_string()
                } else {
                    words.next().unwrap_or("").to_string()
                };
                current = Some((index + 1, name, Map::new(), Vec::new()));
            }
            // `includedir` and `include` name other files, read on their
            // own.
            continue;
        }
        let Some((_, _, entry, settings)) = current.as_mut() else {
            continue;
        };
        settings.push(said.to_string());
        let (key, value) = match said.find(['=']) {
            Some(at) => {
                let key = said[..at].trim_end_matches(['+', '-']).trim();
                (key, said[at + 1..].trim())
            }
            None => continue,
        };
        let field = match key {
            "disable" => {
                entry.insert("disabled".into(), json!(value == "yes"));
                continue;
            }
            "socket_type" => "socket_type",
            "protocol" => "protocol",
            "wait" => "wait",
            "port" => "port",
            "user" => "user",
            "group" => "group",
            "server" => "server",
            "server_args" => "server_args",
            "redirect" => "redirect",
            "only_from" => "only_from",
            "no_access" => "no_access",
            _ => continue,
        };
        entry.insert(field.into(), json!(value));
    }
}

fn inetd(text: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    for (index, raw) in text.lines().enumerate() {
        let said = raw.trim();
        if said.is_empty() || said.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = said.split_whitespace().collect();
        if words.len() < 6 {
            continue;
        }
        let (user, group) = match words[4].split_once([':', '.']) {
            Some((u, g)) => (u, Some(g)),
            None => (words[4], None),
        };
        let server = words[5];
        let args = (words.len() > 6).then(|| words[6..].join(" "));
        let mut entry = Map::new();
        entry.insert("program".into(), json!("inetd"));
        entry.insert("service".into(), json!(words[0]));
        entry.insert("disabled".into(), json!(false));
        entry.insert("socket_type".into(), json!(words[1]));
        entry.insert("protocol".into(), json!(words[2]));
        entry.insert("wait".into(), json!(words[3]));
        entry.insert("user".into(), json!(user));
        entry.insert("group".into(), json!(group));
        entry.insert("server".into(), json!(server));
        entry.insert("server_args".into(), json!(args));
        // `internal` services are inetd's own (echo, discard).
        let checked = (server != "internal").then_some(server);
        entry.insert("concern".into(), json!(concern(checked, args.as_deref())));
        entry.insert("line".into(), json!(index + 1));
        row(entry);
    }
}

impl Parser for InetdServices {
    fn artifact_id(&self) -> &'static str {
        "inetd_services"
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
            let text = match text_of(source) {
                Ok(text) => text,
                Err(why) => {
                    entries.push(failed(source, FIELDS, why.to_string()));
                    continue;
                }
            };
            let mut row = |own: Map<String, Value>| {
                let mut entry = begin(source, FIELDS);
                entry.extend(own);
                entries.push(Value::Object(entry));
            };
            if path.contains("xinetd") {
                xinetd(&text, &mut row);
            } else {
                inetd(&text, &mut row);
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
        let entries = InetdServices.parse(&[source]).unwrap();
        assert_declared_fields("inetd_services", FIELDS, &entries);
        entries
    }

    #[test]
    fn xinetd_blocks() {
        let entries = read(
            "/etc/xinetd.d/lab",
            "# lab\nservice lab-shell\n{\n\tdisable\t= no\n\ttype = UNLISTED\n\tsocket_type = stream\n\tprotocol = tcp\n\twait = no\n\tport = 31337\n\tuser = root\n\tserver = /bin/bash\n\tserver_args = -i\n\tonly_from = 192.0.2.0/24\n}\nservice time\n{\n\tdisable = yes\n\ttype = INTERNAL\n\tid = time-stream\n}\n",
        );
        assert_eq!(entries.len(), 2);
        let shell = &entries[0];
        assert_eq!(shell["service"], "lab-shell");
        assert_eq!(shell["disabled"], false);
        assert_eq!(shell["port"], "31337");
        assert_eq!(shell["server"], "/bin/bash");
        assert_eq!(shell["only_from"], "192.0.2.0/24");
        assert_eq!(shell["concern"], "starts a shell for whoever connects");
        assert_eq!(shell["line"], 2);
        assert_eq!(shell["settings"].as_array().unwrap().len(), 10);
        assert_eq!(entries[1]["disabled"], true);
        assert_eq!(entries[1]["concern"], Value::Null);
    }

    #[test]
    fn inetd_lines() {
        let entries = read(
            "/etc/inetd.conf",
            "#echo stream tcp nowait root internal\ndiscard\tstream\ttcp\tnowait\troot\tinternal\nlab stream tcp nowait root:root /usr/sbin/tcpd /bin/sh -i\n",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["server"], "internal");
        assert_eq!(entries[0]["concern"], Value::Null);
        assert_eq!(entries[1]["group"], "root");
        assert_eq!(entries[1]["server_args"], "/bin/sh -i");
        assert_eq!(entries[1]["concern"], "starts a shell for whoever connects");
        assert_eq!(entries[1]["line"], 3);
    }
}
