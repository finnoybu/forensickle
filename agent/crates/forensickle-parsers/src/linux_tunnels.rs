//! `tunnels`: the tools that open a machine to the internet, or join it to
//! a private network, from the inside: ngrok, Cloudflare's tunnel
//! (`cloudflared`) and Tailscale. Each gets past a firewall by connecting
//! out, and so is a favourite way back in for an intruder, and a way out
//! for data. What is read is which account each is tied to, and what it
//! makes reachable from where.
//!
//! - ngrok (`~/.config/ngrok/ngrok.yml`, the older `~/.ngrok2/ngrok.yml`):
//!   the agent's settings and its token (`agent`), each tunnel named in
//!   the file (`tunnel`) and each endpoint (`endpoint`): the local address
//!   and port it serves, and the public name or address it is given.
//! - cloudflared (`~/.cloudflared`, `/etc/cloudflared`,
//!   `/usr/local/etc/cloudflared`): the tunnel a configuration runs
//!   (`tunnel`) and each of its ingress rules (`ingress`), public host
//!   name to local service; each tunnel's credentials (`credentials`); the
//!   account certificate's token (`certificate`; its private key is not
//!   read); and the token a service was installed with (`service`), from
//!   `/etc/cloudflared/token` or a systemd unit, with the account and
//!   tunnel it names.
//! - Tailscale (`/var/lib/tailscale/tailscaled.state`, on Windows
//!   `%PROGRAMDATA%\\Tailscale\\server-state.conf`): each account
//!   signed in (`profile`), with its control server, tailnet, when it
//!   signed in, and its preferences: Tailscale SSH, routes and exit node
//!   offered, the exit node used; and each address `tailscale serve` or
//!   `funnel` makes reachable (`serve`). The private keys in the state are
//!   not given; the file travels in the package when the profile collects
//!   it.
//!
//! - VS Code (`~/.vscode/cli`, the older `~/.vscode-cli`): the tunnel
//!   `code tunnel` registered (`tunnel`, reached at
//!   `https://vscode.dev/tunnel/<name>`), the sign-in it keeps
//!   (`credentials`, sealed with a key of the machine's, given as
//!   stored), and the unit `code tunnel service install` writes
//!   (`service`).
//!
//! - WireGuard (`/etc/wireguard/*.conf`): each interface (`interface`),
//!   with its addresses, the port it listens on, and the commands
//!   `wg-quick` runs as root as the interface comes up and goes down
//!   (`PostUp`, `PreDown` and the like, under `settings`: a place to stay
//!   on a machine as well as a way in); and each peer (`peer`): its
//!   public key, where it is reached, and the addresses routed to it. The
//!   private and preshared keys are not given.
//!   On Windows WireGuard keeps each tunnel in
//!   `Data\Configurations\<name>.conf.dpapi`, kept for the SYSTEM account
//!   alone (the collector reads it with the backup right) and encrypted
//!   with Windows' DPAPI for that account: each is an `interface` by its
//!   name, said to be encrypted. Its log
//!   (`Data\log.bin`) is read line by line (`log`): when each tunnel
//!   started and stopped, each peer it tried and at what address, and
//!   whose session the window ran for.
//! - ZeroTier (`/var/lib/zerotier-one`): the node's own address
//!   (`node`), each network joined (`network`, by its 16-digit id, with
//!   what the network is let do to this machine: set routes, the default
//!   route, DNS), each peer the node keeps (`peer`, by its address), the
//!   port it listens on and the node's own settings (`settings`), and the
//!   token that lets a local program control the node (`credentials`).
//!   The node's secret identity is not read.
//!
//! Tokens are given as stored, as `credential_files` gives them: they
//! are what lets someone run the tunnel elsewhere.
//!
//! Columns:
//!   tool                `ngrok`, `cloudflared`, `tailscale`, `vscode`,
//!                       `wireguard` or `zerotier`
//!   record              as above
//!   label               the tunnel's, endpoint's or profile's name or id
//!   account             the account it is tied to, where the file says
//!   control             the server it connects to, where not the default
//!   public              the name or address it is reached at
//!   local               what it serves on the machine: an address, port
//!                       or service
//!   protocol            `http`, `tcp`, `tls`...
//!   token               the token or secret, as stored
//!   created             when a Tailscale profile signed in, UTC epoch ms
//!   current             the Tailscale profile in use
//!   time                when a log line was written, UTC epoch ms
//!   message             a log line, or what is known of a file not read
//!   settings            everything else filed with it, as stored
//!   error               what could not be read

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, file_name, text_of};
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
    "tool",
    "record",
    "label",
    "account",
    "control",
    "public",
    "local",
    "protocol",
    "token",
    "created",
    "current",
    "time",
    "message",
    "settings",
    "error",
];

type Entries = Vec<Map<String, Value>>;

fn put(entry: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    entry.insert(key.into(), value.into());
}

/// A value as text: a port written as a number is still an address.
fn text(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn first(value: &Value, names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| text(value.get(name)))
}

fn tool_of(path: &str) -> Option<&'static str> {
    if path.contains("/.vscode") && (path.contains("/cli/") || path.contains("/.vscode-cli/")) {
        Some("vscode")
    } else if path.contains("ngrok") {
        Some("ngrok")
    } else if path.contains("cloudflared") {
        Some("cloudflared")
    } else if path.contains("tailscale") || path.ends_with("/Tailscale/server-state.conf") {
        Some("tailscale")
    } else if path.starts_with("/etc/wireguard/") || path.contains("/WireGuard/Data/") {
        Some("wireguard")
    } else if path.contains("/zerotier-one/") || path.contains("/ZeroTier/One/") {
        Some("zerotier")
    } else {
        None
    }
}

// ------------------------------------------------------------------ ngrok

fn ngrok(config: &Value, new: &dyn Fn(&str) -> Map<String, Value>, out: &mut Entries) {
    // Version 3 files the agent's settings under `agent`; version 2 at the
    // top, beside the tunnels.
    let agent = config.get("agent").unwrap_or(config);
    let mut settings = agent.as_object().cloned().unwrap_or_default();
    if config.get("agent").is_none() {
        settings.remove("tunnels");
        settings.remove("endpoints");
    }
    let mut entry = new("agent");
    put(&mut entry, "token", json!(first(agent, &["authtoken"])));
    put(
        &mut entry,
        "control",
        json!(first(agent, &["connect_url", "server_addr"])),
    );
    if let Some(version) = text(config.get("version")) {
        settings.insert("version".into(), json!(version));
    }
    put(&mut entry, "settings", Value::Object(settings));
    out.push(entry);
    if let Some(tunnels) = config.get("tunnels").and_then(Value::as_object) {
        for (name, tunnel) in tunnels {
            let mut entry = new("tunnel");
            put(&mut entry, "label", name.clone());
            put(&mut entry, "protocol", json!(first(tunnel, &["proto"])));
            put(&mut entry, "local", json!(first(tunnel, &["addr"])));
            let public = first(
                tunnel,
                &["domain", "hostname", "subdomain", "url", "remote_addr"],
            );
            put(&mut entry, "public", json!(public));
            put(&mut entry, "settings", tunnel.clone());
            out.push(entry);
        }
    }
    if let Some(endpoints) = config.get("endpoints").and_then(Value::as_array) {
        for endpoint in endpoints {
            let mut entry = new("endpoint");
            put(&mut entry, "label", json!(first(endpoint, &["name"])));
            put(&mut entry, "public", json!(first(endpoint, &["url"])));
            let upstream = endpoint.get("upstream").unwrap_or(&Value::Null);
            put(&mut entry, "local", json!(first(upstream, &["url"])));
            put(
                &mut entry,
                "protocol",
                json!(first(upstream, &["protocol"])),
            );
            put(&mut entry, "settings", endpoint.clone());
            out.push(entry);
        }
    }
}

// ------------------------------------------------------------ cloudflared

fn cloudflared_config(config: &Value, new: &dyn Fn(&str) -> Map<String, Value>, out: &mut Entries) {
    let tunnel = first(config, &["tunnel"]);
    let mut settings = config.as_object().cloned().unwrap_or_default();
    settings.remove("ingress");
    let mut entry = new("tunnel");
    put(&mut entry, "label", json!(tunnel));
    // An older configuration serves one place: `url`, at `hostname`.
    put(&mut entry, "local", json!(first(config, &["url"])));
    put(&mut entry, "public", json!(first(config, &["hostname"])));
    put(&mut entry, "settings", Value::Object(settings));
    out.push(entry);
    if let Some(rules) = config.get("ingress").and_then(Value::as_array) {
        for rule in rules {
            let mut entry = new("ingress");
            put(&mut entry, "label", json!(tunnel));
            put(&mut entry, "public", json!(first(rule, &["hostname"])));
            let service = first(rule, &["service"]);
            put(
                &mut entry,
                "protocol",
                json!(service
                    .as_deref()
                    .and_then(|s| s.split_once("://"))
                    .map(|(scheme, _)| scheme.to_string())),
            );
            put(&mut entry, "local", json!(service));
            put(&mut entry, "settings", rule.clone());
            out.push(entry);
        }
    }
}

/// A tunnel token: base64 of `{"a": account, "t": tunnel, "s": secret,
/// "e": endpoint}`.
fn tunnel_token(token: &str, entry: &mut Map<String, Value>) {
    put(entry, "token", token);
    let decoded = crate::timeline::base64(token.trim())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    if let Some(value) = decoded {
        put(entry, "label", json!(first(&value, &["t"])));
        put(entry, "account", json!(first(&value, &["a"])));
        put(entry, "control", json!(first(&value, &["e"])));
    }
}

/// The `--token` or `--token-file` a cloudflared unit runs with.
fn cloudflared_unit(text: &str, new: &dyn Fn(&str) -> Map<String, Value>, out: &mut Entries) {
    for line in text.lines() {
        let Some(command) = line.trim().strip_prefix("ExecStart=") else {
            continue;
        };
        if !command.contains(" tunnel") && !command.contains("\"tunnel\"") {
            continue;
        }
        let mut entry = new("service");
        let words: Vec<&str> = command.split_whitespace().collect();
        let after = |flag: &str| {
            words.iter().enumerate().find_map(|(i, word)| {
                word.strip_prefix(&format!("{flag}="))
                    .or_else(|| (*word == flag).then(|| words.get(i + 1).copied()).flatten())
            })
        };
        if let Some(token) = after("--token") {
            tunnel_token(token, &mut entry);
        }
        let mut settings = Map::new();
        settings.insert("exec_start".into(), json!(command));
        if let Some(file) = after("--token-file") {
            settings.insert("token_file".into(), json!(file));
        }
        put(&mut entry, "settings", Value::Object(settings));
        out.push(entry);
    }
}

/// The account certificate's `ARGO TUNNEL TOKEN` block; its key and
/// certificate blocks are not read.
fn cloudflared_certificate(
    text: &str,
    new: &dyn Fn(&str) -> Map<String, Value>,
    out: &mut Entries,
) {
    let begin_mark = "-----BEGIN ARGO TUNNEL TOKEN-----";
    let Some(start) = text.find(begin_mark) else {
        return;
    };
    let body = &text[start + begin_mark.len()..];
    let body = body.split("-----END").next().unwrap_or("");
    let bytes = crate::timeline::base64(body).unwrap_or_default();
    let mut entry = new("certificate");
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(value) => {
            put(&mut entry, "account", json!(first(&value, &["accountID"])));
            put(&mut entry, "token", json!(first(&value, &["apiToken"])));
            put(&mut entry, "control", json!(first(&value, &["endpoint"])));
            put(&mut entry, "settings", value);
        }
        Err(_) => put(
            &mut entry,
            "token",
            String::from_utf8_lossy(&bytes).into_owned(),
        ),
    }
    out.push(entry);
}

// -------------------------------------------------------------- Tailscale

fn decoded(value: &Value) -> Option<Vec<u8>> {
    crate::timeline::base64(value.as_str()?)
}

const PRIVATE: [&str; 3] = ["PrivateNodeKey", "OldPrivateNodeKey", "NetworkLockKey"];

fn tailscale(state: &Value, new: &dyn Fn(&str) -> Map<String, Value>, out: &mut Entries) {
    // Linux keeps one `_current-profile`; Windows one per user,
    // `_current/<SID>`.
    let current: Vec<String> = state
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, _)| *key == "_current-profile" || key.starts_with("_current/"))
        .filter_map(|(_, value)| decoded(value))
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .collect();
    let profiles: Value = state
        .get("_profiles")
        .and_then(decoded)
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null);
    for (id, profile) in profiles.as_object().into_iter().flatten() {
        let key = format!("profile-{id}");
        let mut prefs: Value = state
            .get(&key)
            .and_then(decoded)
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null);
        for holder in ["Config", "Persist"] {
            if let Some(Value::Object(held)) = prefs.get_mut(holder) {
                held.retain(|name, _| !PRIVATE.contains(&name.as_str()));
            }
        }
        let mut entry = new("profile");
        put(&mut entry, "label", json!(first(profile, &["Name"])));
        let user = profile.get("UserProfile").unwrap_or(&Value::Null);
        put(&mut entry, "account", json!(first(user, &["LoginName"])));
        put(
            &mut entry,
            "control",
            json!(first(profile, &["ControlURL"])),
        );
        let network = profile.get("NetworkProfile").unwrap_or(&Value::Null);
        put(&mut entry, "public", json!(first(network, &["DomainName"])));
        let created = text(profile.get("Created"))
            .and_then(|written| crate::ai_tools::written_time(&written));
        put(&mut entry, "created", json!(created));
        put(&mut entry, "current", current.contains(&key));
        let mut settings = Map::new();
        settings.insert("profile".into(), profile.clone());
        settings.insert("prefs".into(), prefs);
        put(&mut entry, "settings", Value::Object(settings));
        out.push(entry);
    }
    // What `tailscale serve` and `funnel` make reachable: `_serve/<profile>`.
    for (key, value) in state.as_object().into_iter().flatten() {
        let Some(profile) = key.strip_prefix("_serve/") else {
            continue;
        };
        let Some(serve) = decoded(value).and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        else {
            continue;
        };
        let funnel = serve.get("AllowFunnel").cloned().unwrap_or(Value::Null);
        for (port, handler) in serve
            .get("TCP")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if handler.get("HTTPS").and_then(Value::as_bool) == Some(true)
                || handler.get("HTTP").and_then(Value::as_bool) == Some(true)
            {
                continue; // given with its web handlers below
            }
            let mut entry = new("serve");
            put(&mut entry, "label", profile);
            put(&mut entry, "public", json!(format!(":{port}")));
            let forward = first(handler, &["TCPForward"]);
            put(&mut entry, "local", json!(forward));
            let protocol = if handler.get("TerminateTLS").is_some() {
                "tls"
            } else {
                "tcp"
            };
            put(&mut entry, "protocol", protocol);
            put(&mut entry, "settings", handler.clone());
            out.push(entry);
        }
        for (host, web) in serve
            .get("Web")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            for (path, handler) in web
                .get("Handlers")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                let mut entry = new("serve");
                put(&mut entry, "label", profile);
                put(&mut entry, "public", format!("{host}{path}"));
                put(
                    &mut entry,
                    "local",
                    json!(first(handler, &["Proxy", "Path", "Text"])),
                );
                put(&mut entry, "protocol", "https");
                let mut settings = handler.as_object().cloned().unwrap_or_default();
                settings.insert(
                    "funnel".into(),
                    json!(funnel.get(host).and_then(Value::as_bool).unwrap_or(false)),
                );
                put(&mut entry, "settings", Value::Object(settings));
                out.push(entry);
            }
        }
    }
}

// ---------------------------------------------------------------- VS Code

/// VS Code's command line (`code tunnel`): the tunnel it registered
/// (`code_tunnel.json`), the sign-in it keeps (`token.json`, sealed with a
/// key of the machine's unless told not to), and the systemd unit
/// `code tunnel service install` writes and links.
fn vscode(name: &str, text: &str, new: &dyn Fn(&str) -> Map<String, Value>, out: &mut Entries) {
    if name == "code_tunnel.json" {
        let value: Value = serde_json::from_str(text).unwrap_or(Value::Null);
        let mut entry = new("tunnel");
        let label = first(&value, &["name"]);
        put(
            &mut entry,
            "public",
            json!(label
                .as_deref()
                .map(|name| format!("https://vscode.dev/tunnel/{name}"))),
        );
        put(&mut entry, "label", json!(label));
        put(&mut entry, "settings", value);
        out.push(entry);
    } else if name.ends_with(".service") {
        cloudflared_unit(text, new, out);
    } else if name.starts_with("token") && name.ends_with(".json") {
        // A JSON string: the credential sealed, or as JSON where sealing
        // was turned off (`{"p": provider, "a": token, "r": refresh, "e":
        // expiry}`).
        let stored = serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_else(|| text.trim().to_string());
        let mut entry = new("credentials");
        if let Ok(plain) = serde_json::from_str::<Value>(&stored) {
            put(&mut entry, "token", json!(first(&plain, &["a"])));
            put(&mut entry, "settings", plain);
        } else {
            put(&mut entry, "token", stored);
            put(&mut entry, "settings", json!({"sealed": true}));
        }
        out.push(entry);
    }
}

// ------------------------------------------------------------------ parse

// -------------------------------------------------------------- WireGuard

/// The keys of a WireGuard file that are secrets: said to be there, and
/// not given.
const WIREGUARD_SECRET: [&str; 2] = ["privatekey", "presharedkey"];

fn wireguard(name: &str, body: &str, new: &dyn Fn(&str) -> Map<String, Value>, out: &mut Entries) {
    // One section at a time: its kind, its settings, and the comment
    // written just above or inside it, which is where a peer is named.
    let mut section: Option<(String, Map<String, Value>, Option<String>)> = None;
    let mut comment: Option<String> = None;
    let interface = name.strip_suffix(".conf").unwrap_or(name);
    let close = |section: Option<(String, Map<String, Value>, Option<String>)>,
                 out: &mut Entries| {
        let Some((kind, settings, note)) = section else {
            return;
        };
        let get = |key: &str| {
            settings
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(key))
                .and_then(|(_, value)| text(Some(value)))
        };
        let mut entry = new(&kind);
        if kind == "interface" {
            put(&mut entry, "label", interface);
            put(&mut entry, "local", json!(get("Address")));
            put(&mut entry, "protocol", "udp");
        } else {
            put(&mut entry, "label", json!(note));
            put(&mut entry, "account", json!(get("PublicKey")));
            put(&mut entry, "public", json!(get("Endpoint")));
            put(&mut entry, "local", json!(get("AllowedIPs")));
        }
        put(&mut entry, "settings", Value::Object(settings));
        out.push(entry);
    };
    for line in body.lines() {
        let line = line.trim();
        if let Some(note) = line.strip_prefix('#') {
            let note = note.trim();
            if !note.is_empty() {
                match section.as_mut() {
                    Some((_, settings, own)) if settings.is_empty() && own.is_none() => {
                        *own = Some(note.to_string());
                    }
                    _ => comment = Some(note.to_string()),
                }
            }
            continue;
        }
        if let Some(kind) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            close(section.take(), out);
            section = Some((kind.trim().to_ascii_lowercase(), Map::new(), comment.take()));
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        comment = None;
        let Some((_, settings, _)) = section.as_mut() else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        // A setting may be given more than once (`Address`, `PostUp`): the
        // values are kept in order, joined as the file's own lists are.
        let value = if WIREGUARD_SECRET.contains(&key.to_ascii_lowercase().as_str()) {
            json!("(not given)")
        } else {
            match settings.get(key).and_then(Value::as_str) {
                Some(before) if key.to_ascii_lowercase().starts_with("p") => {
                    json!(format!("{before}\n{value}"))
                }
                Some(before) => json!(format!("{before}, {value}")),
                None => json!(value),
            }
        };
        settings.insert(key.to_string(), value);
    }
    close(section.take(), out);
}

/// WireGuard for Windows keeps its log in `log.bin`, a ring of lines: a
/// header of a mark and the index of the next line to be written, then
/// each line as the time it was written (nanoseconds since 1970, UTC) and
/// 512 bytes of text ended by a zero.
const RING_MARK: u32 = 0x0bad_babe;
const RING_LINES: usize = 2048;
const RING_TEXT: usize = 512;

fn wireguard_log(
    bytes: &[u8],
    new: &dyn Fn(&str) -> Map<String, Value>,
    out: &mut Entries,
) -> Result<(), String> {
    const HEADER: usize = 8;
    const SLOT: usize = 8 + RING_TEXT;
    let mark = bytes
        .get(..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    if mark != Some(RING_MARK) {
        return Err("not WireGuard's log: it does not begin with the ring log's mark".into());
    }
    let mut lines = Vec::new();
    for index in 0..RING_LINES {
        let Some(slot) = bytes.get(HEADER + index * SLOT..HEADER + (index + 1) * SLOT) else {
            break;
        };
        let nanos = i64::from_le_bytes(slot[..8].try_into().unwrap_or_default());
        if nanos <= 0 {
            continue;
        }
        let text = &slot[8..];
        let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
        lines.push((nanos, String::from_utf8_lossy(&text[..end]).into_owned()));
    }
    // The ring is written round and round: put back in the order written.
    lines.sort();
    for (nanos, line) in lines {
        let mut entry = new("log");
        put(&mut entry, "time", nanos / 1_000_000);
        // `[TUN] [lab0] Interface up`, or `[MGR] Starting ...` for the
        // manager, which runs the window and the tunnels.
        let (label, message) = match line.strip_prefix("[TUN] [") {
            Some(rest) => match rest.split_once("] ") {
                Some((tunnel, message)) => (tunnel.to_string(), message.to_string()),
                None => (String::new(), line.clone()),
            },
            None => match line.strip_prefix("[MGR] ") {
                Some(message) => ("manager".to_string(), message.to_string()),
                None => (String::new(), line.clone()),
            },
        };
        if !label.is_empty() {
            put(&mut entry, "label", label);
        }
        // A peer is named with where it was reached: `peer 1 (192.0.2.10:51820)`.
        if let Some(inner) = message
            .rsplit_once('(')
            .and_then(|(_, rest)| rest.split_once(')'))
            .map(|(inner, _)| inner)
        {
            let port = inner.rsplit_once(':').map(|(_, port)| port);
            if port.is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
            {
                put(&mut entry, "public", inner);
            }
        }
        // `Starting UI process for user 'ada@HOST' for session 1`.
        if let Some(user) = message
            .split_once("for user ")
            .map(|(_, rest)| rest.trim_start_matches(['\'', '\u{2018}']))
            .and_then(|rest| rest.split_once(['\'', '\u{2019}']))
            .map(|(user, _)| user)
        {
            put(&mut entry, "account", user);
        }
        put(&mut entry, "message", message);
        out.push(entry);
    }
    Ok(())
}

// --------------------------------------------------------------- ZeroTier

fn zerotier(
    path: &str,
    name: &str,
    source: &SourceFile,
    new: &dyn Fn(&str) -> Map<String, Value>,
    out: &mut Entries,
) -> Result<(), String> {
    // A peer's file is not text: the peer is named by the file.
    if path.contains("/peers.d/") {
        if let Some(address) = name.strip_suffix(".peer") {
            let mut entry = new("peer");
            put(&mut entry, "label", address);
            out.push(entry);
        }
        return Ok(());
    }
    let body = text_of(source).map_err(|e| e.to_string())?;
    if path.contains("/networks.d/") {
        // `<id>.local.conf` holds what the network is let do here;
        // `<id>.conf` what the network's controller sent, as `key=value`
        // lines, empty until the controller answers.
        let Some(id) = name
            .strip_suffix(".local.conf")
            .or_else(|| name.strip_suffix(".conf"))
        else {
            return Ok(());
        };
        let mut settings = Map::new();
        for line in body.lines() {
            if let Some((key, value)) = line.split_once('=') {
                if !key.is_empty() && value.chars().all(|c| !c.is_control()) {
                    settings.insert(key.to_string(), json!(value));
                }
            }
        }
        if settings.is_empty() && !name.ends_with(".local.conf") {
            return Ok(());
        }
        let mut entry = new("network");
        put(&mut entry, "label", id);
        // The controller's own name for the network.
        put(&mut entry, "public", json!(text(settings.get("n"))));
        put(&mut entry, "settings", Value::Object(settings));
        out.push(entry);
        return Ok(());
    }
    match name {
        "identity.public" => {
            let mut parts = body.trim().split(':');
            let mut entry = new("node");
            put(&mut entry, "label", json!(parts.next()));
            let _kind = parts.next();
            put(&mut entry, "account", json!(parts.next()));
            out.push(entry);
        }
        "authtoken.secret" => {
            let mut entry = new("credentials");
            put(&mut entry, "token", body.trim());
            out.push(entry);
        }
        "zerotier-one.port" => {
            let mut entry = new("settings");
            put(&mut entry, "local", body.trim());
            put(&mut entry, "protocol", "udp");
            out.push(entry);
        }
        "local.conf" => {
            let value: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
            let mut entry = new("settings");
            put(&mut entry, "settings", value);
            out.push(entry);
        }
        _ => {}
    }
    Ok(())
}

fn read(source: &SourceFile, tool: &str, out: &mut Entries) -> Result<(), String> {
    let path = source.original_path.as_str();
    let name = file_name(path);
    let new = |record: &str| {
        let mut entry = begin(source, FIELDS);
        put(&mut entry, "tool", tool);
        put(&mut entry, "record", record);
        entry
    };
    if tool == "zerotier" {
        return zerotier(path, name, source, &new, out);
    }
    if tool == "wireguard" && name == "log.bin" {
        let bytes = crate::lnk::bytes_of(source).map_err(|e| e.to_string())?;
        return wireguard_log(&bytes, &new, out);
    }
    if tool == "wireguard" {
        if let Some(tunnel) = name.strip_suffix(".conf.dpapi") {
            let mut entry = new("interface");
            put(&mut entry, "label", tunnel);
            put(
                &mut entry,
                "message",
                "Encrypted with Windows' DPAPI for the SYSTEM account: its addresses, peers and keys are not read here. Where the profile collects the file it is in the package, for opening with the machine's own DPAPI keys. The log shows each peer it reached.",
            );
            out.push(entry);
            return Ok(());
        }
    }
    let text = text_of(source).map_err(|e| e.to_string())?;
    match tool {
        "wireguard" if name.ends_with(".conf") => wireguard(name, &text, &new, out),
        "ngrok" => ngrok(&crate::linux_credentials::yaml(&text)?, &new, out),
        "vscode" => vscode(name, &text, &new, out),
        "cloudflared" if name.ends_with(".service") => cloudflared_unit(&text, &new, out),
        "cloudflared" if name == "token" => {
            let mut entry = new("service");
            tunnel_token(text.trim(), &mut entry);
            out.push(entry);
        }
        "cloudflared" if name.ends_with(".pem") => cloudflared_certificate(&text, &new, out),
        "cloudflared" if name.ends_with(".json") => {
            let value: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            if value.get("TunnelID").is_some() || value.get("TunnelSecret").is_some() {
                let mut entry = new("credentials");
                put(&mut entry, "label", json!(first(&value, &["TunnelID"])));
                put(&mut entry, "account", json!(first(&value, &["AccountTag"])));
                put(&mut entry, "token", json!(first(&value, &["TunnelSecret"])));
                put(&mut entry, "control", json!(first(&value, &["Endpoint"])));
                put(&mut entry, "settings", value);
                out.push(entry);
            }
        }
        "cloudflared" if name.ends_with(".yml") || name.ends_with(".yaml") => {
            cloudflared_config(&crate::linux_credentials::yaml(&text)?, &new, out)
        }
        "tailscale" => {
            let state: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            tailscale(&state, &new, out);
        }
        _ => {}
    }
    Ok(())
}

pub struct Tunnels;

impl Parser for Tunnels {
    fn artifact_id(&self) -> &'static str {
        "tunnels"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux, Platform::Macos, Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        crate::drive_paths::with_slashes(sources, &[], read_all)
    }
}

fn read_all(sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
    let mut out = Entries::new();
    for source in sources {
        let Some(tool) = tool_of(&source.original_path) else {
            continue;
        };
        if let Err(why) = read(source, tool, &mut out) {
            let mut entry = begin(source, FIELDS);
            put(&mut entry, "tool", tool);
            put(&mut entry, "error", why);
            out.push(entry);
        }
    }
    Ok(out.into_iter().map(Value::Object).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(files: &[(&str, &str)]) -> Vec<Value> {
        let sources: Vec<SourceFile> = files
            .iter()
            .map(|(path, text)| SourceFile::from_bytes(*path, text.as_bytes().to_vec()))
            .collect();
        let entries = Tunnels.parse(&sources).unwrap();
        crate::assert_declared_fields("tunnels", FIELDS, &entries);
        entries
    }

    fn b64(bytes: &[u8]) -> String {
        crate::unified_log::base64(bytes)
    }

    #[test]
    fn ngrok_agent_tunnels_and_endpoints() {
        let entries = read(&[(
            "/home/ada/.config/ngrok/ngrok.yml",
            "version: \"3\"\nagent:\n    authtoken: made-up-token\n    api_key: made-up-key\ntunnels:\n    web:\n        proto: http\n        addr: 8080\n        domain: lab.example.invalid\n    ssh:\n        proto: tcp\n        addr: 22\nendpoints:\n    - name: shell\n      url: https://shell.example.invalid\n      upstream:\n          url: 8081\n",
        )]);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["record"], "agent");
        assert_eq!(entries[0]["token"], "made-up-token");
        assert_eq!(entries[0]["settings"]["api_key"], "made-up-key");
        assert_eq!(entries[0]["settings"]["version"], "3");
        let ssh = entries.iter().find(|e| e["label"] == "ssh").unwrap();
        assert_eq!(ssh["protocol"], "tcp");
        assert_eq!(ssh["local"], "22");
        let web = entries.iter().find(|e| e["label"] == "web").unwrap();
        assert_eq!(web["public"], "lab.example.invalid");
        let shell = entries.iter().find(|e| e["record"] == "endpoint").unwrap();
        assert_eq!(shell["public"], "https://shell.example.invalid");
        assert_eq!(shell["local"], "8081");
        let old = read(&[(
            "/home/ada/.ngrok2/ngrok.yml",
            "authtoken: old-token\nregion: eu\ntunnels:\n  web:\n    proto: http\n    addr: 80\n",
        )]);
        assert_eq!(old[0]["token"], "old-token");
        assert!(old[0]["settings"].get("tunnels").is_none());
        assert_eq!(old[1]["local"], "80");
    }

    #[test]
    fn cloudflared_config_credentials_certificate_and_service() {
        let token =
            b64(br#"{"a":"0123abcd","t":"00000000-0000-4000-8000-00000000abcd","s":"c2VjcmV0"}"#);
        let certificate = format!(
            "-----BEGIN PRIVATE KEY-----\nTUFERS1VUA==\n-----END PRIVATE KEY-----\n-----BEGIN ARGO TUNNEL TOKEN-----\n{}\n-----END ARGO TUNNEL TOKEN-----\n",
            b64(br#"{"zoneID":"z0","accountID":"0123abcd","apiToken":"made-up-api"}"#)
        );
        let unit = format!("[Service]\nExecStart=/usr/bin/cloudflared --no-autoupdate tunnel run --token {token}\n");
        let entries = read(&[
            (
                "/home/ada/.cloudflared/config.yml",
                "tunnel: 00000000-0000-4000-8000-00000000abcd\ncredentials-file: /home/ada/.cloudflared/x.json\ningress:\n  - hostname: ssh.example.invalid\n    service: ssh://localhost:22\n  - service: http_status:404\n",
            ),
            (
                "/home/ada/.cloudflared/00000000-0000-4000-8000-00000000abcd.json",
                r#"{"AccountTag":"0123abcd","TunnelSecret":"c2VjcmV0","TunnelID":"00000000-0000-4000-8000-00000000abcd"}"#,
            ),
            ("/home/ada/.cloudflared/cert.pem", &certificate),
            ("/etc/systemd/system/cloudflared.service", &unit),
            ("/etc/cloudflared/token", &token),
        ]);
        let tunnel = entries.iter().find(|e| e["record"] == "tunnel").unwrap();
        assert_eq!(tunnel["label"], "00000000-0000-4000-8000-00000000abcd");
        assert!(tunnel["settings"].get("ingress").is_none());
        let rules: Vec<&Value> = entries
            .iter()
            .filter(|e| e["record"] == "ingress")
            .collect();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["public"], "ssh.example.invalid");
        assert_eq!(rules[0]["local"], "ssh://localhost:22");
        assert_eq!(rules[0]["protocol"], "ssh");
        assert_eq!(rules[1]["public"], Value::Null);
        let credentials = entries
            .iter()
            .find(|e| e["record"] == "credentials")
            .unwrap();
        assert_eq!(credentials["account"], "0123abcd");
        assert_eq!(credentials["token"], "c2VjcmV0");
        let cert = entries
            .iter()
            .find(|e| e["record"] == "certificate")
            .unwrap();
        assert_eq!(cert["account"], "0123abcd");
        assert_eq!(cert["token"], "made-up-api");
        assert!(!cert.to_string().contains("TUFERS1VUA"));
        let services: Vec<&Value> = entries
            .iter()
            .filter(|e| e["record"] == "service")
            .collect();
        assert_eq!(services.len(), 2);
        for service in services {
            assert_eq!(service["account"], "0123abcd");
            assert_eq!(service["label"], "00000000-0000-4000-8000-00000000abcd");
            assert_eq!(service["token"], token.as_str());
        }
    }

    #[test]
    fn vscode_tunnel_sign_in_and_service() {
        let entries = read(&[
            (
                "/home/ada/.vscode/cli/code_tunnel.json",
                r#"{"name":"labtunnel","id":"lab-id","cluster":"use2"}"#,
            ),
            ("/home/ada/.vscode/cli/token.json", "\"c2VhbGVkIG1hZGUtdXA=\""),
            (
                "/home/ada/.vscode/cli/code-tunnel.service",
                "[Service]\nType=simple\nExecStart=/usr/share/code/bin/code-tunnel \"--verbose\" \"tunnel\" \"service\" \"internal-run\"\n",
            ),
        ]);
        assert_eq!(entries.len(), 3);
        let tunnel = entries.iter().find(|e| e["record"] == "tunnel").unwrap();
        assert_eq!(tunnel["tool"], "vscode");
        assert_eq!(tunnel["label"], "labtunnel");
        assert_eq!(tunnel["public"], "https://vscode.dev/tunnel/labtunnel");
        assert_eq!(tunnel["settings"]["cluster"], "use2");
        let token = entries
            .iter()
            .find(|e| e["record"] == "credentials")
            .unwrap();
        assert_eq!(token["token"], "c2VhbGVkIG1hZGUtdXA=");
        assert_eq!(token["settings"]["sealed"], true);
        let service = entries.iter().find(|e| e["record"] == "service").unwrap();
        assert!(service["settings"]["exec_start"]
            .as_str()
            .unwrap()
            .contains("internal-run"));
    }

    #[test]
    fn tailscale_profiles_and_serve_without_private_keys() {
        let profiles = br#"{"b14f":{"ID":"b14f","Name":"ada","ControlURL":"https://controlplane.example.invalid","Created":"2026-12-23T15:00:00.5Z","UserProfile":{"ID":1,"LoginName":"ada@example.invalid"},"NetworkProfile":{"DomainName":"lab.example.invalid"},"NodeID":"n1"}}"#;
        let prefs = br#"{"ControlURL":"https://controlplane.example.invalid","RunSSH":true,"AdvertiseRoutes":["0.0.0.0/0","::/0"],"Hostname":"labnode","Config":{"PrivateNodeKey":"privkey:made-up","NetworkLockKey":"nlpriv:made-up","NodeID":"n1"}}"#;
        let serve = br#"{"TCP":{"443":{"HTTPS":true},"2222":{"TCPForward":"127.0.0.1:22"}},"Web":{"labnode.lab.example.invalid:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3000"}}}},"AllowFunnel":{"labnode.lab.example.invalid:443":true}}"#;
        let state = json!({
            "_machinekey": b64(b"privkey:made-up-machine"),
            "_current-profile": b64(b"profile-b14f"),
            "_profiles": b64(profiles),
            "profile-b14f": b64(prefs),
            "_serve/b14f": b64(serve),
        })
        .to_string();
        let entries = read(&[("/var/lib/tailscale/tailscaled.state", &state)]);
        let text = Value::Array(entries.clone()).to_string();
        assert!(!text.contains("made-up"), "a private key was given");
        let profile = entries.iter().find(|e| e["record"] == "profile").unwrap();
        assert_eq!(profile["label"], "ada");
        assert_eq!(profile["account"], "ada@example.invalid");
        assert_eq!(profile["control"], "https://controlplane.example.invalid");
        assert_eq!(profile["public"], "lab.example.invalid");
        assert_eq!(profile["created"], 1798038000500i64);
        assert_eq!(profile["current"], true);
        assert_eq!(profile["settings"]["prefs"]["RunSSH"], true);
        assert_eq!(profile["settings"]["prefs"]["Config"]["NodeID"], "n1");
        let served: Vec<&Value> = entries.iter().filter(|e| e["record"] == "serve").collect();
        assert_eq!(served.len(), 2);
        let tcp = served.iter().find(|e| e["protocol"] == "tcp").unwrap();
        assert_eq!(tcp["public"], ":2222");
        assert_eq!(tcp["local"], "127.0.0.1:22");
        let web = served.iter().find(|e| e["protocol"] == "https").unwrap();
        assert_eq!(web["public"], "labnode.lab.example.invalid:443/");
        assert_eq!(web["local"], "http://127.0.0.1:3000");
        assert_eq!(web["settings"]["funnel"], true);
    }
    #[test]
    fn tailscale_on_windows_marks_each_users_current_profile() {
        let profiles = br#"{"7c2e":{"ID":"7c2e","Name":"ada","ControlURL":"https://headscale.example.invalid","UserProfile":{"ID":1,"LoginName":"ada"},"NetworkProfile":{"DomainName":"lab.example.invalid"}},"9d41":{"ID":"9d41","Name":"other","ControlURL":"https://controlplane.example.invalid","UserProfile":{"ID":2,"LoginName":"other@example.invalid"}}}"#;
        let prefs = br#"{"AdvertiseRoutes":["0.0.0.0/0","::/0"],"Config":{"PrivateNodeKey":"privkey:made-up"}}"#;
        let serve = br#"{"TCP":{"8090":{"HTTP":true}},"Web":{"labnode.lab.example.invalid:8090":{"Handlers":{"/":{"Path":"C:\\Users\\ada\\share"}}}}}"#;
        let state = json!({
            "_machinekey": b64(b"privkey:made-up-machine"),
            "_current/S-1-5-21-1-2-3-1000": b64(b"profile-7c2e"),
            "_profiles": b64(profiles),
            "profile-7c2e": b64(prefs),
            "profile-9d41": b64(b"{}"),
            "_serve/7c2e": b64(serve),
        })
        .to_string();
        let entries = read(&[(r"C:\ProgramData\Tailscale\server-state.conf", &state)]);
        let text = Value::Array(entries.clone()).to_string();
        assert!(!text.contains("made-up"), "a private key was given");
        let profile = |label: &str| {
            entries
                .iter()
                .find(|e| e["record"] == "profile" && e["label"] == label)
                .unwrap()
        };
        assert_eq!(profile("ada")["current"], true);
        assert_eq!(
            profile("ada")["control"],
            "https://headscale.example.invalid"
        );
        assert_eq!(
            profile("ada")["settings"]["prefs"]["AdvertiseRoutes"][0],
            "0.0.0.0/0"
        );
        assert_eq!(profile("other")["current"], false);
        let served = entries.iter().find(|e| e["record"] == "serve").unwrap();
        assert_eq!(served["public"], "labnode.lab.example.invalid:8090/");
        assert_eq!(served["local"], r"C:\Users\ada\share");
        assert_eq!(
            served["path"],
            r"C:\ProgramData\Tailscale\server-state.conf"
        );
    }

    #[test]
    fn wireguard_interface_and_peers_without_their_secret_keys() {
        let entries = read(&[(
            "/etc/wireguard/lab0.conf",
            "# lab\n[Interface]\nPrivateKey = made-up-private-key\nAddress = 10.99.7.2/24\nAddress = fd00::2/64\nListenPort = 51820\nPostUp = /bin/true\nPostUp = /bin/echo up\n\n[Peer]\n# lab-peer\nPublicKey = made-up-public-key\nPresharedKey = made-up-shared-key\nAllowedIPs = 10.99.7.0/24, 192.168.250.0/24\nEndpoint = vpn.example.invalid:51820\n\n# second\n[Peer]\nPublicKey = other-public-key\n",
        )]);
        assert_eq!(entries.len(), 3);
        let interface = &entries[0];
        assert_eq!(
            (
                &interface["tool"],
                &interface["record"],
                &interface["label"]
            ),
            (&json!("wireguard"), &json!("interface"), &json!("lab0"))
        );
        assert_eq!(interface["local"], "10.99.7.2/24, fd00::2/64");
        assert_eq!(interface["settings"]["PrivateKey"], "(not given)");
        assert_eq!(interface["settings"]["ListenPort"], "51820");
        assert_eq!(interface["settings"]["PostUp"], "/bin/true\n/bin/echo up");
        let peer = &entries[1];
        assert_eq!(
            (&peer["record"], &peer["label"], &peer["account"]),
            (
                &json!("peer"),
                &json!("lab-peer"),
                &json!("made-up-public-key")
            )
        );
        assert_eq!(peer["public"], "vpn.example.invalid:51820");
        assert_eq!(peer["local"], "10.99.7.0/24, 192.168.250.0/24");
        assert_eq!(peer["settings"]["PresharedKey"], "(not given)");
        assert_eq!(
            (&entries[2]["label"], &entries[2]["account"]),
            (&json!("second"), &json!("other-public-key"))
        );
        let text = serde_json::to_string(&entries).unwrap();
        assert!(!text.contains("made-up-private-key") && !text.contains("made-up-shared-key"));
    }

    #[test]
    fn zerotier_node_networks_peers_and_token() {
        let entries = read(&[
            (
                "/var/lib/zerotier-one/identity.public",
                "0123456789:0:abcdef0123",
            ),
            ("/var/lib/zerotier-one/authtoken.secret", "made-up-token"),
            ("/var/lib/zerotier-one/zerotier-one.port", "9993"),
            (
                "/var/lib/zerotier-one/networks.d/0123456789abcdef.local.conf",
                "allowManaged=0\nallowGlobal=0\nallowDefault=0\nallowDNS=0\n",
            ),
            (
                "/var/lib/zerotier-one/networks.d/0123456789abcdef.conf",
                "\n",
            ),
            (
                "/var/lib/zerotier-one/networks.d/fedcba9876543210.conf",
                "n=lab-net\nnwid=fedcba9876543210\n",
            ),
            (
                "/var/lib/zerotier-one/peers.d/62f865ae71.peer",
                "\u{2}not text",
            ),
            ("/var/lib/zerotier-one/planet", "\u{1}not text"),
        ]);
        assert!(entries.iter().all(|e| e["tool"] == "zerotier"));
        assert_eq!(entries.len(), 6);
        let node = entries.iter().find(|e| e["record"] == "node").unwrap();
        assert_eq!(
            (&node["label"], &node["account"]),
            (&json!("0123456789"), &json!("abcdef0123"))
        );
        let token = entries
            .iter()
            .find(|e| e["record"] == "credentials")
            .unwrap();
        assert_eq!(token["token"], "made-up-token");
        let port = entries.iter().find(|e| e["record"] == "settings").unwrap();
        assert_eq!(port["local"], "9993");
        let networks: Vec<&Value> = entries
            .iter()
            .filter(|e| e["record"] == "network")
            .collect();
        assert_eq!(networks.len(), 2);
        assert_eq!(networks[0]["label"], "0123456789abcdef");
        assert_eq!(networks[0]["settings"]["allowManaged"], "0");
        assert_eq!(
            (&networks[1]["label"], &networks[1]["public"]),
            (&json!("fedcba9876543210"), &json!("lab-net"))
        );
        let peer = entries.iter().find(|e| e["record"] == "peer").unwrap();
        assert_eq!(peer["label"], "62f865ae71");
    }
    #[test]
    fn wireguard_on_windows_its_log_in_order_and_its_tunnels_named() {
        // A ring of four lines out of its 2,048, written past the end and
        // round to the start, as the ring is.
        let mut ring = vec![0u8; 8 + 2048 * 520];
        ring[..4].copy_from_slice(&0x0bad_babe_u32.to_le_bytes());
        let mut line = |slot: usize, ms: i64, text: &str| {
            let at = 8 + slot * 520;
            ring[at..at + 8].copy_from_slice(&(ms * 1_000_000).to_le_bytes());
            ring[at + 8..at + 8 + text.len()].copy_from_slice(text.as_bytes());
        };
        line(
            2047,
            1_772_615_564_000,
            "[TUN] [lab0] Starting WireGuard/1.1.1 (Windows 10.0.26300; amd64)",
        );
        line(
            0,
            1_772_615_565_000,
            "[TUN] [lab0] Sending handshake initiation to peer 1 (192.0.2.10:51820)",
        );
        line(1, 1_772_615_570_000, "[TUN] [lab0] Shutting down");
        line(
            2,
            1_772_615_574_000,
            "[MGR] Starting UI process for user \u{2018}ada@LAB\u{2019} for session 1",
        );
        let sources = [
            SourceFile::from_bytes(r"C:\Program Files\WireGuard\Data\log.bin", ring),
            SourceFile::from_bytes(
                r"C:\Program Files\WireGuard\Data\Configurations\lab0.conf.dpapi",
                vec![1u8, 0, 0, 0, 0xd0, 0x8c, 0x9d, 0xdf],
            ),
        ];
        let entries = Tunnels.parse(&sources).unwrap();
        let logs: Vec<&Value> = entries.iter().filter(|e| e["record"] == "log").collect();
        assert_eq!(logs.len(), 4);
        assert_eq!(logs[0]["time"], 1_772_615_564_000_i64);
        assert_eq!(logs[0]["label"], "lab0");
        assert_eq!(logs[1]["public"], "192.0.2.10:51820");
        assert_eq!(
            logs[1]["message"],
            "Sending handshake initiation to peer 1 (192.0.2.10:51820)"
        );
        // `(Windows 10.0.26300; amd64)` is not an address.
        assert!(logs[0]["public"].is_null());
        assert_eq!(logs[3]["label"], "manager");
        assert_eq!(logs[3]["account"], "ada@LAB");
        assert_eq!(logs[3]["path"], r"C:\Program Files\WireGuard\Data\log.bin");
        let tunnel = entries.iter().find(|e| e["record"] == "interface").unwrap();
        assert_eq!(tunnel["label"], "lab0");
        assert_eq!(tunnel["tool"], "wireguard");
        assert!(tunnel["message"].as_str().unwrap().contains("Encrypted"));
    }

    #[test]
    fn a_file_that_is_not_wireguards_ring_is_said_so() {
        let sources = [SourceFile::from_bytes(
            r"C:\Program Files\WireGuard\Data\log.bin",
            vec![0u8; 64],
        )];
        let entries = Tunnels.parse(&sources).unwrap();
        assert!(entries[0]["error"].as_str().unwrap().contains("ring log"));
    }

    #[test]
    fn zerotier_ngrok_and_cloudflared_on_windows() {
        let sources = [
            SourceFile::from_bytes(
                r"C:\ProgramData\ZeroTier\One\networks.d\5a1b9c33d7e04f21.local.conf",
                b"allowManaged=1\nallowGlobal=0\nallowDefault=0\nallowDNS=0\n".to_vec(),
            ),
            SourceFile::from_bytes(
                r"C:\Users\ada\AppData\Local\ngrok\ngrok.yml",
                b"version: \"2\"\nauthtoken: made-up-token\n".to_vec(),
            ),
            SourceFile::from_bytes(
                r"C:\Users\ada\.cloudflared\config.yml",
                b"tunnel: 6ff42ae2-765d-4adf-8112-31c55c1551ef\ningress:\n  - hostname: lab.example.invalid\n    service: http://localhost:8080\n".to_vec(),
            ),
        ];
        let entries = Tunnels.parse(&sources).unwrap();
        let tools: Vec<&str> = entries
            .iter()
            .map(|e| e["tool"].as_str().unwrap())
            .collect();
        assert!(
            tools.contains(&"zerotier")
                && tools.contains(&"ngrok")
                && tools.contains(&"cloudflared"),
            "{tools:?}"
        );
        assert!(entries
            .iter()
            .all(|e| e["path"].as_str().unwrap().starts_with("C:\\")));
        assert!(entries.iter().any(|e| e["token"] == "made-up-token"));
    }
}
