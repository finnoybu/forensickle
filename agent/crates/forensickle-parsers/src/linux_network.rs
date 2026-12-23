//! Network history on Linux: the networks a machine has been set to join,
//! when it last used each, the access points it has been on, and the
//! addresses DHCP servers gave it.
//!
//! - NetworkManager keeps a file for each connection in
//!   `/etc/NetworkManager/system-connections` (and `/run/...` for those
//!   made for the running system), when each was last used in
//!   `/var/lib/NetworkManager/timestamps`, the access points of each in
//!   `seen-bssids`, and each lease beside them.
//! - dhcpcd keeps the last reply of each interface's DHCP server, as it
//!   came, in `/var/lib/dhcpcd/<interface>.lease`; dhclient keeps its
//!   leases as text in `/var/lib/dhcp/dhclient*.leases`; systemd-networkd
//!   in `/run/systemd/netif/leases/<interface number>`.
//! - wpa_supplicant keeps the Wi-Fi networks it was given in its
//!   settings file.
//!
//! Entry fields:
//!   record          `connection` (one NetworkManager knows, or knew: a
//!                   connection named in `timestamps` whose file is gone
//!                   is given too), `access_point` (one a connection has
//!                   been on), `lease` (an address given by DHCP) or
//!                   `wifi_network` (one of wpa_supplicant's)
//!   connection_id, uuid, connection_type, interface
//!                   the connection's name, identifier, kind (`wifi`,
//!                   `ethernet`, `vpn`, `wireguard`, ...) and device
//!   ssid, security, password
//!                   a Wi-Fi network's name, how it is secured
//!                   (`wpa-psk`, `sae`, `WPA-PSK`, ...) and its password
//!                   or key, as stored
//!   autoconnect     whether it is joined by itself
//!   last_connected  UTC epoch ms, from `timestamps` (or the connection's
//!                   own `timestamp`)
//!   bssid           an access point's hardware address
//!   address, subnet_mask, router, dns_servers, domain, dhcp_server,
//!   lease_seconds   what a lease gave
//!                   (dhclient's `renew`/`expire` are in `settings`)
//!   settings        everything else the file says, by `section.key` (or
//!                   by name for a lease), as written
//!   error           why a file could not be read
//!
//! Times are UTC epoch milliseconds.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::{bytes_of, file_fields};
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
    "connection_id",
    "uuid",
    "connection_type",
    "interface",
    "ssid",
    "security",
    "password",
    "autoconnect",
    "last_connected",
    "bssid",
    "address",
    "subnet_mask",
    "router",
    "dns_servers",
    "domain",
    "dhcp_server",
    "lease_seconds",
    "settings",
    "error",
];

pub struct LinuxNetworkHistory;

impl Parser for LinuxNetworkHistory {
    fn artifact_id(&self) -> &'static str {
        "network_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        // NetworkManager's three kinds of file are read together.
        let mut connections: Vec<(Map<String, Value>, Option<String>)> = Vec::new();
        let mut used: Vec<(&SourceFile, String, i64)> = Vec::new();
        let mut seen: Vec<(&SourceFile, String, Vec<String>)> = Vec::new();
        for source in sources {
            let path = source.original_path.as_str();
            let name = path.rsplit('/').next().unwrap_or_default();
            let bytes = match bytes_of(source) {
                Ok(bytes) => bytes,
                Err(error) => {
                    let mut entry = begin(source);
                    entry.insert("error".into(), json!(error.to_string()));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            let text = || String::from_utf8_lossy(&bytes).into_owned();
            if path.contains("/system-connections/") {
                let (entry, uuid) = connection(source, &text());
                connections.push((entry, uuid));
            } else if name == "timestamps" && path.contains("NetworkManager") {
                for (uuid, value) in ini_section(&text(), "timestamps") {
                    if let Ok(seconds) = value.parse::<i64>() {
                        used.push((source, uuid, seconds * 1000));
                    }
                }
            } else if name == "seen-bssids" {
                for (uuid, value) in ini_section(&text(), "seen-bssids") {
                    let bssids = value
                        .split(',')
                        .map(str::trim)
                        .filter(|b| !b.is_empty())
                        .map(str::to_string)
                        .collect();
                    seen.push((source, uuid, bssids));
                }
            } else if path.starts_with("/var/lib/dhcpcd/") || path.contains("/dhcpcd/") {
                entries.push(Value::Object(dhcpcd_lease(source, &bytes)));
            } else if name == "dhcpd.leases" || name == "dhcpd6.leases" {
                // A DHCP server's record of the addresses it gave to other
                // machines, which is not this machine's own.
                let mut entry = begin(source);
                entry.insert(
                    "error".into(),
                    json!("the leases a DHCP server on this machine gave to others, which are not read here"),
                );
                entries.push(Value::Object(entry));
            } else if name.contains("dhclient") || name.ends_with(".leases") {
                entries.extend(dhclient_leases(source, &text()));
            } else if name.ends_with(".lease") || path.contains("/netif/leases/") {
                entries.push(Value::Object(key_value_lease(source, &text())));
            } else if name.starts_with("wpa_supplicant") || path.contains("/wpa_supplicant/") {
                entries.extend(wpa_networks(source, &text()));
            } else {
                let mut entry = begin(source);
                entry.insert("error".into(), json!("not a kind of file this reads"));
                entries.push(Value::Object(entry));
            }
        }
        // Each connection with when it was last used; one used and no longer
        // known is a connection of its own.
        for (uuid_source, uuid, when) in &used {
            match connections
                .iter_mut()
                .find(|(_, known)| known.as_deref() == Some(uuid.as_str()))
            {
                Some((entry, _)) => {
                    entry.insert("last_connected".into(), json!(when));
                }
                None => {
                    let mut entry = begin(uuid_source);
                    entry.insert("record".into(), json!("connection"));
                    entry.insert("uuid".into(), json!(uuid));
                    entry.insert("last_connected".into(), json!(when));
                    connections.push((entry, Some(uuid.clone())));
                }
            }
        }
        for (source, uuid, bssids) in &seen {
            let known = connections
                .iter()
                .find(|(_, known)| known.as_deref() == Some(uuid.as_str()))
                .map(|(entry, _)| entry);
            for bssid in bssids {
                let mut entry = begin(source);
                entry.insert("record".into(), json!("access_point"));
                entry.insert("uuid".into(), json!(uuid));
                entry.insert("bssid".into(), json!(bssid));
                if let Some(known) = known {
                    for field in ["connection_id", "ssid"] {
                        entry.insert(field.into(), known[field].clone());
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
        let mut out: Vec<Value> = connections
            .into_iter()
            .map(|(entry, _)| Value::Object(entry))
            .collect();
        out.extend(entries);
        Ok(out)
    }
}

fn begin(source: &SourceFile) -> Map<String, Value> {
    let mut entry = file_fields(source);
    for field in FIELDS {
        entry.entry((*field).to_string()).or_insert(Value::Null);
    }
    entry
}

/// The keys and values of a file of NetworkManager's kind, by section.
fn ini(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut section = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_string();
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            out.push((
                section.clone(),
                key.trim().to_string(),
                value.trim().to_string(),
            ));
        }
    }
    out
}

fn ini_section(text: &str, wanted: &str) -> Vec<(String, String)> {
    ini(text)
        .into_iter()
        .filter(|(section, _, _)| section == wanted)
        .map(|(_, key, value)| (key, value))
        .collect()
}

/// An SSID as a keyfile writes it: as text, or, in older files, as its
/// bytes' numbers each ended by `;`.
fn ssid_of(value: &str) -> String {
    let numbers: Option<Vec<u8>> = value
        .trim_end_matches(';')
        .split(';')
        .map(|n| n.trim().parse::<u8>().ok())
        .collect();
    match numbers {
        Some(bytes) if value.contains(';') && !bytes.is_empty() => {
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => value.to_string(),
    }
}

fn connection(source: &SourceFile, text: &str) -> (Map<String, Value>, Option<String>) {
    let mut entry = begin(source);
    entry.insert("record".into(), json!("connection"));
    let mut settings = BTreeMap::new();
    let mut uuid = None;
    for (section, key, value) in ini(text) {
        let own = match (section.as_str(), key.as_str()) {
            ("connection", "id") => Some("connection_id"),
            ("connection", "uuid") => {
                uuid = Some(value.clone());
                Some("uuid")
            }
            ("connection", "type") => Some("connection_type"),
            ("connection", "interface-name") => Some("interface"),
            ("connection", "autoconnect") => {
                entry.insert("autoconnect".into(), json!(value != "false"));
                None
            }
            ("connection", "timestamp") => {
                if let Ok(seconds) = value.parse::<i64>() {
                    entry.insert("last_connected".into(), json!(seconds * 1000));
                }
                None
            }
            ("wifi", "ssid") | ("802-11-wireless", "ssid") => {
                entry.insert("ssid".into(), json!(ssid_of(&value)));
                None
            }
            ("wifi-security", "key-mgmt") | ("802-11-wireless-security", "key-mgmt") => {
                Some("security")
            }
            ("wifi-security", "psk")
            | ("802-11-wireless-security", "psk")
            | ("wifi-security", "wep-key0")
            | ("802-11-wireless-security", "wep-key0")
            | ("802-1x", "password") => Some("password"),
            _ => None,
        };
        if let Some(field) = own {
            entry.insert(field.into(), json!(value));
        }
        settings.insert(format!("{section}.{key}"), value);
    }
    if entry["connection_type"] == "802-11-wireless" {
        entry.insert("connection_type".into(), json!("wifi"));
    } else if entry["connection_type"] == "802-3-ethernet" {
        entry.insert("connection_type".into(), json!("ethernet"));
    }
    entry.insert("settings".into(), json!(settings));
    (entry, uuid)
}

/// A lease of systemd-networkd's or NetworkManager's: `KEY=value` lines.
fn key_value_lease(source: &SourceFile, text: &str) -> Map<String, Value> {
    let mut entry = begin(source);
    entry.insert("record".into(), json!("lease"));
    let mut settings = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let field = match key {
            "ADDRESS" => Some("address"),
            "NETMASK" => Some("subnet_mask"),
            "ROUTER" => Some("router"),
            "SERVER_ADDRESS" => Some("dhcp_server"),
            "DOMAINNAME" => Some("domain"),
            "DNS" => {
                let servers: Vec<&str> = value.split_whitespace().collect();
                entry.insert("dns_servers".into(), json!(servers));
                None
            }
            "LIFETIME" => {
                entry.insert("lease_seconds".into(), json!(value.parse::<u64>().ok()));
                None
            }
            _ => None,
        };
        if let Some(field) = field {
            entry.insert(field.into(), json!(value));
        }
        settings.insert(key.to_string(), value.to_string());
    }
    entry.insert("settings".into(), json!(settings));
    entry
}

/// A lease as dhcpcd keeps it: the server's reply, a BOOTP message.
fn dhcpcd_lease(source: &SourceFile, bytes: &[u8]) -> Map<String, Value> {
    let mut entry = begin(source);
    entry.insert("record".into(), json!("lease"));
    const COOKIE: [u8; 4] = [99, 130, 83, 99];
    if bytes.len() < 240 || bytes[236..240] != COOKIE {
        entry.insert(
            "error".into(),
            json!("not a DHCP reply (no BOOTP header and magic cookie)"),
        );
        return entry;
    }
    let ip = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string();
    let ips = |b: &[u8]| {
        b.as_chunks::<4>()
            .0
            .iter()
            .map(|c| ip(c))
            .collect::<Vec<_>>()
    };
    entry.insert("address".into(), json!(ip(&bytes[16..20])));
    let mut settings = BTreeMap::new();
    let mut at = 240;
    while at < bytes.len() {
        let code = bytes[at];
        if code == 255 {
            break;
        }
        if code == 0 {
            at += 1;
            continue;
        }
        let Some(&len) = bytes.get(at + 1) else {
            break;
        };
        let Some(value) = bytes.get(at + 2..at + 2 + len as usize) else {
            entry.insert("error".into(), json!("an option runs past the end"));
            break;
        };
        match code {
            1 if len == 4 => {
                entry.insert("subnet_mask".into(), json!(ip(value)));
            }
            3 if len >= 4 => {
                entry.insert("router".into(), json!(ip(value)));
            }
            6 if len >= 4 => {
                entry.insert("dns_servers".into(), json!(ips(value)));
            }
            15 => {
                let text = String::from_utf8_lossy(value);
                entry.insert("domain".into(), json!(text.trim_end_matches('\0')));
            }
            51 if len == 4 => {
                let seconds = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                entry.insert("lease_seconds".into(), json!(seconds));
            }
            54 if len == 4 => {
                entry.insert("dhcp_server".into(), json!(ip(value)));
            }
            _ => {}
        }
        let shown = if value.iter().all(|b| b.is_ascii_graphic() || *b == b' ') && !value.is_empty()
        {
            String::from_utf8_lossy(value).into_owned()
        } else {
            value.iter().map(|b| format!("{b:02x}")).collect()
        };
        settings.insert(format!("option_{code}"), shown);
        at += 2 + len as usize;
    }
    entry.insert("settings".into(), json!(settings));
    entry
}

/// dhclient's leases: `lease { ... }` blocks of `name value;` lines.
fn dhclient_leases(source: &SourceFile, text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut open: Option<BTreeMap<String, String>> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("lease") && line.ends_with('{') {
            open = Some(BTreeMap::new());
            continue;
        }
        if line == "}" {
            if let Some(found) = open.take() {
                let mut entry = begin(source);
                entry.insert("record".into(), json!("lease"));
                let get = |key: &str| found.get(key).map(|v| v.trim_matches('"').to_string());
                entry.insert("interface".into(), json!(get("interface")));
                entry.insert("address".into(), json!(get("fixed-address")));
                entry.insert("subnet_mask".into(), json!(get("option subnet-mask")));
                entry.insert(
                    "router".into(),
                    json!(get("option routers").map(|r| r
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string())),
                );
                entry.insert(
                    "dns_servers".into(),
                    json!(get("option domain-name-servers").map(|d| d
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .collect::<Vec<_>>())),
                );
                entry.insert("domain".into(), json!(get("option domain-name")));
                entry.insert(
                    "dhcp_server".into(),
                    json!(get("option dhcp-server-identifier")),
                );
                entry.insert(
                    "lease_seconds".into(),
                    json!(get("option dhcp-lease-time").and_then(|s| s.parse::<u64>().ok())),
                );
                entry.insert("settings".into(), json!(found));
                out.push(Value::Object(entry));
            }
            continue;
        }
        if let Some(found) = open.as_mut() {
            let line = line.trim_end_matches(';');
            // `option name value`, or `name value`.
            let (key, value) = if let Some(rest) = line.strip_prefix("option ") {
                match rest.split_once(' ') {
                    Some((name, value)) => (format!("option {name}"), value),
                    None => (line.to_string(), ""),
                }
            } else {
                match line.split_once(' ') {
                    Some((name, value)) => (name.to_string(), value),
                    None => (line.to_string(), ""),
                }
            };
            found.insert(key, value.to_string());
        }
    }
    out
}

/// wpa_supplicant's networks: `network={ ... }` blocks.
fn wpa_networks(source: &SourceFile, text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut open: Option<BTreeMap<String, String>> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.replace(' ', "") == "network={" {
            open = Some(BTreeMap::new());
            continue;
        }
        if line == "}" {
            if let Some(found) = open.take() {
                let mut entry = begin(source);
                entry.insert("record".into(), json!("wifi_network"));
                let unquote = |v: &String| v.trim_matches('"').to_string();
                entry.insert("ssid".into(), json!(found.get("ssid").map(unquote)));
                entry.insert(
                    "password".into(),
                    json!(found
                        .get("psk")
                        .or_else(|| found.get("password"))
                        .or_else(|| found.get("sae_password"))
                        .or_else(|| found.get("wep_key0"))
                        .map(unquote)),
                );
                entry.insert("security".into(), json!(found.get("key_mgmt")));
                entry.insert("bssid".into(), json!(found.get("bssid")));
                entry.insert(
                    "autoconnect".into(),
                    json!(found.get("disabled").map(|d| d != "1").unwrap_or(true)),
                );
                entry.insert("settings".into(), json!(found));
                out.push(Value::Object(entry));
            }
            continue;
        }
        if let (Some(found), Some((key, value))) = (open.as_mut(), line.split_once('=')) {
            found.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(path: &str, bytes: &[u8]) -> SourceFile {
        SourceFile::from_bytes(path, bytes.to_vec())
    }

    #[test]
    fn a_dhcp_servers_leases_are_not_taken_for_this_machines() {
        let text = b"lease 192.0.2.50 {\n  hardware ethernet 52:54:00:00:00:01;\n}\n";
        let entries = LinuxNetworkHistory
            .parse(&[source("/var/lib/dhcp/dhcpd.leases", text)])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["record"], Value::Null);
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("DHCP server"));
    }

    /// A DHCP reply as dhcpcd keeps it, with the options given.
    fn reply(options: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 240];
        bytes[0] = 2;
        bytes[16..20].copy_from_slice(&[192, 0, 2, 10]);
        bytes[236..240].copy_from_slice(&[99, 130, 83, 99]);
        bytes.extend_from_slice(options);
        bytes.push(255);
        bytes
    }

    #[test]
    fn networkmanagers_files_give_each_connection_with_when_it_was_used() {
        let cafe = "[connection]\nid=Cafe\nuuid=11111111-1111-1111-1111-111111111111\n\
            type=wifi\ninterface-name=wlan0\nautoconnect=false\n\n\
            [wifi]\nmode=infrastructure\nssid=Cafe Guest\n\n\
            [wifi-security]\nkey-mgmt=wpa-psk\npsk=example-pass\n\n[ipv4]\nmethod=auto\n";
        let old = "[connection]\nid=Old\nuuid=22222222-2222-2222-2222-222222222222\n\
            type=802-11-wireless\n\n[802-11-wireless]\nssid=72;101;108;108;111;\n";
        let timestamps = "[timestamps]\n11111111-1111-1111-1111-111111111111=1709285400\n\
            33333333-3333-3333-3333-333333333333=1709200000\n";
        let bssids = "[seen-bssids]\n11111111-1111-1111-1111-111111111111=02:00:00:00:00:01,02:00:00:00:00:02,\n";
        let entries = LinuxNetworkHistory
            .parse(&[
                source(
                    "/etc/NetworkManager/system-connections/Cafe.nmconnection",
                    cafe.as_bytes(),
                ),
                source("/etc/NetworkManager/system-connections/Old", old.as_bytes()),
                source("/var/lib/NetworkManager/timestamps", timestamps.as_bytes()),
                source("/var/lib/NetworkManager/seen-bssids", bssids.as_bytes()),
            ])
            .unwrap();
        crate::assert_declared_fields("network_history", FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        let cafe = &entries[0];
        assert_eq!(cafe["record"], "connection");
        assert_eq!(cafe["connection_id"], "Cafe");
        assert_eq!(cafe["connection_type"], "wifi");
        assert_eq!(cafe["interface"], "wlan0");
        assert_eq!(cafe["ssid"], "Cafe Guest");
        assert_eq!(cafe["security"], "wpa-psk");
        assert_eq!(cafe["password"], "example-pass");
        assert_eq!(cafe["autoconnect"], false);
        assert_eq!(cafe["last_connected"], 1_709_285_400_000i64);
        assert_eq!(cafe["settings"]["ipv4.method"], "auto");
        assert_eq!(entries[1]["ssid"], "Hello");
        assert_eq!(entries[1]["connection_type"], "wifi");
        assert_eq!(entries[1]["last_connected"], Value::Null);
        // Used once, and its file since removed.
        assert_eq!(entries[2]["uuid"], "33333333-3333-3333-3333-333333333333");
        assert_eq!(entries[2]["connection_id"], Value::Null);
        assert_eq!(entries[2]["last_connected"], 1_709_200_000_000i64);
        assert_eq!(entries[3]["record"], "access_point");
        assert_eq!(entries[3]["bssid"], "02:00:00:00:00:01");
        assert_eq!(entries[3]["ssid"], "Cafe Guest");
        assert_eq!(entries[4]["bssid"], "02:00:00:00:00:02");
    }

    #[test]
    fn leases_give_what_each_server_gave() {
        let options = [
            1, 4, 255, 255, 255, 0, 3, 4, 192, 0, 2, 1, 6, 8, 192, 0, 2, 53, 198, 51, 100, 53, 15,
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 51, 4, 0, 0, 0x0e, 0x10, 54, 4, 192, 0, 2,
            1, 0,
        ];
        let networkd = "# This is private data. Do not parse.\nADDRESS=198.51.100.7\n\
            NETMASK=255.255.255.0\nROUTER=198.51.100.1\nSERVER_ADDRESS=198.51.100.1\n\
            DNS=198.51.100.53 198.51.100.54\nLIFETIME=86400\n";
        let dhclient = "lease {\n  interface \"eth0\";\n  fixed-address 203.0.113.9;\n\
            option subnet-mask 255.255.255.0;\n  option routers 203.0.113.1;\n\
            option domain-name-servers 203.0.113.53,203.0.113.54;\n\
            option dhcp-server-identifier 203.0.113.1;\n  option dhcp-lease-time 600;\n\
            renew 5 2024/03/01 09:30:00;\n}\n";
        let wpa = "ctrl_interface=/run/wpa_supplicant\nnetwork={\n\tssid=\"Home\"\n\
            \tpsk=\"home-pass\"\n\tkey_mgmt=WPA-PSK\n\tdisabled=1\n}\n";
        let entries = LinuxNetworkHistory
            .parse(&[
                source("/var/lib/dhcpcd/eth0.lease", &reply(&options)),
                source("/var/lib/dhcpcd/bad.lease", b"short"),
                source("/run/systemd/netif/leases/2", networkd.as_bytes()),
                source("/var/lib/dhcp/dhclient.eth0.leases", dhclient.as_bytes()),
                source("/etc/wpa_supplicant/wpa_supplicant.conf", wpa.as_bytes()),
            ])
            .unwrap();
        crate::assert_declared_fields("network_history", FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        let dhcpcd = &entries[0];
        assert_eq!(dhcpcd["record"], "lease");
        assert_eq!(dhcpcd["address"], "192.0.2.10");
        assert_eq!(dhcpcd["subnet_mask"], "255.255.255.0");
        assert_eq!(dhcpcd["router"], "192.0.2.1");
        assert_eq!(
            dhcpcd["dns_servers"],
            json!(["192.0.2.53", "198.51.100.53"])
        );
        assert_eq!(dhcpcd["domain"], "example");
        assert_eq!(dhcpcd["lease_seconds"], 3600);
        assert_eq!(dhcpcd["dhcp_server"], "192.0.2.1");
        assert_eq!(dhcpcd["settings"]["option_15"], "example");
        assert!(entries[1]["error"]
            .as_str()
            .unwrap()
            .contains("not a DHCP reply"));
        assert_eq!(entries[2]["address"], "198.51.100.7");
        assert_eq!(
            entries[2]["dns_servers"],
            json!(["198.51.100.53", "198.51.100.54"])
        );
        assert_eq!(entries[2]["lease_seconds"], 86400);
        assert_eq!(entries[3]["interface"], "eth0");
        assert_eq!(entries[3]["address"], "203.0.113.9");
        assert_eq!(
            entries[3]["dns_servers"],
            json!(["203.0.113.53", "203.0.113.54"])
        );
        assert_eq!(entries[3]["lease_seconds"], 600);
        assert_eq!(entries[3]["settings"]["renew"], "5 2024/03/01 09:30:00");
        assert_eq!(entries[4]["record"], "wifi_network");
        assert_eq!(entries[4]["ssid"], "Home");
        assert_eq!(entries[4]["password"], "home-pass");
        assert_eq!(entries[4]["autoconnect"], false);
    }
}
