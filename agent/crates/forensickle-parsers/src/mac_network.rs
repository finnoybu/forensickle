//! How a Mac is set to reach its networks and to be reached: its name
//! servers and network services, its firewall, and its SSH files.
//!
//! `dns_config`, by `record`:
//! - `resolver`: a line of `/etc/resolv.conf` or of a file in
//!   `/etc/resolver` (`resolver_domain` is the domain that file is
//!   for): `line`, `keyword` (`nameserver`, `search`, `domain`,
//!   `options`, ...) and `values`.
//! - `service`: a network service as System Settings lists them:
//!   `service_id`, `service_name`, `interface` (`en0`), `hardware`,
//!   how it gets its addresses (`ipv4_method`, `ipv6_method`), any set
//!   by hand (`ipv4_addresses`, `subnet_masks`, `router`), the name
//!   servers and search domains set by hand (`dns_servers`,
//!   `search_domains`), and its proxy settings as written (`proxies`).
//! - `host`: the machine's names, `keyword` saying which.
//! - `lookup`: Linux's `nsswitch.conf`, where names of each kind are
//!   looked for and in what order: `keyword` (`hosts`) and `values`
//!   (`files`, `dns`).
//! - `setting`: a line of systemd-resolved's, dnsmasq's, `host.conf`'s or
//!   `gai.conf`'s settings, as `keyword` and `values`.
//!
//! `firewall_rules`, by `record`: `setting` (a switch of the
//! application firewall: `rule_name` and `state`), `service` (a
//! sharing service and whether it is let in: `rule_name`, `program`,
//! `state`), `exception` and `application` (a program with a rule of
//! its own: `program`, `state`, and the rest in `details`),
//! `explicit_auth` (a program that must always be asked about), and
//! `pf_rule` (a `line` of the packet filter's files, as `text`).
//!
//! The three SSH artifacts below are read the same way on Linux.
//!
//! `ssh_config`: one entry for each setting: `scope` (`server` or
//! `client`), `line`, `block` (the `Host` or `Match` it is under),
//! `keyword` and `value`.
//!
//! `authorized_keys`: one entry for each key that may sign in:
//! `line`, `options`, `key_type`, `key`, `comment`, and
//! `fingerprint` as `ssh-keygen -l` gives it.
//!
//! `ssh_host_keys` (Linux): one entry for each of the machine's own
//! public keys, the ones its SSH server shows (`/etc/ssh/ssh_host_*.pub`,
//! certificates included): `line`, `key_type`, `key`, `comment`, and
//! `fingerprint` as `ssh-keygen -l` gives it. It is how the machine is
//! known in the `known_hosts` of every machine that reached it. The
//! private keys beside them are not collected, and a `HostKey` that
//! `sshd_config` puts elsewhere is not followed.
//!
//! `known_hosts`: one entry for each host key kept: `line`, `marker`
//! (`@revoked`, `@cert-authority`), `hosts`, `hashed` (true where the
//! names are kept as hashes), `key_type`, `key`, `comment`,
//! `fingerprint`.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed, file_name, text_of};
use crate::plist::{self, Plist};
use crate::{ParseError, Parser, SourceFile};

macro_rules! fields {
    ($name:ident: $($own:literal),* $(,)?) => {
        const $name: &[&str] = &[
            "path", "name", "username", "user_sid", "file_created", "file_modified",
            "file_accessed", "file_changed", "file_size",
            $($own,)*
            "error",
        ];
    };
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The bytes base64 text stands for; nothing if it is not base64.
pub(crate) fn from_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut held, mut bits) = (0u32, 0);
    for byte in text.trim_end_matches('=').bytes() {
        let value = ALPHABET.iter().position(|letter| *letter == byte)? as u32;
        held = held << 6 | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
        }
    }
    Some(out)
}

pub(crate) fn to_base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let held = chunk
            .iter()
            .fold(0u32, |held, byte| held << 8 | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        for place in 0..=chunk.len() {
            out.push(ALPHABET[(held >> (18 - 6 * place) & 63) as usize] as char);
        }
    }
    out
}

/// A key's fingerprint as `ssh-keygen -l` prints it.
pub(crate) fn fingerprint(key: &str) -> Option<String> {
    let bytes = from_base64(key).filter(|bytes| !bytes.is_empty())?;
    Some(format!("SHA256:{}", to_base64(&Sha256::digest(&bytes))))
}

/// A line's words, with what is in double quotes kept whole.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for letter in line.chars() {
        match letter {
            '"' => {
                quoted = !quoted;
                word.push(letter);
            }
            letter if letter.is_whitespace() && !quoted => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            letter => word.push(letter),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

fn is_key_type(word: &str) -> bool {
    ["ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"]
        .iter()
        .any(|start| word.starts_with(start))
}

/// The lines of a file that say something, each with its number.
fn said(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(at, line)| (at + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
}

fields!(SSH_FIELDS: "scope", "line", "block", "keyword", "value");

pub struct SshConfig;

impl Parser for SshConfig {
    fn artifact_id(&self) -> &'static str {
        "ssh_config"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        SSH_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let server = source.original_path.contains("sshd_config");
            let mut block: Option<String> = None;
            for (number, line) in said(&text_of(source)?) {
                // A keyword and its value are set apart by spaces or `=`.
                let (keyword, value) = line
                    .split_once(|c: char| c.is_whitespace() || c == '=')
                    .unwrap_or((line, ""));
                let value = value
                    .trim_start_matches(|c: char| c.is_whitespace() || c == '=')
                    .trim();
                let opens =
                    keyword.eq_ignore_ascii_case("host") || keyword.eq_ignore_ascii_case("match");
                let mut entry = begin(source, SSH_FIELDS);
                entry.insert(
                    "scope".into(),
                    json!(if server { "server" } else { "client" }),
                );
                entry.insert("line".into(), json!(number));
                entry.insert(
                    "block".into(),
                    json!(if opens { None } else { block.clone() }),
                );
                entry.insert("keyword".into(), json!(keyword));
                entry.insert("value".into(), json!(value));
                entries.push(Value::Object(entry));
                if opens {
                    block = Some(format!("{keyword} {value}"));
                }
            }
        }
        Ok(entries)
    }
}

fields!(AUTHORIZED_FIELDS: "line", "options", "key_type", "key", "comment", "fingerprint");

pub struct AuthorizedKeys;

impl Parser for AuthorizedKeys {
    fn artifact_id(&self) -> &'static str {
        "authorized_keys"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        AUTHORIZED_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        keys(sources, AUTHORIZED_FIELDS)
    }
}

fields!(HOST_KEY_FIELDS: "line", "key_type", "key", "comment", "fingerprint");

pub struct SshHostKeys;

impl Parser for SshHostKeys {
    fn artifact_id(&self) -> &'static str {
        "ssh_host_keys"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        HOST_KEY_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        keys(sources, HOST_KEY_FIELDS)
    }
}

/// One entry for each line of files of public keys, which say a key's
/// options (of `authorized_keys` only), kind, key and comment.
fn keys(sources: &[SourceFile], fields: &[&str]) -> Result<Vec<Value>, ParseError> {
    let with_options = fields.contains(&"options");
    let mut entries = Vec::new();
    for source in sources {
        for (number, line) in said(&text_of(source)?) {
            let words = words(line);
            let mut entry = begin(source, fields);
            entry.insert("line".into(), json!(number));
            match words.iter().position(|word| is_key_type(word)) {
                Some(at) => {
                    let key = words.get(at + 1);
                    if with_options {
                        entry.insert(
                            "options".into(),
                            json!((at > 0).then(|| words[..at].join(" "))),
                        );
                    } else if at > 0 {
                        entry.insert(
                            "error".into(),
                            json!("there is more before the kind of key than is looked for"),
                        );
                    }
                    entry.insert("key_type".into(), json!(words[at]));
                    entry.insert("key".into(), json!(key));
                    let comment = words
                        .get(at + 2..)
                        .filter(|rest| !rest.is_empty())
                        .map(|rest| rest.join(" "));
                    entry.insert("comment".into(), json!(comment));
                    entry.insert(
                        "fingerprint".into(),
                        json!(key.and_then(|key| fingerprint(key))),
                    );
                }
                None => {
                    entry.insert(
                        "error".into(),
                        json!("no kind of key is named on this line"),
                    );
                }
            }
            entries.push(Value::Object(entry));
        }
    }
    Ok(entries)
}

fields!(KNOWN_FIELDS: "line", "marker", "hosts", "hashed", "key_type", "key", "comment", "fingerprint");

pub struct KnownHosts;

impl Parser for KnownHosts {
    fn artifact_id(&self) -> &'static str {
        "known_hosts"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        KNOWN_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            for (number, line) in said(&text_of(source)?) {
                let mut words: Vec<&str> = line.split_whitespace().collect();
                let mut entry = begin(source, KNOWN_FIELDS);
                entry.insert("line".into(), json!(number));
                if words.first().is_some_and(|word| word.starts_with('@')) {
                    entry.insert("marker".into(), json!(words.remove(0)));
                }
                if words.len() < 3 {
                    entry.insert(
                        "error".into(),
                        json!("a host, a kind of key and a key are not all there"),
                    );
                    entries.push(Value::Object(entry));
                    continue;
                }
                let hosts: Vec<&str> = words[0].split(',').collect();
                entry.insert("hashed".into(), json!(words[0].starts_with("|1|")));
                entry.insert("hosts".into(), json!(hosts));
                entry.insert("key_type".into(), json!(words[1]));
                entry.insert("key".into(), json!(words[2]));
                entry.insert(
                    "comment".into(),
                    json!((words.len() > 3).then(|| words[3..].join(" "))),
                );
                entry.insert("fingerprint".into(), json!(fingerprint(words[2])));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

fields!(DNS_FIELDS:
    "record", "resolver_domain", "line", "keyword", "values", "service_id", "service_name",
    "interface", "hardware", "ipv4_method", "ipv4_addresses", "subnet_masks", "router",
    "ipv6_method", "dns_servers", "search_domains", "proxies",
);

pub struct DnsConfig;

/// What a file that Linux finds names with is, where it is not written
/// as `resolv.conf` is: `lookup` or `setting`.
fn linux_names(path: &str) -> Option<&'static str> {
    let name = file_name(path);
    if name == "nsswitch.conf" {
        Some("lookup")
    } else if path.contains("/resolved.conf")
        || path.contains("/dnsmasq.")
        || matches!(name, "host.conf" | "gai.conf")
    {
        Some("setting")
    } else {
        None
    }
}

impl Parser for DnsConfig {
    fn artifact_id(&self) -> &'static str {
        "dns_config"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        DNS_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            if let Some(record) = linux_names(&source.original_path) {
                for (number, line) in said(&text_of(source)?) {
                    if line.starts_with([';', '[']) {
                        continue;
                    }
                    let (keyword, rest) = match record {
                        "lookup" => line.split_once(':'),
                        _ => line
                            .split_once('=')
                            .or_else(|| line.split_once(char::is_whitespace)),
                    }
                    .unwrap_or((line, ""));
                    // A comment after a setting, where a space is before it.
                    let values: Vec<&str> = rest
                        .split_whitespace()
                        .take_while(|word| !word.starts_with('#'))
                        .collect();
                    let mut entry = begin(source, DNS_FIELDS);
                    entry.insert("record".into(), json!(record));
                    entry.insert("line".into(), json!(number));
                    entry.insert("keyword".into(), json!(keyword.trim()));
                    entry.insert("values".into(), json!(values));
                    entries.push(Value::Object(entry));
                }
                continue;
            }
            if !source.original_path.ends_with(".plist") {
                let domain = source
                    .original_path
                    .contains("/resolver/")
                    .then(|| file_name(&source.original_path));
                for (number, line) in said(&text_of(source)?) {
                    if line.starts_with(';') {
                        continue;
                    }
                    let mut words = line.split_whitespace();
                    let mut entry = begin(source, DNS_FIELDS);
                    entry.insert("record".into(), json!("resolver"));
                    entry.insert("resolver_domain".into(), json!(domain));
                    entry.insert("line".into(), json!(number));
                    entry.insert("keyword".into(), json!(words.next()));
                    entry.insert("values".into(), json!(words.collect::<Vec<_>>()));
                    entries.push(Value::Object(entry));
                }
                continue;
            }
            let read = match plist::read(&bytes_of(source)?) {
                Ok(read) => read,
                Err(why) => {
                    entries.push(failed(source, DNS_FIELDS, why.to_string()));
                    continue;
                }
            };
            let text = |value: Option<&Plist>| json!(value.and_then(Plist::text));
            let list = |value: Option<&Plist>| json!(value.map(Plist::texts));
            let system = read.get("System");
            let names = [
                (
                    "ComputerName",
                    system
                        .and_then(|s| s.get("System"))
                        .and_then(|s| s.get("ComputerName")),
                ),
                (
                    "LocalHostName",
                    system
                        .and_then(|s| s.get("Network"))
                        .and_then(|n| n.get("HostNames"))
                        .and_then(|h| h.get("LocalHostName")),
                ),
            ];
            for (keyword, name) in names {
                if let Some(name) = name.and_then(Plist::text) {
                    let mut entry = begin(source, DNS_FIELDS);
                    entry.insert("record".into(), json!("host"));
                    entry.insert("keyword".into(), json!(keyword));
                    entry.insert("values".into(), json!([name]));
                    entries.push(Value::Object(entry));
                }
            }
            for (id, service) in read
                .get("NetworkServices")
                .map(Plist::pairs)
                .unwrap_or_default()
            {
                let part = |name: &str, key: &str| service.get(name).and_then(|part| part.get(key));
                let mut entry = begin(source, DNS_FIELDS);
                entry.insert("record".into(), json!("service"));
                entry.insert("service_id".into(), json!(id));
                entry.insert("service_name".into(), text(service.get("UserDefinedName")));
                entry.insert("interface".into(), text(part("Interface", "DeviceName")));
                entry.insert("hardware".into(), text(part("Interface", "Hardware")));
                entry.insert("ipv4_method".into(), text(part("IPv4", "ConfigMethod")));
                entry.insert("ipv4_addresses".into(), list(part("IPv4", "Addresses")));
                entry.insert("subnet_masks".into(), list(part("IPv4", "SubnetMasks")));
                entry.insert("router".into(), text(part("IPv4", "Router")));
                entry.insert("ipv6_method".into(), text(part("IPv6", "ConfigMethod")));
                entry.insert("dns_servers".into(), list(part("DNS", "ServerAddresses")));
                entry.insert("search_domains".into(), list(part("DNS", "SearchDomains")));
                entry.insert(
                    "proxies".into(),
                    json!(service.get("Proxies").map(Plist::to_json)),
                );
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

fields!(FIREWALL_FIELDS: "record", "rule_name", "state", "program", "line", "text", "details");

pub struct MacFirewall;

impl MacFirewall {
    fn entry(source: &SourceFile, record: &str) -> Map<String, Value> {
        let mut entry = begin(source, FIREWALL_FIELDS);
        entry.insert("record".into(), json!(record));
        entry
    }
}

impl Parser for MacFirewall {
    fn artifact_id(&self) -> &'static str {
        "firewall_rules"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIREWALL_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            if !source.original_path.ends_with(".plist") {
                for (number, line) in said(&text_of(source)?) {
                    let mut entry = Self::entry(source, "pf_rule");
                    entry.insert("line".into(), json!(number));
                    entry.insert("text".into(), json!(line));
                    entries.push(Value::Object(entry));
                }
                continue;
            }
            let read = match plist::read(&bytes_of(source)?) {
                Ok(read) => read,
                Err(why) => {
                    entries.push(failed(source, FIREWALL_FIELDS, why.to_string()));
                    continue;
                }
            };
            for (name, value) in read.pairs() {
                let state = value.integer().or_else(|| value.boolean().map(i64::from));
                if let Some(state) = state {
                    let mut entry = Self::entry(source, "setting");
                    entry.insert("rule_name".into(), json!(name));
                    entry.insert("state".into(), json!(state));
                    entries.push(Value::Object(entry));
                } else if name == "version" {
                    let mut entry = Self::entry(source, "setting");
                    entry.insert("rule_name".into(), json!(name));
                    entry.insert("text".into(), json!(value.text()));
                    entries.push(Value::Object(entry));
                }
            }
            for (name, service) in read.get("firewall").map(Plist::pairs).unwrap_or_default() {
                let mut entry = Self::entry(source, "service");
                entry.insert("rule_name".into(), json!(name));
                entry.insert(
                    "state".into(),
                    json!(service.get("state").and_then(Plist::integer)),
                );
                entry.insert(
                    "program".into(),
                    json!(service.get("proc").and_then(Plist::text)),
                );
                entries.push(Value::Object(entry));
            }
            for (key, record) in [
                ("exceptions", "exception"),
                ("applications", "application"),
                ("explicitauths", "explicit_auth"),
            ] {
                for one in read.get(key).map(Plist::list).unwrap_or_default() {
                    let program = ["path", "bundleid", "id"]
                        .iter()
                        .find_map(|k| one.get(k).and_then(Plist::text));
                    let mut entry = Self::entry(source, record);
                    entry.insert("program".into(), json!(program));
                    entry.insert(
                        "state".into(),
                        json!(one.get("state").and_then(Plist::integer)),
                    );
                    entry.insert("details".into(), one.to_json());
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text, texts};

    // The public key of a pair made for this test and thrown away.
    const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn linuxs_ways_of_finding_names_are_read() {
        let read = |path: &str, text: &str| {
            let entries = DnsConfig
                .parse(&[SourceFile::from_bytes(path, text.as_bytes().to_vec())])
                .unwrap();
            crate::assert_declared_fields("dns_config", DnsConfig.fields(), &entries);
            entries
                .iter()
                .map(|e| json!([e["record"], e["line"], e["keyword"], e["values"]]))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            read(
                "/etc/nsswitch.conf",
                "# made up\nhosts:  files [NOTFOUND=return] dns # last\n"
            ),
            [json!([
                "lookup",
                2,
                "hosts",
                ["files", "[NOTFOUND=return]", "dns"]
            ])]
        );
        assert_eq!(
            read(
                "/etc/systemd/resolved.conf.d/a.conf",
                "[Resolve]\n; no\nDNS=192.0.2.1 192.0.2.2#dns.example\n"
            ),
            [json!([
                "setting",
                3,
                "DNS",
                ["192.0.2.1", "192.0.2.2#dns.example"]
            ])]
        );
        assert_eq!(
            read(
                "/etc/dnsmasq.d/a.conf",
                "no-resolv\naddress=/bank.example/192.0.2.66\n"
            ),
            [
                json!(["setting", 1, "no-resolv", []]),
                json!(["setting", 2, "address", ["/bank.example/192.0.2.66"]])
            ]
        );
        assert_eq!(
            read("/etc/host.conf", "multi on\n"),
            [json!(["setting", 1, "multi", ["on"]])]
        );
        assert_eq!(
            read("/etc/resolv.conf", "; no\nnameserver 192.0.2.1\n"),
            [json!(["resolver", 2, "nameserver", ["192.0.2.1"]])]
        );
    }

    #[test]
    fn base64_goes_there_and_back() {
        for bytes in [
            &b""[..],
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            &[0xff, 0, 0x7f, 0x80, 1],
        ] {
            assert_eq!(from_base64(&to_base64(bytes)).unwrap(), bytes);
        }
        assert_eq!(to_base64(b"any carnal pleas"), "YW55IGNhcm5hbCBwbGVhcw");
        assert_eq!(
            from_base64("YW55IGNhcm5hbCBwbGVhcw==").unwrap(),
            b"any carnal pleas"
        );
        assert_eq!(from_base64("not base64!"), None);
        let print = fingerprint(KEY).unwrap();
        assert!(print.starts_with("SHA256:") && print.len() == 7 + 43);
    }

    #[test]
    fn each_ssh_setting_is_an_entry_under_the_host_it_is_for() {
        let client = "# mine\nHost build\n  HostName 198.51.100.7\n  ProxyCommand=/usr/bin/nc -X connect %h %p\n\nHost *\n  ForwardAgent no\n";
        let server = "PermitRootLogin yes\nMatch User ada\n\tPasswordAuthentication no\n";
        let entries = SshConfig
            .parse(&[
                SourceFile::from_bytes("/Users/ada/.ssh/config", client.as_bytes().to_vec()),
                SourceFile::from_bytes(
                    "/etc/ssh/sshd_config.d/100-macos.conf",
                    server.as_bytes().to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("ssh_config", SshConfig.fields(), &entries);
        let seen: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e["line"].as_u64().unwrap(),
                    e["block"].as_str(),
                    e["keyword"].as_str().unwrap(),
                    e["value"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (2, None, "Host", "build"),
                (3, Some("Host build"), "HostName", "198.51.100.7"),
                (
                    4,
                    Some("Host build"),
                    "ProxyCommand",
                    "/usr/bin/nc -X connect %h %p"
                ),
                (6, None, "Host", "*"),
                (7, Some("Host *"), "ForwardAgent", "no"),
                (1, None, "PermitRootLogin", "yes"),
                (2, None, "Match", "User ada"),
                (3, Some("Match User ada"), "PasswordAuthentication", "no"),
            ]
        );
        assert_eq!(
            (&entries[0]["scope"], &entries[0]["username"]),
            (&json!("client"), &json!("ada"))
        );
        assert_eq!(entries[5]["scope"], "server");
    }

    #[test]
    fn a_key_that_may_sign_in_is_an_entry_with_what_it_is_held_to() {
        let text = format!(
            "# keys\nssh-ed25519 {KEY} ada@example.com\ncommand=\"/usr/bin/true now\",no-pty ssh-ed25519 {KEY} backup key\nnot a key at all\n"
        );
        let entries = AuthorizedKeys
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/.ssh/authorized_keys",
                text.into_bytes(),
            )])
            .unwrap();
        crate::assert_declared_fields("authorized_keys", AuthorizedKeys.fields(), &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(
            (&entries[0]["line"], &entries[0]["key_type"]),
            (&json!(2), &json!("ssh-ed25519"))
        );
        assert_eq!(
            (&entries[0]["key"], &entries[0]["comment"]),
            (&json!(KEY), &json!("ada@example.com"))
        );
        assert_eq!(entries[0]["options"], Value::Null);
        assert_eq!(entries[0]["fingerprint"], json!(fingerprint(KEY)));
        assert_eq!(
            entries[1]["options"],
            "command=\"/usr/bin/true now\",no-pty"
        );
        assert_eq!(entries[1]["comment"], "backup key");
        assert!(entries[2]["error"].is_string());
    }

    #[test]
    fn the_machines_own_keys_are_entries_with_their_fingerprints() {
        let entries = SshHostKeys
            .parse(&[
                SourceFile::from_bytes(
                    "/etc/ssh/ssh_host_ed25519_key.pub",
                    format!("ssh-ed25519 {KEY} root@lab\n").into_bytes(),
                ),
                SourceFile::from_bytes(
                    "/etc/ssh/ssh_host_ed25519_key-cert.pub",
                    format!("from=\"x\" ssh-ed25519-cert-v01@openssh.com {KEY}\n").into_bytes(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("ssh_host_keys", SshHostKeys.fields(), &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["key_type"], "ssh-ed25519");
        assert_eq!(entries[0]["comment"], "root@lab");
        assert_eq!(entries[0]["fingerprint"], json!(fingerprint(KEY)));
        assert_eq!(entries[1]["key_type"], "ssh-ed25519-cert-v01@openssh.com");
        assert!(entries[1]["error"]
            .as_str()
            .unwrap()
            .contains("before the kind"));
    }

    #[test]
    fn a_host_key_is_an_entry_whether_its_names_are_hashed_or_not() {
        let text = format!(
            "build.example.org,198.51.100.7 ssh-ed25519 {KEY}\n|1|c2FsdA==|aGFzaA== ssh-ed25519 {KEY} note\n@revoked old.example.org ssh-ed25519 {KEY}\nhalf line\n"
        );
        let entries = KnownHosts
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/.ssh/known_hosts",
                text.into_bytes(),
            )])
            .unwrap();
        crate::assert_declared_fields("known_hosts", KnownHosts.fields(), &entries);
        assert_eq!(
            entries[0]["hosts"],
            json!(["build.example.org", "198.51.100.7"])
        );
        assert_eq!(
            (&entries[0]["hashed"], &entries[0]["marker"]),
            (&json!(false), &Value::Null)
        );
        assert!(entries[0]["fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("SHA256:"));
        assert_eq!(
            (&entries[1]["hashed"], &entries[1]["comment"]),
            (&json!(true), &json!("note"))
        );
        assert_eq!(
            (&entries[2]["marker"], &entries[2]["hosts"]),
            (&json!("@revoked"), &json!(["old.example.org"]))
        );
        assert!(entries[3]["error"].is_string());
    }

    #[test]
    fn name_servers_are_read_from_the_resolver_files_and_from_each_service() {
        let services = binary(&dict(&[
            (
                "System",
                dict(&[
                    ("System", dict(&[("ComputerName", text("Ada's Mac"))])),
                    (
                        "Network",
                        dict(&[("HostNames", dict(&[("LocalHostName", text("Adas-Mac"))]))]),
                    ),
                ]),
            ),
            (
                "NetworkServices",
                dict(&[(
                    "0A1B2C3D-0000-0000-0000-000000000001",
                    dict(&[
                        ("UserDefinedName", text("Wi-Fi")),
                        (
                            "Interface",
                            dict(&[("DeviceName", text("en0")), ("Hardware", text("AirPort"))]),
                        ),
                        (
                            "IPv4",
                            dict(&[
                                ("ConfigMethod", text("Manual")),
                                ("Addresses", texts(&["192.0.2.5"])),
                                ("SubnetMasks", texts(&["255.255.255.0"])),
                                ("Router", text("192.0.2.1")),
                            ]),
                        ),
                        ("IPv6", dict(&[("ConfigMethod", text("Automatic"))])),
                        (
                            "DNS",
                            dict(&[
                                ("ServerAddresses", texts(&["198.51.100.53"])),
                                ("SearchDomains", texts(&["example.org"])),
                            ]),
                        ),
                        (
                            "Proxies",
                            dict(&[
                                ("HTTPEnable", Plist::Integer(1)),
                                ("HTTPProxy", text("proxy.example.org")),
                            ]),
                        ),
                    ]),
                )]),
            ),
        ]));
        let entries = DnsConfig
            .parse(&[
                SourceFile::from_bytes(
                    "/etc/resolv.conf",
                    b"# made by the system\nsearch example.org lan\nnameserver 192.0.2.1\n"
                        .to_vec(),
                ),
                SourceFile::from_bytes(
                    "/etc/resolver/corp.example",
                    b"nameserver 198.51.100.9\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    "/Library/Preferences/SystemConfiguration/preferences.plist",
                    services,
                ),
                SourceFile::from_bytes(
                    "/Library/Preferences/SystemConfiguration/preferences.plist",
                    b"x".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("dns_config", DnsConfig.fields(), &entries);
        assert_eq!(entries.len(), 7);
        assert_eq!(
            (&entries[0]["keyword"], &entries[0]["values"]),
            (&json!("search"), &json!(["example.org", "lan"]))
        );
        assert_eq!(
            (&entries[1]["line"], &entries[1]["resolver_domain"]),
            (&json!(3), &Value::Null)
        );
        assert_eq!(
            (&entries[2]["resolver_domain"], &entries[2]["values"]),
            (&json!("corp.example"), &json!(["198.51.100.9"]))
        );
        assert_eq!(
            (&entries[3]["record"], &entries[3]["values"]),
            (&json!("host"), &json!(["Ada's Mac"]))
        );
        assert_eq!(entries[4]["keyword"], "LocalHostName");
        let service = &entries[5];
        assert_eq!(
            (&service["record"], &service["service_name"]),
            (&json!("service"), &json!("Wi-Fi"))
        );
        assert_eq!(
            (&service["interface"], &service["ipv4_method"]),
            (&json!("en0"), &json!("Manual"))
        );
        assert_eq!(
            (&service["ipv4_addresses"], &service["router"]),
            (&json!(["192.0.2.5"]), &json!("192.0.2.1"))
        );
        assert_eq!(
            (&service["dns_servers"], &service["search_domains"]),
            (&json!(["198.51.100.53"]), &json!(["example.org"]))
        );
        assert_eq!(service["proxies"]["HTTPProxy"], "proxy.example.org");
        assert!(entries[6]["error"].is_string());
    }

    #[test]
    fn the_firewalls_switches_services_and_programs_are_entries_of_their_kind() {
        let alf = binary(&dict(&[
            ("globalstate", Plist::Integer(1)),
            ("stealthenabled", Plist::Integer(0)),
            ("version", text("1.6")),
            (
                "firewall",
                dict(&[(
                    "Remote Login - SSH",
                    dict(&[
                        ("proc", text("sshd-keygen-wrapper")),
                        ("state", Plist::Integer(0)),
                    ]),
                )]),
            ),
            (
                "exceptions",
                Plist::List(vec![dict(&[
                    ("path", text("/usr/libexec/example")),
                    ("state", Plist::Integer(3)),
                ])]),
            ),
            (
                "explicitauths",
                Plist::List(vec![dict(&[("id", text("org.python.python"))])]),
            ),
            ("applications", Plist::List(vec![])),
        ]));
        let pf = "#\n# Default rules\nscrub-anchor \"com.apple/*\"\n\nblock in quick from 203.0.113.0/24\n";
        let entries = MacFirewall
            .parse(&[
                SourceFile::from_bytes("/Library/Preferences/com.apple.alf.plist", alf),
                SourceFile::from_bytes("/etc/pf.conf", pf.as_bytes().to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("firewall_rules", MacFirewall.fields(), &entries);
        let seen: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e["record"].as_str().unwrap(),
                    e["rule_name"]
                        .as_str()
                        .or(e["program"].as_str())
                        .or(e["text"].as_str())
                        .unwrap(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("setting", "globalstate"),
                ("setting", "stealthenabled"),
                ("setting", "version"),
                ("service", "Remote Login - SSH"),
                ("exception", "/usr/libexec/example"),
                ("explicit_auth", "org.python.python"),
                ("pf_rule", "scrub-anchor \"com.apple/*\""),
                ("pf_rule", "block in quick from 203.0.113.0/24"),
            ]
        );
        assert_eq!(
            (&entries[0]["state"], &entries[2]["text"]),
            (&json!(1), &json!("1.6"))
        );
        assert_eq!(
            (&entries[3]["program"], &entries[3]["state"]),
            (&json!("sshd-keygen-wrapper"), &json!(0))
        );
        assert_eq!(
            (&entries[4]["state"], &entries[4]["details"]["path"]),
            (&json!(3), &json!("/usr/libexec/example"))
        );
        assert_eq!(entries[7]["line"], 5);
    }

    /// Reads this Mac's own files and prints counts: for looking by hand.
    #[test]
    #[ignore]
    fn real() {
        let read = |paths: &[&str]| -> Vec<SourceFile> {
            paths
                .iter()
                .filter_map(|path| Some(SourceFile::from_bytes(*path, std::fs::read(path).ok()?)))
                .collect()
        };
        let show = |name: &str, entries: Vec<Value>, by: &str| {
            let mut seen = std::collections::BTreeMap::new();
            for entry in &entries {
                *seen
                    .entry(entry[by].as_str().unwrap_or("-").to_string())
                    .or_insert(0) += 1;
            }
            let failed = entries.iter().filter(|e| !e["error"].is_null()).count();
            println!(
                "{name}: {} entries, {failed} with an error, {seen:?}",
                entries.len()
            );
        };
        let home = std::env::var("HOME").unwrap_or_default();
        let known = format!("{home}/.ssh/known_hosts");
        show(
            "ssh_config",
            SshConfig
                .parse(&read(&[
                    "/etc/ssh/sshd_config",
                    "/etc/ssh/ssh_config",
                    "/etc/ssh/sshd_config.d/100-macos.conf",
                    "/etc/ssh/ssh_config.d/100-macos.conf",
                ]))
                .unwrap(),
            "scope",
        );
        let hosts = KnownHosts.parse(&read(&[&known])).unwrap();
        // `FS_PRINTS` holds what `ssh-keygen -lf` printed for the same file.
        let theirs = std::env::var("FS_PRINTS").unwrap_or_default();
        let same = hosts
            .iter()
            .filter(|e| {
                e["fingerprint"]
                    .as_str()
                    .is_some_and(|f| theirs.contains(f))
            })
            .count();
        println!(
            "known_hosts: {same} of {} fingerprints are as ssh-keygen gives them",
            hosts.len()
        );
        show("known_hosts", hosts, "key_type");
        show(
            "dns_config",
            DnsConfig
                .parse(&read(&[
                    "/etc/resolv.conf",
                    "/Library/Preferences/SystemConfiguration/preferences.plist",
                ]))
                .unwrap(),
            "record",
        );
        show(
            "firewall_rules",
            MacFirewall
                .parse(&read(&[
                    "/usr/libexec/ApplicationFirewall/com.apple.alf.plist",
                    "/etc/pf.conf",
                    "/etc/pf.anchors/com.apple",
                ]))
                .unwrap(),
            "record",
        );
    }
}
