//! The firewall's saved rules and settings on Linux: iptables' saved rule
//! sets (`/etc/iptables/rules.v4`, Red Hat's `/etc/sysconfig/iptables`),
//! nftables' files, and ufw's, which keeps its rules as iptables rule
//! sets too. These are the rules the machine loads as it starts; what is
//! loaded at a given moment is the kernel's.
//!
//! `firewall_rules` on Linux, by `record` (with the fields of the file an
//! entry is from, `line`, `text` as written, and `error`):
//!   `chain`        a chain of an iptables rule set: `table`, `chain`, and
//!                  `policy`, what it does with what no rule covers
//!                  (`ACCEPT`, `DROP`; `-` for a chain of one's own)
//!   `rule`         an iptables rule (`-A`, `-I`): `table`, `chain`, and,
//!                  where it says them, `protocol`, `source`,
//!                  `destination`, `source_port`, `destination_port`,
//!                  `in_interface`, `out_interface`, `state` (the
//!                  connection states it is for), `comment`, and `action`
//!                  (what it jumps to: `ACCEPT`, `DROP`, a chain). A value
//!                  the rule negates begins with `!`
//!   `ufw_rule`     a rule as it was given to ufw, from the line ufw keeps
//!                  above the rules it made of it: `action` (`allow`,
//!                  `deny`, `reject`, `limit`, `route:allow`, ...),
//!                  `protocol`, `destination_port`, `destination`,
//!                  `source_port`, `source`, `direction` (`in`, `out`, or
//!                  with an interface, `in_eth0`), `comment` (decoded:
//!                  ufw writes it in hex), `rule_name` (the application
//!                  profile it names, where it does)
//!   `nft`          a line of an nftables file: `table` (its family and
//!                  name), `chain` (or the set or map it is in), and for
//!                  a chain's `type` line, `policy`
//!   `setting`      a setting of ufw (`ufw.conf`, `/etc/default/ufw`,
//!                  `sysctl.conf`) or firewalld (`firewalld.conf`): `rule_name` and `value`
//!   `application`  an application profile of ufw: `rule_name`, and the
//!                  ports it opens as `destination_port`
//!   `zone`         a zone of firewalld, or a policy between zones:
//!                  `chain` (its name), `comment` (what it calls itself)
//!                  and `policy`, what it does with what no rule of it
//!                  covers (`DROP`, `%%REJECT%%`, `ACCEPT`; empty for the
//!                  usual, which is to reject)
//!   `zone_rule`    one thing a zone or policy says: `chain` (the zone),
//!                  `rule_name` (the kind: `service`, `port`, `source`,
//!                  `interface`, `rule` for a rich rule, `masquerade`,
//!                  ...), `value` (a service's or interface's name), and
//!                  what it gives of `protocol`, `source`, `destination`,
//!                  `source_port`, `destination_port` and `action`.
//!                  One that names a service has `service_file`, the file
//!                  that says what the service is, and `service_ports`,
//!                  what that file covers: for each part the `service` (its
//!                  own name, or that of one it includes), and `port`,
//!                  `source_port` or `protocol`, the `helper` the kernel
//!                  follows it with, and `destination` where it is only
//!                  for some addresses. Both are empty where no file
//!                  collected says. An older copy of a zone is given with
//!                  what its services are now
//!   `definition`   one thing a service, set of addresses, ICMP type or
//!                  helper of one's own says, or a rule of `direct.xml`:
//!                  `chain` is the file's name
//!                  firewalld's files are its permanent settings. Those
//!                  it ships are in `/usr/lib/firewalld`, and a file of
//!                  the same name in `/etc/firewalld` is used in its
//!                  place. An older copy it keeps ends in `.old`. The
//!                  services it ships have no entries of their own: there
//!                  are over 200, and most are not in use
//!   `script_line`  a line of a script ufw runs as it starts or stops
//!                  (`before.init`, `after.init`)

use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
    "record",
    "table",
    "chain",
    "policy",
    "action",
    "protocol",
    "source",
    "destination",
    "source_port",
    "destination_port",
    "in_interface",
    "out_interface",
    "direction",
    "state",
    "comment",
    "rule_name",
    "value",
    "service_file",
    "service_ports",
    "line",
    "text",
    "error",
];

pub struct LinuxFirewall;

impl Parser for LinuxFirewall {
    fn artifact_id(&self) -> &'static str {
        "firewall_rules"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let services = Services::read(sources);
        for source in sources {
            let text = match text_of(source) {
                Ok(text) => text,
                Err(error) => {
                    let mut entry = begin(source, FIELDS);
                    entry.insert("error".into(), json!(error.to_string()));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            let path = source.original_path.as_str();
            let name = file_name(path);
            let entry = |record: &str, line: usize, said: &str| {
                let mut entry = begin(source, FIELDS);
                entry.insert("record".into(), json!(record));
                entry.insert("line".into(), json!(line));
                entry.insert("text".into(), json!(said));
                entry
            };
            if name.ends_with(".xml") || name.ends_with(".xml.old") {
                let read = if path.starts_with(SHIPPED) {
                    document(&text).map(|_| ())
                } else {
                    firewalld(name, &text, &services, &entry, &mut entries)
                };
                if let Err(why) = read {
                    let mut entry = begin(source, FIELDS);
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                }
            } else if path.contains("/applications.d/") {
                applications(&text, &entry, &mut entries);
            } else if name.ends_with(".init") {
                for (line, said) in said_lines(&text) {
                    entries.push(Value::Object(entry("script_line", line, &said)));
                }
            } else if name == "ufw.conf"
                || name == "sysctl.conf"
                || name.starts_with("firewalld.conf")
                || path.ends_with("/default/ufw")
            {
                for (line, said) in said_lines(&text) {
                    let mut found = entry("setting", line, &said);
                    if let Some((key, value)) = said.split_once('=') {
                        found.insert("rule_name".into(), json!(key.trim()));
                        found.insert("value".into(), json!(unquote(value.trim())));
                    }
                    entries.push(Value::Object(found));
                }
            } else if name.starts_with("nftables")
                || path.contains("/nftables")
                || name.ends_with(".nft")
            {
                nftables(&text, &entry, &mut entries);
            } else {
                iptables(&text, &entry, &mut entries);
            }
        }
        Ok(entries)
    }
}

type Begin<'a> = dyn Fn(&str, usize, &str) -> Map<String, Value> + 'a;

/// The rules as `iptables-save` or `nft list ruleset` writes those
/// loaded now, read as the saved files are, each entry holding only
/// `fields` (every one of them, empty where the line does not say it).
pub(crate) fn loaded(nft: bool, text: &str, fields: &[&str]) -> Vec<Value> {
    let entry = |record: &str, line: usize, said: &str| {
        let mut entry = Map::new();
        for field in fields {
            entry.insert((*field).to_string(), Value::Null);
        }
        entry.insert("record".into(), json!(record));
        entry.insert("line".into(), json!(line));
        entry.insert("text".into(), json!(said));
        entry
    };
    let mut entries = Vec::new();
    if nft {
        nftables(text, &entry, &mut entries);
    } else {
        iptables(text, &entry, &mut entries);
    }
    for entry in &mut entries {
        if let Value::Object(entry) = entry {
            entry.retain(|key, _| fields.contains(&key.as_str()));
        }
    }
    entries
}

/// Where firewalld ships what it knows of services, and where a file of
/// the same name is used in its place.
const SHIPPED: &str = "/usr/lib/firewalld/services/";
const OWN: &str = "/etc/firewalld/services/";

fn document(text: &str) -> Result<roxmltree::Document<'_>, String> {
    roxmltree::Document::parse(text).map_err(|why| format!("not read: {why}"))
}

/// The address or addresses a `destination` names.
fn both_kinds(part: roxmltree::Node<'_, '_>) -> Option<String> {
    let said: Vec<&str> = ["ipv4", "ipv6"]
        .iter()
        .filter_map(|key| part.attribute(*key))
        .collect();
    (!said.is_empty()).then(|| said.join(", "))
}

/// What firewalld's services are, by name.
#[derive(Default)]
struct Services(BTreeMap<String, Service>);

struct Service {
    path: String,
    covers: Vec<Map<String, Value>>,
    includes: Vec<String>,
}

impl Services {
    fn read(sources: &[SourceFile]) -> Self {
        let mut services = Self::default();
        // The machine's own last, so that they take the place of what is
        // shipped. One that is not XML is left out, as firewalld does.
        for folder in [SHIPPED, OWN] {
            for source in sources {
                let Some(name) = source
                    .original_path
                    .strip_prefix(folder)
                    .and_then(|name| name.strip_suffix(".xml"))
                else {
                    continue;
                };
                // A file that cannot be read has an entry that says so.
                let Ok(text) = text_of(source) else { continue };
                let Ok(document) = document(&text) else {
                    continue;
                };
                let service = Service::read(&source.original_path, name, document.root_element());
                services.0.insert(name.to_string(), service);
            }
        }
        services
    }

    /// The file a service is in, and what it and all it includes cover.
    fn covers(&self, name: &str) -> Option<(&str, Vec<Value>)> {
        let first = self.0.get(name)?;
        let mut seen = BTreeSet::from([name]);
        let mut waiting = VecDeque::from([first]);
        let mut covers = Vec::new();
        while let Some(service) = waiting.pop_front() {
            covers.extend(service.covers.iter().cloned().map(Value::Object));
            for name in &service.includes {
                if seen.insert(name) {
                    waiting.extend(self.0.get(name));
                }
            }
        }
        Some((&first.path, covers))
    }
}

impl Service {
    fn read(path: &str, name: &str, root: roxmltree::Node<'_, '_>) -> Self {
        let parts = || root.children().filter(roxmltree::Node::is_element);
        let destination = parts()
            .find(|part| part.has_tag_name("destination"))
            .and_then(both_kinds);
        let (mut covers, mut includes) = (Vec::new(), Vec::new());
        for part in parts() {
            let own = |key: &str| part.attribute(key).filter(|said| !said.is_empty());
            let mut cover = Map::new();
            let mut set = |field: &str, value: Option<&str>| {
                if let Some(value) = value {
                    cover.insert(field.into(), json!(value));
                }
            };
            match part.tag_name().name() {
                // With no port, all of the protocol.
                "port" => {
                    set("port", own("port"));
                    set("protocol", own("protocol"));
                }
                "source-port" => {
                    set("source_port", own("port"));
                    set("protocol", own("protocol"));
                }
                "protocol" => set("protocol", own("value")),
                // `module` is the older way to name a helper.
                "helper" | "module" => set("helper", own("name")),
                "include" => includes.extend(own("service").map(str::to_string)),
                _ => {}
            }
            if !cover.is_empty() {
                cover.insert("service".into(), json!(name));
                if let Some(destination) = &destination {
                    cover.insert("destination".into(), json!(destination));
                }
                covers.push(cover);
            }
        }
        Self {
            path: path.to_string(),
            covers,
            includes,
        }
    }
}

/// One of firewalld's files: a zone, a policy, or a definition.
fn firewalld(
    name: &str,
    text: &str,
    services: &Services,
    entry: &Begin<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let document = document(text)?;
    let root = document.root_element();
    let line =
        |node: roxmltree::Node<'_, '_>| document.text_pos_at(node.range().start).row as usize;
    let file = name.trim_end_matches(".old").trim_end_matches(".xml");
    let rules = matches!(root.tag_name().name(), "zone" | "policy");
    if rules {
        let said = root
            .children()
            .find(|node| node.has_tag_name("short"))
            .and_then(|node| node.text());
        let tag = text[root.range()].split('>').next().unwrap_or_default();
        let mut zone = entry("zone", line(root), &format!("{tag}>"));
        zone.insert("chain".into(), json!(file));
        zone.insert("policy".into(), json!(root.attribute("target")));
        zone.insert("comment".into(), json!(said));
        entries.push(Value::Object(zone));
    }
    for node in root.children().filter(roxmltree::Node::is_element) {
        let kind = node.tag_name().name();
        if matches!(kind, "short" | "description") {
            continue;
        }
        let record = if rules { "zone_rule" } else { "definition" };
        let mut found = entry(record, line(node), &text[node.range()]);
        found.insert("chain".into(), json!(file));
        found.insert("rule_name".into(), json!(kind));
        // A rich rule says what it does in the elements inside it; the
        // rest say it themselves.
        for part in node.descendants().filter(roxmltree::Node::is_element) {
            let place = |part: roxmltree::Node<'_, '_>| {
                let said = ["address", "mac", "ipset"]
                    .iter()
                    .find_map(|key| part.attribute(*key))?;
                let not = matches!(part.attribute("invert"), Some("True" | "true" | "yes"));
                Some(if not {
                    format!("!{said}")
                } else {
                    said.to_string()
                })
            };
            let mut set = |field: &str, value: Option<String>| {
                if let Some(value) = value {
                    found.insert(field.into(), json!(value));
                }
            };
            let own = |key: &str| part.attribute(key).map(str::to_string);
            match part.tag_name().name() {
                "source" => set("source", place(part)),
                "destination" => set("destination", place(part).or_else(|| both_kinds(part))),
                "port" | "forward-port" => {
                    set("destination_port", own("port"));
                    set("protocol", own("protocol"));
                    if let Some(to) = own("to-addr").or_else(|| own("to-port")) {
                        let port = own("to-addr").and(own("to-port"));
                        set(
                            "action",
                            Some(match port {
                                Some(port) => format!("forward to {to}:{port}"),
                                None => format!("forward to {to}"),
                            }),
                        );
                    }
                }
                "source-port" => {
                    set("source_port", own("port"));
                    set("protocol", own("protocol"));
                }
                "protocol" => set("protocol", own("value")),
                "accept" | "reject" | "drop" | "mark" => {
                    set("action", Some(part.tag_name().name().to_string()));
                }
                "service" | "interface" | "icmp-block" | "icmp-type" | "helper" | "module"
                | "ingress-zone" | "egress-zone" | "include" | "option" => {
                    set("value", own("name").or_else(|| own("service")));
                }
                // Text, as an address of a set or a rule given direct.
                "entry" | "passthrough" => set("value", part.text().map(str::to_string)),
                "chain" => set("value", own("chain")),
                _ => {}
            }
            if rules && part.has_tag_name("service") {
                if let Some((path, covers)) = part
                    .attribute("name")
                    .and_then(|name| services.covers(name))
                {
                    found.insert("service_file".into(), json!(path));
                    found.insert("service_ports".into(), json!(covers));
                }
            }
        }
        if root.has_tag_name("direct") && kind == "rule" {
            for (field, key) in [("table", "table"), ("value", "chain")] {
                if let Some(said) = node.attribute(key) {
                    found.insert(field.into(), json!(said));
                }
            }
        }
        entries.push(Value::Object(found));
    }
    Ok(())
}

/// Lines that say something, numbered from 1.
fn said_lines(text: &str) -> Vec<(usize, String)> {
    text.lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(number, line)| (number, line.to_string()))
        .collect()
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

/// Words as a shell would split them: quotes keep spaces in a word.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') => word.extend(chars.next()),
            (Some(_), c) => word.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, '\\') => {
                word.extend(chars.next());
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

/// A saved iptables rule set, as `iptables-save` writes it.
fn iptables(text: &str, entry: &Begin<'_>, entries: &mut Vec<Value>) {
    let mut table: Option<String> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let said = raw.trim();
        if let Some(tuple) = said.strip_prefix("### tuple ###") {
            entries.push(Value::Object(ufw_tuple(
                entry("ufw_rule", line, said),
                tuple,
            )));
            continue;
        }
        if said.is_empty() || said.starts_with('#') || said == "COMMIT" {
            continue;
        }
        if let Some(name) = said.strip_prefix('*') {
            table = Some(name.to_string());
            continue;
        }
        if let Some(rest) = said.strip_prefix(':') {
            let mut parts = rest.split_whitespace();
            let mut found = entry("chain", line, said);
            found.insert("table".into(), json!(table));
            found.insert("chain".into(), json!(parts.next()));
            found.insert("policy".into(), json!(parts.next()));
            entries.push(Value::Object(found));
            continue;
        }
        let mut found = entry("rule", line, said);
        found.insert("table".into(), json!(table));
        let parts = words(said);
        let mut at = 0;
        let mut negated = false;
        while at < parts.len() {
            let option = parts[at].as_str();
            if option == "!" {
                negated = true;
                at += 1;
                continue;
            }
            let value = parts.get(at + 1).cloned();
            let field = match option {
                "-A" | "--append" | "-I" | "--insert" => Some("chain"),
                "-p" | "--protocol" => Some("protocol"),
                "-s" | "--source" | "--src" => Some("source"),
                "-d" | "--destination" | "--dst" => Some("destination"),
                "--sport" | "--source-port" | "--sports" | "--source-ports" => Some("source_port"),
                "--dport" | "--destination-port" | "--dports" | "--destination-ports" => {
                    Some("destination_port")
                }
                "-i" | "--in-interface" => Some("in_interface"),
                "-o" | "--out-interface" => Some("out_interface"),
                "--ctstate" | "--state" => Some("state"),
                "--comment" => Some("comment"),
                "-j" | "--jump" | "-g" | "--goto" => Some("action"),
                _ => None,
            };
            match (field, value) {
                (Some(field), Some(value)) => {
                    let value = if negated { format!("!{value}") } else { value };
                    found.insert(field.into(), json!(value));
                    at += 2;
                }
                // Anything else is in `text`.
                _ => at += 1,
            }
            negated = false;
        }
        entries.push(Value::Object(found));
    }
}

/// `allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in`, and what may follow it:
/// `comment=<hex>`, and application profiles as `dapp_<name>` or
/// `sapp_<name>`.
fn ufw_tuple(mut found: Map<String, Value>, tuple: &str) -> Map<String, Value> {
    let parts: Vec<&str> = tuple.split_whitespace().collect();
    let fields = [
        "action",
        "protocol",
        "destination_port",
        "destination",
        "source_port",
        "source",
        "direction",
    ];
    for (field, value) in fields.iter().zip(&parts) {
        found.insert((*field).into(), json!(value));
    }
    let mut names = Vec::new();
    for extra in parts.iter().skip(fields.len()) {
        if let Some(hex) = extra.strip_prefix("comment=") {
            let bytes: Option<Vec<u8>> = (0..hex.len())
                .step_by(2)
                .map(|at| {
                    hex.get(at..at + 2)
                        .and_then(|b| u8::from_str_radix(b, 16).ok())
                })
                .collect();
            let comment = bytes
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_else(|| hex.to_string());
            found.insert("comment".into(), json!(comment));
        } else if let Some(app) = extra
            .strip_prefix("dapp_")
            .or_else(|| extra.strip_prefix("sapp_"))
        {
            // ufw writes a space in a profile's name as `%20`.
            names.push(app.replace("%20", " "));
        }
    }
    if !names.is_empty() {
        found.insert("rule_name".into(), json!(names.join(", ")));
    }
    found
}

/// An nftables file: each line, with the table and chain it is in.
fn nftables(text: &str, entry: &Begin<'_>, entries: &mut Vec<Value>) {
    // The blocks a line is in: `table inet filter`, `chain input`, ...
    let mut open: Vec<String> = Vec::new();
    for (line, said) in said_lines(text) {
        if said.starts_with('}') {
            open.pop();
            continue;
        }
        let mut found = entry("nft", line, &said);
        let table = open.iter().find(|b| b.starts_with("table ")).cloned();
        let inner = open
            .iter()
            .rev()
            .find(|b| !b.starts_with("table "))
            .cloned();
        let header = said.strip_suffix('{').map(str::trim);
        match header {
            Some(header) if header.starts_with("table ") => {
                found.insert(
                    "table".into(),
                    json!(header.trim_start_matches("table ").trim()),
                );
            }
            Some(header) => {
                found.insert("table".into(), json!(table_name(&table)));
                found.insert("chain".into(), json!(header));
            }
            None => {
                found.insert("table".into(), json!(table_name(&table)));
                found.insert("chain".into(), json!(inner));
                if said.starts_with("type ") {
                    let policy = said
                        .split(';')
                        .find_map(|part| part.trim().strip_prefix("policy "))
                        .map(|p| p.trim().to_string());
                    found.insert("policy".into(), json!(policy));
                }
            }
        }
        entries.push(Value::Object(found));
        if let Some(header) = header {
            open.push(header.to_string());
        }
    }
}

fn table_name(table: &Option<String>) -> Option<String> {
    table
        .as_deref()
        .map(|t| t.trim_start_matches("table ").trim().to_string())
}

/// ufw's application profiles: `[Name]` sections with `ports=`.
fn applications(text: &str, entry: &Begin<'_>, entries: &mut Vec<Value>) {
    let mut current: Option<Map<String, Value>> = None;
    for (line, said) in said_lines(text) {
        if said.starts_with('[') && said.ends_with(']') {
            entries.extend(current.take().map(Value::Object));
            let mut found = entry("application", line, &said);
            found.insert("rule_name".into(), json!(&said[1..said.len() - 1]));
            current = Some(found);
            continue;
        }
        if let (Some(found), Some((key, value))) = (current.as_mut(), said.split_once('=')) {
            match key.trim() {
                "ports" => {
                    found.insert("destination_port".into(), json!(value.trim()));
                }
                "description" => {
                    found.insert("comment".into(), json!(value.trim()));
                }
                _ => {}
            }
        }
    }
    entries.extend(current.take().map(Value::Object));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(path: &str, text: &str) -> SourceFile {
        SourceFile::from_bytes(path, text.as_bytes().to_vec())
    }

    #[test]
    fn iptables_and_ufw_rules_are_given_with_their_parts() {
        let user = "*filter\n:ufw-user-input - [0:0]\n\
            ### RULES ###\n\n\
            ### tuple ### allow tcp 22 0.0.0.0/0 any 192.0.2.0/24 in comment=61646d696e\n\
            -A ufw-user-input -p tcp --dport 22 -s 192.0.2.0/24 -j ACCEPT -m comment --comment 'dapp_OpenSSH'\n\
            ### tuple ### deny any any 0.0.0.0/0 any 0.0.0.0/0 in_eth0 dapp_Example%20App\n\
            -A ufw-user-input -i eth0 ! -s 10.0.0.0/8 -m conntrack --ctstate NEW -j DROP\n\
            COMMIT\n";
        let rules = "*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -m multiport --dports 80,443 -j DNAT --to-destination 10.0.0.2\nCOMMIT\n";
        let entries = LinuxFirewall
            .parse(&[
                source("/etc/ufw/user.rules", user),
                source("/etc/iptables/rules.v4", rules),
            ])
            .unwrap();
        crate::assert_declared_fields("firewall_rules", FIELDS, &entries);
        let records: Vec<&str> = entries
            .iter()
            .map(|e| e["record"].as_str().unwrap())
            .collect();
        assert_eq!(
            records,
            ["chain", "ufw_rule", "rule", "ufw_rule", "rule", "chain", "rule"]
        );
        assert_eq!(entries[0]["chain"], "ufw-user-input");
        assert_eq!(entries[0]["policy"], "-");
        assert_eq!(entries[0]["table"], "filter");
        let tuple = &entries[1];
        assert_eq!(tuple["action"], "allow");
        assert_eq!(tuple["destination_port"], "22");
        assert_eq!(tuple["source"], "192.0.2.0/24");
        assert_eq!(tuple["direction"], "in");
        assert_eq!(tuple["comment"], "admin");
        let rule = &entries[2];
        assert_eq!(rule["chain"], "ufw-user-input");
        assert_eq!(rule["protocol"], "tcp");
        assert_eq!(rule["destination_port"], "22");
        assert_eq!(rule["source"], "192.0.2.0/24");
        assert_eq!(rule["action"], "ACCEPT");
        assert_eq!(rule["comment"], "dapp_OpenSSH");
        assert_eq!(rule["line"], 6);
        assert_eq!(entries[3]["rule_name"], "Example App");
        assert_eq!(entries[3]["direction"], "in_eth0");
        assert_eq!(entries[4]["source"], "!10.0.0.0/8");
        assert_eq!(entries[4]["in_interface"], "eth0");
        assert_eq!(entries[4]["state"], "NEW");
        assert_eq!(entries[4]["action"], "DROP");
        assert_eq!(entries[5]["policy"], "ACCEPT");
        assert_eq!(entries[6]["table"], "nat");
        assert_eq!(entries[6]["destination_port"], "80,443");
        assert_eq!(entries[6]["action"], "DNAT");
    }

    #[test]
    fn nftables_ufw_settings_and_profiles_are_given() {
        let nft = "#!/usr/sbin/nft -f\nflush ruleset\ntable inet filter {\n\
            \tset blocked {\n\t\ttype ipv4_addr\n\t}\n\
            \tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\
            \t\ttcp dport 22 accept\n\t}\n}\n";
        let entries = LinuxFirewall
            .parse(&[
                source("/etc/nftables.conf", nft),
                source("/etc/ufw/ufw.conf", "# x\nENABLED=yes\nLOGLEVEL=low\n"),
                source("/etc/default/ufw", "DEFAULT_INPUT_POLICY=\"DROP\"\n"),
                source(
                    "/etc/ufw/applications.d/example",
                    "[Example]\ntitle=Example\ndescription=A server\nports=80,443/tcp\n",
                ),
                source("/etc/ufw/before.init", "#!/bin/sh\nset -e\n"),
            ])
            .unwrap();
        crate::assert_declared_fields("firewall_rules", FIELDS, &entries);
        let nft: Vec<&Value> = entries.iter().filter(|e| e["record"] == "nft").collect();
        assert_eq!(nft.len(), 7);
        assert_eq!(nft[0]["text"], "flush ruleset");
        assert_eq!(nft[1]["table"], "inet filter");
        assert_eq!(nft[2]["chain"], "set blocked");
        assert_eq!(nft[3]["chain"], "set blocked");
        assert_eq!(nft[4]["chain"], "chain input");
        assert_eq!(nft[5]["policy"], "drop");
        assert_eq!(nft[6]["table"], "inet filter");
        assert_eq!(nft[6]["chain"], "chain input");
        assert_eq!(nft[6]["text"], "tcp dport 22 accept");
        let settings: Vec<&Value> = entries
            .iter()
            .filter(|e| e["record"] == "setting")
            .collect();
        assert_eq!(settings.len(), 3);
        assert_eq!(settings[0]["rule_name"], "ENABLED");
        assert_eq!(settings[0]["value"], "yes");
        assert_eq!(settings[2]["value"], "DROP");
        let app = entries
            .iter()
            .find(|e| e["record"] == "application")
            .unwrap();
        assert_eq!(app["rule_name"], "Example");
        assert_eq!(app["destination_port"], "80,443/tcp");
        assert_eq!(app["comment"], "A server");
        let script: Vec<&Value> = entries
            .iter()
            .filter(|e| e["record"] == "script_line")
            .collect();
        assert_eq!(script.len(), 1);
        assert_eq!(script[0]["text"], "set -e");
    }

    #[test]
    fn firewallds_zones_give_what_each_lets_in() {
        let zone = r#"<?xml version="1.0" encoding="utf-8"?>
<zone target="DROP">
  <short>Work</short>
  <description>Made up.</description>
  <service name="ssh"/>
  <source address="192.0.2.0/24"/>
  <port port="8080" protocol="tcp"/>
  <rule family="ipv4">
    <source address="198.51.100.7" invert="True"/>
    <port port="53" protocol="udp"/>
    <accept/>
  </rule>
  <forward-port port="80" protocol="tcp" to-port="8080" to-addr="192.0.2.9"/>
</zone>
"#;
        let entries = LinuxFirewall
            .parse(&[
                SourceFile::from_bytes(
                    "/etc/firewalld/zones/work.xml.old",
                    zone.as_bytes().to_vec(),
                ),
                SourceFile::from_bytes(
                    "/etc/firewalld/firewalld.conf",
                    b"DefaultZone=work\n".to_vec(),
                ),
                SourceFile::from_bytes("/etc/firewalld/zones/bad.xml", b"<zone>".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("firewall_rules", FIELDS, &entries);
        assert_eq!(entries.len(), 8);
        assert_eq!(entries[0]["record"], "zone");
        assert_eq!(entries[0]["chain"], "work");
        assert_eq!(entries[0]["policy"], "DROP");
        assert_eq!(entries[0]["comment"], "Work");
        assert_eq!(entries[1]["rule_name"], "service");
        assert_eq!(entries[1]["value"], "ssh");
        assert_eq!(entries[1]["line"], 5);
        assert_eq!(entries[2]["source"], "192.0.2.0/24");
        assert_eq!(entries[3]["destination_port"], "8080");
        assert_eq!(entries[4]["source"], "!198.51.100.7");
        assert_eq!(entries[4]["protocol"], "udp");
        assert_eq!(entries[4]["action"], "accept");
        assert_eq!(entries[5]["action"], "forward to 192.0.2.9:8080");
        assert_eq!(entries[6]["record"], "setting");
        assert_eq!(entries[6]["rule_name"], "DefaultZone");
        assert!(entries[7]["error"].as_str().unwrap().contains("not read"));
    }

    #[test]
    fn a_zones_service_is_given_with_what_it_covers() {
        let file = |path: &str, text: &str| SourceFile::from_bytes(path, text.as_bytes().to_vec());
        let entries = LinuxFirewall
            .parse(&[
                file(
                    "/etc/firewalld/zones/work.xml",
                    r#"<zone><service name="share"/><service name="ssh"/><service name="gone"/><rule><service name="found"/><drop/></rule></zone>"#,
                ),
                // Two that include each other, and one that is not there.
                file(
                    "/usr/lib/firewalld/services/share.xml",
                    r#"<service><port port="445" protocol="tcp"/><include service="found"/><include service="gone"/></service>"#,
                ),
                file(
                    "/usr/lib/firewalld/services/found.xml",
                    r#"<service><destination ipv4="192.0.2.1" ipv6="2001:db8::1"/><source-port port="1900" protocol="udp"/><protocol value="esp"/><include service="share"/></service>"#,
                ),
                // One's own file is used in place of the one shipped.
                file(
                    "/etc/firewalld/services/ssh.xml",
                    r#"<service><port port="2222" protocol="tcp"/><helper name="ftp"/></service>"#,
                ),
                file(
                    "/usr/lib/firewalld/services/ssh.xml",
                    r#"<service><port port="22" protocol="tcp"/></service>"#,
                ),
                file("/usr/lib/firewalld/services/bad.xml", "<service>"),
            ])
            .unwrap();
        crate::assert_declared_fields("firewall_rules", FIELDS, &entries);
        // The zone, its four rules, the two parts of one's own service, and
        // the file that is not XML.
        assert_eq!(entries.len(), 8);
        let found = json!([
            {"service": "found", "source_port": "1900", "protocol": "udp",
             "destination": "192.0.2.1, 2001:db8::1"},
            {"service": "found", "protocol": "esp", "destination": "192.0.2.1, 2001:db8::1"},
        ]);
        let share = json!({"service": "share", "port": "445", "protocol": "tcp"});
        assert_eq!(
            entries[1]["service_file"],
            "/usr/lib/firewalld/services/share.xml"
        );
        assert_eq!(
            entries[1]["service_ports"],
            json!([share, found[0], found[1]])
        );
        assert_eq!(
            entries[2]["service_file"],
            "/etc/firewalld/services/ssh.xml"
        );
        assert_eq!(
            entries[2]["service_ports"],
            json!([
                {"service": "ssh", "port": "2222", "protocol": "tcp"},
                {"service": "ssh", "helper": "ftp"},
            ])
        );
        assert_eq!(entries[3]["value"], "gone");
        assert_eq!(entries[3]["service_ports"], Value::Null);
        assert_eq!(entries[4]["action"], "drop");
        assert_eq!(
            entries[4]["service_ports"],
            json!([found[0], found[1], share])
        );
        assert_eq!(entries[5]["record"], "definition");
        assert!(entries[7]["error"].as_str().unwrap().contains("not read"));
    }
}
