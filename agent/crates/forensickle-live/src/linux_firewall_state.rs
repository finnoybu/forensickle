//! `firewall_state`: the firewall rules loaded in the kernel now, as
//! against the saved files `firewall_rules` reads. An intruder who opens
//! a port, redirects traffic or hides a host with a rule made on the
//! command line leaves nothing in the saved files, and a rule saved but
//! never loaded (or flushed since) is not in force. Read as UAC and
//! Velociraptor do, by the system's own `nft list ruleset` and
//! `iptables-save`, with each rule's handle and counters.
//!
//! nftables holds the rules of firewalld, of nft's own files, and of
//! iptables where iptables runs on nf_tables (Debian 10 on, Ubuntu 20.10
//! on, RHEL 8 on). Where the kernel's older iptables tables are in use
//! (`/proc/net/ip_tables_names`), `iptables-save` and `ip6tables-save`
//! (their legacy forms) give those too. Where `nft` is not installed,
//! `iptables-save` gives what iptables made.
//!
//! One entry for each line, by `record`:
//!   `table`, `chain`, `set`, `map`, `flowtable`   a block of nftables,
//!                       with its `handle`
//!   `hook`              a base chain's `type ... hook ... priority ...;
//!                       policy ...;` line: `hook`, `priority`, `policy`
//!   `rule`              a rule, of nft (with its `handle`) or of
//!                       iptables: what it matches of `protocol`, `source`,
//!                       `destination`, `source_port`, `destination_port`,
//!                       `in_interface`, `out_interface`, `state`,
//!                       `comment`, and its `action` (`accept`, `drop`,
//!                       `jump X`, `dnat to ...`), `packets` and `bytes`
//!                       where it counts them
//!   `element`           a line inside a set, map or flowtable, or a
//!                       table's `flags`
//!   `iptables_chain`    a chain of an older iptables table, with
//!                       `policy` and its counters
//! `program` is the command read, `family` `ip`, `ip6`, `inet`, `arp`,
//! `bridge` or `netdev`, `line` and `text` as the command wrote them.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "record",
    "program",
    "family",
    "table",
    "chain",
    "handle",
    "hook",
    "priority",
    "policy",
    "action",
    "protocol",
    "source",
    "destination",
    "source_port",
    "destination_port",
    "in_interface",
    "out_interface",
    "state",
    "comment",
    "packets",
    "bytes",
    "line",
    "text",
];

/// Words, with quotes keeping spaces in one.
fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for c in text.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// `nft -a` writes `# handle N` (and `progname X`) at the end of a line;
/// the text without it, and the handle.
fn without_handle(line: &str) -> (String, Option<u64>) {
    match line.rfind(" # handle ") {
        Some(at) => {
            let handle = line[at + 10..]
                .split_whitespace()
                .next()
                .and_then(|h| h.parse().ok());
            (line[..at].trim_end().to_string(), handle)
        }
        None => (line.to_string(), None),
    }
}

const VERDICTS: &[&str] = &[
    "accept",
    "drop",
    "reject",
    "return",
    "jump",
    "goto",
    "queue",
    "continue",
    "masquerade",
    "dnat",
    "snat",
    "redirect",
    "notrack",
    "log",
];

/// What an nft rule matches and does.
fn nft_rule(said: &str, entry: &mut Map<String, Value>) {
    let parts = words(said);
    let mut at = 0;
    let mut action: Option<usize> = None;
    while at < parts.len() {
        let word = parts[at].as_str();
        let next = parts.get(at + 1).cloned();
        let negated = next.as_deref() == Some("!=");
        let value = if negated {
            parts.get(at + 2).map(|v| format!("!{v}"))
        } else {
            next.clone()
        };
        let skip = if negated { 3 } else { 2 };
        match word {
            "saddr" => {
                entry.insert("source".into(), json!(value));
                at += skip;
            }
            "daddr" => {
                entry.insert("destination".into(), json!(value));
                at += skip;
            }
            "sport" | "dport" => {
                let field = if word == "sport" {
                    "source_port"
                } else {
                    "destination_port"
                };
                entry.insert(field.into(), json!(value));
                if let Some(protocol) = at.checked_sub(1).and_then(|i| parts.get(i)) {
                    if ["tcp", "udp", "sctp", "dccp", "udplite"].contains(&protocol.as_str()) {
                        entry.insert("protocol".into(), json!(protocol));
                    }
                }
                at += skip;
            }
            "l4proto" | "protocol" | "nexthdr" => {
                entry.insert("protocol".into(), json!(value));
                at += skip;
            }
            "iifname" | "iif" => {
                entry.insert("in_interface".into(), json!(value));
                at += skip;
            }
            "oifname" | "oif" => {
                entry.insert("out_interface".into(), json!(value));
                at += skip;
            }
            "state" if at > 0 && parts[at - 1] == "ct" => {
                entry.insert("state".into(), json!(value));
                at += skip;
            }
            "comment" => {
                entry.insert("comment".into(), json!(next));
                at += 2;
            }
            "counter" => {
                if parts.get(at + 1).map(String::as_str) == Some("packets") {
                    let number = |i: usize| parts.get(i).and_then(|n| n.parse::<u64>().ok());
                    entry.insert("packets".into(), json!(number(at + 2)));
                    entry.insert("bytes".into(), json!(number(at + 4)));
                    at += 5;
                } else {
                    at += 1;
                }
            }
            word if VERDICTS.contains(&word) => {
                // The last verdict is what the rule does; `log` only if
                // nothing else follows it.
                if word != "log" || action.is_none() {
                    action = Some(at);
                }
                at += 1;
            }
            _ => at += 1,
        }
    }
    if let Some(start) = action {
        let rest: Vec<&str> = parts[start..]
            .iter()
            .map(String::as_str)
            .take_while(|w| *w != "comment")
            .collect();
        entry.insert("action".into(), json!(rest.join(" ")));
    }
}

/// The entries of what `nft -a list ruleset` wrote.
fn nft_entries(text: &str) -> Vec<Value> {
    let mut handles: HashMap<usize, u64> = HashMap::new();
    let mut clean = String::new();
    for (index, line) in text.lines().enumerate() {
        let (line, handle) = without_handle(line);
        if let Some(handle) = handle {
            handles.insert(index + 1, handle);
        }
        clean.push_str(&line);
        clean.push('\n');
    }
    let mut out = Vec::new();
    for value in forensickle_parsers::firewall_loaded(true, &clean, FIELDS) {
        let Value::Object(mut entry) = value else {
            continue;
        };
        let said = entry["text"].as_str().unwrap_or("").to_string();
        let line = entry["line"].as_u64().unwrap_or(0) as usize;
        entry.insert("program".into(), json!("nft"));
        entry.insert("handle".into(), json!(handles.get(&line)));
        let table = entry["table"].as_str().map(str::to_string);
        entry.insert(
            "family".into(),
            json!(table.as_deref().and_then(|t| t.split_whitespace().next())),
        );
        let chain = entry["chain"].as_str().map(str::to_string);
        let block = chain
            .as_deref()
            .and_then(|c| c.split_whitespace().next())
            .unwrap_or("");
        let header = said.strip_suffix('{').map(str::trim);
        let record = match header {
            Some(h) if h.starts_with("table ") => "table",
            Some(h) => match h.split_whitespace().next() {
                Some("chain") => "chain",
                Some("set") => "set",
                Some("map") => "map",
                Some("flowtable") => "flowtable",
                _ => "element",
            },
            None if block == "chain" && said.starts_with("type ") => "hook",
            None if block == "chain" => "rule",
            None => "element",
        };
        entry.insert("record".into(), json!(record));
        if block == "chain" {
            entry.insert(
                "chain".into(),
                json!(chain
                    .as_deref()
                    .map(|c| c.trim_start_matches("chain ").trim())),
            );
        }
        if record == "hook" {
            for part in said.split(';') {
                let part = part.trim();
                if let Some(rest) = part.strip_prefix("type ") {
                    if let Some((_, after)) = rest.split_once(" hook ") {
                        let (hook, priority) =
                            after.split_once(" priority ").unwrap_or((after, ""));
                        entry.insert("hook".into(), json!(hook.split_whitespace().next()));
                        entry.insert(
                            "priority".into(),
                            json!((!priority.is_empty()).then(|| priority.trim())),
                        );
                    }
                }
            }
        }
        if record == "rule" {
            nft_rule(&said, &mut entry);
        }
        out.push(Value::Object(entry));
    }
    out
}

/// `[packets:bytes]`, at the start of a rule or the end of a chain line.
fn counters(text: &str) -> Option<(u64, u64)> {
    let start = text.find('[')?;
    let end = text[start..].find(']')? + start;
    let (packets, bytes) = text[start + 1..end].split_once(':')?;
    Some((packets.parse().ok()?, bytes.parse().ok()?))
}

/// The entries of what `iptables-save -c` wrote.
fn iptables_entries(text: &str, program: &str, family: &str) -> Vec<Value> {
    forensickle_parsers::firewall_loaded(false, text, FIELDS)
        .into_iter()
        .filter_map(|value| {
            let Value::Object(mut entry) = value else {
                return None;
            };
            let said = entry["text"].as_str().unwrap_or("").to_string();
            if entry["record"] == "chain" {
                entry.insert("record".into(), json!("iptables_chain"));
            }
            entry.insert("program".into(), json!(program));
            entry.insert("family".into(), json!(family));
            if let Some((packets, bytes)) = counters(&said) {
                entry.insert("packets".into(), json!(packets));
                entry.insert("bytes".into(), json!(bytes));
            }
            Some(Value::Object(entry))
        })
        .collect()
}

fn installed(names: &[&str]) -> Option<String> {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .iter()
        .flat_map(|dir| names.iter().map(move |name| format!("{dir}/{name}")))
        .find(|path| std::path::Path::new(path).is_file())
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let answer = std::process::Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|why| format!("{program} could not be run: {why}"))?;
    if !answer.status.success() {
        return Err(format!(
            "{program} {} ended with {}: {}",
            args.join(" "),
            answer.status,
            String::from_utf8_lossy(&answer.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&answer.stdout).into_owned())
}

fn collect_all() -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    let nft = installed(&["nft"]);
    if let Some(nft) = &nft {
        match run(nft, &["-a", "list", "ruleset"]) {
            Ok(text) => out.extend(nft_entries(&text)),
            Err(why) => errors.push(why),
        }
    }
    for (names_file, family, legacy, plain) in [
        (
            "/proc/net/ip_tables_names",
            "ip",
            "iptables-legacy-save",
            "iptables-save",
        ),
        (
            "/proc/net/ip6_tables_names",
            "ip6",
            "ip6tables-legacy-save",
            "ip6tables-save",
        ),
    ] {
        let legacy_in_use = std::fs::read_to_string(names_file)
            .map(|t| !t.trim().is_empty())
            .unwrap_or(false);
        let program = if legacy_in_use {
            // The legacy form, or the plain one where it is the legacy
            // one (it says `(nf_tables)` where it is not).
            installed(&[legacy]).or_else(|| {
                installed(&[plain]).filter(|p| {
                    run(p, &["--version"])
                        .map(|v| !v.contains("nf_tables"))
                        .unwrap_or(true)
                })
            })
        } else if nft.is_none() {
            installed(&[plain])
        } else {
            None
        };
        if let Some(program) = program {
            let name = program.rsplit('/').next().unwrap_or(&program).to_string();
            match run(&program, &["-c"]) {
                Ok(text) => out.extend(iptables_entries(&text, &name, family)),
                Err(why) => errors.push(why),
            }
        }
    }
    if out.is_empty() && !errors.is_empty() {
        return Err(errors.join("; "));
    }
    if out.is_empty() && nft.is_none() && installed(&["iptables-save"]).is_none() {
        return Err("neither nft nor iptables-save is installed".into());
    }
    Ok(out)
}

pub struct FirewallState;

impl LiveCollector for FirewallState {
    fn artifact_id(&self) -> &'static str {
        "firewall_state"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        if cfg!(target_os = "linux") {
            collect_all().map_err(LiveError::Failed)
        } else {
            Err(LiveError::Failed(
                "the kernel's firewall here is Linux's".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULESET: &str = "# Warning: table ip filter is managed by iptables-nft, do not touch!
table ip filter { # handle 1
\tchain INPUT { # handle 2
\t\ttype filter hook input priority filter; policy drop;
\t\tiifname \"eth0\" ip saddr != 192.0.2.0/24 tcp dport 22 ct state new counter packets 7 bytes 420 accept comment \"lab ssh\" # handle 3
\t\tcounter packets 32773 bytes 253203230 jump LIBVIRT_INP # handle 4
\t}
}
table inet firewalld { # handle 3 progname firewalld
\tflags owner,persist

\tset blocked { # handle 9
\t\ttype ipv4_addr
\t\telements = { 198.51.100.7 }
\t}

\tchain nat_PREROUTING { # handle 149
\t\ttype nat hook prerouting priority dstnat + 10; policy accept;
\t\tmeta l4proto tcp ip daddr 192.0.2.1 dnat to 192.0.2.9:8080 # handle 150
\t}
}
";

    #[test]
    fn an_nft_ruleset() {
        let entries = nft_entries(RULESET);
        let records: Vec<&str> = entries
            .iter()
            .map(|e| e["record"].as_str().unwrap())
            .collect();
        assert_eq!(
            records,
            [
                "table", "chain", "hook", "rule", "rule", "table", "element", "set", "element",
                "element", "chain", "hook", "rule"
            ]
        );
        assert_eq!(entries[0]["handle"], 1);
        assert_eq!(entries[0]["family"], "ip");
        assert_eq!(entries[1]["chain"], "INPUT");
        assert_eq!(entries[2]["hook"], "input");
        assert_eq!(entries[2]["priority"], "filter");
        assert_eq!(entries[2]["policy"], "drop");
        let ssh = &entries[3];
        assert_eq!(ssh["handle"], 3);
        assert_eq!(ssh["chain"], "INPUT");
        assert_eq!(ssh["in_interface"], "eth0");
        assert_eq!(ssh["source"], "!192.0.2.0/24");
        assert_eq!(ssh["protocol"], "tcp");
        assert_eq!(ssh["destination_port"], "22");
        assert_eq!(ssh["state"], "new");
        assert_eq!(ssh["packets"], 7);
        assert_eq!(ssh["bytes"], 420);
        assert_eq!(ssh["action"], "accept");
        assert_eq!(ssh["comment"], "lab ssh");
        assert_eq!(entries[4]["action"], "jump LIBVIRT_INP");
        assert_eq!(entries[5]["handle"], 3);
        assert_eq!(entries[5]["family"], "inet");
        assert_eq!(entries[7]["handle"], 9);
        assert_eq!(entries[11]["priority"], "dstnat + 10");
        let nat = &entries[12];
        assert_eq!(nat["protocol"], "tcp");
        assert_eq!(nat["destination"], "192.0.2.1");
        assert_eq!(nat["action"], "dnat to 192.0.2.9:8080");
        for entry in &entries {
            assert_eq!(entry.as_object().unwrap().len(), FIELDS.len());
        }
    }

    #[test]
    fn a_legacy_iptables_table() {
        let text = "# Generated by iptables-save v1.4.21 on Thu Dec 24 03:52:46 2026
*filter
:INPUT ACCEPT [120:9000]
:IN_public - [0:0]
[5:300] -A INPUT -s 192.0.2.7/32 -p tcp -m tcp --dport 4444 -j ACCEPT
COMMIT
";
        let entries = iptables_entries(text, "iptables-save", "ip");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["record"], "iptables_chain");
        assert_eq!(entries[0]["policy"], "ACCEPT");
        assert_eq!(entries[0]["packets"], 120);
        assert_eq!(entries[2]["record"], "rule");
        assert_eq!(entries[2]["table"], "filter");
        assert_eq!(entries[2]["chain"], "INPUT");
        assert_eq!(entries[2]["destination_port"], "4444");
        assert_eq!(entries[2]["action"], "ACCEPT");
        assert_eq!(entries[2]["bytes"], 300);
        assert_eq!(entries[2]["family"], "ip");
    }
}
