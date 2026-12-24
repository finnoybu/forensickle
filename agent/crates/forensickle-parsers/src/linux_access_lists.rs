//! `access_lists`: the files that say who is let in, or kept out, by
//! name: TCP wrappers' `hosts.allow` and `hosts.deny`, the hosts and users
//! `rsh` and `rlogin` let in without a password (`hosts.equiv`,
//! `.rhosts`, `.shosts`), who may use cron and at, pam_access's
//! `access.conf`, the Kerberos principals a user's `.k5login` lets sign in
//! as them, and the netgroups such files can name.
//!
//! Each is a place an intruder can leave a way back in that needs no
//! password and no key: a `+ +` line in a `.rhosts`, a principal of
//! theirs in root's `.k5login`, or a `spawn` or `twist` option in
//! `hosts.allow`, which runs a command each time someone connects.
//!
//! One entry for each line that says something:
//!   program       `tcp_wrappers`, `rsh`, `cron`, `at`, `pam_access`,
//!                 `kerberos` or `netgroup`
//!   list          `allow`, `deny`, or `trusted` (rsh's and Kerberos's
//!                 lists of who is let in as is)
//!   permission    `+` or `-`, where the line sets one (access.conf,
//!                 rsh's `-host`)
//!   who           the users, hosts, groups or principals the line names,
//!                 as written
//!   services      the services or daemons it applies to (TCP wrappers,
//!                 the origins of access.conf), or a netgroup's name
//!   options       TCP wrappers' options, as written
//!   concern       a line that lets anyone in (`+` in an rsh list, `ALL`
//!                 in access.conf's `+` lines from anywhere), or an option
//!                 that runs a command on each connection
//!   line          the line it starts on

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, failed, file_name, text_of};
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
    "list",
    "permission",
    "who",
    "services",
    "options",
    "concern",
    "line",
    "error",
];

pub struct AccessLists;

/// Lines with comments taken off and `\` continuations joined, each with
/// the number of the line it starts on.
fn lines(text: &str, continued: bool) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut held: Option<(usize, String)> = None;
    for (index, raw) in text.lines().enumerate() {
        let mut line = raw.split('#').next().unwrap_or("").to_string();
        if raw.trim_start().starts_with('#') {
            line.clear();
        }
        let joins = continued && line.trim_end().ends_with('\\');
        if joins {
            let trimmed = line.trim_end();
            line = trimmed[..trimmed.len() - 1].to_string();
        }
        let (start, mut text) = held.take().unwrap_or((index + 1, String::new()));
        text.push_str(&line);
        if joins {
            text.push(' ');
            held = Some((start, text));
        } else if !text.trim().is_empty() {
            out.push((start, text.trim().to_string()));
        }
    }
    if let Some((start, text)) = held {
        if !text.trim().is_empty() {
            out.push((start, text.trim().to_string()));
        }
    }
    out
}

/// Split at `:` not escaped with `\`.
fn colons(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&':') => {
                out.last_mut().unwrap().push(':');
                chars.next();
            }
            ':' => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out.into_iter()
        .map(|part| part.trim().to_string())
        .collect()
}

fn tcp_wrappers(text: &str, list: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    for (line, said) in lines(text, true) {
        let parts = colons(&said);
        let mut entry = Map::new();
        entry.insert("program".into(), json!("tcp_wrappers"));
        entry.insert("list".into(), json!(list));
        entry.insert("services".into(), json!(parts.first()));
        entry.insert("who".into(), json!(parts.get(1)));
        let options = (parts.len() > 2).then(|| parts[2..].join(" : "));
        let mut concern: Vec<String> = Vec::new();
        for option in parts.iter().skip(2) {
            let word = option.split_whitespace().next().unwrap_or("");
            if word == "spawn" || word == "twist" {
                concern.push("runs a command on each connection".to_string());
                let command = option[word.len()..].trim();
                if let Some(more) = crate::linux_concern::command_concern(command) {
                    concern.push(more);
                }
            }
        }
        entry.insert("options".into(), json!(options));
        entry.insert(
            "concern".into(),
            json!((!concern.is_empty()).then(|| concern.join("; "))),
        );
        entry.insert("line".into(), json!(line));
        row(entry);
    }
}

fn rsh(text: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    for (line, said) in lines(text, false) {
        let mut words = said.split_whitespace();
        let host = words.next().unwrap_or("");
        let user = words.next();
        let permission = if host.starts_with('-') { "-" } else { "+" };
        let anyone_host = host == "+";
        let anyone_user = user == Some("+");
        let concern = match (anyone_host, anyone_user) {
            (true, true) => Some("lets any user from any host in without a password"),
            (true, false) => Some("lets the users named in from any host without a password"),
            (false, true) => Some("lets any user of the host in without a password"),
            _ => None,
        };
        let mut entry = Map::new();
        entry.insert("program".into(), json!("rsh"));
        entry.insert("list".into(), json!("trusted"));
        entry.insert("permission".into(), json!(permission));
        let who = match user {
            Some(user) => format!("{host} {user}"),
            None => host.to_string(),
        };
        entry.insert("who".into(), json!(who));
        entry.insert("concern".into(), json!(concern));
        entry.insert("line".into(), json!(line));
        row(entry);
    }
}

fn names(text: &str, program: &str, list: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    for (line, said) in lines(text, false) {
        let mut entry = Map::new();
        entry.insert("program".into(), json!(program));
        entry.insert("list".into(), json!(list));
        entry.insert("who".into(), json!(said));
        entry.insert("line".into(), json!(line));
        row(entry);
    }
}

fn pam_access(text: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    for (line, said) in lines(text, false) {
        let parts: Vec<&str> = said.splitn(3, ':').map(str::trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let permission = parts[0];
        let open = permission == "+"
            && parts[1].split_whitespace().any(|w| w == "ALL")
            && parts[2].split_whitespace().any(|w| w == "ALL");
        let mut entry = Map::new();
        entry.insert("program".into(), json!("pam_access"));
        entry.insert(
            "list".into(),
            json!(if permission == "+" { "allow" } else { "deny" }),
        );
        entry.insert("permission".into(), json!(permission));
        entry.insert("who".into(), json!(parts[1]));
        entry.insert("services".into(), json!(parts[2]));
        entry.insert(
            "concern".into(),
            json!(open.then_some("lets every user in from anywhere")),
        );
        entry.insert("line".into(), json!(line));
        row(entry);
    }
}

fn netgroup(text: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    for (line, said) in lines(text, true) {
        let (group, members) = said
            .split_once(char::is_whitespace)
            .map(|(g, m)| (g, m.trim()))
            .unwrap_or((said.as_str(), ""));
        let mut entry = Map::new();
        entry.insert("program".into(), json!("netgroup"));
        entry.insert("list".into(), json!("trusted"));
        entry.insert("services".into(), json!(group));
        entry.insert("who".into(), json!(members));
        entry.insert("line".into(), json!(line));
        row(entry);
    }
}

impl Parser for AccessLists {
    fn artifact_id(&self) -> &'static str {
        "access_lists"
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
            match file_name(path) {
                "hosts.allow" => tcp_wrappers(&text, "allow", &mut row),
                "hosts.deny" => tcp_wrappers(&text, "deny", &mut row),
                "hosts.equiv" | "shosts.equiv" | ".rhosts" | ".shosts" => rsh(&text, &mut row),
                "cron.allow" => names(&text, "cron", "allow", &mut row),
                "cron.deny" => names(&text, "cron", "deny", &mut row),
                "at.allow" => names(&text, "at", "allow", &mut row),
                "at.deny" => names(&text, "at", "deny", &mut row),
                ".k5login" => names(&text, "kerberos", "trusted", &mut row),
                "netgroup" => netgroup(&text, &mut row),
                _ if path.starts_with("/etc/security/access") => pam_access(&text, &mut row),
                _ => {}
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
        let entries = AccessLists.parse(&[source]).unwrap();
        assert_declared_fields("access_lists", FIELDS, &entries);
        entries
    }

    #[test]
    fn tcp_wrappers_with_a_command_on_connection() {
        let entries = read(
            "/etc/hosts.allow",
            "# allow\nsshd: 192.0.2.0/255.255.255.0\nin.telnetd : ALL : \\\n  spawn (/dev/shm/.k %a) &\nvsftpd: .example.invalid\\: : twist /bin/echo no\n",
        );
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["services"], "sshd");
        assert_eq!(entries[0]["who"], "192.0.2.0/255.255.255.0");
        assert_eq!(entries[0]["concern"], Value::Null);
        assert_eq!(entries[1]["line"], 3);
        assert_eq!(entries[1]["options"], "spawn (/dev/shm/.k %a) &");
        assert_eq!(
            entries[1]["concern"],
            "runs a command on each connection; runs something from a folder anyone can write to"
        );
        assert_eq!(entries[2]["who"], ".example.invalid:");
        assert_eq!(entries[2]["list"], "allow");
    }

    #[test]
    fn rsh_lists_and_names() {
        let entries = read(
            "/home/ada/.rhosts",
            "+ +\nlab.example.invalid ada\n-bad.example.invalid\n",
        );
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[0]["concern"],
            "lets any user from any host in without a password"
        );
        assert_eq!(entries[1]["who"], "lab.example.invalid ada");
        assert_eq!(entries[1]["concern"], Value::Null);
        assert_eq!(entries[2]["permission"], "-");

        let cron = read("/etc/cron.allow", "root\nada\n");
        assert_eq!(cron.len(), 2);
        assert_eq!(cron[1]["program"], "cron");
        assert_eq!(cron[1]["who"], "ada");

        let k5 = read("/root/.k5login", "ada@EXAMPLE.INVALID\n");
        assert_eq!(k5[0]["program"], "kerberos");
        assert_eq!(k5[0]["list"], "trusted");
    }

    #[test]
    fn access_conf_and_netgroup() {
        let entries = read(
            "/etc/security/access.conf",
            "-:ALL EXCEPT root:tty1\n+ : ALL : ALL\n",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["list"], "deny");
        assert_eq!(entries[0]["who"], "ALL EXCEPT root");
        assert_eq!(entries[0]["services"], "tty1");
        assert_eq!(entries[1]["concern"], "lets every user in from anywhere");

        let groups = read("/etc/netgroup", "admins (lab1,ada,) (lab2,,)\n");
        assert_eq!(groups[0]["services"], "admins");
        assert_eq!(groups[0]["who"], "(lab1,ada,) (lab2,,)");
    }
}
