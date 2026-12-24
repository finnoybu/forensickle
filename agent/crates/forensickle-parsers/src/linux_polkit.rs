//! `polkit_rules`: who polkit lets do what without a password. Polkit
//! decides whether an unprivileged program may ask a privileged service
//! to act: install a package, mount a disk, manage a unit, change the
//! network. A rule that answers `yes` for a user or group lets them do
//! it with no password asked; one that answers `yes` for every action is
//! root by another door, and does not show in `sudoers`.
//!
//! Read from the JavaScript rules polkit 0.106 and later reads
//! (`/etc/polkit-1/rules.d`, `/usr/share/polkit-1/rules.d`,
//! `/usr/local/share/polkit-1/rules.d`), the `.pkla` files of the older
//! local authority, still used by Ubuntu up to 22.04 and Debian up to 11
//! (`/etc/polkit-1/localauthority`, `/var/lib/polkit-1/localauthority`),
//! and who it counts as administrators
//! (`/etc/polkit-1/localauthority.conf.d`).
//!
//! One entry for each rules file, each `.pkla` section, and each
//! administrators setting:
//!   form          `rules` (a JavaScript rules file), `pkla` (a section of
//!                 a .pkla file), or `admin` (who counts as an
//!                 administrator)
//!   section       a .pkla section's name
//!   identity      the users and groups a .pkla section or admin setting
//!                 names (`unix-group:sudo`)
//!   action        the actions it applies to; for a rules file, each
//!                 action id it names
//!   result_any, result_inactive, result_active
//!                 a .pkla section's answers, for any session, an
//!                 inactive one and the active one at the console
//!   grants        for a rules file, whether it ever answers `YES`
//!                 (without asking); for a .pkla section, whether any
//!                 answer is `yes`
//!   concern       an answer of yes for every action (`*`), or a rules
//!                 file that answers YES without naming an action
//!   text          a rules file whole
//!   sha256        a rules file's hash
//!   line          the line a .pkla section or admin setting starts on

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed};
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
    "form",
    "section",
    "identity",
    "action",
    "result_any",
    "result_inactive",
    "result_active",
    "grants",
    "concern",
    "text",
    "sha256",
    "line",
    "error",
];

pub struct PolkitRules;

/// Each action id a rules file compares with, in the order first named.
fn actions_named(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for marker in ["action.id", "action.id.indexOf(", "action.id.startsWith("] {
        let mut rest = text;
        while let Some(at) = rest.find(marker) {
            rest = &rest[at + marker.len()..];
            let tail = rest.trim_start_matches([' ', '=', '!', '(']);
            let Some(quote) = tail.chars().next().filter(|c| *c == '"' || *c == '\'') else {
                continue;
            };
            let body = &tail[1..];
            if let Some(end) = body.find(quote) {
                let id = body[..end].to_string();
                if !id.is_empty() && !out.contains(&id) {
                    out.push(id);
                }
            }
        }
    }
    out
}

fn rules(text: &str, bytes: &[u8]) -> Map<String, Value> {
    let mut entry = Map::new();
    let actions = actions_named(text);
    let grants = text.contains("polkit.Result.YES");
    let concern =
        (grants && actions.is_empty()).then_some("answers yes without asking, whatever the action");
    entry.insert("form".into(), json!("rules"));
    entry.insert(
        "action".into(),
        json!((!actions.is_empty()).then(|| actions.join(", "))),
    );
    entry.insert("grants".into(), json!(grants));
    entry.insert("concern".into(), json!(concern));
    entry.insert("text".into(), json!(text));
    entry.insert(
        "sha256".into(),
        json!(forensickle_core::hash::hex(&Sha256::digest(bytes))),
    );
    entry
}

/// A key file: `[section]` and `key=value` lines.
fn key_file(text: &str) -> Vec<(usize, String, Vec<(String, String)>)> {
    let mut out: Vec<(usize, String, Vec<(String, String)>)> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            out.push((index + 1, line[1..line.len() - 1].to_string(), Vec::new()));
            continue;
        }
        if let (Some(last), Some((key, value))) = (out.last_mut(), line.split_once('=')) {
            last.2
                .push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    out
}

fn pkla(text: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    for (line, section, pairs) in key_file(text) {
        let get = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        let answers = [get("ResultAny"), get("ResultInactive"), get("ResultActive")];
        let grants = answers.iter().flatten().any(|a| a == "yes");
        let action = get("Action");
        let every = action
            .as_deref()
            .is_some_and(|a| a.split(';').any(|one| one.trim() == "*"));
        let mut entry = Map::new();
        entry.insert("form".into(), json!("pkla"));
        entry.insert("section".into(), json!(section));
        entry.insert("identity".into(), json!(get("Identity")));
        entry.insert("action".into(), json!(action));
        entry.insert("result_any".into(), json!(answers[0]));
        entry.insert("result_inactive".into(), json!(answers[1]));
        entry.insert("result_active".into(), json!(answers[2]));
        entry.insert("grants".into(), json!(grants));
        entry.insert(
            "concern".into(),
            json!((grants && every).then_some("answers yes without asking, for every action")),
        );
        entry.insert("line".into(), json!(line));
        row(entry);
    }
}

fn admins(text: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    for (line, section, pairs) in key_file(text) {
        for (key, value) in pairs {
            if key != "AdminIdentities" {
                continue;
            }
            let mut entry = Map::new();
            entry.insert("form".into(), json!("admin"));
            entry.insert("section".into(), json!(section));
            entry.insert("identity".into(), json!(value));
            entry.insert("line".into(), json!(line));
            row(entry);
        }
    }
}

impl Parser for PolkitRules {
    fn artifact_id(&self) -> &'static str {
        "polkit_rules"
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
            let bytes = match bytes_of(source) {
                Ok(bytes) => bytes,
                Err(why) => {
                    entries.push(failed(source, FIELDS, why.to_string()));
                    continue;
                }
            };
            let text = String::from_utf8_lossy(&bytes);
            let mut row = |own: Map<String, Value>| {
                let mut entry = begin(source, FIELDS);
                entry.extend(own);
                entries.push(Value::Object(entry));
            };
            if path.ends_with(".rules") {
                row(rules(&text, &bytes));
            } else if path.ends_with(".pkla") {
                pkla(&text, &mut row);
            } else if path.contains("localauthority.conf.d") {
                admins(&text, &mut row);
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
        let entries = PolkitRules.parse(&[source]).unwrap();
        assert_declared_fields("polkit_rules", FIELDS, &entries);
        entries
    }

    #[test]
    fn javascript_rules() {
        let entries = read(
            "/etc/polkit-1/rules.d/49-lab.rules",
            "polkit.addRule(function(action, subject) {\n    if ((action.id == \"org.freedesktop.systemd1.manage-units\" ||\n         action.id.indexOf('org.freedesktop.packagekit.') == 0) &&\n        subject.isInGroup(\"lab\")) {\n        return polkit.Result.YES;\n    }\n});\n",
        );
        let rule = &entries[0];
        assert_eq!(rule["form"], "rules");
        assert_eq!(
            rule["action"],
            "org.freedesktop.systemd1.manage-units, org.freedesktop.packagekit."
        );
        assert_eq!(rule["grants"], true);
        assert_eq!(rule["concern"], Value::Null);
        assert_eq!(rule["sha256"].as_str().unwrap().len(), 64);

        let open = read(
            "/etc/polkit-1/rules.d/00-lab.rules",
            "polkit.addRule(function(action, subject) {\n  if (subject.user == \"ada\") return polkit.Result.YES;\n});\n",
        );
        assert_eq!(
            open[0]["concern"],
            "answers yes without asking, whatever the action"
        );
    }

    #[test]
    fn local_authority_files() {
        let entries = read(
            "/etc/polkit-1/localauthority/50-local.d/lab.pkla",
            "[Lab everything]\nIdentity=unix-user:ada\nAction=*\nResultAny=yes\nResultInactive=yes\nResultActive=yes\n\n[Lab mounts]\nIdentity=unix-group:lab\nAction=org.freedesktop.udisks2.filesystem-mount\nResultActive=yes\n",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["section"], "Lab everything");
        assert_eq!(entries[0]["identity"], "unix-user:ada");
        assert_eq!(
            entries[0]["concern"],
            "answers yes without asking, for every action"
        );
        assert_eq!(entries[1]["result_active"], "yes");
        assert_eq!(entries[1]["result_any"], Value::Null);
        assert_eq!(entries[1]["concern"], Value::Null);
        assert_eq!(entries[1]["line"], 8);

        let admin = read(
            "/etc/polkit-1/localauthority.conf.d/51-lab.conf",
            "[Configuration]\nAdminIdentities=unix-group:sudo;unix-user:ada\n",
        );
        assert_eq!(admin[0]["form"], "admin");
        assert_eq!(admin[0]["identity"], "unix-group:sudo;unix-user:ada");
    }
}
