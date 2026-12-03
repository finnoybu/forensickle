//! Environment variables, as the registry holds them.
//!
//! The variables every program starts with are kept in two places: the
//! machine's, in the SYSTEM hive under the session manager's key, and each
//! user's, in their own hive. They decide where programs are looked for
//! (`Path`), what opens which file (`PATHEXT`), where temporary files go,
//! and a number of things that make a program load code it was not
//! written to: a profiler named in `COR_PROFILER`, a folder put first in
//! the path. So they are both a setting worth knowing and a way of
//! staying on a machine.
//!
//! One entry for each variable, in each place it is set.
//!
//! Entry fields:
//!   source             the hive
//!   hive_state         clean, logs_replayed or logs_missing
//!   scope              `machine`, `user`, or `user session` for what
//!                      Windows set for a user's session and does not keep
//!                      (their `Volatile Environment`: the machine they
//!                      signed in from, their home folder)
//!   user, user_sid     for a user's: whose hive it is
//!   control_set        for the machine's: the number N of ControlSet00N
//!   current_control_set   for the machine's: true if that is the set the
//!                      system was using
//!   key_path           the key it is in
//!   key_last_write     when that key was last written, UTC epoch ms: when
//!                      any variable in it was last set or removed
//!   name               the variable
//!   value              what it is set to, as stored: a reference to
//!                      another variable (`%SystemRoot%`) is not followed
//!   value_type         REG_SZ, or REG_EXPAND_SZ where references in it
//!                      are followed when it is used
//!   deleted            true for a variable that has been removed and whose
//!                      record is still in the hive, reached through the
//!                      key's list of values. What it was set to is read
//!                      from space the hive no longer keeps and may have
//!                      been written over
//!
//! The registry is what a new program is given. A program already running
//! may have changed its own copy, which this does not show.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, Hive, Key};
use crate::run_keys::{profile_owners, shown, type_name, HiveKind, Place};
use crate::services::{current_control_set, windows_folder};
use crate::{ParseError, Parser, SourceFile};

pub struct EnvironmentVars;

const FIELDS: [&str; 14] = [
    "source",
    "hive_state",
    "scope",
    "user",
    "user_sid",
    "control_set",
    "current_control_set",
    "key_path",
    "key_last_write",
    "name",
    "value",
    "value_type",
    "deleted",
    "error",
];

/// The variables in one key, without what says whose they are.
fn variables(path: &str, key: &Key<'_>, scope: &str) -> Vec<Value> {
    let kept = key.values_readable().into_iter().map(|v| (v, false));
    let removed = key.values_removed().into_iter().map(|v| (v, true));
    kept.chain(removed)
        .map(|(value, deleted)| {
            json!({
                "scope": scope,
                "deleted": deleted,
                "control_set": null,
                "current_control_set": null,
                "key_path": path,
                "key_last_write": key.last_write(),
                "name": value.name,
                "value": shown(&value).0,
                "value_type": type_name(value.kind),
                "error": null,
            })
        })
        .collect()
}

fn machine(hive: &Hive) -> Result<Vec<Value>, hive::HiveError> {
    let current = current_control_set(hive);
    let mut entries = Vec::new();
    for set in hive.root()?.subkeys()? {
        let Some(number) = set
            .name()
            .to_ascii_lowercase()
            .strip_prefix("controlset")
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let path = format!(r"{}\Control\Session Manager\Environment", set.name());
        let Some(key) = hive.open(&path)? else {
            continue;
        };
        for mut entry in variables(&path, &key, "machine") {
            entry["control_set"] = json!(number);
            entry["current_control_set"] = json!(current.map(|c| c == number));
            entries.push(entry);
        }
    }
    Ok(entries)
}

fn user(hive: &Hive) -> Result<Vec<Value>, hive::HiveError> {
    let mut entries = Vec::new();
    for (path, scope) in [
        ("Environment", "user"),
        ("Volatile Environment", "user session"),
    ] {
        let Some(key) = hive.open(path)? else {
            continue;
        };
        entries.extend(variables(path, &key, scope));
        // A session's variables are kept under its number.
        if scope == "user session" {
            for session in key.subkeys()? {
                let path = format!(r"{path}\{}", session.name());
                entries.extend(variables(&path, &session, scope));
            }
        }
    }
    Ok(entries)
}

impl Parser for EnvironmentVars {
    fn artifact_id(&self) -> &'static str {
        "environment_vars"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let windows = sources
            .iter()
            .find_map(|source| windows_folder(&source.original_path));
        let hives = load_hives(sources)?;
        // Whose each profile is, from the list the machine's hive keeps.
        let mut owners = HashMap::new();
        for (source, hive) in &hives {
            if Place::of(&source.original_path, windows.as_deref()).kind == HiveKind::Software {
                owners.extend(profile_owners(hive, windows.as_deref()));
            }
        }
        let mut entries = Vec::new();
        for (source, hive) in &hives {
            let place = Place::of(&source.original_path, windows.as_deref());
            let found = match place.kind {
                HiveKind::System => machine(hive),
                HiveKind::User => user(hive),
                // The SOFTWARE hive is read only for whose profile is whose.
                HiveKind::Software | HiveKind::Other => continue,
            }
            .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
            let sid = place
                .profile
                .as_ref()
                .and_then(|profile| owners.get(&profile.to_lowercase()))
                .cloned()
                .or_else(|| place.system_account.map(str::to_string));
            for mut entry in found {
                let object = entry.as_object_mut().expect("built as an object");
                object.insert("source".into(), json!(source.original_path));
                object.insert("hive_state".into(), json!(hive_state(hive)));
                object.insert("user".into(), json!(place.user));
                object.insert("user_sid".into(), json!(sid));
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;

    fn expand(text: &str) -> Data<'static> {
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.extend_from_slice(&[0, 0]);
        Data::Raw(hive::REG_EXPAND_SZ, bytes)
    }

    fn system() -> SourceFile {
        let mut b = Builder::new();
        let set = |b: &mut Builder, name: &str, path: &str| {
            let values = [
                b.value("Path", expand(path)),
                b.value("OS", Data::Text("Windows_NT")),
                b.value("NUMBER_OF_PROCESSORS", Data::Text("16")),
            ];
            let environment = b.key("Environment", MARCH, &values, &[]);
            let manager = b.key("Session Manager", 0, &[], &[environment]);
            let control = b.key("Control", 0, &[], &[manager]);
            b.key(name, 0, &[], &[control])
        };
        let first = set(&mut b, "ControlSet001", r"%SystemRoot%\system32;C:\Tools");
        let second = set(&mut b, "ControlSet002", r"%SystemRoot%\system32");
        let current = [b.value("Current", Data::Dword(1))];
        let select = b.key("Select", 0, &current, &[]);
        let root = b.key("ROOT", 0, &[], &[first, second, select]);
        SourceFile::from_bytes(r"C:\Windows\System32\config\SYSTEM", b.finish(root, 1, 1))
    }

    fn ntuser() -> SourceFile {
        let mut b = Builder::new();
        let values = [
            b.value("TEMP", expand(r"%USERPROFILE%\AppData\Local\Temp")),
            b.value(
                "COR_PROFILER",
                Data::Text("{11111111-2222-3333-4444-555555555555}"),
            ),
        ];
        let gone = b.value("STAGING", Data::Text(r"C:\ProgramData\stage"));
        let environment = b.key("Environment", MARCH, &[values[0], values[1], gone], &[]);
        b.remove_last_value(environment, gone);
        let session_values = [b.value("CLIENTNAME", Data::Text("OTHER-PC"))];
        let session = b.key("2", 0, &session_values, &[]);
        let volatile_values = [b.value("USERNAME", Data::Text("ada"))];
        let volatile = b.key("Volatile Environment", 0, &volatile_values, &[session]);
        let root = b.key("ROOT", 0, &[], &[environment, volatile]);
        SourceFile::from_bytes(r"C:\Users\ada\NTUSER.DAT", b.finish(root, 1, 1))
    }

    #[test]
    fn each_variable_is_an_entry_in_each_place_it_is_set() {
        let entries = EnvironmentVars.parse(&[system(), ntuser()]).unwrap();
        crate::assert_declared_fields("environment_vars", &FIELDS, &entries);
        assert_eq!(entries.len(), 11);

        // The machine's, in every control set.
        let path = &entries[0];
        assert_eq!(path["scope"], "machine");
        assert_eq!(path["control_set"], 1);
        assert_eq!(path["current_control_set"], true);
        assert_eq!(
            path["key_path"],
            r"ControlSet001\Control\Session Manager\Environment"
        );
        assert_eq!(path["key_last_write"], 1_709_251_200_000i64);
        assert_eq!(path["name"], "Path");
        // A reference to another variable is left as it is stored.
        assert_eq!(path["value"], r"%SystemRoot%\system32;C:\Tools");
        assert_eq!(path["value_type"], "REG_EXPAND_SZ");
        assert_eq!(path["user"], Value::Null);
        assert_eq!(entries[1]["value_type"], "REG_SZ");
        let older = &entries[3];
        assert_eq!(older["control_set"], 2);
        assert_eq!(older["current_control_set"], false);
        assert_eq!(older["value"], r"%SystemRoot%\system32");

        // A user's own, and what Windows set for their session.
        let temp = &entries[6];
        assert_eq!(temp["scope"], "user");
        assert_eq!(temp["user"], "ada");
        assert_eq!(temp["control_set"], Value::Null);
        assert_eq!(temp["key_path"], "Environment");
        assert_eq!(temp["deleted"], false);
        assert_eq!(entries[7]["name"], "COR_PROFILER");
        // One that was removed, its record not yet written over.
        assert_eq!(entries[8]["name"], "STAGING");
        assert_eq!(entries[8]["value"], r"C:\ProgramData\stage");
        assert_eq!(entries[8]["deleted"], true);
        assert_eq!(entries[9]["scope"], "user session");
        assert_eq!(entries[9]["name"], "USERNAME");
        assert_eq!(entries[10]["key_path"], r"Volatile Environment\2");
        assert_eq!(entries[10]["value"], "OTHER-PC");
    }

    #[test]
    fn a_hive_without_the_keys_has_no_entries() {
        let mut b = Builder::new();
        let root = b.key("ROOT", 0, &[], &[]);
        let empty = SourceFile::from_bytes(r"C:\Users\ada\NTUSER.DAT", b.finish(root, 1, 1));
        assert!(EnvironmentVars.parse(&[empty]).unwrap().is_empty());
    }
}
