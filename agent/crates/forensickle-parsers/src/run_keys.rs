//! Programs Windows starts by itself, from the registry's autostart keys.
//!
//! Besides services, the commonest way for a program to come back after a
//! restart is a value in one of a handful of registry keys that Windows
//! reads when it starts or when a user signs in. They are in two kinds of
//! hive: SOFTWARE, for the whole machine, and each user's NTUSER.DAT.
//!
//! Every value in each of these keys is reported, from every hive given:
//!
//!   Run, RunOnce              started at sign-in (RunOnce is then removed)
//!   RunOnceEx                 the same, with its subkeys
//!   RunServices, RunServicesOnce
//!                             left from older Windows, still honoured by
//!                             some software
//!   Policies\Explorer\Run     Run, set by policy
//!   Explorer\StartupApproved\Run, Run32, StartupFolder
//!                             not programs: whether each entry above (and
//!                             each shortcut in a Startup folder) is switched
//!                             on, as set in Task Manager's Startup tab
//!
//!   Active Setup\Installed Components
//!                             a command for each installed component, run
//!                             once for every user at their next sign-in
//!
//! and, in SOFTWARE, the same keys again under WOW6432Node, which 32-bit
//! programs use. From the SYSTEM hive come the programs the session manager
//! runs before anyone signs in (BootExecute and its relatives), for every
//! control set. The hives of the built-in accounts are read like a user's. A few single values that name programs are reported too:
//! Winlogon's Shell, Userinit and Taskman, and AppInit_DLLs, Load and Run
//! under `Windows NT\CurrentVersion\Windows`.
//!
//! One entry for each value, and one with no value for a key that is there
//! but empty: its last-write time is then when the last entry was added to
//! it or taken out, which for RunOnce is when Windows last ran one.
//!
//!   source            the hive the entry was read from
//!   hive_state        clean, logs_replayed or logs_missing
//!   hive              SOFTWARE, SYSTEM or NTUSER
//!   user              for NTUSER, the profile folder the hive is in, or
//!                     SYSTEM for the hive of the system's own account
//!   user_sid          that account's SID, from the machine's list of
//!                     profiles; null if SOFTWARE is not among the hives
//!                     read or does not list the profile
//!   key_path          the key, from the hive's root
//!   key_last_write    when the key was last written, UTC epoch ms: the
//!                     last time any value in it was added, changed or
//!                     removed, not when this one was
//!   wow64             true for a key under WOW6432Node
//!   component         for an Active Setup entry, the component's name
//!   value_name        the value's name
//!   value_type        REG_SZ, REG_EXPAND_SZ, REG_BINARY and so on
//!   value             the value: text as it is, a number in decimal,
//!                     anything else as hex
//!   binary            for a value that is a command, the program it runs,
//!                     as an ordinary path: quotes and arguments removed
//!                     and the folders Windows names by variable filled in.
//!                     For a library run through rundll32, the library.
//!                     Null where there is no program to name
//!   enabled           whether Windows will act on the entry: false if it
//!                     was switched off in Task Manager, true if switched
//!                     on there, null if nothing records either. For a
//!                     StartupApproved value, what that value itself says
//!   disabled_time     when it was switched off, where that is recorded
//!
//! `binary` is worked out, not stored: see the rules in `services`. For a
//! user's hive, `%USERPROFILE%`, `%APPDATA%` and `%LOCALAPPDATA%` are that
//! user's own folders, taken from where the hive was found.
//!
//! On the endpoint the agent looks up the file `binary` names and fills in
//! the `on_disk_*` fields (see `ON_DISK_FIELDS`).

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, filetime_ms, Hive, Key};
use crate::services::{ordinary_path, utf16, windows_folder};
use crate::{Endpoint, OnDisk, ParseError, Parser, SourceFile};

pub struct RunKeys;

/// Keys under `Microsoft\Windows\CurrentVersion` whose every value starts a
/// program, and whether their subkeys do as well.
const PROGRAM_KEYS: [(&str, bool); 6] = [
    ("Run", false),
    ("RunOnce", false),
    ("RunOnceEx", true),
    ("RunServices", false),
    ("RunServicesOnce", false),
    (r"Policies\Explorer\Run", false),
];

/// Keys under `Microsoft\Windows\CurrentVersion` that record whether an
/// entry is switched on, each with the Run key whose entries it is about:
/// the ordinary one (false), the 32-bit one under WOW6432Node (true), or
/// none, for the shortcuts in a Startup folder.
const APPROVAL_KEYS: [(&str, Option<bool>); 3] = [
    (r"Explorer\StartupApproved\Run", Some(false)),
    (r"Explorer\StartupApproved\Run32", Some(true)),
    (r"Explorer\StartupApproved\StartupFolder", None),
];

/// Single values that name programs: the key under `Microsoft\Windows NT\
/// CurrentVersion`, the value, and which kind of hive it is read from.
const NAMED_VALUES: [(&str, &str, Kind); 6] = [
    ("Winlogon", "Shell", Kind::Either),
    ("Winlogon", "Userinit", Kind::Machine),
    ("Winlogon", "Taskman", Kind::Machine),
    ("Windows", "AppInit_DLLs", Kind::Machine),
    ("Windows", "Load", Kind::User),
    ("Windows", "Run", Kind::User),
];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Machine,
    User,
    Either,
}

impl Parser for RunKeys {
    fn artifact_id(&self) -> &'static str {
        "run_keys"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "hive",
            "user",
            "user_sid",
            "key_path",
            "key_last_write",
            "wow64",
            "component",
            "value_name",
            "value_type",
            "value",
            "binary",
            "enabled",
            "disabled_time",
            "on_disk_found",
            "on_disk_size",
            "on_disk_modified",
            "on_disk_created",
            "on_disk_accessed",
            "on_disk_changed",
            "on_disk_md5",
            "on_disk_sha1",
            "on_disk_sha256",
            "on_disk_unchanged",
        ]
    }

    fn endpoint(&self) -> Endpoint {
        const BINARY: OnDisk = OnDisk {
            prefix: "on_disk",
            path: "binary",
            modified: None,
            size: None,
            sha1: None,
            packages: false,
            hash_limit: None,
            size_low_32: false,
        };
        Endpoint {
            files: &[BINARY],
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // Where Windows is, from the machine's own hive if it is among the
        // sources; a user's hive does not say.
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
            let malformed = |e: hive::HiveError| {
                ParseError::Malformed(format!("{}: {e}", source.original_path))
            };
            let place = Place::of(&source.original_path, windows.as_deref());
            let found = match place.kind {
                HiveKind::System => boot_programs(hive),
                HiveKind::Software | HiveKind::User => read(hive, &place),
                HiveKind::Other => continue,
            }
            .map_err(malformed)?;
            let state = hive_state(hive);
            let sid = place
                .profile
                .as_ref()
                .and_then(|profile| owners.get(&profile.to_lowercase()))
                .cloned()
                .or_else(|| place.system_account.map(str::to_string));
            for mut entry in found {
                let object = entry.as_object_mut().unwrap();
                object.insert("source".into(), json!(source.original_path));
                object.insert("hive_state".into(), json!(state));
                object.insert("hive".into(), json!(place.kind.name()));
                object.insert("user".into(), json!(place.user));
                object.insert("user_sid".into(), json!(sid));
                crate::blank_on_disk(object);
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

/// Which hive a file is, as far as its name and place say.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum HiveKind {
    Software,
    System,
    /// NTUSER.DAT, or the hive of the system's own account.
    User,
    Other,
}

impl HiveKind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            HiveKind::Software => "SOFTWARE",
            HiveKind::System => "SYSTEM",
            HiveKind::User => "NTUSER",
            HiveKind::Other => "OTHER",
        }
    }
}

/// The profile folder of every account in the machine's list of profiles,
/// in lower case, with the account's SID.
pub(crate) fn profile_owners(hive: &Hive, windows: Option<&str>) -> HashMap<String, String> {
    let mut owners = HashMap::new();
    let Ok(Some(list)) = hive.open(r"Microsoft\Windows NT\CurrentVersion\ProfileList") else {
        return owners;
    };
    for profile in list.subkeys().unwrap_or_default() {
        let path = profile
            .values_readable()
            .into_iter()
            .find(|value| value.name.eq_ignore_ascii_case("ProfileImagePath"))
            .and_then(|value| value.string());
        if let Some(path) = path {
            let mut path = ordinary_path(&path, false, windows);
            if let (Some(windows), Some(rest)) = (
                windows,
                path.to_ascii_lowercase()
                    .strip_prefix("%systemdrive%")
                    .map(str::len),
            ) {
                path = format!("{}{}", &windows[..2], &path[path.len() - rest..]);
            }
            owners.insert(path.to_lowercase(), profile.name());
        }
    }
    owners
}

/// What a hive's own location says about it.
pub(crate) struct Place {
    pub(crate) kind: HiveKind,
    /// The SID of a built-in account whose hive this is.
    pub(crate) system_account: Option<&'static str>,
    /// The profile folder's name, for a user's hive.
    pub(crate) user: Option<String>,
    /// The profile folder, for a user's hive.
    pub(crate) profile: Option<String>,
    pub(crate) windows: Option<String>,
}

impl Place {
    pub(crate) fn of(hive_path: &str, windows: Option<&str>) -> Place {
        let path = hive_path.replace('/', "\\");
        let (folder, file) = path.rsplit_once('\\').unwrap_or(("", &path));
        let in_config = folder.to_ascii_lowercase().ends_with(r"\system32\config");
        let file = file.to_ascii_lowercase();
        // The system's own account keeps its hive with the machine's, under
        // another name, and it is laid out as a user's.
        let (kind, system_account) = match (file.as_str(), in_config) {
            ("software", true) => (HiveKind::Software, None),
            ("system", true) => (HiveKind::System, None),
            ("default", true) => (HiveKind::User, Some("S-1-5-18")),
            ("ntuser.dat", _) => (HiveKind::User, None),
            _ => (HiveKind::Other, None),
        };
        let is_profile = file == "ntuser.dat";
        let windows = windows.map(str::to_string).or_else(|| {
            // No machine hive to say: Windows is nearly always here.
            let bytes = path.as_bytes();
            (is_profile && bytes.len() > 2 && bytes[1] == b':')
                .then(|| format!(r"{}\Windows", &path[..2]))
        });
        Place {
            kind,
            system_account,
            user: match (is_profile, system_account) {
                (true, _) => Some(folder.rsplit('\\').next().unwrap_or("").to_string())
                    .filter(|name| !name.is_empty()),
                (false, Some(_)) => Some("SYSTEM".to_string()),
                _ => None,
            },
            profile: is_profile.then(|| folder.to_string()),
            windows,
        }
    }

    /// The program a command runs, as an ordinary path.
    fn binary(&self, command: &str) -> Option<String> {
        let mut command = command.to_string();
        if let Some(profile) = &self.profile {
            for (variable, folder) in [
                ("%localappdata%", format!(r"{profile}\AppData\Local")),
                ("%appdata%", format!(r"{profile}\AppData\Roaming")),
                ("%userprofile%", profile.clone()),
            ] {
                while let Some(at) = command.to_ascii_lowercase().find(variable) {
                    command.replace_range(at..at + variable.len(), &folder);
                }
            }
        }
        let windows = self.windows.as_deref();
        let program = ordinary_path(&command, true, windows);
        // A library run through rundll32 is the thing of interest, not
        // rundll32: the library is its first argument, up to the comma.
        let file = program
            .rsplit('\\')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if file == "rundll32.exe" || file == "rundll32" {
            let text = command.trim_start();
            let quoted_program = text.starts_with('"');
            let rest = text.trim_start_matches('"');
            // What follows the program: past its closing quote if it had
            // one, otherwise past the first space.
            let after = if quoted_program {
                rest.split_once('"').map_or("", |(_, after)| after)
            } else {
                rest.split_once(' ').map_or("", |(_, after)| after)
            }
            .trim_start();
            let library = if let Some(quoted) = after.strip_prefix('"') {
                quoted.split('"').next().unwrap_or("")
            } else {
                after.split(',').next().unwrap_or("").trim()
            };
            if !library.is_empty() {
                return Some(ordinary_path(library, false, windows));
            }
        }
        // A lone switch or letter, as some Active Setup entries hold, is not
        // a program.
        Some(program).filter(|path| path.contains(['\\', '.']))
    }
}

/// What a StartupApproved value says: whether the entry is on, and when it
/// was switched off. The first byte is even for on and odd for off; the
/// time, when there is one, is in the eight bytes from the fifth.
fn approval(data: &[u8]) -> (Option<bool>, Option<i64>) {
    let Some(first) = data.first() else {
        return (None, None);
    };
    let ticks = data
        .get(4..12)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .unwrap_or(0);
    (
        Some(first % 2 == 0),
        (ticks != 0).then(|| filetime_ms(ticks)),
    )
}

pub(crate) fn type_name(kind: u32) -> String {
    match kind {
        0 => "REG_NONE".into(),
        1 => "REG_SZ".into(),
        2 => "REG_EXPAND_SZ".into(),
        3 => "REG_BINARY".into(),
        4 => "REG_DWORD".into(),
        5 => "REG_DWORD_BIG_ENDIAN".into(),
        6 => "REG_LINK".into(),
        7 => "REG_MULTI_SZ".into(),
        8 => "REG_RESOURCE_LIST".into(),
        9 => "REG_FULL_RESOURCE_DESCRIPTOR".into(),
        10 => "REG_RESOURCE_REQUIREMENTS_LIST".into(),
        11 => "REG_QWORD".into(),
        other => format!("{other}"),
    }
}

/// A value as text: text as it is, a list joined by spaces, a number in
/// decimal, anything else as hex. The second part is true for text.
pub(crate) fn shown(value: &hive::Value) -> (String, bool) {
    if let Some(text) = value.string() {
        return (text, true);
    }
    if value.kind == hive::REG_MULTI_SZ {
        let joined = utf16(&value.data)
            .split('\0')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        return (joined, true);
    }
    if let Some(number) = value.number() {
        return (number.to_string(), false);
    }
    (
        value.data.iter().map(|b| format!("{b:02x}")).collect(),
        false,
    )
}

/// Every autostart value in one hive, without the fields that say which
/// hive it is.
fn read(hive: &Hive, place: &Place) -> Result<Vec<Value>, hive::HiveError> {
    let user = place.kind == HiveKind::User;
    // A user's hive has everything under Software; the machine's own hive
    // is that key, and has the 32-bit copy beside it.
    let roots: &[(&str, bool)] = if user {
        &[("Software", false)]
    } else {
        &[("", false), ("WOW6432Node", true)]
    };
    let mut entries = Vec::new();
    // Whether each Run entry is switched on, by which Run key it is in
    // (true for the 32-bit one) and its name. Both switch keys are kept
    // beside the ordinary Run key, so they are gathered before either.
    let mut switches: HashMap<(bool, String), (Option<bool>, Option<i64>)> = HashMap::new();
    for (root, wow64) in roots {
        let under = |rest: &str| {
            if root.is_empty() {
                rest.to_string()
            } else {
                format!(r"{root}\{rest}")
            }
        };
        let current = under(r"Microsoft\Windows\CurrentVersion");

        for (key, about) in APPROVAL_KEYS {
            let path = format!(r"{current}\{key}");
            let Some(key) = hive.open(&path)? else {
                continue;
            };
            let values = key.values()?;
            if values.is_empty() {
                entries.push(empty(&path, &key, *wow64));
            }
            for value in values {
                let (enabled, disabled_time) = approval(&value.data);
                if let Some(about) = about {
                    switches
                        .entry((about, value.name.to_lowercase()))
                        .or_insert((enabled, disabled_time));
                }
                entries.push(entry(
                    &path,
                    &key,
                    *wow64,
                    &value,
                    None,
                    enabled,
                    disabled_time,
                ));
            }
        }

        for (name, with_subkeys) in PROGRAM_KEYS {
            let path = format!(r"{current}\{name}");
            let Some(key) = hive.open(&path)? else {
                continue;
            };
            let mut keys = vec![(path.clone(), key)];
            if with_subkeys {
                for sub in key.subkeys()? {
                    keys.push((format!(r"{path}\{}", sub.name()), sub));
                }
            }
            for (path, key) in keys {
                let values = key.values()?;
                if values.is_empty() {
                    entries.push(empty(&path, &key, *wow64));
                }
                for value in values {
                    let (text, is_text) = shown(&value);
                    let binary = is_text.then(|| place.binary(&text)).flatten();
                    let (enabled, disabled_time) = Some(name)
                        .filter(|name| *name == "Run")
                        .and_then(|_| switches.get(&(*wow64, value.name.to_lowercase())))
                        .copied()
                        .unwrap_or((None, None));
                    entries.push(entry(
                        &path,
                        &key,
                        *wow64,
                        &value,
                        binary,
                        enabled,
                        disabled_time,
                    ));
                }
            }
        }

        // Active Setup: a command for each component, run once for every
        // user at their next sign-in. Only the machine's hive holds them.
        if !user {
            let path = under(r"Microsoft\Active Setup\Installed Components");
            if let Some(components) = hive.open(&path)? {
                for component in components.subkeys()? {
                    let values = component.values()?;
                    let name = values
                        .iter()
                        .find(|value| value.name.is_empty())
                        .and_then(|value| value.string());
                    for value in &values {
                        if !value.name.eq_ignore_ascii_case("StubPath") {
                            continue;
                        }
                        let (text, is_text) = shown(value);
                        let binary = is_text.then(|| place.binary(&text)).flatten();
                        let mut found = entry(
                            &format!(r"{path}\{}", component.name()),
                            &component,
                            *wow64,
                            value,
                            binary,
                            None,
                            None,
                        );
                        found["component"] = json!(name);
                        entries.push(found);
                    }
                }
            }
        }

        for (key_name, value_name, kind) in NAMED_VALUES {
            let wanted = match kind {
                Kind::Machine => !user,
                Kind::User => user,
                Kind::Either => true,
            };
            let path = under(&format!(r"Microsoft\Windows NT\CurrentVersion\{key_name}"));
            let Some(key) = hive.open(&path)?.filter(|_| wanted) else {
                continue;
            };
            for value in key.values()? {
                if !value.name.eq_ignore_ascii_case(value_name) {
                    continue;
                }
                let (text, is_text) = shown(&value);
                let binary = is_text.then(|| place.binary(&text)).flatten();
                entries.push(entry(&path, &key, *wow64, &value, binary, None, None));
            }
        }
    }
    Ok(entries)
}

/// What Windows runs before anyone signs in, from the session manager's
/// key in each control set of the SYSTEM hive.
fn boot_programs(hive: &Hive) -> Result<Vec<Value>, hive::HiveError> {
    let mut entries = Vec::new();
    let mut sets: Vec<Key<'_>> = hive
        .root()?
        .subkeys()?
        .into_iter()
        .filter(|key| key.name().to_ascii_lowercase().starts_with("controlset"))
        .collect();
    sets.sort_by_key(|key| key.name().to_ascii_lowercase());
    for set in sets {
        let path = format!(r"{}\Control\Session Manager", set.name());
        let Some(key) = hive.open(&path)? else {
            continue;
        };
        for value in key.values()? {
            if BOOT_VALUES
                .iter()
                .any(|name| value.name.eq_ignore_ascii_case(name))
            {
                entries.push(entry(&path, &key, false, &value, None, None, None));
            }
        }
    }
    Ok(entries)
}

/// Values of the session manager's key that name programs to run.
const BOOT_VALUES: [&str; 4] = ["BootExecute", "SetupExecute", "Execute", "S0InitialCommand"];

fn entry(
    path: &str,
    key: &Key<'_>,
    wow64: bool,
    value: &hive::Value,
    binary: Option<String>,
    enabled: Option<bool>,
    disabled_time: Option<i64>,
) -> Value {
    json!({
        "key_path": path,
        "key_last_write": key.last_write(),
        "wow64": wow64,
        "component": null,
        "value_name": value.name,
        "value_type": type_name(value.kind),
        "value": shown(value).0,
        "binary": binary,
        "enabled": enabled,
        "disabled_time": disabled_time,
    })
}

/// A key that is there and holds nothing. It is reported because its time
/// still says something: when the last entry was added to it or taken out.
fn empty(path: &str, key: &Key<'_>, wow64: bool) -> Value {
    json!({
        "key_path": path,
        "key_last_write": key.last_write(),
        "wow64": wow64,
        "component": null,
        "value_name": null,
        "value_type": null,
        "value": null,
        "binary": null,
        "enabled": null,
        "disabled_time": null,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    /// Builds the keys of `path` around `leaf`, innermost first.
    fn wrap(b: &mut Builder, path: &str, leaf: u32) -> u32 {
        path.rsplit('\\')
            .fold(leaf, |inner, name| b.key(name, 0, &[], &[inner]))
    }

    fn expand(text: &str) -> Data<'static> {
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.extend_from_slice(&[0, 0]);
        Data::Raw(hive::REG_EXPAND_SZ, bytes)
    }

    fn software() -> SourceFile {
        let mut b = Builder::new();
        let values = [
            b.value(
                "Good",
                Data::Text(r#""C:\Program Files\Good\good.exe" /background"#),
            ),
            b.value("Off", expand(r"%ProgramFiles%\Off\off.exe -tray")),
        ];
        let run = b.key("Run", MARCH, &values, &[]);
        let once = [b.value("Setup", Data::Text(r"rundll32.exe C:\x\y.dll,Go"))];
        let run_once = b.key("RunOnce", MARCH, &once, &[]);
        let step = [b.value("1", Data::Text(r"C:\steps\one.exe"))];
        let stage = b.key("001", MARCH, &step, &[]);
        let run_once_ex = b.key("RunOnceEx", MARCH, &[], &[stage]);
        // "Off" was switched off, and when.
        let mut off = vec![3u8, 0, 0, 0];
        off.extend_from_slice(&MARCH.to_le_bytes());
        let approved = [
            b.value("Off", Data::Raw(3, off)),
            b.value(
                "Good",
                Data::Raw(3, vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ),
        ];
        let approved_run = b.key("Run", MARCH, &approved, &[]);
        let approved_32 = [b.value("Legacy", Data::Raw(3, vec![3, 0, 0, 0]))];
        let approved_run32 = b.key("Run32", MARCH, &approved_32, &[]);
        let startup = b.key("StartupApproved", 0, &[], &[approved_run, approved_run32]);
        let explorer = b.key("Explorer", 0, &[], &[startup]);
        let spent = b.key("RunServices", MARCH + 10_000_000, &[], &[]);
        let current = b.key(
            "CurrentVersion",
            0,
            &[],
            &[run, run_once, run_once_ex, explorer, spent],
        );
        let windows = b.key("Windows", 0, &[], &[current]);

        let logon = [
            b.value("Shell", Data::Text("explorer.exe")),
            b.value("Userinit", Data::Text(r"C:\Windows\system32\userinit.exe,")),
            b.value("AutoRestartShell", Data::Dword(1)),
        ];
        let winlogon = b.key("Winlogon", MARCH, &logon, &[]);
        let profile = [b.value("ProfileImagePath", expand(r"C:\Users\analyst"))];
        let owner = b.key("S-1-5-21-1-2-3-1001", 0, &profile, &[]);
        let profiles = b.key("ProfileList", 0, &[], &[owner]);
        let nt_current = b.key("CurrentVersion", 0, &[], &[winlogon, profiles]);
        let windows_nt = b.key("Windows NT", 0, &[], &[nt_current]);
        let stub = [
            b.value("", Data::Text("Browser")),
            b.value(
                "StubPath",
                Data::Text(r#""C:\Program Files\B\setup.exe" --user"#),
            ),
            b.value("Version", Data::Text("1,0")),
        ];
        let component = b.key("{AAAA}", MARCH, &stub, &[]);
        let no_stub = [b.value("", Data::Text("Quiet"))];
        let quiet = b.key("{BBBB}", MARCH, &no_stub, &[]);
        let installed = b.key("Installed Components", 0, &[], &[component, quiet]);
        let active = b.key("Active Setup", 0, &[], &[installed]);
        let microsoft = b.key("Microsoft", 0, &[], &[windows, windows_nt, active]);

        let old = [b.value("Legacy", Data::Text(r"C:\Program Files (x86)\Old\old.exe"))];
        let run32 = b.key("Run", MARCH, &old, &[]);
        let wow = wrap(
            &mut b,
            r"WOW6432Node\Microsoft\Windows\CurrentVersion",
            run32,
        );
        let root = b.key("ROOT", 0, &[], &[microsoft, wow]);
        SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", b.finish(root, 1, 1))
    }

    fn ntuser() -> SourceFile {
        let mut b = Builder::new();
        let values = [
            b.value("Chat", expand(r"%LOCALAPPDATA%\Chat\chat.exe --minimized")),
            b.value("Notes", expand(r"%APPDATA%\Notes\notes.exe")),
        ];
        let run = b.key("Run", MARCH, &values, &[]);
        let software = wrap(&mut b, r"Software\Microsoft\Windows\CurrentVersion", run);
        let root = b.key("ROOT", 0, &[], &[software]);
        SourceFile::from_bytes(r"C:\Users\analyst\NTUSER.DAT", b.finish(root, 1, 1))
    }

    #[test]
    fn every_autostart_value_is_reported_with_the_program_it_runs() {
        let entries = RunKeys.parse(&[software(), ntuser()]).unwrap();
        crate::assert_declared_fields("run_keys", RunKeys.fields(), &entries);
        let find = |key: &str, name: &str| {
            entries
                .iter()
                .find(|e| e["key_path"] == key && e["value_name"] == name)
                .unwrap_or_else(|| panic!("{key} {name}"))
        };
        let run = r"Microsoft\Windows\CurrentVersion\Run";

        let good = find(run, "Good");
        assert_eq!(good["source"], r"C:\Windows\System32\config\SOFTWARE");
        assert_eq!(good["hive"], "SOFTWARE");
        assert_eq!(good["user"], Value::Null);
        assert_eq!(good["key_last_write"], MARCH_MS);
        assert_eq!(good["wow64"], false);
        assert_eq!(good["value_type"], "REG_SZ");
        assert_eq!(
            good["value"],
            r#""C:\Program Files\Good\good.exe" /background"#
        );
        assert_eq!(good["binary"], r"C:\Program Files\Good\good.exe");
        assert_eq!(good["enabled"], true);
        assert_eq!(good["disabled_time"], Value::Null);

        // Switched off in Task Manager: still in Run, and marked.
        let off = find(run, "Off");
        assert_eq!(off["value_type"], "REG_EXPAND_SZ");
        assert_eq!(off["binary"], r"C:\Program Files\Off\off.exe");
        assert_eq!(off["enabled"], false);
        assert_eq!(off["disabled_time"], MARCH_MS);
        // The switch itself is an entry too, as stored.
        let switch = find(
            r"Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "Off",
        );
        assert_eq!(switch["value_type"], "REG_BINARY");
        assert_eq!(switch["value"], "0300000000c052676b6bda01");
        assert_eq!(switch["enabled"], false);
        assert_eq!(switch["binary"], Value::Null);

        // Nothing records whether it is on.
        let setup = find(r"Microsoft\Windows\CurrentVersion\RunOnce", "Setup");
        assert_eq!(setup["enabled"], Value::Null);
        assert_eq!(setup["binary"], r"C:\x\y.dll", "the library, not rundll32");
        assert_eq!(
            find(r"Microsoft\Windows\CurrentVersion\RunOnceEx\001", "1")["binary"],
            r"C:\steps\one.exe"
        );

        let legacy = find(
            r"WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "Legacy",
        );
        assert_eq!(legacy["wow64"], true);
        assert_eq!(legacy["enabled"], false, "switched off through Run32");

        // Only the values that name programs, not the rest of the key.
        let winlogon = r"Microsoft\Windows NT\CurrentVersion\Winlogon";
        assert_eq!(find(winlogon, "Shell")["value"], "explorer.exe");
        assert_eq!(
            find(winlogon, "Userinit")["binary"],
            r"C:\Windows\system32\userinit.exe"
        );
        assert!(!entries
            .iter()
            .any(|e| e["value_name"] == "AutoRestartShell"));

        // A user's hive: their own folders, and whose it is.
        let user_run = r"Software\Microsoft\Windows\CurrentVersion\Run";
        let chat = find(user_run, "Chat");
        assert_eq!(chat["hive"], "NTUSER");
        assert_eq!(chat["user"], "analyst");
        assert_eq!(chat["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(good["user_sid"], Value::Null);

        let stub = find(
            r"Microsoft\Active Setup\Installed Components\{AAAA}",
            "StubPath",
        );
        assert_eq!(stub["component"], "Browser");
        assert_eq!(stub["binary"], r"C:\Program Files\B\setup.exe");
        assert_eq!(good["component"], Value::Null);
        // A component with nothing to run is not an autostart.
        assert!(!entries
            .iter()
            .any(|e| e["key_path"].as_str().unwrap().ends_with("{BBBB}")));
        assert_eq!(
            chat["binary"],
            r"C:\Users\analyst\AppData\Local\Chat\chat.exe"
        );
        assert_eq!(
            find(user_run, "Notes")["binary"],
            r"C:\Users\analyst\AppData\Roaming\Notes\notes.exe"
        );
        // An empty key is reported for its time; RunOnceEx, whose entries
        // are in its subkey, likewise.
        let spent = entries
            .iter()
            .find(|e| e["key_path"] == r"Microsoft\Windows\CurrentVersion\RunServices")
            .unwrap();
        assert_eq!(spent["value_name"], Value::Null);
        assert_eq!(spent["key_last_write"], MARCH_MS + 1_000);
        assert_eq!(entries.len(), 15);
    }

    #[test]
    fn what_runs_before_sign_in_and_for_the_systems_own_account_is_read_too() {
        let mut b = Builder::new();
        let mut list: Vec<u8> = "autocheck autochk *\0\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        list.extend_from_slice(&[0, 0]);
        let values = [
            b.value("BootExecute", Data::Raw(hive::REG_MULTI_SZ, list)),
            b.value("CriticalSectionTimeout", Data::Dword(1)),
        ];
        let manager = b.key("Session Manager", MARCH, &values, &[]);
        let set = wrap(&mut b, r"ControlSet001\Control", manager);
        let root = b.key("ROOT", 0, &[], &[set]);
        let system =
            SourceFile::from_bytes(r"C:\Windows\System32\config\SYSTEM", b.finish(root, 1, 1));

        let mut b = Builder::new();
        let values = [b.value("Agent", Data::Text(r"C:\ProgramData\a.exe"))];
        let run = b.key("Run", MARCH, &values, &[]);
        let software = wrap(&mut b, r"Software\Microsoft\Windows\CurrentVersion", run);
        let root = b.key("ROOT", 0, &[], &[software]);
        let default =
            SourceFile::from_bytes(r"C:\Windows\System32\config\DEFAULT", b.finish(root, 1, 1));

        let entries = RunKeys.parse(&[system, default]).unwrap();
        crate::assert_declared_fields("run_keys", RunKeys.fields(), &entries);
        assert_eq!(entries.len(), 2, "{entries:#?}");
        let boot = entries.iter().find(|e| e["hive"] == "SYSTEM").unwrap();
        assert_eq!(boot["key_path"], r"ControlSet001\Control\Session Manager");
        assert_eq!(boot["value_name"], "BootExecute");
        assert_eq!(boot["value_type"], "REG_MULTI_SZ");
        assert_eq!(boot["value"], "autocheck autochk *");
        let agent = entries.iter().find(|e| e["value_name"] == "Agent").unwrap();
        assert_eq!(agent["hive"], "NTUSER");
        assert_eq!(agent["user"], "SYSTEM");
        assert_eq!(agent["user_sid"], "S-1-5-18");
        assert_eq!(agent["binary"], r"C:\ProgramData\a.exe");
    }

    #[test]
    fn a_library_run_through_rundll32_is_what_is_named() {
        let place = Place::of(r"C:\Windows\System32\config\SOFTWARE", Some(r"C:\Windows"));
        let binary = |command| place.binary(command).unwrap();
        assert_eq!(
            binary(r"C:\Windows\System32\Rundll32.exe C:\Windows\System32\mscories.dll,Install"),
            r"C:\Windows\System32\mscories.dll"
        );
        assert_eq!(
            binary(r#"rundll32.exe "C:\Program Files\a b\c.dll",Start now"#),
            r"C:\Program Files\a b\c.dll"
        );
        assert_eq!(
            binary(r#""C:\Windows\system32\rundll32.exe" %SystemRoot%\x.dll,Go"#),
            r"C:\Windows\x.dll"
        );
        assert_eq!(place.binary("/UserInstall"), None);
        assert_eq!(
            place.binary("explorer.exe").as_deref(),
            Some("explorer.exe")
        );
        // Nothing after it: rundll32 itself is all there is to name.
        assert_eq!(binary("rundll32.exe"), "rundll32.exe");
    }

    #[test]
    fn a_switch_is_read_from_its_first_byte_and_its_time() {
        assert_eq!(
            approval(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            (Some(true), None)
        );
        assert_eq!(approval(&[6, 0, 0, 0]), (Some(true), None));
        let mut off = vec![7u8, 0, 0, 0];
        off.extend_from_slice(&MARCH.to_le_bytes());
        assert_eq!(approval(&off), (Some(false), Some(MARCH_MS)));
        assert_eq!(approval(&[]), (None, None));
    }

    #[test]
    fn a_hives_location_says_whose_it_is() {
        let user = Place::of(r"D:\Users\Ana Maria\NTUSER.DAT", None);
        assert_eq!(user.user.as_deref(), Some("Ana Maria"));
        assert_eq!(user.windows.as_deref(), Some(r"D:\Windows"));
        assert_eq!(
            user.binary(r"%USERPROFILE%\tools\a.exe -x").as_deref(),
            Some(r"D:\Users\Ana Maria\tools\a.exe")
        );
        let machine = Place::of(r"C:\Windows\System32\config\SOFTWARE", Some(r"C:\Windows"));
        assert_eq!(machine.user, None);
        assert_eq!(
            machine.binary(r"%windir%\system32\x.exe").as_deref(),
            Some(r"C:\Windows\system32\x.exe")
        );
        assert_eq!(type_name(2), "REG_EXPAND_SZ");
        assert_eq!(type_name(99), "99");
    }
}
