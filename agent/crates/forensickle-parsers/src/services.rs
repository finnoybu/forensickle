//! Windows services and drivers, from the SYSTEM hive.
//!
//! Every program Windows starts as a service, and every driver it loads, has
//! a key under `ControlSet00N\Services`. A service that starts by itself is
//! one of the commonest ways for a program to survive a restart, so this is
//! among the first places to look for something that should not be there.
//!
//! The hive is read directly, with its transaction logs replayed, and every
//! control set in it is reported: the one in use and any older one Windows
//! keeps, which can still hold a service since removed from the current one.
//!
//! One entry for each key under `Services`:
//!   source               the hive the entry was read from
//!   hive_state           clean, logs_replayed or logs_missing
//!   control_set          the number N of ControlSet00N
//!   current_control_set  true if that is the set the system was using
//!   deleted              true if the key is no longer in the hive and was
//!                        recovered from space the hive has not yet reused
//!   state, process_id, controls_accepted
//!                        whether it is running, filled in on the endpoint
//!                        (see `SERVICE_STATE_FIELDS`)
//!   name                 the key's name, which is the service's name
//!   key_last_write       when the key was last written, UTC epoch ms. It
//!                        moves when the service is created or reconfigured
//!   display_name, description
//!                        as stored. Often a reference into a file
//!                        ("@%SystemRoot%\system32\x.dll,-100") and not text
//!   display_name_text, description_text
//!                        the words: the stored text where it is text, what
//!                        a reference carries after a semicolon where it
//!                        has that, and on the endpoint what Windows
//!                        resolves the reference to
//!   start                when it starts, as stored: 0 to 4
//!   start_name           boot, system, automatic, manual or disabled
//!   start_override       for some drivers Windows keeps a second setting
//!                        (the StartOverride key) that it uses in place of
//!                        start. Null if there is none
//!   start_override_name  that setting, in the same words
//!   delayed_start        true if an automatic service waits until after
//!                        startup; null if the key does not say
//!   type                 what it is, as stored
//!   type_name            kernel driver, file system driver, own process,
//!                        shared process and so on, with "per user",
//!                        "instance" and "interactive" where they apply
//!   error_control        what Windows does if it fails to start: 0 to 3
//!   image_path           the command or driver file, as stored
//!   service_dll          for a service hosted in a shared process, the
//!                        library that is the service (Parameters\ServiceDll)
//!   key_service_dll      a ServiceDll value in the service's own key, which
//!                        a few services have as well or instead. Windows
//!                        uses the one in Parameters when both are there
//!   service_main         its entry point, where one is named
//!   parameters_last_write
//!                        when the Parameters key was last written. A
//!                        changed ServiceDll moves this and not
//!                        key_last_write
//!   binary               the file that is the service's own code, as an
//!                        ordinary path: service_dll (or key_service_dll) if
//!                        there is one,
//!                        otherwise the program or driver in image_path with
//!                        its arguments removed. A driver that names no file
//!                        is the one in the drivers folder with its name.
//!                        Null for a service that names nothing
//!   host_program         for a service that is a library, the program it
//!                        runs inside: the one in image_path. Null otherwise
//!   account              who it runs as (ObjectName)
//!   group                its load order group
//!   depends_on_services, depends_on_groups
//!                        what must start first, separated by "; "
//!   required_privileges  the privileges it asks for, separated by "; "
//!   sid_type             ServiceSidType: 0 none, 1 unrestricted, 3 restricted
//!   launch_protected     LaunchProtected: 0 none, 1 Windows, 2 Windows
//!                        light, 3 antimalware light
//!   failure_reset_seconds
//!                        how long without a failure before the count of
//!                        failures starts again
//!   failure_actions      what Windows does on the first, second and later
//!                        failures, e.g. "restart after 60000 ms; none"
//!   failure_command      the command run on failure, if one is set
//!   value_names          every value the key holds, separated by "; ", so
//!                        nothing the key has is hidden by this list
//!
//! `binary` is worked out, not stored, and the rules are these. Quotes and
//! arguments are removed. `\SystemRoot\`, `%SystemRoot%`, `%windir%` and a
//! path beginning `System32\` are placed under the Windows folder, which is
//! taken from where the hive itself was found. `%ProgramFiles%`,
//! `%ProgramFiles(x86)%` and `%ProgramData%` are placed in their usual
//! folders on the same drive. A machine set up differently will have those
//! three elsewhere; `image_path` is always there as stored.
//!
//! A deleted service is one whose key Windows has removed but whose bytes
//! are still in the hive. Its name and last-write time are what the key
//! itself held. Its values were stored apart, in space that is now free as
//! well, so any of them may be missing or may be something else that has
//! since been written there. A deleted entry is a lead to corroborate.
//!
//! On the endpoint the agent looks up the file `binary` names and fills in
//! the `on_disk_*` fields (see `ON_DISK_FIELDS`): whether it is there now,
//! its times and its hashes. It does the same for `host_program` in the
//! `host_*` fields.

use std::collections::{HashMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, Hive, Key, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ};
use crate::{Endpoint, OnDisk, ParseError, Parser, SourceFile};

pub struct Services;

impl Parser for Services {
    fn artifact_id(&self) -> &'static str {
        "services"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "control_set",
            "current_control_set",
            "deleted",
            "state",
            "process_id",
            "controls_accepted",
            "name",
            "key_last_write",
            "display_name",
            "display_name_text",
            "description",
            "description_text",
            "start",
            "start_name",
            "start_override",
            "start_override_name",
            "delayed_start",
            "type",
            "type_name",
            "error_control",
            "image_path",
            "service_dll",
            "key_service_dll",
            "service_main",
            "parameters_last_write",
            "binary",
            "host_program",
            "account",
            "group",
            "depends_on_services",
            "depends_on_groups",
            "required_privileges",
            "sid_type",
            "launch_protected",
            "failure_reset_seconds",
            "failure_actions",
            "failure_command",
            "value_names",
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
            "host_found",
            "host_size",
            "host_modified",
            "host_created",
            "host_accessed",
            "host_changed",
            "host_md5",
            "host_sha1",
            "host_sha256",
            "host_unchanged",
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
        const HOST: OnDisk = OnDisk {
            prefix: "host",
            path: "host_program",
            ..BINARY
        };
        Endpoint {
            files: &[BINARY, HOST],
            services: true,
            texts: &[
                ("display_name", "display_name_text"),
                ("description", "description_text"),
            ],
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            let malformed = |e: hive::HiveError| {
                ParseError::Malformed(format!("{}: {e}", source.original_path))
            };
            let state = hive_state(&hive);
            let current = current_control_set(&hive);
            let windows = windows_folder(&source.original_path);
            let mut report = |mut entry: Value, number: u32, deleted: bool| {
                let object = entry.as_object_mut().unwrap();
                object.insert("source".into(), json!(source.original_path));
                object.insert("hive_state".into(), json!(state));
                object.insert("control_set".into(), json!(number));
                object.insert(
                    "current_control_set".into(),
                    json!(current.map(|c| c == number)),
                );
                object.insert("deleted".into(), json!(deleted));
                for field in crate::SERVICE_STATE_FIELDS {
                    object.insert(field.into(), Value::Null);
                }
                crate::blank_on_disk(object);
                crate::blank_lookup(object, "host");
                entries.push(entry);
            };
            // What is there now, to tell a deleted service from a stale
            // copy of one that still exists.
            let mut present = HashSet::new();
            for (number, services) in control_sets(&hive).map_err(malformed)? {
                for key in services.subkeys().map_err(malformed)? {
                    present.insert((number, key.name().to_lowercase(), key.last_write()));
                    let entry = service(&key, windows.as_deref(), false).map_err(malformed)?;
                    report(entry, number, false);
                }
            }
            for found in hive.deleted_keys() {
                let Some(number) = found.parent.as_deref().and_then(services_of) else {
                    continue;
                };
                let key = found.key;
                if present.contains(&(number, key.name().to_lowercase(), key.last_write())) {
                    continue;
                }
                // Reading a deleted key leaves out what cannot be read, so
                // it does not fail.
                if let Ok(entry) = service(&key, windows.as_deref(), true) {
                    report(entry, number, true);
                }
            }
        }
        Ok(entries)
    }
}

/// The control set the system was using, from `Select\Current`.
pub(crate) fn current_control_set(hive: &Hive) -> Option<u32> {
    let select = hive.open("Select").ok()??;
    select
        .values()
        .ok()?
        .into_iter()
        .find(|v| v.name.eq_ignore_ascii_case("Current"))?
        .number()
        .map(|n| n as u32)
}

/// The control set whose `Services` key `path` is: `ControlSet001\Services`
/// gives 1.
fn services_of(path: &str) -> Option<u32> {
    let lower = path.to_ascii_lowercase();
    lower
        .strip_prefix("controlset")?
        .strip_suffix(r"\services")?
        .parse()
        .ok()
}

/// The `Services` key of every control set that has one, in order.
fn control_sets(hive: &Hive) -> Result<Vec<(u32, Key<'_>)>, hive::HiveError> {
    let mut found = Vec::new();
    for key in hive.root()?.subkeys()? {
        let Some(number) = key
            .name()
            .to_ascii_lowercase()
            .strip_prefix("controlset")
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if let Some(services) = key.subkey("Services")? {
            found.push((number, services));
        }
    }
    found.sort_by_key(|(number, _)| *number);
    Ok(found)
}

/// The Windows folder, from where its SYSTEM hive was found:
/// `C:\Windows\System32\config\SYSTEM` gives `C:\Windows`.
pub(crate) fn windows_folder(hive_path: &str) -> Option<String> {
    let path = hive_path.replace('/', "\\");
    let at = path.to_ascii_lowercase().rfind(r"\system32\config\")?;
    let folder = &path[..at];
    let bytes = folder.as_bytes();
    (bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        .then(|| folder.to_string())
}

/// A key's values by name, without regard to case.
pub(crate) struct Values(HashMap<String, hive::Value>);

impl Values {
    pub(crate) fn of(
        key: &Key<'_>,
        deleted: bool,
    ) -> Result<(Values, Vec<String>), hive::HiveError> {
        let values = if deleted {
            key.values_readable()
        } else {
            key.values()?
        };
        let names = values.iter().map(|v| v.name.clone()).collect();
        Ok((
            Values(
                values
                    .into_iter()
                    .map(|v| (v.name.to_ascii_lowercase(), v))
                    .collect(),
            ),
            names,
        ))
    }

    pub(crate) fn get(&self, name: &str) -> Option<&hive::Value> {
        self.0.get(&name.to_ascii_lowercase())
    }

    pub(crate) fn text(&self, name: &str) -> Option<String> {
        self.get(name)?.string()
    }

    pub(crate) fn number(&self, name: &str) -> Option<u64> {
        self.get(name)?.number()
    }

    /// A list of strings, joined. A plain string is a list of one.
    pub(crate) fn list(&self, name: &str) -> Option<String> {
        let value = self.get(name)?;
        match value.kind {
            REG_MULTI_SZ => Some(
                utf16(&value.data)
                    .split('\0')
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
            REG_SZ | REG_EXPAND_SZ => value.string(),
            _ => None,
        }
    }
}

pub(crate) fn utf16(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn service(key: &Key<'_>, windows: Option<&str>, deleted: bool) -> Result<Value, hive::HiveError> {
    let (values, names) = Values::of(key, deleted)?;
    let parameters = match key.subkey("Parameters") {
        Ok(parameters) => parameters,
        Err(_) if deleted => None,
        Err(e) => return Err(e),
    };
    let parameter_values = match &parameters {
        Some(parameters) => Some(Values::of(parameters, deleted)?.0),
        None => None,
    };
    let parameter = |name: &str| parameter_values.as_ref().and_then(|v| v.text(name));
    // A few services keep ServiceDll beside ImagePath and not in Parameters.
    let service_dll = parameter("ServiceDll");
    let key_service_dll = values.text("ServiceDll");
    let image_path = values.text("ImagePath");
    let start = values.number("Start");
    let kind = values.number("Type");
    let driver = kind.is_some_and(|kind| kind & 0xb != 0);
    let binary = match (
        service_dll.as_ref().or(key_service_dll.as_ref()),
        &image_path,
    ) {
        (Some(dll), _) => Some(ordinary_path(dll, false, windows)),
        (None, Some(image)) => Some(ordinary_path(image, true, windows)),
        // A driver that names no file is loaded from the drivers folder
        // under its own name.
        (None, None) if driver => Some(ordinary_path(
            &format!(r"System32\drivers\{}.sys", key.name()),
            false,
            windows,
        )),
        (None, None) => None,
    }
    .filter(|path| !path.is_empty());
    // The program a library runs inside, when the library is the service.
    let host_program = image_path
        .as_ref()
        .filter(|_| service_dll.is_some() || key_service_dll.is_some())
        .map(|image| ordinary_path(image, true, windows))
        .filter(|path| !path.is_empty());
    let display_name = values.text("DisplayName");
    let description = values.text("Description");
    // Windows keeps a second start setting for some drivers, which wins.
    let start_override = match key.subkey("StartOverride") {
        Ok(Some(key)) => key
            .values_readable()
            .into_iter()
            .find_map(|value| value.number()),
        _ => None,
    };
    let failure = values
        .get("FailureActions")
        .and_then(|v| failure_actions(&v.data));
    Ok(json!({
        "name": key.name(),
        "key_last_write": key.last_write(),
        "display_name_text": display_name.as_deref().and_then(plain_text),
        "display_name": display_name,
        "description_text": description.as_deref().and_then(plain_text),
        "description": description,
        "start": start,
        "start_name": start.and_then(start_name),
        "start_override": start_override,
        "start_override_name": start_override.and_then(start_name),
        "delayed_start": values.number("DelayedAutostart").map(|n| n != 0),
        "type": kind,
        "type_name": kind.map(type_name),
        "error_control": values.number("ErrorControl"),
        "image_path": image_path,
        "service_dll": service_dll,
        "key_service_dll": key_service_dll,
        "service_main": parameter("ServiceMain").or_else(|| values.text("ServiceMain")),
        "parameters_last_write": parameters.as_ref().map(Key::last_write),
        "binary": binary,
        "host_program": host_program,
        "account": values.text("ObjectName"),
        "group": values.text("Group"),
        "depends_on_services": values.list("DependOnService"),
        "depends_on_groups": values.list("DependOnGroup"),
        "required_privileges": values.list("RequiredPrivileges"),
        "sid_type": values.number("ServiceSidType"),
        "launch_protected": values.number("LaunchProtected"),
        "failure_reset_seconds": failure.as_ref().map(|f| f.0),
        "failure_actions": failure.map(|f| f.1),
        "failure_command": values.text("FailureCommand"),
        "value_names": names.join("; "),
    }))
}

/// The words a stored name or description gives without looking anything
/// up: the text itself, or the text a reference carries after a semicolon
/// for when it cannot be resolved ("@x.inf,%key%;Disk Driver"). `None` for
/// a reference with no words in it.
pub(crate) fn plain_text(stored: &str) -> Option<String> {
    if !stored.starts_with('@') {
        return Some(stored.to_string());
    }
    stored
        .split_once(';')
        .map(|(_, text)| text.to_string())
        .filter(|text| !text.is_empty())
}

fn start_name(start: u64) -> Option<&'static str> {
    Some(match start {
        0 => "boot",
        1 => "system",
        2 => "automatic",
        3 => "manual",
        4 => "disabled",
        _ => return None,
    })
}

/// What the bits of `Type` say, in words.
fn type_name(kind: u64) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (bit, name) in [
        (0x1, "kernel driver"),
        (0x2, "file system driver"),
        (0x4, "adapter"),
        (0x8, "recognizer driver"),
        (0x10, "own process"),
        (0x20, "shared process"),
        (0x40, "per user"),
        (0x80, "instance"),
        (0x100, "interactive"),
    ] {
        if kind & bit != 0 {
            parts.push(name.to_string());
        }
    }
    let known = 0x1ff;
    if kind & !known != 0 || parts.is_empty() {
        parts.push(format!("unknown 0x{:x}", kind & !known));
    }
    parts.join(", ")
}

/// The reset period and the list of actions in a `FailureActions` value:
/// four 32-bit numbers (reset period, two unused here, count, one unused)
/// and then a kind and a delay for each action.
fn failure_actions(data: &[u8]) -> Option<(u64, String)> {
    let number = |at: usize| {
        data.get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let reset = number(0)?;
    let count = number(12)? as usize;
    let mut actions = Vec::new();
    for index in 0..count.min(16) {
        let (Some(kind), Some(delay)) = (number(20 + index * 8), number(24 + index * 8)) else {
            break;
        };
        actions.push(match kind {
            0 => "none".to_string(),
            1 => format!("restart after {delay} ms"),
            2 => format!("reboot after {delay} ms"),
            3 => format!("run command after {delay} ms"),
            other => format!("unknown {other} after {delay} ms"),
        });
    }
    Some((u64::from(reset), actions.join("; ")))
}

/// The file a stored path or command names, as an ordinary path. See the
/// rules at the top of this file. `command` is true for `ImagePath`, which
/// can carry arguments; a `ServiceDll` is a path and nothing else.
pub(crate) fn ordinary_path(stored: &str, command: bool, windows: Option<&str>) -> String {
    let mut text = stored.trim();
    let mut path = if let Some(rest) = text.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest).to_string()
    } else {
        text = text.strip_prefix(r"\??\").unwrap_or(text);
        if command {
            program_of(text).to_string()
        } else {
            text.to_string()
        }
    };
    path = path.strip_prefix(r"\??\").unwrap_or(&path).to_string();

    let drive = windows.and_then(|w| w.get(..2));
    let lower = path.to_ascii_lowercase();
    let after = |prefix: &str| {
        lower
            .starts_with(prefix)
            .then(|| path[prefix.len()..].to_string())
    };
    let joined =
        |folder: &str, rest: String| format!("{folder}\\{}", rest.trim_start_matches('\\'));
    if let Some(windows) = windows {
        for prefix in [r"\systemroot\", "%systemroot%", "%windir%"] {
            if let Some(rest) = after(prefix) {
                return joined(windows, rest);
            }
        }
        for prefix in [r"system32\", r"syswow64\"] {
            if lower.starts_with(prefix) {
                return joined(windows, path.clone());
            }
        }
    }
    if let Some(drive) = drive {
        for (prefix, folder) in [
            ("%programfiles(x86)%", "Program Files (x86)"),
            ("%programfiles%", "Program Files"),
            ("%programdata%", "ProgramData"),
        ] {
            if let Some(rest) = after(prefix) {
                return joined(&format!("{drive}\\{folder}"), rest);
            }
        }
    }
    path
}

/// The program at the start of an unquoted command: everything up to the
/// end of the first file name that has a program's extension, because the
/// path itself may hold spaces. Without one, everything up to the first
/// space.
fn program_of(command: &str) -> &str {
    let lower = command.to_ascii_lowercase();
    let mut end: Option<usize> = None;
    for extension in [".exe", ".sys", ".dll", ".com", ".bat", ".cmd"] {
        for (at, _) in lower.match_indices(extension) {
            let after = at + extension.len();
            let ends_name = lower[after..]
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace() || c == ',');
            if ends_name && end.is_none_or(|e| after < e) {
                end = Some(after);
            }
        }
    }
    match end {
        Some(end) => &command[..end],
        None => command.split_whitespace().next().unwrap_or(""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};
    use crate::hive::REG_DWORD;

    const PATH: &str = r"C:\Windows\System32\config\SYSTEM";
    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn wide(parts: &[&str]) -> Vec<u8> {
        let mut text = parts.join("\0");
        text.push_str("\0\0");
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn system() -> SourceFile {
        let mut b = Builder::new();
        // A service hosted in a shared process, with everything set.
        let dll = b.value(
            "ServiceDll",
            Data::Raw(REG_EXPAND_SZ, wide(&[r"%SystemRoot%\System32\evil.dll"])),
        );
        let main = b.value("ServiceMain", Data::Text("Start"));
        let parameters = b.key("Parameters", MARCH + 10_000_000, &[dll, main], &[]);
        let mut actions = Vec::new();
        for number in [86_400u32, 0, 0, 3, 20, 1, 60_000, 1, 120_000, 0, 0] {
            actions.extend_from_slice(&number.to_le_bytes());
        }
        let hosted_values = [
            b.value(
                "DisplayName",
                Data::Text("@%SystemRoot%\\system32\\evil.dll,-1"),
            ),
            b.value("Description", Data::Text("Helps")),
            b.value("Start", Data::Dword(2)),
            b.value("DelayedAutostart", Data::Dword(1)),
            b.value("Type", Data::Dword(0x20)),
            b.value("ErrorControl", Data::Dword(1)),
            b.value(
                "ImagePath",
                Data::Raw(
                    REG_EXPAND_SZ,
                    wide(&[r"%SystemRoot%\system32\svchost.exe -k netsvcs -p"]),
                ),
            ),
            b.value("ObjectName", Data::Text("LocalSystem")),
            b.value("Group", Data::Text("NetworkProvider")),
            b.value(
                "DependOnService",
                Data::Raw(REG_MULTI_SZ, wide(&["RpcSs", "Tcpip"])),
            ),
            b.value(
                "RequiredPrivileges",
                Data::Raw(REG_MULTI_SZ, wide(&["SeDebugPrivilege"])),
            ),
            b.value("ServiceSidType", Data::Dword(1)),
            b.value("FailureActions", Data::Raw(3, actions)),
            b.value("FailureCommand", Data::Text("cmd /c x")),
        ];
        let hosted = b.key("Hosted", MARCH, &hosted_values, &[parameters]);
        // A driver, with the path form drivers use.
        let driver_values = [
            b.value("Start", Data::Dword(0)),
            b.value("Type", Data::Dword(1)),
            b.value(
                "ImagePath",
                Data::Text(r"\SystemRoot\System32\drivers\disk.sys"),
            ),
        ];
        let no = b.value("0", Data::Dword(3));
        let start_override = b.key("StartOverride", MARCH, &[no], &[]);
        let driver = b.key("disk", MARCH, &driver_values, &[start_override]);
        // A driver that names no file.
        let quiet_values = [
            b.value("Start", Data::Dword(1)),
            b.value("Type", Data::Dword(2)),
        ];
        let quiet = b.key("Quiet", MARCH, &quiet_values, &[]);
        // A key that configures nothing: reported, with nothing in it.
        let bare = b.key("Bare", MARCH, &[], &[]);
        // A service that was deleted: its key is free space, and nothing
        // lists it any more.
        let gone_values = [
            b.value("Start", Data::Dword(2)),
            b.value("ImagePath", Data::Text(r"C:\Users\Public\gone.exe")),
        ];
        let gone = b.key("Gone", MARCH, &gone_values, &[]);
        // And free space left by a key that still exists, unchanged.
        let stale = b.key("Bare", MARCH, &[], &[]);
        let services = b.key("Services", 0, &[], &[hosted, driver, bare, quiet]);
        let one = b.key("ControlSet001", 0, &[], &[services]);
        for deleted in [gone, stale] {
            b.adopt(deleted, services);
            b.free(deleted);
        }
        b.adopt(services, one);
        // An older control set that still holds a service.
        let old_values = [
            b.value("Start", Data::Dword(4)),
            b.value("Type", Data::Dword(0x110)),
            b.value(
                "ImagePath",
                Data::Text(r#""C:\Program Files\Old App\old.exe" /service"#),
            ),
        ];
        let old = b.key("Removed", MARCH, &old_values, &[]);
        let services = b.key("Services", 0, &[], &[old]);
        let two = b.key("ControlSet002", 0, &[], &[services]);
        let current = b.value("Current", Data::Raw(REG_DWORD, 1u32.to_le_bytes().to_vec()));
        let select = b.key("Select", 0, &[current], &[]);
        let root = b.key("ROOT", 0, &[], &[one, two, select]);
        b.adopt(one, root);
        SourceFile::from_bytes(PATH, b.finish(root, 1, 1))
    }

    #[test]
    fn every_key_under_services_in_every_control_set_is_reported() {
        let entries = Services.parse(&[system()]).unwrap();
        crate::assert_declared_fields("services", Services.fields(), &entries);
        let names: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e["control_set"].as_u64().unwrap(),
                    e["name"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(names.len(), 6, "{names:?}");
        for wanted in [
            (1, "Hosted"),
            (1, "disk"),
            (1, "Bare"),
            (2, "Removed"),
            (1, "Gone"),
        ] {
            assert!(names.contains(&wanted), "{wanted:?} in {names:?}");
        }
        let find = |name: &str| entries.iter().find(|e| e["name"] == name).unwrap();

        let gone = find("Gone");
        assert_eq!(gone["deleted"], true);
        assert_eq!(gone["key_last_write"], MARCH_MS);
        assert_eq!(gone["start_name"], "automatic");
        assert_eq!(gone["binary"], r"C:\Users\Public\gone.exe");
        assert_eq!(find("Bare")["deleted"], false);

        let hosted = find("Hosted");
        assert_eq!(hosted["deleted"], false);
        assert_eq!(hosted["key_service_dll"], Value::Null);
        assert_eq!(hosted["source"], PATH);
        assert_eq!(hosted["hive_state"], "clean");
        assert_eq!(hosted["current_control_set"], true);
        assert_eq!(hosted["key_last_write"], MARCH_MS);
        assert_eq!(hosted["parameters_last_write"], MARCH_MS + 1_000);
        assert_eq!(
            hosted["display_name"],
            "@%SystemRoot%\\system32\\evil.dll,-1"
        );
        assert_eq!(hosted["description"], "Helps");
        assert_eq!(hosted["start"], 2);
        assert_eq!(hosted["start_name"], "automatic");
        assert_eq!(hosted["delayed_start"], true);
        assert_eq!(hosted["type"], 0x20);
        assert_eq!(hosted["type_name"], "shared process");
        assert_eq!(hosted["error_control"], 1);
        assert_eq!(
            hosted["image_path"],
            r"%SystemRoot%\system32\svchost.exe -k netsvcs -p"
        );
        assert_eq!(hosted["service_dll"], r"%SystemRoot%\System32\evil.dll");
        assert_eq!(hosted["service_main"], "Start");
        // The library is the service, not the process that hosts it.
        assert_eq!(hosted["binary"], r"C:\Windows\System32\evil.dll");
        assert_eq!(hosted["host_program"], r"C:\Windows\system32\svchost.exe");
        assert_eq!(hosted["host_found"], Value::Null);
        assert_eq!(hosted["state"], Value::Null);
        // A reference has no words until the endpoint resolves it.
        assert_eq!(hosted["display_name_text"], Value::Null);
        assert_eq!(hosted["description_text"], "Helps");
        assert_eq!(hosted["account"], "LocalSystem");
        assert_eq!(hosted["group"], "NetworkProvider");
        assert_eq!(hosted["depends_on_services"], "RpcSs; Tcpip");
        assert_eq!(hosted["depends_on_groups"], Value::Null);
        assert_eq!(hosted["required_privileges"], "SeDebugPrivilege");
        assert_eq!(hosted["sid_type"], 1);
        assert_eq!(hosted["failure_reset_seconds"], 86_400);
        assert_eq!(
            hosted["failure_actions"],
            "restart after 60000 ms; restart after 120000 ms; none"
        );
        assert_eq!(hosted["failure_command"], "cmd /c x");
        assert!(hosted["value_names"]
            .as_str()
            .unwrap()
            .contains("FailureActions"));
        assert_eq!(hosted["on_disk_found"], Value::Null);

        let driver = find("disk");
        assert_eq!(driver["start_name"], "boot");
        assert_eq!(driver["type_name"], "kernel driver");
        assert_eq!(driver["binary"], r"C:\Windows\System32\drivers\disk.sys");
        assert_eq!(driver["delayed_start"], Value::Null);
        assert_eq!(driver["host_program"], Value::Null);
        assert_eq!(
            plain_text("@disk.inf,%disk_ServiceDesc%;Disk Driver").as_deref(),
            Some("Disk Driver")
        );
        assert_eq!(plain_text("@x.dll,-1"), None);
        assert_eq!(driver["start_override"], 3);
        assert_eq!(driver["start_override_name"], "manual");
        assert_eq!(find("Hosted")["start_override"], Value::Null);
        assert_eq!(
            find("Quiet")["binary"],
            r"C:\Windows\System32\drivers\Quiet.sys"
        );

        let bare = find("Bare");
        assert_eq!(bare["start"], Value::Null);
        assert_eq!(bare["binary"], Value::Null);
        assert_eq!(bare["value_names"], "");

        let removed = find("Removed");
        assert_eq!(removed["current_control_set"], false);
        assert_eq!(removed["start_name"], "disabled");
        assert_eq!(removed["type_name"], "own process, interactive");
        assert_eq!(removed["binary"], r"C:\Program Files\Old App\old.exe");
    }

    #[test]
    fn a_windows_folder_too_short_to_name_a_drive_is_done_without() {
        // One byte, and a first character of more than one byte.
        for folder in ["C", "", "\u{e9}", "\u{4e2d}\u{6587}"] {
            assert_eq!(
                ordinary_path(r"C:\Tools\a.exe -run", true, Some(folder)),
                r"C:\Tools\a.exe"
            );
            let _ = ordinary_path(r"\SystemRoot\System32\a.sys", true, Some(folder));
            let _ = ordinary_path(r"System32\a.sys", false, Some(folder));
        }
    }

    #[test]
    fn stored_paths_and_commands_become_ordinary_paths() {
        let w = Some(r"D:\Windows");
        let image = |stored| ordinary_path(stored, true, w);
        assert_eq!(
            image(r"\SystemRoot\System32\drivers\a.sys"),
            r"D:\Windows\System32\drivers\a.sys"
        );
        assert_eq!(
            image(r"System32\drivers\a.sys"),
            r"D:\Windows\System32\drivers\a.sys"
        );
        assert_eq!(image(r"SysWOW64\a.exe -x"), r"D:\Windows\SysWOW64\a.exe");
        assert_eq!(image(r"\??\C:\Tools\a.sys"), r"C:\Tools\a.sys");
        assert_eq!(image(r"%windir%\a.exe /s"), r"D:\Windows\a.exe");
        // No quotes, and a space in the path before the arguments.
        assert_eq!(
            image(r"C:\Program Files\Some App\svc.exe --run now"),
            r"C:\Program Files\Some App\svc.exe"
        );
        // An argument that names another program does not move the end.
        assert_eq!(image(r"C:\a\b.exe C:\c\d.exe"), r"C:\a\b.exe");
        assert_eq!(image(r#""C:\a b\c.exe" -k "x y""#), r"C:\a b\c.exe");
        assert_eq!(
            image(r"%ProgramFiles(x86)%\V\v.exe"),
            r"D:\Program Files (x86)\V\v.exe"
        );
        assert_eq!(
            image(r"%ProgramFiles%\V\v.exe -a"),
            r"D:\Program Files\V\v.exe"
        );
        assert_eq!(image(r"%ProgramData%\V\v.exe"), r"D:\ProgramData\V\v.exe");
        assert_eq!(image("thing arg"), "thing");
        // A library path is taken whole.
        assert_eq!(
            ordinary_path(r"%SystemRoot%\System32\my lib.dll", false, w),
            r"D:\Windows\System32\my lib.dll"
        );
        // Without knowing where Windows is, nothing is guessed.
        assert_eq!(
            ordinary_path(r"%SystemRoot%\a.exe -x", true, None),
            r"%SystemRoot%\a.exe"
        );
    }

    #[test]
    fn the_windows_folder_comes_from_where_the_hive_was() {
        assert_eq!(windows_folder(PATH).as_deref(), Some(r"C:\Windows"));
        assert_eq!(
            windows_folder("E:/WINNT/system32/config/SYSTEM").as_deref(),
            Some(r"E:\WINNT")
        );
        assert_eq!(windows_folder(r"C:\cases\SYSTEM"), None);
        assert_eq!(windows_folder("/mnt/evidence/system32/config/SYSTEM"), None);
    }

    #[test]
    fn types_starts_and_failure_actions_are_put_in_words() {
        assert_eq!(type_name(0x2), "file system driver");
        assert_eq!(type_name(0x10), "own process");
        assert_eq!(type_name(0x60), "shared process, per user");
        assert_eq!(type_name(0xe0), "shared process, per user, instance");
        assert_eq!(type_name(0), "unknown 0x0");
        assert_eq!(type_name(0x210), "own process, unknown 0x200");
        assert_eq!(start_name(3), Some("manual"));
        assert_eq!(start_name(9), None);
        // Cut short: what is there is reported and nothing is invented.
        assert_eq!(failure_actions(&[0; 8]), None);
        let mut data = Vec::new();
        for number in [0u32, 0, 0, 2, 20, 2, 5] {
            data.extend_from_slice(&number.to_le_bytes());
        }
        assert_eq!(
            failure_actions(&data),
            Some((0, "reboot after 5 ms".to_string()))
        );
    }
}
