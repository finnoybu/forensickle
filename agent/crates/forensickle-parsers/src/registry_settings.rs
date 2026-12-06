//! Settings in the registry an investigator checks because an attacker
//! changes them, and records of a few tools, read from the machine's hives
//! and each user's.
//!
//! # `security_settings`
//!
//! Values that decide how much an attacker can take from the machine, one
//! entry for each that is there. `notable` is true where a value is set the
//! way that weakens the machine.
//!
//!   wdigest         `Control\SecurityProviders\WDigest`: UseLogonCredential
//!                   1 keeps sign-in passwords in memory as text
//!   lsa             `Control\Lsa`: RunAsPPL (0 lets programs read the
//!                   secrets process), LmCompatibilityLevel (below 3 lets
//!                   the old LM answers through), NoLMHash (0 keeps LM
//!                   hashes), DisableRestrictedAdmin (0 lets remote desktop
//!                   sign in with a hash), DsrmAdminLogonBehavior (2 lets a
//!                   domain controller's recovery account sign in over the
//!                   network), LimitBlankPasswordUse (0 lets accounts with
//!                   no password sign in from the network),
//!                   RestrictAnonymous, EveryoneIncludesAnonymous, and the
//!                   packages LSA loads (Authentication, Security and
//!                   Notification Packages), where a thief of passwords can
//!                   be put
//!   backup_restore  `Control\BackupRestore`: what is left out of backups
//!                   and shadow copies, where an attacker can add their own
//!   outlook         each user's `Office\*\Outlook\Security`:
//!                   EnableUnsafeClientMailRules 1 lets a mail rule start a
//!                   program
//!
//! # `program_hijacks`
//!
//! Places where a setting makes Windows start another program in place of,
//! or beside, the one asked for:
//!
//!   image_file_execution_options
//!                   `Image File Execution Options\<program>`: Debugger runs
//!                   in its place; GlobalFlag 0x200 has `SilentProcessExit`
//!                   run a program when it ends; VerifierDlls are loaded
//!                   into it. Their filter keys too
//!   silent_process_exit
//!                   `SilentProcessExit\<program>`: MonitorProcess is run
//!                   when the program ends
//!   wow64           `Wow64\x86` and `Wow64\arm`: the library that runs
//!                   32-bit programs, notable where it is not Windows' own
//!   command_processor
//!                   `Command Processor\AutoRun`, machine and user: run
//!                   whenever cmd.exe starts
//!
//! # `port_proxy`
//!
//! Each forwarding rule set with `netsh interface portproxy`: connections
//! to one address and port passed on to another, a way to reach machines
//! behind this one.
//!
//! # `logging_settings`
//!
//! Whether Windows keeps its event logs: each log's channel
//! (`WINEVT\Channels`, `Enabled` 0 is switched off) and each provider of the
//! event log sessions that start with Windows (`WMI\Autologger\EventLog-*`,
//! `Enabled` 0 is switched off), named from `WINEVT\Publishers`, and each
//! key below a provider (record `filter`): its event filters, whose
//! `Enabled` 1 keeps the events they name out of the log.
//!
//! # `sysinternals_tools`
//!
//! Each Sysinternals tool a user has run: it asks once for its licence to
//! be accepted and keeps a key for that; the key's last-write time is when
//! the licence was accepted, which is when the tool was first run.
//!
//! # `ssh_clients`
//!
//! PuTTY's saved sessions and the host keys it has accepted, and WinSCP's
//! saved sessions, for each user. Saved passwords are not read.
//!
//! # `mapped_drives`
//!
//! Each user's mapped network drives (`Network\<letter>`, kept to be
//! reconnected) and the list of folders typed into the Map Network Drive
//! dialog.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::{hive_state, load_hives};
use crate::explorer::{user_hives, UserHive};
use crate::hive::{self, Hive, Key};
use crate::run_keys::{shown, type_name, HiveKind, Place};
use crate::services::{current_control_set, windows_folder};
use crate::{ParseError, Parser, SourceFile};

pub struct SecuritySettings;
pub struct ProgramHijacks;
pub struct PortProxy;
pub struct LoggingSettings;
pub struct SysinternalsTools;
pub struct SshClients;
pub struct MappedDrives;

const SETTING_FIELDS: [&str; 17] = [
    "source",
    "hive_state",
    "hive",
    "user",
    "user_sid",
    "control_set",
    "current",
    "area",
    "program",
    "key_path",
    "key_last_write",
    "value_name",
    "value_type",
    "value",
    "notable",
    "meaning",
    "wow64",
];

/// A machine hive among the sources, and which kind it is.
pub(crate) struct MachineHive<'a> {
    pub(crate) source: &'a SourceFile,
    pub(crate) hive: Hive,
    pub(crate) kind: HiveKind,
}

pub(crate) fn machine_hives(sources: &[SourceFile]) -> Result<Vec<MachineHive<'_>>, ParseError> {
    let windows = sources
        .iter()
        .find_map(|source| windows_folder(&source.original_path));
    Ok(load_hives(sources)?
        .into_iter()
        .filter_map(|(source, hive)| {
            let kind = Place::of(&source.original_path, windows.as_deref()).kind;
            matches!(kind, HiveKind::System | HiveKind::Software).then_some(MachineHive {
                source,
                hive,
                kind,
            })
        })
        .collect())
}

impl MachineHive<'_> {
    pub(crate) fn entry(&self, fields: &[&str]) -> Map<String, Value> {
        let mut entry: Map<String, Value> = fields
            .iter()
            .map(|f| (f.to_string(), Value::Null))
            .collect();
        entry.insert("source".into(), json!(self.source.original_path));
        entry.insert("hive_state".into(), json!(hive_state(&self.hive)));
        if entry.contains_key("hive") {
            entry.insert(
                "hive".into(),
                json!(if self.kind == HiveKind::System {
                    "SYSTEM"
                } else {
                    "SOFTWARE"
                }),
            );
        }
        entry
    }

    pub(crate) fn malformed(&self, e: hive::HiveError) -> ParseError {
        ParseError::Malformed(format!("{}: {e}", self.source.original_path))
    }
}

/// The key at `path` under `key`.
pub(crate) fn under<'h>(key: &Key<'h>, path: &str) -> Result<Option<Key<'h>>, hive::HiveError> {
    let mut at = *key;
    for part in path.split('\\') {
        match at.subkey(part)? {
            Some(next) => at = next,
            None => return Ok(None),
        }
    }
    Ok(Some(at))
}

/// Each control set of a SYSTEM hive, with its name and number.
fn control_sets(hive: &Hive) -> Result<Vec<(u32, Key<'_>)>, hive::HiveError> {
    let mut found = Vec::new();
    for key in hive.root()?.subkeys()? {
        if let Some(number) = key
            .name()
            .to_ascii_lowercase()
            .strip_prefix("controlset")
            .and_then(|n| n.parse::<u32>().ok())
        {
            found.push((number, key));
        }
    }
    found.sort_by_key(|(number, _)| *number);
    Ok(found)
}

/// A value as an entry's `value_type` and `value`, and its number.
fn put_value(entry: &mut Map<String, Value>, value: &hive::Value) -> Option<u64> {
    entry.insert("value_name".into(), json!(value.name));
    entry.insert("value_type".into(), json!(type_name(value.kind)));
    entry.insert("value".into(), json!(shown(value).0));
    value.number()
}

/// What a security value means and whether it weakens the machine.
fn judge(area: &str, name: &str, number: Option<u64>) -> (Option<bool>, &'static str) {
    let lower = name.to_ascii_lowercase();
    match (area, lower.as_str()) {
        ("wdigest", "uselogoncredential") => (
            number.map(|n| n == 1),
            "1 keeps sign-in passwords in memory as text",
        ),
        ("wdigest", "negotiate") => (
            number.map(|n| n == 1),
            "1 lets WDigest be chosen for sign-ins",
        ),
        ("lsa", "runasppl") => (
            number.map(|n| n == 0),
            "0 lets programs open the process that holds the secrets",
        ),
        ("lsa", "lmcompatibilitylevel") => (
            number.map(|n| n < 3),
            "below 3 sends the old LM and NTLMv1 answers",
        ),
        ("lsa", "nolmhash") => (number.map(|n| n == 0), "0 keeps LM hashes of passwords"),
        ("lsa", "disablerestrictedadmin") => (
            number.map(|n| n == 0),
            "0 lets remote desktop sign in with a hash in place of a password",
        ),
        ("lsa", "dsrmadminlogonbehavior") => (
            number.map(|n| n == 2),
            "2 lets the recovery account sign in over the network",
        ),
        ("lsa", "limitblankpassworduse") => (
            number.map(|n| n == 0),
            "0 lets accounts with no password sign in from the network",
        ),
        ("lsa", "restrictanonymous") => (
            number.map(|n| n == 0),
            "0 lets anyone list accounts and shares without signing in",
        ),
        ("lsa", "everyoneincludesanonymous") => (
            number.map(|n| n == 1),
            "1 gives those not signed in what Everyone has",
        ),
        ("lsa", "authentication packages") => (None, "libraries LSA loads to sign users in"),
        ("lsa", "security packages") => (None, "libraries LSA loads to secure connections"),
        ("lsa", "notification packages") => (
            None,
            "libraries LSA tells of each password change, with the password",
        ),
        ("outlook", "enableunsafeclientmailrules") => {
            (number.map(|n| n == 1), "1 lets a mail rule start a program")
        }
        ("backup_restore", _) => (None, "left out of backups and shadow copies"),
        _ => (None, ""),
    }
}

const LSA_VALUES: [&str; 11] = [
    "RunAsPPL",
    "LmCompatibilityLevel",
    "NoLMHash",
    "DisableRestrictedAdmin",
    "DsrmAdminLogonBehavior",
    "LimitBlankPasswordUse",
    "RestrictAnonymous",
    "EveryoneIncludesAnonymous",
    "Authentication Packages",
    "Security Packages",
    "Notification Packages",
];

fn setting(
    base: &Map<String, Value>,
    area: &str,
    key: &Key,
    path: &str,
    value: &hive::Value,
) -> Value {
    let mut entry = base.clone();
    entry.insert("area".into(), json!(area));
    entry.insert("key_path".into(), json!(path));
    entry.insert("key_last_write".into(), json!(key.last_write()));
    let number = put_value(&mut entry, value);
    let (notable, meaning) = judge(area, &value.name, number);
    entry.insert("notable".into(), json!(notable));
    entry.insert(
        "meaning".into(),
        json!((!meaning.is_empty()).then_some(meaning)),
    );
    Value::Object(entry)
}

fn security_machine(m: &MachineHive) -> Result<Vec<Value>, hive::HiveError> {
    let mut out = Vec::new();
    if m.kind != HiveKind::System {
        return Ok(out);
    }
    let current = current_control_set(&m.hive);
    for (number, set) in control_sets(&m.hive)? {
        let mut base = m.entry(&SETTING_FIELDS);
        base.insert("control_set".into(), json!(number));
        base.insert("current".into(), json!(current == Some(number)));
        let set_name = set.name();
        let wdigest = r"Control\SecurityProviders\WDigest";
        if let Some(key) = under(&set, wdigest)? {
            for value in key.values()? {
                out.push(setting(
                    &base,
                    "wdigest",
                    &key,
                    &format!(r"{set_name}\{wdigest}"),
                    &value,
                ));
            }
        }
        if let Some(key) = under(&set, r"Control\Lsa")? {
            let values = key.values()?;
            for wanted in LSA_VALUES {
                if let Some(value) = values.iter().find(|v| v.name.eq_ignore_ascii_case(wanted)) {
                    out.push(setting(
                        &base,
                        "lsa",
                        &key,
                        &format!(r"{set_name}\Control\Lsa"),
                        value,
                    ));
                }
            }
        }
        let backup = r"Control\BackupRestore";
        if let Some(key) = under(&set, backup)? {
            for list in key.subkeys()? {
                let path = format!(r"{set_name}\{backup}\{}", list.name());
                for value in list.values()? {
                    let mut entry = setting(&base, "backup_restore", &list, &path, &value);
                    if let Some(object) = entry.as_object_mut() {
                        object.insert("program".into(), json!(list.name()));
                    }
                    out.push(entry);
                }
            }
        }
    }
    Ok(out)
}

fn security_user(user: &UserHive) -> Result<Vec<Value>, hive::HiveError> {
    let mut out = Vec::new();
    let Some(office) = user.hive.open(r"Software\Microsoft\Office")? else {
        return Ok(out);
    };
    let mut base = user.entry(&SETTING_FIELDS);
    base.insert("hive".into(), json!("NTUSER"));
    for version in office.subkeys()? {
        let Some(key) = under(&version, r"Outlook\Security")? else {
            continue;
        };
        let path = format!(
            r"Software\Microsoft\Office\{}\Outlook\Security",
            version.name()
        );
        for value in key.values()? {
            if value
                .name
                .eq_ignore_ascii_case("EnableUnsafeClientMailRules")
            {
                out.push(setting(&base, "outlook", &key, &path, &value));
            }
        }
    }
    Ok(out)
}

impl Parser for SecuritySettings {
    fn artifact_id(&self) -> &'static str {
        "security_settings"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SETTING_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            entries.extend(security_machine(&m).map_err(|e| m.malformed(e))?);
        }
        for user in user_hives(sources)? {
            entries.extend(security_user(&user).map_err(|e| user.malformed(e))?);
        }
        Ok(entries)
    }
}

const IFEO: &str = r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const SILENT_EXIT: &str = r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
/// The libraries Windows itself uses to run 32-bit programs.
const WOW64_OWN: [&str; 3] = ["wow64cpu.dll", "wowarmhw.dll", "xtajit.dll"];

fn hijack(
    base: &Map<String, Value>,
    area: &str,
    program: Option<&str>,
    key: &Key,
    path: &str,
    value: &hive::Value,
    (notable, meaning): (Option<bool>, &str),
) -> Value {
    let mut entry = base.clone();
    entry.insert("area".into(), json!(area));
    entry.insert("program".into(), json!(program));
    entry.insert("key_path".into(), json!(path));
    entry.insert("key_last_write".into(), json!(key.last_write()));
    put_value(&mut entry, value);
    entry.insert("notable".into(), json!(notable));
    entry.insert("meaning".into(), json!(meaning));
    Value::Object(entry)
}

/// The values of an IFEO key (or one of its filter keys) that start
/// another program.
fn ifeo_values(
    base: &Map<String, Value>,
    program: &str,
    key: &Key,
    path: &str,
    out: &mut Vec<Value>,
) -> Result<(), hive::HiveError> {
    for value in key.values()? {
        let lower = value.name.to_ascii_lowercase();
        let (notable, meaning) = match lower.as_str() {
            "debugger" => (Some(true), "run in place of the program"),
            "globalflag" => (
                value.number().map(|n| n & 0x200 != 0),
                "0x200 has a program run when this one ends (see silent_process_exit)",
            ),
            "verifierdlls" => (Some(true), "libraries loaded into the program"),
            _ => continue,
        };
        out.push(hijack(
            base,
            "image_file_execution_options",
            Some(program),
            key,
            path,
            &value,
            (notable, meaning),
        ));
    }
    Ok(())
}

fn hijacks_software(m: &MachineHive) -> Result<Vec<Value>, hive::HiveError> {
    let mut out = Vec::new();
    if m.kind != HiveKind::Software {
        return Ok(out);
    }
    for (prefix, wow) in [("", false), (r"WOW6432Node\", true)] {
        let mut base = m.entry(&SETTING_FIELDS);
        base.insert("wow64".into(), json!(wow));
        let ifeo = format!("{prefix}{IFEO}");
        if let Some(key) = m.hive.open(&ifeo)? {
            for program in key.subkeys()? {
                let name = program.name();
                let path = format!(r"{ifeo}\{name}");
                ifeo_values(&base, &name, &program, &path, &mut out)?;
                // Filter keys: the same, for one path of the program.
                for filter in program.subkeys()? {
                    let filter_path = format!(r"{path}\{}", filter.name());
                    ifeo_values(&base, &name, &filter, &filter_path, &mut out)?;
                }
            }
        }
        let silent = format!("{prefix}{SILENT_EXIT}");
        if let Some(key) = m.hive.open(&silent)? {
            for program in key.subkeys()? {
                let name = program.name();
                let path = format!(r"{silent}\{name}");
                for value in program.values()? {
                    let lower = value.name.to_ascii_lowercase();
                    let (notable, meaning) = match lower.as_str() {
                        "monitorprocess" => (Some(true), "run when the program ends"),
                        "reportingmode" => (None, "what is done when the program ends"),
                        _ => continue,
                    };
                    out.push(hijack(
                        &base,
                        "silent_process_exit",
                        Some(&name),
                        &program,
                        &path,
                        &value,
                        (notable, meaning),
                    ));
                }
            }
        }
        let autorun = format!(r"{prefix}Microsoft\Command Processor");
        if let Some(key) = m.hive.open(&autorun)? {
            for value in key.values()? {
                if value.name.eq_ignore_ascii_case("AutoRun") {
                    out.push(hijack(
                        &base,
                        "command_processor",
                        None,
                        &key,
                        &autorun,
                        &value,
                        (
                            Some(!shown(&value).0.trim().is_empty()),
                            "run whenever cmd.exe starts",
                        ),
                    ));
                }
            }
        }
    }
    let base = m.entry(&SETTING_FIELDS);
    if let Some(wow64) = m.hive.open(r"Microsoft\Wow64")? {
        for kind in wow64.subkeys()? {
            let path = format!(r"Microsoft\Wow64\{}", kind.name());
            for value in kind.values()? {
                let text = shown(&value).0;
                let own = WOW64_OWN
                    .iter()
                    .any(|own| text.to_ascii_lowercase().ends_with(own));
                out.push(hijack(
                    &base,
                    "wow64",
                    None,
                    &kind,
                    &path,
                    &value,
                    (
                        Some(value.name.is_empty() && !own),
                        "the library that runs programs of another processor",
                    ),
                ));
            }
        }
    }
    Ok(out)
}

fn hijacks_user(user: &UserHive) -> Result<Vec<Value>, hive::HiveError> {
    let mut out = Vec::new();
    let path = r"Software\Microsoft\Command Processor";
    let Some(key) = user.hive.open(path)? else {
        return Ok(out);
    };
    let mut base = user.entry(&SETTING_FIELDS);
    base.insert("hive".into(), json!("NTUSER"));
    for value in key.values()? {
        if value.name.eq_ignore_ascii_case("AutoRun") {
            out.push(hijack(
                &base,
                "command_processor",
                None,
                &key,
                path,
                &value,
                (
                    Some(!shown(&value).0.trim().is_empty()),
                    "run whenever this user starts cmd.exe",
                ),
            ));
        }
    }
    Ok(out)
}

impl Parser for ProgramHijacks {
    fn artifact_id(&self) -> &'static str {
        "program_hijacks"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SETTING_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            entries.extend(hijacks_software(&m).map_err(|e| m.malformed(e))?);
        }
        for user in user_hives(sources)? {
            entries.extend(hijacks_user(&user).map_err(|e| user.malformed(e))?);
        }
        Ok(entries)
    }
}

const PROXY_FIELDS: [&str; 12] = [
    "source",
    "hive_state",
    "control_set",
    "current",
    "proxy_type",
    "protocol",
    "listen",
    "destination",
    "key_path",
    "key_last_write",
    "value_name",
    "value",
];

impl Parser for PortProxy {
    fn artifact_id(&self) -> &'static str {
        "port_proxy"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &PROXY_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            if m.kind != HiveKind::System {
                continue;
            }
            let current = current_control_set(&m.hive);
            for (number, set) in control_sets(&m.hive).map_err(|e| m.malformed(e))? {
                let base = r"Services\PortProxy";
                let Some(proxy) = under(&set, base).map_err(|e| m.malformed(e))? else {
                    continue;
                };
                for kind in proxy.subkeys().map_err(|e| m.malformed(e))? {
                    for protocol in kind.subkeys().map_err(|e| m.malformed(e))? {
                        let path =
                            format!(r"{}\{base}\{}\{}", set.name(), kind.name(), protocol.name());
                        for value in protocol.values().map_err(|e| m.malformed(e))? {
                            let mut entry = m.entry(&PROXY_FIELDS);
                            entry.insert("control_set".into(), json!(number));
                            entry.insert("current".into(), json!(current == Some(number)));
                            entry.insert("proxy_type".into(), json!(kind.name()));
                            entry.insert("protocol".into(), json!(protocol.name()));
                            let data = shown(&value).0;
                            entry.insert("listen".into(), json!(value.name.replace('/', ":")));
                            entry.insert("destination".into(), json!(data.replace('/', ":")));
                            entry.insert("key_path".into(), json!(path));
                            entry.insert("key_last_write".into(), json!(protocol.last_write()));
                            entry.insert("value_name".into(), json!(value.name));
                            entry.insert("value".into(), json!(data));
                            entries.push(Value::Object(entry));
                        }
                    }
                }
            }
        }
        Ok(entries)
    }
}

const LOGGING_FIELDS: [&str; 16] = [
    "source",
    "hive_state",
    "record",
    "control_set",
    "current",
    "name",
    "session",
    "provider_guid",
    "enabled",
    "enabled_property",
    "owning_publisher",
    "channel_type",
    "notable",
    "key_path",
    "key_last_write",
    "start",
];

impl Parser for LoggingSettings {
    fn artifact_id(&self) -> &'static str {
        "logging_settings"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &LOGGING_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let hives = machine_hives(sources)?;
        // Providers' names, by GUID, from SOFTWARE.
        let mut publishers: HashMap<String, String> = HashMap::new();
        let mut entries = Vec::new();
        for m in hives.iter().filter(|m| m.kind == HiveKind::Software) {
            let channels_path = r"Microsoft\Windows\CurrentVersion\WINEVT\Channels";
            if let Some(list) = m
                .hive
                .open(r"Microsoft\Windows\CurrentVersion\WINEVT\Publishers")
                .map_err(|e| m.malformed(e))?
            {
                for publisher in list.subkeys().map_err(|e| m.malformed(e))? {
                    let values = publisher.values().map_err(|e| m.malformed(e))?;
                    if let Some(name) = values
                        .iter()
                        .find(|v| v.name.is_empty())
                        .and_then(|v| v.string())
                    {
                        publishers.insert(publisher.name().to_ascii_lowercase(), name);
                    }
                }
            }
            let Some(channels) = m.hive.open(channels_path).map_err(|e| m.malformed(e))? else {
                continue;
            };
            for channel in channels.subkeys().map_err(|e| m.malformed(e))? {
                let values = channel.values().map_err(|e| m.malformed(e))?;
                let get = |name: &str| values.iter().find(|v| v.name.eq_ignore_ascii_case(name));
                let enabled = get("Enabled").and_then(|v| v.number());
                let mut entry = m.entry(&LOGGING_FIELDS);
                entry.insert("record".into(), json!("channel"));
                entry.insert("name".into(), json!(channel.name()));
                entry.insert("enabled".into(), json!(enabled));
                entry.insert(
                    "owning_publisher".into(),
                    json!(get("OwningPublisher").and_then(|v| v.string())),
                );
                entry.insert(
                    "channel_type".into(),
                    json!(get("Type").and_then(|v| v.number())),
                );
                entry.insert("notable".into(), json!(enabled.map(|n| n == 0)));
                entry.insert(
                    "key_path".into(),
                    json!(format!(r"{channels_path}\{}", channel.name())),
                );
                entry.insert("key_last_write".into(), json!(channel.last_write()));
                entries.push(Value::Object(entry));
            }
        }
        for m in hives.iter().filter(|m| m.kind == HiveKind::System) {
            let current = current_control_set(&m.hive);
            for (number, set) in control_sets(&m.hive).map_err(|e| m.malformed(e))? {
                let base = r"Control\WMI\Autologger";
                let Some(loggers) = under(&set, base).map_err(|e| m.malformed(e))? else {
                    continue;
                };
                for session in loggers.subkeys().map_err(|e| m.malformed(e))? {
                    let session_name = session.name();
                    let session_path = format!(r"{}\{base}\{session_name}", set.name());
                    let values = session.values().map_err(|e| m.malformed(e))?;
                    let start = values
                        .iter()
                        .find(|v| v.name.eq_ignore_ascii_case("Start"))
                        .and_then(|v| v.number());
                    let mut entry = m.entry(&LOGGING_FIELDS);
                    entry.insert("record".into(), json!("session"));
                    entry.insert("control_set".into(), json!(number));
                    entry.insert("current".into(), json!(current == Some(number)));
                    entry.insert("session".into(), json!(session_name));
                    entry.insert("name".into(), json!(session_name));
                    entry.insert("start".into(), json!(start));
                    entry.insert(
                        "notable".into(),
                        json!(session_name
                            .starts_with("EventLog-")
                            .then(|| start == Some(0))),
                    );
                    entry.insert("key_path".into(), json!(session_path));
                    entry.insert("key_last_write".into(), json!(session.last_write()));
                    entries.push(Value::Object(entry));
                    for provider in session.subkeys().map_err(|e| m.malformed(e))? {
                        let guid = provider.name();
                        let values = provider.values().map_err(|e| m.malformed(e))?;
                        let get = |name: &str| {
                            values
                                .iter()
                                .find(|v| v.name.eq_ignore_ascii_case(name))
                                .and_then(|v| v.number())
                        };
                        let enabled = get("Enabled");
                        let mut entry = m.entry(&LOGGING_FIELDS);
                        entry.insert("record".into(), json!("provider"));
                        entry.insert("control_set".into(), json!(number));
                        entry.insert("current".into(), json!(current == Some(number)));
                        entry.insert("session".into(), json!(session_name));
                        entry.insert("provider_guid".into(), json!(guid));
                        entry.insert(
                            "name".into(),
                            json!(publishers.get(&guid.to_ascii_lowercase())),
                        );
                        entry.insert("enabled".into(), json!(enabled));
                        entry.insert("enabled_property".into(), json!(get("EnableProperty")));
                        entry.insert("notable".into(), json!(enabled.map(|n| n == 0)));
                        entry.insert("key_path".into(), json!(format!(r"{session_path}\{guid}")));
                        entry.insert("key_last_write".into(), json!(provider.last_write()));
                        entries.push(Value::Object(entry));
                        // The keys below a provider: its event filters
                        // (`Filters`, whose `Enabled` 1 keeps the events it
                        // names out of the log), at any depth.
                        let mut below: Vec<(Key, String, usize)> = provider
                            .subkeys()
                            .map_err(|e| m.malformed(e))?
                            .into_iter()
                            .map(|k| {
                                let path = format!(r"{session_path}\{guid}\{}", k.name());
                                (k, path, 1)
                            })
                            .collect();
                        while let Some((key, path, depth)) = below.pop() {
                            let values = key.values().map_err(|e| m.malformed(e))?;
                            let enabled = values
                                .iter()
                                .find(|v| v.name.eq_ignore_ascii_case("Enabled"))
                                .and_then(|v| v.number());
                            let mut entry = m.entry(&LOGGING_FIELDS);
                            entry.insert("record".into(), json!("filter"));
                            entry.insert("control_set".into(), json!(number));
                            entry.insert("current".into(), json!(current == Some(number)));
                            entry.insert("session".into(), json!(session_name));
                            entry.insert("provider_guid".into(), json!(guid));
                            entry.insert(
                                "name".into(),
                                json!(publishers.get(&guid.to_ascii_lowercase())),
                            );
                            entry.insert("enabled".into(), json!(enabled));
                            entry.insert("key_path".into(), json!(path));
                            entry.insert("key_last_write".into(), json!(key.last_write()));
                            entries.push(Value::Object(entry));
                            // A hive's keys are a tree; the limit only keeps
                            // a damaged hive from leading round in a circle.
                            if depth < MAX_DEPTH {
                                for sub in key.subkeys().map_err(|e| m.malformed(e))? {
                                    let sub_path = format!(r"{path}\{}", sub.name());
                                    below.push((sub, sub_path, depth + 1));
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(entries)
    }
}

/// How deep below a provider its keys are followed.
const MAX_DEPTH: usize = 16;

const TOOL_FIELDS: [&str; 9] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "tool",
    "eula_accepted",
    "first_run",
    "key_path",
    "key_last_write",
];

impl Parser for SysinternalsTools {
    fn artifact_id(&self) -> &'static str {
        "sysinternals_tools"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &TOOL_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let Some(tools) = user
                .hive
                .open(r"Software\Sysinternals")
                .map_err(|e| user.malformed(e))?
            else {
                continue;
            };
            for tool in tools.subkeys().map_err(|e| user.malformed(e))? {
                let values = tool.values().map_err(|e| user.malformed(e))?;
                let accepted = values
                    .iter()
                    .find(|v| v.name.eq_ignore_ascii_case("EulaAccepted"))
                    .and_then(|v| v.number());
                let mut entry = user.entry(&TOOL_FIELDS);
                entry.insert("tool".into(), json!(tool.name()));
                entry.insert("eula_accepted".into(), json!(accepted.map(|n| n == 1)));
                entry.insert(
                    "first_run".into(),
                    json!((accepted == Some(1)).then(|| tool.last_write())),
                );
                entry.insert(
                    "key_path".into(),
                    json!(format!(r"Software\Sysinternals\{}", tool.name())),
                );
                entry.insert("key_last_write".into(), json!(tool.last_write()));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

const SSH_FIELDS: [&str; 17] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "client",
    "record",
    "session",
    "host",
    "port",
    "user_name",
    "protocol",
    "proxy_host",
    "host_key_type",
    "host_key",
    "has_saved_password",
    "key_path",
    "key_last_write",
];

/// A session's name as PuTTY and WinSCP keep it: `%20` for a space and so
/// on.
fn unescape(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(b) = name
                .get(i + 1..i + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Parser for SshClients {
    fn artifact_id(&self) -> &'static str {
        "ssh_clients"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SSH_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let mut add = |entry: Map<String, Value>| entries.push(Value::Object(entry));
            let get = |values: &[hive::Value], name: &str| -> Option<hive::Value> {
                values
                    .iter()
                    .find(|v| v.name.eq_ignore_ascii_case(name))
                    .cloned()
            };
            let text = |v: Option<hive::Value>| v.map(|v| shown(&v).0).filter(|t| !t.is_empty());
            // PuTTY's sessions.
            let putty = r"Software\SimonTatham\PuTTY\Sessions";
            if let Some(sessions) = user.hive.open(putty).map_err(|e| user.malformed(e))? {
                for session in sessions.subkeys().map_err(|e| user.malformed(e))? {
                    let values = session.values().map_err(|e| user.malformed(e))?;
                    let mut entry = user.entry(&SSH_FIELDS);
                    entry.insert("client".into(), json!("PuTTY"));
                    entry.insert("record".into(), json!("session"));
                    entry.insert("session".into(), json!(unescape(&session.name())));
                    entry.insert("host".into(), json!(text(get(&values, "HostName"))));
                    entry.insert(
                        "port".into(),
                        json!(get(&values, "PortNumber").and_then(|v| v.number())),
                    );
                    entry.insert("user_name".into(), json!(text(get(&values, "UserName"))));
                    entry.insert("protocol".into(), json!(text(get(&values, "Protocol"))));
                    entry.insert("proxy_host".into(), json!(text(get(&values, "ProxyHost"))));
                    entry.insert(
                        "key_path".into(),
                        json!(format!(r"{putty}\{}", session.name())),
                    );
                    entry.insert("key_last_write".into(), json!(session.last_write()));
                    add(entry);
                }
            }
            // The host keys PuTTY has accepted: `type@port:host`.
            let keys = r"Software\SimonTatham\PuTTY\SshHostKeys";
            if let Some(key) = user.hive.open(keys).map_err(|e| user.malformed(e))? {
                for value in key.values().map_err(|e| user.malformed(e))? {
                    let (kind, rest) = value.name.split_once('@').unwrap_or(("", &value.name));
                    let (port, host) = rest.split_once(':').unwrap_or(("", rest));
                    let mut entry = user.entry(&SSH_FIELDS);
                    entry.insert("client".into(), json!("PuTTY"));
                    entry.insert("record".into(), json!("host_key"));
                    entry.insert("host".into(), json!(host));
                    entry.insert("port".into(), json!(port.parse::<u64>().ok()));
                    entry.insert("host_key_type".into(), json!(kind));
                    entry.insert("host_key".into(), json!(shown(&value).0));
                    entry.insert("key_path".into(), json!(keys));
                    entry.insert("key_last_write".into(), json!(key.last_write()));
                    add(entry);
                }
            }
            // WinSCP's sessions.
            let winscp = r"Software\Martin Prikryl\WinSCP 2\Sessions";
            if let Some(sessions) = user.hive.open(winscp).map_err(|e| user.malformed(e))? {
                for session in sessions.subkeys().map_err(|e| user.malformed(e))? {
                    let values = session.values().map_err(|e| user.malformed(e))?;
                    let mut entry = user.entry(&SSH_FIELDS);
                    entry.insert("client".into(), json!("WinSCP"));
                    entry.insert("record".into(), json!("session"));
                    entry.insert("session".into(), json!(unescape(&session.name())));
                    entry.insert("host".into(), json!(text(get(&values, "HostName"))));
                    entry.insert(
                        "port".into(),
                        json!(get(&values, "PortNumber").and_then(|v| v.number())),
                    );
                    entry.insert("user_name".into(), json!(text(get(&values, "UserName"))));
                    entry.insert(
                        "protocol".into(),
                        json!(get(&values, "FSProtocol").and_then(|v| v.number()).map(
                            |n| match n {
                                0 => "SCP".to_string(),
                                2 => "SFTP".to_string(),
                                5 => "FTP".to_string(),
                                6 => "WebDAV".to_string(),
                                7 => "S3".to_string(),
                                other => other.to_string(),
                            }
                        )),
                    );
                    entry.insert(
                        "has_saved_password".into(),
                        json!(get(&values, "Password").is_some()),
                    );
                    entry.insert(
                        "key_path".into(),
                        json!(format!(r"{winscp}\{}", session.name())),
                    );
                    entry.insert("key_last_write".into(), json!(session.last_write()));
                    add(entry);
                }
            }
        }
        Ok(entries)
    }
}

const DRIVE_FIELDS: [&str; 13] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "record",
    "drive",
    "remote_path",
    "user_name",
    "provider",
    "connection_type",
    "position",
    "key_path",
    "key_last_write",
];

impl Parser for MappedDrives {
    fn artifact_id(&self) -> &'static str {
        "mapped_drives"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &DRIVE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            if let Some(network) = user.hive.open("Network").map_err(|e| user.malformed(e))? {
                for drive in network.subkeys().map_err(|e| user.malformed(e))? {
                    let values = drive.values().map_err(|e| user.malformed(e))?;
                    let get =
                        |name: &str| values.iter().find(|v| v.name.eq_ignore_ascii_case(name));
                    let mut entry = user.entry(&DRIVE_FIELDS);
                    entry.insert("record".into(), json!("mapped"));
                    entry.insert(
                        "drive".into(),
                        json!(format!("{}:", drive.name().to_uppercase())),
                    );
                    entry.insert(
                        "remote_path".into(),
                        json!(get("RemotePath").and_then(|v| v.string())),
                    );
                    entry.insert(
                        "user_name".into(),
                        json!(get("UserName")
                            .and_then(|v| v.string())
                            .filter(|t| !t.is_empty())),
                    );
                    entry.insert(
                        "provider".into(),
                        json!(get("ProviderName").and_then(|v| v.string())),
                    );
                    entry.insert(
                        "connection_type".into(),
                        json!(get("ConnectionType").and_then(|v| v.number())),
                    );
                    entry.insert(
                        "key_path".into(),
                        json!(format!(r"Network\{}", drive.name())),
                    );
                    entry.insert("key_last_write".into(), json!(drive.last_write()));
                    entries.push(Value::Object(entry));
                }
            }
            let mru = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Map Network Drive MRU";
            if let Some(key) = user.hive.open(mru).map_err(|e| user.malformed(e))? {
                let values = key.values().map_err(|e| user.malformed(e))?;
                let order = values
                    .iter()
                    .find(|v| v.name.eq_ignore_ascii_case("MRUList"))
                    .and_then(|v| v.string())
                    .unwrap_or_default();
                for value in values.iter().filter(|v| v.name.len() == 1) {
                    let position = order.find(&value.name).map(|p| p as u64 + 1);
                    let mut entry = user.entry(&DRIVE_FIELDS);
                    entry.insert("record".into(), json!("typed"));
                    entry.insert("remote_path".into(), json!(value.string()));
                    entry.insert("position".into(), json!(position));
                    entry.insert("key_path".into(), json!(mru));
                    entry.insert("key_last_write".into(), json!(key.last_write()));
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
    use crate::hive::build::{Builder, Data};

    const T: u64 = 133_537_248_000_000_000;
    const T_MS: i64 = 1_709_251_200_000;

    fn chain(b: &mut Builder, path: &str, leaf: u32) -> u32 {
        let mut child = leaf;
        for name in path.rsplit('\\') {
            child = b.key(name, T, &[], &[child]);
        }
        child
    }

    fn multi(items: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for item in items {
            for unit in item.encode_utf16().chain([0]) {
                out.extend_from_slice(&unit.to_le_bytes());
            }
        }
        out.extend_from_slice(&[0, 0]);
        out
    }

    const SYSTEM: &str = r"C:\Windows\System32\config\SYSTEM";
    const SOFTWARE: &str = r"C:\Windows\System32\config\SOFTWARE";
    const NTUSER: &str = r"C:\Users\ada\NTUSER.DAT";

    /// A SYSTEM hive with one control set, `ControlSet001`, current, under
    /// which `build` puts its keys.
    fn system(build: impl FnOnce(&mut Builder) -> Vec<u32>) -> SourceFile {
        let mut b = Builder::new();
        let children = build(&mut b);
        let set = b.key("ControlSet001", T, &[], &children);
        let current = b.value("Current", Data::Dword(1));
        let select = b.key("Select", T, &[current], &[]);
        let root = b.key("ROOT", T, &[], &[set, select]);
        SourceFile::from_bytes(SYSTEM, b.finish(root, 1, 1))
    }

    fn hive_at(path: &str, build: impl FnOnce(&mut Builder) -> Vec<u32>) -> SourceFile {
        let mut b = Builder::new();
        let children = build(&mut b);
        let root = b.key("ROOT", T, &[], &children);
        SourceFile::from_bytes(path, b.finish(root, 1, 1))
    }

    #[test]
    fn security_values_say_what_they_mean_and_which_weaken_the_machine() {
        let sys = system(|b| {
            let wdigest = [b.value("UseLogonCredential", Data::Dword(1))];
            let wdigest = b.key("WDigest", T, &wdigest, &[]);
            let providers = b.key("SecurityProviders", T, &[], &[wdigest]);
            let packages = multi(&["scecli", "evil"]);
            let lsa = [
                b.value("RunAsPPL", Data::Dword(1)),
                b.value("LmCompatibilityLevel", Data::Dword(1)),
                b.value("Notification Packages", Data::Raw(7, packages)),
                b.value("Unrelated", Data::Dword(5)),
            ];
            let lsa = b.key("Lsa", T, &lsa, &[]);
            let excluded = multi(&[r"C:\tools\* /s"]);
            let left_out = [b.value("Mine", Data::Raw(7, excluded))];
            let left_out = b.key("FilesNotToSnapshot", T, &left_out, &[]);
            let backup = b.key("BackupRestore", T, &[], &[left_out]);
            vec![b.key("Control", T, &[], &[providers, lsa, backup])]
        });
        let user = hive_at(NTUSER, |b| {
            let rules = [b.value("EnableUnsafeClientMailRules", Data::Dword(1))];
            let security = b.key("Security", T, &rules, &[]);
            let outlook = b.key("Outlook", T, &[], &[security]);
            let version = b.key("16.0", T, &[], &[outlook]);
            vec![chain(b, r"Software\Microsoft\Office", version)]
        });
        let entries = SecuritySettings.parse(&[sys, user]).unwrap();
        crate::assert_declared_fields("security_settings", &SETTING_FIELDS, &entries);
        let find = |name: &str| {
            entries
                .iter()
                .find(|e| e["value_name"] == name)
                .unwrap_or_else(|| panic!("{name}"))
        };
        assert_eq!(entries.len(), 6);
        let wdigest = find("UseLogonCredential");
        assert_eq!(wdigest["area"], "wdigest");
        assert_eq!(wdigest["notable"], true);
        assert_eq!(wdigest["control_set"], 1);
        assert_eq!(wdigest["current"], true);
        assert_eq!(wdigest["hive"], "SYSTEM");
        assert_eq!(
            wdigest["key_path"],
            r"ControlSet001\Control\SecurityProviders\WDigest"
        );
        assert_eq!(wdigest["key_last_write"], T_MS);
        assert_eq!(find("RunAsPPL")["notable"], false);
        assert_eq!(find("LmCompatibilityLevel")["notable"], true);
        let packages = find("Notification Packages");
        assert_eq!(packages["notable"], Value::Null);
        assert!(packages["value"].as_str().unwrap().contains("evil"));
        assert_eq!(packages["value_type"], "REG_MULTI_SZ");
        let backup = find("Mine");
        assert_eq!(backup["area"], "backup_restore");
        assert_eq!(backup["program"], "FilesNotToSnapshot");
        let outlook = find("EnableUnsafeClientMailRules");
        assert_eq!(outlook["notable"], true);
        assert_eq!(outlook["hive"], "NTUSER");
        assert_eq!(outlook["user"], "ada");
    }

    #[test]
    fn programs_started_in_place_of_others_are_found() {
        let soft = hive_at(SOFTWARE, |b| {
            let debugger = [b.value("Debugger", Data::Text(r"C:\x\cmd.exe"))];
            let sethc = b.key("sethc.exe", T, &debugger, &[]);
            let flag = [
                b.value("GlobalFlag", Data::Dword(0x200)),
                b.value("UseFilter", Data::Dword(1)),
            ];
            let verifier = [b.value("VerifierDlls", Data::Text("hook.dll"))];
            let filter = b.key("filter0", T, &verifier, &[]);
            let notepad = b.key("notepad.exe", T, &flag, &[filter]);
            let ifeo = b.key("Image File Execution Options", T, &[], &[sethc, notepad]);
            let monitor = [
                b.value("MonitorProcess", Data::Text(r"C:\x\back.exe")),
                b.value("ReportingMode", Data::Dword(1)),
            ];
            let watched = b.key("notepad.exe", T, &monitor, &[]);
            let silent = b.key("SilentProcessExit", T, &[], &[watched]);
            let current = b.key("CurrentVersion", T, &[], &[ifeo, silent]);
            let nt = b.key("Windows NT", T, &[], &[current]);
            let autorun = [b.value("AutoRun", Data::Text("start x.exe"))];
            let cmd = b.key("Command Processor", T, &autorun, &[]);
            let own = [b.value("", Data::Text("wow64cpu.dll"))];
            let x86 = b.key("x86", T, &own, &[]);
            let other = [b.value("", Data::Text("other.dll"))];
            let arm = b.key("arm", T, &other, &[]);
            let wow64 = b.key("Wow64", T, &[], &[x86, arm]);
            let microsoft = b.key("Microsoft", T, &[], &[nt, cmd, wow64]);
            vec![microsoft]
        });
        let entries = ProgramHijacks.parse(&[soft]).unwrap();
        crate::assert_declared_fields("program_hijacks", &SETTING_FIELDS, &entries);
        let by = |name: &str| -> Vec<&Value> {
            entries.iter().filter(|e| e["value_name"] == name).collect()
        };
        assert_eq!(entries.len(), 8);
        let debugger = by("Debugger")[0];
        assert_eq!(debugger["program"], "sethc.exe");
        assert_eq!(debugger["notable"], true);
        assert_eq!(debugger["wow64"], false);
        assert_eq!(by("GlobalFlag")[0]["notable"], true);
        let verifier = by("VerifierDlls")[0];
        assert_eq!(verifier["program"], "notepad.exe");
        assert!(verifier["key_path"]
            .as_str()
            .unwrap()
            .ends_with(r"notepad.exe\filter0"));
        assert_eq!(by("MonitorProcess")[0]["area"], "silent_process_exit");
        assert_eq!(by("ReportingMode")[0]["notable"], Value::Null);
        assert_eq!(by("AutoRun")[0]["notable"], true);
        let wow = by("");
        assert_eq!(wow.len(), 2);
        assert_eq!(wow[0]["notable"], false);
        assert_eq!(wow[1]["notable"], true);
    }

    #[test]
    fn each_forwarding_rule_is_an_entry() {
        let sys = system(|b| {
            let rule = [b.value("0.0.0.0/4444", Data::Text("10.0.0.5/3389"))];
            let tcp = b.key("tcp", T, &rule, &[]);
            let kind = b.key("v4tov4", T, &[], &[tcp]);
            let proxy = b.key("PortProxy", T, &[], &[kind]);
            vec![b.key("Services", T, &[], &[proxy])]
        });
        let entries = PortProxy.parse(&[sys]).unwrap();
        crate::assert_declared_fields("port_proxy", &PROXY_FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let rule = &entries[0];
        assert_eq!(rule["proxy_type"], "v4tov4");
        assert_eq!(rule["protocol"], "tcp");
        assert_eq!(rule["listen"], "0.0.0.0:4444");
        assert_eq!(rule["destination"], "10.0.0.5:3389");
        assert_eq!(rule["current"], true);
    }

    #[test]
    fn logs_and_their_providers_say_whether_they_are_switched_on() {
        let soft = hive_at(SOFTWARE, |b| {
            let name = [b.value("", Data::Text("Microsoft-Windows-Kernel-General"))];
            let publisher = b.key("{A68CA8B7-004F-D7B6-A698-07E2DE0F1F5D}", T, &name, &[]);
            let publishers = b.key("Publishers", T, &[], &[publisher]);
            let off = [
                b.value("Enabled", Data::Dword(0)),
                b.value("OwningPublisher", Data::Text("{X}")),
            ];
            let channel = b.key("Microsoft-Windows-PowerShell/Operational", T, &off, &[]);
            let channels = b.key("Channels", T, &[], &[channel]);
            let winevt = b.key("WINEVT", T, &[], &[publishers, channels]);
            vec![chain(b, r"Microsoft\Windows\CurrentVersion", winevt)]
        });
        let sys = system(|b| {
            let on = [b.value("Enabled", Data::Dword(1))];
            let filtering = [b.value("Enabled", Data::Dword(1))];
            let filters = b.key("Filters", T, &filtering, &[]);
            let provider = b.key("{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}", T, &on, &[filters]);
            let start = [b.value("Start", Data::Dword(1))];
            let session = b.key("EventLog-System", T, &start, &[provider]);
            let loggers = b.key("Autologger", T, &[], &[session]);
            let wmi = b.key("WMI", T, &[], &[loggers]);
            vec![b.key("Control", T, &[], &[wmi])]
        });
        let entries = LoggingSettings.parse(&[sys, soft]).unwrap();
        crate::assert_declared_fields("logging_settings", &LOGGING_FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        let channel = &entries[0];
        assert_eq!(channel["record"], "channel");
        assert_eq!(channel["enabled"], 0);
        assert_eq!(channel["notable"], true);
        assert_eq!(channel["owning_publisher"], "{X}");
        assert_eq!(entries[1]["record"], "session");
        assert_eq!(entries[1]["notable"], false);
        let provider = &entries[2];
        assert_eq!(provider["record"], "provider");
        assert_eq!(provider["name"], "Microsoft-Windows-Kernel-General");
        assert_eq!(provider["session"], "EventLog-System");
        assert_eq!(provider["notable"], false);
        let filter = &entries[3];
        assert_eq!(filter["record"], "filter");
        assert_eq!(filter["enabled"], 1);
        assert_eq!(filter["name"], "Microsoft-Windows-Kernel-General");
        assert_eq!(filter["notable"], Value::Null);
        assert!(filter["key_path"]
            .as_str()
            .unwrap()
            .ends_with(r"EventLog-System\{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}\Filters"));
    }

    #[test]
    fn a_sysinternals_tool_was_first_run_when_its_licence_was_accepted() {
        let user = hive_at(NTUSER, |b| {
            let accepted = [b.value("EulaAccepted", Data::Dword(1))];
            let tool = b.key("PsExec", T, &accepted, &[]);
            vec![chain(b, r"Software\Sysinternals", tool)]
        });
        let entries = SysinternalsTools.parse(&[user]).unwrap();
        crate::assert_declared_fields("sysinternals_tools", &TOOL_FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["tool"], "PsExec");
        assert_eq!(entries[0]["eula_accepted"], true);
        assert_eq!(entries[0]["first_run"], T_MS);
        assert_eq!(entries[0]["user"], "ada");
    }

    #[test]
    fn ssh_sessions_and_host_keys_are_entries_without_passwords() {
        let user = hive_at(NTUSER, |b| {
            let values = [
                b.value("HostName", Data::Text("10.0.0.9")),
                b.value("PortNumber", Data::Dword(22)),
                b.value("UserName", Data::Text("root")),
                b.value("Protocol", Data::Text("ssh")),
            ];
            let session = b.key("my%20box", T, &values, &[]);
            let sessions = b.key("Sessions", T, &[], &[session]);
            let key = [b.value("ssh-ed25519@22:10.0.0.9", Data::Text("0x1,0x2"))];
            let keys = b.key("SshHostKeys", T, &key, &[]);
            let putty = b.key("PuTTY", T, &[], &[sessions, keys]);
            let tatham = b.key("SimonTatham", T, &[], &[putty]);
            let scp_values = [
                b.value("HostName", Data::Text("files.example")),
                b.value("FSProtocol", Data::Dword(2)),
                b.value("Password", Data::Text("A35C...")),
            ];
            let scp = b.key("ada@files", T, &scp_values, &[]);
            let scp_sessions = b.key("Sessions", T, &[], &[scp]);
            let winscp = b.key("WinSCP 2", T, &[], &[scp_sessions]);
            let prikryl = b.key("Martin Prikryl", T, &[], &[winscp]);
            vec![b.key("Software", T, &[], &[tatham, prikryl])]
        });
        let entries = SshClients.parse(&[user]).unwrap();
        crate::assert_declared_fields("ssh_clients", &SSH_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["session"], "my box");
        assert_eq!(entries[0]["port"], 22);
        assert_eq!(entries[0]["user_name"], "root");
        assert_eq!(entries[1]["record"], "host_key");
        assert_eq!(entries[1]["host"], "10.0.0.9");
        assert_eq!(entries[1]["host_key_type"], "ssh-ed25519");
        assert_eq!(entries[2]["client"], "WinSCP");
        assert_eq!(entries[2]["protocol"], "SFTP");
        assert_eq!(entries[2]["has_saved_password"], true);
        assert!(!entries.iter().any(|e| e.to_string().contains("A35C")));
    }

    #[test]
    fn mapped_drives_and_typed_folders_are_entries() {
        let user = hive_at(NTUSER, |b| {
            let drive_values = [
                b.value("RemotePath", Data::Text(r"\\server\share")),
                b.value("UserName", Data::Text("")),
                b.value("ConnectionType", Data::Dword(1)),
            ];
            let drive = b.key("z", T, &drive_values, &[]);
            let network = b.key("Network", T, &[], &[drive]);
            let mru = [
                b.value("a", Data::Text(r"\\old\one")),
                b.value("b", Data::Text(r"\\new\two")),
                b.value("MRUList", Data::Text("ba")),
            ];
            let mru = b.key("Map Network Drive MRU", T, &mru, &[]);
            let explorer = chain(
                b,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer",
                mru,
            );
            vec![network, explorer]
        });
        let entries = MappedDrives.parse(&[user]).unwrap();
        crate::assert_declared_fields("mapped_drives", &DRIVE_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["drive"], "Z:");
        assert_eq!(entries[0]["remote_path"], r"\\server\share");
        assert_eq!(entries[0]["user_name"], Value::Null);
        let typed: Vec<_> = entries.iter().filter(|e| e["record"] == "typed").collect();
        assert_eq!(typed[0]["remote_path"], r"\\old\one");
        assert_eq!(typed[0]["position"], 2);
        assert_eq!(typed[1]["position"], 1);
    }
}
