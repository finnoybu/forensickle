//! Who else has a hand on a Mac: the settings an organisation manages,
//! the ways in from another machine, the helpers that run as root, and
//! the traces `sudo` and Gatekeeper leave.
//!
//! `managed_preferences`: one entry for each setting pushed to the Mac
//! by a configuration profile: `scope` (`machine` or `user`),
//! `managed_user` (whose it is, where it is a user's), `domain` (the
//! program the setting is for), `key` and `value`.
//!
//! `remote_management`: one entry for each setting of screen sharing
//! and remote management: `key` and `value`. The file that holds the
//! screen sharing password is said to be there (`key` is
//! `vnc_password`, `withheld` true) and its content is not given. A
//! file whose being there is what switches the service on gives `key`
//! `enabled`.
//!
//! `privileged_helper_tools`: one entry for each program installed to
//! run as root on behalf of an application: `kind` (`mach_o`,
//! `universal`, `script` or `other`) and `sha256`.
//!
//! `sudo_timestamps`: one entry for each record `sudo` keeps so as not
//! to ask for a password again. The file is named for the user, and
//! its `file_modified` is when that user last used `sudo`.
//!   sudo_user             the user the file is for
//!   record_type           `global`, `tty`, `ppid` or `lock`
//!   disabled, any_user    the record's flags
//!   auth_user_id          who gave the password
//!   session_id            the terminal session it was given in
//!   session_started       when that session's first process started
//!   authenticated         when the password was last given there
//!   terminal_or_parent    the terminal's device number, or the parent
//!                         process, by `record_type`
//!   session_started_since_boot, authenticated_since_boot
//!                         on Linux, where `sudo` counts both times from
//!                         when the machine started and not as a date:
//!                         milliseconds since then. `session_started` and
//!                         `authenticated` are empty there. The files are
//!                         in `/run`, which is emptied at each start, so
//!                         the start is the one the machine was in when
//!                         collected. On Linux a file may be named for
//!                         the user's number, not their name
//!   The Rust `sudo` (sudo-rs, the default on Ubuntu from 25.10) keeps
//!   files of its own form in `/run/sudo-rs/ts`: a magic number and a
//!   version, then `tty` and `ppid` records. Those are read into the
//!   same fields, with `any_user` empty (it has no such flag) and both
//!   times counted from the machine's start, to the millisecond.
//!
//! `gatekeeper_last_rejection`: one entry for the last program
//! Gatekeeper refused, where it has refused one: `rejected_at`,
//! `malware_type`, and all the file says in `details`.
//!
//! `configuration_profiles`: one entry for each file of the store of
//! configuration profiles: `item` (the file's name), `meaning` for the
//! files whose being there says something (whether the Mac is enrolled
//! in device management, whether profiles are installed), and what a
//! file that is a list of settings holds, in `details`.
//!
//! `startup_items`: one entry for each file of a startup item, the way
//! of starting a program with the machine that came before launchd:
//! `item` (the item's folder), `kind` (`settings` for its list of
//! settings, else what kind of program the file is), `description`,
//! `provides` and `requires` from the settings, and `sha256`.
//!
//! `dhcp_leases`: one entry for each lease the Mac was given: the
//! address it had on a network, and that network's router.
//!   interface             the interface, from the file's name
//!   ip_address, lease_start, lease_length (seconds)
//!   router_ip, router_mac the router, which tells one network from
//!                         another
//!   ssid                  of a wireless network, its name
//!   details               what else the file says, by key

use forensickle_core::Platform;
use serde_json::{json, Value};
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

fields!(MANAGED_FIELDS: "scope", "managed_user", "domain", "key", "value");

pub struct ManagedPreferences;

impl Parser for ManagedPreferences {
    fn artifact_id(&self) -> &'static str {
        "managed_preferences"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        MANAGED_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            // A user's settings are in a folder named for the user.
            let under = source
                .original_path
                .split_once("/Managed Preferences/")
                .map_or("", |(_, under)| under);
            let user = under.split_once('/').map(|(user, _)| user);
            let file = file_name(&source.original_path);
            let domain = file.strip_suffix(".plist").unwrap_or(file);
            let top = match plist::read(&bytes_of(source)?) {
                Ok(top) => top,
                Err(why) => {
                    entries.push(failed(source, MANAGED_FIELDS, why));
                    continue;
                }
            };
            for (key, value) in top.pairs() {
                let mut entry = begin(source, MANAGED_FIELDS);
                entry.insert(
                    "scope".into(),
                    json!(if user.is_some() { "user" } else { "machine" }),
                );
                entry.insert("managed_user".into(), json!(user));
                entry.insert("domain".into(), json!(domain));
                entry.insert("key".into(), json!(key));
                entry.insert("value".into(), value.to_json());
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

fields!(REMOTE_FIELDS: "key", "value", "withheld");

pub struct RemoteManagement;

impl Parser for RemoteManagement {
    fn artifact_id(&self) -> &'static str {
        "remote_management"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        REMOTE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let one = |key: &str, value: Value, withheld: bool| {
                let mut entry = begin(source, REMOTE_FIELDS);
                entry.insert("key".into(), json!(key));
                entry.insert("value".into(), value);
                entry.insert("withheld".into(), json!(withheld));
                Value::Object(entry)
            };
            let path = &source.original_path;
            if path.ends_with("VNCSettings.txt") {
                entries.push(one("vnc_password", Value::Null, true));
            } else if path.ends_with(".launchd") {
                entries.push(one("enabled", json!(text_of(source)?.trim()), false));
            } else {
                match plist::read(&bytes_of(source)?) {
                    Ok(top) => {
                        for (key, value) in top.pairs() {
                            entries.push(one(key, value.to_json(), false));
                        }
                    }
                    Err(why) => entries.push(failed(source, REMOTE_FIELDS, why)),
                }
            }
        }
        Ok(entries)
    }
}

fields!(HELPER_FIELDS: "kind", "sha256");

/// What kind of program a file is, by how it begins.
fn program_kind(bytes: &[u8]) -> &'static str {
    match bytes.get(..4) {
        Some([0xcf, 0xfa, 0xed, 0xfe] | [0xce, 0xfa, 0xed, 0xfe]) => "mach_o",
        Some([0xca, 0xfe, 0xba, 0xbe] | [0xca, 0xfe, 0xba, 0xbf]) => "universal",
        Some([b'#', b'!', ..]) => "script",
        _ => "other",
    }
}

pub struct PrivilegedHelperTools;

impl Parser for PrivilegedHelperTools {
    fn artifact_id(&self) -> &'static str {
        "privileged_helper_tools"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        HELPER_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let bytes = bytes_of(source)?;
            let hash: String = Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let mut entry = begin(source, HELPER_FIELDS);
            entry.insert("kind".into(), json!(program_kind(&bytes)));
            entry.insert("sha256".into(), json!(hash));
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

fields!(SUDO_FIELDS:
    "sudo_user", "record_type", "disabled", "any_user", "auth_user_id", "session_id",
    "session_started", "authenticated", "terminal_or_parent",
    "session_started_since_boot", "authenticated_since_boot",
);

/// How a timestamp file of the Rust `sudo` begins: its magic number,
/// 0x50D0, low byte first. The other `sudo` begins a file with a record
/// version of 1 or 2, so the two cannot be taken for each other.
const SUDO_RS_MAGIC: [u8; 2] = [0xD0, 0x50];

/// The records of a timestamp file of the Rust `sudo`, version 2 of its
/// form: after the magic number and the version, each record is its
/// length in two bytes and then the scope (1 for a terminal: its device
/// number and the session; 2 for a parent process: the parent and the
/// session; then when the session's or parent's process started), the
/// user who gave the password, when, and whether the record is in use
/// (0xFF) or not (0). Both times are counted from the machine's start.
fn sudo_rs_records(bytes: &[u8]) -> Result<Vec<Value>, String> {
    let version = bytes.get(2..4).map(|b| u16::from_le_bytes([b[0], b[1]]));
    if version != Some(2) {
        return Err(match version {
            Some(version) => format!("version {version} of the Rust sudo's file is not known"),
            None => "the file is cut short after its magic number".to_string(),
        });
    }
    let mut records = Vec::new();
    let mut at = 4;
    while at < bytes.len() {
        let Some(size) = bytes
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
        else {
            return Err(format!("the record at byte {at} is cut short"));
        };
        let Some(record) = bytes.get(at + 2..at + 2 + usize::from(size)) else {
            return Err(format!(
                "the record at byte {at} says it is {size} bytes long"
            ));
        };
        let i32_at = |from: usize| {
            record
                .get(from..from + 4)
                .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
        };
        let i64_at = |from: usize| {
            record
                .get(from..from + 8)
                .map(|b| i64::from_le_bytes(b.try_into().unwrap()))
        };
        // Seconds and billionths of a second, as milliseconds.
        let ms_at =
            |from: usize| Some(i64_at(from)?.checked_mul(1000)? + i64_at(from + 8)? / 1_000_000);
        // Where the scope ends and the rest begins.
        let (kind, terminal_or_parent, session, rest) = match record.first() {
            Some(1) => ("tty", i64_at(1), i32_at(9), 13),
            Some(2) => ("ppid", i32_at(1).map(i64::from), i32_at(5), 9),
            other => {
                return Err(format!(
                    "the record at byte {at} has a scope that is not known: {other:?}"
                ))
            }
        };
        let enabled = record.get(rest + 36).copied();
        if record.len() != rest + 37 || !matches!(enabled, Some(0 | 0xFF)) {
            return Err(format!(
                "the record at byte {at} is not of the form a {kind} record has"
            ));
        }
        records.push(json!({
            "record_type": kind,
            "disabled": enabled == Some(0),
            "any_user": Value::Null,
            "auth_user_id": i32_at(rest + 16).map(|id| id as u32),
            "session_id": session,
            "session_started": Value::Null,
            "authenticated": Value::Null,
            "session_started_since_boot": ms_at(rest),
            "authenticated_since_boot": ms_at(rest + 20),
            "terminal_or_parent": terminal_or_parent,
        }));
        at += 2 + usize::from(size);
    }
    Ok(records)
}

/// The records of one of `sudo`'s timestamp files. Each begins with its
/// version and its own length, so a record of a length not known is
/// stepped over by that length.
fn sudo_records(bytes: &[u8], since_boot: bool) -> Result<Vec<Value>, String> {
    if bytes.starts_with(&SUDO_RS_MAGIC) {
        return sudo_rs_records(bytes);
    }
    let u16_at = |at: usize| {
        bytes
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let i32_at = |at: usize| {
        bytes
            .get(at..at + 4)
            .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
    };
    let i64_at = |at: usize| {
        bytes
            .get(at..at + 8)
            .map(|b| i64::from_le_bytes(b.try_into().unwrap()))
    };
    let mut records = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let (Some(version), Some(size)) = (u16_at(at), u16_at(at + 2)) else {
            return Err(format!("the record at byte {at} is cut short"));
        };
        let size = usize::from(size);
        if size < 16 || at + size > bytes.len() {
            return Err(format!(
                "the record at byte {at} says it is {size} bytes long"
            ));
        }
        let kind = u16_at(at + 4).unwrap_or_default();
        let flags = u16_at(at + 6).unwrap_or_default();
        // The second version put when the session started before when
        // the password was given.
        let (started, given, last) = if version >= 2 {
            (i64_at(at + 16), i64_at(at + 32), at + 48)
        } else {
            (None, i64_at(at + 16), at + 32)
        };
        let ms = |seconds: Option<i64>| {
            seconds
                .filter(|seconds| *seconds > 0)
                .map(|seconds| seconds * 1000)
        };
        let given = given.filter(|_| kind != 4);
        let (started, given, started_boot, given_boot) = if since_boot {
            (None, None, ms(started), ms(given))
        } else {
            (ms(started), ms(given), None, None)
        };
        records.push(json!({
            "record_type": match kind {
                1 => "global".to_string(),
                2 => "tty".to_string(),
                3 => "ppid".to_string(),
                4 => "lock".to_string(),
                other => format!("type_{other}"),
            },
            "disabled": flags & 1 != 0,
            "any_user": flags & 2 != 0,
            "auth_user_id": i32_at(at + 8).map(|id| id as u32),
            "session_id": i32_at(at + 12),
            "session_started": started,
            "authenticated": given,
            "session_started_since_boot": started_boot,
            "authenticated_since_boot": given_boot,
            "terminal_or_parent": i32_at(last).filter(|_| last + 4 <= at + size && (kind == 2 || kind == 3)),
        }));
        at += size;
    }
    Ok(records)
}

pub struct SudoTimestamps;

impl Parser for SudoTimestamps {
    fn artifact_id(&self) -> &'static str {
        "sudo_timestamps"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        SUDO_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let user = file_name(&source.original_path);
            // macOS keeps them in /var/db/sudo; Linux in /run/sudo,
            // /var/run/sudo or /var/lib/sudo, and the Rust sudo in
            // /run/sudo-rs.
            let since_boot = !source.original_path.starts_with("/var/db/");
            match sudo_records(&bytes_of(source)?, since_boot) {
                Ok(records) => {
                    for record in records {
                        let mut entry = begin(source, SUDO_FIELDS);
                        entry.insert("sudo_user".into(), json!(user));
                        if let Value::Object(record) = record {
                            entry.extend(record);
                        }
                        entries.push(Value::Object(entry));
                    }
                }
                Err(why) => {
                    let mut entry = begin(source, SUDO_FIELDS);
                    entry.insert("sudo_user".into(), json!(user));
                    entry.insert("error".into(), json!(why));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

fields!(REJECT_FIELDS: "rejected_at", "malware_type", "details");

pub struct GatekeeperLastRejection;

impl Parser for GatekeeperLastRejection {
    fn artifact_id(&self) -> &'static str {
        "gatekeeper_last_rejection"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        REJECT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let top = match plist::read(&bytes_of(source)?) {
                Ok(top) => top,
                Err(why) => {
                    entries.push(failed(source, REJECT_FIELDS, why));
                    continue;
                }
            };
            // The file is there with nothing in it until something is
            // refused.
            if top.pairs().is_empty() {
                continue;
            }
            let mut entry = begin(source, REJECT_FIELDS);
            entry.insert(
                "rejected_at".into(),
                json!(top.get("TimestampKey").and_then(Plist::time)),
            );
            entry.insert(
                "malware_type".into(),
                top.get("XProtectMalwareType")
                    .map_or(Value::Null, Plist::to_json),
            );
            entry.insert("details".into(), top.to_json());
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

fields!(STARTUP_FIELDS: "item", "kind", "description", "provides", "requires", "sha256");

pub struct StartupItems;

impl Parser for StartupItems {
    fn artifact_id(&self) -> &'static str {
        "startup_items"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        STARTUP_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let item = source
                .original_path
                .split_once("/StartupItems/")
                .and_then(|(_, under)| under.split('/').next());
            let bytes = bytes_of(source)?;
            let hash: String = Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let mut entry = begin(source, STARTUP_FIELDS);
            entry.insert("item".into(), json!(item));
            entry.insert("sha256".into(), json!(hash));
            if source.original_path.ends_with(".plist") {
                entry.insert("kind".into(), json!("settings"));
                match plist::read(&bytes) {
                    Ok(top) => {
                        let list = |key: &str| top.get(key).map_or(Value::Null, Plist::to_json);
                        entry.insert(
                            "description".into(),
                            json!(top.get("Description").and_then(Plist::text)),
                        );
                        entry.insert("provides".into(), list("Provides"));
                        entry.insert("requires".into(), list("Requires"));
                    }
                    Err(why) => {
                        entry.insert("error".into(), json!(why.to_string()));
                    }
                }
            } else {
                entry.insert("kind".into(), json!(program_kind(&bytes)));
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

fields!(LEASE_FIELDS:
    "interface", "ip_address", "lease_start", "lease_length", "router_ip", "router_mac", "ssid",
    "details",
);

/// Bytes as a hardware address is written.
fn mac_of(value: &Plist) -> Option<String> {
    match value {
        Plist::Data(bytes) if bytes.len() == 6 => Some(
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        ),
        _ => None,
    }
}

pub struct DhcpLeases;

impl Parser for DhcpLeases {
    fn artifact_id(&self) -> &'static str {
        "dhcp_leases"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        LEASE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        const READ: [&str; 7] = [
            "IPAddress",
            "LeaseStartDate",
            "LeaseLength",
            "RouterIPAddress",
            "RouterHardwareAddress",
            "SSID",
            "PacketData",
        ];
        let mut entries = Vec::new();
        for source in sources {
            let top = match plist::read(&bytes_of(source)?) {
                Ok(top) => top,
                Err(why) => {
                    entries.push(failed(source, LEASE_FIELDS, why));
                    continue;
                }
            };
            // The file is named for the interface, with or without
            // more after it: `en0.plist`, `en0-1,0:1b:2c:3d:4e:5f`.
            let name = file_name(&source.original_path);
            let interface = name
                .split(['.', '-', ','])
                .next()
                .filter(|part| !part.is_empty());
            let text = |key: &str| json!(top.get(key).and_then(Plist::text));
            let mut rest = serde_json::Map::new();
            for (key, value) in top.pairs() {
                if !READ.contains(&key.as_str()) {
                    rest.insert(key.clone(), value.to_json());
                }
            }
            let mut entry = begin(source, LEASE_FIELDS);
            entry.insert("interface".into(), json!(interface));
            entry.insert("ip_address".into(), text("IPAddress"));
            entry.insert(
                "lease_start".into(),
                json!(top.get("LeaseStartDate").and_then(Plist::time)),
            );
            entry.insert(
                "lease_length".into(),
                json!(top.get("LeaseLength").and_then(Plist::integer)),
            );
            entry.insert("router_ip".into(), text("RouterIPAddress"));
            entry.insert(
                "router_mac".into(),
                json!(top.get("RouterHardwareAddress").and_then(mac_of)),
            );
            entry.insert("ssid".into(), text("SSID"));
            entry.insert("details".into(), Value::Object(rest));
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

fields!(PROFILE_FIELDS: "item", "meaning", "details");

/// What a file of the profiles' settings says by being there.
fn profile_flag(name: &str) -> Option<&'static str> {
    Some(match name {
        ".profilesAreInstalled" => "Configuration profiles are installed, or have been.",
        ".cloudConfigNoActivationRecord" => "Apple has no enrolment record for this Mac: it is not assigned to an organisation's device management.",
        ".cloudConfigRecordFound" => "Apple has an enrolment record for this Mac: it is assigned to an organisation's device management.",
        ".cloudConfigRecordNotFound" => "No enrolment record was found for this Mac.",
        ".cloudConfigHasActivationRecord" => "The Mac holds an enrolment record from Apple.",
        ".cloudConfigProfileInstalled" => "The device management profile from automated enrolment is installed.",
        ".cloudConfigProfileObtained" => "The device management profile from automated enrolment was fetched.",
        ".mcxFlagFileEvaluated" => "Managed settings have been evaluated on this Mac.",
        _ => return None,
    })
}

pub struct ConfigurationProfiles;

impl Parser for ConfigurationProfiles {
    fn artifact_id(&self) -> &'static str {
        "configuration_profiles"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        PROFILE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = file_name(&source.original_path);
            let bytes = bytes_of(source)?;
            let mut entry = begin(source, PROFILE_FIELDS);
            entry.insert("item".into(), json!(name));
            entry.insert("meaning".into(), json!(profile_flag(name)));
            // A file that is not a list of settings is given by name
            // alone; it is in the package for whoever can read it.
            if !bytes.is_empty() {
                if let Ok(top) = plist::read(&bytes) {
                    entry.insert("details".into(), top.to_json());
                }
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text};

    #[test]
    fn a_managed_setting_says_whose_it_is_and_which_program_it_is_for() {
        let machine = binary(&dict(&[
            ("AllowGuest", Plist::Bool(false)),
            ("Server", text("mdm.example.org")),
        ]));
        let user = binary(&dict(&[("HomePage", text("https://example.org"))]));
        let entries = ManagedPreferences
            .parse(&[
                SourceFile::from_bytes(
                    "/Library/Managed Preferences/org.example.agent.plist",
                    machine,
                ),
                SourceFile::from_bytes(
                    "/Library/Managed Preferences/ada/org.example.browser.plist",
                    user,
                ),
                SourceFile::from_bytes("/Library/Managed Preferences/broken.plist", b"x".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("managed_preferences", ManagedPreferences.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(
            (&entries[0]["scope"], &entries[0]["domain"]),
            (&json!("machine"), &json!("org.example.agent"))
        );
        assert_eq!(
            (&entries[0]["key"], &entries[0]["value"]),
            (&json!("AllowGuest"), &json!(false))
        );
        assert_eq!(entries[0]["managed_user"], Value::Null);
        assert_eq!(
            (&entries[2]["scope"], &entries[2]["managed_user"]),
            (&json!("user"), &json!("ada"))
        );
        assert_eq!(
            (&entries[2]["domain"], &entries[2]["value"]),
            (&json!("org.example.browser"), &json!("https://example.org"))
        );
        assert!(entries[3]["error"].is_string());
    }

    #[test]
    fn remote_management_gives_its_settings_and_never_the_password() {
        let settings = binary(&dict(&[("ARD_AllLocalUsers", Plist::Bool(true))]));
        let entries = RemoteManagement
            .parse(&[
                SourceFile::from_bytes(
                    "/Library/Preferences/com.apple.RemoteManagement.plist",
                    settings,
                ),
                SourceFile::from_bytes(
                    "/Library/Preferences/com.apple.VNCSettings.txt",
                    b"0123456789ABCDEF".to_vec(),
                ),
                SourceFile::from_bytes("/etc/RemoteManagement.launchd", b"enabled\n".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("remote_management", RemoteManagement.fields(), &entries);
        assert_eq!(
            (&entries[0]["key"], &entries[0]["value"]),
            (&json!("ARD_AllLocalUsers"), &json!(true))
        );
        assert_eq!(
            (
                &entries[1]["key"],
                &entries[1]["value"],
                &entries[1]["withheld"]
            ),
            (&json!("vnc_password"), &Value::Null, &json!(true))
        );
        assert!(!entries[1].to_string().contains("0123456789ABCDEF"));
        assert_eq!(
            (&entries[2]["key"], &entries[2]["value"]),
            (&json!("enabled"), &json!("enabled"))
        );
    }

    #[test]
    fn a_helper_tool_is_hashed_and_its_kind_told() {
        let entries = PrivilegedHelperTools
            .parse(&[
                SourceFile::from_bytes(
                    "/Library/PrivilegedHelperTools/org.example.helper",
                    vec![0xcf, 0xfa, 0xed, 0xfe, 1, 2],
                ),
                SourceFile::from_bytes(
                    "/Library/PrivilegedHelperTools/org.example.script",
                    b"#!/bin/sh\n".to_vec(),
                ),
                SourceFile::from_bytes("/Library/PrivilegedHelperTools/empty", Vec::new()),
            ])
            .unwrap();
        crate::assert_declared_fields(
            "privileged_helper_tools",
            PrivilegedHelperTools.fields(),
            &entries,
        );
        let kinds: Vec<_> = entries
            .iter()
            .map(|e| e["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["mach_o", "script", "other"]);
        assert_eq!(entries[0]["name"], "org.example.helper");
        assert_eq!(
            entries[2]["sha256"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(program_kind(&[0xca, 0xfe, 0xba, 0xbe]), "universal");
    }

    /// A record as the second version of the file keeps it on a Mac.
    fn record(
        kind: u16,
        flags: u16,
        uid: u32,
        sid: i32,
        started: i64,
        given: i64,
        last: i32,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for part in [2u16, 56, kind, flags] {
            out.extend(part.to_le_bytes());
        }
        out.extend(uid.to_le_bytes());
        out.extend(sid.to_le_bytes());
        for part in [started, 0, given, 0] {
            out.extend(part.to_le_bytes());
        }
        out.extend(last.to_le_bytes());
        out.extend([0; 4]);
        out
    }

    #[test]
    fn each_record_of_sudo_says_who_gave_the_password_and_where() {
        let mut bytes = record(4, 0, 0, 0, 0, 0, 0);
        bytes.extend(record(
            2,
            0,
            501,
            4242,
            1_797_000_000,
            1_797_000_060,
            0x1000_0003,
        ));
        bytes.extend(record(3, 1, 501, 4300, 1_797_000_100, 0, 4299));
        let mut cut = bytes.clone();
        cut.truncate(bytes.len() - 10);
        let entries = SudoTimestamps
            .parse(&[
                SourceFile::from_bytes("/var/db/sudo/ts/ada", bytes),
                SourceFile::from_bytes("/var/db/sudo/ts/grace", cut),
            ])
            .unwrap();
        crate::assert_declared_fields("sudo_timestamps", SudoTimestamps.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(
            (&entries[0]["record_type"], &entries[0]["authenticated"]),
            (&json!("lock"), &Value::Null)
        );
        let tty = &entries[1];
        assert_eq!(
            (&tty["sudo_user"], &tty["record_type"]),
            (&json!("ada"), &json!("tty"))
        );
        assert_eq!(
            (&tty["auth_user_id"], &tty["session_id"]),
            (&json!(501), &json!(4242))
        );
        assert_eq!(
            (&tty["session_started"], &tty["authenticated"]),
            (&json!(1_797_000_000_000i64), &json!(1_797_000_060_000i64))
        );
        assert_eq!(
            (&tty["terminal_or_parent"], &tty["disabled"]),
            (&json!(0x1000_0003), &json!(false))
        );
        assert_eq!(
            (&entries[2]["record_type"], &entries[2]["disabled"]),
            (&json!("ppid"), &json!(true))
        );
        assert_eq!(
            (
                &entries[2]["terminal_or_parent"],
                &entries[2]["authenticated"]
            ),
            (&json!(4299), &Value::Null)
        );
        assert_eq!(entries[3]["sudo_user"], "grace");
        assert!(entries[3]["error"].is_string());
    }

    /// A record of the Rust `sudo`: its length, then the record.
    fn rs_record(
        scope: &[u8],
        user: u32,
        started: (i64, i64),
        given: (i64, i64),
        enabled: u8,
    ) -> Vec<u8> {
        let mut body = scope.to_vec();
        body.extend(started.0.to_le_bytes());
        body.extend(started.1.to_le_bytes());
        body.extend(user.to_le_bytes());
        body.extend(given.0.to_le_bytes());
        body.extend(given.1.to_le_bytes());
        body.push(enabled);
        let mut out = (body.len() as u16).to_le_bytes().to_vec();
        out.extend(body);
        out
    }

    #[test]
    fn the_rust_sudos_files_are_read_into_the_same_fields() {
        let mut tty = vec![1];
        tty.extend(0x8803u64.to_le_bytes());
        tty.extend(4242i32.to_le_bytes());
        let mut ppid = vec![2];
        ppid.extend(4299i32.to_le_bytes());
        ppid.extend(4300i32.to_le_bytes());
        let mut bytes = vec![0xD0, 0x50, 2, 0];
        bytes.extend(rs_record(
            &tty,
            1000,
            (50, 250_000_000),
            (829, 999_999_999),
            0xFF,
        ));
        bytes.extend(rs_record(&ppid, 1001, (60, 0), (900, 1_000_000), 0));
        let mut cut = bytes.clone();
        cut.truncate(bytes.len() - 10);
        let entries = SudoTimestamps
            .parse(&[
                SourceFile::from_bytes("/run/sudo-rs/ts/1000", bytes),
                SourceFile::from_bytes("/run/sudo-rs/ts/1001", cut),
                SourceFile::from_bytes("/run/sudo-rs/ts/1002", vec![0xD0, 0x50, 3, 0]),
            ])
            .unwrap();
        crate::assert_declared_fields("sudo_timestamps", SudoTimestamps.fields(), &entries);
        assert_eq!(entries.len(), 4);
        let tty = &entries[0];
        assert_eq!(
            (&tty["sudo_user"], &tty["record_type"], &tty["disabled"]),
            (&json!("1000"), &json!("tty"), &json!(false))
        );
        assert_eq!(
            (
                &tty["auth_user_id"],
                &tty["session_id"],
                &tty["terminal_or_parent"]
            ),
            (&json!(1000), &json!(4242), &json!(0x8803))
        );
        assert_eq!(
            (
                &tty["session_started_since_boot"],
                &tty["authenticated_since_boot"]
            ),
            (&json!(50_250), &json!(829_999))
        );
        assert_eq!(
            (
                &tty["session_started"],
                &tty["authenticated"],
                &tty["any_user"]
            ),
            (&Value::Null, &Value::Null, &Value::Null)
        );
        let ppid = &entries[1];
        assert_eq!(
            (
                &ppid["record_type"],
                &ppid["disabled"],
                &ppid["auth_user_id"]
            ),
            (&json!("ppid"), &json!(true), &json!(1001))
        );
        assert_eq!(
            (&ppid["terminal_or_parent"], &ppid["session_id"]),
            (&json!(4299), &json!(4300))
        );
        assert_eq!(ppid["authenticated_since_boot"], json!(900_001));
        assert_eq!(entries[2]["sudo_user"], "1001");
        assert!(entries[2]["error"].is_string());
        assert!(entries[3]["error"].as_str().unwrap().contains("version 3"));
    }

    #[test]
    fn on_linux_the_times_are_counted_from_the_machines_start() {
        let bytes = record(2, 0, 1000, 4242, 50, 829, 0x8800);
        let entries = SudoTimestamps
            .parse(&[SourceFile::from_bytes("/run/sudo/ts/1000", bytes)])
            .unwrap();
        crate::assert_declared_fields("sudo_timestamps", SudoTimestamps.fields(), &entries);
        let tty = &entries[0];
        assert_eq!(tty["sudo_user"], "1000");
        assert_eq!(
            (&tty["session_started"], &tty["authenticated"]),
            (&Value::Null, &Value::Null)
        );
        assert_eq!(
            (
                &tty["session_started_since_boot"],
                &tty["authenticated_since_boot"]
            ),
            (&json!(50_000), &json!(829_000))
        );
    }

    #[test]
    fn a_startup_item_gives_its_settings_and_its_program_hashed() {
        let settings = binary(&dict(&[
            ("Description", text("Example service")),
            ("Provides", crate::plist::build::texts(&["Example"])),
            ("Requires", crate::plist::build::texts(&["Network"])),
        ]));
        let entries = StartupItems
            .parse(&[
                SourceFile::from_bytes(
                    "/Library/StartupItems/Example/StartupParameters.plist",
                    settings,
                ),
                SourceFile::from_bytes(
                    "/Library/StartupItems/Example/Example",
                    b"#!/bin/sh\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("startup_items", StartupItems.fields(), &entries);
        assert_eq!(
            (&entries[0]["item"], &entries[0]["kind"]),
            (&json!("Example"), &json!("settings"))
        );
        assert_eq!(
            (&entries[0]["description"], &entries[0]["provides"]),
            (&json!("Example service"), &json!(["Example"]))
        );
        assert_eq!(entries[0]["requires"], json!(["Network"]));
        assert_eq!(
            (&entries[1]["item"], &entries[1]["kind"]),
            (&json!("Example"), &json!("script"))
        );
        assert_eq!(entries[1]["sha256"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn a_lease_gives_the_address_and_the_router_that_tells_the_network() {
        let lease = binary(&dict(&[
            ("IPAddress", text("192.0.2.25")),
            ("LeaseStartDate", Plist::Date(Some(1_797_000_000_000))),
            ("LeaseLength", Plist::Integer(86_400)),
            ("RouterIPAddress", text("192.0.2.1")),
            (
                "RouterHardwareAddress",
                Plist::Data(vec![0, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f]),
            ),
            ("SSID", text("Example Net")),
            ("PacketData", Plist::Data(vec![7; 300])),
            ("ClientIdentifier", Plist::Data(vec![1, 2, 3])),
        ]));
        let entries = DhcpLeases
            .parse(&[
                SourceFile::from_bytes("/var/db/dhcpclient/leases/en0.plist", lease),
                SourceFile::from_bytes(
                    "/var/db/dhcpclient/leases/en1-1,0:1b:2c:3d:4e:5f",
                    b"x".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("dhcp_leases", DhcpLeases.fields(), &entries);
        let lease = &entries[0];
        assert_eq!(
            (&lease["interface"], &lease["ip_address"]),
            (&json!("en0"), &json!("192.0.2.25"))
        );
        assert_eq!(
            (&lease["lease_start"], &lease["lease_length"]),
            (&json!(1_797_000_000_000i64), &json!(86_400))
        );
        assert_eq!(
            (&lease["router_ip"], &lease["router_mac"]),
            (&json!("192.0.2.1"), &json!("00:1b:2c:3d:4e:5f"))
        );
        assert_eq!(lease["ssid"], "Example Net");
        assert!(
            lease["details"]["ClientIdentifier"].is_string()
                && lease["details"]["PacketData"].is_null()
        );
        assert!(entries[1]["error"].is_string());
    }

    #[test]
    fn a_file_of_the_profiles_store_says_what_its_being_there_means() {
        let settings = binary(&dict(&[("ShowNag", Plist::Bool(false))]));
        let entries = ConfigurationProfiles
            .parse(&[
                SourceFile::from_bytes(
                    "/var/db/ConfigurationProfiles/Settings/.cloudConfigNoActivationRecord",
                    Vec::new(),
                ),
                SourceFile::from_bytes(
                    "/var/db/ConfigurationProfiles/Settings/org.example.plist",
                    settings,
                ),
                SourceFile::from_bytes(
                    "/var/db/ConfigurationProfiles/Store/ConfigProfiles.binary",
                    vec![1, 2, 3],
                ),
            ])
            .unwrap();
        crate::assert_declared_fields(
            "configuration_profiles",
            ConfigurationProfiles.fields(),
            &entries,
        );
        assert_eq!(entries[0]["item"], ".cloudConfigNoActivationRecord");
        assert!(entries[0]["meaning"]
            .as_str()
            .unwrap()
            .contains("not assigned"));
        assert_eq!(
            (&entries[1]["meaning"], &entries[1]["details"]["ShowNag"]),
            (&Value::Null, &json!(false))
        );
        assert_eq!(
            (&entries[2]["item"], &entries[2]["details"]),
            (&json!("ConfigProfiles.binary"), &Value::Null)
        );
    }

    /// Reads files copied out of a collection, from the folder
    /// `FS_MANAGEMENT` names, and prints counts: for looking by hand.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_MANAGEMENT") else {
            return;
        };
        let read = |under: &str, as_path: &str| -> Vec<SourceFile> {
            std::fs::read_dir(format!("{folder}/{under}"))
                .map(|found| {
                    found
                        .flatten()
                        .filter_map(|file| {
                            let name = file.file_name().to_string_lossy().into_owned();
                            Some(SourceFile::from_bytes(
                                format!("{as_path}/{name}"),
                                std::fs::read(file.path()).ok()?,
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let sudo = SudoTimestamps
            .parse(&read("sudo", "/var/db/sudo/ts"))
            .unwrap();
        let timed = sudo
            .iter()
            .filter(|e| {
                e["authenticated"]
                    .as_i64()
                    .is_some_and(|t| t > 1_700_000_000_000)
            })
            .count();
        let failed = sudo.iter().filter(|e| !e["error"].is_null()).count();
        println!(
            "sudo_timestamps: {} records, {timed} with a time of day, {failed} with an error",
            sudo.len()
        );
        let leases = DhcpLeases
            .parse(&read("leases", "/var/db/dhcpclient/leases"))
            .unwrap();
        let has = |field: &str| leases.iter().filter(|e| !e[field].is_null()).count();
        let mut keys = std::collections::BTreeSet::new();
        for lease in &leases {
            keys.extend(
                lease["details"]
                    .as_object()
                    .into_iter()
                    .flat_map(|d| d.keys().cloned()),
            );
        }
        println!(
            "dhcp_leases: {} files, interface {}, address {}, start {}, length {}, router {}, router mac {}, ssid {}, error {}, other keys {keys:?}",
            leases.len(), has("interface"), has("ip_address"), has("lease_start"), has("lease_length"),
            has("router_ip"), has("router_mac"), has("ssid"), has("error"),
        );
        let profiles = ConfigurationProfiles
            .parse(&read("profiles", "/var/db/ConfigurationProfiles/Settings"))
            .unwrap();
        let meant = profiles.iter().filter(|e| e["meaning"].is_string()).count();
        let detailed = profiles.iter().filter(|e| !e["details"].is_null()).count();
        println!(
            "configuration_profiles: {} files, {meant} with a meaning, {detailed} with details",
            profiles.len()
        );
    }

    #[test]
    fn a_rejection_is_an_entry_and_an_empty_file_is_none() {
        let refused = binary(&dict(&[
            ("TimestampKey", Plist::Date(Some(1_797_000_000_000))),
            ("XProtectMalwareType", Plist::Integer(3)),
        ]));
        let entries = GatekeeperLastRejection
            .parse(&[
                SourceFile::from_bytes(
                    "/var/db/SystemPolicyConfiguration/.LastGKReject",
                    binary(&dict(&[])),
                ),
                SourceFile::from_bytes("/var/db/SystemPolicyConfiguration/.LastGKReject", refused),
            ])
            .unwrap();
        crate::assert_declared_fields(
            "gatekeeper_last_rejection",
            GatekeeperLastRejection.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(
            (&entries[0]["rejected_at"], &entries[0]["malware_type"]),
            (&json!(1_797_000_000_000i64), &json!(3))
        );
        assert!(
            entries[0]["details"]["TimestampKey"].is_number()
                || entries[0]["details"]["TimestampKey"].is_string()
        );
    }
}
