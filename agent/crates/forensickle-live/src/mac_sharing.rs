//! The ways a Mac lets other machines in, as the system has them set:
//! the sharing services, whether each is on, and whether the screen
//! locks.
//!
//! `sharing_settings`: one entry for each service.
//!   service              `screen_sharing`, `remote_management`,
//!                        `file_sharing`, `remote_login`,
//!                        `remote_apple_events`, `disc_sharing`,
//!                        `printer_sharing`, `internet_sharing`,
//!                        `bluetooth_sharing`, `content_caching` or
//!                        `screen_lock`
//!   enabled              whether it is on; nothing where the system
//!                        could not be asked (see `error`)
//!   label                the launchd service that is the service, where
//!                        one is
//!   read_from            where the answer was read
//!   grace_period_seconds of `screen_lock`: how long after the screen
//!                        saver starts or the display sleeps before a
//!                        password is asked for
//!   note                 what else bears on the answer
//!   error
//!
//! A service launchd starts is on when launchd has not been told to keep
//! it from loading: the system's list of disabled services, or, for one
//! not on the list, the service's own file. Remote management is on when
//! the file Apple Remote Desktop writes when it is switched on is there,
//! and takes screen sharing over while it is. Printer sharing is asked
//! of the print server through `cupsctl`; internet sharing, Bluetooth
//! sharing and content caching are read from their preference files.
//! The screen lock is asked of the system's keybag, as the Security
//! settings do; a period as large as the system can hold means the
//! lock is off.
#![cfg_attr(not(target_os = "macos"), allow(dead_code, unused_imports))]

use std::path::Path;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: [&str; 7] = [
    "service",
    "enabled",
    "label",
    "read_from",
    "grace_period_seconds",
    "note",
    "error",
];

const DAEMONS: &str = "/System/Library/LaunchDaemons";
const DISABLED_LIST: &str = "launchctl print-disabled system";
const REMOTE_MANAGEMENT_FILE: &str =
    "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd";
const INTERNET_SHARING_FILE: &str = "/Library/Preferences/SystemConfiguration/com.apple.nat.plist";
const CONTENT_CACHING_FILE: &str = "/Library/Preferences/com.apple.AssetCache.plist";
const CUPSCTL: &str = "/usr/sbin/cupsctl";
const KEYBAG_FRAMEWORK: &str =
    "/System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag";

/// The services launchd starts, each with the launchd services that are
/// it (file sharing is either of two) and the file each is defined in.
const LAUNCHD_SERVICES: [(&str, &[(&str, &str)]); 5] = [
    (
        "screen_sharing",
        &[("com.apple.screensharing", "com.apple.screensharing.plist")],
    ),
    (
        "file_sharing",
        &[
            ("com.apple.smbd", "com.apple.smbd.plist"),
            (
                "com.apple.AppleFileServer",
                "com.apple.AppleFileServer.plist",
            ),
        ],
    ),
    ("remote_login", &[("com.openssh.sshd", "ssh.plist")]),
    (
        "remote_apple_events",
        &[("com.apple.AEServer", "com.apple.AEServer.plist")],
    ),
    (
        "disc_sharing",
        &[("com.apple.ODSAgent", "com.apple.ODSAgent.plist")],
    ),
];

fn blank(service: &str) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("service".into(), json!(service));
    entry
}

/// The services named in what `launchctl print-disabled` wrote, and
/// whether each is disabled: `"label" => true` or `=> disabled` for one
/// that is, `false` or `enabled` for one someone switched back on.
fn disabled_services(printed: &str) -> Vec<(String, bool)> {
    printed
        .lines()
        .filter_map(|line| {
            let (label, state) = line.trim().split_once("=>")?;
            let label = label.trim().trim_matches('"');
            let disabled = match state.trim() {
                "true" | "disabled" => true,
                "false" | "enabled" => false,
                _ => return None,
            };
            (!label.is_empty()).then(|| (label.to_string(), disabled))
        })
        .collect()
}

/// Whether `cupsctl` says printers are shared.
fn share_printers(printed: &str) -> Option<bool> {
    printed.lines().find_map(|line| {
        let value = line.trim().strip_prefix("_share_printers=")?;
        Some(value.trim() == "1")
    })
}

/// A grace period as large as the system can hold: the lock is off.
const NO_LOCK: i64 = i32::MAX as i64;

pub struct SharingSettings;

impl LiveCollector for SharingSettings {
    fn artifact_id(&self) -> &'static str {
        "sharing_settings"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        native::settings()
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::{c_char, c_void, CString};

    use super::*;

    type Ref = *const c_void;
    const UTF8: u32 = 0x0800_0100;
    const SINT64: isize = 4;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        fn CFDictionaryCreate(
            allocator: Ref,
            keys: *const Ref,
            values: *const Ref,
            count: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> Ref;
        fn CFDictionaryGetValue(map: Ref, key: Ref) -> Ref;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFGetTypeID(cf: Ref) -> usize;
        fn CFNumberGetValue(number: Ref, kind: isize, value: *mut c_void) -> u8;
        fn CFStringCreateWithCString(allocator: Ref, text: *const c_char, encoding: u32) -> Ref;
        fn CFRelease(cf: Ref);
    }

    fn command(program: &str, args: &[&str]) -> Result<String, LiveError> {
        let answer = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|source| LiveError::Command {
                command: format!("{program} {}", args.join(" ")),
                source,
            })?;
        if !answer.status.success() {
            let said = String::from_utf8_lossy(&answer.stderr).trim().to_string();
            return Err(LiveError::Failed(format!(
                "{program} {} failed: {}",
                args.join(" "),
                if said.is_empty() {
                    answer.status.to_string()
                } else {
                    said
                }
            )));
        }
        Ok(String::from_utf8_lossy(&answer.stdout).into_owned())
    }

    /// A property list as JSON, or why not.
    fn plist(path: &Path) -> Result<Value, String> {
        let bytes = std::fs::read(path).map_err(|why| why.to_string())?;
        forensickle_parsers::plist_json(&bytes)
    }

    /// Whether launchd would start the service: not on the disabled list
    /// as disabled, and not disabled in its own file. None where the
    /// service has no file: it is not on this system.
    fn launchd_enabled(
        label: &str,
        file: &str,
        disabled: &[(String, bool)],
    ) -> Result<Option<bool>, String> {
        if let Some((_, is_disabled)) = disabled.iter().find(|(named, _)| named == label) {
            return Ok(Some(!is_disabled));
        }
        let path = Path::new(DAEMONS).join(file);
        if !path.exists() {
            return Ok(None);
        }
        let list = plist(&path)?;
        Ok(Some(!list["Disabled"].as_bool().unwrap_or(false)))
    }

    /// The screen lock's grace period in seconds, asked of the keybag.
    fn grace_period() -> Result<i64, String> {
        let path = CString::new(KEYBAG_FRAMEWORK).unwrap();
        let name = CString::new("MKBDeviceGetGracePeriod").unwrap();
        // SAFETY: the framework is the system's own; the function takes
        // one dictionary and gives one back, as the system's settings
        // call it; every reference made here is checked before use.
        unsafe {
            let library = libc::dlopen(path.as_ptr(), libc::RTLD_LAZY);
            if library.is_null() {
                return Err("the keybag framework could not be opened".to_string());
            }
            let symbol = libc::dlsym(library, name.as_ptr());
            if symbol.is_null() {
                return Err("the keybag framework has no grace period call".to_string());
            }
            let ask: extern "C" fn(Ref) -> Ref = std::mem::transmute(symbol);
            let nothing = CFDictionaryCreate(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            let answer = ask(nothing);
            CFRelease(nothing);
            if answer.is_null() || CFGetTypeID(answer) != CFDictionaryGetTypeID() {
                return Err("the keybag gave no answer".to_string());
            }
            let key = CString::new("GracePeriod").unwrap();
            let key = CFStringCreateWithCString(std::ptr::null(), key.as_ptr(), UTF8);
            let period = CFDictionaryGetValue(answer, key);
            CFRelease(key);
            if period.is_null() || CFGetTypeID(period) != CFNumberGetTypeID() {
                return Err("the keybag's answer holds no grace period".to_string());
            }
            let mut seconds: i64 = 0;
            CFNumberGetValue(period, SINT64, &mut seconds as *mut i64 as *mut c_void);
            Ok(seconds)
        }
    }

    /// The Bluetooth sharing preference of each person's files.
    fn bluetooth_sharing() -> (Option<bool>, Vec<String>) {
        let mut read = Vec::new();
        let mut on = false;
        let Ok(homes) = std::fs::read_dir("/Users") else {
            return (None, read);
        };
        for home in homes.flatten() {
            let by_host = home.path().join("Library/Preferences/ByHost");
            let Ok(files) = std::fs::read_dir(&by_host) else {
                continue;
            };
            for file in files.flatten() {
                let name = file.file_name().to_string_lossy().into_owned();
                if !(name.starts_with("com.apple.Bluetooth.") && name.ends_with(".plist")) {
                    continue;
                }
                read.push(file.path().display().to_string());
                if let Ok(list) = plist(&file.path()) {
                    let value = &list["PrefKeyServicesEnabled"];
                    if value.as_bool() == Some(true) || value.as_i64() == Some(1) {
                        on = true;
                    }
                }
            }
        }
        (Some(on), read)
    }

    pub fn settings() -> Result<Vec<Value>, LiveError> {
        let mut entries = Vec::new();
        let disabled = match command("/bin/launchctl", &["print-disabled", "system"]) {
            Ok(printed) => Ok(disabled_services(&printed)),
            Err(why) => Err(why.to_string()),
        };
        let managed = Path::new(REMOTE_MANAGEMENT_FILE).exists();

        for (service, parts) in LAUNCHD_SERVICES {
            let mut entry = blank(service);
            let labels: Vec<&str> = parts.iter().map(|(label, _)| *label).collect();
            entry.insert("label".into(), json!(labels.join(", ")));
            let mut from = vec![DISABLED_LIST.to_string()];
            from.extend(parts.iter().map(|(_, file)| format!("{DAEMONS}/{file}")));
            entry.insert("read_from".into(), json!(from.join("; ")));
            match &disabled {
                Ok(disabled) => {
                    let mut on = Some(false);
                    for (label, file) in parts {
                        match launchd_enabled(label, file, disabled) {
                            Ok(Some(true)) => on = Some(true),
                            Ok(_) => {}
                            Err(why) => {
                                on = None;
                                entry.insert("error".into(), json!(why));
                                break;
                            }
                        }
                    }
                    if service == "screen_sharing" && managed && on == Some(true) {
                        on = Some(false);
                        entry.insert(
                            "note".into(),
                            json!("remote management is on and takes screen sharing over"),
                        );
                    }
                    entry.insert("enabled".into(), json!(on));
                }
                Err(why) => {
                    entry.insert("error".into(), json!(why));
                }
            }
            entries.push(Value::Object(entry));
        }

        let mut entry = blank("remote_management");
        entry.insert("enabled".into(), json!(managed));
        entry.insert("read_from".into(), json!(REMOTE_MANAGEMENT_FILE));
        entry.insert(
            "note".into(),
            json!(if managed {
                "the file Remote Desktop writes when it is switched on is there"
            } else {
                "the file Remote Desktop writes when it is switched on is not there"
            }),
        );
        entries.push(Value::Object(entry));

        let mut entry = blank("printer_sharing");
        entry.insert("read_from".into(), json!(CUPSCTL));
        match command(CUPSCTL, &[]) {
            Ok(printed) => match share_printers(&printed) {
                Some(on) => {
                    entry.insert("enabled".into(), json!(on));
                }
                None => {
                    entry.insert(
                        "error".into(),
                        json!("cupsctl did not say whether printers are shared"),
                    );
                }
            },
            Err(why) => {
                entry.insert("error".into(), json!(why.to_string()));
            }
        }
        entries.push(Value::Object(entry));

        let mut entry = blank("internet_sharing");
        entry.insert("read_from".into(), json!(INTERNET_SHARING_FILE));
        let file = Path::new(INTERNET_SHARING_FILE);
        if file.exists() {
            match plist(file) {
                Ok(list) => {
                    let value = &list["NAT"]["Enabled"];
                    let on = value.as_bool() == Some(true) || value.as_i64() == Some(1);
                    entry.insert("enabled".into(), json!(on));
                }
                Err(why) => {
                    entry.insert("error".into(), json!(why));
                }
            }
        } else {
            entry.insert("enabled".into(), json!(false));
            entry.insert("note".into(), json!("never set up: the file is not there"));
        }
        entries.push(Value::Object(entry));

        let mut entry = blank("bluetooth_sharing");
        let (on, read) = bluetooth_sharing();
        entry.insert("enabled".into(), json!(on));
        entry.insert(
            "read_from".into(),
            json!(if read.is_empty() {
                "/Users/*/Library/Preferences/ByHost/com.apple.Bluetooth.*.plist".to_string()
            } else {
                read.join("; ")
            }),
        );
        if on.is_none() {
            entry.insert(
                "error".into(),
                json!("the users' folder could not be listed"),
            );
        }
        entries.push(Value::Object(entry));

        let mut entry = blank("content_caching");
        entry.insert("read_from".into(), json!(CONTENT_CACHING_FILE));
        let file = Path::new(CONTENT_CACHING_FILE);
        if file.exists() {
            match plist(file) {
                Ok(list) => {
                    let value = &list["Activated"];
                    let on = value.as_bool() == Some(true) || value.as_i64() == Some(1);
                    entry.insert("enabled".into(), json!(on));
                }
                Err(why) => {
                    entry.insert("error".into(), json!(why));
                }
            }
        } else {
            entry.insert("enabled".into(), json!(false));
            entry.insert("note".into(), json!("never set up: the file is not there"));
        }
        entries.push(Value::Object(entry));

        let mut entry = blank("screen_lock");
        entry.insert("read_from".into(), json!(KEYBAG_FRAMEWORK));
        match grace_period() {
            Ok(seconds) if seconds >= NO_LOCK => {
                entry.insert("enabled".into(), json!(false));
            }
            Ok(seconds) => {
                entry.insert("enabled".into(), json!(true));
                entry.insert("grace_period_seconds".into(), json!(seconds));
            }
            Err(why) => {
                entry.insert("error".into(), json!(why));
            }
        }
        entries.push(Value::Object(entry));
        Ok(entries)
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;

    pub fn settings() -> Result<Vec<Value>, LiveError> {
        Err(LiveError::Failed(
            "sharing settings are read on macOS only".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_disabled_list_is_read_in_both_of_its_forms() {
        let printed = "disabled services = {\n\t\"com.apple.ftpd\" => true\n\t\"com.openssh.sshd\" => false\n\t\"com.apple.smbd\" => disabled\n\t\"com.apple.screensharing\" => enabled\n\t\"odd\" => maybe\n}\n";
        assert_eq!(
            disabled_services(printed),
            vec![
                ("com.apple.ftpd".to_string(), true),
                ("com.openssh.sshd".to_string(), false),
                ("com.apple.smbd".to_string(), true),
                ("com.apple.screensharing".to_string(), false),
            ]
        );
        assert_eq!(
            share_printers("_remote_admin=0\n_share_printers=1\n"),
            Some(true)
        );
        assert_eq!(share_printers("_share_printers=0\n"), Some(false));
        assert_eq!(share_printers("BrowseLocalProtocols=dnssd\n"), None);
        assert_eq!(blank("screen_lock").len(), FIELDS.len());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn every_service_is_an_entry_with_the_declared_fields() {
        let entries = SharingSettings.collect().unwrap();
        forensickle_parsers::assert_declared_fields(
            "sharing_settings",
            SharingSettings.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 11);
        assert!(entries.iter().any(|e| e["service"] == "remote_management"));
    }
}
