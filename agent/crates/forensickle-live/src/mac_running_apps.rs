//! The applications each signed-in person has running, asked of Launch
//! Services, which keeps the list the Dock and the application switcher
//! show: every application that has checked in with it, with what kind
//! it is and which is in front.
//!
//! `running_applications`: one entry for each application of each
//! person signed in.
//!   username, uid        whose session it runs in
//!   name                 as Launch Services shows it
//!   bundle_id, bundle_path, executable_path
//!   pid
//!   kind                 `Foreground` (shown in the Dock),
//!                        `UIElement` (a window or menu bar item, no
//!                        Dock tile) or `BackgroundOnly`
//!   frontmost            true for the one in front of the person's
//!                        screen
//!   sandboxed
//!   version, file_type, creator, architecture
//!   checked_in_text      when it checked in with Launch Services, in
//!                        the machine's own clock, as given
//!   flags                what else the record says of it: `signalled`
//!                        (it has not finished starting), no window
//!                        server connection, and the like
//!   serial               the application's serial number in the session
//!   error
//!
//! A process the process list has that is not here is one no person
//! launched as an application: a daemon, a helper, a command. One here
//! that the process list lacks ended between the two.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: [&str; 18] = [
    "username",
    "uid",
    "name",
    "bundle_id",
    "bundle_path",
    "executable_path",
    "pid",
    "kind",
    "frontmost",
    "sandboxed",
    "version",
    "file_type",
    "creator",
    "architecture",
    "checked_in_text",
    "flags",
    "serial",
    "error",
];

fn blank(username: Option<&str>, uid: u32) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("username".into(), json!(username));
    entry.insert("uid".into(), json!(uid));
    entry.insert("flags".into(), json!([]));
    entry
}

/// A `key="value"` or `key=value` pair in a line of the list.
fn value_after<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let at = line.find(key)?;
    let rest = &line[at + key.len()..];
    if let Some(quoted) = rest.strip_prefix('"') {
        quoted.split('"').next()
    } else {
        rest.split(|c: char| c.is_whitespace()).next()
    }
}

/// The entries in what `lsappinfo list` wrote, for one person. `front`
/// is the serial `lsappinfo front` named, where it answered.
fn read_list(printed: &str, username: Option<&str>, uid: u32, front: Option<&str>) -> Vec<Value> {
    let mut entries = Vec::new();
    let mut current: Option<Map<String, Value>> = None;
    let finish = |entry: Option<Map<String, Value>>, entries: &mut Vec<Value>| {
        if let Some(entry) = entry {
            entries.push(Value::Object(entry));
        }
    };
    for line in printed.lines() {
        let trimmed = line.trim();
        // A record begins `  1) "Name" ASN:0x0-0x3003: `.
        if let Some(rest) = trimmed
            .split_once(") ")
            .filter(|(number, _)| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()))
            .map(|(_, rest)| rest)
        {
            finish(current.take(), &mut entries);
            let mut entry = blank(username, uid);
            let name = rest.strip_prefix('"').and_then(|r| r.split('"').next());
            entry.insert("name".into(), json!(name));
            let serial = rest
                .rsplit("ASN:")
                .next()
                .map(|s| s.trim().trim_end_matches(':').to_string());
            entry.insert(
                "frontmost".into(),
                json!(front.is_some_and(|front| serial.as_deref() == Some(front))),
            );
            entry.insert("serial".into(), json!(serial));
            current = Some(entry);
            continue;
        }
        let Some(entry) = current.as_mut() else {
            continue;
        };
        if let Some(value) = trimmed.strip_prefix("bundleID=") {
            entry.insert("bundle_id".into(), json!(value.trim_matches('"')));
        } else if let Some(value) = trimmed.strip_prefix("bundle path=") {
            entry.insert("bundle_path".into(), json!(value.trim_matches('"')));
        } else if let Some(value) = trimmed.strip_prefix("executable path=") {
            entry.insert("executable_path".into(), json!(value.trim_matches('"')));
        } else if let Some(value) = trimmed.strip_prefix("checkin time =") {
            entry.insert(
                "checked_in_text".into(),
                json!(value.split('(').next().unwrap_or(value).trim()),
            );
        } else if let Some(rest) = trimmed.strip_prefix("pid =") {
            let mut words = rest.split_whitespace();
            entry.insert(
                "pid".into(),
                json!(words.next().and_then(|pid| pid.parse::<i64>().ok())),
            );
            entry.insert("kind".into(), json!(value_after(rest, "type=")));
            entry.insert(
                "version".into(),
                json!(value_after(rest, "Version=").filter(|v| *v != "[")),
            );
            entry.insert("file_type".into(), json!(value_after(rest, "fileType=")));
            entry.insert("creator".into(), json!(value_after(rest, "creator=")));
            entry.insert("architecture".into(), json!(value_after(rest, "Arch=")));
            let words: Vec<&str> = rest.split_whitespace().collect();
            entry.insert("sandboxed".into(), json!(words.contains(&"sandboxed")));
            let flags: Vec<&str> = words
                .iter()
                .skip(1)
                .filter(|word| !word.contains('=') && **word != "sandboxed")
                .map(|word| word.trim_start_matches('!'))
                .filter(|word| !word.is_empty())
                .collect();
            let flags: Vec<String> = words
                .iter()
                .skip(1)
                .filter(|word| !word.contains('=') && **word != "sandboxed")
                .map(|word| match word.strip_prefix('!') {
                    Some("cgsConnection") => "no window server connection".to_string(),
                    Some(other) => format!("not {other}"),
                    None => word.to_string(),
                })
                .filter(|_| !flags.is_empty())
                .collect();
            entry.insert("flags".into(), json!(flags));
        }
    }
    finish(current, &mut entries);
    entries
}

pub struct RunningApplications;

impl LiveCollector for RunningApplications {
    fn artifact_id(&self) -> &'static str {
        "running_applications"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        native::applications()
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;

    const LSAPPINFO: &str = "/usr/bin/lsappinfo";

    fn run(program: &str, args: &[&str]) -> Result<String, LiveError> {
        let answer = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|source| LiveError::Command {
                command: format!("{program} {}", args.join(" ")),
                source,
            })?;
        if !answer.status.success() {
            return Err(LiveError::Failed(format!(
                "{program} {} ended with {}: {}",
                args.join(" "),
                answer.status,
                String::from_utf8_lossy(&answer.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&answer.stdout).into_owned())
    }

    /// The people signed in at the screen, by number.
    fn signed_in() -> Vec<u32> {
        let Ok(printed) = run("/bin/launchctl", &["print", "system"]) else {
            return Vec::new();
        };
        let mut uids: Vec<u32> = crate::mac_launchd::user_domains(&printed)
            .iter()
            .filter_map(|domain| domain.strip_prefix("user/")?.parse().ok())
            .filter(|uid| *uid >= 500)
            .collect();
        uids.sort_unstable();
        uids.dedup();
        uids
    }

    fn id(flag: &str, uid: u32) -> Option<String> {
        run("/usr/bin/id", &[flag, &uid.to_string()])
            .ok()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
    }

    /// `lsappinfo` asked in one person's session: Launch Services keeps
    /// a list for each session, so it is asked from inside that person's.
    ///
    /// Root asks as root. `launchctl asuser` has to move into the
    /// person's session, which only root may do: run as the person from
    /// outside their session (a service, a remote login) it is refused,
    /// "Could not switch to audit session". Run as the person it works
    /// only where the caller is already in that session, as a terminal
    /// the person opened is; that is tried second, for a system on
    /// which root's question should come to nothing.
    fn ask(uid: u32, own: u32, args: &[&str]) -> Result<String, LiveError> {
        if uid == own {
            return run(LSAPPINFO, args);
        }
        let as_root = asked(uid, None, args);
        if matches!(&as_root, Ok(printed) if !printed.trim().is_empty()) {
            return as_root;
        }
        let gid: u32 = id("-g", uid).and_then(|g| g.parse().ok()).unwrap_or(20);
        match asked(uid, Some(gid), args) {
            Ok(printed) => Ok(printed),
            // What root was told says more than the second refusal.
            Err(second) => as_root.and(Err(second)),
        }
    }

    /// `launchctl asuser <uid> lsappinfo ...`, run as the caller, or as
    /// the person where their group is given.
    fn asked(uid: u32, drop_to: Option<u32>, args: &[&str]) -> Result<String, LiveError> {
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new("/bin/launchctl");
        command
            .arg("asuser")
            .arg(uid.to_string())
            .arg(LSAPPINFO)
            .args(args);
        if let Some(gid) = drop_to {
            command.uid(uid).gid(gid);
        }
        let answer = command.output().map_err(|source| LiveError::Command {
            command: format!("launchctl asuser {uid} lsappinfo {}", args.join(" ")),
            source,
        })?;
        if !answer.status.success() {
            return Err(LiveError::Failed(format!(
                "lsappinfo {} as user {uid} ended with {}: {}",
                args.join(" "),
                answer.status,
                String::from_utf8_lossy(&answer.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&answer.stdout).into_owned())
    }

    pub fn applications() -> Result<Vec<Value>, LiveError> {
        let own = unsafe { libc::getuid() };
        let mut uids = signed_in();
        if uids.is_empty() {
            uids.push(own);
        }
        let mut entries = Vec::new();
        for uid in uids {
            let username = crate::processes::name_of_user(uid);
            match ask(uid, own, &["list"]) {
                Ok(printed) => {
                    let front = ask(uid, own, &["front"]).ok().map(|answer| {
                        answer
                            .trim()
                            .trim_start_matches("ASN:")
                            .trim_end_matches(':')
                            .to_string()
                    });
                    entries.extend(read_list(
                        &printed,
                        username.as_deref(),
                        uid,
                        front.as_deref(),
                    ));
                }
                Err(why) => {
                    let mut entry = blank(username.as_deref(), uid);
                    entry.insert("error".into(), json!(why.to_string()));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;

    pub fn applications() -> Result<Vec<Value>, LiveError> {
        Err(LiveError::Failed(
            "running applications are read on macOS only".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_application_in_the_list_is_an_entry_and_the_front_one_is_said() {
        let printed = " 1) \"Helper\" ASN:0x0-0x3003: \n    bundleID=\"org.example.helper\"\n    bundle path=\"/Applications/Example.app/Contents/Applications/Helper.app\"\n    executable path=\"/Applications/Example.app/Contents/Applications/Helper.app/Contents/MacOS/Helper\"\n    pid = 107 !cgsConnection !signalled type=\"UIElement\" flavor=3 Version=\"13.8\" fileType=\"APPL\" creator=\"????\" Arch=x86_64 \n    checkin time = 2026/12/16 14:40:27 ( 4 days, 5 hours ago )\n\n 2) \"Finder\" ASN:0x0-0x28028: \n    bundleID=\"com.apple.finder\"\n    bundle path=\"/System/Library/CoreServices/Finder.app\"\n    executable path=\"/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder\"\n    pid = 590 type=\"Foreground\" flavor=3 Version=\"1440.5.1\" fileType=\"FNDR\" creator=\"MACS\" Arch=x86_64 sandboxed \n\n 3) \"Service\" ASN:0x0-0xa00a: \n    bundleID=\"com.example.service\"\n    pid = 353 !signalled type=\"BackgroundOnly\" flavor=2 Version=[ NULL ]  fileType=\"XPC!\" creator=\"????\" Arch=arm64 \n";
        let entries = read_list(printed, Some("ada"), 501, Some("0x0-0x28028"));
        forensickle_parsers::assert_declared_fields(
            "running_applications",
            RunningApplications.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 3);
        let helper = &entries[0];
        assert_eq!(
            (
                &helper["name"],
                &helper["bundle_id"],
                &helper["pid"],
                &helper["kind"]
            ),
            (
                &json!("Helper"),
                &json!("org.example.helper"),
                &json!(107),
                &json!("UIElement")
            )
        );
        assert_eq!(
            (
                &helper["frontmost"],
                &helper["sandboxed"],
                &helper["version"],
                &helper["checked_in_text"]
            ),
            (
                &json!(false),
                &json!(false),
                &json!("13.8"),
                &json!("2026/12/16 14:40:27")
            )
        );
        assert_eq!(
            helper["flags"],
            json!(["no window server connection", "not signalled"])
        );
        let finder = &entries[1];
        assert_eq!(
            (
                &finder["frontmost"],
                &finder["sandboxed"],
                &finder["creator"],
                &finder["serial"]
            ),
            (
                &json!(true),
                &json!(true),
                &json!("MACS"),
                &json!("0x0-0x28028")
            )
        );
        assert_eq!(finder["flags"], json!([]));
        let service = &entries[2];
        assert_eq!(
            (
                &service["version"],
                &service["architecture"],
                &service["bundle_path"]
            ),
            (&Value::Null, &json!("arm64"), &Value::Null)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_list_of_this_session_reads_with_the_declared_fields() {
        let entries = RunningApplications.collect().unwrap();
        forensickle_parsers::assert_declared_fields(
            "running_applications",
            RunningApplications.fields(),
            &entries,
        );
    }
}
