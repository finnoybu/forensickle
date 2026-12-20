//! What launchd is running, asked of launchd itself.
//!
//! `launchd_services`: the services launchd holds now, in the system's
//! domain and in each signed-in user's, by the system's own
//! `launchctl print`. The launch agents and daemons on disk say what is
//! to be started; this says what was: whether each is loaded, whether
//! it is running, and the file launchd took it from, which need not be
//! in any of the folders a launch item is looked for in.
//!   domain              `system`, `gui/501`, `user/501`
//!   label
//!   loaded              false for a service launchd only has a
//!                       setting for and does not hold
//!   running, pid
//!   last_exit_status    as the list of services gives it; none for one
//!                       that has not ended
//!   setting             `enabled` or `disabled`, where someone set it
//!   path                the file it was loaded from
//!   service_type        `LaunchDaemon`, `LaunchAgent`, `XPCService`,
//!                       `App` and the like, as launchd names it
//!   state               `running`, `not running` and the like
//!   program             what it runs
//!   run_as_user, run_as_group
//!   runs                how many times it has been started
//!   last_exit           how it last ended, in launchd's words
//!   started_for         why launchd last started it
//!   error
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: [&str; 17] = [
    "domain",
    "label",
    "loaded",
    "running",
    "pid",
    "last_exit_status",
    "setting",
    "path",
    "service_type",
    "state",
    "program",
    "run_as_user",
    "run_as_group",
    "runs",
    "last_exit",
    "started_for",
    "error",
];

fn blank(domain: &str, label: &str) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("domain".into(), json!(domain));
    entry.insert("label".into(), json!(label));
    entry
}

/// The lines of the part of what `launchctl print` wrote that is named
/// `name`, one level in: `name = {` to the `}` that closes it.
fn part<'a>(printed: &'a str, name: &str) -> Vec<&'a str> {
    let opening = format!("\t{name} = {{");
    printed
        .lines()
        .skip_while(|line| *line != opening)
        .skip(1)
        .take_while(|line| *line != "\t}")
        .collect()
}

/// The domains of the users signed in, from what was printed of the
/// system's.
pub(crate) fn user_domains(printed: &str) -> Vec<String> {
    part(printed, "subdomains")
        .into_iter()
        .map(str::trim)
        .filter(|name| name.starts_with("user/") || name.starts_with("gui/"))
        .map(str::to_string)
        .collect()
}

/// One entry for each service a domain holds and each it has a setting
/// for, from what was printed of the domain.
fn services_of(domain: &str, printed: &str) -> Vec<Map<String, Value>> {
    let mut entries: Vec<Map<String, Value>> = Vec::new();
    for line in part(printed, "services") {
        // The process id, how it last ended, and the label.
        let mut words = line.split_whitespace();
        let (Some(pid), Some(ended), Some(label)) = (words.next(), words.next(), words.next())
        else {
            continue;
        };
        let pid = pid.parse::<i64>().unwrap_or(0);
        let mut entry = blank(domain, label);
        entry.insert("loaded".into(), json!(true));
        entry.insert("running".into(), json!(pid > 0));
        entry.insert("pid".into(), json!((pid > 0).then_some(pid)));
        entry.insert("last_exit_status".into(), json!(ended.parse::<i64>().ok()));
        entries.push(entry);
    }
    for line in part(printed, "disabled services") {
        // `"label" => disabled`
        let Some((label, setting)) = line.split_once("=>") else {
            continue;
        };
        let label = label.trim().trim_matches('"');
        let setting = json!(setting.trim());
        match entries.iter_mut().find(|entry| entry["label"] == label) {
            Some(entry) => {
                entry.insert("setting".into(), setting);
            }
            None => {
                let mut entry = blank(domain, label);
                entry.insert("loaded".into(), json!(false));
                entry.insert("running".into(), json!(false));
                entry.insert("setting".into(), setting);
                entries.push(entry);
            }
        }
    }
    entries
}

/// Adds to a service's entry what was printed of the service itself.
fn describe(entry: &mut Map<String, Value>, printed: &str) {
    for line in printed.lines() {
        // Only what is one level in is the service's own.
        let Some(line) = line.strip_prefix('\t') else {
            continue;
        };
        if line.starts_with('\t') {
            continue;
        }
        let Some((name, value)) = line.split_once(" = ") else {
            continue;
        };
        let field = match name {
            "path" => "path",
            "type" => "service_type",
            "state" => "state",
            "program" => "program",
            "username" => "run_as_user",
            "group" => "run_as_group",
            "runs" => "runs",
            "last exit code" => "last_exit",
            "immediate reason" => "started_for",
            _ => continue,
        };
        let value = match field {
            "runs" => json!(value.parse::<i64>().ok()),
            _ => json!(value),
        };
        entry.insert(field.into(), value);
    }
}

pub struct LaunchdServices;

impl LiveCollector for LaunchdServices {
    fn artifact_id(&self) -> &'static str {
        "launchd_services"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        native::services()
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;

    /// What `launchctl print` writes of a domain or a service, or
    /// nothing where launchd does not have it.
    fn print(target: &str) -> Result<Option<String>, LiveError> {
        let answer = std::process::Command::new("/bin/launchctl")
            .args(["print", target])
            .output()
            .map_err(|source| LiveError::Command {
                command: format!("launchctl print {target}"),
                source,
            })?;
        Ok(answer
            .status
            .success()
            .then(|| String::from_utf8_lossy(&answer.stdout).into_owned()))
    }

    pub fn services() -> Result<Vec<Value>, LiveError> {
        let Some(system) = print("system")? else {
            return Err(LiveError::Failed(
                "launchd gave nothing of the system's domain".to_string(),
            ));
        };
        let mut domains = vec![("system".to_string(), system.clone())];
        // A user's services are in two domains: `user/` for what runs
        // whether or not the user is at the screen, and `gui/` for
        // what runs in the session at the screen. The system's domain
        // names the first, and the second has the same number.
        let mut named = user_domains(&system);
        for domain in named.clone() {
            if let Some(number) = domain.strip_prefix("user/") {
                let screen = format!("gui/{number}");
                if !named.contains(&screen) {
                    named.push(screen);
                }
            }
        }
        for domain in named {
            if let Some(printed) = print(&domain)? {
                domains.push((domain, printed));
            }
        }
        let mut entries = Vec::new();
        for (domain, printed) in domains {
            for mut entry in services_of(&domain, &printed) {
                if entry["loaded"] == true {
                    let label = entry["label"].as_str().unwrap_or_default().to_string();
                    match print(&format!("{domain}/{label}")) {
                        Ok(Some(printed)) => describe(&mut entry, &printed),
                        // It ended between the two questions.
                        Ok(None) => {}
                        Err(why) => {
                            entry.insert("error".into(), json!(why.to_string()));
                        }
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;

    pub fn services() -> Result<Vec<Value>, LiveError> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM: &str = "system = {\n\ttype = system\n\tsubdomains = {\n\t\tpid/4242\n\t\tuser/501\n\t\tgui/501\n\t}\n\tservices = {\n\t\t       0      - \tcom.example.idle\n\t\t     321      - \tcom.example.daemon\n\t\t       0     78 \tcom.example.failed\n\t}\n\tunmanaged processes = {\n\t\tcom.example.other = {\n\t\t}\n\t}\n\tdisabled services = {\n\t\t\"com.example.daemon\" => enabled\n\t\t\"com.example.gone\" => disabled\n\t}\n}\n";

    const SERVICE: &str = "system/com.example.daemon = {\n\tactive count = 4\n\tpath = /Library/LaunchDaemons/com.example.daemon.plist\n\ttype = LaunchDaemon\n\tstate = running\n\tprogram = /usr/local/bin/exampled\n\tenvironment = {\n\t\tpath = /not/this/one\n\t}\n\tusername = _example\n\tgroup = _example\n\truns = 3\n\tpid = 321\n\timmediate reason = xpc event\n\tlast exit code = 0\n}\n";

    #[test]
    fn the_services_of_a_domain_and_its_settings_are_read() {
        assert_eq!(user_domains(SYSTEM), ["user/501", "gui/501"]);
        let mut entries = services_of("system", SYSTEM);
        assert_eq!(entries.len(), 4);
        describe(&mut entries[1], SERVICE);
        let values: Vec<Value> = entries.iter().cloned().map(Value::Object).collect();
        forensickle_parsers::assert_declared_fields(
            "launchd_services",
            LaunchdServices.fields(),
            &values,
        );
        let idle = &entries[0];
        assert_eq!(
            (
                &idle["label"],
                &idle["loaded"],
                &idle["running"],
                &idle["pid"]
            ),
            (
                &json!("com.example.idle"),
                &json!(true),
                &json!(false),
                &Value::Null
            )
        );
        let daemon = &entries[1];
        assert_eq!(
            (&daemon["running"], &daemon["pid"], &daemon["setting"]),
            (&json!(true), &json!(321), &json!("enabled"))
        );
        assert_eq!(
            daemon["path"],
            "/Library/LaunchDaemons/com.example.daemon.plist"
        );
        assert_eq!(
            (
                &daemon["service_type"],
                &daemon["state"],
                &daemon["program"]
            ),
            (
                &json!("LaunchDaemon"),
                &json!("running"),
                &json!("/usr/local/bin/exampled")
            )
        );
        assert_eq!(
            (
                &daemon["run_as_user"],
                &daemon["runs"],
                &daemon["last_exit"]
            ),
            (&json!("_example"), &json!(3), &json!("0"))
        );
        assert_eq!(daemon["started_for"], "xpc event");
        assert_eq!(entries[2]["last_exit_status"], 78);
        let gone = &entries[3];
        assert_eq!(
            (&gone["label"], &gone["loaded"], &gone["setting"]),
            (
                &json!("com.example.gone"),
                &json!(false),
                &json!("disabled")
            )
        );
    }

    /// Prints how many services this Mac's launchd holds, by domain.
    #[test]
    #[ignore]
    #[cfg(target_os = "macos")]
    fn real() {
        let entries = LaunchdServices.collect().unwrap();
        let mut counts = std::collections::BTreeMap::new();
        for entry in &entries {
            let key = (
                entry["domain"].as_str().unwrap_or_default().to_string(),
                entry["loaded"] == true,
                entry["running"] == true,
                entry["path"].is_string(),
                entry["service_type"].as_str().unwrap_or("-").to_string(),
            );
            *counts.entry(key).or_insert(0u32) += 1;
        }
        for (key, count) in counts {
            println!("{count:5} {key:?}");
        }
    }
}
