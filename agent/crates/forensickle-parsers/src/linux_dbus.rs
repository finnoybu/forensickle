//! `dbus_services`: the programs D-Bus starts when something asks for a
//! name no running program holds. A service file names a bus name and
//! the program to start for it, and on the system bus the user to start
//! it as (root, for most): a file added here starts its program, as that
//! user, the first time anything on the machine calls the name, with no
//! unit, cron job or start-up file to show for it.
//!
//! Read from the system bus's folders (`system-services`) and the session
//! bus's (`services`) under `/usr/share/dbus-1`, `/usr/local/share/dbus-1`
//! and `/etc/dbus-1`, those snap and Flatpak export, and each user's own
//! (`~/.local/share/dbus-1/services`).
//!
//! One entry for each service file:
//!   bus           `system` or `session`
//!   service_name  the bus name it provides (`Name=`)
//!   exec          the program D-Bus starts (`Exec=`)
//!   user          whom the system bus starts it as (`User=`)
//!   systemd_service
//!                 the systemd unit started instead, where named; then
//!                 `exec` is not used by a system run by systemd
//!   apparmor_label
//!                 the AppArmor label D-Bus assumes for it
//!   concern       a command that runs something from a folder anyone
//!                 can write to, fetches a script, decodes base64 or wires
//!                 a shell to the network; or a service a user's own
//!                 folder adds to the session bus with a program in a
//!                 home folder
//!   text          the file whole

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::mac_startup::{begin, failed, text_of};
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
    "bus",
    "service_name",
    "exec",
    "user",
    "systemd_service",
    "apparmor_label",
    "concern",
    "text",
    "error",
];

pub struct DbusServices;

impl Parser for DbusServices {
    fn artifact_id(&self) -> &'static str {
        "dbus_services"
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
            let mut entry = begin(source, FIELDS);
            let bus = if path.contains("/system-services/") {
                "system"
            } else {
                "session"
            };
            entry.insert("bus".into(), json!(bus));
            let mut inside = false;
            for raw in text.lines() {
                let line = raw.trim();
                if line.starts_with('[') {
                    inside = line == "[D-BUS Service]";
                    continue;
                }
                if !inside || line.starts_with('#') {
                    continue;
                }
                let Some((key, value)) = line.split_once('=') else {
                    continue;
                };
                let field = match key.trim() {
                    "Name" => "service_name",
                    "Exec" => "exec",
                    "User" => "user",
                    "SystemdService" => "systemd_service",
                    "AssumedAppArmorLabel" => "apparmor_label",
                    _ => continue,
                };
                entry.insert(field.into(), json!(value.trim()));
            }
            let exec = entry["exec"].as_str().unwrap_or("").to_string();
            let mut concern: Vec<String> = Vec::new();
            if let Some(found) = crate::linux_concern::command_concern(&exec) {
                concern.push(found);
            }
            if path.contains("/.local/share/dbus-1/")
                && (exec.starts_with("/home/")
                    || exec.starts_with("/root/")
                    || exec.starts_with('~'))
            {
                concern.push("a user's own service, run from a home folder".into());
            }
            entry.insert(
                "concern".into(),
                json!((!concern.is_empty()).then(|| concern.join("; "))),
            );
            entry.insert("text".into(), json!(text));
            entries.push(Value::Object(entry));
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
        let entries = DbusServices.parse(&[source]).unwrap();
        assert_declared_fields("dbus_services", FIELDS, &entries);
        entries
    }

    #[test]
    fn system_and_session_services() {
        let entries = read(
            "/usr/share/dbus-1/system-services/org.example.Lab.service",
            "[D-BUS Service]\nName=org.example.Lab\nExec=/usr/libexec/lab-daemon\nUser=root\nSystemdService=lab.service\n",
        );
        let lab = &entries[0];
        assert_eq!(lab["bus"], "system");
        assert_eq!(lab["service_name"], "org.example.Lab");
        assert_eq!(lab["exec"], "/usr/libexec/lab-daemon");
        assert_eq!(lab["user"], "root");
        assert_eq!(lab["systemd_service"], "lab.service");
        assert_eq!(lab["concern"], Value::Null);

        let entries = read(
            "/home/ada/.local/share/dbus-1/services/org.example.Helper.service",
            "[D-BUS Service]\nName=org.example.Helper\nExec=/home/ada/.cache/helper\n",
        );
        assert_eq!(entries[0]["bus"], "session");
        assert_eq!(
            entries[0]["concern"],
            "a user's own service, run from a home folder"
        );
    }
}
