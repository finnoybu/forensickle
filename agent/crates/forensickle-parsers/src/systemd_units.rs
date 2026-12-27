//! systemd's unit files on Linux: `systemd_services` (`*.service`, the
//! `*.socket` and `*.path` that start a service when something connects
//! or a file appears, and the `*.mount`, `*.automount`, `*.swap`,
//! `*.target`, `*.slice` and `*.scope` beside them) and `systemd_timers`
//! (`*.timer`), read the same way, one entry for each setting.
//!
//! A unit is made of more than its own file. A file in a folder named
//! after it with `.d` (`ssh.service.d/override.conf`) changes it: a
//! `drop_in`, the usual place to replace what a unit runs without
//! touching its file; in `service.d` it changes every service. A link in a folder named after another unit with
//! `.wants`, `.requires` or `.upholds` (`multi-user.target.wants/`) is
//! how a unit is enabled: it is started with that one. Each such file
//! is read and given with what it is.
//!
//! Fields:
//!   unit        the unit the file is for (`ssh.service`); for a drop-in,
//!               the unit it changes, or `service` for all of them
//!   unit_type   `service`, `socket`, `path`, `mount`, `automount`, `swap`,
//!               `target`, `slice`, `scope` or `timer`
//!   role        `unit` (the unit's own file), `drop_in`, or `wants`,
//!               `requires` or `upholds` (a link that enables it)
//!   started_with
//!               for a link, the unit it is started with
//!               (`multi-user.target`)
//!   scope       `system`, or `user` for a unit of a user's own manager
//!   location    who put it there, as systemd's folders say: `admin`
//!               (`/etc/systemd`), `runtime` (`/run/systemd/system`),
//!               `transient` (made with `systemd-run`), `generated` (by
//!               a generator at start), `local` (`/usr/local/lib`),
//!               `vendor` (a package: `/usr/lib`, `/lib`) or `home` (a
//!               user's own folder)
//!   line        where the setting starts in the file
//!   section     `Unit`, `Service`, `Timer`, `Install`, ...
//!   key, value  the setting as written; a value continued over lines
//!               with `\` is given as one, as systemd reads it, and an
//!               empty value (`ExecStart=`), which clears what came
//!               before, is given as empty text
//!
//! A file with no settings (one emptied, or a unit masked by a link to
//! `/dev/null`) gives one entry, with no section, key or value, so that
//! it is not missed.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::{bytes_of, file_fields};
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

fields!(UNIT_FIELDS:
    "unit", "unit_type", "role", "started_with", "scope", "location", "line", "section",
    "key", "value",
);

pub struct SystemdServices;
pub struct SystemdTimers;

impl Parser for SystemdServices {
    fn artifact_id(&self) -> &'static str {
        "systemd_services"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        UNIT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        Ok(units(sources))
    }
}

impl Parser for SystemdTimers {
    fn artifact_id(&self) -> &'static str {
        "systemd_timers"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        UNIT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        Ok(units(sources))
    }
}

/// What a file is to its unit, from the folder it is in.
struct Place {
    unit: String,
    role: &'static str,
    started_with: Option<String>,
}

fn place(path: &str) -> Place {
    let mut parts = path.rsplit('/');
    let name = parts.next().unwrap_or_default().to_string();
    let folder = parts.next().unwrap_or_default();
    if let Some(unit) = folder.strip_suffix(".d") {
        if name.ends_with(".conf") {
            return Place {
                unit: unit.to_string(),
                role: "drop_in",
                started_with: None,
            };
        }
    }
    for (suffix, role) in [
        (".wants", "wants"),
        (".requires", "requires"),
        (".upholds", "upholds"),
    ] {
        if let Some(with) = folder.strip_suffix(suffix) {
            return Place {
                unit: name,
                role,
                started_with: Some(with.to_string()),
            };
        }
    }
    Place {
        unit: name,
        role: "unit",
        started_with: None,
    }
}

/// Whose manager reads the file, and who put it there.
fn scope_and_location(path: &str) -> (&'static str, &'static str) {
    let scope = if path.contains("/systemd/user/") || path.contains("/systemd/user.") {
        "user"
    } else {
        "system"
    };
    let location = if path.starts_with("/etc/systemd/") {
        "admin"
    } else if path.starts_with("/run/systemd/transient/") {
        "transient"
    } else if path.starts_with("/run/systemd/generator") {
        "generated"
    } else if path.starts_with("/run/systemd/") {
        "runtime"
    } else if path.starts_with("/usr/local/lib/systemd/") {
        "local"
    } else if path.starts_with("/usr/lib/systemd/") || path.starts_with("/lib/systemd/") {
        "vendor"
    } else {
        "home"
    };
    (scope, location)
}

/// The settings of a unit file, as systemd reads them: each with the
/// line it starts on, its section, key and value.
fn settings(text: &str) -> Vec<(usize, Option<String>, String, String)> {
    let mut out = Vec::new();
    let mut section: Option<String> = None;
    // A setting continued over lines: its first line, key and value so far.
    let mut open: Option<(usize, String, String)> = None;
    for (at, raw) in text.lines().enumerate() {
        let number = at + 1;
        let line = raw.trim();
        if let Some((first, key, mut value)) = open.take() {
            // Comments inside a continued setting are passed over.
            if line.starts_with('#') || line.starts_with(';') {
                open = Some((first, key, value));
                continue;
            }
            match line.strip_suffix('\\') {
                Some(more) => {
                    value.push_str(more);
                    value.push(' ');
                    open = Some((first, key, value));
                }
                None => {
                    value.push_str(line);
                    out.push((first, section.clone(), key, value.trim_end().to_string()));
                }
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = Some(line[1..line.len() - 1].to_string());
            continue;
        }
        let (key, value) = line.split_once('=').unwrap_or((line, ""));
        let (key, value) = (key.trim().to_string(), value.trim());
        match value.strip_suffix('\\') {
            Some(start) => {
                let mut value = start.to_string();
                value.push(' ');
                open = Some((number, key, value));
            }
            None => out.push((number, section.clone(), key, value.to_string())),
        }
    }
    // A last line that ends in `\`: what was read is the setting.
    if let Some((first, key, value)) = open {
        out.push((first, section, key, value.trim_end().to_string()));
    }
    out
}

fn units(sources: &[SourceFile]) -> Vec<Value> {
    let mut entries = Vec::new();
    for source in sources {
        let path = source.original_path.as_str();
        let place = place(path);
        let (scope, location) = scope_and_location(path);
        let begin = || {
            let mut entry: Map<String, Value> = file_fields(source);
            for field in UNIT_FIELDS {
                entry.entry((*field).to_string()).or_insert(Value::Null);
            }
            let unit_type = place
                .unit
                .rsplit_once('.')
                // `service.d` is for every unit of that type.
                .map_or(place.unit.as_str(), |(_, kind)| kind);
            entry.insert("unit".into(), json!(place.unit));
            entry.insert("unit_type".into(), json!(unit_type));
            entry.insert("role".into(), json!(place.role));
            entry.insert("started_with".into(), json!(place.started_with));
            entry.insert("scope".into(), json!(scope));
            entry.insert("location".into(), json!(location));
            entry
        };
        let bytes = match bytes_of(source) {
            Ok(bytes) => bytes,
            Err(error) => {
                let mut entry = begin();
                entry.insert("error".into(), json!(error.to_string()));
                entries.push(Value::Object(entry));
                continue;
            }
        };
        let found = settings(&String::from_utf8_lossy(&bytes));
        if found.is_empty() {
            entries.push(Value::Object(begin()));
            continue;
        }
        for (line, section, key, value) in found {
            let mut entry = begin();
            entry.insert("line".into(), json!(line));
            entry.insert("section".into(), json!(section));
            entry.insert("key".into(), json!(key));
            entry.insert("value".into(), json!(value));
            entries.push(Value::Object(entry));
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(path: &str, text: &str) -> SourceFile {
        SourceFile::from_bytes(path, text.as_bytes().to_vec())
    }

    #[test]
    fn a_unit_gives_each_setting_with_its_section() {
        let unit = "# made up\n\
            [Unit]\n\
            Description=Example sync\n\
            After=network.target\n\
            \n\
            [Service]\n\
            ExecStart=\n\
            ExecStart=/usr/bin/example --flag \\\n\
            ; a comment inside\n\
            \x20 --other value\n\
            Environment = A=1\n\
            [Install]\n\
            WantedBy=multi-user.target\n";
        let entries = SystemdServices
            .parse(&[source("/etc/systemd/system/example.service", unit)])
            .unwrap();
        crate::assert_declared_fields("systemd_services", UNIT_FIELDS, &entries);
        assert_eq!(entries.len(), 6);
        assert_eq!(entries[0]["unit"], "example.service");
        assert_eq!(entries[0]["unit_type"], "service");
        assert_eq!(entries[0]["role"], "unit");
        assert_eq!(entries[0]["scope"], "system");
        assert_eq!(entries[0]["location"], "admin");
        assert_eq!(entries[0]["section"], "Unit");
        assert_eq!(entries[0]["line"], 3);
        assert_eq!(entries[0]["value"], "Example sync");
        assert_eq!(entries[2]["key"], "ExecStart");
        assert_eq!(entries[2]["value"], "");
        assert_eq!(entries[3]["line"], 8);
        assert_eq!(
            entries[3]["value"],
            "/usr/bin/example --flag  --other value"
        );
        assert_eq!(entries[4]["key"], "Environment");
        assert_eq!(entries[4]["value"], "A=1");
        assert_eq!(entries[5]["section"], "Install");

        // One that starts a service, and a change to every service.
        let entries = SystemdServices
            .parse(&[
                source(
                    "/etc/systemd/system/example.path",
                    "[Path]\nPathExists=/tmp/go\n",
                ),
                source(
                    "/etc/systemd/system/service.d/all.conf",
                    "[Service]\nExecStartPre=/tmp/a\n",
                ),
            ])
            .unwrap();
        assert_eq!(entries[0]["unit_type"], "path");
        assert_eq!(entries[1]["unit"], "service");
        assert_eq!(entries[1]["unit_type"], "service");
        assert_eq!(entries[1]["role"], "drop_in");
    }

    #[test]
    fn mounts_targets_and_slices_are_read_as_units_too() {
        let mount = "[Mount]\nWhat=//files.example/share\nWhere=/mnt/share\nType=cifs\n";
        let entries = SystemdServices
            .parse(&[
                source("/etc/systemd/system/mnt-share.mount", mount),
                source(
                    "/etc/systemd/system/multi-user.target.wants/mnt-share.mount",
                    mount,
                ),
                source(
                    "/etc/systemd/system/mnt-share.automount",
                    "[Automount]\nWhere=/mnt/share\n",
                ),
                source(
                    "/etc/systemd/system/example.target",
                    "[Unit]\nRequires=example.service\n",
                ),
                source(
                    "/etc/systemd/system/example.slice",
                    "[Slice]\nMemoryMax=1G\n",
                ),
                source(
                    "/etc/systemd/system/slice.d/limit.conf",
                    "[Slice]\nCPUQuota=50%\n",
                ),
                source(
                    "/run/systemd/transient/run-r1.scope",
                    "[Scope]\nSlice=example.slice\n",
                ),
                source(
                    "/etc/systemd/system/dev-sdb2.swap",
                    "[Swap]\nWhat=/dev/sdb2\n",
                ),
            ])
            .unwrap();
        let of = |unit: &str, role: &str| {
            entries
                .iter()
                .filter(|e| e["unit"] == unit && e["role"] == role)
                .collect::<Vec<_>>()
        };
        let own = of("mnt-share.mount", "unit");
        assert_eq!(own.len(), 3);
        assert_eq!(own[0]["unit_type"], "mount");
        assert_eq!(own[0]["section"], "Mount");
        assert_eq!(own[0]["key"], "What");
        assert_eq!(own[0]["value"], "//files.example/share");
        let link = of("mnt-share.mount", "wants");
        assert_eq!(link[0]["started_with"], "multi-user.target");
        for (unit, kind) in [
            ("mnt-share.automount", "automount"),
            ("example.target", "target"),
            ("example.slice", "slice"),
            ("run-r1.scope", "scope"),
            ("dev-sdb2.swap", "swap"),
        ] {
            assert_eq!(of(unit, "unit")[0]["unit_type"], kind, "{unit}");
        }
        assert_eq!(of("run-r1.scope", "unit")[0]["location"], "transient");
        let every = of("slice", "drop_in");
        assert_eq!(every[0]["unit_type"], "slice");
        assert_eq!(every[0]["value"], "50%");
    }

    #[test]
    fn drop_ins_links_and_places_are_told_apart() {
        let timer = "[Timer]\nOnCalendar=daily\n";
        let entries = SystemdTimers
            .parse(&[
                source(
                    "/etc/systemd/system/timers.target.wants/example.timer",
                    timer,
                ),
                source("/usr/lib/systemd/system/example.timer.d/later.conf", timer),
                source("/run/systemd/transient/run-r1.timer", timer),
                source("/run/systemd/generator.late/example.timer", timer),
                source("/run/systemd/system/example.timer", timer),
                source("/usr/local/lib/systemd/system/example.timer", timer),
                source("/lib/systemd/system/example.timer", timer),
                source("/home/ada/.config/systemd/user/example.timer", timer),
                source(
                    "/etc/systemd/user/default.target.wants/example.timer",
                    timer,
                ),
                source("/etc/systemd/system/masked.timer", ""),
            ])
            .unwrap();
        crate::assert_declared_fields("systemd_timers", UNIT_FIELDS, &entries);
        assert_eq!(entries.len(), 10);
        assert_eq!(entries[0]["role"], "wants");
        assert_eq!(entries[0]["started_with"], "timers.target");
        assert_eq!(entries[0]["unit"], "example.timer");
        assert_eq!(entries[1]["role"], "drop_in");
        assert_eq!(entries[1]["unit"], "example.timer");
        assert_eq!(entries[1]["location"], "vendor");
        let locations: Vec<&str> = entries[2..8]
            .iter()
            .map(|e| e["location"].as_str().unwrap())
            .collect();
        assert_eq!(
            locations,
            [
                "transient",
                "generated",
                "runtime",
                "local",
                "vendor",
                "home"
            ]
        );
        assert_eq!(entries[7]["scope"], "user");
        assert_eq!(entries[8]["scope"], "user");
        assert_eq!(entries[8]["location"], "admin");
        assert_eq!(entries[9]["unit"], "masked.timer");
        assert_eq!(entries[9]["key"], Value::Null);
        assert_eq!(entries[9]["error"], Value::Null);
    }
}
