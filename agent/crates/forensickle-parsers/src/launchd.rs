//! Launch agents and launch daemons: what macOS starts by itself.
//!
//! launchd starts a program for each property list in a handful of
//! folders. One in a `LaunchDaemons` folder is started for the machine,
//! as root unless it names another user, whether or not anyone is signed
//! in. One in a `LaunchAgents` folder is started for a user when that user
//! signs in: for every user if the folder is the machine's, for one if it
//! is in that user's own `Library`. Writing a file to one of these folders
//! is the usual way for a program to arrange to come back on a Mac, wanted
//! or not, and a user's own folder needs no rights to write to.
//!
//! One entry for each property list. Entry fields:
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                       the property list. `username` is empty unless it
//!                       is in a user's own folder
//!   scope               `user`, `all_users` for the machine's folders in
//!                       `/Library`, or `system` for those macOS ships in
//!                       `/System/Library` and, apart from the sealed
//!                       system, in `/Library/Apple/System/Library`
//!   label               the job's name, which launchd knows it by
//!   disabled            true if the file says not to load it. launchd
//!                       keeps what was since turned on or off elsewhere,
//!                       so this is what the file says and no more
//!   program             `Program`: the file to run, if named by itself
//!   program_arguments   `ProgramArguments`: the command line, a list
//!   bundle_program      `BundleProgram`: a file to run inside the bundle
//!                       of the application that installed the job
//!   binary              what is run: `program`, or else the first of
//!                       `program_arguments`
//!   run_at_load         true if it is started as soon as it is loaded
//!   keep_alive          true or false, or the conditions under which it
//!                       is started again, as written
//!   on_demand           the older `OnDemand`, where a file still has it
//!   start_interval      started every this many seconds
//!   start_calendar_interval
//!                       started at these times, as written: `Hour`,
//!                       `Minute`, `Weekday` and so on, one or a list
//!   watch_paths         started when one of these paths changes
//!   queue_directories   started while one of these folders is not empty
//!   start_on_mount      true if started whenever a volume is mounted
//!   run_as_user, run_as_group
//!                       `UserName` and `GroupName`
//!   working_directory, root_directory, standard_in_path,
//!   standard_out_path, standard_error_path
//!                       as named
//!   environment_variables
//!                       what is set for the program, by name
//!   mach_services       the names of the services it is started to answer
//!   sockets             the names of the sockets it is started to answer
//!   launch_events       the events it is started by, as written
//!   session_types       `LimitLoadToSessionType`: `Aqua`, `Background`,
//!                       `LoginWindow` and so on
//!   process_type        `ProcessType`
//!   associated_bundle_identifiers
//!                       the applications the job says it belongs to
//!   other_keys          the names of the keys in the file not read above
//!   error               why the file could not be read
//! and `on_disk_*` for the file at `binary` now.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::{file_fields, FILE_FIELDS};
use crate::plist::{self, Plist};
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

/// Launch agents or launch daemons, by the artifact it is.
pub struct LaunchItems(pub &'static str);

const OWN: [&str; 30] = [
    "scope",
    "label",
    "disabled",
    "program",
    "program_arguments",
    "bundle_program",
    "binary",
    "run_at_load",
    "keep_alive",
    "on_demand",
    "start_interval",
    "start_calendar_interval",
    "watch_paths",
    "queue_directories",
    "start_on_mount",
    "run_as_user",
    "run_as_group",
    "working_directory",
    "root_directory",
    "standard_in_path",
    "standard_out_path",
    "standard_error_path",
    "environment_variables",
    "mach_services",
    "sockets",
    "launch_events",
    "session_types",
    "process_type",
    "associated_bundle_identifiers",
    "other_keys",
];

const FIELDS: [&str; 50] = {
    let mut fields = [""; 50];
    let groups: [&[&str]; 4] = [&FILE_FIELDS, &OWN, &["error"], &crate::ON_DISK_FIELDS];
    let (mut at, mut group) = (0, 0);
    while group < groups.len() {
        let mut index = 0;
        while index < groups[group].len() {
            fields[at] = groups[group][index];
            at += 1;
            index += 1;
        }
        group += 1;
    }
    fields
};

/// The keys read into fields of their own.
const READ: [&str; 28] = [
    "Label",
    "Disabled",
    "Program",
    "ProgramArguments",
    "BundleProgram",
    "RunAtLoad",
    "KeepAlive",
    "OnDemand",
    "StartInterval",
    "StartCalendarInterval",
    "WatchPaths",
    "QueueDirectories",
    "StartOnMount",
    "UserName",
    "GroupName",
    "WorkingDirectory",
    "RootDirectory",
    "StandardInPath",
    "StandardOutPath",
    "StandardErrorPath",
    "EnvironmentVariables",
    "MachServices",
    "Sockets",
    "LaunchEvents",
    "LimitLoadToSessionType",
    "ProcessType",
    "AssociatedBundleIdentifiers",
    "POSIXSpawnType",
];

fn scope(path: &str) -> &'static str {
    if path.starts_with("/System/") || path.starts_with("/Library/Apple/System/") {
        "system"
    } else if path.starts_with("/Library/") {
        "all_users"
    } else {
        "user"
    }
}

/// A list of texts as JSON, or nothing if the key is not there.
fn texts(value: Option<&Plist>) -> Value {
    value.map_or(Value::Null, |value| json!(value.texts()))
}

/// The names in a dictionary, or nothing if the key is not there.
fn names(value: Option<&Plist>) -> Value {
    value.map_or(Value::Null, |value| {
        json!(value
            .pairs()
            .iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>())
    })
}

fn fill(entry: &mut Map<String, Value>, job: &Plist) {
    let text = |key: &str| json!(job.get(key).and_then(Plist::text));
    let flag = |key: &str| json!(job.get(key).and_then(Plist::boolean));
    let written = |key: &str| job.get(key).map_or(Value::Null, Plist::to_json);

    let program = job.get("Program").and_then(Plist::text);
    let arguments = job.get("ProgramArguments");
    let binary = program.or_else(|| arguments.and_then(|list| list.texts().first().copied()));

    entry.insert("label".into(), text("Label"));
    entry.insert("disabled".into(), flag("Disabled"));
    entry.insert("program".into(), json!(program));
    entry.insert("program_arguments".into(), texts(arguments));
    entry.insert("bundle_program".into(), text("BundleProgram"));
    entry.insert("binary".into(), json!(binary));
    entry.insert("run_at_load".into(), flag("RunAtLoad"));
    entry.insert("keep_alive".into(), written("KeepAlive"));
    entry.insert("on_demand".into(), flag("OnDemand"));
    entry.insert(
        "start_interval".into(),
        json!(job.get("StartInterval").and_then(Plist::integer)),
    );
    entry.insert(
        "start_calendar_interval".into(),
        written("StartCalendarInterval"),
    );
    entry.insert("watch_paths".into(), texts(job.get("WatchPaths")));
    entry.insert(
        "queue_directories".into(),
        texts(job.get("QueueDirectories")),
    );
    entry.insert("start_on_mount".into(), flag("StartOnMount"));
    entry.insert("run_as_user".into(), text("UserName"));
    entry.insert("run_as_group".into(), text("GroupName"));
    entry.insert("working_directory".into(), text("WorkingDirectory"));
    entry.insert("root_directory".into(), text("RootDirectory"));
    entry.insert("standard_in_path".into(), text("StandardInPath"));
    entry.insert("standard_out_path".into(), text("StandardOutPath"));
    entry.insert("standard_error_path".into(), text("StandardErrorPath"));
    entry.insert(
        "environment_variables".into(),
        written("EnvironmentVariables"),
    );
    entry.insert("mach_services".into(), names(job.get("MachServices")));
    entry.insert("sockets".into(), names(job.get("Sockets")));
    entry.insert("launch_events".into(), written("LaunchEvents"));
    entry.insert(
        "session_types".into(),
        texts(job.get("LimitLoadToSessionType")),
    );
    entry.insert(
        "process_type".into(),
        json!(job
            .get("ProcessType")
            .or_else(|| job.get("POSIXSpawnType"))
            .and_then(Plist::text)),
    );
    entry.insert(
        "associated_bundle_identifiers".into(),
        texts(job.get("AssociatedBundleIdentifiers")),
    );
    let others: Vec<&String> = job
        .pairs()
        .iter()
        .map(|(name, _)| name)
        .filter(|name| !READ.contains(&name.as_str()))
        .collect();
    entry.insert("other_keys".into(), json!(others));
}

impl Parser for LaunchItems {
    fn artifact_id(&self) -> &'static str {
        self.0
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = file_fields(source);
            for field in OWN {
                entry.insert(field.into(), Value::Null);
            }
            entry.insert("scope".into(), json!(scope(&source.original_path)));
            let bytes = source.whole().map_err(|error| ParseError::Io {
                path: source.original_path.clone(),
                source: error,
            })?;
            let error = match plist::read(&bytes) {
                Ok(job @ Plist::Dict(_)) => {
                    fill(&mut entry, &job);
                    None
                }
                Ok(_) => Some("the property list is not a dictionary".to_string()),
                Err(reason) => Some(reason),
            };
            entry.insert("error".into(), json!(error));
            blank_on_disk(&mut entry);
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "binary",
                modified: None,
                size: None,
                sha1: None,
                packages: false,
                hash_limit: None,
                size_low_32: false,
            }],
            ..crate::Endpoint::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text, texts};

    #[test]
    fn each_property_list_is_an_entry_with_what_it_runs_and_when() {
        let daemon = binary(&dict(&[
            ("Label", text("com.example.helper")),
            (
                "ProgramArguments",
                texts(&["/Library/Application Support/Example/helper", "--serve"]),
            ),
            ("RunAtLoad", Plist::Bool(true)),
            ("KeepAlive", dict(&[("SuccessfulExit", Plist::Bool(false))])),
            ("UserName", text("_example")),
            (
                "MachServices",
                dict(&[("com.example.helper.xpc", Plist::Bool(true))]),
            ),
            ("LimitLoadToSessionType", text("Background")),
            ("ExitTimeOut", Plist::Integer(5)),
        ]));
        let agent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\"><dict>\n\
<key>Label</key><string>com.example.updater</string>\n\
<key>Program</key><string>/Users/ada/.local/updater</string>\n\
<key>ProgramArguments</key><array><string>updater</string><string>-q</string></array>\n\
<key>Disabled</key><true/>\n\
<key>StartCalendarInterval</key><dict><key>Hour</key><integer>3</integer><key>Minute</key><integer>30</integer></dict>\n\
<key>EnvironmentVariables</key><dict><key>MODE</key><string>quiet</string></dict>\n\
<key>WatchPaths</key><array><string>/Users/ada/Downloads</string></array>\n\
</dict></plist>";
        let parser = LaunchItems("launch_agents");
        let entries = parser
            .parse(&[
                SourceFile::from_bytes("/Library/LaunchDaemons/com.example.helper.plist", daemon),
                SourceFile::from_bytes(
                    "/Users/ada/Library/LaunchAgents/com.example.updater.plist",
                    agent.as_bytes().to_vec(),
                ),
                SourceFile::from_bytes(
                    "/System/Library/LaunchAgents/com.example.broken.plist",
                    b"bplist00 and then nothing of use".to_vec(),
                ),
                SourceFile::from_bytes(
                    "/Library/LaunchAgents/com.example.list.plist",
                    binary(&texts(&["not", "a", "job"])),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("launch_agents", parser.fields(), &entries);

        let helper = &entries[0];
        assert_eq!(helper["scope"], "all_users");
        assert_eq!(helper["username"], Value::Null);
        assert_eq!(helper["name"], "com.example.helper.plist");
        assert_eq!(helper["label"], "com.example.helper");
        assert_eq!(helper["program"], Value::Null);
        assert_eq!(
            helper["binary"],
            "/Library/Application Support/Example/helper"
        );
        assert_eq!(
            helper["program_arguments"],
            json!(["/Library/Application Support/Example/helper", "--serve"])
        );
        assert_eq!(helper["run_at_load"], true);
        assert_eq!(helper["keep_alive"], json!({"SuccessfulExit": false}));
        assert_eq!(helper["run_as_user"], "_example");
        assert_eq!(helper["mach_services"], json!(["com.example.helper.xpc"]));
        assert_eq!(helper["session_types"], json!(["Background"]));
        assert_eq!(helper["other_keys"], json!(["ExitTimeOut"]));
        assert_eq!(helper["disabled"], Value::Null);
        assert_eq!(helper["error"], Value::Null);

        let updater = &entries[1];
        assert_eq!(updater["scope"], "user");
        assert_eq!(updater["username"], "ada");
        assert_eq!(updater["binary"], "/Users/ada/.local/updater");
        assert_eq!(updater["disabled"], true);
        assert_eq!(
            updater["start_calendar_interval"],
            json!({"Hour": 3, "Minute": 30})
        );
        assert_eq!(updater["environment_variables"], json!({"MODE": "quiet"}));
        assert_eq!(updater["watch_paths"], json!(["/Users/ada/Downloads"]));
        assert_eq!(updater["other_keys"], json!([]));

        assert_eq!(entries[2]["scope"], "system");
        // What macOS ships apart from the sealed system is the system's too.
        assert_eq!(
            scope("/Library/Apple/System/Library/LaunchDaemons/com.example.helper.plist"),
            "system"
        );
        assert_eq!(
            scope("/Library/LaunchDaemons/com.example.helper.plist"),
            "all_users"
        );
        assert!(entries[2]["error"].is_string());
        assert_eq!(entries[2]["label"], Value::Null);
        assert_eq!(entries[3]["error"], "the property list is not a dictionary");
    }
}
