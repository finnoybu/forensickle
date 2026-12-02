//! Scheduled tasks, from the files Task Scheduler keeps under
//! `System32\Tasks`: one entry for each thing a task does.
//!
//! A scheduled task is how a program gets itself run later, or again and
//! again, without anyone signed in: at start-up, at sign-in, on a timer, or
//! when a given event is logged. That makes it one of the commonest ways an
//! intruder stays on a machine. Each task is a small XML file, in a folder
//! tree that mirrors the tree Task Scheduler shows.
//!
//! A task can do several things in a row, and each one that runs a program
//! is a program worth knowing about. So a task with two actions is two
//! entries, alike but for the action; a task with none is one entry with
//! the action fields empty.
//!
//! Field notes:
//!
//!   source             the task's file
//!   task               the task as Task Scheduler names it: the file's
//!                      place under the Tasks folder
//!   uri                the name the file gives itself. It should be the
//!                      same as `task`; a file that was copied into place
//!                      by hand can differ
//!   author, description, version, registered_source
//!                      what the task says about itself. `registered` is
//!                      the date it gives for its creation, exactly as
//!                      written: many have none, and one without a time
//!                      zone is in the machine's local time
//!   security_descriptor
//!                      who may read and run the task, in SDDL, where the
//!                      file gives one
//!   enabled            false for a task that is switched off
//!   hidden             true for a task Task Scheduler does not show unless
//!                      asked to
//!   user_id, group_id  the account or group the task runs as, as written:
//!                      a SID or a name
//!   logon_type         how it signs in: with a stored password, only when
//!                      the user is signed in, as a service account
//!   run_level          `HighestAvailable` for a task that runs elevated
//!   triggers           what sets it off, one item each: the kind of
//!                      trigger and everything the file says about it
//!   settings           the task's other settings, as the file gives them
//!   action_index, action_count
//!                      which of the task's actions this entry is, from 1
//!   action_type        `exec` (run a program), `com_handler` (call a
//!                      registered component), `send_email`, `show_message`
//!   command, arguments, working_directory
//!                      for `exec`, as written
//!   binary             the program `command` names, as an ordinary path
//!                      (see the rules in `services`). On the endpoint the
//!                      agent looks it up and fills in the `on_disk_*`
//!                      fields
//!   com_class_id, com_data
//!                      for `com_handler`, the component's identifier and
//!                      what it is handed. Which file that component is
//!                      comes from the registry (`HKCR\CLSID`)
//!   file_created, file_modified, file_changed, file_size
//!                      the task file's own times and size. Its modified
//!                      time is when the task was last changed
//!   error              set where the file could not be read as a task
//!
//! Not read here: the registry's copy of each task (`TaskCache`), which
//! holds the last run time and is where a task whose file has been deleted
//! can still be found.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::services::ordinary_path;
use crate::{blank_on_disk, Endpoint, OnDisk, ParseError, Parser, SourceFile};

pub struct ScheduledTasks;

const FIELDS: [&str; 41] = [
    "source",
    "task",
    "uri",
    "author",
    "description",
    "version",
    "registered",
    "registered_source",
    "security_descriptor",
    "enabled",
    "hidden",
    "user_id",
    "group_id",
    "logon_type",
    "run_level",
    "triggers",
    "settings",
    "action_index",
    "action_count",
    "action_type",
    "command",
    "arguments",
    "working_directory",
    "binary",
    "com_class_id",
    "com_data",
    "file_created",
    "file_modified",
    "file_changed",
    "file_size",
    "error",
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
];

impl Parser for ScheduledTasks {
    fn artifact_id(&self) -> &'static str {
        "scheduled_tasks"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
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
        let mut entries = Vec::new();
        for source in sources {
            let mut bytes = Vec::new();
            source
                .open()
                .and_then(|mut reader| std::io::Read::read_to_end(&mut reader, &mut bytes))
                .map_err(|e| ParseError::Io {
                    path: source.original_path.clone(),
                    source: e,
                })?;
            let (task, windows) = place(&source.original_path);
            let common = |entry: &mut Map<String, Value>| {
                entry.insert("source".into(), source.original_path.as_str().into());
                entry.insert("task".into(), task.clone().into());
                entry.insert("file_created".into(), source.created.into());
                entry.insert("file_modified".into(), source.modified.into());
                entry.insert("file_changed".into(), source.changed.into());
                entry.insert("file_size".into(), source.size.into());
            };
            let text = decode(&bytes);
            match read(&text, windows.as_deref()) {
                Ok(read) => {
                    for mut entry in read {
                        common(&mut entry);
                        entries.push(Value::Object(entry));
                    }
                }
                Err(why) => {
                    let mut entry = blank();
                    common(&mut entry);
                    entry.insert("error".into(), why.into());
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

/// An entry with every field empty.
fn blank() -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    blank_on_disk(&mut entry);
    entry
}

/// For `C:\Windows\System32\Tasks\Microsoft\Windows\Defrag\ScheduledDefrag`:
/// the task (`\Microsoft\Windows\Defrag\ScheduledDefrag`) and the Windows
/// folder (`C:\Windows`).
fn place(path: &str) -> (String, Option<String>) {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    match lower.find(r"\system32\tasks\") {
        Some(at) => (
            path[at + r"\system32\tasks".len()..].replace('/', "\\"),
            Some(path[..at].to_string()),
        ),
        None => {
            let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
            (format!("\\{name}"), None)
        }
    }
}

/// A task file's text. Task Scheduler writes UTF-16; a file put in place by
/// other means can be anything.
fn decode(bytes: &[u8]) -> String {
    let utf16 = |bytes: &[u8], big: bool| {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| {
                if big {
                    u16::from_be_bytes([pair[0], pair[1]])
                } else {
                    u16::from_le_bytes([pair[0], pair[1]])
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, false),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, true),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [_, 0, _, 0, ..] => utf16(bytes, false),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

type Node<'a> = roxmltree::Node<'a, 'a>;

fn child<'a>(node: Node<'a>, name: &str) -> Option<Node<'a>> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == name)
}

fn text_of(node: Option<Node>) -> Option<String> {
    let text = node?.text()?.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn flag(node: Option<Node>) -> Option<bool> {
    match text_of(node)?.to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// `LogonTrigger` as `logon`, `ComHandler` as `com_handler`.
fn snake(name: &str) -> String {
    let mut out = String::new();
    for (index, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() && index > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// Everything under an element that holds text, as `Name=text` or
/// `Outer.Name=text`, in the order written.
fn leaves(node: Node, prefix: &str, out: &mut Vec<(String, String)>) {
    for child in node.children().filter(|child| child.is_element()) {
        let name = match prefix {
            "" => child.tag_name().name().to_string(),
            prefix => format!("{prefix}.{}", child.tag_name().name()),
        };
        if child.children().any(|inner| inner.is_element()) {
            leaves(child, &name, out);
        } else {
            let text = child.text().unwrap_or("").trim();
            // An element with nothing in it is a setting in itself:
            // <ScheduleByWeek><DaysOfWeek><Monday/>.
            out.push((name, text.to_string()));
        }
    }
}

fn described(node: Node) -> String {
    let mut parts = Vec::new();
    leaves(node, "", &mut parts);
    let kind = snake(node.tag_name().name());
    let kind = kind.strip_suffix("_trigger").unwrap_or(&kind);
    let parts: Vec<String> = parts
        .into_iter()
        .map(|(name, text)| match text.as_str() {
            "" => name,
            text => format!("{name}={text}"),
        })
        .collect();
    match parts.is_empty() {
        true => kind.to_string(),
        false => format!("{kind}: {}", parts.join(", ")),
    }
}

/// A task file as entries: one for each action, or one if it has none.
fn read(text: &str, windows: Option<&str>) -> Result<Vec<Map<String, Value>>, String> {
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    let document = roxmltree::Document::parse_with_options(text, options)
        .map_err(|e| format!("not readable as XML: {e}"))?;
    let root = document.root_element();
    if root.tag_name().name() != "Task" {
        return Err(format!(
            "not a task: its outermost element is <{}>",
            root.tag_name().name()
        ));
    }
    let registration = child(root, "RegistrationInfo");
    fn within<'a>(parent: Option<Node<'a>>, name: &str) -> Option<Node<'a>> {
        parent.and_then(|p| child(p, name))
    }
    let settings = child(root, "Settings");
    // A task names one principal as a rule; the first is the one it runs as.
    let principal = child(root, "Principals").and_then(|p| child(p, "Principal"));
    let triggers: Vec<String> = child(root, "Triggers")
        .map(|triggers| {
            triggers
                .children()
                .filter(|node| node.is_element())
                .map(described)
                .collect()
        })
        .unwrap_or_default();
    let mut other = Map::new();
    if let Some(settings) = settings {
        let mut parts = Vec::new();
        leaves(settings, "", &mut parts);
        for (name, text) in parts {
            if !matches!(name.as_str(), "Enabled" | "Hidden") {
                other.insert(name, text.into());
            }
        }
    }

    let mut base = blank();
    let mut set = |name: &str, value: Value| {
        base.insert(name.to_string(), value);
    };
    set("uri", text_of(within(registration, "URI")).into());
    set("author", text_of(within(registration, "Author")).into());
    set(
        "description",
        text_of(within(registration, "Description")).into(),
    );
    set("version", root.attribute("version").into());
    set("registered", text_of(within(registration, "Date")).into());
    set(
        "registered_source",
        text_of(within(registration, "Source")).into(),
    );
    set(
        "security_descriptor",
        text_of(within(registration, "SecurityDescriptor")).into(),
    );
    // A task is enabled, and shown, unless it says otherwise.
    set(
        "enabled",
        flag(within(settings, "Enabled")).unwrap_or(true).into(),
    );
    set(
        "hidden",
        flag(within(settings, "Hidden")).unwrap_or(false).into(),
    );
    set("user_id", text_of(within(principal, "UserId")).into());
    set("group_id", text_of(within(principal, "GroupId")).into());
    set("logon_type", text_of(within(principal, "LogonType")).into());
    set("run_level", text_of(within(principal, "RunLevel")).into());
    set("triggers", json!(triggers));
    set("settings", Value::Object(other));

    let actions: Vec<Node> = child(root, "Actions")
        .map(|actions| actions.children().filter(|n| n.is_element()).collect())
        .unwrap_or_default();
    set("action_count", actions.len().into());
    if actions.is_empty() {
        return Ok(vec![base]);
    }
    Ok(actions
        .into_iter()
        .enumerate()
        .map(|(index, action)| {
            let mut entry = base.clone();
            let part = |name: &str| text_of(child(action, name));
            let kind = match action.tag_name().name() {
                "Exec" => "exec".to_string(),
                other => snake(other),
            };
            entry.insert("action_index".into(), (index + 1).into());
            if kind == "exec" {
                let command = part("Command");
                entry.insert(
                    "binary".into(),
                    command
                        .as_deref()
                        .map(|command| ordinary_path(command, false, windows))
                        .into(),
                );
                entry.insert("command".into(), command.into());
                entry.insert("arguments".into(), part("Arguments").into());
                entry.insert("working_directory".into(), part("WorkingDirectory").into());
            } else if kind == "com_handler" {
                entry.insert(
                    "com_class_id".into(),
                    part("ClassId")
                        .map(|id| id.trim_matches(['{', '}']).to_ascii_lowercase())
                        .into(),
                );
                entry.insert(
                    "com_data".into(),
                    child(action, "Data")
                        .and_then(|n| n.text())
                        .map(str::trim)
                        .into(),
                );
            }
            entry.insert("action_type".into(), kind.into());
            entry
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TASK: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2024-03-01T09:30:00.1234567</Date>
    <Author>HOST\alice</Author>
    <Description>Keeps things up to date</Description>
    <URI>\Updater\Daily</URI>
    <SecurityDescriptor>D:(A;;FA;;;BA)</SecurityDescriptor>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>S-1-5-21-1-2-3-1001</UserId></LogonTrigger>
    <CalendarTrigger>
      <StartBoundary>2024-03-01T03:00:00</StartBoundary>
      <ScheduleByWeek><DaysOfWeek><Monday /></DaysOfWeek><WeeksInterval>1</WeeksInterval></ScheduleByWeek>
    </CalendarTrigger>
    <BootTrigger />
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <IdleSettings><StopOnIdleEnd>true</StopOnIdleEnd></IdleSettings>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"%ProgramFiles%\Updater\update.exe"</Command>
      <Arguments>/silent</Arguments>
      <WorkingDirectory>C:\Temp</WorkingDirectory>
    </Exec>
    <ComHandler>
      <ClassId>{0358B920-0AC7-461F-98F4-58E32CD89148}</ClassId>
      <Data><![CDATA[$(Arg0)]]></Data>
    </ComHandler>
  </Actions>
</Task>"#;

    const PATH: &str = r"C:\Windows\System32\Tasks\Updater\Daily";

    fn parse(path: &str, bytes: Vec<u8>) -> Vec<Value> {
        let mut source = SourceFile::from_bytes(path, bytes);
        source.modified = Some(1_709_285_400_000);
        source.size = Some(1234);
        let entries = ScheduledTasks.parse(&[source]).unwrap();
        crate::assert_declared_fields("scheduled_tasks", &FIELDS, &entries);
        entries
    }

    fn utf16(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes
    }

    #[test]
    fn each_action_of_a_task_is_an_entry_with_what_the_task_says_of_itself() {
        let entries = parse(PATH, utf16(TASK));
        assert_eq!(entries.len(), 2);
        let exec = &entries[0];
        assert_eq!(exec["error"], Value::Null);
        assert_eq!(exec["task"], r"\Updater\Daily");
        assert_eq!(exec["uri"], r"\Updater\Daily");
        assert_eq!(exec["author"], r"HOST\alice");
        assert_eq!(exec["version"], "1.4");
        assert_eq!(exec["registered"], "2024-03-01T09:30:00.1234567");
        assert_eq!(exec["security_descriptor"], "D:(A;;FA;;;BA)");
        assert_eq!(exec["enabled"], true);
        assert_eq!(exec["hidden"], true);
        assert_eq!(exec["user_id"], "S-1-5-18");
        assert_eq!(exec["run_level"], "HighestAvailable");
        assert_eq!(
            exec["triggers"],
            json!([
                "logon: Enabled=true, UserId=S-1-5-21-1-2-3-1001",
                "calendar: StartBoundary=2024-03-01T03:00:00, \
                 ScheduleByWeek.DaysOfWeek.Monday, ScheduleByWeek.WeeksInterval=1",
                "boot",
            ])
        );
        assert_eq!(
            exec["settings"],
            json!({"ExecutionTimeLimit": "PT0S", "IdleSettings.StopOnIdleEnd": "true"})
        );
        assert_eq!(
            (&exec["action_index"], &exec["action_count"]),
            (&json!(1), &json!(2))
        );
        assert_eq!(exec["action_type"], "exec");
        assert_eq!(exec["command"], r#""%ProgramFiles%\Updater\update.exe""#);
        assert_eq!(exec["arguments"], "/silent");
        assert_eq!(exec["working_directory"], r"C:\Temp");
        assert_eq!(exec["binary"], r"C:\Program Files\Updater\update.exe");
        assert_eq!(exec["file_modified"], 1_709_285_400_000i64);
        assert_eq!(exec["file_size"], 1234);

        let com = &entries[1];
        assert_eq!(com["action_index"], 2);
        assert_eq!(com["action_type"], "com_handler");
        assert_eq!(com["com_class_id"], "0358b920-0ac7-461f-98f4-58e32cd89148");
        assert_eq!(com["com_data"], "$(Arg0)");
        assert_eq!(com["command"], Value::Null);
        assert_eq!(com["author"], r"HOST\alice");
    }

    #[test]
    fn a_task_with_nothing_to_do_and_a_file_that_is_not_one_are_still_entries() {
        let bare = r#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
            <Settings><Enabled>false</Enabled></Settings></Task>"#;
        // Written as UTF-8, as a file dropped in place by hand can be.
        let entries = parse(r"C:\Windows\System32\Tasks\Odd", bare.as_bytes().to_vec());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["task"], r"\Odd");
        assert_eq!(entries[0]["enabled"], false);
        assert_eq!(entries[0]["hidden"], false);
        assert_eq!(entries[0]["action_count"], 0);
        assert_eq!(entries[0]["action_type"], Value::Null);
        assert_eq!(entries[0]["triggers"], json!([]));

        for junk in [
            &b"not xml at all"[..],
            b"<Other/>",
            b"",
            &[0xFF, 0xFE, 0x3C],
        ] {
            let entries = parse(PATH, junk.to_vec());
            assert_eq!(entries.len(), 1);
            assert!(entries[0]["error"].is_string(), "{:?}", entries[0]);
            assert_eq!(entries[0]["task"], r"\Updater\Daily");
        }
    }

    #[test]
    fn commands_are_resolved_against_the_windows_folder_the_task_is_under() {
        let task = |command: &str| {
            format!(
                r#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
                <Actions><Exec><Command>{command}</Command></Exec></Actions></Task>"#
            )
        };
        let binary = |command: &str| {
            parse(r"D:\WINDOWS\System32\Tasks\A\B", task(command).into_bytes())[0]["binary"].clone()
        };
        assert_eq!(
            binary(r"%windir%\system32\sc.exe"),
            r"D:\WINDOWS\system32\sc.exe"
        );
        assert_eq!(
            binary(r"%SystemRoot%\System32\wsqmcons.exe"),
            r"D:\WINDOWS\System32\wsqmcons.exe"
        );
        assert_eq!(binary(r"C:\Tools\run me.exe"), r"C:\Tools\run me.exe");
        // A bare name is left as written: which folder it is found in is
        // decided when it runs.
        assert_eq!(binary("cmd.exe"), "cmd.exe");
    }
}
