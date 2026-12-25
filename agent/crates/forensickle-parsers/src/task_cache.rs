//! Scheduled tasks as the registry has them.
//!
//! The Task Scheduler keeps every task twice: as a file under
//! `System32\Tasks` (read by `scheduled_tasks`), and in the SOFTWARE hive,
//! under `Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache`. The
//! service runs tasks from the registry, so a task whose file was deleted
//! still runs, and the registry is where it can still be found.
//!
//! The cache has two parts. `Tasks` has a key for each task, named with
//! the task's ID, holding what it runs and when it last ran. `Tree` has a
//! key for each task under the folder it is shown in, holding that ID and
//! who may see the task. The scheduler's own tools list tasks by walking
//! `Tree`: a task with no key there, or whose key there has lost its
//! security descriptor, is hidden from them and runs all the same. Both
//! have been used to hide a task.
//!
//! An entry is a task: one for each key under `Tasks`, and one for each
//! key under `Tree` that names a task `Tasks` does not have.
//!
//! Fields:
//!   source, hive_state   the hive, and whether its logs had to be replayed
//!   task_id              the task's ID
//!   in_tasks, in_tree    whether each part of the cache has it
//!   key_path, key_last_write
//!                        its key under `Tasks`
//!   path                 the task's name with its folder, as `Tasks` has it
//!   uri, author, description, task_source, date, version
//!                        as stored. `date` is when the task says it was
//!                        registered, as text
//!   schema               the version of the task format, as a number
//!   deleted              true for a task whose key under `Tasks` has been
//!                        deleted and is still in the hive's unused
//!                        space. What is read of it may have been
//!                        written over since: a lead to corroborate
//!   security_descriptor  who may read and run the task, as text
//!   removed_values       values that were taken off the task's key and
//!                        whose records are still in the hive, by name:
//!                        text as text, anything else as hex. The key
//!                        does not have them now
//!   hash                 the SHA-256 the service keeps of the task's file
//!   created, last_run, last_completed
//!                        when the task was made, when it last started,
//!                        and when it last ran to its end
//!   task_state, last_result
//!                        as the service's numbers; a result of 0 is
//!                        success
//!   actions_version      the version of the stored actions
//!   run_as               the account or group the actions run as
//!   actions              everything the task does, in order, as text: a
//!                        program with its arguments, or a handler by its
//!                        class ID
//!   command, arguments, working_directory
//!                        the first program the task runs
//!   com_handler, com_data
//!                        the first handler the task calls, and what it is
//!                        given
//!   tree_path            the key under `Tree`, from `Tree`
//!   tree_last_write      when that key was last written
//!   index                the key's `Index`: 1 for a task run at boot, 2
//!                        at logon, 3 otherwise. A key without one, or
//!                        with 0, is not listed by the scheduler's tools
//!   has_sd               whether the key under `Tree` has its security
//!                        descriptor. False hides the task
//!   listed_under         which of the cache's own lists name the task:
//!                        `Boot`, `Logon`, `Plain`, `Maintenance`
//!
//! What starts a task (`Triggers`) is not read here: the task's file has
//! it, and `scheduled_tasks` reads that.

use std::collections::{HashMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::{hive_state, load_hives, with_deleted};
use crate::hive::{self, Hive, HiveError, Key};
use crate::run_keys::{HiveKind, Place};
use crate::services::{utf16, windows_folder};
use crate::user_history::{hex, time_in};
use crate::{ParseError, Parser, SourceFile};

pub struct TaskCache;

const CACHE: &str = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache";

const FIELDS: [&str; 37] = [
    "source",
    "hive_state",
    "task_id",
    "in_tasks",
    "in_tree",
    "key_path",
    "key_last_write",
    "deleted",
    "path",
    "uri",
    "author",
    "description",
    "task_source",
    "date",
    "version",
    "schema",
    "security_descriptor",
    "removed_values",
    "hash",
    "created",
    "last_run",
    "last_completed",
    "task_state",
    "last_result",
    "actions_version",
    "run_as",
    "actions",
    "command",
    "arguments",
    "working_directory",
    "com_handler",
    "com_data",
    "tree_path",
    "tree_last_write",
    "index",
    "has_sd",
    "listed_under",
];

/// Stored actions, read from the front.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let bytes = self.data.get(self.at..self.at.checked_add(count)?)?;
        self.at += count;
        Some(bytes)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Text with its length in bytes before it.
    fn text(&mut self) -> Option<String> {
        let length = self.u32()? as usize;
        self.take(length).map(utf16)
    }

    fn left(&self) -> usize {
        self.data.len().saturating_sub(self.at)
    }
}

/// A class ID as it is written: the first three parts stored backwards.
fn class_id(b: &[u8]) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}}}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        hex(&b[10..16]).to_uppercase()
    )
}

/// What a task does, as stored in its `Actions`.
#[derive(Default)]
struct Actions {
    version: Option<u16>,
    run_as: Option<String>,
    all: Vec<String>,
    command: Option<String>,
    arguments: Option<String>,
    working_directory: Option<String>,
    com_handler: Option<String>,
    com_data: Option<String>,
}

const RUN: u16 = 0x6666;
const HANDLER: u16 = 0x7777;
const EMAIL: u16 = 0x8888;
const MESSAGE: u16 = 0x9999;

fn actions(data: &[u8]) -> Actions {
    let mut read = Reader { data, at: 0 };
    let mut found = Actions {
        version: read.u16(),
        ..Actions::default()
    };
    let Some(version) = found.version else {
        return found;
    };
    // The first version had no account before the actions.
    if version >= 2 {
        found.run_as = read.text();
    }
    while read.left() >= 2 {
        let before = read.at;
        let one = (|| {
            let kind = read.u16()?;
            // Each action begins with a name for it, most often empty.
            let _id = read.text()?;
            Some(match kind {
                RUN => {
                    let command = read.text()?;
                    let arguments = read.text()?;
                    let directory = read.text()?;
                    if version >= 3 {
                        read.u16()?;
                    }
                    let shown = if arguments.is_empty() {
                        command.clone()
                    } else {
                        format!("{command} {arguments}")
                    };
                    if found.command.is_none() {
                        found.command = Some(command);
                        found.arguments = Some(arguments);
                        found.working_directory = Some(directory);
                    }
                    shown
                }
                HANDLER => {
                    let class = class_id(read.take(16)?);
                    let given = read.text()?;
                    let shown = if given.is_empty() {
                        format!("handler {class}")
                    } else {
                        format!("handler {class} {given}")
                    };
                    if found.com_handler.is_none() {
                        found.com_handler = Some(class);
                        found.com_data = Some(given);
                    }
                    shown
                }
                EMAIL => {
                    let _from = read.text()?;
                    let to = read.text()?;
                    let (_cc, _bcc, _reply) = (read.text()?, read.text()?, read.text()?);
                    let server = read.text()?;
                    let subject = read.text()?;
                    let _body = read.text()?;
                    for _ in 0..read.u32()? {
                        read.text()?;
                    }
                    for _ in 0..read.u32()? {
                        read.text()?;
                        read.text()?;
                    }
                    format!("email to {to} by {server}: {subject}")
                }
                MESSAGE => {
                    let title = read.text()?;
                    let _body = read.text()?;
                    format!("message: {title}")
                }
                _ => return None,
            })
        })();
        match one {
            Some(shown) => found.all.push(shown),
            None => {
                // Said, not dropped: what follows could not be read.
                found
                    .all
                    .push(format!("(not read: {} bytes)", data.len() - before));
                break;
            }
        }
    }
    found
}

/// A task's key under `Tree`.
struct Shown {
    path: String,
    written: Option<i64>,
    index: Option<u64>,
    has_sd: bool,
}

/// Every key under `Tree` that names a task, by the task's ID in lower
/// case.
fn tree(key: &Key<'_>, path: &str, found: &mut Vec<(String, Shown)>) -> Result<(), HiveError> {
    for child in key.subkeys()? {
        let path = format!(r"{path}\{}", child.name());
        let values = child.values()?;
        let named = |name: &str| values.iter().find(|v| v.name.eq_ignore_ascii_case(name));
        if let Some(id) = named("Id").and_then(hive::Value::string) {
            found.push((
                id,
                Shown {
                    path: path.clone(),
                    written: child.last_write(),
                    index: named("Index").and_then(hive::Value::number),
                    has_sd: named("SD").is_some(),
                },
            ));
        }
        tree(&child, &path, found)?;
    }
    Ok(())
}

fn tasks(hive: &Hive) -> Result<Vec<Map<String, Value>>, HiveError> {
    let mut entries = Vec::new();
    let Some(cache) = hive.open(CACHE)? else {
        return Ok(entries);
    };
    let mut shown = Vec::new();
    if let Some(key) = cache.subkey("Tree")? {
        tree(&key, "", &mut shown)?;
    }
    let mut lists: HashMap<String, Vec<&str>> = HashMap::new();
    for list in ["Boot", "Logon", "Plain", "Maintenance"] {
        if let Some(key) = cache.subkey(list)? {
            for task in key.subkeys()? {
                lists
                    .entry(task.name().to_lowercase())
                    .or_default()
                    .push(list);
            }
        }
    }
    let blank = |id: &str| {
        let mut entry = Map::new();
        for field in FIELDS {
            entry.insert(field.to_string(), Value::Null);
        }
        entry.insert("task_id".into(), json!(id));
        entry.insert(
            "listed_under".into(),
            json!(lists.get(&id.to_lowercase()).cloned().unwrap_or_default()),
        );
        entry
    };
    let place = |entry: &mut Map<String, Value>, id: &str| {
        let at = shown
            .iter()
            .find(|(named, _)| named.eq_ignore_ascii_case(id));
        entry.insert("in_tree".into(), json!(at.is_some()));
        if let Some((_, at)) = at {
            entry.insert("tree_path".into(), json!(at.path));
            entry.insert("tree_last_write".into(), json!(at.written));
            entry.insert("index".into(), json!(at.index));
            entry.insert("has_sd".into(), json!(at.has_sd));
        }
    };

    let mut seen = HashSet::new();
    if let Some(key) = cache.subkey("Tasks")? {
        for (task, deleted) in with_deleted(hive, &key, &format!(r"{CACHE}\Tasks"))? {
            let id = task.name();
            seen.insert(id.to_lowercase());
            let values = if deleted {
                task.values_left()
            } else {
                task.values()?
            };
            // What was taken off a key that is still there.
            let removed: Map<String, Value> = if deleted {
                Map::new()
            } else {
                task.values_removed()
                    .into_iter()
                    .map(|value| {
                        let shown = value.string().unwrap_or_else(|| hex(&value.data));
                        (value.name, json!(shown))
                    })
                    .collect()
            };
            let named = |name: &str| values.iter().find(|v| v.name.eq_ignore_ascii_case(name));
            let text = |name: &str| named(name).and_then(hive::Value::string);
            let mut entry = blank(&id);
            entry.insert("in_tasks".into(), json!(true));
            place(&mut entry, &id);
            entry.insert("key_path".into(), json!(format!(r"{CACHE}\Tasks\{id}")));
            entry.insert("key_last_write".into(), json!(task.last_write()));
            entry.insert("deleted".into(), json!(deleted));
            if !removed.is_empty() {
                entry.insert("removed_values".into(), Value::Object(removed));
            }
            entry.insert("path".into(), json!(text("Path")));
            entry.insert("uri".into(), json!(text("URI")));
            entry.insert("author".into(), json!(text("Author")));
            entry.insert("description".into(), json!(text("Description")));
            entry.insert("task_source".into(), json!(text("Source")));
            entry.insert("date".into(), json!(text("Date")));
            entry.insert("version".into(), json!(text("Version")));
            entry.insert(
                "schema".into(),
                json!(named("Schema").and_then(hive::Value::number)),
            );
            entry.insert(
                "security_descriptor".into(),
                json!(text("SecurityDescriptor")),
            );
            entry.insert(
                "hash".into(),
                json!(named("Hash").map(|value| hex(&value.data))),
            );
            if let Some(state) = named("DynamicInfo").map(|value| value.data.as_slice()) {
                let number = |at: usize| {
                    state
                        .get(at..at + 4)
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                };
                let time = |at: usize| state.get(at..).and_then(time_in);
                entry.insert("created".into(), json!(time(4)));
                entry.insert("last_run".into(), json!(time(12)));
                entry.insert("task_state".into(), json!(number(20)));
                entry.insert("last_result".into(), json!(number(24)));
                entry.insert("last_completed".into(), json!(time(28)));
            }
            if let Some(stored) = named("Actions") {
                let does = actions(&stored.data);
                entry.insert("actions_version".into(), json!(does.version));
                entry.insert("run_as".into(), json!(does.run_as));
                entry.insert("actions".into(), json!(does.all));
                entry.insert("command".into(), json!(does.command));
                entry.insert("arguments".into(), json!(does.arguments));
                entry.insert("working_directory".into(), json!(does.working_directory));
                entry.insert("com_handler".into(), json!(does.com_handler));
                entry.insert("com_data".into(), json!(does.com_data));
            }
            entries.push(entry);
        }
    }
    // Named under Tree, with nothing under Tasks.
    for (id, _) in &shown {
        if seen.insert(id.to_lowercase()) {
            let mut entry = blank(id);
            entry.insert("in_tasks".into(), json!(false));
            entry.insert("deleted".into(), json!(false));
            place(&mut entry, id);
            entries.push(entry);
        }
    }
    Ok(entries)
}

impl Parser for TaskCache {
    fn artifact_id(&self) -> &'static str {
        "task_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let windows = sources
            .iter()
            .find_map(|source| windows_folder(&source.original_path));
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            if Place::of(&source.original_path, windows.as_deref()).kind != HiveKind::Software {
                continue;
            }
            let found = tasks(&hive)
                .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
            for mut entry in found {
                entry.insert("source".into(), json!(source.original_path));
                entry.insert("hive_state".into(), json!(hive_state(&hive)));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;
    const HOUR: u64 = 36_000_000_000;

    const UPDATER: &str = "{11111111-2222-3333-4444-555555555555}";
    const HIDDEN: &str = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}";
    const UNSEEN: &str = "{99999999-8888-7777-6666-555555555555}";
    const ORPHAN: &str = "{12345678-1234-1234-1234-123456789ABC}";

    fn text(out: &mut Vec<u8>, text: &str) {
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        out.extend((bytes.len() as u32).to_le_bytes());
        out.extend(bytes);
    }

    fn begin(account: &str) -> Vec<u8> {
        let mut out = 3u16.to_le_bytes().to_vec();
        text(&mut out, account);
        out
    }

    fn run(out: &mut Vec<u8>, command: &str, arguments: &str, directory: &str) {
        out.extend(RUN.to_le_bytes());
        text(out, "");
        text(out, command);
        text(out, arguments);
        text(out, directory);
        out.extend(0u16.to_le_bytes());
    }

    fn state(created: u64, started: u64, result: u32, completed: u64) -> Data<'static> {
        let mut out = 3u32.to_le_bytes().to_vec();
        out.extend(created.to_le_bytes());
        out.extend(started.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(result.to_le_bytes());
        out.extend(completed.to_le_bytes());
        Data::Raw(3, out)
    }

    fn software() -> SourceFile {
        let mut b = Builder::new();
        // A task that runs a program, then a second.
        let mut does = begin("Author");
        run(
            &mut does,
            r"C:\ProgramData\upd\upd.exe",
            "/silent",
            r"C:\ProgramData\upd",
        );
        run(&mut does, "cmd.exe", "", "");
        let values = [
            b.value("Path", Data::Text(r"\Vendor\Updater")),
            b.value("URI", Data::Text(r"\Vendor\Updater")),
            b.value("Author", Data::Text(r"LAB\analyst")),
            b.value("Date", Data::Text("2024-03-01T00:00:00")),
            b.value("Schema", Data::Dword(0x10002)),
            b.value("SecurityDescriptor", Data::Text("D:(A;;FA;;;BA)")),
            b.value("Hash", Data::Raw(3, vec![0xAB; 32])),
            b.value(
                "DynamicInfo",
                state(MARCH, MARCH + HOUR, 0, MARCH + 2 * HOUR),
            ),
            b.value("Actions", Data::Raw(3, does)),
        ];
        let updater = b.key(UPDATER, MARCH, &values, &[]);

        // One that calls a handler, shown in the tree with no security
        // descriptor: hidden from the scheduler's tools.
        let mut does = begin("LocalSystem");
        does.extend(HANDLER.to_le_bytes());
        text(&mut does, "");
        does.extend([
            0x97, 0xAB, 0x8E, 0x37, 0xD6, 0xEF, 0xD5, 0x4E, 0x9A, 0xD9, 0xE6, 0x4A, 0x6A, 0xA1,
            0xE6, 0xFA,
        ]);
        text(&mut does, "Sync");
        // Something after it that is not an action.
        does.extend([0x01, 0x02, 0x03]);
        let values = [
            b.value("Path", Data::Text(r"\Microsoft\Windows\Hidden")),
            b.value("DynamicInfo", state(MARCH, 0, 0x8007_0002, 0)),
            b.value("Actions", Data::Raw(3, does)),
        ];
        let hidden = b.key(HIDDEN, MARCH, &values, &[]);

        // One with nothing in the tree at all.
        let path = b.value("Path", Data::Text(r"\Unseen"));
        let unseen = b.key(UNSEEN, MARCH, &[path], &[]);
        let tasks = b.key("Tasks", 0, &[], &[updater, hidden, unseen]);

        let shown = [
            b.value("Id", Data::Text(UPDATER)),
            b.value("Index", Data::Dword(3)),
            b.value("SD", Data::Raw(3, vec![1, 0, 4, 0x80])),
        ];
        let shown = b.key("Updater", MARCH + HOUR, &shown, &[]);
        let vendor = b.key("Vendor", 0, &[], &[shown]);
        let stripped = [
            b.value("Id", Data::Text(&HIDDEN.to_lowercase())),
            b.value("Index", Data::Dword(0)),
        ];
        let stripped = b.key("Hidden", MARCH, &stripped, &[]);
        let windows = b.key("Windows", 0, &[], &[stripped]);
        let microsoft = b.key("Microsoft", 0, &[], &[windows]);
        // In the tree, and gone from Tasks.
        let left = b.value("Id", Data::Text(ORPHAN));
        let left = b.key("Leftover", MARCH, &[left], &[]);
        let tree = b.key("Tree", 0, &[], &[vendor, microsoft, left]);

        let listed = b.key(UPDATER, 0, &[], &[]);
        let plain = b.key("Plain", 0, &[], &[listed]);
        let cache = b.key("TaskCache", 0, &[], &[tasks, tree, plain]);
        let key = CACHE
            .rsplit('\\')
            .skip(1)
            .fold(cache, |inner, name| b.key(name, 0, &[], &[inner]));
        let root = b.key("ROOT", 0, &[], &[key]);
        SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", b.finish(root, 1, 1))
    }

    #[test]
    fn a_deleted_task_and_a_value_taken_off_a_task_are_told_apart() {
        let mut b = Builder::new();
        let path = b.value("Path", Data::Text(r"\Vendor\Updater"));
        let descriptor = b.value("SecurityDescriptor", Data::Text("D:(A;;FA;;;BA)"));
        let updater = b.key(UPDATER, MARCH, &[path, descriptor], &[]);
        b.remove_last_value(updater, descriptor);
        let path = b.value("Path", Data::Text(r"\Gone"));
        let gone = b.key(UNSEEN, MARCH, &[path], &[]);
        let tasks = b.key("Tasks", 0, &[], &[updater]);
        b.adopt(gone, tasks);
        b.free_key(gone);
        // Every key on the way says which key it is under.
        let mut inner = b.key("TaskCache", 0, &[], &[tasks]);
        b.adopt(tasks, inner);
        for name in CACHE.rsplit('\\').skip(1) {
            let outer = b.key(name, 0, &[], &[inner]);
            b.adopt(inner, outer);
            inner = outer;
        }
        let root = b.key("ROOT", 0, &[], &[inner]);
        b.adopt(inner, root);
        let source =
            SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", b.finish(root, 1, 1));

        let entries = TaskCache.parse(&[source]).unwrap();
        crate::assert_declared_fields("task_cache", &FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["task_id"], UPDATER);
        assert_eq!(entries[0]["deleted"], false);
        // The key does not have it now, and it is given apart.
        assert_eq!(entries[0]["security_descriptor"], Value::Null);
        assert_eq!(
            entries[0]["removed_values"],
            json!({"SecurityDescriptor": "D:(A;;FA;;;BA)"})
        );
        assert_eq!(entries[1]["task_id"], UNSEEN);
        assert_eq!(entries[1]["deleted"], true);
        assert_eq!(entries[1]["path"], r"\Gone");
        assert_eq!(entries[1]["removed_values"], Value::Null);
    }

    #[test]
    fn a_task_says_what_it_runs_when_it_ran_and_whether_it_is_shown() {
        let entries = TaskCache.parse(&[software()]).unwrap();
        crate::assert_declared_fields("task_cache", &FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        let of = |id: &str| entries.iter().find(|e| e["task_id"] == id).unwrap();

        let updater = of(UPDATER);
        assert_eq!(updater["path"], r"\Vendor\Updater");
        assert_eq!(updater["author"], r"LAB\analyst");
        assert_eq!(updater["schema"], 0x10002);
        assert_eq!(updater["hash"].as_str().unwrap().len(), 64);
        assert_eq!(updater["created"], MARCH_MS);
        assert_eq!(updater["last_run"], MARCH_MS + 3_600_000);
        assert_eq!(updater["last_completed"], MARCH_MS + 7_200_000);
        assert_eq!(updater["last_result"], 0);
        assert_eq!(updater["actions_version"], 3);
        assert_eq!(updater["run_as"], "Author");
        assert_eq!(
            updater["actions"],
            json!([r"C:\ProgramData\upd\upd.exe /silent", "cmd.exe"])
        );
        assert_eq!(updater["command"], r"C:\ProgramData\upd\upd.exe");
        assert_eq!(updater["arguments"], "/silent");
        assert_eq!(updater["working_directory"], r"C:\ProgramData\upd");
        assert_eq!(updater["com_handler"], Value::Null);
        assert_eq!(
            (
                &updater["in_tasks"],
                &updater["in_tree"],
                &updater["has_sd"]
            ),
            (&json!(true), &json!(true), &json!(true))
        );
        assert_eq!(updater["tree_path"], r"\Vendor\Updater");
        assert_eq!(updater["tree_last_write"], MARCH_MS + 3_600_000);
        assert_eq!(updater["index"], 3);
        assert_eq!(updater["listed_under"], json!(["Plain"]));
        assert!(updater["key_path"].as_str().unwrap().ends_with(UPDATER));

        // Found in the tree whatever the case of its ID, and without its
        // security descriptor there.
        let hidden = of(HIDDEN);
        assert_eq!(hidden["in_tree"], true);
        assert_eq!(hidden["has_sd"], false);
        assert_eq!(hidden["index"], 0);
        assert_eq!(hidden["run_as"], "LocalSystem");
        assert_eq!(
            hidden["com_handler"],
            "{378EAB97-EFD6-4ED5-9AD9-E64A6AA1E6FA}"
        );
        assert_eq!(hidden["com_data"], "Sync");
        assert_eq!(hidden["command"], Value::Null);
        // What could not be read is said.
        assert_eq!(
            hidden["actions"],
            json!([
                "handler {378EAB97-EFD6-4ED5-9AD9-E64A6AA1E6FA} Sync",
                "(not read: 3 bytes)"
            ])
        );
        assert_eq!(hidden["last_run"], Value::Null, "never ran");
        assert_eq!(hidden["last_result"], 0x8007_0002u32);
        assert_eq!(hidden["listed_under"], json!([]));

        let unseen = of(UNSEEN);
        assert_eq!(unseen["in_tree"], false);
        assert_eq!(unseen["has_sd"], Value::Null);
        assert_eq!(unseen["tree_path"], Value::Null);
        assert_eq!(unseen["actions"], Value::Null);

        let orphan = of(ORPHAN);
        assert_eq!(orphan["in_tasks"], false);
        assert_eq!(orphan["in_tree"], true);
        assert_eq!(orphan["tree_path"], r"\Leftover");
        assert_eq!(orphan["path"], Value::Null);
        assert_eq!(orphan["source"], r"C:\Windows\System32\config\SOFTWARE");
    }

    #[test]
    fn actions_cut_short_are_said_to_be_and_never_a_panic() {
        let mut does = begin("Author");
        run(&mut does, "one.exe", "", "");
        run(&mut does, "two.exe", "/x", "");
        for cut in 0..does.len() {
            let read = actions(&does[..cut]);
            assert!(read.all.len() <= 2);
        }
        let read = actions(&does[..does.len() - 4]);
        assert_eq!(read.all[0], "one.exe");
        assert!(read.all[1].starts_with("(not read: "));
        // The first version has no account before its actions.
        let mut old = 1u16.to_le_bytes().to_vec();
        old.extend(RUN.to_le_bytes());
        text(&mut old, "");
        text(&mut old, "old.exe");
        text(&mut old, "");
        text(&mut old, "");
        let read = actions(&old);
        assert_eq!((read.run_as, read.all), (None, vec!["old.exe".to_string()]));
    }

    #[test]
    fn a_hive_without_the_cache_has_no_entries() {
        let mut b = Builder::new();
        let root = b.key("ROOT", 0, &[], &[]);
        let hive =
            SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", b.finish(root, 1, 1));
        assert!(TaskCache.parse(&[hive]).unwrap().is_empty());
    }
}
