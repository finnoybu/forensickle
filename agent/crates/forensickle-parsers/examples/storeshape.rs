//! Development aid: says what shape the web storage under a folder has.
//! Every LevelDB store under the folder is read (`Local Storage`,
//! `Session Storage`, `IndexedDB`), and what is printed is counts, sizes
//! and the names of things: sites, databases, object stores and the
//! fields of the values kept. No value is printed. Names have their
//! numbers and identifiers replaced by `#`, and anything with an `@` by
//! `<address>`. It ends with what `claude_desktop_cached_conversations`
//! makes of the `IndexedDB` stores under the folder: counts of entries
//! and of the fields they hold, and the words that name a kind of thing.
//!
//!     storeshape <folder>

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use forensickle_core::Platform;
use forensickle_parsers::leveldb::{self, Record};
use forensickle_parsers::web_storage::{
    held, little, local_key, local_text, place, record_key, record_value, session_key, utf16, Held,
    LocalKey, RecordValue, SessionKey,
};
use forensickle_parsers::SourceFile;
use serde_json::Value;

/// A name with what could say whose it is taken out.
fn masked(name: &str) -> String {
    if name.contains('@') {
        return "<address>".to_string();
    }
    let mut out = String::new();
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        let digits = run.chars().filter(char::is_ascii_digit).count();
        let hex = run.chars().all(|c| c.is_ascii_hexdigit());
        if (digits >= 3 && run.chars().all(|c| c.is_ascii_digit()))
            || (hex && run.len() >= 8 && digits >= 1)
            || (run.len() >= 8 && digits >= 1 && digits < run.len())
            || (hex && run.len() >= 4 && digits >= 1 && digits < run.len())
        {
            out.push('#');
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    if out.chars().count() > 80 {
        out = out.chars().take(80).collect::<String>() + "...";
    }
    out
}

/// Folders under `folder` that hold a store's files.
fn stores(folder: &Path, depth: usize, found: &mut Vec<PathBuf>) {
    let Ok(listing) = std::fs::read_dir(folder) else {
        return;
    };
    let mut is_store = false;
    for entry in listing.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if depth < 8 {
                stores(&path, depth + 1, found);
            }
        } else if leveldb::kind(&path.to_string_lossy()).is_some() {
            is_store = true;
        }
    }
    if is_store {
        found.push(folder.to_path_buf());
    }
}

#[derive(Default)]
struct Tally {
    count: usize,
    bytes: usize,
    largest: usize,
}

impl Tally {
    fn add(&mut self, size: usize) {
        self.count += 1;
        self.bytes += size;
        self.largest = self.largest.max(size);
    }

    fn say(&self) -> String {
        format!(
            "{} ({} bytes, largest {})",
            self.count, self.bytes, self.largest
        )
    }
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "text",
        Value::Array(_) => "list",
        Value::Object(_) => "object",
    }
}

/// A word that names a kind of thing and could not be anyone's data:
/// lower-case letters, `_` and `-` only, and short.
fn plain_word(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 40
        && text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '_' || c == '-')
}

/// Notes the fields of `value`, to six levels down: where each is and
/// what kind of thing it holds.
fn fields(value: &Value, path: &str, depth: usize, into: &mut BTreeMap<String, Tally>) {
    let size = match value {
        Value::String(text) => text.len(),
        Value::Array(items) => items.len(),
        Value::Object(held) => held.len(),
        _ => 0,
    };
    into.entry(format!("{path}: {}", kind_of(value)))
        .or_default()
        .add(size);
    if depth == 6 {
        return;
    }
    match value {
        Value::Object(held) => {
            for (name, inner) in held {
                fields(inner, &format!("{path}.{}", masked(name)), depth + 1, into);
            }
        }
        Value::Array(items) => {
            // The first word of a list that names what it is about.
            if let Some(Value::String(first)) = items.first() {
                if plain_word(first) && path.to_ascii_lowercase().ends_with("key") {
                    into.entry(format!("{path}[0] = \"{first}\""))
                        .or_default()
                        .add(0);
                }
            }
            for inner in items.iter().take(200) {
                fields(inner, &format!("{path}[]"), depth + 1, into);
            }
        }
        _ => {}
    }
}

fn main() {
    let Some(folder) = std::env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("storeshape <folder>");
        std::process::exit(2);
    };
    let mut found = Vec::new();
    stores(&folder, 0, &mut found);
    found.sort();
    println!("{} stores", found.len());
    for store in found {
        let shown = store.strip_prefix(&folder).unwrap_or(&store);
        println!("\n== {}", masked(&shown.to_string_lossy()));
        let mut records: Vec<Record> = Vec::new();
        let (mut logs, mut tables, mut size) = (0, 0, 0u64);
        let mut problems: BTreeMap<String, usize> = BTreeMap::new();
        let mut files: Vec<PathBuf> = std::fs::read_dir(&store)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .collect();
        files.sort();
        for file in files {
            let Some(kind) = leveldb::kind(&file.to_string_lossy()) else {
                continue;
            };
            match kind {
                leveldb::Kind::Log => logs += 1,
                leveldb::Kind::Table => tables += 1,
            }
            match std::fs::read(&file) {
                Ok(data) => {
                    size += data.len() as u64;
                    if let Err(e) =
                        leveldb::records(&data, kind, &mut |record| records.push(record))
                    {
                        *problems.entry(e.0.to_string()).or_default() += 1;
                    }
                }
                Err(e) => {
                    *problems
                        .entry(format!("not read: {}", e.kind()))
                        .or_default() += 1
                }
            }
        }
        let removals = records.iter().filter(|r| r.value.is_none()).count();
        println!(
            "files: {logs} logs, {tables} tables, {size} bytes. records: {}, of which removals: {removals}",
            records.len()
        );
        for (problem, count) in &problems {
            println!("problem: {problem} ({count} files)");
        }
        // For each key, the record in force is the one written last.
        let mut latest: HashMap<&[u8], &Record> = HashMap::new();
        for record in &records {
            let now = latest.entry(&record.key).or_insert(record);
            if record.sequence > now.sequence {
                *now = record;
            }
        }
        let in_force: Vec<&Record> = latest.into_values().filter(|r| r.value.is_some()).collect();
        println!(
            "keys in force: {}. replaced or removed and still in the files: {}",
            in_force.len(),
            records.len() - in_force.len()
        );
        let name = store.to_string_lossy().to_ascii_lowercase();
        let mut lines: BTreeMap<String, Tally> = BTreeMap::new();
        if name.contains("indexeddb") {
            indexed(&in_force, &mut lines);
        } else {
            for record in &in_force {
                let value = record.value.as_deref().unwrap_or_default();
                let line = if name.contains("session storage") {
                    match session_key(&record.key) {
                        SessionKey::Item { name, .. } => {
                            format!(
                                "value   {} ({})",
                                masked(&name),
                                text_or_not(Some(utf16(value, false)))
                            )
                        }
                        SessionKey::Namespace { site, .. } => {
                            format!("session of {}", masked(&site))
                        }
                        SessionKey::Other => "other".to_string(),
                    }
                } else {
                    match local_key(&record.key) {
                        LocalKey::Item { site, name } => format!(
                            "value   {}  {} ({})",
                            masked(&site),
                            masked(&name),
                            text_or_not(local_text(value))
                        ),
                        LocalKey::About { site } => format!("about   {}", masked(&site)),
                        LocalKey::Other => "other".to_string(),
                    }
                };
                lines.entry(line).or_default().add(value.len());
            }
        }
        for (line, tally) in &lines {
            println!("  {line}: {}", tally.say());
        }
    }
    as_read(&folder);
}

/// Every file under `folder` that belongs to an `IndexedDB` store or is
/// one of its values' own files.
fn indexed_files(folder: &Path, depth: usize, inside: bool, found: &mut Vec<PathBuf>) {
    let Ok(listing) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in listing.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if path.is_dir() {
            let inside =
                inside || name.ends_with(".indexeddb.leveldb") || name.ends_with(".indexeddb.blob");
            if depth < 12 {
                indexed_files(&path, depth + 1, inside, found);
            }
        } else if inside {
            found.push(path);
        }
    }
}

/// What `claude_desktop_cached_conversations` makes of the stores under
/// `folder`: how many entries of each kind, which fields they hold, and
/// the errors, with nothing an entry holds but the words that name a
/// kind of thing.
fn as_read(folder: &Path) {
    let mut files = Vec::new();
    indexed_files(folder, 0, false, &mut files);
    files.sort();
    let mut own = 0;
    let mut depths: BTreeMap<usize, usize> = BTreeMap::new();
    let sources: Vec<SourceFile> = files
        .iter()
        .filter_map(|path| {
            let shown = path.to_string_lossy().into_owned();
            let parts: Vec<&str> = shown.split(['\\', '/']).collect();
            if let Some(at) = parts
                .iter()
                .position(|part| part.to_ascii_lowercase().ends_with(".indexeddb.blob"))
            {
                own += 1;
                *depths.entry(parts.len() - at - 1).or_default() += 1;
            }
            std::fs::read(path)
                .ok()
                .map(|bytes| SourceFile::from_bytes(shown, bytes))
        })
        .collect();
    println!("\n== as claude_desktop_cached_conversations reads it");
    println!(
        "files given: {}, of which values' own files: {own}",
        sources.len()
    );
    for (depth, count) in &depths {
        println!("  values' own files {depth} names below the folder: {count}");
    }
    let Some(parser) =
        forensickle_parsers::lookup("claude_desktop_cached_conversations", Platform::Windows)
    else {
        println!("no parser");
        return;
    };
    let entries = match parser.parse(&sources) {
        Ok(entries) => entries,
        Err(e) => {
            println!("failed: {e}");
            return;
        }
    };
    println!("entries: {}", entries.len());
    let word = |entry: &Value, field: &str| match &entry[field] {
        Value::String(text) if plain_word(text) => text.clone(),
        Value::String(text)
            if text.len() <= 12 && text.chars().all(|c| c.is_ascii_alphabetic() || c == ' ') =>
        {
            text.clone()
        }
        Value::Null => "-".to_string(),
        _ => "(something)".to_string(),
    };
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut held: BTreeMap<String, Tally> = BTreeMap::new();
    let mut errors: BTreeMap<String, usize> = BTreeMap::new();
    let mut words: BTreeMap<String, usize> = BTreeMap::new();
    let mut conversations: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut used = std::collections::BTreeSet::new();
    for entry in &entries {
        *kinds
            .entry(format!(
                "{} / {} / {}",
                word(entry, "record"),
                word(entry, "record_state"),
                if entry["error"].is_null() {
                    "read"
                } else {
                    "error"
                }
            ))
            .or_default() += 1;
        if let Value::Object(fields) = entry {
            for (name, value) in fields {
                let size = match value {
                    Value::Null => continue,
                    Value::String(text) => text.len(),
                    Value::Array(items) => items.len(),
                    Value::Object(held) => held.len(),
                    _ => 0,
                };
                held.entry(format!(
                    "{} / {name}: {}",
                    word(entry, "record"),
                    kind_of(value)
                ))
                .or_default()
                .add(size);
            }
        }
        if let Some(error) = entry["error"].as_str() {
            // Without the file or the number it names.
            let said = if error.contains("in a file of its own") && error.contains("not there") {
                "the value is in a file of its own, which is not there".to_string()
            } else {
                masked(error.rsplit(": ").next().unwrap_or(error))
            };
            *errors.entry(said).or_default() += 1;
        }
        for field in [
            "sender",
            "product",
            "tree_kind",
            "stop_reason",
            "database",
            "object_store",
        ] {
            if !entry[field].is_null() {
                *words
                    .entry(format!("{field} = {}", word(entry, field)))
                    .or_default() += 1;
            }
        }
        for part in entry["content"].as_array().into_iter().flatten() {
            *words
                .entry(format!("content part = {}", word(part, "type")))
                .or_default() += 1;
        }
        if entry["record"] == "message" && entry["record_state"] == "in force" {
            *conversations
                .entry((entry["source"].to_string(), entry["record_key"].to_string()))
                .or_default() += 1;
        }
        if let Some(file) = entry["value_file"].as_str() {
            used.insert(file.to_string());
        }
    }
    println!("values' own files read from: {}", used.len());
    println!(
        "conversations in force with messages: {}, messages in the largest: {}",
        conversations.len(),
        conversations.values().max().copied().unwrap_or(0)
    );
    println!("entries by record / state / read or error:");
    for (kind, count) in &kinds {
        println!("  {kind}: {count}");
    }
    println!("errors:");
    for (error, count) in &errors {
        println!("  {error}: {count}");
    }
    println!("words:");
    for (said, count) in &words {
        println!("  {said}: {count}");
    }
    println!("fields that hold something, by record:");
    for (field, tally) in &held {
        println!("  {field}: {}", tally.say());
    }
}

/// Whether a value was read as text, and if it is JSON, of what kind.
fn text_or_not(text: Option<String>) -> &'static str {
    match text {
        None => "not text",
        Some(text) => match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(_)) => "JSON object",
            Ok(Value::Array(_)) => "JSON list",
            _ => "text",
        },
    }
}

fn indexed(in_force: &[&Record], lines: &mut BTreeMap<String, Tally>) {
    let mut databases: BTreeMap<u64, String> = BTreeMap::new();
    let mut names: BTreeMap<(u64, u64), String> = BTreeMap::new();
    for record in in_force {
        let value = record.value.as_deref().unwrap_or_default();
        let Some(at) = place(&record.key) else {
            continue;
        };
        match held(&at) {
            Held::DatabaseName => {
                databases.insert(at.database, masked(&utf16(value, true)));
            }
            Held::DatabaseNamed { name } => {
                databases.entry(little(value)).or_insert(masked(&name));
            }
            Held::StoreName { store } => {
                names.insert((at.database, store), masked(&utf16(value, true)));
            }
            _ => {}
        }
    }
    for record in in_force {
        let value = record.value.as_deref().unwrap_or_default();
        let Some(at) = place(&record.key) else {
            lines
                .entry("key not placed".to_string())
                .or_default()
                .add(value.len());
            continue;
        };
        let database = databases
            .get(&at.database)
            .cloned()
            .unwrap_or_else(|| format!("database {}", at.database));
        let store = names
            .get(&(at.database, at.store))
            .cloned()
            .unwrap_or_else(|| format!("store {}", at.store));
        let what = match held(&at) {
            Held::Record { key } => {
                let key_kind = match record_key(key, &mut 0) {
                    Some(key) => kind_of(&key),
                    None => "not read",
                };
                let outcome = match record_value(value) {
                    RecordValue::Read(read) => {
                        let mut inside = BTreeMap::new();
                        fields(&read, "", 0, &mut inside);
                        for (path, tally) in inside {
                            let line = format!("{database} / {store}   field {path}");
                            let all = lines.entry(line).or_default();
                            all.count += tally.count;
                            all.bytes += tally.bytes;
                            all.largest = all.largest.max(tally.largest);
                        }
                        "read".to_string()
                    }
                    RecordValue::InFile { .. } => "in a file of its own".to_string(),
                    RecordValue::Unread(why) => format!(
                        "not read: {} (begins {})",
                        why.0,
                        value
                            .iter()
                            .take(6)
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                    ),
                };
                format!("{database} / {store}   records, key {key_kind}, value {outcome}")
            }
            Held::Files { .. } => format!("{database} / {store}   notes of values in files"),
            Held::Index => format!("{database} / {store}   index entries"),
            Held::DatabaseName
            | Held::DatabaseNamed { .. }
            | Held::StoreName { .. }
            | Held::Other => "bookkeeping".to_string(),
        };
        lines.entry(what).or_default().add(value.len());
    }
}
