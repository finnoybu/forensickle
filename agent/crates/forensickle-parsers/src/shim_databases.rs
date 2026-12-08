//! Shim databases: the fixes Windows applies to particular programs when
//! they start.
//!
//! Windows can change how a program behaves without changing the program:
//! tell it it is running on an older Windows, redirect the files it opens,
//! load another library into it, run another program in its place. Which
//! fixes go to which programs is kept in shim databases (`.sdb`). Windows
//! ships one of its own; any other is a custom database, made with
//! Microsoft's Compatibility Administrator and installed with `sdbinst`.
//! Installing one copies it under `AppPatch\CustomSDB` (`AppPatch\Custom`
//! on older versions) and records it in the SOFTWARE hive, under
//! `Microsoft\Windows NT\CurrentVersion\AppCompatFlags`: a key for the
//! database in `InstalledSDB`, and a value for it in `Custom` under the
//! name of each program it is for.
//!
//! A custom database is rare on an ordinary machine and has been used to
//! make a program load an attacker's library every time it runs, so every
//! one is worth reading. This reads the custom databases and what the
//! registry says of them. Windows' own database is not read.
//!
//! A database is a tree of tagged values. One artifact holds what is in
//! it, told apart by `record`:
//!   database   one for each database: its name, ID and when it was made
//!   program    a program the database is for, with the fixes it gets and
//!              what a file must match to be taken for it
//!   layer      a named set of fixes the database defines
//!   shim       a fix the database defines itself, with the library it is
//!              in: a fix Windows does not have
//!   patch      bytes the database writes into a program's memory
//!   registered a database the registry records whose file was not among
//!              those read: removed, or kept somewhere else
//!
//! Fields:
//!   source               the database file; for `registered`, the hive
//!   record               which of the above
//!   database_name, database_id
//!   compiled             when the database was made
//!   compiler_version     the version of the tool that made it
//!   platform             the kind of program it is for: `x86`, `x64` and
//!                        so on, as the database says
//!   file_created, file_modified
//!                        the database file's own times
//!   installed            true where the registry records the database
//!   install_time         when it was installed, as the registry has it
//!   registered_path      where the registry says the file is
//!   registered_description, database_type, runtime_platform
//!                        as the registry has them; the last two are
//!                        Windows' own numbers
//!   registry_last_write  when the database's key was last written
//!   name                 the program's file name, or the layer's, shim's
//!                        or patch's name
//!   app_name, vendor     what the database calls the program
//!   exe_id, app_id       the IDs the database gives it
//!   fixes                the fixes the program or layer gets, by name;
//!                        one given a command line has it after the name
//!   layers, patches, flags
//!                        the layers, patches and flags it gets, by name
//!   matching             what a file must match: each file's name and
//!                        the properties asked of it
//!   blocked              true where the program is stopped from running,
//!                        or the user is shown a message about it
//!   problem_severity     how hard, as the database's number: 1 is a
//!                        message the user can pass, 2 stops the program
//!   registered_for_program
//!                        when the registry recorded the database against
//!                        this program's name
//!   dll_file             for a shim, the library it is in
//!   description          a shim's or layer's description
//!   size, sha256         for a patch, its bytes
//!   error                set where the file could not be read as a
//!                        database; what was read before that is kept

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::load_hives_of;
use crate::hive::{self, filetime_ms, Hive};
use crate::lnk::bytes_of;
use crate::services::utf16;
use crate::user_history::time_in;
use crate::{ParseError, Parser, SourceFile};

pub struct ShimDatabases;

const FIELDS: [&str; 34] = [
    "source",
    "record",
    "database_name",
    "database_id",
    "compiled",
    "compiler_version",
    "platform",
    "file_created",
    "file_modified",
    "installed",
    "install_time",
    "registered_path",
    "registered_description",
    "database_type",
    "runtime_platform",
    "registry_last_write",
    "name",
    "app_name",
    "vendor",
    "exe_id",
    "app_id",
    "fixes",
    "layers",
    "patches",
    "flags",
    "matching",
    "blocked",
    "problem_severity",
    "registered_for_program",
    "dll_file",
    "description",
    "size",
    "sha256",
    "error",
];

// The tags read here. A tag's top four bits say what kind of value it has.
const DATABASE: u16 = 0x7001;
const LIBRARY: u16 = 0x7002;
const SHIM: u16 = 0x7004;
const PATCH: u16 = 0x7005;
const EXE: u16 = 0x7007;
const MATCHING_FILE: u16 = 0x7008;
const SHIM_REF: u16 = 0x7009;
const PATCH_REF: u16 = 0x700A;
const LAYER: u16 = 0x700B;
const APPHELP: u16 = 0x700D;
const FLAG_REF: u16 = 0x7015;
const STRING_TABLE: u16 = 0x7801;
const NAME: u16 = 0x6001;
const DESCRIPTION: u16 = 0x6002;
const VENDOR: u16 = 0x6005;
const APP_NAME: u16 = 0x6006;
const COMMAND_LINE: u16 = 0x6008;
const DLL_FILE: u16 = 0x600A;
const COMPILER_VERSION: u16 = 0x6022;
const TIME: u16 = 0x5001;
const OS_PLATFORM: u16 = 0x4023;
const PROBLEM_SEVERITY: u16 = 0x4010;
const PATCH_BITS: u16 = 0x9002;
const EXE_ID: u16 = 0x9004;
const DATABASE_ID: u16 = 0x9007;
const APP_ID: u16 = 0x9011;

/// The names of the properties a file can be asked to match, by tag.
const PROPERTIES: [(u16, &str); 24] = [
    (0x4001, "size"),
    (0x4003, "checksum"),
    (0x4006, "module_type"),
    (0x4009, "file_os"),
    (0x400A, "file_type"),
    (0x400B, "pe_checksum"),
    (0x401C, "linker_version"),
    (0x401D, "link_date"),
    (0x401E, "up_to_link_date"),
    (0x5002, "bin_file_version"),
    (0x5003, "bin_product_version"),
    (0x5006, "up_to_bin_product_version"),
    (0x5010, "up_to_bin_file_version"),
    (0x6009, "company_name"),
    (0x6010, "product_name"),
    (0x6011, "product_version"),
    (0x6012, "file_description"),
    (0x6013, "file_version"),
    (0x6014, "original_filename"),
    (0x6015, "internal_name"),
    (0x6016, "legal_copyright"),
    (0x6017, "description_16_bit"),
    (0x6020, "module_name_16_bit"),
    (0x6024, "export_name"),
];

const NESTING: usize = 16;

/// A value of a database's tree.
enum Held<'a> {
    None,
    Number(u64),
    /// Where the text is in the table of strings.
    TextAt(u32),
    Text(String),
    Bytes(&'a [u8]),
    List(Vec<Node<'a>>),
}

struct Node<'a> {
    tag: u16,
    held: Held<'a>,
}

/// The values in `data[from..to]`. What cannot be read ends the list it is
/// in, with the reason, and what came before it is kept.
fn nodes<'a>(
    data: &'a [u8],
    from: usize,
    to: usize,
    depth: usize,
    wrong: &mut Option<String>,
) -> Vec<Node<'a>> {
    let mut found = Vec::new();
    let mut at = from;
    let short = |at: usize| format!("a value at {at} runs past the end of what holds it");
    while at + 2 <= to {
        let tag = u16::from_le_bytes([data[at], data[at + 1]]);
        at += 2;
        let fixed = match tag & 0xF000 {
            0x1000 => Some(0),
            0x2000 => Some(1),
            0x3000 => Some(2),
            0x4000 | 0x6000 => Some(4),
            0x5000 => Some(8),
            0x7000 | 0x8000 | 0x9000 => None,
            _ => {
                wrong.get_or_insert(format!("an unknown kind of value at {}", at - 2));
                break;
            }
        };
        let held = match fixed {
            Some(size) => {
                let Some(bytes) = data.get(at..at + size).filter(|_| at + size <= to) else {
                    wrong.get_or_insert(short(at));
                    break;
                };
                at += size;
                let mut wide = [0u8; 8];
                wide[..size].copy_from_slice(bytes);
                let number = u64::from_le_bytes(wide);
                match tag & 0xF000 {
                    0x1000 => Held::None,
                    0x6000 => Held::TextAt(number as u32),
                    _ => Held::Number(number),
                }
            }
            None => {
                let Some(size) = data
                    .get(at..at + 4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                else {
                    wrong.get_or_insert(short(at));
                    break;
                };
                at += 4;
                let Some(bytes) = data.get(at..at + size).filter(|_| at + size <= to) else {
                    wrong.get_or_insert(short(at));
                    // A list cut short is read as far as it goes.
                    if tag & 0xF000 == 0x7000 && depth < NESTING {
                        let inner = nodes(data, at, to.min(data.len()), depth + 1, wrong);
                        found.push(Node {
                            tag,
                            held: Held::List(inner),
                        });
                    }
                    break;
                };
                let start = at;
                // What follows starts on an even byte.
                at += size + (size & 1);
                match tag & 0xF000 {
                    0x7000 if depth >= NESTING => {
                        wrong.get_or_insert("lists nested too deep".to_string());
                        break;
                    }
                    0x7000 => Held::List(nodes(data, start, start + size, depth + 1, wrong)),
                    0x8000 => Held::Text(utf16(bytes).trim_end_matches('\0').to_string()),
                    _ => Held::Bytes(bytes),
                }
            }
        };
        found.push(Node { tag, held });
    }
    found
}

/// A database, read.
struct Database<'a> {
    data: &'a [u8],
    top: Vec<Node<'a>>,
    /// Where the table of strings starts: a string is named by how far
    /// into the table it is.
    strings_at: Option<usize>,
    wrong: Option<String>,
}

impl<'a> Database<'a> {
    fn read(data: &'a [u8]) -> Result<Database<'a>, String> {
        if data.len() < 12 || &data[8..12] != b"sdbf" {
            return Err("not a shim database: it does not have the database signature".into());
        }
        let mut wrong = None;
        let top = nodes(data, 12, data.len(), 0, &mut wrong);
        // The table's place is found by walking the top level again: a
        // list's node does not keep where it was.
        let mut strings_at = None;
        let mut at = 12;
        while at + 6 <= data.len() {
            let tag = u16::from_le_bytes([data[at], data[at + 1]]);
            if tag & 0xF000 != 0x7000 {
                break;
            }
            let size = u32::from_le_bytes([data[at + 2], data[at + 3], data[at + 4], data[at + 5]]);
            if tag == STRING_TABLE {
                strings_at = Some(at);
                break;
            }
            at += 6 + size as usize + (size as usize & 1);
        }
        Ok(Database {
            data,
            top,
            strings_at,
            wrong,
        })
    }

    /// The text a value holds, itself or by its place in the table.
    fn text(&self, held: &Held<'_>) -> Option<String> {
        match held {
            Held::Text(text) => Some(text.clone()),
            Held::TextAt(offset) => {
                let at = self.strings_at? + *offset as usize;
                let size = self
                    .data
                    .get(at + 2..at + 6)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)?;
                let bytes = self.data.get(at + 6..at + 6 + size)?;
                Some(utf16(bytes).trim_end_matches('\0').to_string())
            }
            _ => None,
        }
    }
}

fn child<'n, 'a>(of: &'n [Node<'a>], tag: u16) -> Option<&'n Held<'a>> {
    of.iter()
        .find(|node| node.tag == tag)
        .map(|node| &node.held)
}

fn lists<'n, 'a>(of: &'n [Node<'a>], tag: u16) -> impl Iterator<Item = &'n [Node<'a>]> {
    of.iter().filter_map(move |node| match &node.held {
        Held::List(inner) if node.tag == tag => Some(inner.as_slice()),
        _ => None,
    })
}

/// An ID as it is written: its first three parts stored backwards.
fn guid(held: Option<&Held<'_>>) -> Option<String> {
    let Some(Held::Bytes(b)) = held else {
        return None;
    };
    if b.len() != 16 {
        return None;
    }
    Some(format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}}}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10..]
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>()
    ))
}

/// The kinds of program a database is for, from its flags.
fn platform(flags: u64) -> String {
    let named: Vec<&str> = [
        (1, "x86"),
        (2, "ia64"),
        (4, "x64"),
        (8, "arm"),
        (16, "arm64"),
    ]
    .into_iter()
    .filter(|(bit, _)| flags & bit != 0)
    .map(|(_, name)| name)
    .collect();
    if named.is_empty() {
        flags.to_string()
    } else {
        named.join(", ")
    }
}

/// A version kept as four numbers in one: `10.0.26100.1882`.
fn version(number: u64) -> String {
    format!(
        "{}.{}.{}.{}",
        number >> 48,
        (number >> 32) & 0xFFFF,
        (number >> 16) & 0xFFFF,
        number & 0xFFFF
    )
}

/// What the registry says of a database, by its ID in upper case.
#[derive(Default)]
struct Registered {
    hive: String,
    path: Option<String>,
    description: Option<String>,
    kind: Option<u64>,
    runtime: Option<u64>,
    installed: Option<i64>,
    written: Option<i64>,
    /// When it was recorded against each program, by the program's name in
    /// lower case.
    programs: HashMap<String, Option<i64>>,
}

const FLAGS: &str = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags";

fn registered(
    hive: &Hive,
    hive_path: &str,
    found: &mut HashMap<String, Registered>,
) -> Result<(), hive::HiveError> {
    if let Some(key) = hive.open(&format!(r"{FLAGS}\InstalledSDB"))? {
        for database in key.subkeys()? {
            let values = database.values()?;
            let named = |name: &str| values.iter().find(|v| v.name.eq_ignore_ascii_case(name));
            let entry = found.entry(database.name().to_uppercase()).or_default();
            entry.hive = hive_path.to_string();
            entry.path = named("DatabasePath").and_then(hive::Value::string);
            entry.description = named("DatabaseDescription").and_then(hive::Value::string);
            entry.kind = named("DatabaseType").and_then(hive::Value::number);
            entry.runtime = named("DatabaseRuntimePlatform").and_then(hive::Value::number);
            entry.installed = named("DatabaseInstallTimeStamp").and_then(|v| time_in(&v.data));
            entry.written = database.last_write();
        }
    }
    if let Some(key) = hive.open(&format!(r"{FLAGS}\Custom"))? {
        for program in key.subkeys()? {
            for value in program.values()? {
                // Named for the database's file: `{ID}.sdb`.
                let id = value.name.to_uppercase();
                let id = id.strip_suffix(".SDB").unwrap_or(&id).to_string();
                found
                    .entry(id)
                    .or_default()
                    .programs
                    .insert(program.name().to_lowercase(), time_in(&value.data));
            }
        }
    }
    Ok(())
}

/// The names a list refers to, each with its command line where it has
/// one.
fn referred(database: &Database<'_>, of: &[Node<'_>], tag: u16) -> Vec<String> {
    lists(of, tag)
        .filter_map(|inner| {
            let name = child(inner, NAME).and_then(|held| database.text(held))?;
            let command = child(inner, COMMAND_LINE)
                .and_then(|held| database.text(held))
                .filter(|command| !command.is_empty());
            Some(match command {
                Some(command) => format!("{name} {command}"),
                None => name,
            })
        })
        .collect()
}

fn matching(database: &Database<'_>, of: &[Node<'_>]) -> Vec<String> {
    lists(of, MATCHING_FILE)
        .map(|file| {
            let name = child(file, NAME)
                .and_then(|held| database.text(held))
                .unwrap_or_default();
            let asked: Vec<String> = file
                .iter()
                .filter_map(|node| {
                    let (_, property) = PROPERTIES.iter().find(|(tag, _)| *tag == node.tag)?;
                    let value = match &node.held {
                        Held::Number(number)
                            if property.starts_with("bin_")
                                || property.starts_with("up_to_bin_") =>
                        {
                            version(*number)
                        }
                        Held::Number(number) => number.to_string(),
                        held => database.text(held)?,
                    };
                    Some(format!("{property}={value}"))
                })
                .collect();
            if asked.is_empty() {
                name
            } else {
                format!("{name}: {}", asked.join("; "))
            }
        })
        .collect()
}

fn blank() -> Map<String, Value> {
    FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect()
}

fn read_database(
    source: &SourceFile,
    data: &[u8],
    registry: &HashMap<String, Registered>,
    seen: &mut Vec<String>,
    entries: &mut Vec<Value>,
) {
    let mut first = blank();
    first.insert("source".into(), json!(source.original_path));
    first.insert("record".into(), json!("database"));
    first.insert("file_created".into(), json!(source.created));
    first.insert("file_modified".into(), json!(source.modified));
    let database = match Database::read(data) {
        Ok(database) => database,
        Err(reason) => {
            first.insert("error".into(), json!(reason));
            entries.push(Value::Object(first));
            return;
        }
    };
    let Some(inside) = lists(&database.top, DATABASE).next() else {
        first.insert(
            "error".into(),
            json!(database
                .wrong
                .clone()
                .unwrap_or_else(|| "the file holds no database".into())),
        );
        entries.push(Value::Object(first));
        return;
    };
    let text = |of: &[Node<'_>], tag: u16| child(of, tag).and_then(|held| database.text(held));
    let id = guid(child(inside, DATABASE_ID));
    first.insert("database_name".into(), json!(text(inside, NAME)));
    first.insert("database_id".into(), json!(id));
    first.insert(
        "compiled".into(),
        json!(match child(inside, TIME) {
            Some(Held::Number(ticks)) if *ticks > 0 => Some(filetime_ms(*ticks)),
            _ => None,
        }),
    );
    first.insert(
        "compiler_version".into(),
        json!(text(inside, COMPILER_VERSION)),
    );
    first.insert(
        "platform".into(),
        json!(match child(inside, OS_PLATFORM) {
            Some(Held::Number(flags)) => Some(platform(*flags)),
            _ => None,
        }),
    );
    let known = id.as_ref().and_then(|id| registry.get(&id.to_uppercase()));
    if !registry.is_empty() || known.is_some() {
        first.insert("installed".into(), json!(known.is_some()));
    }
    if let Some(known) = known.filter(|known| !known.hive.is_empty()) {
        first.insert("install_time".into(), json!(known.installed));
        first.insert("registered_path".into(), json!(known.path));
        first.insert("registered_description".into(), json!(known.description));
        first.insert("database_type".into(), json!(known.kind));
        first.insert("runtime_platform".into(), json!(known.runtime));
        first.insert("registry_last_write".into(), json!(known.written));
    }
    if let Some(id) = &id {
        seen.push(id.to_uppercase());
    }
    first.insert("error".into(), json!(database.wrong));
    // What every entry of this database begins with.
    let mut begin = first.clone();
    begin.insert("error".into(), Value::Null);
    entries.push(Value::Object(first));
    let of_kind = |record: &str, name: Option<String>| {
        let mut entry = begin.clone();
        entry.insert("record".into(), json!(record));
        entry.insert("name".into(), json!(name));
        entry
    };

    // What the database defines may be at its top or in its library.
    let defined: Vec<&[Node<'_>]> = std::iter::once(inside)
        .chain(lists(inside, LIBRARY))
        .collect();
    for holder in &defined {
        for shim in lists(holder, SHIM) {
            let mut entry = of_kind("shim", text(shim, NAME));
            entry.insert("dll_file".into(), json!(text(shim, DLL_FILE)));
            entry.insert("description".into(), json!(text(shim, DESCRIPTION)));
            entries.push(Value::Object(entry));
        }
        for patch in lists(holder, PATCH) {
            let mut entry = of_kind("patch", text(patch, NAME));
            if let Some(Held::Bytes(bits)) = child(patch, PATCH_BITS) {
                entry.insert("size".into(), json!(bits.len()));
                entry.insert(
                    "sha256".into(),
                    json!(forensickle_core::hash::hash_reader(*bits)
                        .ok()
                        .map(|(sha256, _)| sha256)),
                );
            }
            entries.push(Value::Object(entry));
        }
    }
    for layer in lists(inside, LAYER) {
        let mut entry = of_kind("layer", text(layer, NAME));
        entry.insert("description".into(), json!(text(layer, DESCRIPTION)));
        entry.insert("fixes".into(), json!(referred(&database, layer, SHIM_REF)));
        entry.insert("flags".into(), json!(referred(&database, layer, FLAG_REF)));
        entries.push(Value::Object(entry));
    }
    for program in lists(inside, EXE) {
        let name = text(program, NAME);
        let mut entry = of_kind("program", name.clone());
        entry.insert("app_name".into(), json!(text(program, APP_NAME)));
        entry.insert("vendor".into(), json!(text(program, VENDOR)));
        entry.insert("exe_id".into(), json!(guid(child(program, EXE_ID))));
        entry.insert("app_id".into(), json!(guid(child(program, APP_ID))));
        entry.insert(
            "fixes".into(),
            json!(referred(&database, program, SHIM_REF)),
        );
        entry.insert("layers".into(), json!(referred(&database, program, LAYER)));
        entry.insert(
            "patches".into(),
            json!(referred(&database, program, PATCH_REF)),
        );
        entry.insert(
            "flags".into(),
            json!(referred(&database, program, FLAG_REF)),
        );
        entry.insert("matching".into(), json!(matching(&database, program)));
        let help = lists(program, APPHELP).next();
        entry.insert("blocked".into(), json!(help.is_some()));
        entry.insert(
            "problem_severity".into(),
            json!(match help.and_then(|help| child(help, PROBLEM_SEVERITY)) {
                Some(Held::Number(severity)) => Some(*severity),
                _ => None,
            }),
        );
        let recorded = known
            .zip(name)
            .and_then(|(known, name)| known.programs.get(&name.to_lowercase()).copied().flatten());
        entry.insert("registered_for_program".into(), json!(recorded));
        entries.push(Value::Object(entry));
    }
}

impl Parser for ShimDatabases {
    fn artifact_id(&self) -> &'static str {
        "shim_databases"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let is_database =
            |source: &&SourceFile| source.original_path.to_ascii_lowercase().ends_with(".sdb");
        let hives: Vec<&SourceFile> = sources
            .iter()
            .filter(|source| !is_database(source))
            .collect();
        let mut registry: HashMap<String, Registered> = HashMap::new();
        for (source, hive) in load_hives_of(&hives)? {
            registered(&hive, &source.original_path, &mut registry)
                .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
        }
        let mut entries = Vec::new();
        let mut seen = Vec::new();
        for source in sources.iter().filter(is_database) {
            let data = bytes_of(source)?;
            read_database(source, &data, &registry, &mut seen, &mut entries);
        }
        // Recorded in the registry, with no file among those read.
        let mut left: Vec<(&String, &Registered)> = registry
            .iter()
            .filter(|(id, known)| !known.hive.is_empty() && !seen.contains(id))
            .collect();
        left.sort_by_key(|(id, _)| id.as_str());
        for (id, known) in left {
            let mut entry = blank();
            entry.insert("source".into(), json!(known.hive));
            entry.insert("record".into(), json!("registered"));
            entry.insert("database_id".into(), json!(id));
            entry.insert("database_name".into(), json!(known.description));
            entry.insert("installed".into(), json!(true));
            entry.insert("install_time".into(), json!(known.installed));
            entry.insert("registered_path".into(), json!(known.path));
            entry.insert("registered_description".into(), json!(known.description));
            entry.insert("database_type".into(), json!(known.kind));
            entry.insert("runtime_platform".into(), json!(known.runtime));
            entry.insert("registry_last_write".into(), json!(known.written));
            entries.push(Value::Object(entry));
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

    const ID: [u8; 16] = [
        0xA4, 0xC4, 0x40, 0xE7, 0xEE, 0x92, 0xE9, 0x43, 0x8F, 0xBB, 0xBF, 0x88, 0x04, 0x72, 0x60,
        0x50,
    ];
    const ID_TEXT: &str = "{E740C4A4-92EE-43E9-8FBB-BF8804726050}";

    /// A database being written: its table of strings, and the values
    /// that name strings by their place in it.
    #[derive(Default)]
    struct Writing {
        table: Vec<u8>,
    }

    impl Writing {
        /// A value naming `text`, which goes into the table.
        fn text(&mut self, tag: u16, text: &str) -> Vec<u8> {
            let at = 6 + self.table.len() as u32;
            let mut wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            wide.extend([0, 0]);
            self.table.extend(0x8801u16.to_le_bytes());
            self.table.extend((wide.len() as u32).to_le_bytes());
            self.table.extend(wide);
            let mut out = tag.to_le_bytes().to_vec();
            out.extend(at.to_le_bytes());
            out
        }

        fn finish(self, database: Vec<u8>) -> Vec<u8> {
            let mut out = vec![2, 0, 0, 0, 3, 0, 0, 0];
            out.extend(b"sdbf");
            out.extend(sized(0x7802, &[]));
            out.extend(sized(DATABASE, &database));
            out.extend(sized(STRING_TABLE, &self.table));
            out
        }
    }

    /// A list, text or bytes: its tag, its size and what it holds, ending
    /// on an even byte.
    fn sized(tag: u16, inner: &[u8]) -> Vec<u8> {
        let mut out = tag.to_le_bytes().to_vec();
        out.extend((inner.len() as u32).to_le_bytes());
        out.extend(inner);
        if inner.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    fn number(tag: u16, value: u64) -> Vec<u8> {
        let size = match tag & 0xF000 {
            0x4000 => 4,
            _ => 8,
        };
        let mut out = tag.to_le_bytes().to_vec();
        out.extend(&value.to_le_bytes()[..size]);
        out
    }

    fn sample() -> Vec<u8> {
        let mut w = Writing::default();
        let mut inside = number(TIME, MARCH);
        inside.extend(w.text(COMPILER_VERSION, "3.0.0.17"));
        inside.extend(w.text(NAME, "Vendor Fixes"));
        inside.extend(number(OS_PLATFORM, 4));
        inside.extend(sized(DATABASE_ID, &ID));

        // A fix of the database's own, in a library, and a patch.
        let mut shim = w.text(NAME, "LoadHelper");
        shim.extend(w.text(DLL_FILE, "helper.dll"));
        let mut patch = w.text(NAME, "SkipCheck");
        patch.extend(sized(PATCH_BITS, &[0x90, 0x90, 0x90]));
        let mut library = sized(SHIM, &shim);
        library.extend(sized(PATCH, &patch));
        inside.extend(sized(LIBRARY, &library));

        let mut in_layer = w.text(NAME, "Win7RTMVersionLie");
        in_layer = sized(SHIM_REF, &in_layer);
        let mut layer = w.text(NAME, "OldWindows");
        layer.extend(in_layer);
        inside.extend(sized(LAYER, &layer));

        let mut file = w.text(NAME, "*");
        file.extend(w.text(0x6009, "Vendor Ltd"));
        file.extend(number(0x5002, 0x000A_0000_65F4_075A));
        file.extend(number(0x4001, 73_216));
        let mut plain = w.text(NAME, "Win7RTMVersionLie");
        plain = sized(SHIM_REF, &plain);
        let mut loaded = w.text(NAME, "InjectDll");
        loaded.extend(w.text(COMMAND_LINE, r"C:\Users\Public\helper.dll"));
        let mut by_layer = w.text(NAME, "OldWindows");
        by_layer = sized(LAYER, &by_layer);
        let mut by_patch = w.text(NAME, "SkipCheck");
        by_patch = sized(PATCH_REF, &by_patch);
        let mut program = w.text(NAME, "Tool.exe");
        program.extend(w.text(APP_NAME, "Tool"));
        program.extend(w.text(VENDOR, "Vendor Ltd"));
        program.extend(sized(EXE_ID, &ID));
        program.extend(sized(MATCHING_FILE, &file));
        program.extend(plain);
        program.extend(sized(SHIM_REF, &loaded));
        program.extend(by_layer);
        program.extend(by_patch);
        inside.extend(sized(EXE, &program));

        // A program the database stops from running.
        let mut stopped = w.text(NAME, "old.exe");
        stopped.extend(sized(APPHELP, &number(0x4010, 2)));
        inside.extend(sized(EXE, &stopped));
        w.finish(inside)
    }

    fn software() -> SourceFile {
        let mut b = Builder::new();
        let values = [
            b.value(
                "DatabasePath",
                Data::Text(
                    r"C:\Windows\AppPatch\CustomSDB\{e740c4a4-92ee-43e9-8fbb-bf8804726050}.sdb",
                ),
            ),
            b.value("DatabaseDescription", Data::Text("Vendor Fixes")),
            b.value("DatabaseType", Data::Dword(0x10000)),
            b.value("DatabaseRuntimePlatform", Data::Dword(2)),
            b.value("DatabaseInstallTimeStamp", Data::Qword(MARCH + HOUR)),
        ];
        let known = b.key(
            "{e740c4a4-92ee-43e9-8fbb-bf8804726050}",
            MARCH + HOUR,
            &values,
            &[],
        );
        // Recorded, with no file to go with it.
        let path = b.value(
            "DatabasePath",
            Data::Text(r"C:\Windows\AppPatch\CustomSDB\{11111111-2222-3333-4444-555555555555}.sdb"),
        );
        let gone = b.key(
            "{11111111-2222-3333-4444-555555555555}",
            MARCH,
            &[path],
            &[],
        );
        let installed = b.key("InstalledSDB", 0, &[], &[known, gone]);
        let against = b.value(
            "{e740c4a4-92ee-43e9-8fbb-bf8804726050}.sdb",
            Data::Qword(MARCH + 2 * HOUR),
        );
        let tool = b.key("tool.exe", 0, &[against], &[]);
        let custom = b.key("Custom", 0, &[], &[tool]);
        let flags = b.key("AppCompatFlags", 0, &[], &[installed, custom]);
        let key = FLAGS
            .rsplit('\\')
            .skip(1)
            .fold(flags, |inner, name| b.key(name, 0, &[], &[inner]));
        let root = b.key("ROOT", 0, &[], &[key]);
        SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", b.finish(root, 1, 1))
    }

    const PATH: &str = r"C:\Windows\AppPatch\CustomSDB\{e740c4a4-92ee-43e9-8fbb-bf8804726050}.sdb";

    #[test]
    fn a_database_says_which_programs_get_which_fixes_and_when_it_was_installed() {
        let mut file = SourceFile::from_bytes(PATH, sample());
        file.modified = Some(MARCH_MS);
        let entries = ShimDatabases.parse(&[file, software()]).unwrap();
        crate::assert_declared_fields("shim_databases", &FIELDS, &entries);
        let of = |record: &str| -> Vec<&Value> {
            entries.iter().filter(|e| e["record"] == record).collect()
        };

        let database = of("database")[0];
        assert_eq!(database["database_name"], "Vendor Fixes");
        assert_eq!(database["database_id"], ID_TEXT);
        assert_eq!(database["compiled"], MARCH_MS);
        assert_eq!(database["compiler_version"], "3.0.0.17");
        assert_eq!(database["platform"], "x64");
        assert_eq!(database["file_modified"], MARCH_MS);
        // Found in the registry whatever the case of its ID.
        assert_eq!(database["installed"], true);
        assert_eq!(database["install_time"], MARCH_MS + 3_600_000);
        assert_eq!(database["database_type"], 0x10000);
        assert_eq!(database["runtime_platform"], 2);
        assert_eq!(database["registry_last_write"], MARCH_MS + 3_600_000);
        assert_eq!(database["error"], Value::Null);

        let programs = of("program");
        assert_eq!(programs.len(), 2);
        let tool = programs[0];
        assert_eq!(tool["name"], "Tool.exe");
        assert_eq!(tool["app_name"], "Tool");
        assert_eq!(tool["vendor"], "Vendor Ltd");
        assert_eq!(tool["exe_id"], ID_TEXT);
        // A fix given a command line has it after its name.
        assert_eq!(
            tool["fixes"],
            json!(["Win7RTMVersionLie", r"InjectDll C:\Users\Public\helper.dll"])
        );
        assert_eq!(tool["layers"], json!(["OldWindows"]));
        assert_eq!(tool["patches"], json!(["SkipCheck"]));
        assert_eq!(
            tool["matching"],
            json!(["*: company_name=Vendor Ltd; bin_file_version=10.0.26100.1882; size=73216"])
        );
        assert_eq!(tool["blocked"], false);
        assert_eq!(tool["registered_for_program"], MARCH_MS + 7_200_000);
        assert_eq!(tool["database_name"], "Vendor Fixes");
        assert_eq!(tool["install_time"], MARCH_MS + 3_600_000);
        assert_eq!(programs[1]["name"], "old.exe");
        assert_eq!(programs[1]["blocked"], true);
        assert_eq!(programs[1]["problem_severity"], 2);
        assert_eq!(tool["problem_severity"], Value::Null);
        assert_eq!(programs[1]["registered_for_program"], Value::Null);

        let layer = of("layer")[0];
        assert_eq!(layer["name"], "OldWindows");
        assert_eq!(layer["fixes"], json!(["Win7RTMVersionLie"]));
        let shim = of("shim")[0];
        assert_eq!(
            (&shim["name"], &shim["dll_file"]),
            (&json!("LoadHelper"), &json!("helper.dll"))
        );
        let patch = of("patch")[0];
        assert_eq!(patch["name"], "SkipCheck");
        assert_eq!(patch["size"], 3);
        assert_eq!(patch["sha256"].as_str().unwrap().len(), 64);

        // Recorded in the registry, and no file read for it.
        let gone = of("registered");
        assert_eq!(gone.len(), 1);
        assert_eq!(
            gone[0]["database_id"],
            "{11111111-2222-3333-4444-555555555555}"
        );
        assert_eq!(gone[0]["installed"], true);
        assert_eq!(gone[0]["source"], r"C:\Windows\System32\config\SOFTWARE");
        assert!(gone[0]["registered_path"]
            .as_str()
            .unwrap()
            .ends_with(".sdb"));
    }

    #[test]
    fn a_database_no_registry_was_read_with_says_nothing_of_being_installed() {
        let entries = ShimDatabases
            .parse(&[SourceFile::from_bytes(PATH, sample())])
            .unwrap();
        assert_eq!(entries[0]["installed"], Value::Null);
        assert_eq!(entries[0]["install_time"], Value::Null);
    }

    #[test]
    fn damage_is_said_and_what_was_read_is_kept_and_never_a_panic() {
        let whole = sample();
        for cut in 0..whole.len() {
            let source = SourceFile::from_bytes(PATH, whole[..cut].to_vec());
            let entries = ShimDatabases.parse(&[source]).unwrap();
            assert!(!entries.is_empty());
            crate::assert_declared_fields("shim_databases", &FIELDS, &entries);
        }
        // Not a database at all.
        let other = SourceFile::from_bytes(PATH, b"MZ this is something else".to_vec());
        let entries = ShimDatabases.parse(&[other]).unwrap();
        assert!(entries[0]["error"].as_str().unwrap().contains("signature"));
        // Cut inside the list of programs: the database's own facts were
        // read, and the cut is said.
        let table = whole
            .windows(2)
            .rposition(|pair| pair == STRING_TABLE.to_le_bytes())
            .unwrap();
        let cut = SourceFile::from_bytes(PATH, whole[..table - 10].to_vec());
        let entries = ShimDatabases.parse(&[cut]).unwrap();
        assert_eq!(
            entries[0]["database_name"],
            Value::Null,
            "its names are in the table, past the cut"
        );
        assert_eq!(entries[0]["database_id"], ID_TEXT);
        assert!(entries[0]["error"].as_str().unwrap().contains("runs past"));
    }

    /// Reads real databases, for looking at by hand: set FK_SDB to the
    /// files, with `;` between them.
    #[test]
    #[ignore]
    fn dump() {
        let Ok(paths) = std::env::var("FK_SDB") else {
            return;
        };
        let sources: Vec<SourceFile> = paths.split(';').map(|p| SourceFile::new(p, p)).collect();
        for entry in ShimDatabases.parse(&sources).unwrap() {
            println!("{entry}");
        }
    }
}
