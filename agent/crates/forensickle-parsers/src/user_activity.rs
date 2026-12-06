//! What users did, as Windows keeps it in the registry for its own
//! purposes: counts of programs started and switched to, the programs
//! pinned to the taskbar, the lists of programs the compatibility
//! features have looked at, and similar.
//!
//! # `feature_usage`
//!
//! Each user's `Explorer\FeatureUsage`: how many times each program was
//! started from the taskbar (`AppLaunch`), switched to (`AppSwitched`), had
//! its jump list opened (`ShowJumpView`), had its badge updated
//! (`AppBadgeUpdated`), and how many times each button of the notification
//! area was clicked (`TrayButtonClicked`). One entry for each count.
//!
//! # `jumplist_data`
//!
//! Each user's `Search\JumplistData`: for each program, by its application
//! identifier or path, when it was last started.
//!
//! # `taskbar_pins`
//!
//! Each user's `Explorer\Taskband`, value `Favorites`: what is pinned to the
//! taskbar, each pin a list of shell items (see `shellitem`). A pin is an
//! app (`kind` app, named by its application identifier, with its package)
//! or a shortcut (`kind` shortcut, the file in `User Pinned\TaskBar`).
//! Where `FavoritesVersion` is 3, as on Windows 11, each pin is a byte of 0,
//! the size of its list (not counting the size) and the list, with a byte
//! of 0xff after the last; every byte must be accounted for, or what is
//! left is reported as an error. Earlier versions are read as RECmd's
//! Taskband plugin reads them.
//!
//! # `app_paths`
//!
//! `App Paths`, in SOFTWARE (and its 32-bit view) and each user's hive:
//! a program's name, and the file Windows starts for it when the name is
//! typed with no folder. A name pointed at another file is a way to have
//! that file run in its place. Keys the hive still holds after they were
//! deleted are reported too, marked `deleted`: when a program is updated,
//! the key it had before can be one, with where it pointed then.
//!
//! # `app_compat_flags`
//!
//! What Windows' compatibility features keep of programs:
//!
//!   layer        `AppCompatFlags\Layers`, the machine's and each user's:
//!                the compatibility settings given to a program, such as
//!                `RUNASADMIN`
//!   compatibility_assistant
//!                each user's `AppCompatFlags\Compatibility Assistant`
//!                (`Store` and `Persisted`): programs the Program
//!                Compatibility Assistant watched, which is to say programs
//!                that were run
//!   cit          `AppCompatFlags\CIT\System` in SOFTWARE: a compressed list
//!                of programs, by device path, for each value
//!
//! # `radar_heap_leaks`
//!
//! `RADAR\HeapLeakDetection` in SOFTWARE: programs Windows found leaking
//! memory (`DiagnosedApplications`, with when it last did) and programs it
//! was told about (`ReflectionApplications`). Each was run.
//!
//! # `file_extensions`
//!
//! Each user's `Explorer\FileExts`: for each extension, the programs chosen
//! to open it with, most recent first (`OpenWithList`), the program
//! identifiers offered for it (`OpenWithProgids`), and the one the user
//! made the default (`UserChoice`), with when that key was written, and
//! any program identifier kept on the extension's own key (`Progid`).
//!
//! # `desktop_icons`
//!
//! Each user's `Shell\Bags\1\Desktop`, value `IconLayouts`: the icons on
//! the desktop, in the order kept, each with its column and row on the
//! desktop's grid. Windows stores each name followed by `>` and two
//! characters (seen as two spaces, ` |`, or `\ ` for a folder); the name
//! is reported without them, the two characters as `marker`, and the text
//! as stored as `stored_text`.
//!
//! # `taskflow_activities`
//!
//! Each user's `CloudStore` entry for `windows.data.taskflow.shellactivities`:
//! windows the user worked in, each with the file or folder, the program and
//! the window's title, and a first entry (`value`) with when the list was
//! written. Its layout is not published; it is read as RECmd's
//! TaskFlowShellActivities plugin reads it, and where the data does not fit
//! that reading, the rest is reported as an error and not guessed at.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::explorer::{user_hives, UserHive};
use crate::hive::{self, Key};
use crate::registry_settings::{machine_hives, MachineHive};
use crate::run_keys::{shown, type_name, HiveKind};
use crate::shellitem;
use crate::{ParseError, Parser, SourceFile};

pub struct FeatureUsage;
pub struct JumplistData;
pub struct TaskbarPins;
pub struct AppPaths;
pub struct AppCompatFlags;
pub struct RadarHeapLeaks;
pub struct FileExtensions;
pub struct DesktopIcons;
pub struct TaskflowActivities;

const EXPLORER: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer";

fn filetime(ticks: u64) -> Option<i64> {
    (ticks != 0).then(|| hive::filetime_ms(ticks))
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// UTF-16 text, up to a terminator if there is one.
fn utf16(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn user_entry(user: &UserHive, fields: &[&str], key: &Key, path: &str) -> Map<String, Value> {
    let mut entry = user.entry(fields);
    entry.insert("key_path".into(), json!(path));
    entry.insert("key_last_write".into(), json!(key.last_write()));
    entry
}

const USAGE_FIELDS: [&str; 10] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "group",
    "name",
    "count",
    "value",
    "key_path",
    "key_last_write",
];

impl Parser for FeatureUsage {
    fn artifact_id(&self) -> &'static str {
        "feature_usage"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &USAGE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let base = format!(r"{EXPLORER}\FeatureUsage");
            let Some(usage) = user.hive.open(&base).map_err(|e| user.malformed(e))? else {
                continue;
            };
            for group in usage.subkeys().map_err(|e| user.malformed(e))? {
                let path = format!(r"{base}\{}", group.name());
                for value in group.values().map_err(|e| user.malformed(e))? {
                    let mut entry = user_entry(&user, &USAGE_FIELDS, &group, &path);
                    entry.insert("group".into(), json!(group.name()));
                    entry.insert("name".into(), json!(value.name));
                    let count = value.number();
                    entry.insert("count".into(), json!(count));
                    // A value of another kind is reported as it is.
                    if count.is_none() {
                        entry.insert("value".into(), json!(shown(&value).0));
                    }
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

const JUMPLIST_FIELDS: [&str; 8] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "app_id",
    "last_executed",
    "key_path",
    "key_last_write",
];

impl Parser for JumplistData {
    fn artifact_id(&self) -> &'static str {
        "jumplist_data"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &JUMPLIST_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let path = r"Software\Microsoft\Windows\CurrentVersion\Search\JumplistData";
        for user in user_hives(sources)? {
            let Some(key) = user.hive.open(path).map_err(|e| user.malformed(e))? else {
                continue;
            };
            for value in key.values().map_err(|e| user.malformed(e))? {
                let mut entry = user_entry(&user, &JUMPLIST_FIELDS, &key, path);
                entry.insert("app_id".into(), json!(value.name));
                entry.insert(
                    "last_executed".into(),
                    json!(u64_at(&value.data, 0).and_then(filetime)),
                );
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

const PIN_FIELDS: [&str; 18] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "position",
    "kind",
    "name",
    "app_id",
    "package",
    "package_folder",
    "path",
    "executable",
    "pin_type",
    "layout_version",
    "key_path",
    "key_last_write",
    "error",
    "item_kind",
];

/// The text of an extension block of an item, found by its signature:
/// the block is its size, its version, the signature, two bytes more, then
/// the text, and two bytes at its end.
fn block_text(item: &[u8], signature: u32) -> Option<String> {
    (0..item.len().saturating_sub(8)).find_map(|at| {
        if u32_at(item, at + 4)? != signature {
            return None;
        }
        let size = u16_at(item, at)? as usize;
        let block = item.get(at..at + size).filter(|_| size >= 12)?;
        Some(utf16(&block[10..size - 2])).filter(|text| !text.is_empty())
    })
}

/// The shell items of one pin's list, which ends with a size below 3.
/// `None` if an item runs past the list or the list does not end where its
/// size says.
fn pin_items(list: &[u8], from: usize, must_fill: bool) -> Option<Vec<&[u8]>> {
    let mut items = Vec::new();
    let mut at = from;
    loop {
        let size = u16_at(list, at)? as usize;
        if size < 3 {
            return (!must_fill || at + 2 == list.len()).then_some(items);
        }
        items.push(list.get(at..at + size)?);
        at += size;
    }
}

/// The pins in a `Favorites` value as `FavoritesVersion` 3 lays them out:
/// for each pin a byte of 0, its size (not counting itself), then its list
/// of shell items, and a byte of 0xff after the last. Every byte is
/// accounted for, or the rest is reported as an error.
fn pins_v3(data: &[u8]) -> (Vec<Vec<&[u8]>>, Option<String>) {
    let mut found = Vec::new();
    let mut at = 0;
    loop {
        match data.get(at) {
            Some(0xff) if at + 1 == data.len() => return (found, None),
            Some(0) => {}
            Some(byte) => {
                return (
                    found,
                    Some(format!("byte {at} is {byte:#04x}, not the start of a pin")),
                )
            }
            None => return (found, Some("the value ends without its end marker".into())),
        }
        let Some(size) = u32_at(data, at + 1).map(|size| size as usize) else {
            return (found, Some(format!("a pin's size is cut off at byte {at}")));
        };
        let Some(items) = data
            .get(at + 5..at + 5 + size)
            .and_then(|list| pin_items(list, 0, true))
        else {
            return (
                found,
                Some(format!(
                    "the pin at byte {at} does not hold a whole list of {size} bytes"
                )),
            );
        };
        found.push(items);
        at += 5 + size;
    }
}

/// The pins as RECmd's plugin reads earlier versions: a byte, then for
/// each pin its size (counting itself), its shell items, and five bytes
/// before the next.
fn pins_earlier(data: &[u8]) -> (Vec<Vec<&[u8]>>, Option<String>) {
    let mut found = Vec::new();
    let mut at = 1;
    while at < data.len() {
        let Some(size) = u32_at(data, at).map(|size| size as usize) else {
            return (found, Some(format!("a pin's size is cut off at byte {at}")));
        };
        let Some(pin) = data.get(at..at + size).filter(|_| size >= 4) else {
            return (
                found,
                Some(format!(
                    "a pin at byte {at} gives a size of {size}, past the value's end"
                )),
            );
        };
        found.push(pin_items(pin, 4, false).unwrap_or_default());
        at += size + 5;
    }
    (found, None)
}

/// System.AppUserModel: the application identifier (5), the package's
/// install folder (15) and its family name (17).
const APP_MODEL_STORE: [u8; 16] = [
    0x55, 0x28, 0x4C, 0x9F, 0x79, 0x9F, 0x39, 0x4B, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3,
];

impl Parser for TaskbarPins {
    fn artifact_id(&self) -> &'static str {
        "taskbar_pins"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &PIN_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let path = format!(r"{EXPLORER}\Taskband");
        for user in user_hives(sources)? {
            let Some(key) = user.hive.open(&path).map_err(|e| user.malformed(e))? else {
                continue;
            };
            let values = key.values().map_err(|e| user.malformed(e))?;
            let get = |name: &str| {
                values
                    .iter()
                    .find(|value| value.name.eq_ignore_ascii_case(name))
            };
            let Some(favorites) = get("Favorites") else {
                continue;
            };
            let version = get("FavoritesVersion").and_then(|value| value.number());
            let (found, error) = if version == Some(3) {
                pins_v3(&favorites.data)
            } else {
                pins_earlier(&favorites.data)
            };
            for (position, raw_items) in found.iter().enumerate() {
                let items: Vec<shellitem::Item> = raw_items
                    .iter()
                    .map(|item| shellitem::parse(item))
                    .collect();
                let property = |number| {
                    raw_items
                        .iter()
                        .find_map(|item| shellitem::property_text(item, &APP_MODEL_STORE, number))
                };
                let app_id = property(5);
                let last = items.last();
                let kind = if app_id.is_some() {
                    "app"
                } else if last.is_some_and(|item| item.name.to_lowercase().ends_with(".lnk")) {
                    "shortcut"
                } else {
                    "other"
                };
                let mut entry = user_entry(&user, &PIN_FIELDS, &key, &path);
                entry.insert("position".into(), json!(position));
                entry.insert("kind".into(), json!(kind));
                entry.insert(
                    "name".into(),
                    json!(if kind == "app" {
                        app_id.clone()
                    } else {
                        last.map(|item| item.name.clone())
                    }),
                );
                entry.insert("item_kind".into(), json!(last.map(|item| item.kind)));
                entry.insert("app_id".into(), json!(app_id));
                entry.insert("package".into(), json!(property(17)));
                entry.insert("package_folder".into(), json!(property(15)));
                entry.insert(
                    "path".into(),
                    json!((kind != "app" && !items.is_empty()).then(|| shellitem::path(&items))),
                );
                entry.insert(
                    "executable".into(),
                    json!(raw_items
                        .iter()
                        .find_map(|item| block_text(item, 0xbeef_001d))),
                );
                entry.insert(
                    "pin_type".into(),
                    json!(raw_items
                        .iter()
                        .find_map(|item| block_text(item, 0xbeef_001e))),
                );
                entry.insert("layout_version".into(), json!(version));
                entries.push(Value::Object(entry));
            }
            if let Some(error) = error {
                let mut entry = user_entry(&user, &PIN_FIELDS, &key, &path);
                entry.insert("layout_version".into(), json!(version));
                entry.insert("error".into(), json!(error));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

const APP_PATH_FIELDS: [&str; 13] = [
    "source",
    "hive_state",
    "hive",
    "user",
    "user_sid",
    "wow64",
    "program",
    "file",
    "folder",
    "key_path",
    "key_last_write",
    "other_values",
    "deleted",
];

/// Each program under `list`, and each deleted one the hive still holds
/// that was under it. A deleted key with the same name and time as one
/// still there is a stale copy of it and is left out.
fn app_path_entries(
    base: &Map<String, Value>,
    hive: &hive::Hive,
    list: &Key,
    list_path: &str,
    entries: &mut Vec<Value>,
) -> Result<(), hive::HiveError> {
    let mut present = std::collections::HashSet::new();
    for program in list.subkeys()? {
        present.insert((program.name().to_lowercase(), program.last_write()));
        entries.push(app_path_entry(
            base,
            &program,
            list_path,
            false,
            &program.values()?,
        ));
    }
    for found in hive.deleted_keys() {
        if !found
            .parent
            .as_deref()
            .is_some_and(|parent| parent.eq_ignore_ascii_case(list_path))
        {
            continue;
        }
        let program = found.key;
        if present.contains(&(program.name().to_lowercase(), program.last_write())) {
            continue;
        }
        // What a deleted key points to may have been reused: read what can
        // be read.
        let values = program.values_readable();
        entries.push(app_path_entry(base, &program, list_path, true, &values));
    }
    Ok(())
}

fn app_path_entry(
    base: &Map<String, Value>,
    program: &Key,
    list_path: &str,
    deleted: bool,
    values: &[hive::Value],
) -> Value {
    {
        let text = |name: &str| {
            values
                .iter()
                .find(|value| value.name.eq_ignore_ascii_case(name))
                .map(|value| shown(value).0)
        };
        let mut entry = base.clone();
        entry.insert("program".into(), json!(program.name()));
        entry.insert("file".into(), json!(text("")));
        entry.insert("folder".into(), json!(text("Path")));
        // Anything else the key holds, as it is.
        let others: Vec<String> = values
            .iter()
            .filter(|value| !value.name.is_empty() && !value.name.eq_ignore_ascii_case("Path"))
            .map(|value| format!("{}={}", value.name, shown(value).0))
            .collect();
        entry.insert(
            "other_values".into(),
            json!((!others.is_empty()).then(|| others.join("; "))),
        );
        entry.insert(
            "key_path".into(),
            json!(format!(r"{list_path}\{}", program.name())),
        );
        entry.insert("key_last_write".into(), json!(program.last_write()));
        entry.insert("deleted".into(), json!(deleted));
        Value::Object(entry)
    }
}

impl Parser for AppPaths {
    fn artifact_id(&self) -> &'static str {
        "app_paths"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &APP_PATH_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            if m.kind != HiveKind::Software {
                continue;
            }
            for (prefix, wow) in [("", false), (r"WOW6432Node\", true)] {
                let path = format!(r"{prefix}Microsoft\Windows\CurrentVersion\App Paths");
                if let Some(list) = m.hive.open(&path).map_err(|e| m.malformed(e))? {
                    let mut base = m.entry(&APP_PATH_FIELDS);
                    base.insert("wow64".into(), json!(wow));
                    app_path_entries(&base, &m.hive, &list, &path, &mut entries)
                        .map_err(|e| m.malformed(e))?;
                }
            }
        }
        for user in user_hives(sources)? {
            let path = r"Software\Microsoft\Windows\CurrentVersion\App Paths";
            if let Some(list) = user.hive.open(path).map_err(|e| user.malformed(e))? {
                let mut base = user.entry(&APP_PATH_FIELDS);
                base.insert("hive".into(), json!("NTUSER"));
                base.insert("wow64".into(), json!(false));
                app_path_entries(&base, &user.hive, &list, path, &mut entries)
                    .map_err(|e| user.malformed(e))?;
            }
        }
        Ok(entries)
    }
}

const COMPAT_FIELDS: [&str; 14] = [
    "source",
    "hive_state",
    "hive",
    "user",
    "user_sid",
    "record",
    "program",
    "value_name",
    "value_type",
    "value",
    "list",
    "key_path",
    "key_last_write",
    "error",
];

const FLAGS: &str = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags";

/// Decompression of LZNT1, the format of NTFS's compressed files, which
/// `CIT\System` uses: chunks of up to 4,096 bytes, each with a header
/// saying its size and whether it is compressed. In a compressed chunk a
/// flag byte says which of the next eight items are bytes as they are and
/// which are a length and a distance back into what the chunk has so far.
/// The split between the two in a pair depends on how far into the chunk
/// it is. Stops at the end of the data or at a header of zero.
pub(crate) fn lznt1(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(header) = u16_at(data, at) {
        at += 2;
        if header == 0 {
            break;
        }
        let end = (at + (header & 0x0fff) as usize + 1).min(data.len());
        let start = out.len();
        if header & 0x8000 == 0 {
            out.extend_from_slice(&data[at..end]);
            at = end;
            continue;
        }
        while at < end {
            let flags = data[at];
            at += 1;
            for bit in 0..8 {
                if at >= end {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(data[at]);
                    at += 1;
                    continue;
                }
                let Some(token) = u16_at(data, at).filter(|_| at + 2 <= end) else {
                    return Err("a back-reference is cut off at the end of a chunk");
                };
                at += 2;
                // Fewer bits for the length the further into the chunk:
                // one fewer for each doubling past 16 bytes.
                let mut length_bits = 12;
                let mut position = (out.len() - start) as isize - 1;
                while position >= 0x10 {
                    length_bits -= 1;
                    position >>= 1;
                }
                let distance = (token >> length_bits) as usize + 1;
                let length = (token & ((1 << length_bits) - 1)) as usize + 3;
                if distance > out.len() - start {
                    return Err("a back-reference points before the start of its chunk");
                }
                for _ in 0..length {
                    out.push(out[out.len() - distance]);
                }
            }
        }
    }
    Ok(out)
}

/// The programs in a value of `CIT\System`: the sizes compressed and not,
/// then the compressed data, which holds device paths among other text.
fn cit_programs(data: &[u8]) -> Result<Vec<String>, String> {
    let (Some(compressed), Some(size)) = (u32_at(data, 0), u32_at(data, 4)) else {
        return Err("too short to hold its sizes".into());
    };
    let body = data
        .get(8..(8 + compressed as usize).min(data.len()))
        .unwrap_or_default();
    let mut plain = lznt1(body).map_err(String::from)?;
    plain.truncate(size as usize);
    let units: Vec<u16> = plain
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let text = String::from_utf16_lossy(&units);
    let Some(start) = text.find(r"\DEV") else {
        return Ok(Vec::new());
    };
    Ok(text[start..]
        .split('\0')
        .filter(|part| part.chars().count() >= 8)
        .map(str::to_string)
        .collect())
}

fn compat_value(
    base: &Map<String, Value>,
    record: &str,
    list: Option<&str>,
    key: &Key,
    path: &str,
    value: &hive::Value,
) -> Value {
    let mut entry = base.clone();
    entry.insert("record".into(), json!(record));
    entry.insert("program".into(), json!(value.name));
    entry.insert("value_name".into(), json!(value.name));
    entry.insert("value_type".into(), json!(type_name(value.kind)));
    entry.insert("value".into(), json!(shown(value).0));
    entry.insert("list".into(), json!(list));
    entry.insert("key_path".into(), json!(path));
    entry.insert("key_last_write".into(), json!(key.last_write()));
    Value::Object(entry)
}

fn compat_machine(m: &MachineHive, entries: &mut Vec<Value>) -> Result<(), hive::HiveError> {
    let base = m.entry(&COMPAT_FIELDS);
    let layers = format!(r"{FLAGS}\Layers");
    if let Some(key) = m.hive.open(&layers)? {
        for value in key.values()? {
            entries.push(compat_value(&base, "layer", None, &key, &layers, &value));
        }
    }
    let cit = format!(r"{FLAGS}\CIT\System");
    if let Some(key) = m.hive.open(&cit)? {
        for value in key.values()? {
            let mut one = |program: Option<String>, error: Option<String>| {
                let mut entry = base.clone();
                entry.insert("record".into(), json!("cit"));
                entry.insert("program".into(), json!(program));
                entry.insert("value_name".into(), json!(value.name));
                entry.insert("value_type".into(), json!(type_name(value.kind)));
                entry.insert("key_path".into(), json!(cit));
                entry.insert("key_last_write".into(), json!(key.last_write()));
                entry.insert("error".into(), json!(error));
                entries.push(Value::Object(entry));
            };
            match cit_programs(&value.data) {
                Ok(programs) => programs.into_iter().for_each(|p| one(Some(p), None)),
                Err(error) => one(None, Some(error)),
            }
        }
    }
    Ok(())
}

fn compat_user(user: &UserHive, entries: &mut Vec<Value>) -> Result<(), hive::HiveError> {
    let mut base = user.entry(&COMPAT_FIELDS);
    base.insert("hive".into(), json!("NTUSER"));
    let flags = format!(r"Software\{FLAGS}");
    let layers = format!(r"{flags}\Layers");
    if let Some(key) = user.hive.open(&layers)? {
        for value in key.values()? {
            entries.push(compat_value(&base, "layer", None, &key, &layers, &value));
        }
    }
    let assistant = format!(r"{flags}\Compatibility Assistant");
    if let Some(key) = user.hive.open(&assistant)? {
        for list in key.subkeys()? {
            let path = format!(r"{assistant}\{}", list.name());
            for value in list.values()? {
                entries.push(compat_value(
                    &base,
                    "compatibility_assistant",
                    Some(&list.name()),
                    &list,
                    &path,
                    &value,
                ));
            }
        }
    }
    Ok(())
}

impl Parser for AppCompatFlags {
    fn artifact_id(&self) -> &'static str {
        "app_compat_flags"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &COMPAT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            if m.kind == HiveKind::Software {
                compat_machine(&m, &mut entries).map_err(|e| m.malformed(e))?;
            }
        }
        for user in user_hives(sources)? {
            compat_user(&user, &mut entries).map_err(|e| user.malformed(e))?;
        }
        Ok(entries)
    }
}

const RADAR_FIELDS: [&str; 9] = [
    "source",
    "hive_state",
    "wow64",
    "record",
    "list",
    "program",
    "last_detection",
    "key_path",
    "key_last_write",
];

impl Parser for RadarHeapLeaks {
    fn artifact_id(&self) -> &'static str {
        "radar_heap_leaks"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &RADAR_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            if m.kind != HiveKind::Software {
                continue;
            }
            for (prefix, wow) in [("", false), (r"WOW6432Node\", true)] {
                for (list, record) in [
                    ("DiagnosedApplications", "diagnosed"),
                    ("ReflectionApplications", "reflection"),
                ] {
                    let path = format!(r"{prefix}Microsoft\RADAR\HeapLeakDetection\{list}");
                    let Some(key) = m.hive.open(&path).map_err(|e| m.malformed(e))? else {
                        continue;
                    };
                    for program in key.subkeys().map_err(|e| m.malformed(e))? {
                        let values = program.values().map_err(|e| m.malformed(e))?;
                        let detected = values
                            .iter()
                            .find(|value| value.name.eq_ignore_ascii_case("LastDetectionTime"))
                            .and_then(|value| value.number())
                            .and_then(filetime);
                        let mut entry = m.entry(&RADAR_FIELDS);
                        entry.insert("wow64".into(), json!(wow));
                        entry.insert("record".into(), json!(record));
                        entry.insert("list".into(), json!(list));
                        entry.insert("program".into(), json!(program.name()));
                        entry.insert("last_detection".into(), json!(detected));
                        entry.insert(
                            "key_path".into(),
                            json!(format!(r"{path}\{}", program.name())),
                        );
                        entry.insert("key_last_write".into(), json!(program.last_write()));
                        entries.push(Value::Object(entry));
                    }
                }
            }
        }
        Ok(entries)
    }
}

const EXT_FIELDS: [&str; 12] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "extension",
    "open_with",
    "open_with_progids",
    "user_choice",
    "user_choice_set",
    "progid",
    "key_path",
    "key_last_write",
];

impl Parser for FileExtensions {
    fn artifact_id(&self) -> &'static str {
        "file_extensions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &EXT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let base = format!(r"{EXPLORER}\FileExts");
        for user in user_hives(sources)? {
            let Some(list) = user.hive.open(&base).map_err(|e| user.malformed(e))? else {
                continue;
            };
            for extension in list.subkeys().map_err(|e| user.malformed(e))? {
                let path = format!(r"{base}\{}", extension.name());
                let mut entry = user_entry(&user, &EXT_FIELDS, &extension, &path);
                entry.insert("extension".into(), json!(extension.name()));
                // A program identifier kept on the extension's own key.
                entry.insert(
                    "progid".into(),
                    json!(extension
                        .values()
                        .map_err(|e| user.malformed(e))?
                        .iter()
                        .find(|value| value.name.eq_ignore_ascii_case("Progid"))
                        .and_then(|value| value.string())),
                );
                for sub in extension.subkeys().map_err(|e| user.malformed(e))? {
                    let values = sub.values().map_err(|e| user.malformed(e))?;
                    match sub.name().to_ascii_lowercase().as_str() {
                        // Letters in the order they were last used.
                        "openwithlist" => {
                            let order = values
                                .iter()
                                .find(|value| value.name.eq_ignore_ascii_case("MRUList"))
                                .and_then(|value| value.string())
                                .unwrap_or_default();
                            let programs: Vec<String> = order
                                .chars()
                                .filter_map(|letter| {
                                    values
                                        .iter()
                                        .find(|value| value.name == letter.to_string())
                                        .and_then(|value| value.string())
                                })
                                .collect();
                            entry.insert(
                                "open_with".into(),
                                json!((!programs.is_empty()).then(|| programs.join("; "))),
                            );
                        }
                        "openwithprogids" => {
                            let ids: Vec<&str> = values
                                .iter()
                                .filter(|value| !value.name.is_empty())
                                .map(|value| value.name.as_str())
                                .collect();
                            entry.insert(
                                "open_with_progids".into(),
                                json!((!ids.is_empty()).then(|| ids.join("; "))),
                            );
                        }
                        "userchoice" => {
                            entry.insert(
                                "user_choice".into(),
                                json!(values
                                    .iter()
                                    .find(|value| value.name.eq_ignore_ascii_case("ProgId"))
                                    .and_then(|value| value.string())),
                            );
                            entry.insert("user_choice_set".into(), json!(sub.last_write()));
                        }
                        _ => {}
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

const ICON_FIELDS: [&str; 12] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "position",
    "name",
    "marker",
    "column",
    "row",
    "stored_text",
    "key_path",
    "key_last_write",
];

/// One icon of an `IconLayouts` value.
struct Icon {
    /// The text as stored, up to its terminator.
    stored: String,
    /// Where it is on the desktop's grid, if the table of places reads
    /// whole.
    place: Option<(u32, u32)>,
}

/// The icons in an `IconLayouts` value: a count at 0x18, and from 0x20 for
/// each its length in characters, six bytes, then its text. After them, a
/// table of places: the count again, four bytes, then for each icon its
/// column and row (as 32-bit floats) and the number of its name. The table
/// is used only if it holds every name exactly once, each at a whole
/// column and row.
fn icons(data: &[u8]) -> Vec<Icon> {
    let Some(count) = u16_at(data, 0x18).map(usize::from) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut at = 0x20;
    for _ in 0..count {
        let Some(length) = u16_at(data, at).map(usize::from) else {
            break;
        };
        at += 8;
        let Some(text) = data.get(at..at + length * 2) else {
            break;
        };
        found.push(Icon {
            stored: utf16(text),
            place: None,
        });
        at += length * 2;
    }
    if found.len() == count {
        if let Some(places) = places(data, at, count) {
            for (icon, place) in found.iter_mut().zip(places) {
                icon.place = Some(place);
            }
        }
    }
    found
}

/// The table of places after the names, found by its count.
fn places(data: &[u8], from: usize, count: usize) -> Option<Vec<(u32, u32)>> {
    let whole = |at: usize| -> Option<u32> {
        let value = f32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?);
        ((0.0..10_000.0).contains(&value) && value.fract() == 0.0)
            .then_some(value as u32)
    };
    let read = |table: usize| -> Option<Vec<(u32, u32)>> {
        let mut by_name = vec![None; count];
        for record in 0..count {
            let at = table + record * 10;
            let name = usize::from(u16_at(data, at + 8)?);
            let slot = by_name.get_mut(name)?;
            if slot.is_some() {
                return None;
            }
            *slot = Some((whole(at)?, whole(at + 4)?));
        }
        by_name.into_iter().collect()
    };
    let mut readings = (from..data.len().saturating_sub(8))
        .filter(|&at| u32_at(data, at) == Some(count as u32))
        .filter_map(|at| read(at + 8));
    let first = readings.next()?;
    // Two different readings would leave it uncertain which is the table.
    readings.all(|other| other == first).then_some(first)
}

impl Parser for DesktopIcons {
    fn artifact_id(&self) -> &'static str {
        "desktop_icons"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ICON_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let path = r"Software\Microsoft\Windows\Shell\Bags\1\Desktop";
        for user in user_hives(sources)? {
            let Some(key) = user.hive.open(path).map_err(|e| user.malformed(e))? else {
                continue;
            };
            let values = key.values().map_err(|e| user.malformed(e))?;
            let Some(layouts) = values
                .iter()
                .find(|value| value.name.eq_ignore_ascii_case("IconLayouts"))
            else {
                continue;
            };
            for (position, icon) in icons(&layouts.data).into_iter().enumerate() {
                // The name ends at a `>`, which no file name can hold; two
                // characters follow it, kept as they are.
                let (name, marker) = match icon.stored.rsplit_once('>') {
                    Some((name, marker)) => (name.to_string(), Some(marker.to_string())),
                    None => (icon.stored.clone(), None),
                };
                let mut entry = user_entry(&user, &ICON_FIELDS, &key, path);
                entry.insert("position".into(), json!(position));
                entry.insert("name".into(), json!(name));
                entry.insert("marker".into(), json!(marker));
                entry.insert("column".into(), json!(icon.place.map(|place| place.0)));
                entry.insert("row".into(), json!(icon.place.map(|place| place.1)));
                entry.insert("stored_text".into(), json!(icon.stored));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

const TASKFLOW_FIELDS: [&str; 12] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "record",
    "position",
    "path",
    "executable",
    "window_title",
    "written",
    "key_path",
    "error",
];

/// One activity of the taskflow value, as RECmd's plugin reads it.
struct Activity {
    path: String,
    executable: String,
    window_title: String,
}

/// The time the value was written and its activities, and where the data
/// stopped fitting, why.
fn activities(data: &[u8]) -> (Option<i64>, Vec<Activity>, Option<String>) {
    let written = u64_at(data, 4).and_then(filetime);
    let mut found = Vec::new();
    let mut at = 4 + 8 + 0x0d;
    let text = |at: &mut usize, units: usize| -> Option<String> {
        let bytes = data.get(*at..*at + units * 2)?;
        *at += units * 2;
        Some(utf16(bytes))
    };
    let read_one = |at: &mut usize| -> Option<Activity> {
        *at += 2;
        let size = *data.get(*at)? as usize;
        *at += 1;
        let path = text(at, size)?;
        *at += 5;
        if *data.get(*at)? != 0xd2 {
            *at += 1;
        }
        *at += 2;
        let size = *data.get(*at)? as usize;
        *at += 1;
        let executable = text(at, size)?;
        let mut window_title = String::new();
        if u16_at(data, *at)? != 0x32c6 {
            *at += 2;
            let size = *data.get(*at)? as usize;
            *at += 1;
            if *data.get(*at)? == 0x01 {
                *at += 1;
            }
            window_title = text(at, size)?.trim().to_string();
        }
        *at += 0x1a;
        Some(Activity {
            path,
            executable,
            window_title,
        })
    };
    while at < data.len() {
        if at + 1 == data.len() {
            break;
        }
        let start = at;
        match read_one(&mut at) {
            Some(activity) => found.push(activity),
            None => {
                return (
                    written,
                    found,
                    Some(format!(
                        "the activity at byte {start} runs past the end of the value"
                    )),
                )
            }
        }
    }
    (written, found, None)
}

impl Parser for TaskflowActivities {
    fn artifact_id(&self) -> &'static str {
        "taskflow_activities"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &TASKFLOW_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let path = r"Software\Microsoft\Windows\CurrentVersion\CloudStore\Store\Cache\DefaultAccount\$$windows.data.taskflow.shellactivities\Current";
        for user in user_hives(sources)? {
            let Some(key) = user.hive.open(path).map_err(|e| user.malformed(e))? else {
                continue;
            };
            let values = key.values().map_err(|e| user.malformed(e))?;
            let Some(data) = values
                .iter()
                .find(|value| value.name.eq_ignore_ascii_case("Data"))
            else {
                continue;
            };
            let (written, found, error) = activities(&data.data);
            // The value itself, with when it was written.
            let mut entry = user.entry(&TASKFLOW_FIELDS);
            entry.insert("record".into(), json!("value"));
            entry.insert("position".into(), json!(0));
            entry.insert("written".into(), json!(written));
            entry.insert("key_path".into(), json!(path));
            entries.push(Value::Object(entry));
            for (index, activity) in found.into_iter().enumerate() {
                let mut entry = user.entry(&TASKFLOW_FIELDS);
                entry.insert("record".into(), json!("activity"));
                entry.insert("position".into(), json!(index + 1));
                entry.insert("path".into(), json!(activity.path));
                entry.insert("executable".into(), json!(activity.executable));
                entry.insert(
                    "window_title".into(),
                    json!((!activity.window_title.is_empty()).then_some(activity.window_title)),
                );
                entry.insert("written".into(), json!(written));
                entry.insert("key_path".into(), json!(path));
                entries.push(Value::Object(entry));
            }
            if let Some(error) = error {
                let mut entry = user.entry(&TASKFLOW_FIELDS);
                entry.insert("record".into(), json!("error"));
                entry.insert("written".into(), json!(written));
                entry.insert("key_path".into(), json!(path));
                entry.insert("error".into(), json!(error));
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
    use crate::shellitem::build::entry;

    const T: u64 = 133_537_248_000_000_000;
    const T_MS: i64 = 1_709_251_200_000;
    const NTUSER: &str = r"C:\Users\analyst\NTUSER.DAT";
    const SOFTWARE: &str = r"C:\Windows\System32\config\SOFTWARE";

    /// The keys of `path` above `leaf`, each recorded as its child's
    /// parent, as a real hive has them.
    fn chain(b: &mut Builder, path: &str, leaf: u32) -> u32 {
        let mut child = leaf;
        for name in path.rsplit('\\') {
            let parent = b.key(name, T, &[], &[child]);
            b.adopt(child, parent);
            child = parent;
        }
        child
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn hive_at(path: &str, build: impl FnOnce(&mut Builder) -> Vec<u32>) -> SourceFile {
        let mut b = Builder::new();
        let children = build(&mut b);
        let root = b.key("ROOT", T, &[], &children);
        for child in children {
            b.adopt(child, root);
        }
        SourceFile::from_bytes(path, b.finish(root, 1, 1))
    }

    #[test]
    fn each_count_of_feature_usage_is_an_entry() {
        let user = hive_at(NTUSER, |b| {
            let counts = [
                b.value(r"C:\Tools\psexec.exe", Data::Dword(3)),
                b.value("Microsoft.Windows.Explorer", Data::Dword(41)),
            ];
            let switched = b.key("AppSwitched", T, &counts, &[]);
            let launch = [b.value(r"C:\Tools\psexec.exe", Data::Dword(2))];
            let launch = b.key("AppLaunch", T, &launch, &[]);
            let usage = b.key("FeatureUsage", T, &[], &[switched, launch]);
            vec![chain(b, EXPLORER, usage)]
        });
        let entries = FeatureUsage.parse(&[user]).unwrap();
        crate::assert_declared_fields("feature_usage", &USAGE_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let first = entries
            .iter()
            .find(|e| e["group"] == "AppSwitched" && e["name"] == r"C:\Tools\psexec.exe")
            .unwrap();
        assert_eq!(first["count"], 3);
        assert_eq!(first["value"], Value::Null);
        assert_eq!(first["user"], "analyst");
        assert_eq!(first["key_last_write"], T_MS);
        assert!(entries
            .iter()
            .any(|e| e["group"] == "AppLaunch" && e["count"] == 2));
    }

    #[test]
    fn jumplist_data_gives_when_each_program_last_ran() {
        let user = hive_at(NTUSER, |b| {
            let values = [
                b.value("Microsoft.Windows.Explorer", Data::Qword(T)),
                b.value("short", Data::Raw(3, vec![1, 2, 3])),
            ];
            let key = b.key("JumplistData", T, &values, &[]);
            vec![chain(
                b,
                r"Software\Microsoft\Windows\CurrentVersion\Search",
                key,
            )]
        });
        let entries = JumplistData.parse(&[user]).unwrap();
        crate::assert_declared_fields("jumplist_data", &JUMPLIST_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["app_id"], "Microsoft.Windows.Explorer");
        assert_eq!(entries[0]["last_executed"], T_MS);
        assert_eq!(entries[1]["last_executed"], Value::Null);
    }

    /// An extension block holding text, as Windows writes 0xbeef001d and
    /// 0xbeef001e.
    fn text_block(signature: u32, text: &str) -> Vec<u8> {
        let body = wide(text);
        let size = 10 + body.len() + 2;
        let mut block = Vec::new();
        block.extend((size as u16).to_le_bytes());
        block.extend(0u16.to_le_bytes());
        block.extend(signature.to_le_bytes());
        block.extend(0u16.to_le_bytes());
        block.extend(body);
        block.extend(0u16.to_le_bytes());
        block
    }

    #[test]
    fn each_pin_on_the_taskbar_is_an_entry_with_its_program() {
        let mut item = entry(false, "FILEEX~1.LNK", "File Explorer.lnk", 1_000, 7);
        // The two blocks go after the item's own, before the two bytes that
        // end it.
        let end = item.split_off(item.len() - 2);
        item.extend(text_block(0xbeef_001d, "Microsoft.Windows.Explorer"));
        item.extend(text_block(0xbeef_001e, "TaskbarPin"));
        item.extend(end);
        let size = item.len() as u16;
        item[..2].copy_from_slice(&size.to_le_bytes());
        let mut pin = Vec::new();
        pin.extend(((4 + item.len() + 2) as u32).to_le_bytes());
        pin.extend(&item);
        pin.extend(0u16.to_le_bytes());
        let mut favorites = vec![0x00];
        favorites.extend(&pin);
        favorites.extend([0xff; 5]);
        let user = hive_at(NTUSER, |b| {
            let values = [b.value("Favorites", Data::Raw(3, favorites))];
            let key = b.key("Taskband", T, &values, &[]);
            vec![chain(b, EXPLORER, key)]
        });
        let entries = TaskbarPins.parse(&[user]).unwrap();
        crate::assert_declared_fields("taskbar_pins", &PIN_FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let pin = &entries[0];
        assert_eq!(pin["position"], 0);
        assert_eq!(pin["name"], "File Explorer.lnk");
        assert_eq!(pin["executable"], "Microsoft.Windows.Explorer");
        assert_eq!(pin["pin_type"], "TaskbarPin");
        assert_eq!(pin["error"], Value::Null);
    }

    /// An item as Windows 11 writes an app's: a property store for
    /// System.AppUserModel holding the app's identifier.
    fn app_item(app_id: &str) -> Vec<u8> {
        let text: Vec<u8> = wide(app_id);
        let mut property = Vec::new();
        let size = 4 + 4 + 1 + 4 + 4 + text.len();
        property.extend((size as u32).to_le_bytes());
        property.extend(5u32.to_le_bytes());
        property.push(0);
        property.extend(0x1fu32.to_le_bytes());
        property.extend(((text.len() / 2) as u32).to_le_bytes());
        property.extend(text);
        let mut store = b"1SPS".to_vec();
        store.extend(APP_MODEL_STORE);
        store.extend(property);
        store.extend(0u32.to_le_bytes());
        let mut item = vec![0, 0, 0x00, 0x00];
        item.extend((store.len() as u32 + 4).to_le_bytes());
        item.extend(store);
        let size = item.len() as u16;
        item[..2].copy_from_slice(&size.to_le_bytes());
        item
    }

    /// A pin as `FavoritesVersion` 3 lays it out.
    fn pin_v3(items: &[Vec<u8>]) -> Vec<u8> {
        let mut list: Vec<u8> = items.concat();
        list.extend(0u16.to_le_bytes());
        let mut pin = vec![0];
        pin.extend((list.len() as u32).to_le_bytes());
        pin.extend(list);
        pin
    }

    fn taskband(favorites: Vec<u8>) -> SourceFile {
        hive_at(NTUSER, |b| {
            let values = [
                b.value("Favorites", Data::Raw(3, favorites)),
                b.value("FavoritesVersion", Data::Dword(3)),
            ];
            let key = b.key("Taskband", T, &values, &[]);
            vec![chain(b, EXPLORER, key)]
        })
    }

    #[test]
    fn windows_11_pins_are_read_whole_apps_and_shortcuts() {
        // The Applications folder, by its identifier.
        let apps = crate::shellitem::build::root([
            0x9B, 0xD4, 0x34, 0x42, 0x45, 0x02, 0xF3, 0x4D, 0xB7, 0x80, 0x38, 0x93, 0x94, 0x34,
            0x56, 0xE1,
        ]);
        let mut favorites = pin_v3(&[apps, app_item("Contoso.Notes_8wekyb3d8bbwe!App")]);
        favorites.extend(pin_v3(&[entry(
            false,
            "TERMIN~1.LNK",
            "Terminal.lnk",
            900,
            9,
        )]));
        favorites.push(0xff);
        let entries = TaskbarPins.parse(&[taskband(favorites)]).unwrap();
        crate::assert_declared_fields("taskbar_pins", &PIN_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let app = &entries[0];
        assert_eq!(app["kind"], "app");
        assert_eq!(app["name"], "Contoso.Notes_8wekyb3d8bbwe!App");
        assert_eq!(app["app_id"], "Contoso.Notes_8wekyb3d8bbwe!App");
        assert_eq!(app["path"], Value::Null);
        assert_eq!(app["layout_version"], 3);
        let shortcut = &entries[1];
        assert_eq!(shortcut["position"], 1);
        assert_eq!(shortcut["kind"], "shortcut");
        assert_eq!(shortcut["name"], "Terminal.lnk");
        assert_eq!(shortcut["error"], Value::Null);
    }

    #[test]
    fn bytes_left_after_windows_11_pins_are_reported() {
        let mut favorites = pin_v3(&[entry(false, "TERMIN~1.LNK", "Terminal.lnk", 900, 9)]);
        favorites.extend([0x07, 0x01]);
        let entries = TaskbarPins.parse(&[taskband(favorites)]).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["name"], "Terminal.lnk");
        assert!(entries[1]["error"]
            .as_str()
            .unwrap()
            .contains("not the start of a pin"));
        // And a value with no end marker.
        let favorites = pin_v3(&[entry(false, "TERMIN~1.LNK", "Terminal.lnk", 900, 9)]);
        let entries = TaskbarPins.parse(&[taskband(favorites)]).unwrap();
        assert!(entries[1]["error"]
            .as_str()
            .unwrap()
            .contains("without its end marker"));
    }

    #[test]
    fn a_pin_past_the_end_of_the_value_is_reported() {
        let mut favorites = vec![0x00];
        favorites.extend(1_000u32.to_le_bytes());
        favorites.extend([0; 8]);
        let user = hive_at(NTUSER, |b| {
            let values = [b.value("Favorites", Data::Raw(3, favorites))];
            let key = b.key("Taskband", T, &values, &[]);
            vec![chain(b, EXPLORER, key)]
        });
        let entries = TaskbarPins.parse(&[user]).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("past the value's end"));
    }

    #[test]
    fn app_paths_come_from_the_machine_and_each_user() {
        let soft = hive_at(SOFTWARE, |b| {
            let values = [
                b.value("", Data::Text(r"C:\Windows\Temp\x.exe")),
                b.value("Path", Data::Text(r"C:\Windows\Temp")),
                b.value("UseUrl", Data::Dword(1)),
            ];
            let program = b.key("notepad.exe", T, &values, &[]);
            // The key the program had before an update: deleted, with
            // where it pointed then.
            let before = [b.value("", Data::Text(r"C:\Old\notepad.exe"))];
            let before = b.key("notepad.exe", T - 864_000_000_000, &before, &[]);
            // And a stale copy of the key still there, unchanged.
            let stale = [b.value("", Data::Text(r"C:\Windows\Temp\x.exe"))];
            let stale = b.key("notepad.exe", T, &stale, &[]);
            let list = b.key("App Paths", T, &[], &[program]);
            for deleted in [before, stale] {
                b.adopt(deleted, list);
                b.free(deleted);
            }
            vec![chain(b, r"Microsoft\Windows\CurrentVersion", list)]
        });
        let user = hive_at(NTUSER, |b| {
            let values = [b.value("", Data::Text(r"C:\Users\analyst\tool.exe"))];
            let program = b.key("tool.exe", T, &values, &[]);
            let list = b.key("App Paths", T, &[], &[program]);
            vec![chain(b, r"Software\Microsoft\Windows\CurrentVersion", list)]
        });
        let entries = AppPaths.parse(&[soft, user]).unwrap();
        crate::assert_declared_fields("app_paths", &APP_PATH_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let machine = &entries[0];
        assert_eq!(machine["hive"], "SOFTWARE");
        assert_eq!(machine["program"], "notepad.exe");
        assert_eq!(machine["file"], r"C:\Windows\Temp\x.exe");
        assert_eq!(machine["folder"], r"C:\Windows\Temp");
        assert_eq!(machine["other_values"], "UseUrl=1");
        assert_eq!(machine["wow64"], false);
        assert_eq!(machine["deleted"], false);
        let before = &entries[1];
        assert_eq!(before["deleted"], true);
        assert_eq!(before["program"], "notepad.exe");
        assert_eq!(before["file"], r"C:\Old\notepad.exe");
        assert_eq!(before["key_last_write"], T_MS - 86_400_000);
        assert_eq!(entries[2]["hive"], "NTUSER");
        assert_eq!(entries[2]["user"], "analyst");
        assert_eq!(entries[2]["folder"], Value::Null);
    }

    #[test]
    fn lznt1_puts_back_literals_and_back_references() {
        // "abc", then a reference three back for nine bytes: 0x2006 is a
        // distance of 3 (2 + 1) in the top four bits and a length of 9
        // (6 + 3) in the twelve below.
        let compressed = [0x05, 0xb0, 0x08, b'a', b'b', b'c', 0x06, 0x20, 0x00, 0x00];
        assert_eq!(lznt1(&compressed).unwrap(), b"abcabcabcabc");
        // A chunk stored as it is.
        let stored = [0x02, 0x30, b'x', b'y', b'z'];
        assert_eq!(lznt1(&stored).unwrap(), b"xyz");
        // A reference before anything was written.
        assert!(lznt1(&[0x02, 0xb0, 0x01, 0x00, 0x00]).is_err());
    }

    /// Text compressed as LZNT1 chunks that hold it as it is.
    fn stored(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in data.chunks(4096) {
            out.extend((0x3000u16 | (chunk.len() as u16 - 1)).to_le_bytes());
            out.extend(chunk);
        }
        out
    }

    #[test]
    fn compatibility_lists_say_which_programs_ran() {
        let mut text: Vec<u8> = wide("header");
        text.extend(wide(r"\DEVICE\HARDDISKVOLUME3\TOOLS\PSEXEC.EXE"));
        text.extend(wide(r"\DEVICE\HARDDISKVOLUME3\WINDOWS\NOTEPAD.EXE"));
        text.extend(wide("x"));
        let body = stored(&text);
        let mut cit = Vec::new();
        cit.extend((body.len() as u32).to_le_bytes());
        cit.extend((text.len() as u32).to_le_bytes());
        cit.extend(body);
        let soft = hive_at(SOFTWARE, |b| {
            let layer = [b.value(r"C:\Tools\old.exe", Data::Text("~ RUNASADMIN"))];
            let layers = b.key("Layers", T, &layer, &[]);
            let system = [b.value("abc123", Data::Raw(3, cit))];
            let system = b.key("System", T, &system, &[]);
            let cit = b.key("CIT", T, &[], &[system]);
            let flags = b.key("AppCompatFlags", T, &[], &[layers, cit]);
            vec![chain(b, r"Microsoft\Windows NT\CurrentVersion", flags)]
        });
        let user = hive_at(NTUSER, |b| {
            let store = [b.value(
                r"C:\Users\analyst\Downloads\setup.exe",
                Data::Raw(3, vec![0; 8]),
            )];
            let store = b.key("Store", T, &store, &[]);
            let assistant = b.key("Compatibility Assistant", T, &[], &[store]);
            let flags = b.key("AppCompatFlags", T, &[], &[assistant]);
            vec![chain(
                b,
                r"Software\Microsoft\Windows NT\CurrentVersion",
                flags,
            )]
        });
        let entries = AppCompatFlags.parse(&[soft, user]).unwrap();
        crate::assert_declared_fields("app_compat_flags", &COMPAT_FIELDS, &entries);
        let of = |record: &str| -> Vec<&Value> {
            entries.iter().filter(|e| e["record"] == record).collect()
        };
        let layer = of("layer");
        assert_eq!(layer.len(), 1);
        assert_eq!(layer[0]["program"], r"C:\Tools\old.exe");
        assert_eq!(layer[0]["value"], "~ RUNASADMIN");
        let cit = of("cit");
        assert_eq!(cit.len(), 2);
        assert_eq!(
            cit[0]["program"],
            r"\DEVICE\HARDDISKVOLUME3\TOOLS\PSEXEC.EXE"
        );
        assert_eq!(cit[0]["value_name"], "abc123");
        assert_eq!(cit[0]["error"], Value::Null);
        let assistant = of("compatibility_assistant");
        assert_eq!(assistant.len(), 1);
        assert_eq!(
            assistant[0]["program"],
            r"C:\Users\analyst\Downloads\setup.exe"
        );
        assert_eq!(assistant[0]["list"], "Store");
        assert_eq!(assistant[0]["user"], "analyst");
    }

    #[test]
    fn programs_radar_saw_leak_memory_are_entries() {
        let soft = hive_at(SOFTWARE, |b| {
            let detected = [b.value("LastDetectionTime", Data::Qword(T))];
            let leaky = b.key("leaky.exe", T, &detected, &[]);
            let diagnosed = b.key("DiagnosedApplications", T, &[], &[leaky]);
            let told = b.key("other.exe", T, &[], &[]);
            let reflection = b.key("ReflectionApplications", T, &[], &[told]);
            let heap = b.key("HeapLeakDetection", T, &[], &[diagnosed, reflection]);
            vec![chain(b, r"Microsoft\RADAR", heap)]
        });
        let entries = RadarHeapLeaks.parse(&[soft]).unwrap();
        crate::assert_declared_fields("radar_heap_leaks", &RADAR_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["record"], "diagnosed");
        assert_eq!(entries[0]["list"], "DiagnosedApplications");
        assert_eq!(entries[0]["program"], "leaky.exe");
        assert_eq!(entries[0]["last_detection"], T_MS);
        assert_eq!(entries[1]["record"], "reflection");
        assert_eq!(entries[1]["last_detection"], Value::Null);
    }

    #[test]
    fn each_extension_says_what_opens_it() {
        let user = hive_at(NTUSER, |b| {
            let list = [
                b.value("a", Data::Text("notepad.exe")),
                b.value("b", Data::Text("code.exe")),
                b.value("MRUList", Data::Text("ba")),
            ];
            let list = b.key("OpenWithList", T, &list, &[]);
            let ids = [b.value("txtfile", Data::Raw(0, vec![]))];
            let ids = b.key("OpenWithProgids", T, &ids, &[]);
            let choice = [b.value("ProgId", Data::Text("Applications\\code.exe"))];
            let choice = b.key("UserChoice", T, &choice, &[]);
            let txt = b.key(".txt", T, &[], &[list, ids, choice]);
            let own = [b.value("Progid", Data::Text("Applications\\viewer.exe"))];
            let old = b.key(".old", T, &own, &[]);
            let exts = b.key("FileExts", T, &[], &[txt, old]);
            vec![chain(b, EXPLORER, exts)]
        });
        let entries = FileExtensions.parse(&[user]).unwrap();
        crate::assert_declared_fields("file_extensions", &EXT_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let txt = &entries[0];
        assert_eq!(txt["extension"], ".txt");
        assert_eq!(txt["open_with"], "code.exe; notepad.exe");
        assert_eq!(txt["open_with_progids"], "txtfile");
        assert_eq!(txt["user_choice"], r"Applications\code.exe");
        assert_eq!(txt["user_choice_set"], T_MS);
        assert_eq!(txt["progid"], Value::Null);
        assert_eq!(entries[1]["extension"], ".old");
        assert_eq!(entries[1]["progid"], r"Applications\viewer.exe");
        assert_eq!(entries[1]["open_with"], Value::Null);
    }

    #[test]
    fn each_icon_on_the_desktop_is_an_entry() {
        let mut layouts = vec![0u8; 0x18];
        layouts.extend(2u16.to_le_bytes());
        layouts.extend([0; 6]);
        for name in ["::{645FF040-5081-101B-9F08-00AA002F954E}>  ", "cases>\\ "] {
            let text = wide(name);
            layouts.extend(((text.len() / 2) as u16).to_le_bytes());
            layouts.extend([0; 6]);
            layouts.extend(text);
        }
        // The table of places: the count, four bytes, then column, row and
        // the name's number for each, not in the names' order.
        layouts.extend([2, 0, 1, 0, 0, 0, 0, 0]);
        layouts.extend(2u32.to_le_bytes());
        layouts.extend([0; 4]);
        for (column, row, name) in [(3.0f32, 5.0f32, 1u16), (0.0, 0.0, 0)] {
            layouts.extend(column.to_le_bytes());
            layouts.extend(row.to_le_bytes());
            layouts.extend(name.to_le_bytes());
        }
        let user = hive_at(NTUSER, |b| {
            let values = [b.value("IconLayouts", Data::Raw(3, layouts))];
            let desktop = b.key("Desktop", T, &values, &[]);
            vec![chain(
                b,
                r"Software\Microsoft\Windows\Shell\Bags\1",
                desktop,
            )]
        });
        let entries = DesktopIcons.parse(&[user]).unwrap();
        crate::assert_declared_fields("desktop_icons", &ICON_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0]["name"],
            "::{645FF040-5081-101B-9F08-00AA002F954E}"
        );
        assert_eq!(entries[0]["marker"], "  ");
        assert_eq!(entries[0]["column"], 0);
        assert_eq!(entries[0]["row"], 0);
        assert_eq!(entries[1]["name"], "cases");
        assert_eq!(entries[1]["marker"], "\\ ");
        assert_eq!(entries[1]["stored_text"], "cases>\\ ");
        assert_eq!(entries[1]["position"], 1);
        assert_eq!(entries[1]["column"], 3);
        assert_eq!(entries[1]["row"], 5);
    }

    /// One activity laid out as the reference reads it.
    fn activity(path: &str, exe: &str, title: Option<&str>) -> Vec<u8> {
        let units =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let mut out = Vec::new();
        out.extend(0u16.to_le_bytes());
        out.push(path.encode_utf16().count() as u8);
        out.extend(units(path));
        out.extend([0; 5]);
        // The type of the next text, whose first byte the reader checks
        // for 0xd2.
        out.extend(0x00d2u16.to_le_bytes());
        out.push(exe.encode_utf16().count() as u8);
        out.extend(units(exe));
        match title {
            Some(title) => {
                out.extend(0u16.to_le_bytes());
                out.push(title.encode_utf16().count() as u8);
                out.extend(units(title));
            }
            // With no title, the marker is the first two of the 0x1a bytes
            // that follow.
            None => out.extend(0x32c6u16.to_le_bytes()),
        }
        out.extend(vec![0; if title.is_some() { 0x1a } else { 0x1a - 2 }]);
        out
    }

    #[test]
    fn taskflow_activities_are_read_as_the_reference_reads_them() {
        let mut data = vec![0; 4];
        data.extend(T.to_le_bytes());
        data.extend([0; 0x0d]);
        data.extend(activity(
            r"C:\cases\notes.txt",
            "notepad.exe",
            Some("notes.txt - Notepad"),
        ));
        data.extend(activity(r"C:\cases", "explorer.exe", None));
        let user = hive_at(NTUSER, |b| {
            let values = [b.value("Data", Data::Raw(3, data))];
            let current = b.key("Current", T, &values, &[]);
            vec![chain(
                b,
                r"Software\Microsoft\Windows\CurrentVersion\CloudStore\Store\Cache\DefaultAccount\$$windows.data.taskflow.shellactivities",
                current,
            )]
        });
        let entries = TaskflowActivities.parse(&[user]).unwrap();
        crate::assert_declared_fields("taskflow_activities", &TASKFLOW_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["record"], "value");
        assert_eq!(entries[0]["written"], T_MS);
        assert_eq!(entries[1]["path"], r"C:\cases\notes.txt");
        assert_eq!(entries[1]["executable"], "notepad.exe");
        assert_eq!(entries[1]["window_title"], "notes.txt - Notepad");
        assert_eq!(entries[1]["position"], 1);
        assert_eq!(entries[2]["executable"], "explorer.exe");
        assert_eq!(entries[2]["window_title"], Value::Null);
        assert_eq!(entries[2]["error"], Value::Null);
    }

    #[test]
    fn a_taskflow_value_cut_short_is_reported_not_guessed() {
        let mut data = vec![0; 4];
        data.extend(T.to_le_bytes());
        data.extend([0; 0x0d]);
        let mut one = activity(r"C:\cases\notes.txt", "notepad.exe", None);
        one.truncate(20);
        data.extend(one);
        let user = hive_at(NTUSER, |b| {
            let values = [b.value("Data", Data::Raw(3, data))];
            let current = b.key("Current", T, &values, &[]);
            vec![chain(
                b,
                r"Software\Microsoft\Windows\CurrentVersion\CloudStore\Store\Cache\DefaultAccount\$$windows.data.taskflow.shellactivities",
                current,
            )]
        });
        let entries = TaskflowActivities.parse(&[user]).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1]["record"], "error");
        assert!(entries[1]["error"]
            .as_str()
            .unwrap()
            .contains("past the end"));
    }
}
