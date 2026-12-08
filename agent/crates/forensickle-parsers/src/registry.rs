//! The registry, whole (`registry_system`, `registry_user`).
//!
//! Other artifacts read the keys they know and say what those mean. These
//! two set out everything a hive holds, key by key and value by value, for
//! the questions nobody wrote an artifact for: any key can be looked for,
//! and every key says when it was last written.
//!
//! `registry_system` is the machine's hives (SYSTEM, SOFTWARE, SAM,
//! SECURITY and DEFAULT, the hive of the system's own account), and
//! `registry_user` each account's (NTUSER.DAT and UsrClass.dat). A hive
//! caught mid-write is read with its transaction logs.
//!
//! An entry is one value. A key with no values has an entry of its own, so
//! that every key is there with the time it was last written.
//!
//!   source             the hive, by its path on the endpoint
//!   hive               its name: `SYSTEM`, `NTUSER.DAT`
//!   hive_state         `clean`, `logs_replayed` or `logs_missing`
//!   user, user_sid     whose hive it is, for an account's
//!   key_path           the key, from the top of the hive
//!   key_last_write     when the key was last written, UTC epoch ms
//!   subkeys            how many keys are under it
//!   name               the value's name; empty for a key's default value
//!                      and absent for a key with no values
//!   value_type         `REG_SZ` and so on. A device's properties are kept
//!                      with types of their own, named `DEVPROP_STRING`
//!                      and so on
//!   value_type_raw     the type as the hive has it, a number. Windows
//!                      sets the upper half for its own purposes: all of
//!                      it for a device's property, and a marker beside an
//!                      ordinary type in the store of driver packages
//!   value              text as it is, a list joined by spaces, a number in
//!                      decimal, a time in UTC, anything else as hex
//!   value_size         the size of the value's data in bytes, all of it
//!   value_truncated    true where the data is larger than 4 KiB: `value`
//!                      is then its first 4 KiB, and all of it is in the
//!                      hive, which is kept with the collection
//!   value_sha256       for such a value, the SHA-256 of all its data
//!   deleted            true for a key found in space the hive no longer
//!                      uses, and for a value taken off a key whose record
//!                      is still there. What is read through either is from
//!                      space that may have been written over: a lead, to
//!                      be checked
//!   key_deleted        true where it is the key that was deleted, and not
//!                      only a value of a key that is still there
//!   error              what could not be read of the key
//!
//! A deleted key is given under the key it was under where that can still
//! be followed to the top of the hive, and by its own name where it cannot.
//!
//! Most data is a number or a line of text. A few values are megabytes of
//! a program's own records (the cache `shimcache` reads is one), and would
//! be megabytes of hex in an entry nobody can read; those are cut to their
//! first 4 KiB, with their size and hash, and are whole in the kept hive.

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::hive_state;
use crate::hive::{self, Hive, Key};
use crate::run_keys::{shown, type_name};
use crate::{ParseError, Parser, SourceFile};

/// How much of a value's data an entry gives.
const SHOWN: usize = 4096;

const FIELDS: [&str; 18] = [
    "source",
    "hive",
    "hive_state",
    "user",
    "user_sid",
    "key_path",
    "key_last_write",
    "subkeys",
    "name",
    "value_type",
    "value_type_raw",
    "value",
    "value_size",
    "value_truncated",
    "value_sha256",
    "deleted",
    "key_deleted",
    "error",
];

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A value's type by name, and its data as text.
///
/// The upper half of the type is not always zero. For a device's property
/// it is all ones, and the lower half is one of the property types, which
/// are not the registry's: a string is 18 there, and 18 is nothing among
/// the registry's types. Elsewhere (the store of driver packages) Windows
/// sets a marker in the upper half beside an ordinary type, and the data
/// is of that type.
fn read(value: &hive::Value) -> (String, String) {
    let (upper, lower) = (value.kind >> 16, value.kind & 0xFFFF);
    if upper == 0 {
        return (type_name(value.kind), shown(value).0);
    }
    if upper != 0xFFFF {
        let plain = hive::Value {
            name: String::new(),
            kind: lower,
            data: value.data.clone(),
            slack: Vec::new(),
        };
        return (type_name(lower), shown(&plain).0);
    }
    let data = &value.data[..];
    let number = |width: usize| -> Option<u64> {
        (data.len() == width).then(|| {
            let mut whole = [0u8; 8];
            whole[..width].copy_from_slice(data);
            u64::from_le_bytes(whole)
        })
    };
    let said = |number: Option<u64>| number.map_or_else(|| hex(data), |n| n.to_string());
    let (name, text) = match lower {
        0x00 => ("DEVPROP_EMPTY", hex(data)),
        0x01 => ("DEVPROP_NULL", hex(data)),
        0x02 => ("DEVPROP_SBYTE", said(number(1).map(|n| n as i8 as i64 as u64))),
        0x03 => ("DEVPROP_BYTE", said(number(1))),
        0x04 => ("DEVPROP_INT16", match number(2) {
            Some(n) => (n as i16).to_string(),
            None => hex(data),
        }),
        0x05 => ("DEVPROP_UINT16", said(number(2))),
        0x06 => ("DEVPROP_INT32", match number(4) {
            Some(n) => (n as i32).to_string(),
            None => hex(data),
        }),
        0x07 => ("DEVPROP_UINT32", said(number(4))),
        0x08 => ("DEVPROP_INT64", match number(8) {
            Some(n) => (n as i64).to_string(),
            None => hex(data),
        }),
        0x09 => ("DEVPROP_UINT64", said(number(8))),
        0x0D => (
            "DEVPROP_GUID",
            match data {
                [a @ .., b0, b1, b2, b3, b4, b5, b6, b7] if a.len() == 8 => format!(
                    "{{{:08x}-{:04x}-{:04x}-{b0:02x}{b1:02x}-{b2:02x}{b3:02x}{b4:02x}{b5:02x}{b6:02x}{b7:02x}}}",
                    u32::from_le_bytes([a[0], a[1], a[2], a[3]]),
                    u16::from_le_bytes([a[4], a[5]]),
                    u16::from_le_bytes([a[6], a[7]]),
                ),
                _ => hex(data),
            },
        ),
        0x10 => (
            "DEVPROP_FILETIME",
            match number(8) {
                Some(ticks) if ticks != 0 => {
                    forensickle_core::time::utc_iso(hive::filetime_ms(ticks))
                }
                _ => hex(data),
            },
        ),
        0x11 => (
            "DEVPROP_BOOLEAN",
            match data {
                [0] => "false".to_string(),
                [_] => "true".to_string(),
                _ => hex(data),
            },
        ),
        0x12 | 0x14 | 0x19 => (
            match lower {
                0x12 => "DEVPROP_STRING",
                0x14 => "DEVPROP_SECURITY_DESCRIPTOR_STRING",
                _ => "DEVPROP_STRING_INDIRECT",
            },
            utf16(data).split('\0').next().unwrap_or_default().to_string(),
        ),
        0x2012 => (
            "DEVPROP_STRING_LIST",
            utf16(data)
                .split('\0')
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" "),
        ),
        0x13 => ("DEVPROP_SECURITY_DESCRIPTOR", hex(data)),
        0x17 => ("DEVPROP_ERROR", said(number(4))),
        0x18 => ("DEVPROP_NTSTATUS", said(number(4))),
        0x1003 => ("DEVPROP_BINARY", hex(data)),
        _ => return (format!("DEVPROP_0x{lower:04X}"), hex(data)),
    };
    (name.to_string(), text)
}

pub struct RegistrySystem;
pub struct RegistryUser;

/// Whose hive a file is, from where it is: the profile folder's name for
/// an account's, `SYSTEM` for the hive of the system's own account.
fn owner(path: &str) -> Option<String> {
    let path = path.replace('/', "\\");
    let parts: Vec<&str> = path.split('\\').collect();
    let file = parts.last()?.to_ascii_lowercase();
    let up = |levels: usize| {
        parts
            .len()
            .checked_sub(levels + 1)
            .map(|at| parts[at].to_string())
            .filter(|name| !name.is_empty())
    };
    match file.as_str() {
        "ntuser.dat" => up(1),
        // <profile>\AppData\Local\Microsoft\Windows\UsrClass.dat
        "usrclass.dat" => up(5),
        "default"
            if path
                .to_ascii_lowercase()
                .ends_with(r"\system32\config\default") =>
        {
            Some("SYSTEM".to_string())
        }
        _ => None,
    }
}

/// What every entry from one hive says of the hive.
struct Of<'a> {
    source: &'a str,
    hive: &'a str,
    state: &'static str,
    user: Option<String>,
    user_sid: Option<String>,
}

/// What was read, for a report that cannot show every entry.
#[derive(Default)]
struct Counts {
    hives: u64,
    keys: u64,
    values: u64,
    deleted_keys: u64,
    deleted_values: u64,
}

type Sink<'a> = dyn FnMut(Value) -> Result<(), ParseError> + 'a;

impl Of<'_> {
    /// One entry: a key, and one of its values if it has any.
    fn entry(
        &self,
        key_path: &str,
        key: &Key,
        value: Option<&hive::Value>,
        deleted: bool,
        key_deleted: bool,
        error: Option<&str>,
    ) -> Value {
        let (name, kind, text, size, truncated, sha256) = match value {
            None => (None, None, None, None, None, None),
            Some(value) => {
                let whole = value.data.len();
                let (text, sha256) = if whole > SHOWN {
                    let head = hive::Value {
                        name: String::new(),
                        kind: value.kind,
                        data: value.data[..SHOWN].to_vec(),
                        slack: Vec::new(),
                    };
                    let sha256 = forensickle_core::hash::hash_reader(&value.data[..])
                        .ok()
                        .map(|(sha256, _)| sha256);
                    (read(&head), sha256)
                } else {
                    (read(value), None)
                };
                let (kind, text) = text;
                (
                    Some(value.name.as_str()),
                    Some(kind),
                    Some(text),
                    Some(whole),
                    Some(whole > SHOWN),
                    sha256,
                )
            }
        };
        let written = key.last_write();
        json!({
            "source": self.source,
            "hive": self.hive,
            "hive_state": self.state,
            "user": self.user,
            "user_sid": self.user_sid,
            "key_path": key_path,
            "key_last_write": written,
            "subkeys": key.subkey_count(),
            "name": name,
            "value_type": kind,
            "value_type_raw": value.map(|value| value.kind),
            "value": text,
            "value_size": size,
            "value_truncated": truncated,
            "value_sha256": sha256,
            "deleted": deleted,
            "key_deleted": key_deleted,
            "error": error,
        })
    }

    /// The entries of one key: one for each value, or one for the key.
    /// `deleted` is set for a key that is itself deleted.
    fn key(
        &self,
        key_path: &str,
        key: &Key,
        deleted: bool,
        counts: &mut Counts,
        sink: &mut Sink,
    ) -> Result<(), ParseError> {
        // A deleted key's values may have been written over: what can
        // still be read of them is read, and no more is said.
        let (values, error) = if deleted {
            (key.values_readable(), None)
        } else {
            match key.values() {
                Ok(values) => (values, None),
                Err(e) => (key.values_readable(), Some(format!("values: {e}"))),
            }
        };
        let removed = if deleted {
            Vec::new()
        } else {
            key.values_removed()
        };
        if deleted {
            counts.deleted_keys += 1;
        } else {
            counts.keys += 1;
        }
        if values.is_empty() && removed.is_empty() {
            return sink(self.entry(key_path, key, None, deleted, deleted, error.as_deref()));
        }
        for value in &values {
            if deleted {
                counts.deleted_values += 1;
            } else {
                counts.values += 1;
            }
            sink(self.entry(
                key_path,
                key,
                Some(value),
                deleted,
                deleted,
                error.as_deref(),
            ))?;
        }
        for value in &removed {
            counts.deleted_values += 1;
            sink(self.entry(key_path, key, Some(value), true, false, None))?;
        }
        Ok(())
    }

    /// Every key of the hive, from the top down, and then what is left of
    /// those that were deleted.
    fn hive(&self, hive: &Hive, counts: &mut Counts, sink: &mut Sink) -> Result<(), ParseError> {
        let root = hive
            .root()
            .map_err(|e| ParseError::Malformed(format!("{}: {e}", self.source)))?;
        // Kept as a list of what is still to be visited and not as calls
        // within calls: keys can be nested deeper than calls should be.
        let mut waiting: Vec<(String, Key)> = vec![(String::new(), root)];
        while let Some((path, key)) = waiting.pop() {
            self.key(&path, &key, false, counts, sink)?;
            match key.subkeys_and_damage() {
                Ok((subkeys, lost)) => {
                    // What could not be read of the key's subkeys is an
                    // entry of its own, and the rest are still visited.
                    if !lost.is_empty() {
                        let said: Vec<String> = lost.iter().map(ToString::to_string).collect();
                        let error = format!("subkeys: {}", said.join("; "));
                        sink(self.entry(&path, &key, None, false, false, Some(&error)))?;
                    }
                    // Last in is first out, so they are put in backwards
                    // and come out in the order the hive has them.
                    for subkey in subkeys.into_iter().rev() {
                        let name = subkey.name();
                        let under = if path.is_empty() {
                            name
                        } else {
                            format!(r"{path}\{name}")
                        };
                        waiting.push((under, subkey));
                    }
                }
                Err(e) => {
                    let error = format!("subkeys: {e}");
                    sink(self.entry(&path, &key, None, false, false, Some(&error)))?;
                }
            }
        }
        for found in hive.deleted_keys() {
            let name = found.key.name();
            let path = match found.parent.as_deref() {
                Some("") | None => name,
                Some(parent) => format!(r"{parent}\{name}"),
            };
            self.key(&path, &found.key, true, counts, sink)?;
        }
        Ok(())
    }
}

/// Reads every hive among the sources, one at a time, each with the logs
/// beside it. A hive that cannot be read is an entry that says so, and the
/// others are still read.
fn read_all(sources: &[SourceFile], sink: &mut Sink) -> Result<Value, ParseError> {
    let is_log = |path: &str| {
        let lower = path.to_ascii_lowercase();
        lower.ends_with(".log1") || lower.ends_with(".log2") || lower.ends_with(".log")
    };
    let bytes = |source: &SourceFile| -> Result<Vec<u8>, ParseError> {
        let io = |e| ParseError::Io {
            path: source.original_path.clone(),
            source: e,
        };
        let mut bytes = Vec::new();
        source
            .open()
            .map_err(io)?
            .read_to_end(&mut bytes)
            .map_err(io)?;
        Ok(bytes)
    };
    let mut counts = Counts::default();
    for source in sources.iter().filter(|s| !is_log(&s.original_path)) {
        let prefix = format!("{}.", source.original_path.to_ascii_lowercase());
        let mut logs = Vec::new();
        for log in sources.iter().filter(|s| {
            is_log(&s.original_path) && s.original_path.to_ascii_lowercase().starts_with(&prefix)
        }) {
            logs.push((log.original_path.clone(), bytes(log)?));
        }
        let name = source
            .original_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default();
        let user = owner(&source.original_path);
        let system = user.as_deref() == Some("SYSTEM") && source.user_sid.is_none();
        let mut of = Of {
            source: &source.original_path,
            hive: name,
            state: "clean",
            user_sid: source
                .user_sid
                .clone()
                .or_else(|| system.then(|| "S-1-5-18".to_string())),
            user,
        };
        match Hive::load(bytes(source)?, &logs) {
            Ok(hive) => {
                of.state = hive_state(&hive);
                counts.hives += 1;
                of.hive(&hive, &mut counts, sink)?;
            }
            Err(e) => {
                let mut entry = json!({});
                for field in FIELDS {
                    entry[field] = Value::Null;
                }
                entry["source"] = json!(of.source);
                entry["hive"] = json!(of.hive);
                entry["user"] = json!(of.user);
                entry["user_sid"] = json!(of.user_sid);
                entry["error"] = json!(e.to_string());
                sink(entry)?;
            }
        }
    }
    Ok(json!({
        "hives": counts.hives,
        "keys": counts.keys,
        "values": counts.values,
        "deleted_keys": counts.deleted_keys,
        "deleted_values": counts.deleted_values,
    }))
}

fn gather(sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
    let mut entries = Vec::new();
    read_all(sources, &mut |entry| {
        entries.push(entry);
        Ok(())
    })?;
    Ok(entries)
}

macro_rules! whole_registry {
    ($parser:ident, $id:literal) => {
        impl Parser for $parser {
            fn artifact_id(&self) -> &'static str {
                $id
            }

            fn platforms(&self) -> &'static [Platform] {
                &[Platform::Windows]
            }

            fn fields(&self) -> &'static [&'static str] {
                &FIELDS
            }

            fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
                gather(sources)
            }

            fn streamed(&self) -> bool {
                true
            }

            fn parse_each(
                &self,
                sources: &[SourceFile],
                sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
            ) -> Result<Value, ParseError> {
                read_all(sources, sink)
            }
        }
    };
}

whole_registry!(RegistrySystem, "registry_system");
whole_registry!(RegistryUser, "registry_user");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn hive() -> Vec<u8> {
        let mut b = Builder::new();
        let large = vec![0xABu8; SHOWN + 904];
        let run = [
            b.value("Updater", Data::Text(r"C:\Tools\update.exe /quiet")),
            b.value("Count", Data::Dword(7)),
        ];
        let gone = b.value("Staged", Data::Text(r"C:\ProgramData\stage.exe"));
        let run_key = b.key("Run", MARCH, &[run[0], run[1], gone], &[]);
        b.remove_last_value(run_key, gone);
        let blob = b.value("Cache", Data::Raw(3, large));
        let default = b.value("", Data::Text("the default"));
        // A device's properties, and a value from the store of drivers.
        let text: Vec<u8> = "USB Device\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let list: Vec<u8> = "one\0two\0\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let properties = [
            b.value("Text", Data::Raw(0xFFFF_0012, text.clone())),
            b.value("List", Data::Raw(0xFFFF_2012, list)),
            b.value(
                "Number",
                Data::Raw(0xFFFF_0007, 7u32.to_le_bytes().to_vec()),
            ),
            b.value("Flag", Data::Raw(0xFFFF_0011, vec![0xFF])),
            b.value("When", Data::Raw(0xFFFF_0010, MARCH.to_le_bytes().to_vec())),
            b.value(
                "Class",
                Data::Raw(
                    0xFFFF_000D,
                    vec![
                        0x6c, 0xe9, 0x36, 0x4d, 0x25, 0xe3, 0xce, 0x11, 0xbf, 0xc1, 0x08, 0x00,
                        0x2b, 0xe1, 0x03, 0x18,
                    ],
                ),
            ),
            b.value("Odd", Data::Raw(0xFFFF_0077, vec![1, 2])),
            b.value("Stored", Data::Raw(0x0002_0001, text)),
        ];
        let device = b.key("Properties", MARCH, &properties, &[]);
        let cache = b.key("AppCompatCache", MARCH, &[blob, default], &[]);
        let empty = b.key("Empty", MARCH, &[], &[]);
        let software = b.key("Software", MARCH, &[], &[run_key, empty]);
        let root = b.key("ROOT", MARCH, &[], &[software, cache, device]);
        b.finish(root, 1, 1)
    }

    #[test]
    fn every_key_and_every_value_of_a_hive_is_an_entry() {
        let path = r"C:\Users\jdoe\NTUSER.DAT";
        let mut source = SourceFile::from_bytes(path, hive());
        source.user_sid = Some("S-1-5-21-1-2-3-1001".into());
        let mut entries = Vec::new();
        let summary = RegistryUser
            .parse_each(&[source], &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap();
        crate::assert_declared_fields("registry_user", &FIELDS, &entries);

        let at = |key: &str, name: Option<&str>| {
            entries
                .iter()
                .find(|e| e["key_path"] == key && e["name"] == json!(name))
                .unwrap_or_else(|| panic!("{key} {name:?}"))
        };
        // The top of the hive and a key with nothing in it are entries
        // too, with when they were written and no value.
        let top = at("", None);
        assert_eq!(top["subkeys"], 3);
        assert_eq!(top["key_last_write"], MARCH_MS);
        assert_eq!(top["value_type"], Value::Null);
        assert_eq!(at(r"Software\Empty", None)["deleted"], false);
        // A key with values has an entry for each and none for itself.
        let updater = at(r"Software\Run", Some("Updater"));
        assert_eq!(updater["value"], r"C:\Tools\update.exe /quiet");
        assert_eq!(updater["value_type"], "REG_SZ");
        assert_eq!(updater["value_truncated"], false);
        assert_eq!(updater["value_sha256"], Value::Null);
        assert_eq!(updater["hive"], "NTUSER.DAT");
        assert_eq!(updater["hive_state"], "clean");
        assert_eq!(updater["user"], "jdoe");
        assert_eq!(updater["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(updater["source"], path);
        assert_eq!(at(r"Software\Run", Some("Count"))["value"], "7");
        assert!(!entries
            .iter()
            .any(|e| e["key_path"] == r"Software\Run" && e["name"].is_null()));
        // One that was taken off the key, its record still there.
        let staged = at(r"Software\Run", Some("Staged"));
        assert_eq!(staged["deleted"], true);
        assert_eq!(staged["key_deleted"], false);
        assert_eq!(staged["value"], r"C:\ProgramData\stage.exe");
        // A default value has the empty name.
        assert_eq!(at("AppCompatCache", Some(""))["value"], "the default");
        // A large value is cut, and says how large it is and what all of
        // it hashes to.
        let cache = at("AppCompatCache", Some("Cache"));
        assert_eq!(cache["value_size"], SHOWN + 904);
        assert_eq!(cache["value_truncated"], true);
        assert_eq!(cache["value"].as_str().unwrap().len(), SHOWN * 2);
        assert!(cache["value"].as_str().unwrap().starts_with("abab"));
        let whole = vec![0xABu8; SHOWN + 904];
        assert_eq!(
            cache["value_sha256"],
            forensickle_core::hash::hash_reader(&whole[..]).unwrap().0
        );
        assert_eq!(updater["value_type_raw"], 1);
        // A device's properties have types of their own, and are read as
        // what they are; a marked type is read as the type it marks.
        let property = |name: &str| {
            let entry = at("Properties", Some(name));
            (
                entry["value_type"].as_str().unwrap().to_string(),
                entry["value"].as_str().unwrap().to_string(),
            )
        };
        let pair = |kind: &str, value: &str| (kind.to_string(), value.to_string());
        assert_eq!(property("Text"), pair("DEVPROP_STRING", "USB Device"));
        assert_eq!(property("List"), pair("DEVPROP_STRING_LIST", "one two"));
        assert_eq!(property("Number"), pair("DEVPROP_UINT32", "7"));
        assert_eq!(property("Flag"), pair("DEVPROP_BOOLEAN", "true"));
        assert_eq!(
            property("When"),
            pair("DEVPROP_FILETIME", "2024-03-01T00:00:00.000Z")
        );
        assert_eq!(
            property("Class"),
            pair("DEVPROP_GUID", "{4d36e96c-e325-11ce-bfc1-08002be10318}")
        );
        assert_eq!(property("Odd"), pair("DEVPROP_0x0077", "0102"));
        assert_eq!(property("Stored"), pair("REG_SZ", "USB Device"));
        assert_eq!(
            at("Properties", Some("Text"))["value_type_raw"],
            0xFFFF_0012u32
        );
        assert_eq!(
            at("Properties", Some("Stored"))["value_type_raw"],
            0x0002_0001
        );
        // In the order the hive has them, from the top down.
        let keys: Vec<&str> = entries
            .iter()
            .map(|e| e["key_path"].as_str().unwrap())
            .collect();
        let mut seen = keys.clone();
        seen.dedup();
        assert_eq!(
            seen,
            [
                "",
                "Software",
                r"Software\Run",
                r"Software\Empty",
                "AppCompatCache",
                "Properties"
            ]
        );
        assert_eq!(summary["hives"], 1);
        assert_eq!(summary["keys"], 6);
        assert_eq!(summary["values"], 12);
        assert_eq!(summary["deleted_values"], 1);
        // Asked for all at once, the same entries come.
        let again = RegistryUser
            .parse(&[SourceFile::from_bytes(path, hive())])
            .unwrap();
        assert_eq!(again.len(), entries.len());
    }

    #[test]
    fn a_hive_is_named_for_whose_it_is_and_one_that_cannot_be_read_says_so() {
        assert_eq!(owner(r"C:\Users\jdoe\NTUSER.DAT").as_deref(), Some("jdoe"));
        assert_eq!(
            owner(r"C:\Users\jdoe\AppData\Local\Microsoft\Windows\UsrClass.dat").as_deref(),
            Some("jdoe")
        );
        assert_eq!(
            owner(r"C:\Windows\ServiceProfiles\LocalService\NTUSER.DAT").as_deref(),
            Some("LocalService")
        );
        assert_eq!(
            owner(r"C:\Windows\System32\config\DEFAULT").as_deref(),
            Some("SYSTEM")
        );
        assert_eq!(owner(r"C:\Windows\System32\config\SYSTEM"), None);

        // The machine's hives, one of them not a hive at all: it is an
        // entry with the reason, and the others are read. A log beside a
        // hive is read with it and is no hive of its own.
        let sources = [
            SourceFile::from_bytes(r"C:\Windows\System32\config\SAM", b"not a hive".to_vec()),
            SourceFile::from_bytes(r"C:\Windows\System32\config\DEFAULT", hive()),
            SourceFile::from_bytes(r"C:\Windows\System32\config\DEFAULT.LOG1", Vec::new()),
        ];
        let entries = RegistrySystem.parse(&sources).unwrap();
        crate::assert_declared_fields("registry_system", &FIELDS, &entries);
        assert_eq!(entries[0]["hive"], "SAM");
        assert!(entries[0]["error"].is_string());
        assert_eq!(entries[0]["key_path"], Value::Null);
        assert!(entries[1..].iter().all(|e| e["hive"] == "DEFAULT"));
        assert_eq!(entries[1]["user"], "SYSTEM");
        assert_eq!(entries[1]["user_sid"], "S-1-5-18");
        assert!(!entries.iter().any(|e| e["hive"] == "DEFAULT.LOG1"));
    }

    /// Reads the hives in the folder `FK_HIVES` names and says what was
    /// found and how long it took: for looking at real hives by hand.
    #[test]
    #[ignore]
    fn dump() {
        let Ok(folder) = std::env::var("FK_HIVES") else {
            return;
        };
        let mut sources = Vec::new();
        for file in std::fs::read_dir(&folder).unwrap() {
            let path = file.unwrap().path();
            let name = format!(
                r"C:\Windows\System32\config\{}",
                path.file_name().unwrap().to_string_lossy()
            );
            sources.push(SourceFile::from_bytes(name, std::fs::read(&path).unwrap()));
        }
        sources.sort_by(|a, b| a.original_path.cmp(&b.original_path));
        let began = std::time::Instant::now();
        let (mut rows, mut bytes, mut cut, mut errors) = (0u64, 0u64, 0u64, 0u64);
        let mut shown = 0;
        let summary = RegistrySystem
            .parse_each(&sources, &mut |entry| {
                rows += 1;
                bytes += entry.to_string().len() as u64 + 1;
                cut += u64::from(entry["value_truncated"] == true);
                errors += u64::from(!entry["error"].is_null());
                if !entry["error"].is_null() && shown < 5 {
                    shown += 1;
                    println!("{entry}");
                }
                Ok(())
            })
            .unwrap();
        println!(
            "{summary}\n{rows} entries, {bytes} bytes of lines, {cut} cut, {errors} with an error, {:.1} s",
            began.elapsed().as_secs_f64()
        );
    }

    #[test]
    fn what_is_left_of_a_deleted_key_is_read_and_marked() {
        let mut b = Builder::new();
        let value = b.value("Path", Data::Text(r"C:\Temp\gone.exe"));
        let gone = b.key("Removed", MARCH, &[value], &[]);
        let kept = b.key("Kept", MARCH, &[], &[]);
        let software = b.key("Software", MARCH, &[], &[kept]);
        // It was under Software, and is no longer in Software's list.
        b.adopt(gone, software);
        b.free(gone);
        let root = b.key("ROOT", MARCH, &[], &[software]);
        b.adopt(software, root);
        let source = SourceFile::from_bytes(r"C:\Users\jdoe\NTUSER.DAT", b.finish(root, 1, 1));
        let mut summary = Value::Null;
        let mut entries = Vec::new();
        summary = RegistryUser
            .parse_each(&[source], &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap_or(summary);
        let removed: Vec<&Value> = entries.iter().filter(|e| e["deleted"] == true).collect();
        assert_eq!(removed.len(), 1, "{entries:#?}");
        assert_eq!(removed[0]["key_path"], r"Software\Removed");
        assert_eq!(removed[0]["key_deleted"], true);
        assert_eq!(removed[0]["name"], "Path");
        assert_eq!(removed[0]["value"], r"C:\Temp\gone.exe");
        assert_eq!(summary["deleted_keys"], 1);
        assert_eq!(summary["keys"], 3);
    }
}
