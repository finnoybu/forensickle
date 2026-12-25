//! Amcache: the files Windows has inventoried for application compatibility.
//!
//! Windows records every executable it sees run or installed under
//! `Root\InventoryApplicationFile` in `Amcache.hve`, with its path, size,
//! version details and SHA-1. One entry is reported per file. The program a
//! file belongs to is looked up under `Root\InventoryApplication`.
//!
//! Entry fields:
//!   source                     the hive on the endpoint
//!   hive_state                 "clean", "logs_replayed" (changes held only in
//!                              the transaction logs were applied) or
//!                              "logs_missing" (the hive needed its logs and
//!                              they could not be used, so it may be behind)
//!   key_name                   name of the file's registry key
//!   key_last_write             when that key was last written, UTC epoch ms
//!   path                       full path of the file, lower case as stored
//!   name                       file name
//!   extension                  its extension with the dot, taken from the path
//!   original_file_name         name from the file's version resource
//!   sha1                       SHA-1 of the file; Windows hashes only the
//!                              first 31.25 MiB of a larger file
//!   file_id                    the identifier the SHA-1 is taken from
//!   size                       size in bytes
//!   link_date                  when the file was linked, UTC epoch ms
//!   link_date_text             the same as Windows stored it
//!   binary_type                e.g. pe64_amd64
//!   is_os_component            part of Windows itself
//!   is_pe_file                 a Windows executable (older builds only)
//!   publisher, version, product_name, product_version,
//!   bin_file_version, bin_product_version, language, usn, long_path_hash
//!                              as Windows recorded them
//!   program_id                 the program the file belongs to
//!   program_name               that program's name; null if the file belongs
//!                              to no inventoried program
//!   appx_package_full_name, appx_package_relative_id
//!                              for files of a packaged app
//!   other                      any value on the key not listed above, by name
//!   deleted                    true for a record whose key has been deleted
//!                              and is still in the hive's unused space.
//!                              A value of it is given only where the
//!                              value's record and data are unused space
//!                              too; even so it may have been written over
//!                              and freed again: a lead to corroborate
//!   on_disk_*                  what is at `path` on the endpoint now, filled
//!                              in by the agent (see `ON_DISK_FIELDS`):
//!                              found, size, modified time, MD5, SHA-1,
//!                              SHA-256, and whether the SHA-1 Windows
//!                              recorded still matches (checked for files
//!                              under about 31 MB, since Windows hashes
//!                              only the start of a larger one)
//!
//! Builds before Windows 10 1709 kept this under `Root\File`, which is not
//! read yet.

use std::collections::{BTreeMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::hive::{self, Hive, Key};
use crate::{Endpoint, OnDisk, ParseError, Parser, SourceFile};

pub struct Amcache;

impl Parser for Amcache {
    fn artifact_id(&self) -> &'static str {
        "amcache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "key_name",
            "key_last_write",
            "deleted",
            "path",
            "name",
            "extension",
            "original_file_name",
            "sha1",
            "file_id",
            "size",
            "link_date",
            "link_date_text",
            "binary_type",
            "is_os_component",
            "is_pe_file",
            "publisher",
            "version",
            "product_name",
            "product_version",
            "bin_file_version",
            "bin_product_version",
            "language",
            "usn",
            "long_path_hash",
            "program_id",
            "program_name",
            "appx_package_full_name",
            "appx_package_relative_id",
            "other",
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
        ]
    }

    fn endpoint(&self) -> Endpoint {
        const FILE: OnDisk = OnDisk {
            prefix: "on_disk",
            path: "path",
            modified: None,
            // Not the size: what Windows records as a file's size is often a
            // little less than the file occupies, for a file that has not
            // changed at all.
            size: None,
            sha1: Some("sha1"),
            packages: false,
            hash_limit: None,
            size_low_32: false,
        };
        Endpoint {
            files: &[FILE],
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            let state = hive_state(&hive);
            let malformed = |e: hive::HiveError| {
                ParseError::Malformed(format!("{}: {e}", source.original_path))
            };
            // Program names, by the ID files refer to them with.
            // A program that has been deleted still names the files that
            // refer to it, where no program there now has its ID.
            let mut programs = BTreeMap::new();
            if let Some(key) = hive.open(r"Root\InventoryApplication").map_err(malformed)? {
                let listed = with_deleted(&hive, &key, r"Root\InventoryApplication");
                for (program, deleted) in listed.map_err(malformed)? {
                    let name = values_of(&program, deleted)
                        .ok()
                        .and_then(|mut values| values.remove("name"))
                        .and_then(|(_, value)| value.as_str().map(str::to_string));
                    programs
                        .entry(program.name().to_lowercase())
                        .or_insert(name);
                }
            }
            let Some(files) = hive
                .open(r"Root\InventoryApplicationFile")
                .map_err(malformed)?
            else {
                continue;
            };
            let listed = with_deleted(&hive, &files, r"Root\InventoryApplicationFile");
            for (file, deleted) in listed.map_err(malformed)? {
                // One unreadable key does not cost the rest of the hive.
                let Ok(values) = values_of(&file, deleted) else {
                    continue;
                };
                entries.push(entry(
                    &source.original_path,
                    state,
                    &file,
                    deleted,
                    values,
                    &programs,
                ));
            }
        }
        Ok(entries)
    }
}

pub(crate) fn hive_state(hive: &Hive) -> &'static str {
    if !hive.replay.needed {
        "clean"
    } else if hive.replay.incomplete() {
        "logs_missing"
    } else {
        "logs_replayed"
    }
}

/// Pairs each hive among the sources with the transaction logs beside it
/// and loads it. A source that is only a log is not reported on its own.
pub(crate) fn load_hives(sources: &[SourceFile]) -> Result<Vec<(&SourceFile, Hive)>, ParseError> {
    load_hives_of(&sources.iter().collect::<Vec<_>>())
}

/// As `load_hives`, for sources picked out of an artifact's others.
pub(crate) fn load_hives_of<'a>(
    sources: &[&'a SourceFile],
) -> Result<Vec<(&'a SourceFile, Hive)>, ParseError> {
    let is_log = |path: &str| {
        let lower = path.to_ascii_lowercase();
        lower.ends_with(".log1") || lower.ends_with(".log2") || lower.ends_with(".log")
    };
    let mut hives = Vec::new();
    for source in sources
        .iter()
        .copied()
        .filter(|s| !is_log(&s.original_path))
    {
        let prefix = format!("{}.", source.original_path.to_ascii_lowercase());
        let logs: Vec<&SourceFile> = sources
            .iter()
            .copied()
            .filter(|s| {
                is_log(&s.original_path)
                    && s.original_path.to_ascii_lowercase().starts_with(&prefix)
            })
            .collect();
        // What is already in memory is read where it is: only the bins a
        // log changes are copied.
        let mut hive = Hive::load_source(source, &logs)?
            .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
        hive.name = source.original_path.clone();
        hives.push((source, hive));
    }
    Ok(hives)
}

/// The keys under `parent`, whose path from the root is `path`: those
/// there now, each with `false`, then those that were deleted and are
/// still in the hive's unused space, each with `true`.
///
/// A deleted key that has the name and the time of last write of a key
/// there now is an old copy of that key and is left out; so is a second
/// copy of a deleted key. What a deleted key holds is unused space too and
/// may have been written over, so it is a lead to corroborate.
pub(crate) fn with_deleted<'h>(
    hive: &'h Hive,
    parent: &Key<'h>,
    path: &str,
) -> Result<Vec<(Key<'h>, bool)>, hive::HiveError> {
    let mut keys: Vec<(Key<'h>, bool)> = parent
        .subkeys()?
        .into_iter()
        .map(|key| (key, false))
        .collect();
    let mut seen: HashSet<(String, Option<i64>)> = keys
        .iter()
        .map(|(key, _)| (key.name().to_lowercase(), key.last_write()))
        .collect();
    for found in hive.deleted_keys() {
        let under = found
            .parent
            .as_deref()
            .is_some_and(|parent| parent.eq_ignore_ascii_case(path));
        if under && seen.insert((found.key.name().to_lowercase(), found.key.last_write())) {
            keys.push((found.key, true));
        }
    }
    Ok(keys)
}

/// A key's values by lower-cased name, each with its name as written and
/// its data as text or a number. Of a deleted key, the values that can
/// still be read.
fn values_of(
    key: &Key,
    deleted: bool,
) -> Result<BTreeMap<String, (String, Value)>, hive::HiveError> {
    let mut values = BTreeMap::new();
    let read = if deleted {
        key.values_left()
    } else {
        key.values()?
    };
    for value in read {
        let data = if let Some(text) = value.string() {
            json!(text)
        } else if let Some(number) = value.number() {
            json!(number)
        } else {
            // Anything else is kept as hex so nothing is dropped unseen.
            json!(value
                .data
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>())
        };
        values.insert(value.name.to_lowercase(), (value.name, data));
    }
    Ok(values)
}

/// A date or date and time as the inventory writes them, as UTC epoch ms:
/// "MM/DD/YYYY HH:MM:SS", "MM/DD/YYYY", "MM-DD-YYYY" or "YYYY-M-D". A date
/// alone is taken as midnight.
fn date_ms(text: &str) -> Option<i64> {
    let text = text.trim();
    let (date, time) = text.split_once(' ').unwrap_or((text, "00:00:00"));
    let numbers = |text: &str, by: char| -> Option<Vec<i64>> {
        text.split(by)
            .map(|part| part.parse::<i64>().ok())
            .collect()
    };
    let (year, month, day) = match (numbers(date, '/'), numbers(date, '-')) {
        (Some(d), _) if d.len() == 3 => (d[2], d[0], d[1]),
        // Year first when the first part is too large to be a month.
        (_, Some(d)) if d.len() == 3 && d[0] > 31 => (d[0], d[1], d[2]),
        (_, Some(d)) if d.len() == 3 => (d[2], d[0], d[1]),
        _ => return None,
    };
    let t = numbers(time, ':').filter(|t| t.len() == 3)?;
    let (hour, minute, second) = (t[0], t[1], t[2]);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(1601..=9999).contains(&year)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..60).contains(&second)
    {
        return None;
    }
    // Days since 1970-01-01 for a date in the Gregorian calendar.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let shifted = (month + 9) % 12;
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000)
}

/// The SHA-1 in a file or driver identifier, which is the hash behind four
/// zeros.
fn sha1_of(id: &str) -> Option<String> {
    (id.len() == 44 && id.starts_with("0000")).then(|| id[4..].to_lowercase())
}

/// True and false as Windows has stored them over the years: a number, or
/// the word.
fn truth(value: &Value) -> Option<bool> {
    match value {
        Value::Number(n) => Some(n.as_u64() != Some(0)),
        Value::String(s) if s.eq_ignore_ascii_case("true") || s == "1" => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") || s == "0" => Some(false),
        _ => None,
    }
}

/// A number Windows may have stored as a number or as text.
fn count(value: Value) -> Value {
    match &value {
        Value::String(s) => s.trim().parse::<u64>().map(Value::from).unwrap_or(value),
        _ => value,
    }
}

fn entry(
    source: &str,
    state: &str,
    key: &Key,
    deleted: bool,
    mut values: BTreeMap<String, (String, Value)>,
    programs: &BTreeMap<String, Option<String>>,
) -> Value {
    let mut take = |name: &str| values.remove(name).map(|(_, v)| v).unwrap_or(Value::Null);
    let file_id = take("fileid");
    // The ID is the SHA-1 behind four zeros.
    let sha1 = file_id.as_str().and_then(sha1_of);
    let link_date_text = take("linkdate");
    let program_id = take("programid");
    let program_name = program_id
        .as_str()
        .and_then(|id| programs.get(&id.to_lowercase()))
        .cloned()
        .flatten();
    let mut entry = Map::new();
    let mut put = |name: &str, value: Value| {
        entry.insert(name.to_string(), value);
    };
    put("source", json!(source));
    put("hive_state", json!(state));
    put("key_name", json!(key.name()));
    put("key_last_write", json!(key.last_write()));
    put("deleted", json!(deleted));
    let path = take("lowercaselongpath");
    let extension = path.as_str().and_then(|p| {
        let leaf = p.rsplit(['\\', '/']).next()?;
        leaf.rfind('.').map(|dot| leaf[dot..].to_string())
    });
    put("path", path);
    put("name", take("name"));
    put("extension", json!(extension));
    put("original_file_name", take("originalfilename"));
    put("sha1", json!(sha1));
    put("file_id", file_id);
    put("size", count(take("size")));
    put(
        "link_date",
        json!(link_date_text.as_str().and_then(date_ms)),
    );
    put("link_date_text", link_date_text);
    put("binary_type", take("binarytype"));
    put("is_os_component", json!(truth(&take("isoscomponent"))));
    put("is_pe_file", json!(truth(&take("ispefile"))));
    put("publisher", take("publisher"));
    put("version", take("version"));
    put("product_name", take("productname"));
    put("product_version", take("productversion"));
    put("bin_file_version", take("binfileversion"));
    put("bin_product_version", take("binproductversion"));
    put("language", count(take("language")));
    put("usn", count(take("usn")));
    put("long_path_hash", take("longpathhash"));
    put("program_id", program_id);
    put("program_name", json!(program_name));
    put("appx_package_full_name", take("appxpackagefullname"));
    put("appx_package_relative_id", take("appxpackagerelativeid"));
    let other: Map<String, Value> = values.into_values().collect();
    entry.insert("other".to_string(), Value::Object(other));
    crate::blank_on_disk(&mut entry);
    Value::Object(entry)
}

/// How a value in an inventory key is reported.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Text,
    /// A number, which Windows may have stored as text.
    Number,
    /// True or false, stored as a number or as "0" and "1".
    Flag,
    /// A date, or a date and time, stored as text. Reported as UTC epoch ms.
    Time,
    /// Seconds since 1970. Reported as UTC epoch ms.
    UnixTime,
    /// The SHA-1 inside an identifier: the identifier without the four
    /// zeros it starts with. The identifier itself is reported as well.
    Sha1,
}

/// One of the other inventories in the hive: a key under `Root` whose
/// subkeys each describe one thing, as a set of named values.
///
/// Every entry carries `source`, `hive_state`, `key_name` and
/// `key_last_write` as file entries do, then one field per value listed
/// here, then `other`: any value on the key that is not listed, by name,
/// and any date that could not be read, as Windows stored it.
pub struct Inventory {
    id: &'static str,
    key: &'static str,
    /// Field name, the registry value it comes from, and how it is read.
    values: &'static [(&'static str, &'static str, Kind)],
    fields: &'static [&'static str],
}

impl Parser for Inventory {
    fn artifact_id(&self) -> &'static str {
        self.id
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        self.fields
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            let state = hive_state(&hive);
            let malformed = |e: hive::HiveError| {
                ParseError::Malformed(format!("{}: {e}", source.original_path))
            };
            let Some(key) = hive
                .open(&format!("Root\\{}", self.key))
                .map_err(malformed)?
            else {
                continue;
            };
            let path = format!("Root\\{}", self.key);
            for (item, deleted) in with_deleted(&hive, &key, &path).map_err(malformed)? {
                let Ok(mut values) = values_of(&item, deleted) else {
                    continue;
                };
                let mut entry = Map::new();
                entry.insert("source".into(), json!(source.original_path));
                entry.insert("hive_state".into(), json!(state));
                entry.insert("key_name".into(), json!(item.name()));
                entry.insert("key_last_write".into(), json!(item.last_write()));
                entry.insert("deleted".into(), json!(deleted));
                let mut other = Map::new();
                for (field, name, kind) in self.values {
                    let stored = match kind {
                        Kind::Sha1 => values.get(&name.to_lowercase()).cloned(),
                        _ => values.remove(&name.to_lowercase()),
                    };
                    let raw = stored
                        .as_ref()
                        .map(|(_, v)| v.clone())
                        .unwrap_or(Value::Null);
                    let value = match kind {
                        Kind::Text => raw,
                        Kind::Number => count(raw),
                        Kind::Flag => json!(truth(&raw)),
                        Kind::Time => {
                            let read = raw.as_str().and_then(date_ms);
                            // A date that cannot be read is kept as written.
                            if read.is_none() && raw.as_str().is_some_and(|t| !t.is_empty()) {
                                other.insert(name.to_string(), raw);
                            }
                            json!(read)
                        }
                        Kind::UnixTime => {
                            json!(count(raw).as_i64().and_then(|s| s.checked_mul(1000)))
                        }
                        Kind::Sha1 => json!(raw.as_str().and_then(sha1_of)),
                    };
                    entry.insert(field.to_string(), value);
                }
                // Every key carries an unnamed number that says nothing.
                if values.get("").is_some_and(|(_, v)| v.is_number()) {
                    values.remove("");
                }
                other.extend(values.into_values());
                entry.insert("other".into(), Value::Object(other));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

/// The programs Windows has inventoried: installed applications and store apps.
pub static PROGRAMS: Inventory = Inventory {
    id: "amcache_programs",
    key: "InventoryApplication",
    values: &[
        ("program_id", "ProgramId", Kind::Text),
        ("name", "Name", Kind::Text),
        ("version", "Version", Kind::Text),
        ("publisher", "Publisher", Kind::Text),
        ("install_date", "InstallDate", Kind::Time),
        ("msi_install_date", "MsiInstallDate", Kind::Time),
        (
            "install_date_arp_last_modified",
            "InstallDateArpLastModified",
            Kind::Time,
        ),
        ("install_date_msi", "InstallDateMsi", Kind::Time),
        (
            "install_date_from_link_file",
            "InstallDateFromLinkFile",
            Kind::Time,
        ),
        (
            "os_version_at_install_time",
            "OSVersionAtInstallTime",
            Kind::Text,
        ),
        ("inventory_source", "Source", Kind::Text),
        ("type", "Type", Kind::Text),
        ("store_app_type", "StoreAppType", Kind::Text),
        ("language", "Language", Kind::Number),
        ("hidden_arp", "HiddenArp", Kind::Flag),
        ("inbox_modern_app", "InboxModernApp", Kind::Flag),
        ("manufacturer", "Manufacturer", Kind::Text),
        ("msi_package_code", "MsiPackageCode", Kind::Text),
        ("msi_product_code", "MsiProductCode", Kind::Text),
        ("package_full_name", "PackageFullName", Kind::Text),
        ("manifest_path", "ManifestPath", Kind::Text),
        ("bundle_manifest_path", "BundleManifestPath", Kind::Text),
        ("program_instance_id", "ProgramInstanceId", Kind::Text),
        ("registry_key_path", "RegistryKeyPath", Kind::Text),
        ("root_dir_path", "RootDirPath", Kind::Text),
        ("uninstall_string", "UninstallString", Kind::Text),
        ("user_sid", "UserSid", Kind::Text),
    ],
    fields: &[
        "source",
        "hive_state",
        "key_name",
        "key_last_write",
        "deleted",
        "program_id",
        "name",
        "version",
        "publisher",
        "install_date",
        "msi_install_date",
        "install_date_arp_last_modified",
        "install_date_msi",
        "install_date_from_link_file",
        "os_version_at_install_time",
        "inventory_source",
        "type",
        "store_app_type",
        "language",
        "hidden_arp",
        "inbox_modern_app",
        "manufacturer",
        "msi_package_code",
        "msi_product_code",
        "package_full_name",
        "manifest_path",
        "bundle_manifest_path",
        "program_instance_id",
        "registry_key_path",
        "root_dir_path",
        "uninstall_string",
        "user_sid",
        "other",
    ],
};

/// The Start menu shortcuts Windows has inventoried, with what each one starts.
pub static SHORTCUTS: Inventory = Inventory {
    id: "amcache_shortcuts",
    key: "InventoryApplicationShortcut",
    values: &[
        ("path", "ShortcutPath", Kind::Text),
        ("target_path", "ShortcutTargetPath", Kind::Text),
        ("aumid", "ShortcutAumid", Kind::Text),
        ("program_id", "ShortcutProgramId", Kind::Text),
    ],
    fields: &[
        "source",
        "hive_state",
        "key_name",
        "key_last_write",
        "deleted",
        "path",
        "target_path",
        "aumid",
        "program_id",
        "other",
    ],
};

/// The physical devices Windows has seen, one per device however many functions it has.
pub static DEVICE_CONTAINERS: Inventory = Inventory {
    id: "amcache_device_containers",
    key: "InventoryDeviceContainer",
    values: &[
        ("friendly_name", "FriendlyName", Kind::Text),
        ("model_name", "ModelName", Kind::Text),
        ("model_number", "ModelNumber", Kind::Text),
        ("model_id", "ModelId", Kind::Text),
        ("manufacturer", "Manufacturer", Kind::Text),
        ("primary_category", "PrimaryCategory", Kind::Text),
        ("categories", "Categories", Kind::Text),
        ("discovery_method", "DiscoveryMethod", Kind::Text),
        ("icon", "Icon", Kind::Text),
        ("is_active", "IsActive", Kind::Flag),
        ("is_connected", "IsConnected", Kind::Flag),
        ("is_machine_container", "IsMachineContainer", Kind::Flag),
        ("is_networked", "IsNetworked", Kind::Flag),
        ("is_paired", "IsPaired", Kind::Flag),
        ("state", "State", Kind::Number),
    ],
    fields: &[
        "source",
        "hive_state",
        "key_name",
        "key_last_write",
        "deleted",
        "friendly_name",
        "model_name",
        "model_number",
        "model_id",
        "manufacturer",
        "primary_category",
        "categories",
        "discovery_method",
        "icon",
        "is_active",
        "is_connected",
        "is_machine_container",
        "is_networked",
        "is_paired",
        "state",
        "other",
    ],
};

/// The plug and play devices Windows has seen, with the driver each one uses.
pub static DEVICE_PNPS: Inventory = Inventory {
    id: "amcache_device_pnps",
    key: "InventoryDevicePnp",
    values: &[
        ("description", "Description", Kind::Text),
        (
            "bus_reported_description",
            "BusReportedDescription",
            Kind::Text,
        ),
        ("model", "Model", Kind::Text),
        ("manufacturer", "Manufacturer", Kind::Text),
        ("class", "Class", Kind::Text),
        ("class_guid", "ClassGuid", Kind::Text),
        ("enumerator", "Enumerator", Kind::Text),
        ("container_id", "ContainerId", Kind::Text),
        ("parent_id", "ParentId", Kind::Text),
        ("hardware_ids", "HWID", Kind::Text),
        ("compatible_ids", "COMPID", Kind::Text),
        ("matching_id", "MatchingID", Kind::Text),
        ("location_paths", "LocationPaths", Kind::Text),
        (
            "device_interface_classes",
            "DeviceInterfaceClasses",
            Kind::Text,
        ),
        ("device_state", "DeviceState", Kind::Number),
        ("install_state", "InstallState", Kind::Number),
        ("problem_code", "ProblemCode", Kind::Number),
        ("install_date", "InstallDate", Kind::Time),
        ("first_install_date", "FirstInstallDate", Kind::Time),
        ("driver_name", "DriverName", Kind::Text),
        ("driver_id", "DriverId", Kind::Text),
        (
            "driver_package_strong_name",
            "DriverPackageStrongName",
            Kind::Text,
        ),
        ("driver_date", "DriverVerDate", Kind::Time),
        ("driver_version", "DriverVerVersion", Kind::Text),
        ("inf", "Inf", Kind::Text),
        ("extended_infs", "ExtendedInfs", Kind::Text),
        ("provider", "Provider", Kind::Text),
        ("service", "Service", Kind::Text),
        ("stack_id", "STACKID", Kind::Text),
        ("upper_class_filters", "UpperClassFilters", Kind::Text),
        ("lower_class_filters", "LowerClassFilters", Kind::Text),
        ("upper_filters", "UpperFilters", Kind::Text),
        ("lower_filters", "LowerFilters", Kind::Text),
    ],
    fields: &[
        "source",
        "hive_state",
        "key_name",
        "key_last_write",
        "deleted",
        "description",
        "bus_reported_description",
        "model",
        "manufacturer",
        "class",
        "class_guid",
        "enumerator",
        "container_id",
        "parent_id",
        "hardware_ids",
        "compatible_ids",
        "matching_id",
        "location_paths",
        "device_interface_classes",
        "device_state",
        "install_state",
        "problem_code",
        "install_date",
        "first_install_date",
        "driver_name",
        "driver_id",
        "driver_package_strong_name",
        "driver_date",
        "driver_version",
        "inf",
        "extended_infs",
        "provider",
        "service",
        "stack_id",
        "upper_class_filters",
        "lower_class_filters",
        "upper_filters",
        "lower_filters",
        "other",
    ],
};

/// The driver files Windows has inventoried; the key name is the path of each.
pub static DRIVER_BINARIES: Inventory = Inventory {
    id: "amcache_driver_binaries",
    key: "InventoryDriverBinary",
    values: &[
        ("name", "DriverName", Kind::Text),
        ("sha1", "DriverId", Kind::Sha1),
        ("driver_id", "DriverId", Kind::Text),
        ("service", "Service", Kind::Text),
        ("version", "DriverVersion", Kind::Text),
        ("company", "DriverCompany", Kind::Text),
        ("product", "Product", Kind::Text),
        ("product_version", "ProductVersion", Kind::Text),
        ("link_time", "DriverTimeStamp", Kind::UnixTime),
        ("last_write_time", "DriverLastWriteTime", Kind::Time),
        ("image_size", "ImageSize", Kind::Number),
        ("checksum", "DriverCheckSum", Kind::Number),
        ("driver_type", "DriverType", Kind::Number),
        ("in_box", "DriverInBox", Kind::Flag),
        ("is_kernel_mode", "DriverIsKernelMode", Kind::Flag),
        ("signed", "DriverSigned", Kind::Flag),
        ("inf", "Inf", Kind::Text),
        (
            "driver_package_strong_name",
            "DriverPackageStrongName",
            Kind::Text,
        ),
        ("wdf_version", "WdfVersion", Kind::Text),
    ],
    fields: &[
        "source",
        "hive_state",
        "key_name",
        "key_last_write",
        "deleted",
        "name",
        "sha1",
        "driver_id",
        "service",
        "version",
        "company",
        "product",
        "product_version",
        "link_time",
        "last_write_time",
        "image_size",
        "checksum",
        "driver_type",
        "in_box",
        "is_kernel_mode",
        "signed",
        "inf",
        "driver_package_strong_name",
        "wdf_version",
        "other",
    ],
};

/// The driver packages in the driver store.
pub static DRIVER_PACKAGES: Inventory = Inventory {
    id: "amcache_driver_packages",
    key: "InventoryDriverPackage",
    values: &[
        ("inf", "Inf", Kind::Text),
        ("provider", "Provider", Kind::Text),
        ("version", "Version", Kind::Text),
        ("date", "Date", Kind::Time),
        ("class", "Class", Kind::Text),
        ("class_guid", "ClassGuid", Kind::Text),
        ("directory", "Directory", Kind::Text),
        ("sys_file", "SYSFILE", Kind::Text),
        ("hardware_ids", "Hwids", Kind::Text),
        ("in_box", "DriverInBox", Kind::Flag),
        ("is_active", "IsActive", Kind::Flag),
        ("submission_id", "SubmissionId", Kind::Text),
        ("flight_ids", "FlightIds", Kind::Text),
        ("recovery_ids", "RecoveryIds", Kind::Text),
        (
            "driver_package_strong_name",
            "DriverPackageStrongName",
            Kind::Text,
        ),
    ],
    fields: &[
        "source",
        "hive_state",
        "key_name",
        "key_last_write",
        "deleted",
        "inf",
        "provider",
        "version",
        "date",
        "class",
        "class_guid",
        "directory",
        "sys_file",
        "hardware_ids",
        "in_box",
        "is_active",
        "submission_id",
        "flight_ids",
        "recovery_ids",
        "driver_package_strong_name",
        "other",
    ],
};

#[cfg(test)]
pub static INVENTORIES: &[&Inventory] = &[
    &PROGRAMS,
    &SHORTCUTS,
    &DEVICE_CONTAINERS,
    &DEVICE_PNPS,
    &DRIVER_BINARIES,
    &DRIVER_PACKAGES,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{self, Builder, Data};

    const PATH: &str = r"C:\Windows\AppCompat\Programs\Amcache.hve";

    fn amcache(primary: u32, secondary: u32) -> Vec<u8> {
        let mut b = Builder::new();
        let program_name = b.value("Name", Data::Text("Notepad++"));
        let program = b.key("0000abc", 0, &[program_name], &[]);
        let programs = b.key("InventoryApplication", 0, &[], &[program]);

        let values = [
            b.value("ProgramId", Data::Text("0000ABC")),
            b.value(
                "FileId",
                Data::Text("0000DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"),
            ),
            b.value(
                "LowerCaseLongPath",
                Data::Text(r"c:\program files\notepad++\notepad++.exe"),
            ),
            b.value("Name", Data::Text("notepad++.exe")),
            b.value("Size", Data::Qword(6_512_128)),
            b.value("LinkDate", Data::Text("02/29/2024 13:14:15")),
            b.value("IsOsComponent", Data::Dword(0)),
            b.value("Language", Data::Dword(1033)),
            b.value("Usn", Data::Qword(5_000_000_000)),
            b.value("SomethingNew", Data::Text("kept")),
        ];
        // 2024-03-01 00:00:00 UTC.
        let file = b.key("notepad++.exe|1234", 133_537_248_000_000_000, &values, &[]);
        let orphan_name = b.value("Name", Data::Text("tool.exe"));
        let orphan_id = b.value("ProgramId", Data::Text("0000ffff"));
        let orphan = b.key("tool.exe|9", 0, &[orphan_name, orphan_id], &[]);
        let files = b.key("InventoryApplicationFile", 0, &[], &[file, orphan]);
        let root_key = b.key("Root", 0, &[], &[programs, files]);
        let top = b.key("{top}", 0, &[], &[root_key]);
        b.finish(top, primary, secondary)
    }

    #[test]
    fn a_deleted_record_is_reported_apart_and_an_old_copy_is_not() {
        const MARCH: u64 = 133_537_248_000_000_000;
        let mut b = Builder::new();
        let name = b.value("Name", Data::Text("Notepad++"));
        let program = b.key("0000abc", MARCH, &[name], &[]);
        let name = b.value("Name", Data::Text("Gone Tool"));
        let gone_program = b.key("0000dead", MARCH, &[name], &[]);
        let programs = b.key("InventoryApplication", 0, &[], &[program]);

        let values = [
            b.value("ProgramId", Data::Text("0000abc")),
            b.value("Name", Data::Text("notepad++.exe")),
        ];
        let file = b.key("notepad++.exe|1234", MARCH, &values, &[]);
        // The same key as it was written before, left behind in free space.
        let old = b.key("notepad++.exe|1234", MARCH, &[], &[]);
        let values = [
            b.value("ProgramId", Data::Text("0000dead")),
            b.value("LowerCaseLongPath", Data::Text(r"c:\users\public\gone.exe")),
            b.value("Name", Data::Text("gone.exe")),
        ];
        let gone = b.key("gone.exe|77", MARCH + 1, &values, &[]);
        // One with nothing left of it but its key.
        let bare = b.key("bare.exe|5", MARCH + 2, &[], &[]);
        let files = b.key("InventoryApplicationFile", 0, &[], &[file]);
        let root_key = b.key("Root", 0, &[], &[programs, files]);
        let top = b.key("{top}", 0, &[], &[root_key]);
        b.adopt(programs, root_key);
        b.adopt(files, root_key);
        b.adopt(root_key, top);
        b.adopt(gone_program, programs);
        b.free_key(gone_program);
        for deleted in [old, gone, bare] {
            b.adopt(deleted, files);
            b.free_key(deleted);
        }
        let sources = [SourceFile::from_bytes(PATH, b.finish(top, 1, 1))];

        let entries = parse(&sources);
        let told: Vec<(&str, bool)> = entries
            .iter()
            .map(|e| (e["key_name"].as_str().unwrap(), e["deleted"] == true))
            .collect();
        assert_eq!(
            told,
            [
                ("notepad++.exe|1234", false),
                ("gone.exe|77", true),
                ("bare.exe|5", true),
            ]
        );
        assert_eq!(entries[1]["path"], r"c:\users\public\gone.exe");
        // Named by a program that is deleted as well.
        assert_eq!(entries[1]["program_name"], "Gone Tool");
        assert_eq!(entries[2]["name"], Value::Null);

        let programs = PROGRAMS.parse(&sources).unwrap();
        crate::assert_declared_fields("amcache_programs", PROGRAMS.fields(), &programs);
        let told: Vec<(&str, bool)> = programs
            .iter()
            .map(|e| (e["name"].as_str().unwrap(), e["deleted"] == true))
            .collect();
        assert_eq!(told, [("Notepad++", false), ("Gone Tool", true)]);
    }

    fn parse(sources: &[SourceFile]) -> Vec<Value> {
        let entries = Amcache.parse(sources).unwrap();
        crate::assert_declared_fields("amcache", Amcache.fields(), &entries);
        entries
    }

    #[test]
    fn reports_each_inventoried_file_with_its_program() {
        let entries = parse(&[SourceFile::from_bytes(PATH, amcache(3, 3))]);
        assert_eq!(entries.len(), 2);
        let e = &entries[0];
        assert_eq!(e["source"], PATH);
        assert_eq!(e["hive_state"], "clean");
        assert_eq!(e["key_name"], "notepad++.exe|1234");
        assert_eq!(e["key_last_write"], 1_709_251_200_000i64);
        assert_eq!(e["path"], r"c:\program files\notepad++\notepad++.exe");
        assert_eq!(e["extension"], ".exe");
        assert_eq!(e["sha1"], "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(e["size"], 6_512_128);
        assert_eq!(e["link_date"], 1_709_212_455_000i64);
        assert_eq!(e["link_date_text"], "02/29/2024 13:14:15");
        assert_eq!(e["is_os_component"], false);
        assert_eq!(e["is_pe_file"], Value::Null);
        assert_eq!(e["language"], 1033);
        assert_eq!(e["usn"], 5_000_000_000u64);
        assert_eq!(e["program_name"], "Notepad++", "IDs match without case");
        assert_eq!(e["other"], json!({"SomethingNew": "kept"}));

        // A file whose program was never inventoried still appears.
        assert_eq!(entries[1]["name"], "tool.exe");
        assert_eq!(entries[1]["program_name"], Value::Null);
        assert_eq!(entries[1]["sha1"], Value::Null);
    }

    #[test]
    fn a_hive_caught_mid_write_is_read_with_its_logs() {
        let file = amcache(8, 7);
        let bins = (file.len() - 4096) as u32;
        let mut page = file[4096..8192].to_vec();
        let at = page.windows(8).position(|w| w == b"tool.exe").unwrap();
        page[at..at + 8].copy_from_slice(b"evil.exe");
        let log = build::log(7, bins, &[vec![(0, page)]]);

        let sources = [
            SourceFile::from_bytes(PATH, file.clone()),
            SourceFile::from_bytes(format!("{PATH}.LOG1"), log),
            SourceFile::from_bytes(format!("{PATH}.LOG2"), Vec::new()),
        ];
        let entries = parse(&sources);
        assert_eq!(entries.len(), 2, "logs are not reported as hives");
        assert_eq!(entries[1]["hive_state"], "logs_replayed");
        assert_eq!(entries[1]["key_name"], "evil.exe|9");

        let alone = parse(&[SourceFile::from_bytes(PATH, file)]);
        assert_eq!(alone[1]["hive_state"], "logs_missing");
        assert_eq!(alone[1]["key_name"], "tool.exe|9");
    }

    #[test]
    fn the_other_inventories_report_each_listed_value_and_keep_the_rest() {
        let mut b = Builder::new();
        let values = [
            b.value("", Data::Dword(0)),
            b.value("DriverName", Data::Text("evil.sys")),
            b.value(
                "DriverId",
                Data::Text("0000da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ),
            b.value("DriverSigned", Data::Text("0")),
            b.value("DriverInBox", Data::Text("1")),
            b.value("ImageSize", Data::Dword(4096)),
            b.value("DriverTimeStamp", Data::Dword(1_700_000_000)),
            b.value("DriverLastWriteTime", Data::Text("not a date")),
            b.value("Unheard", Data::Text("of")),
        ];
        let driver = b.key("c:/windows/system32/drivers/evil.sys", 0, &values, &[]);
        let drivers = b.key("InventoryDriverBinary", 0, &[], &[driver]);
        let root_key = b.key("Root", 0, &[], &[drivers]);
        let top = b.key("{top}", 0, &[], &[root_key]);
        let source = SourceFile::from_bytes(PATH, b.finish(top, 1, 1));

        let entries = DRIVER_BINARIES
            .parse(std::slice::from_ref(&source))
            .unwrap();
        crate::assert_declared_fields(
            "amcache_driver_binaries",
            DRIVER_BINARIES.fields(),
            &entries,
        );
        let e = &entries[0];
        assert_eq!(e["key_name"], "c:/windows/system32/drivers/evil.sys");
        assert_eq!(e["name"], "evil.sys");
        assert_eq!(e["sha1"], "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            e["driver_id"],
            "0000da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(e["signed"], false);
        assert_eq!(e["in_box"], true);
        assert_eq!(
            e["is_kernel_mode"],
            Value::Null,
            "not recorded is not false"
        );
        assert_eq!(e["image_size"], 4096);
        assert_eq!(e["link_time"], 1_700_000_000_000i64);
        assert_eq!(e["last_write_time"], Value::Null);
        assert_eq!(
            e["other"],
            json!({"DriverLastWriteTime": "not a date", "Unheard": "of"})
        );
        // A hive with no such inventory gives no entries, not an error.
        assert!(PROGRAMS
            .parse(std::slice::from_ref(&source))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn every_inventory_declares_exactly_the_fields_it_reports() {
        for inventory in INVENTORIES {
            let mut expected = vec![
                "source",
                "hive_state",
                "key_name",
                "key_last_write",
                "deleted",
            ];
            expected.extend(inventory.values.iter().map(|(field, _, _)| *field));
            expected.push("other");
            assert_eq!(inventory.fields, expected.as_slice(), "{}", inventory.id);
        }
    }

    #[test]
    fn link_dates_are_read_as_utc() {
        assert_eq!(date_ms("01/01/1970 00:00:00"), Some(0));
        assert_eq!(date_ms("12/31/1999 23:59:59"), Some(946_684_799_000));
        assert_eq!(date_ms("13/01/2020 00:00:00"), None);
        assert_eq!(date_ms("06-21-2006"), Some(1_150_848_000_000));
        assert_eq!(date_ms("2025-9-30"), Some(1_759_190_400_000));
        assert_eq!(date_ms("07/19/2026"), date_ms("07/19/2026 00:00:00"));
        assert_eq!(date_ms("150.0.7871.128"), None);
        assert_eq!(date_ms(""), None);
    }
}
