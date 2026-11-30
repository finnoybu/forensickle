//! Shimcache: the Application Compatibility Cache.
//!
//! Windows keeps a list of executables it has looked at to decide whether
//! they need a compatibility fix, in one binary value in the SYSTEM hive:
//! `ControlSet00N\Control\Session Manager\AppCompatCache\AppCompatCache`.
//! An entry shows a file was present and seen by Windows. It does not by
//! itself show the file ran.
//!
//! The list is held in memory and written to the hive at shutdown, so the
//! hive holds what was known when the system last shut down or restarted,
//! not what has been seen since. `cache_last_write` says when that was.
//!
//! Entry fields:
//!   source               the hive on the endpoint
//!   hive_state           "clean", "logs_replayed" or "logs_missing", as for
//!                        every artifact read from a hive
//!   control_set          number of the control set the cache was read from
//!   current_control_set  true if that is the one the system was using
//!   cache_last_write     when the cache was last written to the hive, UTC
//!                        epoch ms
//!   position             place in the cache, 0 first; Windows puts the most
//!                        recently seen file first. An entry recovered from
//!                        slack is numbered on from the cache's last entry in
//!                        the order found, unless it repeats an entry the
//!                        cache still holds, in which case it has no position
//!   path                 path of the executable as Windows recorded it
//!   last_modified        the file's last-modified time when Windows saw it,
//!                        UTC epoch ms; not when it was seen or run
//!   executed             true if Windows marked the file as run, false if
//!                        not; null if the entry's data cannot be read. A
//!                        strong lead, not proof: corroborate it
//!   duplicate            true if the same path and time appear earlier in
//!                        the same cache
//!   from_slack           true if the entry is not in the cache as it stands
//!                        but was recovered from the unused space after it,
//!                        where the end of an earlier, longer cache survives
//!   repeats_cache_entry  for an entry from slack: true if the cache still
//!                        holds an entry with the same path and time
//!   data_size            size of the data Windows keeps with the entry
//!   data                 that data, as hex
//!
//! An entry's data is a list of numbered settings, each a 32-bit number, a
//! 32-bit length and a value padded to four bytes. Setting 0x100 is present
//! with the value 1 on the entries Windows has run. That reading comes from
//! comparing real caches with AppCompatCacheParser, which agrees on every
//! entry; Microsoft does not document the format.
//!
//! Only the format used by Windows 10 and 11 is read. A cache in an older
//! format is refused with an error, not misread.

use std::collections::HashSet;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, filetime_ms, Hive};
use crate::{ParseError, Parser, SourceFile};

pub struct Shimcache;

impl Parser for Shimcache {
    fn artifact_id(&self) -> &'static str {
        "shimcache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "control_set",
            "current_control_set",
            "cache_last_write",
            "position",
            "path",
            "last_modified",
            "executed",
            "duplicate",
            "from_slack",
            "repeats_cache_entry",
            "data_size",
            "data",
        ]
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            let malformed =
                |e: String| ParseError::Malformed(format!("{}: {e}", source.original_path));
            let state = hive_state(&hive);
            let current = current_control_set(&hive);
            for (number, cache_last_write, cache, slack) in
                caches(&hive).map_err(|e| malformed(e.to_string()))?
            {
                let parsed = parse_cache(&cache)
                    .map_err(|e| malformed(format!("ControlSet{number:03} shimcache: {e}")))?;
                let mut report = |entry: &Entry,
                                  position: Option<usize>,
                                  duplicate: bool,
                                  from_slack: bool,
                                  repeats: Option<bool>| {
                    entries.push(json!({
                        "source": source.original_path,
                        "hive_state": state,
                        "control_set": number,
                        "current_control_set": current.map(|c| c == number),
                        "cache_last_write": cache_last_write,
                        "position": position,
                        "path": entry.path,
                        // Zero is how Windows writes "no time recorded".
                        "last_modified": (entry.last_modified != 0)
                            .then(|| filetime_ms(entry.last_modified)),
                        "executed": executed(&entry.data),
                        "duplicate": duplicate,
                        "from_slack": from_slack,
                        "repeats_cache_entry": repeats,
                        "data_size": entry.data.len(),
                        "data": entry.data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    }));
                };
                let mut seen = HashSet::new();
                // Windows treats paths without regard to case.
                let mut held = HashSet::new();
                for (position, entry) in parsed.iter().enumerate() {
                    let duplicate = !seen.insert((entry.path.clone(), entry.last_modified));
                    held.insert((entry.path.to_lowercase(), entry.last_modified));
                    report(entry, Some(position), duplicate, false, None);
                }
                let mut next = parsed.len();
                for entry in carve(&slack) {
                    let repeats = held.contains(&(entry.path.to_lowercase(), entry.last_modified));
                    let duplicate = !seen.insert((entry.path.clone(), entry.last_modified));
                    let position = (!repeats).then(|| {
                        next += 1;
                        next - 1
                    });
                    report(&entry, position, duplicate, true, Some(repeats));
                }
            }
        }
        Ok(entries)
    }
}

/// The control set the system was using, from `Select\Current`.
fn current_control_set(hive: &Hive) -> Option<u32> {
    let select = hive.open("Select").ok()??;
    select
        .values()
        .ok()?
        .into_iter()
        .find(|v| v.name.eq_ignore_ascii_case("Current"))?
        .number()
        .map(|n| n as u32)
}

/// A control set's number, when its cache was last written, the cache's
/// bytes, and the slack after them.
type Cache = (u32, i64, Vec<u8>, Vec<u8>);

/// The cache in every control set that has one: the set's number, when the
/// cache was last written, its bytes, and the slack after them.
fn caches(hive: &Hive) -> Result<Vec<Cache>, hive::HiveError> {
    let mut found = Vec::new();
    for key in hive.root()?.subkeys()? {
        let name = key.name().to_ascii_lowercase();
        let Some(number) = name
            .strip_prefix("controlset")
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(cache) = hive.open(&format!(
            r"{}\Control\Session Manager\AppCompatCache",
            key.name()
        ))?
        else {
            continue;
        };
        if let Some(value) = cache
            .values()?
            .into_iter()
            .find(|v| v.name.eq_ignore_ascii_case("AppCompatCache"))
        {
            found.push((number, cache.last_write(), value.data, value.slack));
        }
    }
    found.sort_by_key(|(number, _, _, _)| *number);
    Ok(found)
}

struct Entry {
    path: String,
    /// As stored: 100 ns ticks since 1601, or zero.
    last_modified: u64,
    data: Vec<u8>,
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Whether Windows marked an entry as run: setting 0x100 with the value 1
/// among the settings in its data. `None` if the data is not a list of
/// settings.
fn executed(data: &[u8]) -> Option<bool> {
    let mut at = 0;
    let mut run = false;
    while at < data.len() {
        let setting = u32_at(data, at)?;
        let length = u32_at(data, at + 4)? as usize;
        let value = data.get(at + 8..(at + 8).checked_add(length)?)?;
        if setting == 0x100 && value.first() == Some(&1) && value[1..].iter().all(|b| *b == 0) {
            run = true;
        }
        // Values are padded to four bytes.
        at += 8 + length.div_ceil(4) * 4;
    }
    (at == data.len() && !data.is_empty()).then_some(run)
}

/// The entry that starts at `at`, and where the next one would start.
/// `None` if there is no whole entry there.
fn entry_at(bytes: &[u8], at: usize) -> Option<(Entry, usize)> {
    if bytes.get(at..at.checked_add(4)?)? != b"10ts" {
        return None;
    }
    // Signature, a field of unknown purpose, then the size of the rest.
    let size = u32_at(bytes, at + 8)? as usize;
    let end = (at + 12).checked_add(size)?;
    let body = bytes.get(at + 12..end)?;
    let path_length = u16::from_le_bytes(body.get(..2)?.try_into().ok()?) as usize;
    let units: Vec<u16> = body
        .get(2..2 + path_length)?
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let after = 2 + path_length;
    let last_modified = u64::from_le_bytes(body.get(after..after + 8)?.try_into().ok()?);
    let data_size = u32_at(body, after + 8)? as usize;
    let data = body.get(after + 12..(after + 12).checked_add(data_size)?)?;
    Some((
        Entry {
            path: String::from_utf16_lossy(&units),
            last_modified,
            data: data.to_vec(),
        },
        end,
    ))
}

/// Reads a cache in the Windows 10 and 11 format: a header whose first
/// field is its own length, then entries that each start with "10ts".
fn parse_cache(cache: &[u8]) -> Result<Vec<Entry>, String> {
    let header = u32_at(cache, 0).ok_or("it is empty")? as usize;
    // 0x30 on the first Windows 10 builds, 0x34 since.
    if !matches!(header, 0x30 | 0x34) || cache.get(header..header + 4) != Some(b"10ts".as_slice()) {
        // An empty cache is a header and nothing else.
        if matches!(header, 0x30 | 0x34) && cache.len() == header {
            return Ok(Vec::new());
        }
        return Err(
            "it is not in the Windows 10 and 11 format, the only one read so far".to_string(),
        );
    }
    let mut entries = Vec::new();
    let mut at = header;
    // Whatever follows the last entry is not an entry.
    while cache.get(at..at + 4) == Some(b"10ts".as_slice()) {
        let (entry, next) =
            entry_at(cache, at).ok_or_else(|| format!("entry {} is cut short", entries.len()))?;
        entries.push(entry);
        at = next;
    }
    Ok(entries)
}

/// Recovers entries from the slack after a cache. When a cache shrinks, the
/// end of the longer one it replaced is left in the unused space; every
/// whole entry found there is returned, in the order found. Nothing here
/// lines up with anything, so the signature is searched for byte by byte.
fn carve(slack: &[u8]) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut at = 0;
    while let Some(found) = slack[at..].windows(4).position(|w| w == b"10ts") {
        match entry_at(slack, at + found) {
            Some((entry, next)) => {
                entries.push(entry);
                at = next;
            }
            // Cut off by the end of the space, or not an entry at all.
            None => at += found + 4,
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};
    use crate::hive::REG_DWORD;

    const PATH: &str = r"C:\Windows\System32\config\SYSTEM";
    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;

    /// Settings as Windows writes them: 0x200 = 0, a two-byte setting padded
    /// to four, then 0x100 = 1, which marks a file that was run.
    const RAN: &[u8] = &[
        0, 2, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, // 0x200, four bytes, 0
        0, 0x20, 0, 0, 2, 0, 0, 0, 0x64, 0x86, 0, 0, // 0x2000, two bytes, padded
        0, 1, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, // 0x100, four bytes, 1
    ];
    /// One setting, 0x200 = 1. Its last four bytes are 1 as well, which is
    /// why the settings are read and not the tail of the data.
    const NOT_RUN: &[u8] = &[0, 2, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0];

    fn entry(path: &str, modified: u64, data: &[u8]) -> Vec<u8> {
        let path: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut body = (path.len() as u16).to_le_bytes().to_vec();
        body.extend_from_slice(&path);
        body.extend_from_slice(&modified.to_le_bytes());
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(data);
        let mut entry = b"10ts".to_vec();
        entry.extend_from_slice(&[0; 4]);
        entry.extend_from_slice(&(body.len() as u32).to_le_bytes());
        entry.extend_from_slice(&body);
        entry
    }

    fn cache(entries: &[(&str, u64, &[u8])]) -> Vec<u8> {
        let mut cache = vec![0u8; 0x34];
        cache[..4].copy_from_slice(&0x34u32.to_le_bytes());
        for (path, modified, data) in entries {
            cache.extend_from_slice(&entry(path, *modified, data));
        }
        cache
    }

    fn system(caches: &[(&str, Vec<u8>)]) -> SourceFile {
        let mut b = Builder::new();
        let mut sets = Vec::new();
        for (set, bytes) in caches {
            let value = b.value("AppCompatCache", Data::Raw(3, bytes.clone()));
            let cache = b.key("AppCompatCache", MARCH, &[value], &[]);
            let manager = b.key("Session Manager", 0, &[], &[cache]);
            let control = b.key("Control", 0, &[], &[manager]);
            sets.push(b.key(set, 0, &[], &[control]));
        }
        let current = b.value("Current", Data::Raw(REG_DWORD, 1u32.to_le_bytes().to_vec()));
        sets.push(b.key("Select", 0, &[current], &[]));
        let root = b.key("ROOT", 0, &[], &sets);
        SourceFile::from_bytes(PATH, b.finish(root, 1, 1))
    }

    #[test]
    fn reads_every_control_sets_cache_in_order() {
        let first = cache(&[
            (r"C:\Windows\System32\cmd.exe", MARCH, &[]),
            (r"C:\Users\x\evil.exe", 0, RAN),
            (r"C:\Windows\System32\cmd.exe", MARCH, &[]),
        ]);
        let second = cache(&[(r"C:\old.exe", MARCH, NOT_RUN)]);
        let source = system(&[("ControlSet002", second), ("ControlSet001", first)]);
        let entries = Shimcache.parse(std::slice::from_ref(&source)).unwrap();
        crate::assert_declared_fields("shimcache", Shimcache.fields(), &entries);
        assert_eq!(entries.len(), 4);

        assert_eq!(entries[0]["control_set"], 1);
        assert_eq!(entries[0]["current_control_set"], true);
        assert_eq!(entries[0]["position"], 0);
        assert_eq!(entries[0]["path"], r"C:\Windows\System32\cmd.exe");
        assert_eq!(entries[0]["last_modified"], 1_709_251_200_000i64);
        assert_eq!(entries[0]["cache_last_write"], 1_709_251_200_000i64);
        assert_eq!(entries[0]["duplicate"], false);
        assert_eq!(
            entries[0]["executed"],
            Value::Null,
            "no data, nothing to say"
        );
        assert_eq!(entries[0]["from_slack"], false);
        assert_eq!(entries[0]["repeats_cache_entry"], Value::Null);

        assert_eq!(entries[1]["last_modified"], Value::Null, "no time recorded");
        assert_eq!(entries[1]["data_size"], 36);
        assert_eq!(entries[1]["data"].as_str().unwrap().len(), 72);
        assert_eq!(entries[1]["executed"], true);
        assert_eq!(entries[2]["position"], 2);
        assert_eq!(entries[2]["duplicate"], true);

        assert_eq!(entries[3]["control_set"], 2);
        assert_eq!(entries[3]["current_control_set"], false);
        assert_eq!(entries[3]["position"], 0);
        assert_eq!(
            entries[3]["executed"], false,
            "the tail is 1 but the setting is absent"
        );
    }

    #[test]
    fn the_run_marker_is_a_setting_not_the_last_bytes() {
        assert_eq!(executed(RAN), Some(true));
        assert_eq!(executed(NOT_RUN), Some(false));
        assert_eq!(executed(&[]), None);
        // Not a list of settings: say nothing instead of guessing.
        assert_eq!(executed(&[1, 0, 0, 0]), None);
        assert_eq!(executed(&RAN[..RAN.len() - 2]), None);
    }

    #[test]
    fn entries_left_in_slack_are_recovered_and_marked() {
        // Left over from a longer cache: the tail of an entry whose start is
        // gone, two whole entries, and one cut off by the end of the space.
        let mut slack = entry(r"C:\gone.exe", MARCH, &[])[20..].to_vec();
        slack.extend_from_slice(&entry(r"C:\Tools\wiper.exe", MARCH, RAN));
        slack.extend_from_slice(&[0xEE; 7]);
        slack.extend_from_slice(&entry(r"c:\windows\system32\CMD.EXE", MARCH, &[]));
        let cut = entry(r"C:\cut.exe", MARCH, &[]);
        slack.extend_from_slice(&cut[..cut.len() - 5]);
        let carved = carve(&slack);
        let paths: Vec<&str> = carved.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            [r"C:\Tools\wiper.exe", r"c:\windows\system32\CMD.EXE"]
        );
        assert!(carve(&[]).is_empty());
        assert!(carve(b"10ts").is_empty());
    }

    #[test]
    fn an_empty_cache_has_no_entries_and_an_older_format_is_refused() {
        let source = system(&[("ControlSet001", cache(&[]))]);
        assert!(Shimcache
            .parse(std::slice::from_ref(&source))
            .unwrap()
            .is_empty());

        // Windows 7 starts its cache with this number.
        let mut old = 0xBADC_0FEEu32.to_le_bytes().to_vec();
        old.resize(256, 0);
        let source = system(&[("ControlSet001", old)]);
        let error = Shimcache.parse(std::slice::from_ref(&source)).unwrap_err();
        assert!(
            error.to_string().contains("Windows 10 and 11 format"),
            "{error}"
        );
    }

    #[test]
    fn a_cache_cut_short_is_an_error_not_a_shorter_list() {
        let mut bytes = cache(&[(r"C:\a.exe", MARCH, &[]), (r"C:\b.exe", MARCH, &[])]);
        bytes.truncate(bytes.len() - 6);
        let source = system(&[("ControlSet001", bytes)]);
        let error = Shimcache.parse(std::slice::from_ref(&source)).unwrap_err();
        assert!(
            error.to_string().contains("entry 1 is cut short"),
            "{error}"
        );
    }
}
