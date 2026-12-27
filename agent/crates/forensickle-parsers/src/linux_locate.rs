//! The database `locate` searches (`locate_database`): the name of every
//! file and folder on the machine as it was when the database was last
//! rebuilt, which a timer does once a day. A file removed since is still
//! named in it until the next rebuild, and a folder is given with the
//! time it last changed. Beside a listing of the files there now, it
//! tells what has gone.
//!
//! Two forms are read. plocate's (`/var/lib/plocate/plocate.db`), which
//! current distributions install: a header of numbers, low byte first,
//! then the names in blocks of 32, each block packed with Zstandard
//! (with a dictionary of the file's own where it has one) and found
//! through a list of where each begins; then, for each name in the same
//! order, a byte saying whether it is a folder and, for a folder, the
//! time it last changed; then the settings the database was built with.
//! mlocate's (`/var/lib/mlocate/mlocate.db`), before it: a header, the
//! settings, then each folder with its time and the names in it.
//!
//! One entry for each name, and one for the settings:
//!   record             `name` or `settings`
//!   database_format    `plocate` or `mlocate`
//!   target_path        the file or folder, by its full path
//!   is_directory       whether it is a folder; empty where the
//!                      database does not say
//!   directory_changed  UTC epoch ms: for a folder, the later of when
//!                      its contents and its own record last changed,
//!                      as it was at the rebuild
//!   settings           what the rebuild was told to leave out: the
//!                      paths, the names and the kinds of file system
//!   error
//!
//! When the database was rebuilt is the time the file itself was
//! written (`file_modified`).

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, failed};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "record",
    "database_format",
    "target_path",
    "is_directory",
    "directory_changed",
    "settings",
    "error",
];

/// The most a block of names may unpack to. A block is 32 names.
const BLOCK_MOST: usize = 16 << 20;

pub struct LocateDatabase;

type Sink<'a> = &'a mut dyn FnMut(Value) -> Result<(), ParseError>;

/// How many names and folders were given.
#[derive(Default)]
struct Counts {
    names: u64,
    folders: u64,
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?)).ok()
}

fn span(data: &[u8], at: usize, length: usize) -> Option<&[u8]> {
    data.get(at..at.checked_add(length)?)
}

/// Seconds and billionths of one as a time, where it is one.
fn time_of(seconds: i64, nanos: u32) -> Option<i64> {
    (seconds > 0).then(|| seconds * 1000 + i64::from(nanos / 1_000_000))
}

/// The settings a database was built with: each a name, then its
/// values, each ended with a zero byte, and an empty value to end them.
fn settings_of(block: &[u8]) -> Value {
    let mut settings = Map::new();
    let mut words = block.split(|byte| *byte == 0);
    while let Some(name) = words.next() {
        if name.is_empty() {
            break;
        }
        let mut values = Vec::new();
        for value in words.by_ref() {
            if value.is_empty() {
                break;
            }
            values.push(String::from_utf8_lossy(value).into_owned());
        }
        settings.insert(String::from_utf8_lossy(name).into_owned(), json!(values));
    }
    Value::Object(settings)
}

struct Reading<'a, 'b> {
    source: &'a SourceFile,
    format: &'static str,
    sink: Sink<'b>,
    counts: Counts,
}

impl Reading<'_, '_> {
    fn new_entry(&self, record: &str) -> Map<String, Value> {
        let mut entry = begin(self.source, FIELDS);
        entry.insert("record".into(), json!(record));
        entry.insert("database_format".into(), json!(self.format));
        entry
    }

    fn name(
        &mut self,
        path: &[u8],
        folder: Option<bool>,
        changed: Option<i64>,
    ) -> Result<(), ParseError> {
        let mut entry = self.new_entry("name");
        entry.insert("target_path".into(), json!(String::from_utf8_lossy(path)));
        entry.insert("is_directory".into(), json!(folder));
        entry.insert("directory_changed".into(), json!(changed));
        self.counts.names += 1;
        self.counts.folders += u64::from(folder == Some(true));
        (self.sink)(Value::Object(entry))
    }

    fn settings(&mut self, block: &[u8]) -> Result<(), ParseError> {
        let mut entry = self.new_entry("settings");
        entry.insert("settings".into(), settings_of(block));
        (self.sink)(Value::Object(entry))
    }

    fn problem(&mut self, why: String) -> Result<(), ParseError> {
        let mut entry = self.new_entry("name");
        entry.insert("record".into(), Value::Null);
        entry.insert("error".into(), json!(why));
        (self.sink)(Value::Object(entry))
    }
}

/// Unpacks one block of names, giving the decoder more room until it fits.
fn unpacked(
    decoder: &mut ruzstd::decoding::FrameDecoder,
    packed: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let mut room = (packed.len() * 8).max(1 << 16);
    loop {
        out.clear();
        out.reserve(room);
        match decoder.decode_all_to_vec(packed, out) {
            Ok(()) => return Ok(()),
            Err(_) if room < BLOCK_MOST => room *= 4,
            Err(error) => return Err(error.to_string()),
        }
    }
}

/// plocate's database. The header's numbers, each at its place: the
/// version at 8, how many blocks at 20, where the list of blocks is at
/// 32, the newest version the file uses at 40, the dictionary's length
/// and place at 44 and 48, the folder times' at 56 and 64, the
/// settings' at 88 and 96.
fn plocate(data: &[u8], reading: &mut Reading) -> Result<Result<(), String>, ParseError> {
    let header = || -> Option<_> {
        Some((
            u32_at(data, 8)?,
            usize::try_from(u32_at(data, 20)?).ok()?,
            u64_at(data, 32)?,
        ))
    };
    let Some((version, blocks, list)) = header() else {
        return Ok(Err("the file ends inside its header".into()));
    };
    if version > 1 {
        return Ok(Err(format!(
            "a plocate database of version {version}, which is not read"
        )));
    }
    let newest = if version >= 1 {
        u32_at(data, 40).unwrap_or(0)
    } else {
        0
    };
    let part = |length: usize, place: usize| -> Option<&[u8]> {
        let (length, place) = (u64_at(data, length)?, u64_at(data, place)?);
        (length > 0).then(|| span(data, place, length)).flatten()
    };
    let mut decoder = ruzstd::decoding::FrameDecoder::new();
    if version >= 1 {
        let dictionary = u32_at(data, 44)
            .and_then(|length| usize::try_from(length).ok())
            .filter(|length| *length > 0)
            .and_then(|length| span(data, u64_at(data, 48)?, length));
        if let Some(raw) = dictionary {
            let added = ruzstd::decoding::Dictionary::decode_dict(raw)
                .map_err(|error| error.to_string())
                .and_then(|dictionary| {
                    decoder
                        .add_dict(dictionary)
                        .map_err(|error| error.to_string())
                });
            if let Err(why) = added {
                return Ok(Err(format!("its dictionary could not be read: {why}")));
            }
        }
    }
    // Whether each name is a folder, and a folder's time, in the order
    // of the names.
    let mut folders = Vec::new();
    let mut note = None;
    if newest >= 2 {
        if let Some(packed) = part(56, 64) {
            let read = ruzstd::decoding::StreamingDecoder::new(packed)
                .map_err(|error| error.to_string())
                .and_then(|mut stream| {
                    stream
                        .read_to_end(&mut folders)
                        .map_err(|error| error.to_string())
                });
            if let Err(why) = read {
                folders.clear();
                note = Some(format!(
                    "which names are folders, and their times, could not be read: {why}"
                ));
            }
        }
    }
    if newest >= 2 {
        if let Some(block) = part(88, 96) {
            reading.settings(block)?;
        }
    }
    if let Some(note) = note {
        reading.problem(note)?;
    }
    let mut at_folder = 0;
    let mut names = Vec::new();
    for block in 0..blocks {
        let place = |number: usize| u64_at(data, list.checked_add(number.checked_mul(8)?)?);
        let packed = match (place(block), place(block + 1)) {
            (Some(from), Some(to)) if from <= to => data.get(from..to),
            _ => None,
        };
        let Some(packed) = packed else {
            return Ok(Err(format!(
                "block {block} of {blocks} is not where the file says"
            )));
        };
        if let Err(why) = unpacked(&mut decoder, packed, &mut names) {
            return Ok(Err(format!(
                "block {block} of {blocks} could not be unpacked: {why}"
            )));
        }
        for name in names.split(|byte| *byte == 0) {
            if name.is_empty() {
                continue;
            }
            let (folder, changed) = match folders.get(at_folder) {
                Some(1) => {
                    let times = folders.get(at_folder + 1..at_folder + 13);
                    at_folder += 13;
                    let changed = times.and_then(|times| {
                        time_of(
                            i64::from_le_bytes(times[..8].try_into().ok()?),
                            u32::from_le_bytes(times[8..].try_into().ok()?),
                        )
                    });
                    (Some(true), changed)
                }
                Some(0) => {
                    at_folder += 1;
                    (Some(false), None)
                }
                // Not what one of these is: the rest cannot be told.
                Some(_) => {
                    at_folder = usize::MAX;
                    (None, None)
                }
                None => (None, None),
            };
            reading.name(name, folder, changed)?;
        }
    }
    Ok(Ok(()))
}

/// mlocate's database. After the eight bytes that name it: the length of
/// the settings, high byte first, the version, a byte for whether what
/// a person may see is checked, two unused, and the path it begins at.
/// Then the settings; then each folder: its time (eight bytes of seconds
/// and four of billionths, high byte first), four unused, its path, and
/// its entries, each a byte (0 a file, 1 a folder, 2 the end) and a name.
fn mlocate(data: &[u8], reading: &mut Reading) -> Result<Result<(), String>, ParseError> {
    const CUT: &str = "the file ends inside a folder's record";
    let text = |at: usize| -> Option<&[u8]> {
        let rest = data.get(at..)?;
        Some(&rest[..rest.iter().position(|byte| *byte == 0)?])
    };
    let (Some(length), Some(root)) = (
        data.get(8..12)
            .map(|bytes| u32::from_be_bytes(bytes.try_into().expect("four")) as usize),
        text(16),
    ) else {
        return Ok(Err("the file ends inside its header".into()));
    };
    let mut at = 16 + root.len() + 1;
    let Some(block) = span(data, at, length) else {
        return Ok(Err("the file ends inside its settings".into()));
    };
    reading.settings(block)?;
    at += length;
    while at < data.len() {
        let (Some(times), Some(folder)) = (span(data, at, 12), text(at + 16)) else {
            return Ok(Err(CUT.into()));
        };
        let changed = time_of(
            i64::from_be_bytes(times[..8].try_into().expect("eight")),
            u32::from_be_bytes(times[8..].try_into().expect("four")),
        );
        reading.name(folder, Some(true), changed)?;
        at += 16 + folder.len() + 1;
        loop {
            match data.get(at) {
                Some(2) => {
                    at += 1;
                    break;
                }
                // A folder has a record of its own, further on.
                Some(kind @ (0 | 1)) => {
                    let Some(name) = text(at + 1) else {
                        return Ok(Err(CUT.into()));
                    };
                    if *kind == 0 {
                        let mut path = folder.to_vec();
                        if !path.ends_with(b"/") {
                            path.push(b'/');
                        }
                        path.extend(name);
                        reading.name(&path, Some(false), None)?;
                    }
                    at += 1 + name.len() + 1;
                }
                _ => return Ok(Err(CUT.into())),
            }
        }
    }
    Ok(Ok(()))
}

impl Parser for LocateDatabase {
    fn artifact_id(&self) -> &'static str {
        "locate_database"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn streamed(&self) -> bool {
        true
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        self.parse_each(sources, &mut |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn parse_each(&self, sources: &[SourceFile], sink: Sink) -> Result<Value, ParseError> {
        let (mut names, mut folders, mut unread) = (0u64, 0u64, 0u64);
        for source in sources {
            let data = source.whole().map_err(|error| ParseError::Io {
                path: source.original_path.clone(),
                source: error,
            })?;
            let format = match data.get(..8) {
                Some(b"\0plocate") => "plocate",
                Some(b"\0mlocate") => "mlocate",
                _ => {
                    sink(failed(
                        source,
                        FIELDS,
                        "not read: the file does not begin as a locate database does",
                    ))?;
                    unread += 1;
                    continue;
                }
            };
            let mut reading = Reading {
                source,
                format,
                sink: &mut *sink,
                counts: Counts::default(),
            };
            let read = match format {
                "plocate" => plocate(&data, &mut reading)?,
                _ => mlocate(&data, &mut reading)?,
            };
            if let Err(why) = read {
                reading.problem(format!("not read to its end: {why}"))?;
                unread += 1;
            }
            names += reading.counts.names;
            folders += reading.counts.folders;
        }
        Ok(json!({"names": names, "folders": folders, "not_read": unread}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packed(data: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
    }

    /// A plocate database of these blocks of names, with which of them
    /// are folders and the settings.
    fn plocate_file(blocks: &[&[u8]], folders: &[u8], settings: &[u8]) -> Vec<u8> {
        let mut file = vec![0u8; 0x70];
        file[..8].copy_from_slice(b"\0plocate");
        file[8..12].copy_from_slice(&1u32.to_le_bytes());
        file[20..24].copy_from_slice(&(blocks.len() as u32).to_le_bytes());
        file[40..44].copy_from_slice(&2u32.to_le_bytes());
        let mut starts = Vec::new();
        for block in blocks {
            starts.push(file.len() as u64);
            file.extend(packed(block));
        }
        starts.push(file.len() as u64);
        let list = file.len() as u64;
        file[32..40].copy_from_slice(&list.to_le_bytes());
        for start in starts {
            file.extend(start.to_le_bytes());
        }
        for (data, length, place) in [(packed(folders), 56, 64), (settings.to_vec(), 88, 96)] {
            let at = file.len() as u64;
            file[length..length + 8].copy_from_slice(&(data.len() as u64).to_le_bytes());
            file[place..place + 8].copy_from_slice(&at.to_le_bytes());
            file.extend(data);
        }
        file
    }

    #[test]
    fn every_name_of_a_plocate_database_with_its_folders_times() {
        // 2026-03-04 09:10:11.5 UTC.
        let mut folders = vec![1];
        folders.extend(1_772_615_411_i64.to_le_bytes());
        folders.extend(500_000_000_u32.to_le_bytes());
        folders.extend([0, 0]);
        let file = plocate_file(
            &[
                b"/home/ada\0/home/ada/notes.txt\0",
                b"/home/ada/removed since.txt\0",
            ],
            &folders,
            b"prune_bind_mounts\x001\0\0prunepaths\0/tmp\0/var/spool\0\0prunenames\0\0",
        );
        let mut entries = Vec::new();
        let summary = LocateDatabase
            .parse_each(
                &[SourceFile::from_bytes("/var/lib/plocate/plocate.db", file)],
                &mut |entry| {
                    entries.push(entry);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(summary, json!({"names": 3, "folders": 1, "not_read": 0}));
        assert_eq!(entries.len(), 4, "{entries:#?}");
        assert_eq!(entries[0]["record"], "settings");
        assert_eq!(
            entries[0]["settings"],
            json!({"prune_bind_mounts": ["1"], "prunepaths": ["/tmp", "/var/spool"], "prunenames": []})
        );
        assert_eq!(entries[1]["database_format"], "plocate");
        assert_eq!(entries[1]["target_path"], "/home/ada");
        assert_eq!(entries[1]["is_directory"], true);
        assert_eq!(entries[1]["directory_changed"], 1_772_615_411_500_i64);
        assert_eq!(entries[2]["target_path"], "/home/ada/notes.txt");
        assert_eq!(entries[2]["is_directory"], false);
        assert_eq!(entries[3]["target_path"], "/home/ada/removed since.txt");
        assert_eq!(entries[3]["directory_changed"], Value::Null);
    }

    #[test]
    fn an_mlocate_database_and_one_cut_short() {
        let mut file = b"\0mlocate".to_vec();
        let settings = b"prunepaths\0/tmp\0\0";
        file.extend((settings.len() as u32).to_be_bytes());
        file.extend([0, 0, 0, 0]);
        file.extend(b"/\0");
        file.extend(settings);
        for (folder, entries) in [
            ("/", &[(1u8, "srv"), (0, "notes.txt")][..]),
            ("/srv", &[(0, "data.bin")][..]),
        ] {
            file.extend(1_772_615_411_i64.to_be_bytes());
            file.extend(0u32.to_be_bytes());
            file.extend([0; 4]);
            file.extend(folder.as_bytes());
            file.push(0);
            for (kind, name) in entries {
                file.push(*kind);
                file.extend(name.as_bytes());
                file.push(0);
            }
            file.push(2);
        }
        let whole = LocateDatabase
            .parse(&[SourceFile::from_bytes(
                "/var/lib/mlocate/mlocate.db",
                file.clone(),
            )])
            .unwrap();
        let named: Vec<(&str, bool)> = whole[1..]
            .iter()
            .map(|e| {
                (
                    e["target_path"].as_str().unwrap(),
                    e["is_directory"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("/", true),
                ("/notes.txt", false),
                ("/srv", true),
                ("/srv/data.bin", false)
            ]
        );
        assert_eq!(whole[0]["settings"], json!({"prunepaths": ["/tmp"]}));
        assert_eq!(whole[1]["directory_changed"], 1_772_615_411_000_i64);
        file.truncate(file.len() - 4);
        let cut = LocateDatabase
            .parse(&[SourceFile::from_bytes("/var/lib/mlocate/mlocate.db", file)])
            .unwrap();
        assert!(cut.last().unwrap()["error"]
            .as_str()
            .unwrap()
            .contains("not read to its end"));
        let other = LocateDatabase
            .parse(&[SourceFile::from_bytes(
                "/var/lib/plocate/plocate.db",
                b"nothing".to_vec(),
            )])
            .unwrap();
        assert!(other[0]["error"]
            .as_str()
            .unwrap()
            .contains("does not begin"));
    }
}
