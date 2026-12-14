//! Programs that ran, from the prefetch files Windows keeps to start them
//! faster.
//!
//! The first time a program runs, Windows watches what it loads for its
//! first ten seconds and writes that down in `Windows\Prefetch`, in a file
//! named for the program and a hash of where it was started from
//! (`NOTEPAD.EXE-D8414F97.pf`). Each later run updates the file. So a
//! prefetch file is evidence the program ran, with when, how many times
//! and what it touched, and it stays after the program is deleted.
//!
//! What it is not: a complete list. Windows keeps a limited number of
//! files (1,024 on Windows 8 and later) and drops the oldest. Prefetching
//! is usually switched off on servers. A run is written down some seconds
//! after it starts, so a program still in its first seconds may not be
//! there yet.
//!
//! One entry for each file:
//!   source           the prefetch file
//!   file_created     when the prefetch file was created, UTC epoch ms.
//!                    Close to the first time the program ran from that
//!                    place, unless the file has been dropped and made anew
//!   file_modified    when it was last written: close to the last run
//!   file_accessed, file_changed, file_size
//!   name_matches     true if the file is named for the program and hash
//!                    it holds inside. False for a file that was renamed
//!   executable_name  the program, as Windows wrote it: upper case, and no
//!                    more than 29 characters
//!   hash             the hash of the program's location, eight hex digits
//!   format_version   17 Windows XP and 2003, 23 Vista and 7, 26 Windows 8,
//!                    30 Windows 10 and 11, 31 Windows 11
//!   compressed       true if the file was stored compressed, as Windows
//!                    10 and later do
//!   size             the size of the file's contents, as it states
//!   run_count        how many times the program ran from that place
//!   last_run         when it last ran, UTC epoch ms
//!   previous_runs    the runs before that, newest first: up to seven on
//!                    Windows 8 and later, none before
//!   executable_path  the program's own file, among the files it loaded.
//!                    Null if none of them has its name
//!   path_validated   true if hashing that path gives the file's hash, so
//!                    it is certainly where the program ran from. False
//!                    is not a sign of anything wrong: the hash also
//!                    covers part of the command line for programs that
//!                    host others (svchost, dllhost, rundll32), for apps
//!                    from the Store, and for programs started with a
//!                    /prefetch switch, as browsers start their helpers
//!   executable_file  that path with a drive letter, where the agent found
//!                    the volume on the endpoint. Null if the volume is not
//!                    there now (a stick since removed), or off the endpoint
//!   volume_count     how many volumes the program read from
//!   volumes          for each: device_path, serial (hex), created (UTC
//!                    epoch ms), and how many directories and file
//!                    references it lists
//!   directory_count, directories   the folders it read from
//!   file_count, files_loaded       the files it loaded, in the order it
//!                    first touched them
//!   error            what could not be read, if anything. An entry with
//!                    an error holds whatever could be
//!
//! Paths are as Windows recorded them: upper case, starting with the
//! volume's device (`\VOLUME{...}` on Windows 10 and later,
//! `\DEVICE\HARDDISKVOLUME2` before), not a drive letter.
//!
//! On the endpoint the agent finds which drive the program's volume is, by
//! the volume's serial number, and looks up the file there, filling in
//! `executable_file` and the `on_disk_*` fields (see `ON_DISK_FIELDS`). What
//! it finds is the file there now, which a later version of the program may
//! have replaced.

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::hive::filetime_ms;
use crate::{xpress, Endpoint, OnDisk, ParseError, Parser, SourceFile};

pub struct Prefetch;

/// Larger than any prefetch file; a stated size beyond it is damage.
const LARGEST: usize = 64 * 1024 * 1024;
const HEADER: usize = 84;

/// Where things are in each version of the format.
struct Layout {
    last_run: usize,
    run_times: usize,
    run_count: usize,
    volume_entry: usize,
}

fn layout(version: u32) -> Option<Layout> {
    Some(match version {
        17 => Layout {
            last_run: 36,
            run_times: 1,
            run_count: 60,
            volume_entry: 40,
        },
        23 => Layout {
            last_run: 44,
            run_times: 1,
            run_count: 68,
            volume_entry: 104,
        },
        26 => Layout {
            last_run: 44,
            run_times: 8,
            run_count: 124,
            volume_entry: 104,
        },
        30 | 31 => Layout {
            last_run: 44,
            run_times: 8,
            run_count: 124,
            volume_entry: 96,
        },
        _ => return None,
    })
}

impl Parser for Prefetch {
    fn artifact_id(&self) -> &'static str {
        "prefetch"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "file_created",
            "file_modified",
            "file_accessed",
            "file_changed",
            "file_size",
            "name_matches",
            "executable_name",
            "hash",
            "format_version",
            "compressed",
            "size",
            "run_count",
            "last_run",
            "previous_runs",
            "executable_path",
            "path_validated",
            "executable_file",
            "volume_count",
            "volumes",
            "directory_count",
            "directories",
            "file_count",
            "files_loaded",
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
        ]
    }

    fn endpoint(&self) -> Endpoint {
        const PROGRAM: OnDisk = OnDisk {
            prefix: "on_disk",
            path: "executable_file",
            modified: None,
            size: None,
            sha1: None,
            packages: false,
            hash_limit: None,
            size_low_32: false,
        };
        Endpoint {
            files: &[PROGRAM],
            volume_paths: &[("executable_path", "executable_file")],
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let io = |e| ParseError::Io {
                path: source.original_path.clone(),
                source: e,
            };
            let mut raw = Vec::new();
            source
                .open()
                .map_err(io)?
                .read_to_end(&mut raw)
                .map_err(io)?;
            let mut read = Contents::default();
            // One damaged file is reported as such; the others still count.
            if let Err(error) = read.file(&raw) {
                read.error = Some(error);
            }
            let name = source
                .original_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or_default();
            let expected = match (&read.executable_name, read.hash) {
                (Some(program), Some(hash)) => Some(format!("{program}-{hash:08X}.pf")),
                _ => None,
            };
            let (path, validated) = read.executable();
            let mut entry = json!({
                "source": source.original_path,
                "file_created": source.created,
                "file_modified": source.modified,
                "file_accessed": source.accessed,
                "file_changed": source.changed,
                "file_size": source.size.or(Some(raw.len() as u64)),
                "name_matches": expected.map(|expected| expected.eq_ignore_ascii_case(name)),
                "executable_name": read.executable_name,
                "hash": read.hash.map(|hash| format!("{hash:08X}")),
                "format_version": read.version,
                "compressed": read.compressed,
                "size": read.size,
                "run_count": read.run_count,
                "last_run": read.runs.first(),
                "previous_runs": read.runs.get(1..).unwrap_or_default(),
                "executable_path": path,
                "path_validated": validated,
                "executable_file": Value::Null,
                "volume_count": read.volumes.len(),
                "volumes": read.volumes,
                "directory_count": read.directories.len(),
                "directories": read.directories,
                "file_count": read.files.len(),
                "files_loaded": read.files,
                "error": read.error,
            });
            crate::blank_on_disk(entry.as_object_mut().unwrap());
            entries.push(entry);
        }
        Ok(entries)
    }
}

/// What has been read from one file so far.
#[derive(Default)]
struct Contents {
    compressed: Option<bool>,
    version: Option<u32>,
    size: Option<u32>,
    executable_name: Option<String>,
    hash: Option<u32>,
    run_count: Option<u32>,
    /// Newest first.
    runs: Vec<i64>,
    files: Vec<String>,
    volumes: Vec<Value>,
    directories: Vec<String>,
    error: Option<String>,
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

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

impl Contents {
    fn file(&mut self, raw: &[u8]) -> Result<(), String> {
        if raw.is_empty() {
            return Err("the file is empty".into());
        }
        let unpacked;
        let data = if raw.starts_with(b"MAM") {
            self.compressed = Some(true);
            let flags = *raw.get(3).ok_or("the file ends inside its header")?;
            if flags & 0x0f != 4 {
                return Err(format!(
                    "compressed in a way that is not read ({})",
                    flags & 0x0f
                ));
            }
            let size = u32_at(raw, 4).ok_or("the file ends inside its header")? as usize;
            if size > LARGEST {
                return Err(format!("states a size of {size} bytes, which is damage"));
            }
            // A checksum, where the flag says there is one, comes first.
            let start = if flags & 0x80 != 0 { 12 } else { 8 };
            let packed = raw.get(start..).ok_or("the file ends inside its header")?;
            unpacked = xpress::decompress(packed, size)
                .map_err(|e| format!("could not be decompressed: {}", e.0))?;
            &unpacked[..]
        } else {
            self.compressed = Some(false);
            raw
        };

        if data.get(4..8) != Some(b"SCCA") {
            return Err("not a prefetch file: the signature is missing".into());
        }
        let short = || "the file ends inside its header".to_string();
        let version = u32_at(data, 0).ok_or_else(short)?;
        self.version = Some(version);
        self.size = u32_at(data, 12);
        let name = utf16(data.get(16..76).ok_or_else(short)?);
        self.executable_name = Some(name.split('\0').next().unwrap_or_default().to_string());
        self.hash = u32_at(data, 76);
        let Some(layout) = layout(version) else {
            return Err(format!("version {version} of the format is not read"));
        };

        let info = |at: usize| u32_at(data, HEADER + at).ok_or_else(short);
        let (names_at, names_size) = (info(16)? as usize, info(20)? as usize);
        let (volumes_at, volume_count, volumes_size) =
            (info(24)? as usize, info(28)? as usize, info(32)? as usize);
        for index in 0..layout.run_times {
            let ticks = u64_at(data, HEADER + layout.last_run + index * 8).ok_or_else(short)?;
            // Unused places are zero, and zero is no time: where the one
            // place a format has is zero, no run time is given.
            if ticks != 0 {
                self.runs.push(filetime_ms(ticks));
            }
        }
        // Later builds of Windows 10 and 11 keep the count eight bytes
        // earlier; what is then four bytes before the old place is not zero.
        let moved = matches!(version, 30 | 31) && info(layout.run_count - 4)? != 0;
        self.run_count = Some(info(if moved {
            layout.run_count - 8
        } else {
            layout.run_count
        })?);

        // From here on a part that cannot be read is noted and the rest
        // still read.
        match data.get(names_at..names_at.saturating_add(names_size)) {
            Some(names) => {
                self.files = utf16(names)
                    .split('\0')
                    .filter(|name| !name.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            None => self.note("the list of files is outside the file"),
        }
        match data.get(volumes_at..volumes_at.saturating_add(volumes_size)) {
            Some(block) => {
                for index in 0..volume_count {
                    if let Err(problem) = self.volume(block, index, layout.volume_entry) {
                        self.note(&format!("volume {index}: {problem}"));
                        break;
                    }
                }
            }
            None => self.note("the list of volumes is outside the file"),
        }
        Ok(())
    }

    fn note(&mut self, problem: &str) {
        if self.error.is_none() {
            self.error = Some(problem.to_string());
        }
    }

    /// One volume. Everything it points to is given from the start of the
    /// volumes' block.
    fn volume(&mut self, block: &[u8], index: usize, entry_size: usize) -> Result<(), String> {
        let short = || "its record is cut short".to_string();
        let at = index.checked_mul(entry_size).ok_or_else(short)?;
        let entry = block
            .get(at..at.saturating_add(entry_size))
            .ok_or_else(short)?;
        let number = |at: usize| u32_at(entry, at).map(|n| n as usize).ok_or_else(short);
        let (path_at, path_chars) = (number(0)?, number(4)?);
        let created = u64_at(entry, 8).ok_or_else(short)?;
        let serial = number(16)?;
        let (references_at, references_size) = (number(20)?, number(24)?);
        let (directories_at, directory_count) = (number(28)?, number(32)?);
        let path = block
            .get(path_at..path_at.saturating_add(path_chars.saturating_mul(2)))
            .map(utf16)
            .ok_or("its device path is outside the file")?;

        // A count, then the references themselves.
        let references = block
            .get(references_at..references_at.saturating_add(references_size))
            .filter(|_| references_size >= 8)
            .and_then(|list| u32_at(list, 4));

        let mut directories = Vec::new();
        let mut at = directories_at;
        for _ in 0..directory_count {
            // A count of characters, the characters, and an end mark.
            let Some(chars) = u16_at(block, at).map(usize::from) else {
                self.note(&format!("volume {index}: its folders are cut short"));
                break;
            };
            let Some(name) = block.get(at + 2..at + 2 + chars * 2) else {
                self.note(&format!("volume {index}: its folders are cut short"));
                break;
            };
            directories.push(utf16(name));
            at += 2 + chars * 2 + 2;
        }
        self.volumes.push(json!({
            "device_path": path,
            "serial": format!("{serial:X}"),
            "created": (created != 0).then(|| filetime_ms(created)),
            "directory_count": directories.len(),
            "file_reference_count": references,
        }));
        self.directories.extend(directories);
        Ok(())
    }

    /// The program's own file among those it loaded, and whether hashing
    /// its path gives the file's hash.
    fn executable(&self) -> (Option<String>, Option<bool>) {
        let (Some(program), Some(hash), Some(version)) =
            (&self.executable_name, self.hash, self.version)
        else {
            return (None, None);
        };
        if program.is_empty() {
            return (None, None);
        }
        let file_name = |path: &str| path.rsplit('\\').next().unwrap_or_default().to_string();
        // A name of 29 characters may have been cut to fit.
        let candidates: Vec<&String> = self
            .files
            .iter()
            .filter(|path| {
                let name = file_name(path);
                name.eq_ignore_ascii_case(program)
                    || (program.chars().count() == 29
                        && name.to_uppercase().starts_with(&program.to_uppercase()))
            })
            .collect();
        for candidate in &candidates {
            if hashed_forms(candidate).any(|form| location_hash(&form, version) == hash) {
                return (Some(candidate.to_string()), Some(true));
            }
        }
        match candidates.first() {
            Some(first) => (Some(first.to_string()), Some(false)),
            None => (None, Some(false)),
        }
    }
}

/// The paths Windows may have hashed for a recorded path. Windows 10 and
/// later record the volume by its identifier but hash the device path
/// (`\DEVICE\HARDDISKVOLUME3\...`), and the file does not say which number
/// the volume had, so each is tried.
fn hashed_forms(path: &str) -> impl Iterator<Item = String> + '_ {
    let rest = path
        .to_ascii_uppercase()
        .starts_with(r"\VOLUME{")
        .then(|| path.find('}').map(|end| &path[end + 1..]))
        .flatten();
    std::iter::once(path.to_string()).chain((1..=255).filter(move |_| rest.is_some()).map(
        move |number| {
            format!(
                r"\DEVICE\HARDDISKVOLUME{number}{}",
                rest.unwrap_or_default()
            )
        },
    ))
}

/// The hash Windows makes of a program's location, over the path in upper
/// case as UTF-16.
fn location_hash(path: &str, version: u32) -> u32 {
    let bytes = path
        .to_uppercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<u8>>();
    let start = if version == 17 { 0u32 } else { 314_159 };
    let mut hash = bytes.iter().fold(start, |hash, byte| {
        hash.wrapping_mul(37).wrapping_add(u32::from(*byte))
    });
    if version == 17 {
        // Windows XP and 2003 scramble it further.
        hash = hash.wrapping_mul(314_159_269);
        if hash > 0x8000_0000 {
            hash = 0u32.wrapping_sub(hash);
        }
        hash %= 1_000_000_007;
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_time_of_zero_is_no_run_time() {
        // The two formats that hold one run time, with that time zero.
        for version in [17u32, 23] {
            let mut data = vec![0u8; HEADER + 160];
            data[0..4].copy_from_slice(&version.to_le_bytes());
            data[4..8].copy_from_slice(b"SCCA");
            let size = data.len() as u32;
            data[12..16].copy_from_slice(&size.to_le_bytes());
            let name = wide("EDITOR.EXE");
            data[16..16 + name.len()].copy_from_slice(&name);
            let source =
                SourceFile::from_bytes(r"C:\Windows\Prefetch\EDITOR.EXE-00000001.pf", data);
            let entry = &Prefetch.parse(&[source]).unwrap()[0];
            assert_eq!(entry["error"], Value::Null, "format {version}");
            assert_eq!(entry["format_version"], version);
            assert_eq!(entry["last_run"], Value::Null, "format {version}");
            assert_eq!(entry["previous_runs"], json!([]));
        }
    }
    use crate::xpress::build::{block, Piece};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;
    const HOUR: u64 = 36_000_000_000;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    const VOLUME: &str = r"\VOLUME{01da6b5d6a0b8f00-1234abcd}";

    /// A Windows 10 prefetch file, as it is once decompressed.
    fn windows_10(program: &str, files: &[String], hash: u32, moved: bool) -> Vec<u8> {
        let mut names = Vec::new();
        for file in files {
            names.extend(wide(file));
            names.extend([0, 0]);
        }
        // One volume: its record, its device path, its file references and
        // two folders.
        let mut volumes = vec![0u8; 96];
        let path_at = volumes.len();
        volumes.extend(wide(VOLUME));
        volumes.extend([0, 0]);
        let references_at = volumes.len();
        volumes.extend(3u32.to_le_bytes());
        volumes.extend(2u32.to_le_bytes());
        volumes.extend([0u8; 8 + 16]);
        let directories_at = volumes.len();
        let folders = [format!(r"{VOLUME}\WINDOWS"), format!(r"{VOLUME}\TOOLS")];
        for folder in &folders {
            volumes.extend((folder.encode_utf16().count() as u16).to_le_bytes());
            volumes.extend(wide(folder));
            volumes.extend([0, 0]);
        }
        let put = |block: &mut Vec<u8>, at: usize, value: u32| {
            block[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(&mut volumes, 0, path_at as u32);
        put(&mut volumes, 4, VOLUME.encode_utf16().count() as u32);
        volumes[8..16].copy_from_slice(&MARCH.to_le_bytes());
        put(&mut volumes, 16, 0x1234_abcd);
        put(&mut volumes, 20, references_at as u32);
        put(&mut volumes, 24, 32);
        put(&mut volumes, 28, directories_at as u32);
        put(&mut volumes, 32, 2);

        let information = if moved { 216 } else { 224 };
        let names_at = HEADER + information;
        let volumes_at = names_at + names.len();
        let mut data = vec![0u8; names_at];
        put(&mut data, 0, 30);
        data[4..8].copy_from_slice(b"SCCA");
        let name = wide(program);
        data[16..16 + name.len()].copy_from_slice(&name);
        put(&mut data, 76, hash);
        put(&mut data, HEADER + 16, names_at as u32);
        put(&mut data, HEADER + 20, names.len() as u32);
        put(&mut data, HEADER + 24, volumes_at as u32);
        put(&mut data, HEADER + 28, 1);
        put(&mut data, HEADER + 32, volumes.len() as u32);
        // Three runs, an hour apart, newest first.
        for (index, run) in [MARCH + 2 * HOUR, MARCH + HOUR, MARCH].iter().enumerate() {
            let at = HEADER + 44 + index * 8;
            data[at..at + 8].copy_from_slice(&run.to_le_bytes());
        }
        if moved {
            put(&mut data, HEADER + 116, 3);
            put(&mut data, HEADER + 120, 1);
        } else {
            put(&mut data, HEADER + 124, 3);
        }
        data.extend(names);
        data.extend(volumes);
        let size = data.len() as u32;
        put(&mut data, 12, size);
        data
    }

    fn compressed(data: &[u8]) -> Vec<u8> {
        let mut file = b"MAM\x04".to_vec();
        file.extend((data.len() as u32).to_le_bytes());
        file.extend(block(&[Piece::Bytes(data)]));
        file
    }

    fn files() -> Vec<String> {
        vec![
            format!(r"{VOLUME}\WINDOWS\SYSTEM32\NTDLL.DLL"),
            format!(r"{VOLUME}\TOOLS\EDITOR.EXE"),
        ]
    }

    #[test]
    fn a_compressed_file_gives_its_runs_and_what_was_loaded() {
        // Windows hashed the device path; the file names the volume.
        let hash = location_hash(r"\DEVICE\HARDDISKVOLUME3\TOOLS\EDITOR.EXE", 30);
        let data = windows_10("EDITOR.EXE", &files(), hash, false);
        let mut source = SourceFile::from_bytes(
            format!(r"C:\Windows\Prefetch\EDITOR.EXE-{hash:08X}.pf"),
            compressed(&data),
        );
        source.created = Some(MARCH_MS);
        source.modified = Some(MARCH_MS + 7_200_000);
        let entries = Prefetch.parse(&[source]).unwrap();
        crate::assert_declared_fields("prefetch", Prefetch.fields(), &entries);
        let entry = &entries[0];
        assert_eq!(entry["error"], Value::Null);
        assert_eq!(entry["compressed"], true);
        assert_eq!(entry["format_version"], 30);
        assert_eq!(entry["size"], data.len());
        assert_eq!(entry["executable_name"], "EDITOR.EXE");
        assert_eq!(entry["hash"], format!("{hash:08X}"));
        assert_eq!(entry["name_matches"], true);
        assert_eq!(entry["file_created"], MARCH_MS);
        assert_eq!(entry["run_count"], 3);
        assert_eq!(entry["last_run"], MARCH_MS + 7_200_000);
        assert_eq!(
            entry["previous_runs"],
            json!([MARCH_MS + 3_600_000, MARCH_MS])
        );
        assert_eq!(entry["file_count"], 2);
        assert_eq!(entry["files_loaded"], json!(files()));
        assert_eq!(
            entry["executable_path"],
            format!(r"{VOLUME}\TOOLS\EDITOR.EXE")
        );
        assert_eq!(entry["path_validated"], true);
        assert_eq!(entry["volume_count"], 1);
        assert_eq!(
            entry["volumes"],
            json!([{
                "device_path": VOLUME,
                "serial": "1234ABCD",
                "created": MARCH_MS,
                "directory_count": 2,
                "file_reference_count": 2,
            }])
        );
        assert_eq!(
            entry["directories"],
            json!([format!(r"{VOLUME}\WINDOWS"), format!(r"{VOLUME}\TOOLS")])
        );
    }

    #[test]
    fn the_count_is_read_where_later_builds_keep_it() {
        let data = windows_10("EDITOR.EXE", &files(), 1, true);
        let source = SourceFile::from_bytes(r"C:\Windows\Prefetch\RENAMED.pf", data);
        let entry = &Prefetch.parse(&[source]).unwrap()[0];
        assert_eq!(entry["error"], Value::Null);
        assert_eq!(entry["compressed"], false);
        assert_eq!(entry["run_count"], 3);
        // Not named for what it holds, and the hash is not its path's.
        assert_eq!(entry["name_matches"], false);
        assert_eq!(entry["path_validated"], false);
        assert_eq!(
            entry["executable_path"],
            format!(r"{VOLUME}\TOOLS\EDITOR.EXE")
        );
    }

    #[test]
    fn a_program_that_loaded_no_file_of_its_name_has_no_path() {
        let data = windows_10("SVCHOST.EXE", &files(), 1, false);
        let source = SourceFile::from_bytes(r"C:\Windows\Prefetch\SVCHOST.EXE-00000001.pf", data);
        let entry = &Prefetch.parse(&[source]).unwrap()[0];
        assert_eq!(entry["executable_path"], Value::Null);
        assert_eq!(entry["path_validated"], false);
        assert_eq!(entry["name_matches"], true);
    }

    #[test]
    fn a_damaged_file_is_an_entry_with_an_error_and_never_a_panic() {
        let hash = 7;
        let good = windows_10("EDITOR.EXE", &files(), hash, false);
        let parse = |bytes: Vec<u8>| {
            let entries = Prefetch
                .parse(&[SourceFile::from_bytes(r"C:\Windows\Prefetch\X.pf", bytes)])
                .unwrap();
            crate::assert_declared_fields("prefetch", Prefetch.fields(), &entries);
            entries.into_iter().next().unwrap()
        };
        assert_eq!(parse(Vec::new())["error"], "the file is empty");
        assert!(parse(b"hello, this is not one".to_vec())["error"]
            .as_str()
            .unwrap()
            .contains("signature"));
        let mut newer = good.clone();
        newer[0] = 99;
        let entry = parse(newer);
        assert!(entry["error"].as_str().unwrap().contains("version 99"));
        assert_eq!(
            entry["executable_name"], "EDITOR.EXE",
            "what could be read is kept"
        );
        // Cut short: the header is read, the volumes are noted as missing.
        let entry = parse(good[..good.len() - 150].to_vec());
        assert_eq!(entry["run_count"], 3);
        assert_eq!(entry["file_count"], 2);
        assert!(entry["error"].as_str().unwrap().contains("volume"));
        // A compressed file that is cut short, or says it is enormous.
        let packed = compressed(&good);
        assert!(parse(packed[..packed.len() / 2].to_vec())["error"]
            .as_str()
            .unwrap()
            .contains("decompressed"));
        let mut huge = packed.clone();
        huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(huge)["error"].as_str().unwrap().contains("damage"));
        // Cut anywhere, or with any byte changed, it still answers.
        for cut in (0..good.len()).step_by(7) {
            parse(good[..cut].to_vec());
            let mut changed = good.clone();
            changed[cut] ^= 0xff;
            parse(changed);
        }
    }

    #[test]
    fn locations_hash_as_windows_hashes_them() {
        // Hashes Windows gave these locations, known from the names of
        // prefetch files on any machine installed the usual way.
        let system32 = r"\DEVICE\HARDDISKVOLUME2\WINDOWS\SYSTEM32";
        assert_eq!(
            location_hash(&format!(r"{system32}\CALC.EXE"), 23),
            0x77FD_F17F
        );
        assert_eq!(
            location_hash(&format!(r"{system32}\notepad.exe"), 30),
            0xD841_4F97,
            "case does not matter"
        );
        // Windows XP hashes differently.
        assert_eq!(
            location_hash(r"\DEVICE\HARDDISKVOLUME1\WINDOWS\SYSTEM32\NOTEPAD.EXE", 17),
            0x3363_51A9
        );
    }
}
