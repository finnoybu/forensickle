//! BITS jobs: what the Background Intelligent Transfer Service has been
//! asked to download or upload.
//!
//! BITS is the service Windows Update and many updaters download with, so
//! its traffic looks ordinary. It is also used to bring tools onto a
//! machine and to stay there: a job can name a command to run when it
//! finishes or fails, and a job never completed is retried after every
//! restart. The event log records that a transfer happened and its
//! address. The service's own database also has the command, where the
//! file was put, whose job it was and when.
//!
//! On Windows 10 and later the database is `qmgr.db`, an ESE database
//! whose `Jobs` and `Files` tables each hold one undocumented block of
//! bytes per row. Each block begins with a 16-byte mark saying what it is.
//! The rows are read through the tables, and then the whole file is
//! searched for the same marks, which finds earlier copies of a job and
//! jobs since removed that are still in the file's unused space.
//!
//! A job block, after its mark: type, priority and state (four bytes
//! each), four more bytes, the job's identifier, then five counted
//! strings (name, description, command, its arguments, the owner's SID)
//! and the notify flags. Further on, between two copies of a second
//! mark, is the list of its files' identifiers, and after the second
//! copy its error count and times. A file block, after its mark: three
//! counted strings (destination, address, temporary file), two sizes, a
//! byte, the drive and volume as counted strings, and further on a time.
//! A counted string is its length in characters, then UTF-16.
//!
//! One entry for each job and each file, told apart by `record`.
//!
//! Entry fields:
//!   source             the database
//!   record             `job` or `file`
//!   in_table           whether it is a row of the table, and so current.
//!                      Otherwise it was found in the file by its mark:
//!                      an earlier copy, or something since removed
//!   job_exists         `job`: whether the job is still in the table, which
//!                      is also true of an earlier copy of a job that is
//!   offset             where in the file a block found by its mark begins
//!   job_id             the job's identifier. For a file, the job that
//!                      lists it, where one does
//!   name, description  `job`: what whoever made it called it
//!   type               `job`: download, upload, or upload with a reply
//!   state              `job`: queued, transferring, suspended, error,
//!                      transferred, acknowledged, cancelled, ...
//!   priority           `job`: foreground, high, normal or low
//!   notify_command, notify_arguments
//!                      `job`: the program BITS runs when the job
//!                      finishes or fails, and what it is given
//!   notify_flags       `job`: when it tells whoever made it
//!   owner_sid          `job`: the account whose job it is
//!   created, modified, expires   UTC epoch ms. For a file, `created`
//!                      only. A job not completed is cancelled when it
//!                      expires
//!   error_count, transient_error_count, retry_delay, no_progress_timeout
//!                      `job`: how it has fared, and its settings in
//!                      seconds
//!   file_ids           `job`: the identifiers of its files
//!   urls               `job`: the addresses of those of its files that
//!                      are still in the table
//!   file_id            `file`: its row's identifier, when it is a row
//!   url                `file`: where it is fetched from or sent to
//!   destination        `file`: where it is put on this machine
//!   temp_file          `file`: the file it is kept in until done
//!   bytes_total, bytes_transferred   `file`: its size and how much has
//!                      moved, where known
//!   drive, volume      `file`: the drive and volume of the destination
//!   error              why a database could not be read

use std::collections::{HashMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::ese::Database;
use crate::lnk::bytes_of;
use crate::{ParseError, Parser, SourceFile};

pub struct BitsJobs;

const FIELDS: [&str; 33] = [
    "source",
    "record",
    "in_table",
    "job_exists",
    "offset",
    "job_id",
    "name",
    "description",
    "type",
    "state",
    "priority",
    "notify_command",
    "notify_arguments",
    "notify_flags",
    "owner_sid",
    "created",
    "modified",
    "expires",
    "error_count",
    "transient_error_count",
    "retry_delay",
    "no_progress_timeout",
    "file_ids",
    "urls",
    "file_id",
    "url",
    "destination",
    "temp_file",
    "bytes_total",
    "bytes_transferred",
    "drive",
    "volume",
    "error",
];

/// The marks a job block begins with, one for each version of the service.
const JOB_MARKS: [[u8; 16]; 6] = [
    hex("a15609e143afc94292e66f9856eba7f6"),
    hex("9f95d44c6470f24b84d7476a7e62699f"),
    hex("f11926a93203bf4c9427898818958831"),
    hex("c133bcddfb5aaf4db8a12268b39d01ad"),
    hex("d057568f2c013e4ead2cf4a5d7656faf"),
    hex("5067419457031d46a4cc5dd9990706e4"),
];
const FILE_MARK: [u8; 16] = hex("e4cf9e5146d99743b73e268513051ab2");
/// What stands before and after a job's list of files.
const LIST_MARK: [u8; 16] = hex("36da56776f515a43acac44a248fff34d");

const fn digit(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}

const fn hex(text: &str) -> [u8; 16] {
    let text = text.as_bytes();
    let mut out = [0u8; 16];
    let mut index = 0;
    while index < 16 {
        out[index] = digit(text[index * 2]) << 4 | digit(text[index * 2 + 1]);
        index += 1;
    }
    out
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// A count of 100-nanosecond steps since 1601, or nothing for zero.
fn time_at(data: &[u8], at: usize) -> Option<i64> {
    let ticks = u64_at(data, at)?;
    // Anything past the year 3000 is not a time.
    (ticks > 0 && ticks < 441_481_536_000_000_000)
        .then(|| (ticks / 10_000) as i64 - 11_644_473_600_000)
}

fn guid_at(data: &[u8], at: usize) -> Option<String> {
    let b = data.get(at..at + 16)?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

/// A counted string at `at`: its text, and where what follows it begins.
/// `most` is the longest it may sensibly be, in characters.
fn counted(data: &[u8], at: usize, most: usize) -> Option<(String, usize)> {
    let length = u32_at(data, at)? as usize;
    if length > most {
        return None;
    }
    let bytes = data.get(at + 4..at + 4 + length * 2)?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    Some((String::from_utf16_lossy(&units), at + 4 + length * 2))
}

fn find(data: &[u8], mark: &[u8; 16], from: usize) -> Option<usize> {
    data.get(from..)?
        .windows(16)
        .position(|window| window == mark)
        .map(|at| at + from)
}

#[derive(Debug, Clone, PartialEq)]
struct Job {
    id: String,
    kind: u32,
    priority: u32,
    state: u32,
    name: String,
    description: String,
    command: String,
    arguments: String,
    owner: String,
    notify: u32,
    files: Vec<String>,
    errors: Option<u32>,
    transient_errors: Option<u32>,
    retry_delay: Option<u32>,
    no_progress: Option<u32>,
    created: Option<i64>,
    modified: Option<i64>,
    expires: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
struct Transfer {
    destination: String,
    url: String,
    temp: String,
    total: Option<i64>,
    moved: Option<i64>,
    drive: Option<String>,
    volume: Option<String>,
    created: Option<i64>,
}

/// A job from what follows its mark, or nothing if this is not one.
fn job(data: &[u8]) -> Option<Job> {
    let (kind, priority, state) = (u32_at(data, 0)?, u32_at(data, 4)?, u32_at(data, 8)?);
    if kind > 2 || priority > 3 || state > 8 {
        return None;
    }
    let id = guid_at(data, 16)?;
    let (name, at) = counted(data, 32, 4096)?;
    let (description, at) = counted(data, at, 4096)?;
    let (command, at) = counted(data, at, 32_768)?;
    let (arguments, at) = counted(data, at, 32_768)?;
    let (owner, at) = counted(data, at, 256)?;
    if !owner.starts_with("S-1-") {
        return None;
    }
    let notify = u32_at(data, at)?;

    // The list of files stands between two copies of a mark, and the
    // times follow the second. A block cut short has neither.
    let mut found = Job {
        id,
        kind,
        priority,
        state,
        name,
        description,
        command,
        arguments,
        owner,
        notify,
        files: Vec::new(),
        errors: None,
        transient_errors: None,
        retry_delay: None,
        no_progress: None,
        created: None,
        modified: None,
        expires: None,
    };
    let Some(list) = find(data, &LIST_MARK, at).map(|at| at + 16) else {
        return Some(found);
    };
    let count = u32_at(data, list).unwrap_or(0) as usize;
    let after = list + 4 + count.min(10_000) * 16;
    if count > 10_000 || data.get(after..after + 16) != Some(&LIST_MARK[..]) {
        return Some(found);
    }
    found.files = (0..count)
        .filter_map(|index| guid_at(data, list + 4 + index * 16))
        .collect();
    let facts = after + 16;
    let Some(errors) = u32_at(data, facts).filter(|errors| *errors < 10_000) else {
        return Some(found);
    };
    // What is kept about each error stands before the times. On a real
    // database that was 21 bytes for a job with one error; others who have
    // worked this layout out give 25. Whichever puts a time where the
    // time the job was made should be is taken.
    let times = [21usize, 25]
        .iter()
        .map(|each| facts + 4 + errors as usize * each)
        .find(|times| time_at(data, times + 12).is_some())
        .unwrap_or(facts + 4 + errors as usize * 21);
    found.errors = Some(errors);
    found.transient_errors = u32_at(data, times);
    found.retry_delay = u32_at(data, times + 4);
    found.no_progress = u32_at(data, times + 8);
    found.created = time_at(data, times + 12);
    found.modified = time_at(data, times + 20);
    found.expires = time_at(data, times + 58);
    Some(found)
}

/// A file from what follows its mark, or nothing if this is not one.
fn transfer(data: &[u8]) -> Option<Transfer> {
    let (destination, at) = counted(data, 0, 4096)?;
    let (url, at) = counted(data, at, 65_536)?;
    let (temp, at) = counted(data, at, 4096)?;
    let on_a_drive = destination.as_bytes().get(1) == Some(&b':') || destination.starts_with(r"\\");
    if destination.is_empty() || url.is_empty() || !on_a_drive {
        return None;
    }
    // A size not yet known is written as -1.
    let size = |at: usize| u64_at(data, at).map(|n| n as i64).filter(|n| *n >= 0);
    let mut found = Transfer {
        destination,
        url,
        temp,
        total: size(at),
        moved: size(at + 8),
        drive: None,
        volume: None,
        created: None,
    };
    if let Some((drive, next)) = counted(data, at + 17, 4096) {
        if let Some((volume, next)) = counted(data, next, 4096) {
            found.volume = Some(volume).filter(|v| !v.is_empty());
            found.created = time_at(data, next + 29);
        }
        found.drive = Some(drive).filter(|d| !d.is_empty());
    }
    Some(found)
}

fn blank(source: &SourceFile, record: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("record".into(), json!(record));
    entry
}

fn named(value: u32, names: &[&str]) -> String {
    names
        .get(value as usize)
        .map_or_else(|| value.to_string(), |name| name.to_string())
}

fn job_entry(source: &SourceFile, job: &Job) -> Map<String, Value> {
    let mut entry = blank(source, "job");
    let text = |text: &str| (!text.is_empty()).then(|| text.to_string());
    entry.insert("job_id".into(), json!(job.id));
    entry.insert("name".into(), json!(text(&job.name)));
    entry.insert("description".into(), json!(text(&job.description)));
    entry.insert(
        "type".into(),
        json!(named(
            job.kind,
            &["download", "upload", "upload with reply"]
        )),
    );
    entry.insert(
        "state".into(),
        json!(named(
            job.state,
            &[
                "queued",
                "connecting",
                "transferring",
                "suspended",
                "error",
                "transient error",
                "transferred",
                "acknowledged",
                "cancelled"
            ]
        )),
    );
    entry.insert(
        "priority".into(),
        json!(named(
            job.priority,
            &["foreground", "high", "normal", "low"]
        )),
    );
    entry.insert("notify_command".into(), json!(text(&job.command)));
    entry.insert("notify_arguments".into(), json!(text(&job.arguments)));
    let flags: Vec<&str> = [
        (1, "job transferred"),
        (2, "job error"),
        (4, "disabled"),
        (8, "job modified"),
        (16, "file transferred"),
    ]
    .iter()
    .filter(|(bit, _)| job.notify & bit != 0)
    .map(|(_, name)| *name)
    .collect();
    entry.insert("notify_flags".into(), json!(flags));
    entry.insert("owner_sid".into(), json!(job.owner));
    entry.insert("created".into(), json!(job.created));
    entry.insert("modified".into(), json!(job.modified));
    entry.insert("expires".into(), json!(job.expires));
    entry.insert("error_count".into(), json!(job.errors));
    entry.insert("transient_error_count".into(), json!(job.transient_errors));
    entry.insert("retry_delay".into(), json!(job.retry_delay));
    entry.insert("no_progress_timeout".into(), json!(job.no_progress));
    entry.insert("file_ids".into(), json!(job.files));
    entry
}

fn file_entry(source: &SourceFile, file: &Transfer) -> Map<String, Value> {
    let mut entry = blank(source, "file");
    entry.insert("url".into(), json!(file.url));
    entry.insert("destination".into(), json!(file.destination));
    entry.insert(
        "temp_file".into(),
        json!((!file.temp.is_empty()).then_some(&file.temp)),
    );
    entry.insert("bytes_total".into(), json!(file.total));
    entry.insert("bytes_transferred".into(), json!(file.moved));
    entry.insert("drive".into(), json!(file.drive));
    entry.insert("volume".into(), json!(file.volume));
    entry.insert("created".into(), json!(file.created));
    entry
}

/// What follows the first of `marks` in a block, if it has one.
fn after_mark<'a>(blob: &'a [u8], marks: &[[u8; 16]]) -> Option<&'a [u8]> {
    marks
        .iter()
        .filter_map(|mark| find(blob, mark, 0))
        .min()
        .map(|at| &blob[at + 16..])
}

fn read(source: &SourceFile, entries: &mut Vec<Value>) -> Result<(), ParseError> {
    let data = bytes_of(source)?;
    let mut jobs: Vec<Job> = Vec::new();
    let mut files: Vec<(String, Transfer)> = Vec::new();
    let mut problem = None;

    // The tables first: what is in them is current, and a block too long
    // for one page is whole only when read this way.
    match Database::open_named(
        Box::new(std::io::Cursor::new(&data[..])),
        &source.original_path,
    ) {
        Ok(database) => {
            for (table, is_job) in [("Jobs", true), ("Files", false)] {
                if !database.has_table(table) {
                    continue;
                }
                let outcome = database.rows(table, &mut |row| {
                    let (Some(id), Some(blob)) = (row.binary("Id"), row.binary("Blob")) else {
                        return Ok(());
                    };
                    let id = guid_at(&id, 0).unwrap_or_default();
                    if is_job {
                        if let Some(job) = after_mark(&blob, &JOB_MARKS).and_then(job) {
                            jobs.push(job);
                        }
                    } else if let Some(file) = after_mark(&blob, &[FILE_MARK]).and_then(transfer) {
                        files.push((id, file));
                    }
                    Ok(())
                });
                if let Err(reason) = outcome {
                    problem = Some(format!(
                        "the {table} table could not be read whole: {reason}"
                    ));
                }
            }
        }
        // The older `qmgr0.dat` is not a database, and is only searched.
        Err(reason) => {
            if source.original_path.to_ascii_lowercase().ends_with(".db") {
                problem = Some(reason);
            }
        }
    }

    // Which job each current file belongs to, and each job's addresses.
    let mut owner: HashMap<&str, &Job> = HashMap::new();
    for job in &jobs {
        for id in &job.files {
            owner.insert(id.as_str(), job);
        }
    }
    let by_id: HashMap<&str, &Transfer> = files.iter().map(|(id, f)| (id.as_str(), f)).collect();
    for job in &jobs {
        let mut entry = job_entry(source, job);
        entry.insert("in_table".into(), json!(true));
        entry.insert("job_exists".into(), json!(true));
        let urls: Vec<&str> = job
            .files
            .iter()
            .filter_map(|id| by_id.get(id.as_str()).map(|file| file.url.as_str()))
            .collect();
        entry.insert("urls".into(), json!(urls));
        entries.push(Value::Object(entry));
    }
    for (id, file) in &files {
        let mut entry = file_entry(source, file);
        entry.insert("in_table".into(), json!(true));
        entry.insert("file_id".into(), json!(id));
        if let Some(job) = owner.get(id.as_str()) {
            entry.insert("job_id".into(), json!(job.id));
            entry.insert("name".into(), json!(job.name));
        }
        entries.push(Value::Object(entry));
    }

    // Then the whole file, for what the tables no longer hold. The same
    // block can be in the file more than once and is reported once.
    let current: HashSet<String> = jobs.iter().map(|job| job.id.clone()).collect();
    let mut seen_jobs: HashSet<String> = jobs.iter().map(|job| format!("{job:?}")).collect();
    let mut seen_files: HashSet<String> =
        files.iter().map(|(_, file)| format!("{file:?}")).collect();
    let mut at = 0;
    while at + 16 <= data.len() {
        let mark = &data[at..at + 16];
        if JOB_MARKS.iter().any(|known| known == mark) {
            if let Some(job) = job(&data[at + 16..]) {
                if seen_jobs.insert(format!("{job:?}")) {
                    let mut entry = job_entry(source, &job);
                    entry.insert("in_table".into(), json!(false));
                    entry.insert("job_exists".into(), json!(current.contains(&job.id)));
                    entry.insert("offset".into(), json!(at));
                    entries.push(Value::Object(entry));
                }
            }
        } else if mark == FILE_MARK {
            if let Some(file) = transfer(&data[at + 16..]) {
                if seen_files.insert(format!("{file:?}")) {
                    let mut entry = file_entry(source, &file);
                    entry.insert("in_table".into(), json!(false));
                    entry.insert("offset".into(), json!(at));
                    entries.push(Value::Object(entry));
                }
            }
        }
        at += 1;
    }

    if let Some(problem) = problem {
        let mut entry = blank(source, "job");
        entry.insert("record".into(), Value::Null);
        entry.insert("error".into(), json!(problem));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

impl Parser for BitsJobs {
    fn artifact_id(&self) -> &'static str {
        "bits_jobs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            read(source, &mut entries)?;
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ese::build::{database, TableOf};

    const DB: &str = r"C:\ProgramData\Microsoft\Network\Downloader\qmgr.db";
    const JOB_ID: [u8; 16] = [
        0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00,
    ];
    const FILE_ID: [u8; 16] = [7; 16];
    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;

    fn text(text: &str) -> Vec<u8> {
        let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let mut out = (units.len() as u32).to_le_bytes().to_vec();
        out.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        out
    }

    fn job_blob(name: &str, state: u32, command: &str, files: &[[u8; 16]]) -> Vec<u8> {
        job_blob_with(name, state, command, files, 21)
    }

    fn job_blob_with(
        name: &str,
        state: u32,
        command: &str,
        files: &[[u8; 16]],
        about_the_error: usize,
    ) -> Vec<u8> {
        let mut b = JOB_MARKS[4].to_vec();
        b.extend(0u32.to_le_bytes()); // download
        b.extend(2u32.to_le_bytes()); // normal
        b.extend(state.to_le_bytes());
        b.extend([0u8; 4]);
        b.extend(JOB_ID);
        for part in [
            name,
            "made for a test",
            command,
            "/c whoami",
            "S-1-5-21-1-2-3-1001",
        ] {
            b.extend(text(part));
        }
        b.extend(3u32.to_le_bytes()); // told on transfer and on error
        b.extend([0xEEu8; 40]); // what is not read
        b.extend(LIST_MARK);
        b.extend((files.len() as u32).to_le_bytes());
        for file in files {
            b.extend(file);
        }
        b.extend(LIST_MARK);
        b.extend(1u32.to_le_bytes()); // one error
        b.extend(vec![0u8; about_the_error]);
        b.extend(5u32.to_le_bytes());
        b.extend(600u32.to_le_bytes());
        b.extend(1_209_600u32.to_le_bytes());
        b.extend(MARCH.to_le_bytes());
        b.extend((MARCH + 600_000_000).to_le_bytes());
        b.extend([0u8; 30]);
        b.extend((MARCH + 90 * 864_000_000_000).to_le_bytes());
        b
    }

    fn file_blob(url: &str, total: i64) -> Vec<u8> {
        let mut b = FILE_MARK.to_vec();
        b.extend(text(r"C:\Users\Public\tool.exe"));
        b.extend(text(url));
        b.extend(text(r"C:\Users\Public\BIT1A2B.tmp"));
        b.extend(total.to_le_bytes());
        b.extend(4096i64.to_le_bytes());
        b.push(0);
        b.extend(text(r"C:\"));
        b.extend(text(r"\\?\Volume{11111111-2222-3333-4444-555555555555}\"));
        b.extend([0u8; 29]);
        b.extend(MARCH.to_le_bytes());
        b
    }

    fn qmgr(jobs: Vec<Vec<u8>>, files: Vec<Vec<u8>>, loose: Vec<Vec<u8>>) -> SourceFile {
        let table = |name: &'static str, id: [u8; 16], blobs: Vec<Vec<u8>>| TableOf {
            name,
            columns: vec![(1, "Id", 16, 16), (128, "Blob", 9, 0)],
            rows: blobs
                .into_iter()
                .map(|blob| vec![Some(id.to_vec()), Some(blob)])
                .collect(),
        };
        let mut bytes = database(
            &[table("Jobs", JOB_ID, jobs), table("Files", FILE_ID, files)],
            &[],
            false,
        );
        // What the tables no longer hold, left in the file after them.
        for blob in loose {
            bytes.extend(blob);
            bytes.extend([0u8; 64]);
        }
        SourceFile::from_bytes(DB, bytes)
    }

    #[test]
    fn each_job_and_file_in_the_tables_is_an_entry_and_they_are_joined() {
        let source = qmgr(
            vec![job_blob(
                "Updater",
                4,
                r"C:\Windows\System32\cmd.exe",
                &[FILE_ID],
            )],
            vec![file_blob("http://203.0.113.5/tool.exe", -1)],
            vec![],
        );
        let entries = BitsJobs.parse(&[source]).unwrap();
        crate::assert_declared_fields("bits_jobs", &FIELDS, &entries);
        assert_eq!(entries.len(), 2, "{entries:#?}");
        let job = &entries[0];
        assert_eq!(job["record"], "job");
        assert_eq!(job["in_table"], true);
        assert_eq!(job["job_id"], "11223344-5566-7788-99aa-bbccddeeff00");
        assert_eq!(job["name"], "Updater");
        assert_eq!(job["description"], "made for a test");
        assert_eq!(job["type"], "download");
        assert_eq!(job["state"], "error");
        assert_eq!(job["priority"], "normal");
        assert_eq!(job["notify_command"], r"C:\Windows\System32\cmd.exe");
        assert_eq!(job["notify_arguments"], "/c whoami");
        assert_eq!(job["notify_flags"], json!(["job transferred", "job error"]));
        assert_eq!(job["owner_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(job["created"], 1_709_251_200_000i64);
        assert_eq!(job["modified"], 1_709_251_260_000i64);
        assert_eq!(job["expires"], 1_709_251_200_000i64 + 90 * 86_400_000);
        assert_eq!(job["error_count"], 1);
        assert_eq!(job["transient_error_count"], 5);
        assert_eq!(job["retry_delay"], 600);
        assert_eq!(job["no_progress_timeout"], 1_209_600);
        assert_eq!(
            job["file_ids"],
            json!(["07070707-0707-0707-0707-070707070707"])
        );
        assert_eq!(job["urls"], json!(["http://203.0.113.5/tool.exe"]));

        let file = &entries[1];
        assert_eq!(file["record"], "file");
        assert_eq!(file["in_table"], true);
        assert_eq!(file["file_id"], "07070707-0707-0707-0707-070707070707");
        assert_eq!(file["job_id"], "11223344-5566-7788-99aa-bbccddeeff00");
        assert_eq!(file["name"], "Updater");
        assert_eq!(file["url"], "http://203.0.113.5/tool.exe");
        assert_eq!(file["destination"], r"C:\Users\Public\tool.exe");
        assert_eq!(file["temp_file"], r"C:\Users\Public\BIT1A2B.tmp");
        // A size not yet known is not a size.
        assert_eq!(file["bytes_total"], Value::Null);
        assert_eq!(file["bytes_transferred"], 4096);
        assert_eq!(file["drive"], r"C:\");
        assert_eq!(
            file["volume"],
            r"\\?\Volume{11111111-2222-3333-4444-555555555555}\"
        );
        assert_eq!(file["created"], 1_709_251_200_000i64);
        assert_eq!(file["offset"], Value::Null);
    }

    #[test]
    fn what_the_tables_no_longer_hold_is_found_in_the_file_once() {
        let now = job_blob("Updater", 6, "", &[]);
        let before = job_blob("Updater", 2, "", &[]);
        let gone = file_blob("http://203.0.113.5/first.exe", 8192);
        let source = qmgr(
            vec![now.clone()],
            vec![],
            vec![before.clone(), now, gone.clone(), before, gone],
        );
        let entries = BitsJobs.parse(&[source]).unwrap();
        crate::assert_declared_fields("bits_jobs", &FIELDS, &entries);
        // The row, the earlier copy of it once, and the file once. The
        // copy of the row itself is not a second entry.
        assert_eq!(entries.len(), 3, "{entries:#?}");
        assert_eq!(entries[0]["in_table"], true);
        assert_eq!(entries[0]["state"], "transferred");
        assert_eq!(entries[0]["notify_command"], Value::Null);
        assert_eq!(entries[1]["in_table"], false);
        assert_eq!(entries[1]["state"], "transferring");
        // An earlier copy of a job that is still there.
        assert_eq!(entries[1]["job_exists"], true);
        assert_eq!(entries[0]["job_exists"], true);
        assert_eq!(entries[2]["job_exists"], Value::Null);
        assert!(entries[1]["offset"].as_u64().unwrap() > 0);
        assert_eq!(entries[2]["record"], "file");
        assert_eq!(entries[2]["in_table"], false);
        assert_eq!(entries[2]["bytes_total"], 8192);
        assert_eq!(entries[2]["job_id"], Value::Null);
    }

    #[test]
    fn the_times_are_found_whichever_length_the_error_before_them_has() {
        for length in [21, 25] {
            let blob = job_blob_with("Updater", 4, "", &[], length);
            let entries = BitsJobs
                .parse(&[SourceFile::from_bytes("qmgr1.dat", blob)])
                .unwrap();
            assert_eq!(entries[0]["created"], 1_709_251_200_000i64, "{length}");
            assert_eq!(entries[0]["retry_delay"], 600, "{length}");
            assert_eq!(entries[0]["error_count"], 1, "{length}");
        }
    }

    #[test]
    fn what_is_not_a_job_is_passed_over_and_damage_never_panics() {
        // The older file is not a database: it is searched and nothing
        // is said about that.
        let mut old = vec![0u8; 100];
        old.extend(job_blob("Old", 0, "", &[]));
        let entries = BitsJobs
            .parse(&[SourceFile::from_bytes(
                r"C:\ProgramData\Microsoft\Network\Downloader\qmgr0.dat",
                old,
            )])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["name"], "Old");
        assert_eq!(entries[0]["job_exists"], false);
        assert_eq!(entries[0]["error"], Value::Null);

        // A database that is not one says so.
        let entries = BitsJobs
            .parse(&[SourceFile::from_bytes(DB, vec![9u8; 5000])])
            .unwrap();
        crate::assert_declared_fields("bits_jobs", &FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].is_string());

        // A mark with nonsense after it, and a job cut anywhere.
        let mut junk = JOB_MARKS[0].to_vec();
        junk.extend([0xFFu8; 200]);
        junk.extend(FILE_MARK);
        junk.extend([0xFFu8; 200]);
        assert!(BitsJobs
            .parse(&[SourceFile::from_bytes("qmgr1.dat", junk)])
            .unwrap()
            .is_empty());
        let whole = job_blob("Cut", 0, "x", &[FILE_ID]);
        for end in 0..whole.len() {
            let cut = SourceFile::from_bytes("qmgr1.dat", whole[..end].to_vec());
            let entries = BitsJobs.parse(&[cut]).unwrap();
            crate::assert_declared_fields("bits_jobs", &FIELDS, &entries);
        }
        let whole = file_blob("http://x/y", 1);
        for end in 0..whole.len() {
            let cut = SourceFile::from_bytes("qmgr1.dat", whole[..end].to_vec());
            BitsJobs.parse(&[cut]).unwrap();
        }
    }
}
