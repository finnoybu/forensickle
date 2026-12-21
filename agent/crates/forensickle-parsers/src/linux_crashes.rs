//! The programs that crashed (`crash_reports`): the core files
//! systemd-coredump keeps in `/var/lib/systemd/coredump`, and the reports
//! Ubuntu's apport writes to `/var/crash`. A crash is often what is left
//! of an exploit that went wrong, a tool that misbehaved, or a process
//! someone killed with a signal; and a core holds the program's memory,
//! command line and the files it had mapped.
//!
//! `coredump`, one for each core file. Its name gives the `program` (the
//! process's name, `\x2e` and the like undone), `uid`, `boot_id`, `pid`
//! and `time` (to the microsecond, given in ms) and its `compression`
//! (`zst`, `xz`, `lz4` or none). The core itself is an ELF file, read from
//! its start (to 16 MiB once uncompressed), its notes giving: `signal`
//! (and `signal_name`), `signal_code`; for a fault the kernel raised
//! (`signal_code` above 0), `fault_address`, the address that was
//! touched; for a signal another process sent (`kill`, 0 or below),
//! `sender_pid` and `sender_uid`, who sent it; `pid`, `ppid`, `uid`, `gid`,
//! `command_line` (the first 80 bytes, as the kernel keeps them),
//! `executable_path` (the first file mapped, the program itself) and
//! `mapped_files` (every file it had mapped, libraries and anything
//! injected included). A core compressed with LZ4 is given from its name
//! alone. The core is read, not copied into the results.
//!
//! `apport`, one for each `.crash` report: `problem_type`,
//! `executable_path`, `command_line`, `package`, `signal`, `pid`, `uid`
//! (from `ProcStatus`), `date_text` (apport's `Date`, in the machine's
//! local time, as written), `core_included` (whether the report holds the
//! core; where it does, its notes give `signal_code`, `fault_address` or
//! the sender, and `mapped_files`, as for a core file), and `report`:
//! every other field as written, those apport stores encoded (the core,
//! and the like) given as their size only.
//!
//! The program named (`executable_path`) is looked up where the agent
//! runs. Details systemd-coredump sends to the journal (the unit, the
//! command line whole, the stack) are in the journal's entries.
//!
//! Times are UTC epoch ms.

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, file_name};
use crate::{blank_on_disk, Endpoint, OnDisk, ParseError, Parser, SourceFile};

const LOOKUP: [OnDisk; 1] = [OnDisk {
    prefix: "on_disk",
    path: "executable_path",
    modified: None,
    size: None,
    sha1: None,
    packages: false,
    hash_limit: None,
    size_low_32: false,
}];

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
    "program",
    "executable_path",
    "command_line",
    "pid",
    "ppid",
    "uid",
    "gid",
    "boot_id",
    "time",
    "date_text",
    "signal",
    "signal_name",
    "signal_code",
    "fault_address",
    "sender_pid",
    "sender_uid",
    "compression",
    "mapped_files",
    "problem_type",
    "package",
    "core_included",
    "report",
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
    "error",
];

/// How much of a core is read, once uncompressed: its notes are near the
/// start, after the list of its segments.
const HEAD: u64 = 16 * 1024 * 1024;

pub struct CrashReports;

impl Parser for CrashReports {
    fn artifact_id(&self) -> &'static str {
        "crash_reports"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            files: &LOOKUP,
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = begin(source, FIELDS);
            blank_on_disk(&mut entry);
            let name = file_name(&source.original_path);
            let read = if name.ends_with(".crash") {
                entry.insert("record".into(), json!("apport"));
                apport(source, &mut entry)
            } else {
                entry.insert("record".into(), json!("coredump"));
                coredump(source, name, &mut entry)
            };
            if let Err(why) = read {
                entry.insert("error".into(), json!(why));
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

fn signal_name(number: i64) -> Option<&'static str> {
    Some(match number {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        10 => "SIGUSR1",
        11 => "SIGSEGV",
        12 => "SIGUSR2",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        24 => "SIGXCPU",
        25 => "SIGXFSZ",
        31 => "SIGSYS",
        _ => return None,
    })
}

/// `\x2e` and the like, as systemd escapes a name, undone.
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\\' && bytes.get(at + 1) == Some(&b'x') {
            if let Some(value) = text
                .get(at + 2..at + 4)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            {
                out.push(value);
                at += 4;
                continue;
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// -------------------------------------------------------------- coredump

fn coredump(source: &SourceFile, name: &str, entry: &mut Map<String, Value>) -> Result<(), String> {
    // core.<program>.<uid>.<boot id>.<pid>.<microseconds>[.<compression>]
    let compression = [".zst", ".xz", ".lz4"]
        .iter()
        .find(|ext| name.ends_with(*ext))
        .map(|ext| &ext[1..]);
    let stem = name
        .strip_prefix("core.")
        .ok_or("not named as systemd-coredump names a core")?;
    let stem = match compression {
        Some(ext) => &stem[..stem.len() - ext.len() - 1],
        None => stem,
    };
    // The program's name may hold dots of its own: the rest is read from
    // the end.
    let mut parts = stem.rsplitn(5, '.');
    let time = parts.next().and_then(|t| t.parse::<i64>().ok());
    let pid = parts.next().and_then(|p| p.parse::<i64>().ok());
    let boot = parts.next();
    let uid = parts.next().and_then(|u| u.parse::<i64>().ok());
    let program = parts.next().map(unescape);
    entry.insert("program".into(), json!(program));
    entry.insert("uid".into(), json!(uid));
    entry.insert("boot_id".into(), json!(boot));
    entry.insert("pid".into(), json!(pid));
    entry.insert("time".into(), json!(time.map(|t| t / 1000)));
    entry.insert("compression".into(), json!(compression.unwrap_or("none")));
    let file = source
        .open()
        .map_err(|error| format!("could not be read: {error}"))?;
    let mut head = Vec::new();
    let read = match compression {
        Some("lz4") => {
            return Err("compressed with LZ4, which is not read here: its name is given".into())
        }
        Some("zst") => ruzstd::decoding::StreamingDecoder::new(file)
            .map_err(|error| format!("its zstd compression could not be undone: {error}"))?
            .take(HEAD)
            .read_to_end(&mut head)
            .map(|_| ()),
        Some(_) => {
            let mut limited = Limited { out: &mut head };
            match lzma_rs::xz_decompress(&mut std::io::BufReader::new(file), &mut limited) {
                // Stopped at the limit on purpose.
                Err(lzma_rs::error::Error::IoError(e))
                    if e.kind() == std::io::ErrorKind::WriteZero =>
                {
                    Ok(())
                }
                other => other.map_err(|e| std::io::Error::other(e.to_string())),
            }
        }
        None => file.take(HEAD).read_to_end(&mut head).map(|_| ()),
    };
    if let Err(error) = read {
        if head.is_empty() {
            return Err(format!("its compression could not be undone: {error}"));
        }
    }
    notes(&head, entry)
}

/// A writer that takes up to `HEAD` bytes and then refuses.
struct Limited<'a> {
    out: &'a mut Vec<u8>,
}

impl std::io::Write for Limited<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let room = HEAD as usize - self.out.len().min(HEAD as usize);
        if room == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        let take = bytes.len().min(room);
        self.out.extend_from_slice(&bytes[..take]);
        Ok(take)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn i32_at(bytes: &[u8], at: usize) -> Option<i64> {
    Some(i64::from(i32::from_le_bytes(
        bytes.get(at..at + 4)?.try_into().ok()?,
    )))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// A C string in a fixed field: up to its first zero.
fn c_text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end])
        .trim_end()
        .to_string()
}

const NT_PRSTATUS: u32 = 1;
const NT_PRPSINFO: u32 = 3;
const NT_SIGINFO: u32 = 0x5349_4749;
const NT_FILE: u32 = 0x4649_4c45;
const PT_NOTE: u32 = 4;

/// What a core's notes say: an ELF64 file, little-endian, of type core.
fn notes(core: &[u8], entry: &mut Map<String, Value>) -> Result<(), String> {
    if !core.starts_with(b"\x7fELF") {
        return Err("the core is not an ELF file".into());
    }
    if core.get(4) != Some(&2) || core.get(5) != Some(&1) {
        return Err("the core is not 64-bit little-endian ELF, which is what is read here".into());
    }
    if u16_at(core, 16) != Some(4) {
        return Err("the ELF file is not a core".into());
    }
    let short = || "the core's start is cut short".to_string();
    let table = u64_at(core, 32).ok_or_else(short)? as usize;
    let size = u16_at(core, 54).ok_or_else(short)? as usize;
    let mut count = u16_at(core, 56).ok_or_else(short)? as usize;
    if count == 0xffff {
        // Too many segments for the header: the first section says.
        let sections = u64_at(core, 40).ok_or_else(short)? as usize;
        count = u32_at(core, sections + 44).ok_or_else(short)? as usize;
    }
    let mut seen_status = false;
    let mut found = false;
    for index in 0..count {
        let at = table + index * size;
        if u32_at(core, at) != Some(PT_NOTE) {
            continue;
        }
        let offset = u64_at(core, at + 8).ok_or_else(short)? as usize;
        let length = u64_at(core, at + 32).ok_or_else(short)? as usize;
        let Some(segment) = core.get(offset..offset.saturating_add(length)) else {
            return Err(format!(
                "the core's notes are past the first {} MiB read",
                HEAD / 1024 / 1024
            ));
        };
        found = true;
        let mut at = 0;
        while at + 12 <= segment.len() {
            let name_size = u32_at(segment, at).unwrap_or(0) as usize;
            let desc_size = u32_at(segment, at + 4).unwrap_or(0) as usize;
            let kind = u32_at(segment, at + 8).unwrap_or(0);
            let desc_at = at + 12 + name_size.div_ceil(4) * 4;
            let Some(desc) = segment.get(desc_at..desc_at + desc_size) else {
                break;
            };
            match kind {
                // The first is the thread that took the signal.
                NT_PRSTATUS if !seen_status => {
                    seen_status = true;
                    let signal = i32_at(desc, 0).filter(|s| *s > 0);
                    if entry.get("signal").is_none_or(Value::is_null) {
                        entry.insert("signal".into(), json!(signal));
                    }
                }
                NT_PRPSINFO => {
                    entry.insert("uid".into(), json!(u32_at(desc, 16)));
                    entry.insert("gid".into(), json!(u32_at(desc, 20)));
                    entry.insert("pid".into(), json!(i32_at(desc, 24)));
                    entry.insert("ppid".into(), json!(i32_at(desc, 28)));
                    if let Some(name) = desc.get(40..56) {
                        if entry.get("program").is_none_or(Value::is_null) {
                            entry.insert("program".into(), json!(c_text(name)));
                        }
                    }
                    entry.insert("command_line".into(), json!(desc.get(56..136).map(c_text)));
                }
                NT_SIGINFO => {
                    let signal = i32_at(desc, 0).filter(|s| *s > 0);
                    let code = i32_at(desc, 8);
                    entry.insert("signal".into(), json!(signal));
                    entry.insert("signal_code".into(), json!(code));
                    if code.is_some_and(|code| code <= 0) {
                        // Sent by a process (kill, tkill, sigqueue): the
                        // sender's process and user are kept.
                        entry.insert("sender_pid".into(), json!(i32_at(desc, 16)));
                        entry.insert("sender_uid".into(), json!(u32_at(desc, 20)));
                    } else if matches!(signal, Some(4 | 7 | 8 | 11)) {
                        // A fault: the address that was touched.
                        entry.insert(
                            "fault_address".into(),
                            json!(u64_at(desc, 16).map(|a| format!("{a:#x}"))),
                        );
                    }
                }
                NT_FILE => {
                    let files = mapped(desc);
                    entry.insert("executable_path".into(), json!(files.first()));
                    entry.insert("mapped_files".into(), json!(files));
                }
                _ => {}
            }
            at = desc_at + desc_size.div_ceil(4) * 4;
        }
    }
    if !found {
        return Err("the core has no notes".into());
    }
    let signal = entry.get("signal").and_then(Value::as_i64);
    entry.insert("signal_name".into(), json!(signal.and_then(signal_name)));
    Ok(())
}

/// The files a core says were mapped, each once, in the order first
/// mapped.
fn mapped(desc: &[u8]) -> Vec<String> {
    let count = u64_at(desc, 0).unwrap_or(0) as usize;
    let names_at = 16usize.saturating_add(count.saturating_mul(24));
    let mut out: Vec<String> = Vec::new();
    for name in desc
        .get(names_at..)
        .unwrap_or(&[])
        .split(|b| *b == 0)
        .take(count)
    {
        let name = String::from_utf8_lossy(name).into_owned();
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

// ---------------------------------------------------------------- apport

/// The core an apport report holds (`base64`, then the gzip of the core,
/// each line a piece of it in base64 of its own): what its notes say that the report does not.
fn embedded_core(value: &str, entry: &mut Map<String, Value>) {
    // Each line is encoded on its own, padding and all.
    let mut packed = Vec::new();
    for line in value.lines().skip(1) {
        match crate::timeline::base64(line.trim()) {
            Some(bytes) => packed.extend(bytes),
            None => return,
        }
    }
    let mut head = Vec::new();
    let _ = flate2::read::MultiGzDecoder::new(&packed[..])
        .take(HEAD)
        .read_to_end(&mut head);
    let mut found = Map::new();
    if notes(&head, &mut found).is_err() {
        return;
    }
    for field in [
        "ppid",
        "gid",
        "signal_code",
        "fault_address",
        "sender_pid",
        "sender_uid",
        "mapped_files",
    ] {
        if entry.get(field).is_none_or(Value::is_null) {
            if let Some(value) = found.remove(field) {
                entry.insert(field.into(), value);
            }
        }
    }
}

/// An apport report: `Key: value` lines, a value going on in lines that
/// begin with a space; one written `base64` is binary.
fn apport(source: &SourceFile, entry: &mut Map<String, Value>) -> Result<(), String> {
    let bytes = source
        .whole()
        .map_err(|error| format!("could not be read: {error}"))?;
    let text = String::from_utf8_lossy(&bytes);
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if let Some(more) = line.strip_prefix(' ') {
            if let Some((_, value)) = fields.last_mut() {
                if !value.is_empty() {
                    value.push('\n');
                }
                value.push_str(more);
            }
        } else if let Some((key, value)) = line.split_once(':') {
            fields.push((key.to_string(), value.trim_start().to_string()));
        }
    }
    if fields.is_empty() {
        return Err("not an apport report: no fields".into());
    }
    let mut report = Map::new();
    for (key, value) in fields {
        let text = || json!(value.clone());
        match key.as_str() {
            "ProblemType" => {
                entry.insert("problem_type".into(), text());
            }
            "ExecutablePath" => {
                entry.insert("executable_path".into(), text());
            }
            "ProcCmdline" => {
                entry.insert("command_line".into(), text());
            }
            "Package" => {
                entry.insert("package".into(), text());
            }
            "Date" => {
                entry.insert("date_text".into(), text());
            }
            "Signal" => {
                let number = value.trim().parse::<i64>().ok();
                entry.insert("signal".into(), json!(number));
                entry.insert("signal_name".into(), json!(number.and_then(signal_name)));
            }
            "Pid" => {
                entry.insert("pid".into(), json!(value.trim().parse::<i64>().ok()));
            }
            "ProcStatus" => {
                for line in value.lines() {
                    if let Some(ids) = line.strip_prefix("Uid:") {
                        let uid = ids
                            .split_whitespace()
                            .next()
                            .and_then(|u| u.parse::<i64>().ok());
                        entry.insert("uid".into(), json!(uid));
                    } else if let Some(ids) = line.strip_prefix("Gid:") {
                        let gid = ids
                            .split_whitespace()
                            .next()
                            .and_then(|g| g.parse::<i64>().ok());
                        entry.insert("gid".into(), json!(gid));
                    } else if let Some(ppid) = line.strip_prefix("PPid:") {
                        entry.insert("ppid".into(), json!(ppid.trim().parse::<i64>().ok()));
                    } else if let Some(pid) = line.strip_prefix("Pid:") {
                        if entry.get("pid").is_none_or(Value::is_null) {
                            entry.insert("pid".into(), json!(pid.trim().parse::<i64>().ok()));
                        }
                    }
                }
                report.insert(key, text());
            }
            _ => {
                if value.starts_with("base64") {
                    if key == "CoreDump" {
                        entry.insert("core_included".into(), json!(true));
                        embedded_core(&value, entry);
                    }
                    report.insert(key, json!(format!("(encoded, {} characters)", value.len())));
                } else {
                    report.insert(key, text());
                }
            }
        }
    }
    if entry.get("core_included").is_none_or(Value::is_null) {
        entry.insert("core_included".into(), json!(false));
    }
    if entry.get("program").is_none_or(Value::is_null) {
        let program = entry
            .get("executable_path")
            .and_then(Value::as_str)
            .map(|path| file_name(path).to_string());
        entry.insert("program".into(), json!(program));
    }
    entry.insert("report".into(), Value::Object(report));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small core: an ELF header, one note segment with the notes given.
    fn core(notes: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (kind, desc) in notes {
            body.extend_from_slice(&5u32.to_le_bytes());
            body.extend_from_slice(&(desc.len() as u32).to_le_bytes());
            body.extend_from_slice(&kind.to_le_bytes());
            body.extend_from_slice(b"CORE\0\0\0\0");
            body.extend_from_slice(desc);
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }
        let mut out = vec![0u8; 64];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[16..18].copy_from_slice(&4u16.to_le_bytes());
        out[32..40].copy_from_slice(&64u64.to_le_bytes());
        out[54..56].copy_from_slice(&56u16.to_le_bytes());
        out[56..58].copy_from_slice(&1u16.to_le_bytes());
        let mut header = vec![0u8; 56];
        header[0..4].copy_from_slice(&PT_NOTE.to_le_bytes());
        header[8..16].copy_from_slice(&120u64.to_le_bytes());
        header[32..40].copy_from_slice(&(body.len() as u64).to_le_bytes());
        out.extend(header);
        out.extend(body);
        out
    }

    fn sample() -> Vec<u8> {
        let mut status = vec![0u8; 336];
        status[0..4].copy_from_slice(&11i32.to_le_bytes());
        let mut info = vec![0u8; 136];
        info[16..20].copy_from_slice(&1000u32.to_le_bytes());
        info[20..24].copy_from_slice(&1000u32.to_le_bytes());
        info[24..28].copy_from_slice(&4242i32.to_le_bytes());
        info[28..32].copy_from_slice(&4200i32.to_le_bytes());
        info[40..48].copy_from_slice(b"lab.tool");
        info[56..72].copy_from_slice(b"/tmp/lab.tool -x");
        let mut siginfo = vec![0u8; 128];
        siginfo[0..4].copy_from_slice(&11i32.to_le_bytes());
        siginfo[8..12].copy_from_slice(&1i32.to_le_bytes());
        siginfo[16..24].copy_from_slice(&0xdead_beefu64.to_le_bytes());
        let mut files = Vec::new();
        files.extend_from_slice(&3u64.to_le_bytes());
        files.extend_from_slice(&4096u64.to_le_bytes());
        files.extend(vec![0u8; 3 * 24]);
        files.extend_from_slice(b"/tmp/lab.tool\0/tmp/lab.tool\0/tmp/evil.so\0");
        core(&[
            (NT_PRSTATUS, status),
            (NT_PRPSINFO, info),
            (NT_SIGINFO, siginfo),
            (NT_FILE, files),
        ])
    }

    fn parse(files: Vec<(&str, Vec<u8>)>) -> Vec<Value> {
        let sources: Vec<SourceFile> = files
            .into_iter()
            .map(|(path, bytes)| SourceFile::from_bytes(path, bytes))
            .collect();
        let entries = CrashReports.parse(&sources).unwrap();
        crate::assert_declared_fields("crash_reports", FIELDS, &entries);
        entries
    }

    #[test]
    fn a_core_gives_its_name_and_its_notes() {
        let plain = sample();
        let mut packed = Vec::new();
        ruzstd::encoding::compress(
            &plain[..],
            &mut packed,
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let name = "/var/lib/systemd/coredump/core.lab\\x2etool.1000.0123456789abcdef0123456789abcdef.4242.1709288430250000";
        let entries = parse(vec![
            (&format!("{name}.zst"), packed),
            (name, plain),
            (
                "/var/lib/systemd/coredump/core.x.0.b.1.2.lz4",
                vec![1, 2, 3],
            ),
        ]);
        for entry in &entries[..2] {
            assert_eq!(entry["error"], Value::Null, "{entry}");
            assert_eq!(entry["record"], "coredump");
            assert_eq!(entry["program"], "lab.tool");
            assert_eq!(entry["uid"], 1000);
            assert_eq!(entry["gid"], 1000);
            assert_eq!(entry["pid"], 4242);
            assert_eq!(entry["ppid"], 4200);
            assert_eq!(entry["boot_id"], "0123456789abcdef0123456789abcdef");
            assert_eq!(entry["time"], 1_709_288_430_250i64);
            assert_eq!(entry["signal"], 11);
            assert_eq!(entry["signal_name"], "SIGSEGV");
            assert_eq!(entry["signal_code"], 1);
            assert_eq!(entry["fault_address"], "0xdeadbeef");
            assert_eq!(entry["command_line"], "/tmp/lab.tool -x");
            assert_eq!(entry["executable_path"], "/tmp/lab.tool");
            assert_eq!(
                entry["mapped_files"],
                json!(["/tmp/lab.tool", "/tmp/evil.so"])
            );
        }
        assert_eq!(entries[0]["compression"], "zst");
        assert_eq!(entries[1]["compression"], "none");
        let lz4 = &entries[2];
        assert_eq!(lz4["compression"], "lz4");
        assert_eq!(lz4["program"], "x");
        assert!(lz4["error"].as_str().unwrap().contains("LZ4"));
    }

    #[test]
    fn an_apport_report_gives_its_fields() {
        let report = "ProblemType: Crash\nArchitecture: amd64\nDate: Fri Mar  1 10:20:30 2024\nExecutablePath: /usr/bin/lab-tool\nPackage: lab-tool 1.0\nProcCmdline: lab-tool --serve 192.0.2.5\nProcStatus:\n Name:\tlab-tool\n PPid:\t1\n Uid:\t1000\t1000\t1000\t1000\n Gid:\t1000\t1000\t1000\t1000\nSignal: 6\nCoreDump: base64\n H4sICAAAAAAC/0NvcmVEdW1wAA==\n";
        let entries = parse(vec![(
            "/var/crash/_usr_bin_lab-tool.1000.crash",
            report.as_bytes().to_vec(),
        )]);
        let crash = &entries[0];
        assert_eq!(crash["record"], "apport");
        assert_eq!(crash["problem_type"], "Crash");
        assert_eq!(crash["program"], "lab-tool");
        assert_eq!(crash["executable_path"], "/usr/bin/lab-tool");
        assert_eq!(crash["command_line"], "lab-tool --serve 192.0.2.5");
        assert_eq!(crash["package"], "lab-tool 1.0");
        assert_eq!(crash["date_text"], "Fri Mar  1 10:20:30 2024");
        assert_eq!(crash["signal_name"], "SIGABRT");
        assert_eq!(
            (
                crash["uid"].as_i64(),
                crash["gid"].as_i64(),
                crash["ppid"].as_i64()
            ),
            (Some(1000), Some(1000), Some(1))
        );
        assert_eq!(crash["core_included"], true);
        assert_eq!(crash["report"]["Architecture"], "amd64");
        assert!(crash["report"]["CoreDump"]
            .as_str()
            .unwrap()
            .starts_with("(encoded"));
    }
    #[test]
    fn a_signal_sent_by_kill_names_who_sent_it() {
        let mut siginfo = vec![0u8; 128];
        siginfo[0..4].copy_from_slice(&11i32.to_le_bytes());
        siginfo[16..20].copy_from_slice(&3175i32.to_le_bytes());
        siginfo[20..24].copy_from_slice(&1000u32.to_le_bytes());
        let entries = parse(vec![(
            "/var/lib/systemd/coredump/core.sleep.1000.b.3176.1709288430000000",
            core(&[(NT_SIGINFO, siginfo)]),
        )]);
        let crash = &entries[0];
        assert_eq!(crash["signal_code"], 0);
        assert_eq!(crash["sender_pid"], 3175);
        assert_eq!(crash["sender_uid"], 1000);
        assert_eq!(crash["fault_address"], Value::Null);
    }
    #[test]
    fn the_core_in_an_apport_report_is_read_too() {
        use std::io::Write;
        let mut packed = Vec::new();
        {
            let mut encoder =
                flate2::write::GzEncoder::new(&mut packed, flate2::Compression::default());
            encoder.write_all(&sample()).unwrap();
            encoder.finish().unwrap();
        }
        // As apport writes it: each piece encoded on its own, so that a
        // line may end in padding.
        let lines: Vec<String> = packed
            .chunks(100)
            .map(|chunk| format!(" {}", crate::unified_log::base64(chunk)))
            .collect();
        let report = format!(
            "ProblemType: Crash\nExecutablePath: /tmp/lab.tool\nProcStatus:\n Pid:\t4242\n Uid:\t1000\t1000\t1000\t1000\nSignal: 11\nCoreDump: base64\n{}\n",
            lines.join("\n")
        );
        let entries = parse(vec![(
            "/var/crash/_tmp_lab.tool.1000.crash",
            report.into_bytes(),
        )]);
        let crash = &entries[0];
        assert_eq!(crash["pid"], 4242);
        assert_eq!(crash["ppid"], 4200);
        assert_eq!(crash["fault_address"], "0xdeadbeef");
        assert_eq!(
            crash["mapped_files"],
            json!(["/tmp/lab.tool", "/tmp/evil.so"])
        );
        assert_eq!(crash["executable_path"], "/tmp/lab.tool");
    }
}
