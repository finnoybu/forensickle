//! Windows Error Reporting: what Windows wrote down when a program
//! crashed, hung or was stopped.
//!
//! A report is evidence that a program ran, kept apart from the usual
//! places: it names the program and where it was, the library it failed
//! in, every library it had loaded, and on current Windows a SHA-1 of the
//! program, which outlasts the program's deletion. Malware that crashes,
//! and ordinary programs that crash because something was injected into
//! them, both leave one.
//!
//! Reports are kept for the whole machine under `ProgramData` and for each
//! user under their profile, in `ReportArchive` (sent or set aside) and
//! `ReportQueue` (waiting), each in a folder of its own with whatever was
//! gathered beside it. Memory dumps of crashed programs are kept in each
//! user's `CrashDumps`, and of the system in `Windows\Minidump`.
//!
//! One entry for each file, told apart by `record`:
//!   report     a `Report.wer`: the report itself
//!   metadata   a `WERInternalMetadata.xml`: the process and its parents
//!   dump       a memory dump, described and not read into
//!   file       anything else kept with a report
//!
//! Entry fields:
//!   source, username, user_sid   the file, and whose profile it is in
//!   file_created, file_modified, file_accessed, size
//!                      the file's own times, UTC epoch ms, and its size
//!   record             as above
//!   store              `archive`, `queue`, `temp`, `crash dumps` or
//!                      `minidump`
//!   folder             the report's own folder, which names the kind of
//!                      event, the program and the report
//!   event_time         when it happened, UTC epoch ms
//!   event_type         Windows' name for the kind: APPCRASH, AppHangB1,
//!                      MoAppCrash, BEX64, ...
//!   friendly_event_name  the same in words, in the system's language
//!   app_name, app_path the program, and the file it ran from
//!   original_filename  the name the program was built with
//!   application_identity  Windows' identifier for the program
//!   sha1               the program file's SHA-1, where Windows recorded it
//!   target_app_id, target_app_version  as Windows wrote them
//!   report_id, bucket_id   the report's identifier, and the group
//!                      Microsoft's service put it in
//!   report_type, report_status, upload_time, is_fatal  as recorded
//!   fault_module, fault_module_version, exception_code, exception_offset
//!                      where and how it failed, for a crash
//!   signature, dynamic_signature
//!                      every value the report is identified by, by name
//!   loaded_modules     every library the program had loaded
//!   pid, parent_image, parent_pid, ancestors
//!                      from the metadata: the process, its parent, and
//!                      the chain above it
//!   other              every value not given a field of its own
//!   dump_format, dump_time   for a dump: its kind, and when a minidump
//!                      says it was written
//!   error              why a file could not be read

use std::collections::BTreeMap;
use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::{ParseError, Parser, SourceFile};

pub struct WerDumps;

const FIELDS: [&str; 41] = [
    "source",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "size",
    "record",
    "store",
    "folder",
    "event_time",
    "event_type",
    "friendly_event_name",
    "app_name",
    "app_path",
    "original_filename",
    "application_identity",
    "sha1",
    "target_app_id",
    "target_app_version",
    "report_id",
    "bucket_id",
    "report_type",
    "report_status",
    "upload_time",
    "is_fatal",
    "fault_module",
    "fault_module_version",
    "exception_code",
    "exception_offset",
    "signature",
    "dynamic_signature",
    "loaded_modules",
    "pid",
    "parent_image",
    "parent_pid",
    "ancestors",
    "other",
    "dump_format",
    "dump_time",
    "error",
];

/// Reports larger than this are not reports.
const LARGEST_REPORT: u64 = 64 * 1024 * 1024;

fn blank(source: &SourceFile, record: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    let path = &source.original_path;
    entry.insert("source".into(), json!(path));
    entry.insert("username".into(), json!(username_from_path(path)));
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert("file_created".into(), json!(source.created));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("file_accessed".into(), json!(source.accessed));
    entry.insert("size".into(), json!(source.size));
    entry.insert("record".into(), json!(record));
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    let store = [
        ("\\reportarchive\\", "archive"),
        ("\\reportqueue\\", "queue"),
        ("\\wer\\temp\\", "temp"),
        ("\\crashdumps\\", "crash dumps"),
        ("\\minidump\\", "minidump"),
    ]
    .iter()
    .find(|(part, _)| lower.contains(part))
    .map(|(_, name)| *name);
    entry.insert("store".into(), json!(store));
    if matches!(store, Some("archive" | "queue")) {
        let mut parts = path.rsplit(['\\', '/']);
        parts.next();
        let folder = parts.next().filter(|f| {
            !f.eq_ignore_ascii_case("ReportArchive") && !f.eq_ignore_ascii_case("ReportQueue")
        });
        entry.insert("folder".into(), json!(folder));
    }
    entry
}

/// Windows writes these files as UTF-16; anything else is taken as UTF-8.
pub(crate) fn text_of(data: &[u8]) -> String {
    let wide = |data: &[u8]| {
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
        wide(rest)
    } else if data.len() >= 4 && data[1] == 0 && data[3] == 0 {
        wide(data)
    } else {
        String::from_utf8_lossy(data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data)).into_owned()
    }
}

/// A count of 100-nanosecond steps since 1601, as Windows writes a time,
/// to UTC epoch milliseconds.
fn windows_time(text: &str) -> Option<i64> {
    let ticks: i64 = text.trim().parse().ok()?;
    (ticks > 0).then(|| ticks / 10_000 - 11_644_473_600_000)
}

/// `2024-03-01T00:00:00Z` to UTC epoch milliseconds.
pub(crate) fn iso_time(text: &str) -> Option<i64> {
    let text = text.trim().trim_end_matches('Z');
    let (date, time) = text.split_once('T')?;
    let mut date = date.split('-').map(|p| p.parse::<i64>().ok());
    let (year, month, day) = (date.next()??, date.next()??, date.next()??);
    let mut time = time.split(':');
    let hour: i64 = time.next()?.parse().ok()?;
    let minute: i64 = time.next()?.parse().ok()?;
    // Whole seconds and thousandths, each read as written: a fraction
    // read as a decimal number comes out a millisecond short for some.
    let seconds = time.next().unwrap_or("0");
    let (whole, fraction) = seconds.split_once('.').unwrap_or((seconds, ""));
    let whole: i64 = whole.parse().ok()?;
    if !fraction.bytes().all(|b| b.is_ascii_digit()) || !(0..=60).contains(&whole) {
        return None;
    }
    let millis: i64 = format!("{fraction:0<3}")[..3].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    // Days since 1970, by the usual count from the civil date.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some((((days * 24 + hour) * 60 + minute) * 60 + whole) * 1000 + millis)
}

/// `Sig[3].Name` as `("Sig", 3, "Name")`; `LoadedModule[0]` as
/// `("LoadedModule", 0, "")`.
fn numbered(key: &str) -> Option<(&str, usize, &str)> {
    let (name, rest) = key.split_once('[')?;
    let (index, rest) = rest.split_once(']')?;
    let part = rest.strip_prefix('.').unwrap_or(rest);
    Some((name, index.parse().ok()?, part))
}

/// The program's SHA-1 out of the identifier Windows gives it: for
/// programs it has hashed that is `W:<id>!0000<sha1>!<name>`.
fn sha1_of(target: &str) -> Option<String> {
    if !target.starts_with('W') {
        return None;
    }
    let hash = target.split('!').nth(1)?;
    let hash = hash.strip_prefix("0000").unwrap_or(hash);
    (hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hash.to_ascii_lowercase())
}

fn report(source: &SourceFile) -> Result<Map<String, Value>, ParseError> {
    let mut entry = blank(source, "report");
    let text = text_of(&bytes_of(source)?);
    let mut plain: Vec<(String, String)> = Vec::new();
    // Numbered values, by name then number then part.
    let mut groups: BTreeMap<String, BTreeMap<usize, Vec<(String, String)>>> = BTreeMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim_end_matches('\r'));
        match numbered(key) {
            Some((name, index, part)) => groups
                .entry(name.to_string())
                .or_default()
                .entry(index)
                .or_default()
                .push((part.to_string(), value.to_string())),
            None => plain.push((key.to_string(), value.to_string())),
        }
    }
    if plain.is_empty() && groups.is_empty() {
        entry.insert(
            "error".into(),
            json!("the file holds nothing a report is made of"),
        );
        return Ok(entry);
    }

    let mut other = Map::new();
    for (key, value) in plain {
        let field = match key.as_str() {
            "EventType" => "event_type",
            "FriendlyEventName" => "friendly_event_name",
            "AppName" => "app_name",
            "AppPath" => "app_path",
            "OriginalFilename" => "original_filename",
            "ApplicationIdentity" => "application_identity",
            "TargetAppVer" => "target_app_version",
            "ReportIdentifier" => "report_id",
            "Response.BucketId" => "bucket_id",
            "ReportType" => "report_type",
            "ReportStatus" => "report_status",
            "EventTime" => {
                entry.insert("event_time".into(), json!(windows_time(&value)));
                continue;
            }
            "UploadTime" => {
                entry.insert("upload_time".into(), json!(windows_time(&value)));
                continue;
            }
            "IsFatal" => {
                entry.insert("is_fatal".into(), json!(value.trim() == "1"));
                continue;
            }
            "TargetAppId" => {
                entry.insert("sha1".into(), json!(sha1_of(&value)));
                "target_app_id"
            }
            _ => {
                other.insert(key, json!(value));
                continue;
            }
        };
        entry.insert(field.into(), json!(value));
    }

    for (name, items) in groups {
        let part = |item: &[(String, String)], wanted: &str| {
            item.iter()
                .find(|(part, _)| part.eq_ignore_ascii_case(wanted))
                .map(|(_, value)| value.clone())
        };
        // Values that come as a name and what it holds.
        let named = |label: &str| -> Map<String, Value> {
            let mut out = Map::new();
            for (index, item) in &items {
                let name = part(item, label).unwrap_or_else(|| index.to_string());
                out.insert(name, json!(part(item, "Value")));
            }
            out
        };
        match name.as_str() {
            "Sig" => {
                let signature = named("Name");
                for (label, field) in [
                    ("Fault Module Name", "fault_module"),
                    ("Fault Module Version", "fault_module_version"),
                    ("Exception Code", "exception_code"),
                    ("Exception Offset", "exception_offset"),
                ] {
                    if let Some(value) = signature.get(label) {
                        entry.insert(field.into(), value.clone());
                    }
                }
                entry.insert("signature".into(), Value::Object(signature));
            }
            "DynamicSig" => {
                entry.insert("dynamic_signature".into(), Value::Object(named("Name")));
            }
            "LoadedModule" => {
                let modules: Vec<Value> = items
                    .values()
                    .filter_map(|item| part(item, ""))
                    .map(Value::String)
                    .collect();
                entry.insert("loaded_modules".into(), json!(modules));
            }
            _ if items.values().all(|item| part(item, "Key").is_some()) => {
                other.insert(name, Value::Object(named("Key")));
            }
            _ => {
                let list: Vec<Value> = items
                    .values()
                    .map(|item| match item.as_slice() {
                        [(part, value)] if part.is_empty() => json!(value),
                        parts => Value::Object(
                            parts
                                .iter()
                                .map(|(part, value)| (part.clone(), json!(value)))
                                .collect(),
                        ),
                    })
                    .collect();
                other.insert(name, json!(list));
            }
        }
    }
    if !other.is_empty() {
        entry.insert("other".into(), Value::Object(other));
    }
    Ok(entry)
}

type Node<'a> = roxmltree::Node<'a, 'a>;

fn child<'a>(node: Node<'a>, name: &str) -> Option<Node<'a>> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == name)
}

fn word(node: Option<Node>) -> Option<String> {
    let text = node?.text()?.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// Every element directly inside this one that holds only text.
fn leaves(node: Option<Node>) -> Map<String, Value> {
    let mut out = Map::new();
    for element in node.into_iter().flat_map(|n| n.children()) {
        if element.is_element() && !element.children().any(|c| c.is_element()) {
            if let Some(text) = word(Some(element)) {
                out.insert(element.tag_name().name().to_string(), json!(text));
            }
        }
    }
    out
}

fn metadata(source: &SourceFile) -> Result<Map<String, Value>, ParseError> {
    let mut entry = blank(source, "metadata");
    let text = text_of(&bytes_of(source)?);
    // The declaration says UTF-16, which the text no longer is.
    let body = match (text.find("<?xml"), text.find("?>")) {
        (Some(start), Some(end)) if start < end => &text[end + 2..],
        _ => &text[..],
    };
    let document = match roxmltree::Document::parse(body) {
        Ok(document) => document,
        Err(e) => {
            entry.insert("error".into(), json!(format!("not readable as XML: {e}")));
            return Ok(entry);
        }
    };
    let root = document.root_element();
    if root.tag_name().name() != "WERReportMetadata" {
        entry.insert(
            "error".into(),
            json!(format!(
                "not a report's metadata: its outermost element is <{}>",
                root.tag_name().name()
            )),
        );
        return Ok(entry);
    }
    let information = child(root, "ReportInformation");
    entry.insert(
        "report_id".into(),
        json!(word(information.and_then(|i| child(i, "Guid")))),
    );
    entry.insert(
        "event_time".into(),
        json!(word(information.and_then(|i| child(i, "CreationTime"))).and_then(|t| iso_time(&t))),
    );

    let process = child(root, "ProcessInformation");
    let number = |node: Option<Node>| word(node).and_then(|t| t.parse::<u64>().ok());
    entry.insert(
        "app_name".into(),
        json!(word(process.and_then(|p| child(p, "ImageName")))),
    );
    entry.insert(
        "pid".into(),
        json!(number(process.and_then(|p| child(p, "Pid")))),
    );
    // Each process holds its parent, as far up as Windows went.
    let mut ancestors = Vec::new();
    let mut above = process;
    for _ in 0..64 {
        above = above
            .and_then(|p| child(p, "ParentProcess"))
            .and_then(|p| child(p, "ProcessInformation"));
        let Some(parent) = above else { break };
        let image = word(child(parent, "ImageName"));
        let pid = number(child(parent, "Pid"));
        if ancestors.is_empty() {
            entry.insert("parent_image".into(), json!(image));
            entry.insert("parent_pid".into(), json!(pid));
        }
        ancestors.push(json!({ "image": image, "pid": pid }));
    }
    if !ancestors.is_empty() {
        entry.insert("ancestors".into(), json!(ancestors));
    }

    let mut signature = leaves(child(root, "ProblemSignatures"));
    if let Some(kind) = signature.remove("EventType") {
        entry.insert("event_type".into(), kind);
    }
    if !signature.is_empty() {
        entry.insert("signature".into(), Value::Object(signature));
    }
    let dynamic = leaves(child(root, "DynamicSignatures"));
    if !dynamic.is_empty() {
        entry.insert("dynamic_signature".into(), Value::Object(dynamic));
    }

    let mut other = Map::new();
    for element in root.children().filter(|c| c.is_element()) {
        let name = element.tag_name().name();
        if matches!(
            name,
            "ReportInformation" | "ProblemSignatures" | "DynamicSignatures"
        ) {
            continue;
        }
        let inside = leaves(Some(element));
        let mut inside: Map<String, Value> = match name {
            "ProcessInformation" => inside
                .into_iter()
                .filter(|(key, _)| key != "Pid" && key != "ImageName")
                .collect(),
            _ => inside,
        };
        if let Some(text) = word(Some(element)).filter(|_| inside.is_empty()) {
            other.insert(name.to_string(), json!(text));
        } else if !inside.is_empty() {
            other.insert(name.to_string(), Value::Object(std::mem::take(&mut inside)));
        }
    }
    if !other.is_empty() {
        entry.insert("other".into(), Value::Object(other));
    }
    Ok(entry)
}

/// A dump's kind, and for a minidump when it says it was written, from
/// its first bytes. Nothing more of it is read.
fn dump(source: &SourceFile) -> Option<(&'static str, Option<i64>)> {
    let mut head = [0u8; 32];
    let mut file = source.open().ok()?;
    let mut have = 0;
    while have < head.len() {
        match file.read(&mut head[have..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => have += n,
        }
    }
    let head = &head[..have];
    if head.starts_with(b"MDMP") && head.len() >= 24 {
        let stamp = u32::from_le_bytes(head[20..24].try_into().ok()?);
        return Some(("minidump", (stamp != 0).then(|| i64::from(stamp) * 1000)));
    }
    if head.starts_with(b"PAGEDU64") {
        return Some(("kernel dump, 64-bit", None));
    }
    if head.starts_with(b"PAGEDUMP") {
        return Some(("kernel dump, 32-bit", None));
    }
    None
}

impl Parser for WerDumps {
    fn artifact_id(&self) -> &'static str {
        "wer_dumps"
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
            let lower = source.original_path.to_ascii_lowercase();
            let small = source.size.is_none_or(|size| size <= LARGEST_REPORT);
            let entry = if lower.ends_with(".wer") && small {
                report(source)?
            } else if lower.ends_with("internalmetadata.xml") && small {
                metadata(source)?
            } else {
                match dump(source) {
                    Some((format, time)) => {
                        let mut entry = blank(source, "dump");
                        entry.insert("dump_format".into(), json!(format));
                        entry.insert("dump_time".into(), json!(time));
                        entry
                    }
                    None => blank(source, "file"),
                }
            };
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARCHIVE: &str = r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive";

    fn wide(text: &str) -> Vec<u8> {
        let mut out = vec![0xFF, 0xFE];
        out.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        out
    }

    const REPORT: &str = "Version=1\r\n\
EventType=APPCRASH\r\n\
EventTime=133537248000000000\r\n\
ReportType=2\r\n\
Consent=1\r\n\
UploadTime=133537248600000000\r\n\
ReportStatus=268435456\r\n\
ReportIdentifier=0f0e0d0c-1111-2222-3333-444455556666\r\n\
Wow64Host=34404\r\n\
OriginalFilename=tool.exe\r\n\
TargetAppId=W:0000aaaabbbbccccddddeeeeffff00001111!00000123456789abcdef0123456789ABCDEF01234567!tool.exe\r\n\
TargetAppVer=2024//01//02:03:04:05!1a2b3!tool.exe\r\n\
IsFatal=1\r\n\
Response.BucketId=abcdef0123456789\r\n\
Sig[0].Name=Application Name\r\n\
Sig[0].Value=tool.exe\r\n\
Sig[3].Name=Fault Module Name\r\n\
Sig[3].Value=inject.dll\r\n\
Sig[4].Name=Fault Module Version\r\n\
Sig[4].Value=1.2.3.4\r\n\
Sig[6].Name=Exception Code\r\n\
Sig[6].Value=c0000005\r\n\
Sig[7].Name=Exception Offset\r\n\
Sig[7].Value=0000000000001a2b\r\n\
DynamicSig[1].Name=OS Version\r\n\
DynamicSig[1].Value=10.0.22631.2.0.0.256.48\r\n\
UI[2]=C:\\Tools\\tool.exe\r\n\
UI[3]=tool has stopped working\r\n\
LoadedModule[0]=C:\\Tools\\tool.exe\r\n\
LoadedModule[1]=C:\\WINDOWS\\SYSTEM32\\ntdll.dll\r\n\
LoadedModule[2]=C:\\Users\\Public\\inject.dll\r\n\
State[0].Key=Transport.DoneStage1\r\n\
State[0].Value=1\r\n\
OsInfo[0].Key=vermaj\r\n\
OsInfo[0].Value=10\r\n\
File[0].CabName=memory.hdmp\r\n\
File[0].Path=WERA1B2.tmp.hdmp\r\n\
FriendlyEventName=Stopped working\r\n\
ConsentKey=APPCRASH\r\n\
AppName=A Tool\r\n\
AppPath=C:\\Tools\\tool.exe\r\n\
ApplicationIdentity=00000000000000000000000000000000\r\n\
MetadataHash=123456789\r\n";

    const METADATA: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<WERReportMetadata>
  <OSVersionInformation>
    <WindowsNTVersion>10.0</WindowsNTVersion>
    <Build>22631</Build>
    <Architecture>X64</Architecture>
  </OSVersionInformation>
  <ProcessInformation>
    <Pid>4321</Pid>
    <ImageName>tool.exe</ImageName>
    <CmdLineSignature>00000000</CmdLineSignature>
    <ParentProcess>
      <ProcessInformation>
        <Pid>800</Pid>
        <ImageName>cmd.exe</ImageName>
        <ParentProcess>
          <ProcessInformation>
            <Pid>700</Pid>
            <ImageName>explorer.exe</ImageName>
          </ProcessInformation>
        </ParentProcess>
      </ProcessInformation>
    </ParentProcess>
  </ProcessInformation>
  <ProblemSignatures>
    <EventType>APPCRASH</EventType>
    <Parameter0>tool.exe</Parameter0>
    <Parameter3>inject.dll</Parameter3>
  </ProblemSignatures>
  <DynamicSignatures>
    <Parameter1>10.0.22631.2.0.0.256.48</Parameter1>
  </DynamicSignatures>
  <SecureBootState>1</SecureBootState>
  <ReportInformation>
    <Guid>0f0e0d0c-1111-2222-3333-444455556666</Guid>
    <CreationTime>2024-03-01T00:00:00Z</CreationTime>
  </ReportInformation>
</WERReportMetadata>"#;

    fn declared(entries: &[Value]) {
        let mut declared = FIELDS.to_vec();
        declared.sort_unstable();
        for entry in entries {
            let mut reported: Vec<&str> = entry
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            reported.sort_unstable();
            assert_eq!(reported, declared);
        }
    }

    #[test]
    fn a_report_says_what_ran_where_it_failed_and_what_it_had_loaded() {
        let folder = format!(r"{ARCHIVE}\AppCrash_tool.exe_1234_0f0e0d0c");
        let mut source = SourceFile::from_bytes(format!(r"{folder}\Report.wer"), wide(REPORT));
        source.size = Some(4096);
        source.modified = Some(1_709_251_260_000);
        let entries = WerDumps.parse(&[source]).unwrap();
        declared(&entries);
        let report = &entries[0];
        assert_eq!(report["record"], "report");
        assert_eq!(report["store"], "archive");
        assert_eq!(report["folder"], "AppCrash_tool.exe_1234_0f0e0d0c");
        assert_eq!(report["username"], Value::Null);
        assert_eq!(report["size"], 4096);
        // 2024-03-01 00:00:00 UTC, and a minute later.
        assert_eq!(report["event_time"], 1_709_251_200_000i64);
        assert_eq!(report["upload_time"], 1_709_251_260_000i64);
        assert_eq!(report["event_type"], "APPCRASH");
        assert_eq!(report["friendly_event_name"], "Stopped working");
        assert_eq!(report["app_name"], "A Tool");
        assert_eq!(report["app_path"], r"C:\Tools\tool.exe");
        assert_eq!(report["original_filename"], "tool.exe");
        assert_eq!(report["sha1"], "0123456789abcdef0123456789abcdef01234567");
        assert_eq!(report["report_id"], "0f0e0d0c-1111-2222-3333-444455556666");
        assert_eq!(report["bucket_id"], "abcdef0123456789");
        assert_eq!(report["is_fatal"], true);
        assert_eq!(report["fault_module"], "inject.dll");
        assert_eq!(report["fault_module_version"], "1.2.3.4");
        assert_eq!(report["exception_code"], "c0000005");
        assert_eq!(report["exception_offset"], "0000000000001a2b");
        assert_eq!(report["signature"]["Application Name"], "tool.exe");
        assert_eq!(
            report["dynamic_signature"]["OS Version"],
            "10.0.22631.2.0.0.256.48"
        );
        assert_eq!(
            report["loaded_modules"],
            json!([
                r"C:\Tools\tool.exe",
                r"C:\WINDOWS\SYSTEM32\ntdll.dll",
                r"C:\Users\Public\inject.dll"
            ])
        );
        // What has no field of its own is kept, in the shape it came in.
        let other = &report["other"];
        assert_eq!(other["Version"], "1");
        assert_eq!(other["MetadataHash"], "123456789");
        assert_eq!(other["State"]["Transport.DoneStage1"], "1");
        assert_eq!(other["OsInfo"]["vermaj"], "10");
        assert_eq!(
            other["UI"],
            json!([r"C:\Tools\tool.exe", "tool has stopped working"])
        );
        assert_eq!(other["File"][0]["CabName"], "memory.hdmp");
        assert_eq!(report["error"], Value::Null);
    }

    #[test]
    fn a_hash_is_given_only_where_windows_recorded_one() {
        assert_eq!(sha1_of("U:Contoso.App_1.0.0.0_x64__abc!App"), None);
        assert_eq!(sha1_of("W:0000aa!0000zz!tool.exe"), None);
        assert_eq!(sha1_of("W:0000aa"), None);
        assert_eq!(
            sha1_of("W:00!0000A123456789abcdef0123456789abcdef01234567!x.exe").as_deref(),
            Some("a123456789abcdef0123456789abcdef01234567")
        );
    }

    #[test]
    fn metadata_gives_the_process_and_the_chain_above_it() {
        let path = r"C:\Users\ada\AppData\Local\Microsoft\Windows\WER\ReportQueue\AppCrash_tool.exe_1\WERA1B2.tmp.WERInternalMetadata.xml";
        let entries = WerDumps
            .parse(&[SourceFile::from_bytes(path, wide(METADATA))])
            .unwrap();
        declared(&entries);
        let entry = &entries[0];
        assert_eq!(entry["record"], "metadata");
        assert_eq!(entry["store"], "queue");
        assert_eq!(entry["username"], "ada");
        assert_eq!(entry["folder"], "AppCrash_tool.exe_1");
        assert_eq!(entry["event_time"], 1_709_251_200_000i64);
        assert_eq!(entry["event_type"], "APPCRASH");
        assert_eq!(entry["app_name"], "tool.exe");
        assert_eq!(entry["pid"], 4321);
        assert_eq!(entry["parent_image"], "cmd.exe");
        assert_eq!(entry["parent_pid"], 800);
        assert_eq!(
            entry["ancestors"],
            json!([
                { "image": "cmd.exe", "pid": 800 },
                { "image": "explorer.exe", "pid": 700 }
            ])
        );
        assert_eq!(entry["signature"]["Parameter3"], "inject.dll");
        assert_eq!(
            entry["dynamic_signature"]["Parameter1"],
            "10.0.22631.2.0.0.256.48"
        );
        assert_eq!(entry["other"]["OSVersionInformation"]["Build"], "22631");
        assert_eq!(
            entry["other"]["ProcessInformation"]["CmdLineSignature"],
            "00000000"
        );
        assert_eq!(entry["other"]["SecureBootState"], "1");
        assert_eq!(entry["report_id"], "0f0e0d0c-1111-2222-3333-444455556666");
    }

    #[test]
    fn dumps_are_described_and_other_files_listed() {
        let mut mini = b"MDMP".to_vec();
        mini.extend([0x93, 0xA7, 0, 0]);
        mini.extend(12u32.to_le_bytes());
        mini.extend(32u32.to_le_bytes());
        mini.extend(0u32.to_le_bytes());
        mini.extend(1_709_251_200u32.to_le_bytes());
        mini.extend(0u64.to_le_bytes());
        let mut kernel = b"PAGEDU64".to_vec();
        kernel.extend([0u8; 64]);
        let entries = WerDumps
            .parse(&[
                SourceFile::from_bytes(
                    r"C:\Users\ada\AppData\Local\CrashDumps\tool.exe.4321.dmp",
                    mini,
                ),
                SourceFile::from_bytes(r"C:\Windows\Minidump\030124-1234-01.dmp", kernel),
                SourceFile::from_bytes(
                    format!(r"{ARCHIVE}\AppCrash_tool.exe_1\WERA1B2.tmp.csv"),
                    b"a,b\r\n".to_vec(),
                ),
            ])
            .unwrap();
        declared(&entries);
        assert_eq!(entries[0]["record"], "dump");
        assert_eq!(entries[0]["store"], "crash dumps");
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["dump_format"], "minidump");
        assert_eq!(entries[0]["dump_time"], 1_709_251_200_000i64);
        assert_eq!(entries[1]["store"], "minidump");
        assert_eq!(entries[1]["dump_format"], "kernel dump, 64-bit");
        assert_eq!(entries[1]["dump_time"], Value::Null);
        assert_eq!(entries[2]["record"], "file");
        assert_eq!(entries[2]["folder"], "AppCrash_tool.exe_1");
    }

    #[test]
    fn what_cannot_be_read_is_said_and_never_a_panic() {
        let junk = SourceFile::from_bytes(format!(r"{ARCHIVE}\x\Report.wer"), vec![0u8; 40]);
        let not_xml = SourceFile::from_bytes(
            format!(r"{ARCHIVE}\x\WERInternalMetadata.xml"),
            b"<open".to_vec(),
        );
        let other_xml = SourceFile::from_bytes(
            format!(r"{ARCHIVE}\x\a.WERInternalMetadata.xml"),
            b"<Task/>".to_vec(),
        );
        let entries = WerDumps.parse(&[junk, not_xml, other_xml]).unwrap();
        declared(&entries);
        for entry in &entries {
            assert!(entry["error"].is_string(), "{entry}");
        }
        // A report in plain text, cut anywhere, is still read.
        let whole = wide(REPORT);
        for end in (0..whole.len()).step_by(37) {
            let cut =
                SourceFile::from_bytes(format!(r"{ARCHIVE}\x\Report.wer"), whole[..end].to_vec());
            assert_eq!(WerDumps.parse(&[cut]).unwrap().len(), 1);
        }
        let plain = SourceFile::from_bytes(
            format!(r"{ARCHIVE}\x\Report.wer"),
            REPORT.as_bytes().to_vec(),
        );
        assert_eq!(
            WerDumps.parse(&[plain]).unwrap()[0]["event_type"],
            "APPCRASH"
        );
        let whole = wide(METADATA);
        for end in (0..whole.len()).step_by(53) {
            let cut = SourceFile::from_bytes(
                format!(r"{ARCHIVE}\x\WERInternalMetadata.xml"),
                whole[..end].to_vec(),
            );
            assert_eq!(WerDumps.parse(&[cut]).unwrap().len(), 1);
        }
        assert_eq!(iso_time("2024-13-01T00:00:00Z"), None);
        assert_eq!(iso_time("nonsense"), None);
        assert_eq!(windows_time("0"), None);
    }
}
