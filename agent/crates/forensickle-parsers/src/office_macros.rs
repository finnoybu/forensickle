//! The macros Office documents hold.
//!
//! `office_trusted_documents` and `office_mru` say which documents were
//! opened and which were trusted to run macros. This says what the macros
//! in a document are: each module, how large it is, whether it has a
//! procedure Office runs by itself, and its text.
//!
//! # Where a macro project is
//!
//! A document in the older binary formats (`.doc`, `.xls`, `.ppt` and
//! their templates and add-ins) is a compound file, and its macro project
//! is some of the streams in it. A document in the current formats
//! (`.docm`, `.xlsm`, `.pptm` and theirs) is a zip, and its macro project
//! is one member of it, `vbaProject.bin`, which is a compound file of the
//! same streams.
//!
//! The stream named `dir` lists the project: its name, its code page and
//! each module with the stream it is kept in and where in that stream its
//! text starts. Before that place is the compiled form, which is not
//! read. `dir` and each module's text are compressed, in chunks of up to
//! 4,096 bytes of text, each a run of literal bytes and of pointers back
//! into the chunk.
//!
//! One entry for each module of each document that has a project. A
//! document with none gives no entry. Entry fields:
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                       the document
//!   container           `compound_file` for the older formats, `zip`
//!                       for the current ones
//!   project             the project's name
//!   module, stream      the module's name, and the stream it is kept in
//!   module_kind         `standard` for a module of procedures;
//!                       `document_or_class` for the code behind a
//!                       document, a sheet or a form, or a class
//!   code_size, lines    the text's size in bytes, and its lines
//!   code_sha256         the SHA-256 of the text as stored
//!   runs_by_itself      true when the module has a procedure Office
//!                       runs without being asked: on opening, closing
//!                       or creating a document, or on starting
//!   auto_procedures     those procedures, as named in the text
//!   keywords            words in the text that say what it can do
//!                       beyond the document: run a program, make an
//!                       object, call into Windows, fetch from a network
//!   code                the text, with the attribute lines Office keeps
//!                       at its start. No more than 256 KB of it
//!   code_truncated      true when the text is longer than that
//!   error               why a document or a module could not be read
//!
//! The text is read as stored. The compiled form beside it is what
//! Office runs when it matches the version of Office, so a document
//! whose text was changed and its compiled form left can do other than
//! its text says. Macros written as formulas in a sheet (Excel 4.0
//! macros) are not in the project and are not read. A project's password
//! does not hide its text, which is read all the same.

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::cfb;
use crate::lnk::{self, FILE_FIELDS};
use crate::{ParseError, Parser, SourceFile};

pub struct OfficeMacros;

const FIELDS: [&str; 23] = [
    FILE_FIELDS[0],
    FILE_FIELDS[1],
    FILE_FIELDS[2],
    FILE_FIELDS[3],
    FILE_FIELDS[4],
    FILE_FIELDS[5],
    FILE_FIELDS[6],
    FILE_FIELDS[7],
    FILE_FIELDS[8],
    "container",
    "project",
    "module",
    "stream",
    "module_kind",
    "code_size",
    "lines",
    "code_sha256",
    "runs_by_itself",
    "auto_procedures",
    "keywords",
    "code",
    "code_truncated",
    "error",
];

/// How much of a module's text an entry carries.
const CODE_LIMIT: usize = 256 * 1024;
/// The most any one thing is unpacked to: a project is small, and what
/// says it is larger is damage or made to exhaust memory.
const UNPACK_LIMIT: usize = 64 * 1024 * 1024;

/// Procedures Office runs by itself, in lower case.
const AUTO: [&str; 16] = [
    "autoopen",
    "autoexec",
    "autoclose",
    "autonew",
    "autoexit",
    "auto_open",
    "auto_close",
    "document_open",
    "document_close",
    "document_new",
    "workbook_open",
    "workbook_activate",
    "workbook_beforeclose",
    "workbook_addininstall",
    "app_presentationopen",
    "app_newpresentation",
];

/// Words that say a macro reaches beyond its document, in lower case.
const KEYWORDS: [&str; 22] = [
    "shell",
    "createobject",
    "getobject",
    "wscript",
    "powershell",
    "cmd.exe",
    "declare ",
    "callbyname",
    "environ",
    "urldownloadtofile",
    "xmlhttp",
    "winhttp",
    "adodb.stream",
    "savetofile",
    "regwrite",
    "virtualalloc",
    "rtlmovememory",
    "createthread",
    "strreverse",
    "sendkeys",
    "kill ",
    "filecopy",
];

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// What a compressed stream holds. It is a byte that is 1, then chunks:
/// a header of two bytes giving the chunk's size and whether it is
/// compressed, then for a compressed one groups of eight items, each
/// group led by a byte whose bits say which items are a literal byte
/// and which a pointer back.
fn unpack(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.first() != Some(&1) {
        return Err("it does not start as compressed text does".into());
    }
    let cut = || "its compressed text is cut short".to_string();
    let mut out = Vec::new();
    let mut at = 1;
    while at + 2 <= data.len() {
        let header = u16_at(data, at).ok_or_else(cut)?;
        at += 2;
        let end = (at + (header & 0x0FFF) as usize + 1).min(data.len());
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
                if flags & (1 << bit) == 0 {
                    out.push(data[at]);
                    at += 1;
                    continue;
                }
                // A pointer: how far back and how much, in sixteen bits
                // shared between the two by how much of the chunk there
                // is so far.
                let token = u16_at(&data[..end], at).ok_or_else(cut)?;
                at += 2;
                let done = out.len() - start;
                let mut bits = 4;
                while (1usize << bits) < done && bits < 12 {
                    bits += 1;
                }
                let length = (token & (0xFFFF >> bits)) as usize + 3;
                let back = (token >> (16 - bits)) as usize + 1;
                if back > done {
                    return Err("its compressed text points before its start".into());
                }
                for _ in 0..length {
                    out.push(out[out.len() - back]);
                }
            }
        }
        if out.len() > UNPACK_LIMIT {
            return Err("its compressed text unpacks to more than is read".into());
        }
    }
    Ok(out)
}

/// Text in the project's code page. Only what every Windows code page
/// has in common with Latin-1 is told apart; a name is taken from its
/// Unicode form where the project gives one.
fn narrow(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}

fn wide(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

#[derive(Default)]
struct Module {
    name: String,
    stream: String,
    /// Where in the stream the text starts, after the compiled form.
    offset: usize,
    kind: Option<&'static str>,
}

/// The project's name and its modules, from the unpacked `dir` stream: a
/// run of records, each a kind, a size and that many bytes.
fn listing(dir: &[u8]) -> (Option<String>, Vec<Module>) {
    let mut project = None;
    let mut modules = Vec::new();
    let mut module: Option<Module> = None;
    let mut at = 0;
    while let (Some(kind), Some(size)) = (u16_at(dir, at), u32_at(dir, at + 2)) {
        at += 6;
        // The version's record gives its size as four and holds six.
        let size = if kind == 0x0009 { 6 } else { size as usize };
        let Some(data) = at.checked_add(size).and_then(|end| dir.get(at..end)) else {
            break;
        };
        at += size;
        match kind {
            0x0004 => project = Some(narrow(data)),
            0x0010 => break,
            // A module's records run from its name to a record that
            // ends them.
            0x0019 => {
                modules.extend(module.take());
                module = Some(Module {
                    name: narrow(data),
                    ..Module::default()
                });
            }
            0x002B => modules.extend(module.take()),
            _ => {
                if let Some(module) = module.as_mut() {
                    match kind {
                        0x0047 => module.name = wide(data),
                        0x001A => module.stream = narrow(data),
                        0x0032 => module.stream = wide(data),
                        0x0031 => module.offset = u32_at(data, 0).unwrap_or(0) as usize,
                        0x0021 => module.kind = Some("standard"),
                        0x0022 => module.kind = Some("document_or_class"),
                        _ => {}
                    }
                }
            }
        }
    }
    modules.extend(module);
    (project, modules)
}

/// The procedures of a module's text that Office runs by itself, and the
/// words in it that say it reaches beyond its document.
fn reading(text: &str) -> (Vec<String>, Vec<&'static str>) {
    let mut auto = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace().peekable();
        while words.peek().is_some_and(|word| {
            ["private", "public", "friend", "static"]
                .iter()
                .any(|lead| word.eq_ignore_ascii_case(lead))
        }) {
            words.next();
        }
        let Some(kind) = words.next() else {
            continue;
        };
        if !(kind.eq_ignore_ascii_case("sub") || kind.eq_ignore_ascii_case("function")) {
            continue;
        }
        let Some(name) = words.next().and_then(|word| word.split('(').next()) else {
            continue;
        };
        if AUTO.contains(&name.to_ascii_lowercase().as_str())
            && !auto.iter().any(|known| known == name)
        {
            auto.push(name.to_string());
        }
    }
    let lower = text.to_ascii_lowercase();
    let keywords = KEYWORDS
        .iter()
        .copied()
        .filter(|word| lower.contains(word))
        .map(str::trim)
        .collect();
    (auto, keywords)
}

/// A zip's member whose name ends as given, unpacked. `None` for a zip
/// that has none.
fn member(data: &[u8], ending: &str) -> Result<Option<Vec<u8>>, String> {
    let bad = || "the zip's list of what it holds cannot be read".to_string();
    // The list of members is at the end, before a record that says where
    // it starts, which a comment of up to 65,535 bytes can follow.
    let floor = data.len().saturating_sub(22 + 0xFFFF);
    let end = (floor..=data.len().saturating_sub(22))
        .rev()
        .find(|at| data.get(*at..*at + 4) == Some(&[0x50, 0x4B, 0x05, 0x06][..]))
        .ok_or_else(bad)?;
    let count = u16_at(data, end + 10).ok_or_else(bad)?;
    let mut at = u32_at(data, end + 16).ok_or_else(bad)? as usize;
    for _ in 0..count {
        if data.get(at..at + 4) != Some(&[0x50, 0x4B, 0x01, 0x02][..]) {
            return Err(bad());
        }
        let method = u16_at(data, at + 10).ok_or_else(bad)?;
        let packed = u32_at(data, at + 20).ok_or_else(bad)? as usize;
        let name_length = u16_at(data, at + 28).ok_or_else(bad)? as usize;
        let extra = u16_at(data, at + 30).ok_or_else(bad)? as usize;
        let comment = u16_at(data, at + 32).ok_or_else(bad)? as usize;
        let local = u32_at(data, at + 42).ok_or_else(bad)? as usize;
        let name = data.get(at + 46..at + 46 + name_length).ok_or_else(bad)?;
        at += 46 + name_length + extra + comment;
        if !String::from_utf8_lossy(name)
            .to_ascii_lowercase()
            .ends_with(ending)
        {
            continue;
        }
        // The member's own header, with a name and extras of its own
        // lengths, and then its bytes.
        let cut = || "the zip's macro project is cut short".to_string();
        let skip = 30
            + u16_at(data, local + 26).ok_or_else(cut)? as usize
            + u16_at(data, local + 28).ok_or_else(cut)? as usize;
        let start = local.checked_add(skip).ok_or_else(cut)?;
        let bytes = start
            .checked_add(packed)
            .and_then(|end| data.get(start..end))
            .ok_or_else(cut)?;
        return match method {
            0 => Ok(Some(bytes.to_vec())),
            8 => {
                let mut out = Vec::new();
                flate2::read::DeflateDecoder::new(bytes)
                    .take(UNPACK_LIMIT as u64)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("the zip's macro project cannot be unpacked: {e}"))?;
                Ok(Some(out))
            }
            other => Err(format!(
                "the zip's macro project is packed in a way ({other}) that is not read"
            )),
        };
    }
    Ok(None)
}

/// The modules of a macro project in a compound file, onto `entries`.
/// Nothing for a compound file that has no project.
fn project(
    data: &[u8],
    blank: &dyn Fn() -> Map<String, Value>,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let compound = cfb::open(data)?;
    let stream = |name: &str| {
        compound
            .streams
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, content)| content.as_slice())
    };
    // A project has both of these; a stream called `dir` alone is
    // something else.
    let (Some(dir), Some(_)) = (stream("dir"), stream("_VBA_PROJECT")) else {
        return Ok(());
    };
    let dir = unpack(dir).map_err(|why| format!("the project's list of modules: {why}"))?;
    let (name, modules) = listing(&dir);
    for module in modules {
        let mut entry = blank();
        entry.insert("project".into(), json!(name));
        entry.insert("module".into(), json!(module.name));
        entry.insert("stream".into(), json!(module.stream));
        entry.insert("module_kind".into(), json!(module.kind));
        let text = stream(&module.stream)
            .ok_or_else(|| "the module's stream is not in the file".to_string())
            .and_then(|content| {
                content
                    .get(module.offset..)
                    .ok_or_else(|| "the module's text starts past its stream's end".to_string())
            })
            .and_then(unpack);
        match text {
            Ok(text) => {
                let hash: String = Sha256::digest(&text)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                let code = narrow(&text);
                let (auto, keywords) = reading(&code);
                entry.insert("code_size".into(), json!(text.len()));
                entry.insert("lines".into(), json!(code.lines().count()));
                entry.insert("code_sha256".into(), json!(hash));
                entry.insert("runs_by_itself".into(), json!(!auto.is_empty()));
                entry.insert("auto_procedures".into(), json!(auto));
                entry.insert("keywords".into(), json!(keywords));
                entry.insert("code_truncated".into(), json!(text.len() > CODE_LIMIT));
                let kept: String = code.chars().take(CODE_LIMIT).collect();
                entry.insert("code".into(), json!(kept));
            }
            Err(why) => {
                entry.insert("error".into(), json!(why));
            }
        }
        entries.push(Value::Object(entry));
    }
    Ok(())
}

/// Whether this is the small file Office writes beside a document while
/// it is open, naming who has it open. It carries the document's
/// extension and is no document, so it is passed over without an error.
fn owner_file(path: &str, data: &[u8]) -> bool {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    name.starts_with("~$") && data.len() <= 512
}

impl Parser for OfficeMacros {
    fn artifact_id(&self) -> &'static str {
        "office_macros"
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
            let blank = |container: Option<&str>| {
                let mut entry = lnk::file_fields(source);
                for field in &FIELDS[FILE_FIELDS.len()..] {
                    entry.insert(field.to_string(), Value::Null);
                }
                entry.insert("container".into(), json!(container));
                entry
            };
            let failed = |container: Option<&str>, why: String| {
                let mut entry = blank(container);
                entry.insert("error".into(), json!(why));
                Value::Object(entry)
            };
            let data = match lnk::bytes_of(source) {
                Ok(data) => data,
                Err(error) => {
                    entries.push(failed(None, error.to_string()));
                    continue;
                }
            };
            if data.starts_with(b"PK") {
                let read = member(&data, "vbaproject.bin").and_then(|found| match found {
                    Some(inner) => project(&inner, &|| blank(Some("zip")), &mut entries),
                    None => Ok(()),
                });
                if let Err(why) = read {
                    entries.push(failed(Some("zip"), why));
                }
            } else if cfb::is_compound(&data) {
                let read = project(&data, &|| blank(Some("compound_file")), &mut entries);
                if let Err(why) = read {
                    entries.push(failed(Some("compound_file"), why));
                }
            } else if !data.is_empty() && !owner_file(&source.original_path, &data) {
                // Neither kind of document: a file with a document's
                // name that is something else is worth telling.
                entries.push(failed(
                    None,
                    "neither a compound file nor a zip, as a document of its name is".into(),
                ));
            }
        }
        Ok(entries)
    }

    fn remarks(&self, sources: &[SourceFile], entries: &[Value]) -> Vec<String> {
        let mut with: Vec<&str> = entries
            .iter()
            .filter(|entry| entry["module"].is_string())
            .filter_map(|entry| entry["path"].as_str())
            .collect();
        with.dedup();
        vec![format!(
            "{} documents were looked at; {} hold a macro project",
            sources.len(),
            with.len()
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Text compressed the plainest way: every byte a literal.
    fn pack(text: &[u8]) -> Vec<u8> {
        let mut out = vec![1];
        for chunk in text.chunks(3200) {
            let mut body = Vec::new();
            for group in chunk.chunks(8) {
                body.push(0);
                body.extend(group);
            }
            out.extend((0xB000 | (body.len() as u16 - 1)).to_le_bytes());
            out.extend(body);
        }
        out
    }

    fn record(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_le_bytes().to_vec();
        out.extend((data.len() as u32).to_le_bytes());
        out.extend(data);
        out
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A project of the modules given as (name, kind, text), each with
    /// 40 bytes of compiled form before its text.
    fn made(modules: &[(&str, u16, &str)]) -> Vec<u8> {
        let mut dir = record(0x0003, &1252u16.to_le_bytes());
        dir.extend(record(0x0004, b"LabProject"));
        // The version: a size of four, and six bytes.
        dir.extend([0x09, 0, 4, 0, 0, 0, 1, 0, 0, 0, 2, 0]);
        dir.extend(record(0x000F, &(modules.len() as u16).to_le_bytes()));
        let mut streams: Vec<(String, Vec<u8>)> = Vec::new();
        for (name, kind, text) in modules {
            dir.extend(record(0x0019, name.as_bytes()));
            dir.extend(record(0x0047, &utf16(name)));
            dir.extend(record(0x001A, name.as_bytes()));
            dir.extend(record(0x0032, &utf16(name)));
            dir.extend(record(0x0031, &40u32.to_le_bytes()));
            dir.extend(record(*kind, &[]));
            dir.extend(record(0x002B, &[]));
            let mut stream = vec![0xEE; 40];
            stream.extend(pack(text.as_bytes()));
            streams.push((name.to_string(), stream));
        }
        dir.extend(record(0x0010, &[]));
        streams.push(("dir".into(), pack(&dir)));
        streams.push(("_VBA_PROJECT".into(), vec![0xCC, 0x61, 0, 0]));
        let streams: Vec<(&str, Vec<u8>)> = streams
            .iter()
            .map(|(name, content)| (name.as_str(), content.clone()))
            .collect();
        cfb::build::file(&streams)
    }

    /// A zip of the members given as (name, bytes, whether deflated).
    fn zip(members: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut list = Vec::new();
        for (name, bytes, deflate) in members {
            let packed = if *deflate {
                let mut encoder =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(bytes).unwrap();
                encoder.finish().unwrap()
            } else {
                bytes.to_vec()
            };
            let method: u16 = if *deflate { 8 } else { 0 };
            let at = out.len() as u32;
            let mut common = Vec::new();
            common.extend(20u16.to_le_bytes());
            common.extend(0u16.to_le_bytes());
            common.extend(method.to_le_bytes());
            common.extend([0u8; 8]);
            common.extend((packed.len() as u32).to_le_bytes());
            common.extend((bytes.len() as u32).to_le_bytes());
            common.extend((name.len() as u16).to_le_bytes());
            out.extend([0x50, 0x4B, 0x03, 0x04]);
            out.extend(&common);
            // An extra field of four bytes in the member's own header
            // that the list does not have.
            out.extend(4u16.to_le_bytes());
            out.extend(name.bytes());
            out.extend([0u8; 4]);
            out.extend(&packed);
            list.extend([0x50, 0x4B, 0x01, 0x02]);
            list.extend(20u16.to_le_bytes());
            list.extend(&common);
            list.extend([0u8; 12]);
            list.extend(at.to_le_bytes());
            list.extend(name.bytes());
        }
        let start = out.len() as u32;
        out.extend(&list);
        out.extend([0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0]);
        out.extend((members.len() as u16).to_le_bytes());
        out.extend((members.len() as u16).to_le_bytes());
        out.extend((list.len() as u32).to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    const OPENS: &str = "Attribute VB_Name = \"ThisDocument\"\r\nPrivate Sub Document_Open()\r\n    Fetch\r\nEnd Sub\r\n";
    const FETCHES: &str = "Attribute VB_Name = \"Module1\"\r\nPrivate Declare PtrSafe Function URLDownloadToFile Lib \"urlmon\" ()\r\nSub Fetch()\r\n    Set s = CreateObject(\"WScript.Shell\")\r\n    s.Run \"powershell.exe -nop\"\r\nEnd Sub\r\n' not one: Sub AutoOpenLater\r\n";

    fn modules() -> Vec<u8> {
        made(&[
            ("ThisDocument", 0x0022, OPENS),
            ("Module1", 0x0021, FETCHES),
        ])
    }

    #[test]
    fn each_module_of_a_document_is_told_in_either_kind_of_file() {
        let project = modules();
        let current = zip(&[
            ("[Content_Types].xml", b"<Types/>", true),
            ("word/vbaProject.bin", &project, true),
        ]);
        let stored = zip(&[("xl/vbaProject.bin", &project, false)]);
        let plain = zip(&[("word/document.xml", b"<w:document/>", true)]);
        let sources = [
            SourceFile::from_bytes(r"C:\Users\ada\Downloads\invoice.doc", project.clone()),
            SourceFile::from_bytes(r"C:\Users\ada\Documents\report.docm", current),
            SourceFile::from_bytes(r"C:\Users\ada\Documents\book.xlsm", stored),
            // No project: a document in each kind of file, and an older
            // one that is a compound file of other streams.
            SourceFile::from_bytes(r"C:\Users\ada\Documents\plain.docm", plain),
            SourceFile::from_bytes(
                r"C:\Users\ada\Documents\old.xls",
                cfb::build::file(&[("Workbook", vec![1; 300]), ("dir", vec![2; 10])]),
            ),
            SourceFile::from_bytes(r"C:\Users\ada\Documents\empty.doc", Vec::new()),
        ];
        let entries = OfficeMacros.parse(&sources).unwrap();
        crate::assert_declared_fields("office_macros", &FIELDS, &entries);
        assert_eq!(entries.len(), 6, "{entries:#?}");
        assert_eq!(
            OfficeMacros.remarks(&sources, &entries),
            ["6 documents were looked at; 3 hold a macro project"]
        );

        for (pair, (name, container)) in entries.chunks(2).zip([
            ("invoice.doc", "compound_file"),
            ("report.docm", "zip"),
            ("book.xlsm", "zip"),
        ]) {
            let (document, module) = (&pair[0], &pair[1]);
            assert_eq!(document["name"], name);
            assert_eq!(document["username"], "ada");
            assert_eq!(document["container"], container);
            assert_eq!(document["project"], "LabProject");
            assert_eq!(document["module"], "ThisDocument");
            assert_eq!(document["stream"], "ThisDocument");
            assert_eq!(document["module_kind"], "document_or_class");
            assert_eq!(document["runs_by_itself"], true);
            assert_eq!(document["auto_procedures"], json!(["Document_Open"]));
            assert_eq!(document["keywords"], json!([]));
            assert_eq!(document["code"], OPENS);
            assert_eq!(document["code_size"], OPENS.len());
            assert_eq!(document["lines"], 4);
            assert_eq!(document["code_truncated"], false);
            assert_eq!(document["error"], Value::Null);

            assert_eq!(module["module"], "Module1");
            assert_eq!(module["module_kind"], "standard");
            // A procedure's name in a comment is not a procedure.
            assert_eq!(module["runs_by_itself"], false);
            assert_eq!(module["auto_procedures"], json!([]));
            assert_eq!(
                module["keywords"],
                json!([
                    "shell",
                    "createobject",
                    "wscript",
                    "powershell",
                    "declare",
                    "urldownloadtofile"
                ])
            );
            assert_eq!(module["code"], FETCHES);
            assert_eq!(
                module["code_sha256"].as_str().unwrap().len(),
                64,
                "{module}"
            );
            assert_eq!(module["code_sha256"], entries[1]["code_sha256"]);
        }
    }

    #[test]
    fn what_cannot_be_read_is_said_and_a_long_text_is_cut() {
        // A module whose text is longer than is kept, in more than one
        // chunk.
        let long = format!("Sub Auto_Open()\r\n{}End Sub\r\n", "' x\r\n".repeat(60_000));
        let project = made(&[("Big", 0x0021, &long)]);
        let entries = OfficeMacros
            .parse(&[SourceFile::from_bytes(r"C:\x\big.xls", project)])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["code_size"], long.len());
        assert_eq!(entries[0]["lines"], 60_002);
        assert_eq!(entries[0]["code_truncated"], true);
        assert_eq!(entries[0]["code"].as_str().unwrap().len(), CODE_LIMIT);
        assert_eq!(entries[0]["auto_procedures"], json!(["Auto_Open"]));

        // A module whose stream is not there, and one whose text is not
        // compressed text.
        let mut dir = record(0x0004, b"Broken");
        for (name, stream) in [("Gone", "Missing"), ("Bad", "Bad")] {
            dir.extend(record(0x0019, name.as_bytes()));
            dir.extend(record(0x001A, stream.as_bytes()));
            dir.extend(record(0x0031, &0u32.to_le_bytes()));
            dir.extend(record(0x002B, &[]));
        }
        let broken = cfb::build::file(&[
            ("dir", pack(&dir)),
            ("_VBA_PROJECT", vec![0; 4]),
            ("Bad", vec![9; 20]),
        ]);
        let sources = [
            SourceFile::from_bytes(r"C:\x\broken.doc", broken),
            SourceFile::from_bytes(r"C:\x\text.doc", b"just text".to_vec()),
            SourceFile::from_bytes(r"C:\x\cut.docm", b"PK\x03\x04 and no more".to_vec()),
            SourceFile::from_bytes(
                r"C:\x\list.doc",
                cfb::build::file(&[("dir", vec![9; 20]), ("_VBA_PROJECT", vec![0; 4])]),
            ),
        ];
        let entries = OfficeMacros.parse(&sources).unwrap();
        crate::assert_declared_fields("office_macros", &FIELDS, &entries);
        let errors: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| (e["name"].as_str().unwrap(), e["error"].as_str().unwrap()))
            .collect();
        assert_eq!(
            errors,
            [
                ("broken.doc", "the module's stream is not in the file"),
                ("broken.doc", "it does not start as compressed text does"),
                (
                    "text.doc",
                    "neither a compound file nor a zip, as a document of its name is"
                ),
                ("cut.docm", "the zip's list of what it holds cannot be read"),
                (
                    "list.doc",
                    "the project's list of modules: it does not start as compressed text does"
                ),
            ]
        );
        // The file Office keeps beside an open document is no document
        // and is no error either.
        let mut owner = vec![3u8];
        owner.extend(b"ada");
        owner.resize(162, 0x20);
        let beside = OfficeMacros
            .parse(&[SourceFile::from_bytes(r"C:\x\~$Normal.dotm", owner)])
            .unwrap();
        assert!(beside.is_empty());
        assert_eq!(entries[0]["module"], "Gone");
        assert_eq!(entries[0]["project"], "Broken");
        assert_eq!(
            OfficeMacros.remarks(&sources, &entries),
            ["4 documents were looked at; 1 hold a macro project"]
        );
    }

    #[test]
    fn compressed_text_is_unpacked_as_office_packs_it() {
        // The two worked examples the format's description gives.
        let packed = [
            0x01, 0x2F, 0xB0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66,
            0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6A, 0x01, 0x38, 0x08, 0x61, 0x6B, 0x6C, 0x00,
            0x30, 0x6D, 0x6E, 0x6F, 0x70, 0x06, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74,
            0x75, 0x76, 0x10, 0x77, 0x78, 0x79, 0x7A, 0x00, 0x3C,
        ];
        assert_eq!(
            String::from_utf8(unpack(&packed).unwrap()).unwrap(),
            "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
        );
        assert_eq!(
            unpack(&[0x01, 0x03, 0xB0, 0x02, 0x61, 0x45, 0x00]).unwrap(),
            [b'a'; 73]
        );
        // A chunk that is not compressed, and what cannot be right.
        let mut raw = vec![0x01, 0xFF, 0x3F];
        raw.extend([b'z'; 4096]);
        assert_eq!(unpack(&raw).unwrap(), [b'z'; 4096]);
        assert!(unpack(&[0x02, 0x00]).is_err());
        assert!(unpack(&[0x01, 0x02, 0xB0, 0x01, 0x00, 0x00]).is_err());
        assert!(unpack(&[0x01, 0x02, 0xB0, 0x02, 0x61, 0x45]).is_err());
        assert_eq!(unpack(&pack(b"")).unwrap(), b"");
    }

    /// Real documents, where there are some to read: `FS_MACROS` names
    /// files separated by `;`. Counts are printed, and no text.
    #[test]
    #[ignore]
    fn real() {
        let Ok(files) = std::env::var("FS_MACROS") else {
            return;
        };
        for file in files.split(';') {
            let entries = OfficeMacros.parse(&[SourceFile::new(file, file)]).unwrap();
            crate::assert_declared_fields("office_macros", &FIELDS, &entries);
            let count = |of: &dyn Fn(&Value) -> bool| entries.iter().filter(|e| of(e)).count();
            eprintln!(
                "{}: {} modules ({} standard), {} with an error, {} run by themselves, {} bytes of text, kinds of file {:?}",
                file.rsplit(['\\', '/']).next().unwrap(),
                entries.len(),
                count(&|e| e["module_kind"] == "standard"),
                count(&|e| e["error"].is_string()),
                count(&|e| e["runs_by_itself"] == true),
                entries.iter().filter_map(|e| e["code_size"].as_u64()).sum::<u64>(),
                entries.first().map(|e| e["container"].clone()),
            );
            for entry in &entries {
                eprintln!(
                    "    {} / {}: {:?} lines, starts as text does: {}, error {}",
                    entry["project"],
                    entry["module"],
                    entry["lines"].as_u64(),
                    entry["code"]
                        .as_str()
                        .is_some_and(|code| code.starts_with("Attribute VB_")),
                    entry["error"]
                );
            }
        }
    }
}
