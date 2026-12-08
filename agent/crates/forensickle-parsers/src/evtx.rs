//! Windows event logs (`.evtx`), one entry for each event.
//!
//! Windows and the programs on it record what they do in event logs: sign-ins
//! and failed ones, services installed, processes started (where auditing is
//! on), remote desktop sessions, PowerShell commands, and several hundred
//! other channels, each in its own file under `System32\winevt\Logs`.
//!
//! A log file is a header and a run of 64 KB chunks. Each chunk stands on
//! its own: it holds events, the names they use, and the templates they are
//! written against. An event is stored as binary XML, most of it a
//! reference to a template plus the values that go in its gaps, which is why
//! an event cannot be read without the chunk it is in.
//!
//! Every chunk in the file is read, whatever the header says the count is:
//! the header of a log in use is behind what has been written.
//!
//! What a log does not hold is the text of an event's message ("An account
//! was successfully logged on"). That sentence lives in the program that
//! logged the event, on the machine, and is put together with the event's
//! values when the event is shown. The values are all here, by name. The
//! summary counts each kind of event (`kinds`); collected on Windows, the
//! agent adds the machine's template for each kind (`messages`), and the
//! report puts each event's message together from it (see
//! `event_messages`).
//!
//! Field notes:
//!
//!   source              the log file the event was read from
//!   record_id           the event's number in its log, as the event itself
//!                       gives it. Gaps in a log's numbers mean events are
//!                       missing
//!   record_number       the number in the record that wraps the event; the
//!                       same number, unless the file has been altered
//!   timestamp           when the event happened
//!   written             when it was written to the log, which is later
//!                       where events were held back or forwarded
//!   event_id            which kind of event, within its provider
//!   version             the version of that event's layout
//!   qualifiers          the upper half of an older program's event number
//!   level, level_name   how serious: 1 critical, 2 error, 3 warning,
//!                       4 information, 5 verbose; 0 is "always logged",
//!                       which is what audit events use
//!   task, opcode        the provider's own grouping of its events
//!   keywords            a mask of flags; `keywords_name` puts the standard
//!                       ones in words (audit success, audit failure)
//!   provider            what logged it; `provider_guid` where it has one,
//!                       `event_source_name` where an older program logged
//!                       through the classic interface
//!   channel             the log it was written for, which a forwarded or
//!                       archived event keeps
//!   computer            the machine that logged it
//!   process_id, thread_id
//!                       the process and thread that logged it
//!   user_sid            the account it was logged as
//!   activity_id, related_activity_id
//!                       identifiers that tie together the events of one
//!                       operation
//!   chunk               which chunk of the file the event is in, from 0
//!   recovered           true for an event that is no longer part of its log.
//!                       A log of fixed size starts over at its oldest
//!                       chunk when it is full, and the events the new ones
//!                       have not yet covered are still there. They are
//!                       older than anything else in the log. Such an event
//!                       is read with the names the chunk holds now, and is
//!                       given with an `error` where its template is gone
//!   data_element        the element the event's own values came in:
//!                       `EventData`, `UserData`, or another
//!   data                those values. A named value is under its name; the
//!                       unnamed strings of an older event are a list under
//!                       `Data`; binary data is hex under `Binary`. An
//!                       attribute is under its name after an `@`
//!   message             the event's message as the machine that logged it
//!                       put it together. Only an event forwarded from
//!                       another machine or exported with its messages
//!                       carries one in the log; `rendering_info` is
//!                       everything that came with it (the level, task and
//!                       keywords in words). For the others the report
//!                       fills it in from the templates in the summary
//!   label, activity, subject_account, target_account, remote_host,
//!   program, summary    what the event is, in words, and which of its
//!                       values say who, from where and with what, for an
//!                       event there is a definition for (see
//!                       `event_labels`). Empty for one there is not
//!   error               set where the record could not be read; the fields
//!                       that could be are still given

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::rc::Rc;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::event_labels::Labels;
use crate::hive::filetime_ms;
use crate::{ParseError, Parser, SourceFile};

pub struct EventLogs;

const FIELDS: [&str; 38] = [
    "source",
    "record_id",
    "record_number",
    "timestamp",
    "written",
    "event_id",
    "label",
    "activity",
    "subject_account",
    "target_account",
    "remote_host",
    "program",
    "summary",
    "version",
    "qualifiers",
    "level",
    "level_name",
    "task",
    "opcode",
    "keywords",
    "keywords_name",
    "provider",
    "provider_guid",
    "event_source_name",
    "channel",
    "computer",
    "process_id",
    "thread_id",
    "user_sid",
    "activity_id",
    "related_activity_id",
    "chunk",
    "recovered",
    "data_element",
    "data",
    "message",
    "rendering_info",
    "error",
];
const HEADER: usize = 0x1000;
const CHUNK: usize = 0x1_0000;
/// Where a chunk's records start, after its header and its two tables.
const RECORDS_AT: usize = 0x200;
/// A record's own header: signature, size, number, time written.
const RECORD_HEADER: usize = 24;
const NESTING: usize = 32;

/// The most nodes one record's XML may come to. A chunk is 64 KiB, and a
/// record written by Windows comes to a few hundred; templates made to
/// hold one another twice over would come to billions from a few
/// kilobytes, and are stopped here.
const RENDERED: usize = 1_000_000;

impl Parser for EventLogs {
    fn artifact_id(&self) -> &'static str {
        "event_logs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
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

    fn parse_each(
        &self,
        sources: &[SourceFile],
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError> {
        let mut totals = Totals::default();
        let labels = Labels::built_in();
        for source in sources {
            let io = |e: std::io::Error| ParseError::Io {
                path: source.original_path.clone(),
                source: e,
            };
            let mut reader = source.open().map_err(io)?;
            let mut header = vec![0u8; HEADER];
            let got = fill(&mut reader, &mut header).map_err(io)?;
            if got == 0 {
                // A log Windows has made room for and not yet written to.
                continue;
            }
            if got < HEADER || &header[..8] != b"ElfFile\0" {
                return Err(ParseError::Malformed(format!(
                    "{}: not an event log: it does not start with the event log signature",
                    source.original_path
                )));
            }
            totals.logs += 1;
            let mut block = vec![0u8; CHUNK];
            let mut number = 0u64;
            loop {
                let got = fill(&mut reader, &mut block).map_err(io)?;
                if got < RECORDS_AT {
                    break;
                }
                // A last chunk cut short is read as far as it goes.
                block[got..].fill(0);
                if &block[..8] == b"ElfChnk\0" {
                    totals.chunks += 1;
                    totals.failing_checksum += u64::from(!checksums_hold(&block));
                    let mut chunk = Chunk::new(&block);
                    totals.damaged_records += each_record(
                        &mut chunk,
                        number,
                        &source.original_path,
                        &mut |mut entry| {
                            if let Value::Object(fields) = &mut entry {
                                labels.apply(fields);
                            }
                            totals.labelled += u64::from(!entry["label"].is_null());
                            totals.events += 1;
                            totals.unreadable += u64::from(!entry["error"].is_null());
                            totals.recovered += u64::from(entry["recovered"] == true);
                            if let Some(kind) = crate::event_messages::kind_of(&entry) {
                                *totals.kinds.entry(kind).or_default() += 1;
                            }
                            sink(entry)
                        },
                    )?;
                } else if block[..got].iter().any(|&b| b != 0) {
                    totals.damaged_chunks += 1;
                }
                number += 1;
                if got < CHUNK {
                    break;
                }
            }
        }
        Ok(json!({
            "logs": totals.logs,
            "chunks": totals.chunks,
            "events": totals.events,
            "events_labelled": totals.labelled,
            "events_not_read_whole": totals.unreadable,
            "recovered_events": totals.recovered,
            "damaged_chunks": totals.damaged_chunks,
            "damaged_records": totals.damaged_records,
            "chunks_failing_checksum": totals.failing_checksum,
            "kinds": totals.kinds,
        }))
    }
}

#[derive(Default)]
struct Totals {
    /// How many events of each kind, by `event_messages::kind_of`.
    kinds: std::collections::BTreeMap<String, u64>,
    logs: u64,
    chunks: u64,
    events: u64,
    labelled: u64,
    unreadable: u64,
    recovered: u64,
    damaged_chunks: u64,
    /// Places where what should have been a record was not, and reading
    /// went on from the next record found.
    damaged_records: u64,
    /// Chunks whose contents are not what their own checksums are of.
    failing_checksum: u64,
}

/// Reads until `buffer` is full or there is no more.
fn fill(reader: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buffer.len() {
        match reader.read(&mut buffer[total..])? {
            0 => break,
            more => total += more,
        }
    }
    Ok(total)
}

fn u16_at(data: &[u8], at: usize) -> Result<u16, String> {
    data.get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| "the event's data ends early".to_string())
}

fn u32_at(data: &[u8], at: usize) -> Result<u32, String> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| "the event's data ends early".to_string())
}

fn u64_at(data: &[u8], at: usize) -> Result<u64, String> {
    data.get(at..at + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| "the event's data ends early".to_string())
}

/// Whether a chunk is what its two checksums are of: one of its header,
/// one of its records. A log copied while Windows was writing to it can
/// fail this in its newest chunk with nothing wrong with it; a chunk that
/// fails it in a log at rest has been changed since it was written.
fn checksums_hold(chunk: &[u8]) -> bool {
    let crc = crate::notepad_state::crc32;
    let free = u32_at(chunk, 48).unwrap_or(0) as usize;
    if chunk.len() < CHUNK || !(RECORDS_AT..=CHUNK).contains(&free) {
        return false;
    }
    // The header's is of its first 120 bytes and of what follows the
    // checksum itself, up to the records.
    let mut header = chunk[..120].to_vec();
    header.extend_from_slice(&chunk[128..RECORDS_AT]);
    u32_at(chunk, 124) == Ok(crc(&header))
        && u32_at(chunk, 52) == Ok(crc(&chunk[RECORDS_AT..free]))
}

/// The size of the record that begins at `at`, if one could: it has a
/// record's first bytes and a size that fits.
fn record_at(chunk: &[u8], at: usize) -> Option<usize> {
    if at + RECORD_HEADER + 4 > CHUNK || chunk[at..at + 4] != [0x2A, 0x2A, 0, 0] {
        return None;
    }
    let size = u32_at(chunk, at + 4).ok()? as usize;
    (size >= RECORD_HEADER + 4 && at + size <= CHUNK).then_some(size)
}

/// Each record in a chunk, as an entry. Returns how many times what should
/// have been a record was not one, within the part of the chunk in use:
/// each is an entry that says so, and reading goes on from the next
/// record found.
fn each_record(
    chunk: &mut Chunk,
    number: u64,
    source: &str,
    sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
) -> Result<u64, ParseError> {
    // Where the chunk's own records end, and the number of its last one.
    // A log in use may hold newer records than its header has caught up
    // with; what lies past the end and is older was there before the chunk
    // was used again.
    let last_id = u64_at(chunk.b, 32).unwrap_or(u64::MAX);
    let free = u32_at(chunk.b, 48).unwrap_or(0) as usize;
    // Where the part of the chunk in use ends. A chunk that does not say
    // is taken to be in use to its end.
    let used = if (RECORDS_AT..=CHUNK).contains(&free) {
        free
    } else {
        CHUNK
    };
    let bytes = chunk.b;
    let mut damaged = 0;
    let mut at = RECORDS_AT;
    while at + RECORD_HEADER + 4 <= CHUNK {
        let Some(size) = record_at(bytes, at) else {
            // Past the part in use, what is not a record is the end of
            // what was left there. Within it, a record should be here:
            // the next one is looked for, known by its first bytes and by
            // its size, which a record repeats at its end.
            if at >= used {
                break;
            }
            let next = (at + 1..used).find(|&next| {
                record_at(bytes, next)
                    .is_some_and(|size| u32_at(bytes, next + size - 4) == Ok(size as u32))
            });
            let until = next.unwrap_or(used);
            // Nothing but zeros is the unused end of a chunk, not damage.
            if bytes[at..until].iter().any(|&b| b != 0) {
                damaged += 1;
                let mut entry = Map::new();
                for field in FIELDS {
                    entry.insert(field.to_string(), Value::Null);
                }
                entry.insert("source".into(), source.into());
                entry.insert("chunk".into(), number.into());
                entry.insert("recovered".into(), false.into());
                entry.insert(
                    "error".into(),
                    format!(
                        "what is at byte {at} of the chunk is not a record: {} bytes were \
                         passed over, and any records in them are not read",
                        until - at
                    )
                    .into(),
                );
                sink(Value::Object(entry))?;
            }
            match next {
                Some(next) => {
                    at = next;
                    continue;
                }
                None => break,
            }
        };
        let record_number = u64_at(chunk.b, at + 8).unwrap_or(0);
        let written = u64_at(chunk.b, at + 16).unwrap_or(0);
        let recovered = free >= RECORDS_AT && at >= free && record_number <= last_id;
        chunk.strict = recovered;
        let read = chunk
            .fragment(at + RECORD_HEADER, at + size - 4, false, 0)
            .and_then(|(nodes, _)| {
                let mut out = Vec::new();
                chunk.left = RENDERED;
                chunk.render(&nodes, None, &mut out, 0)?;
                out.into_iter()
                    .find_map(|node| match node {
                        OutNode::Element(element) => Some(element),
                        OutNode::Text(_) => None,
                    })
                    .ok_or_else(|| "the record holds no event".to_string())
            });
        let mut entry = match read {
            Ok(event) => event_entry(&event),
            Err(why) => {
                let mut blank = Map::new();
                for field in FIELDS {
                    blank.insert(field.to_string(), Value::Null);
                }
                blank.insert("error".into(), Value::String(why));
                blank
            }
        };
        entry.insert("source".into(), source.into());
        entry.insert("record_number".into(), record_number.into());
        entry.insert(
            "written".into(),
            if written == 0 {
                Value::Null
            } else {
                filetime_ms(written).into()
            },
        );
        entry.insert("chunk".into(), number.into());
        entry.insert("recovered".into(), recovered.into());
        sink(Value::Object(entry))?;
        at += size;
    }
    Ok(damaged)
}

// ---------------------------------------------------------------------
// Binary XML
// ---------------------------------------------------------------------

/// A piece of binary XML as it is stored: with gaps where a record's values
/// go.
#[derive(Debug)]
enum Node {
    Element(Element),
    Text(String),
    /// A gap, filled by the value with this number. An optional one leaves
    /// nothing at all where the value is empty.
    Gap {
        index: usize,
        optional: bool,
    },
    Template(Rc<Vec<Node>>, Vec<Val>),
}

#[derive(Debug)]
struct Element {
    name: Rc<str>,
    attributes: Vec<(Rc<str>, Vec<Node>)>,
    content: Vec<Node>,
}

/// One of a record's values: its type and where in the chunk it lies.
#[derive(Debug, Clone, Copy)]
struct Val {
    kind: u8,
    at: usize,
    len: usize,
}

/// XML as read out, values in place.
#[derive(Debug)]
struct Out {
    name: Rc<str>,
    attributes: Vec<(Rc<str>, String)>,
    children: Vec<OutNode>,
}

#[derive(Debug)]
enum OutNode {
    Element(Out),
    Text(String),
}

impl Out {
    fn child(&self, name: &str) -> Option<&Out> {
        self.elements().find(|e| &*e.name == name)
    }

    fn elements(&self) -> impl Iterator<Item = &Out> {
        self.children.iter().filter_map(|node| match node {
            OutNode::Element(element) => Some(element),
            OutNode::Text(_) => None,
        })
    }

    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| &**key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The element's own text, without that of elements inside it.
    fn text(&self) -> String {
        let mut text = String::new();
        for node in &self.children {
            if let OutNode::Text(piece) = node {
                text.push_str(piece);
            }
        }
        text
    }
}

struct Chunk<'a> {
    b: &'a [u8],
    names: HashMap<usize, Rc<str>>,
    templates: HashMap<usize, Rc<Vec<Node>>>,
    /// Templates being read, so that one that refers to itself is caught.
    reading: HashSet<usize>,
    /// How many more nodes the record being rendered may come to.
    left: usize,
    /// Set while a record left from the chunk's earlier use is read: what
    /// it refers to may have been written over, so every name and template
    /// is checked to be the one meant.
    strict: bool,
}

impl<'a> Chunk<'a> {
    fn new(b: &'a [u8]) -> Self {
        Chunk {
            b,
            names: HashMap::new(),
            templates: HashMap::new(),
            reading: HashSet::new(),
            left: RENDERED,
            strict: false,
        }
    }

    fn byte(&self, at: usize, end: usize) -> Result<u8, String> {
        if at >= end {
            return Err("the event's data ends early".into());
        }
        Ok(self.b[at])
    }

    fn u16(&self, at: usize, end: usize) -> Result<usize, String> {
        if at + 2 > end {
            return Err("the event's data ends early".into());
        }
        u16_at(self.b, at).map(usize::from)
    }

    fn u32(&self, at: usize, end: usize) -> Result<usize, String> {
        if at + 4 > end {
            return Err("the event's data ends early".into());
        }
        u32_at(self.b, at).map(|v| v as usize)
    }

    /// The nodes from `start`, and where they stopped.
    fn fragment(
        &mut self,
        start: usize,
        end: usize,
        in_template: bool,
        depth: usize,
    ) -> Result<(Vec<Node>, usize), String> {
        if depth > NESTING {
            return Err("the event's XML is nested too deeply".into());
        }
        let end = end.min(self.b.len());
        let mut nodes = Vec::new();
        let mut at = start;
        while at < end {
            match self.b[at] & 0xBF {
                // The end of the fragment.
                0x00 => return Ok((nodes, at + 1)),
                // A fragment's header: token, version, flags.
                0x0F => at += 4,
                0x0C => nodes.push(self.template_instance(&mut at, end, depth)?),
                0x01 => nodes.push(Node::Element(self.element(
                    &mut at,
                    end,
                    in_template,
                    depth,
                )?)),
                0x0A => self.processing_instruction(&mut at, end)?,
                token => return Err(format!("unexpected token 0x{token:02x} at 0x{at:x}")),
            }
        }
        Ok((nodes, at))
    }

    fn element(
        &mut self,
        at: &mut usize,
        end: usize,
        in_template: bool,
        depth: usize,
    ) -> Result<Element, String> {
        if depth > NESTING {
            return Err("the event's XML is nested too deeply".into());
        }
        let has_attributes = self.b[*at] & 0x40 != 0;
        *at += 1;
        // In a template an element says which value it depends on.
        if in_template {
            *at += 2;
        }
        let size = self.u32(*at, end)?;
        *at += 4;
        let element_end = *at + size;
        if element_end > end {
            return Err("an element runs past the end of its data".into());
        }
        let mut element = Element {
            name: self.name(at, end)?,
            attributes: Vec::new(),
            content: Vec::new(),
        };
        if has_attributes {
            let size = self.u32(*at, end)?;
            *at += 4;
            let list_end = *at + size;
            if list_end > element_end {
                return Err("an attribute list runs past the end of its element".into());
            }
            while *at < list_end {
                if self.b[*at] & 0xBF != 0x06 {
                    return Err(format!(
                        "expected an attribute, found token 0x{:02x}",
                        self.b[*at]
                    ));
                }
                *at += 1;
                let name = self.name(at, end)?;
                let mut value = Vec::new();
                while *at < list_end {
                    match self.b[*at] & 0xBF {
                        0x05 => value.push(Node::Text(self.value_text(at, list_end)?)),
                        0x0D | 0x0E => value.push(self.gap(at, list_end)?),
                        0x08 => value.push(Node::Text(self.character(at, list_end)?)),
                        0x09 => value.push(Node::Text(self.entity(at, list_end)?)),
                        _ => break,
                    }
                }
                element.attributes.push((name, value));
            }
        }
        let close = self.byte(*at, end)?;
        *at += 1;
        match close {
            0x03 => return Ok(element),
            0x02 => {}
            other => {
                return Err(format!(
                    "expected the end of a start tag, found token 0x{other:02x}"
                ))
            }
        }
        while *at < element_end {
            match self.b[*at] & 0xBF {
                0x04 => {
                    *at += 1;
                    return Ok(element);
                }
                0x01 => {
                    let child = self.element(at, element_end, in_template, depth + 1)?;
                    element.content.push(Node::Element(child));
                }
                0x05 => {
                    let text = self.value_text(at, element_end)?;
                    element.content.push(Node::Text(text));
                }
                0x0D | 0x0E => {
                    let gap = self.gap(at, element_end)?;
                    element.content.push(gap);
                }
                0x07 => {
                    *at += 1;
                    let text = self.counted_string(at, element_end)?;
                    element.content.push(Node::Text(text));
                }
                0x08 => {
                    let text = self.character(at, element_end)?;
                    element.content.push(Node::Text(text));
                }
                0x09 => {
                    let text = self.entity(at, element_end)?;
                    element.content.push(Node::Text(text));
                }
                0x0A => self.processing_instruction(at, element_end)?,
                0x0C => {
                    let instance = self.template_instance(at, element_end, depth + 1)?;
                    element.content.push(instance);
                }
                0x0F => *at += 4,
                token => {
                    return Err(format!(
                        "unexpected token 0x{token:02x} inside <{}>",
                        element.name
                    ))
                }
            }
        }
        Err(format!("<{}> has no end", element.name))
    }

    fn gap(&self, at: &mut usize, end: usize) -> Result<Node, String> {
        let optional = self.b[*at] & 0xBF == 0x0E;
        let index = self.u16(*at + 1, end)?;
        // Then the type the template expects, which the value itself
        // repeats.
        self.byte(*at + 3, end)?;
        *at += 4;
        Ok(Node::Gap { index, optional })
    }

    fn character(&self, at: &mut usize, end: usize) -> Result<String, String> {
        let unit = self.u16(*at + 1, end)? as u16;
        *at += 3;
        Ok(String::from_utf16_lossy(&[unit]))
    }

    fn entity(&mut self, at: &mut usize, end: usize) -> Result<String, String> {
        *at += 1;
        let name = self.name(at, end)?;
        Ok(match &*name {
            "amp" => "&".to_string(),
            "lt" => "<".to_string(),
            "gt" => ">".to_string(),
            "quot" => "\"".to_string(),
            "apos" => "'".to_string(),
            other => format!("&{other};"),
        })
    }

    /// `<?target data?>`, which no event's values are in.
    fn processing_instruction(&mut self, at: &mut usize, end: usize) -> Result<(), String> {
        *at += 1;
        self.name(at, end)?;
        if *at < end && self.b[*at] == 0x0B {
            *at += 1;
            self.counted_string(at, end)?;
        }
        Ok(())
    }

    /// A value written out in place, where there is no gap for one.
    fn value_text(&self, at: &mut usize, end: usize) -> Result<String, String> {
        let kind = self.byte(*at + 1, end)?;
        *at += 2;
        if kind == 0x01 {
            return self.counted_string(at, end);
        }
        let len = match kind {
            0x00 => 0,
            0x03 | 0x04 => 1,
            0x05 | 0x06 => 2,
            0x07 | 0x08 | 0x0B | 0x0D | 0x14 => 4,
            0x09 | 0x0A | 0x0C | 0x10 | 0x11 | 0x15 => 8,
            0x0F | 0x12 => 16,
            0x13 => 8 + 4 * self.byte(*at + 1, end)? as usize,
            other => return Err(format!("a value of type 0x{other:02x} with no size")),
        };
        if *at + len > end {
            return Err("a value runs past the end of its data".into());
        }
        let text = format_value(self.b, Val { kind, at: *at, len });
        *at += len;
        Ok(text)
    }

    /// A count of UTF-16 units, then that many.
    fn counted_string(&self, at: &mut usize, end: usize) -> Result<String, String> {
        let count = self.u16(*at, end)?;
        *at += 2;
        if *at + count * 2 > end {
            return Err("a string runs past the end of its data".into());
        }
        let text = utf16(&self.b[*at..*at + count * 2]);
        *at += count * 2;
        Ok(text)
    }

    /// A name, by the place in the chunk it is kept. The first use of a
    /// name has it written right there, and is stepped over.
    fn name(&mut self, at: &mut usize, end: usize) -> Result<Rc<str>, String> {
        let offset = self.u32(*at, end)?;
        *at += 4;
        if self.strict {
            self.check_name(offset)?;
        }
        let name = match self.names.get(&offset) {
            Some(name) => name.clone(),
            None => {
                // The next name's place, a hash, a count, the characters.
                let count = u16_at(self.b, offset + 6)
                    .map_err(|_| format!("a name at 0x{offset:x} is outside the chunk"))?
                    as usize;
                let bytes = self
                    .b
                    .get(offset + 8..offset + 8 + count * 2)
                    .ok_or_else(|| format!("a name at 0x{offset:x} runs past the chunk"))?;
                let name: Rc<str> = utf16(bytes).into();
                self.names.insert(offset, name.clone());
                name
            }
        };
        if offset == *at {
            *at += 8 + self.u16(*at + 6, end)? * 2 + 2;
        }
        Ok(name)
    }

    /// Whether what lies at `offset` is a name: its characters must give the
    /// hash kept beside them.
    fn check_name(&self, offset: usize) -> Result<(), String> {
        let gone = || format!("the name at 0x{offset:x} has been written over");
        let kept = u16_at(self.b, offset + 4).map_err(|_| gone())?;
        let count = u16_at(self.b, offset + 6).map_err(|_| gone())? as usize;
        let bytes = self
            .b
            .get(offset + 8..offset + 8 + count * 2)
            .ok_or_else(gone)?;
        let hash = bytes.chunks_exact(2).fold(0u32, |hash, pair| {
            hash.wrapping_mul(65599)
                .wrapping_add(u16::from_le_bytes([pair[0], pair[1]]) as u32)
        });
        if count == 0 || hash as u16 != kept {
            return Err(gone());
        }
        Ok(())
    }

    /// A reference to a template and the values for its gaps. The first
    /// record to use a template has it written right there.
    fn template_instance(
        &mut self,
        at: &mut usize,
        end: usize,
        depth: usize,
    ) -> Result<Node, String> {
        // Token, a byte, the template's short identifier, its place.
        let wanted = self.u32(*at + 2, end)?;
        let offset = self.u32(*at + 6, end)?;
        *at += 10;
        // A template is known by the start of its identifier.
        if self.strict && u32_at(self.b, offset + 4).ok() != Some(wanted as u32) {
            return Err(format!(
                "the template at 0x{offset:x} has been written over"
            ));
        }
        let template = self.template(offset, depth)?;
        if offset == *at {
            // The next template's place, an identifier, a size, the data.
            *at += 24 + self.u32(*at + 20, end)?;
        }
        let count = self.u32(*at, end)?;
        *at += 4;
        if count > end.saturating_sub(*at) / 4 {
            return Err(format!(
                "a template is given {count} values, more than fit in the record"
            ));
        }
        let described = *at;
        *at += count * 4;
        let mut values = Vec::with_capacity(count);
        for index in 0..count {
            let len = u16_at(self.b, described + index * 4)? as usize;
            let kind = self.b[described + index * 4 + 2];
            if *at + len > end {
                return Err(format!("value {index} runs past the end of the record"));
            }
            values.push(Val { kind, at: *at, len });
            *at += len;
        }
        Ok(Node::Template(template, values))
    }

    fn template(&mut self, offset: usize, depth: usize) -> Result<Rc<Vec<Node>>, String> {
        if let Some(template) = self.templates.get(&offset) {
            return Ok(template.clone());
        }
        if offset < RECORDS_AT || offset + 24 > self.b.len() {
            return Err(format!("a template at 0x{offset:x} is outside the chunk"));
        }
        if !self.reading.insert(offset) {
            return Err(format!("the template at 0x{offset:x} refers to itself"));
        }
        let size = u32_at(self.b, offset + 20)? as usize;
        let start = offset + 24;
        let read = if start + size > self.b.len() {
            Err(format!("the template at 0x{offset:x} runs past the chunk"))
        } else {
            self.fragment(start, start + size, true, depth + 1)
        };
        self.reading.remove(&offset);
        let template = Rc::new(read?.0);
        self.templates.insert(offset, template.clone());
        Ok(template)
    }

    /// Puts a record's values into the gaps and gives the XML that results.
    fn render(
        &mut self,
        nodes: &[Node],
        values: Option<&[Val]>,
        out: &mut Vec<OutNode>,
        depth: usize,
    ) -> Result<(), String> {
        if depth > NESTING {
            return Err("templates are nested too deeply".into());
        }
        for node in nodes {
            self.left = self
                .left
                .checked_sub(1)
                .ok_or_else(|| "the record's templates hold one another without end".to_string())?;
            match node {
                Node::Template(template, values) => {
                    let template = template.clone();
                    self.render(&template, Some(values), out, depth + 1)?;
                }
                Node::Element(element) => {
                    // An element whose whole content is a value that holds
                    // several is written once for each of them.
                    let several = match element.content.as_slice() {
                        [Node::Gap { index, .. }] => values
                            .and_then(|values| values.get(*index))
                            .and_then(|value| items(self.b, *value)),
                        _ => None,
                    };
                    if let Some(several) = several.filter(|several| !several.is_empty()) {
                        for item in several {
                            let mut made = Out {
                                name: element.name.clone(),
                                attributes: Vec::new(),
                                children: vec![OutNode::Text(item)],
                            };
                            for (name, parts) in &element.attributes {
                                if let Some(value) = self.attribute(parts, values) {
                                    made.attributes.push((name.clone(), value));
                                }
                            }
                            out.push(OutNode::Element(made));
                        }
                        continue;
                    }
                    let mut made = Out {
                        name: element.name.clone(),
                        attributes: Vec::new(),
                        children: Vec::new(),
                    };
                    for (name, parts) in &element.attributes {
                        if let Some(value) = self.attribute(parts, values) {
                            made.attributes.push((name.clone(), value));
                        }
                    }
                    self.render(&element.content, values, &mut made.children, depth)?;
                    out.push(OutNode::Element(made));
                }
                Node::Text(text) => out.push(OutNode::Text(text.clone())),
                Node::Gap { index, .. } => {
                    let Some(value) = values.and_then(|values| values.get(*index)).copied() else {
                        continue;
                    };
                    match value.kind {
                        0x00 => {}
                        // XML of its own, as a rule a template with values:
                        // it is read out in place.
                        0x21 => {
                            if value.len > 0 {
                                let (nested, _) = self.fragment(
                                    value.at,
                                    value.at + value.len,
                                    false,
                                    depth + 1,
                                )?;
                                self.render(&nested, None, out, depth + 1)?;
                            }
                        }
                        _ => out.push(OutNode::Text(format_value(self.b, value))),
                    }
                }
            }
        }
        Ok(())
    }

    /// An attribute's value, or `None` where its one value is optional and
    /// empty, which leaves the attribute out.
    fn attribute(&self, parts: &[Node], values: Option<&[Val]>) -> Option<String> {
        let mut text = String::new();
        let mut any = parts.is_empty();
        for part in parts {
            match part {
                Node::Text(piece) => {
                    text.push_str(piece);
                    any = true;
                }
                Node::Gap { index, optional } => {
                    match values.and_then(|values| values.get(*index)) {
                        Some(value) if value.kind != 0 => {
                            text.push_str(&format_value(self.b, *value));
                            any = true;
                        }
                        _ => any |= !optional,
                    }
                }
                _ => {}
            }
        }
        any.then_some(text)
    }
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// `2024-01-02T03:04:05.1234567Z`, as Windows writes a time in an event.
fn filetime_text(ticks: u64) -> String {
    if ticks > 2_650_467_743_999_999_999 {
        return format!("0x{ticks:016x}");
    }
    let whole = forensickle_core::time::utc_iso(filetime_ms(ticks));
    format!("{}.{:07}Z", &whole[..19], ticks % 10_000_000)
}

/// The same from the eight 16-bit numbers some values hold a time as.
fn systemtime_text(b: &[u8]) -> String {
    let part = |i: usize| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}0000Z",
        part(0),
        part(1),
        part(3),
        part(4),
        part(5),
        part(6),
        part(7)
    )
}

fn sid_text(b: &[u8]) -> (String, usize) {
    if b.len() < 8 {
        return (hex(b), b.len());
    }
    let count = (b[1] as usize).min((b.len() - 8) / 4);
    let authority = b[2..8]
        .iter()
        .fold(0u64, |all, &byte| all << 8 | byte as u64);
    let mut text = format!("S-{}-{authority}", b[0]);
    for index in 0..count {
        let at = 8 + index * 4;
        let part = u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        text.push_str(&format!("-{part}"));
    }
    (text, 8 + count * 4)
}

fn guid_text(b: &[u8]) -> String {
    crate::mft::guid(b).unwrap_or_else(|| hex(b))
}

/// One value of a plain type in words, or `None` if `b` is too short for
/// it.
fn scalar(kind: u8, b: &[u8]) -> Option<String> {
    let int = |size: usize| -> Option<u64> {
        let mut wide = [0u8; 8];
        wide[..size].copy_from_slice(b.get(..size)?);
        Some(u64::from_le_bytes(wide))
    };
    Some(match kind {
        0x03 => (int(1)? as i8).to_string(),
        0x04 => int(1)?.to_string(),
        0x05 => (int(2)? as i16).to_string(),
        0x06 => int(2)?.to_string(),
        0x07 => (int(4)? as i32).to_string(),
        0x08 => int(4)?.to_string(),
        0x09 => (int(8)? as i64).to_string(),
        0x0A => int(8)?.to_string(),
        0x0B => f32::from_bits(int(4)? as u32).to_string(),
        0x0C => f64::from_bits(int(8)?).to_string(),
        0x0D => (int(4).or_else(|| int(1))? != 0).to_string(),
        0x0F => guid_text(b.get(..16)?),
        0x11 => filetime_text(int(8)?),
        0x12 => systemtime_text(b.get(..16)?),
        0x14 => format!("0x{:x}", int(4)?),
        0x15 => format!("0x{:x}", int(8)?),
        _ => return None,
    })
}

/// How long each item of an array of this type is.
fn item_size(kind: u8) -> Option<usize> {
    Some(match kind {
        0x03 | 0x04 => 1,
        0x05 | 0x06 => 2,
        0x07 | 0x08 | 0x0B | 0x0D | 0x14 => 4,
        0x09 | 0x0A | 0x0C | 0x11 | 0x15 => 8,
        0x0F | 0x12 => 16,
        _ => return None,
    })
}

/// The items of a value that holds several of one type, each in words.
/// `None` for a value that holds one, or several of a type with no size.
fn items(chunk: &[u8], value: Val) -> Option<Vec<String>> {
    let b = &chunk[value.at..value.at + value.len];
    let size_t = |b: &[u8]| match b.len() {
        4 => format!("0x{:x}", u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        _ => format!("0x{:x}", u64::from_le_bytes(b.try_into().unwrap())),
    };
    Some(match value.kind {
        0x81 => utf16(b)
            .split('\0')
            .filter(|item| !item.is_empty())
            .map(str::to_string)
            .collect(),
        0x82 => b
            .split(|&byte| byte == 0)
            .filter(|item| !item.is_empty())
            .map(|item| item.iter().map(|&byte| byte as char).collect())
            .collect(),
        0x90 => {
            let width = if b.len().is_multiple_of(8) { 8 } else { 4 };
            b.chunks_exact(width).map(size_t).collect()
        }
        0x93 => {
            let mut items = Vec::new();
            let mut rest = b;
            while rest.len() >= 8 {
                let (text, used) = sid_text(rest);
                items.push(text);
                rest = &rest[used..];
            }
            items
        }
        kind if kind & 0x80 != 0 => b
            .chunks_exact(item_size(kind & 0x7F)?)
            .filter_map(|item| scalar(kind & 0x7F, item))
            .collect(),
        _ => return None,
    })
}

/// A value as Windows writes it in an event's XML.
fn format_value(chunk: &[u8], value: Val) -> String {
    let b = &chunk[value.at..value.at + value.len];
    let size_t = |b: &[u8]| match b.len() {
        4 => format!("0x{:x}", u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        8 => format!("0x{:x}", u64::from_le_bytes(b.try_into().unwrap())),
        _ => hex(b),
    };
    match value.kind {
        0x00 => String::new(),
        0x01 => utf16(b).trim_end_matches('\0').to_string(),
        0x02 => b
            .iter()
            .take_while(|&&byte| byte != 0)
            .map(|&byte| byte as char)
            .collect(),
        0x0E => hex(b),
        0x10 => size_t(b),
        0x13 => sid_text(b).0,
        kind if kind & 0x80 != 0 => match items(chunk, value) {
            Some(items) => items.join(", "),
            None => hex(b),
        },
        kind => scalar(kind, b).unwrap_or_else(|| hex(b)),
    }
}

// ---------------------------------------------------------------------
// From an event's XML to an entry
// ---------------------------------------------------------------------

/// Milliseconds since 1970 for a time as `filetime_text` writes one.
fn iso_ms(text: &str) -> Option<i64> {
    let number = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let fraction = text.get(19..)?.trim_end_matches('Z');
    let ms = match fraction.strip_prefix('.') {
        Some(digits) => format!("{digits:0<3}").get(..3)?.parse::<i64>().ok()?,
        None => 0,
    };
    // Days since 1970-01-01 for a date in the calendar in use now.
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let of_year = (153 * m + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000 + ms)
}

fn level_name(level: u64) -> Option<&'static str> {
    Some(match level {
        0 => "always",
        1 => "critical",
        2 => "error",
        3 => "warning",
        4 => "information",
        5 => "verbose",
        _ => return None,
    })
}

/// The standard keywords, which every provider's mask keeps in its top
/// sixteen bits.
fn keywords_name(mask: u64) -> Option<String> {
    const NAMES: [(u64, &str); 8] = [
        (1 << 48, "response_time"),
        (1 << 49, "wdi_context"),
        (1 << 50, "wdi_diagnostic"),
        (1 << 51, "sqm"),
        (1 << 52, "audit_failure"),
        (1 << 53, "audit_success"),
        (1 << 54, "correlation_hint"),
        (1 << 55, "classic"),
    ];
    let named: Vec<&str> = NAMES
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    (!named.is_empty()).then(|| named.join(", "))
}

fn text_of(element: Option<&Out>) -> Option<String> {
    let text = element?.text();
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn number_of(text: Option<&str>) -> Option<u64> {
    let text = text?.trim();
    match text.strip_prefix("0x") {
        Some(digits) => u64::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    }
}

/// `{ABC…}` or `abc…` as `abc…`.
fn plain_guid(text: Option<&str>) -> Option<String> {
    let text = text?.trim().trim_matches(|c| c == '{' || c == '}');
    (!text.is_empty()).then(|| text.to_ascii_lowercase())
}

fn event_entry(event: &Out) -> Map<String, Value> {
    let system = event.child("System");
    let part = |name: &str| system.and_then(|system| system.child(name));
    let number = |name: &str| number_of(text_of(part(name)).as_deref());
    let provider = part("Provider");
    let execution = part("Execution");
    let correlation = part("Correlation");
    let rendering = event.child("RenderingInfo");
    let level = number("Level");
    let keywords = number("Keywords");

    // The event's own values: EventData or UserData as a rule, and failing
    // those whatever follows System.
    let payload = event
        .elements()
        .filter(|e| matches!(&*e.name, "EventData" | "UserData"))
        .last()
        .or_else(|| {
            event
                .elements()
                .find(|e| !matches!(&*e.name, "System" | "RenderingInfo"))
        });

    let entry = json!({
        "source": null,
        "record_id": number("EventRecordID"),
        "record_number": null,
        "timestamp": part("TimeCreated")
            .and_then(|e| e.attribute("SystemTime"))
            .and_then(iso_ms),
        "written": null,
        "event_id": number("EventID"),
        "version": number("Version"),
        "qualifiers": number_of(part("EventID").and_then(|e| e.attribute("Qualifiers"))),
        "level": level,
        "level_name": level.and_then(level_name),
        "task": number("Task"),
        "opcode": number("Opcode"),
        "keywords": keywords.map(|mask| format!("0x{mask:016x}")),
        "keywords_name": keywords.and_then(keywords_name),
        "provider": provider.and_then(|e| e.attribute("Name")),
        "provider_guid": plain_guid(provider.and_then(|e| e.attribute("Guid"))),
        "event_source_name": provider.and_then(|e| e.attribute("EventSourceName")),
        "channel": text_of(part("Channel")),
        "computer": text_of(part("Computer")),
        "process_id": number_of(execution.and_then(|e| e.attribute("ProcessID"))),
        "thread_id": number_of(execution.and_then(|e| e.attribute("ThreadID"))),
        "user_sid": part("Security")
            .and_then(|e| e.attribute("UserID"))
            .filter(|sid| !sid.is_empty()),
        "activity_id": plain_guid(correlation.and_then(|e| e.attribute("ActivityID"))),
        "related_activity_id":
            plain_guid(correlation.and_then(|e| e.attribute("RelatedActivityID"))),
        "chunk": null,
        "recovered": null,
        "data_element": payload.map(|e| e.name.to_string()),
        "data": payload.map(data_of),
        "message": text_of(rendering.and_then(|e| e.child("Message"))),
        "rendering_info": rendering.map(data_of),
        "error": null,
    });
    match entry {
        Value::Object(entry) => entry,
        _ => unreachable!("json! of braces is an object"),
    }
}

/// An element as a value: its text where that is all it has, and otherwise
/// what is in it by name.
fn data_of(element: &Out) -> Value {
    value_of(element, None)
}

fn value_of(element: &Out, skip_attribute: Option<&str>) -> Value {
    let text = element.text();
    let has_text = !text.trim().is_empty();
    let attributes: Vec<_> = element
        .attributes
        .iter()
        .filter(|(name, _)| {
            Some(&**name) != skip_attribute && &**name != "xmlns" && !name.starts_with("xmlns:")
        })
        .collect();
    if attributes.is_empty() && element.elements().next().is_none() {
        return if has_text { text.into() } else { Value::Null };
    }
    let mut object = Map::new();
    for (name, value) in attributes {
        object.insert(format!("@{name}"), value.as_str().into());
    }
    for child in element.elements() {
        // <Data Name="TargetUserName">alice</Data> is a value called
        // TargetUserName.
        let named = (&*child.name == "Data")
            .then(|| child.attribute("Name"))
            .flatten()
            .filter(|name| !name.is_empty());
        let (key, value) = match named {
            Some(name) => (name.to_string(), value_of(child, Some("Name"))),
            None => (child.name.to_string(), value_of(child, None)),
        };
        match object.get_mut(&key) {
            None => {
                object.insert(key, value);
            }
            Some(Value::Array(several)) => several.push(value),
            Some(first) => {
                let first = first.take();
                object.insert(key, Value::Array(vec![first, value]));
            }
        }
    }
    if has_text {
        object.insert("#text".into(), text.into());
    }
    Value::Object(object)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sets what a chunk says of itself as Windows does when it closes
    /// one: where its records end, and the checksums of its two parts.
    fn close(b: &mut Build) {
        let free = b.b.len() as u32;
        b.b[48..52].copy_from_slice(&free.to_le_bytes());
        let records = crate::notepad_state::crc32(&b.b[RECORDS_AT..]);
        b.b[52..56].copy_from_slice(&records.to_le_bytes());
        let mut header = b.b[..120].to_vec();
        header.extend_from_slice(&b.b[128..RECORDS_AT]);
        let header = crate::notepad_state::crc32(&header);
        b.b[124..128].copy_from_slice(&header.to_le_bytes());
    }

    #[test]
    fn a_record_with_its_header_written_over_costs_only_itself() {
        let mut b = Build::new();
        let template = b.record(1, None, sign_in, &sign_in_values("alice", 1));
        let second = b.b.len();
        b.record(2, Some(template), |_| {}, &sign_in_values("bob", 2));
        b.record(3, Some(template), |_| {}, &sign_in_values("carol", 3));
        b.record(4, Some(template), |_| {}, &sign_in_values("dave", 4));
        b.b[32..40].copy_from_slice(&4u64.to_le_bytes());
        close(&mut b);
        let log = b.log();

        // As it was written, every record is read and the checksums hold.
        let (entries, summary) = parse(log.clone());
        assert_eq!(entries.len(), 4);
        assert_eq!(summary["damaged_records"], 0);
        assert_eq!(summary["chunks_failing_checksum"], 0);

        // The second record's first bytes and size written over.
        let mut damaged = log;
        damaged[HEADER + second..HEADER + second + 8].fill(0xEE);
        let (entries, summary) = parse(damaged);
        let users: Vec<&str> = entries
            .iter()
            .filter_map(|e| e["data"]["TargetUserName"].as_str())
            .collect();
        assert_eq!(users, ["alice", "carol", "dave"]);
        assert_eq!(entries.len(), 4);
        let said = entries[1]["error"].as_str().unwrap();
        assert!(said.contains("is not a record"), "{said}");
        assert_eq!(entries[1]["chunk"], 0);
        assert_eq!(entries[1]["record_number"], Value::Null);
        assert_eq!(summary["damaged_records"], 1);
        assert_eq!(summary["events_not_read_whole"], 1);
        assert_eq!(summary["chunks_failing_checksum"], 1);
    }

    #[test]
    fn values_are_written_as_windows_writes_them() {
        let show = |kind: u8, bytes: &[u8]| {
            format_value(
                bytes,
                Val {
                    kind,
                    at: 0,
                    len: bytes.len(),
                },
            )
        };
        let wide =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        assert_eq!(show(0x01, &wide("alice\0")), "alice");
        assert_eq!(show(0x02, b"bob\0"), "bob");
        assert_eq!(show(0x03, &[0xFF]), "-1");
        assert_eq!(show(0x06, &[0x34, 0x12]), "4660");
        assert_eq!(show(0x07, &(-5i32).to_le_bytes()), "-5");
        assert_eq!(show(0x0A, &u64::MAX.to_le_bytes()), "18446744073709551615");
        assert_eq!(show(0x0D, &1u32.to_le_bytes()), "true");
        assert_eq!(show(0x0E, &[0x0A, 0xFF]), "0AFF");
        assert_eq!(show(0x14, &0xC000_006Du32.to_le_bytes()), "0xc000006d");
        assert_eq!(
            show(0x15, &0x8020_0000_0000_0000u64.to_le_bytes()),
            "0x8020000000000000"
        );
        assert_eq!(show(0x10, &0x7FFu64.to_le_bytes()), "0x7ff");
        // 2024-01-02 03:04:05.6789012 UTC.
        let ticks = (1_704_164_645u64 + 11_644_473_600) * 10_000_000 + 6_789_012;
        assert_eq!(
            show(0x11, &ticks.to_le_bytes()),
            "2024-01-02T03:04:05.6789012Z"
        );
        assert_eq!(
            iso_ms("2024-01-02T03:04:05.6789012Z"),
            Some(1_704_164_645_678)
        );
        assert_eq!(
            iso_ms("1601-01-01T00:00:00.0000000Z"),
            Some(-11_644_473_600_000)
        );
        assert_eq!(iso_ms("2024-01-02T03:04:05Z"), Some(1_704_164_645_000));
        let mut time = Vec::new();
        for part in [2024u16, 1, 2, 2, 3, 4, 5, 678] {
            time.extend(part.to_le_bytes());
        }
        assert_eq!(show(0x12, &time), "2024-01-02T03:04:05.6780000Z");
        // S-1-5-21-1-2-3-1001.
        let mut sid = vec![1u8, 5, 0, 0, 0, 0, 0, 5];
        for part in [21u32, 1, 2, 3, 1001] {
            sid.extend(part.to_le_bytes());
        }
        assert_eq!(show(0x13, &sid), "S-1-5-21-1-2-3-1001");
        assert_eq!(
            show(
                0x0F,
                &[
                    0x25, 0x96, 0x84, 0x54, 0x78, 0x54, 0x94, 0x49, 0xA5, 0xBA, 0x3E, 0x3B, 3,
                    0x28, 0xC3, 0x0D
                ]
            ),
            "54849625-5478-4994-a5ba-3e3b0328c30d"
        );
        // Several of a kind.
        assert_eq!(show(0x81, &wide("one\0two\0")), "one, two");
        let both = wide("one\0two\0");
        let several = Val {
            kind: 0x81,
            at: 0,
            len: both.len(),
        };
        assert_eq!(
            items(&both, several),
            Some(vec!["one".into(), "two".into()])
        );
        assert_eq!(show(0x86, &[1, 0, 2, 0]), "1, 2");
        // A value shorter than its type is given as its bytes.
        assert_eq!(show(0x08, &[1, 2]), "0102");
    }

    /// Builds binary XML for the tests, in a chunk.
    struct Build {
        b: Vec<u8>,
    }

    impl Build {
        fn new() -> Self {
            let mut b = vec![0u8; RECORDS_AT];
            b[..8].copy_from_slice(b"ElfChnk\0");
            Build { b }
        }

        fn u16(&mut self, value: u16) {
            self.b.extend(value.to_le_bytes());
        }

        fn u32(&mut self, value: u32) {
            self.b.extend(value.to_le_bytes());
        }

        /// A name written where it is first used.
        fn name(&mut self, name: &str) {
            let at = self.b.len() as u32 + 4;
            self.u32(at);
            self.u32(0);
            let hash = name.encode_utf16().fold(0u32, |hash, unit| {
                hash.wrapping_mul(65599).wrapping_add(unit as u32)
            });
            self.u16(hash as u16);
            self.u16(name.encode_utf16().count() as u16);
            for unit in name.encode_utf16() {
                self.u16(unit);
            }
            self.u16(0);
        }

        /// `<name attribute="[gap]">content</name>`, with sizes filled in.
        fn element(
            &mut self,
            in_template: bool,
            name: &str,
            attribute: Option<(&str, u16)>,
            content: impl FnOnce(&mut Self),
        ) {
            self.b.push(if attribute.is_some() { 0x41 } else { 0x01 });
            if in_template {
                self.u16(0xFFFF);
            }
            let size_at = self.b.len();
            self.u32(0);
            self.name(name);
            if let Some((attribute, gap)) = attribute {
                let list_at = self.b.len();
                self.u32(0);
                self.b.push(0x06);
                self.name(attribute);
                self.b.push(0x0E);
                self.u16(gap);
                self.b.push(0x01);
                let size = (self.b.len() - list_at - 4) as u32;
                self.b[list_at..list_at + 4].copy_from_slice(&size.to_le_bytes());
            }
            self.b.push(0x02);
            content(self);
            self.b.push(0x04);
            let size = (self.b.len() - size_at - 4) as u32;
            self.b[size_at..size_at + 4].copy_from_slice(&size.to_le_bytes());
        }

        fn gap(&mut self, index: u16, optional: bool) {
            self.b.push(if optional { 0x0E } else { 0x0D });
            self.u16(index);
            self.b.push(0x01);
        }

        /// A record: a template written in place, then its values.
        fn record(
            &mut self,
            number: u64,
            template_at: Option<u32>,
            template: impl FnOnce(&mut Self),
            values: &[(u8, Vec<u8>)],
        ) -> u32 {
            let start = self.b.len();
            self.b.extend([0x2A, 0x2A, 0, 0]);
            self.u32(0);
            self.b.extend(number.to_le_bytes());
            let written = (1_704_164_645u64 + 11_644_473_600) * 10_000_000;
            self.b.extend(written.to_le_bytes());
            self.b.extend([0x0F, 1, 1, 0]);
            self.b.extend([0x0C, 1]);
            self.u32(0x1234_5678);
            let defined_at = match template_at {
                Some(at) => {
                    self.u32(at);
                    at
                }
                None => {
                    let at = self.b.len() as u32 + 4;
                    self.u32(at);
                    self.u32(0);
                    self.u32(0x1234_5678);
                    self.b.extend([0u8; 12]);
                    let size_at = self.b.len();
                    self.u32(0);
                    self.b.extend([0x0F, 1, 1, 0]);
                    template(self);
                    self.b.push(0x00);
                    let size = (self.b.len() - size_at - 4) as u32;
                    self.b[size_at..size_at + 4].copy_from_slice(&size.to_le_bytes());
                    at
                }
            };
            self.u32(values.len() as u32);
            for (kind, bytes) in values {
                self.u16(bytes.len() as u16);
                self.b.push(*kind);
                self.b.push(0);
            }
            for (_, bytes) in values {
                self.b.extend(bytes);
            }
            let size = (self.b.len() - start + 4) as u32;
            self.u32(size);
            self.b[start + 4..start + 8].copy_from_slice(&size.to_le_bytes());
            defined_at
        }

        fn log(mut self) -> Vec<u8> {
            self.b.resize(CHUNK, 0);
            let mut log = vec![0u8; HEADER];
            log[..8].copy_from_slice(b"ElfFile\0");
            log.extend(self.b);
            log
        }
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn sign_in(b: &mut Build) {
        b.element(true, "Event", None, |b| {
            b.element(true, "System", None, |b| {
                b.element(true, "Provider", Some(("Name", 0)), |_| {});
                b.element(true, "EventID", Some(("Qualifiers", 5)), |b| {
                    b.gap(1, false)
                });
                b.element(true, "Level", None, |b| b.gap(6, false));
                b.element(true, "Keywords", None, |b| b.gap(7, false));
                b.element(true, "TimeCreated", Some(("SystemTime", 2)), |_| {});
                b.element(true, "EventRecordID", None, |b| b.gap(3, false));
                b.element(true, "Computer", None, |b| {
                    b.b.push(0x05);
                    b.b.push(0x01);
                    b.u16(4);
                    b.b.extend(wide("HOST"));
                });
            });
            b.element(true, "EventData", None, |b| {
                b.element(true, "Data", Some(("Name", 8)), |b| b.gap(4, true));
                b.element(true, "Data", Some(("Name", 9)), |b| b.gap(10, true));
            });
        });
    }

    fn sign_in_values(user: &str, record: u64) -> Vec<(u8, Vec<u8>)> {
        let time = (1_704_164_645u64 + 11_644_473_600) * 10_000_000 + 1_234_567;
        vec![
            (0x01, wide("Microsoft-Windows-Security-Auditing")),
            (0x06, 4624u16.to_le_bytes().to_vec()),
            (0x11, time.to_le_bytes().to_vec()),
            (0x0A, record.to_le_bytes().to_vec()),
            (0x01, wide(user)),
            // No qualifiers: the attribute is left out.
            (0x00, Vec::new()),
            (0x04, vec![0]),
            (0x15, 0x8020_0000_0000_0000u64.to_le_bytes().to_vec()),
            (0x01, wide("TargetUserName")),
            (0x01, wide("LogonType")),
            (0x08, 3u32.to_le_bytes().to_vec()),
        ]
    }

    fn parse(log: Vec<u8>) -> (Vec<Value>, Value) {
        let source = SourceFile::from_bytes(r"C:\Windows\System32\winevt\Logs\Security.evtx", log);
        let mut entries = Vec::new();
        let summary = EventLogs
            .parse_each(&[source], &mut |entry| {
                entries.push(entry);
                Ok(())
            })
            .unwrap();
        crate::assert_declared_fields("event_logs", &FIELDS, &entries);
        (entries, summary)
    }

    #[test]
    fn an_event_is_its_template_with_the_records_values_in_the_gaps() {
        let mut b = Build::new();
        let template = b.record(7, None, sign_in, &sign_in_values("alice", 7));
        // The next record uses the same template by its place.
        b.record(8, Some(template), |_| {}, &sign_in_values("bob", 8));
        let (entries, summary) = parse(b.log());
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(first["error"], Value::Null, "{first}");
        assert_eq!(first["record_id"], 7);
        assert_eq!(first["record_number"], 7);
        assert_eq!(first["event_id"], 4624);
        assert_eq!(first["qualifiers"], Value::Null);
        assert_eq!(first["provider"], "Microsoft-Windows-Security-Auditing");
        assert_eq!(first["computer"], "HOST");
        assert_eq!(first["timestamp"], 1_704_164_645_123i64);
        assert_eq!(first["written"], 1_704_164_645_000i64);
        assert_eq!(first["level"], 0);
        assert_eq!(first["level_name"], "always");
        assert_eq!(first["keywords"], "0x8020000000000000");
        assert_eq!(first["keywords_name"], "audit_success");
        assert_eq!(first["data_element"], "EventData");
        assert_eq!(
            first["data"],
            json!({"TargetUserName": "alice", "LogonType": "3"})
        );
        assert_eq!(first["chunk"], 0);
        assert_eq!(entries[1]["data"]["TargetUserName"], "bob");
        assert_eq!(entries[1]["record_id"], 8);
        assert_eq!(first["recovered"], false);
        assert_eq!(summary["events"], 2);
        assert_eq!(summary["chunks"], 1);
        assert_eq!(summary["recovered_events"], 0);
        // Each kind of event is counted, for its message to be looked up.
        let kinds = summary["kinds"].as_object().unwrap();
        assert_eq!(kinds.values().map(|n| n.as_u64().unwrap()).sum::<u64>(), 2);
        let kind = crate::event_messages::kind_of(first).unwrap();
        assert!(kinds.contains_key(&kind), "{kind} in {kinds:?}");
    }

    #[test]
    fn events_left_from_before_the_log_wrapped_are_recovered_and_marked() {
        let mut b = Build::new();
        let template = b.record(900, None, sign_in, &sign_in_values("carol", 900));
        let live_end = b.b.len() as u32;
        // Two older events lie past the end of the chunk's own records. One
        // is whole; the other refers to a template that is no longer there.
        b.record(41, None, sign_in, &sign_in_values("old", 41));
        b.record(42, Some(template + 2), |_| {}, &sign_in_values("older", 42));
        b.b[32..40].copy_from_slice(&900u64.to_le_bytes());
        b.b[48..52].copy_from_slice(&live_end.to_le_bytes());
        let (entries, summary) = parse(b.log());
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["recovered"], false);
        assert_eq!(entries[1]["recovered"], true);
        assert_eq!(entries[1]["error"], Value::Null, "{}", entries[1]);
        assert_eq!(entries[1]["data"]["TargetUserName"], "old");
        assert_eq!(entries[2]["recovered"], true);
        assert!(entries[2]["error"]
            .as_str()
            .unwrap()
            .contains("written over"));
        assert_eq!(summary["recovered_events"], 2);

        // A log in use can hold events its chunk's header has not caught up
        // with. They are newer, and are the log's own.
        let mut b = Build::new();
        b.record(900, None, sign_in, &sign_in_values("carol", 900));
        let live_end = b.b.len() as u32;
        b.record(901, None, sign_in, &sign_in_values("dave", 901));
        b.b[32..40].copy_from_slice(&900u64.to_le_bytes());
        b.b[48..52].copy_from_slice(&live_end.to_le_bytes());
        let (entries, _) = parse(b.log());
        assert_eq!(entries[1]["recovered"], false);
    }

    #[test]
    fn values_are_gathered_by_name_and_unnamed_ones_listed() {
        let element = |name: &str, attributes: &[(&str, &str)], children: Vec<OutNode>| Out {
            name: name.into(),
            attributes: attributes
                .iter()
                .map(|(key, value)| ((*key).into(), value.to_string()))
                .collect(),
            children,
        };
        let text = |t: &str| OutNode::Text(t.to_string());
        // An older program's event: strings with no names, and binary.
        let classic = element(
            "EventData",
            &[],
            vec![
                OutNode::Element(element("Data", &[], vec![text("first")])),
                OutNode::Element(element("Data", &[], vec![text("second")])),
                OutNode::Element(element("Binary", &[], vec![text("0A0B")])),
            ],
        );
        assert_eq!(
            data_of(&classic),
            json!({"Data": ["first", "second"], "Binary": "0A0B"})
        );
        // A provider's own layout, nested, with attributes.
        let user = element(
            "UserData",
            &[],
            vec![OutNode::Element(element(
                "LogFileCleared",
                &[("xmlns", "http://example"), ("kind", "audit")],
                vec![
                    OutNode::Element(element("SubjectUserName", &[], vec![text("mallory")])),
                    OutNode::Element(element("Empty", &[], vec![])),
                ],
            ))],
        );
        assert_eq!(
            data_of(&user),
            json!({"LogFileCleared": {"@kind": "audit", "SubjectUserName": "mallory", "Empty": null}})
        );
        // Text alone is the value.
        assert_eq!(
            data_of(&element("EventData", &[], vec![text("only")])),
            "only"
        );
    }

    #[test]
    fn damage_is_reported_on_the_record_and_never_a_panic() {
        let mut b = Build::new();
        b.record(1, None, sign_in, &sign_in_values("alice", 1));
        let good = b.b.len();
        b.record(2, None, sign_in, &sign_in_values("bob", 2));
        let log = b.log();
        // A record whose XML is cut into is still an entry, with why.
        let mut cut = log.clone();
        let at = HEADER + good + RECORD_HEADER + 40;
        cut[at..at + 8].fill(0xEE);
        let (entries, summary) = parse(cut);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["error"], Value::Null);
        assert!(entries[1]["error"].is_string(), "{}", entries[1]);
        assert_eq!(entries[1]["record_number"], 2);
        assert_eq!(summary["events_not_read_whole"], 1);

        // Every byte changed in turn, and every length of file.
        for at in (HEADER..HEADER + good + 600).step_by(3) {
            let mut damaged = log[..HEADER + 4096].to_vec();
            damaged[at] ^= 0xFF;
            let source = SourceFile::from_bytes("x.evtx", damaged);
            let _ = EventLogs.parse(&[source]);
        }
        for length in (0..HEADER + good + 700).step_by(97) {
            let source = SourceFile::from_bytes("x.evtx", log[..length].to_vec());
            let _ = EventLogs.parse(&[source]);
        }
        // Something that is not a log is refused; an empty file is not.
        assert!(EventLogs
            .parse(&[SourceFile::from_bytes("x.evtx", vec![7u8; 5000])])
            .is_err());
        assert_eq!(
            EventLogs
                .parse(&[SourceFile::from_bytes("x.evtx", Vec::new())])
                .unwrap()
                .len(),
            0
        );
    }
}
