//! NTFS's store of security descriptors (`$Secure:$SDS`), one entry for
//! each descriptor in it, and the change journal's settings
//! (`$Extend\$UsnJrnl:$Max`).
//!
//! # Security descriptors
//!
//! A file's permissions (who owns it, who may do what to it, and what is
//! audited) are a security descriptor. NTFS keeps each different one once,
//! in `$SDS`, and a file's record in the file table says which by number:
//! its `security_id`. So the file table and the change journal say which
//! descriptor applied to a file; this says what that descriptor is.
//!
//! The stream is laid out in blocks of 256 KiB, each followed by a copy of
//! itself. Each descriptor is stored with a header: a hash of the
//! descriptor, its number, where the entry is in the stream and how long
//! it is. Descriptors are added and, as a rule, never removed, so one that
//! no file uses any more is still there.
//!
//! Field notes:
//!
//!   source         the stream the descriptor was read from
//!   offset         where its entry is in the stream
//!   security_id    its number, as the file table and change journal give it
//!   hash           the hash stored with it
//!   hash_matches   whether that hash is the descriptor's: false where the
//!                  descriptor is not what was stored
//!   copy_matches   whether the copy NTFS keeps of the entry is the same;
//!                  null where the stream has no copy of it
//!   read_from_copy true where the entry itself could not be read and its
//!                  copy was
//!   length         the entry's length in bytes, header included
//!   owner_sid, owner_name, group_sid, group_name
//!                  the descriptor's owner and group; a name only for the
//!                  accounts every Windows machine has
//!   control        the descriptor's flags, in words
//!   control_flags  the same, as the number stored
//!   dacl           who may do what, one line per entry, in words;
//!                  "no access control" where the descriptor gives everyone
//!                  every right; null where it says nothing either way
//!   dacl_entries   how many entries it has
//!   sacl           what is audited, and the integrity level, one line per
//!                  entry
//!   sacl_entries   how many entries it has
//!   sddl           the whole descriptor in Windows' own text form, as
//!                  `icacls /save` or PowerShell's `Get-Acl` give it,
//!                  conditions and resource attributes included; null
//!                  only where a part of it could not be read (see `note`)
//!   note           anything that could not be read
//!
//! # The change journal's settings
//!
//!   maximum_size      how large the journal may grow before Windows gives
//!                     its oldest part back to the volume
//!   allocation_delta  how much it is grown or cut back by at a time
//!   journal_id        the journal's identifier, which Windows takes from
//!                     the time it was made
//!   journal_created   that time. A journal made long after the volume was
//!                     (after Windows was installed, on the system drive)
//!                     was deleted and made again: everything it held
//!                     before then is gone
//!   lowest_valid_usn  the first record still kept, as a usn

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::hive::filetime_ms;
use crate::srum::sid;
use crate::{ParseError, Parser, SourceFile};

pub struct NtfsSecurity;

const FIELDS: [&str; 21] = [
    "source",
    "offset",
    "security_id",
    "hash",
    "hash_matches",
    "copy_matches",
    "read_from_copy",
    "length",
    "owner_sid",
    "owner_name",
    "group_sid",
    "group_name",
    "control",
    "control_flags",
    "dacl",
    "dacl_entries",
    "sacl",
    "sacl_entries",
    "sddl",
    "note",
    "descriptor_length",
];

/// Each block of the stream is followed by a copy of itself.
const BLOCK: usize = 0x40000;
/// The header before each descriptor.
const HEADER: usize = 20;
/// The fixed part of a descriptor.
const DESCRIPTOR: usize = 20;

fn read_all(source: &SourceFile) -> Result<Vec<u8>, ParseError> {
    let io = |e: std::io::Error| ParseError::Io {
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
}

impl Parser for NtfsSecurity {
    fn artifact_id(&self) -> &'static str {
        "ntfs_security"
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
            let bytes = read_all(source)?;
            entries.extend(descriptors(&bytes, &source.original_path));
        }
        Ok(entries)
    }

    fn remarks(&self, sources: &[SourceFile], entries: &[Value]) -> Vec<String> {
        let mut out = Vec::new();
        if !sources.is_empty() && entries.is_empty() {
            out.push("no security descriptor was found in the stream".to_string());
        }
        let bad = |field: &str| {
            entries
                .iter()
                .filter(|entry| entry[field] == Value::Bool(false))
                .count()
        };
        let (hash, copy) = (bad("hash_matches"), bad("copy_matches"));
        if hash > 0 {
            out.push(format!(
                "{hash} descriptor(s) do not match the hash stored with them"
            ));
        }
        if copy > 0 {
            out.push(format!(
                "{copy} descriptor(s) differ from the copy NTFS keeps of them"
            ));
        }
        out
    }
}

/// The length of a sound entry at `at` of `bytes`, whose place in the
/// stream is `place`. `None` where what is there is not an entry.
fn sound_entry(bytes: &[u8], at: usize, place: usize, block_end: usize) -> Option<usize> {
    let u32_at = |from: usize| {
        Some(u32::from_le_bytes(
            bytes.get(from..from + 4)?.try_into().ok()?,
        ))
    };
    let id = u32_at(at + 4)?;
    let offset = u64::from_le_bytes(bytes.get(at + 8..at + 16)?.try_into().ok()?);
    let length = u32_at(at + 16)? as usize;
    let sound = id != 0
        && offset == place as u64
        && length >= HEADER + DESCRIPTOR
        && at + length <= block_end.min(bytes.len())
        && bytes.get(at + HEADER) == Some(&1);
    sound.then_some(length)
}

/// Every descriptor in a `$SDS` stream, in the order stored.
fn descriptors(bytes: &[u8], source: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut block = 0usize;
    while block < bytes.len() {
        let end = (block + BLOCK).min(bytes.len());
        let copy_of = |at: usize| at + BLOCK;
        let mut at = block;
        while at + HEADER <= end {
            let (from, length, from_copy) = if let Some(length) = sound_entry(bytes, at, at, end) {
                (at, length, false)
            } else if let Some(length) = sound_entry(bytes, copy_of(at), at, copy_of(end)) {
                (copy_of(at), length, true)
            } else {
                // Nothing here, or nothing readable: entries start every
                // 16 bytes.
                at += 16;
                continue;
            };
            let entry = &bytes[from..from + length];
            let copy_matches = if from_copy {
                Some(false)
            } else {
                bytes
                    .get(copy_of(at)..copy_of(at) + length)
                    .map(|copy| copy == entry)
            };
            out.push(describe(entry, at, source, copy_matches, from_copy));
            at += (length + 15) & !15;
        }
        block += 2 * BLOCK;
    }
    out
}

/// The hash NTFS stores with a descriptor: each 32-bit word of it in turn,
/// added to the hash so far turned three bits to the left.
fn hash_of(descriptor: &[u8]) -> u32 {
    descriptor.chunks_exact(4).fold(0u32, |hash, word| {
        hash.rotate_left(3)
            .wrapping_add(u32::from_le_bytes(word.try_into().expect("4 bytes")))
    })
}

fn describe(
    entry: &[u8],
    offset: usize,
    source: &str,
    copy_matches: Option<bool>,
    from_copy: bool,
) -> Value {
    let u32_at = |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().expect("4 bytes"));
    let stored_hash = u32_at(0);
    let descriptor = &entry[HEADER..];
    let parsed = Descriptor::read(descriptor);
    let mut out = Map::new();
    out.insert("source".into(), json!(source));
    out.insert("offset".into(), json!(offset));
    out.insert("security_id".into(), json!(u32_at(4)));
    out.insert("hash".into(), json!(format!("0x{stored_hash:08x}")));
    out.insert(
        "hash_matches".into(),
        json!(hash_of(descriptor) == stored_hash),
    );
    out.insert("copy_matches".into(), json!(copy_matches));
    out.insert("read_from_copy".into(), json!(from_copy));
    out.insert("length".into(), json!(entry.len()));
    out.insert("descriptor_length".into(), json!(descriptor.len()));
    let named = |sid: &Option<String>| sid.as_deref().and_then(well_known_name);
    out.insert("owner_sid".into(), json!(parsed.owner));
    out.insert("owner_name".into(), json!(named(&parsed.owner)));
    out.insert("group_sid".into(), json!(parsed.group));
    out.insert("group_name".into(), json!(named(&parsed.group)));
    out.insert("control".into(), json!(control_names(parsed.control)));
    out.insert("control_flags".into(), json!(parsed.control));
    let words = |list: &List| match list {
        List::Absent => Value::Null,
        List::Null => json!("no access control"),
        List::Entries(aces) => json!(aces.iter().map(Ace::words).collect::<Vec<_>>().join("\n")),
    };
    let count = |list: &List| match list {
        List::Entries(aces) => json!(aces.len()),
        _ => Value::Null,
    };
    out.insert("dacl".into(), words(&parsed.dacl));
    out.insert("dacl_entries".into(), count(&parsed.dacl));
    out.insert("sacl".into(), words(&parsed.sacl));
    out.insert("sacl_entries".into(), count(&parsed.sacl));
    out.insert("sddl".into(), json!(parsed.sddl()));
    out.insert(
        "note".into(),
        if parsed.problems.is_empty() {
            Value::Null
        } else {
            json!(parsed.problems.join("; "))
        },
    );
    Value::Object(out)
}

/// An access control list as a descriptor has it.
enum List {
    /// The descriptor says nothing of it.
    Absent,
    /// Present and empty of any list: no control at all (for a DACL,
    /// everyone may do everything).
    Null,
    Entries(Vec<Ace>),
}

struct Descriptor {
    control: u16,
    owner: Option<String>,
    group: Option<String>,
    dacl: List,
    sacl: List,
    /// What could not be read, in words.
    problems: Vec<String>,
}

const DACL_PRESENT: u16 = 0x0004;
const SACL_PRESENT: u16 = 0x0010;

const CONTROL: [(u16, &str); 16] = [
    (0x0001, "owner_defaulted"),
    (0x0002, "group_defaulted"),
    (DACL_PRESENT, "dacl_present"),
    (0x0008, "dacl_defaulted"),
    (SACL_PRESENT, "sacl_present"),
    (0x0020, "sacl_defaulted"),
    (0x0040, "dacl_trusted"),
    (0x0080, "server_security"),
    (0x0100, "dacl_auto_inherit_req"),
    (0x0200, "sacl_auto_inherit_req"),
    (0x0400, "dacl_auto_inherited"),
    (0x0800, "sacl_auto_inherited"),
    (0x1000, "dacl_protected"),
    (0x2000, "sacl_protected"),
    (0x4000, "rm_control_valid"),
    (0x8000, "self_relative"),
];

fn control_names(control: u16) -> String {
    CONTROL
        .iter()
        .filter(|(bit, _)| control & bit != 0)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The length of the SID at the start of `bytes`, if one is there whole.
fn sid_length(bytes: &[u8]) -> Option<usize> {
    let length = 8 + 4 * *bytes.get(1)? as usize;
    (bytes.first() == Some(&1) && bytes.len() >= length).then_some(length)
}

fn sid_at(bytes: &[u8], at: usize) -> Option<String> {
    let rest = bytes.get(at..)?;
    sid(&rest[..sid_length(rest)?])
}

impl Descriptor {
    fn read(bytes: &[u8]) -> Descriptor {
        let u16_at = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        let u32_at =
            |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes")) as usize;
        let control = u16_at(2);
        let mut problems = Vec::new();
        let mut party = |at: usize, what: &str| {
            if at == 0 {
                return None;
            }
            let found = sid_at(bytes, at);
            if found.is_none() {
                problems.push(format!("its {what} cannot be read"));
            }
            found
        };
        let owner = party(u32_at(4), "owner");
        let group = party(u32_at(8), "group");
        let mut list = |present: u16, at: usize, what: &str| {
            if control & present == 0 {
                return List::Absent;
            }
            if at == 0 {
                return List::Null;
            }
            match acl(bytes, at) {
                Ok(aces) => List::Entries(aces),
                Err(why) => {
                    problems.push(format!("its {what} cannot be read: {why}"));
                    List::Entries(Vec::new())
                }
            }
        };
        let sacl = list(SACL_PRESENT, u32_at(12), "SACL");
        let dacl = list(DACL_PRESENT, u32_at(16), "DACL");
        let mut descriptor = Descriptor {
            control,
            owner,
            group,
            dacl,
            sacl,
            problems,
        };
        for list in [&descriptor.dacl, &descriptor.sacl] {
            if let List::Entries(aces) = list {
                for ace in aces {
                    if let Some(why) = &ace.unwritten {
                        descriptor.problems.push(why.clone());
                    }
                }
            }
        }
        descriptor
    }

    /// The descriptor in SDDL. `None` where a part of it cannot be put
    /// into that form here, or could not be read.
    fn sddl(&self) -> Option<String> {
        if !self.problems.is_empty() {
            return None;
        }
        let mut out = String::new();
        if let Some(owner) = &self.owner {
            out.push_str(&format!("O:{}", sid_alias(owner)));
        }
        if let Some(group) = &self.group {
            out.push_str(&format!("G:{}", sid_alias(group)));
        }
        let flags = |protected: u16, required: u16, inherited: u16| {
            let mut text = String::new();
            for (bit, name) in [(protected, "P"), (required, "AR"), (inherited, "AI")] {
                if self.control & bit != 0 {
                    text.push_str(name);
                }
            }
            text
        };
        let mut section = |tag: &str, list: &List, flags: String| {
            match list {
                List::Absent => {}
                List::Null => out.push_str(&format!("{tag}:{flags}NO_ACCESS_CONTROL")),
                List::Entries(aces) => {
                    out.push_str(&format!("{tag}:{flags}"));
                    for ace in aces {
                        out.push_str(&ace.sddl());
                    }
                }
            };
        };
        section("D", &self.dacl, flags(0x1000, 0x0100, 0x0400));
        section("S", &self.sacl, flags(0x2000, 0x0200, 0x0800));
        Some(out)
    }
}

/// One entry of an access control list.
struct Ace {
    kind: u8,
    flags: u8,
    mask: u32,
    object: Option<String>,
    inherited_object: Option<String>,
    sid: String,
    /// A conditional entry's condition, or a resource attribute, in SDDL.
    extra: Option<String>,
    /// Why the entry cannot be put into SDDL here, if it cannot.
    unwritten: Option<String>,
}

/// Each kind of entry: its SDDL name, its name in words, and whether it is
/// the object kind (with the GUIDs of what it applies to).
const KINDS: [(u8, &str, &str, bool); 21] = [
    (0x00, "A", "allow", false),
    (0x01, "D", "deny", false),
    (0x02, "AU", "audit", false),
    (0x03, "AL", "alarm", false),
    (0x05, "OA", "allow (object)", true),
    (0x06, "OD", "deny (object)", true),
    (0x07, "OU", "audit (object)", true),
    (0x08, "OL", "alarm (object)", true),
    (0x09, "XA", "allow (conditional)", false),
    (0x0A, "XD", "deny (conditional)", false),
    (0x0B, "ZA", "allow (conditional, object)", true),
    (0x0C, "ZD", "deny (conditional, object)", true),
    (0x0D, "XU", "audit (conditional)", false),
    (0x0E, "", "alarm (conditional)", false),
    (0x0F, "", "audit (conditional, object)", true),
    (0x10, "", "alarm (conditional, object)", true),
    (0x11, "ML", "integrity level", false),
    (0x12, "RA", "resource attribute", false),
    (0x13, "SP", "central access policy", false),
    (0x14, "TL", "process trust label", false),
    (0x15, "FL", "access filter", false),
];

const ACE_FLAGS: [(u8, &str); 8] = [
    (0x01, "OI"),
    (0x02, "CI"),
    (0x04, "NP"),
    (0x08, "IO"),
    (0x10, "ID"),
    (0x20, "CR"),
    (0x40, "SA"),
    (0x80, "FA"),
];

/// The entries of the ACL at `at` of a descriptor.
fn acl(bytes: &[u8], at: usize) -> Result<Vec<Ace>, &'static str> {
    let head = bytes.get(at..at + 8).ok_or("it runs past the descriptor")?;
    let size = u16::from_le_bytes([head[2], head[3]]) as usize;
    let count = u16::from_le_bytes([head[4], head[5]]) as usize;
    let list = bytes
        .get(at..at + size)
        .ok_or("it runs past the descriptor")?;
    let mut aces = Vec::with_capacity(count);
    let mut place = 8usize;
    for _ in 0..count {
        let head = list
            .get(place..place + 4)
            .ok_or("an entry runs past the list")?;
        let length = u16::from_le_bytes([head[2], head[3]]) as usize;
        let ace = list
            .get(place..place + length)
            .filter(|_| length >= 8)
            .ok_or("an entry runs past the list")?;
        aces.push(read_ace(ace).ok_or("an entry is cut short")?);
        place += length;
    }
    Ok(aces)
}

/// A GUID as text, from the bytes Windows stores.
fn guid(bytes: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes(bytes[0..4].try_into().expect("4 bytes")),
        u16::from_le_bytes([bytes[4], bytes[5]]),
        u16::from_le_bytes([bytes[6], bytes[7]]),
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn read_ace(ace: &[u8]) -> Option<Ace> {
    let (kind, flags) = (ace[0], ace[1]);
    let mask = u32::from_le_bytes(ace.get(4..8)?.try_into().ok()?);
    let known = KINDS.iter().find(|(k, ..)| *k == kind);
    let is_object = known.is_some_and(|(.., object)| *object);
    let mut at = 8;
    let (mut object, mut inherited_object) = (None, None);
    if is_object {
        let which = u32::from_le_bytes(ace.get(8..12)?.try_into().ok()?);
        at = 12;
        if which & 1 != 0 {
            object = Some(guid(ace.get(at..at + 16)?));
            at += 16;
        }
        if which & 2 != 0 {
            inherited_object = Some(guid(ace.get(at..at + 16)?));
            at += 16;
        }
    }
    let rest = ace.get(at..)?;
    let length = sid_length(rest)?;
    let sid = sid(&rest[..length])?;
    let trailing = &rest[length..];
    let unknown_flags = ACE_FLAGS.iter().fold(flags, |left, (bit, _)| left & !bit);
    let mut extra = None;
    let unwritten = match known {
        None => Some(format!("an entry of a kind not known here (0x{kind:02x})")),
        Some((_, "", words, _)) => {
            Some(format!("an entry of a kind SDDL has no name for ({words})"))
        }
        _ if unknown_flags != 0 => Some(format!(
            "an entry carries flags not known here (0x{unknown_flags:02x})"
        )),
        // A conditional entry's condition, stored as an expression in
        // postfix, follows the SID; so does a resource attribute.
        Some((_, name, words, _)) if matches!(*name, "XA" | "XD" | "ZA" | "ZD" | "XU" | "FL") => {
            match condition(trailing) {
                Ok(text) => {
                    extra = text;
                    None
                }
                Err(why) => Some(format!("the condition of an entry ({words}) {why}")),
            }
        }
        Some((_, "RA", _, _)) => match attribute(trailing) {
            Ok(text) => {
                extra = Some(text);
                None
            }
            Err(why) => Some(format!("a resource attribute {why}")),
        },
        _ => None,
    };
    Some(Ace {
        kind,
        flags,
        mask,
        object,
        inherited_object,
        sid,
        extra,
        unwritten,
    })
}

/// UTF-16 text of `units` bytes at the start of `bytes`.
fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// An integer as SDDL writes it, in the base and with the sign stored.
fn integer(value: i64, sign: u8, base: u8) -> String {
    let magnitude = value.unsigned_abs();
    let digits = match base {
        0x01 => format!("0{magnitude:o}"),
        0x03 => format!("0x{magnitude:x}"),
        _ => magnitude.to_string(),
    };
    match (value < 0 || sign == 0x02, sign) {
        (true, _) => format!("-{digits}"),
        (false, 0x01) => format!("+{digits}"),
        _ => digits,
    }
}

/// A conditional entry's condition in SDDL, from the binary form Windows
/// stores: "artx" and then the expression in postfix, one token at a time.
/// `None` where the entry carries no condition at all.
fn condition(data: &[u8]) -> Result<Option<String>, &'static str> {
    if data.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    if !data.starts_with(b"artx") {
        return Err("does not start as a condition does");
    }
    let mut stack: Vec<String> = Vec::new();
    let mut at = 4;
    while at < data.len() {
        let token = data[at];
        at += 1;
        // A term standing alone where a condition is wanted is put in
        // brackets.
        let term = |text: String| {
            if text.starts_with('(') {
                text
            } else {
                format!("({text})")
            }
        };
        match token {
            0x00 => {}
            0x01..=0x04 | 0x10 | 0x18 | 0x50 | 0x51 | 0xF8..=0xFB => {
                let (text, used) = operand(&data[at - 1..])?;
                stack.push(text);
                at += used - 1;
            }
            0x80..=0x86 | 0x88 | 0x8E | 0x8F => {
                let op = match token {
                    0x80 => "==",
                    0x81 => "!=",
                    0x82 => "<",
                    0x83 => "<=",
                    0x84 => ">",
                    0x85 => ">=",
                    0x86 => "Contains",
                    0x88 => "Any_of",
                    0x8E => "Not_Contains",
                    _ => "Not_Any_of",
                };
                let right = stack.pop().ok_or("is missing an operand")?;
                let left = stack.pop().ok_or("is missing an operand")?;
                stack.push(format!("({left} {op} {right})"));
            }
            0x87 | 0x89..=0x8D | 0x90..=0x93 => {
                let op = match token {
                    0x87 => "Exists",
                    0x89 => "Member_of",
                    0x8A => "Device_Member_of",
                    0x8B => "Member_of_Any",
                    0x8C => "Device_Member_of_Any",
                    0x8D => "Not_Exists",
                    0x90 => "Not_Member_of",
                    0x91 => "Not_Device_Member_of",
                    0x92 => "Not_Member_of_Any",
                    _ => "Not_Device_Member_of_Any",
                };
                let operand = stack.pop().ok_or("is missing an operand")?;
                stack.push(format!("({op} {operand})"));
            }
            0xA0 | 0xA1 => {
                let op = if token == 0xA0 { "&&" } else { "||" };
                let right = term(stack.pop().ok_or("is missing an operand")?);
                let left = term(stack.pop().ok_or("is missing an operand")?);
                stack.push(format!("({left} {op} {right})"));
            }
            0xA2 => {
                let operand = term(stack.pop().ok_or("is missing an operand")?);
                stack.push(format!("(!{operand})"));
            }
            _ => return Err("holds a token not known here"),
        }
    }
    match (stack.pop(), stack.is_empty()) {
        (Some(whole), true) => Ok(Some(if whole.starts_with('(') {
            whole
        } else {
            format!("({whole})")
        })),
        _ => Err("does not come to one expression"),
    }
}

/// One operand of a condition at the start of `data` (its token first),
/// as SDDL writes it, and how many bytes it took.
fn operand(data: &[u8]) -> Result<(String, usize), &'static str> {
    let short = "is cut short";
    let token = data[0];
    let u32_at = |at: usize| -> Result<usize, &'static str> {
        Ok(u32::from_le_bytes(
            data.get(at..at + 4)
                .ok_or(short)?
                .try_into()
                .expect("4 bytes"),
        ) as usize)
    };
    match token {
        0x01..=0x04 => {
            let bytes = data.get(1..11).ok_or(short)?;
            let value = i64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
            Ok((integer(value, bytes[8], bytes[9]), 11))
        }
        _ => {
            let length = u32_at(1)?;
            let body = data.get(5..5 + length).ok_or(short)?;
            let text = match token {
                0x10 => format!("\"{}\"", utf16(body)),
                0x18 => format!(
                    "#{}",
                    body.iter().map(|b| format!("{b:02x}")).collect::<String>()
                ),
                0x51 => format!(
                    "SID({})",
                    sid_alias(&sid(body).ok_or("holds a SID cut short")?)
                ),
                0xF8 => utf16(body),
                0xF9 => format!("@User.{}", utf16(body)),
                0xFA => format!("@Resource.{}", utf16(body)),
                0xFB => format!("@Device.{}", utf16(body)),
                // A list of literals.
                _ => {
                    let mut items = Vec::new();
                    let mut at = 0;
                    while at < body.len() {
                        if body[at] == 0 {
                            at += 1;
                            continue;
                        }
                        if matches!(body[at], 0x50 | 0xF8..=0xFB) {
                            return Err("holds a list that is not of values");
                        }
                        let (item, used) = operand(&body[at..])?;
                        items.push(item);
                        at += used;
                    }
                    format!("{{{}}}", items.join(", "))
                }
            };
            Ok((text, 5 + length))
        }
    }
}

/// A resource attribute in SDDL, from the structure Windows stores after
/// the SID: its name, the type of its values, its flags and the values.
fn attribute(data: &[u8]) -> Result<String, &'static str> {
    let short = "is cut short";
    let u32_at = |at: usize| -> Result<usize, &'static str> {
        Ok(u32::from_le_bytes(
            data.get(at..at + 4)
                .ok_or(short)?
                .try_into()
                .expect("4 bytes"),
        ) as usize)
    };
    let text_at = |at: usize| -> Result<String, &'static str> {
        let rest = data.get(at..).ok_or(short)?;
        let end = rest
            .chunks_exact(2)
            .position(|pair| pair == [0, 0])
            .ok_or(short)?;
        Ok(utf16(&rest[..end * 2]))
    };
    let name = text_at(u32_at(0)?)?;
    let kind = u16::from_le_bytes(data.get(4..6).ok_or(short)?.try_into().expect("2 bytes"));
    let flags = u32_at(8)?;
    let count = u32_at(12)?;
    // The count is the descriptor's own word for it; room is made for no
    // more values than the descriptor has bytes to place.
    let mut values = Vec::with_capacity(count.min(data.len() / 4));
    for index in 0..count {
        let at = u32_at(16 + 4 * index)?;
        let word = || -> Result<[u8; 8], &'static str> {
            Ok(data
                .get(at..at + 8)
                .ok_or(short)?
                .try_into()
                .expect("8 bytes"))
        };
        values.push(match kind {
            0x01 => i64::from_le_bytes(word()?).to_string(),
            0x02 => u64::from_le_bytes(word()?).to_string(),
            0x03 => format!("\"{}\"", text_at(at)?),
            0x05 | 0x10 => {
                let length = u32_at(at)?;
                let body = data.get(at + 4..at + 4 + length).ok_or(short)?;
                if kind == 0x05 {
                    format!("SID({})", sid_alias(&sid(body).ok_or(short)?))
                } else {
                    body.iter().map(|b| format!("{b:02x}")).collect()
                }
            }
            0x06 => u64::from_le_bytes(word()?).to_string(),
            _ => return Err("has values of a type not known here"),
        });
    }
    let code = match kind {
        0x01 => "TI",
        0x02 => "TU",
        0x03 => "TS",
        0x05 => "TD",
        0x06 => "TB",
        _ => "TX",
    };
    Ok(format!(
        "(\"{name}\",{code},0x{flags:x},{})",
        values.join(",")
    ))
}

/// Access masks with a name of their own in SDDL, for files and keys.
const RIGHTS: [(u32, &str); 11] = [
    (0x001F_01FF, "FA"),
    (0x0012_0089, "FR"),
    (0x0012_0116, "FW"),
    (0x0012_00A0, "FX"),
    (0x000F_003F, "KA"),
    (0x0002_0019, "KR"),
    (0x0002_0006, "KW"),
    (0x1000_0000, "GA"),
    (0x8000_0000, "GR"),
    (0x4000_0000, "GW"),
    (0x2000_0000, "GX"),
];

/// Rights that may be named together where a mask has no name of its own.
const PARTS: [(u32, &str); 8] = [
    (0x1000_0000, "GA"),
    (0x8000_0000, "GR"),
    (0x4000_0000, "GW"),
    (0x2000_0000, "GX"),
    (0x0002_0000, "RC"),
    (0x0001_0000, "SD"),
    (0x0004_0000, "WD"),
    (0x0008_0000, "WO"),
];

/// An integrity level entry's mask: what a lower level may not do.
const LABEL: [(u32, &str); 3] = [(0x1, "NW"), (0x2, "NR"), (0x4, "NX")];

fn mask_sddl(mask: u32, kind: u8) -> String {
    let table: &[(u32, &str)] = if kind == 0x11 { &LABEL } else { &PARTS };
    if kind != 0x11 {
        if let Some((_, name)) = RIGHTS.iter().find(|(bits, _)| *bits == mask) {
            return name.to_string();
        }
    }
    let covered = table.iter().fold(0, |all, (bit, _)| all | bit);
    if mask == 0 {
        return String::new();
    }
    if mask & !covered != 0 {
        return format!("0x{mask:x}");
    }
    table
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}

/// File rights a mask can be said in, in the words Windows' own
/// permissions dialog uses.
fn mask_words(mask: u32, kind: u8) -> String {
    if kind == 0x11 {
        let said: Vec<&str> = [
            (0x1, "no write up"),
            (0x2, "no read up"),
            (0x4, "no execute up"),
        ]
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, words)| *words)
        .collect();
        return said.join(", ");
    }
    let named = [
        (0x001F_01FF, "full control"),
        (0x0013_01BF, "modify"),
        (0x0012_00A9, "read and execute"),
        (0x0012_0089, "read"),
        (0x0010_0116, "write"),
        (0x0012_0116, "write"),
        (0x0012_00A0, "execute"),
        (0x1000_0000, "full control (generic)"),
        (0xA000_0000, "read and execute (generic)"),
        (0x8000_0000, "read (generic)"),
        (0xE000_0000, "read, write and execute (generic)"),
    ];
    match named.iter().find(|(bits, _)| *bits == mask) {
        Some((_, words)) => words.to_string(),
        None => format!("special (0x{mask:x})"),
    }
}

impl Ace {
    fn sddl(&self) -> String {
        let name = KINDS
            .iter()
            .find(|(kind, ..)| *kind == self.kind)
            .map_or("", |(_, name, ..)| name);
        let flags: String = ACE_FLAGS
            .iter()
            .filter(|(bit, _)| self.flags & bit != 0)
            .map(|(_, name)| *name)
            .collect();
        format!(
            "({name};{flags};{};{};{};{}{})",
            mask_sddl(self.mask, self.kind),
            self.object.as_deref().unwrap_or(""),
            self.inherited_object.as_deref().unwrap_or(""),
            sid_alias(&self.sid),
            self.extra
                .as_ref()
                .map_or_else(String::new, |extra| format!(";{extra}"))
        )
    }

    fn words(&self) -> String {
        let kind = KINDS
            .iter()
            .find(|(kind, ..)| *kind == self.kind)
            .map_or_else(
                || format!("kind 0x{:02x}", self.kind),
                |(.., words, _)| words.to_string(),
            );
        let who = match well_known_name(&self.sid) {
            Some(name) => format!("{name} ({})", self.sid),
            None => self.sid.clone(),
        };
        let mut said = vec![format!(
            "{kind} {who}: {}",
            mask_words(self.mask, self.kind)
        )];
        let (object, container, only_inherited) = (
            self.flags & 0x01 != 0,
            self.flags & 0x02 != 0,
            self.flags & 0x08 != 0,
        );
        let applies = match (only_inherited, container, object) {
            (false, false, false) => "this object only",
            (false, true, true) => "this folder, subfolders and files",
            (false, true, false) => "this folder and subfolders",
            (false, false, true) => "this folder and files",
            (true, true, true) => "subfolders and files only",
            (true, true, false) => "subfolders only",
            (true, false, true) => "files only",
            (true, false, false) => "nothing (inherit only, to no one)",
        };
        said.push(format!("applies to {applies}"));
        if self.flags & 0x04 != 0 {
            said.push("one level down only".to_string());
        }
        if self.flags & 0x10 != 0 {
            said.push("inherited".to_string());
        }
        if self.flags & 0x40 != 0 {
            said.push("audits success".to_string());
        }
        if self.flags & 0x80 != 0 {
            said.push("audits failure".to_string());
        }
        if self.flags & 0x20 != 0 {
            said.push("critical (cannot be removed)".to_string());
        }
        if let Some(extra) = &self.extra {
            if self.kind == 0x12 {
                said.push(format!("attribute {extra}"));
            } else {
                said.push(format!("only where {extra}"));
            }
        }
        said.join("; ")
    }
}

/// The SDDL aliases of the accounts every Windows machine has.
const ALIASES: [(&str, &str); 32] = [
    ("S-1-1-0", "WD"),
    ("S-1-3-0", "CO"),
    ("S-1-3-1", "CG"),
    ("S-1-3-4", "OW"),
    ("S-1-5-2", "NU"),
    ("S-1-5-4", "IU"),
    ("S-1-5-6", "SU"),
    ("S-1-5-7", "AN"),
    ("S-1-5-9", "ED"),
    ("S-1-5-10", "PS"),
    ("S-1-5-11", "AU"),
    ("S-1-5-12", "RC"),
    ("S-1-5-18", "SY"),
    ("S-1-5-19", "LS"),
    ("S-1-5-20", "NS"),
    ("S-1-5-33", "WR"),
    ("S-1-5-32-544", "BA"),
    ("S-1-5-32-545", "BU"),
    ("S-1-5-32-546", "BG"),
    ("S-1-5-32-547", "PU"),
    ("S-1-5-32-548", "AO"),
    ("S-1-5-32-549", "SO"),
    ("S-1-5-32-550", "PO"),
    ("S-1-5-32-551", "BO"),
    ("S-1-5-32-552", "RE"),
    ("S-1-5-32-554", "RU"),
    ("S-1-5-32-555", "RD"),
    ("S-1-15-2-1", "AC"),
    ("S-1-16-4096", "LW"),
    ("S-1-16-8192", "ME"),
    ("S-1-16-12288", "HI"),
    ("S-1-16-16384", "SI"),
];

fn sid_alias(sid: &str) -> String {
    ALIASES
        .iter()
        .find(|(full, _)| *full == sid)
        .map_or_else(|| sid.to_string(), |(_, alias)| alias.to_string())
}

/// The names of the accounts every Windows machine has.
pub(crate) fn well_known_name(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-1-0" => "Everyone",
        "S-1-3-0" => "CREATOR OWNER",
        "S-1-3-1" => "CREATOR GROUP",
        "S-1-3-4" => "OWNER RIGHTS",
        "S-1-5-2" => "NT AUTHORITY\\NETWORK",
        "S-1-5-4" => "NT AUTHORITY\\INTERACTIVE",
        "S-1-5-6" => "NT AUTHORITY\\SERVICE",
        "S-1-5-7" => "NT AUTHORITY\\ANONYMOUS LOGON",
        "S-1-5-10" => "NT AUTHORITY\\SELF",
        "S-1-5-11" => "NT AUTHORITY\\Authenticated Users",
        "S-1-5-12" => "NT AUTHORITY\\RESTRICTED",
        "S-1-5-18" => "NT AUTHORITY\\SYSTEM",
        "S-1-5-19" => "NT AUTHORITY\\LOCAL SERVICE",
        "S-1-5-20" => "NT AUTHORITY\\NETWORK SERVICE",
        "S-1-5-32-544" => "BUILTIN\\Administrators",
        "S-1-5-32-545" => "BUILTIN\\Users",
        "S-1-5-32-546" => "BUILTIN\\Guests",
        "S-1-5-32-547" => "BUILTIN\\Power Users",
        "S-1-5-32-551" => "BUILTIN\\Backup Operators",
        "S-1-5-32-555" => "BUILTIN\\Remote Desktop Users",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" => {
            "NT SERVICE\\TrustedInstaller"
        }
        "S-1-15-2-1" => "APPLICATION PACKAGE AUTHORITY\\ALL APPLICATION PACKAGES",
        "S-1-15-2-2" => "APPLICATION PACKAGE AUTHORITY\\ALL RESTRICTED APPLICATION PACKAGES",
        "S-1-16-4096" => "Mandatory Label\\Low Mandatory Level",
        "S-1-16-8192" => "Mandatory Label\\Medium Mandatory Level",
        "S-1-16-12288" => "Mandatory Label\\High Mandatory Level",
        "S-1-16-16384" => "Mandatory Label\\System Mandatory Level",
        _ => return None,
    })
}

/// The change journal's settings (`$Extend\$UsnJrnl:$Max`).
pub struct UsnJournalSettings;

const SETTINGS_FIELDS: [&str; 7] = [
    "source",
    "maximum_size",
    "allocation_delta",
    "journal_id",
    "journal_created",
    "lowest_valid_usn",
    "note",
];

impl Parser for UsnJournalSettings {
    fn artifact_id(&self) -> &'static str {
        "usn_journal_settings"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SETTINGS_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let bytes = read_all(source)?;
            let word = |at: usize| -> Option<u64> {
                Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
            };
            let id = word(16);
            let note = match bytes.len() {
                32 => Value::Null,
                n if n < 32 => json!(format!(
                    "the settings are {n} bytes, not the 32 expected: what is missing is left \
                     empty"
                )),
                n => json!(format!(
                    "the settings are {n} bytes, not the 32 expected: only the first 32 are read"
                )),
            };
            entries.push(json!({
                "source": source.original_path,
                "maximum_size": word(0),
                "allocation_delta": word(8),
                "journal_id": id.map(|id| format!("0x{id:016x}")),
                "journal_created": id.filter(|id| *id > 0).map(filetime_ms),
                "lowest_valid_usn": word(24).map(|usn| usn as i64),
                "note": note,
            }));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid_bytes(authority: u8, parts: &[u32]) -> Vec<u8> {
        let mut out = vec![1, parts.len() as u8, 0, 0, 0, 0, 0, authority];
        for part in parts {
            out.extend(part.to_le_bytes());
        }
        out
    }

    fn ace(kind: u8, flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let length = 8 + sid.len();
        let mut out = vec![kind, flags];
        out.extend((length as u16).to_le_bytes());
        out.extend(mask.to_le_bytes());
        out.extend(sid);
        out
    }

    fn list(aces: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = aces.concat();
        let mut out = vec![2, 0];
        out.extend(((8 + body.len()) as u16).to_le_bytes());
        out.extend((aces.len() as u16).to_le_bytes());
        out.extend([0, 0]);
        out.extend(body);
        out
    }

    /// A self-relative descriptor: owner SYSTEM, group Administrators, a
    /// protected DACL of two entries and a SACL with an integrity level.
    fn descriptor() -> Vec<u8> {
        let system = sid_bytes(5, &[18]);
        let admins = sid_bytes(5, &[32, 544]);
        let user = sid_bytes(5, &[21, 1111, 2222, 3333, 1001]);
        let dacl = list(&[
            ace(0, 0x03, 0x001F_01FF, &system),
            ace(0, 0x13, 0x0013_01BF, &user),
        ]);
        let sacl = list(&[ace(0x11, 0, 0x1, &sid_bytes(16, &[4096]))]);
        let control: u16 = 0x8000 | DACL_PRESENT | SACL_PRESENT | 0x1000 | 0x0400;
        let owner = 20;
        let group = owner + system.len();
        let sacl_at = group + admins.len();
        let dacl_at = sacl_at + sacl.len();
        let mut out = vec![1, 0];
        out.extend(control.to_le_bytes());
        for at in [owner, group, sacl_at, dacl_at] {
            out.extend((at as u32).to_le_bytes());
        }
        out.extend(system);
        out.extend(admins);
        out.extend(sacl);
        out.extend(dacl);
        out
    }

    fn entry(id: u32, place: usize, descriptor: &[u8]) -> Vec<u8> {
        let mut out = hash_of(descriptor).to_le_bytes().to_vec();
        out.extend(id.to_le_bytes());
        out.extend((place as u64).to_le_bytes());
        out.extend(((HEADER + descriptor.len()) as u32).to_le_bytes());
        out.extend(descriptor);
        while !out.len().is_multiple_of(16) {
            out.push(0);
        }
        out
    }

    /// A stream of one block and its copy, holding the entries given.
    fn stream(entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut block = Vec::new();
        for (id, descriptor) in entries {
            let place = block.len();
            block.extend(entry(*id, place, descriptor));
        }
        block.resize(BLOCK, 0);
        let mut out = block.clone();
        out.extend(block);
        out
    }

    #[test]
    fn a_descriptor_is_read_whole() {
        let bytes = stream(&[(0x100, descriptor()), (0x101, descriptor())]);
        let entries = descriptors(&bytes, r"C:\$Secure:$SDS");
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(first["security_id"], 0x100);
        assert_eq!(first["offset"], 0);
        assert_eq!(first["hash_matches"], true);
        assert_eq!(first["copy_matches"], true);
        assert_eq!(first["read_from_copy"], false);
        assert_eq!(first["owner_sid"], "S-1-5-18");
        assert_eq!(first["owner_name"], "NT AUTHORITY\\SYSTEM");
        assert_eq!(first["group_name"], "BUILTIN\\Administrators");
        assert_eq!(first["dacl_entries"], 2);
        assert_eq!(first["sacl_entries"], 1);
        assert_eq!(
            first["sddl"],
            "O:SYG:BAD:PAI(A;OICI;FA;;;SY)(A;OICIID;0x1301bf;;;S-1-5-21-1111-2222-3333-1001)\
             S:(ML;;NW;;;LW)"
        );
        assert_eq!(
            first["dacl"],
            "allow NT AUTHORITY\\SYSTEM (S-1-5-18): full control; applies to this folder, \
             subfolders and files\nallow S-1-5-21-1111-2222-3333-1001: modify; applies to this \
             folder, subfolders and files; inherited"
        );
        assert_eq!(first["sacl"], "integrity level Mandatory Label\\Low Mandatory Level (S-1-16-4096): no write up; applies to this object only");
        assert!(first["control"]
            .as_str()
            .unwrap()
            .contains("dacl_protected"));
        assert_eq!(first["note"], Value::Null);
        // The second starts on the next 16 bytes.
        assert_eq!(
            entries[1]["offset"],
            (HEADER + descriptor().len() + 15) & !15
        );
    }

    #[test]
    fn a_damaged_entry_is_read_from_its_copy_and_a_changed_one_is_told() {
        let mut bytes = stream(&[(0x100, descriptor()), (0x101, descriptor())]);
        // The first entry's header is overwritten; its copy is sound.
        bytes[4..8].copy_from_slice(&[0; 4]);
        // The second's descriptor is changed after its hash was taken.
        let second = (HEADER + descriptor().len() + 15) & !15;
        bytes[second + HEADER + 30] ^= 0xFF;
        let entries = descriptors(&bytes, "s");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["read_from_copy"], true);
        assert_eq!(entries[0]["copy_matches"], false);
        assert_eq!(entries[0]["security_id"], 0x100);
        assert_eq!(entries[1]["hash_matches"], false);
        assert_eq!(entries[1]["copy_matches"], false);
        let remarks = NtfsSecurity.remarks(&[SourceFile::from_bytes("s", Vec::new())], &entries);
        assert_eq!(remarks.len(), 2, "{remarks:?}");
    }

    #[test]
    fn later_blocks_are_read_and_their_copies_passed_over() {
        let mut bytes = stream(&[(0x100, descriptor())]);
        let mut later = entry(0x200, 2 * BLOCK, &descriptor());
        later.resize(BLOCK, 0);
        bytes.extend(later.clone());
        bytes.extend(later);
        let entries = descriptors(&bytes, "s");
        let ids: Vec<u64> = entries
            .iter()
            .map(|e| e["security_id"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, [0x100, 0x200]);
        assert_eq!(entries[1]["offset"], 2 * BLOCK);
        // A stream cut short of its last copy: the copy cannot be checked.
        let cut = &bytes[..3 * BLOCK - 100];
        let entries = descriptors(cut, "s");
        assert_eq!(entries[1]["copy_matches"], Value::Null);
    }

    #[test]
    fn a_null_dacl_and_an_absent_one_are_told_apart() {
        let mut d = descriptor();
        // DACL present with no list: everyone may do everything.
        d[16..20].copy_from_slice(&0u32.to_le_bytes());
        let entry = &descriptors(&stream(&[(0x100, d.clone())]), "s")[0];
        assert_eq!(entry["dacl"], "no access control");
        assert!(entry["sddl"]
            .as_str()
            .unwrap()
            .contains("D:PAINO_ACCESS_CONTROL"));
        // No DACL at all.
        let control = u16::from_le_bytes([d[2], d[3]]) & !DACL_PRESENT;
        d[2..4].copy_from_slice(&control.to_le_bytes());
        let entry = &descriptors(&stream(&[(0x100, d)]), "s")[0];
        assert_eq!(entry["dacl"], Value::Null);
        assert!(!entry["sddl"].as_str().unwrap().contains("D:"));
    }

    /// A descriptor with only the DACL given, owner and group left out.
    fn with_dacl(dacl: Vec<u8>) -> Vec<u8> {
        let mut d = vec![1, 0];
        d.extend((0x8000u16 | DACL_PRESENT).to_le_bytes());
        d.extend([0u32, 0, 0, 20].iter().flat_map(|v| v.to_le_bytes()));
        d.extend(dacl);
        d
    }

    fn with_data(mut ace: Vec<u8>, data: &[u8]) -> Vec<u8> {
        ace.extend(data);
        while !ace.len().is_multiple_of(4) {
            ace.push(0);
        }
        let length = ace.len() as u16;
        ace[2..4].copy_from_slice(&length.to_le_bytes());
        ace
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn token(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend((body.len() as u32).to_le_bytes());
        out.extend(body);
        out
    }

    #[test]
    fn a_condition_is_put_into_sddl() {
        let users = sid_bytes(5, &[32, 545]);
        // WIN://SYSAPPID Contains "App_x" : two operands, then the operator.
        let mut expression = b"artx".to_vec();
        expression.extend(token(0xF8, &wide("WIN://SYSAPPID")));
        expression.extend(token(0x10, &wide("App_x")));
        expression.push(0x86);
        let contains = with_data(ace(0x09, 0x13, 0x0012_00A9, &users), &expression);
        // !(WIN://ISMULTISESSIONSKU)
        let mut not = b"artx".to_vec();
        not.extend(token(0xF8, &wide("WIN://ISMULTISESSIONSKU")));
        not.push(0xA2);
        let negated = with_data(ace(0x09, 0x10, 0x001F_01FF, &users), &not);
        // (Exists WIN://PKG) && (@User.level >= 3) || Member_of {SID(BA)}
        let mut both = b"artx".to_vec();
        both.extend(token(0xF8, &wide("WIN://PKG")));
        both.push(0x87);
        both.extend(token(0xF9, &wide("level")));
        both.push(0x03);
        both.extend(3i64.to_le_bytes());
        both.extend([0x03, 0x02]);
        both.push(0x85);
        both.push(0xA0);
        both.extend(token(0x50, &token(0x51, &sid_bytes(5, &[32, 544]))));
        both.push(0x89);
        both.push(0xA1);
        let combined = with_data(ace(0x09, 0, 0x0012_00A9, &users), &both);
        // The critical flag.
        let critical = ace(0, 0x23, 0x001F_01FF, &users);
        let d = with_dacl(list(&[contains, negated, combined, critical]));
        let entry = &descriptors(&stream(&[(0x100, d)]), "s")[0];
        assert_eq!(entry["note"], Value::Null);
        assert_eq!(
            entry["sddl"],
            "D:(XA;OICIID;0x1200a9;;;BU;(WIN://SYSAPPID Contains \"App_x\"))\
             (XA;ID;FA;;;BU;(!(WIN://ISMULTISESSIONSKU)))\
             (XA;;0x1200a9;;;BU;(((Exists WIN://PKG) && (@User.level >= 3)) || \
             (Member_of {SID(BA)})))\
             (A;OICICR;FA;;;BU)"
        );
        let dacl = entry["dacl"].as_str().unwrap();
        assert!(
            dacl.contains("only where (WIN://SYSAPPID Contains \"App_x\")"),
            "{dacl}"
        );
        assert!(dacl.contains("critical"), "{dacl}");
    }

    #[test]
    fn a_resource_attribute_is_put_into_sddl() {
        // "Secrecy", 64-bit unsigned, flags 0, one value: 3.
        let mut data = Vec::new();
        data.extend(24u32.to_le_bytes()); // name at 24
        data.extend(0x02u16.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(1u32.to_le_bytes());
        data.extend(40u32.to_le_bytes()); // the value at 40
        data.extend(0u32.to_le_bytes()); // to 24
        let name = wide("Secrecy\0");
        data.extend(&name);
        data.resize(40, 0);
        data.extend(3u64.to_le_bytes());
        let everyone = sid_bytes(1, &[0]);
        let attribute = with_data(ace(0x12, 0, 0, &everyone), &data);
        let mut d = vec![1, 0];
        d.extend((0x8000u16 | SACL_PRESENT).to_le_bytes());
        d.extend([0u32, 0, 20, 0].iter().flat_map(|v| v.to_le_bytes()));
        d.extend(list(&[attribute]));
        let entry = &descriptors(&stream(&[(0x100, d)]), "s")[0];
        assert_eq!(entry["note"], Value::Null);
        assert_eq!(entry["sddl"], "S:(RA;;;;;WD;(\"Secrecy\",TU,0x0,3))");
    }

    #[test]
    fn a_condition_that_cannot_be_read_is_noted_and_not_put_into_sddl() {
        let everyone = sid_bytes(1, &[0]);
        let broken = with_data(ace(0x09, 0, 0x001F_01FF, &everyone), b"artx\x86\0\0\0");
        let d = with_dacl(list(&[broken]));
        let entry = &descriptors(&stream(&[(0x100, d)]), "s")[0];
        assert_eq!(entry["sddl"], Value::Null);
        assert!(entry["note"]
            .as_str()
            .unwrap()
            .contains("missing an operand"));
        assert_eq!(entry["dacl_entries"], 1);
        assert_eq!(entry["owner_sid"], Value::Null);
    }

    #[test]
    fn masks_are_named_where_windows_names_them() {
        assert_eq!(mask_sddl(0x001F_01FF, 0), "FA");
        assert_eq!(mask_sddl(0xA000_0000, 0), "GRGX");
        assert_eq!(mask_sddl(0x0012_00A9, 0), "0x1200a9");
        assert_eq!(mask_sddl(0x0003_0000, 0), "RCSD");
        assert_eq!(mask_sddl(0x3, 0x11), "NWNR");
        assert_eq!(mask_words(0x0012_00A9, 0), "read and execute");
        assert_eq!(mask_words(0x0000_0001, 0), "special (0x1)");
    }

    #[test]
    fn the_hash_is_the_one_ntfs_keeps() {
        assert_eq!(hash_of(&[]), 0);
        assert_eq!(hash_of(&1u32.to_le_bytes()), 1);
        // (1 rotated left 3) + 2.
        assert_eq!(hash_of(&[1, 0, 0, 0, 2, 0, 0, 0]), 10);
        assert_eq!(
            hash_of(&[0, 0, 0, 0x80, 0, 0, 0, 0]),
            0x0000_0004,
            "the top bit comes round"
        );
    }

    #[test]
    fn the_journal_settings_are_read() {
        let mut bytes = Vec::new();
        bytes.extend(0x0200_0000u64.to_le_bytes());
        bytes.extend(0x0080_0000u64.to_le_bytes());
        // 2024-03-01 12:00:00 UTC.
        bytes.extend(133_537_680_000_000_000u64.to_le_bytes());
        bytes.extend(0x1234_0000u64.to_le_bytes());
        let parsed = UsnJournalSettings
            .parse(&[SourceFile::from_bytes(
                r"C:\$Extend\$UsnJrnl:$Max",
                bytes.clone(),
            )])
            .unwrap();
        let entry = &parsed[0];
        assert_eq!(entry["maximum_size"], 0x0200_0000);
        assert_eq!(entry["allocation_delta"], 0x0080_0000);
        assert_eq!(entry["journal_id"], "0x01da6bcffc87a000");
        assert_eq!(entry["journal_created"], 1_709_294_400_000i64);
        assert_eq!(entry["lowest_valid_usn"], 0x1234_0000);
        assert_eq!(entry["note"], Value::Null);
        let short = UsnJournalSettings
            .parse(&[SourceFile::from_bytes("m", bytes[..20].to_vec())])
            .unwrap();
        assert_eq!(short[0]["journal_id"], Value::Null);
        assert_eq!(short[0]["lowest_valid_usn"], Value::Null);
        assert!(short[0]["note"].as_str().unwrap().contains("20 bytes"));
    }
}
