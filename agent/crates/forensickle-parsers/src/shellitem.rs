//! Shell items: how Windows Explorer writes down a place.
//!
//! Explorer does not remember a folder or file as a path. It remembers the
//! steps to it: the desktop's own item for "This PC", then the item for a
//! drive, then one for each folder on the way down. Each step is a small
//! binary record, a shell item, and a run of them (an ID list) is a place.
//! Shortcuts, jump lists, the record of which folders a user opened and
//! the lists of files they opened and saved all store places this way.
//!
//! The steps are worth more than the path they add up to. The item for a
//! folder or file is a copy of what the file system said about it when the
//! step was recorded: its size, its three times, and on NTFS the number of
//! its record in the file table. So a list of shell items can show that a
//! file existed, where, and with what times, long after it is gone.
//!
//! What is read here: the items for the desktop's own folders (by their
//! identifier), drives, folders and files (with the long name, the times
//! and the file table record from the extension block Windows adds),
//! network places, control panel entries and web addresses. Any other kind
//! is reported by its type number with its bytes, so nothing is passed over
//! in silence.
//!
//! Times in a folder or file item are stored to two seconds, as FAT does,
//! and in UTC.

use crate::mft::guid;

/// One step of a place.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Item {
    /// The item's type byte.
    pub(crate) type_byte: u8,
    /// What kind of step it is: `root`, `drive`, `folder`, `file`,
    /// `network`, `control_panel`, `uri`, `zip_content` (a folder or file
    /// inside a zip file opened as a folder), `item` or `unknown`.
    pub(crate) kind: &'static str,
    /// The name to show: the long name where the item has one.
    pub(crate) name: String,
    /// The name as the item first gives it, which for a long or non-ASCII
    /// name is the 8.3 form.
    pub(crate) short_name: Option<String>,
    /// For a root or control panel item, the identifier it stands for.
    pub(crate) identifier: Option<String>,
    pub(crate) size: Option<u32>,
    pub(crate) attributes: Option<u16>,
    pub(crate) modified: Option<i64>,
    pub(crate) created: Option<i64>,
    pub(crate) accessed: Option<i64>,
    /// The file table record of the folder or file, and how many times
    /// that record had been used.
    pub(crate) mft_entry: Option<u64>,
    pub(crate) mft_sequence: Option<u16>,
    /// The whole path, where the item gives one for itself: an item in a
    /// library is written with where the thing really is.
    pub(crate) resolved: Option<String>,
    /// How many bytes the item is.
    pub(crate) length: usize,
}

/// The desktop's own folders, by the identifier a root item carries.
const ROOTS: [(&str, &str); 39] = [
    ("20d04fe0-3aea-1069-a2d8-08002b30309d", "This PC"),
    ("450d8fba-ad25-11d0-98a8-0800361b1103", "Documents"),
    ("208d2c60-3aea-1069-a2d7-08002b30309d", "Network"),
    ("f02c1a0d-be21-4350-88b0-7367fc96ef3c", "Network"),
    ("645ff040-5081-101b-9f08-00aa002f954e", "Recycle Bin"),
    ("21ec2020-3aea-1069-a2dd-08002b30309d", "Control Panel"),
    ("26ee0668-a00a-44d7-9371-beb064c98683", "Control Panel"),
    ("59031a47-3f72-44a7-89c5-5595fe6b30ee", "User Folder"),
    ("031e4825-7b94-4dc3-b131-e946b44c8dd5", "Libraries"),
    ("679f85cb-0220-4080-b29b-5540cc05aab6", "Quick access"),
    ("f874310e-b6b7-47dc-bc84-b9e6b38f5903", "Home"),
    ("e88865ea-0e1c-4e20-9aa6-edcd0212c87c", "Gallery"),
    ("018d5c66-4533-4307-9b53-224de2ed1fe6", "OneDrive"),
    ("b4bfcc3a-db2c-424c-b029-7fe99a87c641", "Desktop"),
    ("088e3905-0323-4b02-9826-5d99428e115f", "Downloads"),
    ("d3162b92-9365-467a-956b-92703aca08af", "Documents"),
    ("a8cdff1c-4878-43be-b5fd-f8091c1c60d0", "Documents"),
    ("24ad3ad4-a569-4530-98e1-ab02f9417aa8", "Pictures"),
    ("3add1653-eb32-4cb0-bbd7-dfa0abb5acca", "Pictures"),
    ("3dfdf296-dbec-4fb4-81d1-6a3438bcf4de", "Music"),
    ("1cf1260c-4dd0-4ebb-811f-33c572699fde", "Music"),
    ("f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a", "Videos"),
    ("a0953c92-50dc-43bf-be83-3742fed03c9c", "Videos"),
    ("0db7e03f-fc29-4dc6-9020-ff41b59e513a", "3D Objects"),
    ("4234d49b-0245-4df3-b780-3893943456e1", "Applications"),
    ("871c5380-42a0-1069-a2ea-08002b30309d", "Internet Explorer"),
    // Folders as Windows XP named them.
    ("4336a54d-038b-4685-ab02-99bb52d3fb8b", "Music"),
    ("3d644c9b-1fb8-4f30-9b45-f670235f79c0", "Pictures"),
    // The same folders by the identifier a known-folder item carries.
    ("4bd8d571-6d19-48d3-be97-422220080e43", "Music"),
    ("33e28130-4e1e-4676-835a-98395c3bc3bb", "Pictures"),
    ("fdd39ad0-238f-46af-adb4-6c85480369c7", "Documents"),
    ("18989b1d-99b5-455b-841c-ab7c74e4ddfc", "Videos"),
    ("374de290-123f-4565-9164-39c4925e467b", "Downloads"),
    ("5e6c858f-0e22-4760-9afe-ea3317b67173", "User Folder"),
    ("1777f761-68ad-4d8a-87bd-30b759fa33dd", "Favorites"),
    // The libraries Windows 7 added.
    ("7b0db17d-9cd2-4a93-9733-46cc89022e7c", "Documents"),
    ("2112ab0a-c86a-4ffe-a368-0de96e47012e", "Music"),
    ("a990ae9f-a03b-4e80-94bc-9912d7504104", "Pictures"),
    ("491e922f-5643-4af4-a7eb-4e7a138d8174", "Videos"),
];

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// A date and time as FAT packs them into two 16-bit numbers, as UTC epoch
/// milliseconds. `None` for no date, or one that is not a date.
pub(crate) fn fat_time(data: &[u8], at: usize) -> Option<i64> {
    let (date, time) = (u16_at(data, at)? as i64, u16_at(data, at + 2)? as i64);
    let (year, month, day) = (1980 + (date >> 9), (date >> 5) & 0xF, date & 0x1F);
    let (hour, minute, second) = (time >> 11, (time >> 5) & 0x3F, (time & 0x1F) * 2);
    if date == 0 || !(1..=12).contains(&month) || day == 0 || hour > 23 || minute > 59 {
        return None;
    }
    // Days since 1970-01-01.
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let of_year = (153 * m + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000)
}

/// Text up to its terminator: one byte to a character, or two.
fn text(data: &[u8], wide: bool) -> (String, usize) {
    if wide {
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|unit| *unit != 0)
            .collect();
        let used = (units.len() + 1) * 2;
        (String::from_utf16_lossy(&units), used)
    } else {
        let bytes: Vec<u8> = data.iter().copied().take_while(|b| *b != 0).collect();
        let used = bytes.len() + 1;
        // The system's own code page; Latin-1 is the nearest that needs no
        // table, and the long name beside it is the one to go by.
        (bytes.iter().map(|&b| b as char).collect(), used)
    }
}

/// What the extension block Windows adds to a folder or file item holds:
/// the long name, two more times, and the file table record.
struct Extension {
    long_name: Option<String>,
    created: Option<i64>,
    accessed: Option<i64>,
    mft_entry: Option<u64>,
    mft_sequence: Option<u16>,
}

/// Finds the block by its signature, wherever in the item it lies.
fn extension(item: &[u8]) -> Option<Extension> {
    const SIGNATURE: [u8; 4] = [0x04, 0x00, 0xEF, 0xBE];
    let at = (4..item.len().saturating_sub(4)).find(|&at| item[at..at + 4] == SIGNATURE)? - 4;
    let block = &item[at..];
    let size = u16_at(block, 0)? as usize;
    let version = u16_at(block, 2)?;
    let block = block.get(..size.max(20).min(block.len()))?;
    // Where the long name starts depends on which Windows wrote the block.
    let (reference, name_at) = match version {
        9.. => (true, 46),
        8 => (true, 42),
        7 => (true, 38),
        _ => (false, 20),
    };
    let reference = reference
        .then(|| block.get(20..28))
        .flatten()
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .filter(|reference| *reference != 0);
    let long_name = block
        .get(name_at..)
        .map(|rest| text(rest, true).0)
        .filter(|name| !name.is_empty());
    Some(Extension {
        long_name,
        created: fat_time(block, 8),
        accessed: fat_time(block, 12),
        mft_entry: reference.map(|r| r & 0xFFFF_FFFF_FFFF),
        mft_sequence: reference.map(|r| (r >> 48) as u16),
    })
}

/// A folder or file item, from its type byte on: `body[0]` is the type.
fn file_entry(body: &[u8], whole: &[u8]) -> Option<Item> {
    let type_byte = *body.first()?;
    let wide = type_byte & 0x04 != 0;
    let (short, _) = text(body.get(12..)?, wide);
    let found = extension(whole);
    let long = found.as_ref().and_then(|e| e.long_name.clone());
    Some(Item {
        type_byte,
        kind: if type_byte & 0x01 != 0 {
            "folder"
        } else {
            "file"
        },
        name: long.unwrap_or_else(|| short.clone()),
        short_name: Some(short),
        size: u32_at(body, 2),
        attributes: u16_at(body, 10),
        modified: fat_time(body, 6),
        created: found.as_ref().and_then(|e| e.created),
        accessed: found.as_ref().and_then(|e| e.accessed),
        mft_entry: found.as_ref().and_then(|e| e.mft_entry),
        mft_sequence: found.as_ref().and_then(|e| e.mft_sequence),
        ..Item::default()
    })
}

/// The text of one property in an item that carries property stores: the
/// store is found by its identifier, the property by its number.
pub(crate) fn property_text(item: &[u8], store: &[u8; 16], number: u32) -> Option<String> {
    let found = (4..item.len().saturating_sub(16))
        .find(|&at| item[at..at + 16] == *store && item.get(at - 4..at) == Some(b"1SPS"))?;
    let mut at = found + 16;
    // Each value: its size, its number, a byte, its type, then the value.
    loop {
        let size = u32_at(item, at)? as usize;
        if size < 13 {
            return None;
        }
        let value = item.get(at..at + size)?;
        if u32_at(value, 4)? == number && u32_at(value, 9)? == 0x1F {
            let count = u32_at(value, 13)? as usize;
            let chars = value.get(17..17 + count * 2)?;
            return Some(text(chars, true).0).filter(|text| !text.is_empty());
        }
        at += size;
    }
}

/// System.ItemNameDisplay and System.ParsingPath, by the stores they are in.
const NAME_STORE: [u8; 16] = [
    0x30, 0xF1, 0x25, 0xB7, 0xEF, 0x47, 0x1A, 0x10, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC,
];
const PATH_STORE: [u8; 16] = [
    0x40, 0xE8, 0x3E, 0x1E, 0x2B, 0xBC, 0x6C, 0x47, 0x82, 0x37, 0x2A, 0xCD, 0x1A, 0x83, 0x9B, 0x22,
];

/// An item that describes something by its properties, as the items inside
/// a library do. It holds the steps to where the thing really is, and often
/// the path in so many words.
fn described(item: &[u8], nested: bool) -> Option<Item> {
    // A place reached over the web (a OneDrive folder opened by address):
    // its name is the first text in the item.
    if u32_at(item, 4) == Some(0xC001_B000) {
        let name = text(item.get(24..)?, true).0;
        return (!name.is_empty()).then(|| Item {
            kind: "uri",
            name,
            ..Item::default()
        });
    }
    // The steps start with the item for This PC or for the user's folder.
    let inner = (!nested)
        .then(|| {
            (4..item.len().saturating_sub(20))
                .filter(|&at| item[at..at + 3] == [0x14, 0x00, 0x1F])
                // The steps are at the first or second such place. An item
                // filled with them is not read from every one in turn.
                .take(64)
                .map(|at| parse_steps(&item[at..], true).0)
                .find(|steps| steps.len() > 1)
        })
        .flatten();
    let stated = property_text(item, &PATH_STORE, 8);
    let shown = property_text(item, &NAME_STORE, 10);
    if inner.is_none() && stated.is_none() && shown.is_none() {
        return None;
    }
    let last = inner.as_ref().and_then(|steps| steps.last().cloned());
    let mut read = last.clone().unwrap_or_default();
    // The name with its extension, where the steps give it; the name shown
    // leaves a known extension off.
    read.name = last.map(|step| step.name).or(shown).or_else(|| {
        stated
            .as_ref()
            .map(|path| path.rsplit('\\').next().unwrap_or("").to_string())
    })?;
    if read.kind.is_empty() {
        read.kind = "item";
    }
    // Only a path that starts at a drive or a server stands on its own.
    read.resolved = stated
        .or_else(|| inner.as_ref().map(|steps| path(steps)))
        .filter(|path| path.as_bytes().get(1) == Some(&b':') || path.starts_with(r"\\\\"));
    Some(read)
}

/// A folder or file inside a zip file that was opened as a folder. Such an
/// item has no type of its own (the byte where one would be varies); it is
/// known by the date written out as text in it, `MM/DD/YYYY  HH:MM:SS` or
/// `N/A`, and holds its name and the folder it is in within the zip.
fn zip_content(item: &[u8]) -> Option<Item> {
    let unit = |at: usize| u16_at(item, at);
    let is_date = |at: usize| {
        let digit =
            |offset: usize| unit(at + offset * 2).is_some_and(|c| (0x30..=0x39).contains(&c));
        (digit(0) && digit(1) && unit(at + 4) == Some(0x2F) && digit(3) && digit(4))
            || (unit(at) == Some(0x4E) && unit(at + 2) == Some(0x2F) && unit(at + 4) == Some(0x41))
    };
    // Windows XP wrote the date, and so the names, earlier in the item.
    let names_at = if is_date(0x24) {
        84
    } else if is_date(0x18) {
        60
    } else {
        return None;
    };
    let count = unit(names_at)? as usize;
    let name = text(item.get(names_at + 8..names_at + 8 + count * 2 + 2)?, true).0;
    (!name.is_empty()).then(|| Item {
        kind: "zip_content",
        name,
        ..Item::default()
    })
}

/// The groups Control Panel sorts its entries into.
fn control_panel_category(number: u8) -> String {
    match number {
        0x00 => "All Control Panel Items".to_string(),
        0x01 => "Appearance and Personalization".to_string(),
        0x02 => "Hardware and Sound".to_string(),
        0x03 => "Network and Internet".to_string(),
        0x04 => "Sounds, Speech and Audio Devices".to_string(),
        0x05 => "System and Security".to_string(),
        0x06 => "Clock, Language, and Region".to_string(),
        0x07 => "Ease of Access".to_string(),
        0x08 => "Programs".to_string(),
        0x09 => "User Accounts".to_string(),
        0x10 => "Security Center".to_string(),
        0x11 => "Mobile PC".to_string(),
        other => format!("(control panel category {other})"),
    }
}

/// One item, size included.
pub(crate) fn parse(item: &[u8]) -> Item {
    parse_one(item, false)
}

fn parse_one(item: &[u8], nested: bool) -> Item {
    let type_byte = item.get(2).copied().unwrap_or(0);
    let unknown = || Item {
        type_byte,
        kind: "unknown",
        name: format!("(shell item of type 0x{type_byte:02x})"),
        ..Item::default()
    };
    let named = |id: String, kind: &'static str| Item {
        type_byte,
        kind,
        name: ROOTS
            .iter()
            .find(|(known, _)| *known == id)
            .map_or_else(|| format!("{{{id}}}"), |(_, name)| name.to_string()),
        identifier: Some(id),
        ..Item::default()
    };
    // A folder kept inside another kind of item: a user's own folders are
    // written this way. The folder's item starts ten bytes in.
    let delegate = item.get(6..10) == Some(b"CFSF");
    // A folder Windows knows by an identifier of its own (Music, Documents).
    let known_folder = item.get(6..10) == Some(&[0xEE, 0xBB, 0xFE, 0x23]);
    let zipped = if delegate || known_folder {
        None
    } else {
        zip_content(item)
    };
    let read = if zipped.is_some() {
        zipped
    } else if delegate {
        item.get(12..).and_then(|body| file_entry(body, item))
    } else if known_folder {
        item.get(14..30).and_then(guid).map(|id| named(id, "root"))
    } else if type_byte == 0x00 && item.get(4..8) == Some(b"AugM") {
        // A file on a disc: an ordinary file item wrapped in another,
        // twenty bytes in.
        item.get(20..).and_then(|inner| {
            let size = u16_at(inner, 0)? as usize;
            let inner = inner.get(..size.min(inner.len()))?;
            file_entry(inner.get(2..)?, inner)
        })
    } else if type_byte == 0x00 {
        described(item, nested)
    } else if type_byte == 0x01 {
        item.get(8).map(|&category| Item {
            kind: "control_panel",
            name: control_panel_category(category),
            ..Item::default()
        })
    } else {
        match type_byte & 0x70 {
            // The desktop's own folders.
            // A drive written inside a desktop item: a drive plugged in
            // (a USB stick) is remembered this way, its letter 13 bytes in.
            0x10 if type_byte == 0x1F
                && item.get(12) == Some(&0x2F)
                && item.get(14) == Some(&b':') =>
            {
                item.get(13..).map(|rest| Item {
                    kind: "drive",
                    name: text(rest, false).0.trim_end_matches('\\').to_string(),
                    ..Item::default()
                })
            }
            // The results of a search, which carry what was searched for
            // as properties and have no identifier of their own.
            0x10 if type_byte == 0x1F && item.len() > 20 && item.get(3) == Some(&0) => Some(Item {
                kind: "search",
                name: "Search results".to_string(),
                ..Item::default()
            }),
            0x10 if type_byte == 0x1F => item.get(4..20).and_then(guid).map(|id| named(id, "root")),
            // A drive: its letter, as text.
            0x20 => item.get(3..).map(|rest| Item {
                type_byte,
                kind: "drive",
                name: text(rest, false).0.trim_end_matches('\\').to_string(),
                ..Item::default()
            }),
            0x30 => item.get(2..).and_then(|body| file_entry(body, item)),
            // A place on the network: a server or a share.
            0x40 => item.get(5..).map(|rest| Item {
                type_byte,
                kind: "network",
                name: text(rest, false).0,
                ..Item::default()
            }),
            // A web address.
            0x60 if type_byte == 0x61 => uri(item).map(|address| Item {
                type_byte,
                kind: "uri",
                name: address,
                ..Item::default()
            }),
            0x70 if type_byte == 0x71 => item.get(14..30).and_then(guid).map(|id| Item {
                type_byte,
                kind: "control_panel",
                name: format!("{{{id}}}"),
                identifier: Some(id),
                ..Item::default()
            }),
            _ => None,
        }
    };
    let mut item_read = read.unwrap_or_else(unknown);
    item_read.type_byte = type_byte;
    item_read.length = item.len();
    item_read
}

/// The address in a web address item: text after a small header, in one
/// byte or two to a character.
fn uri(item: &[u8]) -> Option<String> {
    let flags = *item.get(3)?;
    let wide = flags & 0x80 != 0;
    // With a header of its own, the address follows it; without, it starts
    // straight after the flags.
    let start = match u16_at(item, 4)? as usize {
        0 => 6,
        header => 6 + header,
    };
    // Two bytes of nothing can come before it.
    let rest = item.get(start..)?;
    let rest = rest.strip_prefix(&[0, 0]).unwrap_or(rest);
    let address = text(rest, wide).0;
    (!address.is_empty()).then_some(address)
}

/// A run of items: each begins with its own size, and a size of zero ends
/// the run. Returns the items and how many bytes they took, end marker
/// included.
pub(crate) fn parse_list(data: &[u8]) -> (Vec<Item>, usize) {
    parse_steps(data, false)
}

fn parse_steps(data: &[u8], nested: bool) -> (Vec<Item>, usize) {
    let mut items = Vec::new();
    let mut at = 0;
    while let Some(size) = u16_at(data, at) {
        let size = size as usize;
        if size == 0 {
            return (items, at + 2);
        }
        let Some(item) = data.get(at..at + size).filter(|_| size >= 3) else {
            break;
        };
        items.push(parse_one(item, nested));
        at += size;
    }
    (items, at)
}

/// The place a run of items adds up to, written as a path.
pub(crate) fn path(items: &[Item]) -> String {
    // An item that says where it really is starts the path over.
    if let Some(at) = items.iter().rposition(|item| item.resolved.is_some()) {
        let mut parts = vec![items[at].resolved.as_deref().unwrap_or("")];
        parts.extend(items[at + 1..].iter().map(|item| item.name.as_str()));
        return parts.join("\\");
    }
    let mut parts: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    // "This PC" before a drive adds nothing to a path.
    if parts.len() > 1 && items[0].kind == "root" && items[1].kind == "drive" {
        parts.remove(0);
    }
    parts.join("\\")
}

#[cfg(test)]
pub(crate) mod build {
    //! Shell items for tests, here and in the parsers that read them.

    fn sized(mut body: Vec<u8>) -> Vec<u8> {
        let size = (body.len() + 2) as u16;
        let mut item = size.to_le_bytes().to_vec();
        item.append(&mut body);
        item
    }

    /// 2024-03-01 10:20:30 UTC as FAT packs it.
    pub(crate) const FAT_MARCH: [u8; 4] = {
        let date: u16 = ((2024 - 1980) << 9) | (3 << 5) | 1;
        let time: u16 = (10 << 11) | (20 << 5) | 15;
        [date as u8, (date >> 8) as u8, time as u8, (time >> 8) as u8]
    };
    pub(crate) const FAT_MARCH_MS: i64 = 1_709_288_430_000;

    pub(crate) fn root(id: [u8; 16]) -> Vec<u8> {
        let mut body = vec![0x1F, 0x50];
        body.extend(id);
        sized(body)
    }

    /// "This PC".
    pub(crate) fn this_pc() -> Vec<u8> {
        root([
            0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30,
            0x30, 0x9D,
        ])
    }

    pub(crate) fn drive(letter: char) -> Vec<u8> {
        let mut body = vec![0x2F];
        body.extend(format!("{letter}:\\").bytes());
        body.resize(23, 0);
        sized(body)
    }

    /// A folder or file as Windows 10 writes one, with its long name, times
    /// and file table record.
    pub(crate) fn entry(folder: bool, short: &str, long: &str, size: u32, record: u64) -> Vec<u8> {
        let mut body = vec![if folder { 0x31 } else { 0x32 }, 0];
        body.extend(size.to_le_bytes());
        body.extend(FAT_MARCH);
        body.extend(if folder { 0x10u16 } else { 0x20 }.to_le_bytes());
        body.extend(short.bytes());
        body.push(0);
        if body.len() % 2 == 1 {
            body.push(0);
        }
        let block_at = body.len() + 2;
        let mut block = vec![0u8; 46];
        block[2..4].copy_from_slice(&9u16.to_le_bytes());
        block[4..8].copy_from_slice(&[0x04, 0x00, 0xEF, 0xBE]);
        block[8..12].copy_from_slice(&FAT_MARCH);
        block[12..16].copy_from_slice(&FAT_MARCH);
        block[16..18].copy_from_slice(&0x2Eu16.to_le_bytes());
        block[20..28].copy_from_slice(&record.to_le_bytes());
        block.extend(long.encode_utf16().flat_map(u16::to_le_bytes));
        block.extend([0, 0]);
        block.extend((block_at as u16).to_le_bytes());
        let size = block.len() as u16;
        block[0..2].copy_from_slice(&size.to_le_bytes());
        body.extend(block);
        sized(body)
    }

    /// Items one after another, with the marker that ends a run.
    pub(crate) fn list(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out: Vec<u8> = items.iter().flatten().copied().collect();
        out.extend([0, 0]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    #[test]
    fn a_place_is_read_step_by_step() {
        let record = 0x0007_0000_0001_E240u64;
        let place = list(&[
            this_pc(),
            drive('C'),
            entry(true, "PROJEC~1", "Project Files", 0, 99 | 2 << 48),
            entry(
                false,
                "BUDGET~1.XLS",
                "Budget 2024 final.xlsx",
                20_480,
                record,
            ),
        ]);
        let (items, used) = parse_list(&place);
        assert_eq!(used, place.len());
        let kinds: Vec<_> = items.iter().map(|item| item.kind).collect();
        assert_eq!(kinds, ["root", "drive", "folder", "file"]);
        assert_eq!(items[0].name, "This PC");
        assert_eq!(
            items[0].identifier.as_deref(),
            Some("20d04fe0-3aea-1069-a2d8-08002b30309d")
        );
        assert_eq!(items[1].name, "C:");
        let file = &items[3];
        assert_eq!(file.name, "Budget 2024 final.xlsx");
        assert_eq!(file.short_name.as_deref(), Some("BUDGET~1.XLS"));
        assert_eq!(file.size, Some(20_480));
        assert_eq!(file.modified, Some(FAT_MARCH_MS));
        assert_eq!(file.created, Some(FAT_MARCH_MS));
        assert_eq!(file.accessed, Some(FAT_MARCH_MS));
        assert_eq!(file.mft_entry, Some(123_456));
        assert_eq!(file.mft_sequence, Some(7));
        assert_eq!(items[2].mft_entry, Some(99));
        assert_eq!(path(&items), r"C:\Project Files\Budget 2024 final.xlsx");
    }

    #[test]
    fn other_kinds_are_named_and_unknown_ones_are_not_dropped() {
        // A share on the network.
        let mut share = vec![0, 0, 0xC3, 0x01, 0x81];
        share.extend(br"\\fileserver\finance".iter());
        share.push(0);
        let size = share.len() as u16;
        share[..2].copy_from_slice(&size.to_le_bytes());
        let read = parse(&share);
        assert_eq!(
            (read.kind, read.name.as_str()),
            ("network", r"\\fileserver\finance")
        );

        // A root folder with no name known for it is given by identifier.
        let odd = parse(&root([0x11; 16]));
        assert_eq!(odd.name, "{11111111-1111-1111-1111-111111111111}");

        // A web address, and a folder known by an identifier of its own.
        let mut web = vec![0, 0, 0x61, 0x80, 0, 0, 0, 0];
        web.extend(
            "http://example.com/x"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        web.extend([0, 0]);
        let size = web.len() as u16;
        web[..2].copy_from_slice(&size.to_le_bytes());
        let read = parse(&web);
        assert_eq!(
            (read.kind, read.name.as_str()),
            ("uri", "http://example.com/x")
        );
        let mut music = vec![
            0x20, 0, 0, 0, 0x1A, 0, 0xEE, 0xBB, 0xFE, 0x23, 0, 0, 0x10, 0,
        ];
        music.extend([
            0x71, 0xD5, 0xD8, 0x4B, 0x19, 0x6D, 0xD3, 0x48, 0xBE, 0x97, 0x42, 0x22, 0x20, 0x08,
            0x0E, 0x43,
        ]);
        music.extend([0, 0]);
        let read = parse(&music);
        assert_eq!((read.kind, read.name.as_str()), ("root", "Music"));

        // An item in a library holds the steps to where the thing really
        // is, and they are what its path is read from.
        let mut inside = vec![0u8; 40];
        inside[2] = 0x00;
        inside.extend(list(&[
            this_pc(),
            drive('C'),
            entry(false, "NOTES.TXT", "notes.txt", 12, 77),
        ]));
        let size = inside.len() as u16;
        inside[..2].copy_from_slice(&size.to_le_bytes());
        let read = parse(&inside);
        assert_eq!(read.name, "notes.txt");
        assert_eq!(read.resolved.as_deref(), Some(r"C:\notes.txt"));
        assert_eq!(read.mft_entry, Some(77));
        let library = [parse(&music), read];
        assert_eq!(path(&library), r"C:\notes.txt");

        // Something inside a zip file opened as a folder, whatever byte
        // lies where a type would.
        for type_byte in [0x3Au8, 0x8F, 0xF6] {
            let mut zipped = vec![0u8; 84];
            zipped[2] = type_byte;
            let date: Vec<u8> = "03/01/2024  10:20:30"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            zipped[0x24..0x24 + date.len()].copy_from_slice(&date);
            zipped.extend(6u16.to_le_bytes());
            zipped.extend([0, 0]);
            zipped.extend(4u16.to_le_bytes());
            zipped.extend([0, 0]);
            zipped.extend("assets\0".encode_utf16().flat_map(u16::to_le_bytes));
            zipped.extend("site\0".encode_utf16().flat_map(u16::to_le_bytes));
            let size = zipped.len() as u16;
            zipped[..2].copy_from_slice(&size.to_le_bytes());
            let read = parse(&zipped);
            assert_eq!((read.kind, read.name.as_str()), ("zip_content", "assets"));
            assert_eq!(read.mft_entry, None);
        }
        let mut online = vec![0u8, 0, 0, 0, 0x00, 0xB0, 0x01, 0xC0];
        online.extend([0u8; 16]);
        online.extend(
            "https://d.docs.live.net\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        let size = online.len() as u16;
        online[..2].copy_from_slice(&size.to_le_bytes());
        let read = parse(&online);
        assert_eq!(
            (read.kind, read.name.as_str()),
            ("uri", "https://d.docs.live.net")
        );
        let category = [12u8, 0, 0x01, 0, 0, 0, 0, 0, 0x05, 0, 0, 0];
        assert_eq!(parse(&category).name, "System and Security");

        // A kind not read here keeps its place in the path.
        let strange = [6u8, 0, 0x99, 1, 2, 3];
        let read = parse(&strange);
        assert_eq!(read.kind, "unknown");
        assert_eq!(read.name, "(shell item of type 0x99)");
        assert_eq!(read.length, 6);

        // A folder with no extension block has its first name only.
        let mut plain = vec![0, 0, 0x31, 0, 0, 0, 0, 0];
        plain.extend(FAT_MARCH);
        plain.extend([0x10, 0]);
        plain.extend(b"TEMP\0");
        let size = plain.len() as u16;
        plain[..2].copy_from_slice(&size.to_le_bytes());
        let read = parse(&plain);
        assert_eq!((read.kind, read.name.as_str()), ("folder", "TEMP"));
        assert_eq!(read.created, None);
        assert_eq!(read.mft_entry, None);
    }

    #[test]
    fn a_plugged_in_drive_a_file_on_a_disc_and_a_search_are_read() {
        // A drive inside a desktop item.
        let mut usb = vec![
            0x55, 0x00, 0x1F, 0x00, 0x2F, 0x00, 0x10, 0xB7, 0xA6, 0xF5, 0x19, 0x00,
        ];
        usb.extend(b"\x2FG:\\");
        usb.resize(0x55, 0);
        let found = parse(&usb);
        assert_eq!((found.kind, found.name.as_str()), ("drive", "G:"));

        // A file on a disc: a file item wrapped in another.
        let inner = build::entry(false, "NOC.PDF", "NOC.pdf", 77, 0x2DE);
        let mut disc = vec![0, 0, 0x00, 0x00];
        disc.extend(b"AugM");
        disc.extend([4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0]);
        disc.extend(&inner);
        let size = disc.len() as u16;
        disc[0..2].copy_from_slice(&size.to_le_bytes());
        let found = parse(&disc);
        assert_eq!((found.kind, found.name.as_str()), ("file", "NOC.pdf"));
        assert_eq!(found.mft_entry, Some(0x2DE));
        assert_eq!(found.size, Some(77));

        // The results of a search have no identifier to name them by.
        let mut search = vec![0x40, 0x00, 0x1F, 0x00, 0x4D, 0x02, 0xD5, 0xDF];
        search.resize(0x40, 7);
        let found = parse(&search);
        assert_eq!(
            (found.kind, found.name.as_str()),
            ("search", "Search results")
        );
        // The desktop's own folders are still named.
        assert_eq!(parse(&build::this_pc()).name, "This PC");
    }

    #[test]
    fn times_are_read_as_fat_packs_them_and_damage_never_panics() {
        assert_eq!(fat_time(&FAT_MARCH, 0), Some(FAT_MARCH_MS));
        assert_eq!(fat_time(&[0, 0, 0, 0], 0), None, "no date");
        assert_eq!(fat_time(&[0xFF, 0xFF, 0xFF, 0xFF], 0), None, "month 15");
        let place = list(&[this_pc(), drive('C'), entry(true, "A", "Alpha", 0, 5)]);
        for cut in 0..place.len() {
            let _ = parse_list(&place[..cut]);
        }
        for at in 0..place.len() {
            let mut damaged = place.clone();
            damaged[at] ^= 0xFF;
            let _ = parse_list(&damaged);
        }
        // A run that never ends stops where the bytes do.
        let (items, used) = parse_list(&drive('D'));
        assert_eq!((items.len(), used), (1, drive('D').len()));
    }
}
