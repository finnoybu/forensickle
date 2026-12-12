//! Shortcuts: the `.lnk` files Windows writes to point at something.
//!
//! Windows makes a shortcut in a user's Recent folder each time they open a
//! file from Explorer or a file dialog, and programs put them on the
//! desktop and the Start menu. A shortcut is far more than a path. It
//! carries a copy of what the file system said about the target when the
//! shortcut was last written (size, three times, attributes), the serial
//! number and label of the volume it was on, the share it was reached
//! through, the steps Explorer took to it (with the file table record of
//! each step), and the name and network card address of the machine the
//! target was on. So a shortcut can show that a file existed, on which
//! drive of which machine, long after the file and the drive are gone.
//!
//! The same record is what a jump list keeps for each of its entries, so
//! the reading of it is here and shared.
//!
//! Entry fields of `lnk_files`:
//!   path, name          the shortcut file, and its file name
//!   username, user_sid  the profile it was found in, if it was in one
//!   file_created, file_modified, file_accessed, file_changed, file_size
//!                       the shortcut file's own times and size. Its
//!                       creation time is when the target was first opened
//!                       this way, its modified time the last
//! and for the shortcut's contents, the fields of `LINK_FIELDS`:
//!   target_path         where the shortcut points, as a path: the local
//!                       path, or the share's, or what the steps add up to
//!   target_created, target_modified, target_accessed, target_size,
//!   target_attributes   what the file system said of the target when the
//!                       shortcut was last written. The size is the low 32
//!                       bits of it
//!   flags               which parts the shortcut has and how it behaves,
//!                       as Windows names them
//!   show_window         normal, maximized or minimized
//!   hotkey              the key combination that opens it, if one is set
//!   icon_index          which icon in the icon file
//!   description, relative_path, working_directory, arguments,
//!   icon_location       the shortcut's texts
//!   local_path          the target's path on the machine it was on
//!   common_path         the rest of the path below a share or a mapped
//!                       drive's root
//!   network_share, network_device, network_provider
//!                       the share (`\\server\share`), the drive letter it
//!                       was mapped to, and the kind of network
//!   drive_type          fixed, removable, network and so on
//!   volume_serial       the volume's serial number, as `XXXX-XXXX`
//!   volume_label        the volume's label
//!   id_list_path        the steps Explorer took to the target, as a path
//!   target_mft_entry, target_mft_sequence
//!                       the target's record in the file table
//!   environment_path    the target written with environment variables
//!   icon_environment_path  the icon file written the same way
//!   installer_id        for a shortcut Windows Installer manages, what
//!                       identifies the product and feature
//!   known_folder, special_folder
//!                       the Windows folder the target is in, by the
//!                       identifier or number Windows has for it
//!   machine_id          the NetBIOS name of the machine the target was on
//!   volume_droid, file_droid, volume_droid_birth, file_droid_birth
//!                       the identifiers link tracking gives the volume and
//!                       the file, now and when first tracked
//!   mac_address         the network card address in the file's identifier
//!   tracker_created     the time in the file's identifier: when it was
//!                       given one
//!   app_user_model_id   the application the shortcut belongs to, as the
//!                       taskbar groups windows
//!   properties          every property the shortcut stores, as
//!                       `{set}/number=value` separated by "; "
//!   extra_blocks        the kinds of extra data present
//!   error               why the shortcut could not be read, if it could
//!                       not; what was read before that is kept
//! and `on_disk_*`: the file at `target_path` now, see `ON_DISK_FIELDS`.
//!
//! Texts stored a byte to a character are read as Windows' Western code
//! page (1252); where the shortcut also stores the text two bytes to a
//! character, that is used.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::hive::filetime_ms;
use crate::mft::{flag_names, guid};
use crate::psreadline::username_from_path;
use crate::shellitem;
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

/// What a shortcut holds.
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct Link {
    pub(crate) target_path: Option<String>,
    pub(crate) target_created: Option<i64>,
    pub(crate) target_modified: Option<i64>,
    pub(crate) target_accessed: Option<i64>,
    pub(crate) target_size: Option<u32>,
    pub(crate) target_attributes: Option<String>,
    pub(crate) flags: Option<String>,
    pub(crate) show_window: Option<String>,
    pub(crate) hotkey: Option<String>,
    pub(crate) icon_index: Option<i32>,
    pub(crate) description: Option<String>,
    pub(crate) relative_path: Option<String>,
    pub(crate) working_directory: Option<String>,
    pub(crate) arguments: Option<String>,
    pub(crate) icon_location: Option<String>,
    pub(crate) local_path: Option<String>,
    pub(crate) common_path: Option<String>,
    pub(crate) network_share: Option<String>,
    pub(crate) network_device: Option<String>,
    pub(crate) network_provider: Option<String>,
    pub(crate) drive_type: Option<String>,
    pub(crate) volume_serial: Option<String>,
    pub(crate) volume_label: Option<String>,
    pub(crate) id_list_path: Option<String>,
    pub(crate) target_mft_entry: Option<u64>,
    pub(crate) target_mft_sequence: Option<u16>,
    pub(crate) environment_path: Option<String>,
    pub(crate) icon_environment_path: Option<String>,
    pub(crate) installer_id: Option<String>,
    pub(crate) known_folder: Option<String>,
    pub(crate) special_folder: Option<u32>,
    pub(crate) machine_id: Option<String>,
    pub(crate) volume_droid: Option<String>,
    pub(crate) file_droid: Option<String>,
    pub(crate) volume_droid_birth: Option<String>,
    pub(crate) file_droid_birth: Option<String>,
    pub(crate) mac_address: Option<String>,
    pub(crate) tracker_created: Option<i64>,
    pub(crate) app_user_model_id: Option<String>,
    pub(crate) properties: Option<String>,
    pub(crate) extra_blocks: Option<String>,
    pub(crate) error: Option<String>,
    /// How many bytes the shortcut takes, where it could be read through.
    pub(crate) length: usize,
}

/// The fields a shortcut's contents go in, wherever a shortcut is reported.
pub(crate) const LINK_FIELDS: [&str; 42] = [
    "target_path",
    "target_created",
    "target_modified",
    "target_accessed",
    "target_size",
    "target_attributes",
    "flags",
    "show_window",
    "hotkey",
    "icon_index",
    "description",
    "relative_path",
    "working_directory",
    "arguments",
    "icon_location",
    "local_path",
    "common_path",
    "network_share",
    "network_device",
    "network_provider",
    "drive_type",
    "volume_serial",
    "volume_label",
    "id_list_path",
    "target_mft_entry",
    "target_mft_sequence",
    "environment_path",
    "icon_environment_path",
    "installer_id",
    "known_folder",
    "special_folder",
    "machine_id",
    "volume_droid",
    "file_droid",
    "volume_droid_birth",
    "file_droid_birth",
    "mac_address",
    "tracker_created",
    "app_user_model_id",
    "properties",
    "extra_blocks",
    "error",
];

impl Link {
    /// Puts the shortcut's contents in an entry under `LINK_FIELDS`.
    pub(crate) fn insert(&self, entry: &mut Map<String, Value>) {
        let mut put = |name: &str, value: Value| {
            entry.insert(name.to_string(), value);
        };
        put("target_path", json!(self.target_path));
        put("target_created", json!(self.target_created));
        put("target_modified", json!(self.target_modified));
        put("target_accessed", json!(self.target_accessed));
        put("target_size", json!(self.target_size));
        put("target_attributes", json!(self.target_attributes));
        put("flags", json!(self.flags));
        put("show_window", json!(self.show_window));
        put("hotkey", json!(self.hotkey));
        put("icon_index", json!(self.icon_index));
        put("description", json!(self.description));
        put("relative_path", json!(self.relative_path));
        put("working_directory", json!(self.working_directory));
        put("arguments", json!(self.arguments));
        put("icon_location", json!(self.icon_location));
        put("local_path", json!(self.local_path));
        put("common_path", json!(self.common_path));
        put("network_share", json!(self.network_share));
        put("network_device", json!(self.network_device));
        put("network_provider", json!(self.network_provider));
        put("drive_type", json!(self.drive_type));
        put("volume_serial", json!(self.volume_serial));
        put("volume_label", json!(self.volume_label));
        put("id_list_path", json!(self.id_list_path));
        put("target_mft_entry", json!(self.target_mft_entry));
        put("target_mft_sequence", json!(self.target_mft_sequence));
        put("environment_path", json!(self.environment_path));
        put("icon_environment_path", json!(self.icon_environment_path));
        put("installer_id", json!(self.installer_id));
        put("known_folder", json!(self.known_folder));
        put("special_folder", json!(self.special_folder));
        put("machine_id", json!(self.machine_id));
        put("volume_droid", json!(self.volume_droid));
        put("file_droid", json!(self.file_droid));
        put("volume_droid_birth", json!(self.volume_droid_birth));
        put("file_droid_birth", json!(self.file_droid_birth));
        put("mac_address", json!(self.mac_address));
        put("tracker_created", json!(self.tracker_created));
        put("app_user_model_id", json!(self.app_user_model_id));
        put("properties", json!(self.properties));
        put("extra_blocks", json!(self.extra_blocks));
        put("error", json!(self.error));
    }
}

/// The start of every shortcut: the header's size and the class identifier.
pub(crate) const SIGNATURE: [u8; 20] = [
    0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x46,
];

const HEADER: usize = 76;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// A byte as Windows' Western code page (1252) reads it. It is Latin-1
/// but for the range Latin-1 leaves to control characters, where it has
/// dashes, curly quotes and the euro sign.
fn western(byte: u8) -> char {
    const HIGH: [char; 32] = [
        '\u{20AC}', '\u{81}', '\u{201A}', '\u{192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{2C6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8D}', '\u{17D}',
        '\u{8F}', '\u{90}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}',
        '\u{2014}', '\u{2DC}', '\u{2122}', '\u{161}', '\u{203A}', '\u{153}', '\u{9D}', '\u{17E}',
        '\u{178}',
    ];
    match byte {
        0x80..=0x9F => HIGH[(byte - 0x80) as usize],
        other => other as char,
    }
}

/// Text up to its terminator, a byte to a character.
fn narrow(data: &[u8]) -> String {
    data.iter()
        .take_while(|b| **b != 0)
        .map(|&b| western(b))
        .collect()
}

/// Text up to its terminator, two bytes to a character.
fn wide(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn some(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

/// A time in the header: zero is no time.
fn time_at(data: &[u8], at: usize) -> Option<i64> {
    u64_at(data, at)
        .filter(|ticks| *ticks != 0)
        .map(filetime_ms)
}

const FLAGS: [(u32, &str); 27] = [
    (0x1, "has_target_id_list"),
    (0x2, "has_link_info"),
    (0x4, "has_name"),
    (0x8, "has_relative_path"),
    (0x10, "has_working_dir"),
    (0x20, "has_arguments"),
    (0x40, "has_icon_location"),
    (0x80, "is_unicode"),
    (0x100, "force_no_link_info"),
    (0x200, "has_exp_string"),
    (0x400, "run_in_separate_process"),
    (0x800, "unused_1"),
    (0x1000, "has_darwin_id"),
    (0x2000, "run_as_user"),
    (0x4000, "has_exp_icon"),
    (0x8000, "no_pidl_alias"),
    (0x1_0000, "unused_2"),
    (0x2_0000, "run_with_shim_layer"),
    (0x4_0000, "force_no_link_track"),
    (0x8_0000, "enable_target_metadata"),
    (0x10_0000, "disable_link_path_tracking"),
    (0x20_0000, "disable_known_folder_tracking"),
    (0x40_0000, "disable_known_folder_alias"),
    (0x80_0000, "allow_link_to_link"),
    (0x100_0000, "unalias_on_save"),
    (0x200_0000, "prefer_environment_path"),
    (0x400_0000, "keep_local_id_list_for_unc_target"),
];

fn link_flags(flags: u32) -> String {
    FLAGS
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ")
}

fn show_window(value: u32) -> String {
    match value {
        1 => "normal".to_string(),
        3 => "maximized".to_string(),
        7 => "minimized".to_string(),
        other => other.to_string(),
    }
}

/// The key combination, as `Ctrl+Alt+F`.
fn hotkey(value: u16) -> Option<String> {
    let (key, modifiers) = (value as u8, (value >> 8) as u8);
    if key == 0 {
        return None;
    }
    let mut parts = Vec::new();
    for (bit, name) in [(2, "Ctrl"), (1, "Shift"), (4, "Alt")] {
        if modifiers & bit != 0 {
            parts.push(name.to_string());
        }
    }
    parts.push(match key {
        0x30..=0x39 | 0x41..=0x5A => (key as char).to_string(),
        0x70..=0x87 => format!("F{}", key - 0x6F),
        0x90 => "NumLock".to_string(),
        0x91 => "ScrollLock".to_string(),
        other => format!("0x{other:02X}"),
    });
    Some(parts.join("+"))
}

fn drive_type(value: u32) -> String {
    match value {
        0 => "unknown",
        1 => "no_root_directory",
        2 => "removable",
        3 => "fixed",
        4 => "network",
        5 => "cdrom",
        6 => "ramdisk",
        _ => return value.to_string(),
    }
    .to_string()
}

/// The kinds of network Windows has numbers for that are still met.
fn network_provider(value: u32) -> String {
    match value {
        0x0002_0000 => "lanman",
        0x0014_0000 => "dfs",
        0x0019_0000 => "terminal_services",
        0x002E_0000 => "webdav",
        0x003F_0000 => "vmware",
        0x0037_0000 => "rsfx",
        0x0039_0000 => "nfs",
        0x0043_0000 => "google",
        _ => return format!("0x{value:08X}"),
    }
    .to_string()
}

/// The time and network card address in an identifier of the kind made
/// from them (version 1), which is what link tracking gives a file.
pub(crate) fn droid_time_and_mac(id: &[u8]) -> Option<(i64, String)> {
    let id = id.get(..16)?;
    if id[7] >> 4 != 1 {
        return None;
    }
    let low = u32::from_le_bytes([id[0], id[1], id[2], id[3]]) as u64;
    let mid = u16::from_le_bytes([id[4], id[5]]) as u64;
    let high = (u16::from_le_bytes([id[6], id[7]]) & 0x0FFF) as u64;
    // 100 ns ticks since the calendar began, 15 October 1582.
    let ticks = (high << 48) | (mid << 32) | low;
    let ms = (ticks as i64 - 0x01B2_1DD2_1381_4000) / 10_000;
    let mac = id[10..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    Some((ms, mac))
}

/// One of the shortcut's texts: a count of characters, then the text.
fn string_data(data: &[u8], at: &mut usize, unicode: bool) -> Result<String, String> {
    let short = || "a text runs past the end of the shortcut".to_string();
    let count = u16_at(data, *at).ok_or_else(short)? as usize;
    let bytes = if unicode { count * 2 } else { count };
    let raw = data.get(*at + 2..*at + 2 + bytes).ok_or_else(short)?;
    *at += 2 + bytes;
    Ok(if unicode {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_string()
    } else {
        raw.iter().map(|&b| western(b)).collect()
    })
}

/// Where the target was: the volume, the local path, the share.
fn link_info(info: &[u8], link: &mut Link) -> Option<()> {
    let header = u32_at(info, 4)? as usize;
    let flags = u32_at(info, 8)?;
    let offset = |at: usize| u32_at(info, at).map(|o| o as usize).filter(|o| *o != 0);
    // Later shortcuts repeat the two paths two bytes to a character.
    let wide_at = |at: usize| (header >= 0x24).then(|| offset(at)).flatten();
    let either = |narrow_at: usize, unicode_at: usize| -> Option<String> {
        match wide_at(unicode_at) {
            Some(at) => Some(wide(info.get(at..)?)),
            None => Some(narrow(info.get(offset(narrow_at)?..)?)),
        }
    };
    if flags & 1 != 0 {
        if let Some(volume) = offset(12).and_then(|at| info.get(at..)) {
            link.drive_type = u32_at(volume, 4).map(drive_type);
            link.volume_serial = u32_at(volume, 8)
                .map(|serial| format!("{:04X}-{:04X}", serial >> 16, serial & 0xFFFF));
            link.volume_label = match u32_at(volume, 12)? as usize {
                // The label is two bytes to a character, at the next offset.
                0x14 => u32_at(volume, 16)
                    .and_then(|at| volume.get(at as usize..))
                    .map(wide),
                at => volume.get(at..).map(narrow),
            }
            .and_then(some);
        }
        link.local_path = either(16, 28).and_then(some);
    }
    if flags & 2 != 0 {
        if let Some(net) = offset(20).and_then(|at| info.get(at..)) {
            let net_flags = u32_at(net, 4)?;
            let name_at = u32_at(net, 8)? as usize;
            let device_at = u32_at(net, 12)? as usize;
            let unicode = name_at > 0x14;
            let text = |narrow_at: usize, wide_field: usize| -> Option<String> {
                if unicode {
                    if let Some(at) = u32_at(net, wide_field).filter(|at| *at != 0) {
                        return net.get(at as usize..).map(wide);
                    }
                }
                (narrow_at != 0)
                    .then(|| net.get(narrow_at..).map(narrow))
                    .flatten()
            };
            link.network_share = text(name_at, 20).and_then(some);
            if net_flags & 1 != 0 {
                link.network_device = text(device_at, 24).and_then(some);
            }
            if net_flags & 2 != 0 {
                link.network_provider = u32_at(net, 16).map(network_provider);
            }
        }
    }
    // An empty rest of the path is still a rest of the path.
    link.common_path = either(24, 32).and_then(some);
    Some(())
}

/// One value in a property store, written out.
fn property_value(kind: u16, value: &[u8]) -> String {
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let rendered = match kind {
        0x1F => u32_at(value, 0).and_then(|count| {
            value
                .get(4..4 + count as usize * 2)
                .map(|text| wide(text).to_string())
        }),
        0x1E => u32_at(value, 0)
            .and_then(|count| value.get(4..4 + count as usize))
            .map(narrow),
        0x08 => u32_at(value, 0)
            .and_then(|count| value.get(4..4 + count as usize))
            .map(wide),
        0x40 => u64_at(value, 0).map(|ticks| {
            if ticks == 0 {
                String::new()
            } else {
                forensickle_core::time::utc_iso(filetime_ms(ticks))
            }
        }),
        0x02 => u16_at(value, 0).map(|v| (v as i16).to_string()),
        0x12 => u16_at(value, 0).map(|v| v.to_string()),
        0x03 | 0x16 => u32_at(value, 0).map(|v| (v as i32).to_string()),
        0x13 | 0x17 => u32_at(value, 0).map(|v| v.to_string()),
        0x14 => u64_at(value, 0).map(|v| (v as i64).to_string()),
        0x15 => u64_at(value, 0).map(|v| v.to_string()),
        0x0B => u16_at(value, 0).map(|v| (v != 0).to_string()),
        0x48 => guid(value).map(|id| format!("{{{id}}}")),
        _ => None,
    };
    rendered
        .unwrap_or_else(|| format!("(type 0x{kind:04x}) {}", hex(&value[..value.len().min(64)])))
}

/// System.AppUserModel.ID lives in this set, as number 5.
const APP_ID_SET: &str = "9f4c2855-9f79-4b39-a8d0-e1d42de1d5f3";
/// The set whose properties have names and not numbers.
const NAMED_SET: &str = "d5cdd505-2e9c-101b-9397-08002b2cf9ae";

/// Every property in a run of property stores, as `({set}/number, value)`.
pub(crate) fn properties(mut data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    while let Some(size) = u32_at(data, 0).map(|size| size as usize) {
        if size < 24 || data.get(4..8) != Some(b"1SPS") {
            break;
        }
        let Some(store) = data.get(..size) else { break };
        let set = guid(&store[8..24]).unwrap_or_default();
        let mut at = 24;
        while let Some(value_size) = u32_at(store, at).map(|size| size as usize) {
            let Some(value) = store.get(at..at + value_size).filter(|_| value_size >= 9) else {
                break;
            };
            let (name, typed) = if set == NAMED_SET {
                let name_size = u32_at(value, 4).unwrap_or(0) as usize;
                let name = value.get(9..9 + name_size).map(wide).unwrap_or_default();
                (name, value.get(9 + name_size..))
            } else {
                (u32_at(value, 4).unwrap_or(0).to_string(), value.get(9..))
            };
            if let Some(typed) = typed.filter(|typed| typed.len() >= 4) {
                let kind = u16_at(typed, 0).unwrap_or(0);
                out.push((
                    format!("{{{set}}}/{name}"),
                    property_value(kind, &typed[4..]),
                ));
            }
            at += value_size;
        }
        data = &data[size..];
    }
    out
}

fn extra_block(signature: u32, block: &[u8], link: &mut Link) -> &'static str {
    // A path a byte to a character in 260 bytes, then two bytes to a
    // character in 520: the second is used where it is filled in.
    let two_paths = |block: &[u8]| -> Option<String> {
        let unicode = block.get(268..).map(wide).and_then(some);
        unicode.or_else(|| block.get(8..268).map(narrow).and_then(some))
    };
    match signature {
        0xA000_0001 => {
            link.environment_path = two_paths(block);
            "environment_variables"
        }
        0xA000_0002 => "console",
        0xA000_0003 => {
            link.machine_id = block.get(16..32).map(narrow).and_then(some);
            link.volume_droid = block.get(32..48).and_then(guid);
            link.file_droid = block.get(48..64).and_then(guid);
            link.volume_droid_birth = block.get(64..80).and_then(guid);
            link.file_droid_birth = block.get(80..96).and_then(guid);
            if let Some((created, mac)) = block.get(48..64).and_then(droid_time_and_mac) {
                link.tracker_created = Some(created);
                link.mac_address = Some(mac);
            }
            "tracker"
        }
        0xA000_0004 => "console_code_page",
        0xA000_0005 => {
            link.special_folder = u32_at(block, 8);
            "special_folder"
        }
        0xA000_0006 => {
            link.installer_id = two_paths(block);
            "installer"
        }
        0xA000_0007 => {
            link.icon_environment_path = two_paths(block);
            "icon_environment"
        }
        0xA000_0008 => "shim",
        0xA000_0009 => {
            let found = properties(block.get(8..).unwrap_or(&[]));
            link.app_user_model_id = found
                .iter()
                .find(|(name, _)| *name == format!("{{{APP_ID_SET}}}/5"))
                .map(|(_, value)| value.clone());
            link.properties = some(
                found
                    .iter()
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            );
            "property_store"
        }
        0xA000_000B => {
            link.known_folder = block.get(8..24).and_then(guid);
            "known_folder"
        }
        0xA000_000C => "vista_and_above_id_list",
        _ => "unknown",
    }
}

/// Reads a shortcut. What cannot be read is said in `error`, and whatever
/// was read before it is kept: a header alone is still evidence.
pub(crate) fn read(data: &[u8]) -> Link {
    let mut link = Link::default();
    if data.len() < HEADER || data[..20] != SIGNATURE {
        link.error = Some("not a shortcut: it does not begin as one".to_string());
        return link;
    }
    let flags = u32_at(data, 20).unwrap_or(0);
    link.flags = Some(link_flags(flags));
    link.target_attributes = u32_at(data, 24).map(flag_names);
    link.target_created = time_at(data, 28);
    link.target_accessed = time_at(data, 36);
    link.target_modified = time_at(data, 44);
    link.target_size = u32_at(data, 52);
    link.icon_index = u32_at(data, 56).map(|v| v as i32);
    link.show_window = u32_at(data, 60).map(show_window);
    link.hotkey = u16_at(data, 64).and_then(hotkey);
    link.length = HEADER;
    if let Err(reason) = body(data, flags, &mut link) {
        link.error = Some(reason);
    }
    // The local path where there is one; else the share's; else the path
    // with variables in it; else what the steps add up to.
    let rest = link.common_path.as_deref();
    let local = link.local_path.as_deref().map(|base| match rest {
        Some(rest) => format!("{base}{rest}"),
        None => base.to_string(),
    });
    let shared = link.network_share.as_deref().map(|base| match rest {
        Some(rest) if base.ends_with('\\') => format!("{base}{rest}"),
        Some(rest) => format!("{base}\\{rest}"),
        None => base.to_string(),
    });
    link.target_path = local
        .or(shared)
        .or_else(|| link.environment_path.clone())
        .or_else(|| link.id_list_path.clone());
    link
}

fn body(data: &[u8], flags: u32, link: &mut Link) -> Result<(), String> {
    let mut at = HEADER;
    if flags & 0x1 != 0 {
        let size = u16_at(data, at).ok_or("the list of steps is cut short")? as usize;
        let list = data
            .get(at + 2..at + 2 + size)
            .ok_or("the list of steps runs past the end of the shortcut")?;
        let (items, _) = shellitem::parse_list(list);
        if let Some(last) = items.last() {
            link.target_mft_entry = last.mft_entry;
            link.target_mft_sequence = last.mft_sequence;
        }
        link.id_list_path = some(shellitem::path(&items));
        at += 2 + size;
        link.length = at;
    }
    if flags & 0x2 != 0 {
        let size = u32_at(data, at).ok_or("the target's location is cut short")? as usize;
        let info = data
            .get(at..at + size)
            .filter(|_| size >= 28)
            .ok_or("the target's location runs past the end of the shortcut")?;
        link_info(info, link).ok_or("the target's location could not be read")?;
        at += size;
        link.length = at;
    }
    let unicode = flags & 0x80 != 0;
    for (bit, field) in [(0x4, 0), (0x8, 1), (0x10, 2), (0x20, 3), (0x40, 4)] {
        if flags & bit == 0 {
            continue;
        }
        let text = Some(string_data(data, &mut at, unicode)?);
        match field {
            0 => link.description = text,
            1 => link.relative_path = text,
            2 => link.working_directory = text,
            3 => link.arguments = text,
            _ => link.icon_location = text,
        }
        link.length = at;
    }
    let mut blocks: Vec<&str> = Vec::new();
    // Each block begins with its size; a size too small to be one ends them.
    while let Some(size) = u32_at(data, at).map(|size| size as usize) {
        if size < 4 {
            at += 4;
            break;
        }
        let Some(block) = data.get(at..at + size).filter(|_| size >= 8) else {
            link.extra_blocks = some(blocks.join(", "));
            link.length = at;
            return Err("a block of extra data runs past the end of the shortcut".to_string());
        };
        let signature = u32_at(block, 4).unwrap_or(0);
        let name = extra_block(signature, block, link);
        blocks.push(name);
        at += size;
    }
    link.extra_blocks = some(blocks.join(", "));
    link.length = at.min(data.len());
    Ok(())
}

/// The whole of a source, in memory. Shortcuts are small.
pub(crate) fn bytes_of(source: &SourceFile) -> Result<Vec<u8>, ParseError> {
    let mut bytes = Vec::new();
    source
        .open()
        .and_then(|mut reader| std::io::Read::read_to_end(&mut reader, &mut bytes))
        .map_err(|e| ParseError::Io {
            path: source.original_path.clone(),
            source: e,
        })?;
    Ok(bytes)
}

/// The fields every entry made from a file of its own begins with.
pub(crate) const FILE_FIELDS: [&str; 9] = [
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
];

/// Fills in `FILE_FIELDS` for a source.
pub(crate) fn file_fields(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    let name = source
        .original_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or_default();
    entry.insert("path".into(), json!(source.original_path));
    entry.insert("name".into(), json!(name));
    entry.insert(
        "username".into(),
        json!(username_from_path(&source.original_path)),
    );
    entry.insert("user_sid".into(), json!(source.user_sid));
    entry.insert("file_created".into(), json!(source.created));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("file_accessed".into(), json!(source.accessed));
    entry.insert("file_changed".into(), json!(source.changed));
    entry.insert("file_size".into(), json!(source.size));
    entry
}

/// A file a user opened may be very large. One past this size is found and
/// described but not hashed, so that a collection is not held up reading it.
/// The same for every profile for now; it may become a profile's setting,
/// so that a quick collection reads less and a full one reads everything.
pub(crate) const USER_FILE_HASH_LIMIT: u64 = 2 * 1024 * 1024 * 1024;

pub struct LnkFiles;

const FIELDS: [&str; 61] = {
    let mut fields = [""; 61];
    let mut at = 0;
    while at < FILE_FIELDS.len() {
        fields[at] = FILE_FIELDS[at];
        at += 1;
    }
    let mut link = 0;
    while link < LINK_FIELDS.len() {
        fields[at] = LINK_FIELDS[link];
        at += 1;
        link += 1;
    }
    let mut disk = 0;
    while disk < crate::ON_DISK_FIELDS.len() {
        fields[at] = crate::ON_DISK_FIELDS[disk];
        at += 1;
        disk += 1;
    }
    fields
};

impl Parser for LnkFiles {
    fn artifact_id(&self) -> &'static str {
        "lnk_files"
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
            let mut entry = file_fields(source);
            read(&bytes_of(source)?).insert(&mut entry);
            blank_on_disk(&mut entry);
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "target_path",
                modified: Some("target_modified"),
                size: Some("target_size"),
                sha1: None,
                packages: false,
                hash_limit: Some(USER_FILE_HASH_LIMIT),
                size_low_32: true,
            }],
            ..crate::Endpoint::default()
        }
    }
}

#[cfg(test)]
pub(crate) mod build {
    //! Shortcuts for tests, here and in the parsers that read them.
    use super::*;
    use crate::shellitem::build as item;

    pub(crate) const MARCH_TICKS: u64 = 133_537_620_300_000_000;
    pub(crate) const MARCH_MS: i64 = 1_709_288_430_000;

    pub(crate) fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn counted(text: &str) -> Vec<u8> {
        let mut out = (text.encode_utf16().count() as u16).to_le_bytes().to_vec();
        out.extend(wide(text));
        out
    }

    /// The identifier link tracking would make at `MARCH_TICKS` on a card
    /// with the address 00:11:22:33:44:55.
    pub(crate) fn droid() -> [u8; 16] {
        let ticks = MARCH_TICKS + 0x01B2_1DD2_1381_4000 - 116_444_736_000_000_000;
        let mut id = [0u8; 16];
        id[0..4].copy_from_slice(&(ticks as u32).to_le_bytes());
        id[4..6].copy_from_slice(&((ticks >> 32) as u16).to_le_bytes());
        id[6..8].copy_from_slice(&(((ticks >> 48) as u16 & 0x0FFF) | 0x1000).to_le_bytes());
        id[8..10].copy_from_slice(&[0x80, 0x01]);
        id[10..16].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        id
    }

    /// A shortcut to `C:\Users\ada\notes.txt` with every usual part.
    pub(crate) fn shortcut() -> Vec<u8> {
        let mut out = SIGNATURE.to_vec();
        // Steps, location, name, relative path, working folder, arguments,
        // icon, texts two bytes to a character.
        out.extend(0xFFu32.to_le_bytes());
        out.extend(0x20u32.to_le_bytes());
        for _ in 0..3 {
            out.extend(MARCH_TICKS.to_le_bytes());
        }
        out.extend(1234u32.to_le_bytes());
        out.extend(2i32.to_le_bytes());
        out.extend(3u32.to_le_bytes());
        out.extend([b'F', 0x06]);
        out.extend([0u8; 10]);
        assert_eq!(out.len(), HEADER);

        let list = item::list(&[
            item::this_pc(),
            item::drive('C'),
            item::entry(true, "Users", "Users", 0, 0x0001_0000_0000_0010),
            item::entry(true, "ada", "ada", 0, 0x0002_0000_0000_0020),
            item::entry(false, "NOTES.TXT", "notes.txt", 1234, 0x0003_0000_0000_0030),
        ]);
        out.extend((list.len() as u16).to_le_bytes());
        out.extend(&list);

        // Where it was: a fixed volume "DATA", serial 1234-ABCD.
        let mut volume = Vec::new();
        volume.extend(0u32.to_le_bytes());
        volume.extend(3u32.to_le_bytes());
        volume.extend(0x1234_ABCDu32.to_le_bytes());
        volume.extend(0x10u32.to_le_bytes());
        volume.extend(b"DATA\0");
        let size = volume.len() as u32;
        volume[0..4].copy_from_slice(&size.to_le_bytes());
        let local = b"C:\\Users\\ada\\notes.txt\0";
        let mut info = Vec::new();
        info.extend(0u32.to_le_bytes());
        info.extend(0x1Cu32.to_le_bytes());
        info.extend(1u32.to_le_bytes());
        info.extend(0x1Cu32.to_le_bytes());
        info.extend((0x1C + size).to_le_bytes());
        info.extend(0u32.to_le_bytes());
        info.extend((0x1C + size + local.len() as u32).to_le_bytes());
        info.extend(&volume);
        info.extend(local);
        info.push(0);
        let size = info.len() as u32;
        info[0..4].copy_from_slice(&size.to_le_bytes());
        out.extend(&info);

        for text in [
            "My notes",
            "..\\notes.txt",
            "C:\\Users\\ada",
            "/quiet",
            "%SystemRoot%\\shell32.dll",
        ] {
            out.extend(counted(text));
        }

        // Link tracking.
        let mut tracker = Vec::new();
        tracker.extend(0x60u32.to_le_bytes());
        tracker.extend(0xA000_0003u32.to_le_bytes());
        tracker.extend(0x58u32.to_le_bytes());
        tracker.extend(0u32.to_le_bytes());
        tracker.extend(b"workstation-7\0\0\0");
        for _ in 0..2 {
            tracker.extend([0xAA; 16]);
            tracker.extend(droid());
        }
        assert_eq!(tracker.len(), 0x60);
        out.extend(&tracker);

        // A property store naming the application.
        let app = wide("Contoso.Notes\0");
        let mut value = Vec::new();
        value.extend(0u32.to_le_bytes());
        value.extend(5u32.to_le_bytes());
        value.push(0);
        value.extend(0x1Fu32.to_le_bytes());
        value.extend((app.len() as u32 / 2).to_le_bytes());
        value.extend(&app);
        let size = value.len() as u32;
        value[0..4].copy_from_slice(&size.to_le_bytes());
        let mut store = Vec::new();
        store.extend(0u32.to_le_bytes());
        store.extend(b"1SPS");
        store.extend([
            0x55, 0x28, 0x4C, 0x9F, 0x79, 0x9F, 0x39, 0x4B, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1,
            0xD5, 0xF3,
        ]);
        store.extend(&value);
        store.extend(0u32.to_le_bytes());
        let size = store.len() as u32;
        store[0..4].copy_from_slice(&size.to_le_bytes());
        let mut block = Vec::new();
        block.extend((store.len() as u32 + 12).to_le_bytes());
        block.extend(0xA000_0009u32.to_le_bytes());
        block.extend(&store);
        block.extend(0u32.to_le_bytes());
        out.extend(&block);

        out.extend(0u32.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_part_of_a_shortcut_is_read() {
        let raw = build::shortcut();
        let link = read(&raw);
        assert_eq!(link.error, None);
        assert_eq!(link.length, raw.len());
        assert_eq!(
            link.target_path.as_deref(),
            Some("C:\\Users\\ada\\notes.txt")
        );
        assert_eq!(
            link.local_path.as_deref(),
            Some("C:\\Users\\ada\\notes.txt")
        );
        assert_eq!(
            link.id_list_path.as_deref(),
            Some("C:\\Users\\ada\\notes.txt")
        );
        assert_eq!(link.target_created, Some(build::MARCH_MS));
        assert_eq!(link.target_modified, Some(build::MARCH_MS));
        assert_eq!(link.target_size, Some(1234));
        assert_eq!(link.target_attributes.as_deref(), Some("archive"));
        assert_eq!(link.target_mft_entry, Some(0x30));
        assert_eq!(link.target_mft_sequence, Some(3));
        assert_eq!(link.drive_type.as_deref(), Some("fixed"));
        assert_eq!(link.volume_serial.as_deref(), Some("1234-ABCD"));
        assert_eq!(link.volume_label.as_deref(), Some("DATA"));
        assert_eq!(link.description.as_deref(), Some("My notes"));
        assert_eq!(link.relative_path.as_deref(), Some("..\\notes.txt"));
        assert_eq!(link.working_directory.as_deref(), Some("C:\\Users\\ada"));
        assert_eq!(link.arguments.as_deref(), Some("/quiet"));
        assert_eq!(
            link.icon_location.as_deref(),
            Some("%SystemRoot%\\shell32.dll")
        );
        assert_eq!(link.icon_index, Some(2));
        assert_eq!(link.show_window.as_deref(), Some("maximized"));
        assert_eq!(link.hotkey.as_deref(), Some("Ctrl+Alt+F"));
        assert_eq!(link.machine_id.as_deref(), Some("workstation-7"));
        assert_eq!(link.mac_address.as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(link.tracker_created, Some(build::MARCH_MS));
        assert_eq!(
            link.volume_droid.as_deref(),
            Some("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
        );
        assert_eq!(link.app_user_model_id.as_deref(), Some("Contoso.Notes"));
        assert_eq!(
            link.properties.as_deref(),
            Some("{9f4c2855-9f79-4b39-a8d0-e1d42de1d5f3}/5=Contoso.Notes")
        );
        assert_eq!(
            link.extra_blocks.as_deref(),
            Some("tracker, property_store")
        );
        assert!(link.flags.as_deref().unwrap().contains("has_link_info"));
    }

    #[test]
    fn a_shortcut_on_a_share_points_at_the_share() {
        let mut out = SIGNATURE.to_vec();
        out.extend(0x2u32.to_le_bytes());
        out.extend([0u8; HEADER - 24]);
        let mut net = Vec::new();
        net.extend(0u32.to_le_bytes());
        net.extend(3u32.to_le_bytes());
        net.extend(0x14u32.to_le_bytes());
        net.extend((0x14 + 16u32).to_le_bytes());
        net.extend(0x0002_0000u32.to_le_bytes());
        net.extend(b"\\\\files\\reports\0");
        net.extend(b"Z:\0");
        let size = net.len() as u32;
        net[0..4].copy_from_slice(&size.to_le_bytes());
        let mut info = Vec::new();
        info.extend(0u32.to_le_bytes());
        info.extend(0x1Cu32.to_le_bytes());
        info.extend(2u32.to_le_bytes());
        info.extend(0u32.to_le_bytes());
        info.extend(0u32.to_le_bytes());
        info.extend(0x1Cu32.to_le_bytes());
        info.extend((0x1C + size).to_le_bytes());
        info.extend(&net);
        info.extend(b"2024\\q1.xlsx\0");
        let size = info.len() as u32;
        info[0..4].copy_from_slice(&size.to_le_bytes());
        out.extend(&info);
        out.extend(0u32.to_le_bytes());

        let link = read(&out);
        assert_eq!(link.error, None);
        assert_eq!(link.network_share.as_deref(), Some("\\\\files\\reports"));
        assert_eq!(link.network_device.as_deref(), Some("Z:"));
        assert_eq!(link.network_provider.as_deref(), Some("lanman"));
        assert_eq!(link.common_path.as_deref(), Some("2024\\q1.xlsx"));
        assert_eq!(
            link.target_path.as_deref(),
            Some("\\\\files\\reports\\2024\\q1.xlsx")
        );
        assert_eq!(link.target_created, None);
        // A dash and a curly quote, as the Western code page stores them.
        assert_eq!(narrow(b"a \x97 b\x92s\0zz"), "a \u{2014} b\u{2019}s");
    }

    #[test]
    fn damage_is_said_and_what_was_read_is_kept() {
        assert!(read(b"not a shortcut").error.is_some());
        let whole = build::shortcut();
        // Cut anywhere: never a panic.
        for end in 0..whole.len() {
            read(&whole[..end]);
        }
        let cut = read(&whole[..HEADER + 40]);
        assert!(cut.error.is_some());
        assert_eq!(cut.target_size, Some(1234));
        // A header whose every size is as large as can be.
        let mut wild = whole.clone();
        for byte in &mut wild[HEADER..] {
            *byte = 0xFF;
        }
        assert!(read(&wild).error.is_some());
    }

    #[test]
    fn a_shortcut_file_is_an_entry_with_the_declared_fields() {
        let mut source = SourceFile::from_bytes(
            "C:\\Users\\ada\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\notes.lnk",
            build::shortcut(),
        );
        source.created = Some(1);
        source.user_sid = Some("S-1-5-21-1".to_string());
        let broken = SourceFile::from_bytes("C:\\Users\\ada\\Desktop\\x.lnk", b"nothing".to_vec());
        let entries = LnkFiles.parse(&[source, broken]).unwrap();
        crate::assert_declared_fields("lnk_files", LnkFiles.fields(), &entries);
        assert_eq!(entries[0]["name"], "notes.lnk");
        assert_eq!(entries[0]["username"], "ada");
        assert_eq!(entries[0]["file_created"], 1);
        assert_eq!(entries[0]["target_path"], "C:\\Users\\ada\\notes.txt");
        assert_eq!(entries[0]["on_disk_found"], Value::Null);
        assert!(entries[1]["error"].is_string());
    }
}
