//! The firmware's own settings, as Linux shows them under
//! `/sys/firmware/efi/efivars`: whether Secure Boot is on and which keys
//! it trusts (`secure_boot`), and what the firmware starts and in what
//! order (`uefi_boot_entries`).
//!
//! A bootkit runs before the kernel, so nothing the running system says
//! about itself can be trusted once one is in place. What the firmware
//! keeps is where it shows: Secure Boot turned off or left in setup mode
//! (where anyone can enroll a key), a key or certificate added to the
//! databases that decide what may start, shim's own check turned off
//! (`MokSBState`), a hash removed from the list of what may never start
//! (`dbx`), or a boot entry that starts a program from a place no
//! installer put one.
//!
//! `secure_boot`, one entry for each setting and each key or hash:
//!   record        `setting`, or `signature` for a key or hash in a list
//!   variable      the firmware variable: `SecureBoot`, `SetupMode`,
//!                 `PK`, `KEK`, `db`, `dbx`, shim's `MokListRT`,
//!                 `MokListXRT`, `MokSBStateRT`, `SbatLevelRT`; and the
//!                 kernel's `lockdown`, which Secure Boot turns on
//!   value         a setting's value as stored: 1 or 0, or text
//!   concern       for a setting that leaves the machine open: Secure
//!                 Boot off, setup mode, shim's check turned off, kernel
//!                 lockdown off
//!   signature_type  `x509`, `sha256` and the other kinds a list can hold
//!   owner         the GUID of who enrolled it (Microsoft's is
//!                 77fa9abd-0359-4d32-bd60-28f4e78f784b)
//!   hash          a hash's value, for a hash entry (the image it allows,
//!                 in `db`, or bans, in `dbx`)
//!   subject ... extended_key_usage
//!                 what a certificate says, as in `certificate_stores`
//!   sha1, sha256  the certificate's fingerprints (mokutil gives SHA-1)
//!   source        the file it was read from
//!
//! `uefi_boot_entries`, one entry for each boot option:
//!   entry         `Boot0007`, and `Driver`, `SysPrep` and
//!                 `PlatformRecovery` options the same way
//!   kind          `Boot`, `Driver`, `SysPrep` or `PlatformRecovery`
//!   description   the name the firmware's menu shows
//!   active        whether the option is turned on
//!   hidden        whether it is left out of the firmware's menu
//!   order         its place in `BootOrder` (or `DriverOrder`), from 1;
//!                 empty where it is not in the order
//!   current       whether this option started the running system
//!   next          whether it is set to start once, next time
//!                 (`BootNext`)
//!   device_path   where it starts from, written as efibootmgr writes it;
//!                 a network option's addresses in full, local<->remote
//!   partition_guid, file_path
//!                 the GPT partition and the file on it, for an option
//!                 that starts a file from a disk
//!   optional_data what follows the path, as hex: arguments some loaders
//!                 take
//!   source        the file it was read from

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::collections::BTreeMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const VARIABLES: &str = "/sys/firmware/efi/efivars";
const MOK_VARIABLES: &str = "/sys/firmware/efi/mok-variables";

const SECURE_BOOT_FIELDS: &[&str] = &[
    "record",
    "variable",
    "value",
    "concern",
    "signature_type",
    "owner",
    "hash",
    "subject",
    "issuer",
    "serial_number",
    "not_before",
    "not_after",
    "signature_algorithm",
    "self_signed",
    "public_key_algorithm",
    "key_bits",
    "is_ca",
    "subject_key_id",
    "authority_key_id",
    "key_usage",
    "extended_key_usage",
    "sha1",
    "sha256",
    "source",
];

const BOOT_FIELDS: &[&str] = &[
    "entry",
    "kind",
    "description",
    "active",
    "hidden",
    "order",
    "current",
    "next",
    "device_path",
    "partition_guid",
    "file_path",
    "optional_data",
    "source",
];

/// The variables that hold lists of keys and hashes.
const LISTS: &[&str] = &[
    "PK",
    "KEK",
    "db",
    "dbx",
    "dbt",
    "dbr",
    "PKDefault",
    "KEKDefault",
    "dbDefault",
    "dbxDefault",
    "dbtDefault",
    "dbrDefault",
    "MokListRT",
    "MokListXRT",
];

/// The variables that hold one setting.
const SETTINGS: &[&str] = &[
    "SecureBoot",
    "SetupMode",
    "AuditMode",
    "DeployedMode",
    "VendorKeys",
    "MokSBStateRT",
    "MokListTrustedRT",
    "SbatLevelRT",
];

fn blank(fields: &[&str]) -> Map<String, Value> {
    fields
        .iter()
        .map(|field| ((*field).to_string(), Value::Null))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A GUID as text, from the 16 bytes the firmware stores it as.
pub(crate) fn guid(b: &[u8]) -> String {
    if b.len() < 16 {
        return hex(b);
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        hex(&b[10..16])
    )
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Text stored as UTF-16, up to its first nul.
fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Each variable in a folder of efivarfs, by name: the file and its
/// contents without the four bytes of attributes in front.
fn variables(dir: &str, attributes: bool) -> BTreeMap<String, Vec<(String, Vec<u8>)>> {
    let mut out: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
    let Ok(read) = std::fs::read_dir(dir) else {
        return out;
    };
    for item in read.flatten() {
        let file = item.file_name().to_string_lossy().into_owned();
        // `Name-8be4df61-93ca-11d2-aa0d-00e098032b8c`; mok-variables has
        // the name alone.
        let name = if attributes && file.len() > 37 && file.as_bytes()[file.len() - 37] == b'-' {
            file[..file.len() - 37].to_string()
        } else {
            file.clone()
        };
        let path = format!("{dir}/{file}");
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let data = if attributes {
            bytes.get(4..).unwrap_or_default().to_vec()
        } else {
            bytes
        };
        out.entry(name).or_default().push((path, data));
    }
    out
}

fn signature_type(id: &str) -> &str {
    match id {
        "a5c059a1-94e4-4aa7-87b5-ab155c2bf072" => "x509",
        "c1c41626-504c-4092-aca9-41f936934328" => "sha256",
        "826ca512-cf10-4ac9-b187-be01496631bd" => "sha1",
        "0b6e5233-a65c-44c9-9407-d9ab83bfc8bd" => "sha224",
        "ff3e5307-9fd0-48c9-85f1-8ad56c701e01" => "sha384",
        "093e0fae-a6c4-4f50-9f1b-d41e2b89c19a" => "sha512",
        "3c5766e8-269c-4e34-aa14-ed776e85b3b6" => "rsa2048",
        "e2b36190-879b-4a3d-ad8d-f2e7bba32784" => "rsa2048_sha256",
        "67f8444f-8743-48f1-a328-1eaab8736080" => "rsa2048_sha1",
        "3bd2a492-96c0-4079-b420-fcf98ef103ed" => "x509_sha256",
        "7076876e-80c2-4ee6-aad2-28b349a6865b" => "x509_sha384",
        "446dbf63-2502-4cda-bcfa-2465d2b0fe9d" => "x509_sha512",
        other => other,
    }
}

/// Each key or hash in a variable that holds `EFI_SIGNATURE_LIST`s.
fn signatures(variable: &str, data: &[u8], source: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 28 <= data.len() {
        let kind = guid(&data[at..at + 16]);
        let (Some(list_size), Some(header_size), Some(size)) = (
            u32_at(data, at + 16),
            u32_at(data, at + 20),
            u32_at(data, at + 24),
        ) else {
            break;
        };
        let (list_size, header_size, size) =
            (list_size as usize, header_size as usize, size as usize);
        if list_size < 28 || at + list_size > data.len() || size < 16 {
            break;
        }
        let end = at + list_size;
        let mut item = at + 28 + header_size;
        while item + size <= end {
            let owner = guid(&data[item..item + 16]);
            let body = &data[item + 16..item + size];
            let mut entry = blank(SECURE_BOOT_FIELDS);
            entry.insert("record".into(), json!("signature"));
            entry.insert("variable".into(), json!(variable));
            entry.insert("signature_type".into(), json!(signature_type(&kind)));
            entry.insert("owner".into(), json!(owner));
            entry.insert("source".into(), json!(source));
            if signature_type(&kind) == "x509" {
                // A certificate fills its list's slot exactly, but some
                // firmware pads it: what DER says is its length counts.
                let der = der_length(body).map_or(body, |n| &body[..n.min(body.len())]);
                if let Err(why) = forensickle_parsers::certificate_fields(der, &mut entry) {
                    entry.insert("value".into(), json!(why));
                }
                if let Ok(hashes) = forensickle_core::hash::hash_reader_all(der) {
                    entry.insert("sha1".into(), json!(hashes.sha1));
                    entry.insert("sha256".into(), json!(hashes.sha256));
                }
            } else {
                entry.insert("hash".into(), json!(hex(body)));
            }
            out.push(Value::Object(entry));
            item += size;
        }
        at = end;
    }
    out
}

/// The length of the DER element at the start of `b`, header included.
fn der_length(b: &[u8]) -> Option<usize> {
    let first = *b.get(1)?;
    if first < 0x80 {
        return Some(2 + first as usize);
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 {
        return None;
    }
    let mut length = 0usize;
    for i in 0..count {
        length = (length << 8) | *b.get(2 + i)? as usize;
    }
    Some(2 + count + length)
}

/// What a setting is worth saying about.
fn concern(variable: &str, value: &str) -> Option<&'static str> {
    match (variable, value) {
        ("SecureBoot", "0") => Some("Secure Boot is off"),
        ("SetupMode", "1") => Some("the firmware is in setup mode: any key can be enrolled"),
        ("AuditMode", "1") => Some("the firmware is in audit mode: images that fail are run"),
        ("MokSBStateRT", "1") => Some("shim's own check of what it starts is turned off"),
        ("lockdown", "none") => Some("kernel lockdown is off"),
        _ => None,
    }
}

fn setting(variable: &str, value: String, source: &str) -> Value {
    let mut entry = blank(SECURE_BOOT_FIELDS);
    entry.insert("record".into(), json!("setting"));
    entry.insert("variable".into(), json!(variable));
    entry.insert("concern".into(), json!(concern(variable, &value)));
    entry.insert("value".into(), json!(value));
    entry.insert("source".into(), json!(source));
    Value::Object(entry)
}

fn secure_boot(efi: &str, mok: &str, lockdown: Option<String>) -> Vec<Value> {
    let mut out = Vec::new();
    let vars = variables(efi, true);
    let moks = variables(mok, false);
    for name in SETTINGS {
        // shim mirrors its variables both ways; mok-variables is not cut
        // short as efivars can be, so it is read first.
        let Some((path, data)) = moks
            .get(*name)
            .or_else(|| vars.get(*name))
            .and_then(|found| found.first())
        else {
            continue;
        };
        let value = if *name == "SbatLevelRT" {
            String::from_utf8_lossy(data)
                .trim_end_matches(['\0', '\n'])
                .to_string()
        } else {
            data.first().map(|b| b.to_string()).unwrap_or_default()
        };
        out.push(setting(name, value, path));
    }
    if let Some(text) = lockdown {
        // `none [integrity] confidentiality`: the mode in brackets.
        let mode = text
            .split_whitespace()
            .find(|w| w.starts_with('['))
            .map(|w| w.trim_matches(['[', ']']).to_string())
            .unwrap_or_else(|| text.trim().to_string());
        out.push(setting("lockdown", mode, "/sys/kernel/security/lockdown"));
    }
    for name in LISTS {
        let found = if name.starts_with("Mok") {
            moks.get(*name).or_else(|| vars.get(*name))
        } else {
            vars.get(*name)
        };
        for (path, data) in found.into_iter().flatten() {
            out.extend(signatures(name, data, path));
        }
    }
    out
}

/// A port, or nothing for none.
fn port(value: Option<u16>) -> String {
    value
        .filter(|&p| p != 0)
        .map(|p| p.to_string())
        .unwrap_or_default()
}

/// One device path node as efibootmgr writes it.
fn node(kind: u8, sub: u8, d: &[u8], parts: &mut (Option<String>, Option<String>)) -> String {
    let raw = || format!("Path({kind},{sub},{})", hex(d));
    match (kind, sub) {
        (1, 1) if d.len() >= 2 => format!("Pci({:#x},{:#x})", d[1], d[0]),
        (1, 4) if d.len() >= 16 => format!("VenHw({})", guid(d)),
        (1, 5) if d.len() >= 4 => format!("Ctrl({:#x})", u32_at(d, 0).unwrap_or(0)),
        (2, 1) if d.len() >= 8 => {
            let (hid, uid) = (u32_at(d, 0).unwrap_or(0), u32_at(d, 4).unwrap_or(0));
            match hid {
                0x0a03_41d0 => format!("PciRoot({uid:#x})"),
                0x0a08_41d0 => format!("PcieRoot({uid:#x})"),
                _ if hid & 0xffff == 0x41d0 => format!("Acpi(PNP{:04X},{uid:#x})", hid >> 16),
                _ => format!("Acpi({hid:#x},{uid:#x})"),
            }
        }
        (3, 1) if d.len() >= 4 => format!("ATAPI({},{},{})", d[0], d[1], u16_at(d, 2).unwrap_or(0)),
        (3, 2) if d.len() >= 4 => format!(
            "SCSI({},{})",
            u16_at(d, 0).unwrap_or(0),
            u16_at(d, 2).unwrap_or(0)
        ),
        (3, 5) if d.len() >= 2 => format!("USB({},{})", d[0], d[1]),
        (3, 11) if d.len() >= 33 => format!("MAC({},{})", hex(&d[..6]), d[32]),
        // Local and remote address, ports, protocol, and whether the
        // address is fixed; the gateway and mask after them are left out.
        (3, 12) if d.len() >= 15 => {
            let ip = |b: &[u8]| format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
            format!(
                "IPv4({}:{}<->{}:{},{},{})",
                ip(&d[0..4]),
                port(u16_at(d, 8)),
                ip(&d[4..8]),
                port(u16_at(d, 10)),
                u16_at(d, 12).unwrap_or(0),
                d[14]
            )
        }
        (3, 13) if d.len() >= 39 => {
            let ip = |b: &[u8]| {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&b[..16]);
                std::net::Ipv6Addr::from(bytes).to_string()
            };
            format!(
                "IPv6([{}]:{}<->[{}]:{},{},{})",
                ip(&d[0..16]),
                port(u16_at(d, 32)),
                ip(&d[16..32]),
                port(u16_at(d, 34)),
                u16_at(d, 36).unwrap_or(0),
                d[38]
            )
        }
        (3, 18) if d.len() >= 6 => format!(
            "Sata({},{},{})",
            u16_at(d, 0).unwrap_or(0),
            u16_at(d, 2).unwrap_or(0),
            u16_at(d, 4).unwrap_or(0)
        ),
        (3, 23) if d.len() >= 12 => {
            format!("NVMe({:#x},{})", u32_at(d, 0).unwrap_or(0), hex(&d[4..12]))
        }
        (3, 24) => format!("Uri({})", String::from_utf8_lossy(d)),
        (3, 10) if d.len() >= 16 => format!("VenMsg({})", guid(d)),
        (4, 1) if d.len() >= 38 => {
            let number = u32_at(d, 0).unwrap_or(0);
            let start = u64_at(d, 4).unwrap_or(0);
            let size = u64_at(d, 12).unwrap_or(0);
            let signature = &d[20..36];
            let (format, id) = match d[37] {
                2 => {
                    let id = guid(signature);
                    parts.0 = Some(id.clone());
                    ("GPT", id)
                }
                1 => (
                    "MBR",
                    format!("{:#010x}", u32_at(signature, 0).unwrap_or(0)),
                ),
                _ => ("?", hex(signature)),
            };
            format!("HD({number},{format},{id},{start:#x},{size:#x})")
        }
        (4, 2) if d.len() >= 4 => format!("CDROM({})", u32_at(d, 0).unwrap_or(0)),
        (4, 3) if d.len() >= 16 => format!("VenMedia({})", guid(d)),
        (4, 4) => {
            let path = utf16(d);
            parts.1 = Some(path.clone());
            format!("File({path})")
        }
        (4, 6) if d.len() >= 16 => format!("FvFile({})", guid(d)),
        (4, 7) if d.len() >= 16 => format!("FvVol({})", guid(d)),
        (4, 8) if d.len() >= 16 => format!(
            "Offset({:#x},{:#x})",
            u64_at(d, 0).unwrap_or(0),
            u64_at(d, 8).unwrap_or(0)
        ),
        (5, 1) => "BBS()".to_string(),
        _ => raw(),
    }
}

/// A device path as text, with the GPT partition and file it names.
fn device_path(b: &[u8]) -> (String, Option<String>, Option<String>) {
    let mut nodes = Vec::new();
    let mut parts = (None, None);
    let mut at = 0;
    while at + 4 <= b.len() {
        let (kind, sub) = (b[at], b[at + 1]);
        let length = u16_at(b, at + 2).unwrap_or(0) as usize;
        if length < 4 || at + length > b.len() {
            break;
        }
        match kind {
            0x7f if sub == 0xff => break,
            0x7f => nodes.push(",".to_string()),
            _ => nodes.push(node(kind, sub, &b[at + 4..at + length], &mut parts)),
        }
        at += length;
    }
    (nodes.join("/").replace("/,/", ","), parts.0, parts.1)
}

/// The four-digit hex number at the end of `Boot0007`.
fn number(name: &str, kind: &str) -> Option<u16> {
    let digits = name.strip_prefix(kind)?;
    (digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u16::from_str_radix(digits, 16).ok())
        .flatten()
}

fn order_of(data: Option<&Vec<(String, Vec<u8>)>>) -> Vec<u16> {
    data.and_then(|found| found.first())
        .map(|(_, d)| {
            d.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect()
        })
        .unwrap_or_default()
}

fn boot_entries(efi: &str) -> Vec<Value> {
    let vars = variables(efi, true);
    let one = |name: &str| order_of(vars.get(name)).first().copied();
    let current = one("BootCurrent");
    let next = one("BootNext");
    let mut out = Vec::new();
    for kind in ["Boot", "Driver", "SysPrep", "PlatformRecovery"] {
        let order = order_of(vars.get(&format!("{kind}Order")));
        for (name, found) in &vars {
            let Some(id) = number(name, kind) else {
                continue;
            };
            for (path, d) in found {
                let mut entry = blank(BOOT_FIELDS);
                entry.insert("entry".into(), json!(name));
                entry.insert("kind".into(), json!(kind));
                entry.insert("source".into(), json!(path));
                // EFI_LOAD_OPTION: attributes, the path's length, the
                // description (UTF-16, nul-ended), the path, then data.
                let attributes = u32_at(d, 0).unwrap_or(0);
                let path_length = u16_at(d, 4).unwrap_or(0) as usize;
                let mut at = 6;
                while at + 1 < d.len() && (d[at] != 0 || d[at + 1] != 0) {
                    at += 2;
                }
                let description = utf16(d.get(6..at).unwrap_or_default());
                at = (at + 2).min(d.len());
                let path_end = (at + path_length).min(d.len());
                let (text, partition, file) = device_path(&d[at..path_end]);
                entry.insert("description".into(), json!(description));
                entry.insert("active".into(), json!(attributes & 1 != 0));
                entry.insert("hidden".into(), json!(attributes & 8 != 0));
                entry.insert(
                    "order".into(),
                    json!(order.iter().position(|&n| n == id).map(|i| i + 1)),
                );
                let is_boot = kind == "Boot";
                entry.insert("current".into(), json!(is_boot && current == Some(id)));
                entry.insert("next".into(), json!(is_boot && next == Some(id)));
                entry.insert("device_path".into(), json!(text));
                entry.insert("partition_guid".into(), json!(partition));
                entry.insert("file_path".into(), json!(file));
                let data = &d[path_end..];
                entry.insert(
                    "optional_data".into(),
                    json!((!data.is_empty()).then(|| hex(data))),
                );
                out.push(Value::Object(entry));
            }
        }
    }
    out
}

pub struct SecureBoot;

impl LiveCollector for SecureBoot {
    fn artifact_id(&self) -> &'static str {
        "secure_boot"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        SECURE_BOOT_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let lockdown = std::fs::read_to_string("/sys/kernel/security/lockdown").ok();
        if !std::path::Path::new(VARIABLES).is_dir() {
            // Started by a BIOS, or efivarfs not mounted: only lockdown.
            return Ok(secure_boot("/nonexistent", "/nonexistent", lockdown));
        }
        Ok(secure_boot(VARIABLES, MOK_VARIABLES, lockdown))
    }
}

pub struct UefiBootEntries;

impl LiveCollector for UefiBootEntries {
    fn artifact_id(&self) -> &'static str {
        "uefi_boot_entries"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        BOOT_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        Ok(boot_entries(VARIABLES))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const MICROSOFT: &str = "77fa9abd-0359-4d32-bd60-28f4e78f784b";

    fn guid_bytes(text: &str) -> Vec<u8> {
        let parts: Vec<&str> = text.split('-').collect();
        let mut out = Vec::new();
        out.extend(u32::from_str_radix(parts[0], 16).unwrap().to_le_bytes());
        out.extend(u16::from_str_radix(parts[1], 16).unwrap().to_le_bytes());
        out.extend(u16::from_str_radix(parts[2], 16).unwrap().to_le_bytes());
        let rest = format!("{}{}", parts[3], parts[4]);
        for i in (0..16).step_by(2) {
            out.push(u8::from_str_radix(&rest[i..i + 2], 16).unwrap());
        }
        out
    }

    fn utf16z(text: &str) -> Vec<u8> {
        let mut out: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        out.extend([0, 0]);
        out
    }

    fn write(dir: &std::path::Path, name: &str, data: &[u8]) {
        let mut bytes = vec![7, 0, 0, 0];
        bytes.extend(data);
        std::fs::write(
            dir.join(format!("{name}-8be4df61-93ca-11d2-aa0d-00e098032b8c")),
            bytes,
        )
        .unwrap();
    }

    #[test]
    fn guids_are_written_as_the_firmware_means_them() {
        let bytes = guid_bytes(MICROSOFT);
        assert_eq!(guid(&bytes), MICROSOFT);
    }

    #[test]
    fn settings_and_hash_lists_are_read() {
        let dir = std::env::temp_dir().join(format!("fsk-efi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write(&dir, "SecureBoot", &[0]);
        write(&dir, "SetupMode", &[1]);
        // A dbx with two SHA-256 hashes, owned by Microsoft.
        let mut list = guid_bytes("c1c41626-504c-4092-aca9-41f936934328");
        let size = 16 + 32;
        list.extend(((28 + 2 * size) as u32).to_le_bytes());
        list.extend(0u32.to_le_bytes());
        list.extend((size as u32).to_le_bytes());
        for fill in [0xaa, 0xbb] {
            list.extend(guid_bytes(MICROSOFT));
            list.extend([fill; 32]);
        }
        write(&dir, "dbx", &list);
        let entries = secure_boot(
            dir.to_str().unwrap(),
            "/nonexistent",
            Some("none [integrity] confidentiality\n".into()),
        );
        let _ = std::fs::remove_dir_all(&dir);
        for entry in &entries {
            assert_eq!(entry.as_object().unwrap().len(), SECURE_BOOT_FIELDS.len());
        }
        let find = |v: &str| entries.iter().find(|e| e["variable"] == v).unwrap();
        assert_eq!(find("SecureBoot")["value"], "0");
        assert!(find("SecureBoot")["concern"].is_string());
        assert!(find("SetupMode")["concern"].is_string());
        assert_eq!(find("lockdown")["value"], "integrity");
        assert_eq!(find("lockdown")["concern"], Value::Null);
        let hashes: Vec<&Value> = entries.iter().filter(|e| e["variable"] == "dbx").collect();
        assert_eq!(hashes.len(), 2);
        assert_eq!(hashes[0]["signature_type"], "sha256");
        assert_eq!(hashes[0]["owner"], MICROSOFT);
        assert_eq!(hashes[1]["hash"], "bb".repeat(32));
    }

    #[test]
    fn boot_options_with_their_disk_and_file() {
        let dir = std::env::temp_dir().join(format!("fsk-efiboot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // HD(15,GPT,...)/File(\EFI\lab\shimx64.efi)
        let partition = "69f35c6b-98ba-4835-9f9b-ccb60ba002e6";
        let mut hd = vec![4, 1, 42, 0];
        hd.extend(15u32.to_le_bytes());
        hd.extend(0x2800u64.to_le_bytes());
        hd.extend(0x35000u64.to_le_bytes());
        hd.extend(guid_bytes(partition));
        hd.extend([2, 2]);
        let name = utf16z("\\EFI\\lab\\shimx64.efi");
        let mut file = vec![4, 4];
        file.extend(((4 + name.len()) as u16).to_le_bytes());
        file.extend(&name);
        let path: Vec<u8> = [hd, file, vec![0x7f, 0xff, 4, 0]].concat();
        let mut option = 1u32.to_le_bytes().to_vec();
        option.extend((path.len() as u16).to_le_bytes());
        option.extend(utf16z("Lab Linux"));
        option.extend(&path);
        option.extend([1, 2]);
        write(&dir, "Boot0003", &option);
        write(&dir, "BootOrder", &[0, 0, 3, 0]);
        write(&dir, "BootCurrent", &[3, 0]);
        let entries = boot_entries(dir.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.as_object().unwrap().len(), BOOT_FIELDS.len());
        assert_eq!(entry["entry"], "Boot0003");
        assert_eq!(entry["description"], "Lab Linux");
        assert_eq!(entry["active"], true);
        assert_eq!(entry["order"], 2);
        assert_eq!(entry["current"], true);
        assert_eq!(entry["partition_guid"], partition);
        assert_eq!(entry["file_path"], "\\EFI\\lab\\shimx64.efi");
        assert_eq!(
            entry["device_path"],
            format!("HD(15,GPT,{partition},0x2800,0x35000)/File(\\EFI\\lab\\shimx64.efi)")
        );
        assert_eq!(entry["optional_data"], "0102");
    }
}
