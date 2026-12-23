//! `package_keys`: the OpenPGP keys a Linux machine's package managers
//! trust to sign packages, one entry for each key.
//!
//! - apt: each key in `/etc/apt/trusted.gpg` and `trusted.gpg.d`, which
//!   every source accepts, and in `/etc/apt/keyrings` and
//!   `/usr/share/keyrings`, which only a source that names the file in
//!   `signed-by` accepts.
//! - RPM: each key imported into its database (`rpm --import`, which dnf
//!   and yum do when a repository's `gpgkey` is first used), which every
//!   package is checked against; and the key files in `/etc/pki/rpm-gpg`
//!   and zypper's folder, which repositories name in `gpgkey`.
//!
//! Key files are read in armour, as binary packets, or in GnuPG's keybox
//! format. A file whose bytes are those of one already read (Debian links
//! each `.gpg` in `/usr/share/keyrings` to a `.pgp`) is read once, and the
//! other names are given in `also_at`.
//!
//!   trusted_for         `all_apt_sources`, `apt_sources_naming_it`,
//!                       `all_rpm_packages`, `repositories_naming_it`
//!   format              `armored`, `binary`, `keybox`, `rpm_database`
//!   fingerprint, key_id as `gpg` prints them, in capitals
//!   version             of the key packet: 4, or 5 or 6 for newer keys
//!   algorithm, bits, curve
//!   created, expires    UTC epoch ms; `expires` from the key's latest
//!                       self-signature, empty if it never expires
//!   revoked             true where the key carries its own revocation
//!   user_ids            each name and address the key carries
//!   subkeys             each subkey's fingerprint
//!   also_at             other files with the same bytes
//!   error

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_startup::begin;
use crate::{ParseError, Parser, SourceFile};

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
    "trusted_for",
    "format",
    "fingerprint",
    "key_id",
    "version",
    "algorithm",
    "bits",
    "curve",
    "created",
    "expires",
    "revoked",
    "user_ids",
    "subkeys",
    "also_at",
    "error",
];

fn base64(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut held, mut bits) = (0u32, 0);
    for byte in text.bytes().filter(|b| !b.is_ascii_whitespace()) {
        if byte == b'=' {
            break;
        }
        let value = ALPHABET.iter().position(|letter| *letter == byte)? as u32;
        held = held << 6 | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
        }
    }
    Some(out)
}

/// The packets of each armoured block of public keys.
fn armored(text: &str) -> Vec<Result<Vec<u8>, String>> {
    let mut found = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if !line.trim().starts_with("-----BEGIN PGP PUBLIC KEY BLOCK") {
            continue;
        }
        // Header lines (`Version:`, `Comment:`) end at an empty line; some
        // writers leave the empty line out.
        let mut body = String::new();
        let mut in_head = true;
        for line in lines.by_ref() {
            let line = line.trim();
            if line.starts_with("-----END") {
                break;
            }
            if in_head {
                if line.is_empty() {
                    in_head = false;
                    continue;
                }
                if line.contains(": ") {
                    continue;
                }
                in_head = false;
            }
            // The checksum line.
            if line.starts_with('=') {
                continue;
            }
            body.push_str(line);
        }
        found.push(base64(&body).ok_or_else(|| "a key's armour is not base64".to_string()));
    }
    found
}

/// The OpenPGP keyblocks in a GnuPG keybox file.
fn keybox(data: &[u8]) -> Vec<Vec<u8>> {
    let be32 = |at: usize| -> Option<usize> {
        Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize)
    };
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(length) = be32(at) {
        if length < 20 {
            break;
        }
        if data.get(at + 4) == Some(&2) {
            if let (Some(offset), Some(size)) = (be32(at + 8), be32(at + 12)) {
                if let Some(block) = data.get(at + offset..at + offset + size) {
                    found.push(block.to_vec());
                }
            }
        }
        at += length;
    }
    found
}

/// Each packet: its tag and body.
fn packets(mut data: &[u8]) -> Result<Vec<(u8, &[u8])>, String> {
    let mut found = Vec::new();
    while let Some(&first) = data.first() {
        if first & 0x80 == 0 {
            return Err("a packet does not begin as one".into());
        }
        let (tag, length, head) = if first & 0x40 != 0 {
            let tag = first & 0x3f;
            match data.get(1).copied() {
                Some(o) if o < 192 => (tag, o as usize, 2),
                Some(o) if o < 224 => {
                    let next = *data.get(2).ok_or("a packet's length runs past the end")?;
                    (tag, ((o as usize - 192) << 8) + next as usize + 192, 3)
                }
                Some(255) => {
                    let bytes = data
                        .get(2..6)
                        .ok_or("a packet's length runs past the end")?;
                    (
                        tag,
                        u32::from_be_bytes(bytes.try_into().unwrap()) as usize,
                        6,
                    )
                }
                _ => return Err("a packet of keys is written in parts".into()),
            }
        } else {
            let tag = (first >> 2) & 0x0f;
            match first & 3 {
                0 => (
                    tag,
                    *data.get(1).ok_or("a packet's length runs past the end")? as usize,
                    2,
                ),
                1 => {
                    let bytes = data
                        .get(1..3)
                        .ok_or("a packet's length runs past the end")?;
                    (
                        tag,
                        u16::from_be_bytes(bytes.try_into().unwrap()) as usize,
                        3,
                    )
                }
                2 => {
                    let bytes = data
                        .get(1..5)
                        .ok_or("a packet's length runs past the end")?;
                    (
                        tag,
                        u32::from_be_bytes(bytes.try_into().unwrap()) as usize,
                        5,
                    )
                }
                _ => (tag, data.len() - 1, 1),
            }
        };
        let body = data
            .get(head..head + length)
            .ok_or("a packet runs past the end")?;
        found.push((tag, body));
        data = &data[head + length..];
    }
    Ok(found)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}

fn sha1(bytes: &[u8]) -> String {
    forensickle_core::hash::hash_reader_all(bytes)
        .map(|hashes| hashes.sha1.to_uppercase())
        .unwrap_or_default()
}

fn curve_name(oid: &[u8]) -> (String, Option<u64>) {
    let (name, bits) = match oid {
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] => ("nistp256", 256),
        [0x2B, 0x81, 0x04, 0x00, 0x22] => ("nistp384", 384),
        [0x2B, 0x81, 0x04, 0x00, 0x23] => ("nistp521", 521),
        [0x2B, 0x81, 0x04, 0x00, 0x0A] => ("secp256k1", 256),
        [0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01] => ("ed25519", 255),
        [0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01] => ("cv25519", 255),
        [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07] => ("brainpoolP256r1", 256),
        [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B] => ("brainpoolP384r1", 384),
        [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D] => ("brainpoolP512r1", 512),
        _ => return (hex(oid), None),
    };
    (name.to_string(), Some(bits))
}

/// What a key packet says of itself.
struct Key {
    version: u8,
    fingerprint: String,
    key_id: String,
    algorithm: String,
    bits: Option<u64>,
    curve: Option<String>,
    created: u32,
}

fn key(body: &[u8]) -> Result<Key, String> {
    let version = *body.first().ok_or("a key packet is empty")?;
    let created = u32::from_be_bytes(
        body.get(1..5)
            .ok_or("a key packet ends early")?
            .try_into()
            .unwrap(),
    );
    let (algorithm_at, fingerprint, key_id) = match version {
        4 => {
            let mut hashed = vec![0x99, (body.len() >> 8) as u8, body.len() as u8];
            hashed.extend_from_slice(body);
            let fingerprint = sha1(&hashed);
            let id = fingerprint[fingerprint.len().saturating_sub(16)..].to_string();
            (5, fingerprint, id)
        }
        5 | 6 => {
            let mut hashed = vec![if version == 6 { 0x9b } else { 0x9a }];
            hashed.extend_from_slice(&(body.len() as u32).to_be_bytes());
            hashed.extend_from_slice(body);
            let fingerprint = sha256(&hashed);
            let id = fingerprint[..16].to_string();
            (5, fingerprint, id)
        }
        // Version 3, of keys from the last century: its fingerprint is of
        // MD5, not worked out here.
        other => return Err(format!("a key of version {other} is not read")),
    };
    let algorithm = *body.get(algorithm_at).ok_or("a key packet ends early")?;
    // Versions 5 and 6 give the key material's length before it.
    let material = body
        .get(algorithm_at + 1 + if version == 4 { 0 } else { 4 }..)
        .unwrap_or_default();
    let mpi_bits = || {
        material
            .get(..2)
            .map(|b| u64::from(u16::from_be_bytes([b[0], b[1]])))
    };
    let curve = || {
        let length = *material.first()? as usize;
        material.get(1..1 + length).map(curve_name)
    };
    let (name, bits, curve) = match algorithm {
        1..=3 => ("rsa", mpi_bits(), None),
        16 | 20 => ("elgamal", mpi_bits(), None),
        17 => ("dsa", mpi_bits(), None),
        18 | 19 | 22 => {
            let (curve, bits) = curve().map_or((None, None), |(c, b)| (Some(c), b));
            (
                match algorithm {
                    18 => "ecdh",
                    19 => "ecdsa",
                    _ => "eddsa",
                },
                bits,
                curve,
            )
        }
        25 => ("x25519", Some(255), None),
        26 => ("x448", Some(448), None),
        27 => ("ed25519", Some(255), None),
        28 => ("ed448", Some(448), None),
        _ => ("unknown", None, None),
    };
    let algorithm = if name == "unknown" {
        algorithm.to_string()
    } else {
        name.to_string()
    };
    Ok(Key {
        version,
        fingerprint,
        key_id,
        algorithm,
        bits,
        curve,
        created,
    })
}

/// A signature's type, when it was made, who made it (a key ID or the
/// end of a fingerprint), and the key expiry it sets, in seconds after
/// the key was made.
struct Signature {
    kind: u8,
    created: Option<u32>,
    issuer: Option<String>,
    key_expires: Option<u32>,
}

fn signature(body: &[u8]) -> Option<Signature> {
    match *body.first()? {
        3 => Some(Signature {
            kind: *body.get(2)?,
            created: Some(u32::from_be_bytes(body.get(3..7)?.try_into().ok()?)),
            issuer: Some(hex(body.get(7..15)?)),
            key_expires: None,
        }),
        version @ 4..=6 => {
            let kind = *body.get(1)?;
            let wide = version != 4;
            let length = |at: usize| -> Option<(usize, usize)> {
                if wide {
                    Some((
                        u32::from_be_bytes(body.get(at..at + 4)?.try_into().ok()?) as usize,
                        4,
                    ))
                } else {
                    Some((
                        u16::from_be_bytes(body.get(at..at + 2)?.try_into().ok()?) as usize,
                        2,
                    ))
                }
            };
            let (hashed, size) = length(4)?;
            let hashed_at = 4 + size;
            let hashed_area = body.get(hashed_at..hashed_at + hashed)?;
            let (unhashed, size2) = length(hashed_at + hashed)?;
            let unhashed_at = hashed_at + hashed + size2;
            let unhashed_area = body
                .get(unhashed_at..unhashed_at + unhashed)
                .unwrap_or_default();
            let mut found = Signature {
                kind,
                created: None,
                issuer: None,
                key_expires: None,
            };
            for (area, trusted) in [(hashed_area, true), (unhashed_area, false)] {
                let mut rest = area;
                while let Some(&first) = rest.first() {
                    let (length, head) = match first {
                        o if o < 192 => (o as usize, 1),
                        o if o < 255 => {
                            (((o as usize - 192) << 8) + *rest.get(1)? as usize + 192, 2)
                        }
                        _ => (
                            u32::from_be_bytes(rest.get(1..5)?.try_into().ok()?) as usize,
                            5,
                        ),
                    };
                    let packet = rest.get(head..head + length)?;
                    let (kind, data) = (packet.first()? & 0x7f, &packet[1..]);
                    match kind {
                        2 if trusted => {
                            found.created =
                                Some(u32::from_be_bytes(data.get(..4)?.try_into().ok()?));
                        }
                        9 if trusted => {
                            found.key_expires =
                                Some(u32::from_be_bytes(data.get(..4)?.try_into().ok()?));
                        }
                        16 => found.issuer = Some(hex(data.get(..8)?)),
                        33 => found.issuer = data.get(1..).map(hex),
                        _ => {}
                    }
                    rest = &rest[head + length..];
                }
            }
            Some(found)
        }
        _ => None,
    }
}

/// Whether a signature was made by the key with this fingerprint.
fn by(signature: &Signature, primary: &Key) -> bool {
    signature.issuer.as_deref().is_some_and(|issuer| {
        primary.fingerprint.ends_with(issuer) || primary.fingerprint.starts_with(issuer)
    })
}

/// A key being read: its entry so far, its packet, what follows it, its
/// latest self-signatures' time and expiry, over a user ID and over the
/// key itself, whether it revokes itself,
/// and whether the packets now are those of a subkey.
struct Building {
    entry: Map<String, Value>,
    key: Key,
    user_ids: Vec<String>,
    subkeys: Vec<String>,
    latest: Option<(u32, Option<u32>)>,
    direct: Option<(u32, Option<u32>)>,
    revoked: bool,
    in_subkeys: bool,
}

/// An entry for each key of a run of packets.
fn keys(
    source: &SourceFile,
    data: &[u8],
    format: &str,
    trusted_for: &str,
    entries: &mut Vec<Value>,
) {
    let start = || {
        let mut entry = begin(source, FIELDS);
        entry.insert("format".into(), json!(format));
        entry.insert("trusted_for".into(), json!(trusted_for));
        entry
    };
    let packets = match packets(data) {
        Ok(packets) => packets,
        Err(why) => {
            let mut entry = start();
            entry.insert("error".into(), json!(why));
            entries.push(Value::Object(entry));
            return;
        }
    };
    let mut current: Option<Building> = None;
    let finish = |current: Option<Building>, entries: &mut Vec<Value>| {
        if let Some(Building {
            mut entry,
            key,
            user_ids,
            subkeys,
            latest,
            direct,
            revoked,
            ..
        }) = current
        {
            let created = i64::from(key.created) * 1000;
            entry.insert("fingerprint".into(), json!(key.fingerprint));
            entry.insert("key_id".into(), json!(key.key_id));
            entry.insert("version".into(), json!(key.version));
            entry.insert("algorithm".into(), json!(key.algorithm));
            entry.insert("bits".into(), json!(key.bits));
            entry.insert("curve".into(), json!(key.curve));
            entry.insert("created".into(), json!(created));
            // A version 4 key's life is that of its latest self-signature
            // over a user ID, as `gpg` reads it; a version 6 key's is that
            // of its signature over itself (RFC 9580).
            let latest = if key.version >= 6 {
                direct.or(latest)
            } else {
                latest.or(direct)
            };
            let expires = latest
                .and_then(|(_, seconds)| seconds)
                .filter(|seconds| *seconds > 0)
                .map(|seconds| created + i64::from(seconds) * 1000);
            entry.insert("expires".into(), json!(expires));
            entry.insert("revoked".into(), json!(revoked));
            entry.insert("user_ids".into(), json!(user_ids));
            entry.insert("subkeys".into(), json!(subkeys));
            entries.push(Value::Object(entry));
        }
    };
    for (tag, body) in packets {
        match tag {
            6 => {
                finish(current.take(), entries);
                match key(body) {
                    Ok(primary) => {
                        current = Some(Building {
                            entry: start(),
                            key: primary,
                            user_ids: Vec::new(),
                            subkeys: Vec::new(),
                            latest: None,
                            direct: None,
                            revoked: false,
                            in_subkeys: false,
                        });
                    }
                    Err(why) => {
                        let mut entry = start();
                        entry.insert("error".into(), json!(why));
                        entries.push(Value::Object(entry));
                    }
                }
            }
            13 => {
                if let Some(current) = current.as_mut() {
                    current
                        .user_ids
                        .push(String::from_utf8_lossy(body).into_owned());
                    current.in_subkeys = false;
                }
            }
            14 => {
                if let Some(current) = current.as_mut() {
                    if let Ok(subkey) = key(body) {
                        current.subkeys.push(subkey.fingerprint);
                    }
                    // Signatures after a subkey bind it, and say nothing of
                    // the primary key's life.
                    current.in_subkeys = true;
                }
            }
            2 => {
                let Some(current) = current.as_mut() else {
                    continue;
                };
                let Some(signature) = signature(body) else {
                    continue;
                };
                if !by(&signature, &current.key) || current.in_subkeys {
                    continue;
                }
                match signature.kind {
                    0x20 => current.revoked = true,
                    kind @ (0x10..=0x13 | 0x1f) => {
                        let made = signature.created.unwrap_or(0);
                        let slot = if kind == 0x1f {
                            &mut current.direct
                        } else {
                            &mut current.latest
                        };
                        if slot.is_none_or(|(latest, _)| made >= latest) {
                            *slot = Some((made, signature.key_expires));
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    finish(current.take(), entries);
}

fn trusted_for(path: &str) -> &'static str {
    if path == "/etc/apt/trusted.gpg" || path.starts_with("/etc/apt/trusted.gpg.d/") {
        "all_apt_sources"
    } else if path.starts_with("/etc/apt/") || path.starts_with("/usr/share/keyrings/") {
        "apt_sources_naming_it"
    } else {
        "repositories_naming_it"
    }
}

pub struct PackageKeys;

impl Parser for PackageKeys {
    fn artifact_id(&self) -> &'static str {
        "package_keys"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        // The first name each set of bytes was read under, and where in
        // `entries` its rows are.
        let mut seen: HashMap<Vec<u8>, (usize, usize)> = HashMap::new();
        for source in sources {
            let path = source.original_path.as_str();
            let name = path.rsplit('/').next().unwrap_or(path);
            if crate::sqlite::is_side_file(name) {
                continue;
            }
            if path.starts_with("/var/lib/rpm/") {
                match crate::linux_rpm::imported_keys(sources, source)? {
                    Ok(found) => {
                        for (number, key) in found {
                            match key {
                                Ok(text) => {
                                    for block in armored(&text) {
                                        match block {
                                            Ok(data) => keys(
                                                source,
                                                &data,
                                                "rpm_database",
                                                "all_rpm_packages",
                                                &mut entries,
                                            ),
                                            Err(why) => {
                                                let mut entry = begin(source, FIELDS);
                                                entry.insert(
                                                    "error".into(),
                                                    json!(format!("package {number}: {why}")),
                                                );
                                                entries.push(Value::Object(entry));
                                            }
                                        }
                                    }
                                }
                                Err(why) => {
                                    let mut entry = begin(source, FIELDS);
                                    entry.insert(
                                        "error".into(),
                                        json!(format!("package {number}: {why}")),
                                    );
                                    entries.push(Value::Object(entry));
                                }
                            }
                        }
                    }
                    Err(why) => {
                        let mut entry = begin(source, FIELDS);
                        entry.insert("error".into(), json!(why));
                        entries.push(Value::Object(entry));
                    }
                }
                continue;
            }
            let data = bytes_of(source)?;
            if let Some((from, to)) = seen.get(&data) {
                for entry in &mut entries[*from..*to] {
                    if let Some(list) = entry.get_mut("also_at") {
                        match list {
                            Value::Array(paths) => paths.push(json!(path)),
                            other => *other = json!([path]),
                        }
                    }
                }
                continue;
            }
            let from = entries.len();
            let trust = trusted_for(path);
            let text = String::from_utf8_lossy(&data);
            if text.contains("-----BEGIN PGP PUBLIC KEY BLOCK") {
                for block in armored(&text) {
                    match block {
                        Ok(packets) => keys(source, &packets, "armored", trust, &mut entries),
                        Err(why) => {
                            let mut entry = begin(source, FIELDS);
                            entry.insert("error".into(), json!(why));
                            entries.push(Value::Object(entry));
                        }
                    }
                }
            } else if data.get(8..12) == Some(b"KBXf") {
                for block in keybox(&data) {
                    keys(source, &block, "keybox", trust, &mut entries);
                }
            } else if !data.is_empty() {
                keys(source, &data, "binary", trust, &mut entries);
            }
            seen.insert(data, (from, entries.len()));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keys made for the test with `gpg --quick-gen-key`, for made-up
    /// names; the second is revoked.
    const ARCHIVE: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEayxBlxYJKwYBBAHaRw8BAQdAdup/vQ4bdVRlbsWxHIfhDZB7uENkfcfe5Bty
dDgvRV+0KUxhYiBBcmNoaXZlIEtleSA8YXJjaGl2ZUBleGFtcGxlLmludmFsaWQ+
iJYEExYKAD4WIQRBQLn5V+thlSKHV6/rtctD3zPGDwUCayxBlwIbAwUJBbCF+QUL
CQgHAgYVCgkICwIEFgIDAQIeAQIXgAAKCRDrtctD3zPGD3VdAQCaIBK5bUqXm0JR
SZfo/vLxklZyoFEiCexhTYqEHV8bbQD/d9PoPLkGmr/k1GC0KcjOVoEyFUXGBvQm
9kwqzFFHtQ4=
=aZ75
-----END PGP PUBLIC KEY BLOCK-----
";
    const OLD: &str = "mDMEayxBlxYJKwYBBAHaRw8BAQdAqwA2bM8PoNnYZMrRM4zj6qSAyIYn39aNXuZ8utbbz2OIeAQgFgoAIBYhBLP4BQC51mHd18rwNzTSPhqkwjSVBQJrLEGXAh0AAAoJEDTSPhqkwjSVN6EA/39cDu8mgqW6Z7f4nNQCLGlySYWyyFFtAkTfoDtu68pdAP0TIGR+K+HDMpR6CJYY9ykierteEM3CHgMGWrpvDJUcArQhT2xkIExhYiBLZXkgPG9sZEBleGFtcGxlLmludmFsaWQ+iJAEExYKADgWIQSz+AUAudZh3dfK8Dc00j4apMI0lQUCayxBlwIbAwULCQgHAgYVCgkICwIEFgIDAQIeAQIXgAAKCRA00j4apMI0lffKAQD7EB/Q7Hr1GhLvGa/U4swepjzBhBkZfCCSTdYsVJvL0QD/ZfFTTMrn1tEuyT8gvm9Ok6sI48NjAQEvfTzpeWpqDQo=";

    #[test]
    fn each_key_is_an_entry_as_gpg_shows_it_and_a_copy_is_read_once() {
        let old = base64(OLD).unwrap();
        let entries = PackageKeys
            .parse(&[
                SourceFile::from_bytes(
                    "/etc/apt/trusted.gpg.d/lab.asc",
                    ARCHIVE.as_bytes().to_vec(),
                ),
                SourceFile::from_bytes("/usr/share/keyrings/old.gpg", old.clone()),
                SourceFile::from_bytes("/usr/share/keyrings/old.pgp", old),
                SourceFile::from_bytes("/etc/pki/rpm-gpg/broken", b"not a key".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("package_keys", FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let lab = &entries[0];
        // As `gpg --show-keys --with-colons` gives them.
        assert_eq!(
            lab["fingerprint"],
            "4140B9F957EB6195228757AFEBB5CB43DF33C60F"
        );
        assert_eq!(lab["key_id"], "EBB5CB43DF33C60F");
        assert_eq!(
            (&lab["algorithm"], &lab["curve"], &lab["bits"]),
            (&json!("eddsa"), &json!("ed25519"), &json!(255))
        );
        assert_eq!(lab["created"], 1_798_062_487_000i64);
        assert_eq!(lab["expires"], 1_893_517_200_000i64);
        assert_eq!(lab["revoked"], false);
        assert_eq!(
            lab["user_ids"],
            json!(["Lab Archive Key <archive@example.invalid>"])
        );
        assert_eq!(
            (&lab["trusted_for"], &lab["format"]),
            (&json!("all_apt_sources"), &json!("armored"))
        );
        let old = &entries[1];
        assert_eq!(
            old["fingerprint"],
            "B3F80500B9D661DDD7CAF03734D23E1AA4C23495"
        );
        assert_eq!(old["revoked"], true);
        assert_eq!(old["expires"], Value::Null);
        assert_eq!(
            (&old["trusted_for"], &old["format"]),
            (&json!("apt_sources_naming_it"), &json!("binary"))
        );
        assert_eq!(old["also_at"], json!(["/usr/share/keyrings/old.pgp"]));
        assert!(entries[2]["error"].is_string());
    }
}
