//! `vnc_config`: how the VNC servers on a Linux machine are set up, who
//! connected to them, and their passwords. A VNC server gives whoever
//! connects the desktop it serves; its `xstartup` script runs at every
//! start of the server, which makes it a place to stay on the machine as
//! well as a way in.
//!
//! Read from each person's `~/.vnc` and `~/.config/tigervnc` (TigerVNC,
//! TightVNC, x11vnc and RealVNC keep their files there): the start-up
//! script (`xstartup`), the settings (`config`), the password file
//! (`passwd`), and the servers' logs, which record each connection; and
//! the machine's own TigerVNC settings and its map of displays to users
//! (`/etc/tigervnc`).
//!
//! The password file holds the password encrypted with DES under a key
//! that is the same in every VNC program and published in their source:
//! it is given decoded, as rclone's are in `credential_files`.
//!
//! One entry for each setting, script, password file and logged event:
//!   program       `vnc` (any of them; most share these files),
//!                 `tigervnc` for `/etc/tigervnc` and `~/.config/tigervnc`
//!   form          `setting`, `display` (a display and the user it is
//!                 started for, in vncserver.users), `startup_script`,
//!                 `password`, or `connection` (a logged event)
//!   setting       a setting's name, or a display (`:1`)
//!   value         a setting's value or a display's user, as stored; a
//!                 script whole; a password file's bytes as hex
//!   password      the password, decoded
//!   view_only_password
//!                 the second password a TigerVNC file can hold, for
//!                 viewing only
//!   event         a logged event: `accepted`, `closed`, or
//!                 `auth_failure`
//!   peer          the address and port of whoever connected
//!   time          when, as the log writes it (local time)
//!   concern       a server that asks no password (`SecurityTypes=None`),
//!                 or a start-up script that runs something from a folder
//!                 anyone can write to, fetches a script, decodes base64
//!                 or wires a shell to the network
//!   sha256        a script's hash
//!   line          the line it is on

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed, file_name};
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
    "program",
    "form",
    "setting",
    "value",
    "password",
    "view_only_password",
    "event",
    "peer",
    "time",
    "concern",
    "sha256",
    "line",
    "error",
];

pub struct VncConfig;

// ------------------------------------------------------------------ DES

const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const SHIFTS: [u8; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const S: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// The bits of `input` (counted from 1 at the top of a `width`-bit
/// number) in the order `table` gives.
fn permute(input: u64, width: u32, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &position in table {
        out = (out << 1) | ((input >> (width - position as u32)) & 1);
    }
    out
}

fn subkeys(key: u64) -> [u64; 16] {
    let permuted = permute(key, 64, &PC1);
    let (mut c, mut d) = ((permuted >> 28) & 0x0fff_ffff, permuted & 0x0fff_ffff);
    let mut out = [0u64; 16];
    for (round, shift) in SHIFTS.iter().enumerate() {
        let shift = *shift as u32;
        c = ((c << shift) | (c >> (28 - shift))) & 0x0fff_ffff;
        d = ((d << shift) | (d >> (28 - shift))) & 0x0fff_ffff;
        out[round] = permute((c << 28) | d, 56, &PC2);
    }
    out
}

fn feistel(right: u32, key: u64) -> u32 {
    let expanded = permute(right as u64, 32, &E) ^ key;
    let mut out = 0u32;
    for (index, box_) in S.iter().enumerate() {
        let six = ((expanded >> (42 - 6 * index)) & 0x3f) as usize;
        let row = ((six & 0x20) >> 4) | (six & 1);
        let column = (six >> 1) & 0xf;
        out = (out << 4) | box_[row * 16 + column] as u32;
    }
    permute(out as u64, 32, &P) as u32
}

/// One block through DES, decrypting if asked.
pub(crate) fn des(block: u64, key: u64, decrypt: bool) -> u64 {
    let keys = subkeys(key);
    let permuted = permute(block, 64, &IP);
    let (mut left, mut right) = ((permuted >> 32) as u32, permuted as u32);
    for round in 0..16 {
        let k = if decrypt {
            keys[15 - round]
        } else {
            keys[round]
        };
        let next = left ^ feistel(right, k);
        left = right;
        right = next;
    }
    permute(((right as u64) << 32) | left as u64, 64, &FP)
}

/// The key every VNC program uses for its password file, as standard DES
/// takes it (the published one, with each byte's bits reversed).
const VNC_KEY: u64 = 0xe84a_d660_c472_1ae0;

/// The password in eight bytes of a VNC password file.
fn vnc_password(block: &[u8]) -> Option<String> {
    let bytes: [u8; 8] = block.get(..8)?.try_into().ok()?;
    let plain = des(u64::from_be_bytes(bytes), VNC_KEY, true).to_be_bytes();
    let end = plain.iter().position(|&b| b == 0).unwrap_or(8);
    Some(String::from_utf8_lossy(&plain[..end]).into_owned())
}

// --------------------------------------------------------------- reading

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A line of an Xvnc log that begins a moment: `Thu Dec 24 11:00:01 2026`.
fn is_time(line: &str) -> bool {
    let parts: Vec<&str> = line.split_whitespace().collect();
    parts.len() == 5
        && parts[0].len() == 3
        && parts[1].len() == 3
        && parts[3].len() == 8
        && parts[3].as_bytes()[2] == b':'
        && parts[4].len() == 4
        && parts[4].bytes().all(|b| b.is_ascii_digit())
}

fn log(text: &str, row: &mut dyn FnMut(Map<String, Value>)) {
    let mut time: Option<String> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if is_time(line) {
            time = Some(line.to_string());
            continue;
        }
        // Older servers write `accepted` and `Authentication failure`,
        // newer ones `Accepted` and `Authentication failed`; a failure is
        // logged twice, and only the `closing <peer>:` line names who.
        let lower = line.to_ascii_lowercase();
        let after = |marker: &str| {
            lower
                .find(marker)
                .map(|at| line[at + marker.len()..].split_whitespace().next())
        };
        let (event, peer) = if let Some(peer) = after("connections: accepted:") {
            ("accepted", peer)
        } else if let Some(peer) = after("connections: closed:") {
            ("closed", peer)
        } else if lower.contains("authentication fail") && lower.contains("closing ") {
            let at = lower.find("closing ").unwrap_or(0) + "closing ".len();
            ("auth_failure", line[at..].split(": ").next())
        } else {
            continue;
        };
        let mut entry = Map::new();
        entry.insert("form".into(), json!("connection"));
        entry.insert("event".into(), json!(event));
        entry.insert("peer".into(), json!(peer));
        entry.insert("time".into(), json!(time));
        entry.insert("value".into(), json!(line));
        entry.insert("line".into(), json!(index + 1));
        row(entry);
    }
}

fn settings(text: &str, users: bool, row: &mut dyn FnMut(Map<String, Value>)) {
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        // Older TigerVNC (and Debian's) writes these files in Perl,
        // `$name = "value";`, ending with Perl's `1;`.
        if line.is_empty() || line.starts_with('#') || line == "1;" {
            continue;
        }
        let perl = line.starts_with('$');
        let line = if perl {
            line[1..].trim_end_matches(';').trim_end()
        } else {
            line
        };
        let (key, value) = match line.split_once('=') {
            Some((k, v)) => {
                let v = v.trim();
                let v = if perl {
                    v.strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .or_else(|| v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                        .unwrap_or(v)
                } else {
                    v
                };
                (k.trim(), Some(v))
            }
            None => (line, None),
        };
        let open = key.eq_ignore_ascii_case("securitytypes")
            && value.is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("none")));
        let mut entry = Map::new();
        entry.insert(
            "form".into(),
            json!(if users { "display" } else { "setting" }),
        );
        entry.insert("setting".into(), json!(key));
        entry.insert("value".into(), json!(value));
        entry.insert(
            "concern".into(),
            json!(open.then_some("anyone who reaches the server is let in without a password")),
        );
        entry.insert("line".into(), json!(index + 1));
        row(entry);
    }
}

impl Parser for VncConfig {
    fn artifact_id(&self) -> &'static str {
        "vnc_config"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let path = source.original_path.as_str();
            let bytes = match bytes_of(source) {
                Ok(bytes) => bytes,
                Err(why) => {
                    entries.push(failed(source, FIELDS, why.to_string()));
                    continue;
                }
            };
            let program = if path.contains("tigervnc") {
                "tigervnc"
            } else {
                "vnc"
            };
            let mut row = |own: Map<String, Value>| {
                let mut entry = begin(source, FIELDS);
                entry.insert("program".into(), json!(program));
                entry.extend(own);
                entries.push(Value::Object(entry));
            };
            let name = file_name(path);
            let text = String::from_utf8_lossy(&bytes);
            if name == "passwd" {
                let mut entry = Map::new();
                entry.insert("form".into(), json!("password"));
                entry.insert("value".into(), json!(hex(&bytes)));
                entry.insert("password".into(), json!(vnc_password(&bytes)));
                entry.insert(
                    "view_only_password".into(),
                    json!(bytes.get(8..16).and_then(vnc_password)),
                );
                row(entry);
            } else if name == "xstartup" {
                let concern = text
                    .lines()
                    .filter(|l| !l.trim_start().starts_with('#'))
                    .find_map(crate::linux_concern::command_concern);
                let mut entry = Map::new();
                entry.insert("form".into(), json!("startup_script"));
                entry.insert("value".into(), json!(text));
                entry.insert("concern".into(), json!(concern));
                entry.insert(
                    "sha256".into(),
                    json!(forensickle_core::hash::hex(&Sha256::digest(&bytes))),
                );
                row(entry);
            } else if name.ends_with(".log") {
                log(&text, &mut row);
            } else {
                settings(&text, name == "vncserver.users", &mut row);
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_declared_fields;

    fn read(path: &str, bytes: &[u8]) -> Vec<Value> {
        let source = SourceFile::from_bytes(path, bytes.to_vec());
        let entries = VncConfig.parse(&[source]).unwrap();
        assert_declared_fields("vnc_config", FIELDS, &entries);
        entries
    }

    #[test]
    fn des_agrees_with_the_standard_vector() {
        let key = 0x1334_5779_9bbc_dff1;
        let cipher = des(0x0123_4567_89ab_cdef, key, false);
        assert_eq!(cipher, 0x85e8_1354_0f0a_b405);
        assert_eq!(des(cipher, key, true), 0x0123_4567_89ab_cdef);
    }

    #[test]
    fn a_password_file_is_decoded() {
        // "labpass1" and, for viewing, "view", as vncpasswd stores them.
        let mut file = Vec::new();
        for text in ["labpass1", "view"] {
            let mut block = [0u8; 8];
            block[..text.len()].copy_from_slice(text.as_bytes());
            let sealed = des(u64::from_be_bytes(block), VNC_KEY, false);
            file.extend(sealed.to_be_bytes());
        }
        let entries = read("/home/ada/.vnc/passwd", &file);
        assert_eq!(entries[0]["form"], "password");
        assert_eq!(entries[0]["password"], "labpass1");
        assert_eq!(entries[0]["view_only_password"], "view");
        assert_eq!(entries[0]["value"].as_str().unwrap().len(), 32);
    }

    #[test]
    fn settings_scripts_and_logs() {
        let entries = read(
            "/etc/tigervnc/vncserver-config-defaults",
            b"# defaults\nsession=gnome\nSecurityTypes=VncAuth,None\nlocalhost\n",
        );
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["program"], "tigervnc");
        assert_eq!(
            entries[1]["concern"],
            "anyone who reaches the server is let in without a password"
        );
        assert_eq!(entries[2]["setting"], "localhost");
        assert_eq!(entries[2]["value"], Value::Null);

        let perl = read(
            "/etc/tigervnc/vncserver-config-mandatory",
            b"# $geometry = \"1920x1200\";\n$SecurityTypes = \"None\";\n$localhost = 'no';\n1;\n",
        );
        assert_eq!(perl.len(), 2);
        assert_eq!(perl[0]["setting"], "SecurityTypes");
        assert_eq!(perl[0]["value"], "None");
        assert_eq!(
            perl[0]["concern"],
            "anyone who reaches the server is let in without a password"
        );
        assert_eq!(perl[1]["setting"], "localhost");
        assert_eq!(perl[1]["value"], "no");

        let users = read("/etc/tigervnc/vncserver.users", b":1=ada\n");
        assert_eq!(users[0]["form"], "display");
        assert_eq!(users[0]["setting"], ":1");
        assert_eq!(users[0]["value"], "ada");

        let script = read(
            "/home/ada/.vnc/xstartup",
            b"#!/bin/sh\nunset SESSION_MANAGER\n/var/tmp/.x &\nexec startxfce4\n",
        );
        assert_eq!(script[0]["form"], "startup_script");
        assert_eq!(
            script[0]["concern"],
            "runs something from a folder anyone can write to"
        );

        let logged = read(
            "/home/ada/.vnc/lab:1.log",
            b"\nXvnc TigerVNC 1.13.1 - built Jan  1 2026\n\nThu Dec 24 11:00:01 2026\n vncext:      VNC extension running!\n\nThu Dec 24 11:05:09 2026\n Connections: accepted: 192.0.2.4::53512\n VNCSConnST:  closing 192.0.2.9::40000: Authentication failure\n\nThu Dec 24 11:09:00 2026\n Connections: closed: 192.0.2.4::53512 (Clean disconnection)\n\nThu Dec 24 11:10:00 2026\n Connections: Accepted: 192.0.2.5::33060\n SConnection: Authentication error: Authentication failed\n VNCSConnST:  Closing 192.0.2.5::33060: Authentication failed\n",
        );
        assert_eq!(logged.len(), 5);
        assert_eq!(logged[3]["event"], "accepted");
        assert_eq!(logged[3]["peer"], "192.0.2.5::33060");
        assert_eq!(logged[4]["event"], "auth_failure");
        assert_eq!(logged[4]["peer"], "192.0.2.5::33060");
        assert_eq!(logged[4]["time"], "Thu Dec 24 11:10:00 2026");
        assert_eq!(logged[0]["event"], "accepted");
        assert_eq!(logged[0]["peer"], "192.0.2.4::53512");
        assert_eq!(logged[0]["time"], "Thu Dec 24 11:05:09 2026");
        assert_eq!(logged[1]["event"], "auth_failure");
        assert_eq!(logged[1]["peer"], "192.0.2.9::40000");
        assert_eq!(logged[2]["event"], "closed");
        assert_eq!(logged[2]["time"], "Thu Dec 24 11:09:00 2026");
    }
}
