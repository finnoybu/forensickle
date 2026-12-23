//! `binfmt_handlers`: the interpreters the kernel runs a file with,
//! chosen by the file's first bytes or by its name's extension
//! (`binfmt_misc`). A handler someone registers runs their program each
//! time a matching file is started, with the file as its argument, and
//! with flag `C` with the file's own rights, set-user ones included.
//!
//! Read from the kernel's list (`/proc/sys/fs/binfmt_misc/<name>`, one
//! file each) and from the files systemd-binfmt registers at boot
//! (`/etc/binfmt.d`, `/run/binfmt.d`, `/usr/lib/binfmt.d`,
//! `/usr/local/lib/binfmt.d`). Debian's `update-binfmts` keeps its own
//! files (`/var/lib/binfmts`), which are not read; what it registered is
//! in the kernel's list. One entry for each handler:
//!   source              `registered` (in the kernel now) or `config`
//!   line                in a `config` file, the line, from 1
//!   handler             its name
//!   enabled             of a registered handler
//!   match_type          `magic` (the file's bytes) or `extension`
//!   offset              where the bytes are compared, from the start
//!   magic, mask         the bytes compared and the mask, in hex
//!   extension
//!   interpreter         the program run
//!   flags               as written: `P` (keep the name given), `O` (give
//!                       it the file open), `C` (run it with the file's
//!                       rights), `F` (open the interpreter now, so that
//!                       it keeps working in a container or after the
//!                       file is gone)
//!   error               what could not be read
//!
//! The kernel's `status` (whether binfmt_misc is on) and `register` are
//! not handlers and give no entry.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::mac_startup::{begin, text_of};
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
    "source",
    "line",
    "handler",
    "enabled",
    "match_type",
    "offset",
    "magic",
    "mask",
    "extension",
    "interpreter",
    "flags",
    "error",
];

/// A configuration line's bytes field, with its `\xHH` escapes, as hex.
fn escaped_hex(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = String::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\\' && bytes.get(at + 1) == Some(&b'x') {
            if let Some(hex) = field.get(at + 2..at + 4) {
                if u8::from_str_radix(hex, 16).is_ok() {
                    out.push_str(&hex.to_lowercase());
                    at += 4;
                    continue;
                }
            }
        }
        if bytes[at] == b'\\' && bytes.get(at + 1) == Some(&b'\\') {
            out.push_str("5c");
            at += 2;
            continue;
        }
        out.push_str(&format!("{:02x}", bytes[at]));
        at += 1;
    }
    out
}

/// One registration line: `:name:type:offset:magic:mask:interpreter:flags`,
/// the first character being the separator.
fn config_line(text: &str, entry: &mut Map<String, Value>) -> Result<(), String> {
    let separator = text.chars().next().ok_or("an empty line")?;
    let parts: Vec<&str> = text[separator.len_utf8()..].split(separator).collect();
    if parts.len() < 6 {
        return Err(format!("the line has {} fields, not 6 or 7", parts.len()));
    }
    let mut put = |name: &str, value: Value| {
        entry.insert(name.into(), value);
    };
    put("handler", json!(parts[0]));
    let magic = match parts[1] {
        "M" => true,
        "E" => false,
        other => return Err(format!("the type is {other:?}, not M or E")),
    };
    put(
        "match_type",
        json!(if magic { "magic" } else { "extension" }),
    );
    if magic {
        put("offset", json!(parts[2].parse::<u64>().unwrap_or(0)));
        put("magic", json!(escaped_hex(parts[3])));
        if !parts[4].is_empty() {
            put("mask", json!(escaped_hex(parts[4])));
        }
    } else {
        put("extension", json!(parts[3]));
    }
    put("interpreter", json!(parts[5]));
    put("flags", json!(parts.get(6).copied().unwrap_or("")));
    Ok(())
}

/// A file of the kernel's list:
/// `enabled`, `interpreter <path>`, `flags: <letters>`, then
/// `offset <n>`, `magic <hex>` and `mask <hex>`, or `extension .<ext>`.
fn registered(text: &str, entry: &mut Map<String, Value>) {
    let mut put = |name: &str, value: Value| {
        entry.insert(name.into(), value);
    };
    for line in text.lines() {
        let line = line.trim();
        match line.split_once(|c: char| c == ' ' || c == ':') {
            None if line == "enabled" || line == "disabled" => {
                put("enabled", json!(line == "enabled"));
            }
            Some(("interpreter", rest)) => put("interpreter", json!(rest.trim())),
            Some(("flags", rest)) => put("flags", json!(rest.trim())),
            Some(("offset", rest)) => {
                put("match_type", json!("magic"));
                put("offset", json!(rest.trim().parse::<u64>().ok()));
            }
            Some(("magic", rest)) => {
                put("match_type", json!("magic"));
                put("magic", json!(rest.trim()));
            }
            Some(("mask", rest)) => put("mask", json!(rest.trim())),
            Some(("extension", rest)) => {
                put("match_type", json!("extension"));
                put("extension", json!(rest.trim().trim_start_matches('.')));
            }
            _ => {}
        }
    }
}

pub struct BinfmtHandlers;

impl Parser for BinfmtHandlers {
    fn artifact_id(&self) -> &'static str {
        "binfmt_handlers"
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
            let file = path.rsplit('/').next().unwrap_or(path);
            let in_kernel = path.starts_with("/proc/");
            if in_kernel && (file == "status" || file == "register") {
                continue;
            }
            let text = match text_of(source) {
                Ok(text) => text,
                Err(why) => {
                    let mut entry = begin(source, FIELDS);
                    entry.insert("error".into(), json!(why.to_string()));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            if in_kernel {
                let mut entry = begin(source, FIELDS);
                entry.insert("source".into(), json!("registered"));
                entry.insert("handler".into(), json!(file));
                registered(&text, &mut entry);
                entries.push(Value::Object(entry));
                continue;
            }
            for (index, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                let mut entry = begin(source, FIELDS);
                entry.insert("source".into(), json!("config"));
                entry.insert("line".into(), json!(index + 1));
                if let Err(why) = config_line(line, &mut entry) {
                    entry.insert("error".into(), json!(why));
                }
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handlers_in_the_kernel_and_in_the_files_that_register_them() {
        let entries = BinfmtHandlers
            .parse(&[
                SourceFile::from_bytes(
                    "/proc/sys/fs/binfmt_misc/qemu-aarch64",
                    b"enabled\ninterpreter /usr/libexec/qemu-binfmt/aarch64-binfmt-P\nflags: POCF\noffset 0\nmagic 7f454c460201010000000000000000000200b700\nmask ffffffffffffff00fffffffffffffffffeffffff\n".to_vec(),
                ),
                SourceFile::from_bytes(
                    "/proc/sys/fs/binfmt_misc/lab",
                    b"disabled\ninterpreter /tmp/.lab\nflags: C\nextension .lab\n".to_vec(),
                ),
                SourceFile::from_bytes("/proc/sys/fs/binfmt_misc/status", b"enabled\n".to_vec()),
                SourceFile::from_bytes("/proc/sys/fs/binfmt_misc/register", Vec::new()),
                SourceFile::from_bytes(
                    "/etc/binfmt.d/lab.conf",
                    b"# made up\n:DOSWin:M::MZ::/usr/bin/wine:\n|lab|E||lab||/tmp/.lab|C\n:bad:Q::x::/x:\n".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("binfmt_handlers", FIELDS, &entries);
        assert_eq!(entries.len(), 5);
        let qemu = &entries[0];
        assert_eq!(qemu["source"], "registered");
        assert_eq!(qemu["handler"], "qemu-aarch64");
        assert_eq!(qemu["enabled"], true);
        assert_eq!(qemu["match_type"], "magic");
        assert_eq!(qemu["offset"], 0);
        assert_eq!(qemu["flags"], "POCF");
        assert_eq!(qemu["mask"], "ffffffffffffff00fffffffffffffffffeffffff");
        assert_eq!(entries[1]["enabled"], false);
        assert_eq!(entries[1]["extension"], "lab");
        let wine = &entries[2];
        assert_eq!(wine["source"], "config");
        assert_eq!(wine["line"], 2);
        assert_eq!(wine["magic"], "4d5a");
        assert_eq!(wine["offset"], 0);
        assert_eq!(wine["interpreter"], "/usr/bin/wine");
        assert_eq!(entries[3]["handler"], "lab");
        assert_eq!(entries[3]["flags"], "C");
        assert!(entries[4]["error"].is_string());
    }
}
