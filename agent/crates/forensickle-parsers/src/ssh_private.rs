//! What a private SSH key file says of itself, for `ssh_keys`.
//!
//! Three kinds of file are read:
//! - OpenSSH's own (`BEGIN OPENSSH PRIVATE KEY`), which `ssh-keygen` has
//!   written since OpenSSH 7.8. The public key and how the private part is
//!   protected are stored in the open, so the key's type and fingerprint
//!   are given even when it has a passphrase; the comment is inside the
//!   protected part, and is given only when there is no passphrase.
//! - The older PEM files (`BEGIN RSA PRIVATE KEY`, `EC`, `DSA`) and
//!   PKCS #8 (`BEGIN PRIVATE KEY`, `BEGIN ENCRYPTED PRIVATE KEY`): whether
//!   each has a passphrase and with what cipher. The type is given where
//!   the header names it.
//! - PuTTY's (`.ppk`, versions 2 and 3): its type, protection, comment and
//!   public key, all stored in the open.
//!
//! The key itself is not given in the results: the file travels in the
//! package when the profile keeps a copy of it.

use serde_json::{json, Map, Value};

use crate::mac_network::{fingerprint, from_base64, to_base64};

/// True if a file's text is a private key of a kind read here.
pub(crate) fn is_private_key(text: &str) -> bool {
    text.contains("PRIVATE KEY-----") || text.starts_with("PuTTY-User-Key-File-")
}

/// A length-prefixed string of OpenSSH's format, and what follows it.
fn string(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let body = data.get(4..4usize.checked_add(length)?)?;
    Some((body, &data[4 + length..]))
}

fn word(data: &[u8]) -> Option<(u32, &[u8])> {
    Some((
        u32::from_be_bytes(data.get(..4)?.try_into().ok()?),
        data.get(4..)?,
    ))
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The base64 between a PEM block's header and footer, past any header
/// lines (`Proc-Type:`, `DEK-Info:`).
fn pem_body(text: &str) -> String {
    text.lines()
        .skip_while(|line| !line.starts_with("-----BEGIN"))
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .filter(|line| !line.contains(':'))
        .map(str::trim)
        .collect()
}

/// How many private fields each key type stores before its comment, in
/// OpenSSH's format, after the key type's own name.
fn fields_before_comment(kind: &str) -> Option<usize> {
    Some(match kind {
        "ssh-ed25519" => 2,
        "ssh-rsa" => 6,
        "ssh-dss" => 5,
        kind if kind.starts_with("ecdsa-sha2-") => 3,
        _ => return None,
    })
}

fn openssh(text: &str, entry: &mut Map<String, Value>) -> Result<(), String> {
    let bad = |what: &str| format!("the key's {what} could not be read");
    let data = from_base64(&pem_body(text)).ok_or_else(|| bad("text"))?;
    let rest = data
        .strip_prefix(b"openssh-key-v1\0")
        .ok_or_else(|| bad("header"))?;
    let (cipher, rest) = string(rest).ok_or_else(|| bad("cipher"))?;
    let (kdf, rest) = string(rest).ok_or_else(|| bad("key derivation"))?;
    let (options, rest) = string(rest).ok_or_else(|| bad("key derivation"))?;
    let (count, rest) = word(rest).ok_or_else(|| bad("count of keys"))?;
    let (public, rest) = string(rest).ok_or_else(|| bad("public key"))?;
    let cipher = lossy(cipher);
    entry.insert("encrypted".into(), json!(cipher != "none"));
    entry.insert("cipher".into(), json!(cipher));
    entry.insert("kdf".into(), json!(lossy(kdf)));
    if let Some((_salt, after)) = string(options) {
        entry.insert("kdf_rounds".into(), json!(word(after).map(|(n, _)| n)));
    }
    if count != 1 {
        return Err(format!(
            "the file holds {count} keys, and only the first is read"
        ));
    }
    let kind = string(public).map(|(kind, _)| lossy(kind));
    let blob = to_base64(public);
    entry.insert("key_type".into(), json!(kind));
    entry.insert("fingerprint".into(), json!(fingerprint(&blob)));
    entry.insert("key".into(), json!(blob));
    // The comment, where the private part is not protected: two check
    // words, the type, its fields, then the comment.
    if cipher == "none" {
        let (private, _) = string(rest).ok_or_else(|| bad("private part"))?;
        let (_, private) = word(private).ok_or_else(|| bad("private part"))?;
        let (_, private) = word(private).ok_or_else(|| bad("private part"))?;
        let (kind, mut private) = string(private).ok_or_else(|| bad("private part"))?;
        if let Some(fields) = fields_before_comment(&lossy(kind)) {
            for _ in 0..fields {
                private = string(private).ok_or_else(|| bad("private part"))?.1;
            }
            let (comment, _) = string(private).ok_or_else(|| bad("comment"))?;
            entry.insert(
                "comment".into(),
                json!((!comment.is_empty()).then(|| lossy(comment))),
            );
        }
    }
    Ok(())
}

fn pem(text: &str, entry: &mut Map<String, Value>) {
    let header = text
        .lines()
        .find(|line| line.starts_with("-----BEGIN"))
        .unwrap_or("");
    let (format, kind) = if header.contains("BEGIN RSA PRIVATE KEY") {
        ("pem", Some("ssh-rsa"))
    } else if header.contains("BEGIN DSA PRIVATE KEY") {
        ("pem", Some("ssh-dss"))
    } else if header.contains("BEGIN EC PRIVATE KEY") {
        ("pem", Some("ecdsa"))
    } else {
        ("pkcs8", None)
    };
    entry.insert("format".into(), json!(format));
    entry.insert("key_type".into(), json!(kind));
    // An older PEM file names its cipher in a header line; PKCS #8 says
    // only that it is protected.
    let cipher = text
        .lines()
        .find_map(|line| line.strip_prefix("DEK-Info:"))
        .map(|info| info.trim().split(',').next().unwrap_or("").to_string());
    let encrypted =
        text.contains("Proc-Type: 4,ENCRYPTED") || header.contains("BEGIN ENCRYPTED PRIVATE KEY");
    entry.insert("encrypted".into(), json!(encrypted));
    entry.insert(
        "cipher".into(),
        json!(cipher.or_else(|| (!encrypted).then(|| "none".to_string()))),
    );
}

fn putty(text: &str, entry: &mut Map<String, Value>) -> Result<(), String> {
    let mut lines = text.lines();
    let mut public = String::new();
    while let Some(line) = lines.next() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name {
            name if name.starts_with("PuTTY-User-Key-File-") => {
                entry.insert("key_type".into(), json!(value));
            }
            "Encryption" => {
                entry.insert("encrypted".into(), json!(value != "none"));
                entry.insert("cipher".into(), json!(value));
            }
            "Key-Derivation" => {
                entry.insert("kdf".into(), json!(value));
            }
            "Argon2-Passes" => {
                entry.insert("kdf_rounds".into(), json!(value.parse::<u64>().ok()));
            }
            "Comment" => {
                entry.insert(
                    "comment".into(),
                    json!((!value.is_empty()).then_some(value)),
                );
            }
            "Public-Lines" => {
                let count: usize = value
                    .parse()
                    .map_err(|_| "the count of the public key's lines is not a number")?;
                public = lines.by_ref().take(count).map(str::trim).collect();
            }
            _ => {}
        }
    }
    if !public.is_empty() {
        entry.insert("fingerprint".into(), json!(fingerprint(&public)));
        entry.insert("key".into(), json!(public));
    }
    Ok(())
}

/// What a private key file says of itself, into `entry`.
pub(crate) fn read(text: &str, entry: &mut Map<String, Value>) -> Result<(), String> {
    entry.insert("kind".into(), json!("private"));
    if text.starts_with("PuTTY-User-Key-File-") {
        entry.insert("format".into(), json!("putty"));
        putty(text, entry)
    } else if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        entry.insert("format".into(), json!("openssh"));
        openssh(text, entry)
    } else {
        pem(text, entry);
        Ok(())
    }
}
