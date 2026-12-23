//! The certificates Windows keeps in the registry: whom this machine and
//! each of its users trust.
//!
//! Windows decides whether to trust a website, a program's signature or a
//! sign-in by the certificates in its stores. A certificate added to the
//! trusted roots lets whoever holds its key sign anything and be
//! believed: programs, updates, the traffic of every site, read in the
//! middle. One added to the disallowed store turns trust off, which is
//! how a security product's signature is made to fail.
//!
//! The stores are keys in the SOFTWARE hive and in each user's hive, one
//! key for each certificate, named for its SHA-1 thumbprint:
//!
//!   machine      SOFTWARE `Microsoft\SystemCertificates\<store>`
//!   policy       SOFTWARE `Policies\Microsoft\SystemCertificates\<store>`,
//!                put there by Group Policy
//!   enterprise   SOFTWARE `Microsoft\EnterpriseCertificates\<store>`,
//!                published from the directory
//!   user         a user's `Software\Microsoft\SystemCertificates\<store>`
//!   user policy  a user's `Software\Policies\Microsoft\
//!                SystemCertificates\<store>`
//!
//! Every store is read, whatever its name. Those that matter most are
//! `ROOT` (trusted roots), `AuthRoot` (roots Microsoft distributes), `CA`
//! (intermediates), `TrustedPublisher`, `TrustedPeople`, `Disallowed` and
//! `My` (the machine's own).
//!
//! One entry for each certificate. Entry fields:
//!   source, hive_state, hive, user, user_sid
//!   location, store      which store, as above
//!   thumbprint           the key's name
//!   key_path, key_last_write
//!                        the key; its time is when the certificate was
//!                        put in the store or last touched there
//!   sha1                 the thumbprint the record itself carries
//!   sha256               the SHA-256 of the certificate
//!   friendly_name        the name given to it in the store
//!   subject, issuer      whom it names and who signed it, written with
//!                        the most particular part first (CN=..., O=...)
//!   self_signed          true where the two are the same: a root
//!   serial_number        in hex
//!   not_before, not_after
//!                        when it is valid, UTC epoch ms
//!   is_ca                whether it may sign other certificates
//!   key_usage, extended_key_usage
//!                        what it says it may be used for
//!   signature_algorithm, public_key_algorithm, key_bits
//!   subject_key_id, authority_key_id
//!                        in hex
//!   error                what of the record or the certificate could not
//!                        be read
//!
//! A user's own certificates with private keys are files in the profile
//! and are not here. Nor are the roots Windows fetches from Microsoft on
//! demand and has not yet needed.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::explorer::user_hives;
use crate::hive::{self, Key};
use crate::registry_settings::{machine_hives, under};
use crate::run_keys::HiveKind;
use crate::{ParseError, Parser, SourceFile};

pub struct CertificateStores;

const FIELDS: [&str; 28] = [
    "source",
    "hive_state",
    "hive",
    "user",
    "user_sid",
    "location",
    "store",
    "thumbprint",
    "key_path",
    "key_last_write",
    "sha1",
    "sha256",
    "friendly_name",
    "subject",
    "issuer",
    "self_signed",
    "serial_number",
    "not_before",
    "not_after",
    "is_ca",
    "key_usage",
    "extended_key_usage",
    "signature_algorithm",
    "public_key_algorithm",
    "key_bits",
    "subject_key_id",
    "authority_key_id",
    "error",
];

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// One element of a certificate: its tag and what it holds.
#[derive(Clone, Copy)]
struct Element<'a> {
    tag: u8,
    content: &'a [u8],
    /// The element whole, with its tag and length.
    whole: &'a [u8],
}

/// The element at the start of `data`, and what follows it.
fn element(data: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let tag = *data.first()?;
    // A tag that runs over more than one byte is not used in a certificate.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *data.get(1)?;
    let (length, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = data.get(2..2 + count)?;
        let length = bytes
            .iter()
            .fold(0usize, |length, &b| (length << 8) | usize::from(b));
        (length, 2 + count)
    };
    let end = header.checked_add(length)?;
    let whole = data.get(..end)?;
    Some((
        Element {
            tag,
            content: &whole[header..],
            whole,
        },
        &data[end..],
    ))
}

/// Every element inside one that holds others.
fn children(data: &[u8]) -> Option<Vec<Element<'_>>> {
    let mut found = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let (next, after) = element(rest)?;
        found.push(next);
        rest = after;
    }
    Some(found)
}

/// An object identifier as numbers with dots between.
fn oid(content: &[u8]) -> Option<String> {
    let first = *content.first()?;
    let mut parts = vec![u64::from(first / 40).min(2), 0];
    parts[1] = u64::from(first) - parts[0] * 40;
    let mut value = 0u64;
    for &byte in &content[1..] {
        value = value.checked_mul(128)? | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            parts.push(value);
            value = 0;
        }
    }
    Some(
        parts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// Text of any of the kinds a certificate writes it in.
fn string(item: &Element) -> Option<String> {
    Some(match item.tag {
        // UTF-8, and the kinds that are plain ASCII.
        12 | 18 | 19 | 22 | 26 => String::from_utf8_lossy(item.content).into_owned(),
        // Teletex, which in practice is Latin-1.
        20 => item.content.iter().map(|&b| b as char).collect(),
        30 => {
            let units: Vec<u16> = item
                .content
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        28 => item
            .content
            .chunks_exact(4)
            .filter_map(|four| {
                char::from_u32(u32::from_be_bytes([four[0], four[1], four[2], four[3]]))
            })
            .collect(),
        _ => return None,
    })
}

/// The short name of a part of a name.
fn attribute_name(id: &str) -> Option<&'static str> {
    Some(match id {
        "2.5.4.3" => "CN",
        "2.5.4.5" => "SERIALNUMBER",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "STREET",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "T",
        "2.5.4.17" => "POSTALCODE",
        "0.9.2342.19200300.100.1.25" => "DC",
        "1.2.840.113549.1.9.1" => "E",
        _ => return None,
    })
}

/// A name, the most particular part first, as it is usually written.
fn name(content: &[u8]) -> Option<String> {
    let mut parts = Vec::new();
    for set in children(content)? {
        let mut together = Vec::new();
        for pair in children(set.content)? {
            let fields = children(pair.content)?;
            let (kind, value) = (fields.first()?, fields.get(1)?);
            let id = oid(kind.content)?;
            let text = match string(value) {
                Some(text) => text
                    .chars()
                    .flat_map(|c| {
                        // The characters that would be read as part of
                        // the name's own punctuation.
                        let escape = matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';');
                        escape.then_some('\\').into_iter().chain([c])
                    })
                    .collect(),
                None => format!("#{}", hex(value.whole)),
            };
            together.push(format!("{}={text}", attribute_name(&id).unwrap_or(&id)));
        }
        parts.push(together.join("+"));
    }
    parts.reverse();
    Some(parts.join(", "))
}

fn days(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

/// A time in either of the two ways a certificate writes one, both UTC.
fn time(item: &Element) -> Option<i64> {
    let text = std::str::from_utf8(item.content).ok()?;
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (item.tag, digits.len()) {
        // Two digits for the year: 50 and after are the 1900s.
        (23, 12) => {
            let short: i64 = digits[..2].parse().ok()?;
            (
                if short >= 50 {
                    1900 + short
                } else {
                    2000 + short
                },
                &digits[2..],
            )
        }
        (24, 14) => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let part = |at: usize| rest[at..at + 2].parse::<i64>().ok();
    let (month, day, hour, minute, second) = (part(0)?, part(2)?, part(4)?, part(6)?, part(8)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    Some((((days(year, month, day) * 24 + hour) * 60 + minute) * 60 + second) * 1000)
}

fn signature_name(id: &str) -> Option<&'static str> {
    Some(match id {
        "1.2.840.113549.1.1.2" => "MD2-RSA",
        "1.2.840.113549.1.1.4" => "MD5-RSA",
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => "SHA1-RSA",
        "1.2.840.113549.1.1.11" => "SHA256-RSA",
        "1.2.840.113549.1.1.12" => "SHA384-RSA",
        "1.2.840.113549.1.1.13" => "SHA512-RSA",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.10040.4.3" => "DSA-SHA1",
        "2.16.840.1.101.3.4.3.2" => "DSA-SHA256",
        "1.2.840.10045.4.1" => "ECDSA-SHA1",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        "1.3.101.112" => "Ed25519",
        _ => return None,
    })
}

fn usage_name(id: &str) -> Option<&'static str> {
    Some(match id {
        "2.5.29.37.0" => "any purpose",
        "1.3.6.1.5.5.7.3.1" => "server authentication",
        "1.3.6.1.5.5.7.3.2" => "client authentication",
        "1.3.6.1.5.5.7.3.3" => "code signing",
        "1.3.6.1.5.5.7.3.4" => "email protection",
        "1.3.6.1.5.5.7.3.8" => "time stamping",
        "1.3.6.1.5.5.7.3.9" => "OCSP signing",
        "1.3.6.1.4.1.311.10.3.1" => "certificate trust list signing",
        "1.3.6.1.4.1.311.10.3.4" => "encrypting file system",
        "1.3.6.1.4.1.311.10.3.5" => "Windows hardware driver verification",
        "1.3.6.1.4.1.311.10.3.6" => "Windows system component verification",
        "1.3.6.1.4.1.311.10.3.12" => "document signing",
        "1.3.6.1.4.1.311.20.2.2" => "smart card logon",
        "1.3.6.1.4.1.311.61.1.1" => "kernel mode code signing",
        "1.3.6.1.4.1.311.76.6.1" => "Windows update",
        _ => return None,
    })
}

const KEY_USAGES: [&str; 9] = [
    "digital signature",
    "content commitment",
    "key encipherment",
    "data encipherment",
    "key agreement",
    "certificate signing",
    "CRL signing",
    "encipher only",
    "decipher only",
];

/// What the public key is and how long: the modulus of an RSA key, the
/// curve of an elliptic one.
fn public_key(info: &Element) -> Option<(String, Option<u64>)> {
    let parts = children(info.content)?;
    let algorithm = children(parts.first()?.content)?;
    let id = oid(algorithm.first()?.content)?;
    let bits = parts.get(1).filter(|key| key.tag == 3);
    Some(match id.as_str() {
        "1.2.840.113549.1.1.1" => {
            // The key is a string of bits that holds the modulus and the
            // exponent; the first byte counts unused bits.
            let length = bits
                .and_then(|key| element(key.content.get(1..)?))
                .and_then(|(pair, _)| children(pair.content))
                .and_then(|numbers| {
                    let modulus = numbers.first()?.content;
                    let from = modulus.iter().position(|&b| b != 0)?;
                    let top = u64::from(8 - modulus[from].leading_zeros());
                    Some((modulus.len() - from - 1) as u64 * 8 + top)
                });
            ("RSA".to_string(), length)
        }
        "1.2.840.10045.2.1" => {
            let curve = algorithm.get(1).and_then(|curve| oid(curve.content));
            let length = match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => Some(256),
                Some("1.3.132.0.34") => Some(384),
                Some("1.3.132.0.35") => Some(521),
                Some("1.3.132.0.33") => Some(224),
                _ => None,
            };
            ("ECDSA".to_string(), length)
        }
        "1.2.840.10040.4.1" => ("DSA".to_string(), None),
        "1.3.101.112" => ("Ed25519".to_string(), Some(256)),
        other => (other.to_string(), None),
    })
}

/// What a certificate says, into `entry`. An error where it stops making
/// sense; what was read before that is kept.
pub(crate) fn certificate(der: &[u8], entry: &mut Map<String, Value>) -> Result<(), String> {
    let bad = |what: &str| format!("the certificate's {what} could not be read");
    let (outer, _) = element(der).ok_or_else(|| bad("outline"))?;
    let parts = children(outer.content).ok_or_else(|| bad("outline"))?;
    let body = parts.first().ok_or_else(|| bad("body"))?;
    if let Some(signed) = parts.get(1) {
        let id = children(signed.content)
            .and_then(|algorithm| oid(algorithm.first()?.content))
            .ok_or_else(|| bad("signature algorithm"))?;
        entry.insert(
            "signature_algorithm".into(),
            json!(signature_name(&id).unwrap_or(&id)),
        );
    }
    let mut fields = children(body.content)
        .ok_or_else(|| bad("body"))?
        .into_iter()
        .peekable();
    // A version, where it is not the first, comes before the rest.
    if fields.peek().is_some_and(|first| first.tag == 0xa0) {
        fields.next();
    }
    let serial = fields.next().ok_or_else(|| bad("serial number"))?;
    entry.insert("serial_number".into(), json!(hex(serial.content)));
    fields.next().ok_or_else(|| bad("signature algorithm"))?;
    let issuer = fields.next().ok_or_else(|| bad("issuer"))?;
    entry.insert(
        "issuer".into(),
        json!(name(issuer.content).ok_or_else(|| bad("issuer"))?),
    );
    let validity = fields.next().ok_or_else(|| bad("dates"))?;
    let dates = children(validity.content).ok_or_else(|| bad("dates"))?;
    entry.insert("not_before".into(), json!(dates.first().and_then(time)));
    entry.insert("not_after".into(), json!(dates.get(1).and_then(time)));
    let subject = fields.next().ok_or_else(|| bad("subject"))?;
    entry.insert(
        "subject".into(),
        json!(name(subject.content).ok_or_else(|| bad("subject"))?),
    );
    entry.insert("self_signed".into(), json!(subject.whole == issuer.whole));
    let key = fields.next().ok_or_else(|| bad("public key"))?;
    let (algorithm, bits) = public_key(&key).ok_or_else(|| bad("public key"))?;
    entry.insert("public_key_algorithm".into(), json!(algorithm));
    entry.insert("key_bits".into(), json!(bits));
    // A certificate with no extensions says nothing of what it may do,
    // and is not one that may sign others.
    entry.insert("is_ca".into(), json!(false));
    let Some(extensions) = fields.find(|field| field.tag == 0xa3) else {
        return Ok(());
    };
    let list = element(extensions.content)
        .and_then(|(list, _)| children(list.content))
        .ok_or_else(|| bad("extensions"))?;
    for extension in list {
        let Some(parts) = children(extension.content) else {
            continue;
        };
        let (Some(kind), Some(value)) = (parts.first(), parts.last()) else {
            continue;
        };
        let Some(id) = oid(kind.content) else {
            continue;
        };
        let Some((inner, _)) = element(value.content) else {
            continue;
        };
        match id.as_str() {
            "2.5.29.19" => {
                let ca = children(inner.content)
                    .and_then(|fields| fields.first().copied())
                    .is_some_and(|first| first.tag == 1 && first.content != [0]);
                entry.insert("is_ca".into(), json!(ca));
            }
            "2.5.29.14" => {
                entry.insert("subject_key_id".into(), json!(hex(inner.content)));
            }
            "2.5.29.35" => {
                let id = children(inner.content)
                    .and_then(|fields| fields.into_iter().find(|field| field.tag == 0x80))
                    .map(|id| hex(id.content));
                entry.insert("authority_key_id".into(), json!(id));
            }
            "2.5.29.15" => {
                let bits = inner.content.get(1..).unwrap_or_default();
                let named: Vec<&str> = KEY_USAGES
                    .iter()
                    .enumerate()
                    .filter(|(n, _)| {
                        bits.get(n / 8)
                            .is_some_and(|byte| byte & (0x80 >> (n % 8)) != 0)
                    })
                    .map(|(_, name)| *name)
                    .collect();
                entry.insert("key_usage".into(), json!(named));
            }
            "2.5.29.37" => {
                let named: Vec<String> = children(inner.content)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|purpose| oid(purpose.content))
                    .map(|id| usage_name(&id).map_or(id, str::to_string))
                    .collect();
                entry.insert("extended_key_usage".into(), json!(named));
            }
            _ => {}
        }
    }
    Ok(())
}

/// What a store's record of a certificate holds: a run of properties,
/// each its number, a reserved number, its length and its data. The
/// certificate itself is property 32.
fn record(blob: &[u8], entry: &mut Map<String, Value>) -> Result<(), String> {
    let mut at = 0;
    let mut found = false;
    while at + 12 <= blob.len() {
        let number = u32::from_le_bytes(blob[at..at + 4].try_into().unwrap_or_default());
        let length = u32::from_le_bytes(blob[at + 8..at + 12].try_into().unwrap_or_default());
        let Some(data) = blob.get(at + 12..(at + 12).saturating_add(length as usize)) else {
            return Err(format!("the record's property {number} runs past its end"));
        };
        match number {
            3 => {
                entry.insert("sha1".into(), json!(hex(data)));
            }
            11 => {
                let units: Vec<u16> = data
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .take_while(|&unit| unit != 0)
                    .collect();
                let text = String::from_utf16_lossy(&units);
                entry.insert(
                    "friendly_name".into(),
                    json!((!text.is_empty()).then_some(text)),
                );
            }
            32 => {
                found = true;
                entry.insert("sha256".into(), json!(hex(&Sha256::digest(data))));
                certificate(data, entry)?;
            }
            _ => {}
        }
        at += 12 + length as usize;
    }
    if found {
        Ok(())
    } else {
        Err("the record holds no certificate".into())
    }
}

/// An entry for each certificate of each store under `stores`.
fn stores_of(
    stores: &Key<'_>,
    path: &str,
    location: &str,
    blank: &Map<String, Value>,
    entries: &mut Vec<Value>,
) -> Result<(), hive::HiveError> {
    for store in stores.subkeys()? {
        let Some(list) = store.subkey("Certificates")? else {
            continue;
        };
        for item in list.subkeys()? {
            let mut entry = blank.clone();
            entry.insert("location".into(), json!(location));
            entry.insert("store".into(), json!(store.name()));
            entry.insert("thumbprint".into(), json!(item.name()));
            entry.insert(
                "key_path".into(),
                json!(format!(
                    r"{path}\{}\Certificates\{}",
                    store.name(),
                    item.name()
                )),
            );
            entry.insert("key_last_write".into(), json!(item.last_write()));
            let blob = item
                .values()?
                .into_iter()
                .find(|value| value.name.eq_ignore_ascii_case("Blob"));
            let read = match blob {
                Some(blob) => record(&blob.data, &mut entry),
                None => Err("the key has no record of a certificate".into()),
            };
            entry.insert("error".into(), json!(read.err()));
            entries.push(Value::Object(entry));
        }
    }
    Ok(())
}

impl Parser for CertificateStores {
    fn artifact_id(&self) -> &'static str {
        "certificate_stores"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            if m.kind != HiveKind::Software {
                continue;
            }
            let bad = |e| m.malformed(e);
            let blank = {
                let mut blank: Map<String, Value> = FIELDS
                    .iter()
                    .map(|field| (field.to_string(), Value::Null))
                    .collect();
                blank.extend(m.entry(&["hive"]));
                blank
            };
            for (path, location) in [
                (r"Microsoft\SystemCertificates", "machine"),
                (r"Policies\Microsoft\SystemCertificates", "policy"),
                (r"Microsoft\EnterpriseCertificates", "enterprise"),
            ] {
                if let Some(stores) = m.hive.open(path).map_err(bad)? {
                    stores_of(&stores, path, location, &blank, &mut entries).map_err(bad)?;
                }
            }
        }
        for u in user_hives(sources)? {
            let bad = |e| u.malformed(e);
            let mut blank = u.entry(&FIELDS);
            blank.insert("hive".into(), json!("NTUSER"));
            let Some(software) = u.hive.open("Software").map_err(bad)? else {
                continue;
            };
            for (path, location) in [
                (r"Microsoft\SystemCertificates", "user"),
                (r"Policies\Microsoft\SystemCertificates", "user policy"),
            ] {
                if let Some(stores) = under(&software, path).map_err(bad)? {
                    let full = format!(r"Software\{path}");
                    stores_of(&stores, &full, location, &blank, &mut entries).map_err(bad)?;
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    const T: u64 = 133_537_248_000_000_000;
    const T_MS: i64 = 1_709_251_200_000;
    const SOFTWARE: &str = r"C:\Windows\System32\config\SOFTWARE";
    const NTUSER: &str = r"C:\Users\analyst\NTUSER.DAT";

    /// An element with a tag, its length written as a certificate does.
    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            length @ 0..=127 => out.push(length as u8),
            length @ 128..=255 => out.extend([0x81, length as u8]),
            length => out.extend([0x82, (length >> 8) as u8, length as u8]),
        }
        out.extend_from_slice(content);
        out
    }

    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        der(0x30, &parts.concat())
    }

    fn object(dotted: &str) -> Vec<u8> {
        let parts: Vec<u64> = dotted.split('.').map(|n| n.parse().unwrap()).collect();
        let mut content = vec![(parts[0] * 40 + parts[1]) as u8];
        for &part in &parts[2..] {
            let mut bytes = vec![(part & 0x7f) as u8];
            let mut rest = part >> 7;
            while rest > 0 {
                bytes.push((rest & 0x7f) as u8 | 0x80);
                rest >>= 7;
            }
            bytes.reverse();
            content.extend(bytes);
        }
        der(6, &content)
    }

    fn named(parts: &[(&str, &str)]) -> Vec<u8> {
        let sets: Vec<Vec<u8>> = parts
            .iter()
            .map(|(id, text)| der(0x31, &seq(&[object(id), der(12, text.as_bytes())])))
            .collect();
        seq(&sets)
    }

    fn extension(id: &str, value: Vec<u8>) -> Vec<u8> {
        seq(&[object(id), der(4, &value)])
    }

    /// A certificate with the parts read here. `ca` adds what makes it one
    /// that may sign others.
    fn certificate_der(subject: &[(&str, &str)], issuer: &[(&str, &str)], ca: bool) -> Vec<u8> {
        let algorithm = seq(&[object("1.2.840.113549.1.1.11"), der(5, &[])]);
        // A 2048-bit modulus: a leading zero, then 256 bytes.
        let mut modulus = vec![0u8, 0xc1];
        modulus.extend([0x5a; 255]);
        let key = seq(&[der(2, &modulus), der(2, &[1, 0, 1])]);
        let mut bits = vec![0u8];
        bits.extend(key);
        let public = seq(&[
            seq(&[object("1.2.840.113549.1.1.1"), der(5, &[])]),
            der(3, &bits),
        ]);
        let mut extensions = vec![
            extension("2.5.29.14", der(4, &[0xaa, 0xbb, 0xcc])),
            extension("2.5.29.35", seq(&[der(0x80, &[0x11, 0x22])])),
            // Certificate signing and CRL signing.
            extension("2.5.29.15", der(3, &[1, 0x06])),
            extension(
                "2.5.29.37",
                seq(&[object("1.3.6.1.5.5.7.3.3"), object("1.2.3.4")]),
            ),
        ];
        if ca {
            extensions.push(seq(&[
                object("2.5.29.19"),
                der(1, &[0xff]),
                der(4, &seq(&[der(1, &[0xff])])),
            ]));
        }
        let body = seq(&[
            der(0xa0, &der(2, &[2])),
            der(2, &[0x01, 0xa2, 0x3b]),
            algorithm.clone(),
            named(issuer),
            seq(&[der(23, b"240301000000Z"), der(24, b"20540301000000Z")]),
            named(subject),
            public,
            der(0xa3, &seq(&extensions)),
        ]);
        seq(&[body, algorithm, der(3, &[0, 1, 2, 3])])
    }

    /// A store's record: a thumbprint, a name and the certificate.
    fn blob(certificate: &[u8], friendly: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut add = |number: u32, data: &[u8]| {
            out.extend(number.to_le_bytes());
            out.extend(1u32.to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        };
        add(3, &[0xde; 20]);
        let wide: Vec<u8> = friendly
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        add(11, &wide);
        add(32, certificate);
        out
    }

    fn chain(b: &mut Builder, path: &str, leaf: u32) -> u32 {
        let mut child = leaf;
        for name in path.rsplit('\\') {
            child = b.key(name, T, &[], &[child]);
        }
        child
    }

    const ROOT_NAME: [(&str, &str); 3] = [
        ("2.5.4.6", "US"),
        ("2.5.4.10", "Example Trust, Inc."),
        ("2.5.4.3", "Example Root CA"),
    ];

    #[test]
    fn a_certificate_is_read_from_its_parts() {
        let mut entry = Map::new();
        let read = certificate(&certificate_der(&ROOT_NAME, &ROOT_NAME, true), &mut entry);
        assert_eq!(read, Ok(()));
        assert_eq!(
            entry["subject"],
            r"CN=Example Root CA, O=Example Trust\, Inc., C=US"
        );
        assert_eq!(entry["issuer"], entry["subject"]);
        assert_eq!(entry["self_signed"], true);
        assert_eq!(entry["serial_number"], "01a23b");
        assert_eq!(entry["not_before"], T_MS);
        assert_eq!(entry["not_after"], T_MS + 946_684_800_000);
        assert_eq!(entry["is_ca"], true);
        assert_eq!(entry["signature_algorithm"], "SHA256-RSA");
        assert_eq!(entry["public_key_algorithm"], "RSA");
        assert_eq!(entry["key_bits"], 2048);
        assert_eq!(entry["subject_key_id"], "aabbcc");
        assert_eq!(entry["authority_key_id"], "1122");
        assert_eq!(
            entry["key_usage"],
            json!(["certificate signing", "CRL signing"])
        );
        assert_eq!(
            entry["extended_key_usage"],
            json!(["code signing", "1.2.3.4"])
        );
    }

    #[test]
    fn a_certificate_cut_short_keeps_what_was_read() {
        let whole = certificate_der(&ROOT_NAME, &ROOT_NAME, false);
        let mut entry = Map::new();
        assert!(certificate(&whole[..40], &mut entry).is_err());
        let mut entry = Map::new();
        assert_eq!(certificate(&whole, &mut entry), Ok(()));
        assert_eq!(entry["is_ca"], false);
    }

    #[test]
    fn certificates_are_read_from_every_store_of_both_hives() {
        let root = certificate_der(&ROOT_NAME, &ROOT_NAME, true);
        let leaf = certificate_der(&[("2.5.4.3", "proxy.example.test")], &ROOT_NAME, false);
        let mut b = Builder::new();
        let record = [b.value("Blob", Data::Raw(3, blob(&root, "Example Root")))];
        let trusted = b.key("DEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDE", T, &record, &[]);
        let list = b.key("Certificates", T, &[], &[trusted]);
        let roots = b.key("ROOT", T, &[], &[list]);
        // A key with nothing in it, and a store with no certificates.
        let empty = b.key("0000000000000000000000000000000000000000", T, &[], &[]);
        let list = b.key("Certificates", T, &[], &[empty]);
        let disallowed = b.key("Disallowed", T, &[], &[list]);
        let bare = b.key("TrustedPeople", T, &[], &[]);
        let stores = b.key("SystemCertificates", T, &[], &[roots, disallowed, bare]);
        let microsoft = b.key("Microsoft", T, &[], &[stores]);
        let top = b.key("ROOT", T, &[], &[microsoft]);
        let soft = SourceFile::from_bytes(SOFTWARE, b.finish(top, 1, 1));

        let mut b = Builder::new();
        let record = [b.value("Blob", Data::Raw(3, blob(&leaf, "")))];
        let added = b.key("ABABABABABABABABABABABABABABABABABABABAB", T, &record, &[]);
        let list = b.key("Certificates", T, &[], &[added]);
        let roots = b.key("Root", T, &[], &[list]);
        let stores = chain(&mut b, r"Software\Microsoft\SystemCertificates", roots);
        let top = b.key("ROOT", T, &[], &[stores]);
        let user = SourceFile::from_bytes(NTUSER, b.finish(top, 1, 1));

        let entries = CertificateStores.parse(&[soft, user]).unwrap();
        crate::assert_declared_fields("certificate_stores", &FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let trusted = &entries[0];
        assert_eq!(trusted["hive"], "SOFTWARE");
        assert_eq!(trusted["location"], "machine");
        assert_eq!(trusted["store"], "ROOT");
        assert_eq!(
            trusted["thumbprint"],
            "DEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDE"
        );
        assert_eq!(
            trusted["key_path"],
            r"Microsoft\SystemCertificates\ROOT\Certificates\DEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDEDE"
        );
        assert_eq!(trusted["key_last_write"], T_MS);
        assert_eq!(trusted["sha1"], "de".repeat(20));
        assert_eq!(trusted["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(trusted["friendly_name"], "Example Root");
        assert_eq!(trusted["is_ca"], true);
        assert_eq!(trusted["error"], Value::Null);
        let empty = &entries[1];
        assert_eq!(empty["store"], "Disallowed");
        assert_eq!(empty["subject"], Value::Null);
        assert!(empty["error"].as_str().unwrap().contains("no record"));
        let added = &entries[2];
        assert_eq!(added["hive"], "NTUSER");
        assert_eq!(added["user"], "analyst");
        assert_eq!(added["location"], "user");
        assert_eq!(added["store"], "Root");
        assert_eq!(added["subject"], "CN=proxy.example.test");
        assert_eq!(added["self_signed"], false);
        assert_eq!(added["friendly_name"], Value::Null);
        assert_eq!(
            added["key_path"],
            r"Software\Microsoft\SystemCertificates\Root\Certificates\ABABABABABABABABABABABABABABABABABABABAB"
        );
    }

    #[test]
    fn an_identifier_is_written_as_numbers() {
        assert_eq!(
            oid(&object("1.2.840.113549.1.1.11")[2..]).as_deref(),
            Some("1.2.840.113549.1.1.11")
        );
        assert_eq!(oid(&object("2.5.29.19")[2..]).as_deref(), Some("2.5.29.19"));
    }
}
