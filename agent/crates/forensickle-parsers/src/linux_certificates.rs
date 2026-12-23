//! `certificate_stores` on Linux: the certificate authorities the
//! machine trusts, from the files the trust is built from.
//!
//! A Linux machine trusts the certificates in a bundle, one file of them
//! all, which a tool (`update-ca-certificates` on Debian and Ubuntu,
//! `update-ca-trust` on Red Hat's family, Arch and openSUSE) builds from
//! folders: those the system's package fills, those where an
//! administrator adds certificates, and on all but Debian, those of
//! certificates to refuse.
//!
//! One entry for each certificate in each of those folders, and one for
//! each certificate of a bundle that comes from none of them, which is
//! how a certificate written into the bundle by hand shows.
//!
//! The columns are those of Windows' stores, of which these have values:
//!   source              the file
//!   store               where the certificate is:
//!                         `system`       a folder the system's package fills
//!                         `added`        a folder where an administrator
//!                                        adds certificates
//!                         `blocklisted`  a folder of certificates refused
//!                         `bundle`       only in the bundle
//!   trusted             true if the certificate is in a bundle, false if
//!                       not (one deselected in Debian's
//!                       `/etc/ca-certificates.conf`, refused, or added
//!                       without the bundle being built again), empty if
//!                       no bundle was found
//!   trusted_for         what the bundles it is in are for: `tls`
//!                       (websites and other servers), `email` and
//!                       `code_signing`. Debian builds the first only; Red
//!                       Hat's family and Arch build all three
//!   thumbprint, sha1, sha256, and what the certificate itself says
//!   error

use std::collections::{HashMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::certificates::certificate;
use crate::lnk::bytes_of;
use crate::{ParseError, Parser, SourceFile};

pub struct LinuxCertificates;

const FIELDS: [&str; 30] = [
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
    "trusted",
    "trusted_for",
    "error",
];

/// The bundles the tools build, each on its family of systems, and what
/// each is for. On Red Hat's family `/etc/pki/tls/certs/ca-bundle.crt` is
/// a link to its first, and is not named.
const BUNDLES: [(&str, &str); 8] = [
    ("/etc/ssl/certs/ca-certificates.crt", "tls"),
    ("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "tls"),
    (
        "/etc/pki/ca-trust/extracted/pem/email-ca-bundle.pem",
        "email",
    ),
    (
        "/etc/pki/ca-trust/extracted/pem/objsign-ca-bundle.pem",
        "code_signing",
    ),
    ("/etc/ca-certificates/extracted/tls-ca-bundle.pem", "tls"),
    (
        "/etc/ca-certificates/extracted/email-ca-bundle.pem",
        "email",
    ),
    (
        "/etc/ca-certificates/extracted/objsign-ca-bundle.pem",
        "code_signing",
    ),
    ("/var/lib/ca-certificates/ca-bundle.pem", "tls"),
];

fn purpose_of(path: &str) -> Option<&'static str> {
    BUNDLES
        .iter()
        .find(|(bundle, _)| *bundle == path)
        .map(|(_, purpose)| *purpose)
}

fn store_of(path: &str) -> &'static str {
    if purpose_of(path).is_some() {
        "bundle"
    } else if path.contains("/blocklist/") || path.contains("/blacklist/") {
        "blocklisted"
    } else if path.starts_with("/usr/share/") {
        "system"
    } else {
        "added"
    }
}

fn from_base64(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut held, mut bits) = (0u32, 0);
    for byte in text.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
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

/// The certificates a file holds: each `BEGIN CERTIFICATE` block of
/// text, including those in p11-kit's files, or the file itself where it
/// is one certificate in binary. Other blocks, keys and the like, are
/// passed over. A block that is not base64 is an error in its place.
fn certificates_in(bytes: &[u8]) -> Vec<Result<Vec<u8>, String>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = String::from_utf8_lossy(bytes);
    if !text.contains(BEGIN) {
        // A certificate in binary begins with a SEQUENCE.
        return if bytes.first() == Some(&0x30) {
            vec![Ok(bytes.to_vec())]
        } else {
            Vec::new()
        };
    }
    let mut found = Vec::new();
    let mut rest = &text[..];
    while let Some(at) = rest.find(BEGIN) {
        let body = &rest[at + BEGIN.len()..];
        let Some(end) = body.find(END) else {
            found.push(Err("a certificate's text has no end".to_string()));
            break;
        };
        found.push(
            from_base64(&body[..end]).ok_or_else(|| "a certificate's text is not base64".into()),
        );
        rest = &body[end + END.len()..];
    }
    found
}

fn blank(source: &SourceFile) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("location".into(), json!("machine"));
    entry.insert("store".into(), json!(store_of(&source.original_path)));
    entry
}

fn read(der: &[u8], entry: &mut Map<String, Value>) -> Result<String, String> {
    let hashes = forensickle_core::hash::hash_reader_all(der).map_err(|why| why.to_string())?;
    entry.insert("thumbprint".into(), json!(hashes.sha1.to_uppercase()));
    entry.insert("sha1".into(), json!(hashes.sha1));
    entry.insert("sha256".into(), json!(hashes.sha256));
    certificate(der, entry)?;
    Ok(hashes.sha256)
}

impl Parser for LinuxCertificates {
    fn artifact_id(&self) -> &'static str {
        "certificate_stores"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        // What the bundles hold, by SHA-256, and those of them a folder
        // also holds.
        let mut bundled: Vec<(Map<String, Value>, String)> = Vec::new();
        let mut in_bundle: HashMap<String, Vec<&str>> = HashMap::new();
        let mut in_folders: HashSet<String> = HashSet::new();
        let mut any_bundle = false;
        let mut from_folders: Vec<(Map<String, Value>, Option<String>)> = Vec::new();
        for source in sources {
            let purpose = purpose_of(&source.original_path);
            let bundle = purpose.is_some();
            let bytes = match bytes_of(source) {
                Ok(bytes) => bytes,
                Err(why) => {
                    let mut entry = blank(source);
                    entry.insert("error".into(), json!(why.to_string()));
                    from_folders.push((entry, None));
                    continue;
                }
            };
            any_bundle |= bundle;
            for found in certificates_in(&bytes) {
                let mut entry = blank(source);
                let read = found.and_then(|der| read(&der, &mut entry));
                match read {
                    Ok(sha256) if bundle => {
                        let purposes = in_bundle.entry(sha256.clone()).or_default();
                        if let Some(purpose) = purpose.filter(|p| !purposes.contains(p)) {
                            purposes.push(purpose);
                        }
                        bundled.push((entry, sha256));
                    }
                    Ok(sha256) => {
                        in_folders.insert(sha256.clone());
                        from_folders.push((entry, Some(sha256)));
                    }
                    Err(why) => {
                        entry.insert("error".into(), json!(why));
                        from_folders.push((entry, None));
                    }
                }
            }
        }
        for (mut entry, sha256) in from_folders {
            if let (Some(sha256), true) = (sha256, any_bundle) {
                let purposes = in_bundle.get(&sha256);
                entry.insert("trusted".into(), json!(purposes.is_some()));
                entry.insert(
                    "trusted_for".into(),
                    json!(purposes.cloned().unwrap_or_default()),
                );
            }
            entries.push(Value::Object(entry));
        }
        // A bundle's certificate from no folder, once, however many
        // bundles hold it.
        let mut given: HashSet<String> = HashSet::new();
        for (mut entry, sha256) in bundled {
            if in_folders.contains(&sha256) || !given.insert(sha256.clone()) {
                continue;
            }
            entry.insert("trusted".into(), json!(true));
            entry.insert("trusted_for".into(), json!(in_bundle.get(&sha256)));
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Content;
    use std::sync::Arc;

    fn source(path: &str, bytes: &[u8]) -> SourceFile {
        SourceFile {
            original_path: path.into(),
            content: Content::Bytes(Arc::new(bytes.to_vec())),
            created: None,
            modified: None,
            accessed: None,
            changed: None,
            size: Some(bytes.len() as u64),
            user_sid: None,
        }
    }

    /// Certificates made for the tests with `openssl req -x509 -newkey ec`,
    /// for made-up names.
    const LAB_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIIBmzCCAUGgAwIBAgIUM23WniUHFOObGUgV6EzobG63JBUwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQRXhhbXBsZSBMYWIgUm9vdDAeFw0yNjEyMjMxOTQxMThaFw0z
NjEyMjAxOTQxMThaMBsxGTAXBgNVBAMMEEV4YW1wbGUgTGFiIFJvb3QwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATUMfGQ2NMPDfk4QM2svpXlINWK0kbyxlDHmupL
/0M5xNAVcNI8CqxApvqdTOOWUA8rKA21uzqmRGAqQrsfr/g+o2MwYTAdBgNVHQ4E
FgQUlTgrOejHX1XaQDtdWAqGGetd4SIwHwYDVR0jBBgwFoAUlTgrOejHX1XaQDtd
WAqGGetd4SIwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZI
zj0EAwIDSAAwRQIhAPjJyQRwpH2mePKaNcHy9fNiN5lOcC9s0RZk42qXsryzAiAj
9TT3bcvizeb1rtHkjyU+J6rjpkYCQh99QJHSQbWTgg==
-----END CERTIFICATE-----
";
    const OLD_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIIBmjCCAUGgAwIBAgIUXV8TB2vh4fb9IHeXpMVdhQu+VdQwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQRXhhbXBsZSBPbGQgUm9vdDAeFw0yNjEyMjMxOTQxMThaFw0z
NjEyMjAxOTQxMThaMBsxGTAXBgNVBAMMEEV4YW1wbGUgT2xkIFJvb3QwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAAToTdhVicCfi2ZlYgm6DAjwtU5MW4p4h8uZW5Zp
CuvwpVIu44KbVf9XI5/mWlD4V9svqyW1el8VDPAQQgT98Ci0o2MwYTAdBgNVHQ4E
FgQUCyt3CRL5pK29PTh7QficMzZSRwkwHwYDVR0jBBgwFoAUCyt3CRL5pK29PTh7
QficMzZSRwkwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZI
zj0EAwIDRwAwRAIgNqRqm6VRKs9A5BqxFUSz2xAVKyixF5bUhJ66oEh8Sd0CIEcT
K9ksw0oav2oQaziu7xAUIp2qHMw7GksUq787Snem
-----END CERTIFICATE-----
";
    const HAND_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIIBjTCCATOgAwIBAgIUIzZ7vWS8+D2Cq50ROisStT42bs8wCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRRXhhbXBsZSBIYW5kIFJvb3QwHhcNMjYxMjIzMTk0MTM1WhcN
MzYxMjIwMTk0MTM1WjAcMRowGAYDVQQDDBFFeGFtcGxlIEhhbmQgUm9vdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABCsvc5B68WhqHskGSvMnuIbOuu0KvuAIYxQQ
vWvEHaNmkP+LmUORonA67iGssMtySewRQHrd4/0v2L5j2ToA/dyjUzBRMB0GA1Ud
DgQWBBQRA7A91+v4imPYIxXHy5Lcl7h3bzAfBgNVHSMEGDAWgBQRA7A91+v4imPY
IxXHy5Lcl7h3bzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQCS
PCggtlGeFfp4M4ZDLX6IyEz9XFL6Q/KZtCzpqmX51QIgB0G9d2sXs1PUB/+0HFWg
/PfcJ1nYFQHMupkC4ot76lM=
-----END CERTIFICATE-----
";

    #[test]
    fn each_folders_certificate_is_given_and_a_bundles_own_only_if_from_no_folder() {
        let bundle = format!("{LAB_ROOT}{HAND_ROOT}");
        let entries = LinuxCertificates
            .parse(&[
                source(
                    "/usr/local/share/ca-certificates/lab.crt",
                    LAB_ROOT.as_bytes(),
                ),
                source(
                    "/usr/share/ca-certificates/mozilla/Old.crt",
                    OLD_ROOT.as_bytes(),
                ),
                source("/etc/ssl/certs/ca-certificates.crt", bundle.as_bytes()),
            ])
            .unwrap();
        crate::assert_declared_fields("certificate_stores", &FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let added = &entries[0];
        assert_eq!(added["store"], "added");
        assert_eq!(added["trusted"], true);
        assert_eq!(added["subject"], "CN=Example Lab Root");
        assert_eq!(added["self_signed"], true);
        assert_eq!(added["is_ca"], true);
        assert_eq!(
            added["thumbprint"],
            added["sha1"].as_str().unwrap().to_uppercase()
        );
        // One the package gave that is not in the bundle.
        assert_eq!(entries[1]["store"], "system");
        assert_eq!(entries[1]["trusted"], false);
        // One in the bundle that no folder holds.
        assert_eq!(entries[2]["store"], "bundle");
        assert_eq!(entries[2]["trusted"], true);
        assert_eq!(entries[2]["source"], "/etc/ssl/certs/ca-certificates.crt");
        assert_eq!(entries[2]["subject"], "CN=Example Hand Root");
        assert_eq!(entries[0]["trusted_for"], json!(["tls"]));
        assert_eq!(entries[1]["trusted_for"], json!([]));
    }

    #[test]
    fn without_a_bundle_trust_is_not_said_and_binary_files_are_read() {
        let der = from_base64(
            LAB_ROOT
                .trim()
                .trim_start_matches("-----BEGIN CERTIFICATE-----")
                .trim_end_matches("-----END CERTIFICATE-----"),
        )
        .unwrap();
        let entries = LinuxCertificates
            .parse(&[
                source("/etc/pki/ca-trust/source/anchors/lab.der", &der),
                source(
                    "/etc/pki/ca-trust/source/blocklist/key.pem",
                    b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
                ),
            ])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["store"], "added");
        assert_eq!(entries[0]["trusted"], Value::Null);
        assert_eq!(entries[0]["subject"], "CN=Example Lab Root");
    }
}
