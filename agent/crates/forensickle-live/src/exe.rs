//! What can be said about an executable file: its hashes and, on Windows,
//! its signature. Shared by every collector that reports on programs.

use std::collections::HashMap;
use std::path::Path;

use forensickle_core::hash::{hash_file_all, FileHashes};
use serde_json::{Map, Value};

/// The fields `Facts::write` adds, in order, before any prefix.
pub const FIELDS: [&str; 13] = [
    "md5",
    "sha1",
    "sha256",
    "signature_status",
    "signature_error",
    "signer_subject",
    "signer_issuer",
    "signer_serial",
    "signature_program_name",
    "signature_publisher_link",
    "signature_more_info_link",
    "signature_timestamp",
    "signature_catalog",
];

/// Hashes and signature of one executable. Everything is empty when the file
/// could not be read, and the signature fields are empty on platforms with
/// no such check.
#[derive(Default, Clone)]
pub struct Facts {
    pub digests: Option<FileHashes>,
    /// `trusted` or `untrusted`.
    pub signature_status: Option<&'static str>,
    pub signature_error: Option<String>,
    pub signer_subject: Option<String>,
    pub signer_issuer: Option<String>,
    pub signer_serial: Option<String>,
    pub signature_program_name: Option<String>,
    pub signature_publisher_link: Option<String>,
    pub signature_more_info_link: Option<String>,
    pub signature_timestamp: Option<i64>,
    pub signature_catalog: Option<String>,
}

impl Facts {
    /// Adds every field in `FIELDS` to `entry`, each name prefixed.
    pub fn write(&self, entry: &mut Map<String, Value>, prefix: &str) {
        let digests = self.digests.as_ref();
        let values: [Value; 13] = [
            digests.map(|d| d.md5.as_str()).into(),
            digests.map(|d| d.sha1.as_str()).into(),
            digests.map(|d| d.sha256.as_str()).into(),
            self.signature_status.into(),
            self.signature_error.as_deref().into(),
            self.signer_subject.as_deref().into(),
            self.signer_issuer.as_deref().into(),
            self.signer_serial.as_deref().into(),
            self.signature_program_name.as_deref().into(),
            self.signature_publisher_link.as_deref().into(),
            self.signature_more_info_link.as_deref().into(),
            self.signature_timestamp.into(),
            self.signature_catalog.as_deref().into(),
        ];
        for (name, value) in FIELDS.iter().zip(values) {
            entry.insert(format!("{prefix}{name}"), value);
        }
    }
}

/// Hashes and verifies each distinct path once.
pub fn examine<'a>(paths: impl IntoIterator<Item = &'a str>) -> HashMap<String, Facts> {
    let mut unique: Vec<&str> = paths.into_iter().collect();
    unique.sort_unstable();
    unique.dedup();
    let mut facts: HashMap<String, Facts> = unique
        .iter()
        .map(|path| {
            let digests = hash_file_all(Path::new(path)).ok();
            (
                path.to_string(),
                Facts {
                    digests,
                    ..Facts::default()
                },
            )
        })
        .collect();
    add_signatures(&mut facts);
    facts
}

fn add_signatures(facts: &mut HashMap<String, Facts>) {
    #[cfg(windows)]
    {
        add_signatures_windows(facts);
    }
    #[cfg(not(windows))]
    {
        let _ = facts;
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
fn add_signatures_windows(facts: &mut HashMap<String, Facts>) {
    let verifier = crate::win_sign::Verifier::new();
    for (path, fact) in facts.iter_mut() {
        let found = verifier.verify(path);
        fact.signature_status = Some(if found.trusted {
            "trusted"
        } else {
            "untrusted"
        });
        fact.signature_error = found.error;
        fact.signer_subject = found.subject;
        fact.signer_issuer = found.issuer;
        fact.signer_serial = found.serial;
        fact.signature_program_name = found.program_name;
        fact.signature_publisher_link = found.publisher_link;
        fact.signature_more_info_link = found.more_info_link;
        fact.signature_timestamp = found.timestamp;
        fact.signature_catalog = found.catalog;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_every_declared_field_under_the_prefix() {
        let exe = std::env::current_exe().unwrap().display().to_string();
        let facts = examine([exe.as_str(), exe.as_str(), "/definitely/not/here"]);
        assert_eq!(facts.len(), 2, "each path is examined once");

        let mut entry = Map::new();
        facts[&exe].write(&mut entry, "process_");
        let mut names: Vec<&str> = entry.keys().map(String::as_str).collect();
        names.sort_unstable();
        let mut expected: Vec<String> = FIELDS.iter().map(|f| format!("process_{f}")).collect();
        expected.sort_unstable();
        assert_eq!(names, expected);
        assert_eq!(
            entry["process_sha256"],
            forensickle_core::hash::hash_file(Path::new(&exe))
                .unwrap()
                .0
        );

        let mut missing = Map::new();
        facts["/definitely/not/here"].write(&mut missing, "");
        assert_eq!(missing["sha256"], Value::Null);
        assert_eq!(missing.len(), FIELDS.len());
    }
}
