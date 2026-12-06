//! The cache of what Windows fetched while checking certificates
//! (`CryptnetUrlCache`), which also records every download made with
//! `certutil -urlcache`.
//!
//! Windows keeps what it downloads to check a certificate (revocation
//! lists, issuers' certificates) in each account's
//! `AppData\LocalLow\Microsoft\CryptnetUrlCache`: the file under `Content`
//! and a record of the download under `MetaData`, both named for the MD5
//! of the address. `certutil.exe` uses the same cache when it is told to
//! fetch a file, which is a common way of bringing a tool onto a machine
//! with a program that is already there. The record survives when the
//! downloaded file is deleted from where it was saved.
//!
//! One entry for each record under `MetaData`:
//!   source               the record
//!   file_created, file_modified, file_accessed
//!                        the record's own times, UTC epoch ms
//!   user                 the profile folder the cache is in
//!   user_sid             that account's SID
//!   cache_name           the name the record and the content share
//!   url                  the address fetched
//!   host                 the server in it
//!   download_time        when it was fetched, UTC epoch ms
//!   file_size            the size of what was fetched, as recorded
//!   etag                 the tag the server gave it, without its quotes
//!   content_collected    true if the file under `Content` was collected
//!   content_size         its size
//!   content_is_program   true if it begins as a Windows program does (MZ)
//!   content_sha256       its SHA-256
//!   error                why the record could not be read
//!
//! Most of what is here is Windows checking certificates, from a small set
//! of servers. What stands out is an address that is not a certificate
//! authority's, and content that is a program.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::hive::filetime_ms;
use crate::lnk::bytes_of;
use crate::psreadline::username_from_path;
use crate::services::utf16;
use crate::{ParseError, Parser, SourceFile};

pub struct CryptnetCache;

const FIELDS: [&str; 17] = [
    "source",
    "file_created",
    "file_modified",
    "file_accessed",
    "user",
    "user_sid",
    "cache_name",
    "url",
    "host",
    "download_time",
    "file_size",
    "etag",
    "content_collected",
    "content_size",
    "content_is_program",
    "content_sha256",
    "error",
];

/// Where the record's fixed part ends and the address begins.
const HEADER: usize = 116;

/// The folder a path is in and the file's name, lower-cased, with the
/// separators made one kind.
fn place(path: &str) -> (String, String) {
    let path = path.replace('/', "\\").to_lowercase();
    match path.rsplit_once('\\') {
        Some((folder, name)) => (folder.to_string(), name.to_string()),
        None => (String::new(), path),
    }
}

/// The server an address names: what is between `//` and the next `/`,
/// without a user name or a port.
fn host(url: &str) -> Option<String> {
    let rest = url.split_once("//")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = match host.strip_prefix('[') {
        // An IPv6 address in brackets.
        Some(v6) => v6.split(']').next()?,
        None => host.split(':').next()?,
    };
    (!host.is_empty()).then(|| host.to_lowercase())
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn read(data: &[u8], entry: &mut Map<String, Value>) -> Result<(), String> {
    if data.len() < HEADER {
        return Err(format!(
            "the record is {} bytes, shorter than its fixed part",
            data.len()
        ));
    }
    let url_size = u32_at(data, 12).unwrap_or(0) as usize;
    let ticks = u64::from_le_bytes(data[16..24].try_into().unwrap_or_default());
    let tag_size = u32_at(data, 100).unwrap_or(0) as usize;
    entry.insert(
        "download_time".into(),
        json!((ticks != 0).then(|| filetime_ms(ticks))),
    );
    entry.insert("file_size".into(), json!(u32_at(data, 112)));
    let url = data
        .get(HEADER..HEADER + url_size)
        .ok_or("the address runs past the end of the record")?;
    let url = utf16(url);
    let url = url.trim_end_matches('\0');
    entry.insert("host".into(), json!(host(url)));
    entry.insert("url".into(), json!(url));
    let tag = data
        .get(HEADER + url_size..HEADER + url_size + tag_size)
        .ok_or("the tag runs past the end of the record")?;
    let tag = utf16(tag);
    let tag = tag.trim_end_matches('\0').replace('"', "");
    entry.insert("etag".into(), json!((!tag.is_empty()).then_some(tag)));
    Ok(())
}

impl Parser for CryptnetCache {
    fn artifact_id(&self) -> &'static str {
        "cryptnet_url_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // What was fetched, by the cache it is in and its name.
        let mut contents: HashMap<(String, String), &SourceFile> = HashMap::new();
        for source in sources {
            let (folder, name) = place(&source.original_path);
            if let Some(cache) = folder.strip_suffix(r"\content") {
                contents.insert((cache.to_string(), name), source);
            }
        }
        let mut entries = Vec::new();
        for source in sources {
            let (folder, name) = place(&source.original_path);
            let Some(cache) = folder.strip_suffix(r"\metadata") else {
                continue;
            };
            let mut entry: Map<String, Value> = FIELDS
                .iter()
                .map(|field| (field.to_string(), Value::Null))
                .collect();
            entry.insert("source".into(), json!(source.original_path));
            entry.insert("file_created".into(), json!(source.created));
            entry.insert("file_modified".into(), json!(source.modified));
            entry.insert("file_accessed".into(), json!(source.accessed));
            entry.insert(
                "user".into(),
                json!(username_from_path(&source.original_path)),
            );
            entry.insert("user_sid".into(), json!(source.user_sid));
            entry.insert(
                "cache_name".into(),
                json!(source
                    .original_path
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or_default()),
            );
            let mut wrong = Vec::new();
            match bytes_of(source) {
                Ok(data) => {
                    if let Err(e) = read(&data, &mut entry) {
                        wrong.push(e);
                    }
                }
                Err(e) => wrong.push(e.to_string()),
            }
            let content = contents.get(&(cache.to_string(), name));
            entry.insert("content_collected".into(), json!(content.is_some()));
            if let Some(content) = content {
                match bytes_of(content) {
                    Ok(data) => {
                        entry.insert("content_size".into(), json!(data.len()));
                        entry.insert("content_is_program".into(), json!(data.starts_with(b"MZ")));
                        let digest: String = Sha256::digest(&data)
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();
                        entry.insert("content_sha256".into(), json!(digest));
                    }
                    Err(e) => wrong.push(format!("the content: {e}")),
                }
            }
            entry.insert(
                "error".into(),
                json!((!wrong.is_empty()).then(|| wrong.join("; "))),
            );
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 133_537_248_000_000_000;
    const T_MS: i64 = 1_709_251_200_000;
    const CACHE: &str = r"C:\Users\analyst\AppData\LocalLow\Microsoft\CryptnetUrlCache";
    const NAME: &str = "0123456789ABCDEF0123456789ABCDEF";

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn record(url: &str, tag: &str, size: u32) -> Vec<u8> {
        let (url, tag) = (wide(url), wide(tag));
        let mut data = vec![0u8; HEADER];
        data[12..16].copy_from_slice(&(url.len() as u32).to_le_bytes());
        data[16..24].copy_from_slice(&T.to_le_bytes());
        data[100..104].copy_from_slice(&(tag.len() as u32).to_le_bytes());
        data[112..116].copy_from_slice(&size.to_le_bytes());
        data.extend_from_slice(&url);
        data.extend_from_slice(&tag);
        data
    }

    #[test]
    fn a_record_gives_the_address_and_is_paired_with_its_content() {
        let meta = SourceFile::from_bytes(
            format!(r"{CACHE}\MetaData\{NAME}"),
            record("http://203.0.113.7:8080/tools/agent.exe", "\"5f3-61a\"", 4),
        );
        let content =
            SourceFile::from_bytes(format!(r"{CACHE}\Content\{NAME}"), b"MZ\x90\x00".to_vec());
        let entries = CryptnetCache.parse(&[content, meta]).unwrap();
        crate::assert_declared_fields("cryptnet_url_cache", &FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry["user"], "analyst");
        assert_eq!(entry["cache_name"], NAME);
        assert_eq!(entry["url"], "http://203.0.113.7:8080/tools/agent.exe");
        assert_eq!(entry["host"], "203.0.113.7");
        assert_eq!(entry["download_time"], T_MS);
        assert_eq!(entry["file_size"], 4);
        assert_eq!(entry["etag"], "5f3-61a");
        assert_eq!(entry["content_collected"], true);
        assert_eq!(entry["content_size"], 4);
        assert_eq!(entry["content_is_program"], true);
        assert_eq!(entry["content_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(entry["error"], Value::Null);
    }

    #[test]
    fn a_record_without_content_or_cut_short_is_still_an_entry() {
        let alone = SourceFile::from_bytes(
            format!(r"{CACHE}\MetaData\{NAME}"),
            record("http://ocsp.example.com/status", "", 0),
        );
        let mut cut = record("http://example.org/list.crl", "", 9);
        cut.truncate(HEADER + 10);
        let cut = SourceFile::from_bytes(format!(r"{CACHE}\MetaData\FFFF"), cut);
        let short = SourceFile::from_bytes(format!(r"{CACHE}\MetaData\EEEE"), vec![0; 20]);
        let entries = CryptnetCache.parse(&[alone, cut, short]).unwrap();
        crate::assert_declared_fields("cryptnet_url_cache", &FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["host"], "ocsp.example.com");
        assert_eq!(entries[0]["etag"], Value::Null);
        assert_eq!(entries[0]["content_collected"], false);
        assert_eq!(entries[0]["content_size"], Value::Null);
        // What could be read before the record stops is kept.
        assert_eq!(entries[1]["file_size"], 9);
        assert_eq!(entries[1]["download_time"], T_MS);
        assert!(entries[1]["error"].as_str().unwrap().contains("address"));
        assert!(entries[2]["error"].as_str().unwrap().contains("shorter"));
    }

    #[test]
    fn the_host_is_read_from_an_address() {
        assert_eq!(
            host("http://Example.com/a/b").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            host("https://user@example.com:8443/x").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            host("http://[2001:db8::1]:80/x").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(host("ldap:///CN=Example").as_deref(), None);
        assert_eq!(host("no address"), None);
    }
}
