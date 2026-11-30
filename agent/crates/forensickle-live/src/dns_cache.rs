//! The Windows DNS resolver cache: names this machine has recently looked up,
//! including lookups that failed.
//!
//! Entry fields:
//!   entry              the name that was looked up
//!   record_name        the name the record is for (differs along a CNAME chain)
//!   record_type        DNS record type number (1 = A, 28 = AAAA, 5 = CNAME, ...)
//!   record_type_name   the same as text: A, AAAA, CNAME, PTR, ...
//!   record             the record's value: an address, or a name
//!   time_to_live       seconds remaining
//!   data_length        bytes
//!   section            Answer, Authority or Additional
//!   status             0 for a record; otherwise the resolver's error code
//!   status_name        Success, NotExist (the name does not exist) or
//!                      NoRecords (the name exists but has none of this type)
//!
//! A failed lookup appears once, with a status and no record. Only the cache
//! is read, through WMI (`MSFT_DNSClientCache`): nothing is sent on the
//! network.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

pub struct DnsCache;

/// One cached record, or one remembered failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheRecord {
    /// The name that was looked up.
    pub entry: String,
    /// The name the record is for. Differs from `entry` along a CNAME chain.
    pub name: String,
    pub record_type: u16,
    /// 0 for a record; otherwise the resolver's error, such as 9003 for a
    /// name that does not exist.
    pub status: u32,
    pub section: Option<u8>,
    pub time_to_live: Option<u32>,
    pub data_length: Option<u16>,
    pub data: Option<String>,
}

impl LiveCollector for DnsCache {
    fn artifact_id(&self) -> &'static str {
        "dns_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "entry",
            "record_name",
            "record_type",
            "record_type_name",
            "record",
            "time_to_live",
            "data_length",
            "section",
            "status",
            "status_name",
        ]
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        records()
    }
}

fn records() -> Result<Vec<Value>, LiveError> {
    #[cfg(windows)]
    {
        records_windows()
    }
    #[cfg(not(windows))]
    {
        Err(LiveError::Failed(
            "the DNS resolver cache is a Windows artifact".to_string(),
        ))
    }
}

#[cfg(windows)]
fn records_windows() -> Result<Vec<Value>, LiveError> {
    // Unelevated, Windows returns an empty cache rather than an error, and
    // an empty cache on a machine in use is not believable.
    let found = crate::win_dns::cache().map_err(LiveError::Failed)?;
    if found.is_empty() && forensickle_core::privilege::is_elevated() == Some(false) {
        return Err(LiveError::Failed(
            "Windows returns an empty DNS cache to a process that is not elevated".to_string(),
        ));
    }
    Ok(found.iter().map(entry).collect())
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn entry(record: &CacheRecord) -> Value {
    json!({
        "entry": record.entry,
        "record_name": record.name,
        "record_type": record.record_type,
        "record_type_name": type_name(record.record_type),
        "record": record.data,
        "time_to_live": record.time_to_live,
        "data_length": record.data_length,
        "section": record.section.map(section_name),
        "status": record.status,
        "status_name": status_name(record.status),
    })
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn type_name(record_type: u16) -> String {
    match record_type {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        39 => "DNAME",
        64 => "SVCB",
        65 => "HTTPS",
        other => return other.to_string(),
    }
    .to_string()
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn section_name(section: u8) -> &'static str {
    match section {
        0 => "Question",
        1 => "Answer",
        2 => "Authority",
        _ => "Additional",
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn status_name(status: u32) -> String {
    match status {
        0 => "Success".to_string(),
        9003 => "NotExist".to_string(),
        9501 => "NoRecords".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_and_a_failed_lookup_carry_the_declared_fields() {
        let entries = vec![
            entry(&CacheRecord {
                entry: "www.example.com".into(),
                name: "edge.example.net".into(),
                record_type: 1,
                status: 0,
                section: Some(1),
                time_to_live: Some(120),
                data_length: Some(4),
                data: Some("93.184.216.34".into()),
            }),
            entry(&CacheRecord {
                entry: "missing.example.org".into(),
                name: "missing.example.org".into(),
                record_type: 1,
                status: 9003,
                section: None,
                time_to_live: None,
                data_length: None,
                data: None,
            }),
        ];
        forensickle_parsers::assert_declared_fields("dns_cache", DnsCache.fields(), &entries);
        assert_eq!(entries[0]["record_type_name"], "A");
        assert_eq!(entries[0]["section"], "Answer");
        assert_eq!(entries[0]["status_name"], "Success");
        assert_eq!(entries[0]["entry"], "www.example.com");
        assert_eq!(entries[0]["record_name"], "edge.example.net");
        assert_eq!(entries[1]["status_name"], "NotExist");
        assert_eq!(entries[1]["record"], Value::Null);
        assert_eq!(entries[1]["section"], Value::Null);
    }

    #[test]
    fn types_sections_and_statuses_are_named() {
        assert_eq!(type_name(28), "AAAA");
        assert_eq!(type_name(65), "HTTPS");
        assert_eq!(type_name(999), "999");
        assert_eq!(section_name(2), "Authority");
        assert_eq!(section_name(3), "Additional");
        assert_eq!(status_name(9501), "NoRecords");
        assert_eq!(status_name(1460), "1460");
    }

    /// The machine running the tests has looked something up.
    #[cfg(windows)]
    #[test]
    fn the_live_cache_can_be_read_when_elevated() {
        if forensickle_core::privilege::is_elevated() != Some(true) {
            assert!(
                DnsCache.collect().is_err(),
                "unelevated, an empty cache is reported as unreadable"
            );
            return;
        }
        let entries = DnsCache.collect().unwrap();
        forensickle_parsers::assert_declared_fields("dns_cache", DnsCache.fields(), &entries);
        assert!(!entries.is_empty());
        assert!(entries
            .iter()
            .any(|e| e["status"] == 0 && e["record"].is_string()));
    }
}
