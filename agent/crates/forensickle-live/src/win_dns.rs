//! The Windows DNS resolver cache, read through WMI.
//!
//! `MSFT_DNSClientCache` in `ROOT\StandardCimv2` is the documented view of
//! the cache: it is what `Get-DnsClientCache` shows. It lists failed lookups
//! with their status, does not depend on the system language, and reads only
//! the cache.
//!
//! This is the one Windows module that cannot be type-checked off Windows,
//! because the COM bindings it uses only build there.

use std::collections::HashMap;

use wmi::{COMLibrary, Variant, WMIConnection};

use crate::dns_cache::CacheRecord;

pub fn cache() -> Result<Vec<CacheRecord>, String> {
    let com = COMLibrary::new().map_err(|e| format!("could not start COM: {e}"))?;
    let connection = WMIConnection::with_namespace_path("ROOT\\StandardCimv2", com)
        .map_err(|e| format!("could not connect to WMI: {e}"))?;
    let rows: Vec<HashMap<String, Variant>> = connection
        .raw_query(
            "SELECT Entry, Name, Type, Status, Section, TimeToLive, DataLength, Data \
             FROM MSFT_DNSClientCache",
        )
        .map_err(|e| format!("could not read the DNS client cache from WMI: {e}"))?;

    Ok(rows
        .iter()
        .map(|row| {
            let entry = text(row.get("Entry")).unwrap_or_default();
            let status = number(row.get("Status")).unwrap_or(0) as u32;
            // A remembered failure has a status and nothing else.
            let failed = status != 0;
            CacheRecord {
                name: text(row.get("Name")).unwrap_or_else(|| entry.clone()),
                entry,
                record_type: number(row.get("Type")).unwrap_or(0) as u16,
                status,
                section: number(row.get("Section"))
                    .filter(|_| !failed)
                    .map(|n| n as u8),
                time_to_live: number(row.get("TimeToLive"))
                    .filter(|_| !failed)
                    .map(|n| n as u32),
                data_length: number(row.get("DataLength"))
                    .filter(|_| !failed)
                    .map(|n| n as u16),
                data: text(row.get("Data")),
            }
        })
        .collect())
}

/// WMI hands back whichever integer width it likes for a numeric property.
fn number(value: Option<&Variant>) -> Option<u64> {
    match value? {
        Variant::UI1(n) => Some(u64::from(*n)),
        Variant::UI2(n) => Some(u64::from(*n)),
        Variant::UI4(n) => Some(u64::from(*n)),
        Variant::UI8(n) => Some(*n),
        Variant::I1(n) => u64::try_from(*n).ok(),
        Variant::I2(n) => u64::try_from(*n).ok(),
        Variant::I4(n) => u64::try_from(*n).ok(),
        Variant::I8(n) => u64::try_from(*n).ok(),
        Variant::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn text(value: Option<&Variant>) -> Option<String> {
    match value? {
        Variant::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}
