//! BitLocker's own account of each volume, read through WMI.
//!
//! `Win32_EncryptableVolume` is the documented view of every volume
//! BitLocker could protect and how it stands. Each volume is handed on
//! with every property as it came; nothing is unlocked, suspended or
//! changed.
//!
//! Like the other WMI modules, this cannot be type-checked off Windows.

use std::collections::HashMap;

use serde_json::{json, Map, Value};
use wmi::{COMLibrary, Variant, WMIConnection};

pub fn volumes() -> Result<Vec<Map<String, Value>>, String> {
    let com = COMLibrary::new().map_err(|e| format!("could not start COM: {e}"))?;
    let connection =
        WMIConnection::with_namespace_path("ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption", com)
            .map_err(|e| format!("could not connect to BitLocker's part of WMI: {e}"))?;
    let query = "SELECT * FROM Win32_EncryptableVolume";
    let found: Vec<HashMap<String, Variant>> = connection
        .raw_query(query)
        .map_err(|e| format!("WMI did not answer '{query}': {e}"))?;
    Ok(found
        .iter()
        .map(|row| {
            row.iter()
                .map(|(name, value)| (name.clone(), plain(value)))
                .collect()
        })
        .collect())
}

fn plain(value: &Variant) -> Value {
    match value {
        Variant::String(s) => json!(s),
        Variant::Bool(b) => json!(b),
        Variant::UI1(n) => json!(n),
        Variant::UI2(n) => json!(n),
        Variant::UI4(n) => json!(n),
        Variant::UI8(n) => json!(n),
        Variant::I1(n) => json!(n),
        Variant::I2(n) => json!(n),
        Variant::I4(n) => json!(n),
        Variant::I8(n) => json!(n),
        _ => Value::Null,
    }
}
