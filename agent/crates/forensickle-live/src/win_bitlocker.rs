//! BitLocker's own account of each volume, read through WMI.
//!
//! `Win32_EncryptableVolume` is the documented view of every volume
//! BitLocker could protect and how it stands. Each volume is handed on
//! with every property as it came; nothing is unlocked, suspended or
//! changed.
//!
//! On a Windows Server without BitLocker's optional feature, its part of
//! WMI is not there, and there are no volumes to give.
//!
//! Like the other WMI modules, this cannot be type-checked off Windows.

use std::collections::HashMap;

use serde_json::{json, Map, Value};
use wmi::{COMLibrary, Variant, WMIConnection};

pub fn volumes() -> Result<Vec<Map<String, Value>>, String> {
    let com = COMLibrary::new().map_err(|e| format!("could not start COM: {e}"))?;
    let connection = match WMIConnection::with_namespace_path(
        "ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption",
        com,
    ) {
        Ok(connection) => connection,
        // WBEM_E_INVALID_NAMESPACE: BitLocker is not installed, as on a
        // Windows Server without its optional feature. There is nothing
        // to give, which is not a failure.
        Err(e) if not_installed(&e.to_string()) => return Ok(Vec::new()),
        Err(e) => return Err(format!("could not connect to BitLocker's part of WMI: {e}")),
    };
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

/// Whether WMI's answer is that the namespace is not there (0x8004100E).
fn not_installed(error: &str) -> bool {
    error.to_ascii_lowercase().contains("8004100e")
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
