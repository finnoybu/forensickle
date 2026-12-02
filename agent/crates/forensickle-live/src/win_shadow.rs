//! Shadow copies as Windows reports them, read through WMI.
//!
//! `Win32_ShadowCopy` is the documented view of the shadow copies on a
//! machine, `Win32_ShadowStorage` of the space set aside for them, and
//! `Win32_Volume` says which drive a volume is. All three are read and
//! handed on as they came; nothing is created, mounted or changed.
//!
//! Like the DNS cache module, this cannot be type-checked off Windows.

use std::collections::HashMap;

use serde_json::{json, Map, Value};
use wmi::{COMLibrary, Variant, WMIConnection};

/// What WMI returned for each of the three classes.
pub struct Found {
    pub copies: Vec<Map<String, Value>>,
    pub storage: Vec<Map<String, Value>>,
    pub volumes: Vec<Map<String, Value>>,
}

pub fn shadow_copies() -> Result<Found, String> {
    let com = COMLibrary::new().map_err(|e| format!("could not start COM: {e}"))?;
    let connection = WMIConnection::with_namespace_path("ROOT\\CIMV2", com)
        .map_err(|e| format!("could not connect to WMI: {e}"))?;
    let rows = |query: &str| -> Result<Vec<Map<String, Value>>, String> {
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
    };
    Ok(Found {
        copies: rows("SELECT * FROM Win32_ShadowCopy")?,
        // A machine with no shadow copies may have neither of these to
        // give, and that is not a failure to list its shadow copies.
        storage: rows("SELECT * FROM Win32_ShadowStorage").unwrap_or_default(),
        volumes: rows("SELECT DeviceID, DriveLetter FROM Win32_Volume").unwrap_or_default(),
    })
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
