//! One question put to WMI, and its answer as it came.
//!
//! Each object is handed on with every property it has. Nothing is
//! created or changed.
//!
//! Like the other WMI modules, this cannot be type-checked off Windows.

use std::collections::HashMap;

use serde_json::{json, Map, Value};
use wmi::{COMLibrary, Variant, WMIConnection};

pub fn rows(namespace: &str, query: &str) -> Result<Vec<Map<String, Value>>, String> {
    let com = COMLibrary::new().map_err(|e| format!("could not start COM: {e}"))?;
    let connection = WMIConnection::with_namespace_path(namespace, com)
        .map_err(|e| format!("could not connect to WMI: {e}"))?;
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
        Variant::R4(n) => json!(n),
        Variant::R8(n) => json!(n),
        Variant::Array(items) => Value::Array(items.iter().map(plain).collect()),
        _ => Value::Null,
    }
}
