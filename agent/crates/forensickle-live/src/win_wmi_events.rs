//! Permanent WMI event subscriptions, read through WMI itself.
//!
//! Every namespace under `ROOT` is visited, and in each the filters,
//! consumers, bindings and timers are asked for by their base class, so
//! that every kind of consumer comes back, whatever class it is. Each
//! object is handed on with its class, its path and every property.
//! Nothing is created or changed.
//!
//! Like the other WMI modules, this cannot be type-checked off Windows.

use serde_json::{json, Map, Value};
use wmi::{COMLibrary, Variant, WMIConnection};

/// One object as WMI gave it.
pub struct Object {
    pub namespace: String,
    /// The base class it was asked for by.
    pub asked_as: &'static str,
    pub class: Option<String>,
    pub path: Option<String>,
    pub properties: Map<String, Value>,
}

/// What was found, and the namespaces that could not be looked in.
pub struct Found {
    pub objects: Vec<Object>,
    pub namespaces: usize,
    pub refused: Vec<String>,
}

/// The base classes of what makes a subscription.
const ASKED: [&str; 4] = [
    "__EventFilter",
    "__EventConsumer",
    "__FilterToConsumerBinding",
    "__TimerInstruction",
];

/// Namespaces nest; nothing real is this deep.
const DEEPEST: usize = 8;

pub fn subscriptions() -> Result<Found, String> {
    let com = COMLibrary::new().map_err(|e| format!("could not start COM: {e}"))?;
    let mut found = Found {
        objects: Vec::new(),
        namespaces: 0,
        refused: Vec::new(),
    };
    let mut waiting = vec![("ROOT".to_string(), 0usize)];
    while let Some((namespace, depth)) = waiting.pop() {
        let connection = match WMIConnection::with_namespace_path(&namespace, com) {
            Ok(connection) => connection,
            Err(e) => {
                if depth == 0 {
                    return Err(format!("could not connect to WMI: {e}"));
                }
                found.refused.push(namespace);
                continue;
            }
        };
        found.namespaces += 1;
        if depth < DEEPEST {
            for child in objects(&connection, "SELECT Name FROM __NAMESPACE") {
                if let Some(Value::String(name)) = child.1.get("Name") {
                    waiting.push((format!("{namespace}\\{name}"), depth + 1));
                }
            }
        }
        for asked_as in ASKED {
            for (wrapper, properties) in objects(&connection, &format!("SELECT * FROM {asked_as}"))
            {
                found.objects.push(Object {
                    namespace: namespace.clone(),
                    asked_as,
                    class: wrapper.class().ok(),
                    path: wrapper.path().ok(),
                    properties,
                });
            }
        }
    }
    Ok(found)
}

/// Every object a query returns, with its properties. A namespace that
/// has no such class answers with an error, which is no objects.
fn objects(
    connection: &WMIConnection,
    query: &str,
) -> Vec<(wmi::IWbemClassWrapper, Map<String, Value>)> {
    let Ok(results) = connection.exec_query(query) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for object in results {
        let Ok(object) = object else { break };
        let mut properties = Map::new();
        for name in object.list_properties().unwrap_or_default() {
            if let Ok(value) = object.get_property(&name) {
                properties.insert(name, plain(&value));
            }
        }
        out.push((object, properties));
    }
    out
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
