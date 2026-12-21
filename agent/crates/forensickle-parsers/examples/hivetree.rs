//! Development aid: print a key and everything under it, to a given depth.
//!
//!     hivetree <hive> <key path> <depth> [log ...]

use forensickle_parsers::hive::{Hive, Key};

fn show(key: &Key<'_>, depth: usize, left: usize) {
    let pad = "  ".repeat(depth);
    println!(
        "{pad}[{}] {}",
        key.name(),
        key.last_write().unwrap_or_default()
    );
    for value in key.values_readable() {
        let shown = value
            .string()
            .or_else(|| value.number().map(|n| n.to_string()))
            .unwrap_or_else(|| {
                let hex: String = value
                    .data
                    .iter()
                    .take(40)
                    .map(|b| format!("{b:02x}"))
                    .collect();
                format!("({} bytes, type {}) {hex}", value.data.len(), value.kind)
            });
        let tail: String = value.data[value.data.len().saturating_sub(6)..]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        println!(
            "{pad}  {} = {} [{} bytes, ends {tail}]",
            value.name,
            shown.chars().take(110).collect::<String>(),
            value.data.len()
        );
    }
    if left == 0 {
        return;
    }
    for sub in key.subkeys().unwrap_or_default() {
        show(&sub, depth + 1, left - 1);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let primary = std::fs::read(&args[0]).expect("hive");
    let logs: Vec<(String, Vec<u8>)> = args[3..]
        .iter()
        .map(|name| (name.clone(), std::fs::read(name).expect("log")))
        .collect();
    let hive = Hive::load(primary, &logs).expect("load");
    let key = hive.open(&args[1]).expect("walk").expect("no such key");
    show(&key, 0, args[2].parse().expect("depth"));
    for found in hive.deleted_keys() {
        if let Some(parent) = &found.parent {
            if parent.to_lowercase().starts_with(&args[1].to_lowercase()) {
                println!(
                    "DELETED under {parent}: [{}] {}",
                    found.key.name(),
                    found.key.last_write().unwrap_or_default()
                );
            }
        }
    }
}
