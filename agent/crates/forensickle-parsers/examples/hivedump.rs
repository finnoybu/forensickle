//! Development aid: load a hive with its logs and print what replay did and
//! the keys under a path.
//!
//!     hivedump <hive> [--key PATH] [log ...]

use forensickle_parsers::hive::Hive;

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut path = String::new();
    if let Some(at) = args.iter().position(|a| a == "--key") {
        path = args.remove(at + 1);
        args.remove(at);
    }
    let primary = std::fs::read(&args[0]).expect("hive");
    let logs: Vec<(String, Vec<u8>)> = args[1..]
        .iter()
        .map(|name| (name.clone(), std::fs::read(name).expect("log")))
        .collect();
    let hive = Hive::load(primary, &logs).expect("load");
    println!("replay needed: {}", hive.replay.needed);
    for log in &hive.replay.applied {
        println!(
            "  {}: applied {} entries ({} to {})",
            log.name, log.entries, log.first_sequence, log.last_sequence
        );
    }
    for note in &hive.replay.notes {
        println!("  note: {note}");
    }
    let key = hive.open(&path).expect("walk").expect("no such key");
    if let Ok(name) = std::env::var("HIVEDUMP_RAW") {
        // The bytes of one value of this key, to the file HIVEDUMP_OUT names.
        let value = key
            .values()
            .expect("values")
            .into_iter()
            .find(|v| v.name.eq_ignore_ascii_case(&name))
            .expect("no such value");
        let out = std::env::var("HIVEDUMP_OUT").expect("HIVEDUMP_OUT");
        std::fs::write(&out, &value.data).unwrap();
        std::fs::write(format!("{out}.slack"), &value.slack).unwrap();
        return;
    }
    if std::env::var_os("HIVEDUMP_VALUES").is_some() {
        // The value names used by the keys under this one, with how many
        // keys use each, its type, and one example.
        let mut seen: std::collections::BTreeMap<String, (u32, u32, String)> = Default::default();
        for sub in key.subkeys().expect("subkeys") {
            for value in sub.values().expect("values") {
                let example = value
                    .string()
                    .or_else(|| value.number().map(|n| n.to_string()))
                    .unwrap_or_else(|| format!("{} bytes", value.data.len()));
                let slot = seen
                    .entry(value.name.clone())
                    .or_insert((0, value.kind, String::new()));
                slot.0 += 1;
                if slot.2.is_empty() && !example.is_empty() {
                    slot.2 = example.chars().take(70).collect();
                }
            }
        }
        for (name, (count, kind, example)) in seen {
            println!("  {name:<34} {count:>5} type {kind:<2} {example:?}");
        }
        return;
    }
    println!(
        "{} (last write {})",
        key.name(),
        key.last_write().unwrap_or_default()
    );
    for value in key.values().expect("values") {
        println!(
            "  value {:?} type {} = {:?}",
            value.name,
            value.kind,
            value
                .string()
                .map(|s| s.chars().take(80).collect::<String>())
        );
    }
    let mut total = 0usize;
    for sub in key.subkeys().expect("subkeys") {
        println!(
            "  {} (last write {}, {} subkeys)",
            sub.name(),
            sub.last_write().unwrap_or_default(),
            sub.subkey_count()
        );
        total += 1;
    }
    println!("{total} subkeys");
    // Walk everything, to shake out anything the reader cannot follow.
    fn walk(key: forensickle_parsers::hive::Key, count: &mut (u64, u64, u64)) {
        count.0 += 1;
        match key.values() {
            Ok(values) => count.1 += values.len() as u64,
            Err(_) => count.2 += 1,
        }
        match key.subkeys() {
            Ok(subkeys) => subkeys.into_iter().for_each(|k| walk(k, count)),
            Err(_) => count.2 += 1,
        }
    }
    let mut count = (0, 0, 0);
    walk(hive.root().expect("root"), &mut count);
    println!(
        "whole hive: {} keys, {} values, {} unreadable",
        count.0, count.1, count.2
    );
}
