//! Development aid: checks that a hive read from shared bytes (with only
//! the bins its logs change held apart) reads as the same hive given
//! outright does. Every hive under a folder is checked, each with the
//! logs beside it.
//!
//!     hiveshared <folder>
//!
//! Prints counts, sizes and what damage was met, and nothing a hive holds.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use forensickle_parsers::hive::{Hive, Key};

#[derive(Default)]
struct Read {
    /// One number for each thing read, in the order it was read.
    lines: Vec<u64>,
    keys: usize,
    values: usize,
    damage: Vec<String>,
}

impl Read {
    fn line(&mut self, what: impl Hash) {
        let mut hasher = DefaultHasher::new();
        what.hash(&mut hasher);
        self.lines.push(hasher.finish());
    }

    fn key(&mut self, key: &Key<'_>, depth: usize) {
        self.keys += 1;
        self.line(("key", depth, key.name(), key.last_write()));
        match key.values() {
            Ok(values) => {
                for value in values {
                    self.values += 1;
                    self.line(("value", value.name, value.kind, value.data, value.slack));
                }
            }
            Err(e) => {
                self.line("values unreadable");
                self.damage.push(format!("values: {e}"));
            }
        }
        match key.subkeys_and_damage() {
            Ok((subkeys, lost)) => {
                for e in lost {
                    self.line("subkey unreadable");
                    self.damage.push(format!("subkey: {e}"));
                }
                for subkey in subkeys {
                    self.key(&subkey, depth + 1);
                }
            }
            Err(e) => {
                self.line("subkeys unreadable");
                self.damage.push(format!("subkeys: {e}"));
            }
        }
    }
}

fn read(hive: &Hive) -> Read {
    let mut read = Read::default();
    match hive.root() {
        Ok(root) => read.key(&root, 0),
        Err(e) => read.damage.push(format!("root: {e}")),
    }
    for deleted in hive.deleted_keys() {
        read.line(("deleted", deleted.parent, deleted.key.name()));
    }
    read
}

fn hives_under(folder: &Path, found: &mut Vec<PathBuf>) {
    let Ok(listing) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in listing.flatten() {
        let path = entry.path();
        if path.is_dir() {
            hives_under(&path, found);
            continue;
        }
        let lower = path.to_string_lossy().to_ascii_lowercase();
        if lower.ends_with(".log") || lower.ends_with(".log1") || lower.ends_with(".log2") {
            continue;
        }
        let mut start = [0u8; 4];
        let is_hive = std::fs::File::open(&path)
            .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut start))
            .is_ok()
            && &start == b"regf";
        if is_hive {
            found.push(path);
        }
    }
}

fn main() {
    let folder = std::env::args().nth(1).expect("a folder");
    let mut hives = Vec::new();
    hives_under(Path::new(&folder), &mut hives);
    hives.sort();
    let mut unlike = 0;
    for (number, path) in hives.iter().enumerate() {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let primary = std::fs::read(path).expect("hive");
        let logs: Vec<(String, Vec<u8>)> = [".LOG1", ".LOG2", ".LOG"]
            .iter()
            .filter_map(|ending| {
                let log = format!("{}{ending}", path.display());
                std::fs::read(&log).ok().map(|bytes| (log, bytes))
            })
            .collect();
        let log_bytes: usize = logs.iter().map(|(_, log)| log.len()).sum();
        println!(
            "[{}] {name}: {} bytes, {} log(s) of {log_bytes} bytes",
            number + 1,
            primary.len(),
            logs.len()
        );
        let shared = Hive::load_shared(Arc::new(primary.clone()), &logs);
        let outright = Hive::load(primary, &logs);
        let (shared, outright) = match (shared, outright) {
            (Ok(shared), Ok(outright)) => (shared, outright),
            (shared, outright) => {
                let same = shared.as_ref().err().map(ToString::to_string)
                    == outright.as_ref().err().map(ToString::to_string);
                println!(
                    "    not loaded: outright {:?}, shared {:?}{}",
                    outright.err().map(|e| e.to_string()),
                    shared.err().map(|e| e.to_string()),
                    if same { "" } else { "  <-- UNLIKE" }
                );
                unlike += usize::from(!same);
                continue;
            }
        };
        println!(
            "    logs: needed {}, {} applied; held: {}",
            outright.replay.needed,
            outright.replay.applied.len(),
            match shared.held_apart() {
                Some((stretches, bytes)) => format!("{stretches} stretch(es) apart, {bytes} bytes"),
                None => "a whole copy".to_string(),
            }
        );
        let (a, b) = (read(&outright), read(&shared));
        let differing = a.lines.iter().zip(&b.lines).filter(|(a, b)| a != b).count()
            + a.lines.len().abs_diff(b.lines.len());
        println!(
            "    outright: {} keys, {} values, {} read, {} damaged; shared: {} keys, {} values, {} read, {} damaged",
            a.keys,
            a.values,
            a.lines.len(),
            a.damage.len(),
            b.keys,
            b.values,
            b.lines.len(),
            b.damage.len()
        );
        if differing == 0 && a.damage == b.damage {
            println!("    the same");
        } else {
            unlike += 1;
            let first = a.lines.iter().zip(&b.lines).position(|(a, b)| a != b);
            println!("    UNLIKE: {differing} differ, the first at {first:?}");
            for e in b.damage.iter().filter(|e| !a.damage.contains(e)).take(8) {
                println!("      only shared: {e}");
            }
            for e in a.damage.iter().filter(|e| !b.damage.contains(e)).take(8) {
                println!("      only outright: {e}");
            }
        }
    }
    println!("{} hive(s) checked, {unlike} unlike", hives.len());
}
