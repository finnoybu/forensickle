//! Bundles every artifact definition from the language-neutral registry
//! (`forensickle/registry/artifacts/*.json`) into one JSON array that is
//! embedded in the binary. The registry stays the single source of truth;
//! nothing about an artifact's identity or location is restated in Rust.

use std::{env, fs, path::PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let registry_dir = manifest_dir.join("../../../forensickle/registry/artifacts");
    println!("cargo:rerun-if-changed={}", registry_dir.display());

    let mut files: Vec<PathBuf> = fs::read_dir(&registry_dir)
        .unwrap_or_else(|e| panic!("cannot read registry at {}: {e}", registry_dir.display()))
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    assert!(
        !files.is_empty(),
        "no artifact definitions found in {}",
        registry_dir.display()
    );

    let mut bundle = String::from("[");
    for (i, path) in files.iter().enumerate() {
        println!("cargo:rerun-if-changed={}", path.display());
        let text = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        if i > 0 {
            bundle.push(',');
        }
        bundle.push_str(text.trim_start_matches('\u{feff}'));
    }
    bundle.push(']');

    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("registry.json");
    fs::write(&out, bundle).unwrap();
}
