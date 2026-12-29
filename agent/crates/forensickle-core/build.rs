//! Says which build this is, and bundles every artifact definition from the language-neutral registry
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
        let text = text.trim_start_matches('\u{feff}');
        check(path, text);
        if i > 0 {
            bundle.push(',');
        }
        bundle.push_str(text);
    }
    bundle.push(']');

    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("registry.json");
    fs::write(&out, bundle).unwrap();

    build_number(&manifest_dir);
}

/// Stops the build on a definition that could not be relied on: one that
/// is not JSON, is named for another artifact than its file, or does not
/// say in so many words whether it can be parsed and whether it has a
/// source to keep, or says it has one to keep where it names no file (or
/// the other way about). Found here, and not on an endpoint.
fn check(path: &std::path::Path, text: &str) {
    let name = path.display();
    let definition: serde_json::Value =
        serde_json::from_str(text).unwrap_or_else(|e| panic!("{name} is not JSON: {e}"));
    let stem = path.file_stem().and_then(|stem| stem.to_str());
    assert_eq!(
        definition.get("artifact_id").and_then(|id| id.as_str()),
        stem,
        "{name}: artifact_id is not the name of the file"
    );
    for flag in ["can_parse", "can_retain"] {
        assert!(
            definition.get(flag).is_some_and(|value| value.is_boolean()),
            "{name}: {flag} must be true or false"
        );
    }
    // `can_retain` says there is a file to copy, and nothing else: it is
    // true exactly where some platform names source paths, or says that
    // it finds its files as it runs.
    let names_a_file = definition
        .get("platforms")
        .and_then(|platforms| platforms.as_object())
        .is_some_and(|platforms| {
            platforms.values().any(|config| {
                config
                    .get("source_paths")
                    .and_then(|paths| paths.as_array())
                    .is_some_and(|paths| !paths.is_empty())
                    || config
                        .get("keeps_found_files")
                        .and_then(|keeps| keeps.as_bool())
                        .unwrap_or(false)
            })
        });
    assert_eq!(
        definition
            .get("can_retain")
            .and_then(|value| value.as_bool()),
        Some(names_a_file),
        "{name}: can_retain must be true where a platform names source paths or keeps the files it finds, and only there"
    );
}

/// Works out which build this is and hands it to the compiler: the count
/// of commits behind it (the third number of the version), the commit, and
/// whether the source had been changed since. Where git cannot say (no
/// git, no repository, a clone without its history), the build says so
/// and keeps the version as the manifest has it.
fn build_number(manifest_dir: &std::path::Path) {
    let root = manifest_dir.join("../../..");
    let git = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(args)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    // The build is worked out again when a commit is made or checked out,
    // and when any source of the agent changes, so that "modified" and
    // the time are those of the source that was built.
    for watched in [
        ".git/HEAD",
        ".git/index",
        ".git/packed-refs",
        ".git/refs/heads",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(watched).display());
    }
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("..").display()
    );

    let package = env::var("CARGO_PKG_VERSION").unwrap();
    let whole = git(&["rev-parse", "--is-shallow-repository"]).as_deref() == Some("false");
    let count = git(&["rev-list", "--count", "HEAD"]).filter(|_| whole);
    let commit = git(&["rev-parse", "--short=7", "HEAD"]);
    let modified = git(&["status", "--porcelain"]).map(|changes| !changes.is_empty());

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // The version is the release's, as the manifest has it. The count of
    // commits goes beside it as the build's number.
    println!("cargo:rustc-env=FORENSICKLE_VERSION={package}");
    println!(
        "cargo:rustc-env=FORENSICKLE_BUILD_NUMBER={}",
        count.unwrap_or_default()
    );
    println!(
        "cargo:rustc-env=FORENSICKLE_COMMIT={}",
        commit.unwrap_or_default()
    );
    println!(
        "cargo:rustc-env=FORENSICKLE_MODIFIED={}",
        match modified {
            Some(true) => "yes",
            Some(false) => "no",
            None => "",
        }
    );
    println!("cargo:rustc-env=FORENSICKLE_BUILT={now}");
}
