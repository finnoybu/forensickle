//! Checks the folders' indexes read from the volume against Windows' own
//! listing of the same folders. Tests only.

use std::collections::{BTreeSet, HashMap};

#[test]
fn every_folder_lists_what_windows_lists() {
    if forensickle_core::privilege::is_elevated() != Some(true) {
        eprintln!("not elevated: a volume cannot be opened, skipping");
        return;
    }
    // FK_I30_DRIVE=E: reads another drive's indexes, for the timings; the
    // folders compared with Windows' listing are on the system drive.
    let system = std::env::var("SystemDrive").unwrap();
    let drive = std::env::var("FK_I30_DRIVE").unwrap_or_else(|_| system.clone());
    let source = format!(r"{drive}\$I30");
    let began = std::time::Instant::now();
    let mut bytes = Vec::new();
    let mut collector =
        forensickle_core::ntfs_index::collector(std::path::Path::new(&source), None).unwrap();
    std::io::Read::read_to_end(&mut collector, &mut bytes).unwrap();
    eprintln!(
        "{} MB of indexes gathered in {:.1} s: {:?}",
        bytes.len() / 1_000_000,
        began.elapsed().as_secs_f64(),
        collector.stats()
    );
    let parser = forensickle_parsers::lookup("ntfs_indexes", forensickle_core::Platform::Windows)
        .expect("a parser for ntfs_indexes");
    let began = std::time::Instant::now();
    let mut names: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut counts = (0u64, 0u64, 0u64);
    let summary = parser
        .parse_each(
            &[forensickle_parsers::SourceFile::from_bytes(
                source.clone(),
                bytes,
            )],
            &mut |entry| {
                if entry["current"] == true {
                    counts.0 += 1;
                    if entry["name_type"] != "dos" {
                        names
                            .entry(entry["directory"].as_str().unwrap().to_lowercase())
                            .or_default()
                            .insert(entry["name"].as_str().unwrap().to_lowercase());
                    }
                } else if entry["from_slack"] == true {
                    counts.1 += 1;
                } else {
                    counts.2 += 1;
                }
                Ok(())
            },
        )
        .unwrap();
    eprintln!(
        "parsed in {:.1} s: {} current, {} from slack, {} in records out of use; {summary}",
        began.elapsed().as_secs_f64(),
        counts.0,
        counts.1,
        counts.2
    );
    if !drive.eq_ignore_ascii_case(&system) {
        return;
    }
    let root = std::env::var("SystemRoot").unwrap();
    let mut wrong = Vec::new();
    for folder in [
        root.clone(),
        format!(r"{root}\System32"),
        format!(r"{root}\System32\drivers"),
        format!(r"{root}\Fonts"),
        format!(r"{root}\INF"),
    ] {
        let listed: BTreeSet<String> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_lowercase())
            .collect();
        let found = names
            .get(&folder.to_lowercase())
            .cloned()
            .unwrap_or_default();
        let missing: Vec<_> = listed.difference(&found).take(10).collect();
        let extra: Vec<_> = found.difference(&listed).take(10).collect();
        eprintln!(
            "{folder}: Windows lists {}, the index {}",
            listed.len(),
            found.len()
        );
        if !missing.is_empty() || !extra.is_empty() {
            wrong.push(format!("{folder}: missing {missing:?}, extra {extra:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
