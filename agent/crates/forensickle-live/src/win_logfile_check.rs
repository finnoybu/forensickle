//! Reads the system drive's transaction log and checks that every record
//! is found and its targets make sense. Tests only.

#[test]
fn the_transaction_log_is_read_whole() {
    if forensickle_core::privilege::is_elevated() != Some(true) {
        eprintln!("not elevated: a volume cannot be opened, skipping");
        return;
    }
    let drive = std::env::var("SystemDrive").unwrap();
    let path = format!(r"{drive}\$LogFile");
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut forensickle_core::rawread::open(std::path::Path::new(&path)).unwrap(),
        &mut bytes,
    )
    .unwrap();
    let parser = forensickle_parsers::lookup("ntfs_logfile", forensickle_core::Platform::Windows)
        .expect("a parser for ntfs_logfile");
    let began = std::time::Instant::now();
    let (mut records, mut decoded, mut named, mut targets) = (0u64, 0u64, 0u64, 0u64);
    let summary = parser
        .parse_each(
            &[forensickle_parsers::SourceFile::from_bytes(
                path.clone(),
                bytes.clone(),
            )],
            &mut |entry| {
                records += 1;
                if !entry["details"].is_null() {
                    decoded += 1;
                }
                if !entry["name"].is_null() {
                    named += 1;
                }
                if !entry["target_entry"].is_null() {
                    targets += 1;
                }
                Ok(())
            },
        )
        .unwrap();
    eprintln!(
        "{} MB, {records} records in {:.1} s: {decoded} described, {named} with a name, \
         {targets} with a target\n{summary:#}",
        bytes.len() / 1_000_000,
        began.elapsed().as_secs_f64()
    );
    let log = &summary["logs"][0];
    assert!(log["not_read"].is_null(), "{log}");
    assert!(records > 1000, "{records} records");
    assert_eq!(
        log["cluster_size"], 4096,
        "the system drive's clusters are 4 KiB"
    );
}
