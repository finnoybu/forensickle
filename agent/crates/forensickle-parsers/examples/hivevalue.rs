//! Development aid: print one value of a key in full, as hex with the bytes
//! read as text beside them, for working out a layout that is not published.
//!
//!     hivevalue <hive> <key path> <value name> [log ...]

use forensickle_parsers::hive::Hive;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        eprintln!("usage: hivevalue <hive> <key path> <value name> [log ...]");
        std::process::exit(2);
    }
    let primary = std::fs::read(&args[0]).expect("hive");
    let logs: Vec<(String, Vec<u8>)> = args[3..]
        .iter()
        .map(|name| (name.clone(), std::fs::read(name).expect("log")))
        .collect();
    let hive = Hive::load(primary, &logs).expect("load");
    let key = hive.open(&args[1]).expect("read").expect("no such key");
    let value = key
        .values_readable()
        .into_iter()
        .find(|value| value.name.eq_ignore_ascii_case(&args[2]))
        .expect("no such value");
    println!(
        "{} bytes, type {}, key written {}",
        value.data.len(),
        value.kind,
        key.last_write().unwrap_or_default()
    );
    for (row, bytes) in value.data.chunks(16).enumerate() {
        let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let text: String = bytes
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        println!("{:06x}  {:<48}  {text}", row * 16, hex.join(" "));
    }
}
