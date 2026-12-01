//! Development aid: run one parser over files on disk and print its entries.
//!
//!     parse <artifact> <original path>=<local file> ...
//!
//! One JSON array, or for an artifact too large to hold, an entry to a line.

use forensickle_core::Platform;
use forensickle_parsers::SourceFile;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parser = forensickle_parsers::lookup(&args[0], Platform::Windows).expect("no such parser");
    let sources: Vec<SourceFile> = args[1..]
        .iter()
        .map(|pair| {
            let (original, local) = pair.split_once('=').expect("original=local");
            SourceFile::new(original, local)
        })
        .collect();
    // An artifact too large to hold is printed an entry to a line, and its
    // summary goes to the error stream.
    if parser.streamed() {
        use std::io::Write;
        let mut out = std::io::BufWriter::new(std::io::stdout().lock());
        let summary = parser
            .parse_each(&sources, &mut |entry| {
                serde_json::to_writer(&mut out, &entry).unwrap();
                out.write_all(b"\n").unwrap();
                Ok(())
            })
            .expect("parse");
        eprintln!("{summary}");
        return;
    }
    let entries = parser.parse(&sources).expect("parse");
    println!("{}", serde_json::to_string(&entries).unwrap());
}
