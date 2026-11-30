//! Development aid: run one parser over files on disk and print its entries.
//!
//!     parse <artifact> <original path>=<local file> ...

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
    let entries = parser.parse(&sources).expect("parse");
    println!("{}", serde_json::to_string(&entries).unwrap());
}
