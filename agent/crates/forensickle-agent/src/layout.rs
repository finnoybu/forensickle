//! Where a kept source goes: inside a package, and in a package that has
//! been extracted to the layout its sources had on the endpoint.
//!
//! Inside a package a source is at `sources/<folder>/<name>`. The name is
//! the file's own. The folder is named for the folder the file was in on
//! the endpoint, by the first sixteen hexadecimal digits of the SHA-256 of
//! that folder's path (see [`folder_key`] for how the path is written).
//! So files that lay together are kept together, a hive beside its logs
//! and a database beside its journal, and no name in a package is longer
//! than the file's own name and a few dozen characters. A path on an
//! endpoint can be far longer than many programs that open archives will
//! take, and a package that mirrored such paths could not be opened whole
//! by them.
//!
//! The manifest says where each source was (`original_path`) and where it
//! is in the package (`package_path`). `extract` puts every source back
//! at the path it had, under one folder: see [`original`].

use forensickle_core::hash;

/// How many hexadecimal digits of the hash name a folder, unless two
/// folders of one collection begin with the same digits.
pub const FOLDER_DIGITS: usize = 16;

/// The parts of a path, each as a name a file system will take. A drive
/// letter becomes a part (`C:\Windows\x` is `C`, `Windows`, `x`) and a
/// network path begins with `UNC`. Names are kept as they are apart from
/// characters a file name cannot hold.
fn parts(original_path: &str) -> Vec<String> {
    let unified = original_path.replace('\\', "/");
    let (network, rest) = match unified.strip_prefix("//") {
        // `\\?\C:\x` and `\\.\C:\x` are local paths; anything else that
        // starts with two separators names a server.
        Some(rest) => match rest.strip_prefix("?/").or_else(|| rest.strip_prefix("./")) {
            Some(local) => (false, local),
            None => (true, rest),
        },
        None => (false, unified.as_str()),
    };
    let mut found = Vec::new();
    if network {
        found.push("UNC".to_string());
    }
    for part in rest.split('/') {
        let part = part.trim_end_matches(':');
        if part.is_empty() || part == "." {
            continue;
        }
        let cleaned: String = part
            .chars()
            .map(|c| {
                if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        // A name of dots alone would climb out of the folder it is
        // extracted to.
        if cleaned.chars().all(|c| c == '.') {
            found.push("_".to_string());
        } else {
            found.push(cleaned);
        }
    }
    found
}

/// Where a source is put when a package is extracted to the layout of the
/// endpoint: under `sources/`, at the path it had. `C:\Windows\x` is
/// `sources/C/Windows/x` and a network path sits under `UNC/`.
pub fn original(original_path: &str) -> String {
    let mut entry = String::from("sources");
    for part in parts(original_path) {
        entry.push('/');
        entry.push_str(&part);
    }
    entry
}

/// The folder a source was in, as it is written to be hashed, and the
/// source's own name. The folder is its parts joined by `/`, with no
/// separator before or after (`C:\Windows\System32\config\SAM` is in
/// `C/Windows/System32/config`), and in small letters where the endpoint
/// takes no notice of case, so that one folder is one folder however a
/// source happened to spell it.
pub fn folder_key(original_path: &str, ignore_case: bool) -> (String, String) {
    let mut parts = parts(original_path);
    let name = parts.pop().unwrap_or_else(|| "unnamed".to_string());
    let folder = parts.join("/");
    let folder = if ignore_case {
        folder.to_lowercase()
    } else {
        folder
    };
    (folder, name)
}

/// The SHA-256 of a folder's key, in hexadecimal.
pub fn folder_hash(folder_key: &str) -> String {
    // Reading from memory cannot fail.
    hash::hash_reader(folder_key.as_bytes())
        .map(|(sha256, _)| sha256)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_extracted_source_has_the_path_it_had_on_the_endpoint() {
        assert_eq!(
            original(r"C:\Windows\System32\config\SAM"),
            "sources/C/Windows/System32/config/SAM"
        );
        assert_eq!(
            original(r"C:\Users\Sam Smith\NTUSER.DAT"),
            "sources/C/Users/Sam Smith/NTUSER.DAT"
        );
        assert_eq!(original("/etc/hosts"), "sources/etc/hosts");
        assert_eq!(original(r"\\?\C:\$MFT"), "sources/C/$MFT");
        assert_eq!(
            original(r"\\server\share\a.txt"),
            "sources/UNC/server/share/a.txt"
        );
        // Nothing can climb out of the folder or hide a stream name.
        assert_eq!(original("/a/../../b"), "sources/a/_/_/b");
        assert_eq!(original(r"C:\a\b.txt:secret"), "sources/C/a/b.txt_secret");
    }

    #[test]
    fn a_folder_is_one_folder_however_it_is_spelled() {
        let (folder, name) = folder_key(r"C:\Windows\System32\config\SAM", true);
        assert_eq!(folder, "c/windows/system32/config");
        assert_eq!(name, "SAM");
        assert_eq!(
            folder_key(r"\\?\c:\WINDOWS\system32\CONFIG\SAM.LOG1", true).0,
            folder
        );
        // Where case counts, it is kept.
        assert_eq!(folder_key("/etc/Ssh/config", false).0, "etc/Ssh");
        // A file at the top of a drive is in the drive, and a bare name in
        // no folder at all.
        assert_eq!(folder_key(r"C:\$MFT", true), ("c".into(), "$MFT".into()));
        assert_eq!(folder_key("hosts", false), (String::new(), "hosts".into()));
        // The hash is the plain SHA-256 of that text.
        assert_eq!(
            folder_hash(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
