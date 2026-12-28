//! Readers written for macOS and Linux tell what a file is by its path,
//! with `/` between the folders. A Windows machine keeps many of the same
//! files, in the same folders of a person's profile, under paths written
//! with `\`. [`with_slashes`] lets such a reader serve Windows as it is:
//! it is given the Windows paths written with `/`, and the paths it
//! reports are written back as Windows writes them.

use serde_json::Value;

use crate::{ParseError, SourceFile};

/// Whether a path begins with a drive (`C:\` or `C:/`).
fn on_a_drive(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Runs a reader on sources whose Windows paths are written with `/`, and
/// writes the paths in the fields named back with `\`. `path` is always
/// one of them. Sources with no Windows path among them are read as they
/// are and nothing is changed.
///
/// Only the fields named are written back: a value a file itself holds
/// may be a Windows path written with `/`, as Git writes them, and is
/// given as stored.
pub(crate) fn with_slashes(
    sources: &[SourceFile],
    path_fields: &[&str],
    read: impl FnOnce(&[SourceFile]) -> Result<Vec<Value>, ParseError>,
) -> Result<Vec<Value>, ParseError> {
    let Some(slashed) = slashed(sources) else {
        return read(sources);
    };
    let mut entries = read(&slashed)?;
    for entry in &mut entries {
        written_back(entry, path_fields);
    }
    Ok(entries)
}

fn slashed(sources: &[SourceFile]) -> Option<Vec<SourceFile>> {
    if !sources.iter().any(|s| on_a_drive(&s.original_path)) {
        return None;
    }
    Some(
        sources
            .iter()
            .map(|source| {
                let mut source = source.clone();
                if on_a_drive(&source.original_path) {
                    source.original_path = source.original_path.replace('\\', "/");
                }
                source
            })
            .collect(),
    )
}

fn written_back(entry: &mut Value, path_fields: &[&str]) {
    let Some(object) = entry.as_object_mut() else {
        return;
    };
    for field in std::iter::once(&"path").chain(path_fields) {
        if let Some(Value::String(text)) = object.get_mut(*field) {
            if on_a_drive(text) {
                *text = text.replace('/', "\\");
            }
        }
    }
}

/// [`with_slashes`] for a reader that hands each entry on as it reads it.
pub(crate) fn with_slashes_each(
    sources: &[SourceFile],
    path_fields: &[&str],
    sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    read: impl FnOnce(
        &[SourceFile],
        &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError>,
) -> Result<Value, ParseError> {
    let Some(slashed) = slashed(sources) else {
        return read(sources, sink);
    };
    read(&slashed, &mut |mut entry| {
        written_back(&mut entry, path_fields);
        sink(entry)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_windows_path_is_read_with_slashes_and_reported_as_windows_writes_it() {
        let sources = [
            SourceFile::from_bytes(r"C:\Users\ada\.gitconfig", Vec::new()),
            SourceFile::from_bytes("/home/ada/.gitconfig", Vec::new()),
        ];
        let entries = with_slashes(&sources, &["folder"], |sources| {
            Ok(sources
                .iter()
                .map(|source| {
                    json!({
                        "path": source.original_path,
                        "folder": source.original_path.rsplit_once('/').unwrap().0,
                        "value": "C:/Program Files/Git/bin/sh.exe",
                    })
                })
                .collect())
        })
        .unwrap();
        assert_eq!(entries[0]["path"], r"C:\Users\ada\.gitconfig");
        assert_eq!(entries[0]["folder"], r"C:\Users\ada");
        // What a file holds is given as stored.
        assert_eq!(entries[0]["value"], "C:/Program Files/Git/bin/sh.exe");
        assert_eq!(entries[1]["path"], "/home/ada/.gitconfig");
        assert_eq!(entries[1]["folder"], "/home/ada");
    }
}
