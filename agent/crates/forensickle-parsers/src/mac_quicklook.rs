//! What Quick Look has made thumbnails of: the files a person has had
//! shown in the Finder, in a Quick Look window or in an Open dialog,
//! kept after the files themselves are gone.
//!
//! `quicklook_cache`: the `index.sqlite` of each person's thumbnail
//! cache under their temporary folders (`C/com.apple.QuickLook.thumbnailcache`,
//! or inside `com.apple.quicklook.ThumbnailsAgent` on later versions),
//! which names each file a thumbnail was made for and, for each
//! thumbnail, its size, how often it was asked for and when last. The
//! pictures themselves are in `thumbnails.data` beside it, at the place
//! and length each row gives; the file is kept, and the pictures are not
//! taken out of it here.
//!
//! One entry for each thumbnail, with the file it is of; a file with no
//! thumbnail left has an entry of its own.
//!   source, username, user_sid
//!   file_id              the file's number in the cache
//!   folder, file_name    the file the thumbnail is of
//!   fs_id                the file as the file system knew it: the
//!                        volume and the file's number, as kept
//!   inode                the file's number, taken from `fs_id`
//!   version              the file's version the thumbnail is of, as kept
//!   thumbnail_id
//!   size, width, height  the thumbnail's size in pixels
//!   bitmap_location, bitmap_length
//!                        where its picture is in `thumbnails.data`
//!   hit_count            how often it was asked for
//!   last_hit             when it was last asked for
//!   error

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::mac_apple::time;
use crate::mac_databases::{blank, each_database};
use crate::sqlite::Database;
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "file_id",
    "folder",
    "file_name",
    "fs_id",
    "inode",
    "version",
    "thumbnail_id",
    "size",
    "width",
    "height",
    "bitmap_location",
    "bitmap_length",
    "hit_count",
    "last_hit",
    "error",
];

/// The file's number from `fs_id`, which is written as `/.file/id=<volume>.<inode>`.
fn inode_of(fs_id: &str) -> Option<i64> {
    fs_id.rsplit('.').next()?.parse().ok()
}

struct File {
    folder: Option<String>,
    name: Option<String>,
    fs_id: Option<String>,
    version: Option<String>,
}

pub struct QuicklookCache;

impl QuicklookCache {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("files") {
            return Err("the database has no table of files".into());
        }
        let mut files: HashMap<i64, File> = HashMap::new();
        database.rows("files", &mut |number, row| {
            files.insert(
                row.integer("rowid").unwrap_or(number),
                File {
                    folder: row.string("folder"),
                    name: row.string("file_name"),
                    fs_id: row.string("fs_id"),
                    // The version is bytes; its hexadecimal stands for it.
                    version: row
                        .blob("version")
                        .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
                        .or_else(|| row.string("version")),
                },
            );
            Ok(())
        })?;
        let describe = |entry: &mut serde_json::Map<String, Value>, id: i64| {
            entry.insert("file_id".into(), json!(id));
            if let Some(file) = files.get(&id) {
                entry.insert("folder".into(), json!(file.folder));
                entry.insert("file_name".into(), json!(file.name));
                entry.insert("fs_id".into(), json!(file.fs_id));
                entry.insert(
                    "inode".into(),
                    json!(file.fs_id.as_deref().and_then(inode_of)),
                );
                entry.insert("version".into(), json!(file.version));
            }
        };
        let mut seen: Vec<i64> = Vec::new();
        if database.has_table("thumbnails") {
            database.rows("thumbnails", &mut |number, row| {
                let mut entry = blank(source, FIELDS);
                let file = row.integer("file_id").unwrap_or(-1);
                seen.push(file);
                describe(&mut entry, file);
                entry.insert(
                    "thumbnail_id".into(),
                    json!(row.integer("rowid").unwrap_or(number)),
                );
                entry.insert("size".into(), json!(row.integer("size")));
                entry.insert("width".into(), json!(row.integer("width")));
                entry.insert("height".into(), json!(row.integer("height")));
                entry.insert(
                    "bitmap_location".into(),
                    json!(row.integer("bitmapdata_location")),
                );
                entry.insert(
                    "bitmap_length".into(),
                    json!(row.integer("bitmapdata_length")),
                );
                entry.insert("hit_count".into(), json!(row.integer("hit_count")));
                entry.insert("last_hit".into(), json!(time(row, "last_hit_date")));
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        // A file with no thumbnail left is still a file the person saw.
        let mut rest: Vec<i64> = files
            .keys()
            .copied()
            .filter(|id| !seen.contains(id))
            .collect();
        rest.sort_unstable();
        for id in rest {
            let mut entry = blank(source, FIELDS);
            describe(&mut entry, id);
            entries.push(Value::Object(entry));
        }
        Ok(())
    }
}

impl Parser for QuicklookCache {
    fn artifact_id(&self) -> &'static str {
        "quicklook_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // The pictures' file is kept beside the index and not read here.
        let indexes: Vec<SourceFile> = sources
            .iter()
            .filter(|s| !s.original_path.ends_with("thumbnails.data"))
            .cloned()
            .collect();
        each_database(&indexes, FIELDS, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::mac_time;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn t(text: &str) -> V {
        V::Text(text.to_string())
    }

    #[test]
    fn each_thumbnail_is_given_with_the_file_it_is_of() {
        let raw = database(&[
            ("files", "CREATE TABLE files (rowid INTEGER PRIMARY KEY, folder TEXT, file_name TEXT, fs_id TEXT, version BLOB)", vec![
                (1, vec![V::Null, t("/Users/ada/Documents"), t("plan.pdf"), t("/.file/id=6571367.4242"), V::Blob(vec![0x62, 0x70, 0x6c])]),
                (2, vec![V::Null, t("/Users/ada/Downloads"), t("gone.jpg"), t("/.file/id=6571367.5151"), V::Null]),
            ]),
            ("thumbnails", "CREATE TABLE thumbnails (rowid INTEGER PRIMARY KEY, file_id INTEGER, size INTEGER, width INTEGER, height INTEGER, bitmapdata_location INTEGER, bitmapdata_length INTEGER, hit_count INTEGER, last_hit_date REAL, version BLOB)", vec![
                (10, vec![V::Null, V::Integer(1), V::Integer(128), V::Integer(128), V::Integer(96), V::Integer(4096), V::Integer(49152), V::Integer(3), V::Real(700_000_000.0), V::Null]),
            ]),
        ]);
        let path = "/private/var/folders/ab/cdef/C/com.apple.QuickLook.thumbnailcache/index.sqlite";
        let entries = QuicklookCache
            .parse(&[
                SourceFile::from_bytes(path, raw),
                SourceFile::from_bytes("/private/var/folders/ab/cdef/C/com.apple.QuickLook.thumbnailcache/thumbnails.data", vec![0u8; 8]),
            ])
            .unwrap();
        crate::assert_declared_fields("quicklook_cache", QuicklookCache.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(
            (
                &first["file_name"],
                &first["folder"],
                &first["inode"],
                &first["version"]
            ),
            (
                &json!("plan.pdf"),
                &json!("/Users/ada/Documents"),
                &json!(4242),
                &json!("62706c")
            )
        );
        assert_eq!(
            (
                &first["thumbnail_id"],
                &first["width"],
                &first["height"],
                &first["hit_count"]
            ),
            (&json!(10), &json!(128), &json!(96), &json!(3))
        );
        assert_eq!(
            (
                &first["bitmap_location"],
                &first["bitmap_length"],
                &first["last_hit"]
            ),
            (&json!(4096), &json!(49152), &json!(mac_time(700_000_000.0)))
        );
        let gone = &entries[1];
        assert_eq!(
            (&gone["file_name"], &gone["thumbnail_id"], &gone["inode"]),
            (&json!("gone.jpg"), &Value::Null, &json!(5151))
        );
    }
}
