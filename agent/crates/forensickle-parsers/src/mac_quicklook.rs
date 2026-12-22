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
//! The cache has had two shapes. The older names each file by its folder
//! and its name (table `files`). The one macOS has now (seen on macOS 13)
//! keeps no name: a file on this Mac is a number (`basic_files`), and
//! one kept by a cloud service is that service's name for it
//! (`provider_files`). The number is given as `inode`: it is of the size
//! the file system's own numbers are, though on the Mac it was read on
//! the files had since been replaced, so it was not matched to a file. What it does keep of the file is in
//! the version it made the thumbnail of: the file's size, when it was
//! last changed, its extension, and which generator drew it. So with the
//! file's number it can still be said that a file of that kind and size
//! was there and was looked at, and when.
//!
//! One entry for each thumbnail, with the file it is of; a file with no
//! thumbnail left has an entry of its own.
//!   source, username, user_sid
//!   file_id              the file's number in the cache
//!   folder, file_name    the file the thumbnail is of
//!   fs_id                the file as the file system knew it: the
//!                        volume and the file's number, as kept
//!   inode                the file's number: from `fs_id` in the older
//!                        cache, the cache's own `fileId` in the newer
//!   version              the file's version the thumbnail is of, as kept
//!   file_size, file_modified, extension, generator
//!                        of the file at that version, where the cache
//!                        keeps them (the later shape)
//!   file_provider, item_id
//!                        for a file kept by a cloud service: the service
//!                        and its name for the file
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
use crate::plist::{self, mac_time, Plist};
use crate::sqlite::{Database, Row, Value as Cell};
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
    "file_size",
    "file_modified",
    "extension",
    "generator",
    "file_provider",
    "item_id",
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

#[derive(Default)]
struct File {
    folder: Option<String>,
    name: Option<String>,
    fs_id: Option<String>,
    inode: Option<i64>,
    version: Option<String>,
    size: Option<i64>,
    modified: Option<i64>,
    extension: Option<String>,
    generator: Option<String>,
    provider: Option<String>,
    item: Option<String>,
}

/// The version is bytes; its hexadecimal stands for it.
fn version_of(row: &Row<'_>) -> Option<String> {
    row.blob("version")
        .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
        .or_else(|| row.string("version"))
}

/// What the later shape keeps of a file in its version: a keyed archive
/// of the file's size (`s`), when it was changed (`m`), its extension
/// (`e`) and the generator that drew it (`g`).
fn told_by_version(row: &Row<'_>, file: &mut File) {
    let Some(Ok(archive)) = row.blob("version").map(plist::read) else {
        return;
    };
    let objects = archive.get("$objects").map(Plist::list).unwrap_or_default();
    let at = |value: &Plist| match value {
        Plist::Uid(index) => objects.get(*index as usize).cloned(),
        other => Some(other.clone()),
    };
    let Some(root) = archive
        .get("$top")
        .and_then(|top| top.get("root"))
        .and_then(at)
    else {
        return;
    };
    let member = |name: &str| root.get(name).and_then(at);
    file.size = member("s").as_ref().and_then(Plist::integer);
    file.modified = member("m").and_then(|date| match date.get("NS.time") {
        Some(Plist::Real(seconds)) => mac_time(*seconds),
        Some(Plist::Integer(seconds)) => mac_time(*seconds as f64),
        _ => date.time(),
    });
    let text = |name: &str| member(name).and_then(|value| value.text().map(str::to_string));
    file.extension = text("e");
    file.generator = text("g");
}

/// A whole number a column keeps as one or with a fraction.
fn whole(row: &Row<'_>, column: &str) -> Option<i64> {
    match row.cell(column)? {
        Cell::Integer(number) => Some(*number),
        Cell::Real(number) if number.is_finite() => Some(*number as i64),
        _ => None,
    }
}

pub struct QuicklookCache;

impl QuicklookCache {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        let later = database.has_table("basic_files") || database.has_table("provider_files");
        if !database.has_table("files") && !later {
            return Err("the database has no table of files".into());
        }
        let mut files: HashMap<i64, File> = HashMap::new();
        if database.has_table("files") {
            database.rows("files", &mut |number, row| {
                let fs_id = row.string("fs_id");
                files.insert(
                    row.integer("rowid").unwrap_or(number),
                    File {
                        folder: row.string("folder"),
                        name: row.string("file_name"),
                        inode: fs_id.as_deref().and_then(inode_of),
                        fs_id,
                        version: version_of(row),
                        ..File::default()
                    },
                );
                Ok(())
            })?;
        }
        // The later shape. A thumbnail names a file on this Mac by the
        // file's number with the top bit set, which makes it negative,
        // and a cloud service's file by its row, which is not.
        if database.has_table("basic_files") {
            database.rows("basic_files", &mut |number, row| {
                let id = row.integer("fileId").unwrap_or(number);
                let mut file = File {
                    fs_id: whole(row, "fsid").map(|volume| volume.to_string()),
                    // What is kept is the file's number itself: a file of
                    // the system's has one this large.
                    inode: Some(id),
                    version: version_of(row),
                    ..File::default()
                };
                told_by_version(row, &mut file);
                files.insert(id ^ i64::MIN, file);
                Ok(())
            })?;
        }
        if database.has_table("provider_files") {
            database.rows("provider_files", &mut |number, row| {
                let mut file = File {
                    provider: row.string("fileProviderId"),
                    item: row.string("itemId"),
                    version: version_of(row),
                    ..File::default()
                };
                told_by_version(row, &mut file);
                files.insert(number, file);
                Ok(())
            })?;
        }
        let describe = |entry: &mut serde_json::Map<String, Value>, id: i64| {
            // A file on this Mac is given by its own number, not by the
            // negative one a thumbnail of the later shape names it with.
            let shown = if later && id < 0 { id ^ i64::MIN } else { id };
            entry.insert("file_id".into(), json!(shown));
            if let Some(file) = files.get(&id) {
                entry.insert("folder".into(), json!(file.folder));
                entry.insert("file_name".into(), json!(file.name));
                entry.insert("fs_id".into(), json!(file.fs_id));
                entry.insert("inode".into(), json!(file.inode));
                entry.insert("version".into(), json!(file.version));
                entry.insert("file_size".into(), json!(file.size));
                entry.insert("file_modified".into(), json!(file.modified));
                entry.insert("extension".into(), json!(file.extension));
                entry.insert("generator".into(), json!(file.generator));
                entry.insert("file_provider".into(), json!(file.provider));
                entry.insert("item_id".into(), json!(file.item));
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
                entry.insert("size".into(), json!(whole(row, "size")));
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

    #[test]
    fn the_later_cache_gives_each_thumbnail_with_what_it_keeps_of_the_file() {
        use crate::plist::build::{binary, dict, text};
        // A file's version, as a keyed archive: its size, when it was
        // changed, its extension and the generator.
        let version = binary(&dict(&[
            ("$archiver", text("NSKeyedArchiver")),
            (
                "$objects",
                Plist::List(vec![
                    text("$null"),
                    dict(&[
                        ("s", Plist::Integer(4096)),
                        ("m", Plist::Uid(3)),
                        ("e", Plist::Uid(4)),
                        ("g", Plist::Uid(2)),
                    ]),
                    text("com.example.generator"),
                    dict(&[("NS.time", Plist::Real(700_000_000.0))]),
                    text("pdf"),
                ]),
            ),
            ("$top", dict(&[("root", Plist::Uid(1))])),
        ]));
        // A file of the system's has a number as large as this.
        let file = 0x0FFF_FFFF_0000_1092_i64;
        let raw = database(&[
            // The real table has the number as its key; the test's builder
            // writes small keys only, so here it is a column of its own.
            ("basic_files", "CREATE TABLE basic_files (fileId INTEGER, fsid INTEGER, version BLOB)", vec![
                (1, vec![V::Integer(file), V::Integer(16_777_234), V::Blob(version.clone())]),
                (2, vec![V::Integer(file + 1), V::Integer(16_777_234), V::Null]),
            ]),
            ("provider_files", "CREATE TABLE provider_files (fileProviderId TEXT, itemId TEXT, version BLOB)", vec![
                (5, vec![t("com.example.cloud"), t("item-7"), V::Blob(version)]),
            ]),
            ("thumbnails", "CREATE TABLE thumbnails (file_id INTEGER, size REAL, icon_mode INTEGER, hit_count INTEGER, last_hit_date REAL, width INTEGER, height INTEGER, bitmapdata_location INTEGER, bitmapdata_length INTEGER)", vec![
                (1, vec![V::Integer(file ^ i64::MIN), V::Real(72.0), V::Integer(0), V::Integer(2), V::Real(700_000_100.0), V::Integer(48), V::Integer(36), V::Integer(9240), V::Integer(9216)]),
                (2, vec![V::Integer(5), V::Real(128.0), V::Integer(0), V::Integer(1), V::Real(700_000_200.0), V::Integer(128), V::Integer(128), V::Integer(0), V::Integer(64)]),
            ]),
        ]);
        let entries = QuicklookCache
            .parse(&[SourceFile::from_bytes(
                "/private/var/folders/ab/cdef/C/com.apple.quicklook.ThumbnailsAgent/com.apple.QuickLook.thumbnailcache/index.sqlite",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("quicklook_cache", QuicklookCache.fields(), &entries);
        assert_eq!(entries.len(), 3);
        let here = &entries[0];
        assert_eq!(here["error"], Value::Null);
        assert_eq!(
            (&here["file_id"], &here["inode"], &here["fs_id"]),
            (&json!(file), &json!(file), &json!("16777234"))
        );
        assert_eq!(
            (
                &here["file_size"],
                &here["file_modified"],
                &here["extension"],
                &here["generator"]
            ),
            (
                &json!(4096),
                &json!(mac_time(700_000_000.0)),
                &json!("pdf"),
                &json!("com.example.generator")
            )
        );
        assert_eq!(
            (
                &here["size"],
                &here["width"],
                &here["height"],
                &here["hit_count"]
            ),
            (&json!(72), &json!(48), &json!(36), &json!(2))
        );
        assert_eq!(here["last_hit"], json!(mac_time(700_000_100.0)));
        // A cloud service's file is named as the service names it.
        let cloud = &entries[1];
        assert_eq!(
            (
                &cloud["file_provider"],
                &cloud["item_id"],
                &cloud["file_id"]
            ),
            (&json!("com.example.cloud"), &json!("item-7"), &json!(5))
        );
        assert_eq!(
            (&cloud["inode"], &cloud["extension"]),
            (&Value::Null, &json!("pdf"))
        );
        // A file with no thumbnail left, and a version that says nothing.
        let bare = &entries[2];
        assert_eq!(
            (&bare["file_id"], &bare["thumbnail_id"], &bare["file_size"]),
            (&json!(file + 1), &Value::Null, &Value::Null)
        );

        // A database that is neither shape still says so.
        let other = database(&[(
            "made_up",
            "CREATE TABLE made_up (a TEXT)",
            vec![(1, vec![t("x")])],
        )]);
        let entries = QuicklookCache
            .parse(&[SourceFile::from_bytes(
                "/private/var/folders/ab/cdef/C/com.apple.QuickLook.thumbnailcache/index.sqlite",
                other,
            )])
            .unwrap();
        assert_eq!(
            entries[0]["error"],
            json!("the database has no table of files")
        );
    }
}
