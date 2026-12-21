//! The thumbnails the desktop keeps of files it has shown
//! (`thumbnail_cache`): `~/.cache/thumbnails` (and `~/.thumbnails`, where
//! programs kept them before), as the freedesktop.org thumbnail
//! specification lays them out, written by the file manager, image
//! viewers and anything else that uses GNOME's, KDE's or XFCE's
//! thumbnailers. A thumbnail names the file it was made of and that
//! file's modified time and size, and stays after the file is deleted or
//! its disk is taken away: it shows a file was there and was looked at,
//! and what it looked like.
//!
//! One entry for each thumbnail:
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                       the thumbnail: it was written (`file_created`,
//!                       `file_modified`) when the file was first shown,
//!                       or shown again after it changed
//!   size_class          `normal` (128 pixels), `large` (256), `x-large`
//!                       (512), `xx-large` (1024), or `fail`: a thumbnail
//!                       could not be made, which still shows the file
//!                       was there and something tried to show it
//!   failed_by           for `fail`, the program that tried
//!   uri                 the file it is of (`Thumb::URI`), as written
//!   target_path         that, for a local file, as a path
//!   target_modified     the file's modified time when the thumbnail was
//!                       made (`Thumb::MTime`, whole seconds)
//!   target_size         its size (`Thumb::Size`)
//!   mime_type           (`Thumb::Mimetype`)
//!   software            what made the thumbnail
//!   width, height       the image's (`Thumb::Image::Width` and `Height`)
//!   pages               a document's (`Thumb::Document::Pages`)
//!   movie_length        a video's, in seconds (`Thumb::Movie::Length`)
//!   other_text          any other text the thumbnail carries, by key
//!   image_width, image_height
//!                       the thumbnail's own size
//!   name_matches_uri    whether the thumbnail's name is the MD5 of its
//!                       `uri`, as the specification says it is: false
//!                       is a thumbnail renamed or copied in
//!   on_disk_*           the file the thumbnail is of, looked up where
//!                       the agent runs; `on_disk_unchanged` compares its
//!                       size with `target_size`, as the modified times
//!                       differ in their precision
//!   error
//!
//! Times are UTC epoch ms.

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::USER_FILE_HASH_LIMIT;
use crate::mac_startup::{begin, file_name};
use crate::{blank_on_disk, Endpoint, OnDisk, ParseError, Parser, SourceFile};

const LOOKUP: [OnDisk; 1] = [OnDisk {
    prefix: "on_disk",
    path: "target_path",
    modified: None,
    size: Some("target_size"),
    sha1: None,
    packages: false,
    hash_limit: Some(USER_FILE_HASH_LIMIT),
    size_low_32: false,
}];

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "size_class",
    "failed_by",
    "uri",
    "target_path",
    "target_modified",
    "target_size",
    "mime_type",
    "software",
    "width",
    "height",
    "pages",
    "movie_length",
    "other_text",
    "image_width",
    "image_height",
    "name_matches_uri",
    "on_disk_found",
    "on_disk_size",
    "on_disk_modified",
    "on_disk_created",
    "on_disk_accessed",
    "on_disk_changed",
    "on_disk_md5",
    "on_disk_sha1",
    "on_disk_sha256",
    "on_disk_unchanged",
    "error",
];

const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

pub struct ThumbnailCache;

impl Parser for ThumbnailCache {
    fn artifact_id(&self) -> &'static str {
        "thumbnail_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            files: &LOOKUP,
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = begin(source, FIELDS);
            blank_on_disk(&mut entry);
            let path = &source.original_path;
            // `.../thumbnails/<size>/<md5>.png`, or `.../fail/<program>/<md5>.png`
            let mut folders = path.rsplit('/').skip(1);
            let (class, by) = match (folders.next(), folders.next()) {
                (Some(program), Some("fail")) => ("fail", Some(program)),
                (Some(size), _) => (size, None),
                _ => ("", None),
            };
            entry.insert("size_class".into(), json!(class));
            entry.insert("failed_by".into(), json!(by));
            match source.whole() {
                Err(error) => {
                    entry.insert("error".into(), json!(error.to_string()));
                }
                Ok(bytes) => {
                    if let Err(why) = read(&bytes, file_name(path), &mut entry) {
                        entry.insert("error".into(), json!(why));
                    }
                }
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

/// The text a PNG carries, by key, and its own width and height.
fn png(bytes: &[u8]) -> Result<(Vec<(String, String)>, Option<u32>, Option<u32>), String> {
    if !bytes.starts_with(SIGNATURE) {
        return Err("not a PNG image".into());
    }
    let mut at = SIGNATURE.len();
    let mut texts = Vec::new();
    let (mut width, mut height) = (None, None);
    let number = |bytes: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    };
    while at + 8 <= bytes.len() {
        let length = number(bytes, at).unwrap_or(0) as usize;
        let kind = &bytes[at + 4..at + 8];
        let data = bytes
            .get(at + 8..at + 8 + length)
            .ok_or("a chunk runs past the end of the image")?;
        match kind {
            b"IHDR" => {
                width = number(data, 0);
                height = number(data, 4);
            }
            b"tEXt" => {
                if let Some(split) = data.iter().position(|b| *b == 0) {
                    texts.push((latin1(&data[..split]), latin1(&data[split + 1..])));
                }
            }
            b"zTXt" => {
                // keyword, 0, method 0 (deflate), then zlib.
                if let Some(split) = data.iter().position(|b| *b == 0) {
                    let mut plain = Vec::new();
                    let read = flate2::read::ZlibDecoder::new(data.get(split + 2..).unwrap_or(&[]))
                        .read_to_end(&mut plain);
                    if read.is_ok() {
                        texts.push((latin1(&data[..split]), latin1(&plain)));
                    }
                }
            }
            b"iTXt" => {
                // keyword, 0, compressed, method, language, 0, translated
                // keyword, 0, text in UTF-8.
                if let Some(text) = international(data) {
                    texts.push(text);
                }
            }
            b"IEND" => break,
            _ => {}
        }
        at += 12 + length;
    }
    Ok((texts, width, height))
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| char::from(*b)).collect()
}

fn international(data: &[u8]) -> Option<(String, String)> {
    let split = data.iter().position(|b| *b == 0)?;
    let key = latin1(&data[..split]);
    let compressed = *data.get(split + 1)? == 1;
    let rest = data.get(split + 3..)?;
    let language = rest.iter().position(|b| *b == 0)?;
    let rest = &rest[language + 1..];
    let translated = rest.iter().position(|b| *b == 0)?;
    let text = &rest[translated + 1..];
    let text = if compressed {
        let mut plain = Vec::new();
        flate2::read::ZlibDecoder::new(text)
            .read_to_end(&mut plain)
            .ok()?;
        plain
    } else {
        text.to_vec()
    };
    Some((key, String::from_utf8_lossy(&text).into_owned()))
}

fn read(bytes: &[u8], name: &str, entry: &mut Map<String, Value>) -> Result<(), String> {
    let (texts, width, height) = png(bytes)?;
    entry.insert("image_width".into(), json!(width));
    entry.insert("image_height".into(), json!(height));
    let mut other = Map::new();
    let number = |text: &str| text.trim().parse::<i64>().ok();
    for (key, text) in texts {
        match key.as_str() {
            "Thumb::URI" => {
                let digest = forensickle_core::hash::hash_reader_all(text.as_bytes())
                    .map(|hashes| hashes.md5)
                    .unwrap_or_default();
                entry.insert(
                    "name_matches_uri".into(),
                    json!(name.strip_suffix(".png") == Some(digest.as_str())),
                );
                let target = text
                    .strip_prefix("file://")
                    .map(|rest| crate::linux_files::percent(rest.trim_start_matches("localhost")));
                entry.insert("target_path".into(), json!(target));
                entry.insert("uri".into(), json!(text));
            }
            "Thumb::MTime" => {
                entry.insert(
                    "target_modified".into(),
                    json!(number(&text).map(|s| s * 1000)),
                );
            }
            "Thumb::Size" => {
                entry.insert("target_size".into(), json!(number(&text)));
            }
            "Thumb::Mimetype" => {
                entry.insert("mime_type".into(), json!(text));
            }
            "Software" => {
                entry.insert("software".into(), json!(text));
            }
            "Thumb::Image::Width" => {
                entry.insert("width".into(), json!(number(&text)));
            }
            "Thumb::Image::Height" => {
                entry.insert("height".into(), json!(number(&text)));
            }
            "Thumb::Document::Pages" => {
                entry.insert("pages".into(), json!(number(&text)));
            }
            "Thumb::Movie::Length" => {
                entry.insert("movie_length".into(), json!(number(&text)));
            }
            _ => {
                other.insert(key, json!(text));
            }
        }
    }
    if !other.is_empty() {
        entry.insert("other_text".into(), Value::Object(other));
    }
    if entry.get("uri").is_none_or(Value::is_null) {
        return Err("it names no file (no Thumb::URI)".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(kind: &[u8], data: &[u8], out: &mut Vec<u8>) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&[0, 0, 0, 0]); // the CRC, not checked
    }

    fn thumbnail(texts: &[(&str, &str)]) -> Vec<u8> {
        let mut out = SIGNATURE.to_vec();
        let mut header = Vec::new();
        header.extend_from_slice(&128u32.to_be_bytes());
        header.extend_from_slice(&96u32.to_be_bytes());
        header.extend_from_slice(&[8, 6, 0, 0, 0]);
        chunk(b"IHDR", &header, &mut out);
        for (key, text) in texts {
            let mut data = key.as_bytes().to_vec();
            data.push(0);
            data.extend_from_slice(text.as_bytes());
            chunk(b"tEXt", &data, &mut out);
        }
        chunk(b"IDAT", &[0], &mut out);
        chunk(b"IEND", &[], &mut out);
        out
    }

    fn parse(files: Vec<(&str, Vec<u8>)>) -> Vec<Value> {
        let sources: Vec<SourceFile> = files
            .into_iter()
            .map(|(path, bytes)| SourceFile::from_bytes(path, bytes))
            .collect();
        let entries = ThumbnailCache.parse(&sources).unwrap();
        crate::assert_declared_fields("thumbnail_cache", FIELDS, &entries);
        entries
    }

    #[test]
    fn each_thumbnail_names_its_file_and_what_it_was() {
        let uri = "file:///home/ada/Pictures/lab%20photo.jpg";
        // The MD5 of that URI.
        let digest = forensickle_core::hash::hash_reader_all(uri.as_bytes())
            .unwrap()
            .md5;
        let path = format!("/home/ada/.cache/thumbnails/normal/{digest}.png");
        let entries = parse(vec![
            (
                &path,
                thumbnail(&[
                    ("Thumb::URI", uri),
                    ("Thumb::MTime", "1709288430"),
                    ("Thumb::Size", "52341"),
                    ("Thumb::Mimetype", "image/jpeg"),
                    ("Thumb::Image::Width", "4000"),
                    ("Thumb::Image::Height", "3000"),
                    ("Software", "GNOME::ThumbnailFactory"),
                    ("Lab::Note", "kept"),
                ]),
            ),
            (
                "/home/ada/.cache/thumbnails/fail/gnome-thumbnail-factory/0000.png",
                thumbnail(&[
                    ("Thumb::URI", "file:///home/ada/broken.pdf"),
                    ("Thumb::MTime", "1709288000"),
                ]),
            ),
            (
                "/home/ada/.cache/thumbnails/large/x.png",
                b"not an image".to_vec(),
            ),
        ]);
        let first = &entries[0];
        assert_eq!(first["size_class"], "normal");
        assert_eq!(first["uri"], uri);
        assert_eq!(first["target_path"], "/home/ada/Pictures/lab photo.jpg");
        assert_eq!(first["target_modified"], 1_709_288_430_000i64);
        assert_eq!(first["target_size"], 52341);
        assert_eq!(first["mime_type"], "image/jpeg");
        assert_eq!(
            (first["width"].as_i64(), first["height"].as_i64()),
            (Some(4000), Some(3000))
        );
        assert_eq!(
            (
                first["image_width"].as_i64(),
                first["image_height"].as_i64()
            ),
            (Some(128), Some(96))
        );
        assert_eq!(first["software"], "GNOME::ThumbnailFactory");
        assert_eq!(first["other_text"], json!({"Lab::Note": "kept"}));
        assert_eq!(first["name_matches_uri"], true);
        assert_eq!(first["username"], "ada");
        let failed = &entries[1];
        assert_eq!(failed["size_class"], "fail");
        assert_eq!(failed["failed_by"], "gnome-thumbnail-factory");
        assert_eq!(failed["name_matches_uri"], false);
        assert!(entries[2]["error"].as_str().unwrap().contains("PNG"));
    }

    #[test]
    fn compressed_and_international_text_is_read() {
        let mut out = SIGNATURE.to_vec();
        let mut data = b"Thumb::URI\0".to_vec();
        data.extend_from_slice(&[1, 0]);
        data.extend_from_slice(b"\0\0");
        let mut packed = Vec::new();
        {
            use std::io::Write;
            let mut encoder =
                flate2::write::ZlibEncoder::new(&mut packed, flate2::Compression::default());
            encoder
                .write_all("file:///home/ada/caf%C3%A9.png".as_bytes())
                .unwrap();
            encoder.finish().unwrap();
        }
        data.extend_from_slice(&packed);
        chunk(b"iTXt", &data, &mut out);
        chunk(b"IEND", &[], &mut out);
        let entries = parse(vec![("/home/ada/.thumbnails/normal/a.png", out)]);
        assert_eq!(entries[0]["target_path"], "/home/ada/café.png");
        assert_eq!(entries[0]["error"], Value::Null);
    }
}
