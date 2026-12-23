//! Streaming SHA-256. Sources are hashed as they are read, never loaded whole.

use std::io::{self, Read, Write};
use std::path::Path;

use md5::Md5;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256};

const CHUNK: usize = 64 * 1024;

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Copies `reader` into `writer`, returning the SHA-256 and byte count of
/// what was copied. Used to stream a source into a package and hash it in
/// the same pass, so no second copy is ever written to the endpoint's disk.
pub fn copy_and_hash<R: Read, W: Write>(mut reader: R, mut writer: W) -> io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
        total += n as u64;
    }
    Ok((hex(&hasher.finalize()), total))
}

pub fn hash_reader<R: Read>(reader: R) -> io::Result<(String, u64)> {
    copy_and_hash(reader, io::sink())
}

/// The SHA-256 of a file. A file whose contents a cloud service holds is
/// not read (see `cloud`).
pub fn hash_file(path: &Path) -> io::Result<(String, u64)> {
    hash_reader(crate::cloud::open(path)?)
}

/// The three digests threat-intelligence sources are indexed by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileHashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}

/// MD5, SHA-1 and SHA-256 of a stream in one pass.
pub fn hash_reader_all<R: Read>(mut reader: R) -> io::Result<FileHashes> {
    let (mut md5, mut sha1, mut sha256) = (Md5::new(), Sha1::new(), Sha256::new());
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        md5.update(&buf[..n]);
        sha1.update(&buf[..n]);
        sha256.update(&buf[..n]);
    }
    Ok(FileHashes {
        md5: hex(&md5.finalize()),
        sha1: hex(&sha1.finalize()),
        sha256: hex(&sha256.finalize()),
    })
}

/// MD5, SHA-1 and SHA-256 of a file. A file whose contents a cloud
/// service holds is not read (see `cloud`).
pub fn hash_file_all(path: &Path) -> io::Result<FileHashes> {
    hash_reader_all(crate::cloud::open(path)?)
}

/// A file's digest by one algorithm, in lower-case hex: `md5`, `sha1`,
/// `sha256`, `sha384` or `sha512`. Nothing for another name.
pub fn file_digest(path: &Path, algorithm: &str) -> Option<io::Result<String>> {
    fn digest<D: Digest>(mut reader: impl Read) -> io::Result<String> {
        let mut hasher = D::new();
        let mut buffer = vec![0u8; 1 << 16];
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(hex(&hasher.finalize()))
    }
    let open = || crate::cloud::open(path);
    Some(match algorithm {
        "md5" => open().and_then(digest::<Md5>),
        "sha1" => open().and_then(digest::<Sha1>),
        "sha256" => open().and_then(digest::<Sha256>),
        "sha384" => open().and_then(digest::<sha2::Sha384>),
        "sha512" => open().and_then(digest::<sha2::Sha512>),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_sha256_vectors() {
        let (h, n) = hash_reader(&b""[..]).unwrap();
        assert_eq!(
            h,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(n, 0);
        let (h, n) = hash_reader(&b"abc"[..]).unwrap();
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(n, 3);
    }

    #[test]
    fn all_three_digests_match_known_vectors() {
        let h = hash_reader_all(&b"abc"[..]).unwrap();
        assert_eq!(h.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(h.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            h.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn copy_and_hash_copies_every_byte_across_chunk_boundaries() {
        let data: Vec<u8> = (0..(CHUNK * 2 + 17)).map(|i| (i % 251) as u8).collect();
        let mut out = Vec::new();
        let (h, n) = copy_and_hash(&data[..], &mut out).unwrap();
        assert_eq!(out, data);
        assert_eq!(n, data.len() as u64);
        assert_eq!(h, hash_reader(&data[..]).unwrap().0);
    }
}
