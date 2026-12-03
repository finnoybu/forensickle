//! One reading of a source, used for everything.
//!
//! A source that is both kept and parsed used to be read twice: once into
//! the package and once by the parser. A file that changed in between was
//! parsed in one state and hashed and kept in another, and nobody could
//! reproduce the results from the preserved copy.
//!
//! A snapshot reads the source once. The hash, the copy in the package and
//! the parser all work from those same bytes.
//!
//! The bytes are held in memory. A source too large for that is written to
//! a temporary file beside the package, which on external media keeps it
//! off the endpoint's disk, and the file is removed as soon as the snapshot
//! is no longer needed.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::hash::hex;

/// The most that is held in memory for one source.
pub const MEMORY_LIMIT: u64 = 256 * 1024 * 1024;

const CHUNK: usize = 64 * 1024;

#[derive(Debug)]
pub enum Held {
    Memory(Arc<Vec<u8>>),
    /// A temporary file, removed when the snapshot is dropped.
    Spilled(PathBuf),
}

#[derive(Debug)]
pub struct Snapshot {
    pub held: Held,
    pub sha256: String,
    pub size: u64,
}

impl Snapshot {
    /// Reads `reader` to its end, once.
    pub fn take<R: Read>(reader: R, memory_limit: u64, spill_dir: &Path) -> io::Result<Snapshot> {
        Snapshot::take_leaving(reader, memory_limit, spill_dir, crate::space::RESERVE)
    }

    /// The same, leaving `floor` bytes free on the drive a copy too large
    /// for memory is written to: the copy stops, and is removed, once the
    /// drive is down to that.
    pub fn take_leaving<R: Read>(
        mut reader: R,
        memory_limit: u64,
        spill_dir: &Path,
        floor: u64,
    ) -> io::Result<Snapshot> {
        let mut watch = crate::space::Watch::new(floor);
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let mut hasher = Sha256::new();
        let mut memory: Vec<u8> = Vec::new();
        let mut spill: Option<(PathBuf, File)> = None;
        let mut size = 0u64;
        let mut chunk = vec![0u8; CHUNK];
        let result = (|| -> io::Result<()> {
            loop {
                let n = match reader.read(&mut chunk) {
                    Ok(0) => return Ok(()),
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                hasher.update(&chunk[..n]);
                size += n as u64;
                if spill.is_none() && size > memory_limit {
                    let path = spill_dir.join(format!(
                        ".forensickle-{}-{}.tmp",
                        std::process::id(),
                        NEXT.fetch_add(1, Ordering::Relaxed)
                    ));
                    watch.wrote(spill_dir, memory.len() as u64)?;
                    let mut file = File::create(&path)?;
                    file.write_all(&memory)?;
                    memory = Vec::new();
                    spill = Some((path, file));
                }
                match &mut spill {
                    Some((_, file)) => {
                        watch.wrote(spill_dir, n as u64)?;
                        file.write_all(&chunk[..n])?
                    }
                    None => memory.extend_from_slice(&chunk[..n]),
                }
            }
        })();
        if let Err(error) = result {
            // Never leave half a copy behind.
            if let Some((path, file)) = spill {
                drop(file);
                let _ = std::fs::remove_file(path);
            }
            return Err(error);
        }
        let held = match spill {
            Some((path, mut file)) => {
                file.flush()?;
                Held::Spilled(path)
            }
            None => Held::Memory(Arc::new(memory)),
        };
        Ok(Snapshot {
            held,
            sha256: hex(&hasher.finalize()),
            size,
        })
    }

    /// Copies the snapshot's bytes into `writer`.
    pub fn write_to<W: Write>(&self, mut writer: W) -> io::Result<()> {
        match &self.held {
            Held::Memory(bytes) => writer.write_all(bytes),
            Held::Spilled(path) => io::copy(&mut File::open(path)?, &mut writer).map(|_| ()),
        }
    }

    /// Where the bytes were written, if they did not fit in memory.
    pub fn spilled_to(&self) -> Option<&Path> {
        match &self.held {
            Held::Spilled(path) => Some(path),
            Held::Memory(_) => None,
        }
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if let Held::Spilled(path) = &self.held {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn work_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("forensickle-snap-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A source that gives different bytes every time it is read from the
    /// start, as a file being written to does.
    struct Changing(u8, usize);

    impl Read for Changing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.1);
            buf[..n].fill(self.0);
            self.1 -= n;
            Ok(n)
        }
    }

    #[test]
    fn the_hash_the_kept_copy_and_the_parsers_view_are_the_same_bytes() {
        let dir = work_dir("same");
        let snapshot = Snapshot::take(Changing(7, 100_000), MEMORY_LIMIT, &dir).unwrap();
        assert_eq!(snapshot.size, 100_000);
        let mut kept = Vec::new();
        snapshot.write_to(&mut kept).unwrap();
        assert_eq!(kept, vec![7u8; 100_000]);
        assert_eq!(
            snapshot.sha256,
            crate::hash::hash_reader(&kept[..]).unwrap().0
        );
        match &snapshot.held {
            Held::Memory(bytes) => assert_eq!(**bytes, kept),
            Held::Spilled(_) => panic!("a small source belongs in memory"),
        }
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "nothing written"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_source_too_large_for_memory_goes_to_a_file_that_is_removed_afterwards() {
        let dir = work_dir("spill");
        let snapshot = Snapshot::take(Changing(9, 300_000), 100_000, &dir).unwrap();
        let path = snapshot.spilled_to().expect("spilled").to_path_buf();
        assert!(path.starts_with(&dir));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 300_000);
        let mut kept = Vec::new();
        snapshot.write_to(&mut kept).unwrap();
        assert_eq!(kept, vec![9u8; 300_000]);
        assert_eq!(
            snapshot.sha256,
            crate::hash::hash_reader(&kept[..]).unwrap().0
        );
        drop(snapshot);
        assert!(
            !path.exists(),
            "the temporary copy must not outlive its use"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_read_that_fails_leaves_nothing_behind() {
        struct Fails(usize);
        impl Read for Fails {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::other("the disk went away"));
                }
                let n = buf.len().min(self.0);
                self.0 -= n;
                Ok(n)
            }
        }
        let dir = work_dir("fail");
        assert!(Snapshot::take(Fails(200_000), 50_000, &dir).is_err());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_copy_that_would_take_the_last_of_the_drive_is_stopped_and_removed() {
        let dir = work_dir("full");
        // Too large for memory, on a drive that is never left this full.
        let stopped = Snapshot::take_leaving(Changing(7, 100_000), 1_000, &dir, u64::MAX);
        let Err(error) = stopped else {
            panic!("the copy is refused");
        };
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "no half copy is left behind"
        );
        // One that fits in memory writes nothing, so nothing stops it.
        let small = Snapshot::take_leaving(Changing(7, 500), 1_000, &dir, u64::MAX).unwrap();
        assert_eq!(small.size, 500);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
