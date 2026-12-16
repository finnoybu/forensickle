//! The NTFS boot sector (`$Boot`), one entry for each volume.
//!
//! The first sectors of an NTFS volume say how it is laid out: the size of
//! a sector and of a cluster, how many sectors the volume has, where the
//! file table and its mirror begin, how large a file record and an index
//! record are, and the volume's serial number. After that comes the code
//! that starts Windows from the volume. `$Boot` is that stretch of the
//! volume, as a file.
//!
//! Field notes:
//!
//!   source               the file read
//!   entry_point          the first three bytes: the jump to the boot code
//!   oem_id               "NTFS" and four spaces, on a volume Windows made
//!   bytes_per_sector, sectors_per_cluster, cluster_size
//!   reserved_sectors, media_descriptor, sectors_per_track, heads,
//!   hidden_sectors       as the boot sector gives them
//!   total_sectors        the volume's length in sectors
//!   mft_cluster          the cluster the file table starts at
//!   mft_mirror_cluster   the cluster its mirror starts at
//!   file_record_size, index_record_size
//!                        in bytes
//!   volume_serial        the serial number as `vol` and `dir` show it
//!   volume_serial_64     all 64 bits of it as stored
//!   checksum             as stored (NTFS does not use it)
//!   sector_signature     the last two bytes of the first sector: 55 AA
//!   signature_valid      whether they are
//!   boot_code_sha256     a hash of the code after the layout, to the end
//!                        of the file: the same on volumes Windows made
//!                        alike, and different where the code was changed
//!   size                 the length of the file read
//!   note                 anything out of the ordinary

use std::io::Read;

use forensickle_core::Platform;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{ParseError, Parser, SourceFile};

pub struct NtfsBoot;

const FIELDS: [&str; 25] = [
    "source",
    "entry_point",
    "oem_id",
    "bytes_per_sector",
    "sectors_per_cluster",
    "cluster_size",
    "reserved_sectors",
    "media_descriptor",
    "sectors_per_track",
    "heads",
    "hidden_sectors",
    "total_sectors",
    "volume_size",
    "mft_cluster",
    "mft_mirror_cluster",
    "file_record_size",
    "index_record_size",
    "volume_serial",
    "volume_serial_64",
    "checksum",
    "sector_signature",
    "signature_valid",
    "boot_code_sha256",
    "size",
    "note",
];

/// Where the boot code starts, after the layout.
const CODE: usize = 0x54;

/// A size given in clusters, or (where the byte is negative) as a power of
/// two in bytes.
fn record_size(byte: u8, cluster_size: u64) -> u64 {
    if byte <= 0x7F {
        u64::from(byte) * cluster_size
    } else {
        1u64 << (256 - u32::from(byte)).min(63)
    }
}

impl Parser for NtfsBoot {
    fn artifact_id(&self) -> &'static str {
        "ntfs_boot"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let io = |e: std::io::Error| ParseError::Io {
                path: source.original_path.clone(),
                source: e,
            };
            let mut bytes = Vec::new();
            source
                .open()
                .map_err(io)?
                .read_to_end(&mut bytes)
                .map_err(io)?;
            entries.push(entry(&bytes, &source.original_path));
        }
        Ok(entries)
    }
}

fn entry(bytes: &[u8], source: &str) -> Value {
    if bytes.len() < 512 {
        let mut out: serde_json::Map<String, Value> = FIELDS
            .iter()
            .map(|f| (f.to_string(), Value::Null))
            .collect();
        out.insert("source".into(), json!(source));
        out.insert("size".into(), json!(bytes.len()));
        out.insert(
            "note".into(),
            json!(format!(
                "{} bytes, too few for a boot sector (512)",
                bytes.len()
            )),
        );
        return Value::Object(out);
    }
    let u16_at = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
    let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    let bytes_per_sector = u64::from(u16_at(0x0B));
    let sectors_per_cluster = match bytes[0x0D] {
        b if b > 0x80 => 1u64 << (256 - u32::from(b)).min(63),
        b => u64::from(b),
    };
    let cluster_size = bytes_per_sector * sectors_per_cluster;
    let total_sectors = u64_at(0x28);
    let serial = u64_at(0x48);
    let low = serial as u32;
    let oem: String = bytes[3..11].iter().map(|&b| b as char).collect();
    let signature = [bytes[0x1FE], bytes[0x1FF]];
    let mut notes = Vec::new();
    if signature != [0x55, 0xAA] {
        notes.push("the first sector does not end in 55 AA".to_string());
    }
    if oem != "NTFS    " {
        notes.push("the OEM ID is not that of a volume Windows formatted as NTFS".to_string());
    }
    json!({
        "source": source,
        "entry_point": format!("{:02X} {:02X} {:02X}", bytes[0], bytes[1], bytes[2]),
        "oem_id": oem,
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "cluster_size": cluster_size,
        "reserved_sectors": u16_at(0x0E),
        "media_descriptor": format!("0x{:02X}", bytes[0x15]),
        "sectors_per_track": u16_at(0x18),
        "heads": u16_at(0x1A),
        "hidden_sectors": u32_at(0x1C),
        "total_sectors": total_sectors,
        "volume_size": total_sectors.saturating_mul(bytes_per_sector),
        "mft_cluster": u64_at(0x30),
        "mft_mirror_cluster": u64_at(0x38),
        "file_record_size": record_size(bytes[0x40], cluster_size),
        "index_record_size": record_size(bytes[0x44], cluster_size),
        "volume_serial": format!("{:04X}-{:04X}", low >> 16, low & 0xFFFF),
        "volume_serial_64": format!("0x{serial:016X}"),
        "checksum": format!("0x{:08X}", u32_at(0x50)),
        "sector_signature": format!("{:02X} {:02X}", signature[0], signature[1]),
        "signature_valid": signature == [0x55, 0xAA],
        "boot_code_sha256": forensickle_core::hash::hex(&Sha256::digest(&bytes[CODE..])),
        "size": bytes.len(),
        "note": if notes.is_empty() { Value::Null } else { json!(notes.join("; ")) },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boot() -> Vec<u8> {
        let mut b = vec![0u8; 8192];
        b[..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        b[3..11].copy_from_slice(b"NTFS    ");
        b[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        b[0x0D] = 8;
        b[0x15] = 0xF8;
        b[0x18..0x1A].copy_from_slice(&63u16.to_le_bytes());
        b[0x1A..0x1C].copy_from_slice(&255u16.to_le_bytes());
        b[0x1C..0x20].copy_from_slice(&2048u32.to_le_bytes());
        b[0x28..0x30].copy_from_slice(&1_000_000u64.to_le_bytes());
        b[0x30..0x38].copy_from_slice(&786_432u64.to_le_bytes());
        b[0x38..0x40].copy_from_slice(&2u64.to_le_bytes());
        b[0x40] = 0xF6; // 2^10 = 1024 bytes
        b[0x44] = 1; // one cluster
        b[0x48..0x50].copy_from_slice(&0x1122_3344_A1B2_C3D4u64.to_le_bytes());
        b[0x1FE] = 0x55;
        b[0x1FF] = 0xAA;
        b
    }

    #[test]
    fn the_layout_and_serial_are_read() {
        let e = entry(&boot(), r"C:\$Boot");
        assert_eq!(e["entry_point"], "EB 52 90");
        assert_eq!(e["oem_id"], "NTFS    ");
        assert_eq!(e["cluster_size"], 4096);
        assert_eq!(e["total_sectors"], 1_000_000);
        assert_eq!(e["volume_size"], 512_000_000u64);
        assert_eq!(e["mft_cluster"], 786_432);
        assert_eq!(e["mft_mirror_cluster"], 2);
        assert_eq!(e["file_record_size"], 1024);
        assert_eq!(e["index_record_size"], 4096);
        assert_eq!(e["volume_serial"], "A1B2-C3D4");
        assert_eq!(e["volume_serial_64"], "0x11223344A1B2C3D4");
        assert_eq!(e["hidden_sectors"], 2048);
        assert_eq!(e["media_descriptor"], "0xF8");
        assert_eq!(e["signature_valid"], true);
        assert_eq!(e["note"], Value::Null);
    }

    #[test]
    fn a_damaged_or_short_sector_is_said_to_be() {
        let mut b = boot();
        b[0x1FF] = 0;
        b[3] = b'X';
        let e = entry(&b, "s");
        assert_eq!(e["signature_valid"], false);
        assert!(e["note"].as_str().unwrap().contains("55 AA"));
        assert!(e["note"].as_str().unwrap().contains("OEM"));
        let e = entry(&b[..100], "s");
        assert!(e["note"].as_str().unwrap().contains("too few"));
        // A changed byte of boot code changes its hash.
        let mut changed = boot();
        changed[0x200] = 1;
        assert_ne!(
            entry(&boot(), "s")["boot_code_sha256"],
            entry(&changed, "s")["boot_code_sha256"]
        );
    }
}
