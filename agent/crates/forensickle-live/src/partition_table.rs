//! How each physical disk is divided: its partition table, read from the
//! disk itself.
//!
//! A drive letter is a volume Windows has mounted. The disk under it can
//! hold more: recovery and system partitions, a partition another system
//! uses, one that was hidden, space no partition covers. The table at the
//! start of the disk says where each one is. Each partition's first
//! sector is read as well, because it says what the partition holds as it
//! lies on the disk, which is not always what Windows shows: a volume
//! encrypted with BitLocker reads as NTFS through its drive letter and as
//! `-FVE-FS-` here.
//!
//! Both kinds of table are read: the GUID partition table (GPT) and the
//! older master boot record (MBR), with the logical partitions chained
//! inside an extended one.
//!
//! One entry for each partition, and one for a disk with no table that
//! can be read. Entry fields:
//!   disk                 the disk, as Windows names it: PhysicalDrive0
//!   sector_size          the size of a sector, as the table shows it
//!   scheme               GPT or MBR; none for a disk that is one volume
//!                        with no table before it
//!   disk_id              the disk's identifier: a GUID (GPT) or the
//!                        eight hex digits of its signature (MBR)
//!   table_checksum_ok    GPT: whether the header's and the table's
//!                        checksums match
//!   index                the partition's place in the table, from 1.
//!                        Logical partitions follow the four primary
//!   kind                 primary or logical (MBR)
//!   type_id              the partition's type: a GUID (GPT) or two hex
//!                        digits (MBR)
//!   type_name            what that type is, where it is a known one
//!   partition_id         the partition's own GUID (GPT)
//!   name                 the partition's name (GPT)
//!   attributes           the partition's attribute flags (GPT), in hex
//!   bootable             whether it is marked active (MBR)
//!   start_sector, sectors
//!                        where it begins and how long it is, in sectors
//!   start_offset, size   the same in bytes
//!   boot_signature       the eight characters at the start of its first
//!                        sector that name the file system: `NTFS`,
//!                        `-FVE-FS-` (BitLocker), `EXFAT`, `MSDOS5.0`
//!   content              what that makes it, in words
//!   hidden_sectors       for NTFS and FAT, how many sectors the boot
//!                        sector says come before the partition, which
//!                        should be where the table puts it
//!   error                what could not be read
//!
//! The disks are opened for reading only, and nothing is written. A
//! partition table that lies about itself (overlapping partitions, a
//! table elsewhere than its header says) is reported as it is written.

// Only Windows has the disks to read; elsewhere the reading is tested
// and not otherwise used.
#![cfg_attr(not(any(windows, test)), allow(dead_code))]

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

pub struct PartitionTable;

const FIELDS: [&str; 21] = [
    "disk",
    "sector_size",
    "scheme",
    "disk_id",
    "table_checksum_ok",
    "index",
    "kind",
    "type_id",
    "type_name",
    "partition_id",
    "name",
    "attributes",
    "bootable",
    "start_sector",
    "sectors",
    "start_offset",
    "size",
    "boot_signature",
    "content",
    "hidden_sectors",
    "error",
];

/// How far a disk is read from, and how much at a time: a multiple of
/// every sector size, as reading a disk requires.
const BLOCK: u64 = 4096;

/// Reads `length` bytes of a disk from `offset`. `None` where it cannot.
pub trait Disk {
    fn read(&mut self, offset: u64, length: usize) -> Option<Vec<u8>>;
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap_or_default())
}

fn u64_at(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap_or_default())
}

/// Sixteen bytes as Windows writes an identifier.
fn guid(b: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32_at(b, 0),
        u16_at(b, 4),
        u16_at(b, 6),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// The checksum a GPT carries of its header and of its table (CRC-32).
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (!(crc & 1)).wrapping_add(1));
        }
    }
    !crc
}

/// The partition types met most often on a disk Windows uses.
fn gpt_type_name(id: &str) -> Option<&'static str> {
    Some(match id {
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" => "EFI system partition",
        "e3c9e316-0b5c-4db8-817d-f92df00215ae" => "Microsoft reserved",
        "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7" => "Basic data",
        "de94bba4-06d1-4d40-a16a-bfd50179d6ac" => "Windows recovery environment",
        "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3" => "Logical Disk Manager metadata",
        "af9b60a0-1431-4f62-bc68-3311714a69ad" => "Logical Disk Manager data",
        "e75caf8f-f680-4cee-afa3-b001e56efc2d" => "Storage Spaces",
        "0fc63daf-8483-4772-8e79-3d69d8477de4" => "Linux filesystem",
        "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f" => "Linux swap",
        "e6d6d379-f507-44c2-a23c-238f2a3df928" => "Linux LVM",
        "a19d880f-05fc-4d3b-a006-743f0f84911e" => "Linux RAID",
        "4f68bce3-e8cd-4db1-96e7-fbcaf984b709" => "Linux root (x86-64)",
        "b921b045-1df0-41c3-af44-4c6f280d3fae" => "Linux root (ARM64)",
        "bc13c2ff-59e6-4262-a352-b275fd6f7172" => "Linux extended boot",
        "48465300-0000-11aa-aa11-00306543ecac" => "Apple HFS+",
        "7c3457ef-0000-11aa-aa11-00306543ecac" => "Apple APFS",
        "21686148-6449-6e6f-744e-656564454649" => "BIOS boot",
        "024dee41-33e7-11d3-9d69-0008c781f39f" => "MBR partition scheme",
        _ => return None,
    })
}

fn mbr_type_name(kind: u8) -> Option<&'static str> {
    Some(match kind {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0e => "FAT16",
        0x05 | 0x0f => "Extended",
        0x07 => "NTFS, exFAT or HPFS",
        0x0b | 0x0c => "FAT32",
        0x11 | 0x14 | 0x16 | 0x17 | 0x1b | 0x1c | 0x1e => "Hidden",
        0x12 => "Recovery or diagnostics",
        0x27 => "Windows recovery environment",
        0x42 => "Dynamic disk",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x85 => "Linux extended",
        0x8e => "Linux LVM",
        0xa5 => "FreeBSD",
        0xaf => "Apple HFS",
        0xee => "GPT protective",
        0xef => "EFI system partition",
        0xfd => "Linux RAID",
        _ => return None,
    })
}

/// What a partition's first sector says it holds: the eight characters
/// that name the file system, and that in words.
fn first_sector(sector: &[u8]) -> (Option<String>, Option<&'static str>) {
    if sector.len() < 512 {
        return (None, None);
    }
    if sector.iter().all(|&b| b == 0) {
        return (None, Some("empty: the first sector is all zeros"));
    }
    let name = &sector[3..11];
    let printable = name.iter().all(|b| (0x20..0x7f).contains(b));
    let text = printable.then(|| String::from_utf8_lossy(name).trim_end().to_string());
    let content = match name {
        b"NTFS    " => Some("NTFS"),
        b"-FVE-FS-" => Some("BitLocker-encrypted volume"),
        b"EXFAT   " => Some("exFAT"),
        b"MSWIN4.1" | b"MSDOS5.0" | b"mkfs.fat" | b"mkdosfs\0" => Some("FAT"),
        _ if &sector[..4] == b"ReFS" => Some("ReFS"),
        _ if &sector[82..87] == b"FAT32" => Some("FAT"),
        _ if &sector[54..57] == b"FAT" => Some("FAT"),
        _ => None,
    };
    match content {
        Some("ReFS") => (Some("ReFS".into()), content),
        _ => (text.filter(|text| !text.is_empty()), content),
    }
}

fn blank(disk: &str) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("disk".into(), json!(disk));
    entry
}

/// Fills in where a partition is and what its first sector holds.
fn place(
    entry: &mut Map<String, Value>,
    disk: &mut dyn Disk,
    sector_size: u64,
    start: u64,
    sectors: u64,
) {
    entry.insert("start_sector".into(), json!(start));
    entry.insert("sectors".into(), json!(sectors));
    let offset = start.checked_mul(sector_size);
    entry.insert("start_offset".into(), json!(offset));
    entry.insert("size".into(), json!(sectors.checked_mul(sector_size)));
    let Some(offset) = offset else {
        return;
    };
    // Read from the block the sector is in, which is where a disk can be
    // read from whatever its sector size.
    let within = (offset % BLOCK) as usize;
    match disk.read(offset - within as u64, BLOCK as usize) {
        Some(block) if block.len() >= within + 512 => {
            let sector = &block[within..within + 512];
            let (signature, content) = first_sector(sector);
            entry.insert("boot_signature".into(), json!(signature));
            entry.insert("content".into(), json!(content));
            // A FAT or NTFS boot sector says how many sectors come before
            // the partition, which should be where the table puts it.
            if matches!(content, Some("NTFS" | "FAT")) {
                entry.insert("hidden_sectors".into(), json!(u32_at(sector, 28)));
            }
        }
        _ => {
            entry.insert(
                "error".into(),
                json!("the partition's first sector could not be read"),
            );
        }
    }
}

/// The GPT whose header is at sector 1, for a given sector size. `None`
/// if there is no header there.
fn gpt(disk_name: &str, disk: &mut dyn Disk, start: &[u8], sector_size: u64) -> Option<Vec<Value>> {
    let at = sector_size as usize;
    let header = start.get(at..at + 92)?;
    if &header[..8] != b"EFI PART" {
        return None;
    }
    let header_size = u32_at(header, 12) as usize;
    let disk_id = guid(&header[56..72]);
    let table_lba = u64_at(header, 72);
    let count = u32_at(header, 80);
    let entry_size = u32_at(header, 84) as usize;
    let table_crc = u32_at(header, 88);
    let mut base = blank(disk_name);
    base.insert("sector_size".into(), json!(sector_size));
    base.insert("scheme".into(), json!("GPT"));
    base.insert("disk_id".into(), json!(disk_id));
    let failed = |base: &Map<String, Value>, why: String| {
        let mut entry = base.clone();
        entry.insert("error".into(), json!(why));
        Some(vec![Value::Object(entry)])
    };
    // A table of an unreasonable shape is not followed.
    if !(128..=4096).contains(&entry_size) || count > 16_384 {
        return failed(
            &base,
            format!("the table is written as {count} entries of {entry_size} bytes"),
        );
    }
    let header_ok = (92..=sector_size as usize).contains(&header_size)
        && start.get(at..at + header_size).is_some_and(|whole| {
            let mut copy = whole.to_vec();
            copy[16..20].fill(0);
            crc32(&copy) == u32_at(header, 16)
        });
    let length = count as usize * entry_size;
    let Some(offset) = table_lba.checked_mul(sector_size) else {
        return failed(
            &base,
            "the table's place is past the end of any disk".into(),
        );
    };
    let within = (offset % BLOCK) as usize;
    let wanted = (within + length).div_ceil(BLOCK as usize) * BLOCK as usize;
    let Some(read) = disk.read(offset - within as u64, wanted) else {
        return failed(
            &base,
            format!("the table at sector {table_lba} could not be read"),
        );
    };
    let Some(table) = read.get(within..within + length) else {
        return failed(
            &base,
            format!("the table at sector {table_lba} is cut short"),
        );
    };
    base.insert(
        "table_checksum_ok".into(),
        json!(header_ok && crc32(table) == table_crc),
    );
    let mut entries = Vec::new();
    for (index, slot) in table.chunks_exact(entry_size).enumerate() {
        if slot[..16].iter().all(|&b| b == 0) {
            continue;
        }
        let type_id = guid(&slot[..16]);
        let first = u64_at(slot, 32);
        let last = u64_at(slot, 40);
        let name: Vec<u16> = slot[56..128]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        let mut entry = base.clone();
        entry.insert("index".into(), json!(index + 1));
        entry.insert("type_name".into(), json!(gpt_type_name(&type_id)));
        entry.insert("type_id".into(), json!(type_id));
        entry.insert("partition_id".into(), json!(guid(&slot[16..32])));
        entry.insert("name".into(), json!(String::from_utf16_lossy(&name)));
        entry.insert(
            "attributes".into(),
            json!(format!("0x{:016x}", u64_at(slot, 48))),
        );
        let sectors = last
            .checked_sub(first)
            .and_then(|length| length.checked_add(1))
            .unwrap_or(0);
        place(&mut entry, disk, sector_size, first, sectors);
        entries.push(Value::Object(entry));
    }
    if entries.is_empty() {
        // A disk with a table and nothing in it is still a disk found.
        entries.push(Value::Object(base));
    }
    Some(entries)
}

/// The partitions an MBR lists, with the logical ones inside an extended
/// partition. Sectors are taken as 512 bytes, as an MBR counts them on
/// all but a few disks.
fn mbr(disk_name: &str, disk: &mut dyn Disk, start: &[u8]) -> Vec<Value> {
    const SECTOR: u64 = 512;
    let mut base = blank(disk_name);
    base.insert("sector_size".into(), json!(SECTOR));
    base.insert("scheme".into(), json!("MBR"));
    base.insert(
        "disk_id".into(),
        json!(format!("{:08x}", u32_at(start, 440))),
    );
    let slots = |sector: &[u8]| -> Vec<(u8, u8, u64, u64)> {
        (0..4)
            .map(|n| {
                let slot = &sector[446 + n * 16..462 + n * 16];
                (
                    slot[0],
                    slot[4],
                    u64::from(u32_at(slot, 8)),
                    u64::from(u32_at(slot, 12)),
                )
            })
            .collect()
    };
    let mut entries = Vec::new();
    let mut partition = |disk: &mut dyn Disk,
                         index: usize,
                         kind: &str,
                         slot: (u8, u8, u64, u64),
                         start_sector: u64| {
        let mut entry = base.clone();
        entry.insert("index".into(), json!(index));
        entry.insert("kind".into(), json!(kind));
        entry.insert("type_id".into(), json!(format!("{:02x}", slot.1)));
        entry.insert("type_name".into(), json!(mbr_type_name(slot.1)));
        entry.insert("bootable".into(), json!(slot.0 == 0x80));
        place(&mut entry, disk, SECTOR, start_sector, slot.3);
        entries.push(Value::Object(entry));
    };
    let mut extended = Vec::new();
    for (n, slot) in slots(start).into_iter().enumerate() {
        if slot.1 == 0 {
            continue;
        }
        partition(disk, n + 1, "primary", slot, slot.2);
        if matches!(slot.1, 0x05 | 0x0f | 0x85) {
            extended.push(slot.2);
        }
    }
    // Each link of an extended partition is a sector laid out as an MBR:
    // its first slot is a logical partition, counted from the link, and
    // its second the next link, counted from the extended partition.
    let mut index = 5;
    for first in extended {
        let mut link = first;
        for _ in 0..128 {
            let offset = link * SECTOR;
            let within = (offset % BLOCK) as usize;
            let Some(block) = disk.read(offset - within as u64, BLOCK as usize) else {
                break;
            };
            let Some(sector) = block.get(within..within + 512) else {
                break;
            };
            if sector[510..512] != [0x55, 0xaa] {
                break;
            }
            let found = slots(sector);
            if found[0].1 != 0 {
                partition(disk, index, "logical", found[0], link + found[0].2);
                index += 1;
            }
            if found[1].1 == 0 || found[1].2 == 0 {
                break;
            }
            link = first + found[1].2;
        }
    }
    if entries.is_empty() {
        entries.push(Value::Object(base));
    }
    entries
}

/// Every partition of one disk.
pub fn partitions(disk_name: &str, disk: &mut dyn Disk) -> Vec<Value> {
    // Enough for an MBR and a GPT header at either sector size.
    let Some(start) = disk.read(0, 2 * BLOCK as usize) else {
        let mut entry = blank(disk_name);
        entry.insert(
            "error".into(),
            json!("the start of the disk could not be read"),
        );
        return vec![Value::Object(entry)];
    };
    if start.len() < 2 * BLOCK as usize {
        let mut entry = blank(disk_name);
        entry.insert("error".into(), json!("the start of the disk is cut short"));
        return vec![Value::Object(entry)];
    }
    for sector_size in [512u64, 4096] {
        if let Some(entries) = gpt(disk_name, disk, &start, sector_size) {
            return entries;
        }
    }
    // A disk can be one volume from its first sector, with no table. Such
    // a sector ends as an MBR does, and is told from one by its name.
    let (signature, content) = first_sector(&start[..512]);
    let mut entry = blank(disk_name);
    entry.insert("boot_signature".into(), json!(signature));
    entry.insert("content".into(), json!(content));
    if content.is_some_and(|content| !content.starts_with("empty")) {
        entry.insert("scheme".into(), json!("none"));
        entry.insert("start_sector".into(), json!(0));
        entry.insert("start_offset".into(), json!(0));
        return vec![Value::Object(entry)];
    }
    if start[510..512] == [0x55, 0xaa] {
        return mbr(disk_name, disk, &start);
    }
    entry.insert("error".into(), json!("no partition table was found"));
    vec![Value::Object(entry)]
}

/// A disk opened for reading.
#[cfg_attr(not(windows), allow(dead_code))]
struct Opened(std::fs::File);

impl Disk for Opened {
    fn read(&mut self, offset: u64, length: usize) -> Option<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        self.0.seek(SeekFrom::Start(offset)).ok()?;
        let mut data = vec![0u8; length];
        let mut filled = 0;
        while filled < length {
            match self.0.read(&mut data[filled..]) {
                Ok(0) => break,
                Ok(count) => filled += count,
                Err(_) => return None,
            }
        }
        data.truncate(filled);
        Some(data)
    }
}

impl LiveCollector for PartitionTable {
    fn artifact_id(&self) -> &'static str {
        "partition_table"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            let mut entries = Vec::new();
            let mut refused = None;
            // Windows numbers its disks from 0. A number can be skipped
            // where a disk was taken out, so the count runs on past a gap.
            for number in 0..64 {
                let name = format!("PhysicalDrive{number}");
                match std::fs::File::open(format!(r"\\.\{name}")) {
                    Ok(file) => entries.extend(partitions(&name, &mut Opened(file))),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => refused = Some(format!("{name}: {e}")),
                }
            }
            match (entries.is_empty(), refused) {
                (true, Some(why)) => Err(LiveError::Failed(format!(
                    "no disk could be opened ({why})"
                ))),
                _ => Ok(entries),
            }
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "partition tables are only read on Windows".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A disk held in memory.
    struct Image(Vec<u8>);

    impl Disk for Image {
        fn read(&mut self, offset: u64, length: usize) -> Option<Vec<u8>> {
            // As a real disk: only from a block's start, a block at a time.
            assert_eq!(offset % BLOCK, 0, "read from the middle of a block");
            assert_eq!(length as u64 % BLOCK, 0, "read of part of a block");
            let from = usize::try_from(offset).ok()?;
            let to = (from + length).min(self.0.len());
            (from <= to).then(|| self.0[from..to].to_vec())
        }
    }

    fn boot_sector(name: &[u8; 8], hidden: u32) -> Vec<u8> {
        let mut sector = vec![0u8; 512];
        sector[..3].copy_from_slice(&[0xeb, 0x52, 0x90]);
        sector[3..11].copy_from_slice(name);
        sector[28..32].copy_from_slice(&hidden.to_le_bytes());
        sector[510..].copy_from_slice(&[0x55, 0xaa]);
        sector
    }

    fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
        image[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn mbr_slot(
        image: &mut [u8],
        sector: usize,
        n: usize,
        boot: u8,
        kind: u8,
        start: u32,
        count: u32,
    ) {
        let at = sector * 512 + 446 + n * 16;
        image[at] = boot;
        image[at + 4] = kind;
        put(image, at + 8, &start.to_le_bytes());
        put(image, at + 12, &count.to_le_bytes());
        put(image, sector * 512 + 510, &[0x55, 0xaa]);
    }

    const EFI: [u8; 16] = [
        0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9,
        0x3b,
    ];
    const DATA: [u8; 16] = [
        0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99,
        0xc7,
    ];

    /// A GPT disk of the given sector size with two partitions.
    fn gpt_image(sector: usize) -> Vec<u8> {
        let mut image = vec![0u8; sector * 400];
        mbr_slot(&mut image, 0, 0, 0, 0xee, 1, u32::MAX);
        let mut table = vec![0u8; 128 * 128];
        for (n, (kind, first, last, name)) in [
            (EFI, 40u64, 99u64, "EFI system partition"),
            (DATA, 100, 299, "Basic data partition"),
        ]
        .into_iter()
        .enumerate()
        {
            let at = n * 128;
            put(&mut table, at, &kind);
            put(&mut table, at + 16, &[n as u8 + 1; 16]);
            put(&mut table, at + 32, &first.to_le_bytes());
            put(&mut table, at + 40, &last.to_le_bytes());
            put(&mut table, at + 48, &(1u64 << 63).to_le_bytes());
            let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            put(&mut table, at + 56, &wide);
        }
        let mut header = vec![0u8; 92];
        put(&mut header, 0, b"EFI PART");
        put(&mut header, 8, &0x0001_0000u32.to_le_bytes());
        put(&mut header, 12, &92u32.to_le_bytes());
        put(&mut header, 56, &[0xab; 16]);
        put(&mut header, 72, &2u64.to_le_bytes());
        put(&mut header, 80, &128u32.to_le_bytes());
        put(&mut header, 84, &128u32.to_le_bytes());
        put(&mut header, 88, &crc32(&table).to_le_bytes());
        let sum = crc32(&header);
        put(&mut header, 16, &sum.to_le_bytes());
        put(&mut image, sector, &header);
        put(&mut image, sector * 2, &table);
        put(&mut image, sector * 40, &boot_sector(b"MSDOS5.0", 40));
        put(&mut image, sector * 100, &boot_sector(b"-FVE-FS-", 0));
        image
    }

    #[test]
    fn the_checksum_is_the_usual_crc32() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn a_gpt_disk_gives_each_partition_and_what_it_holds() {
        for sector in [512usize, 4096] {
            let entries = partitions("PhysicalDrive0", &mut Image(gpt_image(sector)));
            forensickle_parsers::assert_declared_fields("partition_table", &FIELDS, &entries);
            assert_eq!(entries.len(), 2, "sector size {sector}");
            let efi = &entries[0];
            assert_eq!(efi["disk"], "PhysicalDrive0");
            assert_eq!(efi["scheme"], "GPT");
            assert_eq!(efi["sector_size"], sector);
            assert_eq!(efi["disk_id"], "abababab-abab-abab-abab-abababababab");
            assert_eq!(efi["table_checksum_ok"], true);
            assert_eq!(efi["index"], 1);
            assert_eq!(efi["type_id"], "c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
            assert_eq!(efi["type_name"], "EFI system partition");
            assert_eq!(efi["name"], "EFI system partition");
            assert_eq!(efi["start_sector"], 40);
            assert_eq!(efi["sectors"], 60);
            assert_eq!(efi["start_offset"], 40 * sector);
            assert_eq!(efi["size"], 60 * sector);
            assert_eq!(efi["boot_signature"], "MSDOS5.0");
            assert_eq!(efi["content"], "FAT");
            assert_eq!(efi["hidden_sectors"], 40);
            let data = &entries[1];
            assert_eq!(data["type_name"], "Basic data");
            assert_eq!(data["partition_id"], "02020202-0202-0202-0202-020202020202");
            assert_eq!(data["attributes"], "0x8000000000000000");
            assert_eq!(data["boot_signature"], "-FVE-FS-");
            assert_eq!(data["content"], "BitLocker-encrypted volume");
            assert_eq!(data["error"], Value::Null);
        }
    }

    #[test]
    fn a_gpt_whose_table_was_changed_fails_its_checksum() {
        let mut image = gpt_image(512);
        image[2 * 512 + 32] ^= 1;
        let entries = partitions("PhysicalDrive0", &mut Image(image));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["table_checksum_ok"], false);
    }

    #[test]
    fn an_mbr_disk_gives_its_primary_and_logical_partitions() {
        let mut image = vec![0u8; 512 * 3000];
        put(&mut image, 440, &0x1234_abcdu32.to_le_bytes());
        mbr_slot(&mut image, 0, 0, 0x80, 0x07, 64, 1000);
        mbr_slot(&mut image, 0, 1, 0, 0x0f, 1100, 1800);
        put(&mut image, 64 * 512, &boot_sector(b"NTFS    ", 64));
        // Two logical partitions: the first link names the second.
        mbr_slot(&mut image, 1100, 0, 0, 0x07, 60, 500);
        mbr_slot(&mut image, 1100, 1, 0, 0x05, 800, 900);
        mbr_slot(&mut image, 1900, 0, 0, 0x83, 100, 700);
        put(&mut image, 1160 * 512, &boot_sector(b"EXFAT   ", 0));
        let entries = partitions("PhysicalDrive1", &mut Image(image));
        forensickle_parsers::assert_declared_fields("partition_table", &FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        let system = &entries[0];
        assert_eq!(system["scheme"], "MBR");
        assert_eq!(system["disk_id"], "1234abcd");
        assert_eq!(system["kind"], "primary");
        assert_eq!(system["bootable"], true);
        assert_eq!(system["type_id"], "07");
        assert_eq!(system["start_sector"], 64);
        assert_eq!(system["size"], 512_000);
        assert_eq!(system["content"], "NTFS");
        assert_eq!(system["hidden_sectors"], 64);
        assert_eq!(entries[1]["type_name"], "Extended");
        assert_eq!(entries[1]["index"], 2);
        let first = &entries[2];
        assert_eq!(first["kind"], "logical");
        assert_eq!(first["index"], 5);
        assert_eq!(first["start_sector"], 1160);
        assert_eq!(first["content"], "exFAT");
        let second = &entries[3];
        assert_eq!(second["index"], 6);
        assert_eq!(second["start_sector"], 2000);
        assert_eq!(second["type_name"], "Linux");
        // A partition that begins with nothing is said to.
        assert_eq!(second["content"], "empty: the first sector is all zeros");
    }

    #[test]
    fn a_disk_with_no_table_or_that_cannot_be_read_is_still_an_entry() {
        let mut bare = vec![0u8; 8192];
        put(&mut bare, 0, &boot_sector(b"NTFS    ", 0));
        // A volume's own boot sector ends as an MBR does, and is not one.
        let entries = partitions("PhysicalDrive2", &mut Image(bare));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["scheme"], "none");
        assert_eq!(entries[0]["content"], "NTFS");
        assert_eq!(entries[0]["error"], Value::Null);

        let entries = partitions("PhysicalDrive3", &mut Image(vec![0u8; 8192]));
        forensickle_parsers::assert_declared_fields("partition_table", &FIELDS, &entries);
        assert_eq!(entries[0]["error"], "no partition table was found");

        let entries = partitions("PhysicalDrive4", &mut Image(vec![0u8; 100]));
        assert_eq!(entries[0]["error"], "the start of the disk is cut short");
    }
}
