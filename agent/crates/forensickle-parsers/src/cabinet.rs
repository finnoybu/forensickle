//! A cabinet file (`.cab`): the first file held in it, unpacked.
//!
//! Windows keeps what it has finished with in cabinets: a servicing log
//! that has filled is moved aside and, some time later, compressed into
//! one, and the log is deleted. What is in the cabinet is then the only
//! copy.
//!
//! A cabinet is a header, a list of folders, a list of files and the
//! folders' data. A folder is one compressed stream, cut into blocks that
//! each unpack to at most 32 KB; a file is a run of bytes of a folder's
//! unpacked stream. Two ways of packing a folder are read: none, and LZX,
//! which is what Windows packs its logs with. A folder packed another way
//! (MSZIP, Quantum) is an error that says so, and so is a file that runs on
//! from, or into, another cabinet.

use lzxd::{Lzxd, WindowSize};

/// The most a block unpacks to.
const BLOCK: usize = 32_768;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Where the text that starts at `at` and ends with a zero byte ends,
/// past the zero.
fn past_text(data: &[u8], at: usize) -> Option<usize> {
    let length = data.get(at..)?.iter().position(|&b| b == 0)?;
    at.checked_add(length)?.checked_add(1)
}

/// True if `data` begins as a cabinet does.
pub(crate) fn is_cabinet(data: &[u8]) -> bool {
    data.starts_with(b"MSCF")
}

/// The first file in the cabinet: its name and its bytes.
pub(crate) fn first_file(data: &[u8]) -> Result<(String, Vec<u8>), String> {
    let cut = || "the cabinet is cut short".to_string();
    if !is_cabinet(data) {
        return Err("not a cabinet".into());
    }
    let files_at = u32_at(data, 16).ok_or_else(cut)? as usize;
    let folders = u16_at(data, 26).ok_or_else(cut)?;
    let files = u16_at(data, 28).ok_or_else(cut)?;
    let flags = u16_at(data, 30).ok_or_else(cut)?;
    if folders == 0 || files == 0 {
        return Err("the cabinet holds no file".into());
    }
    // After the header: room kept for whoever made the cabinet, in the
    // header, in each folder and in each block, and the names of the
    // cabinets before and after this one in a set.
    let mut at = 36usize;
    let (mut folder_room, mut block_room) = (0usize, 0usize);
    if flags & 4 != 0 {
        let header_room = u16_at(data, at).ok_or_else(cut)? as usize;
        folder_room = *data.get(at + 2).ok_or_else(cut)? as usize;
        block_room = *data.get(at + 3).ok_or_else(cut)? as usize;
        at += 4 + header_room;
    }
    for flag in [1, 2] {
        if flags & flag != 0 {
            at = past_text(data, at).ok_or_else(cut)?;
            at = past_text(data, at).ok_or_else(cut)?;
        }
    }
    let folders_at = at;

    // The first file: its size, where in its folder it starts, and which
    // folder that is.
    let size = u32_at(data, files_at).ok_or_else(cut)? as usize;
    let start = u32_at(data, files_at + 4).ok_or_else(cut)? as usize;
    let folder = u16_at(data, files_at + 8).ok_or_else(cut)?;
    let name_at = files_at + 16;
    let name_end = past_text(data, name_at).ok_or_else(cut)? - 1;
    let name = String::from_utf8_lossy(&data[name_at..name_end]).into_owned();
    if folder >= 0xFFFD {
        return Err("the file runs on from or into another cabinet".into());
    }
    if folder >= folders {
        return Err("the file is in a folder the cabinet does not have".into());
    }
    let end = start
        .checked_add(size)
        .ok_or("the file's size is not possible")?;

    let folder_at = folders_at + folder as usize * (8 + folder_room);
    let mut block_at = u32_at(data, folder_at).ok_or_else(cut)? as usize;
    let blocks = u16_at(data, folder_at + 4).ok_or_else(cut)?;
    let packing = u16_at(data, folder_at + 6).ok_or_else(cut)?;
    let mut lzx = match packing & 0x000F {
        0 => None,
        3 => Some(Lzxd::new(match (packing >> 8) & 0x1F {
            15 => WindowSize::KB32,
            16 => WindowSize::KB64,
            17 => WindowSize::KB128,
            18 => WindowSize::KB256,
            19 => WindowSize::KB512,
            20 => WindowSize::MB1,
            21 => WindowSize::MB2,
            22 => WindowSize::MB4,
            23 => WindowSize::MB8,
            24 => WindowSize::MB16,
            25 => WindowSize::MB32,
            other => return Err(format!("the cabinet's LZX window ({other}) is not one")),
        })),
        1 => return Err("the cabinet is packed with MSZIP, which is not read".into()),
        2 => return Err("the cabinet is packed with Quantum, which is not read".into()),
        other => {
            return Err(format!(
                "the cabinet is packed in a way ({other}) that is not known"
            ))
        }
    };

    // The folder is unpacked from its start, a block at a time, as far as
    // the file's end. Nothing is set aside on the word of the sizes
    // written in the cabinet: the buffer grows as blocks are unpacked.
    let mut unpacked: Vec<u8> = Vec::new();
    for _ in 0..blocks {
        if unpacked.len() >= end {
            break;
        }
        let packed_size = u16_at(data, block_at + 4).ok_or_else(cut)? as usize;
        let unpacked_size = u16_at(data, block_at + 6).ok_or_else(cut)? as usize;
        let from = block_at + 8 + block_room;
        let packed = data.get(from..from + packed_size).ok_or_else(cut)?;
        block_at = from + packed_size;
        if unpacked_size == 0 {
            return Err("a block of the cabinet goes on in another cabinet".into());
        }
        if unpacked_size > BLOCK {
            return Err("a block of the cabinet is larger than a block can be".into());
        }
        match &mut lzx {
            None => {
                if packed_size != unpacked_size {
                    return Err("a block of the cabinet is not the size it says".into());
                }
                unpacked.extend_from_slice(packed);
            }
            Some(lzx) => {
                let block = lzx
                    .decompress_next(packed, unpacked_size)
                    .map_err(|error| format!("the cabinet could not be unpacked: {error}"))?;
                unpacked.extend_from_slice(block);
            }
        }
    }
    if unpacked.len() < end {
        return Err("the cabinet ends before the file in it does".into());
    }
    unpacked.truncate(end);
    unpacked.drain(..start);
    Ok((name, unpacked))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A cabinet that holds `content` as one file, not compressed.
    pub(crate) fn stored(name: &str, content: &[u8]) -> Vec<u8> {
        let blocks: Vec<&[u8]> = content.chunks(BLOCK).collect();
        let files_at = 36 + 8;
        let data_at = files_at + 16 + name.len() + 1;
        let mut cabinet = Vec::new();
        cabinet.extend_from_slice(b"MSCF");
        cabinet.extend_from_slice(&[0; 4]);
        cabinet.extend_from_slice(&[0; 4]); // the cabinet's size, set below
        cabinet.extend_from_slice(&[0; 4]);
        cabinet.extend_from_slice(&(files_at as u32).to_le_bytes());
        cabinet.extend_from_slice(&[0; 4]);
        cabinet.extend_from_slice(&[3, 1]);
        cabinet.extend_from_slice(&1u16.to_le_bytes());
        cabinet.extend_from_slice(&1u16.to_le_bytes());
        cabinet.extend_from_slice(&[0; 6]);
        // The folder.
        cabinet.extend_from_slice(&(data_at as u32).to_le_bytes());
        cabinet.extend_from_slice(&(blocks.len() as u16).to_le_bytes());
        cabinet.extend_from_slice(&0u16.to_le_bytes());
        // The file.
        cabinet.extend_from_slice(&(content.len() as u32).to_le_bytes());
        cabinet.extend_from_slice(&[0; 4]);
        cabinet.extend_from_slice(&[0; 2]);
        cabinet.extend_from_slice(&[0; 4]);
        cabinet.extend_from_slice(&0x20u16.to_le_bytes());
        cabinet.extend_from_slice(name.as_bytes());
        cabinet.push(0);
        assert_eq!(cabinet.len(), data_at);
        for block in blocks {
            cabinet.extend_from_slice(&[0; 4]);
            cabinet.extend_from_slice(&(block.len() as u16).to_le_bytes());
            cabinet.extend_from_slice(&(block.len() as u16).to_le_bytes());
            cabinet.extend_from_slice(block);
        }
        let size = (cabinet.len() as u32).to_le_bytes();
        cabinet[8..12].copy_from_slice(&size);
        cabinet
    }

    /// A made-up servicing log of some 80 KB, packed by Windows' own
    /// `makecab` with LZX and a 2 MB window, as Windows packs its logs.
    pub(crate) const PACKED: &[u8] = include_bytes!("../tests/data/servicing.cab");

    #[test]
    fn a_file_that_is_not_compressed_is_given_as_it_is() {
        let content: Vec<u8> = (0..80_000u32).map(|n| (n % 251) as u8).collect();
        let (name, bytes) = first_file(&stored("notes.txt", &content)).unwrap();
        assert_eq!(name, "notes.txt");
        assert_eq!(bytes, content);
        let (_, nothing) = first_file(&stored("empty.txt", b"")).unwrap();
        assert!(nothing.is_empty());
    }

    #[test]
    fn a_file_packed_with_lzx_is_unpacked_across_its_blocks() {
        let (name, bytes) = first_file(PACKED).unwrap();
        assert_eq!(name, "CbsPersist_20240301091500.log");
        // More than two blocks' worth, so that a block is unpacked with
        // what the blocks before it left.
        assert!(bytes.len() > 2 * BLOCK);
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(text.lines().count(), 900);
        assert!(text.lines().all(|line| line.starts_with("2024-03-01 ")));
        assert!(text.ends_with("line 900 of the made-up log\r\n"));
    }

    #[test]
    fn what_is_not_read_is_an_error_that_says_so() {
        assert_eq!(first_file(b"PK\x03\x04").unwrap_err(), "not a cabinet");
        let mut cabinet = stored("notes.txt", b"some text");
        // The folder's packing is the two bytes before the file's entry.
        cabinet[42] = 1;
        assert!(first_file(&cabinet).unwrap_err().contains("MSZIP"));
        cabinet[42] = 2;
        assert!(first_file(&cabinet).unwrap_err().contains("Quantum"));
        // An LZX window that there is not.
        cabinet[42] = 3;
        cabinet[43] = 9;
        assert!(first_file(&cabinet).unwrap_err().contains("window"));
        // A file said to be larger than what the cabinet holds.
        let mut cabinet = stored("notes.txt", b"some text");
        cabinet[44..48].copy_from_slice(&1_000_000u32.to_le_bytes());
        assert!(first_file(&cabinet).unwrap_err().contains("ends before"));
    }

    /// A real cabinet against what Windows' own `expand` made of it:
    /// `FS_CAB` is the cabinet and `FS_CAB_EXPANDED` the file expanded.
    #[test]
    #[ignore]
    fn real() {
        let (Ok(cabinet), Ok(expanded)) =
            (std::env::var("FS_CAB"), std::env::var("FS_CAB_EXPANDED"))
        else {
            return;
        };
        let (_, bytes) = first_file(&std::fs::read(cabinet).unwrap()).unwrap();
        let wanted = std::fs::read(expanded).unwrap();
        assert_eq!(bytes.len(), wanted.len());
        assert!(bytes == wanted, "the bytes differ");
        println!("{} bytes, as expand gives them", bytes.len());
    }

    #[test]
    fn damage_is_an_error_and_never_a_panic() {
        for whole in [stored("notes.txt", &[7; 70_000]), PACKED.to_vec()] {
            // Cut short anywhere: an error, or (past the file's end) the file.
            for end in (0..whole.len()).step_by(7) {
                let _ = first_file(&whole[..end]);
            }
            assert!(first_file(&whole[..whole.len() - 1]).is_err());
            // Any one byte of the first part changed.
            for at in 0..whole.len().min(400) {
                for value in [0x00, 0x7F, 0xFF] {
                    let mut damaged = whole.clone();
                    damaged[at] = value;
                    let _ = first_file(&damaged);
                }
            }
        }
    }
}
