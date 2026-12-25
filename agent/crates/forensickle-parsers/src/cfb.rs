//! Compound files: the container Windows keeps a jump list in.
//!
//! A compound file is a small file system inside one file: it has sectors,
//! a table saying which sector follows which, and a directory of named
//! streams. Small streams live in a stream of their own, cut into smaller
//! sectors. Only what is needed to list the streams and read each is here.

/// A compound file, read into its streams.
pub(crate) struct Compound {
    /// Every stream by name, in directory order.
    pub(crate) streams: Vec<(String, Vec<u8>)>,
}

const SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const FREE: u32 = 0xFFFF_FFFF;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

struct Layout<'a> {
    data: &'a [u8],
    sector: usize,
    fat: Vec<u32>,
}

impl Layout<'_> {
    fn sector(&self, number: u32) -> Option<&[u8]> {
        let start = (number as usize + 1).checked_mul(self.sector)?;
        // The last sector of a file is not always written out to its end.
        let end = start.checked_add(self.sector)?.min(self.data.len());
        self.data.get(start..end).filter(|part| !part.is_empty())
    }

    /// The sectors of a chain joined up. A chain that runs off the file or
    /// loops ends where it does so.
    fn chain(&self, first: u32) -> Vec<u8> {
        self.chain_of(first, u64::MAX)
    }

    /// A chain's sectors up to the size wanted of it and no further.
    fn chain_of(&self, first: u32, wanted: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut at = first;
        let mut steps = 0;
        while at < END_OF_CHAIN && steps <= self.fat.len() && (out.len() as u64) < wanted {
            let Some(sector) = self.sector(at) else { break };
            out.extend_from_slice(sector);
            at = self.fat.get(at as usize).copied().unwrap_or(END_OF_CHAIN);
            steps += 1;
        }
        out
    }
}

fn table(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .collect()
}

/// Whether a file begins as a compound file does.
pub(crate) fn is_compound(data: &[u8]) -> bool {
    data.starts_with(&SIGNATURE)
}

pub(crate) fn open(data: &[u8]) -> Result<Compound, String> {
    if data.get(..8) != Some(&SIGNATURE[..]) {
        return Err("not a compound file: it does not begin as one".to_string());
    }
    let short = || "the compound file's header is cut short".to_string();
    let sector_shift = u16_at(data, 30).ok_or_else(short)?;
    let mini_shift = u16_at(data, 32).ok_or_else(short)?;
    if !(7..=16).contains(&sector_shift) || mini_shift >= sector_shift {
        return Err("the compound file's sector sizes are not ones it can have".to_string());
    }
    let sector = 1usize << sector_shift;
    let mini = 1usize << mini_shift;
    let first_directory = u32_at(data, 48).ok_or_else(short)?;
    let mini_cutoff = u32_at(data, 56).ok_or_else(short)? as u64;
    let first_mini_fat = u32_at(data, 60).ok_or_else(short)?;
    let mut next_difat = u32_at(data, 68).ok_or_else(short)?;
    data.get(..512).ok_or_else(short)?;

    // Where the sectors of the table are: 109 in the header, the rest in
    // sectors of their own, each ending with the number of the next.
    let mut fat_sectors: Vec<u32> = table(&data[76..512]);
    let mut layout = Layout {
        data,
        sector,
        fat: Vec::new(),
    };
    let mut steps = 0;
    while next_difat < END_OF_CHAIN && steps < 4096 {
        let Some(more) = layout.sector(next_difat) else {
            break;
        };
        let mut numbers = table(more);
        next_difat = numbers.pop().unwrap_or(END_OF_CHAIN);
        fat_sectors.extend(numbers);
        steps += 1;
    }
    let mut fat = Vec::new();
    for number in fat_sectors.into_iter().filter(|n| *n < END_OF_CHAIN) {
        match layout.sector(number) {
            Some(bytes) => fat.extend(table(bytes)),
            None => break,
        }
    }
    layout.fat = fat;

    let directory = layout.chain(first_directory);
    let mini_fat = table(&layout.chain(first_mini_fat));
    // The root entry's stream is where the small sectors are.
    let root_start = u32_at(&directory, 116).ok_or("the compound file has no directory")?;
    let mini_stream = layout.chain(root_start);
    let small = |first: u32, size: u64| -> Vec<u8> {
        let mut out = Vec::new();
        let mut at = first;
        let mut steps = 0;
        while at < END_OF_CHAIN && steps <= mini_fat.len() && (out.len() as u64) < size {
            let start = at as usize * mini;
            let end = (start + mini).min(mini_stream.len());
            let Some(piece) = mini_stream.get(start..end).filter(|part| !part.is_empty()) else {
                break;
            };
            out.extend_from_slice(piece);
            at = mini_fat.get(at as usize).copied().unwrap_or(END_OF_CHAIN);
            steps += 1;
        }
        out
    };

    let mut streams = Vec::new();
    let mut held = 0usize;
    for entry in directory.chunks_exact(128) {
        // 2 is a stream; storages, the root and unused entries are passed.
        if entry[66] != 2 {
            continue;
        }
        let name_bytes = (u16_at(entry, 64).unwrap_or(0) as usize).clamp(2, 64) - 2;
        let units: Vec<u16> = entry[..name_bytes]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let name = String::from_utf16_lossy(&units);
        let start = u32_at(entry, 116).unwrap_or(FREE);
        let size = u64_at(entry, 120).unwrap_or(0);
        // Version 3 files use only the low half of the size.
        let size = if sector == 512 {
            size & 0xFFFF_FFFF
        } else {
            size
        };
        let mut content = if size < mini_cutoff {
            small(start, size)
        } else {
            layout.chain_of(start, size)
        };
        content.truncate(size.min(content.len() as u64) as usize);
        // Streams do not share sectors, so together they are no larger
        // than the file. Entries that all name one long chain are damage,
        // and are not each given a copy of it.
        held += content.len();
        if held > data.len().saturating_mul(2) {
            return Err("the compound file's streams hold more than the file does".to_string());
        }
        streams.push((name, content));
    }
    Ok(Compound { streams })
}

#[cfg(test)]
pub(crate) mod build {
    //! A compound file for tests: every stream small enough is put in the
    //! small sectors, as Windows does.
    use super::*;

    pub(crate) fn file(streams: &[(&str, Vec<u8>)]) -> Vec<u8> {
        const SECTOR: usize = 512;
        const MINI: usize = 64;
        let mut big: Vec<u8> = Vec::new();
        let mut big_next: Vec<u32> = Vec::new();
        let mut put_big = |content: &[u8]| -> u32 {
            if content.is_empty() {
                return END_OF_CHAIN;
            }
            let first = big_next.len() as u32;
            let count = content.len().div_ceil(SECTOR);
            for index in 0..count {
                let start = index * SECTOR;
                let mut piece = content[start..content.len().min(start + SECTOR)].to_vec();
                piece.resize(SECTOR, 0);
                big.extend(piece);
                big_next.push(if index + 1 == count {
                    END_OF_CHAIN
                } else {
                    first + index as u32 + 1
                });
            }
            first
        };
        let mut mini: Vec<u8> = Vec::new();
        let mut mini_next: Vec<u32> = Vec::new();
        let mut starts = Vec::new();
        for (_, content) in streams {
            if content.len() < 4096 {
                let first = mini_next.len() as u32;
                let count = content.len().div_ceil(MINI);
                for index in 0..count {
                    let start = index * MINI;
                    let mut piece = content[start..content.len().min(start + MINI)].to_vec();
                    piece.resize(MINI, 0);
                    mini.extend(piece);
                    mini_next.push(if index + 1 == count {
                        END_OF_CHAIN
                    } else {
                        first + index as u32 + 1
                    });
                }
                starts.push(if count == 0 { END_OF_CHAIN } else { first });
            } else {
                starts.push(put_big(content));
            }
        }
        let mini_size = mini.len();
        let mini_start = put_big(&mini);
        let mini_fat: Vec<u8> = mini_next.iter().flat_map(|n| n.to_le_bytes()).collect();
        let mini_fat_start = put_big(&mini_fat);

        let entry = |name: &str, kind: u8, start: u32, size: u64| -> Vec<u8> {
            let mut out = vec![0u8; 128];
            let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            out[..wide.len()].copy_from_slice(&wide);
            out[64..66].copy_from_slice(&((wide.len() + 2) as u16).to_le_bytes());
            out[66] = kind;
            out[68..80].copy_from_slice(&[0xFF; 12]);
            out[116..120].copy_from_slice(&start.to_le_bytes());
            out[120..128].copy_from_slice(&size.to_le_bytes());
            out
        };
        let mut directory = entry("Root Entry", 5, mini_start, mini_size as u64);
        for ((name, content), start) in streams.iter().zip(&starts) {
            directory.extend(entry(name, 2, *start, content.len() as u64));
        }
        let directory_start = put_big(&directory);

        // The table itself takes sectors, which it must also describe.
        let mut fat_count = 1;
        while (big_next.len() + fat_count) * 4 > fat_count * SECTOR {
            fat_count += 1;
        }
        let fat_start = big_next.len() as u32;
        big_next.extend(std::iter::repeat_n(0xFFFF_FFFD, fat_count));
        let mut fat: Vec<u8> = big_next.iter().flat_map(|n| n.to_le_bytes()).collect();
        fat.resize(fat_count * SECTOR, 0xFF);
        assert!(fat_count <= 109);

        let mut out = SIGNATURE.to_vec();
        out.resize(512, 0);
        out[24..26].copy_from_slice(&0x3Eu16.to_le_bytes());
        out[26..28].copy_from_slice(&3u16.to_le_bytes());
        out[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        out[30..32].copy_from_slice(&9u16.to_le_bytes());
        out[32..34].copy_from_slice(&6u16.to_le_bytes());
        out[44..48].copy_from_slice(&(fat_count as u32).to_le_bytes());
        out[48..52].copy_from_slice(&directory_start.to_le_bytes());
        out[56..60].copy_from_slice(&4096u32.to_le_bytes());
        out[60..64].copy_from_slice(&mini_fat_start.to_le_bytes());
        out[68..72].copy_from_slice(&END_OF_CHAIN.to_le_bytes());
        for slot in 0..109 {
            let value = if slot < fat_count {
                fat_start + slot as u32
            } else {
                FREE
            };
            out[76 + slot * 4..80 + slot * 4].copy_from_slice(&value.to_le_bytes());
        }
        out.extend(big);
        out.extend(fat);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_and_large_streams_come_back_whole() {
        let small: Vec<u8> = (0..200u32).map(|n| n as u8).collect();
        let large: Vec<u8> = (0..9000u32).map(|n| (n * 7) as u8).collect();
        let raw = build::file(&[
            ("1", small.clone()),
            ("DestList", large.clone()),
            ("2", vec![]),
        ]);
        let found = open(&raw).unwrap();
        assert_eq!(
            found.streams,
            vec![
                ("1".to_string(), small),
                ("DestList".to_string(), large),
                ("2".to_string(), vec![]),
            ]
        );
    }

    #[test]
    fn a_file_whose_last_sector_is_not_written_to_its_end_is_read_to_where_it_stops() {
        let large: Vec<u8> = (0..5000u32).map(|n| (n * 3) as u8).collect();
        let whole = build::file(&[("DestList", large.clone())]);
        // The stream is in the first sectors; what follows them is tables.
        let found = open(&whole).unwrap();
        assert_eq!(found.streams[0].1, large);
        // A stream that is the last thing in the file, cut inside its
        // final sector: everything up to the cut comes back.
        let mut raw = SIGNATURE.to_vec();
        raw.resize(512, 0);
        raw[30..32].copy_from_slice(&9u16.to_le_bytes());
        raw[32..34].copy_from_slice(&6u16.to_le_bytes());
        raw[48..52].copy_from_slice(&1u32.to_le_bytes());
        raw[56..60].copy_from_slice(&0u32.to_le_bytes());
        raw[60..64].copy_from_slice(&END_OF_CHAIN.to_le_bytes());
        raw[68..72].copy_from_slice(&END_OF_CHAIN.to_le_bytes());
        raw[76..80].copy_from_slice(&0u32.to_le_bytes());
        for slot in 1..109 {
            raw[76 + slot * 4..80 + slot * 4].copy_from_slice(&FREE.to_le_bytes());
        }
        // Sector 0: the table. Sector 1: the directory. Sectors 2 and 3: the stream.
        let mut fat = vec![0xFFu8; 512];
        for (index, next) in [0xFFFF_FFFDu32, END_OF_CHAIN, 3, END_OF_CHAIN]
            .iter()
            .enumerate()
        {
            fat[index * 4..index * 4 + 4].copy_from_slice(&next.to_le_bytes());
        }
        raw.extend(fat);
        let mut directory = vec![0u8; 512];
        directory[66] = 5;
        directory[116..120].copy_from_slice(&END_OF_CHAIN.to_le_bytes());
        let name: Vec<u8> = "7".encode_utf16().flat_map(u16::to_le_bytes).collect();
        directory[128..130].copy_from_slice(&name);
        directory[128 + 64..128 + 66].copy_from_slice(&4u16.to_le_bytes());
        directory[128 + 66] = 2;
        directory[128 + 116..128 + 120].copy_from_slice(&2u32.to_le_bytes());
        directory[128 + 120..128 + 128].copy_from_slice(&700u64.to_le_bytes());
        raw.extend(directory);
        raw.extend(&large[..700]);
        let found = open(&raw).unwrap();
        assert_eq!(
            found.streams,
            vec![("7".to_string(), large[..700].to_vec())]
        );
    }

    #[test]
    fn damage_is_an_error_and_never_a_panic() {
        assert!(open(b"nothing like one").is_err());
        let raw = build::file(&[("1", vec![7; 300]), ("DestList", vec![9; 5000])]);
        for end in (0..raw.len()).step_by(37) {
            let _ = open(&raw[..end]);
        }
        // Every number in the header and the tables as large as can be.
        for at in (24..raw.len()).step_by(4) {
            let mut wild = raw.clone();
            wild[at..at + 4].copy_from_slice(&[0xFF; 4]);
            let _ = open(&wild);
            wild[at..at + 4].copy_from_slice(&[0x01, 0, 0, 0]);
            let _ = open(&wild);
        }
    }
}
