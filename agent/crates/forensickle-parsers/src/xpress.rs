//! Decompression of the Xpress Huffman format (LZ77 with Huffman coding),
//! which Windows 10 and later use for prefetch files.
//!
//! The format is published by Microsoft in [MS-XCA]. The output is produced
//! in blocks of 65,536 bytes. Each block starts with a table of 256 bytes
//! giving the length in bits of the code for each of 512 symbols, four bits
//! each, low half of the byte first. Symbols below 256 are bytes to copy
//! out. The others mean "repeat something already written": the low four
//! bits give its length and the rest say how many bits follow giving how
//! far back it starts.
//!
//! The codes are read from 16-bit little-endian words, most significant bit
//! first. Longer lengths are written as whole bytes among those words, at
//! the position the reader has reached when it needs them.

/// Why data could not be decompressed.
#[derive(Debug, PartialEq)]
pub struct Corrupt(pub &'static str);

const BLOCK: usize = 65_536;
const SYMBOLS: usize = 512;
const LONGEST: u32 = 15;

/// Decompresses `data` into exactly `size` bytes.
pub fn decompress(data: &[u8], size: usize) -> Result<Vec<u8>, Corrupt> {
    let mut out = Vec::with_capacity(size.min(64 * 1024 * 1024));
    let mut at = 0;
    while out.len() < size {
        let table = data
            .get(at..at + SYMBOLS / 2)
            .ok_or(Corrupt("the data ends inside a table of code lengths"))?;
        let decoder = Decoder::new(table)?;
        at += SYMBOLS / 2;
        let end = (out.len() + BLOCK).min(size);
        let mut bits = Bits::new(data, at);
        while out.len() < end {
            let symbol = decoder.next(&mut bits)?;
            // The reader holds four bytes ahead of what it has used, so
            // further past the end than that means codes that are not there.
            if bits.at > data.len() + 4 {
                return Err(Corrupt("the data ends before the output is complete"));
            }
            if symbol < 256 {
                out.push(symbol as u8);
                continue;
            }
            let symbol = symbol - 256;
            let offset_bits = u32::from(symbol >> 4);
            let mut length = usize::from(symbol & 15);
            if length == 15 {
                length = usize::from(bits.byte()?);
                if length == 255 {
                    length = usize::from(bits.word()?);
                    if length == 0 {
                        length = bits.long()? as usize;
                    }
                    if length < 15 {
                        return Err(Corrupt("a long length is shorter than a short one"));
                    }
                    length -= 15;
                }
                length += 15;
            }
            length += 3;
            let offset = (1usize << offset_bits) + bits.take(offset_bits) as usize;
            if offset > out.len() {
                return Err(Corrupt("a repeat starts before the output does"));
            }
            // A repeat can run into the next block, but not past the end.
            let length = length.min(size - out.len());
            let from = out.len() - offset;
            // The repeat may overlap what it is writing, so byte by byte.
            for index in 0..length {
                out.push(out[from + index]);
            }
        }
        at = bits.at;
    }
    Ok(out)
}

/// For each 15 bits that can come next, the symbol they start with.
struct Decoder {
    symbols: Vec<u16>,
    lengths: [u8; SYMBOLS],
}

impl Decoder {
    fn new(table: &[u8]) -> Result<Decoder, Corrupt> {
        let mut lengths = [0u8; SYMBOLS];
        for (index, byte) in table.iter().enumerate() {
            lengths[index * 2] = byte & 15;
            lengths[index * 2 + 1] = byte >> 4;
        }
        // Codes are given out in order of length, then of symbol.
        let mut symbols = vec![u16::MAX; 1 << LONGEST];
        let mut next = 0usize;
        for length in 1..=LONGEST as u8 {
            let span = 1usize << (LONGEST - u32::from(length));
            for (symbol, _) in lengths.iter().enumerate().filter(|(_, l)| **l == length) {
                let slots = symbols
                    .get_mut(next..next + span)
                    .ok_or(Corrupt("the code lengths describe more codes than exist"))?;
                slots.fill(symbol as u16);
                next += span;
            }
        }
        Ok(Decoder { symbols, lengths })
    }

    fn next(&self, bits: &mut Bits<'_>) -> Result<u16, Corrupt> {
        let symbol = self.symbols[bits.peek(LONGEST) as usize];
        if symbol == u16::MAX {
            return Err(Corrupt("bits that are no symbol's code"));
        }
        bits.take(u32::from(self.lengths[usize::from(symbol)]));
        Ok(symbol)
    }
}

/// The reader's place in the data: 32 bits in hand, and where the next
/// word or byte comes from.
struct Bits<'a> {
    data: &'a [u8],
    at: usize,
    next: u32,
    /// How many of the low 16 bits in hand are real; below zero, a word is
    /// owed.
    extra: i32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8], at: usize) -> Bits<'a> {
        let mut bits = Bits {
            data,
            at,
            next: 0,
            extra: 16,
        };
        bits.next = (bits.padded_word() << 16) | bits.padded_word();
        bits
    }

    /// The next word of codes. Past the end of the data it is zeros: the
    /// last codes need not fill a word.
    fn padded_word(&mut self) -> u32 {
        let byte = |at: usize| u32::from(self.data.get(at).copied().unwrap_or(0));
        let word = byte(self.at) | byte(self.at + 1) << 8;
        self.at += 2;
        word
    }

    fn peek(&self, count: u32) -> u32 {
        if count == 0 {
            0
        } else {
            self.next >> (32 - count)
        }
    }

    fn take(&mut self, count: u32) -> u32 {
        let value = self.peek(count);
        // A shift by the whole width is not a shift Rust allows.
        self.next = self.next.checked_shl(count).unwrap_or(0);
        self.extra -= count as i32;
        if self.extra < 0 {
            self.next |= self.padded_word() << (-self.extra) as u32;
            self.extra += 16;
        }
        value
    }

    fn byte(&mut self) -> Result<u8, Corrupt> {
        let byte = self.data.get(self.at).copied();
        self.at += 1;
        byte.ok_or(Corrupt("the data ends inside a length"))
    }

    fn word(&mut self) -> Result<u16, Corrupt> {
        Ok(u16::from(self.byte()?) | u16::from(self.byte()?) << 8)
    }

    fn long(&mut self) -> Result<u32, Corrupt> {
        Ok(u32::from(self.word()?) | u32::from(self.word()?) << 16)
    }
}

/// Writes the format, for tests here and of what reads compressed files.
/// Every symbol gets a nine-bit code, so nothing is made smaller: it is
/// the layout that is exercised, not the saving.
#[cfg(test)]
pub mod build {
    pub enum Piece<'a> {
        Bytes(&'a [u8]),
        /// Repeat `length` bytes starting `offset` back.
        Repeat {
            offset: usize,
            length: usize,
        },
    }

    enum Slot {
        Word(usize),
        Byte(u8),
    }

    /// One block: the table, then the pieces. `pieces` must describe no
    /// more than 65,536 bytes.
    pub fn block(pieces: &[Piece]) -> Vec<u8> {
        let mut codes: Vec<bool> = Vec::new();
        // The reader holds two words before it reads anything.
        let mut slots = vec![Slot::Word(0), Slot::Word(1)];
        let mut words = 2;
        let mut put = |codes: &mut Vec<bool>, slots: &mut Vec<Slot>, value: usize, count: u32| {
            for bit in (0..count).rev() {
                codes.push(value >> bit & 1 == 1);
            }
            // It reads another whenever it has used more than it held.
            while codes.len() > (words - 1) * 16 {
                slots.push(Slot::Word(words));
                words += 1;
            }
        };
        for piece in pieces {
            match piece {
                Piece::Bytes(bytes) => {
                    for byte in *bytes {
                        put(&mut codes, &mut slots, usize::from(*byte), 9);
                    }
                }
                Piece::Repeat { offset, length } => {
                    let offset_bits = usize::BITS - 1 - offset.leading_zeros();
                    let short = (length - 3).min(15);
                    put(
                        &mut codes,
                        &mut slots,
                        256 + (offset_bits as usize * 16 + short),
                        9,
                    );
                    if short == 15 {
                        let rest = length - 3 - 15;
                        if rest < 255 {
                            slots.push(Slot::Byte(rest as u8));
                        } else {
                            slots.push(Slot::Byte(255));
                            let whole = (length - 3) as u16;
                            slots.push(Slot::Byte(whole as u8));
                            slots.push(Slot::Byte((whole >> 8) as u8));
                        }
                    }
                    put(
                        &mut codes,
                        &mut slots,
                        offset - (1 << offset_bits),
                        offset_bits,
                    );
                }
            }
        }
        // Nine bits for each of 512 symbols: every length is 9.
        let mut out = vec![0x99u8; 256];
        for slot in slots {
            match slot {
                Slot::Byte(byte) => out.push(byte),
                Slot::Word(index) => {
                    let mut word = 0u16;
                    for bit in 0..16 {
                        if codes.get(index * 16 + bit).copied().unwrap_or(false) {
                            word |= 1 << (15 - bit);
                        }
                    }
                    out.extend_from_slice(&word.to_le_bytes());
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::{block, Piece};
    use super::*;

    #[test]
    fn bytes_and_repeats_of_every_length_come_back() {
        let data = block(&[
            Piece::Bytes(b"abcdefgh"),
            // Overlapping what it writes: "h" eleven times.
            Piece::Repeat {
                offset: 1,
                length: 11,
            },
            Piece::Bytes(b"-"),
            // Long enough to need a length byte.
            Piece::Repeat {
                offset: 20,
                length: 40,
            },
            // And long enough to need a length word.
            Piece::Repeat {
                offset: 3,
                length: 1000,
            },
            Piece::Bytes(b"."),
        ]);
        let mut expected = b"abcdefgh".to_vec();
        for (offset, length) in [(1, 11), (0, 0), (20, 40), (3, 1000)] {
            if length == 0 {
                expected.push(b'-');
                continue;
            }
            for _ in 0..length {
                expected.push(expected[expected.len() - offset]);
            }
        }
        expected.push(b'.');
        assert_eq!(decompress(&data, expected.len()).unwrap(), expected);
    }

    #[test]
    fn a_second_block_starts_with_its_own_table() {
        let first = vec![7u8; BLOCK];
        let mut data = block(&[
            Piece::Bytes(&first[..1]),
            Piece::Repeat {
                offset: 1,
                length: BLOCK - 1,
            },
        ]);
        data.extend(block(&[
            Piece::Bytes(b"xy"),
            // Reaching back into the block before.
            Piece::Repeat {
                offset: 3,
                length: 4,
            },
        ]));
        let out = decompress(&data, BLOCK + 6).unwrap();
        assert_eq!(&out[..BLOCK], &first[..]);
        assert_eq!(&out[BLOCK..], &[b'x', b'y', 7, b'x', b'y', 7]);
    }

    #[test]
    fn damage_is_an_error_and_never_a_panic() {
        let good = block(&[
            Piece::Bytes(b"abc"),
            Piece::Repeat {
                offset: 2,
                length: 30,
            },
        ]);
        assert!(decompress(&good[..100], 33).is_err(), "half a table");
        // A repeat from before the start.
        let early = block(&[Piece::Repeat {
            offset: 4,
            length: 5,
        }]);
        assert!(decompress(&early, 5).is_err());
        // More codes than there can be.
        let mut crowded = good.clone();
        crowded[..256].fill(0x11);
        assert!(decompress(&crowded, 33).is_err());
        // Cut anywhere, or with any byte changed, it answers one way or
        // the other.
        for cut in 0..good.len() {
            let _ = decompress(&good[..cut], 33);
            let mut changed = good.clone();
            changed[cut] ^= 0x5a;
            let _ = decompress(&changed, 33);
        }
        assert_eq!(decompress(&[], 0).unwrap(), Vec::<u8>::new());
    }
}
