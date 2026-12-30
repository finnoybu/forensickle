//! LZBITMAP, the compression of the unified log on current macOS.
//!
//! Current versions of macOS compress the unified log with LZBITMAP, a
//! method of Apple's that has no published description. Ernesto
//! Fernandez worked one kind of it out by testing the system's own
//! decoder and published it as libzbitmap (Corellium, MIT). The decoder
//! here is written from that account, and from what the unified log's
//! own kind showed when set beside what the system's decoder made of
//! it. It needs nothing of the system, so what is compressed this way
//! is read on any machine; on a Mac the tests hold it to the system's
//! decoder.
//!
//! What is compressed begins with `ZBM` and a byte that says which
//! kind it is, 9 or 12, and is a run of chunks, the last of which
//! holds nothing. A chunk begins with its length and the length of
//! what it holds, each of three bytes, lowest first, and holds at most
//! 32,768 bytes. Where the two lengths differ by the six bytes of that
//! header, the chunk holds its bytes as they are. Otherwise three
//! places follow, each of three bytes and counted from the start of
//! the chunk, and then the bytes that are new.
//!
//! What a chunk holds is made eight bytes at a time. For each eight a
//! bitmap says which are new, taken in turn from the new bytes, and
//! which are copies of the byte a set distance back, the period, which
//! begins at eight. The third place is a run of half bytes, the low
//! half first, each choosing the bitmap for the next eight: 0, 1 and 2
//! take the next bitmap from the second place and read that many bytes
//! of a new period first; 3 and above are one of the bitmaps kept in
//! the chunk's last 17 bytes, ten bits each (the bitmap, then how many
//! bytes of a new period to read first). A new period is read from the
//! first place, lowest byte first.
//!
//! The two kinds differ in the half byte 15. In kind 12, the unified
//! log's, it is a thirteenth kept bitmap, and every eight bytes have a
//! half byte of their own. In kind 9, which files compressed on disk
//! use, there are twelve kept bitmaps and 15 says a choice is made
//! again. After a choice it means four times and as many more as the
//! half bytes that follow add up to, which go on while they are 15; in
//! the place of a choice it means the choice before, three times and
//! as many more. The last eight bytes or fewer of a chunk never take a
//! count.
//!
//! Two more things are so of what the system writes, and its own
//! decoder refuses what is otherwise: the half bytes of a chunk end on
//! a fourth byte, with half bytes that choose nothing after the last
//! that does, and a chunk is never longer than its bytes kept as they
//! are would be. The decoder here does not ask either of what it
//! reads. In the unified log a chunk holds at most 16,384 bytes, and a
//! set of chunks 65,536.

/// What was compressed, or `None` where it could not be decoded: the
/// data is damaged, is longer than `most` once decoded, or is of a
/// kind that is not known.
pub fn decode(compressed: &[u8], most: usize) -> Option<Vec<u8>> {
    own::decode(compressed, most)
}

mod own {
    /// The most a chunk holds once decoded.
    const LARGEST_CHUNK: usize = 0x8000;
    /// The bytes the bitmaps kept in a chunk take, at its end.
    const KEPT_BYTES: usize = 17;

    fn u24(data: &[u8], at: usize) -> Option<usize> {
        let bytes = data.get(at..at + 3)?;
        Some(usize::from(bytes[0]) | usize::from(bytes[1]) << 8 | usize::from(bytes[2]) << 16)
    }

    /// The half bytes of a chunk's third place, read one at a time.
    struct Halves<'a> {
        chunk: &'a [u8],
        at: usize,
        high: bool,
    }

    impl Halves<'_> {
        fn next(&mut self) -> Option<u8> {
            let byte = *self.chunk.get(self.at)?;
            if self.high {
                self.high = false;
                self.at += 1;
                Some(byte >> 4)
            } else {
                self.high = true;
                Some(byte & 15)
            }
        }

        fn back(&mut self) {
            if self.high {
                self.high = false;
            } else {
                self.high = true;
                self.at -= 1;
            }
        }
    }

    /// Decodes one chunk onto the end of `out`.
    fn chunk(chunk: &[u8], holds: usize, counted: bool, out: &mut Vec<u8>) -> Option<()> {
        let end = out.len() + holds;
        if chunk.len() == holds + 6 {
            out.extend_from_slice(&chunk[6..]);
            return Some(());
        }
        let (mut periods, mut bitmaps) = (u24(chunk, 6)?, u24(chunk, 9)?);
        let mut choices = Halves {
            chunk,
            at: u24(chunk, 12)?,
            high: false,
        };
        if periods >= chunk.len() || bitmaps >= chunk.len() || choices.at >= chunk.len() {
            return None;
        }
        // The bitmaps kept at the end, ten bits each.
        let kept_at = chunk.len().checked_sub(KEPT_BYTES)?;
        let bit = |number: usize| chunk[kept_at + number / 8] >> (number % 8) & 1;
        let mut kept = [(0u8, 0usize); 13];
        for (index, slot) in kept.iter_mut().enumerate() {
            let bits = (0..10).fold(0u16, |sum, place| {
                sum | u16::from(bit(index * 10 + place)) << place
            });
            *slot = ((bits & 0xff) as u8, usize::from(bits >> 8));
            if slot.1 > 2 && (index < 12 || !counted) {
                return None;
            }
        }
        let mut new = 15usize;
        let mut period = 8usize;
        let mut last = None;
        while out.len() < end {
            let mut choice = choices.next()?;
            // How many times the choice is made.
            let mut times = 1usize;
            if !counted {
                // Every eight bytes have a choice of their own.
            } else if choice == 15 {
                // The choice before, made again: three times and as
                // many more as the half bytes that follow add up to.
                choice = last?;
                times = 3;
                loop {
                    let half = choices.next()?;
                    times += usize::from(half);
                    if half != 15 {
                        break;
                    }
                }
            } else if end - out.len() > 8 {
                let mut half = choices.next()?;
                if half == 15 {
                    times = 4;
                    while half == 15 {
                        half = choices.next()?;
                        times += usize::from(half);
                    }
                } else {
                    choices.back();
                }
            }
            last = Some(choice);
            for _ in 0..times {
                let (bitmap, read) = match choice {
                    3.. => kept[usize::from(choice) - 3],
                    _ => {
                        let bitmap = *chunk.get(bitmaps)?;
                        bitmaps += 1;
                        (bitmap, usize::from(choice))
                    }
                };
                if read > 0 {
                    period = 0;
                    for place in 0..read {
                        period |= usize::from(*chunk.get(periods)?) << (8 * place);
                        periods += 1;
                    }
                }
                if period == 0 {
                    return None;
                }
                for place in 0..8 {
                    if out.len() == end {
                        break;
                    }
                    let byte = if bitmap >> place & 1 == 1 {
                        new += 1;
                        *chunk.get(new - 1)?
                    } else {
                        *out.get(out.len().checked_sub(period)?)?
                    };
                    out.push(byte);
                }
            }
        }
        Some(())
    }

    pub(super) fn decode(compressed: &[u8], most: usize) -> Option<Vec<u8>> {
        if !compressed.starts_with(b"ZBM") {
            return None;
        }
        // The byte after the name says which of the two kinds this is.
        let counted = match compressed.get(3)? {
            9 => true,
            12 => false,
            _ => return None,
        };
        let mut out = Vec::new();
        let mut at = 4usize;
        loop {
            let length = u24(compressed, at)?;
            let holds = u24(compressed, at + 3)?;
            let one = compressed.get(at..at.checked_add(length)?)?;
            if length < 6 || holds > LARGEST_CHUNK || out.len() + holds > most {
                return None;
            }
            // The last chunk holds nothing.
            if holds == 0 {
                return Some(out);
            }
            chunk(one, holds, counted, &mut out)?;
            at += length;
        }
    }
}

/// The system's own decoder, which the tests hold this one to.
#[cfg(all(test, target_os = "macos"))]
mod imp {
    use std::ffi::c_void;

    /// `COMPRESSION_LZBITMAP` in `compression.h`.
    const LZBITMAP: i32 = 0x702;

    #[link(name = "compression")]
    extern "C" {
        fn compression_decode_buffer(
            dst: *mut u8,
            dst_size: usize,
            src: *const u8,
            src_size: usize,
            scratch: *mut c_void,
            algorithm: i32,
        ) -> usize;
        pub(super) fn compression_encode_buffer(
            dst: *mut u8,
            dst_size: usize,
            src: *const u8,
            src_size: usize,
            scratch: *mut c_void,
            algorithm: i32,
        ) -> usize;
    }

    pub(super) fn decode(compressed: &[u8], most: usize) -> Option<Vec<u8>> {
        if compressed.is_empty() || most == 0 {
            return None;
        }
        // One byte more than is allowed is asked for, so that what
        // would not fit is told from what fits exactly.
        let mut out = vec![0u8; most.checked_add(1)?];
        // SAFETY: both buffers are live for the call and their true
        // lengths are given; the decoder writes no more than `dst_size`
        // bytes and returns how many it wrote. A null scratch buffer
        // has it allocate its own.
        let written = unsafe {
            compression_decode_buffer(
                out.as_mut_ptr(),
                out.len(),
                compressed.as_ptr(),
                compressed.len(),
                std::ptr::null_mut(),
                LZBITMAP,
            )
        };
        if written == 0 || written > most {
            return None;
        }
        out.truncate(written);
        Some(out)
    }

    pub(super) fn encode(plain: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; plain.len() * 2 + 4096];
        // SAFETY: as for `decode`.
        let written = unsafe {
            compression_encode_buffer(
                out.as_mut_ptr(),
                out.len(),
                plain.as_ptr(),
                plain.len(),
                std::ptr::null_mut(),
                LZBITMAP,
            )
        };
        out.truncate(written);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chunk that holds its bytes as they are.
    fn plain_chunk(bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        out.extend_from_slice(&(bytes.len() as u32 + 6).to_le_bytes()[..3]);
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes()[..3]);
        out.extend_from_slice(bytes);
        out
    }

    const END: [u8; 6] = [6, 0, 0, 0, 0, 0];

    #[test]
    fn a_chunk_is_made_from_new_bytes_and_copies() {
        // 20 bytes: "abcdefgh", the same eight again by a copy from
        // eight back, then "abcd" by a copy from sixteen back.
        let new = b"abcdefgh";
        let mut made = vec![];
        let places = 15 + new.len();
        // The first place: a period of 16, for the last four bytes.
        let periods = [16u8];
        // The second place: the bitmaps chosen by 0 and 1.
        let bitmaps = [0xffu8, 0x00, 0x00];
        // The third: choose 0 (all new), 0 (all copied), 1 (a new
        // period of one byte, all copied).
        let choices = [0x00u8, 0x01];
        let length = places + periods.len() + bitmaps.len() + choices.len() + 17;
        made.extend_from_slice(&(length as u32).to_le_bytes()[..3]);
        made.extend_from_slice(&20u32.to_le_bytes()[..3]);
        for place in [places, places + 1, places + 4] {
            made.extend_from_slice(&(place as u32).to_le_bytes()[..3]);
        }
        made.extend_from_slice(new);
        made.extend_from_slice(&periods);
        made.extend_from_slice(&bitmaps);
        made.extend_from_slice(&choices);
        made.extend_from_slice(&[0; 17]);
        let mut packed = b"ZBM\x09".to_vec();
        packed.extend_from_slice(&made);
        packed.extend_from_slice(&plain_chunk(b" and as it is"));
        packed.extend_from_slice(&END);
        let plain = b"abcdefghabcdefghabcd and as it is";
        assert_eq!(own::decode(&packed, 64).as_deref(), Some(&plain[..]));
        // What would not fit is refused, and so is what is cut short.
        assert_eq!(own::decode(&packed, plain.len() - 1), None);
        assert_eq!(own::decode(&packed[..packed.len() - 7], 64), None);
        assert_eq!(own::decode(b"", 16), None);
        assert_eq!(own::decode(b"ZIP\x09\x06\0\0\0\0\0", 16), None);
    }

    #[test]
    fn a_choice_made_many_times_and_a_kept_bitmap_are_read() {
        // 48 bytes: eight new, then the same five times over, by the
        // kept bitmap 3 (all copied) chosen 4 + 1 times.
        let new = b"12345678";
        let places = 15 + new.len();
        // The half bytes, low half first: 0 (new, by the bitmap in the
        // second place), then 3, and 15 and 1 for five times.
        let choices = [0x30u8, 0x1f];
        let length = places + 1 + choices.len() + 17;
        let mut packed = b"ZBM\x09".to_vec();
        packed.extend_from_slice(&(length as u32).to_le_bytes()[..3]);
        packed.extend_from_slice(&48u32.to_le_bytes()[..3]);
        for place in [places, places, places + 1] {
            packed.extend_from_slice(&(place as u32).to_le_bytes()[..3]);
        }
        packed.extend_from_slice(new);
        packed.push(0xff);
        packed.extend_from_slice(&choices);
        packed.extend_from_slice(&[0; 17]);
        packed.extend_from_slice(&END);
        assert_eq!(
            own::decode(&packed, 64).as_deref(),
            Some(&b"12345678".repeat(6)[..])
        );
    }

    #[test]
    fn the_unified_logs_kind_has_a_choice_for_every_eight_bytes() {
        // 40 bytes: eight new by the thirteenth kept bitmap, which the
        // half byte 15 chooses, then four copies of them by the first.
        let new = b"12345678";
        let places = 15 + new.len();
        let choices = [0x3fu8, 0x33, 0x03];
        let mut kept = [0u8; 17];
        kept[15] = 0xff;
        let length = places + choices.len() + kept.len();
        let mut packed = b"ZBM\x0c".to_vec();
        packed.extend_from_slice(&(length as u32).to_le_bytes()[..3]);
        packed.extend_from_slice(&40u32.to_le_bytes()[..3]);
        for _ in 0..3 {
            packed.extend_from_slice(&(places as u32).to_le_bytes()[..3]);
        }
        packed.extend_from_slice(new);
        packed.extend_from_slice(&choices);
        packed.extend_from_slice(&kept);
        packed.extend_from_slice(&END);
        assert_eq!(
            decode(&packed, 64).as_deref(),
            Some(&b"12345678".repeat(5)[..])
        );
        // A kind that is not known is refused.
        packed[3] = 10;
        assert_eq!(decode(&packed, 64), None);
    }

    /// Packs `plain` as the unified log's kind, 12, for the tests: the
    /// system's own encoder writes only kind 9, and what the logging
    /// service writes holds whatever the machine logged. Each chunk holds
    /// at most 16,384 bytes. Eight bytes at a time, a byte the period
    /// gives is copied and any other is new; where the eight are found
    /// whole further back, a new period is read first. It is made the
    /// way the system's decoder will have it, which is stricter than the
    /// decoder here: on a Mac the tests give what this makes to both.
    fn pack_twelve(plain: &[u8]) -> Vec<u8> {
        // The thirteen bitmaps kept in every chunk made here: the half
        // byte 3 chooses "all copied", 4 "all new", and 15, which is a
        // bitmap in this kind and not a count, "the first four new".
        let mut kept = [0u8; 17];
        let mut keep = |index: usize, bitmap: u8| {
            for place in 0..8 {
                if bitmap >> place & 1 == 1 {
                    let bit = index * 10 + place;
                    kept[bit / 8] |= 1 << (bit % 8);
                }
            }
        };
        keep(1, 0xff);
        keep(12, 0x0f);
        let mut packed = b"ZBM\x0c".to_vec();
        for piece in plain.chunks(0x4000) {
            let (mut new, mut periods, mut bitmaps, mut halves) = (vec![], vec![], vec![], vec![]);
            let mut period = 8usize;
            for (group, eight) in piece.chunks(8).enumerate() {
                let at = group * 8;
                // Where these eight bytes were last seen whole, if they were.
                let seen = (eight.len() == 8)
                    .then(|| {
                        (1..=at.min(0xffff)).find(|back| piece[at - back..at - back + 8] == *eight)
                    })
                    .flatten();
                let mut read = 0u8;
                if let Some(back) = seen.filter(|back| *back != period) {
                    period = back;
                    read = if back < 256 { 1 } else { 2 };
                    periods.extend_from_slice(&(back as u16).to_le_bytes()[..usize::from(read)]);
                }
                let mut bitmap = 0u8;
                for (place, byte) in eight.iter().enumerate() {
                    let copied = at + place >= period && piece[at + place - period] == *byte;
                    if !copied {
                        bitmap |= 1 << place;
                        new.push(*byte);
                    }
                }
                match (read, bitmap) {
                    (0, 0x00) => halves.push(3),
                    (0, 0xff) => halves.push(4),
                    (0, 0x0f) => halves.push(15),
                    _ => {
                        halves.push(read);
                        bitmaps.push(bitmap);
                    }
                }
            }
            // The system's encoder ends the half bytes on a fourth byte,
            // and its decoder reads them four bytes at a time.
            while halves.len() % 8 != 0 {
                halves.push(0);
            }
            let first = 15 + new.len();
            let second = first + periods.len();
            let third = second + bitmaps.len();
            let length = third + halves.len() / 2 + kept.len();
            // What would be no shorter packed is kept as it is, as the
            // system's encoder keeps it: its decoder takes a chunk six
            // bytes longer than what it holds for one kept so, and
            // refuses a longer one.
            if length >= piece.len() + 6 {
                packed.extend_from_slice(&plain_chunk(piece));
                continue;
            }
            packed.extend_from_slice(&(length as u32).to_le_bytes()[..3]);
            packed.extend_from_slice(&(piece.len() as u32).to_le_bytes()[..3]);
            for place in [first, second, third] {
                packed.extend_from_slice(&(place as u32).to_le_bytes()[..3]);
            }
            packed.extend_from_slice(&new);
            packed.extend_from_slice(&periods);
            packed.extend_from_slice(&bitmaps);
            packed.extend(halves.chunks(2).map(|pair| pair[0] | pair[1] << 4));
            packed.extend_from_slice(&kept);
        }
        packed.extend_from_slice(&END);
        packed
    }

    /// Made-up text of the kind a log holds, and bytes that are not text.
    fn made_up(lines: usize) -> Vec<u8> {
        let programs = ["notesd", "labsync", "example-helper", "kernel"];
        let said = [
            "opened /Users/ada/Documents/notes.txt",
            "connection to 192.0.2.10:443 closed",
            "session 7 began for ada",
            "wrote 4096 bytes",
        ];
        let mut out = vec![];
        for line in 0..lines {
            let program = programs[line % programs.len()];
            let message = said[(line / 3) % said.len()];
            out.extend_from_slice(
                format!(
                    "2024-03-01 09:{:02}:{:02} {program}[{}]: {message}\n",
                    line / 60 % 60,
                    line % 60,
                    400 + line % 9
                )
                .as_bytes(),
            );
            out.extend_from_slice(&(line as u32).wrapping_mul(2_654_435_761).to_le_bytes());
        }
        out
    }

    #[test]
    fn the_unified_logs_kind_is_decoded_from_what_a_log_would_hold() {
        // Shorter than a group of eight, an odd end, one chunk filled
        // exactly, and several chunks.
        for lines in [0usize, 1, 2, 9, 40, 300, 1500] {
            for cut in [0usize, 1, 5] {
                let whole = made_up(lines);
                let plain = &whole[..whole.len().saturating_sub(cut)];
                let packed = pack_twelve(plain);
                assert_eq!(&packed[..4], b"ZBM\x0c");
                assert_eq!(
                    decode(&packed, plain.len()).as_deref(),
                    Some(plain),
                    "{lines} lines less {cut}"
                );
                if !plain.is_empty() {
                    assert_eq!(decode(&packed, plain.len() - 1), None);
                    assert_eq!(decode(&packed[..packed.len() - 8], plain.len()), None);
                }
                // On a Mac the system's decoder is asked too: what the
                // tests pack is this kind as Apple reads it, not only
                // as this decoder does.
                #[cfg(target_os = "macos")]
                if !plain.is_empty() {
                    assert_eq!(
                        imp::decode(&packed, plain.len()).as_deref(),
                        Some(plain),
                        "the system, {lines} lines less {cut}"
                    );
                }
            }
        }
        let filled = vec![b'a'; 0x4000];
        assert_eq!(decode(&pack_twelve(&filled), 0x4000), Some(filled.clone()));
        // Text packs smaller, and by the copies: the encoder is not
        // just storing its bytes.
        let text = made_up(1500);
        assert!(pack_twelve(&text).len() < text.len() / 2);
    }

    /// One packed block kept as bytes, so that a change that breaks the
    /// encoder above and the decoder alike is still seen. The system's
    /// decoder gave the same text from these bytes when they were made.
    #[test]
    fn a_block_kept_as_bytes_still_decodes() {
        let plain = made_up(3);
        let packed = pack_twelve(&plain);
        assert_eq!(
            hex(&packed),
            KEPT_BLOCK,
            "the encoder no longer makes the kept block"
        );
        assert_eq!(decode(&unhex(KEPT_BLOCK), plain.len()), Some(plain.clone()));
        #[cfg(target_os = "macos")]
        assert_eq!(imp::decode(&unhex(KEPT_BLOCK), plain.len()), Some(plain));
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|at| u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).unwrap())
            .collect()
    }

    const KEPT_BLOCK: &str = concat!(
        "5a424d0cbb0000ea00008b00008e00009a0000323032342d30332d3031203039",
        "3a30303a3030206e6f746573645b3430305d3a206f70656e6564202f55737273",
        "2f6164612f446f63756d656e74732f6e6f74732e7478740a0000000032303234",
        "2d316c616273796e635b34315d3a206f7065b179379e326578616d706c652d68",
        "656c7065725b3430325d3a62f36e3c4b4c53f7fe00a0fe0078fa7f00c0034444",
        "044440010431333003043133000000fc030000000000000000000000000f0006",
        "0000000000",
    );

    #[test]
    #[cfg(target_os = "macos")]
    fn what_the_system_compresses_this_decoder_gives_back() {
        let mut seed = 7u32;
        let mut random = move || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        };
        let mut samples: Vec<Vec<u8>> = vec![
            (0..20_000u32)
                .flat_map(|n| (n % 97).to_le_bytes())
                .collect(),
            b"one two three, one two three, four. ".repeat(3000),
            vec![0u8; 100_000],
            (0..70_000).map(|_| random()).collect(),
            b"short".to_vec(),
            (0..40_000u32)
                .map(|n| {
                    if n % 13 == 0 {
                        random()
                    } else {
                        (n % 251) as u8
                    }
                })
                .collect(),
        ];
        for length in [
            1usize, 7, 8, 9, 15, 16, 17, 0x7fff, 0x8000, 0x8001, 0x8008, 0x10000,
        ] {
            samples.push(
                (0..length)
                    .map(|n| if n % 5 == 0 { random() } else { (n % 7) as u8 })
                    .collect(),
            );
        }
        for plain in samples {
            let packed = imp::encode(&plain);
            assert!(packed.starts_with(b"ZBM"));
            assert_eq!(
                own::decode(&packed, plain.len()),
                Some(plain.clone()),
                "{} bytes",
                plain.len()
            );
            assert_eq!(imp::decode(&packed, plain.len()), Some(plain.clone()));
            assert_eq!(own::decode(&packed, plain.len() - 1), None);
            assert_eq!(decode(&packed[..packed.len() / 2], plain.len()), None);
        }
    }
    /// Decodes every compressed set of the log files under the folder
    /// `FS_ZBM` names with this decoder and with the system's, and
    /// prints how many came out the same.
    #[test]
    #[ignore]
    #[cfg(target_os = "macos")]
    fn real() {
        let Ok(folder) = std::env::var("FS_ZBM") else {
            return;
        };
        let mut folders = vec![std::path::PathBuf::from(folder)];
        let (mut files, mut sets, mut same, mut bytes, mut kinds) =
            (0u64, 0u64, 0u64, 0u64, [0u64; 256]);
        while let Some(folder) = folders.pop() {
            for found in std::fs::read_dir(folder).unwrap().flatten() {
                let path = found.path();
                if path.is_dir() {
                    folders.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("tracev3") {
                    continue;
                }
                files += 1;
                let data = std::fs::read(&path).unwrap();
                let mut at = 0usize;
                while at + 16 <= data.len() {
                    let tag = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                    let length =
                        u64::from_le_bytes(data[at + 8..at + 16].try_into().unwrap()) as usize;
                    let Some(body) = data.get(at + 16..at + 16 + length) else {
                        break;
                    };
                    if tag == 0x600d && body.starts_with(b"ZBM") {
                        sets += 1;
                        kinds[usize::from(body[3])] += 1;
                        let most = 64 * 1024 * 1024;
                        let (mine, theirs) = (own::decode(body, most), imp::decode(body, most));
                        bytes += theirs.as_ref().map_or(0, |out| out.len() as u64);
                        same += u64::from(mine.is_some() && mine == theirs);
                    }
                    at = (at + 16 + length + 7) & !7;
                }
            }
        }
        let kinds: Vec<_> = kinds.iter().enumerate().filter(|(_, n)| **n > 0).collect();
        println!("files {files} sets {sets} same {same} bytes {bytes} fourth byte {kinds:?}");
        assert_eq!(sets, same);
    }
}
