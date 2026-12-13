//! LZBITMAP, by the system's own decoder.
//!
//! Current versions of macOS compress the unified log with LZBITMAP, a
//! method of Apple's that has no published description. macOS ships a
//! decoder for it in `libcompression`, which is asked here. On any
//! other system there is none to ask, and `decode` says so by giving
//! nothing: what is compressed this way can then only be read on a Mac.

/// What was compressed, or `None` where it could not be decoded: the
/// data is damaged, is longer than `most` once decoded, or this is not
/// a Mac.
pub fn decode(compressed: &[u8], most: usize) -> Option<Vec<u8>> {
    imp::decode(compressed, most)
}

/// True where `decode` can work at all.
pub fn available() -> bool {
    cfg!(target_os = "macos")
}

#[cfg(target_os = "macos")]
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
        #[cfg(test)]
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

    #[cfg(test)]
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

#[cfg(not(target_os = "macos"))]
mod imp {
    pub(super) fn decode(_compressed: &[u8], _most: usize) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "macos")]
    fn what_the_system_compresses_it_gives_back() {
        let plain: Vec<u8> = (0..20_000u32)
            .flat_map(|n| (n % 97).to_le_bytes())
            .collect();
        let packed = imp::encode(&plain);
        assert!(packed.starts_with(b"ZBM"));
        assert!(packed.len() < plain.len());
        assert_eq!(decode(&packed, plain.len()).as_deref(), Some(&plain[..]));
        // What would not fit is refused, and so is what is damaged.
        assert_eq!(decode(&packed, plain.len() - 1), None);
        assert_eq!(decode(&packed[..packed.len() / 2], plain.len()), None);
        assert_eq!(decode(b"", 16), None);
        assert!(available());
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn there_is_no_decoder_but_on_a_mac() {
        assert_eq!(decode(b"ZBM\x0c\x00\x00", 16), None);
        assert!(!available());
    }
}
