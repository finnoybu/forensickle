//! The drivers and other modules the kernel has loaded, as the kernel
//! lists them.
//!
//! `NtQuerySystemInformation` gives the list at once: for each module
//! where it is loaded, how large it is, the order it was loaded in, and
//! the path the kernel knows it by. An administrator is given the
//! addresses; anyone else is given zeros in their place.

use std::mem::size_of;

use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;

use crate::drivers::Loaded;

const SYSTEM_MODULE_INFORMATION: i32 = 11;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

/// One row of the kernel's list.
#[repr(C)]
#[derive(Clone, Copy)]
struct Row {
    section: usize,
    mapped_base: usize,
    image_base: usize,
    image_size: u32,
    flags: u32,
    load_order: u16,
    init_order: u16,
    load_count: u16,
    name_offset: u16,
    path: [u8; 256],
}

pub fn loaded() -> std::io::Result<Vec<Loaded>> {
    let mut size = 256 * 1024usize;
    loop {
        // Whole words, so that the rows in it are aligned.
        let mut buffer = vec![0usize; size / size_of::<usize>()];
        let mut needed = 0u32;
        // SAFETY: the buffer is live and passed with its size in bytes.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_MODULE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * size_of::<usize>()) as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH && size < 64 * 1024 * 1024 {
            size = (needed as usize).max(size) * 2;
            continue;
        }
        if status < 0 {
            return Err(std::io::Error::other(format!(
                "Windows refused its list of loaded drivers (status 0x{:08X})",
                status as u32
            )));
        }
        // A count in the first word, then the rows.
        let count = (buffer[0] as u32 as usize)
            .min((buffer.len() - 1) * size_of::<usize>() / size_of::<Row>());
        // SAFETY: `count` rows lie after the leading word, inside the
        // buffer, which is aligned for them.
        let rows =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().add(1).cast::<Row>(), count) };
        return Ok(rows
            .iter()
            .map(|row| {
                let end = row
                    .path
                    .iter()
                    .position(|b| *b == 0)
                    .unwrap_or(row.path.len());
                Loaded {
                    kernel_path: String::from_utf8_lossy(&row.path[..end]).into_owned(),
                    base: row.image_base as u64,
                    size: row.image_size,
                    load_order: row.load_order,
                }
            })
            .collect());
    }
}
