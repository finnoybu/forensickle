//! Who is connected to this machine's shares, and what they have open,
//! as the Server service reports it.
//!
//! `NetSessionEnum` at level 502 and `NetFileEnum` at level 3: the same
//! calls `net session` and `net file` make. Both need an administrator.

use std::ptr::{null, null_mut};

use windows_sys::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
use windows_sys::Win32::Storage::FileSystem::{
    NetFileEnum, NetSessionEnum, FILE_INFO_3, SESSION_INFO_502,
};

use crate::net_sessions::{OpenFile, Session};
use crate::win::wide_ptr_to_string;

const ERROR_MORE_DATA: u32 = 234;
/// "As much as there is": Windows chooses the size of each answer.
const ANY_LENGTH: u32 = u32::MAX;

pub fn sessions() -> std::io::Result<Vec<Session>> {
    let mut out = Vec::new();
    let mut resume = 0u32;
    loop {
        let mut buffer: *mut u8 = null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        // SAFETY: every pointer is to a live local; on success or "more
        // data" `buffer` is an array of `read` records Windows allocated,
        // freed below.
        let status = unsafe {
            NetSessionEnum(
                null(),
                null(),
                null(),
                502,
                &mut buffer,
                ANY_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if status != 0 && status != ERROR_MORE_DATA {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        if !buffer.is_null() {
            // SAFETY: as above; the strings each record points at lie in
            // the same allocation and are NUL-terminated.
            unsafe {
                let rows =
                    std::slice::from_raw_parts(buffer.cast::<SESSION_INFO_502>(), read as usize);
                for row in rows {
                    out.push(Session {
                        client: wide_ptr_to_string(row.sesi502_cname),
                        username: wide_ptr_to_string(row.sesi502_username),
                        opens: row.sesi502_num_opens,
                        seconds: row.sesi502_time,
                        idle_seconds: row.sesi502_idle_time,
                        flags: row.sesi502_user_flags,
                        client_type: wide_ptr_to_string(row.sesi502_cltype_name),
                        transport: wide_ptr_to_string(row.sesi502_transport),
                    });
                }
                NetApiBufferFree(buffer.cast());
            }
        }
        if status == 0 || read == 0 {
            return Ok(out);
        }
    }
}

pub fn open_files() -> std::io::Result<Vec<OpenFile>> {
    let mut out = Vec::new();
    let mut resume = 0usize;
    loop {
        let mut buffer: *mut u8 = null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        // SAFETY: as in `sessions`.
        let status = unsafe {
            NetFileEnum(
                null(),
                null(),
                null(),
                3,
                &mut buffer,
                ANY_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if status != 0 && status != ERROR_MORE_DATA {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        if !buffer.is_null() {
            // SAFETY: as in `sessions`.
            unsafe {
                let rows = std::slice::from_raw_parts(buffer.cast::<FILE_INFO_3>(), read as usize);
                for row in rows {
                    out.push(OpenFile {
                        id: row.fi3_id,
                        permissions: row.fi3_permissions,
                        locks: row.fi3_num_locks,
                        path: wide_ptr_to_string(row.fi3_pathname),
                        username: wide_ptr_to_string(row.fi3_username),
                    });
                }
                NetApiBufferFree(buffer.cast());
            }
        }
        if status == 0 || read == 0 {
            return Ok(out);
        }
    }
}
