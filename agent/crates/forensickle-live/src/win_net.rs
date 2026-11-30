//! Open sockets read directly from the Windows TCP and UDP tables.
//!
//! The "owner module" form of each table is used because it is the one that
//! records when the socket was bound.

use std::ffi::c_void;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_MODULE, MIB_TCP6TABLE_OWNER_MODULE,
    MIB_TCPROW_OWNER_MODULE, MIB_TCPTABLE_OWNER_MODULE, MIB_UDP6ROW_OWNER_MODULE,
    MIB_UDP6TABLE_OWNER_MODULE, MIB_UDPROW_OWNER_MODULE, MIB_UDPTABLE_OWNER_MODULE,
    TCP_TABLE_OWNER_MODULE_ALL, UDP_TABLE_OWNER_MODULE,
};

use crate::network_connections::Socket;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
/// 100-nanosecond intervals between 1601-01-01 and 1970-01-01.
const UNIX_EPOCH_AS_FILETIME: i64 = 116_444_736_000_000_000;

/// Every TCP and UDP socket, IPv4 and IPv6.
pub fn sockets() -> std::io::Result<Vec<Socket>> {
    let mut out = Vec::new();
    // SAFETY: each table is read through the row type of the class that was
    // requested, and never past the bytes the call reported writing.
    unsafe {
        let tcp4 = table(|buffer, size| {
            GetExtendedTcpTable(buffer, size, 0, AF_INET, TCP_TABLE_OWNER_MODULE_ALL, 0)
        })?;
        for row in rows::<MIB_TCPTABLE_OWNER_MODULE, MIB_TCPROW_OWNER_MODULE>(&tcp4) {
            out.push(Socket {
                protocol: "tcp",
                local_address: v4(row.dwLocalAddr),
                local_port: port(row.dwLocalPort),
                remote_address: Some(v4(row.dwRemoteAddr)),
                remote_port: Some(port(row.dwRemotePort)),
                state: Some(tcp_state(row.dwState)),
                pid: Some(row.dwOwningPid),
                created: created(row.liCreateTimestamp),
            });
        }

        let tcp6 = table(|buffer, size| {
            GetExtendedTcpTable(buffer, size, 0, AF_INET6, TCP_TABLE_OWNER_MODULE_ALL, 0)
        })?;
        for row in rows::<MIB_TCP6TABLE_OWNER_MODULE, MIB_TCP6ROW_OWNER_MODULE>(&tcp6) {
            out.push(Socket {
                protocol: "tcp6",
                local_address: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_port: port(row.dwLocalPort),
                remote_address: Some(IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr))),
                remote_port: Some(port(row.dwRemotePort)),
                state: Some(tcp_state(row.dwState)),
                pid: Some(row.dwOwningPid),
                created: created(row.liCreateTimestamp),
            });
        }

        let udp4 = table(|buffer, size| {
            GetExtendedUdpTable(buffer, size, 0, AF_INET, UDP_TABLE_OWNER_MODULE, 0)
        })?;
        for row in rows::<MIB_UDPTABLE_OWNER_MODULE, MIB_UDPROW_OWNER_MODULE>(&udp4) {
            out.push(Socket {
                protocol: "udp",
                local_address: v4(row.dwLocalAddr),
                local_port: port(row.dwLocalPort),
                remote_address: None,
                remote_port: None,
                state: None,
                pid: Some(row.dwOwningPid),
                created: created(row.liCreateTimestamp),
            });
        }

        let udp6 = table(|buffer, size| {
            GetExtendedUdpTable(buffer, size, 0, AF_INET6, UDP_TABLE_OWNER_MODULE, 0)
        })?;
        for row in rows::<MIB_UDP6TABLE_OWNER_MODULE, MIB_UDP6ROW_OWNER_MODULE>(&udp6) {
            out.push(Socket {
                protocol: "udp6",
                local_address: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_port: port(row.dwLocalPort),
                remote_address: None,
                remote_port: None,
                state: None,
                pid: Some(row.dwOwningPid),
                created: created(row.liCreateTimestamp),
            });
        }
    }
    Ok(out)
}

/// Calls a table function until the buffer is big enough. Sockets open and
/// close constantly, so the size it asks for can be stale by the next call.
///
/// The buffer is `u64`s because the rows hold 64-bit timestamps.
///
/// SAFETY: `fetch` must write no more than `*size` bytes to the buffer.
unsafe fn table(fetch: impl Fn(*mut c_void, *mut u32) -> u32) -> std::io::Result<Vec<u64>> {
    let mut size = 0u32;
    fetch(null_mut(), &mut size);
    for _ in 0..8 {
        // Room to spare for sockets opened since the size was reported.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8) + 512];
        let mut capacity = (buffer.len() * 8) as u32;
        match fetch(buffer.as_mut_ptr().cast(), &mut capacity) {
            0 => return Ok(buffer),
            ERROR_INSUFFICIENT_BUFFER => size = capacity,
            error => return Err(std::io::Error::from_raw_os_error(error as i32)),
        }
    }
    Err(std::io::Error::other(
        "the socket table kept growing while it was being read",
    ))
}

/// The rows of a table whose layout is a `u32` count followed by the rows.
///
/// SAFETY: `buffer` must hold a table of type `Table`, whose rows are `Row`.
unsafe fn rows<Table, Row>(buffer: &[u64]) -> &[Row] {
    let count = *(buffer.as_ptr() as *const u32) as usize;
    // Rows start at the row type's alignment after the count.
    let offset = size_of::<u32>().next_multiple_of(std::mem::align_of::<Row>());
    debug_assert!(size_of::<Table>() >= offset);
    let room = (buffer.len() * 8).saturating_sub(offset) / size_of::<Row>();
    let first = (buffer.as_ptr() as *const u8).add(offset) as *const Row;
    std::slice::from_raw_parts(first, count.min(room))
}

/// Addresses are stored in network byte order.
fn v4(address: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(address.to_ne_bytes()))
}

/// The port is in the low 16 bits, in network byte order.
fn port(value: u32) -> u16 {
    u16::from_be(value as u16)
}

fn created(filetime: i64) -> Option<i64> {
    (filetime > UNIX_EPOCH_AS_FILETIME).then(|| (filetime - UNIX_EPOCH_AS_FILETIME) / 10_000)
}

fn tcp_state(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RECV",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_and_addresses_are_read_from_network_byte_order() {
        // Port 443 is stored as the bytes 0x01 0xBB.
        assert_eq!(port(u32::from(u16::from_ne_bytes([0x01, 0xBB]))), 443);
        assert_eq!(port(u32::from(u16::from_ne_bytes([0x00, 0x50]))), 80);
        assert_eq!(
            v4(u32::from_ne_bytes([192, 168, 1, 20])).to_string(),
            "192.168.1.20"
        );
        assert_eq!(v4(0).to_string(), "0.0.0.0");
    }

    #[test]
    fn bind_times_convert_and_zero_means_unknown() {
        assert_eq!(created(0), None);
        let ticks = UNIX_EPOCH_AS_FILETIME + 1_794_429_215 * 10_000_000 + 4_368_421;
        assert_eq!(created(ticks), Some(1_794_429_215_436));
    }

    #[test]
    fn rows_never_run_past_the_buffer() {
        // A table claiming a million rows in a buffer with room for two.
        let row = size_of::<MIB_TCPROW_OWNER_MODULE>();
        let mut buffer = vec![0u64; (8 + row * 2).div_ceil(8)];
        buffer[0] = 1_000_000;
        // SAFETY: the buffer is zeroed and laid out as count then rows.
        let found = unsafe { rows::<MIB_TCPTABLE_OWNER_MODULE, MIB_TCPROW_OWNER_MODULE>(&buffer) };
        assert_eq!(found.len(), 2);
        assert_eq!(tcp_state(2), "LISTEN");
        assert_eq!(tcp_state(99), "UNKNOWN");
    }
}
