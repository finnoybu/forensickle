//! The neighbour table read through the IP Helper interface, which covers
//! IPv4 (ARP) and IPv6 alike.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;

use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

use crate::arp_cache::Neighbour;

const AF_UNSPEC: u16 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;

/// Every neighbour Windows knows of, on every interface.
pub fn neighbours() -> std::io::Result<Vec<Neighbour>> {
    let mut table: *mut MIB_IPNET_TABLE2 = null_mut();
    // SAFETY: on success `table` points at a table Windows allocated, which
    // holds `NumEntries` rows one after another and is freed below.
    unsafe {
        let status = GetIpNetTable2(AF_UNSPEC, &mut table);
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        let count = (*table).NumEntries as usize;
        let first: *const MIB_IPNET_ROW2 = (*table).Table.as_ptr();
        let rows = std::slice::from_raw_parts(first, count);
        let mut out = Vec::with_capacity(count);
        for row in rows {
            let address = match row.Address.si_family {
                AF_INET => IpAddr::V4(Ipv4Addr::from(
                    row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                )),
                AF_INET6 => IpAddr::V6(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte)),
                _ => continue,
            };
            let length = (row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len());
            let flags = row.Anonymous.Flags;
            out.push(Neighbour {
                interface_index: row.InterfaceIndex,
                interface_alias: alias(&row.InterfaceLuid),
                address,
                mac: row.PhysicalAddress[..length].to_vec(),
                state: row.State,
                is_router: flags & 0x1 != 0,
                is_unreachable: flags & 0x2 != 0,
                last_reachable_ms_ago: row.ReachabilityTime.LastReachable,
            });
        }
        FreeMibTable(table.cast());
        Ok(out)
    }
}

/// The name Windows shows for an interface ("Ethernet", "Wi-Fi").
pub(crate) fn alias(luid: &NET_LUID_LH) -> Option<String> {
    // The longest an alias can be, with its terminator.
    let mut buffer = [0u16; 257];
    // SAFETY: the buffer is a live local passed with its length.
    let status = unsafe { ConvertInterfaceLuidToAlias(luid, buffer.as_mut_ptr(), buffer.len()) };
    (status == 0).then(|| crate::win::wide_to_string(&buffer))
}
