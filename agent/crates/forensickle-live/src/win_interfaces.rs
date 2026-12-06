//! Every network adapter and its addresses, as `ipconfig` gets them.
//!
//! `GetAdaptersAddresses` is asked for every interface, the hidden ones
//! included, with its gateways. The answer is a chain of records, each
//! with chains of its own for its addresses, which are read into plain
//! values before the buffer is let go. Nothing is changed.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_INCLUDE_GATEWAYS,
    GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::SOCKET_ADDRESS;

use crate::system_state::Adapter;
use crate::win::wide_ptr_to_string;

/// Both families of address.
const AF_UNSPEC: u32 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
/// Set in an adapter's flags where it gets its address from a DHCP server.
const DHCP_ENABLED: u32 = 0x4;

/// The address a socket address holds, read from its bytes: the family,
/// then the address four bytes in (IPv4) or eight (IPv6).
///
/// SAFETY: `address.lpSockaddr` must be null or point at as many live
/// bytes as `iSockaddrLength` says.
unsafe fn ip(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let start = address.lpSockaddr as *const u8;
    let length = usize::try_from(address.iSockaddrLength).ok()?;
    if start.is_null() || length < 8 {
        return None;
    }
    let bytes = std::slice::from_raw_parts(start, length);
    match u16::from_ne_bytes([bytes[0], bytes[1]]) {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[4], bytes[5], bytes[6], bytes[7],
        ))),
        AF_INET6 if length >= 24 => {
            let mut held = [0u8; 16];
            held.copy_from_slice(&bytes[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(held)))
        }
        _ => None,
    }
}

pub fn adapters() -> Result<Vec<Adapter>, String> {
    let flags = GAA_FLAG_INCLUDE_PREFIX
        | GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_INCLUDE_ALL_INTERFACES
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 64 * 1024u32;
    let mut found = Vec::new();
    // SAFETY: the buffer is whole words, so the records in it are aligned,
    // and is as long as `size` says. Every pointer followed below was put
    // in the buffer by Windows and points within it, and the buffer is
    // kept until everything has been copied out.
    unsafe {
        let mut buffer;
        let mut tries = 0;
        loop {
            buffer = vec![0u64; (size as usize).div_ceil(8)];
            let result = GetAdaptersAddresses(
                AF_UNSPEC,
                flags,
                std::ptr::null::<c_void>(),
                buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
            if result == ERROR_SUCCESS {
                break;
            }
            tries += 1;
            if result != ERROR_BUFFER_OVERFLOW || tries > 4 {
                return Err(format!(
                    "the adapters could not be listed: {}",
                    std::io::Error::from_raw_os_error(result as i32)
                ));
            }
        }
        let mut next = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !next.is_null() {
            let adapter = &*next;
            let mut addresses = Vec::new();
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                if let Some(address) = ip(&(*unicast).Address) {
                    addresses.push((address, (*unicast).OnLinkPrefixLength));
                }
                unicast = (*unicast).Next;
            }
            let mut gateways = Vec::new();
            let mut gateway = adapter.FirstGatewayAddress;
            while !gateway.is_null() {
                gateways.extend(ip(&(*gateway).Address));
                gateway = (*gateway).Next;
            }
            let mut dns_servers = Vec::new();
            let mut server = adapter.FirstDnsServerAddress;
            while !server.is_null() {
                dns_servers.extend(ip(&(*server).Address));
                server = (*server).Next;
            }
            let guid = if adapter.AdapterName.is_null() {
                None
            } else {
                std::ffi::CStr::from_ptr(adapter.AdapterName as *const std::ffi::c_char)
                    .to_str()
                    .ok()
                    .map(str::to_string)
            };
            let mac_length = (adapter.PhysicalAddressLength as usize).min(8);
            found.push(Adapter {
                index: adapter.Anonymous1.Anonymous.IfIndex,
                guid,
                name: wide_ptr_to_string(adapter.FriendlyName),
                description: wide_ptr_to_string(adapter.Description),
                mac: adapter.PhysicalAddress[..mac_length].to_vec(),
                interface_type: adapter.IfType,
                status: adapter.OperStatus as u32,
                mtu: adapter.Mtu,
                speed: adapter.TransmitLinkSpeed,
                dhcp_enabled: adapter.Anonymous2.Flags & DHCP_ENABLED != 0,
                dns_suffix: wide_ptr_to_string(adapter.DnsSuffix),
                addresses,
                gateways,
                dns_servers,
                dhcp_server: ip(&adapter.Dhcpv4Server),
            });
            next = adapter.Next;
        }
    }
    Ok(found)
}
