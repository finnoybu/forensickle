//! How a Mac is joined to its networks as it runs: its interfaces, the
//! neighbours it has lately spoken to, and where it sends what. Asked
//! of the kernel; no command is run.
//!
//! `network_interfaces`: one entry for each interface.
//!   name, interface_index, interface_type
//!                     `en0`, its number, and the kernel's number for
//!                     the kind of interface (6 Ethernet and Wi-Fi, 24
//!                     loopback, ...)
//!   mac_address       its hardware address, where it has one
//!   flags, up, running, loopback
//!                     its state, by name and as three yes-or-noes
//!   mtu               the largest packet it sends
//!   ip_addresses, prefix_lengths
//!                     each address it has and how many bits of it name
//!                     the network, in the same order
//!   bytes_received, bytes_sent, packets_received, packets_sent
//!                     counted since the machine started; the kernel
//!                     keeps them in 32 bits, so they wrap
//!
//! `arp_cache`: one entry for each neighbour on a local network, IPv4
//! and IPv6.
//!   interface_index, interface
//!   address, family   the neighbour's address; `ipv4` or `ipv6`
//!   mac               its hardware address; null where none was learned
//!   permanent         true for an entry that does not expire
//!   expires           when the kernel will drop it, UTC epoch
//!                     milliseconds
//!   is_router         true if the neighbour has said it routes
//!   flags             the route flags, by name
//!
//! `routing_table`: one entry for each route.
//!   family            `ipv4` or `ipv6`
//!   destination, prefix_length
//!                     what the route is to; `0.0.0.0` with 0 is the
//!                     default route
//!   gateway           the address it is sent by way of, or the hardware
//!                     address or `link#N` of what is reached directly
//!   interface_index, interface
//!   flags, flags_raw  `up`, `gateway`, `host`, `static`, ...
//!   mtu, expires, use_count

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;
const AF_INET6: u8 = 30;
/// The length of `struct rt_msghdr`, which each route begins with.
const HEADER: usize = 92;

/// An address as the kernel writes one.
#[derive(Debug, PartialEq, Clone)]
enum Address {
    Ip(std::net::IpAddr),
    /// Something reached directly: the interface's number and, where
    /// known, the hardware address.
    Link {
        index: u16,
        mac: Option<String>,
    },
    Other,
}

fn mac_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Reads one `sockaddr`. Short ones are read as far as they go, as the
/// kernel cuts trailing zeroes off some.
fn address(bytes: &[u8]) -> Address {
    let family = bytes.get(1).copied().unwrap_or(0);
    let padded = |from: usize, count: usize| -> Vec<u8> {
        (from..from + count)
            .map(|at| bytes.get(at).copied().unwrap_or(0))
            .collect()
    };
    match family {
        AF_INET => {
            let a = padded(4, 4);
            Address::Ip(std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3]).into())
        }
        AF_INET6 => {
            let mut a: [u8; 16] = padded(8, 16).try_into().unwrap_or_default();
            // The kernel keeps a link-local address's interface inside
            // it, where the address itself has zeroes.
            if a[0] == 0xfe && a[1] & 0xc0 == 0x80 {
                a[2] = 0;
                a[3] = 0;
            }
            Address::Ip(std::net::Ipv6Addr::from(a).into())
        }
        AF_LINK => {
            let index = u16::from_ne_bytes([padded(2, 1)[0], padded(3, 1)[0]]);
            let name = usize::from(padded(5, 1)[0]);
            let length = usize::from(padded(6, 1)[0]);
            let mac = (length > 0 && bytes.len() >= 8 + name + length)
                .then(|| mac_text(&bytes[8 + name..8 + name + length]));
            Address::Link { index, mac }
        }
        _ => Address::Other,
    }
}

/// How many leading bits of a mask are set. A mask is written as a
/// `sockaddr` of the family it masks, cut short after its last set
/// byte.
fn prefix(mask: &[u8], family: u8) -> u8 {
    let from = if family == AF_INET6 { 8 } else { 4 };
    let length = usize::from(mask.first().copied().unwrap_or(0)).min(mask.len());
    mask.get(from..length)
        .unwrap_or_default()
        .iter()
        .map(|byte| byte.leading_ones() as u8)
        .sum()
}

/// A route as the kernel gives it.
#[derive(Debug, Default)]
struct Route {
    index: u16,
    flags: u32,
    use_count: i32,
    mtu: u32,
    expire: i32,
    family: u8,
    destination: Option<Address>,
    gateway: Option<Address>,
    /// None where the route has no mask: a route to one host.
    prefix: Option<u8>,
}

/// The routes in what the kernel wrote: each a header and then the
/// addresses its header says are there, in the order of their bits.
fn routes(bytes: &[u8]) -> Vec<Route> {
    let number = |at: usize| -> u32 {
        bytes
            .get(at..at + 4)
            .map_or(0, |b| u32::from_ne_bytes(b.try_into().unwrap_or_default()))
    };
    let mut found = Vec::new();
    let mut at = 0;
    while at + HEADER <= bytes.len() {
        let length = usize::from(u16::from_ne_bytes([bytes[at], bytes[at + 1]]));
        if length < HEADER || at + length > bytes.len() {
            break;
        }
        let mut route = Route {
            index: u16::from_ne_bytes([bytes[at + 4], bytes[at + 5]]),
            flags: number(at + 8),
            use_count: number(at + 28) as i32,
            mtu: number(at + 40),
            expire: number(at + 48) as i32,
            ..Route::default()
        };
        let present = number(at + 12);
        let mut next = at + HEADER;
        for bit in 0..8 {
            if present & (1 << bit) == 0 || next >= at + length {
                continue;
            }
            let stated = usize::from(bytes[next]);
            let one = &bytes[next..(next + stated.max(1)).min(at + length)];
            match bit {
                0 => {
                    route.family = one.get(1).copied().unwrap_or(0);
                    route.destination = Some(address(one));
                }
                1 => route.gateway = Some(address(one)),
                2 => route.prefix = Some(prefix(one, route.family)),
                _ => {}
            }
            // Each is padded to a multiple of four bytes; an empty one
            // still takes four.
            next += if stated == 0 {
                4
            } else {
                stated.div_ceil(4) * 4
            };
        }
        found.push(route);
        at += length;
    }
    found
}

const ROUTE_FLAGS: [(u32, &str); 22] = [
    (0x1, "up"),
    (0x2, "gateway"),
    (0x4, "host"),
    (0x8, "reject"),
    (0x10, "dynamic"),
    (0x20, "modified"),
    (0x100, "cloning"),
    (0x200, "external_resolve"),
    (0x400, "link_info"),
    (0x800, "static"),
    (0x1000, "blackhole"),
    (0x10000, "protocol_cloning"),
    (0x20000, "was_cloned"),
    (0x100000, "pinned"),
    (0x200000, "local"),
    (0x400000, "broadcast"),
    (0x800000, "multicast"),
    (0x1000000, "interface_scope"),
    (0x4000000, "interface_reference"),
    (0x8000000, "proxy"),
    (0x10000000, "router"),
    (0x40000000, "global"),
];

fn flag_names(flags: u32, names: &[(u32, &'static str)]) -> Vec<&'static str> {
    names
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}

fn family_name(family: u8) -> Option<&'static str> {
    match family {
        AF_INET => Some("ipv4"),
        AF_INET6 => Some("ipv6"),
        _ => None,
    }
}

fn expires(seconds: i32) -> Option<i64> {
    (seconds > 0).then(|| i64::from(seconds) * 1000)
}

const ROUTE_FIELDS: [&str; 11] = [
    "family",
    "destination",
    "prefix_length",
    "gateway",
    "interface_index",
    "interface",
    "flags",
    "flags_raw",
    "mtu",
    "expires",
    "use_count",
];

fn route_entry(route: &Route, interface: &dyn Fn(u16) -> Option<String>) -> Option<Value> {
    let Some(Address::Ip(destination)) = &route.destination else {
        return None;
    };
    let whole = if route.family == AF_INET6 { 128 } else { 32 };
    let gateway = match &route.gateway {
        Some(Address::Ip(address)) => Some(address.to_string()),
        Some(Address::Link { mac: Some(mac), .. }) => Some(mac.clone()),
        Some(Address::Link { index, .. }) => Some(format!("link#{index}")),
        _ => None,
    };
    Some(json!({
        "family": family_name(route.family),
        "destination": destination.to_string(),
        "prefix_length": route.prefix.unwrap_or(whole),
        "gateway": gateway,
        "interface_index": route.index,
        "interface": interface(route.index),
        "flags": flag_names(route.flags, &ROUTE_FLAGS),
        "flags_raw": route.flags,
        "mtu": route.mtu,
        "expires": expires(route.expire),
        "use_count": route.use_count,
    }))
}

const NEIGHBOUR_FIELDS: [&str; 9] = [
    "interface_index",
    "interface",
    "address",
    "family",
    "mac",
    "permanent",
    "expires",
    "is_router",
    "flags",
];

fn neighbour_entry(route: &Route, interface: &dyn Fn(u16) -> Option<String>) -> Option<Value> {
    let Some(Address::Ip(address)) = &route.destination else {
        return None;
    };
    let (index, mac) = match &route.gateway {
        Some(Address::Link { index, mac }) => (*index, mac.clone()),
        _ => (route.index, None),
    };
    let index = if index == 0 { route.index } else { index };
    Some(json!({
        "interface_index": index,
        "interface": interface(index),
        "address": address.to_string(),
        "family": family_name(route.family),
        "mac": mac,
        "permanent": route.expire == 0,
        "expires": expires(route.expire),
        "is_router": route.flags & 0x1000_0000 != 0,
        "flags": flag_names(route.flags, &ROUTE_FLAGS),
    }))
}

const INTERFACE_FLAGS: [(u32, &str); 12] = [
    (0x1, "up"),
    (0x2, "broadcast"),
    (0x4, "debug"),
    (0x8, "loopback"),
    (0x10, "point_to_point"),
    (0x40, "running"),
    (0x80, "no_arp"),
    (0x100, "promiscuous"),
    (0x200, "all_multicast"),
    (0x400, "output_active"),
    (0x800, "simplex"),
    (0x8000, "multicast"),
];

const INTERFACE_FIELDS: [&str; 15] = [
    "name",
    "interface_index",
    "interface_type",
    "mac_address",
    "flags",
    "up",
    "running",
    "loopback",
    "mtu",
    "ip_addresses",
    "prefix_lengths",
    "bytes_received",
    "bytes_sent",
    "packets_received",
    "packets_sent",
];

/// An interface, with what each of its addresses added to it.
#[derive(Default)]
struct Interface {
    name: String,
    index: Option<u16>,
    kind: Option<u8>,
    mac: Option<String>,
    flags: u32,
    mtu: Option<u32>,
    addresses: Vec<(std::net::IpAddr, u8)>,
    counts: Option<[u32; 4]>,
}

fn interface_entry(one: &Interface) -> Value {
    let counts = one.counts.map(|c| c.map(|n| json!(n))).unwrap_or([
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
    ]);
    json!({
        "name": one.name,
        "interface_index": one.index,
        "interface_type": one.kind,
        "mac_address": one.mac,
        "flags": flag_names(one.flags, &INTERFACE_FLAGS),
        "up": one.flags & 0x1 != 0,
        "running": one.flags & 0x40 != 0,
        "loopback": one.flags & 0x8 != 0,
        "mtu": one.mtu,
        "ip_addresses": one.addresses.iter().map(|(address, _)| address.to_string()).collect::<Vec<_>>(),
        "prefix_lengths": one.addresses.iter().map(|(_, prefix)| *prefix).collect::<Vec<_>>(),
        "bytes_received": counts[0],
        "bytes_sent": counts[1],
        "packets_received": counts[2],
        "packets_sent": counts[3],
    })
}

pub struct MacInterfaces;

impl LiveCollector for MacInterfaces {
    fn artifact_id(&self) -> &'static str {
        "network_interfaces"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &INTERFACE_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        Ok(native::interfaces()?.iter().map(interface_entry).collect())
    }
}

pub struct MacNeighbours;

impl LiveCollector for MacNeighbours {
    fn artifact_id(&self) -> &'static str {
        "arp_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &NEIGHBOUR_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut entries = Vec::new();
        for family in [AF_INET, AF_INET6] {
            let table = native::route_table(family, true)?;
            entries.extend(
                routes(&table)
                    .iter()
                    .filter_map(|r| neighbour_entry(r, &native::interface_name)),
            );
        }
        Ok(entries)
    }
}

pub struct RoutingTable;

impl LiveCollector for RoutingTable {
    fn artifact_id(&self) -> &'static str {
        "routing_table"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ROUTE_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let table = native::route_table(0, false)?;
        Ok(routes(&table)
            .iter()
            .filter_map(|r| route_entry(r, &native::interface_name))
            .collect())
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;

    pub fn interfaces() -> Result<Vec<Interface>, LiveError> {
        Ok(Vec::new())
    }

    pub fn route_table(_: u8, _: bool) -> Result<Vec<u8>, LiveError> {
        Ok(Vec::new())
    }

    pub fn interface_name(_: u16) -> Option<String> {
        None
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::CStr;

    use super::*;

    pub fn interface_name(index: u16) -> Option<String> {
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: the buffer is as long as the call needs it to be.
        let found = unsafe { libc::if_indextoname(u32::from(index), name.as_mut_ptr()) };
        // SAFETY: on success the call wrote a name that ends with a zero.
        (!found.is_null()).then(|| {
            unsafe { CStr::from_ptr(name.as_ptr()) }
                .to_string_lossy()
                .into_owned()
        })
    }

    /// The kernel's routes of a family (0 for all), or with
    /// `neighbours` only those that say where a neighbour is.
    pub fn route_table(family: u8, neighbours: bool) -> Result<Vec<u8>, LiveError> {
        let (what, flags) = if neighbours {
            (libc::NET_RT_FLAGS, libc::RTF_LLINFO)
        } else {
            (libc::NET_RT_DUMP, 0)
        };
        let mut name = [
            libc::CTL_NET,
            libc::PF_ROUTE,
            0,
            libc::c_int::from(family),
            what,
            flags,
        ];
        // The table may grow between being measured and being read.
        for _ in 0..4 {
            let mut size = 0usize;
            // SAFETY: with no buffer the call only says how much there is.
            let asked = unsafe {
                libc::sysctl(
                    name.as_mut_ptr(),
                    6,
                    std::ptr::null_mut(),
                    &mut size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if asked != 0 {
                break;
            }
            if size == 0 {
                return Ok(Vec::new());
            }
            size += size / 4 + 1024;
            let mut table = vec![0u8; size];
            // SAFETY: the buffer is `size` bytes, and the call fills no more.
            let read = unsafe {
                libc::sysctl(
                    name.as_mut_ptr(),
                    6,
                    table.as_mut_ptr().cast(),
                    &mut size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if read == 0 {
                table.truncate(size);
                return Ok(table);
            }
        }
        Err(LiveError::Failed(
            "the kernel's routes could not be read".into(),
        ))
    }

    /// The bytes of a `sockaddr` the kernel points to.
    fn bytes_of(address: *const libc::sockaddr) -> Vec<u8> {
        if address.is_null() {
            return Vec::new();
        }
        // SAFETY: a `sockaddr` begins with its own length, and is that long.
        unsafe {
            let length = usize::from((*address).sa_len);
            std::slice::from_raw_parts(address.cast::<u8>(), length).to_vec()
        }
    }

    pub fn interfaces() -> Result<Vec<Interface>, LiveError> {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: the call sets `list` to a list it allocates, freed below.
        if unsafe { libc::getifaddrs(&mut list) } != 0 {
            return Err(LiveError::Failed(
                "the interfaces could not be listed".into(),
            ));
        }
        let mut found: Vec<Interface> = Vec::new();
        let mut at = list;
        while !at.is_null() {
            // SAFETY: `at` is an element of the list, valid until it is freed.
            let one = unsafe { &*at };
            at = one.ifa_next;
            if one.ifa_name.is_null() {
                continue;
            }
            // SAFETY: the name ends with a zero byte.
            let name = unsafe { CStr::from_ptr(one.ifa_name) }
                .to_string_lossy()
                .into_owned();
            let place = match found.iter().position(|known| known.name == name) {
                Some(place) => place,
                None => {
                    found.push(Interface {
                        name,
                        ..Interface::default()
                    });
                    found.len() - 1
                }
            };
            let interface = &mut found[place];
            interface.flags = one.ifa_flags;
            let bytes = bytes_of(one.ifa_addr);
            match address(&bytes) {
                Address::Link { index, mac } => {
                    interface.index = Some(index);
                    interface.mac = mac;
                    if !one.ifa_data.is_null() {
                        // SAFETY: for a link address the data is the
                        // interface's `if_data`.
                        let data = unsafe { &*one.ifa_data.cast::<libc::if_data>() };
                        interface.kind = Some(data.ifi_type);
                        interface.mtu = Some(data.ifi_mtu);
                        interface.counts = Some([
                            data.ifi_ibytes,
                            data.ifi_obytes,
                            data.ifi_ipackets,
                            data.ifi_opackets,
                        ]);
                    }
                }
                Address::Ip(ip) => {
                    let family = if ip.is_ipv6() { AF_INET6 } else { AF_INET };
                    let mask = bytes_of(one.ifa_netmask);
                    interface.addresses.push((ip, prefix(&mask, family)));
                }
                Address::Other => {}
            }
        }
        // SAFETY: `list` is what `getifaddrs` allocated, and is not used after.
        unsafe { libc::freeifaddrs(list) };
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A route as the kernel would write it.
    fn message(index: u16, flags: u32, expire: i32, addresses: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        let mut present = 0u32;
        for (bit, bytes) in addresses {
            present |= bit;
            body.extend(bytes);
            let padded = if bytes.is_empty() || bytes[0] == 0 {
                4
            } else {
                bytes.len().div_ceil(4) * 4
            };
            body.resize(body.len() + padded - bytes.len(), 0);
        }
        let mut out = vec![0u8; HEADER];
        out[0..2].copy_from_slice(&((HEADER + body.len()) as u16).to_ne_bytes());
        out[4..6].copy_from_slice(&index.to_ne_bytes());
        out[8..12].copy_from_slice(&flags.to_ne_bytes());
        out[12..16].copy_from_slice(&present.to_ne_bytes());
        out[28..32].copy_from_slice(&7i32.to_ne_bytes());
        out[40..44].copy_from_slice(&1500u32.to_ne_bytes());
        out[48..52].copy_from_slice(&expire.to_ne_bytes());
        out.extend(body);
        out
    }

    fn v4(a: [u8; 4]) -> Vec<u8> {
        let mut out = vec![16, AF_INET, 0, 0];
        out.extend(a);
        out.resize(16, 0);
        out
    }

    fn link(index: u16, mac: &[u8]) -> Vec<u8> {
        let mut out = vec![20, AF_LINK];
        out.extend(index.to_ne_bytes());
        out.extend([6, 0, mac.len() as u8, 0]);
        out.extend(mac);
        out.resize(20, 0);
        out
    }

    fn name(index: u16) -> Option<String> {
        Some(format!("en{index}"))
    }

    #[test]
    fn a_route_is_read_with_its_mask_cut_short_and_its_gateway() {
        let mut table = message(
            4,
            0x1 | 0x2 | 0x800,
            0,
            &[
                (1, v4([0, 0, 0, 0])),
                (2, v4([192, 0, 2, 1])),
                (4, vec![0, 0, 0, 0]),
            ],
        );
        // A mask of 24 bits, written as far as its last set byte.
        table.extend(message(
            4,
            0x1 | 0x100,
            0,
            &[
                (1, v4([192, 0, 2, 0])),
                (2, link(4, &[])),
                (4, vec![7, 0, 0, 0, 255, 255, 255]),
            ],
        ));
        table.extend(message(
            4,
            0x1 | 0x4 | 0x400,
            1_709_251_200,
            &[
                (1, v4([192, 0, 2, 7])),
                (2, link(4, &[0xaa, 0xbb, 0xcc, 0, 0x11, 0x22])),
            ],
        ));
        let read = super::routes(&table);
        let entries: Vec<Value> = read.iter().filter_map(|r| route_entry(r, &name)).collect();
        forensickle_parsers::assert_declared_fields("routing_table", &ROUTE_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(
            (&entries[0]["destination"], &entries[0]["prefix_length"]),
            (&json!("0.0.0.0"), &json!(0))
        );
        assert_eq!(entries[0]["gateway"], "192.0.2.1");
        assert_eq!(entries[0]["flags"], json!(["up", "gateway", "static"]));
        assert_eq!(
            (&entries[0]["interface"], &entries[0]["mtu"]),
            (&json!("en4"), &json!(1500))
        );
        assert_eq!(
            (&entries[1]["destination"], &entries[1]["prefix_length"]),
            (&json!("192.0.2.0"), &json!(24))
        );
        assert_eq!(entries[1]["gateway"], "link#4");
        assert_eq!(
            (&entries[2]["prefix_length"], &entries[2]["gateway"]),
            (&json!(32), &json!("aa:bb:cc:00:11:22"))
        );
        assert_eq!(entries[2]["expires"], 1_709_251_200_000i64);
        assert_eq!(entries[2]["use_count"], 7);
    }

    #[test]
    fn a_neighbour_is_a_route_that_says_where_an_address_is() {
        let mut v6 = vec![
            28, AF_INET6, 0, 0, 0, 0, 0, 0, 0xfe, 0x80, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        v6.resize(28, 0);
        let mut table = message(
            4,
            0x1 | 0x4 | 0x400 | 0x1000_0000,
            0,
            &[(1, v6), (2, link(4, &[0xaa, 0xbb, 0xcc, 0, 0x11, 0x33]))],
        );
        table.extend(message(
            5,
            0x1 | 0x4 | 0x400,
            1_709_251_200,
            &[(1, v4([192, 0, 2, 9])), (2, link(5, &[]))],
        ));
        let entries: Vec<Value> = routes(&table)
            .iter()
            .filter_map(|r| neighbour_entry(r, &name))
            .collect();
        forensickle_parsers::assert_declared_fields("arp_cache", &NEIGHBOUR_FIELDS, &entries);
        assert_eq!(
            (&entries[0]["address"], &entries[0]["family"]),
            (&json!("fe80::1"), &json!("ipv6"))
        );
        assert_eq!(
            (&entries[0]["mac"], &entries[0]["interface"]),
            (&json!("aa:bb:cc:00:11:33"), &json!("en4"))
        );
        assert_eq!(
            (&entries[0]["permanent"], &entries[0]["is_router"]),
            (&json!(true), &json!(true))
        );
        assert_eq!(
            (&entries[1]["address"], &entries[1]["mac"]),
            (&json!("192.0.2.9"), &Value::Null)
        );
        assert_eq!(
            (&entries[1]["permanent"], &entries[1]["expires"]),
            (&json!(false), &json!(1_709_251_200_000i64))
        );
    }

    #[test]
    fn what_is_cut_off_is_not_read_past() {
        let mut table = message(4, 1, 0, &[(1, v4([192, 0, 2, 0]))]);
        table.extend([200, 0, 5, 1]);
        assert_eq!(routes(&table).len(), 1);
        assert_eq!(routes(&[1, 2, 3]).len(), 0);
        assert_eq!(prefix(&[8, 0, 0, 0, 255, 255, 240, 0], AF_INET), 20);
        assert_eq!(prefix(&[0, 0, 0, 0], AF_INET), 0);
    }

    #[test]
    fn an_interface_lists_its_addresses_with_their_prefixes() {
        let entry = interface_entry(&Interface {
            name: "en0".into(),
            index: Some(4),
            kind: Some(6),
            mac: Some("aa:bb:cc:00:11:22".into()),
            flags: 0x1 | 0x2 | 0x40 | 0x8000,
            mtu: Some(1500),
            addresses: vec![
                ("192.0.2.5".parse().unwrap(), 24),
                ("fe80::1".parse().unwrap(), 64),
            ],
            counts: Some([10, 20, 1, 2]),
        });
        forensickle_parsers::assert_declared_fields(
            "network_interfaces",
            &INTERFACE_FIELDS,
            std::slice::from_ref(&entry),
        );
        assert_eq!(
            entry["flags"],
            json!(["up", "broadcast", "running", "multicast"])
        );
        assert_eq!(
            (&entry["up"], &entry["loopback"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(entry["ip_addresses"], json!(["192.0.2.5", "fe80::1"]));
        assert_eq!(entry["prefix_lengths"], json!([24, 64]));
        assert_eq!(
            (&entry["bytes_received"], &entry["packets_sent"]),
            (&json!(10), &json!(2))
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn this_mac_has_a_loopback_and_a_route_to_it() {
        assert_eq!(std::mem::size_of::<libc::rt_msghdr>(), HEADER);
        let interfaces = MacInterfaces.collect().unwrap();
        forensickle_parsers::assert_declared_fields(
            "network_interfaces",
            &INTERFACE_FIELDS,
            &interfaces,
        );
        let loopback = interfaces
            .iter()
            .find(|i| i["name"] == "lo0")
            .expect("the loopback");
        assert_eq!(loopback["loopback"], true);
        assert!(loopback["ip_addresses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "127.0.0.1"));
        let at = loopback["ip_addresses"]
            .as_array()
            .unwrap()
            .iter()
            .position(|a| a == "127.0.0.1")
            .unwrap();
        assert_eq!(loopback["prefix_lengths"][at], 8);
        let routes = RoutingTable.collect().unwrap();
        forensickle_parsers::assert_declared_fields("routing_table", &ROUTE_FIELDS, &routes);
        assert!(routes
            .iter()
            .any(|r| r["destination"] == "127.0.0.1" && r["interface"] == "lo0"));
        let neighbours = MacNeighbours.collect().unwrap();
        forensickle_parsers::assert_declared_fields("arp_cache", &NEIGHBOUR_FIELDS, &neighbours);
    }

    /// Prints counts of what this Mac gives: for looking by hand.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn dump() {
        let count = |entries: &[Value], field: &str| {
            let mut seen = std::collections::BTreeMap::new();
            for entry in entries {
                *seen.entry(entry[field].to_string()).or_insert(0) += 1;
            }
            seen
        };
        let interfaces = MacInterfaces.collect().unwrap();
        let addressed = interfaces
            .iter()
            .filter(|i| !i["ip_addresses"].as_array().unwrap().is_empty())
            .count();
        println!(
            "interfaces: {} ({addressed} with an address) up {:?}",
            interfaces.len(),
            count(&interfaces, "up")
        );
        let routes = RoutingTable.collect().unwrap();
        let defaults = routes.iter().filter(|r| r["prefix_length"] == 0).count();
        println!(
            "routes: {} family {:?} defaults {defaults}",
            routes.len(),
            count(&routes, "family")
        );
        let neighbours = MacNeighbours.collect().unwrap();
        let known = neighbours.iter().filter(|n| n["mac"].is_string()).count();
        println!(
            "neighbours: {} family {:?} with a mac {known}",
            neighbours.len(),
            count(&neighbours, "family")
        );
    }
}
