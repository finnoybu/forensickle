//! How a Linux machine is joined to its networks as it runs: its
//! interfaces, the neighbours it has lately spoken to, and where it sends
//! what. Read from `/sys/class/net` and `/proc/net`, with the addresses
//! and the neighbours asked of the kernel itself; no command is run.
//!
//! The columns are those of the same artifacts on a Mac, with a few that
//! only Linux has.
//!
//! `network_interfaces`: one entry for each interface.
//!   name, interface_index
//!   interface_type    the kernel's number for the kind of interface
//!                     (1 Ethernet and Wi-Fi, 772 loopback, 65534 one with
//!                     no hardware, as a tunnel)
//!   mac_address       its hardware address, where it has one
//!   flags, up, running, loopback
//!                     its state, by name and as three yes-or-noes
//!   mtu               the largest packet it sends
//!   ip_addresses, prefix_lengths
//!                     each address it has and how many bits of it name
//!                     the network, in the same order
//!   bytes_received, bytes_sent, packets_received, packets_sent
//!                     counted since the machine started
//!   operational_state the kernel's word for it: `up`, `down`, `dormant`,
//!                     `unknown` and the like (Linux)
//!
//! `arp_cache`: one entry for each neighbour on a local network, IPv4
//! and IPv6.
//!   interface_index, interface
//!   address, family   the neighbour's address; `ipv4` or `ipv6`
//!   mac               its hardware address; null where none was learned
//!   permanent         true for an entry set by hand, which does not expire
//!   expires           null: Linux keeps no time at which an entry goes
//!   is_router         true if the neighbour has said it routes (IPv6)
//!   flags             the entry's state and flags, by name: `reachable`,
//!                     `stale`, `failed`, `permanent`, `router` ...
//!   last_used, last_confirmed, last_updated
//!                     when the entry was last used, last confirmed to be
//!                     there, and last changed, UTC epoch milliseconds,
//!                     worked out from how long ago the kernel says each
//!                     was (Linux)
//!
//! `routing_table`: one entry for each route of the main table, as
//! `/proc/net/route` and `/proc/net/ipv6_route` give them.
//!   family            `ipv4` or `ipv6`
//!   destination, prefix_length
//!                     what the route is to; `0.0.0.0` with 0 is the
//!                     default route
//!   gateway           the address it is sent by way of; null for a
//!                     network reached directly
//!   interface_index, interface
//!   flags, flags_raw  `up`, `gateway`, `host`, `dynamic`, ...
//!   mtu               the route's own limit; null where none is set
//!   expires           null: not given in these files
//!   use_count         how often it was looked up, where the kernel counts
//!   metric            its cost: of two routes to the same place the
//!                     lower is used (Linux)

// Read only on Linux; the rest is built everywhere so that it is checked.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

fn flag_names(flags: u32, names: &[(u32, &'static str)]) -> Vec<&'static str> {
    names
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}

/// The interfaces' numbers by name and names by number, from sysfs.
fn interface_names(root: &Path) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    if let Ok(listing) = std::fs::read_dir(root) {
        for item in listing.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if let Some(index) = read_number(&item.path().join("ifindex")) {
                names.insert(index as u32, name);
            }
        }
    }
    names
}

fn read_text(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_string())
}

fn read_number(path: &Path) -> Option<u64> {
    let text = read_text(path)?;
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

// ------------------------------------------------------------- interfaces

const INTERFACE_FLAGS: [(u32, &str); 19] = [
    (0x1, "up"),
    (0x2, "broadcast"),
    (0x4, "debug"),
    (0x8, "loopback"),
    (0x10, "point_to_point"),
    (0x20, "no_trailers"),
    (0x40, "running"),
    (0x80, "no_arp"),
    (0x100, "promiscuous"),
    (0x200, "all_multicast"),
    (0x400, "master"),
    (0x800, "slave"),
    (0x1000, "multicast"),
    (0x2000, "port_select"),
    (0x4000, "auto_media"),
    (0x8000, "dynamic"),
    (0x1_0000, "lower_up"),
    (0x2_0000, "dormant"),
    (0x4_0000, "echo"),
];

const INTERFACE_FIELDS: [&str; 16] = [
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
    "operational_state",
];

/// What the kernel says of an interface's addresses and state: its
/// flags as the kernel works them out (with `running`, which sysfs does
/// not keep), and each address with its prefix.
#[derive(Default, Debug)]
struct Live {
    flags: Option<u32>,
    addresses: Vec<(IpAddr, u32)>,
}

fn interface_entry(folder: &Path, live: Option<&Live>) -> Value {
    let name = folder
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let flags = live
        .and_then(|live| live.flags)
        .or_else(|| read_number(&folder.join("flags")).map(|f| f as u32))
        .unwrap_or(0);
    let mac = read_text(&folder.join("address")).filter(|mac| !mac.is_empty());
    let count = |what: &str| read_number(&folder.join("statistics").join(what));
    let addresses = live.map(|live| live.addresses.as_slice()).unwrap_or(&[]);
    json!({
        "name": name,
        "interface_index": read_number(&folder.join("ifindex")),
        "interface_type": read_number(&folder.join("type")),
        "mac_address": mac,
        "flags": flag_names(flags, &INTERFACE_FLAGS),
        "up": flags & 0x1 != 0,
        "running": flags & 0x40 != 0,
        "loopback": flags & 0x8 != 0,
        "mtu": read_number(&folder.join("mtu")),
        "ip_addresses": addresses.iter().map(|(a, _)| a.to_string()).collect::<Vec<_>>(),
        "prefix_lengths": addresses.iter().map(|(_, p)| *p).collect::<Vec<_>>(),
        "bytes_received": count("rx_bytes"),
        "bytes_sent": count("tx_bytes"),
        "packets_received": count("rx_packets"),
        "packets_sent": count("tx_packets"),
        "operational_state": read_text(&folder.join("operstate")),
    })
}

fn interfaces(root: &Path, live: &HashMap<String, Live>) -> Result<Vec<Value>, LiveError> {
    let listing = std::fs::read_dir(root)
        .map_err(|why| LiveError::Failed(format!("{} could not be read: {why}", root.display())))?;
    let mut folders: Vec<_> = listing.flatten().map(|item| item.path()).collect();
    folders.sort_by_key(|folder| read_number(&folder.join("ifindex")).unwrap_or(u64::MAX));
    Ok(folders
        .iter()
        .map(|folder| {
            let name = folder.file_name().unwrap_or_default().to_string_lossy();
            interface_entry(folder, live.get(name.as_ref()))
        })
        .collect())
}

// ----------------------------------------------------------------- routes

const ROUTE_FLAGS: [(u32, &str); 21] = [
    (0x1, "up"),
    (0x2, "gateway"),
    (0x4, "host"),
    (0x8, "reinstate"),
    (0x10, "dynamic"),
    (0x20, "modified"),
    (0x40, "mtu"),
    (0x80, "window"),
    (0x100, "irtt"),
    (0x200, "reject"),
    (0x1_0000, "default"),
    (0x2_0000, "all_on_link"),
    (0x4_0000, "address_configured"),
    (0x8_0000, "prefix_route"),
    (0x10_0000, "anycast"),
    (0x20_0000, "no_next_hop"),
    (0x40_0000, "expires"),
    (0x80_0000, "route_information"),
    (0x100_0000, "cache"),
    (0x200_0000, "flow"),
    (0x8000_0000, "local"),
];

const ROUTE_FIELDS: [&str; 12] = [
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
    "metric",
];

/// An IPv4 address as `/proc/net/route` writes one: the four bytes in
/// the order they are in memory, read as one hexadecimal number.
fn route_v4(hex: &str) -> Option<Ipv4Addr> {
    let number = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(number.to_le_bytes()))
}

fn route_v6(hex: &str) -> Option<Ipv6Addr> {
    let number = u128::from_str_radix(hex, 16).ok()?;
    Some(Ipv6Addr::from(number))
}

/// `/proc/net/route`: a line of names, then one tab-separated line for
/// each route: interface, destination, gateway, flags, references, uses,
/// metric, mask, MTU, window, IRTT.
fn ipv4_routes(text: &str, index: &dyn Fn(&str) -> Option<u32>) -> Vec<Value> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 11 {
            continue;
        }
        let (Some(destination), Some(gateway), Some(mask)) =
            (route_v4(parts[1]), route_v4(parts[2]), route_v4(parts[7]))
        else {
            continue;
        };
        let flags = u32::from_str_radix(parts[3], 16).unwrap_or(0);
        let mtu = parts[8].parse::<u64>().ok().filter(|mtu| *mtu != 0);
        out.push(json!({
            "family": "ipv4",
            "destination": destination.to_string(),
            "prefix_length": u32::from(mask).count_ones(),
            "gateway": (!gateway.is_unspecified()).then(|| gateway.to_string()),
            "interface_index": index(parts[0]),
            "interface": parts[0],
            "flags": flag_names(flags, &ROUTE_FLAGS),
            "flags_raw": flags,
            "mtu": mtu,
            "expires": Value::Null,
            "use_count": parts[5].parse::<u64>().ok(),
            "metric": parts[6].parse::<u64>().ok(),
        }));
    }
    out
}

/// `/proc/net/ipv6_route`: one line for each route, of hexadecimal
/// fields: destination and its prefix, source and its prefix, next hop,
/// metric, references, uses, flags, interface.
fn ipv6_routes(text: &str, index: &dyn Fn(&str) -> Option<u32>) -> Vec<Value> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 10 {
            continue;
        }
        let (Some(destination), Some(gateway)) = (route_v6(parts[0]), route_v6(parts[4])) else {
            continue;
        };
        let hex = |at: usize| u64::from_str_radix(parts[at], 16).ok();
        let flags = hex(8).unwrap_or(0) as u32;
        // The kernel's own root of the table, which turns away what
        // nothing else matches: not a route anyone set, and not listed by
        // `ip`.
        if flags & 0x200 != 0 && hex(5) == Some(0xffff_ffff) && parts[9] == "lo" {
            continue;
        }
        out.push(json!({
            "family": "ipv6",
            "destination": destination.to_string(),
            "prefix_length": hex(1),
            "gateway": (!gateway.is_unspecified()).then(|| gateway.to_string()),
            "interface_index": index(parts[9]),
            "interface": parts[9],
            "flags": flag_names(flags, &ROUTE_FLAGS),
            "flags_raw": flags,
            "mtu": Value::Null,
            "expires": Value::Null,
            "use_count": hex(7),
            "metric": hex(5),
        }));
    }
    out
}

// ------------------------------------------------------------- neighbours

const NEIGHBOUR_STATES: [(u32, &str); 8] = [
    (0x01, "incomplete"),
    (0x02, "reachable"),
    (0x04, "stale"),
    (0x08, "delay"),
    (0x10, "probe"),
    (0x20, "failed"),
    (0x40, "no_arp"),
    (0x80, "permanent"),
];

const NEIGHBOUR_FLAGS: [(u32, &str); 5] = [
    (0x08, "proxy"),
    (0x10, "externally_learned"),
    (0x20, "offloaded"),
    (0x40, "sticky"),
    (0x80, "router"),
];

const NEIGHBOUR_FIELDS: [&str; 12] = [
    "interface_index",
    "interface",
    "address",
    "family",
    "mac",
    "permanent",
    "expires",
    "is_router",
    "flags",
    "last_used",
    "last_confirmed",
    "last_updated",
];

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;
const RTM_NEWNEIGH: u16 = 28;

/// One neighbour, as a netlink message gives it.
#[derive(Debug, PartialEq)]
struct Neighbour {
    family: u8,
    index: u32,
    state: u16,
    flags: u8,
    address: Option<IpAddr>,
    mac: Option<String>,
    /// How long ago it was confirmed, used and changed, in the kernel's
    /// clock ticks.
    ages: Option<[u32; 3]>,
}

/// The neighbours in a buffer of netlink messages, and whether the last
/// message of the answer was among them.
fn neighbours(buffer: &[u8], out: &mut Vec<Neighbour>) -> Result<bool, String> {
    let u16_at = |at: usize| {
        buffer
            .get(at..at + 2)
            .map(|b| u16::from_ne_bytes([b[0], b[1]]))
    };
    let u32_at = |at: usize| {
        buffer
            .get(at..at + 4)
            .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut at = 0;
    while at + 16 <= buffer.len() {
        let length = u32_at(at).unwrap_or(0) as usize;
        let kind = u16_at(at + 4).unwrap_or(0);
        if length < 16 || at + length > buffer.len() {
            return Err("the kernel's answer was cut short".into());
        }
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = u32_at(at + 16).unwrap_or(0) as i32;
                return Err(format!("the kernel refused the request (error {})", -code));
            }
            RTM_NEWNEIGH if length >= 28 => {
                let body = at + 16;
                let mut one = Neighbour {
                    family: buffer[body],
                    index: u32_at(body + 4).unwrap_or(0),
                    state: u16_at(body + 8).unwrap_or(0),
                    flags: buffer[body + 10],
                    address: None,
                    mac: None,
                    ages: None,
                };
                let mut attribute = body + 12;
                while attribute + 4 <= at + length {
                    let size = u16_at(attribute).unwrap_or(0) as usize;
                    let what = u16_at(attribute + 2).unwrap_or(0);
                    if size < 4 || attribute + size > at + length {
                        break;
                    }
                    let data = &buffer[attribute + 4..attribute + size];
                    match what {
                        1 => {
                            one.address = match data.len() {
                                4 => Some(IpAddr::from(<[u8; 4]>::try_from(data).unwrap())),
                                16 => Some(IpAddr::from(<[u8; 16]>::try_from(data).unwrap())),
                                _ => None,
                            }
                        }
                        2 if !data.is_empty() => {
                            one.mac = Some(
                                data.iter()
                                    .map(|b| format!("{b:02x}"))
                                    .collect::<Vec<_>>()
                                    .join(":"),
                            )
                        }
                        3 if data.len() >= 12 => {
                            let n = |i: usize| {
                                u32::from_ne_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]])
                            };
                            one.ages = Some([n(0), n(4), n(8)]);
                        }
                        _ => {}
                    }
                    attribute += (size + 3) & !3;
                }
                if matches!(one.family, AF_INET | AF_INET6) {
                    out.push(one);
                }
            }
            _ => {}
        }
        at += (length + 3) & !3;
    }
    Ok(false)
}

fn neighbour_entry(
    one: &Neighbour,
    names: &HashMap<u32, String>,
    now_ms: i64,
    tick_ms: f64,
) -> Value {
    let state = u32::from(one.state);
    let flags = u32::from(one.flags);
    let mut words = flag_names(state, &NEIGHBOUR_STATES);
    words.extend(flag_names(flags, &NEIGHBOUR_FLAGS));
    let when = |i: usize| {
        one.ages
            .map(|ages| now_ms - (f64::from(ages[i]) * tick_ms) as i64)
    };
    json!({
        "interface_index": one.index,
        "interface": names.get(&one.index),
        "address": one.address.map(|a| a.to_string()),
        "family": if one.family == AF_INET { "ipv4" } else { "ipv6" },
        "mac": one.mac,
        "permanent": state & 0x80 != 0,
        "expires": Value::Null,
        "is_router": flags & 0x80 != 0,
        "flags": words,
        "last_used": when(1),
        "last_confirmed": when(0),
        "last_updated": when(2),
    })
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;

    /// Every neighbour the kernel knows, by netlink.
    pub fn neighbours() -> Result<Vec<Neighbour>, String> {
        // SAFETY: plain calls on a socket this function owns and closes.
        unsafe {
            let socket = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            );
            if socket < 0 {
                return Err(format!(
                    "netlink could not be opened: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let result = ask(socket);
            libc::close(socket);
            result
        }
    }

    unsafe fn ask(socket: i32) -> Result<Vec<Neighbour>, String> {
        // A request to list every neighbour: a netlink header, then an
        // empty `ndmsg`, which asks for every family.
        let mut request = [0u8; 28];
        request[0..4].copy_from_slice(&28u32.to_ne_bytes());
        request[4..6].copy_from_slice(&30u16.to_ne_bytes()); // RTM_GETNEIGH
        let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
        request[6..8].copy_from_slice(&flags.to_ne_bytes());
        request[8..12].copy_from_slice(&1u32.to_ne_bytes());
        let mut to: libc::sockaddr_nl = std::mem::zeroed();
        to.nl_family = libc::AF_NETLINK as u16;
        let sent = libc::sendto(
            socket,
            request.as_ptr().cast(),
            request.len(),
            0,
            std::ptr::addr_of!(to).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        );
        if sent < 0 {
            return Err(format!(
                "the request could not be sent: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut out = Vec::new();
        let mut buffer = vec![0u8; 1 << 16];
        for _ in 0..10_000 {
            let got = libc::recv(socket, buffer.as_mut_ptr().cast(), buffer.len(), 0);
            if got < 0 {
                return Err(format!(
                    "the answer could not be read: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if got == 0 || super::neighbours(&buffer[..got as usize], &mut out)? {
                return Ok(out);
            }
        }
        Err("the kernel's answer did not end".into())
    }

    /// Each interface's flags and addresses, from `getifaddrs`.
    pub fn live() -> HashMap<String, Live> {
        let mut out: HashMap<String, Live> = HashMap::new();
        // SAFETY: the list is walked as getifaddrs made it, then freed.
        unsafe {
            let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
            if libc::getifaddrs(&mut first) != 0 {
                return out;
            }
            let mut at = first;
            while !at.is_null() {
                let item = &*at;
                at = item.ifa_next;
                if item.ifa_name.is_null() {
                    continue;
                }
                let name = std::ffi::CStr::from_ptr(item.ifa_name)
                    .to_string_lossy()
                    .into_owned();
                let one = out.entry(name).or_default();
                one.flags = Some(item.ifa_flags);
                if item.ifa_addr.is_null() {
                    continue;
                }
                let prefix = |mask: *const libc::sockaddr| -> u32 {
                    match address_of(mask) {
                        Some(IpAddr::V4(m)) => u32::from(m).count_ones(),
                        Some(IpAddr::V6(m)) => u128::from(m).count_ones(),
                        None => 0,
                    }
                };
                if let Some(address) = address_of(item.ifa_addr) {
                    one.addresses.push((address, prefix(item.ifa_netmask)));
                }
            }
            libc::freeifaddrs(first);
        }
        out
    }

    unsafe fn address_of(address: *const libc::sockaddr) -> Option<IpAddr> {
        if address.is_null() {
            return None;
        }
        match i32::from((*address).sa_family) {
            libc::AF_INET => {
                let v4 = &*(address as *const libc::sockaddr_in);
                Some(IpAddr::from(v4.sin_addr.s_addr.to_ne_bytes()))
            }
            libc::AF_INET6 => {
                let v6 = &*(address as *const libc::sockaddr_in6);
                Some(IpAddr::from(v6.sin6_addr.s6_addr))
            }
            _ => None,
        }
    }

    pub fn tick_ms() -> f64 {
        // SAFETY: sysconf only reads a setting.
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if ticks > 0 {
            1000.0 / ticks as f64
        } else {
            10.0
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod native {
    use super::*;

    pub fn neighbours() -> Result<Vec<Neighbour>, String> {
        Err("only on Linux".into())
    }

    pub fn live() -> HashMap<String, Live> {
        HashMap::new()
    }

    pub fn tick_ms() -> f64 {
        10.0
    }
}

const NET: &str = "/sys/class/net";

pub struct LinuxInterfaces;

impl LiveCollector for LinuxInterfaces {
    fn artifact_id(&self) -> &'static str {
        "network_interfaces"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &INTERFACE_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        interfaces(Path::new(NET), &native::live())
    }
}

pub struct LinuxNeighbours;

impl LiveCollector for LinuxNeighbours {
    fn artifact_id(&self) -> &'static str {
        "arp_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &NEIGHBOUR_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let found = native::neighbours().map_err(LiveError::Failed)?;
        let names = interface_names(Path::new(NET));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let tick = native::tick_ms();
        Ok(found
            .iter()
            .map(|one| neighbour_entry(one, &names, now, tick))
            .collect())
    }
}

pub struct LinuxRoutes;

impl LiveCollector for LinuxRoutes {
    fn artifact_id(&self) -> &'static str {
        "routing_table"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ROUTE_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let names = interface_names(Path::new(NET));
        let by_name: HashMap<&str, u32> = names.iter().map(|(i, n)| (n.as_str(), *i)).collect();
        let index = |name: &str| by_name.get(name).copied();
        let mut entries = Vec::new();
        match std::fs::read_to_string("/proc/net/route") {
            Ok(text) => entries.extend(ipv4_routes(&text, &index)),
            Err(why) => {
                return Err(LiveError::Failed(format!(
                    "/proc/net/route could not be read: {why}"
                )))
            }
        }
        // A machine without IPv6 has no such file.
        if let Ok(text) = std::fs::read_to_string("/proc/net/ipv6_route") {
            entries.extend(ipv6_routes(&text, &index));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(name: &str) -> Option<u32> {
        match name {
            "lo" => Some(1),
            "eth0" => Some(2),
            _ => None,
        }
    }

    #[test]
    fn ipv4_routes_are_read_as_the_kernel_writes_them() {
        let text =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                    eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                    eth0\t000200C0\t00000000\t0001\t0\t7\t100\t00FFFFFF\t1400\t0\t0\n";
        let routes = ipv4_routes(text, &index);
        forensickle_parsers::assert_declared_fields("routing_table", &ROUTE_FIELDS, &routes);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0]["destination"], "0.0.0.0");
        assert_eq!(routes[0]["prefix_length"], 0);
        assert_eq!(routes[0]["gateway"], "192.0.2.1");
        assert_eq!(routes[0]["flags"], json!(["up", "gateway"]));
        assert_eq!(routes[0]["interface_index"], 2);
        assert_eq!(routes[0]["metric"], 100);
        assert_eq!(routes[0]["mtu"], Value::Null);
        assert_eq!(routes[1]["destination"], "192.0.2.0");
        assert_eq!(routes[1]["prefix_length"], 24);
        assert_eq!(routes[1]["gateway"], Value::Null);
        assert_eq!(routes[1]["use_count"], 7);
        assert_eq!(routes[1]["mtu"], 1400);
    }

    #[test]
    fn ipv6_routes_are_read_as_the_kernel_writes_them() {
        let text = "20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n\
                    00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000003 00450003     eth0\n\
                    00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n";
        let routes = ipv6_routes(text, &index);
        forensickle_parsers::assert_declared_fields("routing_table", &ROUTE_FIELDS, &routes);
        // The kernel's root entry is left out.
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0]["destination"], "2001:db8::");
        assert_eq!(routes[0]["prefix_length"], 64);
        assert_eq!(routes[0]["gateway"], Value::Null);
        assert_eq!(routes[0]["metric"], 256);
        assert_eq!(routes[1]["destination"], "::");
        assert_eq!(routes[1]["gateway"], "fe80::1");
        assert_eq!(routes[1]["use_count"], 3);
        assert_eq!(
            routes[1]["flags"],
            json!(["up", "gateway", "default", "address_configured", "expires"])
        );
    }

    /// One netlink message with one neighbour in it.
    fn message(
        family: u8,
        index: u32,
        state: u16,
        flags: u8,
        attributes: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut body = vec![family, 0, 0, 0];
        body.extend(index.to_ne_bytes());
        body.extend(state.to_ne_bytes());
        body.push(flags);
        body.push(1);
        for (kind, data) in attributes {
            let size = 4 + data.len();
            body.extend((size as u16).to_ne_bytes());
            body.extend(kind.to_ne_bytes());
            body.extend(*data);
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }
        let mut out = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        out.extend(RTM_NEWNEIGH.to_ne_bytes());
        out.extend([0u8; 10]);
        out.extend(body);
        out
    }

    #[test]
    fn neighbours_are_read_from_the_kernels_answer() {
        let mut ages = Vec::new();
        for n in [100u32, 200, 300, 1] {
            ages.extend(n.to_ne_bytes());
        }
        let mut buffer = message(
            AF_INET,
            2,
            0x02,
            0,
            &[
                (1, &[192, 0, 2, 1]),
                (2, &[0x52, 0x54, 0, 0x12, 0x34, 0x56]),
                (3, &ages),
            ],
        );
        let v6: [u8; 16] = "fe80::1".parse::<Ipv6Addr>().unwrap().octets();
        buffer.extend(message(AF_INET6, 2, 0x04, 0x80, &[(1, &v6)]));
        // A bridge's entry is not a neighbour on a network.
        buffer.extend(message(7, 3, 0x80, 0, &[]));
        let mut done = 16u32.to_ne_bytes().to_vec();
        done.extend(NLMSG_DONE.to_ne_bytes());
        done.extend([0u8; 10]);
        buffer.extend(done);

        let mut found = Vec::new();
        assert!(neighbours(&buffer, &mut found).unwrap());
        assert_eq!(found.len(), 2);
        let names = HashMap::from([(2, "eth0".to_string())]);
        let entries: Vec<Value> = found
            .iter()
            .map(|one| neighbour_entry(one, &names, 1_000_000, 10.0))
            .collect();
        forensickle_parsers::assert_declared_fields("arp_cache", &NEIGHBOUR_FIELDS, &entries);
        assert_eq!(entries[0]["address"], "192.0.2.1");
        assert_eq!(entries[0]["mac"], "52:54:00:12:34:56");
        assert_eq!(entries[0]["interface"], "eth0");
        assert_eq!(entries[0]["flags"], json!(["reachable"]));
        assert_eq!(entries[0]["last_confirmed"], 999_000);
        assert_eq!(entries[0]["last_used"], 998_000);
        assert_eq!(entries[0]["last_updated"], 997_000);
        assert_eq!(entries[0]["permanent"], false);
        assert_eq!(entries[1]["family"], "ipv6");
        assert_eq!(entries[1]["mac"], Value::Null);
        assert_eq!(entries[1]["is_router"], true);
        assert_eq!(entries[1]["flags"], json!(["stale", "router"]));
        assert_eq!(entries[1]["last_used"], Value::Null);

        let mut refused = 36u32.to_ne_bytes().to_vec();
        refused.extend(NLMSG_ERROR.to_ne_bytes());
        refused.extend([0u8; 10]);
        refused.extend((-1i32).to_ne_bytes());
        refused.extend([0u8; 16]);
        assert!(neighbours(&refused, &mut Vec::new()).is_err());
    }

    #[test]
    fn an_interface_is_read_from_its_folder() {
        let root = std::env::temp_dir().join(format!("fs-net-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let eth = root.join("eth0");
        std::fs::create_dir_all(eth.join("statistics")).unwrap();
        for (name, value) in [
            ("ifindex", "2"),
            ("type", "1"),
            ("address", "52:54:00:12:34:56"),
            ("flags", "0x1103"),
            ("mtu", "1500"),
            ("operstate", "up"),
            ("statistics/rx_bytes", "5000000000"),
            ("statistics/tx_bytes", "20"),
            ("statistics/rx_packets", "3"),
            ("statistics/tx_packets", "4"),
        ] {
            std::fs::write(eth.join(name), format!("{value}\n")).unwrap();
        }
        let lo = root.join("lo");
        std::fs::create_dir_all(&lo).unwrap();
        std::fs::write(lo.join("ifindex"), "1\n").unwrap();
        std::fs::write(lo.join("flags"), "0x9\n").unwrap();
        let live = HashMap::from([(
            "eth0".to_string(),
            Live {
                flags: Some(0x1_1143),
                addresses: vec![("192.0.2.10".parse().unwrap(), 24)],
            },
        )]);
        let entries = interfaces(&root, &live).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        forensickle_parsers::assert_declared_fields(
            "network_interfaces",
            &INTERFACE_FIELDS,
            &entries,
        );
        assert_eq!(entries[0]["name"], "lo");
        assert_eq!(entries[0]["loopback"], true);
        assert_eq!(entries[0]["running"], false);
        let eth = &entries[1];
        assert_eq!(eth["interface_index"], 2);
        assert_eq!(eth["mac_address"], "52:54:00:12:34:56");
        assert_eq!(
            eth["flags"],
            json!([
                "up",
                "broadcast",
                "running",
                "promiscuous",
                "multicast",
                "lower_up"
            ])
        );
        assert_eq!(eth["running"], true);
        assert_eq!(eth["ip_addresses"], json!(["192.0.2.10"]));
        assert_eq!(eth["prefix_lengths"], json!([24]));
        assert_eq!(eth["bytes_received"], 5_000_000_000u64);
        assert_eq!(eth["operational_state"], "up");
    }
}
