//! `routing_table` on Windows: every route in effect at the moment of
//! collection, IPv4 and IPv6, read through the IP Helper interface (the
//! table `route print` and `Get-NetRoute` show).
//!
//! A route an intruder adds sends traffic for some addresses another way:
//! around a security device, through a machine of theirs, or nowhere, to
//! cut a machine off from its updates or its security service. One added
//! with `route -p` is kept across restarts as well (in the registry, under
//! `Tcpip\Parameters\PersistentRoutes`), and is in force here once it is.
//!
//! One entry for each route:
//!   family, destination, prefix_length
//!                   where the route is to; `0.0.0.0/0` is the default
//!   gateway         where traffic is sent; empty for what is reached
//!                   directly on the interface (`On-link`)
//!   interface_index, interface
//!                   the interface it goes out of, by number and by the
//!                   name Windows shows for it
//!   metric          the route's own metric, as stored. Windows adds the
//!                   interface's metric to it to choose between routes
//!   protocol        what made the route: `local` (from an address of the
//!                   machine's own), `netmgmt` (set by hand or by a
//!                   program, as `route add` and `New-NetRoute` do),
//!                   `dhcp`, `icmp` (a router's advertisement)...
//!   origin          `manual`, `well_known`, `dhcp`,
//!                   `router_advertisement` or `6to4`
//!   flags           `loopback`, `autoconfigure`, `publish`, `immortal`
//!   expires         UTC epoch ms when the route lapses; empty for one
//!                   that does not

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

pub struct WindowsRoutes;

/// One row of the table, however it was read.
pub struct Route {
    pub destination: std::net::IpAddr,
    pub prefix_length: u8,
    pub next_hop: std::net::IpAddr,
    pub interface_index: u32,
    pub interface: Option<String>,
    pub metric: u32,
    pub protocol: i32,
    pub origin: i32,
    pub loopback: bool,
    pub autoconfigure: bool,
    pub publish: bool,
    pub immortal: bool,
    /// Seconds the route is valid for; `u32::MAX` for always.
    pub valid_lifetime: u32,
}

const FIELDS: [&str; 11] = [
    "family",
    "destination",
    "prefix_length",
    "gateway",
    "interface_index",
    "interface",
    "metric",
    "protocol",
    "origin",
    "flags",
    "expires",
];

/// The name of what made a route (`NL_ROUTE_PROTOCOL`), or its number.
fn protocol_name(protocol: i32) -> String {
    match protocol {
        1 => "other",
        2 => "local",
        3 => "netmgmt",
        4 => "icmp",
        5 => "egp",
        6 => "ggp",
        7 => "hello",
        8 => "rip",
        9 => "is_is",
        10 => "es_is",
        11 => "cisco",
        12 => "bbn",
        13 => "ospf",
        14 => "bgp",
        15 => "idpr",
        16 => "eigrp",
        17 => "dvmrp",
        18 => "rpl",
        19 => "dhcp",
        10002 => "nt_autostatic",
        10006 => "nt_static",
        10007 => "nt_static_non_dod",
        other => return other.to_string(),
    }
    .to_string()
}

/// The name of where a route came from (`NL_ROUTE_ORIGIN`), or its number.
fn origin_name(origin: i32) -> String {
    match origin {
        0 => "manual",
        1 => "well_known",
        2 => "dhcp",
        3 => "router_advertisement",
        4 => "6to4",
        other => return other.to_string(),
    }
    .to_string()
}

pub fn route_entry(route: &Route, now_ms: i64) -> Value {
    let flags: Vec<&str> = [
        (route.loopback, "loopback"),
        (route.autoconfigure, "autoconfigure"),
        (route.publish, "publish"),
        (route.immortal, "immortal"),
    ]
    .iter()
    .filter(|(set, _)| *set)
    .map(|(_, name)| *name)
    .collect();
    json!({
        "family": if route.destination.is_ipv4() { "ipv4" } else { "ipv6" },
        "destination": route.destination.to_string(),
        "prefix_length": route.prefix_length,
        "gateway": (!route.next_hop.is_unspecified()).then(|| route.next_hop.to_string()),
        "interface_index": route.interface_index,
        "interface": route.interface,
        "metric": route.metric,
        "protocol": protocol_name(route.protocol),
        "origin": origin_name(route.origin),
        "flags": flags,
        "expires": (route.valid_lifetime != u32::MAX)
            .then(|| now_ms + i64::from(route.valid_lifetime) * 1000),
    })
}

impl LiveCollector for WindowsRoutes {
    fn artifact_id(&self) -> &'static str {
        "routing_table"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            let routes = native::routes().map_err(|e| {
                LiveError::Failed(format!("the routing table could not be read: {e}"))
            })?;
            Ok(routes.iter().map(|r| route_entry(r, now)).collect())
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "this routing table is only read on Windows".into(),
        ))
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod native {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::null_mut;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::SOCKADDR_INET;

    use super::Route;

    const AF_UNSPEC: u16 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;

    /// An address as the table holds it.
    fn address(at: &SOCKADDR_INET) -> Option<IpAddr> {
        // SAFETY: the family says which member of the union is in use.
        unsafe {
            match at.si_family {
                AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                    at.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                ))),
                AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(at.Ipv6.sin6_addr.u.Byte))),
                _ => None,
            }
        }
    }

    /// Every route Windows holds, for both families.
    pub fn routes() -> std::io::Result<Vec<Route>> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        // SAFETY: on success `table` points at a table Windows allocated,
        // which holds `NumEntries` rows one after another and is freed below.
        unsafe {
            let status = GetIpForwardTable2(AF_UNSPEC, &mut table);
            if status != 0 {
                return Err(std::io::Error::from_raw_os_error(status as i32));
            }
            let count = (*table).NumEntries as usize;
            let first: *const MIB_IPFORWARD_ROW2 = (*table).Table.as_ptr();
            let rows = std::slice::from_raw_parts(first, count);
            let mut out = Vec::with_capacity(count);
            for row in rows {
                let Some(destination) = address(&row.DestinationPrefix.Prefix) else {
                    continue;
                };
                let next_hop = address(&row.NextHop).unwrap_or(if destination.is_ipv4() {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                });
                out.push(Route {
                    destination,
                    prefix_length: row.DestinationPrefix.PrefixLength,
                    next_hop,
                    interface_index: row.InterfaceIndex,
                    interface: crate::win_arp::alias(&row.InterfaceLuid),
                    metric: row.Metric,
                    protocol: row.Protocol,
                    origin: row.Origin,
                    loopback: row.Loopback,
                    autoconfigure: row.AutoconfigureAddress,
                    publish: row.Publish,
                    immortal: row.Immortal,
                    valid_lifetime: row.ValidLifetime,
                });
            }
            FreeMibTable(table.cast());
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn route(destination: &str, prefix: u8, next_hop: &str) -> Route {
        Route {
            destination: destination.parse::<IpAddr>().unwrap(),
            prefix_length: prefix,
            next_hop: next_hop.parse::<IpAddr>().unwrap(),
            interface_index: 7,
            interface: Some("Ethernet".into()),
            metric: 0,
            protocol: 3,
            origin: 0,
            loopback: false,
            autoconfigure: false,
            publish: false,
            immortal: false,
            valid_lifetime: u32::MAX,
        }
    }

    #[test]
    fn a_route_is_given_with_what_made_it() {
        let mut default = route("0.0.0.0", 0, "192.0.2.1");
        default.autoconfigure = true;
        default.origin = 2;
        default.protocol = 19;
        default.valid_lifetime = 3600;
        let on_link = route("192.0.2.0", 24, "0.0.0.0");
        let mut added = route("198.51.100.0", 24, "192.0.2.66");
        added.metric = 5;
        let v6 = route("fe80::", 64, "::");
        let now = 1_798_000_000_000;
        let entries: Vec<Value> = [&default, &on_link, &added, &v6]
            .iter()
            .map(|r| route_entry(r, now))
            .collect();
        forensickle_parsers::assert_declared_fields("routing_table", &FIELDS, &entries);
        assert_eq!(entries[0]["gateway"], "192.0.2.1");
        assert_eq!(entries[0]["protocol"], "dhcp");
        assert_eq!(entries[0]["origin"], "dhcp");
        assert_eq!(entries[0]["flags"], json!(["autoconfigure"]));
        assert_eq!(entries[0]["expires"], json!(now + 3_600_000));
        assert_eq!(entries[1]["gateway"], Value::Null);
        assert_eq!(entries[1]["expires"], Value::Null);
        assert_eq!(entries[2]["protocol"], "netmgmt");
        assert_eq!(entries[2]["origin"], "manual");
        assert_eq!(entries[2]["metric"], 5);
        assert_eq!(entries[2]["interface"], "Ethernet");
        assert_eq!(entries[3]["family"], "ipv6");
        assert_eq!(entries[3]["prefix_length"], 64);
        assert_eq!(protocol_name(99), "99");
    }
}
