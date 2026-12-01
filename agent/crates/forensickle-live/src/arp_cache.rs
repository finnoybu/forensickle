//! The neighbour cache: which addresses on the local network this machine
//! has lately spoken to, and the hardware address of each.
//!
//! To send anything to an address on its own network a machine must first
//! learn the hardware (MAC) address behind it, and it keeps what it learns
//! for a while: the ARP cache for IPv4, the neighbour cache for IPv6. So the
//! table is a short memory of which local machines this one has been in
//! touch with, whatever the connection was, and one of the few places a
//! machine's own record ties an IP address to a network card.
//!
//! It is a memory of minutes, not days: entries not used again are dropped.
//!
//! Entry fields:
//!   interface_index, interface_alias
//!                    the network connection the neighbour was seen on, by
//!                    number and by the name Windows shows for it
//!   address          the neighbour's IP address
//!   family           ipv4 or ipv6
//!   mac              its hardware address, `aa:bb:cc:dd:ee:ff`; null where
//!                    none has been learned (an unreachable neighbour, or
//!                    an interface that has no hardware addresses)
//!   state            how fresh the entry is: `reachable` (confirmed
//!                    lately), `stale` (known, not confirmed lately),
//!                    `delay` and `probe` (being checked), `incomplete`
//!                    (asked, no answer yet), `unreachable`, or `permanent`
//!                    (set by hand or by Windows, never learned)
//!   is_router        true if the neighbour has said it routes traffic
//!   is_unreachable   true if Windows has marked it as not answering
//!   last_reachable_ms_ago
//!                    how long before collection Windows last had word
//!                    from it (or, for an unreachable one, last failed to);
//!                    null for a permanent entry
//!
//! Multicast and broadcast addresses appear as permanent entries: Windows
//! works their hardware addresses out, it does not learn them.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

pub struct ArpCache;

/// One row of the table, however it was read.
pub struct Neighbour {
    pub interface_index: u32,
    pub interface_alias: Option<String>,
    pub address: std::net::IpAddr,
    pub mac: Vec<u8>,
    pub state: i32,
    pub is_router: bool,
    pub is_unreachable: bool,
    pub last_reachable_ms_ago: u32,
}

const FIELDS: [&str; 9] = [
    "interface_index",
    "interface_alias",
    "address",
    "family",
    "mac",
    "state",
    "is_router",
    "is_unreachable",
    "last_reachable_ms_ago",
];

impl LiveCollector for ArpCache {
    fn artifact_id(&self) -> &'static str {
        "arp_cache"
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
            let neighbours = crate::win_arp::neighbours()
                .map_err(|e| LiveError::Failed(format!("cannot read the neighbour table: {e}")))?;
            Ok(neighbours.iter().map(entry).collect())
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "the neighbour cache is only read on Windows".into(),
        ))
    }
}

pub fn state_name(state: i32) -> String {
    match state {
        0 => "unreachable".to_string(),
        1 => "incomplete".to_string(),
        2 => "probe".to_string(),
        3 => "delay".to_string(),
        4 => "stale".to_string(),
        5 => "reachable".to_string(),
        6 => "permanent".to_string(),
        other => format!("unknown {other}"),
    }
}

pub fn mac_text(mac: &[u8]) -> Option<String> {
    // All zeros is what Windows holds for a neighbour that never answered.
    mac.iter().any(|&byte| byte != 0).then(|| {
        mac.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn entry(neighbour: &Neighbour) -> Value {
    json!({
        "interface_index": neighbour.interface_index,
        "interface_alias": neighbour.interface_alias,
        "address": neighbour.address.to_string(),
        "family": if neighbour.address.is_ipv4() { "ipv4" } else { "ipv6" },
        "mac": mac_text(&neighbour.mac),
        "state": state_name(neighbour.state),
        "is_router": neighbour.is_router,
        "is_unreachable": neighbour.is_unreachable,
        // A permanent entry was never heard from: Windows keeps a count
        // for it all the same, which says nothing.
        "last_reachable_ms_ago": (neighbour.state != 6).then_some(neighbour.last_reachable_ms_ago),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_neighbour_carries_the_declared_fields() {
        let learned = entry(&Neighbour {
            interface_index: 12,
            interface_alias: Some("Ethernet".into()),
            address: "192.168.1.1".parse().unwrap(),
            mac: vec![0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E],
            state: 5,
            is_router: true,
            is_unreachable: false,
            last_reachable_ms_ago: 1500,
        });
        assert_eq!(
            learned,
            json!({
                "interface_index": 12, "interface_alias": "Ethernet",
                "address": "192.168.1.1", "family": "ipv4", "mac": "00:1a:2b:3c:4d:5e",
                "state": "reachable", "is_router": true, "is_unreachable": false,
                "last_reachable_ms_ago": 1500,
            })
        );
        let asked = entry(&Neighbour {
            interface_index: 7,
            interface_alias: None,
            address: "fe80::1".parse().unwrap(),
            mac: Vec::new(),
            state: 1,
            is_router: false,
            is_unreachable: false,
            last_reachable_ms_ago: 0,
        });
        assert_eq!(asked["family"], "ipv6");
        assert_eq!(asked["mac"], Value::Null);
        assert_eq!(asked["state"], "incomplete");
        forensickle_parsers::assert_declared_fields("arp_cache", &FIELDS, &[learned, asked]);
        let fixed = entry(&Neighbour {
            interface_index: 1,
            interface_alias: None,
            address: "224.0.0.22".parse().unwrap(),
            mac: Vec::new(),
            state: 6,
            is_router: false,
            is_unreachable: false,
            last_reachable_ms_ago: 1_720_753_000,
        });
        assert_eq!(fixed["last_reachable_ms_ago"], Value::Null);
        assert_eq!(mac_text(&[0; 6]), None);
        assert_eq!(state_name(6), "permanent");
        assert_eq!(state_name(9), "unknown 9");
    }

    #[cfg(windows)]
    #[test]
    fn the_live_table_can_be_read() {
        let entries = ArpCache.collect().unwrap();
        forensickle_parsers::assert_declared_fields("arp_cache", &FIELDS, &entries);
        // Any machine with a network connection has the permanent entries
        // Windows makes for multicast, if nothing else.
        for entry in &entries {
            assert!(entry["address"]
                .as_str()
                .unwrap()
                .parse::<std::net::IpAddr>()
                .is_ok());
        }
    }
}
