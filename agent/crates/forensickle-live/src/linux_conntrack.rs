//! `connection_tracking`: the connections the kernel's firewall is
//! tracking now, as `conntrack -L` lists them. The table keeps a
//! connection for some time after it ends (two minutes after a TCP close,
//! up to five days for an established one left idle), so it shows
//! connections `network_connections` no longer can: one a program made
//! and closed, one through the machine to another (forwarded or NATed),
//! one to a container.
//!
//! Read from the kernel over netlink (ctnetlink), which every kernel with
//! connection tracking answers, `/proc/net/nf_conntrack` or not. Needs
//! root, and the `nf_conntrack` module loaded (it is wherever a firewall
//! or Docker is).
//!
//! One entry for each tracked connection:
//!   family              `ipv4` or `ipv6`
//!   protocol            `tcp`, `udp`, `icmp`, `ipv6-icmp`, `sctp`, `gre`,
//!                       or the number
//!   state               a TCP connection's state (`ESTABLISHED`,
//!                       `TIME_WAIT`...)
//!   timeout             seconds before the kernel forgets it
//!   source, destination, source_port, destination_port
//!                       the connection as it was opened
//!   reply_source, reply_destination, reply_source_port,
//!   reply_destination_port   as the answers come back: where they differ
//!                       from the opening, the connection was translated
//!   nat                 `snat`, `dnat` or both, where translated
//!   status              the kernel's marks: `ASSURED`, `UNREPLIED` (no
//!                       answer seen), `CONFIRMED`, `SRC_NAT`...
//!   icmp_type, icmp_code, icmp_id   of an ICMP exchange
//!   mark, zone, id      the firewall's mark, the zone, the kernel's id
//!   packets, bytes, reply_packets, reply_bytes
//!                       counted where `nf_conntrack_acct` is on
//!   started             when it began, UTC epoch ms, where
//!                       `nf_conntrack_timestamp` is on

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::net::IpAddr;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "family",
    "protocol",
    "state",
    "timeout",
    "source",
    "destination",
    "source_port",
    "destination_port",
    "reply_source",
    "reply_destination",
    "reply_source_port",
    "reply_destination_port",
    "nat",
    "status",
    "icmp_type",
    "icmp_code",
    "icmp_id",
    "mark",
    "zone",
    "id",
    "packets",
    "bytes",
    "reply_packets",
    "reply_bytes",
    "started",
];

/// Each attribute of a netlink message: its type (the nested and byte
/// order marks taken off) and its payload.
fn attributes(mut bytes: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while bytes.len() >= 4 {
        let length = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
        let kind = u16::from_ne_bytes([bytes[2], bytes[3]]) & 0x3fff;
        if length < 4 || length > bytes.len() {
            break;
        }
        out.push((kind, &bytes[4..length]));
        let padded = (length + 3) & !3;
        bytes = &bytes[padded.min(bytes.len())..];
    }
    out
}

fn find<'a>(attributes: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    attributes.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v)
}

fn be16(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(..2)?.try_into().ok()?))
}

fn be32(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?))
}

fn be64(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(..8)?.try_into().ok()?))
}

fn protocol_name(number: u8) -> String {
    match number {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        33 => "dccp".into(),
        47 => "gre".into(),
        58 => "ipv6-icmp".into(),
        132 => "sctp".into(),
        136 => "udplite".into(),
        other => other.to_string(),
    }
}

const TCP_STATES: [&str; 10] = [
    "NONE",
    "SYN_SENT",
    "SYN_RECV",
    "ESTABLISHED",
    "FIN_WAIT",
    "CLOSE_WAIT",
    "LAST_ACK",
    "TIME_WAIT",
    "CLOSE",
    "SYN_SENT2",
];

const STATUS: [(u32, &str); 12] = [
    (1 << 0, "EXPECTED"),
    (1 << 2, "ASSURED"),
    (1 << 3, "CONFIRMED"),
    (1 << 4, "SRC_NAT"),
    (1 << 5, "DST_NAT"),
    (1 << 9, "DYING"),
    (1 << 10, "FIXED_TIMEOUT"),
    (1 << 11, "TEMPLATE"),
    (1 << 12, "UNTRACKED"),
    (1 << 13, "HELPER"),
    (1 << 14, "OFFLOAD"),
    (1 << 15, "HW_OFFLOAD"),
];

/// A tuple: the addresses (`CTA_TUPLE_IP`) and the protocol's numbers
/// (`CTA_TUPLE_PROTO`), written into `entry` under `prefix`.
fn tuple(bytes: &[u8], prefix: &str, entry: &mut Map<String, Value>) -> Option<u8> {
    let parts = attributes(bytes);
    let mut protocol = None;
    if let Some(ip) = find(&parts, 1) {
        let ip = attributes(ip);
        let address = |kind: u16| -> Option<String> {
            let raw = find(&ip, kind)?;
            Some(match raw.len() {
                4 => IpAddr::from(<[u8; 4]>::try_from(raw).ok()?).to_string(),
                16 => IpAddr::from(<[u8; 16]>::try_from(raw).ok()?).to_string(),
                _ => return None,
            })
        };
        let source = address(1).or_else(|| address(3));
        let destination = address(2).or_else(|| address(4));
        if prefix.is_empty() {
            let family = match find(&ip, 1).or_else(|| find(&ip, 3)).map(<[u8]>::len) {
                Some(4) => Some("ipv4"),
                Some(16) => Some("ipv6"),
                _ => None,
            };
            entry.insert("family".into(), json!(family));
        }
        entry.insert(format!("{prefix}source"), json!(source));
        entry.insert(format!("{prefix}destination"), json!(destination));
    }
    if let Some(proto) = find(&parts, 2) {
        let proto = attributes(proto);
        protocol = find(&proto, 1).and_then(|b| b.first().copied());
        entry.insert(
            format!("{prefix}source_port"),
            json!(find(&proto, 2).and_then(be16)),
        );
        entry.insert(
            format!("{prefix}destination_port"),
            json!(find(&proto, 3).and_then(be16)),
        );
        if prefix.is_empty() {
            let icmp = |v4: u16, v6: u16| find(&proto, v4).or_else(|| find(&proto, v6));
            entry.insert("icmp_id".into(), json!(icmp(4, 7).and_then(be16)));
            entry.insert(
                "icmp_type".into(),
                json!(icmp(5, 8).and_then(|b| b.first().copied())),
            );
            entry.insert(
                "icmp_code".into(),
                json!(icmp(6, 9).and_then(|b| b.first().copied())),
            );
        }
    }
    protocol
}

/// One tracked connection, from the attributes after its `nfgenmsg`.
fn connection(payload: &[u8]) -> Value {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert((*field).to_string(), Value::Null);
    }
    let parts = attributes(payload);
    let protocol = find(&parts, 1).and_then(|t| tuple(t, "", &mut entry));
    if let Some(reply) = find(&parts, 2) {
        tuple(reply, "reply_", &mut entry);
    }
    entry.insert("protocol".into(), json!(protocol.map(protocol_name)));
    let status = find(&parts, 3).and_then(be32).unwrap_or(0);
    let mut words: Vec<&str> = STATUS
        .iter()
        .filter(|(bit, _)| status & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    if status & (1 << 1) == 0 {
        words.insert(0, "UNREPLIED");
    }
    entry.insert("status".into(), json!(words));
    let mut nat = Vec::new();
    if status & (1 << 4) != 0 {
        nat.push("snat");
    }
    if status & (1 << 5) != 0 {
        nat.push("dnat");
    }
    entry.insert(
        "nat".into(),
        json!((!nat.is_empty()).then(|| nat.join(","))),
    );
    let state = find(&parts, 4)
        .map(attributes)
        .and_then(|info| find(&info, 1).map(attributes))
        .and_then(|tcp| find(&tcp, 1).and_then(|b| b.first().copied()))
        .and_then(|state| TCP_STATES.get(state as usize).copied());
    entry.insert("state".into(), json!(state));
    entry.insert("timeout".into(), json!(find(&parts, 7).and_then(be32)));
    entry.insert("mark".into(), json!(find(&parts, 8).and_then(be32)));
    entry.insert("id".into(), json!(find(&parts, 12).and_then(be32)));
    entry.insert("zone".into(), json!(find(&parts, 18).and_then(be16)));
    for (kind, prefix) in [(9u16, ""), (10, "reply_")] {
        if let Some(counters) = find(&parts, kind) {
            let counters = attributes(counters);
            entry.insert(
                format!("{prefix}packets"),
                json!(find(&counters, 1).and_then(be64)),
            );
            entry.insert(
                format!("{prefix}bytes"),
                json!(find(&counters, 2).and_then(be64)),
            );
        }
    }
    if let Some(times) = find(&parts, 20) {
        let times = attributes(times);
        let started = find(&times, 1)
            .and_then(be64)
            .map(|ns| (ns / 1_000_000) as i64);
        entry.insert("started".into(), json!(started));
    }
    Value::Object(entry)
}

/// The connections in one buffer of the kernel's answer; true once it
/// says it is done.
fn read_answer(buffer: &[u8], out: &mut Vec<Value>) -> Result<bool, String> {
    let mut at = 0;
    while at + 16 <= buffer.len() {
        let length = u32::from_ne_bytes(buffer[at..at + 4].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(buffer[at + 4..at + 6].try_into().unwrap());
        if length < 16 || at + length > buffer.len() {
            return Err("the kernel's answer was cut short".into());
        }
        let body = &buffer[at + 16..at + length];
        match kind {
            3 => return Ok(true), // NLMSG_DONE
            2 => {
                // NLMSG_ERROR: an error number, 0 for an acknowledgement.
                let code = body
                    .get(..4)
                    .map(|b| i32::from_ne_bytes(b.try_into().unwrap()))
                    .unwrap_or(0);
                if code != 0 {
                    return Err(format!(
                        "the kernel refused: {}",
                        std::io::Error::from_raw_os_error(-code)
                    ));
                }
            }
            _ if kind >> 8 == 1 && body.len() >= 4 => out.push(connection(&body[4..])),
            _ => {}
        }
        at += (length + 3) & !3;
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
fn dump() -> Result<Vec<Value>, String> {
    // SAFETY: plain calls on a socket this function owns and closes.
    unsafe {
        let socket = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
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

#[cfg(target_os = "linux")]
unsafe fn ask(socket: i32) -> Result<Vec<Value>, String> {
    // A netlink header asking ctnetlink (subsystem 1) to list every
    // connection (`IPCTNL_MSG_CT_GET`), then an `nfgenmsg` for every
    // family.
    let mut request = [0u8; 20];
    request[0..4].copy_from_slice(&20u32.to_ne_bytes());
    request[4..6].copy_from_slice(&0x0101u16.to_ne_bytes());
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
    let mut buffer = vec![0u8; 1 << 17];
    for _ in 0..1_000_000 {
        let got = libc::recv(socket, buffer.as_mut_ptr().cast(), buffer.len(), 0);
        if got < 0 {
            return Err(format!(
                "the answer could not be read: {}",
                std::io::Error::last_os_error()
            ));
        }
        if got == 0 || read_answer(&buffer[..got as usize], &mut out)? {
            return Ok(out);
        }
    }
    Err("the kernel's answer did not end".into())
}

#[cfg(not(target_os = "linux"))]
fn dump() -> Result<Vec<Value>, String> {
    Err("connection tracking is Linux's".into())
}

pub struct ConnectionTracking;

impl LiveCollector for ConnectionTracking {
    fn artifact_id(&self) -> &'static str {
        "connection_tracking"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        dump().map_err(LiveError::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(((payload.len() + 4) as u16).to_ne_bytes());
        out.extend(kind.to_ne_bytes());
        out.extend(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn nested(kind: u16, parts: &[Vec<u8>]) -> Vec<u8> {
        attribute(kind | 0x8000, &parts.concat())
    }

    fn tuple(source: [u8; 4], destination: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        vec![
            nested(1, &[attribute(1, &source), attribute(2, &destination)]),
            nested(
                2,
                &[
                    attribute(1, &[6]),
                    attribute(2 | 0x4000, &sport.to_be_bytes()),
                    attribute(3 | 0x4000, &dport.to_be_bytes()),
                ],
            ),
        ]
        .concat()
    }

    #[test]
    fn a_translated_tcp_connection() {
        let message = [
            attribute(
                1 | 0x8000,
                &tuple([192, 0, 2, 7], [198, 51, 100, 4], 51000, 443),
            ),
            attribute(
                2 | 0x8000,
                &tuple([198, 51, 100, 4], [192, 0, 2, 1], 443, 61000),
            ),
            attribute(
                3,
                &((1u32 << 1) | (1 << 2) | (1 << 3) | (1 << 4)).to_be_bytes(),
            ),
            nested(4, &[nested(1, &[attribute(1, &[3])])]),
            attribute(7, &431_999u32.to_be_bytes()),
            attribute(8, &0u32.to_be_bytes()),
            attribute(12, &77u32.to_be_bytes()),
            nested(
                9,
                &[
                    attribute(1, &10u64.to_be_bytes()),
                    attribute(2, &1500u64.to_be_bytes()),
                ],
            ),
        ]
        .concat();
        let entry = connection(&message);
        assert_eq!(entry["family"], "ipv4");
        assert_eq!(entry["protocol"], "tcp");
        assert_eq!(entry["state"], "ESTABLISHED");
        assert_eq!(entry["source"], "192.0.2.7");
        assert_eq!(entry["destination_port"], 443);
        assert_eq!(entry["reply_destination"], "192.0.2.1");
        assert_eq!(entry["reply_destination_port"], 61000);
        assert_eq!(entry["nat"], "snat");
        assert_eq!(entry["status"], json!(["ASSURED", "CONFIRMED", "SRC_NAT"]));
        assert_eq!(entry["timeout"], 431_999);
        assert_eq!(entry["id"], 77);
        assert_eq!(entry["packets"], 10);
        assert_eq!(entry["bytes"], 1500);
        assert_eq!(entry["reply_packets"], Value::Null);
        assert_eq!(entry.as_object().unwrap().len(), FIELDS.len());
    }

    #[test]
    fn the_answer_ends_and_errors_are_told() {
        let mut done = vec![0u8; 20];
        done[0..4].copy_from_slice(&20u32.to_ne_bytes());
        done[4..6].copy_from_slice(&3u16.to_ne_bytes());
        assert_eq!(read_answer(&done, &mut Vec::new()), Ok(true));
        let mut refused = vec![0u8; 36];
        refused[0..4].copy_from_slice(&36u32.to_ne_bytes());
        refused[4..6].copy_from_slice(&2u16.to_ne_bytes());
        refused[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert!(read_answer(&refused, &mut Vec::new()).is_err());
    }
}
