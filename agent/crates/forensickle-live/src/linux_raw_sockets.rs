//! `raw_sockets`: the packet and raw sockets open now, as `ss -0a` and
//! `ss -wa` list them, with the processes that hold each. A packet socket
//! sees every frame on an interface, below the firewall: sniffers open
//! them, and so do backdoors that wait for a magic packet (BPFDoor and
//! its kind) without listening on any port. A raw socket sends and takes
//! IP packets of one protocol, ICMP most often, which tunnels and
//! scanners use.
//!
//! One entry for each socket and process holding it:
//!   family              `packet`, `raw` or `raw6`
//!   type                `raw` (whole frames) or `dgram` (without the
//!                       link header), for a packet socket
//!   protocol            what it takes: for a packet socket the frame
//!                       type (`all`, `ip`, `ipv6`, `arp`, `lldp`, or the
//!                       number in hexadecimal); for a raw socket the IP
//!                       protocol (`icmp`, `ipv6-icmp`, `tcp`, `udp`, or
//!                       the number)
//!   interface           the interface a packet socket is bound to; empty
//!                       for all
//!   running             a packet socket that is taking frames
//!   local_address, remote_address   a raw socket's addresses; empty
//!                       where unbound
//!   state               a raw socket's state, as `ss` gives it
//!   uid                 the account that opened it
//!   inode               the kernel's number for the socket
//!   pid, fd, process_name, process_path, command_line,
//!   process_parent_pid, process_user   the holder, as in the process list
//!
//! A filter a socket has attached (the BPF program a sniffer or BPFDoor
//! sets) is not given: the kernel says it only through a netlink query.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::processes;
use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "family",
    "type",
    "protocol",
    "interface",
    "running",
    "local_address",
    "remote_address",
    "state",
    "uid",
    "inode",
    "pid",
    "fd",
    "process_name",
    "process_path",
    "command_line",
    "process_parent_pid",
    "process_user",
];

#[derive(Debug, Default, PartialEq)]
struct Socket {
    family: &'static str,
    kind: Option<&'static str>,
    protocol: String,
    interface: Option<u32>,
    running: Option<bool>,
    local: Option<String>,
    remote: Option<String>,
    state: Option<&'static str>,
    uid: Option<u32>,
    inode: u64,
}

fn frame_type(number: u32) -> String {
    match number {
        0x0003 => "all".into(),
        0x0800 => "ip".into(),
        0x86dd => "ipv6".into(),
        0x0806 => "arp".into(),
        0x88cc => "lldp".into(),
        0x8035 => "rarp".into(),
        0x888e => "eapol".into(),
        other => format!("0x{other:04x}"),
    }
}

fn ip_protocol(number: u32) -> String {
    match number {
        1 => "icmp".into(),
        2 => "igmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        47 => "gre".into(),
        58 => "ipv6-icmp".into(),
        112 => "vrrp".into(),
        255 => "raw".into(),
        other => other.to_string(),
    }
}

/// `sk RefCnt Type Proto Iface R Rmem User Inode`.
fn packet_line(text: &str) -> Option<Socket> {
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.len() < 9 {
        return None;
    }
    let kind = match words[2].parse::<u32>().ok()? {
        3 => "raw",
        2 => "dgram",
        _ => "other",
    };
    let interface = words[4].parse::<u32>().ok()?;
    Some(Socket {
        family: "packet",
        kind: Some(kind),
        protocol: frame_type(u32::from_str_radix(words[3], 16).ok()?),
        interface: (interface != 0).then_some(interface),
        running: Some(words[5] == "1"),
        uid: words[7].parse().ok(),
        inode: words[8].parse().ok()?,
        ..Socket::default()
    })
}

/// An address as `/proc/net/raw` writes it: the bytes of each 32-bit word
/// in the machine's order (little-endian here).
fn address(hex: &str) -> Option<IpAddr> {
    let words: Vec<u32> = (0..hex.len() / 8)
        .map(|i| u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).map(u32::from_be))
        .collect::<Result<_, _>>()
        .ok()?;
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes.as_slice()).ok()?,
        ))),
        _ => None,
    }
}

/// `sl local rem st tx:rx tr:when retrnsmt uid timeout inode ...`; the
/// "port" of a raw socket is its protocol.
fn raw_line(text: &str, family: &'static str) -> Option<Socket> {
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.len() < 10 {
        return None;
    }
    let (local, protocol) = words[1].split_once(':')?;
    let (remote, _) = words[2].split_once(':')?;
    let local = address(local)?;
    let remote = address(remote)?;
    let state = match u32::from_str_radix(words[3], 16).ok()? {
        1 => "ESTAB",
        7 => "UNCONN",
        _ => "OTHER",
    };
    Some(Socket {
        family,
        protocol: ip_protocol(u32::from_str_radix(protocol, 16).ok()?),
        local: (!local.is_unspecified()).then(|| local.to_string()),
        remote: (!remote.is_unspecified()).then(|| remote.to_string()),
        state: Some(state),
        uid: words[7].parse().ok(),
        inode: words[9].parse().ok()?,
        ..Socket::default()
    })
}

fn interfaces() -> HashMap<u32, String> {
    let mut names = HashMap::new();
    let Ok(listing) = std::fs::read_dir("/sys/class/net") else {
        return names;
    };
    for interface in listing.flatten() {
        if let Ok(index) = std::fs::read_to_string(interface.path().join("ifindex")) {
            if let Ok(index) = index.trim().parse::<u32>() {
                names.insert(index, interface.file_name().to_string_lossy().into_owned());
            }
        }
    }
    names
}

pub struct RawSockets;

impl LiveCollector for RawSockets {
    fn artifact_id(&self) -> &'static str {
        "raw_sockets"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut sockets = Vec::new();
        let mut read_any = false;
        let tables: [(&str, &'static str); 3] = [
            ("/proc/net/packet", "packet"),
            ("/proc/net/raw", "raw"),
            ("/proc/net/raw6", "raw6"),
        ];
        for (file, family) in tables {
            let Ok(table) = std::fs::read_to_string(file) else {
                continue;
            };
            read_any = true;
            for text in table.lines().skip(1) {
                let socket = if family == "packet" {
                    packet_line(text)
                } else {
                    raw_line(text, family)
                };
                sockets.extend(socket);
            }
        }
        if !read_any {
            return Err(LiveError::Failed(
                "could not read /proc/net/packet or /proc/net/raw".into(),
            ));
        }
        let held = crate::linux_unix_sockets::holders();
        let processes = processes::summaries();
        let names = interfaces();
        let mut entries = Vec::new();
        for socket in sockets {
            let owners: Vec<Option<(u32, u32)>> = match held.get(&socket.inode) {
                Some(owners) => owners.iter().copied().map(Some).collect(),
                None => vec![None],
            };
            for owner in owners {
                let process = owner.and_then(|(pid, _)| processes.get(&pid));
                entries.push(json!({
                    "family": socket.family,
                    "type": socket.kind,
                    "protocol": socket.protocol,
                    "interface": socket.interface.map(|i| names.get(&i).cloned().unwrap_or_else(|| i.to_string())),
                    "running": socket.running,
                    "local_address": socket.local,
                    "remote_address": socket.remote,
                    "state": socket.state,
                    "uid": socket.uid,
                    "inode": socket.inode,
                    "pid": owner.map(|(pid, _)| pid),
                    "fd": owner.map(|(_, fd)| fd),
                    "process_name": process.map(|p| p.name.as_str()),
                    "process_path": process.and_then(|p| p.path.as_deref()),
                    "command_line": process.and_then(|p| p.command_line.as_deref()),
                    "process_parent_pid": process.and_then(|p| p.parent_pid),
                    "process_user": process.and_then(|p| p.user.as_deref()),
                }));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_and_raw_lines() {
        let lldp = packet_line("0000000000000000 3      3    88cc   2     1 0      998    7296  ")
            .unwrap();
        assert_eq!(lldp.family, "packet");
        assert_eq!(lldp.kind, Some("raw"));
        assert_eq!(lldp.protocol, "lldp");
        assert_eq!(lldp.interface, Some(2));
        assert_eq!(lldp.running, Some(true));
        assert_eq!(lldp.uid, Some(998));
        assert_eq!(lldp.inode, 7296);
        let sniffer =
            packet_line("0000000000000000 3      3    0003   0     1 0      0      9").unwrap();
        assert_eq!(sniffer.protocol, "all");
        assert_eq!(sniffer.interface, None);
        assert!(
            packet_line("sk               RefCnt Type Proto  Iface R Rmem   User   Inode")
                .is_none()
        );

        let icmp6 = raw_line(
            "   22: 00000000000000000000000000000000:003A 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   998        0 7304 2 0000000000000000 0",
            "raw6",
        )
        .unwrap();
        assert_eq!(icmp6.protocol, "ipv6-icmp");
        assert_eq!(icmp6.local, None);
        assert_eq!(icmp6.state, Some("UNCONN"));
        assert_eq!(icmp6.uid, Some(998));
        assert_eq!(icmp6.inode, 7304);
        let icmp = raw_line(
            "    1: 0100007F:0001 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4242 2 0000000000000000 0",
            "raw",
        )
        .unwrap();
        assert_eq!(icmp.protocol, "icmp");
        assert_eq!(icmp.local.as_deref(), Some("127.0.0.1"));
    }
}
