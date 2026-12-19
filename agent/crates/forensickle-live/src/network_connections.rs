//! Open TCP and UDP sockets, with the process that owns each.
//!
//! Entry fields:
//!   protocol                       tcp, tcp6, udp or udp6
//!   local_address, local_port
//!   remote_address, remote_port    null for UDP, which has no peer
//!   state                          TCP state (LISTEN, ESTABLISHED, ...); null for UDP
//!   created                        when the socket was bound, UTC epoch ms
//!   pid, process_name, process_path, command_line
//!   process_parent_pid, process_user
//!   process_md5 ... process_signature_catalog
//!                                  hashes and signature of the owning
//!                                  program, as in the process list
//!
//! A socket shared by several processes is reported once per process. The
//! bind time and the signature fields are null on macOS and Linux.

use std::net::IpAddr;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::exe::{self, Facts};
use crate::processes;
use crate::{LiveCollector, LiveError};

pub struct NetworkConnections;

/// One socket, however the platform reported it.
pub struct Socket {
    pub protocol: &'static str,
    pub local_address: IpAddr,
    pub local_port: u16,
    pub remote_address: Option<IpAddr>,
    pub remote_port: Option<u16>,
    /// Conventional netstat spelling, the same on every platform.
    pub state: Option<&'static str>,
    pub pid: Option<u32>,
    pub created: Option<i64>,
}

impl LiveCollector for NetworkConnections {
    fn artifact_id(&self) -> &'static str {
        "network_connections"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "protocol",
            "local_address",
            "local_port",
            "remote_address",
            "remote_port",
            "state",
            "created",
            "pid",
            "process_name",
            "process_path",
            "command_line",
            "process_parent_pid",
            "process_user",
            "process_md5",
            "process_sha1",
            "process_sha256",
            "process_signature_status",
            "process_signature_error",
            "process_signer_subject",
            "process_signer_issuer",
            "process_signer_serial",
            "process_signature_program_name",
            "process_signature_publisher_link",
            "process_signature_more_info_link",
            "process_signature_timestamp",
            "process_signature_catalog",
        ]
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let sockets = sockets()?;
        let processes = processes::summaries();
        let facts = exe::examine(
            sockets
                .iter()
                .filter_map(|s| processes.get(&s.pid?)?.file()),
        );
        let unknown = Facts::default();

        Ok(sockets
            .into_iter()
            .map(|socket| {
                let process = socket.pid.and_then(|pid| processes.get(&pid));
                let path = process.and_then(|p| p.path.as_deref());
                let mut entry = json!({
                    "protocol": socket.protocol,
                    "local_address": socket.local_address.to_string(),
                    "local_port": socket.local_port,
                    "remote_address": socket.remote_address.map(|a| a.to_string()),
                    "remote_port": socket.remote_port,
                    "state": socket.state,
                    "created": socket.created,
                    "pid": socket.pid,
                    "process_name": process.map(|p| p.name.as_str()),
                    "process_path": path,
                    "command_line": process.and_then(|p| p.command_line.as_deref()),
                    "process_parent_pid": process.and_then(|p| p.parent_pid),
                    "process_user": process.and_then(|p| p.user.as_deref()),
                });
                if let Value::Object(object) = &mut entry {
                    process
                        .and_then(|p| p.file())
                        .and_then(|p| facts.get(p))
                        .unwrap_or(&unknown)
                        .write(object, "process_");
                }
                entry
            })
            .collect())
    }
}

fn sockets() -> Result<Vec<Socket>, LiveError> {
    #[cfg(windows)]
    {
        crate::win_net::sockets()
            .map_err(|e| LiveError::Failed(format!("could not read the socket table: {e}")))
    }
    #[cfg(not(windows))]
    {
        sockets_portable()
    }
}

#[cfg(not(windows))]
fn sockets_portable() -> Result<Vec<Socket>, LiveError> {
    use netstat2::{
        get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState,
    };

    let found = get_sockets_info(
        AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
        ProtocolFlags::TCP | ProtocolFlags::UDP,
    )
    .map_err(|e| LiveError::Failed(format!("could not read the socket table: {e}")))?;

    let mut out = Vec::new();
    for socket in found {
        // A socket with no owner the OS will name is still reported.
        let owners: Vec<Option<u32>> = if socket.associated_pids.is_empty() {
            vec![None]
        } else {
            socket.associated_pids.iter().copied().map(Some).collect()
        };
        for pid in owners {
            out.push(match &socket.protocol_socket_info {
                ProtocolSocketInfo::Tcp(tcp) => Socket {
                    protocol: if tcp.local_addr.is_ipv6() {
                        "tcp6"
                    } else {
                        "tcp"
                    },
                    local_address: tcp.local_addr,
                    local_port: tcp.local_port,
                    remote_address: Some(tcp.remote_addr),
                    remote_port: Some(tcp.remote_port),
                    state: Some(match tcp.state {
                        TcpState::Closed => "CLOSED",
                        TcpState::Listen => "LISTEN",
                        TcpState::SynSent => "SYN_SENT",
                        TcpState::SynReceived => "SYN_RECV",
                        TcpState::Established => "ESTABLISHED",
                        TcpState::FinWait1 => "FIN_WAIT1",
                        TcpState::FinWait2 => "FIN_WAIT2",
                        TcpState::CloseWait => "CLOSE_WAIT",
                        TcpState::Closing => "CLOSING",
                        TcpState::LastAck => "LAST_ACK",
                        TcpState::TimeWait => "TIME_WAIT",
                        TcpState::DeleteTcb => "DELETE_TCB",
                        TcpState::Unknown => "UNKNOWN",
                    }),
                    pid,
                    created: None,
                },
                ProtocolSocketInfo::Udp(udp) => Socket {
                    protocol: if udp.local_addr.is_ipv6() {
                        "udp6"
                    } else {
                        "udp"
                    },
                    local_address: udp.local_addr,
                    local_port: udp.local_port,
                    remote_address: None,
                    remote_port: None,
                    state: None,
                    pid,
                    created: None,
                },
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    /// Writes what is collected now to the file `FS_DUMP` names: for
    /// setting it beside another tool's reading by hand.
    #[test]
    #[ignore]
    fn dump() {
        if let Ok(path) = std::env::var("FS_DUMP") {
            let entries = NetworkConnections.collect().unwrap();
            std::fs::write(path, serde_json::to_vec(&entries).unwrap()).unwrap();
        }
    }

    #[test]
    fn sockets_opened_by_this_process_are_reported_and_attributed_to_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen_port = listener.local_addr().unwrap().port();
        let client = TcpStream::connect(("127.0.0.1", listen_port)).unwrap();
        let client_port = client.local_addr().unwrap().port();
        let (_accepted, _) = listener.accept().unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp.local_addr().unwrap().port();

        let entries = NetworkConnections.collect().unwrap();
        forensickle_parsers::assert_declared_fields(
            "network_connections",
            NetworkConnections.fields(),
            &entries,
        );
        let me = std::process::id();
        let find = |protocol: &str, port: u16, state: Option<&str>| {
            entries
                .iter()
                .find(|e| {
                    e["protocol"] == protocol
                        && e["local_port"] == port
                        && e["state"] == json!(state)
                })
                .unwrap_or_else(|| panic!("no {protocol} entry on port {port} in state {state:?}"))
        };

        let listening = find("tcp", listen_port, Some("LISTEN"));
        assert_eq!(listening["pid"], me);
        assert_eq!(listening["local_address"], "127.0.0.1");
        assert_eq!(listening["process_sha256"].as_str().map(str::len), Some(64));
        assert!(listening["process_parent_pid"].as_u64().is_some());
        #[cfg(windows)]
        {
            assert!(
                listening["created"].as_i64().unwrap() > 1_600_000_000_000,
                "bind time"
            );
            assert!(listening["process_user"].as_str().unwrap().contains('\\'));
            assert!(listening["process_signature_status"].is_string());
        }
        assert!(listening["process_name"]
            .as_str()
            .is_some_and(|n| !n.is_empty()));

        let outbound = find("tcp", client_port, Some("ESTABLISHED"));
        assert_eq!(outbound["remote_address"], "127.0.0.1");
        assert_eq!(outbound["remote_port"], listen_port);
        assert_eq!(outbound["pid"], me);

        let datagram = find("udp", udp_port, None);
        assert_eq!(datagram["remote_address"], Value::Null);
        assert_eq!(datagram["remote_port"], Value::Null);
        assert_eq!(datagram["pid"], me);
    }
}
