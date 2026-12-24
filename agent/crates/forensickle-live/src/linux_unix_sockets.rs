//! `unix_sockets`: the Unix domain sockets open now, as `ss -xa` lists
//! them, with the processes that hold each. Programs on one machine talk
//! through these: the Docker and containerd sockets (whoever reaches them
//! is root), SSH agents, D-Bus, systemd's. A backdoor can listen on one
//! where no network tool looks, and one named with a leading `@` (an
//! abstract socket) has no file at all.
//!
//! One entry for each socket and process holding it (a socket no process
//! holds, or whose holder could not be seen, once with no process):
//!   socket_path         the name it was bound to: a file's path, `@` and
//!                       a name for an abstract socket; empty for one not
//!                       bound (most connected sockets)
//!   abstract            bound to a name with no file
//!   type                `stream`, `dgram` or `seqpacket`
//!   state               `LISTEN`, `ESTAB`, `UNCONN`, `CONNECTING` or
//!                       `CLOSING`, as `ss` names them
//!   inode               the kernel's number for the socket, which
//!                       `/proc/<pid>/fd` names it by
//!   ref_count           how many references the kernel holds
//!   pid, fd             the process holding it, and its descriptor
//!   process_name, process_path, command_line, process_parent_pid,
//!   process_user        of that process, as in the process list
//!
//! The socket at the other end of a connection is not given: the kernel
//! says it only through a netlink query, not in `/proc`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::processes;
use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "socket_path",
    "abstract",
    "type",
    "state",
    "inode",
    "ref_count",
    "pid",
    "fd",
    "process_name",
    "process_path",
    "command_line",
    "process_parent_pid",
    "process_user",
];

/// One line of `/proc/net/unix`.
#[derive(Debug, PartialEq)]
struct Socket {
    ref_count: u64,
    kind: &'static str,
    state: &'static str,
    inode: u64,
    path: Option<String>,
}

/// `Num RefCount Protocol Flags Type St Inode Path`, the numbers but the
/// inode in hexadecimal. The path is the rest of the line.
fn line(text: &str) -> Option<Socket> {
    let mut rest = text.trim_start();
    let mut next = || {
        let word_end = rest.find(' ').unwrap_or(rest.len());
        let word = &rest[..word_end];
        rest = rest[word_end..].trim_start_matches(' ');
        word
    };
    let _slot = next();
    let ref_count = u64::from_str_radix(next(), 16).ok()?;
    let _protocol = next();
    let flags = u64::from_str_radix(next(), 16).ok()?;
    let kind = match u64::from_str_radix(next(), 16).ok()? {
        1 => "stream",
        2 => "dgram",
        5 => "seqpacket",
        _ => "other",
    };
    let st = u64::from_str_radix(next(), 16).ok()?;
    let inode = next().parse::<u64>().ok()?;
    // `__SO_ACCEPTCON`: the socket listens.
    let state = if flags & 0x10000 != 0 {
        "LISTEN"
    } else {
        match st {
            2 => "CONNECTING",
            3 => "ESTAB",
            4 => "CLOSING",
            _ => "UNCONN",
        }
    };
    let path = (!rest.is_empty()).then(|| rest.to_string());
    Some(Socket {
        ref_count,
        kind,
        state,
        inode,
        path,
    })
}

/// Each socket inode, with the processes and descriptors that hold it.
pub(crate) fn holders() -> HashMap<u64, Vec<(u32, u32)>> {
    let mut held: HashMap<u64, Vec<(u32, u32)>> = HashMap::new();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return held;
    };
    for process in processes.flatten() {
        let Ok(pid) = process.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(descriptors) = std::fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for descriptor in descriptors.flatten() {
            let Ok(fd) = descriptor.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(target) = std::fs::read_link(descriptor.path()) else {
                continue;
            };
            let target = target.to_string_lossy();
            if let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
                .and_then(|number| number.parse::<u64>().ok())
            {
                held.entry(inode).or_default().push((pid, fd));
            }
        }
    }
    held
}

pub struct UnixSockets;

impl LiveCollector for UnixSockets {
    fn artifact_id(&self) -> &'static str {
        "unix_sockets"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let table = std::fs::read_to_string("/proc/net/unix")
            .map_err(|e| LiveError::Failed(format!("could not read /proc/net/unix: {e}")))?;
        let held = holders();
        let processes = processes::summaries();
        let mut entries = Vec::new();
        for socket in table.lines().skip(1).filter_map(line) {
            let owners: Vec<Option<(u32, u32)>> = match held.get(&socket.inode) {
                Some(owners) => owners.iter().copied().map(Some).collect(),
                None => vec![None],
            };
            for owner in owners {
                let process = owner.and_then(|(pid, _)| processes.get(&pid));
                entries.push(json!({
                    "socket_path": socket.path,
                    "abstract": socket.path.as_deref().is_some_and(|p| p.starts_with('@')),
                    "type": socket.kind,
                    "state": socket.state,
                    "inode": socket.inode,
                    "ref_count": socket.ref_count,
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
    fn lines_of_the_socket_table() {
        let listen =
            line("0000000000000000: 00000002 00000000 00010000 0001 01 21345 /run/docker.sock")
                .unwrap();
        assert_eq!(
            listen,
            Socket {
                ref_count: 2,
                kind: "stream",
                state: "LISTEN",
                inode: 21345,
                path: Some("/run/docker.sock".into()),
            }
        );
        let connected = line("0000000000000000: 00000003 00000000 00000000 0001 03 99").unwrap();
        assert_eq!(connected.state, "ESTAB");
        assert_eq!(connected.path, None);
        let abstract_dgram =
            line("0000000000000000: 00000002 00000000 00000000 0002 01 7 @/tmp/.lab name").unwrap();
        assert_eq!(abstract_dgram.kind, "dgram");
        assert_eq!(abstract_dgram.state, "UNCONN");
        assert_eq!(abstract_dgram.path.as_deref(), Some("@/tmp/.lab name"));
        assert!(line("Num       RefCount Protocol Flags    Type St Inode Path").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_socket_this_process_listens_on_is_found_with_its_holder() {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("fs-unix-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lab.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        let entries = UnixSockets.collect().unwrap();
        let found = entries
            .iter()
            .find(|e| e["socket_path"] == path.to_string_lossy().as_ref())
            .expect("the socket is listed");
        assert_eq!(found["state"], "LISTEN");
        assert_eq!(found["type"], "stream");
        assert_eq!(found["pid"], std::process::id());
        std::fs::remove_dir_all(&dir).ok();
    }
}
