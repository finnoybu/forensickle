//! What was done to each ZFS pool, from the history the pool keeps of
//! itself (`zfs_pool_history`). ZFS writes every command that changed a
//! pool into the pool: creating and destroying file systems, taking and
//! removing snapshots, changing settings, sending and receiving. It is
//! kept on the disks, not in a file, travels with the pool to another
//! machine, and cannot be edited with the tools a shell history can.
//!
//! It is asked of `zpool history -il`, run with the time zone set to
//! UTC, since that is the only way the pool gives it up. One entry for
//! each line:
//!   pool        the pool
//!   time        UTC epoch ms
//!   record      `command` for one a person or a program ran, `internal`
//!               for what ZFS itself noted as it carried one out
//!   text        the command as it was typed, or the note
//!   txg         for an internal note, the transaction group it was
//!               written in, which orders events within a second
//!   user_id, user_name
//!               who ran the command, as the pool recorded it
//!   host        the machine it was run on, which for a pool moved
//!               between machines is not always this one
//!   zone        the zone or container it was run in
//!   error
//!
//! A machine with no ZFS tools, or with no pool, gives no entries.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "pool",
    "time",
    "record",
    "text",
    "txg",
    "user_id",
    "user_name",
    "host",
    "zone",
    "error",
];

/// A date and time as the history writes it, `2026-03-04.09:10:11`,
/// taken as UTC.
fn time_of(written: &str) -> Option<i64> {
    let (date, clock) = written.split_once('.')?;
    let mut day = date.split('-').map(|part| part.parse::<i64>().ok());
    let mut hour = clock.split(':').map(|part| part.parse::<i64>().ok());
    let (y, m, d) = (day.next()??, day.next()??, day.next()??);
    let (h, min, s) = (hour.next()??, hour.next()??, hour.next()??);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || min > 59 || s > 60 {
        return None;
    }
    // Days since 1970, by the civil calendar.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let of_year = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some((days * 86_400 + h * 3600 + min * 60 + s) * 1000)
}

/// What a line ends with where the pool recorded who and where:
/// `[user 0 (root) on host:zone]` after a command, `[on host]` after a
/// note. Gives the line without it.
fn who<'a>(line: &'a str, entry: &mut Map<String, Value>) -> &'a str {
    let Some(start) = line.rfind(" [") else {
        return line;
    };
    let Some(inside) = line[start + 2..].strip_suffix(']') else {
        return line;
    };
    let place = if let Some(rest) = inside.strip_prefix("user ") {
        let Some((user, place)) = rest.split_once(" on ") else {
            return line;
        };
        let (id, name) = match user.split_once(" (") {
            Some((id, name)) => (id, name.strip_suffix(')')),
            None => (user, None),
        };
        let Ok(id) = id.parse::<u64>() else {
            return line;
        };
        entry.insert("user_id".into(), json!(id));
        entry.insert("user_name".into(), json!(name));
        place
    } else if let Some(place) = inside.strip_prefix("on ") {
        place
    } else {
        return line;
    };
    match place.rsplit_once(':') {
        Some((host, zone)) => {
            entry.insert("host".into(), json!(host));
            entry.insert("zone".into(), json!(zone));
        }
        None => {
            entry.insert("host".into(), json!(place));
        }
    }
    &line[..start]
}

/// The entries of what `zpool history -il` printed.
fn entries_of(text: &str) -> Vec<Value> {
    let mut entries = Vec::new();
    let mut pool: Option<&str> = None;
    // A record of a call into the kernel runs over lines, what it was
    // given set out beneath it: those lines are put back onto it.
    let mut records: Vec<(Option<&str>, String)> = Vec::new();
    let mut open = false;
    for line in text.lines() {
        if let Some(named) = line
            .strip_prefix("History for '")
            .and_then(|rest| rest.strip_suffix("':"))
        {
            pool = Some(named);
            open = false;
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let begins = line.split(' ').next().and_then(time_of).is_some();
        match records.last_mut() {
            Some((_, record)) if open && !begins => {
                record.push(' ');
                record.push_str(line.trim());
            }
            _ => {
                records.push((pool, line.to_string()));
                open = begins;
            }
        }
    }
    for (pool, line) in &records {
        let (pool, line) = (*pool, line.as_str());
        let mut entry = Map::new();
        for field in FIELDS {
            entry.insert((*field).into(), Value::Null);
        }
        entry.insert("pool".into(), json!(pool));
        let (written, rest) = line.split_once(' ').unwrap_or((line, ""));
        match time_of(written) {
            Some(time) => {
                entry.insert("time".into(), json!(time));
                let rest = who(rest, &mut entry);
                let noted = rest.strip_prefix("[txg:").and_then(|rest| {
                    let (txg, note) = rest.split_once(']')?;
                    Some((txg.parse::<u64>().ok()?, note.trim()))
                });
                match noted {
                    Some((txg, note)) => {
                        entry.insert("record".into(), json!("internal"));
                        entry.insert("txg".into(), json!(txg));
                        entry.insert("text".into(), json!(note));
                    }
                    // `(10ms) ioctl create`, with how long it took.
                    None if rest.starts_with('(') && rest.contains(") ioctl ") => {
                        entry.insert("record".into(), json!("ioctl"));
                        entry.insert("text".into(), json!(rest.trim()));
                    }
                    None => {
                        entry.insert("record".into(), json!("command"));
                        entry.insert("text".into(), json!(rest.trim()));
                    }
                }
            }
            None => {
                entry.insert("text".into(), json!(line));
                entry.insert(
                    "error".into(),
                    json!("not read: the line does not begin with a time"),
                );
            }
        }
        entries.push(Value::Object(entry));
    }
    entries
}

fn collect_all() -> Result<Vec<Value>, String> {
    let Some(zpool) = ["/usr/sbin/zpool", "/sbin/zpool", "/usr/local/sbin/zpool"]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
    else {
        return Ok(Vec::new());
    };
    // With no module loaded there is no pool, and asking would load it.
    if !std::path::Path::new("/sys/module/zfs").exists() {
        return Ok(Vec::new());
    }
    let answer = std::process::Command::new(zpool)
        .args(["history", "-il"])
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .output()
        .map_err(|why| format!("{zpool} could not be run: {why}"))?;
    let said = String::from_utf8_lossy(&answer.stdout);
    if !answer.status.success() && said.trim().is_empty() {
        let why = String::from_utf8_lossy(&answer.stderr);
        // It says so, and fails, where there is no pool.
        if why.contains("no pools available") {
            return Ok(Vec::new());
        }
        return Err(format!(
            "{zpool} history ended with {}: {}",
            answer.status,
            why.trim()
        ));
    }
    Ok(entries_of(&said))
}

pub struct ZfsPoolHistory;

impl LiveCollector for ZfsPoolHistory {
    fn artifact_id(&self) -> &'static str {
        "zfs_pool_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        if cfg!(target_os = "linux") {
            collect_all().map_err(LiveError::Failed)
        } else {
            Err(LiveError::Failed("read on Linux only".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_and_notes_of_each_pool() {
        let entries = entries_of(
            "History for 'tank':\n\
             2026-03-04.09:10:11 zpool create -m /mnt/tank tank /dev/sdb [user 0 (root) on store1:linux]\n\
             2026-03-04.09:10:11 [txg:5] create pool version 5000; software version zfs-2.4.1; uts store1 7.0.0 [on store1]\n\
             2026-03-04.09:12:00 zfs snapshot tank/data@before [user 1000 (ada) on store1:linux]\n\
             2026-03-04.09:12:30 zfs destroy tank/data@before\n\
             \n\
             History for 'backup':\n\
             not a line of history\n\
             2025-12-31.23:59:59 (7ms) ioctl snapshot\n\
             \x20   input:\n\
             \x20       snaps:\n\
             \x20           backup/data@before\n\
             \x20[user 0 (root) on old-host:linux]\n",
        );
        assert_eq!(entries.len(), 6, "{entries:#?}");
        let made = &entries[0];
        assert_eq!(made["pool"], "tank");
        assert_eq!(made["time"], 1_772_615_411_000_i64);
        assert_eq!(made["record"], "command");
        assert_eq!(made["text"], "zpool create -m /mnt/tank tank /dev/sdb");
        assert_eq!(made["user_id"], 0);
        assert_eq!(made["user_name"], "root");
        assert_eq!(made["host"], "store1");
        assert_eq!(made["zone"], "linux");
        let noted = &entries[1];
        assert_eq!(noted["record"], "internal");
        assert_eq!(noted["txg"], 5);
        assert_eq!(
            noted["text"],
            "create pool version 5000; software version zfs-2.4.1; uts store1 7.0.0"
        );
        assert_eq!(noted["host"], "store1");
        assert_eq!(noted["user_id"], Value::Null);
        assert_eq!(entries[2]["user_name"], "ada");
        // A pool that was not asked to record who.
        assert_eq!(entries[3]["text"], "zfs destroy tank/data@before");
        assert_eq!(entries[3]["host"], Value::Null);
        assert!(entries[4]["error"].as_str().unwrap().contains("time"));
        assert_eq!(entries[5]["pool"], "backup");
        assert_eq!(entries[5]["time"], 1_767_225_599_000_i64);
        assert_eq!(entries[5]["record"], "ioctl");
        assert_eq!(
            entries[5]["text"],
            "(7ms) ioctl snapshot input: snaps: backup/data@before"
        );
        assert_eq!(entries[5]["host"], "old-host");
        assert_eq!(entries[5]["user_name"], "root");
    }
}
