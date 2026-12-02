//! Programs each user started from the desktop, from UserAssist.
//!
//! Windows Explorer counts what a user starts through it: a program
//! double-clicked, a shortcut on the Start menu or taskbar, an app opened
//! from the Start screen. The counts are kept in the user's own hive,
//! under `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`,
//! in one key for each kind of thing counted, and they outlive the program:
//! an entry stays after the file it names is deleted.
//!
//! It records what was started through Explorer, not everything that ran.
//! A program started from a command prompt, a service or another program
//! does not appear here.
//!
//! The names are stored with each letter moved thirteen places along the
//! alphabet, and a folder Windows knows is written as its identifier
//! (`{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe` is notepad in
//! System32). Both are undone here.
//!
//! One entry for each value:
//!   source            the hive the entry was read from
//!   hive_state        clean, logs_replayed or logs_missing
//!   user              the profile folder the hive is in, or SYSTEM
//!   user_sid          that account's SID, from the machine's list of
//!                     profiles; null if SOFTWARE is not among the hives
//!                     read or does not list the profile
//!   key_path          the key, from the hive's root
//!   key_last_write    when the key was last written, UTC epoch ms
//!   kind              what the key counts: programs, shortcuts, or the
//!                     key's identifier where its meaning is not known
//!   value_name        the value's name, as stored
//!   name              the name, decoded
//!   path              the file the name refers to, as an ordinary path,
//!                     with the folders Windows names by identifier filled
//!                     in. Null for a name that is not a file: an app's
//!                     identifier, or Explorer's own bookkeeping
//!   run_count         how many times it was started
//!   focus_count       how many times its window was brought forward
//!   focus_time_ms     how long its window was in front, in milliseconds
//!   last_run          when it was last started, UTC epoch ms; null if
//!                     Windows recorded none
//!   session           Explorer's own counter of the session the entry was
//!                     last touched in; -1 where it holds none
//!   data_size         the size of the value's data: 72 bytes on Windows 7
//!                     and later, 16 on Windows XP
//!
//! Each key also holds a value named UEME_CTLSESSION, much larger, which
//! is Explorer's own record for the whole key. Its counts are read from the
//! same positions and are totals for the key, not for one program. What
//! exactly they total is not documented by Microsoft.
//!
//! On the endpoint the agent looks up the file `path` names and fills in
//! the `on_disk_*` fields (see `ON_DISK_FIELDS`).

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, filetime_ms};
use crate::run_keys::{profile_owners, HiveKind, Place};
use crate::services::windows_folder;
use crate::{Endpoint, OnDisk, ParseError, Parser, SourceFile};

pub struct UserAssist;

const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";

/// The two keys whose meaning is established.
const KINDS: [(&str, &str); 2] = [
    ("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", "programs"),
    ("{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}", "shortcuts"),
];

/// Folders Windows writes by identifier, and where each is: under the
/// Windows folder (W), on its drive (D), or in the user's profile (P).
const FOLDERS: [(&str, char, &str); 17] = [
    ("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", 'W', "System32"),
    ("{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}", 'W', "SysWOW64"),
    ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", 'W', ""),
    (
        "{6D809377-6AF0-444B-8957-A3773F02200E}",
        'D',
        "Program Files",
    ),
    (
        "{905E63B6-C1BF-494E-B29C-65B732D3D21A}",
        'D',
        "Program Files",
    ),
    (
        "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}",
        'D',
        "Program Files (x86)",
    ),
    ("{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}", 'D', "ProgramData"),
    (
        "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}",
        'D',
        r"ProgramData\Microsoft\Windows\Start Menu\Programs",
    ),
    (
        "{C4AA340D-F20F-4863-AFEF-F87EF2E6BA25}",
        'D',
        r"Users\Public\Desktop",
    ),
    ("{5E6C858F-0E22-4760-9AFE-EA3317B67173}", 'P', ""),
    ("{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}", 'P', "Desktop"),
    ("{FDD39AD0-238F-46AF-ADB4-6C85480369C7}", 'P', "Documents"),
    ("{374DE290-123F-4565-9164-39C4925E467B}", 'P', "Downloads"),
    (
        "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}",
        'P',
        r"AppData\Local",
    ),
    (
        "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}",
        'P',
        r"AppData\Roaming",
    ),
    (
        "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}",
        'P',
        r"AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned",
    ),
    (
        "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}",
        'P',
        r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
    ),
];

impl Parser for UserAssist {
    fn artifact_id(&self) -> &'static str {
        "userassist"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &[
            "source",
            "hive_state",
            "user",
            "user_sid",
            "key_path",
            "key_last_write",
            "kind",
            "value_name",
            "name",
            "path",
            "run_count",
            "focus_count",
            "focus_time_ms",
            "last_run",
            "session",
            "data_size",
            "on_disk_found",
            "on_disk_size",
            "on_disk_modified",
            "on_disk_created",
            "on_disk_accessed",
            "on_disk_changed",
            "on_disk_md5",
            "on_disk_sha1",
            "on_disk_sha256",
            "on_disk_unchanged",
        ]
    }

    fn endpoint(&self) -> Endpoint {
        const FILE: OnDisk = OnDisk {
            prefix: "on_disk",
            path: "path",
            modified: None,
            size: None,
            sha1: None,
            packages: false,
            hash_limit: None,
            size_low_32: false,
        };
        Endpoint {
            files: &[FILE],
            ..Endpoint::default()
        }
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let windows = sources
            .iter()
            .find_map(|source| windows_folder(&source.original_path));
        let hives = load_hives(sources)?;
        let mut owners = HashMap::new();
        for (source, hive) in &hives {
            if Place::of(&source.original_path, windows.as_deref()).kind == HiveKind::Software {
                owners.extend(profile_owners(hive, windows.as_deref()));
            }
        }
        let mut entries = Vec::new();
        for (source, hive) in &hives {
            let place = Place::of(&source.original_path, windows.as_deref());
            if place.kind != HiveKind::User {
                continue;
            }
            let malformed = |e: hive::HiveError| {
                ParseError::Malformed(format!("{}: {e}", source.original_path))
            };
            let sid = place
                .profile
                .as_ref()
                .and_then(|profile| owners.get(&profile.to_lowercase()))
                .cloned()
                .or_else(|| place.system_account.map(str::to_string));
            let Some(root) = hive.open(KEY).map_err(malformed)? else {
                continue;
            };
            for group in root.subkeys().map_err(malformed)? {
                let Some(count) = group.subkey("Count").map_err(malformed)? else {
                    continue;
                };
                let id = group.name();
                let kind = KINDS
                    .iter()
                    .find(|(known, _)| known.eq_ignore_ascii_case(&id))
                    .map_or(id.as_str(), |(_, kind)| kind);
                for value in count.values().map_err(malformed)? {
                    let name = rot13(&value.name);
                    let counts = Counts::read(&value.data);
                    let mut entry = json!({
                        "source": source.original_path,
                        "hive_state": hive_state(hive),
                        "user": place.user,
                        "user_sid": sid,
                        "key_path": format!(r"{KEY}\{id}\Count"),
                        "key_last_write": count.last_write(),
                        "kind": kind,
                        "value_name": value.name,
                        "path": file_path(&name, &place),
                        "name": name,
                        "run_count": counts.as_ref().map(|c| c.run_count),
                        "focus_count": counts.as_ref().and_then(|c| c.focus_count),
                        "focus_time_ms": counts.as_ref().and_then(|c| c.focus_time_ms),
                        "last_run": counts.as_ref().and_then(|c| c.last_run),
                        "session": counts.as_ref().map(|c| c.session),
                        "data_size": value.data.len(),
                    });
                    crate::blank_on_disk(entry.as_object_mut().unwrap());
                    entries.push(entry);
                }
            }
        }
        Ok(entries)
    }
}

/// Each letter moved thirteen places along the alphabet; everything else
/// as it is. Doing it twice gives the text back.
fn rot13(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            other => other,
        })
        .collect()
}

/// What one value records.
struct Counts {
    session: i32,
    run_count: u32,
    focus_count: Option<u32>,
    focus_time_ms: Option<u32>,
    last_run: Option<i64>,
}

impl Counts {
    /// Reads the layout Windows 7 and later use (72 bytes) or Windows XP's
    /// (16 bytes). A larger value is Explorer's own record for the whole
    /// key: the same four positions hold its totals, and it has no time.
    /// Anything smaller is not read.
    fn read(data: &[u8]) -> Option<Counts> {
        let number = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
        let time = |at: usize| {
            let ticks = u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
            (ticks != 0).then(|| filetime_ms(ticks))
        };
        match data.len() {
            72 => Some(Counts {
                session: number(0) as i32,
                run_count: number(4),
                focus_count: Some(number(8)),
                focus_time_ms: Some(number(12)),
                last_run: time(60),
            }),
            // Windows XP started its count at five.
            16 => Some(Counts {
                session: number(0) as i32,
                run_count: number(4).saturating_sub(5),
                focus_count: None,
                focus_time_ms: None,
                last_run: time(8),
            }),
            more if more > 72 => Some(Counts {
                session: number(0) as i32,
                run_count: number(4),
                focus_count: Some(number(8)),
                focus_time_ms: Some(number(12)),
                last_run: None,
            }),
            _ => None,
        }
    }
}

/// The file a decoded name refers to, or `None` if it is not a file.
fn file_path(name: &str, place: &Place) -> Option<String> {
    // Already an ordinary path on a drive.
    let bytes = name.as_bytes();
    if bytes.len() > 3 && bytes[1] == b':' && bytes[2] == b'\\' && bytes[0].is_ascii_alphabetic() {
        return Some(name.to_string());
    }
    let (folder, rest) = name.split_once('\\')?;
    let (_, base, sub) = FOLDERS
        .iter()
        .find(|(id, _, _)| id.eq_ignore_ascii_case(folder))?;
    let windows = place.windows.as_deref();
    let start = match base {
        'W' => windows?.to_string(),
        'D' => windows?.get(..2)?.to_string(),
        _ => place.profile.clone()?,
    };
    Some(if sub.is_empty() {
        format!(r"{start}\{rest}")
    } else {
        format!(r"{start}\{sub}\{rest}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn counts(session: u32, runs: u32, focus: u32, focus_ms: u32, last: u64) -> Data<'static> {
        let mut data = vec![0u8; 72];
        data[0..4].copy_from_slice(&session.to_le_bytes());
        data[4..8].copy_from_slice(&runs.to_le_bytes());
        data[8..12].copy_from_slice(&focus.to_le_bytes());
        data[12..16].copy_from_slice(&focus_ms.to_le_bytes());
        data[60..68].copy_from_slice(&last.to_le_bytes());
        Data::Raw(3, data)
    }

    fn ntuser() -> SourceFile {
        let mut b = Builder::new();
        let programs = [
            b.value(
                &rot13(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe"),
                counts(3, 7, 12, 90_000, MARCH),
            ),
            b.value(&rot13(r"C:\Tools\gone.exe"), counts(3, 1, 0, 0, MARCH)),
            b.value(
                &rot13("Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"),
                counts(3, 2, 2, 500, 0),
            ),
            b.value(&rot13("UEME_CTLSESSION"), {
                let mut record = vec![0u8; 1612];
                record[0..4].copy_from_slice(&31u32.to_le_bytes());
                record[4..8].copy_from_slice(&182u32.to_le_bytes());
                record[8..12].copy_from_slice(&1689u32.to_le_bytes());
                Data::Raw(3, record)
            }),
        ];
        let count = b.key("Count", MARCH, &programs, &[]);
        let exe = b.key("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", 0, &[], &[count]);
        let shortcuts = [b.value(
            &rot13(r"{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}\Tools\Editor.lnk"),
            counts(1, 4, 0, 0, MARCH),
        )];
        let count = b.key("Count", MARCH, &shortcuts, &[]);
        let lnk = b.key("{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}", 0, &[], &[count]);
        let count = b.key("Count", MARCH, &[], &[]);
        let other = b.key("{9E04CAB2-CC14-11DF-BB8C-A2F1DED72085}", 0, &[], &[count]);
        let leaf = b.key("UserAssist", 0, &[], &[exe, lnk, other]);
        let software = KEY
            .rsplit('\\')
            .skip(1)
            .fold(leaf, |inner, name| b.key(name, 0, &[], &[inner]));
        let root = b.key("ROOT", 0, &[], &[software]);
        SourceFile::from_bytes(r"C:\Users\analyst\NTUSER.DAT", b.finish(root, 1, 1))
    }

    #[test]
    fn names_are_decoded_and_counts_read() {
        let entries = UserAssist.parse(&[ntuser()]).unwrap();
        crate::assert_declared_fields("userassist", UserAssist.fields(), &entries);
        assert_eq!(entries.len(), 5);
        let find = |name: &str| entries.iter().find(|e| e["name"] == name).unwrap();

        let notepad = find(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe");
        assert_eq!(notepad["source"], r"C:\Users\analyst\NTUSER.DAT");
        assert_eq!(notepad["user"], "analyst");
        assert_eq!(notepad["user_sid"], Value::Null, "no machine hive to say");
        assert_eq!(notepad["kind"], "programs");
        assert_eq!(
            notepad["key_path"],
            format!(r"{KEY}\{{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}}\Count")
        );
        assert_eq!(notepad["key_last_write"], MARCH_MS);
        assert_eq!(
            notepad["value_name"],
            r"{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\abgrcnq.rkr"
        );
        // Windows is taken to be on the drive the profile is on.
        assert_eq!(notepad["path"], r"C:\Windows\System32\notepad.exe");
        assert_eq!(notepad["run_count"], 7);
        assert_eq!(notepad["focus_count"], 12);
        assert_eq!(notepad["focus_time_ms"], 90_000);
        assert_eq!(notepad["last_run"], MARCH_MS);
        assert_eq!(notepad["session"], 3);
        assert_eq!(notepad["data_size"], 72);
        assert_eq!(notepad["on_disk_found"], Value::Null);

        assert_eq!(find(r"C:\Tools\gone.exe")["path"], r"C:\Tools\gone.exe");
        // An app's identifier is not a file, and it was never given a time.
        let app = find("Microsoft.WindowsCalculator_8wekyb3d8bbwe!App");
        assert_eq!(app["path"], Value::Null);
        assert_eq!(app["run_count"], 2);
        assert_eq!(app["last_run"], Value::Null);
        // Explorer's record for the whole key: totals, and no time.
        let session = find("UEME_CTLSESSION");
        assert_eq!(session["session"], 31);
        assert_eq!(session["run_count"], 182);
        assert_eq!(session["focus_count"], 1689);
        assert_eq!(session["last_run"], Value::Null);
        assert_eq!(session["data_size"], 1612);

        let shortcut = find(r"{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}\Tools\Editor.lnk");
        assert_eq!(shortcut["kind"], "shortcuts");
        assert_eq!(
            shortcut["path"],
            r"C:\Users\analyst\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Tools\Editor.lnk"
        );
    }

    #[test]
    fn letters_move_thirteen_places_and_nothing_else_moves() {
        assert_eq!(rot13("HRZR_PGYFRFFVBA"), "UEME_CTLSESSION");
        assert_eq!(rot13(r"P:\Hfref\n 1.rkr"), r"C:\Users\a 1.exe");
        assert_eq!(rot13(&rot13("Any Text 42!")), "Any Text 42!");
    }

    #[test]
    fn the_older_layout_is_read_and_other_sizes_are_not() {
        let mut xp = Vec::new();
        xp.extend_from_slice(&2u32.to_le_bytes());
        xp.extend_from_slice(&9u32.to_le_bytes());
        xp.extend_from_slice(&MARCH.to_le_bytes());
        let counts = Counts::read(&xp).unwrap();
        assert_eq!((counts.session, counts.run_count), (2, 4));
        assert_eq!(counts.last_run, Some(MARCH_MS));
        assert_eq!(counts.focus_count, None);
        assert!(Counts::read(&[0; 8]).is_none());
        assert!(Counts::read(&[0; 40]).is_none());
        // No session: all bits set, which is minus one.
        let mut none = vec![0u8; 72];
        none[0..4].copy_from_slice(&[0xff; 4]);
        assert_eq!(Counts::read(&none).unwrap().session, -1);
    }
}
