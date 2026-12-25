//! The machine's own accounts (`local_accounts`), from the SAM hive.
//!
//! Windows keeps every local account under `SAM\Domains\Account\Users`, a
//! key for each named by the account's number in hex. Two values hold
//! nearly everything: `F`, of fixed layout, has the times and counts; `V`
//! begins with a table of where each piece of text lies in the rest of it.
//! Beside them are values Windows adds for an account signed in with a
//! Microsoft account or given a password hint. The account's name is also
//! a key under `Names`, written once, when the account was made.
//!
//! Which groups an account is in is not kept with the account: each group
//! (`Builtin\Aliases` for the ones Windows comes with, `Account\Aliases`
//! for the rest) lists its members' SIDs.
//!
//! An entry is one account.
//!
//!   source, hive_state    the hive, and whether its logs had to be replayed
//!   rid                   the account's number: 500 is the built-in
//!                         administrator, 501 the guest, and accounts made
//!                         on the machine start at 1000
//!   sid                   the machine's SID with the number after it
//!   username, full_name, comment, user_comment
//!   created               when the account was made: when the key of its
//!                         name was written
//!   last_logon, last_password_change, last_failed_logon, expires
//!                         empty where Windows has recorded none; all in
//!                         UTC epoch milliseconds
//!   logon_count, failed_logon_count
//!                         as Windows counts them. A sign-in with a
//!                         Microsoft account or a PIN is often not counted
//!   disabled, locked_out, password_not_required, password_never_expires
//!   flags                 every account flag that is set, by name
//!   groups                the groups it is a member of, by name
//!   has_lm_hash, has_nt_hash
//!                         whether a password hash of each kind is stored.
//!                         The hashes are not reported: they are in the
//!                         hive, which is kept with the collection
//!   password_hint
//!   home_directory, home_drive, script_path, profile_path
//!   internet_user_name    the Microsoft account it signs in with
//!   given_name, surname   as that account gives them
//!   reset_data            the questions set for resetting the password,
//!                         as Windows stores them
//!   key_path, key_last_write
//!                         the account's key and when it was last written
//!   deleted               true for an account that has been deleted and
//!                         whose key is still in the hive's unused space.
//!                         What is read of it may have been written over
//!                         since: a lead to corroborate
//!   error                 what could not be read of it

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::amcache::{hive_state, load_hives, with_deleted};
use crate::hive::{self, filetime_ms, Hive, Key};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: [&str; 36] = [
    "source",
    "hive_state",
    "rid",
    "sid",
    "username",
    "full_name",
    "comment",
    "user_comment",
    "created",
    "last_logon",
    "last_password_change",
    "last_failed_logon",
    "expires",
    "logon_count",
    "failed_logon_count",
    "disabled",
    "locked_out",
    "password_not_required",
    "password_never_expires",
    "flags",
    "groups",
    "has_lm_hash",
    "has_nt_hash",
    "password_hint",
    "home_directory",
    "home_drive",
    "script_path",
    "profile_path",
    "internet_user_name",
    "given_name",
    "surname",
    "reset_data",
    "key_path",
    "key_last_write",
    "deleted",
    "error",
];

/// The account flags, each with the bit that sets it.
const FLAGS: [(u16, &str); 11] = [
    (0x0001, "disabled"),
    (0x0002, "home_directory_required"),
    (0x0004, "password_not_required"),
    (0x0008, "temporary_duplicate_account"),
    (0x0010, "normal_account"),
    (0x0020, "mns_logon_account"),
    (0x0040, "interdomain_trust_account"),
    (0x0080, "workstation_trust_account"),
    (0x0100, "server_trust_account"),
    (0x0200, "password_never_expires"),
    (0x0400, "locked_out"),
];

/// Where the text of a `V` value begins: after its table.
const V_TEXT: usize = 0xCC;

pub struct LocalAccounts;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let text = String::from_utf16_lossy(&units);
    text.trim_end_matches('\0').to_string()
}

/// A time Windows has recorded, or nothing: zero and the largest number
/// both mean "never".
fn time_at(bytes: &[u8], at: usize) -> Option<i64> {
    let ticks = u64_at(bytes, at)?;
    (ticks != 0 && ticks < 0x7FFF_FFFF_FFFF_FFFF).then(|| filetime_ms(ticks))
}

/// One piece of a `V` value: the table entry at `entry` says where it is
/// and how long.
fn v_piece(v: &[u8], entry: usize) -> Option<&[u8]> {
    let offset = u32_at(v, entry)? as usize;
    let length = u32_at(v, entry + 4)? as usize;
    v.get(V_TEXT + offset..V_TEXT + offset + length)
}

fn v_text(v: &[u8], entry: usize) -> Option<String> {
    v_piece(v, entry).map(utf16).filter(|text| !text.is_empty())
}

/// A SID as it is written, from its bytes: a revision, a count, an
/// authority of six bytes, and that many numbers.
fn sid_text(bytes: &[u8]) -> Option<(String, usize)> {
    let count = *bytes.get(1)? as usize;
    let length = 8 + count * 4;
    let bytes = bytes.get(..length)?;
    let authority = bytes[2..8]
        .iter()
        .fold(0u64, |whole, byte| (whole << 8) | u64::from(*byte));
    let mut text = format!("S-{}-{authority}", bytes[0]);
    for index in 0..count {
        text.push_str(&format!("-{}", u32_at(bytes, 8 + index * 4)?));
    }
    Some((text, length))
}

fn value<'a>(values: &'a [hive::Value], name: &str) -> Option<&'a hive::Value> {
    values.iter().find(|v| v.name.eq_ignore_ascii_case(name))
}

/// Every group under a key of groups, each with its name and its members'
/// SIDs, from the `C` value of its key.
fn groups_under(aliases: &Key) -> Vec<(String, Vec<String>)> {
    let mut groups = Vec::new();
    for group in aliases.subkeys().unwrap_or_default() {
        let values = group.values_readable();
        let Some(c) = value(&values, "C").map(|c| &c.data[..]) else {
            continue;
        };
        // Like `V`: a table, then what the table points into.
        let piece = |entry: usize| -> Option<&[u8]> {
            let offset = u32_at(c, entry)? as usize;
            let length = u32_at(c, entry + 4)? as usize;
            c.get(0x34 + offset..0x34 + offset + length)
        };
        let Some(name) = piece(0x10).map(utf16).filter(|name| !name.is_empty()) else {
            continue;
        };
        let count = u32_at(c, 0x30).unwrap_or(0) as usize;
        let mut members = Vec::new();
        let mut rest = piece(0x28).unwrap_or_default();
        while members.len() < count.min(4096) {
            let Some((sid, length)) = sid_text(rest) else {
                break;
            };
            members.push(sid);
            rest = &rest[length..];
        }
        groups.push((name, members));
    }
    groups
}

/// The accounts of one SAM hive.
fn accounts(hive: &Hive) -> Result<Vec<Value>, hive::HiveError> {
    let Some(account) = hive.open(r"SAM\Domains\Account")? else {
        return Ok(Vec::new());
    };
    // The machine's SID is the end of the domain's `V` value.
    let machine_sid = value(&account.values_readable(), "V").and_then(|v| {
        let at = v.data.len().checked_sub(24)?;
        sid_text(&v.data[at..]).map(|(sid, _)| sid)
    });
    let mut groups = Vec::new();
    for path in [
        r"SAM\Domains\Builtin\Aliases",
        r"SAM\Domains\Account\Aliases",
    ] {
        if let Some(aliases) = hive.open(path)? {
            groups.extend(groups_under(&aliases));
        }
    }

    let Some(users) = account.subkey("Users")? else {
        return Ok(Vec::new());
    };
    // When each account was made: its name's key, whose unnamed value has
    // the account's number for a type.
    let mut created: HashMap<String, Option<i64>> = HashMap::new();
    if let Some(names) = users.subkey("Names")? {
        // A deleted account's name is a deleted key as well. A name in
        // use now is the account that has it now.
        for (name, _) in with_deleted(hive, &names, r"SAM\Domains\Account\Users\Names")? {
            created
                .entry(name.name().to_lowercase())
                .or_insert(name.last_write());
        }
    }
    let mut entries = Vec::new();
    for (user, deleted) in with_deleted(hive, &users, r"SAM\Domains\Account\Users")? {
        let name = user.name();
        let Ok(rid) = u32::from_str_radix(&name, 16) else {
            // `Names`, and anything else that is no account.
            continue;
        };
        let values = if deleted {
            user.values_left()
        } else {
            user.values_readable()
        };
        let f = value(&values, "F").map(|f| &f.data[..]);
        let v = value(&values, "V").map(|v| &v.data[..]);
        let text = |name: &str| {
            value(&values, name)
                .map(|value| utf16(&value.data))
                .filter(|text| !text.is_empty())
        };
        let sid = machine_sid
            .as_ref()
            .map(|machine| format!("{machine}-{rid}"));
        let username = v.and_then(|v| v_text(v, 0x0C));
        let acb = f.and_then(|f| u16_at(f, 0x38));
        let set = |bit: u16| acb.map(|acb| acb & bit != 0);
        let member_of: Vec<&str> = match &sid {
            Some(sid) => groups
                .iter()
                .filter(|(_, members)| members.contains(sid))
                .map(|(name, _)| name.as_str())
                .collect(),
            None => Vec::new(),
        };
        // A hash is kept with a heading before it, and an account with
        // no password has the heading alone: 4 bytes as Windows once
        // stored hashes, 24 as it stores them now. The heading says which.
        let hashed = |entry: usize| {
            v.and_then(|v| v_piece(v, entry)).map(|piece| {
                let heading = match u16_at(piece, 2) {
                    Some(2) => 24,
                    _ => 4,
                };
                piece.len() > heading
            })
        };
        let mut wrong = Vec::new();
        if f.is_none_or(|f| f.len() < 0x44) {
            wrong.push("the value F is missing or too short");
        }
        if v.is_none_or(|v| v.len() < V_TEXT) {
            wrong.push("the value V is missing or too short");
        }
        let written = user.last_write();
        entries.push(json!({
            "rid": rid,
            "sid": sid,
            "username": username,
            "full_name": v.and_then(|v| v_text(v, 0x18)),
            "comment": v.and_then(|v| v_text(v, 0x24)),
            "user_comment": v.and_then(|v| v_text(v, 0x30)),
            "created": username
                .as_ref()
                .and_then(|name| created.get(&name.to_lowercase()).copied().flatten()),
            "last_logon": f.and_then(|f| time_at(f, 0x08)),
            "last_password_change": f.and_then(|f| time_at(f, 0x18)),
            "expires": f.and_then(|f| time_at(f, 0x20)),
            "last_failed_logon": f.and_then(|f| time_at(f, 0x28)),
            "failed_logon_count": f.and_then(|f| u16_at(f, 0x40)),
            "logon_count": f.and_then(|f| u16_at(f, 0x42)),
            "disabled": set(0x0001),
            "locked_out": set(0x0400),
            "password_not_required": set(0x0004),
            "password_never_expires": set(0x0200),
            "flags": acb.map(|acb| {
                FLAGS
                    .iter()
                    .filter(|(bit, _)| acb & bit != 0)
                    .map(|(_, name)| *name)
                    .collect::<Vec<_>>()
            }),
            "groups": member_of,
            "has_lm_hash": hashed(0x9C),
            "has_nt_hash": hashed(0xA8),
            "password_hint": text("UserPasswordHint"),
            "home_directory": v.and_then(|v| v_text(v, 0x48)),
            "home_drive": v.and_then(|v| v_text(v, 0x54)),
            "script_path": v.and_then(|v| v_text(v, 0x60)),
            "profile_path": v.and_then(|v| v_text(v, 0x6C)),
            "internet_user_name": text("InternetUserName"),
            "given_name": text("GivenName"),
            "surname": text("Surname"),
            "reset_data": text("ResetData"),
            "key_path": format!(r"SAM\Domains\Account\Users\{name}"),
            "key_last_write": written,
            "deleted": deleted,
            "error": (!wrong.is_empty()).then(|| wrong.join("; ")),
        }));
    }
    Ok(entries)
}

impl Parser for LocalAccounts {
    fn artifact_id(&self) -> &'static str {
        "local_accounts"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            let found = accounts(&hive)
                .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
            for mut entry in found {
                let object = entry.as_object_mut().expect("built as an object");
                object.insert("source".into(), json!(source.original_path));
                object.insert("hive_state".into(), json!(hive_state(&hive)));
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

/// The machine's own groups (`local_groups`), from the SAM hive: each with
/// its members.
///
/// The groups Windows comes with are under `SAM\Domains\Builtin\Aliases`,
/// any made on the machine under `SAM\Domains\Account\Aliases`; a key for
/// each, named by its number in hex. Its `C` value begins with a table of
/// where its name, its comment and its members' SIDs lie in the rest of it.
///
///   source, hive_state    the hive, and whether its logs had to be replayed
///   domain                `Builtin` or `Account`
///   rid                   the group's number: 544 is Administrators
///   sid                   `S-1-5-32-` and the number for a built-in group,
///                         the machine's SID and the number for another
///   name, comment
///   member_count          how many members the group says it has
///   members               their SIDs, in the order stored, with ", "
///                         between
///   member_names          the same, by name where the member is one of the
///                         machine's own accounts or one every Windows
///                         machine has, by SID otherwise
///   key_path, key_last_write
///                         the group's key, and when it was last written:
///                         a member added or removed, as a rule
///   error                 what could not be read
pub struct LocalGroups;

const GROUP_FIELDS: [&str; 14] = [
    "source",
    "hive_state",
    "domain",
    "rid",
    "sid",
    "name",
    "comment",
    "member_count",
    "members",
    "member_names",
    "key_path",
    "key_last_write",
    "error",
    "machine_sid",
];

/// The groups of one SAM hive.
fn groups(hive: &Hive) -> Result<Vec<Value>, hive::HiveError> {
    let machine_sid = hive.open(r"SAM\Domains\Account")?.and_then(|account| {
        value(&account.values_readable(), "V").and_then(|v| {
            let at = v.data.len().checked_sub(24)?;
            sid_text(&v.data[at..]).map(|(sid, _)| sid)
        })
    });
    // The machine's own accounts' names, by SID.
    let mut names: HashMap<String, String> = HashMap::new();
    for account in accounts(hive)? {
        if let (Some(sid), Some(name)) = (account["sid"].as_str(), account["username"].as_str()) {
            names.insert(sid.to_string(), name.to_string());
        }
    }
    let mut out = Vec::new();
    for (domain, path) in [
        ("Builtin", r"SAM\Domains\Builtin\Aliases"),
        ("Account", r"SAM\Domains\Account\Aliases"),
    ] {
        let Some(aliases) = hive.open(path)? else {
            continue;
        };
        for group in aliases.subkeys()? {
            let Ok(rid) = u32::from_str_radix(&group.name(), 16) else {
                // `Members` and `Names` sit beside the groups.
                continue;
            };
            let values = group.values_readable();
            let mut wrong = Vec::new();
            let c = value(&values, "C").map(|c| c.data.clone());
            if c.is_none() {
                wrong.push("it has no C value".to_string());
            }
            let c = c.unwrap_or_default();
            let piece = |entry: usize| -> Option<&[u8]> {
                let offset = u32_at(&c, entry)? as usize;
                let length = u32_at(&c, entry + 4)? as usize;
                c.get(0x34 + offset..0x34 + offset + length)
            };
            let name = piece(0x10).map(utf16).filter(|n| !n.is_empty());
            let comment = piece(0x1C).map(utf16).filter(|n| !n.is_empty());
            let count = u32_at(&c, 0x30).map(|n| n as usize);
            let mut members = Vec::new();
            let mut rest = piece(0x28).unwrap_or_default();
            while members.len() < count.unwrap_or(0).min(4096) {
                let Some((sid, length)) = sid_text(rest) else {
                    wrong.push(format!(
                        "it says it has {} members and only {} could be read",
                        count.unwrap_or(0),
                        members.len()
                    ));
                    break;
                };
                members.push(sid);
                rest = &rest[length..];
            }
            let member_names: Vec<String> = members
                .iter()
                .map(|sid| {
                    names
                        .get(sid)
                        .cloned()
                        .or_else(|| crate::ntfs_security::well_known_name(sid).map(str::to_string))
                        .unwrap_or_else(|| sid.clone())
                })
                .collect();
            let sid = match domain {
                "Builtin" => Some(format!("S-1-5-32-{rid}")),
                _ => machine_sid
                    .as_ref()
                    .map(|machine| format!("{machine}-{rid}")),
            };
            out.push(json!({
                "domain": domain,
                "rid": rid,
                "sid": sid,
                "name": name,
                "comment": comment,
                "member_count": count,
                "members": members.join(", "),
                "member_names": member_names.join(", "),
                "key_path": format!("{path}\\{}", group.name()),
                "key_last_write": group.last_write(),
                "error": (!wrong.is_empty()).then(|| wrong.join("; ")),
                "machine_sid": machine_sid,
            }));
        }
    }
    Ok(out)
}

impl Parser for LocalGroups {
    fn artifact_id(&self) -> &'static str {
        "local_groups"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &GROUP_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            let found = groups(&hive)
                .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
            for mut entry in found {
                let object = entry.as_object_mut().expect("built as an object");
                object.insert("source".into(), json!(source.original_path));
                object.insert("hive_state".into(), json!(hive_state(&hive)));
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC, and a day and two days after.
    const MARCH: u64 = 133_537_248_000_000_000;
    const DAY: u64 = 864_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;
    const DAY_MS: i64 = 86_400_000;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// An account's `F` value.
    fn f(rid: u32, flags: u16, last_logon: u64, logons: u16, failed: u16) -> Vec<u8> {
        let mut f = vec![0u8; 0x50];
        f[0x08..0x10].copy_from_slice(&last_logon.to_le_bytes());
        f[0x18..0x20].copy_from_slice(&(MARCH + DAY).to_le_bytes());
        f[0x20..0x28].copy_from_slice(&0x7FFF_FFFF_FFFF_FFFFu64.to_le_bytes());
        f[0x30..0x34].copy_from_slice(&rid.to_le_bytes());
        f[0x38..0x3A].copy_from_slice(&flags.to_le_bytes());
        f[0x40..0x42].copy_from_slice(&failed.to_le_bytes());
        f[0x42..0x44].copy_from_slice(&logons.to_le_bytes());
        f
    }

    /// A table of (entry, bytes) pieces and then the pieces, as `V` and `C`
    /// are laid out, with the text starting at `base`.
    fn table(base: usize, pieces: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let mut value = vec![0u8; base];
        for (entry, bytes) in pieces {
            let offset = (value.len() - base) as u32;
            value[*entry..*entry + 4].copy_from_slice(&offset.to_le_bytes());
            value[*entry + 4..*entry + 8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
            value.extend_from_slice(bytes);
            // Each piece starts on a multiple of four.
            while !value.len().is_multiple_of(4) {
                value.push(0);
            }
        }
        value
    }

    fn sid(rid: Option<u32>) -> Vec<u8> {
        let mut numbers = vec![21u32, 1111, 2222, 3333];
        numbers.extend(rid);
        let mut bytes = vec![1, numbers.len() as u8, 0, 0, 0, 0, 0, 5];
        for number in numbers {
            bytes.extend(number.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn an_account_that_was_deleted_is_still_reported_and_said_to_be() {
        let mut b = Builder::new();
        let values = [
            b.value("F", Data::Raw(3, f(1004, 0x0010, MARCH, 3, 0))),
            b.value("V", Data::Raw(3, table(V_TEXT, &[(0x0C, wide("mallory"))]))),
        ];
        let gone = b.key("000003EC", MARCH, &values, &[]);
        let gone_name = b.key("mallory", MARCH, &[], &[]);
        let names = b.key("Names", MARCH, &[], &[]);
        let users = b.key("Users", MARCH, &[], &[names]);
        let domain_v = b.value("V", Data::Raw(3, [vec![0u8; 40], sid(None)].concat()));
        let account = b.key("Account", MARCH, &[domain_v], &[users]);
        let domains = b.key("Domains", MARCH, &[], &[account]);
        let sam = b.key("SAM", MARCH, &[], &[domains]);
        let root = b.key("ROOT", MARCH, &[], &[sam]);
        for (child, parent) in [
            (gone_name, names),
            (gone, users),
            (names, users),
            (users, account),
            (account, domains),
            (domains, sam),
            (sam, root),
        ] {
            b.adopt(child, parent);
        }
        b.free_key(gone);
        b.free_key(gone_name);
        let source =
            SourceFile::from_bytes(r"C:\Windows\System32\config\SAM", b.finish(root, 1, 1));

        let entries = LocalAccounts.parse(&[source]).unwrap();
        crate::assert_declared_fields("local_accounts", &FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["rid"], 1004);
        assert_eq!(entries[0]["username"], "mallory");
        assert_eq!(entries[0]["deleted"], true);
        assert_eq!(entries[0]["logon_count"], 3);
        assert!(entries[0]["created"].is_i64());
        assert!(entries[0]["sid"].as_str().unwrap().ends_with("-1004"));
    }

    fn sam() -> Vec<u8> {
        let mut b = Builder::new();
        // The administrator: disabled, never signed in, no password.
        let admin = [
            b.value("F", Data::Raw(3, f(500, 0x0211, 0, 0, 0))),
            b.value(
                "V",
                Data::Raw(
                    3,
                    table(
                        V_TEXT,
                        &[
                            (0x0C, wide("Administrator")),
                            (0x24, wide("Built-in account")),
                            (0x9C, vec![2, 0, 1, 0]),
                            // The heading of a hash as it is stored
                            // now, and no hash after it.
                            (0xA8, [vec![2, 0, 2, 0], vec![0; 20]].concat()),
                        ],
                    ),
                ),
            ),
        ];
        // An account made on the machine, signed in with a Microsoft
        // account, with a password and a hint.
        let ada = [
            b.value("F", Data::Raw(3, f(1001, 0x0010, MARCH + 2 * DAY, 42, 3))),
            b.value(
                "V",
                Data::Raw(
                    3,
                    table(
                        V_TEXT,
                        &[
                            (0x0C, wide("ada")),
                            (0x18, wide("Ada Lovelace")),
                            (0x48, wide(r"\\server\home\ada")),
                            (0x54, wide("H:")),
                            (0x9C, vec![2, 0, 1, 0]),
                            (0xA8, [vec![2, 0, 2, 0], vec![0x5A; 0x34]].concat()),
                        ],
                    ),
                ),
            ),
            b.value("UserPasswordHint", Data::Raw(3, wide("the usual"))),
            b.value("InternetUserName", Data::Raw(3, wide("ada@example.com\0"))),
            b.value("GivenName", Data::Raw(3, wide("Ada"))),
            b.value("Surname", Data::Raw(3, wide("Lovelace"))),
        ];
        let admin_key = b.key("000001F4", MARCH, &admin, &[]);
        let ada_key = b.key("000003E9", MARCH + 3 * DAY, &ada, &[]);
        let names = [
            b.key("Administrator", MARCH, &[], &[]),
            b.key("ada", MARCH + DAY, &[], &[]),
        ];
        let names_key = b.key("Names", MARCH, &[], &names);
        let users = b.key("Users", MARCH, &[], &[admin_key, ada_key, names_key]);
        // A group of the machine's own, with ada in it.
        // How many members a group has is beside the table, not in it.
        let mut own_c = table(
            0x34,
            &[(0x10, wide("Night Shift")), (0x28, sid(Some(1001)))],
        );
        own_c[0x30..0x34].copy_from_slice(&1u32.to_le_bytes());
        let own = b.value("C", Data::Raw(3, own_c));
        let own_group = b.key("000003EA", MARCH, &[own], &[]);
        let own_aliases = b.key("Aliases", MARCH, &[], &[own_group]);
        // The machine's SID is at the end of the domain's own `V`.
        let domain_v = b.value("V", Data::Raw(3, [vec![0u8; 40], sid(None)].concat()));
        let account = b.key("Account", MARCH, &[domain_v], &[users, own_aliases]);
        // The administrators: both accounts, and one from elsewhere.
        let mut members = sid(Some(500));
        members.extend(sid(Some(1001)));
        members.extend([1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0]);
        let mut admins_c = table(0x34, &[(0x10, wide("Administrators")), (0x28, members)]);
        admins_c[0x30..0x34].copy_from_slice(&3u32.to_le_bytes());
        let admins = b.value("C", Data::Raw(3, admins_c));
        let admins_group = b.key("00000220", MARCH, &[admins], &[]);
        let builtin_aliases = b.key("Aliases", MARCH, &[], &[admins_group]);
        let builtin = b.key("Builtin", MARCH, &[], &[builtin_aliases]);
        let domains = b.key("Domains", MARCH, &[], &[account, builtin]);
        let sam = b.key("SAM", MARCH, &[], &[domains]);
        let root = b.key("ROOT", MARCH, &[], &[sam]);
        b.finish(root, 1, 1)
    }

    #[test]
    fn each_group_is_an_entry_with_its_members_by_sid_and_name() {
        let path = r"C:\Windows\System32\config\SAM";
        let entries = LocalGroups
            .parse(&[SourceFile::from_bytes(path, sam())])
            .unwrap();
        crate::assert_declared_fields("local_groups", &GROUP_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let admins = &entries[0];
        assert_eq!(admins["domain"], "Builtin");
        assert_eq!(admins["rid"], 544);
        assert_eq!(admins["sid"], "S-1-5-32-544");
        assert_eq!(admins["name"], "Administrators");
        assert_eq!(admins["member_count"], 3);
        assert_eq!(
            admins["members"],
            "S-1-5-21-1111-2222-3333-500, S-1-5-21-1111-2222-3333-1001, S-1-5-11"
        );
        assert_eq!(
            admins["member_names"],
            "Administrator, ada, NT AUTHORITY\\Authenticated Users"
        );
        assert_eq!(admins["key_path"], r"SAM\Domains\Builtin\Aliases\00000220");
        assert_eq!(admins["error"], Value::Null);
        let own = &entries[1];
        assert_eq!(own["domain"], "Account");
        assert_eq!(own["sid"], "S-1-5-21-1111-2222-3333-1002");
        assert_eq!(own["name"], "Night Shift");
        assert_eq!(own["member_names"], "ada");
    }

    #[test]
    fn each_account_is_an_entry_with_its_times_flags_and_groups() {
        let path = r"C:\Windows\System32\config\SAM";
        let source = SourceFile::from_bytes(path, sam());
        let entries = LocalAccounts.parse(&[source]).unwrap();
        crate::assert_declared_fields("local_accounts", &FIELDS, &entries);
        assert_eq!(entries.len(), 2);

        let admin = &entries[0];
        assert_eq!(admin["rid"], 500);
        assert_eq!(admin["sid"], "S-1-5-21-1111-2222-3333-500");
        assert_eq!(admin["username"], "Administrator");
        assert_eq!(admin["comment"], "Built-in account");
        assert_eq!(admin["full_name"], Value::Null);
        assert_eq!(admin["created"], MARCH_MS);
        // Never signed in, and set never to expire.
        assert_eq!(admin["last_logon"], Value::Null);
        assert_eq!(admin["expires"], Value::Null);
        assert_eq!(admin["last_password_change"], MARCH_MS + DAY_MS);
        assert_eq!(admin["disabled"], true);
        assert_eq!(admin["password_never_expires"], true);
        assert_eq!(admin["locked_out"], false);
        assert_eq!(
            admin["flags"],
            json!(["disabled", "normal_account", "password_never_expires"])
        );
        assert_eq!(admin["groups"], json!(["Administrators"]));
        // What is kept before a hash, and no hash.
        assert_eq!(admin["has_nt_hash"], false);
        assert_eq!(admin["source"], path);
        assert_eq!(admin["hive_state"], "clean");
        assert_eq!(admin["key_path"], r"SAM\Domains\Account\Users\000001F4");

        let ada = &entries[1];
        assert_eq!(ada["rid"], 1001);
        assert_eq!(ada["sid"], "S-1-5-21-1111-2222-3333-1001");
        assert_eq!(ada["username"], "ada");
        assert_eq!(ada["full_name"], "Ada Lovelace");
        assert_eq!(ada["created"], MARCH_MS + DAY_MS);
        assert_eq!(ada["last_logon"], MARCH_MS + 2 * DAY_MS);
        assert_eq!(ada["key_last_write"], MARCH_MS + 3 * DAY_MS);
        assert_eq!(ada["logon_count"], 42);
        assert_eq!(ada["failed_logon_count"], 3);
        assert_eq!(ada["disabled"], false);
        assert_eq!(ada["flags"], json!(["normal_account"]));
        assert_eq!(ada["groups"], json!(["Administrators", "Night Shift"]));
        assert_eq!(ada["has_lm_hash"], false);
        assert_eq!(ada["has_nt_hash"], true);
        assert_eq!(ada["password_hint"], "the usual");
        assert_eq!(ada["home_directory"], r"\\server\home\ada");
        assert_eq!(ada["home_drive"], "H:");
        assert_eq!(ada["internet_user_name"], "ada@example.com");
        assert_eq!(ada["given_name"], "Ada");
        assert_eq!(ada["surname"], "Lovelace");
        assert_eq!(ada["error"], Value::Null);
        // The hash itself is nowhere in what is reported.
        assert!(!entries
            .iter()
            .any(|entry| entry.to_string().contains("5a5a5a")));
    }

    #[test]
    fn a_hive_with_no_accounts_has_none_and_a_damaged_account_says_so() {
        let mut b = Builder::new();
        let root = b.key("ROOT", MARCH, &[], &[]);
        let empty = SourceFile::from_bytes(r"C:\Windows\System32\config\SAM", b.finish(root, 1, 1));
        assert!(LocalAccounts.parse(&[empty]).unwrap().is_empty());

        // An account whose values were cut short: what there is, and why
        // the rest is not there. Never a panic.
        let mut b = Builder::new();
        let short = [
            b.value("F", Data::Raw(3, vec![0u8; 16])),
            b.value("V", Data::Raw(3, vec![0xFF; 0x40])),
        ];
        let key = b.key("000003E9", MARCH, &short, &[]);
        let users = b.key("Users", MARCH, &[], &[key]);
        let account = b.key("Account", MARCH, &[], &[users]);
        let domains = b.key("Domains", MARCH, &[], &[account]);
        let sam = b.key("SAM", MARCH, &[], &[domains]);
        let root = b.key("ROOT", MARCH, &[], &[sam]);
        let source =
            SourceFile::from_bytes(r"C:\Windows\System32\config\SAM", b.finish(root, 1, 1));
        let entries = LocalAccounts.parse(&[source]).unwrap();
        crate::assert_declared_fields("local_accounts", &FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["rid"], 1001);
        assert_eq!(entries[0]["username"], Value::Null);
        assert_eq!(entries[0]["sid"], Value::Null);
        assert_eq!(entries[0]["groups"], json!([]));
        assert!(entries[0]["error"].as_str().unwrap().contains("too short"));
    }

    /// Reads the SAM hive `FK_SAM` names and prints its accounts: for
    /// looking at a real hive by hand.
    #[test]
    #[ignore]
    fn dump() {
        let Ok(path) = std::env::var("FK_SAM") else {
            return;
        };
        let mut sources = vec![SourceFile::from_bytes(
            r"C:\Windows\System32\config\SAM",
            std::fs::read(&path).unwrap(),
        )];
        for log in ["LOG1", "LOG2"] {
            if let Ok(bytes) = std::fs::read(format!("{path}.{log}")) {
                sources.push(SourceFile::from_bytes(
                    format!(r"C:\Windows\System32\config\SAM.{log}"),
                    bytes,
                ));
            }
        }
        for entry in LocalAccounts.parse(&sources).unwrap() {
            println!("{entry}");
        }
    }
}
