//! The accounts, groups and shared folders of a Mac, from the folder in
//! which it keeps its own directory: a file for each, read by root
//! only. Each key of such a file holds a list of values.
//!
//! `local_accounts`: one entry for each account.
//!   account_name, aliases     its short name, and any other names it
//!                             answers to
//!   uid, gid                  its number and its group's
//!   full_name, home_directory, shell
//!   generated_uid             the identifier macOS made for it
//!   hidden                    true if kept off the login window
//!   system_account            true for one of macOS's own: a number
//!                             under 500, or a name that begins with `_`
//!   has_password              false where the password field says no
//!                             password will ever match
//!   has_password_hash, hash_types
//!                             whether a hash is kept and of what kinds.
//!                             The hash itself is not given
//!   password_hint
//!   authentication_authority  how the account is signed in to
//!   created, password_last_set, last_failed_login, failed_login_count
//!                             from the account's policy data
//!   has_linked_identity       true if it is tied to an online account
//!   apple_id                  the Apple account it is tied to, by the
//!                             name that account is signed in to with
//!   apple_account             what the record keeps of that tie, as kept:
//!                             each linked identity with its name, full
//!                             name, principal and when it was made
//!   other_keys                the names of what else the file holds
//!
//! `local_groups`: one entry for each group: `name`, `gid`,
//! `full_name`, `generated_uid`, `members` (short names),
//! `member_uids` (the identifiers of members), `nested_groups` (the
//! identifiers of groups within it), `comment`, `system_group`.
//!
//! `password_policy`: the rules an account's password and sign-in must
//! meet, from the policy data kept for the directory node (the rules
//! for every account) and for each account (its own, where it has
//! any). One entry for each rule, and one with `record` `settings` for
//! each place that holds the node's own settings.
//!   scope                     `machine` or `user`
//!   account_name, uid         whose, where `scope` is `user`
//!   record                    `policy` or `settings`
//!   category                  `authentication` (whether a sign-in is
//!                             allowed), `password_content` (what a
//!                             password must contain) or
//!                             `password_change` (when it must change)
//!   policy_identifier         the rule's name, such as
//!                             `com.apple.defaultpasswordpolicy`
//!   policy_content            the rule itself, as the predicate the
//!                             system evaluates
//!   description               the rule in English, where the system
//!                             keeps one
//!   parameters                the values the rule refers to
//!   password_history_depth    of a `settings` entry: how many old
//!                             passwords may not be used again
//!   store_last_login_time     of a `settings` entry: whether the node
//!                             records when each account signed in
//!   other_keys                the names of what else the policy data holds
//!
//! `shares`: one entry for each folder shared from this Mac: `name`,
//! `path`, and for each way of sharing (`smb`, `afp`) whether it is on,
//! under what name, and whether guests are let in; `other_keys` as
//! above. The server's own settings are an entry with `record` set to
//! `server`, its `name` the name it is known by on the network and its
//! `description` in `comment`.

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed};
use crate::plist::{self, Plist};
use crate::{ParseError, Parser, SourceFile};

/// The first value of a key, as text.
fn first(record: &Plist, key: &str) -> Option<String> {
    let value = record.get(key)?;
    let one = value.list().first().unwrap_or(value);
    match one {
        Plist::Text(text) => Some(text.clone()),
        Plist::Integer(number) => Some(number.to_string()),
        _ => None,
    }
}

fn number(record: &Plist, key: &str) -> Option<i64> {
    first(record, key)?.trim().parse().ok()
}

fn flag(record: &Plist, key: &str) -> Option<bool> {
    let text = first(record, key)?;
    Some(matches!(text.trim(), "1" | "YES" | "yes" | "true"))
}

/// Every value of a key that is text.
fn all(record: &Plist, key: &str) -> Vec<String> {
    record
        .get(key)
        .map(|value| value.texts().into_iter().map(str::to_string).collect())
        .unwrap_or_default()
}

/// The property list kept as bytes under a key.
fn within(record: &Plist, key: &str) -> Option<Plist> {
    let value = record.get(key)?;
    match value.list().first().unwrap_or(value) {
        Plist::Data(bytes) => plist::read(bytes).ok(),
        _ => None,
    }
}

/// A time kept as seconds since 1970, with or without a fraction.
fn seconds(value: Option<&Plist>) -> Option<i64> {
    let seconds = match value? {
        Plist::Real(seconds) => *seconds,
        Plist::Integer(seconds) => *seconds as f64,
        Plist::Date(when) => return *when,
        _ => return None,
    };
    (seconds > 0.0).then(|| (seconds * 1000.0) as i64)
}

fn others(record: &Plist, read: &[&str]) -> Value {
    json!(record
        .pairs()
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| !read.contains(name) && !name.starts_with("_writers_"))
        .collect::<Vec<_>>())
}

/// One of macOS's own: a number under 500, or a name that begins `_`.
fn of_the_system(name: Option<&str>, id: Option<i64>) -> Option<bool> {
    if name.is_none() && id.is_none() {
        return None;
    }
    Some(name.is_some_and(|name| name.starts_with('_')) || id.is_some_and(|id| id < 500))
}

/// Reads each source as a directory record and hands it to `fill`.
fn records(
    sources: &[SourceFile],
    fields: &[&str],
    fill: &dyn Fn(&SourceFile, &Plist, &mut serde_json::Map<String, Value>),
) -> Result<Vec<Value>, ParseError> {
    let mut entries = Vec::new();
    for source in sources {
        match plist::read(&bytes_of(source)?) {
            Ok(record) => {
                let mut entry = begin(source, fields);
                fill(source, &record, &mut entry);
                entries.push(Value::Object(entry));
            }
            Err(why) => entries.push(failed(source, fields, why.to_string())),
        }
    }
    Ok(entries)
}

const FILE: [&str; 9] = [
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
];

macro_rules! with_file {
    ($name:ident: $($own:literal),* $(,)?) => {
        const $name: &[&str] = &[
            FILE[0], FILE[1], FILE[2], FILE[3], FILE[4], FILE[5], FILE[6], FILE[7], FILE[8],
            $($own,)*
            "error",
        ];
    };
}

with_file!(ACCOUNT_FIELDS:
    "account_name", "aliases", "uid", "gid", "full_name", "home_directory", "shell",
    "generated_uid", "hidden", "system_account", "has_password", "has_password_hash",
    "hash_types", "password_hint", "authentication_authority", "created",
    "password_last_set", "last_failed_login", "failed_login_count", "has_linked_identity",
    "apple_id", "apple_account", "other_keys",
);

pub struct MacAccounts;

impl Parser for MacAccounts {
    fn artifact_id(&self) -> &'static str {
        "local_accounts"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        ACCOUNT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        records(sources, ACCOUNT_FIELDS, &|_, record, entry| {
            let names = all(record, "name");
            let name = names.first().cloned();
            let uid = number(record, "uid");
            entry.insert("account_name".into(), json!(name));
            entry.insert(
                "aliases".into(),
                json!(names.iter().skip(1).collect::<Vec<_>>()),
            );
            entry.insert("uid".into(), json!(uid));
            entry.insert("gid".into(), json!(number(record, "gid")));
            entry.insert("full_name".into(), json!(first(record, "realname")));
            entry.insert("home_directory".into(), json!(first(record, "home")));
            entry.insert("shell".into(), json!(first(record, "shell")));
            entry.insert("generated_uid".into(), json!(first(record, "generateduid")));
            entry.insert("hidden".into(), json!(flag(record, "IsHidden")));
            entry.insert(
                "system_account".into(),
                json!(of_the_system(name.as_deref(), uid)),
            );
            let password = first(record, "passwd");
            entry.insert(
                "has_password".into(),
                json!(password.map(|password| password != "*")),
            );
            let hashes = within(record, "ShadowHashData");
            entry.insert(
                "has_password_hash".into(),
                json!(record.get("ShadowHashData").is_some()),
            );
            let kinds: Option<Vec<&str>> = hashes.as_ref().map(|hashes| {
                hashes
                    .pairs()
                    .iter()
                    .map(|(kind, _)| kind.as_str())
                    .collect()
            });
            entry.insert("hash_types".into(), json!(kinds));
            entry.insert(
                "password_hint".into(),
                json!(first(record, "hint").filter(|hint| !hint.is_empty())),
            );
            let authority = all(record, "authentication_authority");
            entry.insert("authentication_authority".into(), json!(authority));
            let policy = within(record, "accountPolicyData");
            let policy = policy.as_ref();
            entry.insert(
                "created".into(),
                json!(seconds(policy.and_then(|p| p.get("creationTime")))),
            );
            entry.insert(
                "password_last_set".into(),
                json!(seconds(policy.and_then(|p| p.get("passwordLastSetTime")))),
            );
            entry.insert(
                "last_failed_login".into(),
                json!(seconds(policy.and_then(|p| p.get("failedLoginTimestamp")))),
            );
            entry.insert(
                "failed_login_count".into(),
                json!(policy
                    .and_then(|p| p.get("failedLoginCount"))
                    .and_then(Plist::integer)),
            );
            entry.insert(
                "has_linked_identity".into(),
                json!(record.get("LinkedIdentity").is_some()),
            );
            // The tie is a property list kept as bytes, with what is tied
            // under the name of who vouches for it: Apple's is
            // `appleid.apple.com`, holding a list of identities.
            let linked = within(record, "LinkedIdentity");
            let apple = linked.as_ref().and_then(|tie| tie.get("appleid.apple.com"));
            entry.insert(
                "apple_id".into(),
                json!(apple
                    .and_then(|kept| kept.get("linked identities"))
                    .and_then(|identities| identities.list().first())
                    .and_then(|identity| identity.get("name"))
                    .and_then(Plist::text)),
            );
            entry.insert(
                "apple_account".into(),
                apple.map(Plist::to_json).unwrap_or(Value::Null),
            );
            entry.insert(
                "other_keys".into(),
                others(
                    record,
                    &[
                        "name",
                        "uid",
                        "gid",
                        "realname",
                        "home",
                        "shell",
                        "generateduid",
                        "IsHidden",
                        "passwd",
                        "ShadowHashData",
                        "hint",
                        "authentication_authority",
                        "accountPolicyData",
                        "LinkedIdentity",
                        "jpegphoto",
                    ],
                ),
            );
        })
    }
}

with_file!(GROUP_FIELDS:
    "group_name", "gid", "full_name", "generated_uid", "members", "member_uids",
    "nested_groups", "comment", "system_group", "other_keys",
);

pub struct MacGroups;

impl Parser for MacGroups {
    fn artifact_id(&self) -> &'static str {
        "local_groups"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        GROUP_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        records(sources, GROUP_FIELDS, &|_, record, entry| {
            let name = first(record, "name");
            let gid = number(record, "gid");
            entry.insert(
                "system_group".into(),
                json!(of_the_system(name.as_deref(), gid)),
            );
            entry.insert("group_name".into(), json!(name));
            entry.insert("gid".into(), json!(gid));
            entry.insert("full_name".into(), json!(first(record, "realname")));
            entry.insert("generated_uid".into(), json!(first(record, "generateduid")));
            entry.insert("members".into(), json!(all(record, "users")));
            entry.insert("member_uids".into(), json!(all(record, "groupmembers")));
            entry.insert("nested_groups".into(), json!(all(record, "nestedgroups")));
            entry.insert("comment".into(), json!(first(record, "comment")));
            entry.insert(
                "other_keys".into(),
                others(
                    record,
                    &[
                        "name",
                        "gid",
                        "realname",
                        "generateduid",
                        "users",
                        "groupmembers",
                        "nestedgroups",
                        "comment",
                        "passwd",
                    ],
                ),
            );
        })
    }
}

with_file!(SHARE_FIELDS:
    "record", "share_name", "share_path", "smb_shared", "smb_name", "smb_guest_access",
    "afp_shared", "afp_name", "afp_guest_access", "comment", "other_keys",
);

with_file!(POLICY_FIELDS:
    "scope", "account_name", "uid", "record", "category", "policy_identifier",
    "policy_content", "description", "parameters", "password_history_depth",
    "store_last_login_time", "other_keys",
);

/// The policy categories as the system names them, and as they are given.
const CATEGORIES: [(&str, &str); 3] = [
    ("policyCategoryAuthentication", "authentication"),
    ("policyCategoryPasswordContent", "password_content"),
    ("policyCategoryPasswordChange", "password_change"),
];

pub struct PasswordPolicy;

impl PasswordPolicy {
    /// The entries of one record's policy data: nothing for an account
    /// with no rules of its own; the node's settings and each rule for
    /// the node.
    fn read(source: &SourceFile, record: &Plist, entries: &mut Vec<Value>) {
        let of_node = source
            .original_path
            .replace('\\', "/")
            .ends_with("/config/shadowhash.plist");
        let (scope, name, uid) = if of_node {
            ("machine", None, None)
        } else {
            ("user", first(record, "name"), number(record, "uid"))
        };
        let Some(data) = within(record, "accountPolicyData") else {
            if of_node {
                let mut entry = begin(source, POLICY_FIELDS);
                entry.insert("scope".into(), json!(scope));
                entry.insert("record".into(), json!("settings"));
                entries.push(Value::Object(entry));
            }
            return;
        };
        let start = |entries: &mut Vec<Value>, record: &str| -> usize {
            let mut entry = begin(source, POLICY_FIELDS);
            entry.insert("scope".into(), json!(scope));
            entry.insert("account_name".into(), json!(name));
            entry.insert("uid".into(), json!(uid));
            entry.insert("record".into(), json!(record));
            entries.push(Value::Object(entry));
            entries.len() - 1
        };
        let policies = data.get("policies");
        if of_node {
            let at = start(entries, "settings");
            let entry = entries[at].as_object_mut().unwrap();
            entry.insert(
                "password_history_depth".into(),
                json!(data.get("passwordHistoryDepth").and_then(Plist::integer)),
            );
            entry.insert(
                "store_last_login_time".into(),
                json!(data.get("storeLastLoginTime").and_then(Plist::boolean)),
            );
            entry.insert(
                "other_keys".into(),
                others(
                    &data,
                    &["passwordHistoryDepth", "storeLastLoginTime", "policies"],
                ),
            );
        }
        for (key, rules) in policies.map(Plist::pairs).unwrap_or_default() {
            let category = CATEGORIES
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, given)| (*given).to_string())
                .unwrap_or_else(|| {
                    key.strip_prefix("policyCategory")
                        .unwrap_or(key)
                        .to_string()
                });
            for rule in rules.list() {
                let at = start(entries, "policy");
                let entry = entries[at].as_object_mut().unwrap();
                entry.insert("category".into(), json!(category));
                entry.insert(
                    "policy_identifier".into(),
                    json!(rule.get("policyIdentifier").and_then(Plist::text)),
                );
                entry.insert(
                    "policy_content".into(),
                    json!(rule.get("policyContent").and_then(Plist::text)),
                );
                let description = rule
                    .get("policyContentDescription")
                    .and_then(|texts| {
                        texts
                            .get("en")
                            .or_else(|| texts.pairs().first().map(|(_, v)| v))
                    })
                    .and_then(Plist::text);
                entry.insert("description".into(), json!(description));
                entry.insert(
                    "parameters".into(),
                    rule.get("policyParameters")
                        .map(Plist::to_json)
                        .unwrap_or(Value::Null),
                );
                entry.insert(
                    "other_keys".into(),
                    others(
                        rule,
                        &[
                            "policyIdentifier",
                            "policyContent",
                            "policyContentDescription",
                            "policyParameters",
                        ],
                    ),
                );
            }
        }
    }
}

impl Parser for PasswordPolicy {
    fn artifact_id(&self) -> &'static str {
        "password_policy"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        POLICY_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            match plist::read(&bytes_of(source)?) {
                Ok(record) => Self::read(source, &record, &mut entries),
                Err(why) => entries.push(failed(source, POLICY_FIELDS, why.to_string())),
            }
        }
        Ok(entries)
    }
}

pub struct MacShares;

impl Parser for MacShares {
    fn artifact_id(&self) -> &'static str {
        "shares"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        SHARE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        records(sources, SHARE_FIELDS, &|source, record, entry| {
            if source.original_path.ends_with("com.apple.smb.server.plist") {
                entry.insert("record".into(), json!("server"));
                entry.insert("share_name".into(), json!(first(record, "NetBIOSName")));
                entry.insert("comment".into(), json!(first(record, "ServerDescription")));
                entry.insert(
                    "other_keys".into(),
                    others(record, &["NetBIOSName", "ServerDescription"]),
                );
                return;
            }
            entry.insert("record".into(), json!("share"));
            entry.insert("share_name".into(), json!(first(record, "name")));
            entry.insert("share_path".into(), json!(first(record, "directory_path")));
            entry.insert("smb_shared".into(), json!(flag(record, "smb_shared")));
            entry.insert("smb_name".into(), json!(first(record, "smb_name")));
            entry.insert(
                "smb_guest_access".into(),
                json!(flag(record, "smb_guestaccess")),
            );
            entry.insert("afp_shared".into(), json!(flag(record, "afp_shared")));
            entry.insert("afp_name".into(), json!(first(record, "afp_name")));
            entry.insert(
                "afp_guest_access".into(),
                json!(flag(record, "afp_guestaccess")),
            );
            entry.insert(
                "other_keys".into(),
                others(
                    record,
                    &[
                        "name",
                        "directory_path",
                        "smb_shared",
                        "smb_name",
                        "smb_guestaccess",
                        "afp_shared",
                        "afp_name",
                        "afp_guestaccess",
                    ],
                ),
            );
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text, texts};

    const MARCH_MS: i64 = 1_709_251_200_000;

    #[test]
    fn an_account_says_who_it_is_and_when_its_password_was_set_but_not_its_hash() {
        let policy = binary(&dict(&[
            ("creationTime", Plist::Real(MARCH_MS as f64 / 1000.0)),
            (
                "passwordLastSetTime",
                Plist::Real(MARCH_MS as f64 / 1000.0 + 60.5),
            ),
            ("failedLoginCount", Plist::Integer(3)),
            (
                "failedLoginTimestamp",
                Plist::Integer(MARCH_MS / 1000 + 120),
            ),
        ]));
        let hashes = binary(&dict(&[(
            "SALTED-SHA512-PBKDF2",
            dict(&[
                ("iterations", Plist::Integer(40_000)),
                ("entropy", Plist::Data(vec![1, 2, 3])),
            ]),
        )]));
        let ada = binary(&dict(&[
            ("name", texts(&["ada", "ada.lovelace"])),
            ("uid", texts(&["501"])),
            ("gid", texts(&["20"])),
            ("realname", texts(&["Ada Lovelace"])),
            ("home", texts(&["/Users/ada"])),
            ("shell", texts(&["/bin/zsh"])),
            (
                "generateduid",
                texts(&["0A1B2C3D-0000-0000-0000-000000000001"]),
            ),
            ("passwd", texts(&["********"])),
            ("hint", texts(&["the usual"])),
            (
                "authentication_authority",
                texts(&[
                    ";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
                    ";SecureToken;",
                ]),
            ),
            ("ShadowHashData", Plist::List(vec![Plist::Data(hashes)])),
            ("accountPolicyData", Plist::List(vec![Plist::Data(policy)])),
            (
                "LinkedIdentity",
                Plist::List(vec![Plist::Data(binary(&dict(&[(
                    "appleid.apple.com",
                    dict(&[(
                        "linked identities",
                        Plist::List(vec![dict(&[
                            ("name", text("ada@example.com")),
                            ("full name", text("Ada Example")),
                            ("principal", text("12345")),
                        ])]),
                    )]),
                )])))]),
            ),
            ("_writers_hint", texts(&["ada"])),
            ("record_daemon_version", texts(&["8780000"])),
        ]));
        let daemon = binary(&dict(&[
            ("name", texts(&["_example"])),
            ("uid", texts(&["250"])),
            ("gid", texts(&["250"])),
            ("home", texts(&["/var/empty"])),
            ("shell", texts(&["/usr/bin/false"])),
            ("passwd", texts(&["*"])),
            ("IsHidden", texts(&["1"])),
        ]));
        let users = "/var/db/dslocal/nodes/Default/users";
        let entries = MacAccounts
            .parse(&[
                SourceFile::from_bytes(format!("{users}/ada.plist"), ada),
                SourceFile::from_bytes(format!("{users}/_example.plist"), daemon),
                SourceFile::from_bytes(format!("{users}/bad.plist"), b"x".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("local_accounts", MacAccounts.fields(), &entries);
        let one = &entries[0];
        assert_eq!(one["account_name"], "ada");
        assert_eq!(one["aliases"], json!(["ada.lovelace"]));
        assert_eq!((&one["uid"], &one["gid"]), (&json!(501), &json!(20)));
        assert_eq!(one["full_name"], "Ada Lovelace");
        assert_eq!(
            (&one["home_directory"], &one["shell"]),
            (&json!("/Users/ada"), &json!("/bin/zsh"))
        );
        assert_eq!(
            (&one["system_account"], &one["hidden"]),
            (&json!(false), &Value::Null)
        );
        assert_eq!(
            (&one["has_password"], &one["has_password_hash"]),
            (&json!(true), &json!(true))
        );
        assert_eq!(one["hash_types"], json!(["SALTED-SHA512-PBKDF2"]));
        assert_eq!(one["password_hint"], "the usual");
        assert_eq!(one["authentication_authority"].as_array().unwrap().len(), 2);
        assert_eq!(one["created"], MARCH_MS);
        assert_eq!(one["password_last_set"], MARCH_MS + 60_500);
        assert_eq!(
            (&one["has_linked_identity"], &one["apple_id"]),
            (&json!(true), &json!("ada@example.com"))
        );
        assert_eq!(
            one["apple_account"]["linked identities"][0]["full name"],
            "Ada Example"
        );
        assert_eq!(
            (&one["failed_login_count"], &one["last_failed_login"]),
            (&json!(3), &json!(MARCH_MS + 120_000))
        );
        assert_eq!(one["other_keys"], json!(["record_daemon_version"]));
        assert!(!one.to_string().contains("entropy"));
        let two = &entries[1];
        assert_eq!(
            (&two["system_account"], &two["hidden"]),
            (&json!(true), &json!(true))
        );
        assert_eq!(
            (&two["has_password"], &two["has_password_hash"]),
            (&json!(false), &json!(false))
        );
        assert_eq!(two["created"], Value::Null);
        assert!(entries[2]["error"].is_string());
    }

    #[test]
    fn a_group_names_its_members_and_the_groups_within_it() {
        let admin = binary(&dict(&[
            ("name", texts(&["admin"])),
            ("gid", texts(&["80"])),
            ("realname", texts(&["Administrators"])),
            (
                "generateduid",
                texts(&["ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050"]),
            ),
            ("users", texts(&["root", "ada"])),
            (
                "groupmembers",
                texts(&["0A1B2C3D-0000-0000-0000-000000000001"]),
            ),
            (
                "nestedgroups",
                texts(&["ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000005C"]),
            ),
            ("passwd", texts(&["*"])),
        ]));
        let team = binary(&dict(&[
            ("name", texts(&["team"])),
            ("gid", texts(&["701"])),
            ("comment", texts(&["made by hand"])),
        ]));
        let groups = "/var/db/dslocal/nodes/Default/groups";
        let entries = MacGroups
            .parse(&[
                SourceFile::from_bytes(format!("{groups}/admin.plist"), admin),
                SourceFile::from_bytes(format!("{groups}/team.plist"), team),
            ])
            .unwrap();
        crate::assert_declared_fields("local_groups", MacGroups.fields(), &entries);
        assert_eq!(
            (&entries[0]["group_name"], &entries[0]["gid"]),
            (&json!("admin"), &json!(80))
        );
        assert_eq!(entries[0]["members"], json!(["root", "ada"]));
        assert_eq!(entries[0]["member_uids"].as_array().unwrap().len(), 1);
        assert_eq!(entries[0]["nested_groups"].as_array().unwrap().len(), 1);
        assert_eq!(entries[0]["system_group"], true);
        assert_eq!(
            (&entries[1]["system_group"], &entries[1]["comment"]),
            (&json!(false), &json!("made by hand"))
        );
        assert_eq!(entries[1]["members"], json!([]));
    }

    #[test]
    fn the_rules_of_the_node_and_of_an_account_are_each_an_entry() {
        use crate::plist::build::{binary, dict, text, texts};
        let rule = |id: &str, content: &str| {
            dict(&[
                ("policyIdentifier", text(id)),
                ("policyContent", text(content)),
                (
                    "policyContentDescription",
                    dict(&[
                        ("en", text("Four characters or more")),
                        ("de", text("Vier")),
                    ]),
                ),
                (
                    "policyParameters",
                    dict(&[("minimumLength", Plist::Integer(4))]),
                ),
            ])
        };
        let node_data = binary(&dict(&[
            ("passwordHistoryDepth", Plist::Integer(3)),
            ("storeLastLoginTime", Plist::Bool(false)),
            (
                "policies",
                dict(&[
                    (
                        "policyCategoryPasswordContent",
                        Plist::List(vec![rule(
                            "com.apple.defaultpasswordpolicy",
                            "policyAttributePassword matches '^$|.{4,}+'",
                        )]),
                    ),
                    (
                        "policyCategoryAuthentication",
                        Plist::List(vec![rule(
                            "lockout",
                            "policyAttributeFailedAuthentications < 10",
                        )]),
                    ),
                ]),
            ),
        ]));
        let node = binary(&dict(&[
            ("name", texts(&["shadowhash"])),
            (
                "accountPolicyData",
                Plist::List(vec![Plist::Data(node_data)]),
            ),
        ]));
        let own = binary(&dict(&[("creationTime", Plist::Real(1.7e9))]));
        let quiet = binary(&dict(&[
            ("name", texts(&["ada"])),
            ("uid", texts(&["501"])),
            ("accountPolicyData", Plist::List(vec![Plist::Data(own)])),
        ]));
        let strict_data = binary(&dict(&[(
            "policies",
            dict(&[(
                "policyCategoryPasswordChange",
                Plist::List(vec![rule(
                    "expiry",
                    "policyAttributeCurrentTime > policyAttributeLastPasswordChangeTime + 7776000",
                )]),
            )]),
        )]));
        let strict = binary(&dict(&[
            ("name", texts(&["grace"])),
            ("uid", texts(&["502"])),
            (
                "accountPolicyData",
                Plist::List(vec![Plist::Data(strict_data)]),
            ),
        ]));
        let entries = PasswordPolicy
            .parse(&[
                SourceFile::from_bytes(
                    "/var/db/dslocal/nodes/Default/config/shadowhash.plist",
                    node,
                ),
                SourceFile::from_bytes("/var/db/dslocal/nodes/Default/users/ada.plist", quiet),
                SourceFile::from_bytes("/var/db/dslocal/nodes/Default/users/grace.plist", strict),
            ])
            .unwrap();
        crate::assert_declared_fields("password_policy", PasswordPolicy.fields(), &entries);
        assert_eq!(entries.len(), 4);
        let settings = &entries[0];
        assert_eq!(
            (
                &settings["scope"],
                &settings["record"],
                &settings["password_history_depth"],
                &settings["store_last_login_time"]
            ),
            (
                &json!("machine"),
                &json!("settings"),
                &json!(3),
                &json!(false)
            )
        );
        let content = &entries[1];
        assert_eq!(
            (
                &content["category"],
                &content["policy_identifier"],
                &content["description"],
                &content["parameters"]["minimumLength"]
            ),
            (
                &json!("password_content"),
                &json!("com.apple.defaultpasswordpolicy"),
                &json!("Four characters or more"),
                &json!(4)
            )
        );
        assert_eq!(entries[2]["category"], "authentication");
        let own = &entries[3];
        assert_eq!(
            (
                &own["scope"],
                &own["account_name"],
                &own["uid"],
                &own["category"]
            ),
            (
                &json!("user"),
                &json!("grace"),
                &json!(502),
                &json!("password_change")
            )
        );
    }

    #[test]
    fn a_shared_folder_says_how_it_is_shared_and_whether_guests_may_come() {
        let share = binary(&dict(&[
            ("name", texts(&["Projects"])),
            ("directory_path", texts(&["/Users/ada/Projects"])),
            ("smb_shared", texts(&["1"])),
            ("smb_name", texts(&["Projects"])),
            ("smb_guestaccess", texts(&["0"])),
            ("afp_shared", texts(&["0"])),
            ("sharepoint_account_uuid", texts(&["0A1B"])),
        ]));
        let server = binary(&dict(&[
            ("NetBIOSName", text("ADAS-MAC")),
            ("ServerDescription", text("Ada's Mac")),
            ("DOSCodePage", text("437")),
        ]));
        let entries = MacShares
            .parse(&[
                SourceFile::from_bytes(
                    "/var/db/dslocal/nodes/Default/sharepoints/Projects.plist",
                    share,
                ),
                SourceFile::from_bytes(
                    "/Library/Preferences/SystemConfiguration/com.apple.smb.server.plist",
                    server,
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("shares", MacShares.fields(), &entries);
        assert_eq!(
            (&entries[0]["record"], &entries[0]["share_name"]),
            (&json!("share"), &json!("Projects"))
        );
        assert_eq!(entries[0]["share_path"], "/Users/ada/Projects");
        assert_eq!(
            (&entries[0]["smb_shared"], &entries[0]["smb_guest_access"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(
            (&entries[0]["afp_shared"], &entries[0]["afp_name"]),
            (&json!(false), &Value::Null)
        );
        assert_eq!(entries[0]["other_keys"], json!(["sharepoint_account_uuid"]));
        assert_eq!(
            (&entries[1]["record"], &entries[1]["share_name"]),
            (&json!("server"), &json!("ADAS-MAC"))
        );
        assert_eq!(entries[1]["comment"], "Ada's Mac");
        assert_eq!(entries[1]["other_keys"], json!(["DOSCodePage"]));
    }
}
