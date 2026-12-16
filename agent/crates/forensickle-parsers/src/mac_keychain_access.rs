//! Who may use what is in a keychain: names, and never the secrets.
//!
//! In the older kind of keychain file each password is encrypted with a
//! key of its own, and beside that key, in the clear, is a list of what
//! may be done with it and by whom. A private key has such a list of
//! its own. This is what decides whether a program is given a password
//! at once, or the person is asked first. A list that lets any program
//! read a password, or that names a program out of place, is worth a
//! look.
//!
//! The newer kind (`keychain-2.db`) keeps no such list: there a
//! program's group decides, which `keychain` gives as `access_group`.
//!
//! The part of the file that is encrypted is stepped over.
//!
//! `keychain_access`: one entry for each rule of each item.
//!   source              the keychain
//!   record_type, record_number
//!                       the item, as `keychain` numbers it
//!   name, account, service, server
//!                       the item's own, as far as it has them
//!   rule                which of the item's rules this is, from 0;
//!                       rule 0 says who may change the others
//!   purposes            what it allows: `decrypt` is reading the
//!                       secret, `change_acl` changing these rules,
//!                       `partition_id` the groups below
//!   access              `any_program`, `listed_programs` (any other has
//!                       to ask), `ask` (every program has to ask) or
//!                       `process_user` (any program of a user's) or
//!                       `partitions`
//!   programs            the programs listed: each one's `path` when it
//!                       was added, and the `identifiers` and `teams`
//!                       its signature has to show
//!   process_uid, process_gid
//!                       the user and group a program has to run as
//!   password_required   true if saying yes takes the keychain's password
//!   partitions          the groups of programs the item is held to:
//!                       `apple:`, `teamid:` and a developer's number
//!   error               a list or a keychain that could not be read

use std::collections::{HashMap, HashSet};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_databases::blank;
use crate::mac_keychain::{bytes_in, records, tables_of, text_or_hex, type_of, u32_at, Attribute};
use crate::plist;
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record_type",
    "record_number",
    "name",
    "account",
    "service",
    "server",
    "rule",
    "purposes",
    "access",
    "programs",
    "process_uid",
    "process_gid",
    "password_required",
    "partitions",
    "error",
];

/// What begins a key as a keychain holds it.
const KEY: u32 = 0xfade_0711;
/// Where a key's list begins: after its head, what kind of key it is
/// and the signature over it.
const LIST_AT: usize = 136;
/// How deep one condition is followed into another.
const DEEPEST: usize = 16;
/// The most rules, conditions or purposes of one list.
const MOST: u32 = 4096;

/// Reads one part after another, each starting at a multiple of four.
struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn number(&mut self) -> Result<u32, String> {
        let number = u32_at(self.data, self.at).ok_or("the list is cut short")?;
        self.at += 4;
        Ok(number)
    }

    fn count(&mut self) -> Result<u32, String> {
        let count = self.number()?;
        if count > MOST {
            return Err(format!("the list gives a count of {count}"));
        }
        Ok(count)
    }

    fn bytes(&mut self, size: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(size).ok_or("the list is cut short")?;
        let bytes = self.data.get(self.at..end).ok_or("the list is cut short")?;
        self.at = end.next_multiple_of(4);
        Ok(bytes)
    }

    fn sized(&mut self) -> Result<&'a [u8], String> {
        let size = self.number()? as usize;
        self.bytes(size)
    }

    /// Text that ends with a zero.
    fn text(&mut self) -> Result<String, String> {
        let rest = self.data.get(self.at..).ok_or("the list is cut short")?;
        let size = rest
            .iter()
            .position(|byte| *byte == 0)
            .ok_or("the list is cut short")?;
        let text = String::from_utf8_lossy(&rest[..size]).into_owned();
        self.bytes(size + 1)?;
        Ok(text)
    }
}

/// What a rule asks of whoever wants to use the item.
#[derive(Default)]
struct Asked {
    any: bool,
    prompt: bool,
    password: bool,
    programs: Vec<Value>,
    user: Option<u32>,
    group: Option<u32>,
    partitions: Option<Vec<String>>,
}

/// The names a signature has to show, from the requirement it has to
/// meet. Nothing is said of how they are joined.
fn requirement(
    cursor: &mut Cursor<'_>,
    identifiers: &mut Vec<String>,
    teams: &mut Vec<String>,
    depth: usize,
) -> Result<(), String> {
    if depth > DEEPEST * 4 {
        return Err("a requirement goes too deep".into());
    }
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    /// What a value is compared with, where it is with text.
    fn compared<'a>(cursor: &mut Cursor<'a>) -> Result<Option<&'a [u8]>, String> {
        match cursor.number()? {
            0 | 14 => Ok(None),
            9..=13 => cursor.bytes(8).map(|_| None),
            _ => cursor.sized().map(Some),
        }
    }
    match cursor.number()? & 0x00ff_ffff {
        // Never, always, Apple's own, and other marks that stand alone.
        0 | 1 | 3 | 13 | 15 | 20 | 21 | 23 => {}
        2 => identifiers.push(text(cursor.sized()?)),
        4 => {
            cursor.number()?;
            cursor.sized()?;
        }
        5 => {
            cursor.sized()?;
            cursor.sized()?;
        }
        6 | 7 => {
            requirement(cursor, identifiers, teams, depth + 1)?;
            requirement(cursor, identifiers, teams, depth + 1)?;
        }
        8 | 18 | 19 => {
            cursor.sized()?;
        }
        9 => requirement(cursor, &mut Vec::new(), &mut Vec::new(), depth + 1)?,
        10 | 16 => {
            cursor.sized()?;
            compared(cursor)?;
        }
        11 | 14 | 17 | 22 => {
            cursor.number()?;
            let field = cursor.sized()?;
            let value = compared(cursor)?;
            if let Some(value) = value.filter(|_| field == b"subject.OU") {
                teams.push(text(value));
            }
        }
        12 => {
            cursor.number()?;
        }
        other => return Err(format!("a requirement of a kind not known ({other})")),
    }
    Ok(())
}

/// A program a rule names.
fn program(comment: &[u8]) -> Value {
    let size = comment
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(comment.len());
    let path = String::from_utf8_lossy(&comment[..size]);
    let (mut identifiers, mut teams) = (Vec::new(), Vec::new());
    let signed = comment.get((size + 1).next_multiple_of(4)..);
    // Its magic, its size and the kind of requirement come first.
    if let Some(signed) = signed.filter(|signed| u32_at(signed, 0) == Some(0xfade_0c00)) {
        let mut cursor = Cursor {
            data: signed,
            at: 12,
        };
        // The names found before one that cannot be read still hold.
        let _ = requirement(&mut cursor, &mut identifiers, &mut teams, 0);
    }
    identifiers.dedup();
    teams.dedup();
    json!({
        "path": (!path.is_empty()).then_some(path),
        "identifiers": identifiers,
        "teams": teams,
    })
}

fn condition(cursor: &mut Cursor<'_>, asked: &mut Asked, depth: usize) -> Result<(), String> {
    if depth > DEEPEST {
        return Err("the list goes too deep".into());
    }
    let kind = cursor.number()?;
    let (version, kind) = (kind >> 24, kind & 0x00ff_ffff);
    match kind {
        1 => asked.any = true,
        // So many of these.
        123 => {
            let count = cursor.count()?;
            cursor.number()?;
            for _ in 0..count {
                condition(cursor, asked, depth + 1)?;
            }
        }
        // A program, by its signature.
        116 => {
            cursor.number()?;
            cursor.sized()?;
            asked.programs.push(program(cursor.sized()?));
        }
        // A note, with its size as eight bytes. It asks for nothing.
        12 => {
            cursor.number()?;
            cursor.sized()?;
        }
        // The person is asked.
        0x0001_0000 => {
            asked.prompt = true;
            if version > 0 {
                asked.password |= cursor.number()? & 1 != 0;
            }
            cursor.text()?;
        }
        // Whoever runs it: which of the two counts, and their numbers.
        0x0001_0003 => {
            let which = cursor.number()?;
            let (user, group) = (cursor.number()?, cursor.number()?);
            asked.user = (which & 1 != 0).then_some(user);
            asked.group = (which & 2 != 0).then_some(group);
        }
        // Groups of programs; the same form holds the mark that shows
        // the list was not tampered with.
        0x0001_000c => {
            let held = cursor.sized()?;
            let read = plist::read(held).ok();
            let groups = read.as_ref().and_then(|read| read.get("Partitions"));
            let groups = groups.map(|groups| groups.texts()).unwrap_or_default();
            asked.partitions = Some(groups.iter().map(|text| text.to_string()).collect());
        }
        other => return Err(format!("a condition of a kind not known ({other:#x})")),
    }
    Ok(())
}

fn purpose(number: u32) -> String {
    let name = match number {
        1 => "any",
        17 => "db_delete",
        19 => "db_insert",
        20 => "db_modify",
        21 => "db_read",
        22 => "dbs_create",
        23 => "dbs_delete",
        24 => "decrypt",
        25 => "delete",
        28 => "derive",
        35 => "encrypt",
        37 => "export_clear",
        38 => "export_wrapped",
        41 => "genkey",
        47 => "import_clear",
        48 => "import_wrapped",
        57 => "login",
        59 => "mac",
        115 => "sign",
        0x0001_0000 => "change_acl",
        0x0001_0001 => "change_owner",
        0x0001_0002 => "partition_id",
        0x0001_0003 => "integrity",
        other => return format!("{other:#x}"),
    };
    name.into()
}

/// The rules of one list, each as the fields it fills.
fn rules(list: &[u8], about: &Map<String, Value>, entries: &mut Vec<Value>) -> Result<(), String> {
    let mut cursor = Cursor { data: list, at: 0 };
    let mut count = 0;
    let mut rule = 0;
    loop {
        // Whether the right can be passed on, which nothing here uses.
        cursor.number()?;
        let mut asked = Asked::default();
        condition(&mut cursor, &mut asked, 0)?;
        let purposes = if rule == 0 {
            // The owner's, which stands before the count of the rest.
            count = cursor.count()?;
            vec!["change_acl".to_string()]
        } else {
            cursor.text()?;
            // A rule for everything has no list of purposes after it.
            if cursor.number()? != 0 {
                vec!["any".to_string()]
            } else {
                let named = cursor.count()?;
                let mut purposes = Vec::new();
                for _ in 0..named {
                    purposes.push(purpose(cursor.number()?));
                }
                purposes
            }
        };
        if purposes != ["integrity"] {
            let access = if asked.partitions.is_some() {
                "partitions"
            } else if asked.any {
                "any_program"
            } else if !asked.programs.is_empty() {
                "listed_programs"
            } else if asked.user.is_some() || asked.group.is_some() {
                "process_user"
            } else {
                "ask"
            };
            let mut entry = about.clone();
            entry.insert("rule".into(), json!(rule));
            entry.insert("purposes".into(), json!(purposes));
            entry.insert("access".into(), json!(access));
            if !asked.programs.is_empty() {
                entry.insert("programs".into(), Value::Array(asked.programs));
            }
            entry.insert("process_uid".into(), json!(asked.user));
            entry.insert("process_gid".into(), json!(asked.group));
            if asked.prompt {
                entry.insert("password_required".into(), json!(asked.password));
            }
            entry.insert("partitions".into(), json!(asked.partitions));
            entries.push(Value::Object(entry));
        }
        if rule == count {
            return Ok(());
        }
        rule += 1;
    }
}

/// The list kept in the clear beside a key, stopping where what is
/// encrypted begins. `None` if the record holds no key of the kind.
fn list(file: &[u8], record: usize) -> Option<Result<&[u8], String>> {
    let size = u32_at(file, record)? as usize;
    let held = u32_at(file, record + 16)? as usize;
    // The key comes after the places of the record's attributes, of
    // which there are as many as the first place leaves room for.
    let whole = file.get(record..record.checked_add(size)?)?;
    let at = (24..whole.len().min(1024))
        .step_by(4)
        .find(|at| u32_at(whole, *at) == Some(KEY))?;
    let key = whole.get(at..at.checked_add(held)?)?;
    let end = u32_at(key, 8)? as usize;
    Some(
        key.get(LIST_AT..end)
            .ok_or_else(|| "the key's list is cut short".to_string()),
    )
}

fn attribute<'a>(
    file: &'a [u8],
    record: usize,
    described: &[Attribute],
    name: &str,
) -> Option<&'a [u8]> {
    let number = described.iter().position(|one| one.name == name)?;
    bytes_in(file, record, number)
}

/// Reads the lists of one keychain.
fn keychain(source: &SourceFile, file: &[u8], entries: &mut Vec<Value>) -> Result<(), String> {
    let (tables, attributes) = tables_of(file)?;
    let none = Vec::new();
    let of = |id: u32| attributes.get(&id).unwrap_or(&none);
    let about = |id: u32, record: usize| {
        let mut entry = blank(source, FIELDS);
        entry.insert("record_type".into(), json!(type_of(id)));
        entry.insert("record_number".into(), json!(u32_at(file, record + 4)));
        for (name, field) in [
            ("PrintName", "name"),
            ("acct", "account"),
            ("svce", "service"),
            ("srvr", "server"),
        ] {
            if let Some(bytes) = attribute(file, record, of(id), name) {
                entry.insert(field.into(), text_or_hex(bytes));
            }
        }
        entry
    };
    // The keys passwords are encrypted with, by their labels.
    let mut keys: HashMap<&[u8], usize> = HashMap::new();
    for (_, place) in tables.iter().filter(|(id, _)| *id == 0x11) {
        for record in records(file, *place) {
            if let Some(label) = attribute(file, record, of(0x11), "Label") {
                keys.insert(label, record);
            }
        }
    }
    let mut add = |about: Map<String, Value>, record: usize| {
        let read = match list(file, record) {
            Some(Ok(list)) => rules(list, &about, entries),
            Some(Err(why)) => Err(why),
            None => return,
        };
        if let Err(why) = read {
            let mut entry = about;
            entry.insert("error".into(), json!(why));
            entries.push(Value::Object(entry));
        }
    };
    let mut used = HashSet::new();
    for (id, place) in &tables {
        if !(0x8000_0000..=0x8000_0002).contains(id) {
            continue;
        }
        for record in records(file, *place) {
            // A password begins with the label of its key, in the clear.
            let places = 24 + 4 * of(*id).len();
            let key = file
                .get(record + places..record + places + 20)
                .filter(|label| label.starts_with(b"ssgp"))
                .and_then(|label| keys.get(label));
            if let Some(key) = key {
                used.insert(*key);
                add(about(*id, record), *key);
            }
        }
    }
    for (id, place) in &tables {
        if !(0x0f..=0x11).contains(id) {
            continue;
        }
        for record in records(file, *place) {
            if !used.contains(&record) {
                add(about(*id, record), record);
            }
        }
    }
    Ok(())
}

pub struct KeychainAccess;

impl Parser for KeychainAccess {
    fn artifact_id(&self) -> &'static str {
        "keychain_access"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let bytes = bytes_of(source)?;
            let read = if bytes.starts_with(b"kych") {
                keychain(source, &bytes, &mut entries)
            } else {
                Err("not a keychain of the older kind".into())
            };
            if let Err(why) = read {
                let mut entry = blank(source, FIELDS);
                entry.insert("error".into(), json!(why));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac_keychain::tests::{keychain as made_keychain, record, says, table, A};

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_be_bytes()).collect()
    }

    fn padded(bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out.resize(bytes.len().next_multiple_of(4), 0);
        out
    }

    fn sized(bytes: &[u8]) -> Vec<u8> {
        [words(&[bytes.len() as u32]), padded(bytes)].concat()
    }

    /// The person is asked, with or without their password.
    fn prompt(flags: u32) -> Vec<u8> {
        [
            words(&[0x0101_0000, 0x0101_0000 | flags]),
            padded(b"Mail\0"),
        ]
        .concat()
    }

    fn key(rules: &[Vec<u8>]) -> Vec<u8> {
        let list = rules.concat();
        let end = (LIST_AT + list.len()) as u32;
        let mut out = words(&[KEY, 0x200, end, end + 16]);
        out.resize(LIST_AT, 0);
        out.extend_from_slice(&list);
        out.extend_from_slice(b"what is secret!!");
        out
    }

    /// What one program's signature has to show: its name and a team.
    fn signed() -> Vec<u8> {
        let inner = [
            words(&[6, 2]),
            sized(b"com.example.mail"),
            words(&[6, 15, 11, 0]),
            sized(b"subject.OU"),
            words(&[1]),
            sized(b"ABCDE12345"),
        ]
        .concat();
        [words(&[0xfade_0c00, inner.len() as u32 + 12, 1]), inner].concat()
    }

    #[test]
    fn each_rule_of_an_item_says_who_may_do_what() {
        const GENERIC: u32 = 0x8000_0000;
        let label = b"ssgp0123456789abcdef";
        let comment = [padded(b"/Applications/Mail Example.app\0"), signed()].concat();
        let partitions = b"<plist version=\"1.0\"><dict><key>Partitions</key><array><string>teamid:ABCDE12345</string></array></dict></plist>";
        let rules = [
            // The owner's, and how many more there are.
            [words(&[0, 123, 1, 1]), prompt(0), words(&[5])].concat(),
            [words(&[0, 123, 2, 1, 1]), prompt(0), words(&[0, 0, 1, 35])].concat(),
            [
                words(&[0, 123, 3, 1, 12, 0, 4, 0, 116, 1]),
                sized(&[7; 20]),
                sized(&comment),
                prompt(1),
                words(&[0, 0, 2, 24, 37]),
            ]
            .concat(),
            words(&[0, 1, 0, 0x0100_0000]),
            [
                words(&[0, 0x0001_000c]),
                sized(&[9; 32]),
                padded(b"___INTEGRITY___\0"),
                words(&[0, 1, 0x0001_0003]),
            ]
            .concat(),
            [
                words(&[0, 0x0001_000c]),
                sized(partitions),
                padded(b"___PARTITION___\0"),
                words(&[0, 1, 0x0001_0002]),
            ]
            .concat(),
        ];
        let schema = [
            says(0x11, "Label", 6),
            says(GENERIC, "PrintName", 6),
            says(GENERIC, "acct", 6),
        ];
        let password = [label.as_slice(), b"what is secret"].concat();
        let odd = key(&[words(&[0, 0x0001_0003, 0x0101_0001, 0, 0, 1, 0, 0x99])]);
        let made = made_keychain(&[
            table(2, &schema),
            table(
                0x11,
                &[
                    record(3, &key(&rules), &[A::Bytes(label)]),
                    record(4, &odd, &[A::Bytes(b"another")]),
                ],
            ),
            table(
                GENERIC,
                &[record(
                    5,
                    &password,
                    &[A::Bytes(b"Example Mail"), A::Bytes(b"ada@example.com")],
                )],
            ),
        ]);
        let place = "/Users/ada/Library/Keychains/login.keychain-db";
        let entries = KeychainAccess
            .parse(&[
                SourceFile::from_bytes(place, made),
                SourceFile::from_bytes(place, b"neither".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("keychain_access", FIELDS, &entries);
        assert_eq!(entries.len(), 8);
        let gives = |at: usize| {
            let entry = &entries[at];
            (
                entry["rule"].as_u64().unwrap(),
                entry["purposes"].clone(),
                entry["access"].as_str().unwrap(),
            )
        };
        assert_eq!(gives(0), (0, json!(["change_acl"]), "ask"));
        assert_eq!(gives(1), (1, json!(["encrypt"]), "any_program"));
        assert_eq!(
            gives(2),
            (2, json!(["decrypt", "export_clear"]), "listed_programs")
        );
        assert_eq!(gives(3), (3, json!(["any"]), "any_program"));
        assert_eq!(gives(4), (5, json!(["partition_id"]), "partitions"));
        let read = &entries[2];
        assert_eq!(
            (&read["record_type"], &read["record_number"], &read["name"]),
            (
                &json!("generic_password"),
                &json!(5),
                &json!("Example Mail")
            )
        );
        assert_eq!(
            (&read["account"], &read["username"]),
            (&json!("ada@example.com"), &json!("ada"))
        );
        assert_eq!(
            read["programs"],
            json!([{
                "path": "/Applications/Mail Example.app",
                "identifiers": ["com.example.mail"],
                "teams": ["ABCDE12345"],
            }])
        );
        assert_eq!(
            (&entries[1]["password_required"], &read["password_required"]),
            (&json!(false), &json!(true))
        );
        assert_eq!(entries[4]["partitions"], json!(["teamid:ABCDE12345"]));
        // A key no password uses, with a list that cannot be read.
        assert_eq!(entries[5]["record_type"], "symmetric_key");
        assert_eq!(gives(5), (0, json!(["change_acl"]), "process_user"));
        assert_eq!(
            (&entries[5]["process_uid"], &entries[5]["process_gid"]),
            (&json!(0), &Value::Null)
        );
        assert!(entries[6]["error"].as_str().unwrap().contains("0x99"));
        assert!(entries[7]["error"].is_string());
        assert!(!json!(entries).to_string().contains("secret"));
    }

    /// Reads the keychains `FS_KEYCHAIN` names (separated by `:`) and
    /// prints counts, or with `FS_OUT` writes the entries to that file.
    #[test]
    #[ignore]
    fn real() {
        let Ok(paths) = std::env::var("FS_KEYCHAIN") else {
            return;
        };
        for path in paths.split(':') {
            let source = SourceFile::from_bytes(path, std::fs::read(path).unwrap());
            let entries = KeychainAccess.parse(&[source]).unwrap();
            let mut counts: HashMap<String, u64> = HashMap::new();
            for entry in &entries {
                for field in ["record_type", "purposes", "access", "error"] {
                    if !entry[field].is_null() {
                        *counts
                            .entry(format!("{field} {}", entry[field]))
                            .or_default() += 1;
                    }
                }
            }
            println!("{} entries {counts:#?}", entries.len());
            if let Ok(out) = std::env::var("FS_OUT") {
                let name = crate::mac_startup::file_name(path);
                std::fs::write(format!("{out}/{name}.json"), json!(entries).to_string()).unwrap();
            }
        }
    }
}
