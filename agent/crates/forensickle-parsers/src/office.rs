//! What Microsoft Office keeps in each user's hive of the documents they
//! opened, and of the documents and folders they chose to trust.
//!
//! All of it is under `Software\Microsoft\Office\<version>\<program>`, the
//! version a number (`16.0` for Office 2016 and every one since) and the
//! program Word, Excel, PowerPoint and so on.
//!
//! `office_mru` reads the lists behind each program's "Recent" page:
//!   files               documents opened (`File MRU`)
//!   places              folders documents were opened from or saved to
//!                       (`Place MRU`)
//!   templates           templates a new document was made from
//!   reading_locations   for Word, where in each document the user was
//!                       when it was closed, and when that was
//! A user signed in to Office has lists of their own for that account,
//! under `User MRU`; both are read.
//!
//! Fields:
//!   source, hive_state   the hive, and whether its logs had to be replayed
//!   user, user_sid       whose hive it is
//!   office_version, application
//!   list                 which of the four
//!   account              the Office account the list is kept for, as its
//!                        key names it; empty for the list kept for no
//!                        account
//!   key_path, key_last_write, value_name
//!   position             the number in the value's name, `Item 1` the
//!                        most recent; for a reading location, the number
//!                        of its key
//!   path                 the document or folder: a path or an address
//!   last_opened          when it was last opened, which the entry itself
//!                        carries
//!   flags                the entry's flags, as stored
//!   pinned               true if the user pinned it to the list
//!   closed_local         for a Word document, when it was last closed, as
//!                        Word wrote it: the machine's own time of day, to
//!                        the minute, with no zone
//!   closed               the same moment in UTC: when Word last wrote the
//!                        document's reading location
//!   reading_position     where in it the user was, as Word's numbers
//!
//! `office_trusted_documents` reads what the user chose to trust:
//!   document   a document the user pressed "Enable Editing" or "Enable
//!              Content" for, so that it opens without the warning from
//!              then on. Pressing "Enable Content" lets its macros run
//!   location   a folder whose documents are trusted without asking.
//!              Office sets up a few of its own; one that was added is a
//!              way to have macros run unasked
//!
//! Fields:
//!   source, hive_state, user, user_sid, office_version, application
//!   record               `document` or `location`
//!   key_path, key_last_write, value_name
//!   path                 the document, as Office names it (a path, with
//!                        `%USERPROFILE%` for the user's folder, or an
//!                        address), or the folder
//! for a document:
//!   trusted_at           when the choice was made. Empty where Office
//!                        kept no time
//!   utc_offset_minutes   how far the machine's clock was from UTC then
//!   action               `editing_enabled` or `macros_enabled`
//!   flags                the number that says which, as stored
//!   raw                  the whole value
//! for a location:
//!   description, date    as stored; the date is text
//!   allow_subfolders     true if folders inside it are trusted too

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::explorer::{user_hives, UserHive};
use crate::hive::{self, filetime_ms, Key};
use crate::user_history::{hex, number_in, time_in};
use crate::{ParseError, Parser, SourceFile};

const OFFICE: &str = r"Software\Microsoft\Office";

/// Each program's key under each version of Office in a user's hive: the
/// version, the program, the key's path and the key.
fn programs<'h>(
    user: &'h UserHive<'_>,
) -> Result<Vec<(String, String, String, Key<'h>)>, ParseError> {
    let malformed = |e| user.malformed(e);
    let mut found = Vec::new();
    let Some(office) = user.hive.open(OFFICE).map_err(malformed)? else {
        return Ok(found);
    };
    for version in office.subkeys().map_err(malformed)? {
        let number = version.name();
        if !number.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        for program in version.subkeys().map_err(malformed)? {
            let name = program.name();
            let path = format!(r"{OFFICE}\{number}\{name}");
            found.push((number.clone(), name, path, program));
        }
    }
    Ok(found)
}

pub struct OfficeMru;

const MRU_FIELDS: [&str; 19] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "office_version",
    "application",
    "list",
    "account",
    "key_path",
    "key_last_write",
    "value_name",
    "position",
    "path",
    "last_opened",
    "flags",
    "pinned",
    "closed_local",
    "closed",
    "reading_position",
];

/// What an entry of a list says: its path, and what it carries before it.
struct Item {
    path: String,
    last_opened: Option<i64>,
    flags: Option<String>,
}

/// `[F00000000][T01DA6B6C8E4F8000][O00000000]*C:\path`: marked numbers,
/// then the path. An entry with no marks is a path and nothing else.
fn item(stored: &str) -> Item {
    let mut rest = stored;
    let (mut last_opened, mut flags) = (None, None);
    while let Some(marked) = rest.strip_prefix('[') {
        let Some(end) = marked.find(']') else {
            break;
        };
        // The mark is the first character, whatever it is.
        let first = marked[..end].chars().next().map_or(0, char::len_utf8);
        let (mark, number) = marked[..end].split_at(first);
        match mark {
            "T" => {
                last_opened = u64::from_str_radix(number, 16)
                    .ok()
                    .filter(|ticks| *ticks > 0)
                    .map(filetime_ms);
            }
            "F" => flags = Some(number.to_string()),
            _ => {}
        }
        rest = &marked[end + 1..];
    }
    if last_opened.is_none() && flags.is_none() {
        return Item {
            path: stored.to_string(),
            last_opened,
            flags,
        };
    }
    Item {
        path: rest.strip_prefix('*').unwrap_or(rest).to_string(),
        last_opened,
        flags,
    }
}

/// Where the user was in each Word document when it was closed, by the
/// document's path in lower case: when, and where.
type Closed = HashMap<String, (Option<String>, Option<i64>, Option<String>)>;

struct List<'a> {
    version: &'a str,
    application: &'a str,
    kind: &'static str,
    account: Option<&'a str>,
    key_path: String,
}

fn list(
    user: &UserHive<'_>,
    of: &List<'_>,
    key: &Key<'_>,
    closed: &Closed,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    let mut found: Vec<(Option<u64>, hive::Value)> = key
        .values()
        .map_err(|e| user.malformed(e))?
        .into_iter()
        .filter(|value| {
            let lower = value.name.to_ascii_lowercase();
            lower != "max display" && !lower.starts_with("item metadata")
        })
        .map(|value| {
            let lower = value.name.to_ascii_lowercase();
            let position = lower.strip_prefix("item ").and_then(|n| n.parse().ok());
            (position, value)
        })
        .collect();
    found.sort_by_key(|(position, _)| position.unwrap_or(u64::MAX));
    for (position, value) in found {
        let Some(stored) = value.string() else {
            continue;
        };
        let item = item(&stored);
        let mut entry = user.entry(&MRU_FIELDS);
        entry.insert("office_version".into(), json!(of.version));
        entry.insert("application".into(), json!(of.application));
        entry.insert("list".into(), json!(of.kind));
        entry.insert("account".into(), json!(of.account));
        entry.insert("key_path".into(), json!(of.key_path));
        entry.insert("key_last_write".into(), json!(key.last_write()));
        entry.insert("value_name".into(), json!(value.name));
        entry.insert("position".into(), json!(position));
        entry.insert("last_opened".into(), json!(item.last_opened));
        entry.insert(
            "pinned".into(),
            json!(item
                .flags
                .as_deref()
                .and_then(|flags| u32::from_str_radix(flags, 16).ok())
                .map(|flags| flags & 1 != 0)),
        );
        entry.insert("flags".into(), json!(item.flags));
        if of.kind == "files" {
            if let Some((when, written, place)) = closed.get(&item.path.to_lowercase()) {
                entry.insert("closed_local".into(), json!(when));
                entry.insert("closed".into(), json!(written));
                entry.insert("reading_position".into(), json!(place));
            }
        }
        entry.insert("path".into(), json!(item.path));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

impl Parser for OfficeMru {
    fn artifact_id(&self) -> &'static str {
        "office_mru"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &MRU_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let malformed = |e| user.malformed(e);
            for (version, application, path, program) in programs(&user)? {
                // Where each document was left, first: the list of files
                // carries it too.
                let mut closed = Closed::new();
                let mut left = Vec::new();
                if let Some(key) = program.subkey("Reading Locations").map_err(malformed)? {
                    for document in key.subkeys().map_err(malformed)? {
                        let values = document.values().map_err(malformed)?;
                        let text = |name: &str| {
                            values
                                .iter()
                                .find(|value| value.name.eq_ignore_ascii_case(name))
                                .and_then(hive::Value::string)
                        };
                        let Some(file) = text("File Path") else {
                            continue;
                        };
                        let (when, place) = (text("Datetime"), text("Position"));
                        closed.insert(
                            file.to_lowercase(),
                            (when.clone(), document.last_write(), place.clone()),
                        );
                        left.push((number_in(&document.name()), document, file, when, place));
                    }
                }
                left.sort_by_key(|(number, ..)| number.unwrap_or(u64::MAX));

                let lists = [("File MRU", "files"), ("Place MRU", "places")];
                for (name, kind) in lists {
                    if let Some(key) = program.subkey(name).map_err(malformed)? {
                        let of = List {
                            version: &version,
                            application: &application,
                            kind,
                            account: None,
                            key_path: format!(r"{path}\{name}"),
                        };
                        list(&user, &of, &key, &closed, &mut entries)?;
                    }
                }
                if let Some(accounts) = program.subkey("User MRU").map_err(malformed)? {
                    for account in accounts.subkeys().map_err(malformed)? {
                        let id = account.name();
                        for (name, kind) in lists {
                            if let Some(key) = account.subkey(name).map_err(malformed)? {
                                let of = List {
                                    version: &version,
                                    application: &application,
                                    kind,
                                    account: Some(&id),
                                    key_path: format!(r"{path}\User MRU\{id}\{name}"),
                                };
                                list(&user, &of, &key, &closed, &mut entries)?;
                            }
                        }
                    }
                }
                if let Some(templates) = program.subkey("Recent Templates").map_err(malformed)? {
                    if let Some(key) = templates.subkey("File MRU").map_err(malformed)? {
                        let of = List {
                            version: &version,
                            application: &application,
                            kind: "templates",
                            account: None,
                            key_path: format!(r"{path}\Recent Templates\File MRU"),
                        };
                        list(&user, &of, &key, &closed, &mut entries)?;
                    }
                    for account in templates.subkeys().map_err(malformed)? {
                        let id = account.name();
                        if let Some(key) = account.subkey("File MRU").map_err(malformed)? {
                            let of = List {
                                version: &version,
                                application: &application,
                                kind: "templates",
                                account: Some(&id),
                                key_path: format!(r"{path}\Recent Templates\{id}\File MRU"),
                            };
                            list(&user, &of, &key, &closed, &mut entries)?;
                        }
                    }
                }

                for (number, document, file, when, place) in left {
                    let mut entry = user.entry(&MRU_FIELDS);
                    entry.insert("office_version".into(), json!(version));
                    entry.insert("application".into(), json!(application));
                    entry.insert("list".into(), json!("reading_locations"));
                    entry.insert(
                        "key_path".into(),
                        json!(format!(r"{path}\Reading Locations\{}", document.name())),
                    );
                    entry.insert("key_last_write".into(), json!(document.last_write()));
                    entry.insert("value_name".into(), json!("File Path"));
                    entry.insert("position".into(), json!(number));
                    entry.insert("path".into(), json!(file));
                    entry.insert("closed_local".into(), json!(when));
                    entry.insert("closed".into(), json!(document.last_write()));
                    entry.insert("reading_position".into(), json!(place));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

pub struct OfficeTrusted;

const TRUSTED_FIELDS: [&str; 19] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "office_version",
    "application",
    "record",
    "key_path",
    "key_last_write",
    "value_name",
    "path",
    "trusted_at",
    "utc_offset_minutes",
    "action",
    "flags",
    "raw",
    "description",
    "date",
    "allow_subfolders",
];

/// A hundred nanoseconds, in a minute.
const TICKS_IN_A_MINUTE: i64 = 600_000_000;

impl Parser for OfficeTrusted {
    fn artifact_id(&self) -> &'static str {
        "office_trusted_documents"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &TRUSTED_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let malformed = |e| user.malformed(e);
            for (version, application, path, program) in programs(&user)? {
                let Some(security) = program.subkey("Security").map_err(malformed)? else {
                    continue;
                };
                let begin = |record: &str| {
                    let mut entry = user.entry(&TRUSTED_FIELDS);
                    entry.insert("office_version".into(), json!(version));
                    entry.insert("application".into(), json!(application));
                    entry.insert("record".into(), json!(record));
                    entry
                };
                let records = match security.subkey("Trusted Documents").map_err(malformed)? {
                    Some(documents) => documents.subkey("TrustRecords").map_err(malformed)?,
                    None => None,
                };
                if let Some(key) = records {
                    for value in key.values().map_err(malformed)? {
                        let data = &value.data;
                        let mut entry = begin("document");
                        entry.insert(
                            "key_path".into(),
                            json!(format!(r"{path}\Security\Trusted Documents\TrustRecords")),
                        );
                        entry.insert("key_last_write".into(), json!(key.last_write()));
                        entry.insert("path".into(), json!(value.name));
                        entry.insert("value_name".into(), json!(value.name));
                        entry.insert("trusted_at".into(), json!(time_in(data)));
                        let offset = data
                            .get(8..16)
                            .and_then(|bytes| bytes.try_into().ok())
                            .map(|bytes| i64::from_le_bytes(bytes) / TICKS_IN_A_MINUTE);
                        entry.insert("utc_offset_minutes".into(), json!(offset));
                        let flags = data
                            .get(20..24)
                            .and_then(|bytes| bytes.try_into().ok())
                            .map(u32::from_le_bytes);
                        entry.insert(
                            "action".into(),
                            json!(flags.and_then(|flags| match flags {
                                1 => Some("editing_enabled"),
                                0x7FFF_FFFF => Some("macros_enabled"),
                                _ => None,
                            })),
                        );
                        entry.insert("flags".into(), json!(flags));
                        entry.insert("raw".into(), json!(hex(data)));
                        entries.push(Value::Object(entry));
                    }
                }
                if let Some(locations) = security.subkey("Trusted Locations").map_err(malformed)? {
                    for location in locations.subkeys().map_err(malformed)? {
                        let values = location.values().map_err(malformed)?;
                        let named = |name: &str| {
                            values
                                .iter()
                                .find(|value| value.name.eq_ignore_ascii_case(name))
                        };
                        let mut entry = begin("location");
                        entry.insert(
                            "key_path".into(),
                            json!(format!(
                                r"{path}\Security\Trusted Locations\{}",
                                location.name()
                            )),
                        );
                        entry.insert("key_last_write".into(), json!(location.last_write()));
                        entry.insert("value_name".into(), json!("Path"));
                        entry.insert(
                            "path".into(),
                            json!(named("Path").and_then(hive::Value::string)),
                        );
                        entry.insert(
                            "description".into(),
                            json!(named("Description").and_then(hive::Value::string)),
                        );
                        entry.insert(
                            "date".into(),
                            json!(named("Date").and_then(hive::Value::string)),
                        );
                        entry.insert(
                            "allow_subfolders".into(),
                            json!(named("AllowSubFolders")
                                .and_then(hive::Value::number)
                                .is_some_and(|allowed| allowed != 0)),
                        );
                        entries.push(Value::Object(entry));
                    }
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn trust(time: u64, offset_minutes: i64, flags: u32) -> Data<'static> {
        let mut data = time.to_le_bytes().to_vec();
        data.extend((offset_minutes * TICKS_IN_A_MINUTE).to_le_bytes());
        data.extend([0x11, 0x22, 0x33, 0x01]);
        data.extend(flags.to_le_bytes());
        Data::Raw(3, data)
    }

    fn ntuser() -> SourceFile {
        let mut b = Builder::new();
        let opened = format!(r"[F00000001][T{MARCH:016X}][O00000000]*E:\out\Payroll 2024.docx");
        let files = [
            b.value("Max Display", Data::Dword(25)),
            b.value("Item 2", Data::Text(r"[F00000000][T0000000000000000][O00000000]*https://files.example/shared/plan.docx")),
            b.value("Item 1", Data::Text(&opened)),
            b.value("Item Metadata 1", Data::Text("<Metadata/>")),
            b.value("FOLDERID_Desktop", Data::Text(r"C:\Users\analyst\Desktop\")),
        ];
        let files = b.key("File MRU", MARCH, &files, &[]);
        let place = format!(r"[F00000000][T{MARCH:016X}][O00000000]*E:\out\");
        let places = b.value("Item 1", Data::Text(&place));
        let places = b.key("Place MRU", MARCH, &[places], &[]);
        let account = b.key("ADAL_0123456789ABCDEF", 0, &[], &[files, places]);
        let by_account = b.key("User MRU", 0, &[], &[account]);

        let left = [
            b.value("File Path", Data::Text(r"E:\out\payroll 2024.docx")),
            b.value("Datetime", Data::Text("2024-03-01T09:30")),
            b.value("Position", Data::Text("4182 0")),
        ];
        let left = b.key("Document 0", MARCH, &left, &[]);
        let reading = b.key("Reading Locations", 0, &[], &[left]);

        let records = [
            b.value(
                "%USERPROFILE%/Downloads/invoice.docm",
                trust(MARCH, -300, 0x7FFF_FFFF),
            ),
            b.value("file:///E:/out/report.docx", trust(0, 60, 1)),
        ];
        let records = b.key("TrustRecords", MARCH, &records, &[]);
        let documents = b.key("Trusted Documents", 0, &[], &[records]);
        let added = [
            b.value("Path", Data::Text(r"C:\Users\Public\Macros\")),
            b.value("AllowSubFolders", Data::Dword(1)),
            b.value("Description", Data::Text("")),
            b.value("Date", Data::Text("3/1/2024 9:00 AM")),
        ];
        let added = b.key("Location7", MARCH, &added, &[]);
        let own = b.value("Path", Data::Text(r"%APPDATA%\Microsoft\Templates"));
        let own = b.key("Location0", MARCH, &[own], &[]);
        let locations = b.key("Trusted Locations", 0, &[], &[own, added]);
        let security = b.key("Security", 0, &[], &[documents, locations]);

        let word = b.key("Word", 0, &[], &[by_account, reading, security]);
        let version = b.key("16.0", 0, &[], &[word]);
        // Not a version: settings shared by all of them.
        let common = b.key("Common", 0, &[], &[]);
        let office = b.key("Office", 0, &[], &[version, common]);
        let microsoft = b.key("Microsoft", 0, &[], &[office]);
        let software = b.key("Software", 0, &[], &[microsoft]);
        let root = b.key("ROOT", 0, &[], &[software]);
        SourceFile::from_bytes(r"C:\Users\analyst\NTUSER.DAT", b.finish(root, 1, 1))
    }

    #[test]
    fn a_mark_that_is_not_a_letter_is_passed_over() {
        // A mark of more than one byte, an empty one, and one never closed.
        let read = item("[\u{e9}01][T01DA6B6C8E4F8000][]*C:\\a.docx");
        assert_eq!(read.path, r"C:\a.docx");
        assert!(read.last_opened.is_some());
        assert_eq!(
            item("[\u{4e2d}\u{6587}]*C:\\b.docx").path,
            "[\u{4e2d}\u{6587}]*C:\\b.docx"
        );
        assert_eq!(item("[\u{e9}").path, "[\u{e9}");
    }

    #[test]
    fn each_list_is_read_with_what_its_entries_carry() {
        let entries = OfficeMru.parse(&[ntuser()]).unwrap();
        crate::assert_declared_fields("office_mru", &MRU_FIELDS, &entries);
        let of =
            |list: &str| -> Vec<&Value> { entries.iter().filter(|e| e["list"] == list).collect() };

        let files = of("files");
        assert_eq!(
            files.len(),
            3,
            "a setting and an entry's metadata are not entries"
        );
        let first = files[0];
        assert_eq!(first["path"], r"E:\out\Payroll 2024.docx");
        assert_eq!(first["position"], 1);
        assert_eq!(first["last_opened"], MARCH_MS);
        assert_eq!(first["flags"], "00000001");
        assert_eq!(first["pinned"], true);
        assert_eq!(first["account"], "ADAL_0123456789ABCDEF");
        assert_eq!(first["application"], "Word");
        assert_eq!(first["office_version"], "16.0");
        assert!(first["key_path"]
            .as_str()
            .unwrap()
            .ends_with(r"Word\User MRU\ADAL_0123456789ABCDEF\File MRU"));
        // Where it was left, found by its path whatever the case.
        assert_eq!(first["closed_local"], "2024-03-01T09:30");
        assert_eq!(first["closed"], MARCH_MS);
        assert_eq!(first["reading_position"], "4182 0");

        // An address, and a time of nothing.
        assert_eq!(files[1]["path"], "https://files.example/shared/plan.docx");
        assert_eq!(files[1]["last_opened"], Value::Null);
        assert_eq!(files[1]["pinned"], false);
        assert_eq!(files[1]["closed_local"], Value::Null);
        // A path with nothing before it.
        assert_eq!(files[2]["value_name"], "FOLDERID_Desktop");
        assert_eq!(files[2]["path"], r"C:\Users\analyst\Desktop\");
        assert_eq!(files[2]["position"], Value::Null);
        assert_eq!(files[2]["flags"], Value::Null);

        assert_eq!(of("places")[0]["path"], r"E:\out\");
        let left = of("reading_locations");
        assert_eq!(left.len(), 1);
        assert_eq!(left[0]["path"], r"E:\out\payroll 2024.docx");
        assert_eq!(left[0]["position"], 0);
        assert_eq!(left[0]["closed_local"], "2024-03-01T09:30");
        assert_eq!(left[0]["closed"], MARCH_MS);
        assert_eq!(left[0]["account"], Value::Null);
    }

    #[test]
    fn what_was_trusted_says_when_and_what_was_allowed() {
        let entries = OfficeTrusted.parse(&[ntuser()]).unwrap();
        crate::assert_declared_fields("office_trusted_documents", &TRUSTED_FIELDS, &entries);
        let of = |record: &str| -> Vec<&Value> {
            entries.iter().filter(|e| e["record"] == record).collect()
        };

        let documents = of("document");
        assert_eq!(documents.len(), 2);
        let macros = documents[0];
        assert_eq!(macros["path"], "%USERPROFILE%/Downloads/invoice.docm");
        assert_eq!(macros["trusted_at"], MARCH_MS);
        assert_eq!(macros["utc_offset_minutes"], -300);
        assert_eq!(macros["action"], "macros_enabled");
        assert_eq!(macros["flags"], 0x7FFF_FFFF);
        assert_eq!(macros["raw"].as_str().unwrap().len(), 48);
        assert_eq!(macros["allow_subfolders"], Value::Null);
        let edited = documents[1];
        assert_eq!(edited["action"], "editing_enabled");
        assert_eq!(edited["trusted_at"], Value::Null, "no time was kept");
        assert_eq!(edited["utc_offset_minutes"], 60);

        let locations = of("location");
        assert_eq!(locations.len(), 2);
        assert_eq!(locations[0]["path"], r"%APPDATA%\Microsoft\Templates");
        assert_eq!(locations[0]["allow_subfolders"], false);
        assert_eq!(locations[1]["path"], r"C:\Users\Public\Macros\");
        assert_eq!(locations[1]["allow_subfolders"], true);
        assert_eq!(locations[1]["date"], "3/1/2024 9:00 AM");
        assert_eq!(locations[1]["key_last_write"], MARCH_MS);
        assert!(locations[1]["key_path"]
            .as_str()
            .unwrap()
            .ends_with(r"Trusted Locations\Location7"));
    }

    #[test]
    fn a_hive_without_office_has_no_entries() {
        let mut b = Builder::new();
        let software = b.key("Software", 0, &[], &[]);
        let root = b.key("ROOT", 0, &[], &[software]);
        let hive = SourceFile::from_bytes(r"C:\Users\analyst\NTUSER.DAT", b.finish(root, 1, 1));
        let sources = [hive];
        assert!(OfficeMru.parse(&sources).unwrap().is_empty());
        assert!(OfficeTrusted.parse(&sources).unwrap().is_empty());
    }
}
