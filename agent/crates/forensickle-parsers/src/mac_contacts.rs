//! Who a Mac's person writes to, which accounts the Mac is signed in
//! to, and which phones and tablets it has backed up.
//!
//! `mail_messages`: one entry for each message Mail has indexed.
//!   message_id
//!   subject, summary      the subject, and the first words if kept
//!   sender, sender_name
//!   recipients            the addresses it was sent to
//!   date_sent, date_received
//!   mailbox               the address of the mailbox it is filed in
//!   read, flagged, deleted
//!   size                  in bytes
//!
//! `internet_accounts`: one entry for each account set up on the Mac.
//!   account_id, identifier
//!   account_type          what kind of account it is
//!   description           the name it is shown under
//!   account_name          the name signed in with
//!   created
//!   parent_id             the account this one is a part of
//!   owning_bundle         the program that set it up
//!   active, authenticated
//! No password or token is read.
//!
//! `facetime_links`: one entry for each link made to a FaceTime call.
//!   name, pseudonym       its name, and the code in its address
//!   created, expires, deleted
//!   delete_reason
//!   handle, handle_normalized  who made it
//!   active
//!
//! `device_backups`: one entry for each backup of a phone or tablet.
//!   backup_id             the name of the backup's folder
//!   device_name, product_name, product_type, product_version,
//!   build_version, serial_number, imei, meid, iccid, phone_number, guid
//!   last_backup, manifest_date, status_date
//!   full_backup, snapshot_state
//!   encrypted, passcode_set
//!   itunes_version
//!   applications          the applications the device had

use std::collections::{BTreeMap, HashMap};

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::lnk::bytes_of;
use crate::mac_apple::{flag, time};
use crate::mac_databases::{blank, each_database};
use crate::mac_startup::file_name;
use crate::plist::{self, Plist};
use crate::sqlite::{Database, Row, Value as Cell};
use crate::{ParseError, Parser, SourceFile};

/// A time kept as seconds since the start of 1970. Zero is no time.
pub(crate) fn unix(row: &Row<'_>, column: &str) -> Option<i64> {
    let seconds = match row.cell(column)? {
        Cell::Integer(seconds) => *seconds as f64,
        Cell::Real(seconds) => *seconds,
        _ => return None,
    };
    (seconds > 0.0).then_some((seconds * 1000.0) as i64)
}

/// One column of a table, by row.
fn column(
    database: &Database<'_>,
    table: &str,
    name: &str,
) -> Result<HashMap<i64, String>, String> {
    let mut found = HashMap::new();
    if database.has_table(table) {
        database.rows(table, &mut |number, row| {
            found.extend(row.string(name).map(|text| (number, text)));
            Ok(())
        })?;
    }
    Ok(found)
}

/// What a cell says: its own text, or the text of the row of another
/// table its number names. Mail kept a subject in the message once, and
/// keeps it in a table of subjects now.
fn named(row: &Row<'_>, name: &str, table: &HashMap<i64, String>) -> Option<String> {
    match row.cell(name)? {
        Cell::Text(text) => Some(text.clone()),
        Cell::Integer(number) => table.get(number).cloned(),
        _ => None,
    }
}

const MAIL_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "message_id",
    "subject",
    "summary",
    "sender",
    "sender_name",
    "recipients",
    "date_sent",
    "date_received",
    "mailbox",
    "read",
    "flagged",
    "deleted",
    "size",
    "error",
];

pub struct MailMessages;

impl MailMessages {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("messages") {
            return Err("the database has no table of messages".into());
        }
        let addresses = column(database, "addresses", "address")?;
        let names = column(database, "addresses", "comment")?;
        let subjects = column(database, "subjects", "subject")?;
        let summaries = column(database, "summaries", "summary")?;
        let mailboxes = column(database, "mailboxes", "url")?;
        let mut recipients: HashMap<i64, Vec<(i64, String)>> = HashMap::new();
        if database.has_table("recipients") {
            database.rows("recipients", &mut |number, row| {
                let Some(message) = row.integer("message_id").or_else(|| row.integer("message"))
                else {
                    return Ok(());
                };
                let address = row.integer("address_id").or_else(|| row.integer("address"));
                if let Some(address) = address.and_then(|address| addresses.get(&address)) {
                    let place = row.integer("position").unwrap_or(number);
                    recipients
                        .entry(message)
                        .or_default()
                        .push((place, address.clone()));
                }
                Ok(())
            })?;
        }
        database.rows("messages", &mut |number, row| {
            let mut entry = blank(source, MAIL_FIELDS);
            let mut to = recipients.remove(&number).unwrap_or_default();
            to.sort();
            let to: Vec<String> = to.into_iter().map(|(_, address)| address).collect();
            let prefix = row.string("subject_prefix").unwrap_or_default();
            let subject =
                named(row, "subject", &subjects).map(|subject| format!("{prefix}{subject}"));
            entry.insert("message_id".into(), json!(number));
            entry.insert("subject".into(), json!(subject));
            entry.insert("summary".into(), json!(named(row, "summary", &summaries)));
            entry.insert("sender".into(), json!(named(row, "sender", &addresses)));
            entry.insert(
                "sender_name".into(),
                json!(row
                    .integer("sender")
                    .and_then(|sender| names.get(&sender))
                    .filter(|name| !name.is_empty())),
            );
            entry.insert("recipients".into(), json!(to));
            entry.insert("date_sent".into(), json!(unix(row, "date_sent")));
            entry.insert("date_received".into(), json!(unix(row, "date_received")));
            entry.insert("mailbox".into(), json!(named(row, "mailbox", &mailboxes)));
            entry.insert("read".into(), json!(flag(row, "read")));
            entry.insert("flagged".into(), json!(flag(row, "flagged")));
            entry.insert("deleted".into(), json!(flag(row, "deleted")));
            entry.insert("size".into(), json!(row.integer("size")));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for MailMessages {
    fn artifact_id(&self) -> &'static str {
        "mail_messages"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        MAIL_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, MAIL_FIELDS, Self::read)
    }
}

const ACCOUNT_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "account_id",
    "identifier",
    "account_type",
    "description",
    "account_name",
    "created",
    "parent_id",
    "owning_bundle",
    "active",
    "authenticated",
    "error",
];

pub struct InternetAccounts;

impl InternetAccounts {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("ZACCOUNT") {
            return Err("the database has no table of accounts".into());
        }
        let mut kinds = column(database, "ZACCOUNTTYPE", "ZIDENTIFIER")?;
        kinds.extend(column(database, "ZACCOUNTTYPE", "ZACCOUNTTYPEDESCRIPTION")?);
        database.rows("ZACCOUNT", &mut |number, row| {
            let mut entry = blank(source, ACCOUNT_FIELDS);
            entry.insert("account_id".into(), json!(number));
            entry.insert("identifier".into(), json!(row.string("ZIDENTIFIER")));
            entry.insert(
                "account_type".into(),
                json!(row
                    .integer("ZACCOUNTTYPE")
                    .and_then(|kind| kinds.get(&kind))),
            );
            entry.insert(
                "description".into(),
                json!(row.string("ZACCOUNTDESCRIPTION")),
            );
            entry.insert("account_name".into(), json!(row.string("ZUSERNAME")));
            entry.insert("created".into(), json!(time(row, "ZDATE")));
            entry.insert("parent_id".into(), json!(row.integer("ZPARENTACCOUNT")));
            entry.insert("owning_bundle".into(), json!(row.string("ZOWNINGBUNDLEID")));
            entry.insert("active".into(), json!(flag(row, "ZACTIVE")));
            entry.insert("authenticated".into(), json!(flag(row, "ZAUTHENTICATED")));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for InternetAccounts {
    fn artifact_id(&self) -> &'static str {
        "internet_accounts"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        ACCOUNT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, ACCOUNT_FIELDS, Self::read)
    }
}

const LINK_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "name",
    "pseudonym",
    "created",
    "expires",
    "deleted",
    "delete_reason",
    "handle",
    "handle_normalized",
    "active",
    "error",
];

pub struct FaceTimeLinks;

impl FaceTimeLinks {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("ZCONVERSATIONLINK") {
            return Err("the database has no table of links".into());
        }
        let handles = column(database, "ZHANDLE", "ZVALUE")?;
        let normalized = column(database, "ZHANDLE", "ZNORMALIZEDVALUE")?;
        database.rows("ZCONVERSATIONLINK", &mut |_, row| {
            let who = row.integer("ZORIGINATORHANDLE");
            let mut entry = blank(source, LINK_FIELDS);
            entry.insert("name".into(), json!(row.string("ZNAME")));
            entry.insert("pseudonym".into(), json!(row.string("ZPSEUDONYM")));
            entry.insert("created".into(), json!(time(row, "ZCREATIONDATE")));
            entry.insert("expires".into(), json!(time(row, "ZEXPIRATIONDATE")));
            entry.insert("deleted".into(), json!(time(row, "ZDELETIONDATE")));
            entry.insert("delete_reason".into(), json!(row.integer("ZDELETEREASON")));
            entry.insert(
                "handle".into(),
                json!(who.and_then(|who| handles.get(&who))),
            );
            entry.insert(
                "handle_normalized".into(),
                json!(who.and_then(|who| normalized.get(&who))),
            );
            entry.insert("active".into(), json!(flag(row, "ZACTIVATED")));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for FaceTimeLinks {
    fn artifact_id(&self) -> &'static str {
        "facetime_links"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        LINK_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, LINK_FIELDS, Self::read)
    }
}

const BACKUP_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "backup_id",
    "device_name",
    "product_name",
    "product_type",
    "product_version",
    "build_version",
    "serial_number",
    "imei",
    "meid",
    "iccid",
    "phone_number",
    "guid",
    "last_backup",
    "manifest_date",
    "status_date",
    "full_backup",
    "snapshot_state",
    "encrypted",
    "passcode_set",
    "itunes_version",
    "applications",
    "error",
];

/// What `Info.plist` says of the device, and the field each is given as.
const DEVICE: [(&str, &str); 11] = [
    ("Device Name", "device_name"),
    ("Product Name", "product_name"),
    ("Product Type", "product_type"),
    ("Product Version", "product_version"),
    ("Build Version", "build_version"),
    ("Serial Number", "serial_number"),
    ("IMEI", "imei"),
    ("MEID", "meid"),
    ("ICCID", "iccid"),
    ("Phone Number", "phone_number"),
    ("GUID", "guid"),
];

pub struct DeviceBackups;

impl Parser for DeviceBackups {
    fn artifact_id(&self) -> &'static str {
        "device_backups"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        BACKUP_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        // The three files of a backup are in one folder, named for it.
        let mut backups: BTreeMap<&str, Vec<&SourceFile>> = BTreeMap::new();
        for source in sources {
            let path = source.original_path.as_str();
            let folder = path
                .strip_suffix(file_name(path))
                .unwrap_or(path)
                .trim_end_matches('/');
            backups.entry(folder).or_default().push(source);
        }
        let mut entries = Vec::new();
        for (folder, files) in backups {
            let mut entry = blank(files[0], BACKUP_FIELDS);
            entry.insert("source".into(), json!(folder));
            entry.insert("backup_id".into(), json!(file_name(folder)));
            let mut failed = Vec::new();
            for source in files {
                let name = file_name(&source.original_path);
                let top = match plist::read(&bytes_of(source)?) {
                    Ok(top) => top,
                    Err(why) => {
                        failed.push(format!("{name} could not be read: {why}"));
                        continue;
                    }
                };
                let text = |key: &str| json!(top.get(key).and_then(Plist::text));
                let when = |key: &str| json!(top.get(key).and_then(Plist::time));
                let truth = |key: &str| json!(top.get(key).and_then(Plist::boolean));
                match name {
                    "Info.plist" => {
                        for (key, field) in DEVICE {
                            entry.insert(field.into(), text(key));
                        }
                        entry.insert("last_backup".into(), when("Last Backup Date"));
                        entry.insert("itunes_version".into(), text("iTunes Version"));
                        let mut applications = top
                            .get("Installed Applications")
                            .map(Plist::texts)
                            .unwrap_or_default();
                        if applications.is_empty() {
                            let named = top
                                .get("Applications")
                                .map(Plist::pairs)
                                .unwrap_or_default();
                            applications = named.iter().map(|(name, _)| name.as_str()).collect();
                        }
                        entry.insert("applications".into(), json!(applications));
                    }
                    "Manifest.plist" => {
                        entry.insert("manifest_date".into(), when("Date"));
                        entry.insert("encrypted".into(), truth("IsEncrypted"));
                        entry.insert("passcode_set".into(), truth("WasPasscodeSet"));
                        // The device's own account of itself fills what
                        // Info.plist did not say.
                        let lockdown = top.get("Lockdown");
                        for (key, field) in [
                            ("ProductVersion", "product_version"),
                            ("BuildVersion", "build_version"),
                            ("SerialNumber", "serial_number"),
                            ("DeviceName", "device_name"),
                            ("ProductType", "product_type"),
                        ] {
                            let said = lockdown
                                .and_then(|lockdown| lockdown.get(key))
                                .and_then(Plist::text);
                            if entry[field].is_null() && said.is_some() {
                                entry.insert(field.into(), json!(said));
                            }
                        }
                    }
                    "Status.plist" => {
                        entry.insert("status_date".into(), when("Date"));
                        entry.insert("full_backup".into(), truth("IsFullBackup"));
                        entry.insert("snapshot_state".into(), text("SnapshotState"));
                    }
                    _ => {}
                }
            }
            if !failed.is_empty() {
                entry.insert("error".into(), json!(failed.join("; ")));
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text, texts};
    use crate::plist::mac_time;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn t(text: &str) -> V {
        V::Text(text.to_string())
    }

    #[test]
    fn a_message_is_given_with_who_sent_it_to_whom_and_where_it_is_filed() {
        let n = V::Null;
        let raw = database(&[
            ("addresses", "CREATE TABLE addresses (ROWID INTEGER PRIMARY KEY, address TEXT, comment TEXT)", vec![
                (1, vec![n.clone(), t("grace@example.com"), t("Grace")]),
                (2, vec![n.clone(), t("ada@example.com"), t("")]),
                (3, vec![n.clone(), t("alan@example.com"), t("Alan")]),
            ]),
            ("subjects", "CREATE TABLE subjects (ROWID INTEGER PRIMARY KEY, subject TEXT)", vec![(5, vec![n.clone(), t("Plans")])]),
            ("summaries", "CREATE TABLE summaries (ROWID INTEGER PRIMARY KEY, summary TEXT)", vec![(6, vec![n.clone(), t("See you at ten")])]),
            ("mailboxes", "CREATE TABLE mailboxes (ROWID INTEGER PRIMARY KEY, url TEXT)", vec![(7, vec![n.clone(), t("imap://A-1/INBOX")])]),
            ("recipients", "CREATE TABLE recipients (ROWID INTEGER PRIMARY KEY, message INTEGER, address INTEGER, type INTEGER, position INTEGER)", vec![
                (1, vec![n.clone(), V::Integer(40), V::Integer(3), V::Integer(0), V::Integer(1)]),
                (2, vec![n.clone(), V::Integer(40), V::Integer(2), V::Integer(0), V::Integer(0)]),
            ]),
            (
                "messages",
                "CREATE TABLE messages (ROWID INTEGER PRIMARY KEY, sender INTEGER, subject_prefix TEXT, subject INTEGER, summary INTEGER, date_sent INTEGER, date_received INTEGER, mailbox INTEGER, read INTEGER, flagged INTEGER, deleted INTEGER, size INTEGER)",
                vec![
                    (40, vec![n.clone(), V::Integer(1), t("Re: "), V::Integer(5), V::Integer(6), V::Integer(1_700_000_000), V::Integer(1_700_000_060), V::Integer(7), V::Integer(1), V::Integer(0), V::Integer(0), V::Integer(2048)]),
                    (41, vec![n.clone(), t("old@example.com"), n.clone(), t("Kept in the message"), n.clone(), V::Integer(0), n.clone(), V::Integer(9), V::Integer(0), V::Integer(1), V::Integer(1), n.clone()]),
                ],
            ),
        ]);
        let path = "/Users/ada/Library/Mail/V10/MailData/Envelope Index";
        let entries = MailMessages
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        crate::assert_declared_fields("mail_messages", MailMessages.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (&first["message_id"], &first["subject"], &first["summary"]),
            (&json!(40), &json!("Re: Plans"), &json!("See you at ten"))
        );
        assert_eq!(
            (&first["sender"], &first["sender_name"]),
            (&json!("grace@example.com"), &json!("Grace"))
        );
        assert_eq!(
            first["recipients"],
            json!(["ada@example.com", "alan@example.com"])
        );
        assert_eq!(
            (&first["date_sent"], &first["date_received"]),
            (&json!(1_700_000_000_000i64), &json!(1_700_000_060_000i64))
        );
        assert_eq!(
            (&first["mailbox"], &first["read"], &first["size"]),
            (&json!("imap://A-1/INBOX"), &json!(true), &json!(2048))
        );
        assert_eq!(first["username"], "ada");
        let old = &entries[1];
        assert_eq!(
            (&old["sender"], &old["subject"], &old["sender_name"]),
            (
                &json!("old@example.com"),
                &json!("Kept in the message"),
                &Value::Null
            )
        );
        assert_eq!(
            (&old["date_sent"], &old["mailbox"], &old["recipients"]),
            (&Value::Null, &Value::Null, &json!([]))
        );
        assert_eq!(
            (&old["flagged"], &old["deleted"]),
            (&json!(true), &json!(true))
        );
    }

    #[test]
    fn an_account_is_given_with_its_kind_and_the_name_signed_in_with() {
        let n = V::Null;
        let raw = database(&[
            ("ZACCOUNTTYPE", "CREATE TABLE ZACCOUNTTYPE (Z_PK INTEGER PRIMARY KEY, ZACCOUNTTYPEDESCRIPTION VARCHAR, ZIDENTIFIER VARCHAR)", vec![
                (3, vec![n.clone(), t("iCloud"), t("com.apple.account.AppleAccount")]),
                (4, vec![n.clone(), n.clone(), t("com.apple.account.CloudKit")]),
            ]),
            (
                "ZACCOUNT",
                "CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZACTIVE INTEGER, ZAUTHENTICATED INTEGER, ZACCOUNTTYPE INTEGER, ZPARENTACCOUNT INTEGER, ZDATE TIMESTAMP, ZACCOUNTDESCRIPTION VARCHAR, ZIDENTIFIER VARCHAR, ZOWNINGBUNDLEID VARCHAR, ZUSERNAME VARCHAR)",
                vec![
                    (1, vec![n.clone(), V::Integer(1), V::Integer(1), V::Integer(3), n.clone(), V::Real(700_000_000.0), t("iCloud"), t("A-1"), t("com.apple.systempreferences"), t("ada@example.com")]),
                    (2, vec![n.clone(), V::Integer(0), n.clone(), V::Integer(4), V::Integer(1), V::Real(700_000_001.0), n.clone(), t("A-2"), n.clone(), n.clone()]),
                ],
            ),
        ]);
        let entries = InternetAccounts
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Accounts/Accounts4.sqlite",
                raw,
            )])
            .unwrap();
        crate::assert_declared_fields("internet_accounts", InternetAccounts.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (
                &first["account_type"],
                &first["account_name"],
                &first["description"]
            ),
            (
                &json!("iCloud"),
                &json!("ada@example.com"),
                &json!("iCloud")
            )
        );
        assert_eq!(
            (&first["created"], &first["active"], &first["authenticated"]),
            (&json!(mac_time(700_000_000.0)), &json!(true), &json!(true))
        );
        assert_eq!(
            (
                &first["owning_bundle"],
                &first["identifier"],
                &first["username"]
            ),
            (
                &json!("com.apple.systempreferences"),
                &json!("A-1"),
                &json!("ada")
            )
        );
        let part = &entries[1];
        assert_eq!(
            (&part["account_type"], &part["parent_id"], &part["active"]),
            (
                &json!("com.apple.account.CloudKit"),
                &json!(1),
                &json!(false)
            )
        );
    }

    #[test]
    fn a_link_to_a_call_is_given_with_who_made_it_and_when_it_ends() {
        let n = V::Null;
        let raw = database(&[
            ("ZHANDLE", "CREATE TABLE ZHANDLE (Z_PK INTEGER PRIMARY KEY, ZNORMALIZEDVALUE VARCHAR, ZVALUE VARCHAR)", vec![(2, vec![n.clone(), t("ada@example.com"), t("Ada@Example.com")])]),
            (
                "ZCONVERSATIONLINK",
                "CREATE TABLE ZCONVERSATIONLINK (Z_PK INTEGER PRIMARY KEY, ZACTIVATED INTEGER, ZDELETEREASON INTEGER, ZORIGINATORHANDLE INTEGER, ZCREATIONDATE TIMESTAMP, ZDELETIONDATE TIMESTAMP, ZEXPIRATIONDATE TIMESTAMP, ZNAME VARCHAR, ZPSEUDONYM VARCHAR)",
                vec![(1, vec![n.clone(), V::Integer(1), V::Integer(2), V::Integer(2), V::Real(700_000_000.0), V::Real(700_500_000.0), V::Real(700_900_000.0), t("Friday"), t("pseud-1")])],
            ),
        ]);
        let path = "/Users/ada/Library/Application Support/FaceTime/FaceTime.sqlite3";
        let entries = FaceTimeLinks
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        crate::assert_declared_fields("facetime_links", FaceTimeLinks.fields(), &entries);
        let link = &entries[0];
        assert_eq!(
            (&link["name"], &link["pseudonym"], &link["active"]),
            (&json!("Friday"), &json!("pseud-1"), &json!(true))
        );
        assert_eq!(
            (&link["created"], &link["expires"], &link["deleted"]),
            (
                &json!(mac_time(700_000_000.0)),
                &json!(mac_time(700_900_000.0)),
                &json!(mac_time(700_500_000.0))
            )
        );
        assert_eq!(
            (
                &link["handle"],
                &link["handle_normalized"],
                &link["delete_reason"]
            ),
            (
                &json!("Ada@Example.com"),
                &json!("ada@example.com"),
                &json!(2)
            )
        );
    }

    #[test]
    fn the_three_files_of_a_backup_make_one_entry() {
        let folder =
            "/Users/ada/Library/Application Support/MobileSync/Backup/00008030-000A1B2C3D4E";
        let info = binary(&dict(&[
            ("Device Name", text("Ada's phone")),
            ("Product Type", text("iPhone15,2")),
            ("Serial Number", text("F2LXX0000")),
            ("IMEI", text("350000000000006")),
            ("Phone Number", text("+1 555 0100")),
            ("GUID", text("ABCDEF")),
            ("Last Backup Date", Plist::Date(mac_time(700_000_000.0))),
            ("iTunes Version", text("12.13")),
            (
                "Installed Applications",
                texts(&["org.example.chat", "org.example.maps"]),
            ),
        ]));
        let manifest = binary(&dict(&[
            ("IsEncrypted", Plist::Bool(true)),
            ("WasPasscodeSet", Plist::Bool(true)),
            ("Date", Plist::Date(mac_time(700_000_100.0))),
            (
                "Lockdown",
                dict(&[
                    ("ProductVersion", text("17.4")),
                    ("BuildVersion", text("21E219")),
                    ("SerialNumber", text("other")),
                ]),
            ),
        ]));
        let status = binary(&dict(&[
            ("IsFullBackup", Plist::Bool(false)),
            ("SnapshotState", text("finished")),
            ("Date", Plist::Date(mac_time(700_000_200.0))),
        ]));
        let entries = DeviceBackups
            .parse(&[
                SourceFile::from_bytes(format!("{folder}/Info.plist"), info),
                SourceFile::from_bytes(format!("{folder}/Manifest.plist"), manifest),
                SourceFile::from_bytes(format!("{folder}/Status.plist"), status),
                SourceFile::from_bytes(
                    "/Users/ada/Library/Application Support/MobileSync/Backup/broken/Info.plist",
                    b"no".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("device_backups", DeviceBackups.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let backup = &entries[0];
        assert_eq!(
            (&backup["source"], &backup["backup_id"], &backup["username"]),
            (
                &json!(folder),
                &json!("00008030-000A1B2C3D4E"),
                &json!("ada")
            )
        );
        assert_eq!(
            (
                &backup["device_name"],
                &backup["product_type"],
                &backup["serial_number"]
            ),
            (
                &json!("Ada's phone"),
                &json!("iPhone15,2"),
                &json!("F2LXX0000")
            )
        );
        assert_eq!(
            (
                &backup["product_version"],
                &backup["build_version"],
                &backup["imei"]
            ),
            (&json!("17.4"), &json!("21E219"), &json!("350000000000006"))
        );
        assert_eq!(
            (
                &backup["last_backup"],
                &backup["manifest_date"],
                &backup["status_date"]
            ),
            (
                &json!(mac_time(700_000_000.0)),
                &json!(mac_time(700_000_100.0)),
                &json!(mac_time(700_000_200.0))
            )
        );
        assert_eq!(
            (
                &backup["encrypted"],
                &backup["passcode_set"],
                &backup["full_backup"]
            ),
            (&json!(true), &json!(true), &json!(false))
        );
        assert_eq!(
            (&backup["snapshot_state"], &backup["applications"]),
            (
                &json!("finished"),
                &json!(["org.example.chat", "org.example.maps"])
            )
        );
        let broken = &entries[1];
        assert!(
            broken["error"]
                .as_str()
                .unwrap()
                .starts_with("Info.plist could not be read")
                && broken["backup_id"] == "broken"
        );
    }

    /// Reads databases copied out of a collection, from the folder
    /// `FS_CONTACTS` names, and prints counts: for looking by hand.
    #[test]
    #[ignore]
    fn real() {
        let Ok(folder) = std::env::var("FS_CONTACTS") else {
            return;
        };
        let read = |name: &str| -> Vec<SourceFile> {
            ["", "-wal"]
                .iter()
                .filter_map(|end| {
                    let path = format!("{folder}/{name}{end}");
                    Some(SourceFile::from_bytes(
                        path.clone(),
                        std::fs::read(path).ok()?,
                    ))
                })
                .collect()
        };
        let show = |name: &str, entries: Vec<Value>, fields: &[&str]| {
            let failed = entries.iter().filter(|e| !e["error"].is_null()).count();
            let filled: Vec<String> = fields
                .iter()
                .map(|field| {
                    format!(
                        "{field} {}",
                        entries.iter().filter(|e| !e[*field].is_null()).count()
                    )
                })
                .collect();
            println!(
                "{name}: {} entries, {failed} with an error, {}",
                entries.len(),
                filled.join(", ")
            );
        };
        show(
            "mail_messages",
            MailMessages.parse(&read("Envelope Index")).unwrap(),
            &["subject", "sender", "date_received", "mailbox", "summary"],
        );
        show(
            "internet_accounts",
            InternetAccounts.parse(&read("Accounts4.sqlite")).unwrap(),
            &[
                "account_type",
                "description",
                "account_name",
                "created",
                "owning_bundle",
                "active",
            ],
        );
        show(
            "facetime_links",
            FaceTimeLinks.parse(&read("FaceTime.sqlite3")).unwrap(),
            &["created", "expires", "handle", "pseudonym"],
        );
    }
}
