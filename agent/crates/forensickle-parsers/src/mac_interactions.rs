//! Who was in touch with whom, through which application: the system's
//! record of interactions, kept for the suggestions it makes.
//!
//! `contact_interactions`: the `interactionC.db` database, one for the
//! machine under `/private/var/db/CoreDuet/People` and, on versions
//! that keep one, one for each person. Each interaction is a message, a
//! call, a mail or a share, with the application it went through, its
//! direction, when it began and ended, who sent it and who received it;
//! the people are kept once each, with how often and when they were
//! first and last written to or heard from. The words of a message are
//! not kept here; its attachments' kinds and sizes are.
//!
//! One entry for each interaction and each person; `record` says which.
//!   source, username, user_sid
//!   record              `interaction` or `contact`
//!   interaction_id, uuid
//!   bundle_identifier   the application the interaction went through
//!   target_bundle_identifier
//!                       the application it was handed to, for a share
//!   direction, direction_name
//!                       as the database numbers it, and the word for
//!                       it where known: `incoming` or `outgoing`
//!   mechanism           how it was made, as the database numbers it
//!   is_response         true for a reply
//!   recipient_count
//!   sender              who sent it: the contact's name or identifier
//!   recipients          who received it, the same way, in a list
//!   account             the account it went through
//!   domain_identifier, group_name, content_url, location_uuid,
//!   derived_intent_identifier, user_name
//!   started, ended, created, updated
//!   attachments         each attachment's `uti`, `size`, `content_url`
//!                       and `created`
//!   keywords            the words the system attached to it
//!   contact_id          of a contact: its number
//!   display_name, identifier, person_id, custom_identifier
//!                       of a contact: how the system names them, the
//!                       address or number, and the Contacts entry
//!   display_type, person_id_type, contact_type
//!                       as the database numbers them
//!   incoming_recipient_count, incoming_sender_count,
//!   outgoing_recipient_count
//!                       how often the contact received, sent, or was
//!                       sent to
//!   first_incoming_recipient, first_incoming_sender,
//!   first_outgoing_recipient, last_incoming_recipient,
//!   last_incoming_sender, last_outgoing_recipient
//!                       when each of those first and last happened
//!   error

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::mac_apple::{flag, time};
use crate::mac_databases::{blank, each_database};
use crate::sqlite::Database;
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "record",
    "interaction_id",
    "uuid",
    "bundle_identifier",
    "target_bundle_identifier",
    "direction",
    "direction_name",
    "mechanism",
    "is_response",
    "recipient_count",
    "sender",
    "recipients",
    "account",
    "domain_identifier",
    "group_name",
    "content_url",
    "location_uuid",
    "derived_intent_identifier",
    "user_name",
    "started",
    "ended",
    "created",
    "updated",
    "attachments",
    "keywords",
    "contact_id",
    "display_name",
    "identifier",
    "person_id",
    "custom_identifier",
    "display_type",
    "person_id_type",
    "contact_type",
    "incoming_recipient_count",
    "incoming_sender_count",
    "outgoing_recipient_count",
    "first_incoming_recipient",
    "first_incoming_sender",
    "first_outgoing_recipient",
    "last_incoming_recipient",
    "last_incoming_sender",
    "last_outgoing_recipient",
    "error",
];

/// A join table of Core Data's, found by the ending of its name, since
/// the number in it changes from version to version: `Z_2INTERACTIONRECIPIENT`.
fn join_table(database: &Database<'_>, ending: &str) -> Option<String> {
    (0..=20)
        .map(|number| format!("Z_{number}{ending}"))
        .find(|name| database.has_table(name))
}

/// The two numbers of a join table's row, by the endings of the columns.
fn joined(
    database: &Database<'_>,
    ending: &str,
    left: &str,
    right: &str,
) -> Result<Vec<(i64, i64)>, String> {
    let mut pairs = Vec::new();
    if let Some(table) = join_table(database, ending) {
        database.rows(&table, &mut |_, row| {
            let column = |ending: &str| {
                let name = row
                    .columns()
                    .find(|name| name.ends_with(ending))?
                    .to_string();
                row.integer(&name)
            };
            if let (Some(a), Some(b)) = (column(left), column(right)) {
                pairs.push((a, b));
            }
            Ok(())
        })?;
    }
    Ok(pairs)
}

pub struct ContactInteractions;

impl ContactInteractions {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("ZINTERACTIONS") {
            return Err("the database has no table of interactions".into());
        }
        // The people, by their number: how the system shows each.
        let mut contacts: HashMap<i64, String> = HashMap::new();
        if database.has_table("ZCONTACTS") {
            database.rows("ZCONTACTS", &mut |number, row| {
                let id = row.integer("Z_PK").unwrap_or(number);
                let shown = row
                    .string("ZDISPLAYNAME")
                    .filter(|name| !name.is_empty())
                    .or_else(|| row.string("ZIDENTIFIER"))
                    .or_else(|| row.string("ZPERSONID"));
                if let Some(shown) = shown {
                    contacts.insert(id, shown);
                }
                let mut entry = blank(source, FIELDS);
                entry.insert("record".into(), json!("contact"));
                entry.insert("contact_id".into(), json!(id));
                entry.insert("display_name".into(), json!(row.string("ZDISPLAYNAME")));
                entry.insert("identifier".into(), json!(row.string("ZIDENTIFIER")));
                entry.insert("person_id".into(), json!(row.string("ZPERSONID")));
                entry.insert(
                    "custom_identifier".into(),
                    json!(row.string("ZCUSTOMIDENTIFIER")),
                );
                entry.insert("display_type".into(), json!(row.integer("ZDISPLAYTYPE")));
                entry.insert("person_id_type".into(), json!(row.integer("ZPERSONIDTYPE")));
                entry.insert("contact_type".into(), json!(row.integer("ZTYPE")));
                for (field, column) in [
                    ("incoming_recipient_count", "ZINCOMINGRECIPIENTCOUNT"),
                    ("incoming_sender_count", "ZINCOMINGSENDERCOUNT"),
                    ("outgoing_recipient_count", "ZOUTGOINGRECIPIENTCOUNT"),
                ] {
                    entry.insert(field.into(), json!(row.integer(column)));
                }
                for (field, column) in [
                    ("created", "ZCREATIONDATE"),
                    ("first_incoming_recipient", "ZFIRSTINCOMINGRECIPIENTDATE"),
                    ("first_incoming_sender", "ZFIRSTINCOMINGSENDERDATE"),
                    ("first_outgoing_recipient", "ZFIRSTOUTGOINGRECIPIENTDATE"),
                    ("last_incoming_recipient", "ZLASTINCOMINGRECIPIENTDATE"),
                    ("last_incoming_sender", "ZLASTINCOMINGSENDERDATE"),
                    ("last_outgoing_recipient", "ZLASTOUTGOINGRECIPIENTDATE"),
                ] {
                    entry.insert(field.into(), json!(time(row, column)));
                }
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        // Who received each interaction, what was attached, and the words
        // the system attached, each through a join table.
        let mut recipients_of: HashMap<i64, Vec<String>> = HashMap::new();
        for (contact, interaction) in joined(
            database,
            "INTERACTIONRECIPIENT",
            "RECIPIENTS",
            "INTERACTIONRECIPIENT",
        )? {
            if let Some(name) = contacts.get(&contact) {
                recipients_of
                    .entry(interaction)
                    .or_default()
                    .push(name.clone());
            }
        }
        let mut attachments: HashMap<i64, Value> = HashMap::new();
        if database.has_table("ZATTACHMENT") {
            database.rows("ZATTACHMENT", &mut |number, row| {
                attachments.insert(
                    row.integer("Z_PK").unwrap_or(number),
                    json!({
                        "uti": row.string("ZUTI"),
                        "size": row.integer("ZSIZEINBYTES"),
                        "content_url": row.string("ZCONTENTURL"),
                        "created": time(row, "ZCREATIONDATE"),
                    }),
                );
                Ok(())
            })?;
        }
        let mut attachments_of: HashMap<i64, Vec<Value>> = HashMap::new();
        for (attachment, interaction) in
            joined(database, "INTERACTIONS", "ATTACHMENTS", "INTERACTIONS")?
        {
            if let Some(found) = attachments.get(&attachment) {
                attachments_of
                    .entry(interaction)
                    .or_default()
                    .push(found.clone());
            }
        }
        let mut keywords: HashMap<i64, String> = HashMap::new();
        if database.has_table("ZKEYWORDS") {
            database.rows("ZKEYWORDS", &mut |number, row| {
                if let Some(word) = row.string("ZKEYWORD") {
                    keywords.insert(row.integer("Z_PK").unwrap_or(number), word);
                }
                Ok(())
            })?;
        }
        let mut keywords_of: HashMap<i64, Vec<String>> = HashMap::new();
        for (interaction, keyword) in joined(database, "KEYWORDS", "INTERACTIONS1", "KEYWORDS")? {
            if let Some(word) = keywords.get(&keyword) {
                keywords_of
                    .entry(interaction)
                    .or_default()
                    .push(word.clone());
            }
        }
        database.rows("ZINTERACTIONS", &mut |number, row| {
            let id = row.integer("Z_PK").unwrap_or(number);
            let mut entry = blank(source, FIELDS);
            entry.insert("record".into(), json!("interaction"));
            entry.insert("interaction_id".into(), json!(id));
            entry.insert("uuid".into(), json!(row.string("ZUUID")));
            entry.insert("bundle_identifier".into(), json!(row.string("ZBUNDLEID")));
            entry.insert(
                "target_bundle_identifier".into(),
                json!(row.string("ZTARGETBUNDLEID")),
            );
            let direction = row.integer("ZDIRECTION");
            entry.insert("direction".into(), json!(direction));
            entry.insert(
                "direction_name".into(),
                json!(match direction {
                    Some(0) => Some("incoming"),
                    Some(1) => Some("outgoing"),
                    _ => None,
                }),
            );
            entry.insert("mechanism".into(), json!(row.integer("ZMECHANISM")));
            entry.insert("is_response".into(), json!(flag(row, "ZISRESPONSE")));
            entry.insert(
                "recipient_count".into(),
                json!(row.integer("ZRECIPIENTCOUNT")),
            );
            entry.insert(
                "sender".into(),
                json!(row
                    .integer("ZSENDER")
                    .and_then(|sender| contacts.get(&sender))),
            );
            entry.insert("recipients".into(), json!(recipients_of.get(&id)));
            entry.insert("account".into(), json!(row.string("ZACCOUNT")));
            entry.insert(
                "domain_identifier".into(),
                json!(row.string("ZDOMAINIDENTIFIER")),
            );
            entry.insert("group_name".into(), json!(row.string("ZGROUPNAME")));
            entry.insert("content_url".into(), json!(row.string("ZCONTENTURL")));
            entry.insert("location_uuid".into(), json!(row.string("ZLOCATIONUUID")));
            entry.insert(
                "derived_intent_identifier".into(),
                json!(row.string("ZDERIVEDINTENTIDENTIFIER")),
            );
            entry.insert("user_name".into(), json!(row.string("ZNSUSERNAME")));
            entry.insert("started".into(), json!(time(row, "ZSTARTDATE")));
            entry.insert("ended".into(), json!(time(row, "ZENDDATE")));
            entry.insert("created".into(), json!(time(row, "ZCREATIONDATE")));
            entry.insert("updated".into(), json!(time(row, "ZUPDATEDATE")));
            entry.insert("attachments".into(), json!(attachments_of.get(&id)));
            entry.insert("keywords".into(), json!(keywords_of.get(&id)));
            entries.push(Value::Object(entry));
            Ok(())
        })
    }
}

impl Parser for ContactInteractions {
    fn artifact_id(&self) -> &'static str {
        "contact_interactions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, FIELDS, Self::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::mac_time;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn t(text: &str) -> V {
        V::Text(text.to_string())
    }

    #[test]
    fn an_interaction_is_given_with_its_people_attachments_and_words() {
        let raw = database(&[
            ("ZCONTACTS", "CREATE TABLE ZCONTACTS ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZDISPLAYTYPE INTEGER, ZINCOMINGRECIPIENTCOUNT INTEGER, ZINCOMINGSENDERCOUNT INTEGER, ZOUTGOINGRECIPIENTCOUNT INTEGER, ZPERSONIDTYPE INTEGER, ZTYPE INTEGER, ZCREATIONDATE TIMESTAMP, ZFIRSTINCOMINGRECIPIENTDATE TIMESTAMP, ZFIRSTINCOMINGSENDERDATE TIMESTAMP, ZFIRSTOUTGOINGRECIPIENTDATE TIMESTAMP, ZLASTINCOMINGRECIPIENTDATE TIMESTAMP, ZLASTINCOMINGSENDERDATE TIMESTAMP, ZLASTOUTGOINGRECIPIENTDATE TIMESTAMP, ZCUSTOMIDENTIFIER VARCHAR, ZDISPLAYNAME VARCHAR, ZIDENTIFIER VARCHAR, ZPERSONID VARCHAR, ZDISPLAYIMAGEURL VARCHAR)", vec![
                (1, vec![V::Null, V::Integer(1), V::Integer(1), V::Integer(0), V::Integer(2), V::Integer(1), V::Integer(3), V::Integer(1), V::Integer(1), V::Real(700_000_000.0), V::Real(700_000_100.0), V::Null, V::Real(700_000_200.0), V::Real(700_001_000.0), V::Null, V::Real(700_002_000.0), V::Null, t("Grace"), t("grace@example.org"), t("ABCD-1"), V::Null]),
                (2, vec![V::Null, V::Integer(1), V::Integer(1), V::Integer(0), V::Integer(0), V::Integer(4), V::Integer(0), V::Integer(0), V::Integer(1), V::Real(700_000_000.0), V::Null, V::Real(700_000_050.0), V::Null, V::Null, V::Real(700_003_000.0), V::Null, V::Null, t(""), t("+15551234567"), V::Null, V::Null]),
            ]),
            ("ZINTERACTIONS", "CREATE TABLE ZINTERACTIONS ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZDIRECTION INTEGER, ZISRESPONSE INTEGER, ZMECHANISM INTEGER, ZRECIPIENTCOUNT INTEGER, ZSENDER INTEGER, ZCREATIONDATE TIMESTAMP, ZENDDATE TIMESTAMP, ZSTARTDATE TIMESTAMP, ZACCOUNT VARCHAR, ZBUNDLEID VARCHAR, ZCONTENTURL VARCHAR, ZDOMAINIDENTIFIER VARCHAR, ZLOCATIONUUID VARCHAR, ZTARGETBUNDLEID VARCHAR, ZUUID VARCHAR, ZDERIVEDINTENTIDENTIFIER VARCHAR, ZGROUPNAME VARCHAR, ZMAILSHARESHEETDELETIONCANDIDATE INTEGER, ZNSUSERNAME VARCHAR, ZUPDATEDATE TIMESTAMP)", vec![
                (10, vec![V::Null, V::Integer(3), V::Integer(1), V::Integer(1), V::Integer(0), V::Integer(1), V::Integer(1), V::Integer(2), V::Real(700_003_000.0), V::Real(700_003_001.0), V::Real(700_003_000.5), t("E:ada@example.org"), t("com.apple.MobileSMS"), V::Null, t("sms"), V::Null, V::Null, t("U-10"), V::Null, V::Null, V::Null, V::Null, V::Real(700_003_002.0)]),
                (11, vec![V::Null, V::Integer(3), V::Integer(1), V::Integer(0), V::Integer(1), V::Integer(2), V::Integer(0), V::Null, V::Real(700_004_000.0), V::Null, V::Real(700_004_000.0), V::Null, t("com.apple.mail"), t("message:abc"), V::Null, V::Null, t("com.apple.Notes"), t("U-11"), V::Null, t("Plans"), V::Null, V::Null, V::Null]),
            ]),
            ("Z_2INTERACTIONRECIPIENT", "CREATE TABLE Z_2INTERACTIONRECIPIENT ( Z_2RECIPIENTS INTEGER, Z_3INTERACTIONRECIPIENT INTEGER, PRIMARY KEY (Z_2RECIPIENTS, Z_3INTERACTIONRECIPIENT) )", vec![
                (1, vec![V::Integer(1), V::Integer(10)]),
            ]),
            ("ZATTACHMENT", "CREATE TABLE ZATTACHMENT ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZSIZEINBYTES INTEGER, ZCREATIONDATE TIMESTAMP, ZCONTENTTEXT VARCHAR, ZUTI VARCHAR, ZCLOUDIDENTIFIER BLOB, ZCONTENTURL VARCHAR, ZIDENTIFIER BLOB, ZPHOTOLOCALIDENTIFIER VARCHAR)", vec![
                (5, vec![V::Null, V::Integer(2), V::Integer(1), V::Integer(2048), V::Real(700_003_000.0), V::Null, t("public.jpeg"), V::Null, t("file:///tmp/a.jpg"), V::Null, V::Null]),
            ]),
            ("Z_1INTERACTIONS", "CREATE TABLE Z_1INTERACTIONS ( Z_1ATTACHMENTS INTEGER, Z_3INTERACTIONS INTEGER, PRIMARY KEY (Z_1ATTACHMENTS, Z_3INTERACTIONS) )", vec![
                (1, vec![V::Integer(5), V::Integer(10)]),
            ]),
            ("ZKEYWORDS", "CREATE TABLE ZKEYWORDS ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZCREATIONDATE TIMESTAMP, ZKEYWORD VARCHAR )", vec![
                (7, vec![V::Null, V::Integer(4), V::Integer(1), V::Real(700_003_000.0), t("lunch")]),
            ]),
            ("Z_3KEYWORDS", "CREATE TABLE Z_3KEYWORDS ( Z_3INTERACTIONS1 INTEGER, Z_4KEYWORDS INTEGER, PRIMARY KEY (Z_3INTERACTIONS1, Z_4KEYWORDS) )", vec![
                (1, vec![V::Integer(10), V::Integer(7)]),
            ]),
        ]);
        let path = "/private/var/db/CoreDuet/People/interactionC.db";
        let entries = ContactInteractions
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        crate::assert_declared_fields(
            "contact_interactions",
            ContactInteractions.fields(),
            &entries,
        );
        assert_eq!(
            entries
                .iter()
                .map(|e| e["record"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["contact", "contact", "interaction", "interaction"]
        );
        let grace = &entries[0];
        assert_eq!(
            (
                &grace["display_name"],
                &grace["identifier"],
                &grace["person_id"]
            ),
            (
                &json!("Grace"),
                &json!("grace@example.org"),
                &json!("ABCD-1")
            )
        );
        assert_eq!(
            (
                &grace["incoming_recipient_count"],
                &grace["outgoing_recipient_count"]
            ),
            (&json!(2), &json!(3))
        );
        assert_eq!(
            grace["last_outgoing_recipient"],
            json!(mac_time(700_002_000.0))
        );
        assert!(grace["username"].is_null());
        let sms = &entries[2];
        assert_eq!(
            (
                &sms["bundle_identifier"],
                &sms["direction"],
                &sms["direction_name"]
            ),
            (&json!("com.apple.MobileSMS"), &json!(1), &json!("outgoing"))
        );
        // A contact with no display name is shown by its address.
        assert_eq!(sms["sender"], "+15551234567");
        assert_eq!(sms["recipients"], json!(["Grace"]));
        assert_eq!(sms["started"], json!(mac_time(700_003_000.5)));
        assert_eq!(
            sms["attachments"],
            json!([{"uti": "public.jpeg", "size": 2048, "content_url": "file:///tmp/a.jpg", "created": mac_time(700_003_000.0)}])
        );
        assert_eq!(sms["keywords"], json!(["lunch"]));
        assert_eq!(
            (&sms["is_response"], &sms["account"]),
            (&json!(false), &json!("E:ada@example.org"))
        );
        let mail = &entries[3];
        assert_eq!(
            (
                &mail["direction_name"],
                &mail["is_response"],
                &mail["target_bundle_identifier"],
                &mail["group_name"]
            ),
            (
                &json!("incoming"),
                &json!(true),
                &json!("com.apple.Notes"),
                &json!("Plans")
            )
        );
        assert!(
            mail["sender"].is_null()
                && mail["recipients"].is_null()
                && mail["attachments"].is_null()
        );
    }

    #[test]
    fn a_database_without_interactions_is_said() {
        let raw = database(&[("other", "CREATE TABLE other (x INTEGER)", vec![])]);
        let entries = ContactInteractions
            .parse(&[SourceFile::from_bytes(
                "/Users/ada/Library/Application Support/Knowledge/interactionC.db",
                raw,
            )])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"]
            .as_str()
            .unwrap()
            .contains("no table of interactions"));
        assert_eq!(entries[0]["username"], "ada");
    }
}
