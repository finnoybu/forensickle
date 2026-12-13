//! Login items and background tasks: what macOS starts by itself, as
//! macOS lists it.
//!
//! Since macOS 13 one service keeps the list a user sees under "Login
//! Items" in System Settings: the applications opened at login, and the
//! agents and daemons that applications have put in place, each with the
//! developer it belongs to and whether the user has it turned on. The
//! list is kept under `/private/var/db/com.apple.backgroundtaskmanagement`
//! as keyed archives:
//!
//!   BackgroundItems-v<N>.btm          up to macOS 26, one file for every
//!                                     user
//!   BackgroundItems-v<N>-<user>.btm   from macOS 27, one file for each
//!                                     user, beside an index that holds
//!                                     no items
//!
//! A file of an older version is left where it was when macOS moves on,
//! so the same item may be given from two files; `store_version` and
//! `path` tell them apart, and the highest version is the one in use.
//!
//! A user is named by an identifier and not by name. One of the form
//! `FFFFEEEE-DDDD-CCCC-BBBB-AAAA<number>` stands for the user id that
//! number is: 0 for root, and -2 for the items of the machine as a whole,
//! where the launch daemons are listed.
//!
//! One entry for each item. Entry fields:
//!   path, file_modified  the file, and when it was last written
//!   store_version       the version in the file's name
//!   user_identifier     whose list the item is in
//!   uid                 the user id, where the identifier gives one
//!   list_last_used      when that user's list was last used (macOS 27)
//!   uuid                the item's own identifier
//!   name, developer_name, team_identifier
//!                       what the user is shown, and the signing team
//!   identifier          the service's name for the item: for most, a
//!                       number for its kind, then a label or a bundle
//!                       identifier
//!   kind_code, kinds    what the item is, as the number kept and as
//!                       names: `app`, `login_item`, `agent`, `daemon`,
//!                       `developer` (the heading other items are shown
//!                       under), `spotlight`, `quicklook`,
//!                       `background_tasks`, with `legacy`
//!                       for one found as a file in a launch folder and
//!                       `curated` for one macOS knows of. A bit not
//!                       known is given as its number
//!   disposition_code, enabled, allowed, hidden, notified
//!                       the item's state: whether it is turned on,
//!                       whether it may run, whether it is kept out of
//!                       the list shown, and whether the user was told
//!   flags, flag_names   more about the item, as the number kept and as
//!                       names: `legacy`, `sandboxed`
//!   generation          kept as it is
//!   last_use            when the item was last used (macOS 27)
//!   url                 the application or the launch file
//!   executable_path, program_arguments
//!                       what is run
//!   bundle_identifier, associated_bundle_identifiers
//!   container           the identifier of the item this one is under
//!   embedded_items      the identifiers of the items under this one
//!   modified, executable_modified
//!                       when the item's file and its program were last
//!                       changed, as the service saw them
//!   designated_requirement
//!                       the code signature the item must have
//!   error               why a file could not be read
//! and `on_disk_*` for the file at `executable_path` now.
//!
//! The names of the kinds, the flags and the states are those macOS's own
//! `sfltool dumpbtm` prints, checked against it on macOS 27.2 for every
//! one but `user_item`, `login_item`, `curated` and `hidden`, which that
//! machine had none of. What it prints as the parent is `container`. Times are UTC epoch milliseconds.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::plist::{mac_time, Plist};
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

pub struct LoginItems;

const OWN: [&str; 33] = [
    "path",
    "file_modified",
    "store_version",
    "user_identifier",
    "uid",
    "list_last_used",
    "uuid",
    "name",
    "developer_name",
    "team_identifier",
    "identifier",
    "kind_code",
    "kinds",
    "disposition_code",
    "enabled",
    "allowed",
    "hidden",
    "notified",
    "flags",
    "flag_names",
    "generation",
    "last_use",
    "url",
    "executable_path",
    "program_arguments",
    "bundle_identifier",
    "associated_bundle_identifiers",
    "container",
    "embedded_items",
    "modified",
    "executable_modified",
    "designated_requirement",
    "error",
];

const FIELDS: [&str; 43] = {
    let mut fields = [""; 43];
    let mut at = 0;
    while at < OWN.len() {
        fields[at] = OWN[at];
        at += 1;
    }
    let mut index = 0;
    while index < crate::ON_DISK_FIELDS.len() {
        fields[at] = crate::ON_DISK_FIELDS[index];
        at += 1;
        index += 1;
    }
    fields
};

const KINDS: [(i64, &str); 11] = [
    (0x1, "user_item"),
    (0x2, "app"),
    (0x4, "login_item"),
    (0x8, "agent"),
    (0x10, "daemon"),
    (0x20, "developer"),
    (0x40, "spotlight"),
    (0x800, "quicklook"),
    (0x2000, "background_tasks"),
    (0x1_0000, "legacy"),
    (0x8_0000, "curated"),
];

const FLAGS: [(i64, &str); 2] = [(0x1, "legacy"), (0x40, "sandboxed")];

/// A keyed archive: values that name one another by number.
struct Archive<'a> {
    objects: &'a [Plist],
}

impl<'a> Archive<'a> {
    /// The value itself, where a value is the number of another. What
    /// the archive writes for "nothing" is nothing.
    fn value(&self, value: &'a Plist) -> Option<&'a Plist> {
        let value = match value {
            Plist::Uid(number) => self.objects.get(usize::try_from(*number).ok()?)?,
            other => other,
        };
        (value.text() != Some("$null")).then_some(value)
    }

    fn field(&self, object: &'a Plist, name: &str) -> Option<&'a Plist> {
        self.value(object.get(name)?)
    }

    fn text(&self, object: &'a Plist, name: &str) -> Option<&'a str> {
        self.field(object, name)?.text()
    }

    /// The members of an array.
    fn members(&self, array: Option<&'a Plist>) -> Vec<&'a Plist> {
        array
            .and_then(|array| array.get("NS.objects"))
            .map(|members| members.list())
            .unwrap_or_default()
            .iter()
            .filter_map(|member| self.value(member))
            .collect()
    }

    fn texts(&self, object: &'a Plist, name: &str) -> Option<Vec<&'a str>> {
        let array = self.field(object, name)?;
        Some(
            self.members(Some(array))
                .into_iter()
                .filter_map(Plist::text)
                .collect(),
        )
    }

    /// The names and values of a dictionary.
    fn named(&self, dictionary: Option<&'a Plist>) -> Vec<(&'a str, &'a Plist)> {
        let Some(dictionary) = dictionary else {
            return Vec::new();
        };
        let part = |name: &str| {
            dictionary
                .get(name)
                .map(|part| part.list())
                .unwrap_or_default()
        };
        part("NS.keys")
            .iter()
            .zip(part("NS.objects"))
            .filter_map(|(key, value)| Some((self.value(key)?.text()?, self.value(value)?)))
            .collect()
    }

    /// A time kept as a date, or as the seconds of one.
    fn time(&self, object: &'a Plist, name: &str) -> Option<i64> {
        let value = self.field(object, name)?;
        let seconds = match value.get("NS.time") {
            Some(Plist::Real(seconds)) => *seconds,
            _ => match value {
                Plist::Real(seconds) => *seconds,
                _ => return None,
            },
        };
        // The service writes nothing as the first moment of 2001.
        (seconds != 0.0).then(|| mac_time(seconds)).flatten()
    }
}

fn uuid(bytes: &[u8]) -> Option<String> {
    (bytes.len() == 16).then(|| {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        )
    })
}

/// The user id an identifier stands for, where it stands for one.
fn uid(identifier: &str) -> Option<i64> {
    let number = identifier.strip_prefix("FFFFEEEE-DDDD-CCCC-BBBB-AAAA")?;
    let number = u32::from_str_radix(number, 16)
        .ok()
        .filter(|_| number.len() == 8)?;
    Some(i64::from(number as i32))
}

/// `-v18` in a file's name.
fn version(path: &str) -> Option<i64> {
    let name = path.rsplit('/').next()?;
    let after = &name[name.find("-v")? + 2..];
    let digits = after
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after.len());
    after[..digits].parse().ok()
}

fn blank(source: &SourceFile) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in OWN {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("path".into(), json!(source.original_path));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert(
        "store_version".into(),
        json!(version(&source.original_path)),
    );
    blank_on_disk(&mut entry);
    entry
}

/// One item of a user's list.
fn item(
    archive: &Archive<'_>,
    record: &Plist,
    source: &SourceFile,
    user: &str,
    last_used: Option<i64>,
) -> Value {
    let mut entry = blank(source);
    let text = |name: &str| json!(archive.text(record, name));
    let number = |name: &str| archive.field(record, name).and_then(Plist::integer);
    entry.insert("user_identifier".into(), json!(user));
    entry.insert("uid".into(), json!(uid(user)));
    entry.insert("list_last_used".into(), json!(last_used));
    let own = archive
        .field(record, "uuid")
        .and_then(|value| value.get("NS.uuidbytes"))
        .and_then(|bytes| match bytes {
            Plist::Data(bytes) => uuid(bytes),
            _ => None,
        });
    entry.insert("uuid".into(), json!(own));
    entry.insert("name".into(), text("name"));
    entry.insert("developer_name".into(), text("developerName"));
    entry.insert("team_identifier".into(), text("teamIdentifier"));
    entry.insert("identifier".into(), text("identifier"));

    if let Some(code) = number("type") {
        let mut kinds: Vec<String> = KINDS
            .iter()
            .filter(|(bit, _)| code & bit != 0)
            .map(|(_, name)| (*name).to_string())
            .collect();
        let known = KINDS.iter().fold(0, |all, (bit, _)| all | bit);
        if code & !known != 0 {
            kinds.push(format!("{:#x}", code & !known));
        }
        entry.insert("kind_code".into(), json!(code));
        entry.insert("kinds".into(), json!(kinds));
    }
    if let Some(code) = number("disposition") {
        entry.insert("disposition_code".into(), json!(code));
        entry.insert("enabled".into(), json!(code & 1 != 0));
        entry.insert("allowed".into(), json!(code & 2 != 0));
        entry.insert("hidden".into(), json!(code & 4 != 0));
        entry.insert("notified".into(), json!(code & 8 != 0));
    }
    if let Some(code) = number("flags") {
        let mut names: Vec<String> = FLAGS
            .iter()
            .filter(|(bit, _)| code & bit != 0)
            .map(|(_, name)| (*name).to_string())
            .collect();
        let known = FLAGS.iter().fold(0, |all, (bit, _)| all | bit);
        if code & !known != 0 {
            names.push(format!("{:#x}", code & !known));
        }
        entry.insert("flags".into(), json!(code));
        entry.insert("flag_names".into(), json!(names));
    }
    entry.insert(
        "last_use".into(),
        json!(archive.time(record, "lastUseDate")),
    );
    entry.insert("generation".into(), json!(number("generation")));

    let url = archive
        .field(record, "url")
        .and_then(|url| archive.text(url, "NS.relative"));
    entry.insert("url".into(), json!(url));
    entry.insert("executable_path".into(), text("executablePath"));
    entry.insert(
        "program_arguments".into(),
        json!(archive.texts(record, "programArguments")),
    );
    entry.insert("bundle_identifier".into(), text("bundleIdentifier"));
    entry.insert(
        "associated_bundle_identifiers".into(),
        json!(archive.texts(record, "associatedBundleIdentifiers")),
    );
    entry.insert("container".into(), text("container"));
    entry.insert(
        "embedded_items".into(),
        json!(archive.texts(record, "items")),
    );
    entry.insert(
        "modified".into(),
        json!(archive.time(record, "modificationDate")),
    );
    entry.insert(
        "executable_modified".into(),
        json!(archive.time(record, "executableModificationDate")),
    );
    entry.insert(
        "designated_requirement".into(),
        text("designatedRequirement"),
    );
    Value::Object(entry)
}

/// The items of a file. `Err` says why there are none.
fn items(source: &SourceFile, bytes: &[u8]) -> Result<Vec<Value>, String> {
    let list = crate::plist::read(bytes)?;
    let (Some(top), Some(objects)) = (list.get("$top"), list.get("$objects")) else {
        return Err("not a keyed archive".to_string());
    };
    let archive = Archive {
        objects: objects.list(),
    };
    let mut out = Vec::new();
    if let Some(store) = archive.field(top, "userStore") {
        // One user's list, as macOS 27 keeps it.
        let user = archive.text(store, "userIdentifier").unwrap_or_default();
        let last_used = archive.time(store, "lastUsedDate");
        for record in archive.members(archive.field(store, "records")) {
            out.push(item(&archive, record, source, user, last_used));
        }
    } else if let Some(store) = archive.field(top, "store") {
        // Every user's list in one file.
        for (user, records) in archive.named(archive.field(store, "itemsByUserIdentifier")) {
            for record in archive.members(Some(records)) {
                out.push(item(&archive, record, source, user, None));
            }
        }
    } else if top.get("infoByUserIdentifier").is_none() {
        // The index beside the users' files holds no items, and is no
        // fault; anything else is not a list this parser knows.
        return Err("a keyed archive, but not a list of background items".to_string());
    }
    Ok(out)
}

impl Parser for LoginItems {
    fn artifact_id(&self) -> &'static str {
        "login_items"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let bytes = source.whole().map_err(|error| ParseError::Io {
                path: source.original_path.clone(),
                source: error,
            })?;
            match items(source, &bytes) {
                Ok(found) => entries.extend(found),
                Err(problem) => {
                    let mut entry = blank(source);
                    entry.insert("error".into(), json!(problem));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "executable_path",
                modified: None,
                size: None,
                sha1: None,
                packages: false,
                hash_limit: None,
                size_low_32: false,
            }],
            ..crate::Endpoint::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text};

    const MARCH_MAC: f64 = 731_000_000.0;
    const MARCH_MS: i64 = (731_000_000 + 978_307_200) * 1000;

    /// An archive's objects, and the number each new one gets.
    struct Objects(Vec<Plist>);

    impl Objects {
        fn new() -> Self {
            Objects(vec![text("$null")])
        }

        fn add(&mut self, value: Plist) -> Plist {
            self.0.push(value);
            Plist::Uid(self.0.len() as u64 - 1)
        }

        fn text(&mut self, value: &str) -> Plist {
            self.add(text(value))
        }

        fn array(&mut self, members: Vec<Plist>) -> Plist {
            self.add(dict(&[("NS.objects", Plist::List(members))]))
        }

        fn texts(&mut self, values: &[&str]) -> Plist {
            let members = values.iter().map(|value| self.text(value)).collect();
            self.array(members)
        }

        fn archive(self, top: &[(&str, Plist)]) -> Vec<u8> {
            binary(&dict(&[
                ("$archiver", text("NSKeyedArchiver")),
                ("$top", dict(top)),
                ("$objects", Plist::List(self.0)),
            ]))
        }
    }

    fn daemon(objects: &mut Objects) -> Plist {
        let nothing = Plist::Uid(0);
        let uuid = objects.add(dict(&[("NS.uuidbytes", Plist::Data((0u8..16).collect()))]));
        let relative = objects.text("file:///Library/LaunchDaemons/com.example.helper.plist");
        let url = objects.add(dict(&[
            ("NS.base", Plist::Uid(0)),
            ("NS.relative", relative),
        ]));
        let record = [
            ("uuid", uuid),
            ("name", objects.text("helper")),
            ("developerName", objects.text("Example Software")),
            ("teamIdentifier", objects.text("A1B2C3D4E5")),
            ("identifier", objects.text("16.com.example.helper")),
            ("type", Plist::Integer(0x1_0010)),
            ("disposition", Plist::Integer(0xb)),
            ("flags", Plist::Integer(1)),
            ("generation", Plist::Integer(3)),
            ("url", url),
            (
                "executablePath",
                objects.text("/Library/PrivilegedHelperTools/com.example.helper"),
            ),
            (
                "programArguments",
                objects.texts(&[
                    "/Library/PrivilegedHelperTools/com.example.helper",
                    "--quiet",
                ]),
            ),
            ("bundleIdentifier", nothing.clone()),
            (
                "associatedBundleIdentifiers",
                objects.texts(&["com.example.notes"]),
            ),
            ("container", objects.text("Example Software")),
            ("items", objects.texts(&[])),
            ("modificationDate", Plist::Real(MARCH_MAC)),
            ("executableModificationDate", Plist::Real(0.0)),
            (
                "designatedRequirement",
                objects.text("identifier \"com.example.helper\""),
            ),
            ("bookmark", nothing),
        ];
        objects.add(dict(&record))
    }

    fn app(objects: &mut Objects) -> Plist {
        let used = objects.add(dict(&[("NS.time", Plist::Real(MARCH_MAC + 5.0))]));
        let record = [
            ("name", objects.text("Notes")),
            ("identifier", objects.text("2.com.example.notes")),
            ("type", Plist::Integer(0x4002)),
            ("flags", Plist::Integer(0x48)),
            ("lastUseDate", used),
            ("disposition", Plist::Integer(0x2)),
            ("bundleIdentifier", objects.text("com.example.notes")),
            ("items", objects.texts(&["16.com.example.helper"])),
        ];
        objects.add(dict(&record))
    }

    #[test]
    fn one_file_for_each_user_gives_that_users_items() {
        let mut objects = Objects::new();
        let records = vec![daemon(&mut objects), app(&mut objects)];
        let records = objects.array(records);
        let user = objects.text("FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFE");
        let used = objects.add(dict(&[("NS.time", Plist::Real(MARCH_MAC + 60.0))]));
        let store = objects.add(dict(&[
            ("records", records),
            ("userIdentifier", user),
            ("lastUsedDate", used),
        ]));
        let path = "/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v18-FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFE.btm";
        let entries = LoginItems
            .parse(&[SourceFile::from_bytes(
                path,
                objects.archive(&[("userStore", store)]),
            )])
            .unwrap();
        crate::assert_declared_fields("login_items", LoginItems.fields(), &entries);
        assert_eq!(entries.len(), 2);

        let helper = &entries[0];
        assert_eq!(helper["store_version"], 18);
        assert_eq!(helper["uid"], -2);
        assert_eq!(helper["list_last_used"], MARCH_MS + 60_000);
        assert_eq!(helper["flag_names"], json!(["legacy"]));
        assert_eq!(helper["last_use"], Value::Null);
        assert_eq!(helper["uuid"], "00010203-0405-0607-0809-0A0B0C0D0E0F");
        assert_eq!(helper["name"], "helper");
        assert_eq!(helper["developer_name"], "Example Software");
        assert_eq!(helper["kind_code"], 0x1_0010);
        assert_eq!(helper["kinds"], json!(["daemon", "legacy"]));
        assert_eq!(helper["enabled"], true);
        assert_eq!(helper["allowed"], true);
        assert_eq!(helper["hidden"], false);
        assert_eq!(helper["notified"], true);
        assert_eq!(
            helper["url"],
            "file:///Library/LaunchDaemons/com.example.helper.plist"
        );
        assert_eq!(
            helper["program_arguments"],
            json!([
                "/Library/PrivilegedHelperTools/com.example.helper",
                "--quiet"
            ])
        );
        assert_eq!(helper["bundle_identifier"], Value::Null);
        assert_eq!(
            helper["associated_bundle_identifiers"],
            json!(["com.example.notes"])
        );
        assert_eq!(helper["embedded_items"], json!([]));
        assert_eq!(helper["modified"], MARCH_MS);
        assert_eq!(helper["executable_modified"], Value::Null);

        let notes = &entries[1];
        // A bit with no name is given as its number.
        assert_eq!(notes["kinds"], json!(["app", "0x4000"]));
        assert_eq!(notes["flag_names"], json!(["sandboxed", "0x8"]));
        assert_eq!(notes["last_use"], MARCH_MS + 5000);
        assert_eq!(notes["enabled"], false);
        assert_eq!(notes["allowed"], true);
        assert_eq!(notes["embedded_items"], json!(["16.com.example.helper"]));
        assert_eq!(notes["executable_path"], Value::Null);
    }

    #[test]
    fn one_file_for_all_gives_each_users_items_and_what_is_no_list_is_said() {
        let mut objects = Objects::new();
        let machine = vec![daemon(&mut objects)];
        let machine = objects.array(machine);
        let person = vec![app(&mut objects)];
        let person = objects.array(person);
        let keys = vec![
            objects.text("FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000"),
            objects.text("0A1B2C3D-0000-4000-8000-000000000001"),
        ];
        let by_user = objects.add(dict(&[
            ("NS.keys", Plist::List(keys)),
            ("NS.objects", Plist::List(vec![machine, person])),
        ]));
        let store = objects.add(dict(&[("itemsByUserIdentifier", by_user)]));
        let old = objects.archive(&[("version", Plist::Integer(16)), ("store", store)]);

        let mut index = Objects::new();
        let info = index.add(dict(&[
            ("NS.keys", Plist::List(vec![])),
            ("NS.objects", Plist::List(vec![])),
        ]));
        let index = index.archive(&[
            ("version", Plist::Integer(18)),
            ("infoByUserIdentifier", info),
        ]);

        let folder = "/private/var/db/com.apple.backgroundtaskmanagement";
        let entries = LoginItems
            .parse(&[
                SourceFile::from_bytes(format!("{folder}/BackgroundItems-v16.btm"), old),
                SourceFile::from_bytes(format!("{folder}/BackgroundItems-v18.btm"), index),
                SourceFile::from_bytes(
                    format!("{folder}/BackgroundItems-v9.btm"),
                    b"not a list".to_vec(),
                ),
                SourceFile::from_bytes(
                    format!("{folder}/BackgroundItems-v19.btm"),
                    Objects::new().archive(&[("other", Plist::Integer(1))]),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("login_items", LoginItems.fields(), &entries);
        // Two items of the old file, none of the index, and two files
        // that could not be read.
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["store_version"], 16);
        assert_eq!(entries[0]["uid"], 0);
        assert_eq!(entries[0]["name"], "helper");
        assert_eq!(entries[0]["list_last_used"], Value::Null);
        assert_eq!(
            entries[1]["user_identifier"],
            "0A1B2C3D-0000-4000-8000-000000000001"
        );
        assert_eq!(entries[1]["uid"], Value::Null);
        assert_eq!(entries[1]["name"], "Notes");
        assert!(entries[2]["error"].is_string());
        assert_eq!(entries[2]["store_version"], 9);
        assert!(entries[3]["error"].is_string());
    }
}
