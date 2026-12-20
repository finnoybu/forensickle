//! Two lists of applications a Mac keeps for each person, beside the
//! system's own registration: Launchpad's, and Spotlight's.
//!
//! `launchpad_items`: what Launchpad shows a person, from its database
//! under the person's temporary folders. It is the person's own
//! arrangement: the pages, the folders they made or left as they came,
//! and each application's place in them. An application removed from the
//! disk stays in it until Launchpad notices, and one being installed
//! from the App Store is listed before it arrives. The database names no
//! user; `temporary_folder` is the folder it is under, which the
//! environment of the person's processes names as `TMPDIR`.
//!   source, username, user_sid, temporary_folder
//!   record              `app`, `downloading_app`, `folder`, `widget`
//!                       (of the Dashboard, on older versions), or
//!                       `item` for a kind not known
//!   item_id, uuid       Launchpad's number and identifier for the item
//!   item_type           the kind, as Launchpad numbers it
//!   title, bundle_identifier
//!   store_id            the App Store's number for it, if it came from
//!                       there
//!   category            the kind of application, as the App Store
//!                       sorts them
//!   modified            when the application was last changed, as
//!                       Launchpad noted it
//!   flags
//!   parent_id           the page or folder page it is on
//!   folder              the folder it is in, if any
//!   page                which page of Launchpad, as Launchpad counts
//!                       them: the first shown is 1, and 0 is the page
//!                       it holds items on before placing them. Of an
//!                       item in a folder, the page the folder is on
//!   position            its place on its page, from 0
//!   path, volume_name, volume_uuid
//!                       where the application was, from Launchpad's
//!                       bookmark of it
//!   install_path        of an application being downloaded, where it
//!                       will be
//!   error
//!
//! `spotlight_app_list`: the applications Spotlight will offer a person,
//! from `appList.dat` in the person's Spotlight folder, which Spotlight
//! rewrites as applications come and go.
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                       the file
//!   position            the application's place in the list, from 0
//!   app_name, bundle_identifier
//!   app_path            where the application is, from its address
//!   url                 the address as Spotlight wrote it
//!   identifier          Spotlight's own number for it
//!   error

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::linux_files::percent;
use crate::lnk::bytes_of;
use crate::login_items::Archive;
use crate::mac_apple::time;
use crate::mac_databases::{blank, each_database};
use crate::mac_startup::{begin, failed};
use crate::plist::{self, Plist};
use crate::recent_items::bookmark;
use crate::sqlite::Database;
use crate::{ParseError, Parser, SourceFile};

const LAUNCHPAD_FIELDS: &[&str] = &[
    "source",
    "username",
    "user_sid",
    "temporary_folder",
    "record",
    "item_id",
    "uuid",
    "item_type",
    "title",
    "bundle_identifier",
    "store_id",
    "category",
    "modified",
    "flags",
    "parent_id",
    "folder",
    "page",
    "position",
    "path",
    "volume_name",
    "volume_uuid",
    "install_path",
    "error",
];

/// The kinds of item Launchpad numbers.
const ROOT: i64 = 1;
const FOLDER: i64 = 2;
const PAGE: i64 = 3;
const APP: i64 = 4;
const DOWNLOADING: i64 = 5;
const WIDGET: i64 = 6;

struct Item {
    uuid: Option<String>,
    flags: Option<i64>,
    kind: Option<i64>,
    parent: Option<i64>,
    ordering: Option<i64>,
}

/// `/var/folders/1n/5xptyh8s.../0` from a path under it, as the
/// person's environment has it, with `/private` left off.
pub(crate) fn temporary_folder(path: &str) -> Option<String> {
    let at = path.find("/var/folders/")?;
    let rest = &path[at + "/var/folders/".len()..];
    let mut parts = rest.split('/');
    let (first, second, third) = (parts.next()?, parts.next()?, parts.next()?);
    Some(format!("/var/folders/{first}/{second}/{third}"))
}

pub struct LaunchpadItems;

impl LaunchpadItems {
    fn read(
        source: &SourceFile,
        database: &Database<'_>,
        entries: &mut Vec<Value>,
    ) -> Result<(), String> {
        if !database.has_table("items") || !database.has_table("apps") {
            return Err("the database has no tables of Launchpad items".into());
        }
        let folder = temporary_folder(&source.original_path);
        let mut items: HashMap<i64, Item> = HashMap::new();
        database.rows("items", &mut |number, row| {
            items.insert(
                row.integer("rowid").unwrap_or(number),
                Item {
                    uuid: row.string("uuid"),
                    flags: row.integer("flags"),
                    kind: row.integer("type"),
                    parent: row.integer("parent_id"),
                    ordering: row.integer("ordering"),
                },
            );
            Ok(())
        })?;
        let mut groups: HashMap<i64, (Option<String>, Option<i64>)> = HashMap::new();
        if database.has_table("groups") {
            database.rows("groups", &mut |number, row| {
                groups.insert(
                    row.integer("item_id").unwrap_or(number),
                    (row.string("title"), row.integer("category_id")),
                );
                Ok(())
            })?;
        }
        let mut categories: HashMap<i64, String> = HashMap::new();
        if database.has_table("categories") {
            database.rows("categories", &mut |number, row| {
                if let Some(uti) = row.string("uti") {
                    categories.insert(row.integer("rowid").unwrap_or(number), uti);
                }
                Ok(())
            })?;
        }
        // The pages of Launchpad are the items under the root, in order;
        // a folder's own page is under the folder, which is on a page.
        let page_of = |mut id: i64| -> (Option<i64>, Option<String>) {
            let mut folder_title = None;
            for _ in 0..8 {
                let Some(item) = items.get(&id) else {
                    return (None, folder_title);
                };
                if item.kind == Some(FOLDER) && folder_title.is_none() {
                    folder_title = groups.get(&id).and_then(|(title, _)| title.clone());
                }
                let Some(parent) = item.parent else {
                    return (None, folder_title);
                };
                let under_root = items.get(&parent).is_some_and(|p| p.kind == Some(ROOT));
                if under_root {
                    return (item.ordering, folder_title);
                }
                id = parent;
            }
            (None, folder_title)
        };
        let describe = |entry: &mut Map<String, Value>, id: i64, record: &str| {
            entry.insert("record".into(), json!(record));
            entry.insert("item_id".into(), json!(id));
            entry.insert("temporary_folder".into(), json!(folder));
            if let Some(item) = items.get(&id) {
                entry.insert("uuid".into(), json!(item.uuid));
                entry.insert("item_type".into(), json!(item.kind));
                entry.insert("flags".into(), json!(item.flags));
                entry.insert("parent_id".into(), json!(item.parent));
                entry.insert("position".into(), json!(item.ordering));
                let (page, folder_title) = page_of(id);
                entry.insert("page".into(), json!(page));
                entry.insert("folder".into(), json!(folder_title));
            }
        };
        let category = |number: Option<i64>| number.and_then(|n| categories.get(&n)).cloned();
        let mut seen: Vec<i64> = Vec::new();
        database.rows("apps", &mut |number, row| {
            let id = row.integer("item_id").unwrap_or(number);
            seen.push(id);
            let mut entry = blank(source, LAUNCHPAD_FIELDS);
            describe(&mut entry, id, "app");
            entry.insert("title".into(), json!(row.string("title")));
            entry.insert("bundle_identifier".into(), json!(row.string("bundleid")));
            entry.insert("store_id".into(), json!(row.string("storeid")));
            entry.insert(
                "category".into(),
                json!(category(row.integer("category_id"))),
            );
            entry.insert("modified".into(), json!(time(row, "moddate")));
            if let Some(bytes) = row.blob("bookmark") {
                match bookmark(bytes) {
                    Ok(read) => {
                        entry.insert("path".into(), json!(read.path));
                        entry.insert("volume_name".into(), json!(read.volume_name));
                        entry.insert("volume_uuid".into(), json!(read.volume_uuid));
                    }
                    Err(why) => {
                        entry.insert("error".into(), json!(format!("bookmark: {why}")));
                    }
                }
            }
            entries.push(Value::Object(entry));
            Ok(())
        })?;
        if database.has_table("downloading_apps") {
            database.rows("downloading_apps", &mut |number, row| {
                let id = row.integer("item_id").unwrap_or(number);
                seen.push(id);
                let mut entry = blank(source, LAUNCHPAD_FIELDS);
                describe(&mut entry, id, "downloading_app");
                entry.insert("title".into(), json!(row.string("title")));
                entry.insert("bundle_identifier".into(), json!(row.string("bundleid")));
                entry.insert("store_id".into(), json!(row.string("storeid")));
                entry.insert(
                    "category".into(),
                    json!(category(row.integer("category_id"))),
                );
                entry.insert("install_path".into(), json!(row.string("install_path")));
                entries.push(Value::Object(entry));
                Ok(())
            })?;
        }
        let mut folders: Vec<(&i64, &(Option<String>, Option<i64>))> = groups
            .iter()
            .filter(|(id, _)| items.get(id).is_some_and(|item| item.kind == Some(FOLDER)))
            .collect();
        folders.sort_by_key(|(id, _)| **id);
        for (id, (title, category_id)) in folders {
            seen.push(*id);
            let mut entry = blank(source, LAUNCHPAD_FIELDS);
            describe(&mut entry, *id, "folder");
            entry.insert("title".into(), json!(title));
            entry.insert("category".into(), json!(category(*category_id)));
            entries.push(Value::Object(entry));
        }
        // The Dashboard's widgets, on a version that has them, and any
        // item of a kind not known, so that a newer Launchpad loses
        // nothing: the pages and the roots themselves are structure.
        let mut others: Vec<(&i64, &Item)> = items
            .iter()
            .filter(|(id, item)| {
                !seen.contains(id)
                    && !matches!(item.kind, Some(ROOT | PAGE | FOLDER | APP | DOWNLOADING))
            })
            .collect();
        others.sort_by_key(|(id, _)| **id);
        for (id, item) in others {
            let mut entry = blank(source, LAUNCHPAD_FIELDS);
            let record = if item.kind == Some(WIDGET) {
                "widget"
            } else {
                "item"
            };
            describe(&mut entry, *id, record);
            entries.push(Value::Object(entry));
        }
        Ok(())
    }
}

impl Parser for LaunchpadItems {
    fn artifact_id(&self) -> &'static str {
        "launchpad_items"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        LAUNCHPAD_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_database(sources, LAUNCHPAD_FIELDS, Self::read)
    }
}

const APP_LIST_FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "position",
    "app_name",
    "bundle_identifier",
    "app_path",
    "url",
    "identifier",
    "error",
];

/// The path a `file://` address names, with its escapes undone and no
/// slash at its end.
fn file_url_path(url: &str) -> Option<String> {
    let rest = url.strip_prefix("file://")?;
    let path = match rest.find('/') {
        Some(0) => rest,
        Some(at) => &rest[at..],
        None => return None,
    };
    let path = percent(path);
    Some(path.trim_end_matches('/').to_string())
}

pub struct SpotlightAppList;

impl SpotlightAppList {
    fn read(source: &SourceFile, bytes: &[u8]) -> Result<Vec<Value>, String> {
        let list = plist::read(bytes)?;
        let (Some(top), Some(objects)) = (list.get("$top"), list.get("$objects")) else {
            return Err("not a keyed archive".to_string());
        };
        let archive = Archive {
            objects: objects.list(),
        };
        let Some(root) = archive.field(top, "root") else {
            return Err("a keyed archive with nothing at its root".to_string());
        };
        let mut out = Vec::new();
        for (position, result) in archive.members(Some(root)).into_iter().enumerate() {
            let mut entry = begin(source, APP_LIST_FIELDS);
            entry.insert("position".into(), json!(position));
            entry.insert(
                "app_name".into(),
                json!(archive.text(result, "displayName")),
            );
            entry.insert(
                "bundle_identifier".into(),
                json!(archive.text(result, "bundleID")),
            );
            let identifier = archive
                .field(result, "identifier")
                .map(|value| match value {
                    Plist::Integer(number) => number.to_string(),
                    other => other.text().unwrap_or_default().to_string(),
                });
            entry.insert("identifier".into(), json!(identifier));
            let url = archive
                .field(result, "URL")
                .and_then(|url| archive.text(url, "NS.relative"))
                .map(str::to_string);
            entry.insert(
                "app_path".into(),
                json!(url.as_deref().and_then(file_url_path)),
            );
            entry.insert("url".into(), json!(url));
            out.push(Value::Object(entry));
        }
        Ok(out)
    }
}

impl Parser for SpotlightAppList {
    fn artifact_id(&self) -> &'static str {
        "spotlight_app_list"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        APP_LIST_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            match Self::read(source, &bytes_of(source)?) {
                Ok(read) => entries.extend(read),
                Err(why) => entries.push(failed(source, APP_LIST_FIELDS, why)),
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text};
    use crate::plist::mac_time;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;

    fn t(text: &str) -> V {
        V::Text(text.to_string())
    }

    #[test]
    fn launchpad_gives_each_app_its_page_folder_and_place() {
        // Root 1 with its holding page 4 at 0 and pages 2 and 3 after
        // it; app 10 on page 2; folder 20 on page 3 with its own page 21
        // holding app 30; app 40 being downloaded on page 3; a widget,
        // and an item of a kind not known.
        let items = vec![
            (
                1,
                vec![
                    V::Null,
                    t("ROOTPAGE"),
                    V::Null,
                    V::Integer(ROOT),
                    V::Integer(0),
                    V::Integer(0),
                ],
            ),
            (
                4,
                vec![
                    V::Null,
                    t("HOLDINGPAGE"),
                    V::Null,
                    V::Integer(PAGE),
                    V::Integer(1),
                    V::Integer(0),
                ],
            ),
            (
                2,
                vec![
                    V::Null,
                    t("page-a"),
                    V::Integer(0),
                    V::Integer(PAGE),
                    V::Integer(1),
                    V::Integer(1),
                ],
            ),
            (
                3,
                vec![
                    V::Null,
                    t("page-b"),
                    V::Integer(0),
                    V::Integer(PAGE),
                    V::Integer(1),
                    V::Integer(2),
                ],
            ),
            (
                10,
                vec![
                    V::Null,
                    t("u-10"),
                    V::Integer(0),
                    V::Integer(APP),
                    V::Integer(2),
                    V::Integer(4),
                ],
            ),
            (
                20,
                vec![
                    V::Null,
                    t("u-20"),
                    V::Integer(1),
                    V::Integer(FOLDER),
                    V::Integer(3),
                    V::Integer(0),
                ],
            ),
            (
                21,
                vec![
                    V::Null,
                    t("page-f"),
                    V::Integer(0),
                    V::Integer(PAGE),
                    V::Integer(20),
                    V::Integer(0),
                ],
            ),
            (
                30,
                vec![
                    V::Null,
                    t("u-30"),
                    V::Integer(0),
                    V::Integer(APP),
                    V::Integer(21),
                    V::Integer(2),
                ],
            ),
            (
                40,
                vec![
                    V::Null,
                    t("u-40"),
                    V::Integer(0),
                    V::Integer(DOWNLOADING),
                    V::Integer(3),
                    V::Integer(1),
                ],
            ),
            (
                50,
                vec![
                    V::Null,
                    t("u-50"),
                    V::Integer(0),
                    V::Integer(9),
                    V::Integer(3),
                    V::Integer(2),
                ],
            ),
            (
                60,
                vec![
                    V::Null,
                    t("u-60"),
                    V::Integer(0),
                    V::Integer(WIDGET),
                    V::Integer(3),
                    V::Integer(3),
                ],
            ),
        ];
        let raw = database(&[
            ("items", "CREATE TABLE items (rowid INTEGER PRIMARY KEY ASC, uuid VARCHAR, flags INTEGER, type INTEGER, parent_id INTEGER NOT NULL, ordering INTEGER)", items),
            (
                "apps",
                "CREATE TABLE apps (item_id INTEGER PRIMARY KEY, title VARCHAR, bundleid VARCHAR, storeid VARCHAR, category_id INTEGER, moddate REAL, bookmark BLOB)",
                vec![
                    (10, vec![V::Null, t("Chess"), t("org.example.chess"), V::Null, V::Integer(3), V::Real(742_906_167.0), V::Null]),
                    (30, vec![V::Null, t("Notes"), t("org.example.notes"), t("409203825"), V::Integer(1), V::Real(700_000_000.5), V::Blob(b"not a bookmark".to_vec())]),
                ],
            ),
            ("groups", "CREATE TABLE groups (item_id INTEGER PRIMARY KEY, category_id INTEGER, title VARCHAR)", vec![
                (20, vec![V::Null, V::Null, t("Other")]),
                (2, vec![V::Null, V::Null, V::Null]),
            ]),
            ("categories", "CREATE TABLE categories (rowid INTEGER PRIMARY KEY ASC, uti VARCHAR)", vec![
                (1, vec![V::Null, t("public.app-category.utilities")]),
                (3, vec![V::Null, t("public.app-category.board-games")]),
            ]),
            ("downloading_apps", "CREATE TABLE downloading_apps (item_id INTEGER PRIMARY KEY, title VARCHAR, bundleid VARCHAR, storeid VARCHAR, category_id INTEGER, install_path VARCHAR)", vec![
                (40, vec![V::Null, t("Keynote"), t("org.example.keynote"), t("361285480"), V::Null, t("/Applications/Keynote.app")]),
            ]),
        ]);
        let path = "/private/var/folders/ab/cdefgh/0/com.apple.dock.launchpad/db/db";
        let entries = LaunchpadItems
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        crate::assert_declared_fields("launchpad_items", LaunchpadItems.fields(), &entries);
        assert_eq!(
            entries
                .iter()
                .map(|e| e["record"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["app", "app", "downloading_app", "folder", "item", "widget"]
        );
        let chess = &entries[0];
        assert_eq!(
            (
                &chess["title"],
                &chess["bundle_identifier"],
                &chess["category"]
            ),
            (
                &json!("Chess"),
                &json!("org.example.chess"),
                &json!("public.app-category.board-games")
            )
        );
        assert_eq!(
            (
                &chess["page"],
                &chess["position"],
                &chess["folder"],
                &chess["parent_id"]
            ),
            (&json!(1), &json!(4), &Value::Null, &json!(2))
        );
        assert_eq!(chess["modified"], json!(mac_time(742_906_167.0)));
        assert_eq!(chess["temporary_folder"], "/var/folders/ab/cdefgh/0");
        assert_eq!(
            (&chess["uuid"], &chess["item_type"]),
            (&json!("u-10"), &json!(APP))
        );
        assert!(chess["username"].is_null());
        let notes = &entries[1];
        assert_eq!(
            (&notes["page"], &notes["folder"], &notes["store_id"]),
            (&json!(2), &json!("Other"), &json!("409203825"))
        );
        assert!(notes["error"].as_str().unwrap().starts_with("bookmark:"));
        assert!(notes["path"].is_null());
        let keynote = &entries[2];
        assert_eq!(
            (
                &keynote["title"],
                &keynote["install_path"],
                &keynote["page"]
            ),
            (
                &json!("Keynote"),
                &json!("/Applications/Keynote.app"),
                &json!(2)
            )
        );
        let other = &entries[3];
        assert_eq!(
            (&other["title"], &other["page"], &other["item_type"]),
            (&json!("Other"), &json!(2), &json!(FOLDER))
        );
        let unknown = &entries[4];
        assert_eq!(
            (&unknown["item_id"], &unknown["item_type"]),
            (&json!(50), &json!(9))
        );
        let widget = &entries[5];
        assert_eq!(
            (&widget["item_id"], &widget["page"]),
            (&json!(60), &json!(2))
        );
    }

    #[test]
    fn a_database_without_launchpad_tables_is_said() {
        let raw = database(&[("other", "CREATE TABLE other (x INTEGER)", vec![])]);
        let entries = LaunchpadItems
            .parse(&[SourceFile::from_bytes(
                "/var/folders/a/b/0/com.apple.dock.launchpad/db/db",
                raw,
            )])
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].as_str().unwrap().contains("no tables"));
        assert_eq!(temporary_folder("/Users/ada/x"), None);
    }

    /// A keyed archive of Spotlight's results, as the system writes one.
    fn app_list(apps: &[(&str, &str, &str, &str)]) -> Vec<u8> {
        let mut objects: Vec<Plist> = vec![text("$null")];
        let mut add = |value: Plist| -> Plist {
            objects.push(value);
            Plist::Uid(objects.len() as u64 - 1)
        };
        let mut members = Vec::new();
        for (name, bundle, url, identifier) in apps {
            let relative = add(text(url));
            let url_object = add(dict(&[
                ("NS.relative", relative),
                ("NS.base", Plist::Uid(0)),
                ("$class", Plist::Uid(0)),
            ]));
            let name = add(text(name));
            let bundle = add(text(bundle));
            let identifier = add(text(identifier));
            let result = add(dict(&[
                ("URL", url_object),
                ("displayName", name),
                ("bundleID", bundle),
                ("identifier", identifier),
                ("displayNameInitials", Plist::Uid(0)),
                ("$class", Plist::Uid(0)),
            ]));
            members.push(result);
        }
        let array = add(dict(&[("NS.objects", Plist::List(members))]));
        let archive = dict(&[
            ("$version", Plist::Integer(100_000)),
            ("$archiver", text("NSKeyedArchiver")),
            ("$top", dict(&[("root", array)])),
            ("$objects", Plist::List(objects)),
        ]);
        binary(&archive)
    }

    #[test]
    fn the_app_list_gives_each_application_with_its_path() {
        let raw = app_list(&[
            (
                "Stickies",
                "com.apple.Stickies",
                "file:///System/Applications/Stickies.app/",
                "1152921500312246",
            ),
            (
                "My Tool",
                "org.example.tool",
                "file:///Users/ada/Applications/My%20Tool.app/",
                "77",
            ),
        ]);
        let path = "/Users/ada/Library/Application Support/com.apple.spotlight/appList.dat";
        let entries = SpotlightAppList
            .parse(&[SourceFile::from_bytes(path, raw)])
            .unwrap();
        crate::assert_declared_fields("spotlight_app_list", SpotlightAppList.fields(), &entries);
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(
            (
                &first["position"],
                &first["app_name"],
                &first["bundle_identifier"]
            ),
            (&json!(0), &json!("Stickies"), &json!("com.apple.Stickies"))
        );
        assert_eq!(first["app_path"], "/System/Applications/Stickies.app");
        assert_eq!(first["url"], "file:///System/Applications/Stickies.app/");
        assert_eq!(first["identifier"], "1152921500312246");
        assert_eq!(first["username"], "ada");
        let second = &entries[1];
        assert_eq!(second["app_path"], "/Users/ada/Applications/My Tool.app");
        assert_eq!(second["position"], 1);

        let bad = SpotlightAppList
            .parse(&[SourceFile::from_bytes(path, b"not a list".to_vec())])
            .unwrap();
        assert_eq!(bad.len(), 1);
        assert!(bad[0]["error"].is_string());
        assert_eq!(
            file_url_path("file:///a/b%20c/"),
            Some("/a/b c".to_string())
        );
        assert_eq!(file_url_path("http://x/"), None);
    }
}
