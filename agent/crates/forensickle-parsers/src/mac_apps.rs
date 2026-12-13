//! Installed applications on macOS: what is there, and what put it there.
//!
//! Three kinds of property list say what software a Mac has:
//!
//!   an application's `Info.plist`, in its bundle, says what the
//!   application is: its name, identifier, version and the file it runs.
//!   The bundle being there is the application being installed.
//!
//!   a receipt in `/var/db/receipts` is left by the installer for each
//!   package it installs: which package, which version, when, and what
//!   ran the installer. A package may install no application at all, only
//!   files somewhere, and the receipt is then the only record of it.
//!
//!   `InstallHistory.plist` is the installer's own list of everything it
//!   and the App Store installed, in order, with the time of each. It
//!   keeps an entry when the software is later removed.
//!
//! One entry for each application, each receipt and each line of the
//! history. Entry fields:
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                       the property list. `username` is empty unless it
//!                       is in a user's own `Applications` folder
//!   record              `application`, `receipt` or `install`
//!   app_name            the application's name as shown, or the name the
//!                       history gives what was installed
//!   bundle_path         the application's bundle
//!   bundle_identifier   `CFBundleIdentifier`
//!   version             the version as shown; for a receipt, the
//!                       package's
//!   build               `CFBundleVersion`, the build
//!   executable          the name of the file the application runs
//!   executable_path     that file, in the bundle
//!   minimum_system_version, category, copyright
//!                       as the application states them
//!   package_identifiers the package a receipt is for, or the packages one
//!                       installation put in, a list
//!   package_file_name   the package file a receipt was made from
//!   install_date        when the package or the software was installed
//!   install_prefix_path where a receipt's package was installed to
//!   install_process_name
//!                       what ran the installation: `installer`, `appstored`,
//!                       `softwareupdated`, an application's own updater
//!   content_type        what kind of thing an installation brought, where
//!                       the history says: `config-data` for the
//!                       system's own lists and rules
//!   error               why the file could not be read
//! and `on_disk_*` for the file at `executable_path` now.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::{file_fields, FILE_FIELDS};
use crate::plist::{self, Plist};
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

pub struct InstalledApps;

const OWN: [&str; 17] = [
    "record",
    "app_name",
    "bundle_path",
    "bundle_identifier",
    "version",
    "build",
    "executable",
    "executable_path",
    "minimum_system_version",
    "category",
    "copyright",
    "package_identifiers",
    "package_file_name",
    "install_date",
    "install_prefix_path",
    "install_process_name",
    "content_type",
];

const FIELDS: [&str; 37] = {
    let mut fields = [""; 37];
    let groups: [&[&str]; 4] = [&FILE_FIELDS, &OWN, &["error"], &crate::ON_DISK_FIELDS];
    let (mut at, mut group) = (0, 0);
    while group < groups.len() {
        let mut index = 0;
        while index < groups[group].len() {
            fields[at] = groups[group][index];
            at += 1;
            index += 1;
        }
        group += 1;
    }
    fields
};

fn blank(source: &SourceFile, record: Option<&str>) -> Map<String, Value> {
    let mut entry = file_fields(source);
    for field in OWN {
        entry.insert(field.into(), Value::Null);
    }
    entry.insert("record".into(), json!(record));
    entry.insert("error".into(), Value::Null);
    blank_on_disk(&mut entry);
    entry
}

fn application(source: &SourceFile, bundle: &str, info: &Plist) -> Map<String, Value> {
    let text = |key: &str| info.get(key).and_then(Plist::text);
    let folder = bundle.rsplit('/').next().unwrap_or_default();
    let shown = text("CFBundleDisplayName")
        .or_else(|| text("CFBundleName"))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| folder.strip_suffix(".app").unwrap_or(folder));
    let executable = text("CFBundleExecutable").filter(|name| !name.is_empty());
    let mut entry = blank(source, Some("application"));
    entry.insert("app_name".into(), json!(shown));
    entry.insert("bundle_path".into(), json!(bundle));
    entry.insert(
        "bundle_identifier".into(),
        json!(text("CFBundleIdentifier")),
    );
    entry.insert("version".into(), json!(text("CFBundleShortVersionString")));
    entry.insert("build".into(), json!(text("CFBundleVersion")));
    entry.insert("executable".into(), json!(executable));
    entry.insert(
        "executable_path".into(),
        json!(executable.map(|name| format!("{bundle}/Contents/MacOS/{name}"))),
    );
    entry.insert(
        "minimum_system_version".into(),
        json!(text("LSMinimumSystemVersion")),
    );
    entry.insert("category".into(), json!(text("LSApplicationCategoryType")));
    entry.insert("copyright".into(), json!(text("NSHumanReadableCopyright")));
    entry
}

fn receipt(source: &SourceFile, receipt: &Plist) -> Map<String, Value> {
    let text = |key: &str| receipt.get(key).and_then(Plist::text);
    let mut entry = blank(source, Some("receipt"));
    entry.insert(
        "package_identifiers".into(),
        json!(text("PackageIdentifier").map(|package| vec![package])),
    );
    entry.insert("version".into(), json!(text("PackageVersion")));
    entry.insert("package_file_name".into(), json!(text("PackageFileName")));
    entry.insert(
        "install_date".into(),
        json!(receipt.get("InstallDate").and_then(Plist::time)),
    );
    entry.insert(
        "install_prefix_path".into(),
        json!(text("InstallPrefixPath")),
    );
    entry.insert(
        "install_process_name".into(),
        json!(text("InstallProcessName")),
    );
    entry
}

fn install(source: &SourceFile, line: &Plist) -> Map<String, Value> {
    let text = |key: &str| line.get(key).and_then(Plist::text);
    let mut entry = blank(source, Some("install"));
    entry.insert("app_name".into(), json!(text("displayName")));
    entry.insert("version".into(), json!(text("displayVersion")));
    entry.insert(
        "package_identifiers".into(),
        json!(line.get("packageIdentifiers").map(Plist::texts)),
    );
    entry.insert(
        "install_date".into(),
        json!(line.get("date").and_then(Plist::time)),
    );
    entry.insert("install_process_name".into(), json!(text("processName")));
    entry.insert("content_type".into(), json!(text("contentType")));
    entry
}

impl Parser for InstalledApps {
    fn artifact_id(&self) -> &'static str {
        "installed_apps"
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
            let path = source.original_path.as_str();
            let bytes = source.whole().map_err(|error| ParseError::Io {
                path: path.to_string(),
                source: error,
            })?;
            let bundle = path.strip_suffix("/Contents/Info.plist");
            let history = path.ends_with("/InstallHistory.plist");
            let failed = |reason: String| {
                let record = match (bundle, history) {
                    (Some(_), _) => "application",
                    (None, true) => "install",
                    (None, false) => "receipt",
                };
                let mut entry = blank(source, Some(record));
                entry.insert("bundle_path".into(), json!(bundle));
                entry.insert("error".into(), json!(reason));
                Value::Object(entry)
            };
            match (plist::read(&bytes), bundle) {
                (Err(reason), _) => entries.push(failed(reason)),
                (Ok(info @ Plist::Dict(_)), Some(bundle)) => {
                    entries.push(Value::Object(application(source, bundle, &info)));
                }
                (Ok(list @ Plist::List(_)), None) if history => entries.extend(
                    list.list()
                        .iter()
                        .map(|line| Value::Object(install(source, line))),
                ),
                (Ok(found @ Plist::Dict(_)), None) if !history => {
                    entries.push(Value::Object(receipt(source, &found)));
                }
                (Ok(_), _) => entries.push(failed(
                    "the property list is not of the kind expected".into(),
                )),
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
    use crate::plist::build::{binary, dict, text, texts};

    const MARCH_MS: i64 = 1_709_251_200_000;

    #[test]
    fn applications_receipts_and_the_history_are_each_read_as_what_they_are() {
        let info = binary(&dict(&[
            ("CFBundleName", text("Notes Plus")),
            ("CFBundleIdentifier", text("com.example.notesplus")),
            ("CFBundleShortVersionString", text("4.2")),
            ("CFBundleVersion", text("4201")),
            ("CFBundleExecutable", text("NotesPlus")),
            ("LSMinimumSystemVersion", text("12.0")),
            (
                "LSApplicationCategoryType",
                text("public.app-category.productivity"),
            ),
        ]));
        let bare = binary(&dict(&[("CFBundleIdentifier", text("com.example.bare"))]));
        let found = binary(&dict(&[
            ("PackageIdentifier", text("com.example.pkg.tools")),
            ("PackageVersion", text("1.0.3")),
            ("PackageFileName", text("tools.pkg")),
            ("InstallDate", Plist::Date(Some(MARCH_MS))),
            ("InstallPrefixPath", text("usr/local")),
            ("InstallProcessName", text("installer")),
        ]));
        let history = binary(&Plist::List(vec![
            dict(&[
                ("date", Plist::Date(Some(MARCH_MS))),
                ("displayName", text("Example Tools")),
                ("displayVersion", text("1.0.3")),
                (
                    "packageIdentifiers",
                    texts(&["com.example.pkg.tools", "com.example.pkg.docs"]),
                ),
                ("processName", text("installer")),
                ("contentType", text("config-data")),
            ]),
            dict(&[("displayName", text("Notes Plus"))]),
        ]));
        let entries = InstalledApps
            .parse(&[
                SourceFile::from_bytes("/Applications/Notes Plus.app/Contents/Info.plist", info),
                SourceFile::from_bytes(
                    "/Users/ada/Applications/Bare.app/Contents/Info.plist",
                    bare,
                ),
                SourceFile::from_bytes(
                    "/var/db/receipts/com.example.pkg.tools.plist",
                    found.clone(),
                ),
                SourceFile::from_bytes("/Library/Receipts/InstallHistory.plist", history),
                SourceFile::from_bytes(
                    "/Applications/Broken.app/Contents/Info.plist",
                    b"nothing".to_vec(),
                ),
                SourceFile::from_bytes("/Library/Receipts/InstallHistory.plist", found),
            ])
            .unwrap();
        crate::assert_declared_fields("installed_apps", InstalledApps.fields(), &entries);
        assert_eq!(entries.len(), 7);

        let notes = &entries[0];
        assert_eq!(notes["record"], "application");
        assert_eq!(notes["app_name"], "Notes Plus");
        assert_eq!(notes["bundle_path"], "/Applications/Notes Plus.app");
        assert_eq!(notes["bundle_identifier"], "com.example.notesplus");
        assert_eq!(notes["version"], "4.2");
        assert_eq!(notes["build"], "4201");
        assert_eq!(
            notes["executable_path"],
            "/Applications/Notes Plus.app/Contents/MacOS/NotesPlus"
        );
        assert_eq!(notes["username"], Value::Null);

        // With no name of its own, the folder's; with no executable, no path.
        assert_eq!(entries[1]["app_name"], "Bare");
        assert_eq!(entries[1]["username"], "ada");
        assert_eq!(entries[1]["executable_path"], Value::Null);

        let tools = &entries[2];
        assert_eq!(tools["record"], "receipt");
        assert_eq!(
            tools["package_identifiers"],
            json!(["com.example.pkg.tools"])
        );
        assert_eq!(tools["version"], "1.0.3");
        assert_eq!(tools["install_date"], MARCH_MS);
        assert_eq!(tools["install_prefix_path"], "usr/local");
        assert_eq!(tools["install_process_name"], "installer");
        assert_eq!(tools["content_type"], Value::Null);

        assert_eq!(entries[3]["record"], "install");
        assert_eq!(entries[3]["app_name"], "Example Tools");
        assert_eq!(
            entries[3]["package_identifiers"],
            json!(["com.example.pkg.tools", "com.example.pkg.docs"])
        );
        assert_eq!(entries[3]["install_date"], MARCH_MS);
        assert_eq!(entries[3]["content_type"], "config-data");
        assert_eq!(entries[4]["content_type"], Value::Null);
        assert_eq!(entries[4]["app_name"], "Notes Plus");
        assert_eq!(entries[4]["install_date"], Value::Null);

        assert_eq!(entries[5]["record"], "application");
        assert_eq!(entries[5]["bundle_path"], "/Applications/Broken.app");
        assert!(entries[5]["error"].is_string());
        assert_eq!(entries[6]["record"], "install");
        assert!(entries[6]["error"].is_string());
    }
}
