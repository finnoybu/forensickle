//! What programs record about themselves and their use in the registry,
//! from the SOFTWARE hive, users' hives and three hives of their own.
//!
//! # `installer_products`
//!
//! Windows Installer's own record of each package it installed. It is kept
//! apart from the Uninstall keys (`installed_software`) and can outlast
//! them. One entry for each product key in three places (`place`):
//!
//!   user_data   SOFTWARE `Microsoft\Windows\CurrentVersion\Installer\
//!               UserData\<SID>\Products`: what was installed, for which
//!               account (`installed_for_sid`; S-1-5-18 is the machine)
//!   classes     SOFTWARE `Classes\Installer\Products`: the packages
//!               advertised to every user, with where each came from
//!   user        a user's `Software\Microsoft\Installer\Products`: the
//!               same, for a package installed for that user alone
//!
//!   product_key          the key's name: the product code with its digits
//!                        rearranged, as Windows Installer stores it
//!   product_code         the product code in its usual form
//!   key_last_write       for user_data, when the product's
//!                        InstallProperties key was last written
//!   display_name, display_version, publisher, install_date, installed_on,
//!   install_location, install_source, comments
//!                        as `installed_software` gives them (user_data)
//!   local_package        the copy of the package Windows kept (user_data)
//!   product_name, package_name, last_used_source
//!                        the product's name, its package file and where
//!                        it was last installed from (classes, user)
//!   language             the language identifier
//!
//! # `packaged_apps`
//!
//! The packaged (Store) apps registered for each user, from
//! `Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\
//! Repository` in the user's `UsrClass.dat`. One entry for each package
//! under `Families`, and for each under `Packages` no family lists.
//!
//!   family               the package family
//!   package              the package's full name, with its version
//!   install_time         when it was installed for this user
//!   display_name         as stored; often a reference to a resource
//!   package_root_folder  the folder the package is installed in
//!   package_id, package_sid
//!
//! # `adobe_recent_files`
//!
//! The files Adobe Acrobat and Reader list as recently opened, from each
//! user's `Software\Adobe\<product>\<version>\AVGeneral\cRecentFiles`.
//!
//!   product, version     the keys the list is under
//!   position             the entry's number in the list; 1 is the newest
//!   full_path            the file, as Acrobat writes paths (/C/Users/...)
//!   last_opened          when it was last opened, UTC epoch ms
//!   last_opened_text     that time as stored, with its time zone
//!   file_name, file_size, file_source, page_count
//!
//! Versions before Acrobat DC keep the text as bytes and no time.
//!
//! # `adobe_trusted_sites`
//!
//! The sites each user told Acrobat or Reader to always allow or always
//! block when a PDF asks to open them, from `TrustManager\
//! cDefaultLaunchURLPerms`.
//!
//!   website              the site
//!   choice               the number stored for it
//!   choice_meaning       allow (2) or block (3)
//!
//! # `ares`
//!
//! What the Ares file sharing program keeps in a user's `Software\Ares`:
//! one entry for each of the settings RECmd's plugin reads, and one for
//! each kind of search with the terms searched for.
//!
//!   property             what the entry is
//!   value                its value as text
//!   time                 for the last connection, the time, UTC epoch ms
//!   terms                for a search history, each term
//!   value_name           the registry value read
//!
//! # `amcache_mare`
//!
//! The Amcache hive's `Root\Mare`: one entry for each key under it.
//!
//!   restore              the key's `restore` value as stored
//!   path                 what follows the last `|` in it: a file's path
//!   prefix               what comes before
//!   other                every other value of the key, by name
//!
//! # `app_settings`
//!
//! The settings packaged apps keep, from each
//! `Packages\<package>\Settings\settings.dat`: a hive whose values carry
//! types of their own and, at the end of each, when the value was written.
//! One entry for each value of every key.
//!
//!   user, package        from the hive's path
//!   key_path, value_name
//!   value_type           the type: Int32, String, ArrayByte and so on; for
//!                        a value of an ordinary registry type, that type
//!   value_type_number    the type as stored
//!   value                the value: a number, true or false, text, or a
//!                        list of them. A point or a size is a list of two
//!                        numbers and a rectangle of four. A time span is
//!                        in units of 100 nanoseconds. A date and time is
//!                        the number stored, which has been seen to count
//!                        from 1601 and from the year 1
//!                        A composite value, which holds other values
//!                        under names of their own, is those values by
//!                        name
//!   value_hex            for a composite value, and for a value that is
//!                        not the size its type calls for, its bytes
//!   written              when the value was written, UTC epoch ms
//!   deleted              true for a value taken off its key whose record is
//!                        still in the hive, and for a value of a key that
//!                        was deleted. What it pointed to is free
//!                        space and may have been written over, so its
//!                        value can be wrong: a lead to corroborate
//!   error                for a hive that could not be read, why
//!
//! # `syscache`
//!
//! Windows 7's `Syscache.hve`: each file the application compatibility
//! service hashed, by its file record. One entry for each key of
//! `DefaultObjectStore\ObjectTable`.
//!
//!   mft_entry, mft_sequence
//!                        the file's record in the file table
//!   file_id              the two as the one number stored
//!   usn, usn_journal_id  the change journal entry the hash was taken at
//!   sha1                 the file's SHA-1
//!   program_id           the program it was taken to belong to
//!   object_id, object_lru

use std::collections::HashSet;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::{hive_state, load_hives, load_hives_of};
use crate::explorer::user_hives;
use crate::hive::{self, filetime_ms, Key, REG_SZ};
use crate::mft::guid;
use crate::network_config::windows_1252;
use crate::registry_settings::{machine_hives, under};
use crate::run_keys::{shown, type_name, HiveKind};
use crate::services::utf16;
use crate::{ParseError, Parser, SourceFile};

pub struct InstallerProducts;
pub struct PackagedApps;
pub struct AdobeRecentFiles;
pub struct AdobeTrustedSites;
pub struct Ares;
pub struct AmcacheMare;
pub struct AppSettings;
pub struct Syscache;

const REG_BINARY: u32 = 3;

fn find<'a>(values: &'a [hive::Value], name: &str) -> Option<&'a hive::Value> {
    values.iter().find(|v| v.name.eq_ignore_ascii_case(name))
}

/// Bytes as text: UTF-8 where they are, Windows-1252 otherwise.
fn bytes_text(data: &[u8]) -> String {
    let data: &[u8] = {
        let end = data.iter().rposition(|&b| b != 0).map_or(0, |at| at + 1);
        &data[..end]
    };
    match std::str::from_utf8(data) {
        Ok(text) => text.to_string(),
        Err(_) => data.iter().map(|&b| windows_1252(b)).collect(),
    }
}

/// A value's text, whether it is kept as a string or as bytes.
fn text_of(value: &hive::Value) -> Option<String> {
    match value.kind {
        REG_BINARY => Some(bytes_text(&value.data)),
        _ => value.string(),
    }
}

/// The first four bytes of a value as a number, whatever its type.
fn first_u32(value: &hive::Value) -> Option<u32> {
    Some(u32::from_le_bytes(value.data.get(..4)?.try_into().ok()?))
}

/// Days from 1970-01-01 to a date in the Gregorian calendar.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let shifted = (month + 9) % 12;
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

// ---------------------------------------------------------------------
// installer_products

const PRODUCT_FIELDS: [&str; 24] = [
    "source",
    "hive_state",
    "hive",
    "user",
    "user_sid",
    "place",
    "installed_for_sid",
    "product_key",
    "product_code",
    "key_path",
    "key_last_write",
    "display_name",
    "display_version",
    "publisher",
    "install_date",
    "installed_on",
    "language",
    "install_location",
    "install_source",
    "local_package",
    "comments",
    "product_name",
    "package_name",
    "last_used_source",
];

/// A product code from the form Windows Installer keys it by: the first
/// three groups written backwards, and each pair of the rest swapped.
fn product_code(packed: &str) -> Option<String> {
    if packed.len() != 32 || !packed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let reversed = |part: &str| part.chars().rev().collect::<String>();
    let swapped = |part: &str| {
        part.as_bytes()
            .chunks(2)
            .map(|pair| format!("{}{}", pair[1] as char, pair[0] as char))
            .collect::<String>()
    };
    Some(
        format!(
            "{{{}-{}-{}-{}-{}}}",
            reversed(&packed[..8]),
            reversed(&packed[8..12]),
            reversed(&packed[12..16]),
            swapped(&packed[16..20]),
            swapped(&packed[20..])
        )
        .to_ascii_uppercase(),
    )
}

/// YYYYMMDD as YYYY-MM-DD.
fn dashed_date(stored: &str) -> Option<String> {
    let digits = stored.trim();
    if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (month, day): (u32, u32) = (digits[4..6].parse().ok()?, digits[6..].parse().ok()?);
    ((1..=12).contains(&month) && (1..=31).contains(&day))
        .then(|| format!("{}-{}-{}", &digits[..4], &digits[4..6], &digits[6..]))
}

/// The fields of an advertised product: its name and where it came from.
fn advertised(
    entry: &mut Map<String, Value>,
    product: &Key<'_>,
    path: &str,
) -> Result<(), hive::HiveError> {
    let name = product.name();
    let values = product.values()?;
    entry.insert("product_code".into(), json!(product_code(&name)));
    entry.insert("key_path".into(), json!(format!(r"{path}\{name}")));
    entry.insert("product_key".into(), json!(name));
    entry.insert("key_last_write".into(), json!(product.last_write()));
    entry.insert(
        "product_name".into(),
        json!(find(&values, "ProductName").and_then(|v| v.string())),
    );
    entry.insert(
        "language".into(),
        json!(find(&values, "Language").and_then(|v| v.number())),
    );
    if let Some(sources) = product.subkey("SourceList")? {
        let values = sources.values()?;
        entry.insert(
            "package_name".into(),
            json!(find(&values, "PackageName").and_then(|v| v.string())),
        );
        entry.insert(
            "last_used_source".into(),
            json!(find(&values, "LastUsedSource").and_then(|v| v.string())),
        );
    }
    Ok(())
}

impl Parser for InstallerProducts {
    fn artifact_id(&self) -> &'static str {
        "installer_products"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &PRODUCT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for m in machine_hives(sources)? {
            if m.kind != HiveKind::Software {
                continue;
            }
            let bad = |e| m.malformed(e);
            let path = r"Microsoft\Windows\CurrentVersion\Installer\UserData";
            if let Some(accounts) = m.hive.open(path).map_err(bad)? {
                for account in accounts.subkeys().map_err(bad)? {
                    let Some(products) = account.subkey("Products").map_err(bad)? else {
                        continue;
                    };
                    for product in products.subkeys().map_err(bad)? {
                        let name = product.name();
                        let mut entry = m.entry(&PRODUCT_FIELDS);
                        entry.insert("place".into(), json!("user_data"));
                        entry.insert("installed_for_sid".into(), json!(account.name()));
                        entry.insert("product_code".into(), json!(product_code(&name)));
                        entry.insert(
                            "key_path".into(),
                            json!(format!(r"{path}\{}\Products\{name}", account.name())),
                        );
                        entry.insert("product_key".into(), json!(name));
                        entry.insert("key_last_write".into(), json!(product.last_write()));
                        if let Some(properties) =
                            product.subkey("InstallProperties").map_err(bad)?
                        {
                            let values = properties.values().map_err(bad)?;
                            let text = |name: &str| find(&values, name).and_then(|v| v.string());
                            let date = text("InstallDate");
                            entry.insert("key_last_write".into(), json!(properties.last_write()));
                            entry.insert("display_name".into(), json!(text("DisplayName")));
                            entry.insert("display_version".into(), json!(text("DisplayVersion")));
                            entry.insert("publisher".into(), json!(text("Publisher")));
                            entry.insert(
                                "installed_on".into(),
                                json!(date.as_deref().and_then(dashed_date)),
                            );
                            entry.insert("install_date".into(), json!(date));
                            entry.insert(
                                "language".into(),
                                json!(find(&values, "Language").and_then(|v| v.number())),
                            );
                            entry.insert("install_location".into(), json!(text("InstallLocation")));
                            entry.insert("install_source".into(), json!(text("InstallSource")));
                            entry.insert("local_package".into(), json!(text("LocalPackage")));
                            entry.insert("comments".into(), json!(text("Comments")));
                        }
                        entries.push(Value::Object(entry));
                    }
                }
            }
            let path = r"Classes\Installer\Products";
            if let Some(products) = m.hive.open(path).map_err(bad)? {
                for product in products.subkeys().map_err(bad)? {
                    let mut entry = m.entry(&PRODUCT_FIELDS);
                    entry.insert("place".into(), json!("classes"));
                    advertised(&mut entry, &product, path).map_err(bad)?;
                    entries.push(Value::Object(entry));
                }
            }
        }
        for u in user_hives(sources)? {
            let bad = |e| u.malformed(e);
            let path = r"Software\Microsoft\Installer\Products";
            let Some(products) = u.hive.open(path).map_err(bad)? else {
                continue;
            };
            for product in products.subkeys().map_err(bad)? {
                let mut entry = u.entry(&PRODUCT_FIELDS);
                entry.insert("hive".into(), json!("NTUSER"));
                entry.insert("place".into(), json!("user"));
                advertised(&mut entry, &product, path).map_err(bad)?;
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

// ---------------------------------------------------------------------
// packaged_apps

const PACKAGE_FIELDS: [&str; 13] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "family",
    "package",
    "install_time",
    "display_name",
    "package_root_folder",
    "package_id",
    "package_sid",
    "key_path",
    "key_last_write",
];

impl Parser for PackagedApps {
    fn artifact_id(&self) -> &'static str {
        "packaged_apps"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &PACKAGE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        const TAIL: &str =
            r"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository";
        let mut entries = Vec::new();
        for u in user_hives(sources)? {
            let bad = |e| u.malformed(e);
            // In a user's second hive, and as that hive is seen from the
            // first where one holds a copy.
            for path in [TAIL.to_string(), format!(r"Software\Classes\{TAIL}")] {
                let Some(repository) = u.hive.open(&path).map_err(bad)? else {
                    continue;
                };
                let packages = repository.subkey("Packages").map_err(bad)?;
                let describe =
                    |entry: &mut Map<String, Value>, name: &str| -> Result<(), hive::HiveError> {
                        let Some(packages) = &packages else {
                            return Ok(());
                        };
                        let Some(package) = packages.subkey(name)? else {
                            return Ok(());
                        };
                        let values = package.values()?;
                        for (field, value) in [
                            ("display_name", "DisplayName"),
                            ("package_root_folder", "PackageRootFolder"),
                            ("package_id", "PackageID"),
                            ("package_sid", "PackageSid"),
                        ] {
                            entry.insert(
                                field.into(),
                                json!(find(&values, value).and_then(|v| v.string())),
                            );
                        }
                        Ok(())
                    };
                let mut listed = HashSet::new();
                if let Some(families) = repository.subkey("Families").map_err(bad)? {
                    for family in families.subkeys().map_err(bad)? {
                        for package in family.subkeys().map_err(bad)? {
                            let name = package.name();
                            let values = package.values().map_err(bad)?;
                            let mut entry = u.entry(&PACKAGE_FIELDS);
                            entry.insert("family".into(), json!(family.name()));
                            entry.insert(
                                "install_time".into(),
                                json!(find(&values, "InstallTime")
                                    .and_then(|v| v.number())
                                    .filter(|&t| t != 0)
                                    .map(filetime_ms)),
                            );
                            entry.insert(
                                "key_path".into(),
                                json!(format!(r"{path}\Families\{}\{name}", family.name())),
                            );
                            entry.insert("key_last_write".into(), json!(package.last_write()));
                            describe(&mut entry, &name).map_err(bad)?;
                            listed.insert(name.to_lowercase());
                            entry.insert("package".into(), json!(name));
                            entries.push(Value::Object(entry));
                        }
                    }
                }
                let Some(all) = &packages else {
                    continue;
                };
                for package in all.subkeys().map_err(bad)? {
                    let name = package.name();
                    if listed.contains(&name.to_lowercase()) {
                        continue;
                    }
                    let mut entry = u.entry(&PACKAGE_FIELDS);
                    entry.insert("key_path".into(), json!(format!(r"{path}\Packages\{name}")));
                    entry.insert("key_last_write".into(), json!(package.last_write()));
                    describe(&mut entry, &name).map_err(bad)?;
                    entry.insert("package".into(), json!(name));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

// ---------------------------------------------------------------------
// adobe_recent_files, adobe_trusted_sites

const ADOBE_FILE_FIELDS: [&str; 16] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "product",
    "version",
    "position",
    "full_path",
    "last_opened",
    "last_opened_text",
    "file_name",
    "file_size",
    "file_source",
    "page_count",
    "key_path",
    "key_last_write",
];

const ADOBE_SITE_FIELDS: [&str; 11] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "product",
    "version",
    "website",
    "choice",
    "choice_meaning",
    "key_path",
    "key_last_write",
];

/// A time as PDF writes it, `D:YYYYMMDDHHMMSS` and then `Z` or an offset
/// from UTC such as `-05'00'`, as UTC epoch ms.
fn pdf_time(stored: &str) -> Option<i64> {
    let rest = stored.trim().strip_prefix("D:")?;
    if rest.len() < 14 || !rest.is_char_boundary(14) {
        return None;
    }
    let (digits, zone) = rest.split_at(14);
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let part = |from: usize, to: usize| digits[from..to].parse::<i64>().ok();
    let (year, month, day) = (part(0, 4)?, part(4, 6)?, part(6, 8)?);
    let (hour, minute, second) = (part(8, 10)?, part(10, 12)?, part(12, 14)?);
    if !(1601..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let offset_minutes = match zone.chars().next() {
        None | Some('Z') => 0,
        Some(sign @ ('+' | '-')) => {
            let numbers: Vec<i64> = zone[1..]
                .split('\'')
                .filter(|part| !part.is_empty())
                .map(|part| part.parse::<i64>().ok())
                .collect::<Option<_>>()?;
            let (hours, minutes) = match numbers.as_slice() {
                [hours] => (*hours, 0),
                [hours, minutes] => (*hours, *minutes),
                _ => return None,
            };
            if hours > 23 || minutes > 59 {
                return None;
            }
            (hours * 60 + minutes) * if sign == '-' { -1 } else { 1 }
        }
        _ => return None,
    };
    let seconds =
        days(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second - offset_minutes * 60;
    Some(seconds * 1000)
}

/// Each version of each Adobe product in a user's hive that has the key at
/// `tail` under it: (product, version, the key, its path).
fn adobe_keys<'h>(
    hive: &'h hive::Hive,
    tail: &str,
) -> Result<Vec<(String, String, Key<'h>, String)>, hive::HiveError> {
    let mut found = Vec::new();
    let Some(adobe) = hive.open(r"Software\Adobe")? else {
        return Ok(found);
    };
    for product in adobe.subkeys()? {
        for version in product.subkeys()? {
            if let Some(key) = under(&version, tail)? {
                let path = format!(
                    r"Software\Adobe\{}\{}\{tail}",
                    product.name(),
                    version.name()
                );
                found.push((product.name(), version.name(), key, path));
            }
        }
    }
    Ok(found)
}

impl Parser for AdobeRecentFiles {
    fn artifact_id(&self) -> &'static str {
        "adobe_recent_files"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ADOBE_FILE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for u in user_hives(sources)? {
            let bad = |e| u.malformed(e);
            for (product, version, list, path) in
                adobe_keys(&u.hive, r"AVGeneral\cRecentFiles").map_err(bad)?
            {
                for file in list.subkeys().map_err(bad)? {
                    let name = file.name();
                    let values = file.values().map_err(bad)?;
                    let text = |name: &str| find(&values, name).and_then(text_of);
                    let opened = text("sDate");
                    let mut entry = u.entry(&ADOBE_FILE_FIELDS);
                    entry.insert("product".into(), json!(product));
                    entry.insert("version".into(), json!(version));
                    entry.insert(
                        "position".into(),
                        json!(name
                            .strip_prefix(['c', 'C'])
                            .and_then(|n| n.parse::<u32>().ok())),
                    );
                    entry.insert("full_path".into(), json!(text("tDIText")));
                    entry.insert(
                        "last_opened".into(),
                        json!(opened.as_deref().and_then(pdf_time)),
                    );
                    entry.insert("last_opened_text".into(), json!(opened));
                    entry.insert("file_name".into(), json!(text("tFileName")));
                    entry.insert(
                        "file_size".into(),
                        json!(find(&values, "uFileSize").and_then(first_u32)),
                    );
                    entry.insert("file_source".into(), json!(text("tFileSource")));
                    entry.insert(
                        "page_count".into(),
                        json!(find(&values, "uPageCount").and_then(first_u32)),
                    );
                    entry.insert("key_path".into(), json!(format!(r"{path}\{name}")));
                    entry.insert("key_last_write".into(), json!(file.last_write()));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

impl Parser for AdobeTrustedSites {
    fn artifact_id(&self) -> &'static str {
        "adobe_trusted_sites"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ADOBE_SITE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for u in user_hives(sources)? {
            let bad = |e| u.malformed(e);
            for (product, version, key, path) in
                adobe_keys(&u.hive, r"TrustManager\cDefaultLaunchURLPerms").map_err(bad)?
            {
                let values = key.values().map_err(bad)?;
                let Some(sites) = find(&values, "tHostPerms").and_then(text_of) else {
                    continue;
                };
                for site in sites.split('|').filter(|site| !site.is_empty()) {
                    // The list begins with its own version.
                    let Some((website, choice)) = site.rsplit_once(':') else {
                        continue;
                    };
                    if website == "version" {
                        continue;
                    }
                    let mut entry = u.entry(&ADOBE_SITE_FIELDS);
                    entry.insert("product".into(), json!(product));
                    entry.insert("version".into(), json!(version));
                    entry.insert("website".into(), json!(website));
                    entry.insert("choice".into(), json!(choice));
                    entry.insert(
                        "choice_meaning".into(),
                        json!(match choice {
                            "2" => Some("allow"),
                            "3" => Some("block"),
                            _ => None,
                        }),
                    );
                    entry.insert("key_path".into(), json!(path));
                    entry.insert("key_last_write".into(), json!(key.last_write()));
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

// ---------------------------------------------------------------------
// ares

const ARES_FIELDS: [&str; 11] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "property",
    "value",
    "time",
    "terms",
    "value_name",
    "key_path",
    "key_last_write",
];

/// Text Ares stores as the hex digits of its bytes.
fn hex_text(stored: &str) -> Option<String> {
    let digits = stored.trim();
    if !digits.len().is_multiple_of(2) || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Vec<u8> = (0..digits.len())
        .step_by(2)
        .filter_map(|at| u8::from_str_radix(&digits[at..at + 2], 16).ok())
        .collect();
    Some(bytes_text(&bytes))
}

impl Parser for Ares {
    fn artifact_id(&self) -> &'static str {
        "ares"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ARES_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for u in user_hives(sources)? {
            let bad = |e| u.malformed(e);
            let path = r"Software\Ares";
            let Some(ares) = u.hive.open(path).map_err(bad)? else {
                continue;
            };
            let values = ares.values().map_err(bad)?;
            let written = ares.last_write();
            let mut add = |property: &str, name: &str, value: Option<String>, time: Option<i64>| {
                let mut entry = u.entry(&ARES_FIELDS);
                entry.insert("property".into(), json!(property));
                entry.insert("value".into(), json!(value));
                entry.insert("time".into(), json!(time));
                entry.insert("value_name".into(), json!(name));
                entry.insert("key_path".into(), json!(path));
                entry.insert("key_last_write".into(), json!(written));
                entries.push(Value::Object(entry));
            };
            // As stored: text, or a number as text.
            let plain = |value: &hive::Value| {
                value
                    .string()
                    .or_else(|| value.number().map(|n| n.to_string()))
            };
            // Text kept as hex digits; what is not that is given as stored.
            let from_hex =
                |value: &hive::Value| plain(value).map(|text| hex_text(&text).unwrap_or(text));
            for (property, name) in [
                ("Ares Network DHTID", "Network.DHTID"),
                ("Download folder", "Download.Folder"),
                ("Custom message", "Personal.CustomMessage"),
                ("User nickname", "Personal.Nickname"),
                ("Away message", "PrivateMessage.AwayMessage"),
                ("Last connection time", "Stats.LstConnect"),
                ("Port number", "Transfer.ServerPort"),
                ("Personal GUID", "Personal.GUID"),
            ] {
                let Some(value) = find(&values, name) else {
                    continue;
                };
                match name {
                    "Network.DHTID" => {
                        let hex: String = if value.kind == REG_SZ {
                            value.string().unwrap_or_default().replace('-', "")
                        } else {
                            value.data.iter().map(|b| format!("{b:02X}")).collect()
                        };
                        add(property, name, Some(hex), None);
                    }
                    "Download.Folder" | "Personal.Nickname" | "PrivateMessage.AwayMessage" => {
                        add(property, name, from_hex(value), None)
                    }
                    "Stats.LstConnect" => {
                        let stored = plain(value);
                        let time = stored
                            .as_deref()
                            .and_then(|text| text.trim().parse::<i64>().ok())
                            .filter(|&seconds| seconds > 0)
                            .and_then(|seconds| seconds.checked_mul(1000));
                        add(property, name, stored, time);
                    }
                    _ => add(property, name, plain(value), None),
                }
            }
            let Some(history) = ares.subkey("Search.History").map_err(bad)? else {
                continue;
            };
            for kind in history.subkeys().map_err(bad)? {
                let name = kind.name();
                let terms: Vec<String> = kind
                    .values()
                    .map_err(bad)?
                    .iter()
                    .map(|value| hex_text(&value.name).unwrap_or_else(|| value.name.clone()))
                    .collect();
                if terms.is_empty() {
                    continue;
                }
                // The keys are named for what was searched: audio.gen,
                // video.gen and so on, and gen.gen for everything.
                let searched = match name.len().checked_sub(4).and_then(|end| name.get(..end)) {
                    Some("gen") => "all",
                    Some(kind) => kind,
                    None => name.as_str(),
                };
                let mut entry = u.entry(&ARES_FIELDS);
                entry.insert(
                    "property".into(),
                    json!(format!("Search history for '{searched}'")),
                );
                entry.insert("value".into(), json!(terms.join(", ")));
                entry.insert("terms".into(), json!(terms));
                entry.insert(
                    "key_path".into(),
                    json!(format!(r"{path}\Search.History\{name}")),
                );
                entry.insert("key_last_write".into(), json!(kind.last_write()));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

// ---------------------------------------------------------------------
// amcache_mare

const MARE_FIELDS: [&str; 9] = [
    "source",
    "hive_state",
    "key_name",
    "key_path",
    "key_last_write",
    "restore",
    "prefix",
    "path",
    "other",
];

impl Parser for AmcacheMare {
    fn artifact_id(&self) -> &'static str {
        "amcache_mare"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &MARE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            let bad = |e: hive::HiveError| {
                ParseError::Malformed(format!("{}: {e}", source.original_path))
            };
            let Some(mare) = hive.open(r"Root\Mare").map_err(bad)? else {
                continue;
            };
            for key in mare.subkeys().map_err(bad)? {
                let values = key.values().map_err(bad)?;
                let restore = find(&values, "restore").and_then(|v| v.string());
                let parts = restore.as_deref().and_then(|text| text.rsplit_once('|'));
                let other: Map<String, Value> = values
                    .iter()
                    .filter(|value| !value.name.eq_ignore_ascii_case("restore"))
                    .map(|value| (value.name.clone(), json!(shown(value).0)))
                    .collect();
                let mut entry: Map<String, Value> = MARE_FIELDS
                    .iter()
                    .map(|field| (field.to_string(), Value::Null))
                    .collect();
                entry.insert("source".into(), json!(source.original_path));
                entry.insert("hive_state".into(), json!(hive_state(&hive)));
                entry.insert("key_name".into(), json!(key.name()));
                entry.insert(
                    "key_path".into(),
                    json!(format!(r"Root\Mare\{}", key.name())),
                );
                entry.insert("key_last_write".into(), json!(key.last_write()));
                entry.insert("prefix".into(), json!(parts.map(|(prefix, _)| prefix)));
                entry.insert("path".into(), json!(parts.map(|(_, path)| path)));
                entry.insert("restore".into(), json!(restore));
                entry.insert("other".into(), Value::Object(other));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

// ---------------------------------------------------------------------
// app_settings

const SETTING_FIELDS: [&str; 14] = [
    "source",
    "hive_state",
    "user",
    "package",
    "key_path",
    "key_last_write",
    "value_name",
    "value_type",
    "value_type_number",
    "value",
    "value_hex",
    "written",
    "deleted",
    "error",
];

/// The types a packaged app's settings carry, counted from 257.
const SETTING_TYPES: [&str; 37] = [
    "Byte",
    "Int16",
    "Uint16",
    "Int32",
    "Uint32",
    "Int64",
    "Uint64",
    "Single",
    "Double",
    "Char",
    "Boolean",
    "String",
    "CompositeValue",
    "DateTimeOffset",
    "TimeSpan",
    "Guid",
    "Point",
    "Size",
    "Rect",
    "ArrayByte",
    "ArrayInt16",
    "ArrayUint16",
    "ArrayInt32",
    "ArrayUint32",
    "ArrayInt64",
    "ArrayUint64",
    "ArraySingle",
    "ArrayDouble",
    "ArrayChar",
    "ArrayBoolean",
    "ArrayString",
    "ArrayDateTimeOffset",
    "ArrayTimeSpan",
    "ArrayGuid",
    "ArrayPoint",
    "ArraySize",
    "ArrayRect",
];

/// Which of those a value's type is. The hive stores it with a marker
/// above it (0x5f5e as the upper bits).
fn setting_type(kind: u32) -> Option<&'static str> {
    let number = if kind >> 12 == 0x5f5e {
        kind & 0xfff
    } else {
        kind
    };
    SETTING_TYPES
        .get(usize::try_from(number.checked_sub(257)?).ok()?)
        .copied()
}

/// A number with a fraction as JSON writes one; what JSON cannot write
/// (infinity, not a number) as text.
fn fraction(shortest: String) -> Value {
    shortest
        .parse::<f64>()
        .ok()
        .and_then(serde_json::Number::from_f64)
        .map_or(Value::String(shortest), Value::Number)
}

fn single(bytes: &[u8]) -> Value {
    fraction(f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).to_string())
}

/// One value of a simple type from exactly the bytes that hold it.
fn setting_scalar(kind: &str, b: &[u8]) -> Value {
    match kind {
        "Byte" => json!(b[0]),
        "Int16" => json!(i16::from_le_bytes([b[0], b[1]])),
        "Uint16" => json!(u16::from_le_bytes([b[0], b[1]])),
        "Int32" => json!(i32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        "Uint32" => json!(u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        "Int64" | "DateTimeOffset" | "TimeSpan" => {
            json!(i64::from_le_bytes(b.try_into().unwrap_or_default()))
        }
        "Uint64" => json!(u64::from_le_bytes(b.try_into().unwrap_or_default())),
        "Single" => single(b),
        "Double" => fraction(f64::from_le_bytes(b.try_into().unwrap_or_default()).to_string()),
        "Char" => json!(String::from_utf16_lossy(&[u16::from_le_bytes([
            b[0], b[1]
        ])])),
        "Boolean" => json!(b[0] != 0),
        "Guid" => json!(guid(b)),
        // Numbers with fractions, four bytes each.
        _ => Value::Array(b.chunks_exact(4).map(single).collect()),
    }
}

/// How many bytes one value of a simple type takes.
fn setting_width(kind: &str) -> Option<usize> {
    Some(match kind {
        "Byte" | "Boolean" => 1,
        "Int16" | "Uint16" | "Char" => 2,
        "Int32" | "Uint32" | "Single" => 4,
        "Int64" | "Uint64" | "Double" | "DateTimeOffset" | "TimeSpan" | "Point" | "Size" => 8,
        "Guid" | "Rect" => 16,
        _ => return None,
    })
}

/// A setting's value from its data, without the time at the end. `None`
/// where the data is not the size its type calls for.
fn setting_value(kind: &str, data: &[u8]) -> Option<Value> {
    if kind == "CompositeValue" {
        return composite(data, 0);
    }
    if kind == "String" {
        let text = utf16(data);
        return Some(json!(text.split('\0').next().unwrap_or_default()));
    }
    if kind == "ArrayString" {
        // Each string behind its length in bytes, terminator included.
        let mut strings = Vec::new();
        let mut at = 0;
        while at < data.len() {
            let length = u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize;
            let held = data.get(at + 4..at + 4 + length)?;
            let text = utf16(held);
            strings.push(json!(text.split('\0').next().unwrap_or_default()));
            at += 4 + length;
        }
        return Some(Value::Array(strings));
    }
    if let Some(of) = kind.strip_prefix("Array") {
        let width = setting_width(of)?;
        if !data.len().is_multiple_of(width) {
            return None;
        }
        return Some(Value::Array(
            data.chunks_exact(width)
                .map(|bytes| setting_scalar(of, bytes))
                .collect(),
        ));
    }
    let width = setting_width(kind)?;
    // A value kept in less room than its type takes is not read.
    (data.len() == width).then(|| setting_scalar(kind, data))
}

/// The values a composite value holds, by name. Each is its length, its
/// type counted from 1, the length of its name, the name and the value,
/// and each begins at a multiple of eight bytes.
fn composite(data: &[u8], depth: usize) -> Option<Value> {
    if depth > 4 {
        return None;
    }
    let u32_at = |at: usize| -> Option<usize> {
        Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize)
    };
    let mut held = Map::new();
    let mut at = 0;
    while at < data.len() {
        let (length, kind, name_length) = (u32_at(at)?, u32_at(at + 4)?, u32_at(at + 8)?);
        let item = data.get(at..at.checked_add(length)?)?;
        let name_end = 12 + name_length.checked_add(1)?.checked_mul(2)?;
        let name = utf16(item.get(12..name_end)?);
        let name = name.strip_suffix('\0')?;
        let kind = SETTING_TYPES.get(kind.checked_sub(1)?)?;
        let value = if *kind == "CompositeValue" {
            composite(&item[name_end..], depth + 1)?
        } else {
            setting_value(kind, &item[name_end..])?
        };
        held.insert(name.to_string(), value);
        at += length.max(1).div_ceil(8) * 8;
    }
    Some(Value::Object(held))
}

/// The account and the package a settings hive belongs to, from its path:
/// `C:\Users\analyst\AppData\Local\Packages\<package>\Settings\settings.dat`.
fn settings_owner(path: &str) -> (Option<String>, Option<String>) {
    const MIDDLE: &str = r"\appdata\local\packages\";
    let path = path.replace('/', "\\");
    let Some(at) = path.to_ascii_lowercase().find(MIDDLE) else {
        return (None, None);
    };
    let user = path[..at].rsplit('\\').next().map(str::to_string);
    let package = path[at + MIDDLE.len()..]
        .split('\\')
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_string);
    (user, package)
}

/// What has been reported of a hive: a key's path, a value's name and its
/// bytes. A deleted value is often found more than once.
type Reported = HashSet<(String, String, Vec<u8>)>;

/// An entry for each of a key's values not yet reported. `values` pairs
/// each with whether it was deleted.
fn setting_entries(
    key: &Key<'_>,
    path: &str,
    values: Vec<(hive::Value, bool)>,
    blank: &Map<String, Value>,
    reported: &mut Reported,
    entries: &mut Vec<Value>,
) {
    for (value, deleted) in values {
        if !reported.insert((path.to_lowercase(), value.name.clone(), value.data.clone())) {
            continue;
        }
        let mut entry = blank.clone();
        entry.insert("deleted".into(), json!(deleted));
        entry.insert("key_path".into(), json!(path));
        entry.insert("key_last_write".into(), json!(key.last_write()));
        entry.insert("value_type_number".into(), json!(value.kind));
        match setting_type(value.kind) {
            Some(kind) if value.data.len() >= 8 => {
                let (data, time) = value.data.split_at(value.data.len() - 8);
                let ticks = u64::from_le_bytes(time.try_into().unwrap_or_default());
                let read = setting_value(kind, data);
                if read.is_none() || kind == "CompositeValue" {
                    entry.insert(
                        "value_hex".into(),
                        json!(data.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                    );
                }
                entry.insert("value_type".into(), json!(kind));
                entry.insert("value".into(), read.unwrap_or(Value::Null));
                entry.insert(
                    "written".into(),
                    json!((ticks != 0).then(|| filetime_ms(ticks))),
                );
            }
            Some(kind) => {
                // Too short to hold the time every setting ends with.
                entry.insert("value_type".into(), json!(kind));
                entry.insert(
                    "value_hex".into(),
                    json!(value
                        .data
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()),
                );
            }
            None => {
                entry.insert("value_type".into(), json!(type_name(value.kind)));
                entry.insert("value".into(), json!(shown(&value).0));
            }
        }
        entry.insert("value_name".into(), json!(value.name));
        entries.push(Value::Object(entry));
    }
}

fn settings_of(
    key: &Key<'_>,
    path: &str,
    depth: usize,
    blank: &Map<String, Value>,
    reported: &mut Reported,
    entries: &mut Vec<Value>,
) -> Result<(), hive::HiveError> {
    let live = key.values()?.into_iter().map(|value| (value, false));
    let removed = key.values_removed().into_iter().map(|value| (value, true));
    setting_entries(
        key,
        path,
        live.chain(removed).collect(),
        blank,
        reported,
        entries,
    );
    if depth >= 32 {
        return Ok(());
    }
    for child in key.subkeys()? {
        let below = if path.is_empty() {
            child.name()
        } else {
            format!(r"{path}\{}", child.name())
        };
        settings_of(&child, &below, depth + 1, blank, reported, entries)?;
    }
    Ok(())
}

impl Parser for AppSettings {
    fn artifact_id(&self) -> &'static str {
        "app_settings"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SETTING_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let is_log = |path: &str| {
            let lower = path.to_ascii_lowercase();
            lower.ends_with(".log1") || lower.ends_with(".log2") || lower.ends_with(".log")
        };
        let mut entries = Vec::new();
        for source in sources.iter().filter(|s| !is_log(&s.original_path)) {
            // One app's hive that cannot be read does not cost the others:
            // each is loaded on its own, with the logs beside it.
            let prefix = format!("{}.", source.original_path.to_ascii_lowercase());
            let mut with_logs = vec![source];
            with_logs.extend(sources.iter().filter(|s| {
                is_log(&s.original_path)
                    && s.original_path.to_ascii_lowercase().starts_with(&prefix)
            }));
            let (user, package) = settings_owner(&source.original_path);
            let mut blank: Map<String, Value> = SETTING_FIELDS
                .iter()
                .map(|field| (field.to_string(), Value::Null))
                .collect();
            blank.insert("source".into(), json!(source.original_path));
            blank.insert("user".into(), json!(user));
            blank.insert("package".into(), json!(package));
            let failed = |blank: &Map<String, Value>, why: String| {
                let mut entry = blank.clone();
                entry.insert("error".into(), json!(why));
                Value::Object(entry)
            };
            let loaded = match load_hives_of(&with_logs) {
                Ok(loaded) => loaded,
                Err(e) => {
                    entries.push(failed(&blank, e.to_string()));
                    continue;
                }
            };
            for (_, hive) in &loaded {
                blank.insert("hive_state".into(), json!(hive_state(hive)));
                let mut found = Vec::new();
                let mut reported = Reported::new();
                let read = hive
                    .root()
                    .and_then(|root| settings_of(&root, "", 0, &blank, &mut reported, &mut found));
                // Keys that were deleted and whose place in the hive can
                // still be told. What such a key points to may have been
                // reused, and only values of a setting's types are taken.
                for gone in hive.deleted_keys() {
                    let Some(parent) = gone.parent else {
                        continue;
                    };
                    let path = if parent.is_empty() {
                        gone.key.name()
                    } else {
                        format!(r"{parent}\{}", gone.key.name())
                    };
                    let values = gone
                        .key
                        .values_readable()
                        .into_iter()
                        .filter(|value| setting_type(value.kind).is_some())
                        .map(|value| (value, true))
                        .collect();
                    setting_entries(&gone.key, &path, values, &blank, &mut reported, &mut found);
                }
                // What was read before a damaged key is still reported.
                entries.append(&mut found);
                if let Err(e) = read {
                    entries.push(failed(&blank, e.to_string()));
                }
            }
        }
        Ok(entries)
    }
}

// ---------------------------------------------------------------------
// syscache

const SYSCACHE_FIELDS: [&str; 14] = [
    "source",
    "hive_state",
    "key_name",
    "key_path",
    "key_last_write",
    "object_id",
    "object_lru",
    "file_id",
    "mft_entry",
    "mft_sequence",
    "usn",
    "usn_journal_id",
    "sha1",
    "program_id",
];

/// A number kept as a number of either size, or as eight bytes.
fn wide_number(value: &hive::Value) -> Option<u64> {
    value.number().or_else(|| {
        (value.data.len() == 8)
            .then(|| u64::from_le_bytes(value.data[..8].try_into().unwrap_or_default()))
    })
}

impl Parser for Syscache {
    fn artifact_id(&self) -> &'static str {
        "syscache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SYSCACHE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        let path = r"DefaultObjectStore\ObjectTable";
        for (source, hive) in load_hives(sources)? {
            let bad = |e: hive::HiveError| {
                ParseError::Malformed(format!("{}: {e}", source.original_path))
            };
            let Some(table) = hive.open(path).map_err(bad)? else {
                continue;
            };
            for object in table.subkeys().map_err(bad)? {
                let values = object.values().map_err(bad)?;
                let number = |name: &str| find(&values, name).and_then(wide_number);
                let text = |name: &str| {
                    find(&values, name)
                        .map(|value| utf16(&value.data).trim_matches('\0').to_string())
                        .filter(|text| !text.is_empty())
                };
                let file_id = number("_FileId_");
                // The hash follows four zeros.
                let sha1 = text("AeFileID").map(|id| {
                    id.strip_prefix("0000")
                        .unwrap_or(id.as_str())
                        .to_ascii_lowercase()
                });
                let mut entry: Map<String, Value> = SYSCACHE_FIELDS
                    .iter()
                    .map(|field| (field.to_string(), Value::Null))
                    .collect();
                entry.insert("source".into(), json!(source.original_path));
                entry.insert("hive_state".into(), json!(hive_state(&hive)));
                entry.insert("key_name".into(), json!(object.name()));
                entry.insert(
                    "key_path".into(),
                    json!(format!(r"{path}\{}", object.name())),
                );
                entry.insert("key_last_write".into(), json!(object.last_write()));
                entry.insert("object_id".into(), json!(number("_ObjectId_")));
                entry.insert("object_lru".into(), json!(number("_ObjectLru_")));
                entry.insert("file_id".into(), json!(file_id));
                entry.insert(
                    "mft_entry".into(),
                    json!(file_id.map(|id| id & 0xffff_ffff_ffff)),
                );
                entry.insert("mft_sequence".into(), json!(file_id.map(|id| id >> 48)));
                entry.insert("usn".into(), json!(number("_Usn_")));
                entry.insert("usn_journal_id".into(), json!(number("_UsnJournalId_")));
                entry.insert("sha1".into(), json!(sha1));
                entry.insert("program_id".into(), json!(text("AeProgramID")));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    const T: u64 = 133_537_248_000_000_000;
    const T_MS: i64 = 1_709_251_200_000;
    const SOFTWARE: &str = r"C:\Windows\System32\config\SOFTWARE";
    const NTUSER: &str = r"C:\Users\analyst\NTUSER.DAT";
    const USRCLASS: &str = r"C:\Users\analyst\AppData\Local\Microsoft\Windows\UsrClass.dat";

    fn chain(b: &mut Builder, path: &str, leaf: u32) -> u32 {
        let mut child = leaf;
        for name in path.rsplit('\\') {
            child = b.key(name, T, &[], &[child]);
        }
        child
    }

    fn hive(path: &str, build: impl FnOnce(&mut Builder) -> Vec<u32>) -> SourceFile {
        let mut b = Builder::new();
        let children = build(&mut b);
        let root = b.key("ROOT", T, &[], &children);
        SourceFile::from_bytes(path, b.finish(root, 1, 1))
    }

    fn ansi(text: &str) -> Data<'static> {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        Data::Raw(REG_BINARY, bytes)
    }

    #[test]
    fn a_product_code_is_unpacked_from_its_key_name() {
        assert_eq!(
            product_code("1A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D").as_deref(),
            Some("{D4C3B2A1-F6E5-B8A7-C9D0-E1F2A3B4C5D6}")
        );
        assert_eq!(product_code("not a product"), None);
    }

    #[test]
    fn installer_products_come_from_all_three_places() {
        let soft = hive(SOFTWARE, |b| {
            let properties = [
                b.value("DisplayName", Data::Text("Example Editor")),
                b.value("DisplayVersion", Data::Text("4.2.0")),
                b.value("Publisher", Data::Text("Example Software")),
                b.value("InstallDate", Data::Text("20240301")),
                b.value("Language", Data::Dword(1033)),
                b.value("InstallSource", Data::Text(r"C:\Users\analyst\Downloads\")),
                b.value(
                    "LocalPackage",
                    Data::Text(r"C:\Windows\Installer\1a2b3c.msi"),
                ),
            ];
            let properties = b.key("InstallProperties", T + 10_000_000, &properties, &[]);
            let product = b.key("1A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D", T, &[], &[properties]);
            // A product with nothing recorded about it is still listed.
            let bare = b.key("00000000000000000000000000000001", T, &[], &[]);
            let products = b.key("Products", T, &[], &[product, bare]);
            let account = b.key("S-1-5-18", T, &[], &[products]);
            let data = b.key("UserData", T, &[], &[account]);
            let microsoft = chain(b, r"Microsoft\Windows\CurrentVersion\Installer", data);

            let list = [
                b.value("PackageName", Data::Text("editor.msi")),
                b.value(
                    "LastUsedSource",
                    Data::Text(r"n;1;C:\Users\analyst\Downloads\"),
                ),
            ];
            let list = b.key("SourceList", T, &list, &[]);
            let named = [
                b.value("ProductName", Data::Text("Example Editor")),
                b.value("Language", Data::Dword(1033)),
            ];
            let advertised = b.key("1A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D", T, &named, &[list]);
            let products = b.key("Products", T, &[], &[advertised]);
            let classes = chain(b, r"Classes\Installer", products);
            vec![microsoft, classes]
        });
        let user = hive(NTUSER, |b| {
            let named = [b.value("ProductName", Data::Text("Per-user Tool"))];
            let product = b.key("AAAAAAAABBBBCCCCDDDDEEEEEEEEEEEE", T, &named, &[]);
            let products = b.key("Products", T, &[], &[product]);
            vec![chain(b, r"Software\Microsoft\Installer", products)]
        });
        let entries = InstallerProducts.parse(&[soft, user]).unwrap();
        crate::assert_declared_fields("installer_products", &PRODUCT_FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        let installed = &entries[0];
        assert_eq!(installed["place"], "user_data");
        assert_eq!(installed["installed_for_sid"], "S-1-5-18");
        assert_eq!(
            installed["product_code"],
            "{D4C3B2A1-F6E5-B8A7-C9D0-E1F2A3B4C5D6}"
        );
        assert_eq!(installed["display_name"], "Example Editor");
        assert_eq!(installed["display_version"], "4.2.0");
        assert_eq!(installed["installed_on"], "2024-03-01");
        assert_eq!(installed["language"], 1033);
        assert_eq!(
            installed["local_package"],
            r"C:\Windows\Installer\1a2b3c.msi"
        );
        assert_eq!(installed["key_last_write"], T_MS + 1_000);
        assert_eq!(installed["hive"], "SOFTWARE");
        assert_eq!(entries[1]["display_name"], Value::Null);
        assert_eq!(entries[1]["key_last_write"], T_MS);
        let advertised = &entries[2];
        assert_eq!(advertised["place"], "classes");
        assert_eq!(advertised["product_name"], "Example Editor");
        assert_eq!(advertised["package_name"], "editor.msi");
        assert_eq!(
            advertised["last_used_source"],
            r"n;1;C:\Users\analyst\Downloads\"
        );
        assert_eq!(
            advertised["key_path"],
            r"Classes\Installer\Products\1A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D"
        );
        let own = &entries[3];
        assert_eq!(own["place"], "user");
        assert_eq!(own["hive"], "NTUSER");
        assert_eq!(own["user"], "analyst");
        assert_eq!(own["product_name"], "Per-user Tool");
    }

    #[test]
    fn packaged_apps_are_read_from_families_and_packages() {
        let classes = hive(USRCLASS, |b| {
            let full = "Example.Notes_1.2.0.0_x64__abcdefgh12345";
            let time = [b.value("InstallTime", Data::Qword(T))];
            let installed = b.key(full, T, &time, &[]);
            let family = b.key("Example.Notes_abcdefgh12345", T, &[], &[installed]);
            let families = b.key("Families", T, &[], &[family]);
            let described = [
                b.value("DisplayName", Data::Text("Notes")),
                b.value(
                    "PackageRootFolder",
                    Data::Text(
                        r"C:\Program Files\WindowsApps\Example.Notes_1.2.0.0_x64__abcdefgh12345",
                    ),
                ),
                b.value("PackageID", Data::Text(full)),
            ];
            let package = b.key(full, T, &described, &[]);
            let alone = [b.value("DisplayName", Data::Text("Left behind"))];
            let alone = b.key("Example.Old_1.0.0.0_x64__abcdefgh12345", T, &alone, &[]);
            let packages = b.key("Packages", T, &[], &[package, alone]);
            let repository = b.key("Repository", T, &[], &[families, packages]);
            vec![chain(
                b,
                r"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel",
                repository,
            )]
        });
        let entries = PackagedApps.parse(&[classes]).unwrap();
        crate::assert_declared_fields("packaged_apps", &PACKAGE_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let notes = &entries[0];
        assert_eq!(notes["user"], "analyst");
        assert_eq!(notes["family"], "Example.Notes_abcdefgh12345");
        assert_eq!(notes["package"], "Example.Notes_1.2.0.0_x64__abcdefgh12345");
        assert_eq!(notes["install_time"], T_MS);
        assert_eq!(notes["display_name"], "Notes");
        assert_eq!(
            notes["package_root_folder"],
            r"C:\Program Files\WindowsApps\Example.Notes_1.2.0.0_x64__abcdefgh12345"
        );
        let alone = &entries[1];
        assert_eq!(alone["family"], Value::Null);
        assert_eq!(alone["install_time"], Value::Null);
        assert_eq!(alone["display_name"], "Left behind");
    }

    #[test]
    fn a_pdf_time_is_read_with_its_zone() {
        assert_eq!(pdf_time("D:20240301000000Z"), Some(T_MS));
        assert_eq!(pdf_time("D:20240229190000-05'00'"), Some(T_MS));
        assert_eq!(pdf_time("D:20240301053000+05'30'"), Some(T_MS));
        assert_eq!(pdf_time("D:20240301000000"), Some(T_MS));
        assert_eq!(pdf_time("20240301000000Z"), None);
        assert_eq!(pdf_time("D:20241301000000Z"), None);
        assert_eq!(pdf_time("D:2024"), None);
    }

    #[test]
    fn adobe_recent_files_are_read_as_text_or_bytes() {
        let user = hive(NTUSER, |b| {
            let newest = [
                b.value("tDIText", Data::Text("/C/Users/analyst/Documents/plan.pdf")),
                b.value("sDate", Data::Text("D:20240229190000-05'00'")),
                b.value("tFileName", Data::Text("plan.pdf")),
                b.value("uFileSize", Data::Dword(48_213)),
                b.value("tFileSource", Data::Text("local")),
                b.value("uPageCount", Data::Dword(12)),
            ];
            let newest = b.key("c1", T, &newest, &[]);
            let files = b.key("cRecentFiles", T, &[], &[newest]);
            let general = b.key("AVGeneral", T, &[], &[files]);
            let dc = b.key("DC", T, &[], &[general]);
            let acrobat = b.key("Adobe Acrobat", T, &[], &[dc]);

            // An old Reader keeps text as bytes and no time.
            let old = [
                b.value("tDIText", ansi("/C/Docs/caf\u{e9}.pdf")),
                b.value("tFileName", ansi("report.pdf")),
            ];
            let old = b.key("c2", T, &old, &[]);
            let files = b.key("cRecentFiles", T, &[], &[old]);
            let general = b.key("AVGeneral", T, &[], &[files]);
            let nine = b.key("9.0", T, &[], &[general]);
            let reader = b.key("Acrobat Reader", T, &[], &[nine]);
            let adobe = b.key("Adobe", T, &[], &[acrobat, reader]);
            vec![b.key("Software", T, &[], &[adobe])]
        });
        let entries = AdobeRecentFiles.parse(&[user]).unwrap();
        crate::assert_declared_fields("adobe_recent_files", &ADOBE_FILE_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let plan = &entries[0];
        assert_eq!(plan["product"], "Adobe Acrobat");
        assert_eq!(plan["version"], "DC");
        assert_eq!(plan["position"], 1);
        assert_eq!(plan["full_path"], "/C/Users/analyst/Documents/plan.pdf");
        assert_eq!(plan["last_opened"], T_MS);
        assert_eq!(plan["last_opened_text"], "D:20240229190000-05'00'");
        assert_eq!(plan["file_size"], 48_213);
        assert_eq!(plan["page_count"], 12);
        assert_eq!(
            plan["key_path"],
            r"Software\Adobe\Adobe Acrobat\DC\AVGeneral\cRecentFiles\c1"
        );
        let old = &entries[1];
        assert_eq!(old["position"], 2);
        assert_eq!(old["full_path"], "/C/Docs/caf\u{e9}.pdf");
        assert_eq!(old["file_name"], "report.pdf");
        assert_eq!(old["last_opened"], Value::Null);
        assert_eq!(old["file_size"], Value::Null);
    }

    #[test]
    fn adobe_trusted_sites_are_split_from_the_list() {
        let user = hive(NTUSER, |b| {
            let sites = [b.value(
                "tHostPerms",
                Data::Text("version:2|example.com:2|files.example.org:3|"),
            )];
            let sites = b.key("cDefaultLaunchURLPerms", T, &sites, &[]);
            let trust = b.key("TrustManager", T, &[], &[sites]);
            let dc = b.key("DC", T, &[], &[trust]);
            let reader = b.key("Acrobat Reader", T, &[], &[dc]);
            let adobe = b.key("Adobe", T, &[], &[reader]);
            vec![b.key("Software", T, &[], &[adobe])]
        });
        let entries = AdobeTrustedSites.parse(&[user]).unwrap();
        crate::assert_declared_fields("adobe_trusted_sites", &ADOBE_SITE_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["website"], "example.com");
        assert_eq!(entries[0]["choice"], "2");
        assert_eq!(entries[0]["choice_meaning"], "allow");
        assert_eq!(entries[1]["website"], "files.example.org");
        assert_eq!(entries[1]["choice_meaning"], "block");
        assert_eq!(entries[1]["key_last_write"], T_MS);
    }

    #[test]
    fn ares_settings_and_searches_are_read() {
        let user = hive(NTUSER, |b| {
            let terms = [
                // "holiday" and "invoice" as hex digits.
                b.value("686F6C69646179", Data::Text("")),
                b.value("696E766F696365", Data::Text("")),
            ];
            let audio = b.key("audio.gen", T, &terms, &[]);
            let none = b.key("video.gen", T, &[], &[]);
            let every = [b.value("706C616E", Data::Text(""))];
            let every = b.key("gen.gen", T, &every, &[]);
            let history = b.key("Search.History", T, &[], &[audio, none, every]);
            let values = [
                // "C:\Shared" as hex digits.
                b.value("Download.Folder", Data::Text("433A5C536861726564")),
                b.value("Personal.Nickname", Data::Text("616E616C797374")),
                b.value("Stats.LstConnect", Data::Dword(1_709_251_200)),
                b.value("Transfer.ServerPort", Data::Dword(41_000)),
                b.value(
                    "Network.DHTID",
                    Data::Raw(REG_BINARY, vec![0xab, 0x01, 0xff]),
                ),
            ];
            let ares = b.key("Ares", T, &values, &[history]);
            vec![b.key("Software", T, &[], &[ares])]
        });
        let entries = Ares.parse(&[user]).unwrap();
        crate::assert_declared_fields("ares", &ARES_FIELDS, &entries);
        let value = |property: &str| {
            entries
                .iter()
                .find(|entry| entry["property"] == property)
                .unwrap_or_else(|| panic!("no {property}"))
        };
        assert_eq!(entries.len(), 7);
        assert_eq!(value("Download folder")["value"], r"C:\Shared");
        assert_eq!(value("User nickname")["value"], "analyst");
        assert_eq!(value("Ares Network DHTID")["value"], "AB01FF");
        assert_eq!(value("Port number")["value"], "41000");
        let connected = value("Last connection time");
        assert_eq!(connected["value"], "1709251200");
        assert_eq!(connected["time"], T_MS);
        let audio = value("Search history for 'audio'");
        assert_eq!(audio["value"], "holiday, invoice");
        assert_eq!(audio["terms"], json!(["holiday", "invoice"]));
        assert_eq!(audio["key_path"], r"Software\Ares\Search.History\audio.gen");
        assert_eq!(value("Search history for 'all'")["value"], "plan");
    }

    #[test]
    fn amcache_mare_keys_are_split_at_the_last_bar() {
        let amcache = hive(r"C:\Windows\AppCompat\Programs\Amcache.hve", |b| {
            let values = [
                b.value(
                    "restore",
                    Data::Text(r"1|0|C:\Program Files\Example\editor.exe"),
                ),
                b.value("state", Data::Dword(3)),
            ];
            let one = b.key("0001", T, &values, &[]);
            let plain = [b.value("restore", Data::Text("nothing to split"))];
            let two = b.key("0002", T, &plain, &[]);
            let mare = b.key("Mare", T, &[], &[one, two]);
            vec![b.key("Root", T, &[], &[mare])]
        });
        let entries = AmcacheMare.parse(&[amcache]).unwrap();
        crate::assert_declared_fields("amcache_mare", &MARE_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["prefix"], "1|0");
        assert_eq!(entries[0]["path"], r"C:\Program Files\Example\editor.exe");
        assert_eq!(entries[0]["other"]["state"], "3");
        assert_eq!(entries[0]["key_path"], r"Root\Mare\0001");
        assert_eq!(entries[1]["restore"], "nothing to split");
        assert_eq!(entries[1]["path"], Value::Null);
    }

    /// A setting: its data, then when it was written.
    fn setting(number: u32, mut data: Vec<u8>) -> Data<'static> {
        data.extend_from_slice(&T.to_le_bytes());
        Data::Raw(0x05f5_e000 + number, data)
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn app_settings_are_read_by_their_own_types() {
        const SETTINGS: &str = r"C:\Users\analyst\AppData\Local\Packages\Example.Notes_abcdefgh12345\Settings\settings.dat";
        let mut strings = Vec::new();
        for text in ["one", "two"] {
            let held = wide(text);
            strings.extend_from_slice(&(held.len() as u32).to_le_bytes());
            strings.extend_from_slice(&held);
        }
        let mut rect = Vec::new();
        for side in [1.0f32, 2.0, 640.0, 480.5] {
            rect.extend_from_slice(&side.to_le_bytes());
        }
        // A composite: a byte named A, then a list of one number named
        // Times, each begun at a multiple of eight bytes.
        let mut colour = Vec::new();
        for (kind, name, data) in [
            (1u32, "A", vec![0xffu8]),
            (26, "Times", 5u64.to_le_bytes().to_vec()),
        ] {
            let name_bytes = wide(name);
            let length = 12 + name_bytes.len() + data.len();
            colour.extend_from_slice(&(length as u32).to_le_bytes());
            colour.extend_from_slice(&kind.to_le_bytes());
            colour.extend_from_slice(&(name.len() as u32).to_le_bytes());
            colour.extend_from_slice(&name_bytes);
            colour.extend_from_slice(&data);
            // What fills the gap is whatever was there before.
            colour.resize(colour.len().div_ceil(8) * 8, 0xab);
        }
        let settings = hive(SETTINGS, |b| {
            let values = [
                b.value("Launches", setting(260, 7i32.to_le_bytes().to_vec())),
                b.value("Offset", setting(258, (-2i16).to_le_bytes().to_vec())),
                b.value("Dark", setting(267, vec![1])),
                b.value(
                    "LastFile",
                    setting(268, wide(r"C:\Users\analyst\notes.txt")),
                ),
                b.value("Zoom", setting(264, 1.25f32.to_le_bytes().to_vec())),
                b.value("Scale", setting(265, 0.1f64.to_le_bytes().to_vec())),
                b.value("Window", setting(275, rect)),
                b.value("Recent", setting(287, strings)),
                b.value(
                    "Sizes",
                    setting(
                        279,
                        [3i32, -4].iter().flat_map(|n| n.to_le_bytes()).collect(),
                    ),
                ),
                b.value("Flags", setting(276, vec![0xde, 0xad])),
                b.value(
                    "Id",
                    setting(
                        272,
                        vec![
                            0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0x9a, 0xbc, 0xde, 0xf0,
                            0x12, 0x34, 0x56, 0x78,
                        ],
                    ),
                ),
                b.value("Colour", setting(269, colour.clone())),
                b.value("Layout", setting(269, vec![1, 2, 3, 4])),
                // The wrong size for its type: not read, and kept as bytes.
                b.value("Short", setting(260, vec![9, 9])),
                b.value("Plain", Data::Text("an ordinary string")),
            ];
            let tabs = [b.value("Count", setting(261, 3u32.to_le_bytes().to_vec()))];
            let tabs = b.key("Tabs", T, &tabs, &[]);
            vec![b.key("LocalState", T, &values, &[tabs])]
        });
        let entries = AppSettings.parse(&[settings]).unwrap();
        crate::assert_declared_fields("app_settings", &SETTING_FIELDS, &entries);
        let value = |name: &str| {
            entries
                .iter()
                .find(|entry| entry["value_name"] == name)
                .unwrap_or_else(|| panic!("no {name}"))
        };
        assert_eq!(entries.len(), 16);
        let colour = value("Colour");
        assert_eq!(colour["value"], json!({"A": 255, "Times": [5]}));
        assert!(colour["value_hex"]
            .as_str()
            .unwrap()
            .starts_with("11000000"));
        let launches = value("Launches");
        assert_eq!(launches["user"], "analyst");
        assert_eq!(launches["package"], "Example.Notes_abcdefgh12345");
        assert_eq!(launches["key_path"], "LocalState");
        assert_eq!(launches["value_type"], "Int32");
        assert_eq!(launches["value_type_number"], 0x05f5_e104);
        assert_eq!(launches["value"], 7);
        assert_eq!(launches["written"], T_MS);
        assert_eq!(value("Offset")["value"], -2);
        assert_eq!(value("Dark")["value"], true);
        assert_eq!(value("LastFile")["value"], r"C:\Users\analyst\notes.txt");
        assert_eq!(value("Zoom")["value"], 1.25);
        assert_eq!(value("Scale")["value"], 0.1);
        assert_eq!(value("Window")["value"], json!([1.0, 2.0, 640.0, 480.5]));
        assert_eq!(value("Recent")["value"], json!(["one", "two"]));
        assert_eq!(value("Sizes")["value"], json!([3, -4]));
        assert_eq!(value("Flags")["value"], json!([0xde, 0xad]));
        assert_eq!(value("Id")["value"], "12345678-1234-5678-9abc-def012345678");
        let layout = value("Layout");
        // Not laid out as a composite is: bytes alone.
        assert_eq!(layout["value_type"], "CompositeValue");
        assert_eq!(layout["value"], Value::Null);
        assert_eq!(layout["value_hex"], "01020304");
        assert_eq!(layout["written"], T_MS);
        let short = value("Short");
        assert_eq!(short["value"], Value::Null);
        assert_eq!(short["value_hex"], "0909");
        let plain = value("Plain");
        assert_eq!(plain["value_type"], "REG_SZ");
        assert_eq!(plain["value"], "an ordinary string");
        assert_eq!(plain["written"], Value::Null);
        assert_eq!(value("Count")["key_path"], r"LocalState\Tabs");
        assert_eq!(value("Count")["value"], 3);
    }

    #[test]
    fn a_settings_hive_that_cannot_be_read_is_reported_beside_the_rest() {
        const GOOD: &str = r"C:\Users\analyst\AppData\Local\Packages\Example.Notes_abcdefgh12345\Settings\settings.dat";
        const BAD: &str = r"C:\Users\analyst\AppData\Local\Packages\Example.Broken_abcdefgh12345\Settings\settings.dat";
        let good = hive(GOOD, |b| {
            let gone = b.value("Cancelled", setting(267, vec![1]));
            let values = [b.value("Dark", setting(267, vec![0])), gone];
            let key = b.key("LocalState", T, &values, &[]);
            // Taken off the key; its record is still in the hive.
            b.remove_last_value(key, gone);
            vec![key]
        });
        let bad = SourceFile::from_bytes(BAD, b"not a hive at all".to_vec());
        let entries = AppSettings.parse(&[bad, good]).unwrap();
        crate::assert_declared_fields("app_settings", &SETTING_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["package"], "Example.Broken_abcdefgh12345");
        assert!(entries[0]["error"].is_string());
        assert_eq!(entries[1]["value"], false);
        assert_eq!(entries[1]["deleted"], false);
        assert_eq!(entries[1]["error"], Value::Null);
        assert_eq!(entries[2]["value_name"], "Cancelled");
        assert_eq!(entries[2]["value"], true);
        assert_eq!(entries[2]["deleted"], true);
        assert_eq!(entries[2]["written"], T_MS);
    }

    #[test]
    fn settings_of_a_deleted_key_are_reported_once() {
        const SETTINGS: &str = r"C:\Users\analyst\AppData\Local\Packages\Example.Notes_abcdefgh12345\Settings\settings.dat";
        let mut b = Builder::new();
        // A key that was deleted: its record and its value's are free, and
        // it still says which key it was under. A second copy of it, as a
        // hive that has been rewritten can hold, points at the same value.
        let count = b.value("Activated", setting(263, 6u64.to_le_bytes().to_vec()));
        let crumbs = b.key("Crumbs", T, &[count], &[]);
        let copy = b.key("Crumbs", T, &[count], &[]);
        let dark = [b.value("Dark", setting(267, vec![1]))];
        let local = b.key("LocalState", T, &dark, &[]);
        let root = b.key("Test", T, &[], &[local]);
        b.adopt(local, root);
        for key in [crumbs, copy] {
            b.adopt(key, local);
            b.free(key);
        }
        b.free(count);
        let settings = SourceFile::from_bytes(SETTINGS, b.finish(root, 1, 1));
        let entries = AppSettings.parse(&[settings]).unwrap();
        crate::assert_declared_fields("app_settings", &SETTING_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["value_name"], "Dark");
        assert_eq!(entries[0]["deleted"], false);
        let gone = &entries[1];
        assert_eq!(gone["key_path"], r"LocalState\Crumbs");
        assert_eq!(gone["value_name"], "Activated");
        assert_eq!(gone["value"], 6);
        assert_eq!(gone["deleted"], true);
        assert_eq!(gone["written"], T_MS);
    }

    #[test]
    fn syscache_objects_give_the_file_record_and_hash() {
        let syscache = hive(r"C:\System Volume Information\Syscache.hve", |b| {
            // File record 0x1_0000_0002, sequence 5.
            let file_id: u64 = (5 << 48) | 0x1_0000_0002;
            let values = [
                b.value("_ObjectId_", Data::Qword(42)),
                b.value("_ObjectLru_", Data::Qword(7)),
                b.value("_FileId_", Data::Qword(file_id)),
                b.value("_Usn_", Data::Qword(123_456)),
                b.value("_UsnJournalId_", Data::Qword(T)),
                b.value(
                    "AeFileID",
                    Data::Raw(
                        REG_BINARY,
                        wide("0000DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"),
                    ),
                ),
                b.value(
                    "AeProgramID",
                    Data::Raw(
                        REG_BINARY,
                        wide("0000f519feec486de87ed73cb92d3cac802400000000"),
                    ),
                ),
            ];
            let object = b.key("0000000000000001", T, &values, &[]);
            let table = b.key("ObjectTable", T, &[], &[object]);
            vec![b.key("DefaultObjectStore", T, &[], &[table])]
        });
        let entries = Syscache.parse(&[syscache]).unwrap();
        crate::assert_declared_fields("syscache", &SYSCACHE_FIELDS, &entries);
        assert_eq!(entries.len(), 1);
        let object = &entries[0];
        assert_eq!(object["object_id"], 42);
        assert_eq!(object["object_lru"], 7);
        assert_eq!(object["mft_entry"], 0x1_0000_0002u64);
        assert_eq!(object["mft_sequence"], 5);
        assert_eq!(object["usn"], 123_456);
        assert_eq!(object["sha1"], "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            object["program_id"],
            "0000f519feec486de87ed73cb92d3cac802400000000"
        );
        assert_eq!(
            object["key_path"],
            r"DefaultObjectStore\ObjectTable\0000000000000001"
        );
        assert_eq!(object["key_last_write"], T_MS);
    }
}
