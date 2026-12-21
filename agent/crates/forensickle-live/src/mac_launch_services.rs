//! What Launch Services has registered, asked of the system itself.
//!
//! `launch_services`: the system's own record of the applications it
//! knows and what each will open, by the system's `lsregister -dump`,
//! run for each user signed in. Launch Services is what the Finder and
//! every program ask to open a document or a link, so this is the record
//! that decides what runs. It remembers an application after the
//! application is gone, and one on a volume that is no longer attached,
//! until the record is rebuilt. The store itself is a binary file of no
//! published form under each user's temporary folders, and is not kept.
//!
//! One entry for each record of these kinds; `record` says which.
//!   application         a bundle the system has registered
//!   claim               what an application says it opens: kinds of
//!                       document and address schemes, with the role it
//!                       takes and its rank among the claimants
//!   handler_preference  the handler the user or a program chose for an
//!                       address scheme or a kind of document
//!   container           a volume applications were registered from,
//!                       with the disk image it was attached from if it
//!                       was one, and whether it is attached now
//!   plugin              an extension or plugin the system registered
//! The kinds of document (types), the entries of the Services menu, the
//! extension points and the canonical names are not given.
//!
//! Entry fields:
//!   record
//!   uid, username       whose database the record is from
//!   record_id           the record's number in the store, in hex
//!   name                the record's name as the store gives it
//!   identifier          the bundle identifier
//!   path, directory, executable
//!   version, display_version
//!   team_id             the signing team
//!   uuids               the Mach-O UUIDs of the executable's slices
//!   class               the bundle's class, as the store names it
//!   modified            when the bundle on disk was last changed
//!   registered          when the record was made
//!   record_modified     when the record last changed
//!   container           the volume the bundle is on
//!   mount_state         whether that volume is attached now
//!   architectures       the slices of the executable
//!   min_version         the earliest macOS it says it runs on
//!   inode
//!   flags               the store's words for the bundle, the item and
//!                       its property list, together
//!   url_schemes         the address schemes an application claims
//!   application, application_path, application_identifier
//!                       of a claim: the application that makes it
//!   rank                of a claim: `Owner`, `Default`, `Alternate`, `None`
//!   roles               of a claim: `Editor`, `Viewer`, `Shell`, `None`
//!   bindings            of a claim: the extensions, kinds of document
//!                       or schemes it binds to
//!   url_scheme, handler
//!                       of a handler preference: the scheme, and the
//!                       identifier of the application chosen for it;
//!                       `roles` says for which roles
//!   disk_image          of a container: the image it was attached from
//!   parent              of a plugin: the bundle it belongs to
//!   extension_point     of a plugin: what it extends
//!   other_keys          what the store wrote of the record that this
//!                       does not name, so a newer macOS loses nothing
//!   error

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::collections::BTreeMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "record",
    "uid",
    "username",
    "record_id",
    "name",
    "identifier",
    "path",
    "directory",
    "executable",
    "version",
    "display_version",
    "team_id",
    "uuids",
    "class",
    "modified",
    "registered",
    "record_modified",
    "container",
    "mount_state",
    "architectures",
    "min_version",
    "inode",
    "flags",
    "url_schemes",
    "application",
    "application_path",
    "application_identifier",
    "rank",
    "roles",
    "bindings",
    "url_scheme",
    "handler",
    "disk_image",
    "parent",
    "extension_point",
    "other_keys",
    "error",
];

/// The kinds of record given, by the word the store starts them with.
const KINDS: [(&str, &str); 5] = [
    ("bundle", "application"),
    ("claim", "claim"),
    ("handlerpref", "handler_preference"),
    ("container", "container"),
    ("plugin", "plugin"),
];

/// Keys the store writes that say nothing an examiner needs: names in
/// every language, icons, how the window may be drawn, and the whole of
/// the property list, which the application's own file has.
const IGNORED: &[&str] = &[
    "localizedNames",
    "localizedShortNames",
    "localizedDescription",
    "iconDict",
    "icons",
    "iconName",
    "icon flags",
    "App Nap",
    "eGPU",
    "safeAperture system fullscreen",
    "safeAperture app fullscreen",
    "safeAperture windowed",
    "infoDictionary",
    "entitlements",
    "activityTypes",
    "sequenceNum",
    "type code",
    "creator code",
    "platform",
    "min version platform",
    "mach min ver",
    "execSDK ver",
    "exec inode",
    "sdkVersion",
    "UUID",
    "delegate",
    "SDKDict",
    "retries",
];

/// One record of the dump: its kind, its name, its number and its keys
/// in order.
struct Record<'a> {
    kind: &'a str,
    name: String,
    hex: Option<String>,
    keys: Vec<(&'a str, &'a str)>,
}

impl Record<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.keys
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| *value)
    }
}

/// `Name (0x1b0)` as the name and the number.
fn hex_tail(value: &str) -> (String, Option<String>) {
    let value = value.trim();
    if let Some(open) = value.rfind(" (0x") {
        if value.ends_with(')') {
            let hex = &value[open + 2..value.len() - 1];
            if hex.len() > 2 && hex[2..].chars().all(|c| c.is_ascii_hexdigit()) {
                return (value[..open].trim().to_string(), Some(hex.to_string()));
            }
        }
    }
    (value.to_string(), None)
}

/// The part of a value before its parenthesis: `12.6 ({length = 32...})`
/// is `12.6`, `x86_64  arm64e (0000000000000108)` is `x86_64  arm64e`.
fn before_paren(value: &str) -> &str {
    value.split(" (").next().unwrap_or(value).trim()
}

/// The time a date line gives: `2026-12-12 11:45 (POSIX 1797093929, ...)`.
fn posix(value: &str) -> Option<i64> {
    let after = value.split("POSIX ").nth(1)?;
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<i64>().ok().map(|seconds| seconds * 1000)
}

/// The words of a flags line, without the number that follows them.
fn words(value: &str) -> Vec<String> {
    before_paren(value)
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

/// The items of a list written with commas.
fn listed(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn is_record_start(line: &str) -> Option<(&str, &str)> {
    let (head, rest) = line.split_once(':')?;
    let kind = head.strip_suffix(" id")?;
    if kind.is_empty() || !kind.chars().all(|c| c.is_ascii_lowercase() || c == ' ') {
        return None;
    }
    Some((kind, rest.trim()))
}

/// The records of a dump, in order. Records are set apart by a line of
/// dashes, and in some parts of the dump by an empty line; what comes
/// before the first record (the state of the store) is passed over.
fn records(dump: &str) -> Vec<Record<'_>> {
    let mut out: Vec<Record<'_>> = Vec::new();
    let mut open = false;
    for line in dump.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() || trimmed.starts_with("----") {
            open = false;
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            // A value carried on to a further line: part of a structure
            // the dump writes out, which is not read.
            continue;
        }
        let start = if open {
            // A record's own `canonical id` key is not a new record.
            is_record_start(line).filter(|(kind, _)| KINDS.iter().any(|(k, _)| k == kind))
        } else {
            is_record_start(line)
        };
        match start {
            Some((kind, rest)) => {
                let (name, hex) = hex_tail(rest);
                out.push(Record {
                    kind,
                    name,
                    hex,
                    keys: Vec::new(),
                });
                open = true;
            }
            None => {
                if !open {
                    continue;
                }
                if let (Some(record), Some((key, value))) = (out.last_mut(), line.split_once(':')) {
                    record.keys.push((key.trim(), value.trim()));
                }
            }
        }
    }
    out
}

fn blank(record: &str, uid: Option<u32>, username: Option<&str>) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("record".into(), json!(record));
    entry.insert("uid".into(), json!(uid));
    entry.insert("username".into(), json!(username));
    entry
}

/// The entries of one dump.
fn entries(dump: &str, uid: Option<u32>, username: Option<&str>) -> Vec<Value> {
    let records = records(dump);
    // What claims and plugins refer to: a bundle by its number.
    let bundles: BTreeMap<&str, (String, &str)> = records
        .iter()
        .filter(|record| record.kind == "bundle")
        .filter_map(|record| {
            Some((
                record.hex.as_deref()?,
                (
                    hex_tail(record.get("path").unwrap_or_default()).0,
                    record.get("identifier").unwrap_or_default(),
                ),
            ))
        })
        .collect();
    let mut out = Vec::new();
    for record in &records {
        let Some((_, kind)) = KINDS.iter().find(|(k, _)| *k == record.kind) else {
            continue;
        };
        let mut entry = blank(kind, uid, username);
        entry.insert("record_id".into(), json!(record.hex));
        entry.insert("name".into(), json!(record.name));
        let mut used: Vec<&str> = Vec::new();
        let mut take = |key: &'static str| -> Option<&str> {
            used.push(key);
            record.get(key)
        };
        let mut flags: Vec<String> = Vec::new();
        match record.kind {
            "bundle" | "plugin" => {
                let bundle_id = take("bundleID");
                let identifier = take("identifier").or(bundle_id).map(str::to_string);
                entry.insert("identifier".into(), json!(identifier));
                entry.insert("path".into(), json!(take("path").map(|v| hex_tail(v).0)));
                entry.insert("directory".into(), json!(take("directory")));
                entry.insert("executable".into(), json!(take("executable")));
                // The version as a number, and the one shown, which
                // is the plainer of the two.
                let long = take("version").map(|v| before_paren(v).to_string());
                let version = take("versionString").map(str::to_string).or(long);
                entry.insert("version".into(), json!(version));
                entry.insert("display_version".into(), json!(take("displayVersion")));
                entry.insert("team_id".into(), json!(take("teamID")));
                entry.insert("uuids".into(), json!(take("Mach-O UUIDs").map(listed)));
                entry.insert("class".into(), json!(take("class").map(|v| hex_tail(v).0)));
                entry.insert("modified".into(), json!(take("mod date").and_then(posix)));
                entry.insert("registered".into(), json!(take("reg date").and_then(posix)));
                entry.insert(
                    "record_modified".into(),
                    json!(take("rec mod date").and_then(posix)),
                );
                entry.insert(
                    "container".into(),
                    json!(take("container").map(|v| hex_tail(v).0)),
                );
                entry.insert("mount_state".into(), json!(take("mount state")));
                entry.insert("architectures".into(), json!(take("slices").map(words)));
                entry.insert(
                    "min_version".into(),
                    json!(take("min version").map(before_paren)),
                );
                entry.insert(
                    "inode".into(),
                    json!(take("inode")
                        .and_then(|v| v.split_whitespace().next())
                        .and_then(|v| v.parse::<i64>().ok())),
                );
                for key in [
                    "bundle flags",
                    "item flags",
                    "plist flags",
                    "more flags",
                    "base flags",
                ] {
                    if let Some(value) = take(key) {
                        flags.extend(words(value));
                    }
                }
                entry.insert(
                    "url_schemes".into(),
                    json!(take("claimed schemes").map(|v| {
                        listed(v)
                            .into_iter()
                            .map(|scheme| scheme.trim_end_matches(':').to_string())
                            .collect::<Vec<_>>()
                    })),
                );
                if record.kind == "plugin" {
                    entry.insert(
                        "parent".into(),
                        json!(take("parent").map(|v| hex_tail(v).0)),
                    );
                    let point_record = take("EP").map(|v| hex_tail(v).0);
                    let point = take("raw EPID").map(str::to_string).or(point_record);
                    entry.insert("extension_point".into(), json!(point));
                    take("EPNAME");
                }
                take("displayName");
                take("name");
            }
            "claim" => {
                if let Some(bundle) = take("bundle") {
                    let (name, hex) = hex_tail(bundle);
                    entry.insert("application".into(), json!(name));
                    if let Some((path, identifier)) =
                        hex.as_deref().and_then(|hex| bundles.get(hex))
                    {
                        entry.insert("application_path".into(), json!(path));
                        entry.insert("application_identifier".into(), json!(identifier));
                    }
                }
                entry.insert("rank".into(), json!(take("rank")));
                entry.insert("roles".into(), json!(take("roles").map(words)));
                entry.insert("bindings".into(), json!(take("bindings").map(listed)));
                if let Some(value) = take("flags") {
                    flags.extend(words(value));
                }
            }
            "handlerpref" => {
                entry.insert("url_scheme".into(), json!(take("URL scheme")));
                entry.insert("bindings".into(), json!(take("content type").map(listed)));
                for role in ["all roles", "editor", "viewer", "shell"] {
                    if let Some(handler) = take(role) {
                        entry.insert("handler".into(), json!(handler));
                        entry.insert("roles".into(), json!([role.trim_end_matches(" roles")]));
                        break;
                    }
                }
            }
            "container" => {
                entry.insert("path".into(), json!(take("path").map(|v| hex_tail(v).0)));
                entry.insert(
                    "disk_image".into(),
                    json!(take("disk image").map(|v| hex_tail(v).0)),
                );
                entry.insert("mount_state".into(), json!(take("state")));
                if let Some(value) = take("flags") {
                    flags.extend(words(value));
                }
            }
            _ => {}
        }
        if !flags.is_empty() {
            entry.insert("flags".into(), json!(flags));
        }
        let other: Map<String, Value> = record
            .keys
            .iter()
            .filter(|(key, _)| !used.contains(key) && !IGNORED.contains(key))
            .map(|(key, value)| {
                let value: String = value.chars().take(200).collect();
                (key.to_string(), json!(value))
            })
            .collect();
        entry.insert(
            "other_keys".into(),
            if other.is_empty() {
                Value::Null
            } else {
                Value::Object(other)
            },
        );
        out.push(Value::Object(entry));
    }
    out
}

pub struct LaunchServices;

impl LiveCollector for LaunchServices {
    fn artifact_id(&self) -> &'static str {
        "launch_services"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        native::registrations()
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;

    const LSREGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister";

    fn run(program: &str, args: &[&str]) -> Result<String, LiveError> {
        let answer = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|source| LiveError::Command {
                command: format!("{program} {}", args.join(" ")),
                source,
            })?;
        if !answer.status.success() {
            return Err(LiveError::Failed(format!(
                "{program} {} ended with {}: {}",
                args.join(" "),
                answer.status,
                String::from_utf8_lossy(&answer.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&answer.stdout).into_owned())
    }

    /// The people signed in, by number, from launchd's list of domains:
    /// the accounts macOS gives numbers from 500, not the system's own
    /// service accounts, which have a domain each and a store of nothing.
    fn signed_in() -> Vec<u32> {
        let Ok(printed) = run("/bin/launchctl", &["print", "system"]) else {
            return Vec::new();
        };
        let mut uids: Vec<u32> = crate::mac_launchd::user_domains(&printed)
            .iter()
            .filter_map(|domain| domain.strip_prefix("user/")?.parse().ok())
            .filter(|uid| *uid >= 500)
            .collect();
        uids.sort_unstable();
        uids.dedup();
        uids
    }

    fn id(flag: &str, uid: u32) -> Option<String> {
        run("/usr/bin/id", &[flag, &uid.to_string()])
            .ok()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
    }

    /// The dump of one person's store. The store is found by the user
    /// the program runs as, so the program is run as that user, in that
    /// user's session; run as root it would give root's store again.
    ///
    /// Only root may move into another person's session. So root does
    /// that as root, and gives up its rights for the person's inside it.
    /// Giving them up first, as was done, works only from a terminal the
    /// person opened, which is in their session already: from a service
    /// or a remote login the move is refused, "Could not switch to audit
    /// session", and the person's store was not read at all.
    fn dump(uid: u32, own: u32) -> Result<String, LiveError> {
        if uid == own {
            return run(LSREGISTER, &["-dump"]);
        }
        if own == 0 {
            let person = format!("#{uid}");
            let inside = dumped(
                uid,
                std::process::Command::new("/bin/launchctl").args([
                    "asuser",
                    &uid.to_string(),
                    "/usr/bin/sudo",
                    "-n",
                    "-u",
                    &person,
                    LSREGISTER,
                    "-dump",
                ]),
            );
            if inside.is_ok() {
                return inside;
            }
        }
        use std::os::unix::process::CommandExt;
        let gid: u32 = id("-g", uid).and_then(|g| g.parse().ok()).unwrap_or(20);
        dumped(
            uid,
            std::process::Command::new("/bin/launchctl")
                .args(["asuser", &uid.to_string(), LSREGISTER, "-dump"])
                .uid(uid)
                .gid(gid),
        )
    }

    fn dumped(uid: u32, command: &mut std::process::Command) -> Result<String, LiveError> {
        let answer = command.output().map_err(|source| LiveError::Command {
            command: format!("launchctl asuser {uid} lsregister -dump"),
            source,
        })?;
        if !answer.status.success() {
            return Err(LiveError::Failed(format!(
                "lsregister -dump as user {uid} ended with {}: {}",
                answer.status,
                String::from_utf8_lossy(&answer.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&answer.stdout).into_owned())
    }

    pub fn registrations() -> Result<Vec<Value>, LiveError> {
        let mut out = Vec::new();
        let own = unsafe { libc::getuid() };
        // Each person signed in, and whoever runs the agent: root's own
        // store, when it is root, is where what was run with sudo was
        // registered.
        let mut uids = signed_in();
        if !uids.contains(&own) {
            uids.insert(0, own);
        }
        let mut failures = Vec::new();
        for uid in uids {
            let user = id("-nu", uid);
            match dump(uid, own) {
                Ok(dump) => out.extend(entries(&dump, Some(uid), user.as_deref())),
                Err(why) => {
                    let mut entry = blank("application", Some(uid), user.as_deref());
                    entry.insert("error".into(), json!(why.to_string()));
                    out.push(Value::Object(entry));
                    failures.push(why.to_string());
                }
            }
        }
        if out.iter().all(|entry| !entry["error"].is_null()) {
            return Err(LiveError::Failed(failures.join("; ")));
        }
        Ok(out)
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;

    pub fn registrations() -> Result<Vec<Value>, LiveError> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUMP: &str = "Checking data integrity...\n...done.\nDatabase is seeded.\nStatus:                     Preferences are loaded.\nPath:                       /var/folders/ab/cd/0/com.apple.LaunchServices.dv/com.apple.LaunchServices-3028-v2.csstore\n0x00000000 00000000:\t6264736c 0200a702\n+++++++++++++++ Memory by Table ++++++++++++++++\n<array>:                        848624 (    849 KB) 17718 units\n--------------------------------------------------------------------------------\nbundle id:                  Helper (0x198)\nclass:                      kLSBundleClassApplication (0x2)\ncontainer:                  / (0x4)\nmount state:                mounted\nMach-O UUIDs:               0DD55B1D-A1F8-3FB7-AC1D-1C3C7CC4F546, 78E2B361-2B23-30EB-8356-79A18189B1C4\nsequenceNum:                408\npath:                       /Applications/Helper.app (0x998)\ndirectory:                  /Applications\nname:                       Helper\nlocalizedShortNames:        \"ar\" = \"Helper\", \"Base\" = ?\nteamID:                     ABCDE12345\nidentifier:                 org.example.helper\ncanonical id:               org.example.helper-canonical\nversion:                    518.0 ({length = 32, bytes = 0x06020000 00000000 ... 00000000 00})\nversionString:              518\ndisplayVersion:             1.7\nmod date:                   2024-07-17 06:49 (POSIX 1721213367, \u{1d6e5} 2yrs 5mths)\nreg date:                   2026-12-12 11:45 (POSIX 1797093929, \u{1d6e5} 1wk 1day)\nrec mod date:               2026-12-12 11:46 (POSIX 1797093989, \u{1d6e5} 1wk 1day)\ntype code:                  'APPL' (4150504c)\nbundle flags:               ui-element (0000000000000004)\nplist flags:                launch-with-label  has-custom-bindings (0000000000010080)\nslices:                     x86_64  arm64e (0000000000000108)\nitem flags:                 package  application  container  native-app (0000000000000c81)\niconDict:                   1 values (5480 (0x1568))\n                            {\n                                CFBundlePrimaryIcon =     {\n                                };\n                            }\nexecutable:                 Contents/MacOS/Helper\ninode:                      320739 (1152921500312200419)\nmin version:                12.7 ({length = 32, bytes = 0x0c000000 00000000 07000000 00000000 ... 00000000 000})\nclaimed schemes:            helper:, helper-open:\n--------------------------------------------------------------------------------\nbundle id:                  Gone (0x7a4)\nclass:                      kLSBundleClassApplication (0x2)\ncontainer:                  /Volumes/Tools (0x10)\nmount state:                not mounted\npath:                       /Volumes/Tools/Gone.app (0x1294)\nidentifier:                 org.example.gone\nreg date:                   2026-12-13 20:31 (POSIX 1797211862, \u{1d6e5} 6days)\n--------------------------------------------------------------------------------\nclaim id:                   Helper Document (0x4bbc)\nlocalizedNames:             \"English\" = ?, \"LSDefaultLocalizedValue\" = \"Helper Document\"\nrank:                       Owner\nbundle:                     Helper (0x198)\nflags:                      doc-type  resolves-icloud-conflicts (0000000000000224)\nroles:                      Editor (0000000000000004)\nbindings:                   .hlp, org.example.helper-document\n--------------------------------------------------------------------------------\nclaim id:                   helper (0x4bc0)\nrank:                       Default\nbundle:                     Nobody (0xffff)\nroles:                      Viewer (0000000000000002)\nbindings:                   helper\n--------------------------------------------------------------------------------\ntype id:                    public.fax (0x1c30)\nbundle:                     CoreTypes (0x234)\nuti:                        public.fax\n--------------------------------------------------------------------------------\nhandlerpref id:             helper (0x38)\nURL scheme:                 helper\nall roles:                  org.example.helper\n\nhandlerpref id:             org.example.helper-document (0x3c)\ncontent type:               org.example.helper-document\nviewer:                     org.example.viewer\n--------------------------------------------------------------------------------\ncontainer id:               /Volumes/Tools (0x10)\npath:                       /Volumes/Tools (0x116c)\ndisk image:                 /Users/ada/Downloads/Tools.dmg (0x1170)\nflags:                      local  disk-image (0000000000000005)\nstate:                      not mounted\n\ncontainer id:               / (0x4)\npath:                       / (0x8)\nflags:                      local  boot (0000000000000003)\nstate:                      mounted\n--------------------------------------------------------------------------------\nplugin id:                  HelperExtension (0x1c0)\ncontainer:                  / (0x4)\nmount state:                mounted\nisOnRootVolume:             true\nisSystemManaged:            false\nMach-O UUIDs:               7FD0D12E-2659-39D9-9761-DBA3B560BCBC\nplatform:                   native\nslices:                     x86_64 (0000000000000008)\nidentifier:                 org.example.helper.extension\nbundleID:                   org.example.helper.extension\nteamID:                     ABCDE12345\nname:                       HelperExtension\ndisplayName:                Helper\npath:                       /Applications/Helper.app/Contents/PlugIns/HelperExtension.appex\ndirectory:                  /Applications/Helper.app/Contents/PlugIns\nEP:                         com.apple.share-services (0x414)\nraw EPID:                   com.apple.share-services\nparent:                     Helper (0x198)\n";

    fn of<'a>(entries: &'a [Value], record: &str, name: &str) -> &'a Value {
        entries
            .iter()
            .find(|e| e["record"] == record && e["name"] == name)
            .unwrap_or_else(|| panic!("{record} {name}"))
    }

    #[test]
    fn each_kind_of_record_is_read_and_the_rest_passed_over() {
        let entries = entries(DUMP, Some(501), Some("ada"));
        forensickle_parsers::assert_declared_fields(
            "launch_services",
            LaunchServices.fields(),
            &entries,
        );
        // Two applications, two claims, two handler preferences, two
        // containers and a plugin; the type and the store's own state
        // are not records given.
        assert_eq!(entries.len(), 9, "{entries:#?}");
        let helper = of(&entries, "application", "Helper");
        assert_eq!(
            (&helper["uid"], &helper["username"], &helper["record_id"]),
            (&json!(501), &json!("ada"), &json!("0x198"))
        );
        assert_eq!(
            (&helper["identifier"], &helper["path"], &helper["directory"]),
            (
                &json!("org.example.helper"),
                &json!("/Applications/Helper.app"),
                &json!("/Applications")
            )
        );
        assert_eq!(
            (
                &helper["version"],
                &helper["display_version"],
                &helper["team_id"]
            ),
            (&json!("518"), &json!("1.7"), &json!("ABCDE12345"))
        );
        assert_eq!(
            helper["uuids"],
            json!([
                "0DD55B1D-A1F8-3FB7-AC1D-1C3C7CC4F546",
                "78E2B361-2B23-30EB-8356-79A18189B1C4"
            ])
        );
        assert_eq!(helper["class"], "kLSBundleClassApplication");
        assert_eq!(
            (
                &helper["modified"],
                &helper["registered"],
                &helper["record_modified"]
            ),
            (
                &json!(1_721_213_367_000i64),
                &json!(1_797_093_929_000i64),
                &json!(1_797_093_989_000i64)
            )
        );
        assert_eq!(
            (
                &helper["container"],
                &helper["mount_state"],
                &helper["min_version"]
            ),
            (&json!("/"), &json!("mounted"), &json!("12.7"))
        );
        assert_eq!(helper["architectures"], json!(["x86_64", "arm64e"]));
        assert_eq!(helper["inode"], 320739);
        assert_eq!(helper["executable"], "Contents/MacOS/Helper");
        assert_eq!(helper["url_schemes"], json!(["helper", "helper-open"]));
        let flags = helper["flags"].as_array().unwrap();
        for word in ["ui-element", "package", "application", "launch-with-label"] {
            assert!(flags.iter().any(|f| f == word), "{word}");
        }
        // What the store wrote that is not named is kept, and the noise
        // is not.
        assert_eq!(
            helper["other_keys"],
            json!({"canonical id": "org.example.helper-canonical"})
        );

        let gone = of(&entries, "application", "Gone");
        assert_eq!(
            (&gone["mount_state"], &gone["path"], &gone["modified"]),
            (
                &json!("not mounted"),
                &json!("/Volumes/Tools/Gone.app"),
                &Value::Null
            )
        );

        let claim = of(&entries, "claim", "Helper Document");
        assert_eq!(
            (
                &claim["application"],
                &claim["application_path"],
                &claim["application_identifier"]
            ),
            (
                &json!("Helper"),
                &json!("/Applications/Helper.app"),
                &json!("org.example.helper")
            )
        );
        assert_eq!(
            (&claim["rank"], &claim["roles"], &claim["bindings"]),
            (
                &json!("Owner"),
                &json!(["Editor"]),
                &json!([".hlp", "org.example.helper-document"])
            )
        );
        assert_eq!(
            claim["flags"],
            json!(["doc-type", "resolves-icloud-conflicts"])
        );
        // A claim of a bundle the dump has no record of is given without
        // the application's path.
        let orphan = of(&entries, "claim", "helper");
        assert_eq!(
            (&orphan["application"], &orphan["application_path"]),
            (&json!("Nobody"), &Value::Null)
        );

        let scheme = of(&entries, "handler_preference", "helper");
        assert_eq!(
            (&scheme["url_scheme"], &scheme["handler"], &scheme["roles"]),
            (
                &json!("helper"),
                &json!("org.example.helper"),
                &json!(["all"])
            )
        );
        let kind = of(
            &entries,
            "handler_preference",
            "org.example.helper-document",
        );
        assert_eq!(
            (&kind["bindings"], &kind["handler"], &kind["roles"]),
            (
                &json!(["org.example.helper-document"]),
                &json!("org.example.viewer"),
                &json!(["viewer"])
            )
        );

        let tools = of(&entries, "container", "/Volumes/Tools");
        assert_eq!(
            (&tools["path"], &tools["disk_image"], &tools["mount_state"]),
            (
                &json!("/Volumes/Tools"),
                &json!("/Users/ada/Downloads/Tools.dmg"),
                &json!("not mounted")
            )
        );
        assert_eq!(tools["flags"], json!(["local", "disk-image"]));
        let root = of(&entries, "container", "/");
        assert_eq!(
            (&root["disk_image"], &root["mount_state"]),
            (&Value::Null, &json!("mounted"))
        );

        let plugin = of(&entries, "plugin", "HelperExtension");
        assert_eq!(
            (
                &plugin["identifier"],
                &plugin["parent"],
                &plugin["extension_point"]
            ),
            (
                &json!("org.example.helper.extension"),
                &json!("Helper"),
                &json!("com.apple.share-services")
            )
        );
        assert_eq!(
            plugin["other_keys"],
            json!({"isOnRootVolume": "true", "isSystemManaged": "false"})
        );
    }

    #[test]
    fn the_pieces_of_a_line_are_read_as_written() {
        assert_eq!(
            hex_tail("System Information (0xf14)"),
            ("System Information".to_string(), Some("0xf14".to_string()))
        );
        assert_eq!(hex_tail("plain"), ("plain".to_string(), None));
        assert_eq!(hex_tail("odd (0xzz)"), ("odd (0xzz)".to_string(), None));
        assert_eq!(
            posix("2026-12-12 11:45 (POSIX 1797093929, x)"),
            Some(1_797_093_929_000)
        );
        assert_eq!(posix("never"), None);
        assert_eq!(words("a  b-c (0000000000000005)"), ["a", "b-c"]);
        assert_eq!(listed("x, y,, z"), ["x", "y", "z"]);
        assert_eq!(before_paren("12.6 ({length = 32})"), "12.6");
        assert!(is_record_start("bundle id:  Foo (0x1)").is_some());
        assert!(is_record_start("Mach-O UUIDs: x").is_none());
        assert!(is_record_start("path: /a").is_none());
        assert!(entries("", None, None).is_empty());
    }
}
