//! Three short lists a user's hive keeps of where they went by hand:
//! addresses typed into Internet Explorer, machines connected to by remote
//! desktop, and the archives and folders an archiver was used on.
//!
//! `typed_urls` reads `Software\Microsoft\Internet Explorer\TypedURLs`: the
//! addresses typed or pasted into the address bar of Internet Explorer,
//! and of Explorer where an address was typed there, `url1` the most
//! recent. `TypedURLsTime` beside it holds a time for each, under the same
//! name.
//!   source, hive_state   the hive, and whether its logs had to be replayed
//!   user, user_sid       whose hive it is
//!   key_path, key_last_write
//!   value_name           `url1` and so on
//!   position             the number in the name: 1 is the most recent
//!   url                  what was typed
//!   typed_at             when, where the hive has a time for it
//!   last_used            the key's last write, for the most recent entry
//!                        only
//!
//! `rdp_connections` reads `Software\Microsoft\Terminal Server Client`:
//! the machines this user connected to with the remote desktop client.
//! `Default` lists the last ten by name or address, `MRU0` the most
//! recent; `Servers` has a key for each machine ever connected to, with
//! the user name last given for it. An entry is a machine, from either or
//! both.
//!   source, hive_state, user, user_sid
//!   key_path             the client's key
//!   host                 the machine, as it was typed
//!   value_name, mru_position
//!                        where it is in the list of the last ten: `MRU0`
//!                        and 0 for the most recent. Empty for a machine
//!                        that has dropped off the list, or was removed
//!                        from it
//!   username_hint        the user name last given for the machine
//!   cert_hash            the machine's certificate, as the client kept it
//!                        when the user chose to trust it
//!   server_last_write    when the machine's own key was last written:
//!                        when a user name was last kept for it
//!   list_last_write      when the list of the last ten was last written
//!   last_used            the list's last write, for the most recent entry
//!                        only
//!   local_devices        which of this machine's drives and devices the
//!                        user agreed to share with that one, as the
//!                        client's number
//!
//! `archiver_history` reads what 7-Zip, WinRAR and WinZip keep of the
//! archives and folders they were used on. Each keeps its lists for the
//! user's convenience; what is here was opened, made or unpacked by hand.
//!   source, hive_state, user, user_sid
//!   program              `7-Zip`, `WinRAR` or `WinZip`
//!   list                 `archives` (archives opened or made),
//!                        `archive_names` (names typed for a new archive),
//!                        `extraction_folders` (where archives were
//!                        unpacked to), `folders` (folders gone to in the
//!                        program's own file manager), `copy_destinations`
//!                        (where files were copied or moved to from it),
//!                        `panel` (the folder each of its panels was left
//!                        in). A list of a kind not known is named as its
//!                        key is
//!   key_path, key_last_write, value_name
//!   position             the entry's place in its list, the lowest the
//!                        most recent. Empty where the list has no order
//!   path                 the archive or folder
//!   last_used            the key's last write, for the first entry of a
//!                        list that is the only one in its key
//!
//! `applet_history` reads the lists that four programs of Windows' own
//! keep in the same way: the consoles opened in the Management Console,
//! the files opened in Paint and in WordPad, and where the Registry Editor
//! was left. Its fields are those of `archiver_history`.
//!   program              `Management Console`, `Paint`, `WordPad` or
//!                        `Registry Editor`
//!   list                 `recent_files`; for the Registry Editor,
//!                        `last_key` (the key it was showing when it was
//!                        last closed) and `favorites` (keys the user
//!                        marked, `value_name` the name given to each)
//!   position             the number in the value's name: 1 is the most
//!                        recent
//!   path                 the file, or the key
//!   last_used            the key's last write, for the most recent file
//!                        of a list, and for `last_key`: the Registry
//!                        Editor writes it as it closes
//!
//! The registry keeps one time for a key, not one for each value.

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::explorer::{user_hives, UserHive};
use crate::hive::{self, filetime_ms, Key};
use crate::services::utf16;
use crate::{ParseError, Parser, SourceFile};

/// The number a value's name ends in: `url12` gives 12.
pub(crate) fn number_in(name: &str) -> Option<u64> {
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
    name[stem.len()..].parse().ok()
}

/// A time kept as eight bytes of a value. Zero is no time.
pub(crate) fn time_in(data: &[u8]) -> Option<i64> {
    let ticks = u64::from_le_bytes(data.get(..8)?.try_into().ok()?);
    (ticks > 0).then(|| filetime_ms(ticks))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct TypedUrls;

const TYPED_URLS: &str = r"Software\Microsoft\Internet Explorer\TypedURLs";
const TYPED_URLS_TIME: &str = r"Software\Microsoft\Internet Explorer\TypedURLsTime";

const TYPED_URL_FIELDS: [&str; 11] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "key_path",
    "key_last_write",
    "value_name",
    "position",
    "url",
    "typed_at",
    "last_used",
];

impl Parser for TypedUrls {
    fn artifact_id(&self) -> &'static str {
        "typed_urls"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &TYPED_URL_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let open = |path: &str| user.hive.open(path).map_err(|e| user.malformed(e));
            let Some(key) = open(TYPED_URLS)? else {
                continue;
            };
            let mut times: HashMap<String, i64> = HashMap::new();
            if let Some(key) = open(TYPED_URLS_TIME)? {
                for value in key.values().map_err(|e| user.malformed(e))? {
                    if let Some(time) = time_in(&value.data) {
                        times.insert(value.name.to_ascii_lowercase(), time);
                    }
                }
            }
            let written = key.last_write();
            let mut found: Vec<(Option<u64>, hive::Value)> = key
                .values()
                .map_err(|e| user.malformed(e))?
                .into_iter()
                .map(|value| {
                    let lower = value.name.to_ascii_lowercase();
                    let position = lower.strip_prefix("url").and_then(|n| n.parse().ok());
                    (position, value)
                })
                .collect();
            found.sort_by_key(|(position, _)| position.unwrap_or(u64::MAX));
            for (position, value) in found {
                let mut entry = user.entry(&TYPED_URL_FIELDS);
                entry.insert("key_path".into(), json!(TYPED_URLS));
                entry.insert("key_last_write".into(), json!(written));
                entry.insert("value_name".into(), json!(value.name));
                entry.insert("position".into(), json!(position));
                entry.insert("url".into(), json!(value.string()));
                entry.insert(
                    "typed_at".into(),
                    json!(times.get(&value.name.to_ascii_lowercase())),
                );
                entry.insert(
                    "last_used".into(),
                    json!((position == Some(1)).then_some(written)),
                );
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

pub struct RdpConnections;

const RDP_CLIENT: &str = r"Software\Microsoft\Terminal Server Client";

const RDP_FIELDS: [&str; 14] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "key_path",
    "host",
    "value_name",
    "mru_position",
    "username_hint",
    "cert_hash",
    "server_last_write",
    "list_last_write",
    "last_used",
    "local_devices",
];

/// A machine connected to, as the list and its own key have it.
#[derive(Default)]
struct Machine {
    host: String,
    value_name: Option<String>,
    position: Option<u64>,
    username_hint: Option<String>,
    cert_hash: Option<String>,
    server_written: Option<i64>,
}

impl Parser for RdpConnections {
    fn artifact_id(&self) -> &'static str {
        "rdp_connections"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &RDP_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let malformed = |e| user.malformed(e);
            let Some(root) = user.hive.open(RDP_CLIENT).map_err(malformed)? else {
                continue;
            };
            let mut machines: Vec<Machine> = Vec::new();
            let mut list_written = None;
            if let Some(list) = root.subkey("Default").map_err(malformed)? {
                list_written = Some(list.last_write());
                for value in list.values().map_err(malformed)? {
                    let lower = value.name.to_ascii_lowercase();
                    let Some(position) = lower.strip_prefix("mru").and_then(|n| n.parse().ok())
                    else {
                        continue;
                    };
                    let Some(host) = value.string() else {
                        continue;
                    };
                    machines.push(Machine {
                        host,
                        value_name: Some(value.name),
                        position: Some(position),
                        ..Machine::default()
                    });
                }
                machines.sort_by_key(|machine| machine.position);
            }
            if let Some(servers) = root.subkey("Servers").map_err(malformed)? {
                for server in servers.subkeys().map_err(malformed)? {
                    let host = server.name();
                    let values = server.values().map_err(malformed)?;
                    let named =
                        |name: &str| values.iter().find(|v| v.name.eq_ignore_ascii_case(name));
                    let index = match machines
                        .iter()
                        .position(|machine| machine.host.eq_ignore_ascii_case(&host))
                    {
                        Some(index) => index,
                        None => {
                            machines.push(Machine {
                                host,
                                ..Machine::default()
                            });
                            machines.len() - 1
                        }
                    };
                    let machine = &mut machines[index];
                    machine.username_hint = named("UsernameHint").and_then(hive::Value::string);
                    machine.cert_hash = named("CertHash").map(|value| hex(&value.data));
                    machine.server_written = server.last_write();
                }
            }
            let mut devices: HashMap<String, u64> = HashMap::new();
            if let Some(key) = root.subkey("LocalDevices").map_err(malformed)? {
                for value in key.values().map_err(malformed)? {
                    if let Some(number) = value.number() {
                        devices.insert(value.name.to_lowercase(), number);
                    }
                }
            }
            for machine in machines {
                let mut entry = user.entry(&RDP_FIELDS);
                entry.insert("key_path".into(), json!(RDP_CLIENT));
                entry.insert(
                    "local_devices".into(),
                    json!(devices.get(&machine.host.to_lowercase())),
                );
                entry.insert("host".into(), json!(machine.host));
                entry.insert("value_name".into(), json!(machine.value_name));
                entry.insert("mru_position".into(), json!(machine.position));
                entry.insert("username_hint".into(), json!(machine.username_hint));
                entry.insert("cert_hash".into(), json!(machine.cert_hash));
                entry.insert("server_last_write".into(), json!(machine.server_written));
                entry.insert(
                    "list_last_write".into(),
                    json!(machine.position.and(list_written)),
                );
                entry.insert(
                    "last_used".into(),
                    json!((machine.position == Some(0))
                        .then_some(list_written)
                        .flatten()),
                );
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

pub struct ArchiverHistory;

const ARCHIVER_FIELDS: [&str; 12] = [
    "source",
    "hive_state",
    "user",
    "user_sid",
    "program",
    "list",
    "key_path",
    "key_last_write",
    "value_name",
    "position",
    "path",
    "last_used",
];

const SEVEN_ZIP: &str = r"Software\7-Zip";
const WINRAR: &str = r"Software\WinRAR";
const WINZIP: &str = r"Software\Nico Mak Computing\WinZip";

/// 7-Zip's lists: the key under its own, the value, and what it lists.
/// Each is one value holding every entry, the most recent first.
const SEVEN_ZIP_LISTS: [(&str, &str, &str); 4] = [
    ("Compression", "ArcHistory", "archives"),
    ("Extraction", "PathHistory", "extraction_folders"),
    ("FM", "FolderHistory", "folders"),
    ("FM", "CopyHistory", "copy_destinations"),
];

/// One entry of a list.
struct Listed<'a> {
    program: &'static str,
    list: &'a str,
    key_path: &'a str,
    written: Option<i64>,
    value_name: &'a str,
    position: Option<u64>,
    path: String,
    /// Whether the key's last write can be tied to this entry.
    newest: bool,
}

fn listed(user: &UserHive<'_>, found: Listed<'_>, entries: &mut Vec<Value>) {
    let mut entry = user.entry(&ARCHIVER_FIELDS);
    entry.insert("program".into(), json!(found.program));
    entry.insert("list".into(), json!(found.list));
    entry.insert("key_path".into(), json!(found.key_path));
    entry.insert("key_last_write".into(), json!(found.written));
    entry.insert("value_name".into(), json!(found.value_name));
    entry.insert("position".into(), json!(found.position));
    entry.insert("path".into(), json!(found.path));
    entry.insert(
        "last_used".into(),
        json!(found.written.filter(|_| found.newest)),
    );
    entries.push(Value::Object(entry));
}

/// A key whose values are the entries, each named with its number.
fn numbered(
    user: &UserHive<'_>,
    program: &'static str,
    list: &str,
    key_path: &str,
    key: &Key<'_>,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    let mut found: Vec<(Option<u64>, hive::Value)> = key
        .values()
        .map_err(|e| user.malformed(e))?
        .into_iter()
        .filter(|value| !value.name.to_ascii_lowercase().starts_with("mrulist"))
        .map(|value| (number_in(&value.name), value))
        .collect();
    found.sort_by_key(|(position, _)| position.unwrap_or(u64::MAX));
    let mut first = true;
    for (position, value) in found {
        let Some(path) = value.string() else {
            continue;
        };
        listed(
            user,
            Listed {
                program,
                list,
                key_path,
                written: key.last_write(),
                value_name: &value.name,
                position,
                path,
                newest: first && position.is_some(),
            },
            entries,
        );
        first = false;
    }
    Ok(())
}

impl Parser for ArchiverHistory {
    fn artifact_id(&self) -> &'static str {
        "archiver_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ARCHIVER_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let open = |path: &str| user.hive.open(path).map_err(|e| user.malformed(e));

            for (under, value_name, list) in SEVEN_ZIP_LISTS {
                let key_path = format!(r"{SEVEN_ZIP}\{under}");
                let Some(key) = open(&key_path)? else {
                    continue;
                };
                let values = key.values().map_err(|e| user.malformed(e))?;
                let Some(value) = values
                    .iter()
                    .find(|value| value.name.eq_ignore_ascii_case(value_name))
                else {
                    continue;
                };
                // The file manager's two lists share a key, so its time is
                // of whichever was written last.
                let alone = under != "FM";
                let text = utf16(&value.data);
                for (index, path) in text.split('\0').filter(|p| !p.is_empty()).enumerate() {
                    listed(
                        &user,
                        Listed {
                            program: "7-Zip",
                            list,
                            key_path: &key_path,
                            written: key.last_write(),
                            value_name: &value.name,
                            position: Some(index as u64),
                            path: path.to_string(),
                            newest: alone && index == 0,
                        },
                        &mut entries,
                    );
                }
            }
            let key_path = format!(r"{SEVEN_ZIP}\FM");
            if let Some(key) = open(&key_path)? {
                for value in key.values().map_err(|e| user.malformed(e))? {
                    if !value.name.to_ascii_lowercase().starts_with("panelpath") {
                        continue;
                    }
                    let Some(path) = value.string().filter(|path| !path.is_empty()) else {
                        continue;
                    };
                    listed(
                        &user,
                        Listed {
                            program: "7-Zip",
                            list: "panel",
                            key_path: &key_path,
                            written: key.last_write(),
                            value_name: &value.name,
                            position: None,
                            path,
                            newest: false,
                        },
                        &mut entries,
                    );
                }
            }

            let key_path = format!(r"{WINRAR}\ArcHistory");
            if let Some(key) = open(&key_path)? {
                numbered(&user, "WinRAR", "archives", &key_path, &key, &mut entries)?;
            }
            let edits = format!(r"{WINRAR}\DialogEditHistory");
            if let Some(key) = open(&edits)? {
                for list in key.subkeys().map_err(|e| user.malformed(e))? {
                    let name = list.name();
                    let key_path = format!(r"{edits}\{name}");
                    let kind = match name.to_ascii_lowercase().as_str() {
                        "arcname" => "archive_names",
                        "extrpath" => "extraction_folders",
                        _ => name.as_str(),
                    };
                    numbered(&user, "WinRAR", kind, &key_path, &list, &mut entries)?;
                }
            }

            let recent = format!(r"{WINZIP}\mru");
            if let Some(key) = open(&recent)? {
                for list in key.subkeys().map_err(|e| user.malformed(e))? {
                    let name = list.name();
                    let key_path = format!(r"{recent}\{name}");
                    numbered(
                        &user,
                        "WinZip",
                        &name.to_ascii_lowercase(),
                        &key_path,
                        &list,
                        &mut entries,
                    )?;
                }
            }
            for (under, list) in [("filemenu", "archives"), ("extract", "extraction_folders")] {
                let key_path = format!(r"{WINZIP}\{under}");
                if let Some(key) = open(&key_path)? {
                    numbered(&user, "WinZip", list, &key_path, &key, &mut entries)?;
                }
            }
        }
        Ok(entries)
    }
}

pub struct AppletHistory;

const CONSOLE: &str = r"Software\Microsoft\Microsoft Management Console\Recent File List";
const APPLETS: &str = r"Software\Microsoft\Windows\CurrentVersion\Applets";

impl Parser for AppletHistory {
    fn artifact_id(&self) -> &'static str {
        "applet_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ARCHIVER_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for user in user_hives(sources)? {
            let open = |path: &str| user.hive.open(path).map_err(|e| user.malformed(e));
            let lists = [
                ("Management Console", CONSOLE.to_string()),
                ("Paint", format!(r"{APPLETS}\Paint\Recent File List")),
                ("WordPad", format!(r"{APPLETS}\Wordpad\Recent File List")),
            ];
            for (program, key_path) in lists {
                if let Some(key) = open(&key_path)? {
                    numbered(
                        &user,
                        program,
                        "recent_files",
                        &key_path,
                        &key,
                        &mut entries,
                    )?;
                }
            }
            let key_path = format!(r"{APPLETS}\Regedit");
            if let Some(key) = open(&key_path)? {
                let values = key.values().map_err(|e| user.malformed(e))?;
                let last = values
                    .iter()
                    .find(|value| value.name.eq_ignore_ascii_case("LastKey"));
                if let Some(path) = last.and_then(|value| value.string()) {
                    listed(
                        &user,
                        Listed {
                            program: "Registry Editor",
                            list: "last_key",
                            key_path: &key_path,
                            written: key.last_write(),
                            value_name: "LastKey",
                            position: None,
                            path,
                            newest: true,
                        },
                        &mut entries,
                    );
                }
            }
            let key_path = format!(r"{APPLETS}\Regedit\Favorites");
            if let Some(key) = open(&key_path)? {
                for value in key.values().map_err(|e| user.malformed(e))? {
                    let Some(path) = value.string() else {
                        continue;
                    };
                    listed(
                        &user,
                        Listed {
                            program: "Registry Editor",
                            list: "favorites",
                            key_path: &key_path,
                            written: key.last_write(),
                            value_name: &value.name,
                            position: None,
                            path,
                            newest: false,
                        },
                        &mut entries,
                    );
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

    #[test]
    fn what_windows_own_programs_opened_and_where_the_registry_editor_was_left() {
        let mut b = Builder::new();
        let consoles = [
            b.value("File2", Data::Text(r"C:\Windows\System32\services.msc")),
            b.value("File1", Data::Text(r"C:\Windows\System32\compmgmt.msc")),
        ];
        let consoles = b.key("Recent File List", MARCH, &consoles, &[]);
        let console = b.key("Microsoft Management Console", 0, &[], &[consoles]);
        let painted = b.value("File1", Data::Text(r"E:\scans\badge.png"));
        let painted = b.key("Recent File List", EARLIER, &[painted], &[]);
        let paint = b.key("Paint", 0, &[], &[painted]);
        let marked = b.value(
            "Run keys",
            Data::Text(r"Computer\HKEY_LOCAL_MACHINE\SOFTWARE\Run"),
        );
        let marked = b.key("Favorites", EARLIER, &[marked], &[]);
        let left = [
            b.value("View", Data::Raw(3, vec![1, 2, 3])),
            b.value(
                "LastKey",
                Data::Text(r"Computer\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services"),
            ),
        ];
        let editor = b.key("Regedit", MARCH, &left, &[marked]);
        let applets = b.key("Applets", 0, &[], &[paint, editor]);
        let version = b.key("CurrentVersion", 0, &[], &[applets]);
        let windows = b.key("Windows", 0, &[], &[version]);
        let microsoft = b.key("Microsoft", 0, &[], &[console, windows]);
        let software = b.key("Software", 0, &[], &[microsoft]);
        let root = b.key("ROOT", 0, &[], &[software]);
        let hive = SourceFile::from_bytes(r"C:\Users\analyst\NTUSER.DAT", b.finish(root, 1, 1));
        let entries = AppletHistory.parse(&[hive]).unwrap();
        crate::assert_declared_fields("applet_history", &ARCHIVER_FIELDS, &entries);
        let of = |program: &str, list: &str| -> Vec<&Value> {
            entries
                .iter()
                .filter(|e| e["program"] == program && e["list"] == list)
                .collect()
        };
        assert_eq!(entries.len(), 5);
        let consoles = of("Management Console", "recent_files");
        assert_eq!(consoles.len(), 2);
        assert_eq!(consoles[0]["path"], r"C:\Windows\System32\compmgmt.msc");
        assert_eq!(consoles[0]["value_name"], "File1");
        assert_eq!(consoles[0]["position"], 1);
        assert_eq!(consoles[0]["last_used"], MARCH_MS);
        assert_eq!(consoles[0]["user"], "analyst");
        assert_eq!(consoles[1]["path"], r"C:\Windows\System32\services.msc");
        assert_eq!(consoles[1]["last_used"], Value::Null);
        let painted = of("Paint", "recent_files");
        assert_eq!(painted.len(), 1);
        assert_eq!(painted[0]["path"], r"E:\scans\badge.png");
        let left = of("Registry Editor", "last_key");
        assert_eq!(left.len(), 1);
        assert_eq!(
            left[0]["path"],
            r"Computer\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services"
        );
        assert_eq!(left[0]["last_used"], MARCH_MS);
        assert_eq!(left[0]["position"], Value::Null);
        let marked = of("Registry Editor", "favorites");
        assert_eq!(marked.len(), 1);
        assert_eq!(marked[0]["value_name"], "Run keys");
        assert_eq!(
            marked[0]["path"],
            r"Computer\HKEY_LOCAL_MACHINE\SOFTWARE\Run"
        );
        assert_eq!(marked[0]["last_used"], Value::Null);
    }

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;
    /// An hour before.
    const EARLIER: u64 = MARCH - 36_000_000_000;

    fn strings(all: &[&str]) -> Data<'static> {
        let mut text = String::new();
        for one in all {
            text.push_str(one);
            text.push('\0');
        }
        Data::Raw(3, text.encode_utf16().flat_map(u16::to_le_bytes).collect())
    }

    fn ntuser() -> SourceFile {
        let mut b = Builder::new();
        // Typed addresses, the second with no time kept for it.
        let typed = [
            b.value("url2", Data::Text("http://intranet.example/payroll")),
            b.value("url1", Data::Text("https://files.example/upload")),
        ];
        let typed = b.key("TypedURLs", MARCH, &typed, &[]);
        let times = [
            b.value("url1", Data::Raw(3, MARCH.to_le_bytes().to_vec())),
            b.value("url2", Data::Raw(3, vec![0; 8])),
        ];
        let times = b.key("TypedURLsTime", MARCH, &times, &[]);
        let explorer = b.key("Internet Explorer", 0, &[], &[typed, times]);

        // Two machines in the list, one of them with a key of its own, and
        // one that has dropped off the list.
        let list = [
            b.value("MRU1", Data::Text("10.0.0.5")),
            b.value("MRU0", Data::Text("FILESRV01")),
        ];
        let list = b.key("Default", MARCH, &list, &[]);
        let hint = b.value("UsernameHint", Data::Text(r"LAB\administrator"));
        let cert = b.value("CertHash", Data::Raw(3, vec![0xAB, 0xCD, 0x01]));
        let first = b.key("filesrv01", EARLIER, &[hint, cert], &[]);
        let hint = b.value("UsernameHint", Data::Text("backup"));
        let gone = b.key("192.168.7.20", EARLIER, &[hint], &[]);
        let servers = b.key("Servers", 0, &[], &[first, gone]);
        let shared = b.value("FILESRV01", Data::Dword(0x4C));
        let devices = b.key("LocalDevices", 0, &[shared], &[]);
        let client = b.key("Terminal Server Client", 0, &[], &[list, servers, devices]);
        let microsoft = b.key("Microsoft", 0, &[], &[explorer, client]);

        let made = b.value(
            "ArcHistory",
            strings(&[r"E:\out\finance.7z", r"C:\Users\analyst\Desktop\old.zip"]),
        );
        let compression = b.key("Compression", MARCH, &[made], &[]);
        let unpacked = b.value("PathHistory", strings(&[r"C:\Temp\tools\"]));
        let extraction = b.key("Extraction", EARLIER, &[unpacked], &[]);
        let manager = [
            b.value("FolderHistory", strings(&[r"\\fileserver\finance$\"])),
            b.value("CopyHistory", strings(&[r"E:\out\"])),
            b.value("PanelPath0", Data::Text(r"E:\out\")),
            b.value("FlatViewArc0", Data::Dword(0)),
        ];
        let manager = b.key("FM", MARCH, &manager, &[]);
        let seven = b.key("7-Zip", 0, &[], &[compression, extraction, manager]);

        let opened = [
            b.value("1", Data::Text(r"C:\Users\analyst\Downloads\tools.rar")),
            b.value("0", Data::Text(r"E:\out\mail.rar")),
        ];
        let opened = b.key("ArcHistory", MARCH, &opened, &[]);
        let named = b.value("0", Data::Text("mail.rar"));
        let named = b.key("ArcName", MARCH, &[named], &[]);
        let to = b.value("0", Data::Text(r"C:\Temp\tools"));
        let to = b.key("ExtrPath", MARCH, &[to], &[]);
        let edits = b.key("DialogEditHistory", 0, &[], &[named, to]);
        let rar = b.key("WinRAR", 0, &[], &[opened, edits]);

        let zipped = [
            b.value("MRUList", Data::Text("0")),
            b.value("0", Data::Text(r"E:\out\photos.zip")),
        ];
        let zipped = b.key("archives", MARCH, &zipped, &[]);
        let recent = b.key("mru", 0, &[], &[zipped]);
        let out = b.value("extract0", Data::Text(r"C:\Temp\photos"));
        let out = b.key("extract", MARCH, &[out], &[]);
        let zip = b.key("WinZip", 0, &[], &[recent, out]);
        let maker = b.key("Nico Mak Computing", 0, &[], &[zip]);

        let software = b.key("Software", 0, &[], &[microsoft, seven, rar, maker]);
        let root = b.key("ROOT", 0, &[], &[software]);
        SourceFile::from_bytes(r"C:\Users\analyst\NTUSER.DAT", b.finish(root, 1, 1))
    }

    #[test]
    fn typed_addresses_carry_the_time_kept_for_each() {
        let entries = TypedUrls.parse(&[ntuser()]).unwrap();
        crate::assert_declared_fields("typed_urls", &TYPED_URL_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["url"], "https://files.example/upload");
        assert_eq!(entries[0]["position"], 1);
        assert_eq!(entries[0]["typed_at"], MARCH_MS);
        assert_eq!(entries[0]["last_used"], MARCH_MS);
        assert_eq!(entries[0]["user"], "analyst");
        // A time of nothing is no time.
        assert_eq!(entries[1]["value_name"], "url2");
        assert_eq!(entries[1]["typed_at"], Value::Null);
        assert_eq!(entries[1]["last_used"], Value::Null);
    }

    #[test]
    fn a_machine_connected_to_is_one_entry_from_the_list_and_its_own_key() {
        let entries = RdpConnections.parse(&[ntuser()]).unwrap();
        crate::assert_declared_fields("rdp_connections", &RDP_FIELDS, &entries);
        assert_eq!(entries.len(), 3);

        // The names differ in case between the list and the key.
        let first = &entries[0];
        assert_eq!(first["host"], "FILESRV01");
        assert_eq!(first["mru_position"], 0);
        assert_eq!(first["value_name"], "MRU0");
        assert_eq!(first["username_hint"], r"LAB\administrator");
        assert_eq!(first["cert_hash"], "abcd01");
        assert_eq!(first["last_used"], MARCH_MS);
        assert_eq!(first["list_last_write"], MARCH_MS);
        assert_eq!(first["server_last_write"], MARCH_MS - 3_600_000);
        assert_eq!(first["local_devices"], 0x4C);

        // In the list, with no key of its own.
        assert_eq!(entries[1]["host"], "10.0.0.5");
        assert_eq!(entries[1]["mru_position"], 1);
        assert_eq!(entries[1]["username_hint"], Value::Null);
        assert_eq!(entries[1]["server_last_write"], Value::Null);
        assert_eq!(entries[1]["last_used"], Value::Null);

        // Dropped off the list, and still known.
        assert_eq!(entries[2]["host"], "192.168.7.20");
        assert_eq!(entries[2]["mru_position"], Value::Null);
        assert_eq!(entries[2]["list_last_write"], Value::Null);
        assert_eq!(entries[2]["username_hint"], "backup");
    }

    #[test]
    fn each_archiver_s_lists_are_read_in_their_order() {
        let entries = ArchiverHistory.parse(&[ntuser()]).unwrap();
        crate::assert_declared_fields("archiver_history", &ARCHIVER_FIELDS, &entries);
        let of = |program: &str, list: &str| -> Vec<&Value> {
            entries
                .iter()
                .filter(|e| e["program"] == program && e["list"] == list)
                .collect()
        };

        let made = of("7-Zip", "archives");
        assert_eq!(made.len(), 2);
        assert_eq!(made[0]["path"], r"E:\out\finance.7z");
        assert_eq!(made[0]["position"], 0);
        assert_eq!(made[0]["last_used"], MARCH_MS);
        assert_eq!(made[1]["position"], 1);
        assert_eq!(made[1]["last_used"], Value::Null);
        assert_eq!(
            of("7-Zip", "extraction_folders")[0]["path"],
            r"C:\Temp\tools\"
        );
        // Two lists in one key: its time is not tied to either.
        let gone_to = of("7-Zip", "folders");
        assert_eq!(gone_to[0]["path"], r"\\fileserver\finance$\");
        assert_eq!(gone_to[0]["last_used"], Value::Null);
        assert_eq!(of("7-Zip", "copy_destinations")[0]["path"], r"E:\out\");
        let panel = of("7-Zip", "panel");
        assert_eq!(
            panel.len(),
            1,
            "a setting that is not a path is not an entry"
        );
        assert_eq!(panel[0]["value_name"], "PanelPath0");
        assert_eq!(panel[0]["position"], Value::Null);

        let opened = of("WinRAR", "archives");
        assert_eq!(opened[0]["path"], r"E:\out\mail.rar");
        assert_eq!(opened[0]["last_used"], MARCH_MS);
        assert_eq!(opened[1]["path"], r"C:\Users\analyst\Downloads\tools.rar");
        assert_eq!(of("WinRAR", "archive_names")[0]["path"], "mail.rar");
        assert_eq!(
            of("WinRAR", "extraction_folders")[0]["path"],
            r"C:\Temp\tools"
        );

        let zipped = of("WinZip", "archives");
        assert_eq!(zipped.len(), 1, "the order is not an entry");
        assert_eq!(zipped[0]["path"], r"E:\out\photos.zip");
        assert_eq!(
            of("WinZip", "extraction_folders")[0]["value_name"],
            "extract0"
        );
    }

    #[test]
    fn a_hive_without_the_keys_has_no_entries() {
        let mut b = Builder::new();
        let software = b.key("Software", 0, &[], &[]);
        let root = b.key("ROOT", 0, &[], &[software]);
        let hive = SourceFile::from_bytes(r"C:\Users\analyst\NTUSER.DAT", b.finish(root, 1, 1));
        let sources = [hive];
        assert!(TypedUrls.parse(&sources).unwrap().is_empty());
        assert!(RdpConnections.parse(&sources).unwrap().is_empty());
        assert!(ArchiverHistory.parse(&sources).unwrap().is_empty());
    }
}
