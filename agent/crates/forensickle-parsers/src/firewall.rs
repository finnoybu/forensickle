//! The Windows firewall's rules and settings, from the registry.
//!
//! The firewall keeps its rules in the SYSTEM hive, under each control
//! set's `Services\SharedAccess\Parameters\FirewallPolicy`, and rules set
//! by policy in the SOFTWARE hive, under
//! `Policies\Microsoft\WindowsFirewall`. A rule is one value: its name is
//! the rule's ID and its data the rule, as `Name=Value` parts with `|`
//! between them. A rule added to let a program in or out stays here until
//! it is removed, whether or not the program still exists.
//!
//! Beside the rules are the settings of each of the three profiles
//! (domain, private and public): whether the firewall is on, what it does
//! with what no rule covers, and whether and where it logs.
//!
//! One artifact holds both, told apart by `record`.
//!
//! Fields:
//!   source, hive_state   the hive, and whether its logs had to be replayed
//!   control_set, current_control_set
//!                        which control set, and whether it is the one in
//!                        use; empty for what policy set
//!   record               `rule` or `profile_setting`
//!   store                where the rule is kept: `local` (rules made on
//!                        the machine, by its user or its programs),
//!                        `group_policy`, `mdm`, `app_isolation` (rules
//!                        Windows makes for each packaged app),
//!                        `service_static` and `service_configurable`
//!                        (rules that hold Windows services to what they
//!                        need), `hyper_v`
//!   key_path, key_last_write, value_name
//!                        the value's name is the rule's ID
//! for a rule:
//!   version              the version of the rule format, as stored
//!   action               `Allow` or `Block`
//!   active               whether the rule is switched on
//!   direction            `in` or `out`
//!   protocol, protocol_name
//!                        the protocol's number, and its name where it has
//!                        a common one. Empty for any protocol
//!   profiles             the profiles the rule applies in. None listed is
//!                        all of them
//!   local_ports, remote_ports, local_addresses, remote_addresses
//!                        as stored. None listed is any. Ranges and
//!                        keywords a later version of the format names
//!                        differently (`LPort2_10` and the like) are in
//!                        `other`
//!   program, service     the program and the service the rule is for
//!   name, description, group
//!                        as stored. One that begins with `@` names text
//!                        inside a Windows file, which is not looked up
//!   other                every other part of the rule, as `Name=Value`
//!   raw                  the rule as stored
//! for a profile's setting:
//!   profile              `domain`, `private` or `public`; `all` for a
//!                        setting of the firewall as a whole
//!   setting              the setting, as its value is named; one for
//!                        logging begins `Logging\`
//!   value                what it is set to

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{Hive, HiveError, Key};
use crate::run_keys::{shown, HiveKind, Place};
use crate::services::{current_control_set, windows_folder};
use crate::{ParseError, Parser, SourceFile};

pub struct FirewallRules;

const FIELDS: [&str; 30] = [
    "source",
    "hive_state",
    "control_set",
    "current_control_set",
    "record",
    "store",
    "key_path",
    "key_last_write",
    "value_name",
    "version",
    "action",
    "active",
    "direction",
    "protocol",
    "protocol_name",
    "profiles",
    "local_ports",
    "remote_ports",
    "local_addresses",
    "remote_addresses",
    "program",
    "service",
    "name",
    "description",
    "group",
    "other",
    "raw",
    "profile",
    "setting",
    "value",
];

/// Where rules are kept under a firewall policy key, and what each store
/// is.
const STORES: [(&str, &str); 6] = [
    ("FirewallRules", "local"),
    (r"Mdm\FirewallRules", "mdm"),
    (r"RestrictedServices\AppIso\FirewallRules", "app_isolation"),
    (r"RestrictedServices\Static\System", "service_static"),
    (
        r"RestrictedServices\Configurable\System",
        "service_configurable",
    ),
    ("HyperVRules", "hyper_v"),
];

const PROFILES: [(&str, &str); 3] = [
    ("DomainProfile", "domain"),
    ("StandardProfile", "private"),
    ("PublicProfile", "public"),
];

const POLICY: &str = r"Policies\Microsoft\WindowsFirewall";

fn protocol_name(number: u64) -> Option<&'static str> {
    Some(match number {
        0 => "HOPOPT",
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        43 => "IPv6-Route",
        44 => "IPv6-Frag",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "IPv6-ICMP",
        59 => "IPv6-NoNxt",
        60 => "IPv6-Opts",
        112 => "VRRP",
        113 => "PGM",
        115 => "L2TP",
        _ => return None,
    })
}

/// Where the entries of one policy key come from.
struct From<'a> {
    control_set: Option<u32>,
    current: Option<bool>,
    path: &'a str,
}

fn blank(from: &From<'_>, record: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("control_set".into(), json!(from.control_set));
    entry.insert("current_control_set".into(), json!(from.current));
    entry.insert("record".into(), json!(record));
    entry
}

/// One rule, from its value.
fn rule(entry: &mut Map<String, Value>, stored: &str) {
    let mut parts = stored.split('|').filter(|part| !part.is_empty());
    let mut lists: [Vec<&str>; 5] = Default::default();
    let mut other = Vec::new();
    // A rule begins with the version of its format, which has no name.
    let mut first = parts.next();
    if let Some(version) = first.filter(|part| !part.contains('=')) {
        entry.insert("version".into(), json!(version));
        first = None;
    }
    for part in first.into_iter().chain(parts) {
        let Some((name, value)) = part.split_once('=') else {
            other.push(part);
            continue;
        };
        let text = |entry: &mut Map<String, Value>, field: &str| {
            entry.insert(field.into(), json!(value));
        };
        match name.to_ascii_lowercase().as_str() {
            "action" => text(entry, "action"),
            "active" => {
                entry.insert("active".into(), json!(value.eq_ignore_ascii_case("true")));
            }
            "dir" => {
                entry.insert("direction".into(), json!(value.to_ascii_lowercase()));
            }
            "protocol" => match value.parse::<u64>() {
                Ok(number) => {
                    entry.insert("protocol".into(), json!(number));
                    entry.insert("protocol_name".into(), json!(protocol_name(number)));
                }
                Err(_) => other.push(part),
            },
            "profile" => lists[0].push(value),
            "app" => text(entry, "program"),
            "svc" => text(entry, "service"),
            "name" => text(entry, "name"),
            "desc" => text(entry, "description"),
            "embedctxt" => text(entry, "group"),
            lower => {
                // Ports and addresses under their plain names. The names
                // added later for ranges and keywords stay with the
                // rule's other parts.
                let list = match lower {
                    "lport" => 1,
                    "rport" => 2,
                    "la4" | "la6" => 3,
                    "ra4" | "ra6" => 4,
                    _ => {
                        other.push(part);
                        continue;
                    }
                };
                lists[list].push(value);
            }
        }
    }
    let [profiles, local_ports, remote_ports, local, remote] = lists;
    entry.insert("profiles".into(), json!(profiles));
    entry.insert("local_ports".into(), json!(local_ports));
    entry.insert("remote_ports".into(), json!(remote_ports));
    entry.insert("local_addresses".into(), json!(local));
    entry.insert("remote_addresses".into(), json!(remote));
    entry.insert("other".into(), json!(other));
    entry.insert("raw".into(), json!(stored));
}

/// The rules and settings under one firewall policy key.
fn policy(
    key: &Key<'_>,
    from: &From<'_>,
    only_store: Option<&'static str>,
    entries: &mut Vec<Map<String, Value>>,
) -> Result<(), HiveError> {
    for (under, store) in STORES {
        let mut at = Some(*key);
        for name in under.split('\\') {
            at = match at {
                Some(key) => key.subkey(name)?,
                None => None,
            };
        }
        let Some(rules) = at else {
            continue;
        };
        for value in rules.values()? {
            let Some(stored) = value.string() else {
                continue;
            };
            let mut entry = blank(from, "rule");
            entry.insert("store".into(), json!(only_store.unwrap_or(store)));
            entry.insert("key_path".into(), json!(format!(r"{}\{under}", from.path)));
            entry.insert("key_last_write".into(), json!(rules.last_write()));
            entry.insert("value_name".into(), json!(value.name));
            rule(&mut entry, &stored);
            entries.push(entry);
        }
    }

    let mut settings = |key: &Key<'_>, path: String, profile: &str, prefix: &str| {
        for value in key.values()? {
            let mut entry = blank(from, "profile_setting");
            entry.insert("key_path".into(), json!(path));
            entry.insert("key_last_write".into(), json!(key.last_write()));
            entry.insert("profile".into(), json!(profile));
            entry.insert("setting".into(), json!(format!("{prefix}{}", value.name)));
            entry.insert("value".into(), json!(shown(&value).0));
            entry.insert("value_name".into(), json!(value.name));
            entries.push(entry);
        }
        Ok::<(), HiveError>(())
    };
    settings(key, from.path.to_string(), "all", "")?;
    for (name, profile) in PROFILES {
        let Some(key) = key.subkey(name)? else {
            continue;
        };
        let path = format!(r"{}\{name}", from.path);
        settings(&key, path.clone(), profile, "")?;
        if let Some(logging) = key.subkey("Logging")? {
            settings(&logging, format!(r"{path}\Logging"), profile, r"Logging\")?;
        }
    }
    Ok(())
}

fn from_system(hive: &Hive) -> Result<Vec<Map<String, Value>>, HiveError> {
    let mut entries = Vec::new();
    let current = current_control_set(hive);
    let mut sets = Vec::new();
    for key in hive.root()?.subkeys()? {
        let name = key.name();
        if let Some(number) = name
            .to_ascii_lowercase()
            .strip_prefix("controlset")
            .and_then(|n| n.parse::<u32>().ok())
        {
            sets.push((number, name, key));
        }
    }
    sets.sort_by_key(|(number, ..)| *number);
    for (number, name, set) in sets {
        let path = format!(r"{name}\Services\SharedAccess\Parameters\FirewallPolicy");
        let mut at = Some(set);
        for name in path.split('\\').skip(1) {
            at = match at {
                Some(key) => key.subkey(name)?,
                None => None,
            };
        }
        if let Some(key) = at {
            let from = From {
                control_set: Some(number),
                current: current.map(|current| current == number),
                path: &path,
            };
            policy(&key, &from, None, &mut entries)?;
        }
    }
    Ok(entries)
}

fn from_software(hive: &Hive) -> Result<Vec<Map<String, Value>>, HiveError> {
    let mut entries = Vec::new();
    if let Some(key) = hive.open(POLICY)? {
        let from = From {
            control_set: None,
            current: None,
            path: POLICY,
        };
        policy(&key, &from, Some("group_policy"), &mut entries)?;
    }
    Ok(entries)
}

impl Parser for FirewallRules {
    fn artifact_id(&self) -> &'static str {
        "firewall_rules"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let windows = sources
            .iter()
            .find_map(|source| windows_folder(&source.original_path));
        let mut entries = Vec::new();
        for (source, hive) in load_hives(sources)? {
            let found = match Place::of(&source.original_path, windows.as_deref()).kind {
                HiveKind::System => from_system(&hive),
                HiveKind::Software => from_software(&hive),
                HiveKind::User | HiveKind::Other => continue,
            }
            .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
            for mut entry in found {
                entry.insert("source".into(), json!(source.original_path));
                entry.insert("hive_state".into(), json!(hive_state(&hive)));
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

    /// 2024-03-01 00:00:00 UTC.
    const MARCH: u64 = 133_537_248_000_000_000;
    const MARCH_MS: i64 = 1_709_251_200_000;

    fn system() -> SourceFile {
        let mut b = Builder::new();
        let rules = [
            b.value(
                "{5A1B2C3D-0000-4000-8000-000000000001}",
                Data::Text(concat!(
                    "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|",
                    "Profile=Public|LPort=4444|LPort2_10=5000-5010|RA4=10.0.0.0/8|",
                    r"App=C:\Users\Public\svc.exe|Name=Windows Update Helper|",
                    "Desc=|EmbedCtxt=Updates|Edge=TRUE|",
                )),
            ),
            b.value(
                "CoreNet-ICMP6-In",
                Data::Text("v2.31|Action=Block|Active=FALSE|Dir=Out|Protocol=58|ICMP6=1:*|Name=@FirewallAPI.dll,-25001|"),
            ),
            // No protocol: any.
            b.value("Any", Data::Text("V2.0|Action=Block|Dir=in|Svc=Audiosrv|Name=Block Audiosrv|")),
        ];
        let rules = b.key("FirewallRules", MARCH, &rules, &[]);
        let isolated = b.value(
            "pkg_1",
            Data::Text("v2.31|Action=Allow|Active=TRUE|Dir=Out|Name=App|"),
        );
        let isolated = b.key("FirewallRules", MARCH, &[isolated], &[]);
        let isolation = b.key("AppIso", 0, &[], &[isolated]);
        let restricted = b.key("RestrictedServices", 0, &[], &[isolation]);
        let log = [
            b.value(
                "LogFilePath",
                Data::Text(r"%systemroot%\system32\LogFiles\Firewall\pfirewall.log"),
            ),
            b.value("LogDroppedPackets", Data::Dword(0)),
        ];
        let log = b.key("Logging", MARCH, &log, &[]);
        let off = b.value("EnableFirewall", Data::Dword(0));
        let public = b.key("PublicProfile", MARCH, &[off], &[log]);
        let whole = b.value("DisableStatefulFTP", Data::Dword(0));
        let policy = b.key(
            "FirewallPolicy",
            MARCH,
            &[whole],
            &[rules, restricted, public],
        );
        let parameters = b.key("Parameters", 0, &[], &[policy]);
        let shared = b.key("SharedAccess", 0, &[], &[parameters]);
        let services = b.key("Services", 0, &[], &[shared]);
        let set = b.key("ControlSet001", 0, &[], &[services]);
        let current = b.value("Current", Data::Dword(1));
        let select = b.key("Select", 0, &[current], &[]);
        let root = b.key("ROOT", 0, &[], &[set, select]);
        SourceFile::from_bytes(r"C:\Windows\System32\config\SYSTEM", b.finish(root, 1, 1))
    }

    fn software() -> SourceFile {
        let mut b = Builder::new();
        let pushed = b.value(
            "GP-1",
            Data::Text("v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=53|Name=DNS|"),
        );
        let rules = b.key("FirewallRules", MARCH, &[pushed], &[]);
        let on = b.value("EnableFirewall", Data::Dword(1));
        let domain = b.key("DomainProfile", MARCH, &[on], &[]);
        let firewall = b.key("WindowsFirewall", MARCH, &[], &[rules, domain]);
        let microsoft = b.key("Microsoft", 0, &[], &[firewall]);
        let policies = b.key("Policies", 0, &[], &[microsoft]);
        let root = b.key("ROOT", 0, &[], &[policies]);
        SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", b.finish(root, 1, 1))
    }

    #[test]
    fn a_rule_is_taken_apart_and_kept_whole() {
        let entries = FirewallRules.parse(&[system(), software()]).unwrap();
        crate::assert_declared_fields("firewall_rules", &FIELDS, &entries);
        let rules: Vec<&Value> = entries.iter().filter(|e| e["record"] == "rule").collect();
        assert_eq!(rules.len(), 5);

        let added = rules[0];
        assert_eq!(
            added["value_name"],
            "{5A1B2C3D-0000-4000-8000-000000000001}"
        );
        assert_eq!(added["store"], "local");
        assert_eq!(added["version"], "v2.31");
        assert_eq!(added["action"], "Allow");
        assert_eq!(added["active"], true);
        assert_eq!(added["direction"], "in");
        assert_eq!(
            (&added["protocol"], &added["protocol_name"]),
            (&json!(6), &json!("TCP"))
        );
        assert_eq!(added["profiles"], json!(["Private", "Public"]));
        assert_eq!(added["local_ports"], json!(["4444"]));
        assert_eq!(added["remote_ports"], json!([]));
        assert_eq!(added["remote_addresses"], json!(["10.0.0.0/8"]));
        assert_eq!(added["program"], r"C:\Users\Public\svc.exe");
        assert_eq!(added["name"], "Windows Update Helper");
        assert_eq!(added["description"], "");
        assert_eq!(added["group"], "Updates");
        assert_eq!(added["other"], json!(["LPort2_10=5000-5010", "Edge=TRUE"]));
        assert!(added["raw"]
            .as_str()
            .unwrap()
            .starts_with("v2.31|Action=Allow|"));
        assert_eq!(
            (&added["control_set"], &added["current_control_set"]),
            (&json!(1), &json!(true))
        );
        assert_eq!(added["key_last_write"], MARCH_MS);
        assert!(added["key_path"]
            .as_str()
            .unwrap()
            .ends_with(r"FirewallPolicy\FirewallRules"));

        assert_eq!(rules[1]["active"], false);
        assert_eq!(rules[1]["protocol_name"], "IPv6-ICMP");
        assert_eq!(rules[1]["other"], json!(["ICMP6=1:*"]));
        // An older rule: no protocol, no word on whether it is on.
        assert_eq!(rules[2]["version"], "V2.0");
        assert_eq!(rules[2]["direction"], "in");
        assert_eq!(rules[2]["protocol"], Value::Null);
        assert_eq!(rules[2]["active"], Value::Null);
        assert_eq!(rules[2]["service"], "Audiosrv");

        assert_eq!(rules[3]["store"], "app_isolation");
        assert_eq!(rules[4]["store"], "group_policy");
        assert_eq!(rules[4]["control_set"], Value::Null);
        assert_eq!(rules[4]["protocol_name"], "UDP");
        assert_eq!(rules[4]["source"], r"C:\Windows\System32\config\SOFTWARE");
    }

    #[test]
    fn each_profile_s_settings_are_entries() {
        let entries = FirewallRules.parse(&[system(), software()]).unwrap();
        let of = |profile: &str, setting: &str| {
            entries
                .iter()
                .find(|e| e["profile"] == profile && e["setting"] == setting)
                .unwrap_or_else(|| panic!("{profile} {setting}"))
        };
        let off = of("public", "EnableFirewall");
        assert_eq!(off["value"], "0");
        assert_eq!(off["record"], "profile_setting");
        assert_eq!(off["control_set"], 1);
        assert_eq!(off["action"], Value::Null);
        assert_eq!(
            of("public", r"Logging\LogFilePath")["value"],
            r"%systemroot%\system32\LogFiles\Firewall\pfirewall.log"
        );
        assert_eq!(of("all", "DisableStatefulFTP")["value"], "0");
        let pushed = of("domain", "EnableFirewall");
        assert_eq!(pushed["value"], "1");
        assert_eq!(pushed["control_set"], Value::Null);
    }

    #[test]
    fn hives_without_the_keys_have_no_entries() {
        let mut b = Builder::new();
        let root = b.key("ROOT", 0, &[], &[]);
        let hive =
            SourceFile::from_bytes(r"C:\Windows\System32\config\SYSTEM", b.finish(root, 1, 1));
        assert!(FirewallRules.parse(&[hive]).unwrap().is_empty());
    }
}
