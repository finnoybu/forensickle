//! The networks this machine has joined: Wi-Fi above all, and every other
//! kind Windows keeps a record of.
//!
//! Two places, each with something the other lacks.
//!
//! The SOFTWARE hive's `NetworkList` has a profile for every network the
//! machine has been on, wired, wireless, VPN or mobile: its name, when it
//! was first and last connected, and, from the signature beside it, the
//! hardware address of the gateway there, which is the same wherever the
//! same router is met and so places the machine.
//!
//! `ProgramData\Microsoft\Wlansvc\Profiles` has a file for each Wi-Fi
//! network saved on each wireless adapter: its name, how it is secured,
//! and whether it is joined without asking. The file's own times say when
//! the network was saved. The key in the file is never reported.
//!
//! One entry for each, told apart by `record`.
//!
//! Entry fields:
//!   source             the hive or the profile file
//!   record             `network` (the hive) or `wifi profile` (a file)
//!   name               the network's name
//!   profile_guid       `network`: the profile's identifier
//!   description        `network`: usually the name again
//!   kind, name_type    `network`: wired, wireless, VPN or mobile
//!                      broadband, and Windows' number for it
//!   category           `network`: public, private or domain
//!   managed            `network`: whether it is a domain's network
//!   first_connected_local, last_connected_local
//!                      `network`: when, in the machine's own time zone
//!                      at the time, which the hive does not name. Not UTC.
//!   gateway_mac        `network`: the gateway's hardware address
//!   dns_suffix         `network`: the DNS suffix handed out there
//!   first_network      `network`: the name it first had
//!   key_last_write     `network`: when the profile's key was last
//!                      written, UTC epoch ms
//!   interface_guid     `wifi profile`: the adapter it is saved on
//!   file_created, file_modified   `wifi profile`: the file's own times,
//!                      UTC epoch ms
//!   ssid, ssid_hex     `wifi profile`: the name it broadcasts, as text
//!                      and as the bytes it is
//!   connection_type    `wifi profile`: `ESS` for an access point, `IBSS`
//!                      for another computer, `AP` for a network this
//!                      machine itself offered (a hotspot)
//!   connection_mode    `wifi profile`: `auto` if joined without asking
//!   authentication, encryption   `wifi profile`: how it is secured
//!                      (`open`, `WPA2PSK`, `WPA3SAE`, ...; `none`, `AES`)
//!   one_x              `wifi profile`: whether it signs in with 802.1X
//!   key_type           `wifi profile`: the kind of key saved, if any
//!   key_protected      `wifi profile`: whether the saved key is encrypted
//!   non_broadcast      `wifi profile`: whether it hides its name
//!   auto_switch        `wifi profile`: whether Windows may leave it for a
//!                      preferred network
//!   mac_randomization  `wifi profile`: whether a random hardware address
//!                      is used there
//!   error              why a source could not be read

use std::collections::HashMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::load_hives_of;
use crate::hive::{Hive, Key};
use crate::lnk::bytes_of;
use crate::wer::text_of;
use crate::{ParseError, Parser, SourceFile};

pub struct NetworkHistory;

const FIELDS: [&str; 31] = [
    "source",
    "record",
    "name",
    "profile_guid",
    "description",
    "kind",
    "name_type",
    "category",
    "managed",
    "first_connected_local",
    "last_connected_local",
    "gateway_mac",
    "dns_suffix",
    "first_network",
    "key_last_write",
    "interface_guid",
    "file_created",
    "file_modified",
    "ssid",
    "ssid_hex",
    "connection_type",
    "connection_mode",
    "authentication",
    "encryption",
    "one_x",
    "key_type",
    "key_protected",
    "non_broadcast",
    "auto_switch",
    "mac_randomization",
    "error",
];

fn blank(source: &SourceFile, record: &str) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("source".into(), json!(source.original_path));
    entry.insert("record".into(), json!(record));
    entry
}

fn value(key: &Key, name: &str) -> Option<crate::hive::Value> {
    key.values_readable()
        .into_iter()
        .find(|value| value.name.eq_ignore_ascii_case(name))
}

fn text(key: &Key, name: &str) -> Option<String> {
    value(key, name)
        .and_then(|value| value.string())
        .filter(|text| !text.is_empty())
}

/// The sixteen bytes Windows writes a date and time as: year, month, day
/// of the week, day, hour, minute, second and milliseconds, each two
/// bytes. Written out as it stands, with no time zone, because it has none.
fn local_time(data: &[u8]) -> Option<String> {
    if data.len() < 16 {
        return None;
    }
    let part = |index: usize| u16::from_le_bytes([data[index * 2], data[index * 2 + 1]]);
    let (year, month, day) = (part(0), part(1), part(3));
    let (hour, minute, second, millis) = (part(4), part(5), part(6), part(7));
    if !(1601..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
        || millis > 999
    {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}"
    ))
}

fn kind_of(name_type: u64) -> Option<&'static str> {
    Some(match name_type {
        6 => "wired",
        23 => "VPN",
        71 => "wireless",
        243 => "mobile broadband",
        _ => return None,
    })
}

/// What a network's signature adds to its profile.
#[derive(Default)]
struct Signature {
    gateway_mac: Option<String>,
    dns_suffix: Option<String>,
    first_network: Option<String>,
}

fn signatures(hive: &Hive) -> HashMap<String, Signature> {
    let mut found = HashMap::new();
    for kind in ["Unmanaged", "Managed"] {
        let path = format!(r"Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\{kind}");
        let Ok(Some(list)) = hive.open(&path) else {
            continue;
        };
        for key in list.subkeys().unwrap_or_default() {
            let Some(guid) = text(&key, "ProfileGuid") else {
                continue;
            };
            let gateway_mac = value(&key, "DefaultGatewayMac")
                .filter(|v| v.data.len() == 6)
                .map(|v| {
                    v.data
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<Vec<_>>()
                        .join(":")
                });
            // A network met through more than one gateway has a signature
            // for each. The first one with an address is kept.
            let known: &mut Signature = found.entry(guid.to_ascii_lowercase()).or_default();
            if known.gateway_mac.is_none() {
                known.gateway_mac = gateway_mac;
            }
            if known.dns_suffix.is_none() {
                known.dns_suffix = text(&key, "DnsSuffix").filter(|s| s != "<none>");
            }
            if known.first_network.is_none() {
                known.first_network = text(&key, "FirstNetwork");
            }
        }
    }
    found
}

fn networks(source: &SourceFile, hive: &Hive, entries: &mut Vec<Value>) {
    let Ok(Some(profiles)) = hive.open(r"Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles")
    else {
        return;
    };
    let signatures = signatures(hive);
    for key in profiles.subkeys().unwrap_or_default() {
        let mut entry = blank(source, "network");
        let guid = key.name();
        let number = |name: &str| value(&key, name).and_then(|value| value.number());
        let when = |name: &str| value(&key, name).and_then(|value| local_time(&value.data));
        entry.insert("name".into(), json!(text(&key, "ProfileName")));
        entry.insert("description".into(), json!(text(&key, "Description")));
        let name_type = number("NameType");
        entry.insert("name_type".into(), json!(name_type));
        entry.insert("kind".into(), json!(name_type.and_then(kind_of)));
        entry.insert(
            "category".into(),
            json!(number("Category").map(|category| match category {
                0 => "public".to_string(),
                1 => "private".to_string(),
                2 => "domain".to_string(),
                other => other.to_string(),
            })),
        );
        entry.insert("managed".into(), json!(number("Managed").map(|m| m != 0)));
        entry.insert("first_connected_local".into(), json!(when("DateCreated")));
        entry.insert(
            "last_connected_local".into(),
            json!(when("DateLastConnected")),
        );
        if let Some(signature) = signatures.get(&guid.to_ascii_lowercase()) {
            entry.insert("gateway_mac".into(), json!(signature.gateway_mac));
            entry.insert("dns_suffix".into(), json!(signature.dns_suffix));
            entry.insert("first_network".into(), json!(signature.first_network));
        }
        entry.insert("key_last_write".into(), json!(key.last_write()));
        entry.insert("profile_guid".into(), json!(guid));
        entries.push(Value::Object(entry));
    }
}

fn profile(source: &SourceFile) -> Result<Map<String, Value>, ParseError> {
    let mut entry = blank(source, "wifi profile");
    entry.insert("file_created".into(), json!(source.created));
    entry.insert("file_modified".into(), json!(source.modified));
    // ...\Profiles\Interfaces\{adapter}\{profile}.xml
    let mut parts = source.original_path.rsplit(['\\', '/']);
    parts.next();
    entry.insert(
        "interface_guid".into(),
        json!(parts.next().filter(|folder| folder.starts_with('{'))),
    );
    let text = text_of(&bytes_of(source)?);
    let body = match (text.find("<?xml"), text.find("?>")) {
        (Some(start), Some(end)) if start < end => &text[end + 2..],
        _ => &text[..],
    };
    let document = match roxmltree::Document::parse(body) {
        Ok(document) => document,
        Err(e) => {
            entry.insert("error".into(), json!(format!("not readable as XML: {e}")));
            return Ok(entry);
        }
    };
    let root = document.root_element();
    // A profile for a network this machine offers (a hotspot) has the
    // same parts under another name.
    let offered = root.tag_name().name() == "WLANAPProfile";
    if root.tag_name().name() != "WLANProfile" && !offered {
        entry.insert(
            "error".into(),
            json!(format!(
                "not a Wi-Fi profile: its outermost element is <{}>",
                root.tag_name().name()
            )),
        );
        return Ok(entry);
    }
    let within = |names: &[&str]| -> Option<String> {
        let mut node = root;
        for name in names {
            node = node
                .children()
                .find(|c| c.is_element() && c.tag_name().name() == *name)?;
        }
        let text = node.text()?.trim();
        (!text.is_empty()).then(|| text.to_string())
    };
    let flag = |names: &[&str]| within(names).map(|text| text.eq_ignore_ascii_case("true"));
    entry.insert("name".into(), json!(within(&["name"])));
    entry.insert(
        "ssid".into(),
        json!(within(&["SSIDConfig", "SSID", "name"])),
    );
    entry.insert(
        "ssid_hex".into(),
        json!(within(&["SSIDConfig", "SSID", "hex"])),
    );
    entry.insert(
        "non_broadcast".into(),
        json!(flag(&["SSIDConfig", "nonBroadcast"])),
    );
    entry.insert(
        "connection_type".into(),
        json!(within(&["connectionType"]).or_else(|| offered.then(|| "AP".to_string()))),
    );
    entry.insert("connection_mode".into(), json!(within(&["connectionMode"])));
    entry.insert("auto_switch".into(), json!(flag(&["autoSwitch"])));
    for (field, path) in [
        (
            "authentication",
            ["MSM", "security", "authEncryption", "authentication"],
        ),
        (
            "encryption",
            ["MSM", "security", "authEncryption", "encryption"],
        ),
        ("key_type", ["MSM", "security", "sharedKey", "keyType"]),
    ] {
        entry.insert(field.into(), json!(within(&path)));
    }
    for (field, path) in [
        ("one_x", ["MSM", "security", "authEncryption", "useOneX"]),
        (
            "key_protected",
            ["MSM", "security", "sharedKey", "protected"],
        ),
    ] {
        entry.insert(field.into(), json!(flag(&path)));
    }
    entry.insert(
        "mac_randomization".into(),
        json!(flag(&["MacRandomization", "enableRandomization"])),
    );
    Ok(entry)
}

impl Parser for NetworkHistory {
    fn artifact_id(&self) -> &'static str {
        "network_history"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let (files, hives): (Vec<&SourceFile>, Vec<&SourceFile>) = sources
            .iter()
            .partition(|s| s.original_path.to_ascii_lowercase().ends_with(".xml"));
        let mut entries = Vec::new();
        match load_hives_of(&hives) {
            Ok(loaded) => {
                for (source, hive) in &loaded {
                    networks(source, hive, &mut entries);
                }
            }
            Err(e) => {
                if let Some(source) = hives.first() {
                    let mut entry = blank(source, "network");
                    entry.insert("error".into(), json!(e.to_string()));
                    entries.push(Value::Object(entry));
                }
            }
        }
        for source in files {
            entries.push(Value::Object(profile(source)?));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_that_cannot_be_read_does_not_hide_the_others() {
        let mut b = Builder::new();
        let profile = |b: &mut Builder, guid: &str, name: &str| {
            let values = [b.value("ProfileName", Data::Text(name))];
            b.key(guid, 133_537_248_000_000_000, &values, &[])
        };
        let first = profile(
            &mut b,
            "{AAAAAAAA-0000-0000-0000-000000000001}",
            "Cafe Guest",
        );
        let second = profile(&mut b, "{BBBBBBBB-0000-0000-0000-000000000002}", "Hotel");
        let third = profile(&mut b, "{CCCCCCCC-0000-0000-0000-000000000003}", "Airport");
        let profiles = b.key("Profiles", 0, &[], &[first, second, third]);
        let list = b.key("NetworkList", 0, &[], &[profiles]);
        let version = b.key("CurrentVersion", 0, &[], &[list]);
        let nt = b.key("Windows NT", 0, &[], &[version]);
        let microsoft = b.key("Microsoft", 0, &[], &[nt]);
        let root = b.key("ROOT", 0, &[], &[microsoft]);
        let mut bytes = b.finish(root, 1, 1);
        // The second profile's key is written over. Its cell is after the
        // hive's 4096-byte header, and begins with its size.
        let at = 4096 + second as usize + 4;
        bytes[at..at + 2].copy_from_slice(b"xx");
        let source = SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", bytes);

        let (entries, said) =
            crate::notes::taking(|| NetworkHistory.parse(std::slice::from_ref(&source)).unwrap());
        let names: Vec<&str> = entries.iter().filter_map(|e| e["name"].as_str()).collect();
        assert_eq!(names, ["Cafe Guest", "Airport"]);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with(r"C:\Windows\System32\config\SOFTWARE: "));
        assert!(said[0].contains("not every subkey could be read"));
    }
    use crate::hive::build::{Builder, Data};

    fn systemtime(parts: [u16; 8]) -> Vec<u8> {
        parts.iter().flat_map(|p| p.to_le_bytes()).collect()
    }

    fn software() -> SourceFile {
        let mut b = Builder::new();
        let values = [
            b.value("ProfileName", Data::Text("Cafe Guest")),
            b.value("Description", Data::Text("Cafe Guest")),
            b.value("NameType", Data::Dword(71)),
            b.value("Category", Data::Dword(0)),
            b.value("Managed", Data::Dword(0)),
            // Friday 1 March 2024, 09:30:15.250 and a week later.
            b.value(
                "DateCreated",
                Data::Raw(3, systemtime([2024, 3, 5, 1, 9, 30, 15, 250])),
            ),
            b.value(
                "DateLastConnected",
                Data::Raw(3, systemtime([2024, 3, 5, 8, 18, 0, 0, 0])),
            ),
        ];
        let wifi = b.key(
            "{AAAAAAAA-0000-0000-0000-000000000001}",
            133_537_248_000_000_000,
            &values,
            &[],
        );
        let wired_values = [
            b.value("ProfileName", Data::Text("corp.example")),
            b.value("NameType", Data::Dword(6)),
            b.value("Category", Data::Dword(2)),
            b.value("Managed", Data::Dword(1)),
            b.value("DateCreated", Data::Raw(3, vec![0u8; 16])),
        ];
        let wired = b.key(
            "{BBBBBBBB-0000-0000-0000-000000000002}",
            0,
            &wired_values,
            &[],
        );
        let profiles = b.key("Profiles", 0, &[], &[wifi, wired]);

        let signature_values = [
            b.value(
                "ProfileGuid",
                Data::Text("{aaaaaaaa-0000-0000-0000-000000000001}"),
            ),
            b.value(
                "DefaultGatewayMac",
                Data::Raw(3, vec![0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]),
            ),
            b.value("DnsSuffix", Data::Text("<none>")),
            b.value("FirstNetwork", Data::Text("Cafe Guest")),
        ];
        let signature = b.key(
            "010103000F0000F0080000000F0000F0",
            0,
            &signature_values,
            &[],
        );
        let unmanaged = b.key("Unmanaged", 0, &[], &[signature]);
        let managed_values = [
            b.value(
                "ProfileGuid",
                Data::Text("{BBBBBBBB-0000-0000-0000-000000000002}"),
            ),
            b.value("DnsSuffix", Data::Text("corp.example")),
        ];
        let managed_signature = b.key("010103000F0000F0080000000F0000F1", 0, &managed_values, &[]);
        let managed = b.key("Managed", 0, &[], &[managed_signature]);
        let signatures = b.key("Signatures", 0, &[], &[unmanaged, managed]);

        let list = b.key("NetworkList", 0, &[], &[profiles, signatures]);
        let version = b.key("CurrentVersion", 0, &[], &[list]);
        let nt = b.key("Windows NT", 0, &[], &[version]);
        let microsoft = b.key("Microsoft", 0, &[], &[nt]);
        let root = b.key("ROOT", 0, &[], &[microsoft]);
        SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", b.finish(root, 1, 1))
    }

    const PROFILE: &str = r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>Cafe Guest</name>
	<SSIDConfig>
		<SSID>
			<hex>436166652047756573 74</hex>
			<name>Cafe Guest</name>
		</SSID>
		<nonBroadcast>false</nonBroadcast>
	</SSIDConfig>
	<connectionType>ESS</connectionType>
	<connectionMode>auto</connectionMode>
	<MSM>
		<security>
			<authEncryption>
				<authentication>WPA2PSK</authentication>
				<encryption>AES</encryption>
				<useOneX>false</useOneX>
			</authEncryption>
			<sharedKey>
				<keyType>passPhrase</keyType>
				<protected>true</protected>
				<keyMaterial>01000000D08C9DDF0115D1118C7A00C04FC297EB</keyMaterial>
			</sharedKey>
		</security>
	</MSM>
	<MacRandomization xmlns="http://www.microsoft.com/networking/WLAN/profile/v3">
		<enableRandomization>true</enableRandomization>
		<randomizationSeed>123456789</randomizationSeed>
	</MacRandomization>
</WLANProfile>"#;

    const FILE: &str = r"C:\ProgramData\Microsoft\Wlansvc\Profiles\Interfaces\{11111111-2222-3333-4444-555555555555}\{66666666-7777-8888-9999-000000000000}.xml";

    #[test]
    fn every_network_in_the_hive_is_an_entry_with_its_signature() {
        let entries = NetworkHistory.parse(&[software()]).unwrap();
        crate::assert_declared_fields("network_history", &FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let wifi = &entries[0];
        assert_eq!(wifi["record"], "network");
        assert_eq!(wifi["name"], "Cafe Guest");
        assert_eq!(
            wifi["profile_guid"],
            "{AAAAAAAA-0000-0000-0000-000000000001}"
        );
        assert_eq!(wifi["kind"], "wireless");
        assert_eq!(wifi["name_type"], 71);
        assert_eq!(wifi["category"], "public");
        assert_eq!(wifi["managed"], false);
        assert_eq!(wifi["first_connected_local"], "2024-03-01T09:30:15.250");
        assert_eq!(wifi["last_connected_local"], "2024-03-08T18:00:00.000");
        // Matched to its signature whatever the case of the identifier.
        assert_eq!(wifi["gateway_mac"], "00:1a:2b:3c:4d:5e");
        assert_eq!(wifi["dns_suffix"], Value::Null);
        assert_eq!(wifi["first_network"], "Cafe Guest");
        assert_eq!(wifi["key_last_write"], 1_709_251_200_000i64);

        let wired = &entries[1];
        assert_eq!(wired["kind"], "wired");
        assert_eq!(wired["category"], "domain");
        assert_eq!(wired["managed"], true);
        assert_eq!(wired["dns_suffix"], "corp.example");
        assert_eq!(wired["gateway_mac"], Value::Null);
        // A date of all zeros is no date.
        assert_eq!(wired["first_connected_local"], Value::Null);
        assert_eq!(wired["last_connected_local"], Value::Null);
    }

    #[test]
    fn a_saved_wifi_network_says_how_it_is_secured_and_never_its_key() {
        let mut source = SourceFile::from_bytes(FILE, PROFILE.as_bytes().to_vec());
        source.created = Some(1_709_251_200_000);
        let entries = NetworkHistory.parse(&[source]).unwrap();
        crate::assert_declared_fields("network_history", &FIELDS, &entries);
        let profile = &entries[0];
        assert_eq!(profile["record"], "wifi profile");
        assert_eq!(profile["name"], "Cafe Guest");
        assert_eq!(profile["ssid"], "Cafe Guest");
        assert_eq!(profile["ssid_hex"], "436166652047756573 74");
        assert_eq!(
            profile["interface_guid"],
            "{11111111-2222-3333-4444-555555555555}"
        );
        assert_eq!(profile["file_created"], 1_709_251_200_000i64);
        assert_eq!(profile["connection_type"], "ESS");
        assert_eq!(profile["connection_mode"], "auto");
        assert_eq!(profile["authentication"], "WPA2PSK");
        assert_eq!(profile["encryption"], "AES");
        assert_eq!(profile["one_x"], false);
        assert_eq!(profile["key_type"], "passPhrase");
        assert_eq!(profile["key_protected"], true);
        assert_eq!(profile["non_broadcast"], false);
        assert_eq!(profile["auto_switch"], Value::Null);
        assert_eq!(profile["mac_randomization"], true);
        assert!(!profile.to_string().contains("D08C9DDF"));
    }

    #[test]
    fn a_network_this_machine_offered_is_a_profile_too() {
        let hotspot = r#"<?xml version="1.0"?>
<WLANAPProfile xmlns="http://www.microsoft.com/networking/WLANAP/profile/v1">
	<name>DESKTOP 1234</name>
	<SSIDConfig><SSID><hex>4445534B544F502031323334</hex><name>DESKTOP 1234</name></SSID></SSIDConfig>
	<MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption></security></MSM>
</WLANAPProfile>"#;
        let entries = NetworkHistory
            .parse(&[SourceFile::from_bytes(FILE, hotspot.as_bytes().to_vec())])
            .unwrap();
        assert_eq!(entries[0]["error"], Value::Null);
        assert_eq!(entries[0]["ssid"], "DESKTOP 1234");
        assert_eq!(entries[0]["connection_type"], "AP");
        assert_eq!(entries[0]["authentication"], "WPA2PSK");
    }

    #[test]
    fn what_cannot_be_read_is_said_and_never_a_panic() {
        let not_xml = SourceFile::from_bytes(FILE, b"<WLANProfile".to_vec());
        let other = SourceFile::from_bytes(FILE, b"<Task/>".to_vec());
        let junk = SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", vec![7u8; 9000]);
        let entries = NetworkHistory.parse(&[not_xml, other, junk]).unwrap();
        crate::assert_declared_fields("network_history", &FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        for entry in &entries {
            assert!(entry["error"].is_string(), "{entry}");
        }
        for end in (0..PROFILE.len()).step_by(41) {
            let cut = SourceFile::from_bytes(FILE, PROFILE.as_bytes()[..end].to_vec());
            assert_eq!(NetworkHistory.parse(&[cut]).unwrap().len(), 1);
        }
        assert_eq!(local_time(&[0xFF; 16]), None);
        assert_eq!(local_time(&[1, 2, 3]), None);
    }
}
