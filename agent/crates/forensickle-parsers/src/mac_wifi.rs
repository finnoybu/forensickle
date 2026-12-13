//! Network history on macOS: the Wi-Fi networks a Mac has joined.
//!
//! macOS keeps a record of each Wi-Fi network it knows in
//! `/Library/Preferences/com.apple.wifi.known-networks.plist`: when it
//! was added and how, when the user or the system last joined it, when it
//! was last left, and each access point of it the Mac has been on, with
//! where macOS took the Mac to be at the time. The file is the machine's,
//! not a user's, and only root reads it.
//!
//! Beside it, `com.apple.airport.preferences.plist` holds the Wi-Fi
//! settings of the machine; up to macOS 10.15 it also held the known
//! networks, under `KnownNetworks`, and those are read from it where
//! they are there.
//!
//! Entry fields:
//!   path, file_modified  the file, and when it was last written
//!   record              `network`, `access_point` (one the Mac has been
//!                       on, of the network named in `ssid`) or
//!                       `settings`
//!   ssid                the network's name
//!   security            how it is secured, as macOS writes it
//!   add_reason          how it came to be known: `WiFi Menu`, `Setup
//!                       Assistant`, `Cloud Sync` and others
//!   added, updated      when it was first known, and last changed
//!   joined_by_user, joined_by_system
//!                       when the user last chose it, and when macOS last
//!                       joined it by itself
//!   last_discovered     when it was last seen in the air, where the
//!                       file says
//!   system_mode         whether it is known to the whole machine and
//!                       not to one person
//!   last_connected      when it was last joined, where the older file
//!                       says only that
//!   last_disconnect, last_disconnect_reason
//!                       when it was last left, and macOS's number for
//!                       why
//!   hidden, captive, personal_hotspot
//!                       whether it hides its name, sits behind a sign-in
//!                       page, or is a phone's hotspot
//!   private_mac_address the address the Mac shows this network in place
//!                       of its own
//!   bssid, channel, last_associated
//!                       an access point's address and channel, and when
//!                       the Mac was last on it
//!   latitude, longitude, location_accuracy, location_time
//!                       where macOS took the Mac to be when on that
//!                       access point, to how many metres, and when
//!   dhcp_server         the address of the server that gave the Mac its
//!                       address there
//!   network_signature   what macOS knows the network behind the access
//!                       point by: the router's address and its hardware
//!                       address
//!   device_uuid, wifi_enabled
//!                       for `settings`: the Wi-Fi device, and whether
//!                       Wi-Fi is on
//!   error               why a file could not be read
//!
//! Times are UTC epoch milliseconds.

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::plist::Plist;
use crate::{ParseError, Parser, SourceFile};

pub struct MacNetworkHistory;

const FIELDS: [&str; 31] = [
    "path",
    "file_modified",
    "record",
    "ssid",
    "security",
    "add_reason",
    "added",
    "updated",
    "joined_by_user",
    "joined_by_system",
    "last_discovered",
    "system_mode",
    "last_connected",
    "last_disconnect",
    "last_disconnect_reason",
    "hidden",
    "captive",
    "personal_hotspot",
    "private_mac_address",
    "bssid",
    "channel",
    "last_associated",
    "latitude",
    "longitude",
    "location_accuracy",
    "location_time",
    "dhcp_server",
    "network_signature",
    "device_uuid",
    "wifi_enabled",
    "error",
];

fn blank(source: &SourceFile, record: Option<&str>) -> Map<String, Value> {
    let mut entry = Map::new();
    for field in FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
    entry.insert("path".into(), json!(source.original_path));
    entry.insert("file_modified".into(), json!(source.modified));
    entry.insert("record".into(), json!(record));
    entry
}

fn real(value: Option<&Plist>) -> Option<f64> {
    match value? {
        Plist::Real(number) => Some(*number),
        Plist::Integer(number) => Some(*number as f64),
        _ => None,
    }
}

fn time(from: &Plist, name: &str) -> Value {
    json!(from.get(name).and_then(Plist::time))
}

fn text(from: &Plist, name: &str) -> Value {
    json!(from.get(name).and_then(Plist::text))
}

fn flag(from: &Plist, name: &str) -> Value {
    json!(from.get(name).and_then(Plist::boolean))
}

/// A network's name: the bytes macOS keeps, or failing those what
/// follows the mark in the name it is filed under.
fn ssid(key: &str, network: &Plist) -> Option<String> {
    match network.get("SSID") {
        Some(Plist::Data(bytes)) => Some(String::from_utf8_lossy(bytes).into_owned()),
        Some(Plist::Text(name)) => Some(name.clone()),
        _ => network
            .get("SSIDString")
            .and_then(Plist::text)
            .or_else(|| key.strip_prefix("wifi.network.ssid."))
            .map(str::to_string),
    }
}

/// One known network, and after it each access point of it.
fn network(source: &SourceFile, key: &str, known: &Plist, entries: &mut Vec<Value>) {
    let name = ssid(key, known);
    let mut entry = blank(source, Some("network"));
    entry.insert("ssid".into(), json!(name));
    let security = known
        .get("SupportedSecurityTypes")
        .or_else(|| known.get("SecurityType"))
        .and_then(Plist::text);
    entry.insert("security".into(), json!(security));
    entry.insert("add_reason".into(), text(known, "AddReason"));
    entry.insert("added".into(), time(known, "AddedAt"));
    entry.insert("updated".into(), time(known, "UpdatedAt"));
    entry.insert("joined_by_user".into(), time(known, "JoinedByUserAt"));
    entry.insert("joined_by_system".into(), time(known, "JoinedBySystemAt"));
    entry.insert("last_discovered".into(), time(known, "LastDiscoveredAt"));
    entry.insert("system_mode".into(), flag(known, "SystemMode"));
    entry.insert("last_connected".into(), time(known, "LastConnected"));
    entry.insert(
        "last_disconnect".into(),
        time(known, "LastDisconnectTimestamp"),
    );
    entry.insert(
        "last_disconnect_reason".into(),
        json!(known.get("LastDisconnectReason").and_then(Plist::integer)),
    );
    let hidden = known.get("Hidden").or_else(|| known.get("Closed"));
    entry.insert("hidden".into(), json!(hidden.and_then(Plist::boolean)));
    let captive = known
        .get("CaptiveProfile")
        .and_then(|profile| profile.get("CaptiveNetwork"))
        .or_else(|| known.get("Captive"));
    entry.insert("captive".into(), json!(captive.and_then(Plist::boolean)));
    entry.insert("personal_hotspot".into(), flag(known, "PersonalHotspot"));
    entry.insert(
        "private_mac_address".into(),
        text(known, "CachedPrivateMACAddress"),
    );
    entries.push(Value::Object(entry));

    let points = known.get("BSSList").map(Plist::list).unwrap_or_default();
    for point in points {
        let mut entry = blank(source, Some("access_point"));
        entry.insert("ssid".into(), json!(name));
        entry.insert("bssid".into(), text(point, "BSSID"));
        entry.insert(
            "channel".into(),
            json!(point.get("Channel").and_then(Plist::integer)),
        );
        entry.insert("last_associated".into(), time(point, "LastAssociatedAt"));
        if let Some(place) = point.get("Location") {
            entry.insert(
                "latitude".into(),
                json!(real(place.get("LocationLatitude"))),
            );
            entry.insert(
                "longitude".into(),
                json!(real(place.get("LocationLongitude"))),
            );
            entry.insert(
                "location_accuracy".into(),
                json!(real(place.get("LocationAccuracy"))),
            );
            entry.insert("location_time".into(), time(place, "LocationTimestamp"));
        }
        if let Some(Plist::Data(bytes)) = point.get("DHCPServerID") {
            if let [a, b, c, d] = bytes[..] {
                entry.insert("dhcp_server".into(), json!(format!("{a}.{b}.{c}.{d}")));
            }
        }
        entry.insert(
            "network_signature".into(),
            text(point, "IPv4NetworkSignature"),
        );
        entries.push(Value::Object(entry));
    }
}

impl Parser for MacNetworkHistory {
    fn artifact_id(&self) -> &'static str {
        "network_history"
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
            let list = match crate::plist::read(&bytes) {
                Ok(list) => list,
                Err(problem) => {
                    let mut entry = blank(source, None);
                    entry.insert("error".into(), json!(problem));
                    entries.push(Value::Object(entry));
                    continue;
                }
            };
            // The file of known networks: each under its own name.
            for (key, known) in list.pairs() {
                if key.starts_with("wifi.network.ssid.") {
                    network(source, key, known, &mut entries);
                }
            }
            // The settings file, and the networks older versions kept in it.
            if let Some(known) = list.get("KnownNetworks") {
                for (key, known) in known.pairs() {
                    network(source, key, known, &mut entries);
                }
            }
            if list.get("DeviceUUID").is_some() || list.get("PowerEnabled").is_some() {
                let mut entry = blank(source, Some("settings"));
                entry.insert("device_uuid".into(), text(&list, "DeviceUUID"));
                entry.insert("wifi_enabled".into(), flag(&list, "PowerEnabled"));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text};

    const MARCH_MS: i64 = 1_709_303_400_000;

    fn at(offset: i64) -> Plist {
        Plist::Date(Some(MARCH_MS + offset))
    }

    #[test]
    fn a_known_network_and_each_access_point_of_it_are_entries() {
        let point = dict(&[
            ("BSSID", text("0a:1b:2c:3d:4e:5f")),
            ("Channel", Plist::Integer(40)),
            ("LastAssociatedAt", at(2000)),
            ("DHCPServerID", Plist::Data(vec![192, 0, 2, 1])),
            (
                "IPv4NetworkSignature",
                text("IPv4.Router=192.0.2.1;IPv4.RouterHardwareAddress=0a:1b:2c:3d:4e:5f"),
            ),
            (
                "Location",
                dict(&[
                    ("LocationLatitude", Plist::Real(51.5)),
                    ("LocationLongitude", Plist::Real(-0.25)),
                    ("LocationAccuracy", Plist::Real(45.0)),
                    ("LocationTimestamp", at(3000)),
                ]),
            ),
        ]);
        let cafe = dict(&[
            ("SSID", Plist::Data(b"Cafe Ada".to_vec())),
            ("AddReason", text("WiFi Menu")),
            ("SupportedSecurityTypes", text("WPA2/WPA3 Personal")),
            ("AddedAt", at(0)),
            ("UpdatedAt", at(9000)),
            ("JoinedByUserAt", at(1000)),
            ("LastDisconnectTimestamp", at(8000)),
            ("LastDisconnectReason", Plist::Integer(8)),
            ("Hidden", Plist::Bool(false)),
            (
                "CaptiveProfile",
                dict(&[("CaptiveNetwork", Plist::Bool(true))]),
            ),
            ("CachedPrivateMACAddress", text("02:00:00:aa:bb:cc")),
            (
                "BSSList",
                Plist::List(vec![point, dict(&[("BSSID", text("0a:1b:2c:3d:4e:60"))])]),
            ),
        ]);
        let known = binary(&dict(&[
            ("wifi.network.ssid.Cafe Ada", cafe),
            (
                "wifi.network.ssid.Bare",
                dict(&[
                    ("JoinedBySystemAt", at(500)),
                    ("LastDiscoveredAt", at(700)),
                    ("SystemMode", Plist::Bool(true)),
                ]),
            ),
            ("Other", Plist::Integer(1)),
        ]));
        let entries = MacNetworkHistory
            .parse(&[SourceFile::from_bytes(
                "/Library/Preferences/com.apple.wifi.known-networks.plist",
                known,
            )])
            .unwrap();
        crate::assert_declared_fields("network_history", MacNetworkHistory.fields(), &entries);
        assert_eq!(entries.len(), 4);

        let cafe = &entries[0];
        assert_eq!(cafe["record"], "network");
        assert_eq!(cafe["ssid"], "Cafe Ada");
        assert_eq!(cafe["security"], "WPA2/WPA3 Personal");
        assert_eq!(cafe["add_reason"], "WiFi Menu");
        assert_eq!(cafe["added"], MARCH_MS);
        assert_eq!(cafe["joined_by_user"], MARCH_MS + 1000);
        assert_eq!(cafe["joined_by_system"], Value::Null);
        assert_eq!(cafe["last_disconnect"], MARCH_MS + 8000);
        assert_eq!(cafe["last_disconnect_reason"], 8);
        assert_eq!(cafe["hidden"], false);
        assert_eq!(cafe["captive"], true);
        assert_eq!(cafe["private_mac_address"], "02:00:00:aa:bb:cc");

        let point = &entries[1];
        assert_eq!(point["record"], "access_point");
        assert_eq!(point["ssid"], "Cafe Ada");
        assert_eq!(point["bssid"], "0a:1b:2c:3d:4e:5f");
        assert_eq!(point["channel"], 40);
        assert_eq!(point["last_associated"], MARCH_MS + 2000);
        assert_eq!(point["latitude"], 51.5);
        assert_eq!(point["longitude"], -0.25);
        assert_eq!(point["location_accuracy"], 45.0);
        assert_eq!(point["location_time"], MARCH_MS + 3000);
        assert_eq!(point["dhcp_server"], "192.0.2.1");
        assert_eq!(entries[2]["bssid"], "0a:1b:2c:3d:4e:60");
        assert_eq!(entries[2]["latitude"], Value::Null);

        // With no name kept, the one it is filed under.
        assert_eq!(entries[3]["ssid"], "Bare");
        assert_eq!(entries[3]["joined_by_system"], MARCH_MS + 500);
        assert_eq!(entries[3]["last_discovered"], MARCH_MS + 700);
        assert_eq!(entries[3]["system_mode"], true);
        assert_eq!(cafe["system_mode"], Value::Null);
    }

    #[test]
    fn the_settings_file_gives_the_device_and_the_networks_older_versions_kept_there() {
        let old = dict(&[
            ("SSIDString", text("Library")),
            ("SecurityType", text("WPA2 Personal")),
            ("LastConnected", at(0)),
            ("Closed", Plist::Bool(true)),
            ("Captive", Plist::Bool(false)),
            ("PersonalHotspot", Plist::Bool(true)),
        ]);
        let settings = binary(&dict(&[
            ("DeviceUUID", text("0A1B2C3D-0000-4000-8000-000000000001")),
            ("PowerEnabled", Plist::Bool(true)),
            (
                "KnownNetworks",
                dict(&[("wifi.ssid.<4c696272 617279>", old)]),
            ),
        ]));
        let folder = "/Library/Preferences/SystemConfiguration";
        let entries = MacNetworkHistory
            .parse(&[
                SourceFile::from_bytes(
                    format!("{folder}/com.apple.airport.preferences.plist"),
                    settings,
                ),
                SourceFile::from_bytes(format!("{folder}/broken.plist"), b"not a list".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("network_history", MacNetworkHistory.fields(), &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["record"], "network");
        assert_eq!(entries[0]["ssid"], "Library");
        assert_eq!(entries[0]["security"], "WPA2 Personal");
        assert_eq!(entries[0]["last_connected"], MARCH_MS);
        assert_eq!(entries[0]["hidden"], true);
        assert_eq!(entries[0]["captive"], false);
        assert_eq!(entries[0]["personal_hotspot"], true);
        assert_eq!(entries[1]["record"], "settings");
        assert_eq!(
            entries[1]["device_uuid"],
            "0A1B2C3D-0000-4000-8000-000000000001"
        );
        assert_eq!(entries[1]["wifi_enabled"], true);
        assert!(entries[2]["error"].is_string());
        assert_eq!(entries[2]["record"], Value::Null);
    }
}
