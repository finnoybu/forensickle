//! What the running system says of its network interfaces, its shares
//! and its disks.
//!
//! Each is asked of Windows through WMI and reported as it answered, at
//! the moment of collection.
//!
//! # `network_interfaces`
//!
//! Every network adapter, with the addresses it has now. The registry
//! keeps what was configured (`network_config`); this is what is in
//! effect, including addresses a DHCP server or a VPN gave, and adapters
//! Windows hides, such as those of virtual machines.
//!
//!   name                 the connection's name: Ethernet, Wi-Fi
//!   description          the adapter
//!   interface_index      Windows' number for it
//!   guid                 its identifier, which names its settings in the
//!                        registry
//!   mac_address
//!   interface_type, interface_type_name
//!                        Ethernet, Wi-Fi, loopback, tunnel and so on
//!   status, status_name  up, down and so on
//!   speed                in bits a second, where Windows knows it
//!   mtu                  the largest packet it sends
//!   ip_addresses, prefix_lengths
//!                        each address, and beside it how many bits of it
//!                        name the network
//!   gateways, dns_servers
//!   dns_suffix
//!   dhcp_enabled, dhcp_server
//!   dhcp_lease_obtained, dhcp_lease_expires
//!                        UTC epoch ms
//!   service_name         the driver's service
//!
//! The adapters and addresses are read as `ipconfig` reads them. The
//! lease's times and the driver's service come from WMI, which does not
//! know every adapter; they are empty for one it does not.
//!
//! # `shares`
//!
//! Every folder, printer and pipe this machine shares, the hidden
//! administrative ones included. A share that should not be there is a
//! way in and a way to take data out.
//!
//!   name, path, description
//!   share_type, share_type_name
//!                        a disk, a print queue, a device or a pipe;
//!                        `administrative` is true for the hidden ones
//!                        Windows makes itself
//!   status
//!   allow_maximum, maximum_allowed
//!                        whether any number may connect at once, or how
//!                        many
//!   install_date         UTC epoch ms, where Windows gives one
//!
//! # `physical_disks`
//!
//! Every disk drive: what it is and its serial number. `partition_table`
//! names disks the same way (`PhysicalDrive0`), and a removable disk's
//! serial number is what the records of USB devices carry.
//!
//!   disk                 PhysicalDrive0
//!   disk_index           its number
//!   model, manufacturer, serial_number, firmware
//!   interface_type       SCSI, USB, IDE
//!   media_type           fixed, removable or external
//!   size                 in bytes, as Windows reports it
//!   partitions           how many partitions Windows counts on it
//!   pnp_device_id        the device, as its records in the registry
//!                        name it
//!   status

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::shadow_copies::wmi_time;
use crate::{LiveCollector, LiveError};

pub struct NetworkInterfaces;
pub struct Shares;
pub struct PhysicalDisks;

type Row = Map<String, Value>;

/// A property, whatever case WMI gives its name in. Nothing for one that
/// is not set.
fn get<'a>(row: &'a Row, name: &str) -> Option<&'a Value> {
    row.iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
        .filter(|value| !value.is_null())
}

fn text_of(row: &Row, name: &str) -> Option<String> {
    let text = get(row, name)?.as_str()?.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// WMI gives a large number as text and a small one as a number.
fn number(row: &Row, name: &str) -> Option<u64> {
    match get(row, name)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn flag(row: &Row, name: &str) -> Option<bool> {
    get(row, name)?.as_bool()
}

fn time(row: &Row, name: &str) -> Option<i64> {
    wmi_time(get(row, name)?.as_str()?)
}

fn blank(fields: &[&str]) -> Row {
    fields
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect()
}

/// What this module asks of WMI, in its usual namespace.
#[cfg(windows)]
fn ask(query: &str) -> Result<Vec<Row>, LiveError> {
    crate::win_wmi::rows("ROOT\\CIMV2", query).map_err(LiveError::Failed)
}

// ---------------------------------------------------------------------

const INTERFACE_FIELDS: [&str; 21] = [
    "name",
    "description",
    "interface_index",
    "guid",
    "mac_address",
    "interface_type",
    "interface_type_name",
    "status",
    "status_name",
    "speed",
    "mtu",
    "ip_addresses",
    "prefix_lengths",
    "gateways",
    "dns_servers",
    "dns_suffix",
    "dhcp_enabled",
    "dhcp_server",
    "dhcp_lease_obtained",
    "dhcp_lease_expires",
    "service_name",
];

/// An adapter as Windows reports it.
#[derive(Debug, Clone, Default)]
pub struct Adapter {
    pub index: u32,
    pub guid: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub mac: Vec<u8>,
    pub interface_type: u32,
    pub status: u32,
    pub mtu: u32,
    /// All ones where Windows does not know.
    pub speed: u64,
    pub dhcp_enabled: bool,
    pub dns_suffix: Option<String>,
    /// Each address with the length of its prefix.
    pub addresses: Vec<(std::net::IpAddr, u8)>,
    pub gateways: Vec<std::net::IpAddr>,
    pub dns_servers: Vec<std::net::IpAddr>,
    pub dhcp_server: Option<std::net::IpAddr>,
}

/// The kinds of interface met on a Windows machine, by the number the
/// internet's registry of them gives each.
fn interface_type_name(kind: u32) -> Option<&'static str> {
    Some(match kind {
        1 => "other",
        6 => "Ethernet",
        9 => "Token Ring",
        23 => "PPP",
        24 => "loopback",
        37 => "ATM",
        53 => "virtual",
        71 => "Wi-Fi",
        131 => "tunnel",
        144 => "IEEE 1394",
        243 | 244 => "mobile broadband",
        _ => return None,
    })
}

fn status_name(status: u32) -> Option<&'static str> {
    Some(match status {
        1 => "up",
        2 => "down",
        3 => "testing",
        4 => "unknown",
        5 => "dormant",
        6 => "not present",
        7 => "lower layer down",
        _ => return None,
    })
}

/// An entry for each adapter, with what WMI keeps of its lease and its
/// driver where it knows the adapter by the same number.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn interface_entries(adapters: &[Adapter], settings: &[Row]) -> Vec<Value> {
    let mut sorted: Vec<&Adapter> = adapters.iter().collect();
    sorted.sort_by_key(|adapter| adapter.index);
    sorted
        .into_iter()
        .map(|adapter| {
            let mut entry = blank(&INTERFACE_FIELDS);
            entry.insert("name".into(), json!(adapter.name));
            entry.insert("description".into(), json!(adapter.description));
            entry.insert("interface_index".into(), json!(adapter.index));
            entry.insert("guid".into(), json!(adapter.guid));
            entry.insert(
                "mac_address".into(),
                json!((!adapter.mac.is_empty()).then(|| {
                    adapter
                        .mac
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<Vec<_>>()
                        .join(":")
                })),
            );
            entry.insert("interface_type".into(), json!(adapter.interface_type));
            entry.insert(
                "interface_type_name".into(),
                json!(interface_type_name(adapter.interface_type)),
            );
            entry.insert("status".into(), json!(adapter.status));
            entry.insert("status_name".into(), json!(status_name(adapter.status)));
            entry.insert(
                "speed".into(),
                json!((adapter.speed != u64::MAX).then_some(adapter.speed)),
            );
            entry.insert("mtu".into(), json!(adapter.mtu));
            let text = |addresses: &[std::net::IpAddr]| -> Vec<String> {
                addresses
                    .iter()
                    .map(|address| address.to_string())
                    .collect()
            };
            entry.insert(
                "ip_addresses".into(),
                json!(adapter
                    .addresses
                    .iter()
                    .map(|(address, _)| address.to_string())
                    .collect::<Vec<_>>()),
            );
            entry.insert(
                "prefix_lengths".into(),
                json!(adapter
                    .addresses
                    .iter()
                    .map(|(_, prefix)| *prefix)
                    .collect::<Vec<_>>()),
            );
            entry.insert("gateways".into(), json!(text(&adapter.gateways)));
            entry.insert("dns_servers".into(), json!(text(&adapter.dns_servers)));
            entry.insert("dns_suffix".into(), json!(adapter.dns_suffix));
            entry.insert("dhcp_enabled".into(), json!(adapter.dhcp_enabled));
            entry.insert(
                "dhcp_server".into(),
                json!(adapter.dhcp_server.map(|server| server.to_string())),
            );
            let set = settings
                .iter()
                .find(|row| number(row, "InterfaceIndex") == Some(u64::from(adapter.index)));
            if let Some(set) = set {
                entry.insert(
                    "dhcp_lease_obtained".into(),
                    json!(time(set, "DHCPLeaseObtained")),
                );
                entry.insert(
                    "dhcp_lease_expires".into(),
                    json!(time(set, "DHCPLeaseExpires")),
                );
                entry.insert("service_name".into(), json!(text_of(set, "ServiceName")));
            }
            Value::Object(entry)
        })
        .collect()
}

impl LiveCollector for NetworkInterfaces {
    fn artifact_id(&self) -> &'static str {
        "network_interfaces"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &INTERFACE_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            let adapters = crate::win_interfaces::adapters().map_err(LiveError::Failed)?;
            // An adapter is still listed where WMI has nothing to add.
            let settings =
                ask("SELECT * FROM Win32_NetworkAdapterConfiguration").unwrap_or_default();
            Ok(interface_entries(&adapters, &settings))
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "network interfaces are only listed on Windows".into(),
        ))
    }
}

// ---------------------------------------------------------------------

const SHARE_FIELDS: [&str; 10] = [
    "name",
    "path",
    "description",
    "share_type",
    "share_type_name",
    "administrative",
    "status",
    "allow_maximum",
    "maximum_allowed",
    "install_date",
];

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn share_entries(shares: &[Row]) -> Vec<Value> {
    let mut out: Vec<Value> = shares
        .iter()
        .map(|share| {
            let kind = number(share, "Type");
            let mut entry = blank(&SHARE_FIELDS);
            entry.insert("name".into(), json!(text_of(share, "Name")));
            entry.insert("path".into(), json!(text_of(share, "Path")));
            entry.insert(
                "description".into(),
                json!(text_of(share, "Description").or_else(|| text_of(share, "Caption"))),
            );
            entry.insert("share_type".into(), json!(kind));
            // The top bit marks the shares Windows makes itself; the rest
            // says what is shared.
            entry.insert(
                "share_type_name".into(),
                json!(kind.and_then(|kind| Some(match kind & 0x7fff_ffff {
                    0 => "disk",
                    1 => "print queue",
                    2 => "device",
                    3 => "pipe",
                    _ => return None,
                }))),
            );
            entry.insert(
                "administrative".into(),
                json!(kind.map(|kind| kind & 0x8000_0000 != 0)),
            );
            entry.insert("status".into(), json!(text_of(share, "Status")));
            entry.insert("allow_maximum".into(), json!(flag(share, "AllowMaximum")));
            entry.insert(
                "maximum_allowed".into(),
                json!(number(share, "MaximumAllowed")),
            );
            entry.insert("install_date".into(), json!(time(share, "InstallDate")));
            Value::Object(entry)
        })
        .collect();
    out.sort_by_key(|entry| entry["name"].as_str().map(str::to_lowercase));
    out
}

impl LiveCollector for Shares {
    fn artifact_id(&self) -> &'static str {
        "shares"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SHARE_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            Ok(share_entries(&ask("SELECT * FROM Win32_Share")?))
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "shares are only listed on Windows".into(),
        ))
    }
}

// ---------------------------------------------------------------------

const DISK_FIELDS: [&str; 12] = [
    "disk",
    "disk_index",
    "model",
    "manufacturer",
    "serial_number",
    "firmware",
    "interface_type",
    "media_type",
    "size",
    "partitions",
    "pnp_device_id",
    "status",
];

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn disk_entries(disks: &[Row]) -> Vec<Value> {
    let mut out = Vec::new();
    for disk in disks {
        let index = number(disk, "Index");
        let mut entry = blank(&DISK_FIELDS);
        // `\\.\PHYSICALDRIVE0`, named here as `partition_table` names it.
        entry.insert(
            "disk".into(),
            json!(index
                .map(|index| format!("PhysicalDrive{index}"))
                .or_else(|| text_of(disk, "DeviceID"))),
        );
        entry.insert("disk_index".into(), json!(index));
        entry.insert("model".into(), json!(text_of(disk, "Model")));
        entry.insert("manufacturer".into(), json!(text_of(disk, "Manufacturer")));
        entry.insert("serial_number".into(), json!(text_of(disk, "SerialNumber")));
        entry.insert("firmware".into(), json!(text_of(disk, "FirmwareRevision")));
        entry.insert(
            "interface_type".into(),
            json!(text_of(disk, "InterfaceType")),
        );
        entry.insert("media_type".into(), json!(text_of(disk, "MediaType")));
        entry.insert("size".into(), json!(number(disk, "Size")));
        entry.insert("partitions".into(), json!(number(disk, "Partitions")));
        entry.insert("pnp_device_id".into(), json!(text_of(disk, "PNPDeviceID")));
        entry.insert("status".into(), json!(text_of(disk, "Status")));
        out.push((index, Value::Object(entry)));
    }
    out.sort_by_key(|(index, _)| *index);
    out.into_iter().map(|(_, entry)| entry).collect()
}

impl LiveCollector for PhysicalDisks {
    fn artifact_id(&self) -> &'static str {
        "physical_disks"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &DISK_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            Ok(disk_entries(&ask("SELECT * FROM Win32_DiskDrive")?))
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed("disks are only listed on Windows".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(pairs: Value) -> Row {
        pairs.as_object().unwrap().clone()
    }

    #[test]
    fn an_adapter_gives_its_addresses_and_what_wmi_adds() {
        let adapters = [
            Adapter {
                index: 12,
                guid: Some("{AAAAAAAA-0000-0000-0000-000000000001}".into()),
                name: Some("Wi-Fi".into()),
                description: Some("Example Wireless AX".into()),
                mac: vec![0x00, 0x11, 0x22, 0x33, 0x44, 0xab],
                interface_type: 71,
                status: 1,
                mtu: 1500,
                speed: 866_700_000,
                dhcp_enabled: true,
                dns_suffix: Some("example.test".into()),
                addresses: vec![
                    ("fe80::1".parse().unwrap(), 64),
                    ("192.0.2.25".parse().unwrap(), 24),
                ],
                gateways: vec!["192.0.2.1".parse().unwrap()],
                dns_servers: vec![
                    "192.0.2.53".parse().unwrap(),
                    "2001:db8::53".parse().unwrap(),
                ],
                dhcp_server: Some("192.0.2.1".parse().unwrap()),
            },
            // An adapter WMI does not know, with nothing set.
            Adapter {
                index: 3,
                name: Some("vEthernet (Example)".into()),
                interface_type: 6,
                status: 2,
                speed: u64::MAX,
                ..Adapter::default()
            },
        ];
        let settings = [row(json!({
            "InterfaceIndex": 12, "ServiceName": "examplewifi",
            "DHCPLeaseObtained": "20240301010000.000000+060",
            "DHCPLeaseExpires": "20240302010000.000000+060",
        }))];
        let entries = interface_entries(&adapters, &settings);
        forensickle_parsers::assert_declared_fields(
            "network_interfaces",
            &INTERFACE_FIELDS,
            &entries,
        );
        assert_eq!(entries.len(), 2);
        let hidden = &entries[0];
        assert_eq!(hidden["name"], "vEthernet (Example)");
        assert_eq!(hidden["status_name"], "down");
        assert_eq!(hidden["speed"], Value::Null);
        assert_eq!(hidden["mac_address"], Value::Null);
        assert_eq!(hidden["ip_addresses"], json!([]));
        assert_eq!(hidden["dhcp_lease_obtained"], Value::Null);
        let wifi = &entries[1];
        assert_eq!(wifi["interface_index"], 12);
        assert_eq!(wifi["mac_address"], "00:11:22:33:44:AB");
        assert_eq!(wifi["interface_type_name"], "Wi-Fi");
        assert_eq!(wifi["status_name"], "up");
        assert_eq!(wifi["speed"], 866_700_000u64);
        assert_eq!(wifi["ip_addresses"], json!(["fe80::1", "192.0.2.25"]));
        assert_eq!(wifi["prefix_lengths"], json!([64, 24]));
        assert_eq!(wifi["gateways"], json!(["192.0.2.1"]));
        assert_eq!(wifi["dns_servers"], json!(["192.0.2.53", "2001:db8::53"]));
        assert_eq!(wifi["dns_suffix"], "example.test");
        assert_eq!(wifi["dhcp_enabled"], true);
        assert_eq!(wifi["dhcp_server"], "192.0.2.1");
        assert_eq!(wifi["dhcp_lease_obtained"], 1_709_251_200_000i64);
        assert_eq!(wifi["service_name"], "examplewifi");
    }

    #[test]
    fn shares_say_what_is_shared_and_which_windows_made() {
        let shares = [
            row(
                json!({"Name": "Projects", "Path": r"D:\Projects", "Description": "Team files",
                       "Type": 0, "Status": "OK", "AllowMaximum": false, "MaximumAllowed": 5}),
            ),
            row(
                json!({"Name": "ADMIN$", "Path": r"C:\Windows", "Description": "Remote Admin",
                       "Type": 2_147_483_648u64, "Status": "OK", "AllowMaximum": true}),
            ),
            row(
                json!({"Name": "IPC$", "Path": "", "Caption": "Remote IPC", "Type": 2_147_483_651u64}),
            ),
        ];
        let entries = share_entries(&shares);
        forensickle_parsers::assert_declared_fields("shares", &SHARE_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["name"], "ADMIN$");
        assert_eq!(entries[0]["share_type_name"], "disk");
        assert_eq!(entries[0]["administrative"], true);
        assert_eq!(entries[1]["name"], "IPC$");
        assert_eq!(entries[1]["path"], Value::Null);
        assert_eq!(entries[1]["description"], "Remote IPC");
        assert_eq!(entries[1]["share_type_name"], "pipe");
        let projects = &entries[2];
        assert_eq!(projects["path"], r"D:\Projects");
        assert_eq!(projects["administrative"], false);
        assert_eq!(projects["allow_maximum"], false);
        assert_eq!(projects["maximum_allowed"], 5);
    }

    #[test]
    fn disks_are_named_as_the_partition_table_names_them() {
        let disks = [
            row(
                json!({"Index": 1, "DeviceID": r"\\.\PHYSICALDRIVE1", "Model": "Example Flash USB Device",
                       "SerialNumber": " 2270E70C ", "InterfaceType": "USB", "MediaType": "Removable Media",
                       "Size": "8052964864", "Partitions": 1,
                       "PNPDeviceID": r"USBSTOR\DISK&VEN_EXAMPLE&PROD_FLASH\2270E70C&0", "Status": "OK"}),
            ),
            row(
                json!({"Index": 0, "Model": "Example NVMe 2TB", "Size": "2000396321280", "Partitions": 4,
                       "FirmwareRevision": "1B2QEXM7"}),
            ),
        ];
        let entries = disk_entries(&disks);
        forensickle_parsers::assert_declared_fields("physical_disks", &DISK_FIELDS, &entries);
        assert_eq!(entries[0]["disk"], "PhysicalDrive0");
        assert_eq!(entries[0]["size"], 2_000_396_321_280u64);
        assert_eq!(entries[0]["firmware"], "1B2QEXM7");
        assert_eq!(entries[0]["serial_number"], Value::Null);
        let stick = &entries[1];
        assert_eq!(stick["disk"], "PhysicalDrive1");
        assert_eq!(stick["serial_number"], "2270E70C");
        assert_eq!(stick["interface_type"], "USB");
        assert_eq!(stick["partitions"], 1);
    }
}
