//! How the machine's network adapters were set up, from the SYSTEM hive:
//! the addresses each was given (`network_interfaces`) and the adapters
//! themselves (`network_adapters`). Every control set is read, each entry
//! saying which and whether it is the one in use.
//!
//! # `network_interfaces`
//!
//! `Services\Tcpip\Parameters\Interfaces` has a key for each adapter, named
//! by its interface GUID, with the IPv4 settings it has now: a fixed
//! address or what DHCP gave it, the lease and the DHCP server. Under it,
//! a key for each network the adapter has been on, with the lease from
//! that network and its name (`DhcpNetworkHint`, the network's name with
//! each byte's two hex digits swapped). So an entry is one adapter, or one
//! network an adapter has been on (`network_key`).
//!
//!   source, hive_state       the hive, and whether its logs were replayed
//!   control_set, current     which control set, and whether it is in use
//!   interface_guid           the adapter's interface GUID
//!   network_key              the key of a network the adapter has been on;
//!                            empty for the adapter's own key
//!   network_name             that network's name, from the hint
//!   enable_dhcp              whether the address is from DHCP
//!   ip_address, subnet_mask, default_gateway, name_server, domain
//!                            the fixed settings, several with "; " between
//!   dhcp_ip_address, dhcp_subnet_mask, dhcp_server, dhcp_default_gateway,
//!   dhcp_name_server, dhcp_domain
//!                            what DHCP gave
//!   lease_obtained, lease_terminates
//!                            when the lease was given and when it ran out
//!   key_path, key_last_write the key, and when it was last written
//!
//! # `network_adapters`
//!
//! `Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}` has a key for
//! each network adapter Windows has installed (`0000`, `0001`, ...): its
//! driver and the device it is. `Control\NetworkSetup2\Interfaces` has,
//! for each interface, the name it is shown with and its hardware
//! addresses. They are joined by the interface GUID; an interface with no
//! adapter key is an entry of its own.
//!
//!   source, hive_state, control_set, current
//!   adapter_key              the adapter's key under the class
//!   interface_guid           its interface GUID (`NetCfgInstanceId`)
//!   driver_description, driver_date, driver_version, provider
//!   device_instance_id       the device it is, as the device tree names it
//!   component_id             what the driver says the device is
//!   alias, description       the name the interface is shown with, and the
//!                            adapter's own description
//!   interface_type           the interface's type, as a number: 6 is
//!                            Ethernet, 71 is Wi-Fi, 131 a tunnel
//!   permanent_address, current_address
//!                            the hardware address it was made with, and
//!                            the one it used (they differ where it was
//!                            changed or made random)
//!   protocols                what is bound to it
//!   key_path, key_last_write the adapter's key, and when it was last
//!                            written; for an interface with no adapter
//!                            key, the interface's

use std::collections::{BTreeMap, HashMap};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, Hive, Key};
use crate::run_keys::{HiveKind, Place};
use crate::services::{current_control_set, Values};
use crate::{ParseError, Parser, SourceFile};

pub struct NetworkInterfaces;
pub struct NetworkAdapters;

const INTERFACE_FIELDS: [&str; 26] = [
    "source",
    "hive_state",
    "control_set",
    "current",
    "interface_guid",
    "network_key",
    "network_name",
    "enable_dhcp",
    "ip_address",
    "subnet_mask",
    "default_gateway",
    "name_server",
    "domain",
    "dhcp_ip_address",
    "dhcp_subnet_mask",
    "dhcp_server",
    "dhcp_default_gateway",
    "dhcp_name_server",
    "dhcp_domain",
    "lease_obtained",
    "lease_terminates",
    "key_path",
    "key_last_write",
    "network_hint",
    "lease_obtained_raw",
    "lease_terminates_raw",
];

const ADAPTER_FIELDS: [&str; 21] = [
    "source",
    "hive_state",
    "control_set",
    "current",
    "adapter_key",
    "interface_guid",
    "driver_description",
    "driver_date",
    "driver_version",
    "provider",
    "device_instance_id",
    "component_id",
    "alias",
    "description",
    "interface_type",
    "permanent_address",
    "current_address",
    "protocols",
    "key_path",
    "key_last_write",
    "interface_key_last_write",
];

const NETWORK_CLASS: &str = r"Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

/// Each control set of a hive: its number and its key.
pub(crate) fn control_sets(hive: &Hive) -> Result<Vec<(u32, Key<'_>)>, hive::HiveError> {
    let mut found = Vec::new();
    for key in hive.root()?.subkeys()? {
        if let Some(number) = key
            .name()
            .to_ascii_lowercase()
            .strip_prefix("controlset")
            .and_then(|n| n.parse::<u32>().ok())
        {
            found.push((number, key));
        }
    }
    found.sort_by_key(|(number, _)| *number);
    Ok(found)
}

/// The key at `path` under `key`, if there is one.
pub(crate) fn under<'h>(key: &Key<'h>, path: &str) -> Result<Option<Key<'h>>, hive::HiveError> {
    let mut at = *key;
    for part in path.split('\\') {
        match at.subkey(part)? {
            Some(next) => at = next,
            None => return Ok(None),
        }
    }
    Ok(Some(at))
}

/// The SYSTEM hives among the sources.
fn system_hives(sources: &[SourceFile]) -> Result<Vec<(&SourceFile, Hive)>, ParseError> {
    Ok(load_hives(sources)?
        .into_iter()
        .filter(|(source, _)| Place::of(&source.original_path, None).kind == HiveKind::System)
        .collect())
}

/// A network's name from its hint: the bytes of the name, each written as
/// two hex digits the other way round.
pub(crate) fn network_hint(hint: &str) -> Option<String> {
    let digits: Vec<char> = hint.chars().collect();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(&format!("{}{}", pair[1], pair[0]), 16).ok())
        .collect();
    // The name is in the Windows code page, as Windows-1252 for the
    // letters it has; a byte past 0x7F that cannot be told otherwise is
    // read as Windows-1252 too.
    Some(bytes?.iter().map(|&b| windows_1252(b)).collect())
}

pub(crate) fn windows_1252(byte: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8D}', 'Ž',
        '\u{8F}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9D}',
        'ž', 'Ÿ',
    ];
    match byte {
        0x80..=0x9F => HIGH[(byte - 0x80) as usize],
        _ => byte as char,
    }
}

/// A lease time: seconds since 1970, as stored.
fn lease(values: &Values, name: &str) -> (Option<i64>, Option<u64>) {
    let raw = values.number(name);
    // A time too far off to be one is no time; the number stored is still
    // given beside it.
    let time = raw
        .filter(|&t| t > 0)
        .and_then(|t| i64::try_from(t).ok()?.checked_mul(1000));
    (time, raw)
}

fn interface_entry(
    key: &Key<'_>,
    path: &str,
    guid: &str,
    network: Option<&str>,
) -> Result<Value, hive::HiveError> {
    let (values, _) = Values::of(key, false)?;
    let hint = values.text("DhcpNetworkHint");
    let (obtained, obtained_raw) = lease(&values, "LeaseObtainedTime");
    let (terminates, terminates_raw) = lease(&values, "LeaseTerminatesTime");
    let mut out = Map::new();
    out.insert("interface_guid".into(), json!(guid));
    out.insert("network_key".into(), json!(network));
    out.insert("network_hint".into(), json!(hint));
    out.insert(
        "network_name".into(),
        json!(hint.as_deref().and_then(network_hint)),
    );
    out.insert(
        "enable_dhcp".into(),
        json!(values.number("EnableDHCP").map(|n| n != 0)),
    );
    for (field, name) in [
        ("ip_address", "IPAddress"),
        ("subnet_mask", "SubnetMask"),
        ("default_gateway", "DefaultGateway"),
        ("name_server", "NameServer"),
        ("domain", "Domain"),
        ("dhcp_ip_address", "DhcpIPAddress"),
        ("dhcp_subnet_mask", "DhcpSubnetMask"),
        ("dhcp_server", "DhcpServer"),
        ("dhcp_default_gateway", "DhcpDefaultGateway"),
        ("dhcp_name_server", "DhcpNameServer"),
        ("dhcp_domain", "DhcpDomain"),
    ] {
        let text = values.list(name).filter(|t| !t.is_empty());
        out.insert(field.into(), json!(text));
    }
    out.insert("lease_obtained".into(), json!(obtained));
    out.insert("lease_terminates".into(), json!(terminates));
    out.insert("lease_obtained_raw".into(), json!(obtained_raw));
    out.insert("lease_terminates_raw".into(), json!(terminates_raw));
    out.insert("key_path".into(), json!(path));
    out.insert("key_last_write".into(), json!(key.last_write()));
    Ok(Value::Object(out))
}

fn interfaces(hive: &Hive) -> Result<Vec<Value>, hive::HiveError> {
    let current = current_control_set(hive);
    let mut out = Vec::new();
    for (number, set) in control_sets(hive)? {
        let base = r"Services\Tcpip\Parameters\Interfaces";
        let Some(interfaces) = under(&set, base)? else {
            continue;
        };
        let set_name = set.name();
        for interface in interfaces.subkeys()? {
            let guid = interface.name();
            let path = format!(r"{set_name}\{base}\{guid}");
            let mut found = vec![interface_entry(&interface, &path, &guid, None)?];
            for network in interface.subkeys()? {
                let name = network.name();
                found.push(interface_entry(
                    &network,
                    &format!(r"{path}\{name}"),
                    &guid,
                    Some(&name),
                )?);
            }
            for mut entry in found {
                let object = entry.as_object_mut().expect("built as an object");
                object.insert("control_set".into(), json!(number));
                object.insert("current".into(), json!(current == Some(number)));
                out.push(entry);
            }
        }
    }
    Ok(out)
}

/// A hardware address as stored: six bytes, written as Windows writes
/// one.
fn hardware_address(value: Option<&hive::Value>) -> Option<String> {
    let value = value?;
    if value.kind != 3 || value.data.is_empty() {
        return None;
    }
    Some(
        value
            .data
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join("-"),
    )
}

fn adapters(hive: &Hive) -> Result<Vec<Value>, hive::HiveError> {
    let current = current_control_set(hive);
    let mut out = Vec::new();
    for (number, set) in control_sets(hive)? {
        let set_name = set.name();
        // The interfaces, by GUID.
        let mut kernels: BTreeMap<String, (Values, Option<i64>)> = BTreeMap::new();
        if let Some(interfaces) = under(&set, r"Control\NetworkSetup2\Interfaces")? {
            for interface in interfaces.subkeys()? {
                if let Some(kernel) = interface.subkey("Kernel")? {
                    let (values, _) = Values::of(&kernel, false)?;
                    kernels.insert(
                        interface.name().to_ascii_lowercase(),
                        (values, interface.last_write()),
                    );
                }
            }
        }
        let fill = |object: &mut Map<String, Value>, kernel: Option<&(Values, Option<i64>)>| {
            let get = |name: &str| kernel.and_then(|(values, _)| values.text(name));
            object.insert("alias".into(), json!(get("IfAlias")));
            object.insert("description".into(), json!(get("IfDescr")));
            object.insert(
                "interface_type".into(),
                json!(kernel.and_then(|(values, _)| values.number("IfType"))),
            );
            object.insert(
                "permanent_address".into(),
                json!(hardware_address(
                    kernel.and_then(|(values, _)| values.get("PermanentAddress"))
                )),
            );
            object.insert(
                "current_address".into(),
                json!(hardware_address(
                    kernel.and_then(|(values, _)| values.get("CurrentAddress"))
                )),
            );
            object.insert(
                "protocols".into(),
                json!(kernel.and_then(|(values, _)| values.list("ProtocolList"))),
            );
            object.insert(
                "interface_key_last_write".into(),
                json!(kernel.map(|(_, written)| *written)),
            );
        };
        let mut joined: HashMap<String, bool> = HashMap::new();
        if let Some(class) = under(&set, NETWORK_CLASS)? {
            for adapter in class.subkeys()? {
                let name = adapter.name();
                // The adapters are 0000, 0001, ...; `Properties` is not one.
                if name.len() != 4 || !name.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                let (values, _) = Values::of(&adapter, false)?;
                let guid = values.text("NetCfgInstanceId");
                let kernel = guid
                    .as_ref()
                    .and_then(|g| kernels.get(&g.to_ascii_lowercase()));
                if let Some(g) = &guid {
                    joined.insert(g.to_ascii_lowercase(), true);
                }
                let mut object = Map::new();
                object.insert("control_set".into(), json!(number));
                object.insert("current".into(), json!(current == Some(number)));
                object.insert("adapter_key".into(), json!(name));
                object.insert("interface_guid".into(), json!(guid));
                for (field, value) in [
                    ("driver_description", "DriverDesc"),
                    ("driver_date", "DriverDate"),
                    ("driver_version", "DriverVersion"),
                    ("provider", "ProviderName"),
                    ("device_instance_id", "DeviceInstanceID"),
                    ("component_id", "ComponentId"),
                ] {
                    object.insert(field.into(), json!(values.text(value)));
                }
                fill(&mut object, kernel);
                object.insert(
                    "key_path".into(),
                    json!(format!(r"{set_name}\{NETWORK_CLASS}\{name}")),
                );
                object.insert("key_last_write".into(), json!(adapter.last_write()));
                out.push(Value::Object(object));
            }
        }
        // Interfaces with no adapter key.
        for (guid, kernel) in &kernels {
            if joined.contains_key(guid) {
                continue;
            }
            let mut object = Map::new();
            object.insert("control_set".into(), json!(number));
            object.insert("current".into(), json!(current == Some(number)));
            object.insert("interface_guid".into(), json!(guid));
            fill(&mut object, Some(kernel));
            object.insert(
                "key_path".into(),
                json!(format!(
                    r"{set_name}\Control\NetworkSetup2\Interfaces\{guid}"
                )),
            );
            object.insert("key_last_write".into(), json!(kernel.1));
            out.push(Value::Object(object));
        }
    }
    Ok(out)
}

/// Runs `read` on each SYSTEM hive, giving every entry all of `fields`.
pub(crate) fn each_system_hive(
    sources: &[SourceFile],
    fields: &[&str],
    read: fn(&Hive) -> Result<Vec<Value>, hive::HiveError>,
) -> Result<Vec<Value>, ParseError> {
    let mut entries = Vec::new();
    for (source, hive) in system_hives(sources)? {
        let found = read(&hive)
            .map_err(|e| ParseError::Malformed(format!("{}: {e}", source.original_path)))?;
        for entry in found {
            let mut object: Map<String, Value> = fields
                .iter()
                .map(|f| (f.to_string(), Value::Null))
                .collect();
            if let Value::Object(found) = entry {
                object.extend(found);
            }
            object.insert("source".into(), json!(source.original_path));
            object.insert("hive_state".into(), json!(hive_state(&hive)));
            entries.push(Value::Object(object));
        }
    }
    Ok(entries)
}

impl Parser for NetworkInterfaces {
    fn artifact_id(&self) -> &'static str {
        "network_interfaces"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &INTERFACE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_system_hive(sources, &INTERFACE_FIELDS, interfaces)
    }
}

impl Parser for NetworkAdapters {
    fn artifact_id(&self) -> &'static str {
        "network_adapters"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &ADAPTER_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        each_system_hive(sources, &ADAPTER_FIELDS, adapters)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    const T: u64 = 133_537_248_000_000_000;
    const GUID: &str = "{11111111-2222-3333-4444-555555555555}";

    fn multi(parts: &[&str]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for part in parts {
            out.extend(part.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        }
        out.extend([0, 0]);
        out
    }

    fn system() -> Vec<u8> {
        let mut b = Builder::new();
        // The adapter, with what DHCP gave it now.
        let own = [
            b.value("EnableDHCP", Data::Dword(1)),
            b.value("DhcpIPAddress", Data::Text("192.168.1.20")),
            b.value("DhcpServer", Data::Text("192.168.1.1")),
            b.value("DhcpDefaultGateway", Data::Raw(7, multi(&["192.168.1.1"]))),
            b.value("LeaseObtainedTime", Data::Dword(1_709_251_200)),
            b.value("LeaseTerminatesTime", Data::Dword(1_709_337_600)),
        ];
        // A network it was on: "Cafe", each byte's digits swapped.
        let hint = [
            b.value("DhcpNetworkHint", Data::Text("34166656")),
            b.value("DhcpIPAddress", Data::Text("10.0.0.7")),
        ];
        let network = b.key("4cafe", T, &hint, &[]);
        // And one with a fixed address.
        let fixed = [
            b.value("EnableDHCP", Data::Dword(0)),
            b.value("IPAddress", Data::Raw(7, multi(&["10.1.1.5", "10.1.1.6"]))),
        ];
        let interface = b.key(GUID, T, &own, &[network]);
        let other = b.key("{99999999-0000-0000-0000-000000000000}", T, &fixed, &[]);
        let interfaces = b.key("Interfaces", T, &[], &[interface, other]);
        let parameters = b.key("Parameters", T, &[], &[interfaces]);
        let tcpip = b.key("Tcpip", T, &[], &[parameters]);
        let services = b.key("Services", T, &[], &[tcpip]);
        // The adapter's driver, and its interface.
        let adapter_values = [
            b.value("DriverDesc", Data::Text("Intel(R) Ethernet")),
            b.value("ProviderName", Data::Text("Intel")),
            b.value("NetCfgInstanceId", Data::Text(GUID)),
            b.value("DeviceInstanceID", Data::Text(r"PCI\VEN_8086")),
        ];
        let adapter = b.key("0000", T, &adapter_values, &[]);
        let properties = b.key("Properties", T, &[], &[]);
        let class = b.key(
            "{4d36e972-e325-11ce-bfc1-08002be10318}",
            T,
            &[],
            &[adapter, properties],
        );
        let classes = b.key("Class", T, &[], &[class]);
        let kernel_values = [
            b.value("IfAlias", Data::Text("Ethernet")),
            b.value("IfType", Data::Dword(6)),
            b.value(
                "PermanentAddress",
                Data::Raw(3, vec![0, 0x11, 0x22, 0x33, 0x44, 0x55]),
            ),
            b.value(
                "ProtocolList",
                Data::Raw(7, multi(&["ms_tcpip", "ms_tcpip6"])),
            ),
        ];
        let kernel = b.key("Kernel", T, &kernel_values, &[]);
        let setup_interface = b.key(&GUID.to_ascii_lowercase(), T, &[], &[kernel]);
        let alias = b.value("IfAlias", Data::Text("vEthernet"));
        let lone_kernel = b.key("Kernel", T, &[alias], &[]);
        let lone = b.key(
            "{77777777-0000-0000-0000-000000000000}",
            T,
            &[],
            &[lone_kernel],
        );
        let setup_interfaces = b.key("Interfaces", T, &[], &[setup_interface, lone]);
        let setup = b.key("NetworkSetup2", T, &[], &[setup_interfaces]);
        let control = b.key("Control", T, &[], &[classes, setup]);
        let set = b.key("ControlSet001", T, &[], &[services, control]);
        let current = b.value("Current", Data::Dword(1));
        let select = b.key("Select", T, &[current], &[]);
        let root = b.key("ROOT", T, &[], &[set, select]);
        b.finish(root, 1, 1)
    }

    fn source() -> SourceFile {
        SourceFile::from_bytes(r"C:\Windows\System32\config\SYSTEM", system())
    }

    #[test]
    fn each_adapter_and_each_network_it_was_on_is_an_entry() {
        let entries = NetworkInterfaces.parse(&[source()]).unwrap();
        crate::assert_declared_fields("network_interfaces", &INTERFACE_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let own = &entries[0];
        assert_eq!(own["interface_guid"], GUID);
        assert_eq!(own["network_key"], Value::Null);
        assert_eq!(own["enable_dhcp"], true);
        assert_eq!(own["dhcp_ip_address"], "192.168.1.20");
        assert_eq!(own["dhcp_default_gateway"], "192.168.1.1");
        assert_eq!(own["lease_obtained"], 1_709_251_200_000i64);
        assert_eq!(own["current"], true);
        assert_eq!(own["control_set"], 1);
        let cafe = &entries[1];
        assert_eq!(cafe["network_key"], "4cafe");
        assert_eq!(cafe["network_name"], "Cafe");
        assert_eq!(cafe["dhcp_ip_address"], "10.0.0.7");
        let fixed = &entries[2];
        assert_eq!(fixed["enable_dhcp"], false);
        assert_eq!(fixed["ip_address"], "10.1.1.5; 10.1.1.6");
    }

    #[test]
    fn adapters_are_joined_to_their_interfaces() {
        let entries = NetworkAdapters.parse(&[source()]).unwrap();
        crate::assert_declared_fields("network_adapters", &ADAPTER_FIELDS, &entries);
        assert_eq!(entries.len(), 2, "{entries:?}");
        let intel = &entries[0];
        assert_eq!(intel["adapter_key"], "0000");
        assert_eq!(intel["driver_description"], "Intel(R) Ethernet");
        assert_eq!(intel["alias"], "Ethernet");
        assert_eq!(intel["interface_type"], 6);
        assert_eq!(intel["permanent_address"], "00-11-22-33-44-55");
        assert_eq!(intel["protocols"], "ms_tcpip; ms_tcpip6");
        let lone = &entries[1];
        assert_eq!(lone["adapter_key"], Value::Null);
        assert_eq!(lone["alias"], "vEthernet");
    }

    #[test]
    fn a_network_hint_is_read_back_into_its_name() {
        assert_eq!(network_hint("34166656").as_deref(), Some("Cafe"));
        assert_eq!(network_hint("").as_deref(), None);
        assert_eq!(network_hint("3").as_deref(), None);
        assert_eq!(network_hint("zz").as_deref(), None);
    }
}
