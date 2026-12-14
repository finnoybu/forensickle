//! What a Mac's kernel holds as it runs: the USB devices attached, the
//! kernel extensions loaded, and how its own protections are set. All
//! asked of the system, so nothing is run and no file is read.
//!
//! `usb_devices`: one entry for each USB device attached at the moment
//! of collection, hubs among them. macOS keeps no list of the devices
//! of the past, so this is the present only.
//!   product, vendor       what the device calls itself
//!   serial_number         its serial number, where it gives one
//!   vendor_id, product_id, device_version
//!                         its identifiers, in hexadecimal as they are
//!                         looked up
//!   device_class, device_subclass, device_protocol
//!                         what kind of device it says it is
//!   location_id           where on the bus it is, in hexadecimal: the
//!                         same port gives the same number
//!   address               its number on the bus
//!   speed                 `low`, `full`, `high`, `super`, `super_plus`
//!   usb_version           the version of USB it speaks (`3.20`)
//!   container_id          shared by the parts of one physical device
//!   session_id            the kernel's number for this attachment
//!
//! `drivers`: one entry for each kernel extension the kernel has
//! loaded.
//!   name                  its bundle identifier
//!   version, path, executable_path
//!   load_order            its place in the order they were loaded
//!   base                  where in memory it is loaded, in hexadecimal
//!   size, wired_size      how much memory it takes, in bytes
//!   uuid                  of the program as loaded
//!   started               whether it has been started
//!   dependencies          the `load_order` of each it leans on
//!   apple                 true where the identifier is one of Apple's
//!
//! `security_settings`: one entry for each protection.
//!   setting               `system_integrity_protection`, `gatekeeper`,
//!                         or the kernel's name for a value
//!   value                 `enabled`, `disabled`, or the value itself
//!   raw                   the number behind it
//!   flags                 of System Integrity Protection: each part of
//!                         it that is switched off
//!   weakened              true where it is set the way that weakens
//!                         the machine, false where it is not, nothing
//!                         where the value is only a fact
//!   meaning               what the setting is
//!
//! `apfs_volumes`: one entry for each APFS volume the kernel has.
//!   name, device          what it is called and its device (`disk3s5`)
//!   uuid, group_uuid      its identifier, and that of the group a
//!                         system volume and its data volume share
//!   roles                 what it is for: `System`, `Data`, `Preboot`,
//!                         `Recovery`, `VM`, ...
//!   encrypted             true where FileVault has encrypted it
//!   locked                true where it is encrypted and not unlocked
//!   sealed                true where its content is sealed by Apple
//!   size                  in bytes
//!   case_sensitive, writable, removable, status
//!
//! `dns_resolvers`: one entry for each set of name servers in effect,
//! from the system's own record of its network state. This has what a
//! network handed out, which no settings file holds.
//!   scope                 `global` for the one in use first, `service`
//!                         for a network service's own
//!   service_id            which service, as `dns_config` names them
//!   servers, search_domains, domain_name
//!   details               all the record says

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

const USB_FIELDS: [&str; 15] = [
    "product",
    "vendor",
    "serial_number",
    "vendor_id",
    "product_id",
    "device_version",
    "device_class",
    "device_subclass",
    "device_protocol",
    "location_id",
    "address",
    "speed",
    "usb_version",
    "container_id",
    "session_id",
];

/// A number as four hexadecimal digits, as vendors and products are
/// looked up.
fn hex4(value: &Value) -> Value {
    json!(value.as_u64().map(|number| format!("{number:04x}")))
}

/// A version kept as binary-coded decimal: `0x0320` is `3.20`.
fn bcd(value: &Value) -> Value {
    json!(value
        .as_u64()
        .map(|number| format!("{:x}.{:02x}", number >> 8, number & 0xff)))
}

/// The first of `names` the properties have.
fn first<'a>(properties: &'a Value, names: &[&str]) -> &'a Value {
    names
        .iter()
        .map(|name| &properties[*name])
        .find(|value| !value.is_null())
        .unwrap_or(&Value::Null)
}

/// An entry for a USB device, from its properties in the registry of
/// devices.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn usb_device(properties: &Value) -> Value {
    let speed = match first(properties, &["Device Speed", "USBSpeed"]).as_u64() {
        Some(0) => Some("low"),
        Some(1) => Some("full"),
        Some(2) => Some("high"),
        Some(3) => Some("super"),
        Some(4) => Some("super_plus"),
        _ => None,
    };
    json!({
        "product": first(properties, &["USB Product Name", "kUSBProductString"]),
        "vendor": first(properties, &["USB Vendor Name", "kUSBVendorString"]),
        "serial_number": first(properties, &["USB Serial Number", "kUSBSerialNumberString"]),
        "vendor_id": hex4(&properties["idVendor"]),
        "product_id": hex4(&properties["idProduct"]),
        "device_version": bcd(&properties["bcdDevice"]),
        "device_class": properties["bDeviceClass"],
        "device_subclass": properties["bDeviceSubClass"],
        "device_protocol": properties["bDeviceProtocol"],
        "location_id": properties["locationID"].as_u64().map(|number| format!("{number:08x}")),
        "address": first(properties, &["USB Address", "kUSBAddress"]),
        "speed": speed,
        "usb_version": bcd(&properties["bcdUSB"]),
        "container_id": properties["kUSBContainerID"],
        "session_id": properties["sessionID"],
    })
}

pub struct UsbDevices;

impl LiveCollector for UsbDevices {
    fn artifact_id(&self) -> &'static str {
        "usb_devices"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &USB_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut entries: Vec<Value> = native::registry_entries("IOUSBHostDevice")?
            .iter()
            .map(usb_device)
            .collect();
        entries.sort_by_key(|entry| entry["location_id"].as_str().map(str::to_string));
        Ok(entries)
    }
}

const KEXT_FIELDS: [&str; 12] = [
    "name",
    "version",
    "path",
    "executable_path",
    "load_order",
    "base",
    "size",
    "wired_size",
    "uuid",
    "started",
    "dependencies",
    "apple",
];

/// Thirty-two hexadecimal digits set out as a UUID is written.
fn uuid(hex: &str) -> Option<String> {
    (hex.len() == 32 && hex.is_ascii()).then(|| {
        format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        )
        .to_uppercase()
    })
}

/// An entry for a loaded kernel extension, from what the kernel says
/// of it.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn kext(identifier: &str, info: &Value) -> Value {
    json!({
        "name": identifier,
        "version": info["CFBundleVersion"],
        "path": info["OSBundlePath"],
        "executable_path": info["OSBundleExecutablePath"],
        "load_order": info["OSBundleLoadTag"],
        "base": info["OSBundleLoadAddress"].as_u64().map(|at| format!("{at:#x}")),
        "size": info["OSBundleLoadSize"],
        "wired_size": info["OSBundleWiredSize"],
        "uuid": info["OSBundleUUID"].as_str().and_then(uuid),
        "started": info["OSBundleStarted"],
        "dependencies": info["OSBundleDependencies"],
        "apple": identifier.starts_with("com.apple.") || identifier == "__kernel__",
    })
}

pub struct LoadedKexts;

impl LiveCollector for LoadedKexts {
    fn artifact_id(&self) -> &'static str {
        "drivers"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &KEXT_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let loaded = native::loaded_kexts()?;
        let mut entries: Vec<Value> = loaded
            .as_object()
            .map(|all| all.iter().map(|(id, info)| kext(id, info)).collect())
            .unwrap_or_default();
        entries.sort_by_key(|entry| entry["load_order"].as_u64());
        Ok(entries)
    }
}

const SETTING_FIELDS: [&str; 6] = ["setting", "value", "raw", "flags", "weakened", "meaning"];

/// The parts of System Integrity Protection that can be switched off,
/// from `sys/csr.h`.
const SIP_FLAGS: [(u32, &str); 12] = [
    (0x1, "allow_untrusted_kexts"),
    (0x2, "allow_unrestricted_fs"),
    (0x4, "allow_task_for_pid"),
    (0x8, "allow_kernel_debugger"),
    (0x10, "allow_apple_internal"),
    (0x20, "allow_unrestricted_dtrace"),
    (0x40, "allow_unrestricted_nvram"),
    (0x80, "allow_device_configuration"),
    (0x100, "allow_any_recovery_os"),
    (0x200, "allow_unapproved_kexts"),
    (0x400, "allow_executable_policy_override"),
    (0x800, "allow_unauthenticated_root"),
];

/// The entry for System Integrity Protection, from the kernel's number
/// for what of it is switched off.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn sip(config: u32) -> Value {
    let flags: Vec<&str> = SIP_FLAGS
        .iter()
        .filter(|(bit, _)| config & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    json!({
        "setting": "system_integrity_protection",
        "value": if config == 0 { "enabled" } else { "disabled" },
        "raw": config,
        "flags": flags,
        "weakened": config != 0,
        "meaning": "Keeps even root from changing the system's files, loading unsigned kernel extensions and reaching into other processes. Each flag is a part of it switched off.",
    })
}

/// The entry for a switch that is either on or off, weakened where it
/// is not as `safe` says.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn switch(setting: &str, on: bool, safe: bool, meaning: &str) -> Value {
    json!({
        "setting": setting,
        "value": if on { "enabled" } else { "disabled" },
        "raw": u8::from(on),
        "flags": null,
        "weakened": on != safe,
        "meaning": meaning,
    })
}

/// What the kernel's values say of its protections: each with its
/// name, whether a number other than `safe` weakens the machine, and
/// what it is.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
const KERNEL_SETTINGS: [(&str, Option<i64>, &str); 6] = [
    (
        "kern.bootargs",
        None,
        "The arguments the kernel was started with. They are empty on a Mac left as it came; arguments here can switch off code signing checks.",
    ),
    (
        "kern.secure_kernel",
        None,
        "Whether the kernel was built as a secure kernel.",
    ),
    (
        "kern.hv_vmm_present",
        None,
        "1 where macOS is itself running inside a virtual machine.",
    ),
    (
        "security.mac.proc_enforce",
        Some(1),
        "Whether the kernel's security policies are enforced on processes.",
    ),
    (
        "security.mac.vnode_enforce",
        Some(1),
        "Whether the kernel's security policies are enforced on files.",
    ),
    (
        "security.mac.amfi.developer_mode_status",
        None,
        "1 where developer mode is on, which lets programs be debugged and locally signed programs run.",
    ),
];

/// The entry for one of the kernel's values.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn kernel_setting(name: &str, value: Value, safe: Option<i64>, meaning: &str) -> Value {
    let weakened = match (name, safe) {
        ("kern.bootargs", _) => Some(value.as_str().is_some_and(|text| !text.trim().is_empty())),
        (_, Some(safe)) => Some(value.as_i64() != Some(safe)),
        _ => None,
    };
    json!({
        "setting": name,
        "value": match &value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        },
        "raw": value.as_i64(),
        "flags": null,
        "weakened": weakened,
        "meaning": meaning,
    })
}

const VOLUME_FIELDS: [&str; 13] = [
    "name",
    "device",
    "uuid",
    "group_uuid",
    "roles",
    "encrypted",
    "locked",
    "sealed",
    "size",
    "case_sensitive",
    "writable",
    "removable",
    "status",
];

/// A flag the registry of devices gives as a flag or as `Yes` or `No`.
fn flag(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) => match text.as_str() {
            "Yes" => Some(true),
            "No" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// An entry for an APFS volume, from its properties in the registry of
/// devices. A volume that says nothing of encryption is not encrypted.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn volume(properties: &Value) -> Value {
    json!({
        "name": properties["FullName"],
        "device": properties["BSD Name"],
        "uuid": properties["UUID"],
        "group_uuid": properties["VolGroupUUID"],
        "roles": properties["Role"],
        "encrypted": flag(&properties["Encrypted"]).unwrap_or(false),
        "locked": flag(&properties["Locked"]).unwrap_or(false),
        "sealed": flag(&properties["Sealed"]),
        "size": properties["Size"],
        "case_sensitive": flag(&properties["CaseSensitive"]),
        "writable": flag(&properties["Writable"]),
        "removable": flag(&properties["Removable"]),
        "status": properties["Status"],
    })
}

/// The entry for FileVault, from the volumes: it is on where the
/// volume that holds people's files is encrypted. Nothing where no
/// such volume is found.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn filevault(volumes: &[Value]) -> Option<Value> {
    let data: Vec<&Value> = volumes
        .iter()
        .filter(|volume| {
            volume["roles"]
                .as_array()
                .is_some_and(|roles| roles.iter().any(|role| role == "Data"))
        })
        .collect();
    (!data.is_empty()).then(|| {
        switch(
            "filevault",
            data.iter().all(|volume| volume["encrypted"] == true),
            true,
            "Encrypts the volume that holds people's files, so that the disk cannot be read without a password.",
        )
    })
}

pub struct ApfsVolumes;

impl LiveCollector for ApfsVolumes {
    fn artifact_id(&self) -> &'static str {
        "apfs_volumes"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &VOLUME_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let mut entries: Vec<Value> = native::registry_entries("AppleAPFSVolume")?
            .iter()
            .map(volume)
            .collect();
        entries.sort_by_key(|entry| entry["device"].as_str().map(str::to_string));
        Ok(entries)
    }
}

const RESOLVER_FIELDS: [&str; 6] = [
    "scope",
    "service_id",
    "servers",
    "search_domains",
    "domain_name",
    "details",
];

/// An entry for a set of name servers, from the key it is kept under
/// in the system's record of its network state and what is there.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn resolver(key: &str, value: &Value) -> Value {
    let service = key
        .strip_prefix("State:/Network/Service/")
        .and_then(|rest| rest.strip_suffix("/DNS"));
    json!({
        "scope": if service.is_some() { "service" } else { "global" },
        "service_id": service,
        "servers": value["ServerAddresses"],
        "search_domains": value["SearchDomains"],
        "domain_name": value["DomainName"],
        "details": value,
    })
}

pub struct DnsResolvers;

impl LiveCollector for DnsResolvers {
    fn artifact_id(&self) -> &'static str {
        "dns_resolvers"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &RESOLVER_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        let state = native::network_state("State:/Network/(Global|Service/[^/]+)/DNS")?;
        Ok(state
            .as_object()
            .map(|all| {
                all.iter()
                    .map(|(key, value)| resolver(key, value))
                    .collect()
            })
            .unwrap_or_default())
    }
}

pub struct SecuritySettings;

impl LiveCollector for SecuritySettings {
    fn artifact_id(&self) -> &'static str {
        "security_settings"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        &SETTING_FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        Ok(native::settings())
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;

    pub fn registry_entries(_: &str) -> Result<Vec<Value>, LiveError> {
        Ok(Vec::new())
    }

    pub fn network_state(_: &str) -> Result<Value, LiveError> {
        Ok(Value::Null)
    }

    pub fn loaded_kexts() -> Result<Value, LiveError> {
        Ok(Value::Null)
    }

    pub fn settings() -> Vec<Value> {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::{c_char, c_void, CString};

    use serde_json::Map;

    use super::*;

    type Ref = *const c_void;

    const UTF8: u32 = 0x0800_0100;
    const SINT64: isize = 4;
    const FLOAT64: isize = 6;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFBooleanTrue: Ref;
        static kCFTypeArrayCallBacks: c_void;
        fn CFArrayCreate(
            allocator: Ref,
            values: *const Ref,
            count: isize,
            callbacks: *const c_void,
        ) -> Ref;
        fn CFRelease(cf: Ref);
        fn CFGetTypeID(cf: Ref) -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFBooleanGetTypeID() -> usize;
        fn CFDataGetTypeID() -> usize;
        fn CFArrayGetTypeID() -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFStringCreateWithCString(allocator: Ref, text: *const c_char, encoding: u32) -> Ref;
        fn CFStringGetLength(text: Ref) -> isize;
        fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
        fn CFStringGetCString(text: Ref, buffer: *mut c_char, size: isize, encoding: u32) -> u8;
        fn CFNumberIsFloatType(number: Ref) -> u8;
        fn CFNumberGetValue(number: Ref, kind: isize, value: *mut c_void) -> u8;
        fn CFBooleanGetValue(flag: Ref) -> u8;
        fn CFDataGetLength(data: Ref) -> isize;
        fn CFDataGetBytePtr(data: Ref) -> *const u8;
        fn CFArrayGetCount(list: Ref) -> isize;
        fn CFArrayGetValueAtIndex(list: Ref, at: isize) -> Ref;
        fn CFDictionaryGetCount(map: Ref) -> isize;
        fn CFDictionaryGetKeysAndValues(map: Ref, keys: *mut Ref, values: *mut Ref);
    }

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn KextManagerCopyLoadedKextInfo(identifiers: Ref, keys: Ref) -> Ref;
        fn IOServiceMatching(class: *const c_char) -> Ref;
        fn IOServiceGetMatchingServices(port: u32, matching: Ref, found: *mut u32) -> i32;
        fn IOIteratorNext(iterator: u32) -> u32;
        fn IORegistryEntryCreateCFProperties(
            entry: u32,
            properties: *mut Ref,
            allocator: Ref,
            options: u32,
        ) -> i32;
        fn IOObjectRelease(object: u32) -> i32;
    }

    #[link(name = "SystemConfiguration", kind = "framework")]
    extern "C" {
        fn SCDynamicStoreCreate(allocator: Ref, name: Ref, callout: Ref, context: Ref) -> Ref;
        fn SCDynamicStoreCopyMultiple(store: Ref, keys: Ref, patterns: Ref) -> Ref;
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecAssessmentControl(control: Ref, arguments: *mut c_void, errors: *mut Ref) -> u8;
    }

    extern "C" {
        fn csr_get_active_config(config: *mut u32) -> i32;
    }

    /// How much of a run of bytes is given: a key or an identifier is
    /// short, and what is longer is some device's own data.
    const MOST_BYTES: usize = 64;

    /// A value of the system's as JSON: text, numbers, flags, lists and
    /// dictionaries as themselves, bytes in hexadecimal, and anything
    /// else as nothing.
    ///
    /// # Safety
    /// `cf` must be a live Core Foundation object or null.
    unsafe fn to_json(cf: Ref, depth: usize) -> Value {
        if cf.is_null() || depth > 8 {
            return Value::Null;
        }
        let kind = CFGetTypeID(cf);
        if kind == CFStringGetTypeID() {
            let size = CFStringGetMaximumSizeForEncoding(CFStringGetLength(cf), UTF8) + 1;
            let mut buffer = vec![0u8; size.max(1) as usize];
            if CFStringGetCString(cf, buffer.as_mut_ptr().cast(), size, UTF8) == 0 {
                return Value::Null;
            }
            let end = buffer
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(buffer.len());
            json!(String::from_utf8_lossy(&buffer[..end]))
        } else if kind == CFBooleanGetTypeID() {
            json!(CFBooleanGetValue(cf) != 0)
        } else if kind == CFNumberGetTypeID() {
            if CFNumberIsFloatType(cf) != 0 {
                let mut value = 0f64;
                CFNumberGetValue(cf, FLOAT64, (&mut value as *mut f64).cast());
                json!(value)
            } else {
                let mut value = 0i64;
                CFNumberGetValue(cf, SINT64, (&mut value as *mut i64).cast());
                // An address in the kernel has its top bit set, and is
                // wanted as the number it is.
                if value < 0 {
                    json!(value as u64)
                } else {
                    json!(value)
                }
            }
        } else if kind == CFDataGetTypeID() {
            let length = CFDataGetLength(cf).max(0) as usize;
            let bytes = CFDataGetBytePtr(cf);
            if bytes.is_null() || length > MOST_BYTES {
                return Value::Null;
            }
            let bytes = std::slice::from_raw_parts(bytes, length);
            json!(bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>())
        } else if kind == CFArrayGetTypeID() {
            let count = CFArrayGetCount(cf);
            Value::Array(
                (0..count)
                    .map(|at| to_json(CFArrayGetValueAtIndex(cf, at), depth + 1))
                    .collect(),
            )
        } else if kind == CFDictionaryGetTypeID() {
            let count = CFDictionaryGetCount(cf).max(0) as usize;
            let mut keys = vec![std::ptr::null(); count];
            let mut values = vec![std::ptr::null(); count];
            CFDictionaryGetKeysAndValues(cf, keys.as_mut_ptr(), values.as_mut_ptr());
            let mut map = Map::new();
            for (key, value) in keys.into_iter().zip(values) {
                if let Value::String(key) = to_json(key, depth + 1) {
                    map.insert(key, to_json(value, depth + 1));
                }
            }
            Value::Object(map)
        } else {
            Value::Null
        }
    }

    /// Text as the system keeps it, to be released by whoever asks.
    fn cf_text(text: &str) -> Option<Ref> {
        let text = CString::new(text).ok()?;
        // SAFETY: the text is copied by the call.
        let made = unsafe { CFStringCreateWithCString(std::ptr::null(), text.as_ptr(), UTF8) };
        (!made.is_null()).then_some(made)
    }

    /// What the system's record of its network state has under the
    /// keys that match `pattern`, by key.
    pub fn network_state(pattern: &str) -> Result<Value, LiveError> {
        let failed = || {
            LiveError::Failed("the system's record of its network state could not be read".into())
        };
        let name = cf_text("forensickle").ok_or_else(failed)?;
        let pattern = cf_text(pattern).ok_or_else(failed)?;
        // SAFETY: each thing made or copied here is released here, and
        // the list holds the pattern only until it is released.
        unsafe {
            let store =
                SCDynamicStoreCreate(std::ptr::null(), name, std::ptr::null(), std::ptr::null());
            let patterns = CFArrayCreate(std::ptr::null(), &pattern, 1, &kCFTypeArrayCallBacks);
            let found = if store.is_null() || patterns.is_null() {
                std::ptr::null()
            } else {
                SCDynamicStoreCopyMultiple(store, std::ptr::null(), patterns)
            };
            let value = to_json(found, 0);
            for made in [found, patterns, store, pattern, name] {
                if !made.is_null() {
                    CFRelease(made);
                }
            }
            if value.is_null() {
                return Err(failed());
            }
            Ok(value)
        }
    }

    /// The properties of each thing of a class in the registry of
    /// devices.
    pub fn registry_entries(class: &str) -> Result<Vec<Value>, LiveError> {
        let class = CString::new(class).expect("no nul in the name");
        let mut found = Vec::new();
        // SAFETY: the matching dictionary is consumed by the call that
        // takes it; the iterator, each device and each device's
        // properties are released once read.
        unsafe {
            let matching = IOServiceMatching(class.as_ptr());
            if matching.is_null() {
                return Err(LiveError::Failed(
                    "the registry of devices could not be asked".into(),
                ));
            }
            let mut iterator = 0u32;
            let result = IOServiceGetMatchingServices(0, matching, &mut iterator);
            if result != 0 {
                return Err(LiveError::Failed(format!(
                    "the registry of devices could not be listed: {result:#x}"
                )));
            }
            loop {
                let device = IOIteratorNext(iterator);
                if device == 0 {
                    break;
                }
                let mut properties: Ref = std::ptr::null();
                if IORegistryEntryCreateCFProperties(device, &mut properties, std::ptr::null(), 0)
                    == 0
                    && !properties.is_null()
                {
                    found.push(to_json(properties, 0));
                    CFRelease(properties);
                }
                IOObjectRelease(device);
            }
            IOObjectRelease(iterator);
        }
        Ok(found)
    }

    /// What the kernel says of each kernel extension it has loaded, by
    /// bundle identifier.
    pub fn loaded_kexts() -> Result<Value, LiveError> {
        // SAFETY: with no identifiers and no keys named the call gives
        // everything, as a dictionary this then owns and releases.
        unsafe {
            let loaded = KextManagerCopyLoadedKextInfo(std::ptr::null(), std::ptr::null());
            if loaded.is_null() {
                return Err(LiveError::Failed(
                    "the kernel did not say which kernel extensions it has loaded".into(),
                ));
            }
            let value = to_json(loaded, 0);
            CFRelease(loaded);
            Ok(value)
        }
    }

    /// One of the kernel's values: text where it is text, else a number.
    fn sysctl(name: &str) -> Option<Value> {
        let key = CString::new(name).ok()?;
        let mut buffer = [0u8; 1024];
        let mut size = buffer.len();
        // SAFETY: `size` says how much room `buffer` has, and comes back
        // as how much of it was filled.
        let result = unsafe {
            libc::sysctlbyname(
                key.as_ptr(),
                buffer.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if result != 0 {
            return None;
        }
        let filled = &buffer[..size.min(buffer.len())];
        if name == "kern.bootargs" {
            let end = filled
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(filled.len());
            return Some(json!(String::from_utf8_lossy(&filled[..end])));
        }
        match filled.len() {
            4 => Some(json!(i32::from_ne_bytes(filled.try_into().ok()?))),
            8 => Some(json!(i64::from_ne_bytes(filled.try_into().ok()?))),
            _ => None,
        }
    }

    /// Whether Gatekeeper checks what is opened, as `spctl --status`
    /// asks it.
    fn gatekeeper() -> Option<bool> {
        let name = cf_text("ui-status")?;
        // SAFETY: the control's name is released once used; the answer
        // is one of the two shared flags, which are not owned.
        unsafe {
            let mut answer: Ref = std::ptr::null();
            let mut error: Ref = std::ptr::null();
            let done = SecAssessmentControl(name, (&mut answer as *mut Ref).cast(), &mut error);
            CFRelease(name);
            if !error.is_null() {
                CFRelease(error);
            }
            (done != 0 && !answer.is_null()).then(|| answer == kCFBooleanTrue)
        }
    }

    pub fn settings() -> Vec<Value> {
        let mut entries = Vec::new();
        let mut config = 0u32;
        // SAFETY: the call fills the one number it is given.
        if unsafe { csr_get_active_config(&mut config) } == 0 {
            entries.push(sip(config));
        }
        if let Some(on) = gatekeeper() {
            entries.push(switch(
                "gatekeeper",
                on,
                true,
                "Checks a program that came from elsewhere before it first opens: that it is signed, and that Apple has seen it.",
            ));
        }
        if let Ok(volumes) = registry_entries("AppleAPFSVolume") {
            let volumes: Vec<Value> = volumes.iter().map(volume).collect();
            entries.extend(filevault(&volumes));
        }
        for (name, safe, meaning) in KERNEL_SETTINGS {
            if let Some(value) = sysctl(name) {
                entries.push(kernel_setting(name, value, safe, meaning));
            }
        }
        entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_usb_device_gives_its_names_and_its_numbers_as_they_are_looked_up() {
        let entry = usb_device(&json!({
            "USB Product Name": "Example Disk",
            "kUSBVendorString": "Example Works",
            "USB Serial Number": "0123456789AB",
            "idVendor": 1423,
            "idProduct": 25479,
            "bcdDevice": 0x0102,
            "bcdUSB": 0x0320,
            "bDeviceClass": 0,
            "bDeviceSubClass": 0,
            "bDeviceProtocol": 0,
            "locationID": 0x0112_0000,
            "USB Address": 4,
            "Device Speed": 3,
            "kUSBContainerID": "0a1b2c3d-0000-0000-0000-000000000001",
            "sessionID": 123_456_789u64,
        }));
        forensickle_parsers::assert_declared_fields(
            "usb_devices",
            &USB_FIELDS,
            std::slice::from_ref(&entry),
        );
        assert_eq!(
            (&entry["product"], &entry["vendor"]),
            (&json!("Example Disk"), &json!("Example Works"))
        );
        assert_eq!(
            (&entry["vendor_id"], &entry["product_id"]),
            (&json!("058f"), &json!("6387"))
        );
        assert_eq!(
            (&entry["device_version"], &entry["usb_version"]),
            (&json!("1.02"), &json!("3.20"))
        );
        assert_eq!(
            (&entry["location_id"], &entry["speed"]),
            (&json!("01120000"), &json!("super"))
        );
        assert_eq!(
            (&entry["address"], &entry["serial_number"]),
            (&json!(4), &json!("0123456789AB"))
        );
        let bare = usb_device(&json!({"idVendor": 1}));
        forensickle_parsers::assert_declared_fields(
            "usb_devices",
            &USB_FIELDS,
            std::slice::from_ref(&bare),
        );
        assert_eq!(
            (&bare["product"], &bare["speed"], &bare["vendor_id"]),
            (&Value::Null, &Value::Null, &json!("0001"))
        );
    }

    #[test]
    fn a_loaded_kernel_extension_says_where_it_is_and_what_it_leans_on() {
        let entry = kext(
            "org.example.driver",
            &json!({
                "CFBundleVersion": "2.1",
                "OSBundlePath": "/Library/Extensions/Example.kext",
                "OSBundleExecutablePath": "/Library/Extensions/Example.kext/Contents/MacOS/Example",
                "OSBundleLoadTag": 201,
                "OSBundleLoadAddress": 0xffff_fe00_0750_0000u64,
                "OSBundleLoadSize": 16384,
                "OSBundleWiredSize": 16384,
                "OSBundleUUID": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
                "OSBundleStarted": true,
                "OSBundleDependencies": [1, 4, 5],
            }),
        );
        forensickle_parsers::assert_declared_fields(
            "drivers",
            &KEXT_FIELDS,
            std::slice::from_ref(&entry),
        );
        assert_eq!(
            (&entry["name"], &entry["apple"]),
            (&json!("org.example.driver"), &json!(false))
        );
        assert_eq!(
            (&entry["base"], &entry["load_order"]),
            (&json!("0xfffffe0007500000"), &json!(201))
        );
        assert_eq!(entry["uuid"], "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9");
        assert_eq!(
            (&entry["dependencies"], &entry["started"]),
            (&json!([1, 4, 5]), &json!(true))
        );
        let kernel = kext("__kernel__", &json!({}));
        forensickle_parsers::assert_declared_fields(
            "drivers",
            &KEXT_FIELDS,
            std::slice::from_ref(&kernel),
        );
        assert_eq!(
            (&kernel["apple"], &kernel["uuid"]),
            (&json!(true), &Value::Null)
        );
    }

    #[test]
    fn a_protection_says_whether_it_is_set_the_way_that_weakens_the_machine() {
        let whole = sip(0);
        let holed = sip(0x803);
        let entries = [
            whole.clone(),
            holed.clone(),
            switch("gatekeeper", false, true, "made up"),
            kernel_setting(
                "kern.bootargs",
                json!("amfi_get_out_of_my_way=1"),
                None,
                "made up",
            ),
            kernel_setting("kern.bootargs", json!(""), None, "made up"),
            kernel_setting("security.mac.proc_enforce", json!(0), Some(1), "made up"),
            kernel_setting("kern.hv_vmm_present", json!(1), None, "made up"),
        ];
        forensickle_parsers::assert_declared_fields("security_settings", &SETTING_FIELDS, &entries);
        assert_eq!(
            (&whole["value"], &whole["weakened"], &whole["flags"]),
            (&json!("enabled"), &json!(false), &json!([]))
        );
        assert_eq!(
            (&holed["value"], &holed["weakened"]),
            (&json!("disabled"), &json!(true))
        );
        assert_eq!(
            holed["flags"],
            json!([
                "allow_untrusted_kexts",
                "allow_unrestricted_fs",
                "allow_unauthenticated_root"
            ])
        );
        assert_eq!(
            (&entries[2]["value"], &entries[2]["weakened"]),
            (&json!("disabled"), &json!(true))
        );
        assert_eq!(
            (&entries[3]["weakened"], &entries[4]["weakened"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(
            (&entries[5]["weakened"], &entries[5]["value"]),
            (&json!(true), &json!("0"))
        );
        assert_eq!(
            (&entries[6]["weakened"], &entries[6]["raw"]),
            (&Value::Null, &json!(1))
        );
    }

    #[test]
    fn a_volume_says_what_it_is_for_and_filevault_is_read_from_the_data_volume() {
        let system = volume(&json!({
            "FullName": "Macintosh HD", "BSD Name": "disk3s1", "UUID": "0A1B2C3D-0000-0000-0000-000000000001",
            "VolGroupUUID": "0A1B2C3D-0000-0000-0000-000000000009", "Role": ["System"], "Sealed": "Yes",
            "Size": 494384795648u64, "CaseSensitive": false, "Writable": false, "Removable": false, "Status": "Online",
        }));
        let data = volume(
            &json!({"FullName": "Data", "BSD Name": "disk3s5", "Role": ["Data"], "Encrypted": true, "Locked": false, "Sealed": "No"}),
        );
        let open = volume(&json!({"FullName": "Data", "Role": ["Data"]}));
        forensickle_parsers::assert_declared_fields(
            "apfs_volumes",
            &VOLUME_FIELDS,
            &[system.clone(), data.clone(), open.clone()],
        );
        assert_eq!(
            (&system["sealed"], &system["encrypted"], &system["roles"]),
            (&json!(true), &json!(false), &json!(["System"]))
        );
        assert_eq!(
            (&data["encrypted"], &data["locked"], &data["sealed"]),
            (&json!(true), &json!(false), &json!(false))
        );
        let on = filevault(&[system.clone(), data]).unwrap();
        let off = filevault(&[system.clone(), open]).unwrap();
        forensickle_parsers::assert_declared_fields(
            "security_settings",
            &SETTING_FIELDS,
            &[on.clone(), off.clone()],
        );
        assert_eq!(
            (&on["value"], &on["weakened"]),
            (&json!("enabled"), &json!(false))
        );
        assert_eq!(
            (&off["value"], &off["weakened"]),
            (&json!("disabled"), &json!(true))
        );
        assert_eq!(filevault(&[system]), None);
    }

    #[test]
    fn name_servers_in_effect_say_whether_they_are_the_first_or_a_services_own() {
        let global = resolver(
            "State:/Network/Global/DNS",
            &json!({"ServerAddresses": ["192.0.2.1"], "__ORDER__": 0}),
        );
        let service = resolver(
            "State:/Network/Service/0A1B2C3D-0000-0000-0000-000000000001/DNS",
            &json!({"ServerAddresses": ["198.51.100.53"], "SearchDomains": ["example.org"], "DomainName": "example.org"}),
        );
        forensickle_parsers::assert_declared_fields(
            "dns_resolvers",
            &RESOLVER_FIELDS,
            &[global.clone(), service.clone()],
        );
        assert_eq!(
            (&global["scope"], &global["service_id"], &global["servers"]),
            (&json!("global"), &Value::Null, &json!(["192.0.2.1"]))
        );
        assert_eq!(global["details"]["__ORDER__"], 0);
        assert_eq!(
            (&service["scope"], &service["service_id"]),
            (
                &json!("service"),
                &json!("0A1B2C3D-0000-0000-0000-000000000001")
            )
        );
        assert_eq!(
            (&service["search_domains"], &service["domain_name"]),
            (&json!(["example.org"]), &json!("example.org"))
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn this_mac_says_what_it_has_loaded_and_how_it_is_protected() {
        let kexts = LoadedKexts.collect().unwrap();
        forensickle_parsers::assert_declared_fields("drivers", &KEXT_FIELDS, &kexts);
        assert!(kexts.iter().any(|kext| kext["name"] == "__kernel__"));
        assert!(kexts.iter().all(|kext| kext["load_order"].is_u64()));
        let devices = UsbDevices.collect().unwrap();
        forensickle_parsers::assert_declared_fields("usb_devices", &USB_FIELDS, &devices);
        let settings = SecuritySettings.collect().unwrap();
        forensickle_parsers::assert_declared_fields(
            "security_settings",
            &SETTING_FIELDS,
            &settings,
        );
        assert!(settings
            .iter()
            .any(|setting| setting["setting"] == "system_integrity_protection"));
    }

    /// Prints counts and shapes from this Mac: for looking by hand.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn dump() {
        let kexts = LoadedKexts.collect().unwrap();
        let has = |field: &str| kexts.iter().filter(|kext| !kext[field].is_null()).count();
        println!(
            "kexts: {}, not apple {}, with path {}, uuid {}, base {}, started {}",
            kexts.len(),
            kexts.iter().filter(|kext| kext["apple"] == false).count(),
            has("path"),
            has("uuid"),
            has("base"),
            kexts.iter().filter(|kext| kext["started"] == true).count(),
        );
        let devices = UsbDevices.collect().unwrap();
        let have = |field: &str| {
            devices
                .iter()
                .filter(|device| !device[field].is_null())
                .count()
        };
        println!(
            "usb: {}, product {}, vendor {}, serial {}, speed {}, usb_version {}, container {}",
            devices.len(),
            have("product"),
            have("vendor"),
            have("serial_number"),
            have("speed"),
            have("usb_version"),
            have("container_id"),
        );
        let volumes = ApfsVolumes.collect().unwrap();
        forensickle_parsers::assert_declared_fields("apfs_volumes", &VOLUME_FIELDS, &volumes);
        println!(
            "volumes: {}, encrypted {}, sealed {}, with roles {}",
            volumes.len(),
            volumes
                .iter()
                .filter(|volume| volume["encrypted"] == true)
                .count(),
            volumes
                .iter()
                .filter(|volume| volume["sealed"] == true)
                .count(),
            volumes
                .iter()
                .filter(|volume| volume["roles"].is_array())
                .count(),
        );
        let resolvers = DnsResolvers.collect().unwrap();
        forensickle_parsers::assert_declared_fields("dns_resolvers", &RESOLVER_FIELDS, &resolvers);
        println!(
            "resolvers: {}, global {}, with servers {}",
            resolvers.len(),
            resolvers
                .iter()
                .filter(|resolver| resolver["scope"] == "global")
                .count(),
            resolvers
                .iter()
                .filter(|resolver| resolver["servers"].is_array())
                .count(),
        );
        for setting in SecuritySettings.collect().unwrap() {
            println!(
                "{}: {} raw {} weakened {} flags {}",
                setting["setting"],
                setting["value"],
                setting["raw"],
                setting["weakened"],
                setting["flags"]
            );
        }
    }
}
