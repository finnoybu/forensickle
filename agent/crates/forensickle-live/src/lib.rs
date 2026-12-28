//! Live-state collectors.
//!
//! Some artifacts are not files: the process table, open connections, the
//! DNS cache. They exist only on a running endpoint, so they can only be
//! read there and can never be collected for later parsing. A collector
//! returns entries in the same shape a parser does.

use forensickle_core::Platform;
use serde_json::Value;

mod arp_cache;
mod audit_policy;
mod bitlocker;
mod browser_cache;
mod dns_cache;
mod drivers;
pub mod event_messages;
mod exe;
mod file_listing;
mod handles;
mod linux_network;
mod linux_bpf;
mod linux_container_changes;
mod linux_conntrack;
mod linux_firewall_state;
mod linux_zfs;
mod linux_kernel_hooks;
mod linux_boot_files;
mod linux_security_modules;
mod linux_uefi;
mod linux_kernel_settings;
mod linux_raw_sockets;
mod linux_unix_sockets;
mod linux_package_files;
mod linux_packaged_files;
mod linux_state;
mod linux_usb;
mod mac_checks;
mod mac_files;
mod mac_kernel;
mod mac_launch_services;
mod mac_launchd;
mod mac_modules;
mod mac_network;
mod mac_running_apps;
mod mac_sharing;
mod mac_signatures;
mod mac_state;
mod mac_trash;
mod net_sessions;
mod network_connections;
mod outlook_files;
mod partition_table;
mod process_list;
mod process_modules;
mod processes;
mod shadow_copies;
mod shadow_copy_files;
pub use shadow_copy_files::look_in_shadow_copies;
mod system_state;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_arp;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_audit;
#[cfg(windows)]
mod win_bitlocker;
#[cfg(windows)]
mod win_dns;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_drivers;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_event_messages;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_handles;
#[cfg(all(test, any(windows, forensickle_typecheck)))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_i30_check;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_interfaces;
#[cfg(all(test, any(windows, forensickle_typecheck)))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_logfile_check;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_modules;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_net;
#[cfg(all(test, any(windows, forensickle_typecheck)))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_sddl_check;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_services;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_sessions;
#[cfg_attr(not(windows), allow(dead_code))]
mod win_environment;
#[cfg_attr(not(windows), allow(dead_code))]
mod win_routes;
#[cfg(windows)]
mod win_shadow;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_sign;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_volumes;
#[cfg(windows)]
mod win_wmi;
#[cfg(windows)]
mod win_wmi_events;
mod wmi_persistence;

/// What the service manager reports about one service or driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    /// The name Windows shows for it: its display name in this machine's
    /// language, or its own name where it has none.
    pub display_name: String,
    pub state: u32,
    /// The process it runs in; zero if it is not running or is a driver.
    pub process_id: u32,
    /// Which requests it takes (stop, pause and so on), as Windows' flags.
    pub controls_accepted: u32,
}

impl ServiceStatus {
    pub fn state_name(&self) -> &'static str {
        match self.state {
            1 => "stopped",
            2 => "start pending",
            3 => "stop pending",
            4 => "running",
            5 => "continue pending",
            6 => "pause pending",
            7 => "paused",
            _ => "unknown",
        }
    }
}

/// The state of every Windows service and driver, by name in lower case.
/// `None` where there is no service manager to ask.
pub fn service_states() -> Option<Result<std::collections::HashMap<String, ServiceStatus>, String>>
{
    #[cfg(windows)]
    return Some(win_services::service_states());
    #[cfg(not(windows))]
    None
}

/// The text that a name stored as a reference into a file stands for
/// (`@%SystemRoot%\system32\x.dll,-100`), as Windows resolves it on this
/// machine. `None` if it cannot be resolved, or anywhere but Windows.
pub fn indirect_text(stored: &str) -> Option<String> {
    #[cfg(windows)]
    return win_services::indirect_text(stored);
    #[cfg(not(windows))]
    {
        let _ = stored;
        None
    }
}

/// A volume this machine has a drive letter for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// `C:`
    pub letter: String,
    /// The serial number given when the volume was formatted.
    pub serial: u32,
    /// The device Windows knows it as: `\Device\HarddiskVolume3`.
    pub device: String,
    /// How the volume is formatted, as Windows names it: `NTFS`, `exFAT`,
    /// `FAT32`. Empty where Windows did not say.
    pub file_system: String,
}

/// The most memory this process has held at one time so far, in bytes.
/// `None` where that cannot be found out, and anywhere but Windows.
pub fn peak_memory() -> Option<u64> {
    #[cfg(windows)]
    return win::peak_memory();
    #[cfg(not(windows))]
    None
}

/// The fixed and removable drives of this machine, each with its volume's
/// serial number and device. `None` anywhere but Windows.
pub fn volumes() -> Option<Vec<Volume>> {
    #[cfg(windows)]
    return Some(win_volumes::volumes());
    #[cfg(not(windows))]
    None
}

#[derive(Debug, thiserror::Error)]
pub enum LiveError {
    #[error("could not run '{command}': {source}")]
    Command {
        command: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Failed(String),
}

pub trait LiveCollector: Sync {
    /// The registry `artifact_id` this collector implements.
    fn artifact_id(&self) -> &'static str;
    fn platforms(&self) -> &'static [Platform];
    /// Every field an entry carries, and no others. See `Parser::fields`.
    fn fields(&self) -> &'static [&'static str];
    fn collect(&self) -> Result<Vec<Value>, LiveError>;
    /// True for a collector with more entries than should be held at once
    /// (every handle of every process is hundreds of thousands). Whoever
    /// runs it then calls `collect_each` and writes the entries as they
    /// come. See `Parser::streamed`.
    fn streamed(&self) -> bool {
        false
    }
    /// Gives each entry to `sink` as it is made. What `sink` returns as an
    /// error ends the collecting and is returned.
    fn collect_each(
        &self,
        sink: &mut dyn FnMut(Value) -> Result<(), LiveError>,
    ) -> Result<(), LiveError> {
        for entry in self.collect()? {
            sink(entry)?;
        }
        Ok(())
    }
    /// For a collector that finds files as it goes: the files its entries
    /// are of, which can be kept in a package as any source is. None for
    /// a collector that reads the running system and no file.
    fn found_files(&self, _entries: &[Value]) -> Option<Vec<String>> {
        None
    }
}

static COLLECTORS: &[&dyn LiveCollector] = &[
    &process_list::ProcessList,
    &network_connections::NetworkConnections,
    &dns_cache::DnsCache,
    &arp_cache::ArpCache,
    &shadow_copies::ShadowCopies,
    &shadow_copy_files::ShadowCopyFiles,
    &net_sessions::NetSessions,
    &handles::Handles,
    &wmi_persistence::WmiPersistence,
    &drivers::Drivers,
    &event_messages::EventMessageCatalog,
    &partition_table::PartitionTable,
    &outlook_files::OutlookFiles,
    &bitlocker::BitlockerVolumes,
    &system_state::NetworkInterfaces,
    &system_state::Shares,
    &system_state::PhysicalDisks,
    &process_modules::ProcessModules,
    &audit_policy::AuditPolicy,
    &mac_state::SystemInfo,
    &mac_state::MountInfo,
    &mac_state::OpenFiles,
    &linux_state::SystemInfo,
    &linux_state::OpenFiles,
    &linux_state::ProcessEnvironment,
    &linux_network::LinuxInterfaces,
    &linux_network::LinuxNeighbours,
    &linux_network::LinuxRoutes,
    &win_routes::WindowsRoutes,
    &win_environment::WindowsProcessEnvironment,
    &linux_usb::LinuxUsbDevices,
    &linux_package_files::PackageFileChanges,
    &linux_kernel_settings::KernelSettings,
    &linux_unix_sockets::UnixSockets,
    &linux_raw_sockets::RawSockets,
    &linux_conntrack::ConnectionTracking,
    &linux_kernel_hooks::KernelHooks,
    &linux_uefi::SecureBoot,
    &linux_uefi::UefiBootEntries,
    &linux_security_modules::SecurityModules,
    &linux_boot_files::BootFiles,
    &linux_bpf::BpfPrograms,
    &linux_firewall_state::FirewallState,
    &linux_zfs::ZfsPoolHistory,
    &linux_container_changes::ContainerFileChanges,
    &linux_packaged_files::PackageFiles,
    &mac_network::MacInterfaces,
    &mac_network::MacNeighbours,
    &mac_network::RoutingTable,
    &mac_kernel::UsbDevices,
    &mac_kernel::LoadedKexts,
    &mac_kernel::SecuritySettings,
    &mac_kernel::ApfsVolumes,
    &mac_kernel::DnsResolvers,
    &mac_trash::TrashItems,
    &browser_cache::BrowserCache,
    &mac_files::VolumeSnapshots,
    &mac_files::FileOrigins,
    &mac_files::EventTaps,
    &mac_launchd::LaunchdServices,
    &mac_launch_services::LaunchServices,
    &mac_signatures::CodeSignatures,
    &mac_sharing::SharingSettings,
    &mac_running_apps::RunningApplications,
    &file_listing::FileListing,
    &mac_checks::ProcessEnvironment,
    &mac_checks::SetuidPrograms,
    &mac_checks::DiskImages,
];

pub fn all() -> &'static [&'static dyn LiveCollector] {
    COLLECTORS
}

pub fn lookup(artifact_id: &str, platform: Platform) -> Option<&'static dyn LiveCollector> {
    COLLECTORS
        .iter()
        .copied()
        .find(|c| c.artifact_id() == artifact_id && c.platforms().contains(&platform))
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensickle_core::{Registry, SourceType};

    #[test]
    fn every_collector_implements_a_live_data_artifact_in_the_registry() {
        let registry = Registry::embedded().unwrap();
        for collector in all() {
            let id = collector.artifact_id();
            let def = registry
                .get(id)
                .unwrap_or_else(|| panic!("{id} is not in the registry"));
            assert!(def.can_parse, "{id} is marked can_parse=false");
            for platform in collector.platforms() {
                let config = def
                    .platform(*platform)
                    .unwrap_or_else(|| panic!("{id} on {platform:?}"));
                assert_eq!(
                    config.source_type,
                    SourceType::LiveData,
                    "{id} on {platform:?}"
                );
            }
        }
    }
}
