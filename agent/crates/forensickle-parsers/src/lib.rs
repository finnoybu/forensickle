//! Artifact parsers.
//!
//! A parser reads sources and returns entries. It is handed something to
//! read from, not told where it came from, so the same implementation runs
//! on an endpoint, where the agent has read the source once into memory,
//! and on a tenant, where the source is an uploaded file. Parsers never
//! open a path on the endpoint themselves, never write, and never decide
//! what is collected.

use std::io::{self, Cursor, Read, Seek};
use std::path::PathBuf;
use std::sync::Arc;

use forensickle_core::Platform;
use serde_json::Value;

mod accounts;
mod ai_agent_skills;
mod ai_tool_stores;
mod ai_tools;
mod amcache;
mod antigravity;
mod app_databases;
mod asked;
mod bam;
mod biome;
mod bits;
mod bookmarks;
mod boltdb;
mod browser;
pub mod browser_cache;
mod browser_data;
mod browser_saved;
mod browser_session_storage;
mod browser_web_storage;
mod browser_traces;
mod cabinet;
mod certificates;
mod linux_binfmt;
mod linux_certificates;
mod linux_cloud_agents;
mod linux_cloud_init;
mod linux_network_hooks;
mod linux_sysctl;
mod linux_remote_desktop;
mod linux_database_logs;
mod linux_editor_recent;
mod linux_fail2ban;
mod linux_ftp_logs;
mod linux_gnome_usage;
mod linux_gvfs_metadata;
mod linux_mail_logs;
mod linux_samba_logs;
mod log_lines;
mod linux_locate;
mod linux_mail;
mod linux_snap_flatpak;
mod linux_tracker;
mod linux_tunnels;
mod linux_udev;
mod linux_web_logs;
mod linux_package_config;
mod linux_package_keys;
mod cfb;
mod claude_desktop;
mod claude_desktop_conversations;
mod cloud_sync;
mod copilot_cli;
mod core_analytics;
mod cron;
mod cryptnet_cache;
mod defender;
mod device_records;
mod containerd;
mod docker;
mod drive_paths;
mod kubernetes;
mod kubelet_config;
mod linux_boot;
mod linux_initramfs;
mod linux_log_config;
mod linux_sudo_io;
mod linux_access_lists;
mod linux_concern;
mod linux_dbus;
mod linux_desktop;
mod linux_git;
mod linux_inetd;
mod linux_init_jobs;
mod linux_polkit;
mod linux_vnc;
mod kubernetes_manifests;
mod ds_store;
mod environment;
mod environment_mac;
mod epoch;
mod ese;
mod event_labels;
pub mod event_messages;
mod evtx;
mod explorer;
mod firewall;
mod grok_build;
pub mod hive;
mod hosts_file;
mod ie_history;
mod install_log;
mod installed_software;
mod jumplist;
mod launchd;
mod less_history;
pub mod leveldb;
mod linux_accounts;
mod linux_audit;
mod linux_audit_rules;
mod linux_environment;
mod linux_files;
mod linux_firewall;
mod linux_credentials;
mod linux_crashes;
mod linux_histories;
mod linux_thumbnails;
mod linux_network;
mod linux_package_history;
mod linux_packages;
mod linux_rpm;
mod linux_startup;
mod linux_vms;
mod lnk;
mod login_items;
mod mac_accounts;
mod mac_app_lists;
mod mac_apple;
mod mac_apps;
mod mac_asl;
mod mac_automator;
mod linux_bluetooth;
mod linux_shares;
mod mac_bluetooth;
mod mac_contacts;
mod mac_containers;
mod mac_databases;
mod mac_directory_services;
mod mac_fsevents;
mod mac_apple_services;
mod mac_interactions;
mod mac_keychain;
mod mac_keychain_access;
mod mac_location;
mod mac_management;
mod mac_network;
mod mac_office;
mod mac_office_settings;
mod mac_packages;
mod mac_policy;
mod mac_policy_db;
mod mac_power;
mod mac_printing;
mod mac_quicklook;
mod mac_saved_state;
mod mac_spotlight;
mod mac_startup;
mod mac_syslog;
mod mac_terminal_state;
mod mac_usage;
mod mac_user;
mod mac_wifi;
mod mac_xprotect_reports;
mod machine;
mod mft;
mod mru;
mod win_printing;
mod network_config;
mod network_history;
mod nfs_exports;
mod notepad_state;
pub mod notes;
mod ntfs_boot;
mod ntfs_indexes;
mod ntfs_logfile;
mod ntfs_security;
mod office;
mod office_macros;
mod ollama;
mod onedrive;
mod plist;
mod podman;
mod powershell;
mod prefetch;
mod psreadline;
mod quarantine;
mod rdp_cache;
mod recent_items;
mod recentfilecache;
mod recycle_bin;
mod registry;
mod registry_settings;
mod remote_access;
mod rpm_files;
mod run_keys;
mod safari_data;
mod scheduled_tasks;
mod services;
mod servicing_logs;
mod sessions;
mod shell_history;
mod ssh_private;
mod shellbags;
mod shellitem;
mod shim_databases;
mod shimcache;
mod software_keys;
mod spotlight_shortcuts;
mod sqlite;
mod srum;
mod startup_folders;
mod systemd_journal;
mod systemd_units;
mod task_cache;
mod text;
mod thumbcache;
mod timeline;
mod unified_log;
mod usb;
mod user_access_logging;
mod user_activity;
mod user_history;
mod user_profiles;
mod userassist;
mod usn;
mod vscode_extensions;
mod w3c;
pub mod web_storage;
mod wer;
mod windows_search_index;
pub mod wmi_repository;
mod xpress;
mod xta_cache;
mod zone_identifier;

/// One source to parse.
#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Where the source lived on the endpoint. Reported in the results.
    pub original_path: String,
    /// What to read.
    pub content: Content,
    /// The source's timestamps on the endpoint, UTC epoch milliseconds.
    /// Taken at collection, never from `local_path`: on a tenant that is an
    /// uploaded copy whose own timestamps mean nothing.
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    /// When the file's record last changed, content or metadata.
    pub changed: Option<i64>,
    /// Size on the endpoint, in bytes.
    pub size: Option<u64>,
    /// SID of the account whose profile the source was found in, resolved
    /// on the endpoint at collection.
    pub user_sid: Option<String>,
}

/// A source's bytes: already in memory, or a file to open.
#[derive(Debug, Clone)]
pub enum Content {
    Bytes(Arc<Vec<u8>>),
    File(PathBuf),
}

/// Something a parser can read and move about in.
pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

/// A whole file, read without its last-access time being set by it.
fn read_file(path: &std::path::Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    forensickle_core::last_access::open(path)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

impl SourceFile {
    /// A source to be read from a file: an uploaded copy on a tenant, or a
    /// source too large for the agent to hold in memory.
    pub fn new(original_path: impl Into<String>, local_path: impl Into<PathBuf>) -> Self {
        SourceFile::with_content(original_path, Content::File(local_path.into()))
    }

    /// A source whose bytes are already in hand.
    pub fn from_bytes(original_path: impl Into<String>, bytes: impl Into<Arc<Vec<u8>>>) -> Self {
        SourceFile::with_content(original_path, Content::Bytes(bytes.into()))
    }

    /// The whole source: where it is, if it is already in memory, and
    /// read into a buffer of exactly its size if it is a file.
    pub fn whole(&self) -> io::Result<std::borrow::Cow<'_, [u8]>> {
        match &self.content {
            Content::Bytes(bytes) => Ok(std::borrow::Cow::Borrowed(bytes.as_slice())),
            Content::File(path) => read_file(path).map(std::borrow::Cow::Owned),
        }
    }

    /// The whole source, in a buffer of exactly its size.
    pub fn read_whole(&self) -> io::Result<Vec<u8>> {
        match &self.content {
            Content::Bytes(bytes) => Ok(bytes.to_vec()),
            Content::File(path) => read_file(path),
        }
    }

    /// Opens the source at its start.
    pub fn open(&self) -> io::Result<Box<dyn ReadSeek + '_>> {
        Ok(match &self.content {
            Content::Bytes(bytes) => Box::new(Cursor::new(bytes.as_slice())),
            Content::File(path) => Box::new(forensickle_core::last_access::open(path)?),
        })
    }

    fn with_content(original_path: impl Into<String>, content: Content) -> Self {
        SourceFile {
            original_path: original_path.into(),
            content,
            created: None,
            modified: None,
            accessed: None,
            changed: None,
            size: None,
            user_sid: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Malformed(String),
}

pub trait Parser: Sync {
    /// The registry `artifact_id` this parser implements.
    fn artifact_id(&self) -> &'static str;
    /// Platforms whose version of the artifact this parser understands.
    fn platforms(&self) -> &'static [Platform];
    /// Every field an entry carries, and no others. This is the artifact's
    /// schema: parity with reference tools is measured against it.
    fn fields(&self) -> &'static [&'static str];
    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError>;
    /// True for an artifact with more entries than should be held at once
    /// (a file table has one for every file on a drive). Whoever runs the
    /// parser then calls `parse_each` and writes the entries as they come.
    fn streamed(&self) -> bool {
        false
    }
    /// True for a streamed artifact whose sources have to be read together
    /// and cannot be worked through one at a time: one of them is needed to
    /// read another (a hive that names what a database's rows refer to).
    fn together(&self) -> bool {
        false
    }
    /// For a streamed artifact, files to read with each source when they
    /// are in the folder it is in, by name: a key a folder of logs is
    /// read with, for one. They are given to `parse_each` after the source.
    fn beside(&self) -> &'static [&'static str] {
        &[]
    }
    /// Gives each entry to `sink` as it is read, and returns a summary of
    /// what was read: counts, for a report that cannot show every entry.
    /// What `sink` returns as an error ends the parse and is returned.
    fn parse_each(
        &self,
        sources: &[SourceFile],
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError> {
        for entry in self.parse(sources)? {
            sink(entry)?;
        }
        Ok(Value::Null)
    }
    /// True for a streamed artifact with so many entries that its work is
    /// in parts, which can be done side by side: see `apart`.
    fn divided(&self) -> bool {
        false
    }
    /// The parts, where `divided` says there are some. `parse_each` gives
    /// the same entries as the parts do one after another.
    fn apart<'a>(
        &self,
        _sources: &'a [SourceFile],
    ) -> Option<Result<Box<dyn Apart + 'a>, ParseError>> {
        None
    }
    /// Anything a reader should be told about a parse that went well but
    /// may not look it: sources read correctly that held nothing, for one.
    /// Asked for after `parse`, with what it returned; the remarks go in
    /// the artifact's notes.
    fn remarks(&self, _sources: &[SourceFile], _entries: &[Value]) -> Vec<String> {
        Vec::new()
    }
    /// What the agent should look up on the endpoint to complete the
    /// entries. A parser that asks for something declares the fields it
    /// goes in and leaves them empty; it never looks at the endpoint itself.
    fn endpoint(&self) -> Endpoint {
        Endpoint::default()
    }
}

/// A parse whose parts do not wait on one another.
pub trait Apart: Sync {
    /// How many parts there are.
    fn parts(&self) -> usize;
    /// What one thread works through parts with. It is kept from one part
    /// to the next, so what was looked up for one serves another.
    fn worker(&self) -> Box<dyn PartWorker + '_>;
    /// The summary of the whole, from that of each part.
    fn summary(&self, parts: Vec<Value>) -> Value;
}

/// One thread's share of an `Apart`.
pub trait PartWorker {
    /// Gives the entries of one part to `sink`, and returns its summary.
    fn part(
        &mut self,
        index: usize,
        sink: &mut dyn FnMut(Value) -> Result<(), ParseError>,
    ) -> Result<Value, ParseError>;
}

/// What only the endpoint can add to parsed entries.
#[derive(Debug, Clone, Copy, Default)]
pub struct Endpoint {
    /// Files the entries name, to be looked up and hashed.
    pub files: &'static [OnDisk],
    /// True if the entries are Windows services, each with `name`,
    /// `current_control_set` and `deleted`. The agent then fills in
    /// `SERVICE_STATE_FIELDS` for those in the control set in use.
    pub services: bool,
    /// Fields that may hold a reference into a file where a name should
    /// be, each with the field its text goes in.
    pub texts: &'static [(&'static str, &'static str)],
    /// Fields holding a path that starts with a volume and not a drive
    /// letter (`\VOLUME{...}\WINDOWS\X.EXE`, `\DEVICE\HARDDISKVOLUME2\...`),
    /// each with the field the same path goes in once the agent has found
    /// which drive that volume is on this machine. Done before `files`, so
    /// a file lookup can name the second field.
    pub volume_paths: &'static [(&'static str, &'static str)],
}

/// The fields the agent fills in for a service in the control set in use:
///   state              stopped, running, start pending and so on; null if
///                      the service manager does not know the service, or
///                      nobody asked
///   process_id         the process it is running in, if it is
///   controls_accepted  which requests it takes (stop, pause and so on),
///                      as Windows' flags
/// It also puts the name the service manager shows for the service in
/// `display_name_text`, which for a service with no display name is the
/// service's own name.
pub const SERVICE_STATE_FIELDS: [&str; 3] = ["state", "process_id", "controls_accepted"];

/// A property list of Apple's, in its binary form or written out, as JSON:
/// for showing one to a reader. `None` if it is not one.
pub fn property_list(bytes: &[u8]) -> Option<serde_json::Value> {
    plist::read(bytes).ok().map(|list| list.to_json())
}

/// Which fields of an entry describe a file the agent can look up on the
/// endpoint: where it is, and what the artifact recorded about it.
#[derive(Debug, Clone, Copy)]
pub struct OnDisk {
    /// What the fields this fills in begin with: `on_disk` for the file
    /// an entry is about, another word for a second file it names.
    pub prefix: &'static str,
    /// The field holding the file's path.
    pub path: &'static str,
    /// The field holding the modified time the artifact recorded, if any.
    pub modified: Option<&'static str>,
    /// The field holding the size the artifact recorded, if any.
    pub size: Option<&'static str>,
    /// The field holding the SHA-1 the artifact recorded, if any.
    pub sha1: Option<&'static str>,
    /// True if entries for packaged apps carry the `package_*` fields in
    /// place of a path. The agent then looks the package up as well and
    /// fills in `PACKAGE_INSTALL_FIELDS`.
    pub packages: bool,
    /// A file larger than this many bytes is found and described but not
    /// hashed. For lookups of files users opened, which can be any size;
    /// `None` for programs, which are always hashed.
    pub hash_limit: Option<u64>,
    /// True if the recorded size is only the low 32 bits of the file's,
    /// as in a shortcut.
    pub size_low_32: bool,
}

/// The fields the agent fills in for an entry that names a packaged app
/// and not a file:
///   package_installed           true if this version of the package is
///                               installed now, false if not; null if
///                               nobody looked
///   package_install_path        the folder it is installed in
///   package_installed_versions  every version of the package installed
///                               now, as their folders, separated by
///                               "; ". Empty if none is;
///                               null if the folders could not be listed
/// When the version is installed, the entry's `on_disk_*` fields describe
/// the package's manifest, AppxManifest.xml in that folder.
pub const PACKAGE_INSTALL_FIELDS: [&str; 3] = [
    "package_installed",
    "package_install_path",
    "package_installed_versions",
];

/// The fields the agent fills in for a file a parser asks it to look up,
/// each beginning with the lookup's prefix:
///   on_disk_found      true if a file is at the path now, false if not;
///                      null if nobody looked (the entry has no ordinary
///                      path, or it was parsed away from the endpoint).
///                      Also true for a folder at the path, which has no
///                      size or hashes; the artifact's notes say how many
///   on_disk_size       its size in bytes
///   on_disk_modified   when its contents last changed, UTC epoch ms
///   on_disk_created    when it was created
///   on_disk_accessed   when it was last read, as far as Windows records it
///   on_disk_changed    when its record in the file system last changed:
///                      contents, name, attributes or permissions. Not
///                      settable through the ordinary interfaces, so a
///                      useful check on the other three
///   on_disk_md5, on_disk_sha1, on_disk_sha256
///                      its hashes; null if it could not be read
///   on_disk_unchanged  true if what the artifact recorded about the file
///                      still matches it, false if not, null if the
///                      artifact recorded nothing that can be checked
pub const ON_DISK_FIELDS: [&str; 10] = [
    "on_disk_found",
    "on_disk_size",
    "on_disk_modified",
    "on_disk_created",
    "on_disk_accessed",
    "on_disk_changed",
    "on_disk_md5",
    "on_disk_sha1",
    "on_disk_sha256",
    "on_disk_unchanged",
];

/// The endings of those fields, for a lookup under any prefix.
pub const LOOKUP_SUFFIXES: [&str; 10] = [
    "found",
    "size",
    "modified",
    "created",
    "accessed",
    "changed",
    "md5",
    "sha1",
    "sha256",
    "unchanged",
];

/// Adds the `on_disk_*` fields to an entry, empty.
pub fn blank_on_disk(entry: &mut serde_json::Map<String, Value>) {
    blank_lookup(entry, "on_disk");
}

/// Adds a lookup's fields to an entry, empty.
pub fn blank_lookup(entry: &mut serde_json::Map<String, Value>, prefix: &str) {
    for suffix in LOOKUP_SUFFIXES {
        entry.insert(format!("{prefix}_{suffix}"), Value::Null);
    }
}

/// Adds the `package_install_*` fields to an entry, empty.
pub fn blank_package_install(entry: &mut serde_json::Map<String, Value>) {
    for field in PACKAGE_INSTALL_FIELDS {
        entry.insert(field.to_string(), Value::Null);
    }
}

/// Every parser that has been ported. An artifact in the registry with no
/// entry here is collected but not yet parsed by the Rust agent.
static PARSERS: &[&dyn Parser] = &[
    &asked::AskedPlist,
    &asked::AskedSqlite,
    &asked::AskedText,
    &amcache::Amcache,
    &amcache::PROGRAMS,
    &amcache::SHORTCUTS,
    &amcache::DEVICE_CONTAINERS,
    &amcache::DEVICE_PNPS,
    &amcache::DRIVER_BINARIES,
    &amcache::DRIVER_PACKAGES,
    &bam::Bam,
    &bits::BitsJobs,
    &evtx::EventLogs,
    &explorer::TypedPaths,
    &explorer::WordWheelQuery,
    &browser::Chromium("chrome_history"),
    &browser::Chromium("edge_history"),
    &browser::Chromium("brave_history"),
    &browser::Chromium("opera_history"),
    &browser::Chromium("vivaldi_history"),
    &browser::Firefox,
    &browser::Safari,
    &launchd::LaunchItems("launch_agents"),
    &launchd::LaunchItems("launch_daemons"),
    &mac_apps::InstalledApps,
    &mac_databases::QuarantineEvents,
    &mac_databases::Permissions,
    &mac_databases::KnowledgeC,
    &biome::Biome,
    &shell_history::ShellHistory,
    &cron::CronJobs,
    &systemd_journal::SystemdJournal,
    &linux_accounts::LinuxAccounts,
    &linux_accounts::LinuxGroups,
    &linux_accounts::LoginRecords,
    &systemd_units::SystemdServices,
    &systemd_units::SystemdTimers,
    &linux_packages::InstalledPackages,
    &linux_packages::PackageManagerLogs,
    &linux_network::LinuxNetworkHistory,
    &docker::DockerContainers,
    &linux_startup::LdPreload,
    &linux_startup::ShellConfigs,
    &linux_startup::InitScripts,
    &linux_startup::KernelModules,
    &linux_startup::XdgAutostart,
    &linux_audit::AuditLog,
    &linux_files::LinuxMounts,
    &linux_files::FreedesktopTrash,
    &install_log::InstallLog,
    &mac_keychain::Keychain,
    &mac_keychain_access::KeychainAccess,
    &mac_location::LocationServices,
    &mac_printing::PrintJobs,
    &mac_printing::Printers,
    &mac_packages::SoftwarePackages,
    &mac_packages::AppNetworkCache,
    &mac_office::OfficeFileAccess,
    &mac_office_settings::OfficeSettings,
    &mac_power::PowerLog,
    &mac_saved_state::SavedApplicationState,
    &mac_spotlight::SpotlightStore,
    &mac_syslog::SystemLog,
    &mac_syslog::LinuxLog("auth_log"),
    &mac_syslog::LinuxLog("syslog"),
    &linux_firewall::LinuxFirewall,
    &mac_syslog::TimeMachine,
    &mac_syslog::Periodic,
    &login_items::LoginItems,
    &core_analytics::CoreAnalytics,
    &ds_store::DsStore,
    &environment_mac::EnvironmentFiles,
    &recent_items::RecentItems,
    &spotlight_shortcuts::SpotlightShortcuts,
    &unified_log::UnifiedLog,
    &mac_wifi::MacNetworkHistory,
    &mac_databases::AuthorizationDb,
    &mac_startup::Utmpx,
    &mac_startup::LoginWindow,
    &mac_startup::LaunchdOverrides,
    &mac_startup::SystemExtensions,
    &mac_startup::Bundles("kernel_extensions"),
    &mac_startup::Bundles("security_agent_plugins"),
    &mac_startup::Bundles("scripting_additions"),
    &mac_startup::EmondRules,
    &mac_startup::AtJobs,
    &mac_startup::Sudoers,
    &mac_startup::PamConfig,
    &mac_policy::Xprotect,
    &mac_policy::CrashReports,
    &mac_policy_db::ExecPolicy,
    &mac_policy_db::KextPolicy,
    &mac_policy_db::GatekeeperRules,
    &mac_policy_db::NotarizationTickets,
    &mac_accounts::MacAccounts,
    &mac_accounts::MacGroups,
    &mac_accounts::MacShares,
    &mac_accounts::PasswordPolicy,
    &nfs_exports::NfsExports,
    &mac_automator::AutomatorWorkflows,
    &browser_session_storage::BrowserSessionStorage,
    &browser_web_storage::BrowserLocalStorage,
    &browser_web_storage::BrowserIndexedDb,
    &mac_bluetooth::MacBluetooth,
    &linux_bluetooth::LinuxBluetooth,
    &linux_shares::LinuxShares,
    &mac_network::SshConfig,
    &mac_network::AuthorizedKeys,
    &mac_network::KnownHosts,
    &mac_network::SshHostKeys,
    &linux_audit_rules::AuditRules,
    &linux_vms::VirtualMachines,
    &linux_credentials::CredentialFiles,
    &linux_crashes::CrashReports,
    &linux_histories::ProgramHistories,
    &linux_thumbnails::ThumbnailCache,
    &linux_histories::RecentlyUsed,
    &podman::PodmanContainers,
    &containerd::ContainerdContainers,
    &kubernetes::KubernetesObjects,
    &mac_network::DnsConfig,
    &mac_network::MacFirewall,
    &mac_management::ManagedPreferences,
    &mac_management::RemoteManagement,
    &mac_management::PrivilegedHelperTools,
    &mac_management::SudoTimestamps,
    &mac_management::GatekeeperLastRejection,
    &mac_management::ConfigurationProfiles,
    &mac_management::StartupItems,
    &mac_management::DhcpLeases,
    &mac_user::DockItems,
    &mac_user::FinderRecents,
    &mac_user::SshKeys,
    &mac_user::Messages,
    &mac_user::CallHistory,
    &mac_app_lists::LaunchpadItems,
    &mac_app_lists::SpotlightAppList,
    &mac_apple::Notifications,
    &mac_interactions::ContactInteractions,
    &mac_apple_services::AuthKit,
    &mac_apple_services::SiriSessions,
    &mac_apple_services::WifiIntelligence,
    &mac_apple_services::CalculatorHistory,
    &mac_containers::AppSandboxes,
    &mac_terminal_state::TerminalSavedState,
    &mac_quicklook::QuicklookCache,
    &mac_directory_services::DirectoryServices,
    &less_history::LessHistory,
    &mac_xprotect_reports::XprotectReports,
    &mac_apple::Notes,
    &mac_apple::NetworkUsage,
    &mac_contacts::MailMessages,
    &mac_contacts::InternetAccounts,
    &mac_contacts::FaceTimeLinks,
    &mac_contacts::DeviceBackups,
    &mac_fsevents::FsEvents,
    &mac_asl::AslLog,
    &mac_asl::LoginHistory,
    &mac_usage::DocumentRevisions,
    &mac_usage::ScreenTime,
    &mac_usage::XprotectEvents,
    &browser_data::BrowserCookies,
    &browser_data::BrowserAutofill,
    &browser_data::BrowserExtensions,
    &timeline::Timeline,
    &srum::APP_RESOURCE_USAGE,
    &srum::NETWORK_USAGE,
    &srum::NETWORK_CONNECTIONS,
    &srum::PUSH_NOTIFICATIONS,
    &srum::ENERGY_USAGE,
    &srum::APP_TIMELINE,
    &srum::VFU,
    &ie_history::IeHistory,
    &onedrive::OneDriveLogs,
    &remote_access::TeamViewer,
    &remote_access::AnyDesk,
    &cloud_sync::OneDriveFiles,
    &cloud_sync::GoogleDrive,
    &rdp_cache::RdpCache,
    &recentfilecache::RecentFileCache,
    &user_access_logging::UserAccessLogging,
    &defender::DefenderLogs,
    &quarantine::DefenderQuarantine,
    &bookmarks::BrowserBookmarks,
    &browser_traces::BrowserLogins,
    &browser_traces::BrowserFavicons,
    &browser_traces::BrowserSuggestions,
    &ntfs_boot::NtfsBoot,
    &ntfs_indexes::NtfsIndexes,
    &ntfs_logfile::NtfsLogFile,
    &ntfs_security::NtfsSecurity,
    &ntfs_security::UsnJournalSettings,
    &sessions::BrowserSessions,
    &thumbcache::ThumbnailCache,
    &thumbcache::IconCache,
    &environment::EnvironmentVars,
    &accounts::LocalGroups,
    &network_config::NetworkInterfaces,
    &network_config::NetworkAdapters,
    &win_printing::WindowsPrinters,
    &win_printing::WindowsPrintJobs,
    &user_profiles::UserProfiles,
    &user_profiles::RecentApps,
    &registry_settings::SecuritySettings,
    &registry_settings::ProgramHijacks,
    &registry_settings::PortProxy,
    &registry_settings::LoggingSettings,
    &registry_settings::SysinternalsTools,
    &registry_settings::SshClients,
    &registry_settings::MappedDrives,
    &user_activity::FeatureUsage,
    &user_activity::JumplistData,
    &user_activity::TaskbarPins,
    &user_activity::AppPaths,
    &user_activity::AppCompatFlags,
    &user_activity::RadarHeapLeaks,
    &user_activity::FileExtensions,
    &user_activity::DesktopIcons,
    &user_activity::TaskflowActivities,
    &w3c::IisLogs,
    &w3c::FirewallLog,
    &wer::WerDumps,
    &xta_cache::XtaCache,
    &network_history::NetworkHistory,
    &windows_search_index::WindowsSearchIndex,
    &wmi_repository::WmiRepository,
    &office_macros::OfficeMacros,
    &srum::PROCESSOR_TIME,
    &srum::SIZE_IN_BYTES,
    &srum::TOTAL_USED,
    &srum::NETWORK_BYTES,
    &srum::OTHER,
    &lnk::LnkFiles,
    &jumplist::JumpLists,
    &recycle_bin::RecycleBin,
    &startup_folders::StartupFolders,
    &zone_identifier::ZoneIdentifier,
    &mru::MruLists,
    &office::OfficeMru,
    &office::OfficeTrusted,
    &user_history::TypedUrls,
    &user_history::RdpConnections,
    &user_history::ArchiverHistory,
    &user_history::AppletHistory,
    &shellbags::Shellbags,
    &hosts_file::HostsFile,
    &powershell::PowerShellProfiles,
    &powershell::PowerShellModuleCache,
    &psreadline::PsReadLine,
    &accounts::LocalAccounts,
    &machine::MachineInfo,
    &registry::RegistrySystem,
    &registry::RegistryUser,
    &run_keys::RunKeys,
    &scheduled_tasks::ScheduledTasks,
    &task_cache::TaskCache,
    &firewall::FirewallRules,
    &services::Services,
    &shimcache::Shimcache,
    &shim_databases::ShimDatabases,
    &usb::UsbStorage,
    &userassist::UserAssist,
    &usb::UsbDevices,
    &usb::ScsiDevices,
    &usb::SwdDevices,
    &device_records::BluetoothDevices,
    &device_records::DeviceInterfaces,
    &device_records::VolumeInfoCache,
    &device_records::BitlockerPolicy,
    &software_keys::InstallerProducts,
    &software_keys::PackagedApps,
    &software_keys::AdobeRecentFiles,
    &software_keys::AdobeTrustedSites,
    &software_keys::Ares,
    &software_keys::AmcacheMare,
    &software_keys::AppSettings,
    &software_keys::Syscache,
    &cryptnet_cache::CryptnetCache,
    &notepad_state::NotepadTabs,
    &notepad_state::NotepadWindows,
    &servicing_logs::CbsLog,
    &servicing_logs::DismLog,
    &certificates::CertificateStores,
    &linux_certificates::LinuxCertificates,
    &linux_package_config::PackageSources,
    &linux_package_config::PackageHooks,
    &linux_package_keys::PackageKeys,
    &kubernetes_manifests::KubernetesManifests,
    &kubelet_config::KubeletConfig,
    &linux_boot::BootConfig,
    &linux_initramfs::InitramfsConfig,
    &linux_access_lists::AccessLists,
    &linux_inetd::InetdServices,
    &linux_init_jobs::InitJobs,
    &linux_dbus::DbusServices,
    &linux_polkit::PolkitRules,
    &linux_desktop::DesktopEntries,
    &linux_vnc::VncConfig,
    &linux_git::GitConfig,
    &linux_log_config::LogConfig,
    &linux_sudo_io::SudoSessions,
    &linux_binfmt::BinfmtHandlers,
    &linux_udev::UdevRules,
    &linux_network_hooks::NetworkHookScripts,
    &linux_sysctl::SysctlConfig,
    &linux_cloud_init::CloudInit,
    &linux_web_logs::WebServerLogs,
    &linux_cloud_agents::CloudAgents,
    &linux_tunnels::Tunnels,
    &linux_remote_desktop::RemoteDesktopTools,
    &linux_database_logs::DatabaseLogs,
    &linux_mail_logs::MailServerLogs,
    &linux_ftp_logs::FtpServerLogs,
    &linux_samba_logs::SambaLogs,
    &linux_fail2ban::Fail2ban,
    &linux_gnome_usage::GnomeAppUsage,
    &linux_gnome_usage::GnomeSessionActivity,
    &linux_gvfs_metadata::GvfsMetadata,
    &linux_tracker::TrackerFileIndex,
    &linux_editor_recent::EditorRecentFiles,
    &linux_locate::LocateDatabase,
    &linux_mail::ThunderbirdMail,
    &linux_snap_flatpak::SnapPackages,
    &linux_snap_flatpak::SnapChanges,
    &linux_snap_flatpak::FlatpakPackages,
    &vscode_extensions::VsCodeExtensions,
    &ai_agent_skills::AiAgentSkills,
    &app_databases::WINDOWS_NOTIFICATIONS,
    &app_databases::NOTIFICATION_HANDLERS,
    &app_databases::DIAGNOSTIC_DATA_EVENTS,
    &app_databases::UPDATE_STORE,
    &app_databases::STICKY_NOTES,
    &app_databases::PHOTOS_ITEMS,
    &app_databases::PHOTOS_FOLDERS,
    &app_databases::PHONE_LINK_MESSAGES,
    &app_databases::PHONE_LINK_SUBSCRIPTIONS,
    &app_databases::PHONE_LINK_CONTACTS,
    &app_databases::PHONE_LINK_NOTIFICATIONS,
    &app_databases::PHONE_LINK_PHOTOS,
    &app_databases::PHONE_LINK_APPS,
    &browser_saved::BROWSER_ADDRESSES,
    &browser_saved::BROWSER_PAYMENT_CARDS,
    &browser_saved::BROWSER_MEDIA_HISTORY,
    &browser_saved::EDGE_COLLECTIONS,
    &browser_saved::EDGE_NAVIGATION_HISTORY,
    &browser_saved::EDGE_HISTORY_SCREENSHOTS,
    &ai_tool_stores::CODEX_THREADS,
    &ai_tool_stores::CODEX_TURNS,
    &ai_tool_stores::CODEX_LOGS,
    &ai_tool_stores::ClaudeCodeFileHistory,
    &ai_tool_stores::ClaudeCodeToolResults,
    &ai_tool_stores::ClaudeCodeRunningSessions,
    &ai_tool_stores::CODEX_TURN_ITEMS,
    &ai_tool_stores::CodexSessionNames,
    &ai_tool_stores::CodexSandboxLogs,
    &ai_tool_stores::ClaudeCodeMemory,
    &ai_tool_stores::ClaudeCodeHelpers,
    &ai_tool_stores::ClaudeCodePlans,
    &ai_tool_stores::ClaudeCodeSettingsFiles,
    &antigravity::AntigravitySteps,
    &antigravity::ANTIGRAVITY_CONVERSATIONS,
    &antigravity::AntigravityHistory,
    &antigravity::AntigravityStepOutputs,
    &antigravity::AntigravityLogs,
    &antigravity::AntigravitySettings,
    &grok_build::GROK_BUILD_CONVERSATIONS,
    &grok_build::GROK_BUILD_MESSAGES,
    &grok_build::GROK_BUILD_AI_CODE,
    &grok_build::GROK_BUILD_STATE,
    &grok_build::GrokBuildTranscripts,
    &grok_build::GrokBuildToolOutputs,
    &grok_build::GrokBuildWorkspaces,
    &copilot_cli::CopilotCliEvents,
    &copilot_cli::CopilotCliSessions,
    &copilot_cli::CopilotCliCheckpoints,
    &copilot_cli::COPILOT_CLI_TODOS,
    &copilot_cli::COPILOT_CLI_STORE,
    &copilot_cli::CopilotCliLogs,
    &ollama::OLLAMA_MESSAGES,
    &ollama::OLLAMA_SETTINGS,
    &ollama::OllamaHistory,
    &ollama::OllamaModels,
    &ollama::OllamaLogs,
    &claude_desktop::ClaudeDesktopSessions,
    &claude_desktop::ClaudeDesktopLogs,
    &claude_desktop::ClaudeDesktopScheduledTasks,
    &claude_desktop::ClaudeDesktopPendingUploads,
    &claude_desktop::ClaudeDesktopStateFiles,
    &claude_desktop::ClaudeCodeConnectorLogs,
    &claude_desktop_conversations::ClaudeDesktopCachedConversations,
    &ai_tools::ClaudeCodeMessages {
        id: "claude_code_messages",
        desktop: false,
    },
    &ai_tools::ClaudeCodeSessions {
        id: "claude_code_sessions",
        desktop: false,
    },
    &ai_tools::ClaudeCodeMessages {
        id: "claude_desktop_messages",
        desktop: true,
    },
    &ai_tools::ClaudeCodeSessions {
        id: "claude_desktop_transcripts",
        desktop: true,
    },
    &ai_tools::ClaudeCodeHistory,
    &ai_tools::CodexEvents,
    &ai_tools::CodexSessions,
    &ai_tools::CodexHistory,
    &ai_tools::AiToolCredentials,
    &usb::MountedDevices,
    &usb::PortableDevices,
    &usb::MountPoints,
    &installed_software::InstalledSoftware,
    &prefetch::Prefetch,
    &mft::Mft("mft_system"),
    &mft::Mft("mft_data"),
    &usn::UsnJournal("usn_journal_system"),
    &usn::UsnJournal("usn_journal_data"),
];

/// A property list, binary or XML, as JSON: a time is its UTC epoch
/// milliseconds and raw bytes are hexadecimal. For what reads the
/// answers of the system's own commands.
pub fn plist_json(bytes: &[u8]) -> Result<Value, String> {
    plist::read(bytes).map(|list| list.to_json())
}

/// The firewall rules loaded now, from what `nft list ruleset` (`nft`)
/// or `iptables-save` writes, read as `firewall_rules` reads the saved
/// files; each entry holds `fields`.
pub fn firewall_loaded(nft: bool, text: &str, fields: &[&str]) -> Vec<Value> {
    linux_firewall::loaded(nft, text, fields)
}

/// What an X.509 certificate in DER says, put in `entry` under the
/// columns `certificate_stores` gives: subject, issuer, serial number,
/// dates, algorithms, key size and the extensions it reads.
pub fn certificate_fields(
    der: &[u8],
    entry: &mut serde_json::Map<String, Value>,
) -> Result<(), String> {
    certificates::certificate(der, entry)
}

pub use linux_rpm::PackagedFile;

/// Each file of each package in the RPM database at `database`
/// (`rpmdb.sqlite`, with its `-wal` beside it, or the older `Packages` or
/// `Packages.db`), as the packages' headers record them.
pub fn rpm_packaged_files(database: &std::path::Path) -> Result<Vec<PackagedFile>, String> {
    let name = database.display().to_string();
    let mut sources = vec![SourceFile::new(name.clone(), database)];
    let wal = std::path::PathBuf::from(format!("{name}-wal"));
    if wal.exists() {
        sources.push(SourceFile::new(format!("{name}-wal"), wal));
    }
    match linux_rpm::packaged_files(&sources, &sources[0]) {
        Ok(read) => read,
        Err(why) => Err(why.to_string()),
    }
}

pub fn all() -> &'static [&'static dyn Parser] {
    PARSERS
}

pub fn lookup(artifact_id: &str, platform: Platform) -> Option<&'static dyn Parser> {
    PARSERS
        .iter()
        .copied()
        .find(|p| p.artifact_id() == artifact_id && p.platforms().contains(&platform))
}

/// Panics unless every entry carries exactly the declared fields.
pub fn assert_declared_fields(artifact_id: &str, fields: &[&str], entries: &[Value]) {
    let mut declared: Vec<&str> = fields.to_vec();
    declared.sort_unstable();
    for (index, entry) in entries.iter().enumerate() {
        let object = entry
            .as_object()
            .unwrap_or_else(|| panic!("{artifact_id} entry {index} is not an object"));
        let mut actual: Vec<&str> = object.keys().map(String::as_str).collect();
        actual.sort_unstable();
        assert_eq!(
            actual, declared,
            "{artifact_id} entry {index} does not match its declared fields"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensickle_core::Registry;

    #[test]
    fn every_parser_implements_a_registry_artifact_on_platforms_it_supports() {
        let registry = Registry::embedded().unwrap();
        for parser in all() {
            // The readers for files a profile asks for have no definition
            // of their own: the profile makes one for each file.
            if parser.artifact_id().starts_with("asked_") {
                assert!(parser.platforms().len() == 3, "{}", parser.artifact_id());
                continue;
            }
            let def = registry
                .get(parser.artifact_id())
                .unwrap_or_else(|| panic!("{} is not in the registry", parser.artifact_id()));
            assert!(
                def.can_parse,
                "{} is marked can_parse=false",
                def.artifact_id
            );
            for platform in parser.platforms() {
                assert!(
                    def.supports(*platform),
                    "{} on {platform:?}",
                    def.artifact_id
                );
            }
        }
    }

    #[test]
    fn lookup_respects_platform() {
        assert!(lookup("hosts_file", Platform::Windows).is_some());
        assert!(lookup("hosts_file", Platform::Linux).is_some());
        assert!(lookup("psreadline", Platform::Windows).is_some());
        assert!(lookup("psreadline", Platform::Linux).is_none());
        assert!(lookup("no_such_artifact", Platform::Linux).is_none());
    }
}
