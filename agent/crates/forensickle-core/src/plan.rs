//! Collection plans: what a profile asks for, and what the agent will do.
//!
//! A profile says, per artifact, whether to parse it and whether to collect
//! its source. `resolve` turns that into a concrete task for the mode the
//! agent is running in. There is deliberately no option to keep source data
//! on the endpoint for later: sources are either sent now or not preserved.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::registry::{ArtifactDefinition, ParseLocation, Platform, Registry};
use crate::{Error, Result};

pub const CONFIG_MARKER: &str = "forensickle_config";
pub const CONFIG_VERSION: &str = "2.1";

/// Fast first look: live state, persistence, and the sources every Windows
/// investigation needs. Mirrors the list in the Python collector. Linux
/// and macOS have lists of their own.
const TRIAGE: &[&str] = &[
    "process_list",
    "network_connections",
    "run_keys",
    "scheduled_tasks",
    "services",
    "startup_folders",
    "hosts_file",
    "arp_cache",
    "dns_cache",
    "event_logs",
    "registry_system",
    "registry_user",
];

const STANDARD_EXTRA: &[&str] = &[
    "chrome_history",
    "edge_history",
    "brave_history",
    "opera_history",
    "firefox_history",
    "ie_history",
    "userassist",
    "shimcache",
    "amcache",
    "bam",
    "prefetch",
    "xta_cache",
    "psreadline",
    "program_histories",
    "known_hosts",
    "authorized_keys",
    "ssh_config",
    "ssh_host_keys",
    "srum",
    "srum_network_usage",
    "srum_network_connections",
    "srum_app_timeline",
    "environment_vars",
    "recycle_bin",
    "lnk_files",
    "jumplist",
    "usb_device_history",
    "drivers",
    "defender_logs",
];

/// The same first look on Linux: live state, who can sign in and who did,
/// and everything that starts by itself.
const LINUX_TRIAGE: &[&str] = &[
    "process_list",
    "network_connections",
    "arp_cache",
    "network_interfaces",
    "hosts_file",
    "system_info",
    "login_records",
    "local_accounts",
    "local_groups",
    "sudoers",
    "sudo_timestamps",
    "shell_history",
    "program_histories",
    "less_history",
    "authorized_keys",
    "known_hosts",
    "ssh_host_keys",
    "ssh_config",
    "systemd_services",
    "systemd_timers",
    "cron_jobs",
    "at_jobs",
    "initd_scripts",
    "shell_configs",
    "xdg_autostart",
    "ld_preload",
    "kernel_modules",
    "firewall_rules",
    "audit_rules",
    "package_hooks",
    "kubernetes_manifests",
    "binfmt_handlers",
    "udev_rules",
    "network_hook_scripts",
    "cloud_init",
    "tunnels",
    "remote_desktop_tools",
    "access_lists",
    "inetd_services",
    "init_jobs",
    "dbus_services",
    "polkit_rules",
    "vnc_config",
    "log_config",
    "security_modules",
];

const LINUX_STANDARD_EXTRA: &[&str] = &[
    "bluetooth_devices",
    "teamviewer",
    "shares",
    "printers",
    "zfs_pool_history",
    "routing_table",
    "process_modules",
    "usb_devices",
    "ssh_keys",
    "anydesk",
    "software_packages",
    "package_sources",
    "package_keys",
    "kernel_settings",
    "unix_sockets",
    "raw_sockets",
    "connection_tracking",
    "kernel_hooks",
    "bpf_programs",
    "firewall_state",
    "container_file_changes",
    "sysctl_config",
    "kubelet_config",
    "secure_boot",
    "uefi_boot_entries",
    "boot_config",
    "boot_files",
    "initramfs_config",
    "desktop_entries",
    "git_config",
    "sudo_sessions",
    "systemd_journal",
    "syslog",
    "auth_log",
    "web_server_logs",
    "database_logs",
    "mail_server_logs",
    "ftp_server_logs",
    "samba_logs",
    "fail2ban",
    "cloud_agents",
    "vscode_extensions",
    "ai_agent_skills",
    "auditd",
    "installed_packages",
    "snap_packages",
    "snap_changes",
    "flatpak_packages",
    "package_manager_logs",
    "chrome_history",
    "firefox_history",
    "brave_history",
    "opera_history",
    "edge_history",
    "vivaldi_history",
    "browser_extensions",
    "freedesktop_trash",
    "recently_used",
    "gnome_app_usage",
    "gnome_session_activity",
    "gvfs_metadata",
    "tracker_file_index",
    "editor_recent_files",
    "open_files",
    "process_environment",
    "mount_info",
    "docker_containers",
    "podman_containers",
    "containerd_containers",
    "virtual_machines",
    "pam_config",
    "environment_vars",
    "dns_config",
    "network_history",
    "nfs_exports",
    "thumbnail_cache",
    "crash_reports",
];

/// The same on a Mac, with what it let programs do and where what was
/// downloaded came from.
const MACOS_TRIAGE: &[&str] = &[
    "process_list",
    "running_applications",
    "network_connections",
    "hosts_file",
    "arp_cache",
    "system_info",
    "network_interfaces",
    "dns_resolvers",
    "local_accounts",
    "local_groups",
    "password_policy",
    "login_window",
    "login_history",
    "utmpx",
    "sudoers",
    "sudo_timestamps",
    "shell_history",
    "program_histories",
    "authorized_keys",
    "known_hosts",
    "ssh_host_keys",
    "ssh_config",
    "remote_management",
    "sharing_settings",
    "nfs_exports",
    "launch_agents",
    "launch_daemons",
    "launchd_overrides",
    "launchd_services",
    "login_items",
    "automator_workflows",
    "cron_jobs",
    "at_jobs",
    "periodic",
    "emond_rules",
    "startup_items",
    "kernel_extensions",
    "kext_policy",
    "system_extensions",
    "privileged_helper_tools",
    "scripting_additions",
    "security_agent_plugins",
    "authorization_db",
    "event_taps",
    "configuration_profiles",
    "tcc_database",
    "security_settings",
    "firewall_rules",
    "gatekeeper_rules",
    "gatekeeper_last_rejection",
    "exec_policy",
    "quarantine_events",
    "xprotect_events",
    "xprotect_reports",
];

/// What takes long on a Mac in use (the unified log, the record of changed
/// files, Spotlight's index) and what people wrote to each other are left
/// to full.
const MACOS_STANDARD_EXTRA: &[&str] = &[
    "safari_history",
    "chrome_history",
    "edge_history",
    "brave_history",
    "opera_history",
    "firefox_history",
    "vivaldi_history",
    "browser_extensions",
    "system_log",
    "asl_log",
    "install_log",
    "installed_apps",
    "launch_services",
    "code_signatures",
    "app_sandboxes",
    "directory_services",
    "less_history",
    "quicklook_cache",
    "launchpad_items",
    "spotlight_app_list",
    "software_packages",
    "git_config",
    "vscode_extensions",
    "pam_config",
    "environment_vars",
    "managed_preferences",
    "setuid_programs",
    "drivers",
    "process_environment",
    "process_modules",
    "open_files",
    "crash_reports",
    "knowledgec",
    "wifi_intelligence",
    "calculator_history",
    "screen_time",
    "notarization_tickets",
    "xprotect",
    "mount_info",
    "apfs_volumes",
    "volume_snapshots",
    "disk_images",
    "trash_items",
    "file_origins",
    "recent_items",
    "finder_recents",
    "dock_items",
    "saved_application_state",
    "spotlight_shortcuts",
    "usb_devices",
    "bluetooth_devices",
    "anydesk",
    "teamviewer",
    "tunnels",
    "remote_desktop_tools",
    "virtual_machines",
    "web_server_logs",
    "database_logs",
    "editor_recent_files",
    "ssh_keys",
    "shares",
    "network_history",
    "network_usage",
    "dhcp_leases",
    "dns_config",
    "routing_table",
];

pub const BUILTIN_PROFILES: &[&str] = &["triage", "standard", "full"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    /// One-shot run with no tenant. Everything is written to a package file.
    Standalone,
    /// Installed agent working for a tenant.
    Managed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Collect {
    /// Do not preserve the source. Its hash, size and timestamp are still
    /// recorded so a later collection can show whether it changed.
    #[default]
    None,
    /// Send the source with this run.
    Upload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ArtifactSetting {
    pub parse: bool,
    pub collect: Collect,
    /// Overrides the registry's default parse location when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_location: Option<ParseLocation>,
}

/// Accepts both the current format and version 1.0 files written by the
/// Python collector, which used a boolean `retain` in place of `collect`.
#[derive(Deserialize)]
struct RawSetting {
    #[serde(default)]
    parse: bool,
    #[serde(default)]
    collect: Option<Collect>,
    #[serde(default)]
    retain: Option<bool>,
    #[serde(default)]
    parse_location: Option<ParseLocation>,
}

impl From<RawSetting> for ArtifactSetting {
    fn from(raw: RawSetting) -> Self {
        let collect = raw.collect.unwrap_or(match raw.retain {
            Some(true) => Collect::Upload,
            _ => Collect::None,
        });
        ArtifactSetting {
            parse: raw.parse,
            collect,
            parse_location: raw.parse_location,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub artifacts: BTreeMap<String, ArtifactSetting>,
    /// Files the profile asks for by pattern, beside the artifacts: each
    /// is an artifact of its own for the collection, named
    /// `asked_<name>`, read with a reader for its kind and kept as asked.
    pub files: Vec<AskedFile>,
}

/// A file, or a set of files, a profile asks for by pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskedFile {
    /// A short name of letters, digits, `_` and `-`: the artifact is
    /// `asked_<name>`.
    pub name: String,
    /// Where to look, as a definition's `source_paths` are written: `~`
    /// for each person's home, `*` and `**` for anything.
    pub patterns: Vec<String>,
    /// How to read what is found.
    #[serde(default)]
    pub parse: AskedParse,
    /// Whether to keep the files in the package.
    #[serde(default = "default_upload")]
    pub collect: Collect,
    /// Whether to look for the same patterns in every shadow copy as
    /// well, where the collection takes `shadow_copy_files` (Windows).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shadow_copies: bool,
}

fn default_upload() -> Collect {
    Collect::Upload
}

/// The reader for a file asked for: by its kind, or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AskedParse {
    Plist,
    Sqlite,
    Text,
    #[default]
    None,
}

impl AskedFile {
    /// The artifact the collection runs for this file.
    pub fn artifact_id(&self) -> String {
        format!("asked_{}", self.name)
    }

    fn check(&self) -> Result<()> {
        let fine = !self.name.is_empty()
            && self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !fine {
            return Err(Error::Invalid(format!(
                "a file asked for needs a name of letters, digits, '_' and '-'; '{}' is not one",
                self.name
            )));
        }
        if self.patterns.iter().all(|p| p.trim().is_empty()) {
            return Err(Error::Invalid(format!(
                "the file asked for as '{}' names no pattern to look for",
                self.name
            )));
        }
        Ok(())
    }

    /// The definition the collection works from: what the profile said,
    /// in the shape every other artifact has.
    pub fn definition(&self, platform: Platform) -> ArtifactDefinition {
        use crate::registry::{PlatformConfig, SourceType};
        let (module, source_type) = match self.parse {
            AskedParse::Plist => ("asked_plist", SourceType::File),
            AskedParse::Sqlite => ("asked_sqlite", SourceType::SqliteDatabase),
            AskedParse::Text => ("asked_text", SourceType::File),
            AskedParse::None => ("asked_none", SourceType::File),
        };
        let config = PlatformConfig {
            source_paths: self.patterns.clone(),
            module: module.to_string(),
            source_type,
            keeps_found_files: false,
            skip_folders: Vec::new(),
        };
        ArtifactDefinition {
            artifact_id: self.artifact_id(),
            display_name: self.name.clone(),
            category: "Asked for".to_string(),
            family: None,
            description: format!(
                "Asked for by the profile: {}. Read {}.",
                self.patterns.join(", "),
                match self.parse {
                    AskedParse::Plist => "as a property list, every key given",
                    AskedParse::Sqlite => "as a database, every row of every table given",
                    AskedParse::Text => "as text, every line given",
                    AskedParse::None => "by no parser: the files are kept as they are",
                }
            ),
            can_parse: self.parse != AskedParse::None,
            can_retain: true,
            parse_location: ParseLocation::Client,
            timeout: 300,
            platforms: [(platform, config)].into_iter().collect(),
            investigative_tags: Vec::new(),
            only_when_asked: false,
        }
    }
}

#[derive(Deserialize)]
struct RawConfig {
    #[serde(default)]
    forensickle_config: bool,
    version: Option<String>,
    #[serde(default)]
    profile_name: Option<String>,
    artifacts: BTreeMap<String, RawSetting>,
    #[serde(default)]
    files: Vec<AskedFile>,
}

#[derive(Serialize)]
struct ConfigOut<'a> {
    forensickle_config: bool,
    version: &'a str,
    profile_name: &'a str,
    artifacts: &'a BTreeMap<String, ArtifactSetting>,
    #[serde(skip_serializing_if = "<[AskedFile]>::is_empty")]
    files: &'a [AskedFile],
}

impl Profile {
    /// A built-in profile, limited to artifacts the platform supports.
    pub fn builtin(name: &str, registry: &Registry, platform: Platform) -> Result<Profile> {
        let (triage, standard_extra) = match platform {
            Platform::Linux => (LINUX_TRIAGE, LINUX_STANDARD_EXTRA),
            Platform::Macos => (MACOS_TRIAGE, MACOS_STANDARD_EXTRA),
            Platform::Windows => (TRIAGE, STANDARD_EXTRA),
        };
        let (ids, collect_all): (Vec<&str>, bool) = match name {
            "triage" => (triage.to_vec(), false),
            "standard" => (
                triage.iter().chain(standard_extra).copied().collect(),
                false,
            ),
            "full" => (
                registry
                    .for_platform(platform)
                    .filter(|a| !a.only_when_asked)
                    .map(|a| a.artifact_id.as_str())
                    .collect(),
                true,
            ),
            other => {
                return Err(Error::Invalid(format!(
                    "unknown profile '{other}' (built-in profiles: {})",
                    BUILTIN_PROFILES.join(", ")
                )))
            }
        };

        let mut artifacts = BTreeMap::new();
        for id in ids {
            let Some(def) = registry.get(id).filter(|d| d.supports(platform)) else {
                continue;
            };
            // An artifact that cannot be parsed is only useful if collected.
            let collect = if def.can_retain && (collect_all || !def.can_parse) {
                Collect::Upload
            } else {
                Collect::None
            };
            artifacts.insert(
                id.to_string(),
                ArtifactSetting {
                    parse: def.can_parse,
                    collect,
                    parse_location: None,
                },
            );
        }
        Ok(Profile {
            name: name.to_string(),
            artifacts,
            files: Vec::new(),
        })
    }

    pub fn from_json(text: &str, what: &str) -> Result<Profile> {
        let raw: RawConfig =
            serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|source| {
                Error::Json {
                    what: what.to_string(),
                    source,
                }
            })?;
        if !raw.forensickle_config {
            return Err(Error::Invalid(format!(
                "{what} is not a Forensickle config file (missing '{CONFIG_MARKER}')"
            )));
        }
        if raw.version.is_none() {
            return Err(Error::Invalid(format!(
                "{what} is missing the 'version' field"
            )));
        }
        let mut names: Vec<&str> = Vec::new();
        for file in &raw.files {
            file.check()?;
            if names.contains(&file.name.as_str()) {
                return Err(Error::Invalid(format!(
                    "{what} asks for '{}' twice",
                    file.name
                )));
            }
            names.push(&file.name);
        }
        Ok(Profile {
            name: raw.profile_name.unwrap_or_else(|| "custom".to_string()),
            artifacts: raw
                .artifacts
                .into_iter()
                .map(|(k, v)| (k, v.into()))
                .collect(),
            files: raw.files,
        })
    }

    /// The definitions of the files the profile asks for, and the
    /// settings that select them: the registry is extended with the
    /// first, and the profile's artifacts with the second, before a
    /// collection. Nothing changes for a profile that asks for none.
    pub fn asked(&self, platform: Platform) -> Vec<(ArtifactDefinition, ArtifactSetting)> {
        self.files
            .iter()
            .map(|file| {
                (
                    file.definition(platform),
                    ArtifactSetting {
                        parse: file.parse != AskedParse::None,
                        collect: file.collect,
                        parse_location: None,
                    },
                )
            })
            .collect()
    }

    /// This profile with its asked-for files among its artifacts, and the
    /// registry with their definitions.
    pub fn with_asked(
        mut self,
        registry: &Registry,
        platform: Platform,
    ) -> Result<(Registry, Profile)> {
        let asked = self.asked(platform);
        if asked.is_empty() {
            return Ok((registry.clone(), self));
        }
        let mut definitions = Vec::new();
        for (definition, setting) in asked {
            self.artifacts
                .insert(definition.artifact_id.clone(), setting);
            definitions.push(definition);
        }
        Ok((registry.extended(definitions)?, self))
    }

    pub fn from_file(path: &Path) -> Result<Profile> {
        let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.display().to_string(),
            source,
        })?;
        Profile::from_json(&text, &path.display().to_string())
    }

    /// A built-in name, or a path to a config file.
    pub fn load(name_or_path: &str, registry: &Registry, platform: Platform) -> Result<Profile> {
        if BUILTIN_PROFILES.contains(&name_or_path) {
            Profile::builtin(name_or_path, registry, platform)
        } else if Path::new(name_or_path).is_file() {
            Profile::from_file(Path::new(name_or_path))
        } else {
            Err(Error::Invalid(format!(
                "'{name_or_path}' is not a built-in profile ({}) or a config file",
                BUILTIN_PROFILES.join(", ")
            )))
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&ConfigOut {
            forensickle_config: true,
            version: CONFIG_VERSION,
            profile_name: &self.name,
            artifacts: &self.artifacts,
            files: &self.files,
        })
        .expect("profile serialises")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ParseOn {
    None,
    Endpoint,
    Server,
}

/// What the agent will actually do for one artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTask {
    pub artifact_id: String,
    pub parse_on: ParseOn,
    pub collect_source: bool,
}

impl ResolvedTask {
    pub fn is_noop(&self) -> bool {
        self.parse_on == ParseOn::None && !self.collect_source
    }
}

/// Applies the artifact's capabilities and the run mode to a profile setting.
///
/// * An artifact with no parser is never parsed, and one with no file to
///   copy is never collected.
/// * Standalone runs parse on the endpoint: there is no tenant to do it.
/// * Parsing on the server needs the source there, so it forces collection
///   and the tenant keeps what was uploaded. An artifact with no file to
///   send is read on the endpoint instead, where what it reads is.
pub fn resolve(def: &ArtifactDefinition, setting: ArtifactSetting, mode: RunMode) -> ResolvedTask {
    let mut collect_source = def.can_retain && setting.collect == Collect::Upload;
    let parse_on = if !(setting.parse && def.can_parse) {
        ParseOn::None
    } else {
        let location = setting.parse_location.unwrap_or(def.parse_location);
        match (mode, location) {
            (RunMode::Standalone, _) | (RunMode::Managed, ParseLocation::Client) => {
                ParseOn::Endpoint
            }
            // With no file to send there is nothing for a server to
            // parse: it is read on the endpoint, whatever a profile asks.
            (RunMode::Managed, ParseLocation::Server) if !def.can_retain => ParseOn::Endpoint,
            (RunMode::Managed, ParseLocation::Server) => {
                collect_source = true;
                ParseOn::Server
            }
        }
    };
    ResolvedTask {
        artifact_id: def.artifact_id.clone(),
        parse_on,
        collect_source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg() -> Registry {
        Registry::embedded().unwrap()
    }

    fn setting(parse: bool, collect: Collect) -> ArtifactSetting {
        ArtifactSetting {
            parse,
            collect,
            parse_location: None,
        }
    }

    #[test]
    fn triage_on_windows_matches_the_python_profile() {
        let p = Profile::builtin("triage", &reg(), Platform::Windows).unwrap();
        assert_eq!(p.artifacts.len(), TRIAGE.len());
        assert!(p
            .artifacts
            .values()
            .all(|s| s.parse || s.collect == Collect::Upload));
    }

    #[test]
    fn builtin_profiles_only_hold_artifacts_the_platform_supports() {
        let reg = reg();
        for name in BUILTIN_PROFILES {
            for platform in [Platform::Windows, Platform::Macos, Platform::Linux] {
                let p = Profile::builtin(name, &reg, platform).unwrap();
                for id in p.artifacts.keys() {
                    assert!(
                        reg.get(id).unwrap().supports(platform),
                        "{id} on {platform:?}"
                    );
                }
            }
        }
        assert!(Profile::builtin("nope", &reg, Platform::Linux).is_err());
    }

    #[test]
    fn every_linux_artifact_is_in_a_quicker_profile_or_left_to_full_on_purpose() {
        let reg = reg();
        let triage = Profile::builtin("triage", &reg, Platform::Linux).unwrap();
        let standard = Profile::builtin("standard", &reg, Platform::Linux).unwrap();
        // Each name in the lists is an artifact Linux has.
        assert_eq!(triage.artifacts.len(), LINUX_TRIAGE.len());
        assert_eq!(
            standard.artifacts.len(),
            LINUX_TRIAGE.len() + LINUX_STANDARD_EXTRA.len()
        );
        // The AI tools' files are large and personal, and the credential
        // files hold live sign-ins: full has them.
        let left = |id: &str| {
            id.starts_with("claude_code_")
                || id == "certificate_stores"
                || id == "package_file_changes"
                || id == "package_files"
                || id.starts_with("codex_")
                || id.starts_with("copilot_cli_")
                || id.starts_with("ollama_")
                || id.starts_with("antigravity_")
                || id.starts_with("grok_build_")
                || id == "ai_tool_credentials"
                || id == "credential_files"
                // What was printed and what a cloud folder held name
                // people's documents.
                || id == "print_jobs"
                || id == "dropbox_metadata"
                || id == "kubernetes_objects"
                || id == "file_listing"
                || id == "mail_messages"
                || id == "locate_database"
                // What else the browsers keep, as on a Mac: sign-ins,
                // cookies, what was typed, the caches.
                || (id.starts_with("browser_") && id != "browser_extensions")
                || (id.starts_with("edge_") && id != "edge_history")
        };
        for def in reg.for_platform(Platform::Linux) {
            let id = def.artifact_id.as_str();
            assert_ne!(standard.artifacts.contains_key(id), left(id), "{id}");
        }
    }

    /// What a Mac has that only full collects, besides the AI tools.
    const MACOS_FULL_ONLY: &[&str] = &[
        "app_network_cache",
        "biome",
        "browser_addresses",
        "browser_autofill",
        "browser_bookmarks",
        "browser_cache",
        "browser_cookies",
        "browser_favicons",
        "browser_logins",
        "browser_media_history",
        "browser_payment_cards",
        "browser_sessions",
        "credential_files",
        "browser_session_storage",
        "browser_local_storage",
        "browser_indexeddb",
        "browser_suggestions",
        "call_history",
        "contact_interactions",
        "siri_sessions",
        "authkit",
        "terminal_saved_state",
        "file_listing",
        "core_analytics",
        "device_backups",
        "document_revisions",
        "dropbox_metadata",
        "ds_store",
        "edge_collections",
        "edge_history_screenshots",
        "edge_navigation_history",
        "facetime_links",
        "fsevents",
        "google_drive_logs",
        "internet_accounts",
        "keychain",
        "keychain_access",
        "location_services",
        "mail_messages",
        "messages",
        "notes",
        "notifications",
        "office_file_access",
        "office_settings",
        "onedrive_files",
        "onedrive_logs",
        "power_log",
        "print_jobs",
        "printers",
        "spotlight_store",
        "time_machine",
        "unified_log",
    ];

    #[test]
    fn every_mac_artifact_is_in_a_quicker_profile_or_left_to_full_on_purpose() {
        let reg = reg();
        let triage = Profile::builtin("triage", &reg, Platform::Macos).unwrap();
        let standard = Profile::builtin("standard", &reg, Platform::Macos).unwrap();
        assert_eq!(triage.artifacts.len(), MACOS_TRIAGE.len());
        assert_eq!(
            standard.artifacts.len(),
            MACOS_TRIAGE.len() + MACOS_STANDARD_EXTRA.len()
        );
        for def in reg.for_platform(Platform::Macos) {
            let id = def.artifact_id.as_str();
            let left =
                def.only_when_asked || def.category == "AI Tools" || MACOS_FULL_ONLY.contains(&id);
            assert_ne!(standard.artifacts.contains_key(id), left, "{id}");
        }
    }

    #[test]
    fn full_profile_collects_everything_that_can_be_retained() {
        let reg = reg();
        let p = Profile::builtin("full", &reg, Platform::Windows).unwrap();
        // Every artifact of the platform, with none held back but those
        // that are run only when asked for.
        assert_eq!(
            p.artifacts.len(),
            reg.for_platform(Platform::Windows)
                .filter(|def| !def.only_when_asked)
                .count()
        );
        assert!(p.artifacts.contains_key("dpapi_keys"));
        for (id, s) in &p.artifacts {
            assert_eq!(
                s.collect == Collect::Upload,
                reg.get(id).unwrap().can_retain,
                "{id}"
            );
        }
        // The files an artifact finds as it runs are sources like any
        // other: mail files are kept, however large.
        let mail = reg.get("outlook_data_files").unwrap();
        assert!(mail.can_retain);
        assert_eq!(p.artifacts["outlook_data_files"].collect, Collect::Upload);
        let asked = resolve(mail, p.artifacts["outlook_data_files"], RunMode::Standalone);
        assert!(asked.collect_source);
        assert_eq!(asked.parse_on, ParseOn::Endpoint);
        // The profiles that keep no source keep none of these either.
        let standard = Profile::builtin("standard", &reg, Platform::Windows).unwrap();
        if let Some(setting) = standard.artifacts.get("outlook_data_files") {
            assert_eq!(setting.collect, Collect::None);
        }
    }

    #[test]
    fn an_artifact_run_only_when_asked_is_in_no_profile_and_is_kept_when_named() {
        let reg = reg();
        let disk = reg.get("claude_desktop_session_disk").unwrap();
        assert!(disk.only_when_asked && disk.can_retain && !disk.can_parse);
        for name in BUILTIN_PROFILES {
            let p = Profile::builtin(name, &reg, Platform::Windows).unwrap();
            assert!(!p.artifacts.contains_key(&disk.artifact_id), "{name}");
        }
        // A config file that names it gets it.
        let asked = Profile::from_json(
            r#"{"forensickle_config": true, "version": "2.0", "artifacts":
                {"claude_desktop_session_disk": {"parse": false, "collect": "upload"}}}"#,
            "test",
        )
        .unwrap();
        let setting = asked.artifacts["claude_desktop_session_disk"];
        assert!(resolve(disk, setting, RunMode::Standalone).collect_source);
    }

    #[test]
    fn reads_version_1_files_from_the_python_collector() {
        let v1 = r#"{"forensickle_config": true, "version": "1.0", "profile_name": "mine",
                     "artifacts": {"hosts_file": {"parse": true, "retain": false},
                                   "event_logs": {"parse": false, "retain": true}}}"#;
        let p = Profile::from_json(v1, "test").unwrap();
        assert_eq!(p.name, "mine");
        assert_eq!(p.artifacts["hosts_file"], setting(true, Collect::None));
        assert_eq!(p.artifacts["event_logs"], setting(false, Collect::Upload));
    }

    #[test]
    fn config_round_trips_and_rejects_foreign_files() {
        let p = Profile::builtin("standard", &reg(), Platform::Windows).unwrap();
        assert_eq!(Profile::from_json(&p.to_json(), "test").unwrap(), p);
        assert!(Profile::from_json(r#"{"artifacts": {}}"#, "test").is_err());
        assert!(
            Profile::from_json(r#"{"forensickle_config": true, "artifacts": {}}"#, "t").is_err()
        );
    }

    #[test]
    fn standalone_always_parses_on_the_endpoint() {
        let reg = reg();
        let evtx = reg.get("event_logs").unwrap();
        let task = resolve(evtx, setting(true, Collect::None), RunMode::Standalone);
        assert_eq!(task.parse_on, ParseOn::Endpoint);
        assert!(!task.collect_source);
    }

    #[test]
    fn server_side_parsing_forces_the_source_to_be_collected() {
        let reg = reg();
        let evtx = reg.get("event_logs").unwrap();
        let task = resolve(evtx, setting(true, Collect::None), RunMode::Managed);
        assert_eq!(task.parse_on, ParseOn::Server);
        assert!(task.collect_source);

        // Policy can move a heavy artifact back to the endpoint.
        let on_endpoint = ArtifactSetting {
            parse: true,
            collect: Collect::None,
            parse_location: Some(ParseLocation::Client),
        };
        let task = resolve(evtx, on_endpoint, RunMode::Managed);
        assert_eq!(task.parse_on, ParseOn::Endpoint);
        assert!(!task.collect_source);
    }

    #[test]
    fn what_has_no_file_is_never_collected_whatever_is_asked() {
        let reg = reg();
        let mut def = reg.get("event_logs").unwrap().clone();
        def.can_retain = false;
        let asks_for_the_server = ArtifactSetting {
            parse: true,
            collect: Collect::Upload,
            parse_location: Some(ParseLocation::Server),
        };
        for mode in [RunMode::Managed, RunMode::Standalone] {
            for setting in [asks_for_the_server, setting(true, Collect::Upload)] {
                let task = resolve(&def, setting, mode);
                assert!(!task.collect_source, "{mode:?}");
                assert_eq!(task.parse_on, ParseOn::Endpoint, "{mode:?}");
            }
        }
        // And every artifact the registry says has no file to keep.
        for def in reg.iter().filter(|def| !def.can_retain) {
            for mode in [RunMode::Managed, RunMode::Standalone] {
                let task = resolve(def, asks_for_the_server, mode);
                assert!(!task.collect_source, "{}", def.artifact_id);
                assert_ne!(task.parse_on, ParseOn::Server, "{}", def.artifact_id);
            }
        }
    }

    #[test]
    fn files_a_profile_asks_for_become_artifacts_of_their_own() {
        let text = r#"{"forensickle_config": true, "version": "2.1", "profile_name": "case",
            "artifacts": {"hosts_file": {"parse": true, "collect": "upload"}},
            "files": [
                {"name": "example_prefs", "patterns": ["~/Library/Preferences/org.example.*.plist"], "parse": "plist"},
                {"name": "notes_db", "patterns": ["~/Library/App/notes.db"], "parse": "sqlite", "collect": "none"},
                {"name": "raw_logs", "patterns": ["/var/log/example/*.log"]}
            ]}"#;
        let profile = Profile::from_json(text, "test").unwrap();
        assert_eq!(profile.files.len(), 3);
        assert_eq!(profile.files[2].parse, AskedParse::None);
        assert_eq!(profile.files[2].collect, Collect::Upload);
        let (registry, settled) = profile.clone().with_asked(&reg(), Platform::Macos).unwrap();
        let def = registry.get("asked_example_prefs").unwrap();
        assert_eq!(
            (def.category.as_str(), def.can_parse, def.can_retain),
            ("Asked for", true, true)
        );
        assert_eq!(def.platform(Platform::Macos).unwrap().module, "asked_plist");
        assert!(registry.get("asked_raw_logs").is_some_and(|d| !d.can_parse));
        assert_eq!(
            settled.artifacts["asked_notes_db"],
            ArtifactSetting {
                parse: true,
                collect: Collect::None,
                parse_location: None
            }
        );
        assert!(settled.artifacts.contains_key("hosts_file"));
        // Round trip: what is written is read back the same.
        let again = Profile::from_json(&profile.to_json(), "again").unwrap();
        assert_eq!(again, profile);
        // A profile that asks for none is as it was.
        let plain = Profile::builtin("triage", &reg(), Platform::Macos).unwrap();
        assert!(plain.to_json().contains("\"files\"") == false);
        // Names are checked.
        let bad = text.replace("example_prefs", "bad name");
        assert!(Profile::from_json(&bad, "test").is_err());
        let twice = text.replace("raw_logs", "notes_db");
        assert!(Profile::from_json(&twice, "test").is_err());
    }

    #[test]
    fn capabilities_cap_what_a_profile_can_ask_for() {
        let reg = reg();
        let mut def = reg.get("hosts_file").unwrap().clone();
        def.can_parse = false;
        def.can_retain = false;
        let task = resolve(&def, setting(true, Collect::Upload), RunMode::Managed);
        assert!(task.is_noop());
    }
}
