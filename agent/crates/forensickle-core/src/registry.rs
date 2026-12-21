//! Artifact registry: loads the language-neutral JSON definitions.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

const EMBEDDED: &str = include_str!(concat!(env!("OUT_DIR"), "/registry.json"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Windows,
    Macos,
    Linux,
}

impl Platform {
    /// The platform this binary was compiled for.
    pub fn current() -> Platform {
        if cfg!(windows) {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::Macos
        } else {
            Platform::Linux
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Windows => "windows",
            Platform::Macos => "macos",
            Platform::Linux => "linux",
        }
    }
}

impl std::str::FromStr for Platform {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "windows" => Ok(Platform::Windows),
            "macos" => Ok(Platform::Macos),
            "linux" => Ok(Platform::Linux),
            other => Err(Error::Invalid(format!(
                "unknown platform '{other}' (expected windows, macos or linux)"
            ))),
        }
    }
}

/// How a source has to be read. Decides the copy method, not the parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    File,
    RegistryHive,
    EseDatabase,
    SqliteDatabase,
    NtfsArtifact,
    LiveData,
}

/// Default place an artifact is parsed. Policy can override it, and
/// standalone mode always parses on the endpoint (see `plan::resolve`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParseLocation {
    /// On the endpoint. Spelled "client" in the registry files.
    Client,
    /// On the tenant, from the uploaded source.
    Server,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformConfig {
    #[serde(default)]
    pub source_paths: Vec<String>,
    #[serde(default)]
    pub module: String,
    #[serde(default = "default_source_type")]
    pub source_type: SourceType,
    /// For an artifact read from the running system that finds files as it
    /// goes (each user's mail files, wherever in a profile they are): the
    /// files it finds can be kept, though no source path names them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keeps_found_files: bool,
    /// Folders `**` in a source path does not go into: a name, for a
    /// folder of that name at any depth, or a pattern with a `/` in it,
    /// for that folder alone. A source path that names such a folder
    /// outright still finds what is in it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip_folders: Vec<String>,
}

/// The groups artifacts are listed under, in the order they are shown:
/// what ran, what was opened, what the disk recorded, then where the
/// machine reached and was reached from, what stays on it, and its own
/// account of itself. AI Tools is what AI assistants keep of their own
/// use, and is experimental: see `ai_tools` in the parsers.
pub const GROUPS: [&str; 13] = [
    "Program Execution",
    "File and Folder Activity",
    "File System",
    "Web Activity",
    "AI Tools",
    "Cloud Storage",
    "Remote Access",
    "Network",
    "External Devices",
    "Persistence",
    "System and Software",
    "Logs",
    // Files a profile asked for by pattern, read with a reader for their kind.
    "Asked for",
];

/// Where a group comes in [`GROUPS`]. One that is not there comes last.
pub fn group_order(group: &str) -> usize {
    GROUPS
        .iter()
        .position(|known| *known == group)
        .unwrap_or(GROUPS.len())
}

/// A field the reader does not know is an error, and whether there is a
/// source to keep has to be said: a definition that misspelled
/// `can_retain`, or left it out, would otherwise be read as "keep it".
///
/// The two flags say what can be done, and nothing else. `can_parse` is
/// false where there is no parser. `can_retain` is false where there is no
/// file to copy: what is read from the running system (its processes, its
/// connections) and written nowhere. Neither is ever used to hold back a
/// source that is there: whatever an examiner can be given a parsed
/// reading of, or a copy of, is theirs to ask for.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDefinition {
    pub artifact_id: String,
    pub display_name: String,
    /// The group it is listed under: one of [`GROUPS`].
    pub category: String,
    /// What it is one part of, for artifacts read from the same source:
    /// the Amcache hive, the SRUM database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub can_parse: bool,
    /// Whether there is a source file to keep in a package: true exactly
    /// where a platform names source paths, or finds its files as it runs
    /// (`keeps_found_files`). Never assumed.
    pub can_retain: bool,
    #[serde(default = "default_parse_location")]
    pub parse_location: ParseLocation,
    /// Seconds. Kept in the registry for the tenant to use; the agent does
    /// not stop work on a fixed time, only work that has got no further for
    /// its stall limit (see the agent's `watch`).
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    #[serde(default)]
    pub platforms: BTreeMap<Platform, PlatformConfig>,
    #[serde(default)]
    pub investigative_tags: Vec<String>,
    /// Left out of every built-in profile, `full` among them: it is run
    /// only where a config file or the window names it. For a source so
    /// large that taking it without being asked would swamp a collection
    /// (a virtual machine's disk). Nothing is held back by this: whoever
    /// asks for it gets it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub only_when_asked: bool,
}

fn default_timeout() -> u64 {
    300
}
fn default_parse_location() -> ParseLocation {
    ParseLocation::Client
}
fn default_source_type() -> SourceType {
    SourceType::File
}

impl ArtifactDefinition {
    pub fn supports(&self, platform: Platform) -> bool {
        self.platforms.contains_key(&platform)
    }

    /// Whether, on this platform, it is read from the running system and
    /// not from files: what it reports is the moment of collection.
    pub fn is_live(&self, platform: Platform) -> bool {
        self.platform(platform)
            .is_some_and(|config| config.source_type == SourceType::LiveData)
    }

    pub fn platform(&self, platform: Platform) -> Option<&PlatformConfig> {
        self.platforms.get(&platform)
    }
}

#[derive(Debug, Clone)]
pub struct Registry {
    artifacts: BTreeMap<String, ArtifactDefinition>,
}

impl Registry {
    /// The definitions compiled into this binary.
    pub fn embedded() -> Result<Registry> {
        let defs: Vec<ArtifactDefinition> =
            serde_json::from_str(EMBEDDED).map_err(|source| Error::Json {
                what: "embedded artifact registry".into(),
                source,
            })?;
        Registry::from_definitions(defs)
    }

    /// Definitions from a directory of `*.json` files. This is how a tenant
    /// ships updated definitions to an agent: as data, never as code.
    pub fn from_dir(dir: &Path) -> Result<Registry> {
        let io = |source| Error::Io {
            path: dir.display().to_string(),
            source,
        };
        let mut defs = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(io)? {
            let path = entry.map_err(io)?.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let text = std::fs::read_to_string(&path).map_err(|source| Error::Io {
                path: path.display().to_string(),
                source,
            })?;
            let def =
                serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|source| {
                    Error::Json {
                        what: path.display().to_string(),
                        source,
                    }
                })?;
            defs.push(def);
        }
        Registry::from_definitions(defs)
    }

    pub fn from_definitions(defs: Vec<ArtifactDefinition>) -> Result<Registry> {
        let mut artifacts = BTreeMap::new();
        for def in defs {
            let id = def.artifact_id.clone();
            if artifacts.insert(id.clone(), def).is_some() {
                return Err(Error::Invalid(format!("duplicate artifact_id '{id}'")));
            }
        }
        Ok(Registry { artifacts })
    }

    pub fn get(&self, artifact_id: &str) -> Option<&ArtifactDefinition> {
        self.artifacts.get(artifact_id)
    }

    /// This registry with `more` added: the definitions a profile makes
    /// for the files it asks for. One whose identifier is already taken
    /// is refused.
    pub fn extended(&self, more: Vec<ArtifactDefinition>) -> Result<Registry> {
        let mut artifacts = self.artifacts.clone();
        for def in more {
            let id = def.artifact_id.clone();
            if artifacts.insert(id.clone(), def).is_some() {
                return Err(Error::Invalid(format!(
                    "'{id}' is already an artifact; a file asked for needs a name of its own"
                )));
            }
        }
        Ok(Registry { artifacts })
    }

    pub fn iter(&self) -> impl Iterator<Item = &ArtifactDefinition> {
        self.artifacts.values()
    }

    pub fn for_platform(&self, platform: Platform) -> impl Iterator<Item = &ArtifactDefinition> {
        self.iter().filter(move |a| a.supports(platform))
    }

    pub fn len(&self) -> usize {
        self.artifacts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.artifacts.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_registry_loads_every_definition() {
        let reg = Registry::embedded().expect("embedded registry must parse");
        assert!(
            reg.len() >= 100,
            "expected the full registry, got {}",
            reg.len()
        );
        for def in reg.iter() {
            assert!(
                !def.platforms.is_empty(),
                "{} has no platform",
                def.artifact_id
            );
            assert!(
                GROUPS.contains(&def.category.as_str()),
                "{} is in a group that is not one of the known ones: {}",
                def.artifact_id,
                def.category
            );
        }
        // Every group has something in it, but the one for the files a
        // profile asks for: those definitions are made from the profile.
        for group in GROUPS {
            if group == "Asked for" {
                assert!(!reg.iter().any(|def| def.category == group), "{group}");
                continue;
            }
            assert!(reg.iter().any(|def| def.category == group), "{group}");
        }
        assert_eq!(group_order("Program Execution"), 0);
        assert_eq!(group_order("Something else"), GROUPS.len());
    }

    #[test]
    fn live_artifacts_and_families_are_known() {
        let reg = Registry::embedded().unwrap();
        assert!(reg.get("process_list").unwrap().is_live(Platform::Windows));
        assert!(!reg.get("prefetch").unwrap().is_live(Platform::Windows));
        assert!(!reg.get("prefetch").unwrap().is_live(Platform::Linux));
        assert_eq!(reg.get("srum_vfu").unwrap().family.as_deref(), Some("SRUM"));
        assert_eq!(reg.get("prefetch").unwrap().family, None);
    }

    #[test]
    fn known_definitions_have_expected_shape() {
        let reg = Registry::embedded().unwrap();
        let hosts = reg.get("hosts_file").unwrap();
        assert!(hosts.supports(Platform::Windows) && hosts.supports(Platform::Linux));
        assert_eq!(hosts.parse_location, ParseLocation::Client);

        let evtx = reg.get("event_logs").unwrap();
        assert_eq!(evtx.parse_location, ParseLocation::Server);
        assert!(!evtx.supports(Platform::Linux));

        let amcache = reg.get("amcache").unwrap();
        let win = amcache.platform(Platform::Windows).unwrap();
        assert_eq!(win.source_type, SourceType::RegistryHive);
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let reg = Registry::embedded().unwrap();
        let def = reg.get("hosts_file").unwrap().clone();
        assert!(Registry::from_definitions(vec![def.clone(), def]).is_err());
    }
}
