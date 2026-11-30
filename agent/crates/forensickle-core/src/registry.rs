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
pub struct PlatformConfig {
    #[serde(default)]
    pub source_paths: Vec<String>,
    #[serde(default)]
    pub module: String,
    #[serde(default = "default_source_type")]
    pub source_type: SourceType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactDefinition {
    pub artifact_id: String,
    pub display_name: String,
    pub category: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub can_parse: bool,
    #[serde(default = "default_true")]
    pub can_retain: bool,
    #[serde(default = "default_parse_location")]
    pub parse_location: ParseLocation,
    /// Seconds.
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    #[serde(default)]
    pub platforms: BTreeMap<Platform, PlatformConfig>,
    #[serde(default)]
    pub investigative_tags: Vec<String>,
}

fn default_true() -> bool {
    true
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
        }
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
