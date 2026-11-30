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

mod amcache;
pub mod hive;
mod hosts_file;
mod psreadline;
mod shimcache;
mod text;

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

    /// Opens the source at its start.
    pub fn open(&self) -> io::Result<Box<dyn ReadSeek + '_>> {
        Ok(match &self.content {
            Content::Bytes(bytes) => Box::new(Cursor::new(bytes.as_slice())),
            Content::File(path) => Box::new(std::fs::File::open(path)?),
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
}

/// Every parser that has been ported. An artifact in the registry with no
/// entry here is collected but not yet parsed by the Rust agent.
static PARSERS: &[&dyn Parser] = &[
    &amcache::Amcache,
    &amcache::PROGRAMS,
    &amcache::SHORTCUTS,
    &amcache::DEVICE_CONTAINERS,
    &amcache::DEVICE_PNPS,
    &amcache::DRIVER_BINARIES,
    &amcache::DRIVER_PACKAGES,
    &hosts_file::HostsFile,
    &psreadline::PsReadLine,
    &shimcache::Shimcache,
];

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
