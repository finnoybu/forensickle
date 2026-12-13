//! Shared core for the Forensickle agent and the tenant's parse workers.
//!
//! Everything here is platform-neutral and has no knowledge of any single
//! artifact. Artifact knowledge lives in two places only: the JSON registry
//! (what an artifact is and where it lives) and `forensickle-parsers` (how to read it).

pub mod build;
pub mod cloud;
pub mod elevate;
pub mod envelope;
pub mod filetimes;
pub mod guid;
pub mod hash;
pub mod identity;
pub mod interrupt;
pub mod last_access;
pub mod lzbitmap;
pub mod ntfs_index;
pub mod paths;
pub mod plan;
pub mod privilege;
pub mod profiles;
pub mod rawread;
pub mod registry;
pub mod screen;
pub mod snapshot;
pub mod space;
pub mod threads;
pub mod time;
pub mod user_env;
pub mod vmgen;

pub use envelope::{ResultEnvelope, SourceRecord, ENVELOPE_SCHEMA_VERSION};
pub use identity::{History, Identity};
pub use plan::{ArtifactSetting, Collect, ParseOn, Profile, ResolvedTask, RunMode};
pub use registry::{
    group_order, ArtifactDefinition, ParseLocation, Platform, Registry, SourceType, GROUPS,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid JSON in {what}: {source}")]
    Json {
        what: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, Error>;
