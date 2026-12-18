//! The result envelope: the one shape every parsed artifact is written in,
//! whether it was parsed on an endpoint or by a tenant worker.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::identity::Identity;
use crate::plan::ParseOn;

pub const ENVELOPE_SCHEMA_VERSION: u32 = 2;

/// One source file an artifact was read from. Recorded for every source,
/// including those that were parsed but not collected, so that a later
/// collection can be compared against what was parsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRecord {
    /// Path on the endpoint.
    pub original_path: String,
    pub size: u64,
    pub sha256: String,
    /// Last-modified time on the endpoint, UTC epoch milliseconds.
    pub modified: Option<i64>,
    /// Creation time on the endpoint, where the file system records one.
    #[serde(default)]
    pub created: Option<i64>,
    /// Last-access time on the endpoint, read before the agent opened the
    /// file. Many systems update it lazily or not at all.
    #[serde(default)]
    pub accessed: Option<i64>,
    /// When the file's record last changed (content or metadata): the NTFS
    /// change time, or the inode change time elsewhere.
    #[serde(default)]
    pub changed: Option<i64>,
    /// SID of the account whose profile the source was found in.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub user_sid: Option<String>,
    /// True when the file was locked by the system and its bytes were read
    /// from the volume. They are what was on disk at that moment: changes
    /// the system had not yet written out are not in them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_from_volume: bool,
    /// How the bytes were read: `file`, opened in the ordinary way (which
    /// can set the file's last-access time where the machine keeps those:
    /// see the manifest's `last_access`), or `volume`, read from the
    /// clusters of the volume without opening the file. Always given by
    /// an agent that knows of it; absent from older packages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_method: Option<String>,
    /// Where in the file the bytes read begin, when that is not its start.
    /// A change journal's beginning holds nothing (Windows gives the oldest
    /// part back to the volume), so it is passed over: `size` and `sha256`
    /// are of what was read, from here to the end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<u64>,
    /// Where the path points, when it is a link, as the link says it,
    /// whether or not anything is there. A link's content is that of what
    /// it points at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    /// What the path is, when it is not an ordinary file: a
    /// `character_device` (a link to `/dev/null`, as a masked systemd unit
    /// or a shell history sent nowhere is), a `block_device`, a `fifo`, a
    /// `socket`, or a `link_to_nothing` (a link whose target is not
    /// there). Such a path is recorded and not opened: `size` is 0,
    /// `sha256` is empty, and the times are the path's own. Absent for an
    /// ordinary file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// True when the source itself travels with the results.
    pub preserved: bool,
    /// Where the source sits inside the package, when preserved.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub package_path: Option<String>,
}

/// The `read_method` of a source read from the volume, or not.
pub fn read_method(from_volume: bool) -> Option<String> {
    Some(if from_volume { "volume" } else { "file" }.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultEnvelope {
    pub schema_version: u32,
    pub artifact_id: String,
    pub identity: Identity,
    /// UTC epoch milliseconds.
    pub parse_time: i64,
    pub parsed_on: String,
    pub parser_version: String,
    pub source_files: Vec<SourceRecord>,
    pub entries: Vec<Value>,
    /// Where the entries are when there are too many to hold here: files
    /// in the same package with one entry on each line, one file for each
    /// source. `entries` is then empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries_files: Vec<String>,
    /// How many entries those files hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_count: Option<u64>,
    /// Counts the parser made as it went, for a report that cannot show
    /// every entry.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub summary: Value,
}

impl ResultEnvelope {
    pub fn new(
        artifact_id: &str,
        identity: &Identity,
        parsed_on: ParseOn,
        parse_time: i64,
        source_files: Vec<SourceRecord>,
        entries: Vec<Value>,
    ) -> Self {
        ResultEnvelope {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            artifact_id: artifact_id.to_string(),
            identity: identity.clone(),
            parse_time,
            parsed_on: match parsed_on {
                ParseOn::Server => "server",
                _ => "endpoint",
            }
            .to_string(),
            parser_version: crate::build::VERSION.to_string(),
            source_files,
            entries,
            entries_files: Vec::new(),
            entry_count: None,
            summary: Value::Null,
        }
    }
}
