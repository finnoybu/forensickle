//! Which build of Forensickle this is.
//!
//! The version is the release's: the one in `agent/Cargo.toml`, which is
//! also the tag's and the one the sites give. Beside it is the build's
//! number, the count of commits behind the source it was built from, which
//! goes up with every commit and is the same wherever that commit is
//! built. With them go the commit itself, whether the source had been
//! changed since that commit, and when it was built: enough to go from a
//! package to the source of the agent that made it. Builds made between
//! commits share a number and differ in the time and in being marked as
//! modified.

use serde::Serialize;

use crate::time;

/// The version of the release this is a build of, `0.5.6`.
pub const VERSION: &str = env!("FORENSICKLE_VERSION");

/// What a package records of the agent that made it, beside its version.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Build {
    /// The count of commits behind the source built from. None if git
    /// could not say, as when the source was downloaded without its
    /// history.
    pub number: Option<u32>,
    /// The commit built from, seven hex digits. None if git could not say.
    pub commit: Option<&'static str>,
    /// True if the source had changes not in that commit. None if git
    /// could not say.
    pub modified: Option<bool>,
    /// When it was built, UTC epoch milliseconds.
    pub built: i64,
}

/// This build.
pub fn build() -> Build {
    let commit = env!("FORENSICKLE_COMMIT");
    Build {
        number: env!("FORENSICKLE_BUILD_NUMBER").parse().ok(),
        commit: (!commit.is_empty()).then_some(commit),
        modified: match env!("FORENSICKLE_MODIFIED") {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        },
        built: env!("FORENSICKLE_BUILT").parse::<i64>().unwrap_or(0) * 1000,
    }
}

/// The build in words: `0.5.6 (build 490, f2f2bbe, modified, built
/// 2026-12-04 03:01 UTC)`.
pub fn describe() -> String {
    said(VERSION, &build())
}

fn said(version: &str, build: &Build) -> String {
    let mut parts = Vec::new();
    if let Some(number) = build.number {
        parts.push(format!("build {number}"));
    }
    match build.commit {
        Some(commit) => parts.push(commit.to_string()),
        None => parts.push("commit not known".to_string()),
    }
    if build.modified == Some(true) {
        parts.push("modified".to_string());
    }
    if build.built > 0 {
        let when = time::utc_iso(build.built);
        // To the minute: `2026-12-04T03:01:07.000Z` as `2026-12-04 03:01`.
        let when = when.get(..16).unwrap_or(&when).replace('T', " ");
        parts.push(format!("built {when} UTC"));
    }
    format!("{version} ({})", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_is_said_with_its_commit_and_whether_it_was_changed() {
        let clean = Build {
            number: Some(490),
            commit: Some("f2f2bbe"),
            modified: Some(false),
            built: 1_796_353_260_000,
        };
        assert_eq!(
            said("0.5.6", &clean),
            "0.5.6 (build 490, f2f2bbe, built 2026-12-04 03:01 UTC)"
        );
        let changed = Build {
            modified: Some(true),
            ..clean.clone()
        };
        assert_eq!(
            said("0.5.6", &changed),
            "0.5.6 (build 490, f2f2bbe, modified, built 2026-12-04 03:01 UTC)"
        );
        // Built from a download with no history: the release's version
        // alone, and no number.
        let unknown = Build {
            number: None,
            commit: None,
            modified: None,
            built: 0,
        };
        assert_eq!(said("0.3.0", &unknown), "0.3.0 (commit not known)");
    }

    #[test]
    fn this_build_has_a_version_in_three_numbers_and_a_time() {
        let numbers: Vec<&str> = VERSION.split('.').collect();
        assert_eq!(numbers.len(), 3, "{VERSION}");
        assert!(
            numbers.iter().all(|n| n.parse::<u32>().is_ok()),
            "{VERSION}"
        );
        // The version is the release's, whatever was committed since.
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        assert!(build().built > 1_700_000_000_000);
        assert!(describe().starts_with(VERSION));
    }
}
