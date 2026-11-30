//! Live-state collectors.
//!
//! Some artifacts are not files: the process table, open connections, the
//! DNS cache. They exist only on a running endpoint, so they can only be
//! read there and can never be collected for later parsing. A collector
//! returns entries in the same shape a parser does.

use forensickle_core::Platform;
use serde_json::Value;

mod dns_cache;
mod exe;
mod network_connections;
mod process_list;
mod processes;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win;
#[cfg(windows)]
mod win_dns;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_net;
#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win_sign;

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
}

static COLLECTORS: &[&dyn LiveCollector] = &[
    &process_list::ProcessList,
    &network_connections::NetworkConnections,
    &dns_cache::DnsCache,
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
