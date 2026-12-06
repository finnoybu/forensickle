//! The audit policy in effect: which kinds of event Windows records.
//!
//! The Security log holds only what the audit policy asks for. Whether a
//! sign-in, a process starting or a change to an account left an event
//! depends on a setting for each of some sixty subcategories. An
//! investigator needs them to know what the log's silence means, and a
//! subcategory switched off that is on by default is a way of working
//! unrecorded.
//!
//! This is the policy as Windows applies it at the moment of collection,
//! which is what `auditpol /get /category:*` prints. It is the outcome of
//! local settings and Group Policy together.
//!
//! One entry for each subcategory. Entry fields:
//!   category             the category it is under, in this machine's
//!                        language
//!   category_guid        the category's identifier, the same everywhere
//!   subcategory          the subcategory, in this machine's language
//!   subcategory_guid     its identifier, the same everywhere
//!   setting              the setting as Windows holds it: 1 for
//!                        successes, 2 for failures, 3 for both
//!   success, failure     whether each is recorded
//!   setting_name         No Auditing, Success, Failure, or Success and
//!                        Failure

use forensickle_core::Platform;
use serde_json::{json, Value};

use crate::{LiveCollector, LiveError};

pub struct AuditPolicy;

const FIELDS: [&str; 8] = [
    "category",
    "category_guid",
    "subcategory",
    "subcategory_guid",
    "setting",
    "success",
    "failure",
    "setting_name",
];

/// A subcategory as Windows reports it.
#[derive(Debug, Clone, Default)]
pub struct Subcategory {
    pub category: Option<String>,
    pub category_guid: String,
    pub name: Option<String>,
    pub guid: String,
    pub setting: u32,
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn entries(policy: &[Subcategory]) -> Vec<Value> {
    policy
        .iter()
        .map(|item| {
            let (success, failure) = (item.setting & 1 != 0, item.setting & 2 != 0);
            json!({
                "category": item.category,
                "category_guid": item.category_guid,
                "subcategory": item.name,
                "subcategory_guid": item.guid,
                "setting": item.setting,
                "success": success,
                "failure": failure,
                "setting_name": match (success, failure) {
                    (false, false) => "No Auditing",
                    (true, false) => "Success",
                    (false, true) => "Failure",
                    (true, true) => "Success and Failure",
                },
            })
        })
        .collect()
}

impl LiveCollector for AuditPolicy {
    fn artifact_id(&self) -> &'static str {
        "audit_policy"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        #[cfg(windows)]
        {
            let policy = crate::win_audit::policy().map_err(LiveError::Failed)?;
            Ok(entries(&policy))
        }
        #[cfg(not(windows))]
        Err(LiveError::Failed(
            "the audit policy is only read on Windows".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_subcategory_says_what_is_recorded() {
        let policy = [
            Subcategory {
                category: Some("Logon/Logoff".into()),
                category_guid: "{69979849-797A-11D9-BED3-505054503030}".into(),
                name: Some("Logon".into()),
                guid: "{0CCE9215-69AE-11D9-BED3-505054503030}".into(),
                setting: 3,
            },
            Subcategory {
                category: Some("Detailed Tracking".into()),
                category_guid: "{6997984C-797A-11D9-BED3-505054503030}".into(),
                name: Some("Process Creation".into()),
                guid: "{0CCE922B-69AE-11D9-BED3-505054503030}".into(),
                setting: 0,
            },
            Subcategory {
                setting: 2,
                ..Subcategory::default()
            },
        ];
        let entries = entries(&policy);
        forensickle_parsers::assert_declared_fields("audit_policy", &FIELDS, &entries);
        assert_eq!(entries[0]["subcategory"], "Logon");
        assert_eq!(entries[0]["success"], true);
        assert_eq!(entries[0]["failure"], true);
        assert_eq!(entries[0]["setting_name"], "Success and Failure");
        assert_eq!(entries[1]["category"], "Detailed Tracking");
        assert_eq!(entries[1]["setting"], 0);
        assert_eq!(entries[1]["setting_name"], "No Auditing");
        assert_eq!(entries[2]["subcategory"], Value::Null);
        assert_eq!(entries[2]["setting_name"], "Failure");
    }
}
