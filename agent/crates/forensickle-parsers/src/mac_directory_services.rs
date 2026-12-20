//! How a Mac looks accounts up, and which directory it is joined to.
//!
//! `directory_services`: one entry for each configuration Open Directory
//! keeps under `/Library/Preferences/OpenDirectory/Configurations`: the
//! search policies (where accounts and contacts are looked for, in
//! order) and, where the Mac is bound to one, each Active Directory or
//! LDAP node with the domain, forest, trust account and Kerberos
//! principal the binding uses. A Mac joined to a domain takes its
//! accounts and policies from there; a binding to a domain no one
//! expected is worth a look.
//!
//! Entry fields:
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                        the configuration file
//!   node_name            the node, as `/Search`, `/Contacts` or
//!                        `/Active Directory/<DOMAIN>`
//!   comment              what the configuration says of itself
//!   search_policy        for a search node: which list is in use
//!   search_paths         for a search node: the nodes looked in, in
//!                        order
//!   module               the module the node uses: `search`,
//!                        `ActiveDirectory`, `ldapv3`
//!   domain, forest       for Active Directory
//!   trust_account, trust_kerberos_principal, trust_type
//!                        the account the binding uses
//!   allow_multi_domain, cache_last_user_logon
//!                        the binding's settings
//!   options              what else the node's module options hold
//!   error

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_startup::{begin, failed};
use crate::plist::{self, Plist};
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "node_name",
    "comment",
    "search_policy",
    "search_paths",
    "module",
    "domain",
    "forest",
    "trust_account",
    "trust_kerberos_principal",
    "trust_type",
    "allow_multi_domain",
    "cache_last_user_logon",
    "options",
    "error",
];

/// The keys of an Active Directory binding that are given by name.
const BINDING: [(&str, &str); 7] = [
    ("domain", "domain"),
    ("forest", "forest"),
    ("trust_account", "trust account"),
    ("trust_kerberos_principal", "trust kerberos principal"),
    ("trust_type", "trust type"),
    ("allow_multi_domain", "allow multi-domain"),
    ("cache_last_user_logon", "cache last user logon"),
];

pub struct DirectoryServices;

impl DirectoryServices {
    fn read(source: &SourceFile, bytes: &[u8]) -> Result<Value, String> {
        let top = plist::read(bytes)?;
        let mut entry = begin(source, FIELDS);
        entry.insert(
            "node_name".into(),
            json!(top.get("node name").and_then(Plist::text)),
        );
        entry.insert(
            "comment".into(),
            json!(top.get("comment").and_then(Plist::text)),
        );
        // A search policy's module says which of its lists is in use.
        let sessions = top
            .get("modules")
            .and_then(|modules| modules.get("session"))
            .map(Plist::list)
            .unwrap_or_default();
        if let Some(search) = sessions
            .iter()
            .find(|m| m.get("module").and_then(Plist::text) == Some("search"))
        {
            entry.insert("module".into(), json!("search"));
            let options = search.get("options");
            let policy = options
                .and_then(|o| o.get("dsAttrTypeStandard:SearchPolicy"))
                .and_then(Plist::text);
            entry.insert("search_policy".into(), json!(policy));
            let paths = policy
                .and_then(|policy| options.and_then(|o| o.get(policy)))
                .map(Plist::texts);
            entry.insert("search_paths".into(), json!(paths));
        } else if let Some(first) = sessions.first() {
            entry.insert(
                "module".into(),
                json!(first.get("module").and_then(Plist::text)),
            );
        }
        // A binding's module options: Active Directory's by name, and the
        // rest as they are.
        if let Some(options) = top.get("module options") {
            let mut rest: Map<String, Value> = Map::new();
            for (module, values) in options.pairs() {
                if module == "ActiveDirectory" {
                    entry.insert("module".into(), json!("ActiveDirectory"));
                    let mut other: Map<String, Value> = Map::new();
                    for (key, value) in values.pairs() {
                        match BINDING.iter().find(|(_, name)| name == key) {
                            Some((field, _)) => {
                                entry.insert((*field).into(), value.to_json());
                            }
                            None => {
                                other.insert(key.clone(), value.to_json());
                            }
                        }
                    }
                    if !other.is_empty() {
                        rest.insert(module.clone(), Value::Object(other));
                    }
                } else {
                    rest.insert(module.clone(), values.to_json());
                }
            }
            if !rest.is_empty() {
                entry.insert("options".into(), Value::Object(rest));
            }
        }
        Ok(Value::Object(entry))
    }
}

impl Parser for DirectoryServices {
    fn artifact_id(&self) -> &'static str {
        "directory_services"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            match Self::read(source, &bytes_of(source)?) {
                Ok(entry) => entries.push(entry),
                Err(why) => entries.push(failed(source, FIELDS, why)),
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text, texts};

    #[test]
    fn a_search_policy_and_a_domain_binding_are_given() {
        let search = binary(&dict(&[
            ("comment", text("Default search policy")),
            ("node name", text("/Search")),
            (
                "modules",
                dict(&[(
                    "session",
                    Plist::List(vec![dict(&[
                        ("module", text("search")),
                        (
                            "options",
                            dict(&[
                                (
                                    "dsAttrTypeStandard:SearchPolicy",
                                    text("dsAttrTypeStandard:CSPSearchPath"),
                                ),
                                (
                                    "dsAttrTypeStandard:CSPSearchPath",
                                    texts(&[
                                        "/Local/Default",
                                        "/Active Directory/EXAMPLE/All Domains",
                                    ]),
                                ),
                                (
                                    "dsAttrTypeStandard:NSPSearchPath",
                                    texts(&["/Local/Default"]),
                                ),
                            ]),
                        ),
                    ])]),
                )]),
            ),
        ]));
        let binding = binary(&dict(&[
            ("node name", text("/Active Directory/EXAMPLE")),
            (
                "module options",
                dict(&[(
                    "ActiveDirectory",
                    dict(&[
                        ("domain", text("example.org")),
                        ("forest", text("example.org")),
                        ("trust account", text("MAC-ONE$")),
                        ("trust kerberos principal", text("MAC-ONE$@EXAMPLE.ORG")),
                        ("trust type", text("AD")),
                        ("allow multi-domain", Plist::Bool(true)),
                        ("cache last user logon", Plist::Bool(true)),
                        ("mobile account", Plist::Bool(false)),
                    ]),
                )]),
            ),
            (
                "modules",
                dict(&[(
                    "session",
                    Plist::List(vec![dict(&[("module", text("ActiveDirectory"))])]),
                )]),
            ),
        ]));
        let entries = DirectoryServices
            .parse(&[
                SourceFile::from_bytes("/Library/Preferences/OpenDirectory/Configurations/Search.plist", search),
                SourceFile::from_bytes("/Library/Preferences/OpenDirectory/Configurations/Active Directory/EXAMPLE.plist", binding),
                SourceFile::from_bytes("/Library/Preferences/OpenDirectory/Configurations/Bad.plist", b"x".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("directory_services", DirectoryServices.fields(), &entries);
        let search = &entries[0];
        assert_eq!(
            (
                &search["node_name"],
                &search["module"],
                &search["search_policy"]
            ),
            (
                &json!("/Search"),
                &json!("search"),
                &json!("dsAttrTypeStandard:CSPSearchPath")
            )
        );
        assert_eq!(
            search["search_paths"],
            json!(["/Local/Default", "/Active Directory/EXAMPLE/All Domains"])
        );
        let bound = &entries[1];
        assert_eq!(
            (
                &bound["module"],
                &bound["domain"],
                &bound["trust_account"],
                &bound["allow_multi_domain"]
            ),
            (
                &json!("ActiveDirectory"),
                &json!("example.org"),
                &json!("MAC-ONE$"),
                &json!(true)
            )
        );
        assert_eq!(
            bound["options"],
            json!({"ActiveDirectory": {"mobile account": false}})
        );
        assert!(entries[2]["error"].is_string());
    }
}
