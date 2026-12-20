//! What each sandboxed program may do, from the record the system keeps
//! of its container.
//!
//! `app_sandboxes`: one entry for each record of a container under a
//! person's `Library/Containers` and `Library/Group Containers`: the
//! property list the container manager writes beside each
//! (`.com.apple.containermanagerd.metadata.plist`), and the older
//! `Container.plist`, which a container may still have beside it; such
//! a container is given twice, once from each. The record names the program the container is
//! for, the entitlements its sandbox was built from (what it may reach:
//! the network, the camera, files the user picks, other programs'
//! preferences) and the paths let through to it. A program with broad
//! entitlements, or a container for a program no longer installed, is
//! worth a look.
//!
//! Entry fields:
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                        the property list
//!   container            the container's folder
//!   container_kind       `data` for a program's own, `group` for one
//!                        shared by a developer's programs
//!   identifier           the container's identifier: the bundle
//!                        identifier, or the group's name
//!   uuid
//!   content_class, schema_version, info_version
//!                        as the container manager numbers them
//!   uid                  whose container it is, by number
//!   bundle_path, bundle_identifier
//!                        the program the sandbox was built for
//!   sandboxed            true if the program's entitlements put it in
//!                        the sandbox
//!   network_client, network_server
//!                        true if the entitlements let it make or take
//!                        connections
//!   entitlements         every entitlement the sandbox was built from,
//!                        by name
//!   parameters           what else the sandbox was built with, besides
//!                        the program's path and identifier
//!   redirectable_paths   the paths let through to the program
//!   redirected_paths     the paths the sandbox sends elsewhere
//!   sandbox_build_uuid   which build of the sandbox the profile is from
//!   profile_size         the compiled sandbox profile's size in bytes
//!   error

use forensickle_core::Platform;
use serde_json::{json, Value};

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
    "container",
    "container_kind",
    "identifier",
    "uuid",
    "content_class",
    "schema_version",
    "info_version",
    "uid",
    "bundle_path",
    "bundle_identifier",
    "sandboxed",
    "network_client",
    "network_server",
    "entitlements",
    "parameters",
    "redirectable_paths",
    "redirected_paths",
    "sandbox_build_uuid",
    "profile_size",
    "error",
];

/// Whether an entitlement is set: a flag, or anything at all.
fn granted(entitlements: Option<&Plist>, name: &str) -> Option<bool> {
    let value = entitlements?.get(name)?;
    Some(match value {
        Plist::Bool(flag) => *flag,
        Plist::Integer(number) => *number != 0,
        _ => true,
    })
}

pub struct AppSandboxes;

impl AppSandboxes {
    fn read(source: &SourceFile, bytes: &[u8]) -> Result<Value, String> {
        let top = plist::read(bytes)?;
        let mut entry = begin(source, FIELDS);
        let path = source.original_path.as_str();
        let container = path.rsplit_once('/').map(|(folder, _)| folder);
        entry.insert("container".into(), json!(container));
        entry.insert(
            "container_kind".into(),
            json!(if path.contains("/Group Containers/") {
                "group"
            } else {
                "data"
            }),
        );
        // The newer record wraps the older one's contents in `MCMMetadataInfo`.
        let info = top.get("MCMMetadataInfo").unwrap_or(&top);
        let identifier = top
            .get("MCMMetadataIdentifier")
            .and_then(Plist::text)
            .map(str::to_string)
            .or_else(|| {
                container
                    .and_then(|folder| folder.rsplit('/').next())
                    .map(str::to_string)
            });
        entry.insert("identifier".into(), json!(identifier));
        entry.insert(
            "uuid".into(),
            json!(top.get("MCMMetadataUUID").and_then(Plist::text)),
        );
        entry.insert(
            "content_class".into(),
            json!(top.get("MCMMetadataContentClass").and_then(Plist::integer)),
        );
        entry.insert(
            "schema_version".into(),
            json!(top.get("MCMMetadataSchemaVersion").and_then(Plist::integer)),
        );
        entry.insert(
            "info_version".into(),
            json!(info.get("Version").and_then(Plist::integer)),
        );
        entry.insert(
            "uid".into(),
            json!(top
                .get("MCMMetadataUserIdentity")
                .and_then(|identity| identity.get("posixUID"))
                .and_then(Plist::integer)),
        );
        if let Some(Plist::Data(bytes)) = info.get("SandboxProfileData") {
            entry.insert("profile_size".into(), json!(bytes.len()));
        }
        // The record names its parts plainly on current versions, and
        // with longer names on older ones.
        let validation = info.get("SandboxProfileDataValidationInfo");
        let part = |plain: &str, longer: &str| {
            validation.and_then(|v| v.get(plain).or_else(|| v.get(longer)))
        };
        let entitlements = part(
            "Entitlements",
            "SandboxProfileDataValidationEntitlementsKey",
        );
        let parameters = part("Parameters", "SandboxProfileDataValidationParametersKey");
        entry.insert(
            "bundle_path".into(),
            json!(parameters
                .and_then(|p| p.get("application_bundle"))
                .and_then(Plist::text)),
        );
        entry.insert(
            "bundle_identifier".into(),
            json!(parameters
                .and_then(|p| p.get("application_bundle_id"))
                .and_then(Plist::text)),
        );
        entry.insert(
            "sandboxed".into(),
            json!(granted(entitlements, "com.apple.security.app-sandbox")),
        );
        entry.insert(
            "network_client".into(),
            json!(granted(entitlements, "com.apple.security.network.client")),
        );
        entry.insert(
            "network_server".into(),
            json!(granted(entitlements, "com.apple.security.network.server")),
        );
        entry.insert(
            "entitlements".into(),
            json!(entitlements.map(Plist::to_json)),
        );
        let other_parameters: Option<Value> = parameters.map(|p| {
            let kept: serde_json::Map<String, Value> = p
                .pairs()
                .iter()
                .filter(|(key, _)| key != "application_bundle" && key != "application_bundle_id")
                .map(|(key, value)| (key.clone(), value.to_json()))
                .collect();
            Value::Object(kept)
        });
        entry.insert(
            "parameters".into(),
            json!(other_parameters.filter(|p| p.as_object().is_some_and(|o| !o.is_empty()))),
        );
        entry.insert(
            "redirectable_paths".into(),
            json!(part(
                "RedirectablePaths",
                "SandboxProfileDataValidationRedirectablePathsKey"
            )
            .map(|paths| paths.texts())),
        );
        entry.insert(
            "redirected_paths".into(),
            json!(part(
                "RedirectedPaths",
                "SandboxProfileDataValidationRedirectedPathsKey"
            )
            .map(|paths| paths.texts())),
        );
        entry.insert(
            "sandbox_build_uuid".into(),
            json!(validation
                .and_then(|v| v.get("Sandbox_Build_UUID"))
                .and_then(Plist::text)
                .or_else(|| parameters
                    .and_then(|p| p.get("sandbox_build_id"))
                    .and_then(Plist::text))),
        );
        Ok(Value::Object(entry))
    }
}

impl Parser for AppSandboxes {
    fn artifact_id(&self) -> &'static str {
        "app_sandboxes"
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
    fn a_container_is_given_with_what_its_program_may_do() {
        let entitlements = dict(&[
            (
                "com.apple.application-identifier",
                text("org.example.notes"),
            ),
            ("com.apple.security.app-sandbox", Plist::Bool(true)),
            ("com.apple.security.network.client", Plist::Bool(true)),
            (
                "com.apple.security.files.user-selected.read-write",
                Plist::Bool(true),
            ),
        ]);
        let parameters = dict(&[
            (
                "application_bundle",
                text("/Applications/Notes Example.app"),
            ),
            ("application_bundle_id", text("org.example.notes")),
            ("_HOME", text("/Users/ada")),
        ]);
        let paths = texts(&["/Users/ada/Library/Containers/org.example.notes/Data"]);
        let validation = dict(&[
            ("Entitlements", entitlements.clone()),
            ("Parameters", parameters.clone()),
            ("RedirectablePaths", paths.clone()),
            (
                "RedirectedPaths",
                texts(&["/Users/ada/Library/Preferences"]),
            ),
            (
                "Sandbox_Build_UUID",
                text("1D99B84D-D668-497E-9873-F0EACC251DFA"),
            ),
        ]);
        let older_validation = dict(&[
            ("SandboxProfileDataValidationEntitlementsKey", entitlements),
            ("SandboxProfileDataValidationParametersKey", parameters),
            ("SandboxProfileDataValidationRedirectablePathsKey", paths),
        ]);
        let newer = binary(&dict(&[
            ("MCMMetadataIdentifier", text("org.example.notes")),
            (
                "MCMMetadataUUID",
                text("5ED37EEC-B2CF-4C22-B5E2-37D777BC755B"),
            ),
            ("MCMMetadataContentClass", Plist::Integer(2)),
            ("MCMMetadataSchemaVersion", Plist::Integer(44)),
            (
                "MCMMetadataUserIdentity",
                dict(&[("posixUID", Plist::Integer(501))]),
            ),
            (
                "MCMMetadataInfo",
                dict(&[
                    ("Version", Plist::Integer(41)),
                    ("SandboxProfileData", Plist::Data(vec![0u8; 300])),
                    ("SandboxProfileDataValidationInfo", validation.clone()),
                ]),
            ),
        ]));
        let path = "/Users/ada/Library/Containers/org.example.notes/.com.apple.containermanagerd.metadata.plist";
        let older = binary(&dict(&[
            ("Version", Plist::Integer(40)),
            ("SandboxProfileData", Plist::Data(vec![0u8; 100])),
            ("SandboxProfileDataValidationInfo", older_validation),
        ]));
        let group = "/Users/ada/Library/Group Containers/ABCDE12345.org.example/Container.plist";
        let entries = AppSandboxes
            .parse(&[
                SourceFile::from_bytes(path, newer),
                SourceFile::from_bytes(group, older),
                SourceFile::from_bytes(
                    "/Users/ada/Library/Containers/x/Container.plist",
                    b"junk".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("app_sandboxes", AppSandboxes.fields(), &entries);
        let first = &entries[0];
        assert_eq!(
            (
                &first["identifier"],
                &first["container_kind"],
                &first["uid"],
                &first["username"]
            ),
            (
                &json!("org.example.notes"),
                &json!("data"),
                &json!(501),
                &json!("ada")
            )
        );
        assert_eq!(
            first["container"],
            "/Users/ada/Library/Containers/org.example.notes"
        );
        assert_eq!(
            (&first["bundle_path"], &first["bundle_identifier"]),
            (
                &json!("/Applications/Notes Example.app"),
                &json!("org.example.notes")
            )
        );
        assert_eq!(
            (
                &first["sandboxed"],
                &first["network_client"],
                &first["network_server"]
            ),
            (&json!(true), &json!(true), &Value::Null)
        );
        assert_eq!(
            first["entitlements"]["com.apple.security.files.user-selected.read-write"],
            true
        );
        assert_eq!(first["parameters"], json!({"_HOME": "/Users/ada"}));
        assert_eq!(
            first["redirectable_paths"],
            json!(["/Users/ada/Library/Containers/org.example.notes/Data"])
        );
        assert_eq!(
            (
                &first["profile_size"],
                &first["info_version"],
                &first["schema_version"]
            ),
            (&json!(300), &json!(41), &json!(44))
        );
        assert_eq!(
            first["redirected_paths"],
            json!(["/Users/ada/Library/Preferences"])
        );
        assert_eq!(
            first["sandbox_build_uuid"],
            "1D99B84D-D668-497E-9873-F0EACC251DFA"
        );
        // The older record: the identifier is the folder's name.
        let second = &entries[1];
        assert_eq!(
            (
                &second["identifier"],
                &second["container_kind"],
                &second["uuid"],
                &second["info_version"]
            ),
            (
                &json!("ABCDE12345.org.example"),
                &json!("group"),
                &Value::Null,
                &json!(40)
            )
        );
        assert_eq!(second["bundle_identifier"], "org.example.notes");
        assert_eq!(second["redirectable_paths"].as_array().unwrap().len(), 1);
        assert!(second["redirected_paths"].is_null());
        assert!(entries[2]["error"].is_string());
    }
}
