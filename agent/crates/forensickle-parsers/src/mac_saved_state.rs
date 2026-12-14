//! Saved application state: the windows each application had open.
//!
//! So that an application can come back as it was left, macOS keeps for
//! each one a folder, `<bundle>.savedState`, with `windows.plist`
//! listing its windows and other files holding what was in them. The
//! list is plain; the rest is encrypted with keys the list holds, and is
//! not read. A window's title is commonly the document, folder, page or
//! conversation that was open in it, and the list outlasts the
//! application's being quit.
//!
//! `saved_application_state`: one entry for each window.
//!   bundle_id           the application, from the folder's name
//!   window_id
//!   title               what the window was showing
//!   frame               where it was on the screen, as kept
//!   minimized           whether it was in the Dock
//!   values              what else the list says of the window, but not
//!                       the key to its saved contents
//!   error               a list that could not be read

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
    "bundle_id",
    "window_id",
    "title",
    "frame",
    "minimized",
    "values",
    "error",
];

pub struct SavedApplicationState;

impl Parser for SavedApplicationState {
    fn artifact_id(&self) -> &'static str {
        "saved_application_state"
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
            let list = match plist::read(&bytes_of(source)?) {
                Ok(list) => list,
                Err(why) => {
                    entries.push(failed(source, FIELDS, why));
                    continue;
                }
            };
            // `.../org.example.editor.savedState/windows.plist`
            let bundle = source
                .original_path
                .rsplit('/')
                .nth(1)
                .and_then(|folder| folder.strip_suffix(".savedState"));
            for window in list.list() {
                let mut entry = begin(source, FIELDS);
                entry.insert("bundle_id".into(), json!(bundle));
                entry.insert(
                    "window_id".into(),
                    json!(window.get("NSWindowID").and_then(Plist::integer)),
                );
                entry.insert(
                    "title".into(),
                    json!(window.get("NSTitle").and_then(Plist::text)),
                );
                entry.insert(
                    "frame".into(),
                    json!(window.get("NSWindowFrame").and_then(Plist::text)),
                );
                entry.insert(
                    "minimized".into(),
                    json!(window
                        .get("NSWindowIsMiniaturized")
                        .and_then(Plist::boolean)),
                );
                let known = [
                    "NSWindowID",
                    "NSTitle",
                    "NSWindowFrame",
                    "NSWindowIsMiniaturized",
                    "NSDataKey",
                ];
                let rest: Map<String, Value> = window
                    .pairs()
                    .iter()
                    .filter(|(name, _)| !known.contains(&name.as_str()))
                    .map(|(name, value)| (name.clone(), value.to_json()))
                    .collect();
                if !rest.is_empty() {
                    entry.insert("values".into(), Value::Object(rest));
                }
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text};

    #[test]
    fn each_window_an_application_had_open_is_an_entry() {
        let list = binary(&Plist::List(vec![
            dict(&[
                ("NSWindowID", Plist::Integer(41)),
                ("NSTitle", text("Q3 plan.txt")),
                ("NSWindowFrame", text("120 80 900 600 0 0 1920 1055 ")),
                ("NSWindowIsMiniaturized", Plist::Bool(true)),
                ("NSDataKey", Plist::Data(vec![7; 16])),
                ("NSWindowWorkspaceID", text("AB-12")),
            ]),
            dict(&[("NSWindowID", Plist::Integer(4_294_967_295))]),
        ]));
        let place = "/Users/ada/Library/Saved Application State/org.example.editor.savedState/windows.plist";
        let entries = SavedApplicationState
            .parse(&[
                SourceFile::from_bytes(place, list),
                SourceFile::from_bytes("/x/windows.plist", b"no".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields(
            "saved_application_state",
            SavedApplicationState.fields(),
            &entries,
        );
        assert_eq!(entries.len(), 3);
        let first = &entries[0];
        assert_eq!(
            (&first["bundle_id"], &first["username"]),
            (&json!("org.example.editor"), &json!("ada"))
        );
        assert_eq!(
            (&first["window_id"], &first["title"], &first["minimized"]),
            (&json!(41), &json!("Q3 plan.txt"), &json!(true))
        );
        assert_eq!(first["values"], json!({"NSWindowWorkspaceID": "AB-12"}));
        assert_eq!(
            (&entries[1]["title"], &entries[1]["values"]),
            (&Value::Null, &Value::Null)
        );
        assert!(entries[2]["error"].is_string());
    }
}
