//! Turns a package into one self-contained HTML report.
//!
//! A consultant can open the report on any machine with a browser, with no
//! tenant, no network and no Forensickle installed: the results, the page
//! and its script are all inside the one file. The package is read and
//! never changed.
//!
//! Every package also carries a report of its own, `report.html`, written
//! by the agent beside the manifest (see `packed`). That page holds the
//! manifest and the log, not the results: a browser does not let a page
//! opened from disk read any other file, so it asks the reader to pick the
//! package, and reads each artifact's entries out of it when they are
//! wanted. The package is then the only copy of the results, and a page
//! with every entry of a large machine in it, which no browser could open,
//! is never made.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use forensickle_core::{hash, time, Platform, Registry};
use serde_json::{json, Value};

const TEMPLATE: &str = include_str!("viewer.html");
const DATA_MARKER: &str = "/*__FORENSICKLE_DATA__*/null";

/// The name of the report inside every package.
pub const REPORT_NAME: &str = "report.html";

/// Builds the report for the package at `path`.
pub fn build(path: &Path, registry: &Registry) -> Result<String, String> {
    Ok(render(&build_data(path, registry)?))
}

/// The most the results, manifest and log of a package may come to, in
/// bytes as they are written in the page, for a report saved as one file.
/// A browser gives up on a page somewhere past this: one of 740 MiB was
/// seen to open with nothing in it, and one of 21 MiB to open as it
/// should. Past this size the package is shown by the agent (see `serve`),
/// which puts no entries in the page.
pub const ONE_FILE_LIMIT: u64 = 100 * 1024 * 1024;

/// How much a report saved as one file would hold of the package at
/// `path`: its results, its manifest and its log, as they are written.
pub fn one_file_size(path: &Path) -> Option<u64> {
    let file = File::open(path).ok()?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file)).ok()?;
    let mut size = 0u64;
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).ok()?;
        let name = entry.name().ok()?;
        if name == "manifest.json"
            || name == "collection.log"
            || (name.starts_with("results/") && name.ends_with(".json"))
        {
            size += entry.size();
        }
    }
    Some(size)
}

/// Whether the package is shown by the agent and not as one file: it holds
/// an artifact whose entries are in files of their own, or its results
/// together are more than one page can hold.
pub fn is_served(path: &Path) -> bool {
    has_large(path) || one_file_size(path).is_some_and(|size| size > ONE_FILE_LIMIT)
}

/// What the report's page is given apart from the results: the manifest,
/// the agent's log, and what the registry says of each artifact.
pub fn frame(path: &Path, registry: &Registry) -> Result<Value, String> {
    let (sha256, size) =
        hash::hash_file(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file))
        .map_err(|e| format!("{} is not a Forensickle package: {e}", path.display()))?;

    let manifest = read_json(&mut archive, "manifest.json")
        .map_err(|e| format!("{} is not a Forensickle package: {e}", path.display()))?;
    if !manifest.get("artifacts").is_some_and(Value::is_object) {
        return Err(format!(
            "{} is not a Forensickle package: its manifest lists no artifacts",
            path.display()
        ));
    }
    let catalog = catalog(&manifest, registry);

    // The agent's own account of the run, where the package has one.
    let log = archive
        .by_name("collection.log")
        .ok()
        .and_then(|mut entry| {
            let mut text = String::new();
            entry.read_to_string(&mut text).ok().map(|_| text)
        });

    Ok(json!({
        "generated": time::epoch_ms_now(),
        "log": log,
        "package": {
            "name": path.file_name().map(|n| n.to_string_lossy().into_owned()),
            "sha256": sha256,
            "size": size,
        },
        "manifest": manifest,
        "results": {},
        "catalog": catalog,
        "groups": forensickle_core::GROUPS,
    }))
}

/// Everything the page of a report saved as one file is given: the frame,
/// and each artifact's result with its entries. Refused for a package
/// whose results are more than one page can hold.
pub fn build_data(path: &Path, registry: &Registry) -> Result<Value, String> {
    if let Some(size) = one_file_size(path).filter(|size| *size > ONE_FILE_LIMIT) {
        return Err(format!(
            "the results in {} come to {} MiB, more than a report saved as one file can hold \
             ({} MiB). Show it with the agent instead: forensickle-agent view <package>, \
             without --output",
            path.display(),
            size / (1024 * 1024),
            ONE_FILE_LIMIT / (1024 * 1024)
        ));
    }
    let mut data = frame(path, registry)?;
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file))
        .map_err(|e| format!("{} is not a Forensickle package: {e}", path.display()))?;
    let mut results = BTreeMap::new();
    let names: Vec<String> = archive
        .file_names()
        .filter_map(|name| name.ok().map(|name| name.into_owned()))
        .collect();
    for name in names {
        let Some(artifact_id) = name
            .strip_prefix("results/")
            .and_then(|rest| rest.strip_suffix(".json"))
        else {
            continue;
        };
        let result = read_json(&mut archive, &name).map_err(|e| format!("{name}: {e}"))?;
        results.insert(artifact_id.to_string(), result);
    }
    data["results"] = json!(results);
    Ok(data)
}

/// The report a package carries inside it, made from the package's
/// manifest and log as they are written into it. It holds no results: the
/// page reads them from the package when the reader picks it (see the
/// module's notes), and it can say only what the package is called, not
/// its hash, since that is not known until the page is inside it.
pub fn packed(manifest: &Value, log: &str, package_name: &str, registry: &Registry) -> String {
    render(&json!({
        "generated": time::epoch_ms_now(),
        "packed": true,
        "log": log,
        "package": { "name": package_name },
        "manifest": manifest,
        "results": {},
        "catalog": catalog(manifest, registry),
        "groups": forensickle_core::GROUPS,
    }))
}

/// What the page needs to know about each artifact that is not in the
/// package: its name, what it is, and the order its fields are declared in.
fn catalog(manifest: &Value, registry: &Registry) -> BTreeMap<String, Value> {
    let platform = manifest["identity"]["os"]
        .as_str()
        .and_then(|os| os.parse::<Platform>().ok())
        .unwrap_or_else(Platform::current);
    let mut catalog = BTreeMap::new();
    if let Some(artifacts) = manifest.get("artifacts").and_then(Value::as_object) {
        for artifact_id in artifacts.keys() {
            let fields = declared_fields(artifact_id);
            // A file the profile asked for is defined in the manifest, not
            // the registry, and its fields are its reader's.
            let asked = manifest
                .get("asked")
                .and_then(Value::as_array)
                .and_then(|list| list.iter().find(|d| d["artifact_id"] == *artifact_id));
            let entry = match (registry.get(artifact_id), asked) {
                (Some(def), _) => {
                    // In a registry the profile extended, an asked-for
                    // definition has its reader's fields.
                    let fields = match def.platform(platform) {
                        Some(config) if def.category == "Asked for" => {
                            declared_fields(&config.module)
                        }
                        _ => fields,
                    };
                    json!({
                        "display_name": def.display_name,
                        "category": def.category,
                        "family": def.family,
                        "live": def.is_live(platform),
                        "description": def.description,
                        "fields": fields,
                    })
                }
                (None, Some(def)) => {
                    let module = def["platforms"]
                        .as_object()
                        .and_then(|p| p.values().next())
                        .and_then(|c| c["module"].as_str())
                        .unwrap_or_default();
                    json!({
                        "display_name": def["display_name"],
                        "category": def["category"],
                        "family": Value::Null,
                        "live": false,
                        "description": def["description"],
                        "fields": declared_fields(module),
                    })
                }
                (None, None) => json!({ "fields": fields }),
            };
            catalog.insert(artifact_id.clone(), entry);
        }
    }
    catalog
}

/// Whether a package holds an artifact with too many entries for a report
/// saved as one file: one whose entries are in files of their own.
pub fn has_large(path: &Path) -> bool {
    File::open(path)
        .ok()
        .and_then(|file| zip::ZipArchive::new(BufReader::new(file)).ok())
        .is_some_and(|archive| {
            archive.file_names().any(|name| {
                name.is_ok_and(|name| name.starts_with("results/") && name.ends_with(".jsonl"))
            })
        })
}

/// The page, with its data inside it.
pub fn render(data: &Value) -> String {
    debug_assert_eq!(TEMPLATE.matches(DATA_MARKER).count(), 1);
    TEMPLATE.replacen(DATA_MARKER, &script_safe_json(data), 1)
}

/// JSON that can sit inside a `<script>` element. Evidence is hostile input:
/// a command line containing `</script>` must not end the script, and the
/// two line separators JSON allows raw are escaped for older engines.
fn script_safe_json(data: &Value) -> String {
    serde_json::to_string(data)
        .unwrap_or_else(|_| "null".to_string())
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn read_json<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    name: &str,
) -> Result<Value, String> {
    let mut entry = archive
        .by_name(name)
        .map_err(|_| format!("{name} is missing"))?;
    let mut text = String::new();
    entry
        .read_to_string(&mut text)
        .map_err(|e| format!("{name} cannot be read: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{name} is not valid JSON: {e}"))
}

/// The fields an artifact reports, in the order its parser declares them,
/// whichever platform the package came from.
fn declared_fields(artifact_id: &str) -> Vec<&'static str> {
    if let Some(parser) = forensickle_parsers::all()
        .iter()
        .find(|p| p.artifact_id() == artifact_id)
    {
        return parser.fields().to_vec();
    }
    forensickle_live::all()
        .iter()
        .find(|c| c.artifact_id() == artifact_id)
        .map(|c| c.fields().to_vec())
        .unwrap_or_default()
}

/// Opens a file, or an address, with the system's default application.
pub fn open_in_browser(path: impl AsRef<std::ffi::OsStr>) -> std::io::Result<()> {
    let path = path.as_ref();
    use std::process::{Command, Stdio};
    let mut command = if cfg!(windows) {
        let cmd = forensickle_core::elevate::system_program("cmd.exe")
            .ok_or_else(|| std::io::Error::other("Windows did not say where its programs are"))?;
        let mut c = Command::new(cmd);
        // The empty string is the window title `start` expects first.
        c.args(["/C", "start", ""]).arg(path);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = Command::new("open");
        c.arg(path);
        c
    } else {
        let mut c = Command::new("xdg-open");
        c.arg(path);
        #[cfg(target_os = "linux")]
        as_the_asker(&mut c);
        c
    };
    forensickle_core::elevate::without_a_window(&mut command)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
}

/// Has a command run as the person who asked for root rights, in their
/// desktop session, where this program is root because they asked.
///
/// A browser does not start as root, and the desktop would not show it
/// what root asks to have opened: the report would never appear. The
/// person's own browser, started as them, is the one they expect. What
/// they are found by is what `pkexec` and `sudo` leave: their number.
#[cfg(target_os = "linux")]
fn as_the_asker(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;

    if forensickle_core::privilege::is_elevated() != Some(true) {
        return;
    }
    let Some(uid) = ["PKEXEC_UID", "SUDO_UID"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
    else {
        return;
    };
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let Some((uid, gid, home)) = account_of(&uid, &passwd).filter(|(uid, _, _)| *uid != 0) else {
        return;
    };
    let session = format!("/run/user/{uid}");
    command
        .uid(uid)
        .gid(gid)
        .env("HOME", &home)
        .env("XDG_RUNTIME_DIR", &session)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={session}/bus"),
        )
        .env_remove("PKEXEC_UID")
        .env_remove("SUDO_UID");
    // `sudo` drops the list of folders installed applications are named
    // in, and without it a browser that came as a snap or a Flatpak is
    // not found, so nothing opens.
    if std::env::var_os("XDG_DATA_DIRS").is_none_or(|folders| folders.is_empty()) {
        command.env("XDG_DATA_DIRS", application_folders(&home));
    }
}

/// Where a desktop looks for installed applications when it has not been
/// told: the system's folders, then the ones snaps and Flatpaks are named
/// in.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn application_folders(home: &str) -> String {
    format!(
        "/usr/local/share:/usr/share:/var/lib/snapd/desktop:\
         /var/lib/flatpak/exports/share:{home}/.local/share/flatpak/exports/share"
    )
}

/// The number, group and home `/etc/passwd` gives the account with this
/// number.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn account_of(uid: &str, passwd: &str) -> Option<(u32, u32, String)> {
    passwd.lines().find_map(|line| {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 6 || parts[2] != uid {
            return None;
        }
        Some((
            parts[2].parse().ok()?,
            parts[3].parse().ok()?,
            parts[5].to_string(),
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_a_number_belongs_to() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nada:x:1000:1001:Ada:/home/ada:/bin/bash\n";
        assert_eq!(
            account_of("1000", passwd),
            Some((1000, 1001, "/home/ada".to_string()))
        );
        assert_eq!(account_of("1002", passwd), None);
    }

    #[test]
    fn evidence_cannot_end_the_script_element() {
        let data = json!({
            "a": "</script><script>alert(1)</script>",
            "b": "<!-- comment",
            "c": "line\u{2028}separator",
        });
        let text = script_safe_json(&data);
        assert!(!text.contains("</"));
        assert!(!text.contains("<!--"));
        assert!(!text.contains('\u{2028}'));
        // Still the same data once a script engine reads it.
        let back: Value = serde_json::from_str(&text.replace("<\\!--", "<!--")).unwrap();
        assert_eq!(back, data);
    }

    #[test]
    fn the_template_has_exactly_one_place_for_the_data() {
        assert_eq!(TEMPLATE.matches(DATA_MARKER).count(), 1);
        let page = render(&json!({"manifest": {"artifacts": {}}}));
        assert!(page.contains(r#"const DATA = {"manifest":{"artifacts":{}}};"#));
        assert!(!page.contains(DATA_MARKER));
    }

    #[test]
    fn the_page_loads_nothing_from_anywhere_else() {
        for needle in ["http://", "https://", "src=", "@import", "url("] {
            assert!(!TEMPLATE.contains(needle), "the template contains {needle}");
        }
    }

    #[test]
    fn the_report_in_a_package_holds_the_manifest_and_no_results() {
        let registry = Registry::embedded().unwrap();
        let manifest = json!({
            "collection_id": "0000-test",
            "identity": {"os": "windows", "hostname": "LAB-01"},
            "artifacts": {"prefetch": {"status": "parsed", "entries": 3}},
        });
        let page = packed(&manifest, "a line\n", "forensickle_LAB-01.zip", &registry);
        let start = page.find("const DATA = ").unwrap() + "const DATA = ".len();
        // The page's lines end as the checkout gave them, which on Windows
        // can be with a carriage return.
        let rest = &page[start..];
        let end = start + rest.find(";\r\n").or(rest.find(";\n")).unwrap();
        let data: Value = serde_json::from_str(&page[start..end]).unwrap();
        assert_eq!(data["packed"], true);
        assert_eq!(data["manifest"], manifest);
        assert_eq!(data["log"], "a line\n");
        assert_eq!(data["package"], json!({"name": "forensickle_LAB-01.zip"}));
        assert_eq!(data["results"], json!({}));
        assert_eq!(data["catalog"]["prefetch"]["display_name"], "Prefetch");
        assert!(
            data["catalog"]["prefetch"]["fields"]
                .as_array()
                .unwrap()
                .len()
                > 3
        );
    }

    #[test]
    fn something_that_is_not_a_package_is_refused() {
        let registry = Registry::embedded().unwrap();
        let path =
            std::env::temp_dir().join(format!("forensickle-view-{}.zip", std::process::id()));
        std::fs::write(&path, b"not a zip").unwrap();
        let error = build(&path, &registry).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert!(error.contains("not a Forensickle package"), "{error}");
        assert!(build(Path::new("/definitely/not/here.zip"), &registry).is_err());
    }
}
