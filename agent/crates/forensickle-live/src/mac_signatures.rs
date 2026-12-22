//! Who signed the programs on a Mac, and whether each signature still
//! holds, asked of the system's own `codesign`.
//!
//! `code_signatures`: one entry for each application in the folders
//! applications are kept in, each user's own included, and for each
//! privileged helper tool. A program's signature says who made it (the
//! signing team and the certificate chain), what it is (its identifier
//! and the hashes of its code) and, checked against the program as it is
//! on disk now, whether it has been changed since it was signed. A
//! program with no signature, or one whose signature no longer holds, is
//! one Gatekeeper would refuse or that was altered after it was made.
//!
//! Entry fields:
//!   path, name           the bundle or program, and its file name
//!   kind                 `application` or `privileged_helper`
//!   username             whose folder the application is in, for a
//!                        person's own `Applications`
//!   signed               true if the program carries a signature
//!   identifier           the signature's identifier, usually the bundle
//!                        identifier
//!   team_id              the signing team, as Apple assigned it
//!   signer               who signed it: the first certificate's name,
//!                        `Software Signing` for Apple's own
//!   authorities          the certificate chain, signer first
//!   format               what was signed, as `codesign` describes it
//!   architectures        the architectures of the signed code
//!   flags, flags_hex     the code directory's flags, as words and as
//!                        the number: `runtime` for the hardened
//!                        runtime, `library-validation`, `adhoc`
//!   cdhash, hash_type    the hash that stands for the code, and its kind
//!   signed_text          when it was signed, as `codesign` writes it
//!                        (from a timestamp authority, where there was
//!                        one)
//!   runtime_version      the macOS version the hardened runtime is for
//!   sealed_files         how many files the signature seals
//!   info_plist_entries   how many entries the sealed Info.plist has
//!   validity             `valid`, `invalid`, `unsigned`, or `unchecked`
//!                        where the check did not finish in time
//!   validity_detail      what `codesign` said of an invalid signature
//!   requirement_met      true if the program meets its own designated
//!                        requirement: that it is what its signer says
//!   error

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::path::{Path, PathBuf};

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::{LiveCollector, LiveError};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "kind",
    "username",
    "signed",
    "identifier",
    "team_id",
    "signer",
    "authorities",
    "format",
    "architectures",
    "flags",
    "flags_hex",
    "cdhash",
    "hash_type",
    "signed_text",
    "runtime_version",
    "sealed_files",
    "info_plist_entries",
    "validity",
    "validity_detail",
    "requirement_met",
    "error",
];

/// Where applications are kept: the machine's, the system's and each
/// person's own folder, one level of subfolders in (`Utilities`).
const APPLICATION_FOLDERS: &[&str] = &["/Applications", "/System/Applications"];
const HELPER_FOLDER: &str = "/Library/PrivilegedHelperTools";

/// How long one check of a program's signature may take. A large program
/// has every file it ships hashed; one that takes longer than this is
/// given as unchecked.
const CHECK_SECONDS: u64 = 60;

fn blank(path: &Path, kind: &str) -> Map<String, Value> {
    let mut entry: Map<String, Value> = FIELDS
        .iter()
        .map(|field| (field.to_string(), Value::Null))
        .collect();
    entry.insert("path".into(), json!(path.display().to_string()));
    entry.insert(
        "name".into(),
        json!(path.file_name().map(|n| n.to_string_lossy().into_owned())),
    );
    entry.insert("kind".into(), json!(kind));
    let text = path.display().to_string();
    if let Some(rest) = text.strip_prefix("/Users/") {
        entry.insert("username".into(), json!(rest.split('/').next()));
    }
    entry
}

/// What `codesign -dvvv` wrote of a program, put into an entry.
fn describe(entry: &mut Map<String, Value>, details: &str) {
    let mut authorities: Vec<String> = Vec::new();
    let mut signed = false;
    for line in details.lines() {
        let line = line.trim();
        if line.contains("code object is not signed at all") {
            entry.insert("signed".into(), json!(false));
            entry.insert("validity".into(), json!("unsigned"));
            return;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Identifier" => {
                signed = true;
                entry.insert("identifier".into(), json!(value));
            }
            "TeamIdentifier" => {
                entry.insert(
                    "team_id".into(),
                    json!((value != "not set").then_some(value)),
                );
            }
            "Authority" => authorities.push(value.to_string()),
            "Format" => {
                entry.insert("format".into(), json!(value));
                if let Some(inside) = value
                    .rsplit_once('(')
                    .map(|(_, rest)| rest.trim_end_matches(')'))
                {
                    let architectures: Vec<&str> = inside.split_whitespace().collect();
                    if !architectures.is_empty() && value.contains("Mach-O") {
                        entry.insert("architectures".into(), json!(architectures));
                    }
                }
            }
            "CodeDirectory v" => {
                // `20400 size=745 flags=0x2000(library-validation) hashes=13+7 location=embedded`
                if let Some(flags) = value.split("flags=").nth(1) {
                    let flags = flags.split_whitespace().next().unwrap_or_default();
                    let (hex, words) = flags.split_once('(').unwrap_or((flags, ""));
                    entry.insert("flags_hex".into(), json!(hex));
                    let words: Vec<&str> = words
                        .trim_end_matches(')')
                        .split(',')
                        .map(str::trim)
                        .filter(|w| !w.is_empty())
                        .collect();
                    entry.insert("flags".into(), json!(words));
                }
            }
            "Hash type" => {
                entry.insert("hash_type".into(), json!(value.split_whitespace().next()));
            }
            "CDHash" => {
                entry.insert("cdhash".into(), json!(value));
            }
            "Timestamp" | "Signed Time" => {
                entry.insert("signed_text".into(), json!(value));
            }
            "Runtime Version" => {
                entry.insert("runtime_version".into(), json!(value));
            }
            "Sealed Resources version" => {
                let files = value
                    .split("files=")
                    .nth(1)
                    .and_then(|n| n.split_whitespace().next())
                    .and_then(|n| n.parse::<u64>().ok());
                entry.insert("sealed_files".into(), json!(files));
            }
            "Info.plist entries" => {
                entry.insert(
                    "info_plist_entries".into(),
                    json!(value.parse::<u64>().ok()),
                );
            }
            _ => {}
        }
    }
    entry.insert("signed".into(), json!(signed));
    if !authorities.is_empty() {
        entry.insert("signer".into(), json!(authorities[0]));
        entry.insert("authorities".into(), json!(authorities));
    }
}

/// What `codesign --verify` said, put into an entry: valid, or why not.
fn judge(entry: &mut Map<String, Value>, said: &str, succeeded: bool) {
    let lines: Vec<&str> = said
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("--"))
        .collect();
    let requirement = lines
        .iter()
        .any(|line| line.ends_with("satisfies its Designated Requirement"));
    let valid = succeeded && lines.iter().any(|line| line.ends_with("valid on disk"));
    if valid {
        entry.insert("validity".into(), json!("valid"));
    } else if said.contains("code object is not signed at all") {
        entry.insert("validity".into(), json!("unsigned"));
        entry.insert("signed".into(), json!(false));
    } else {
        entry.insert("validity".into(), json!("invalid"));
        // The first line that says what is wrong, without the path.
        let detail = lines
            .iter()
            .find(|line| {
                !line.ends_with("valid on disk") && !line.contains("Designated Requirement")
            })
            .map(|line| line.split_once(": ").map(|(_, rest)| rest).unwrap_or(line));
        entry.insert("validity_detail".into(), json!(detail));
    }
    if entry["signed"] != false {
        entry.insert("requirement_met".into(), json!(requirement));
    }
}

/// The applications in `folder` and one level of its subfolders.
fn applications_in(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(items) = std::fs::read_dir(folder) else {
        return found;
    };
    for item in items.flatten() {
        let path = item.path();
        let Ok(about) = item.metadata() else {
            continue;
        };
        let application = path.extension().is_some_and(|e| e == "app");
        // An application may be a link to where the system keeps it, as
        // Safari is on a current macOS; any other link is not followed.
        let folder = if application {
            path.is_dir()
        } else {
            about.is_dir()
        };
        if !folder {
            continue;
        }
        if application {
            found.push(path);
        } else if let Ok(inner) = std::fs::read_dir(&path) {
            for sub in inner.flatten() {
                let sub = sub.path();
                if sub.is_dir() && sub.extension().is_some_and(|e| e == "app") {
                    found.push(sub);
                }
            }
        }
    }
    found.sort();
    found
}

/// Every program to ask about, with its kind.
fn programs() -> Vec<(PathBuf, &'static str)> {
    let mut out: Vec<(PathBuf, &'static str)> = Vec::new();
    let mut folders: Vec<PathBuf> = APPLICATION_FOLDERS.iter().map(PathBuf::from).collect();
    if let Ok(homes) = std::fs::read_dir("/Users") {
        for home in homes.flatten() {
            let applications = home.path().join("Applications");
            if applications.is_dir() {
                folders.push(applications);
            }
        }
    }
    for folder in folders {
        for application in applications_in(&folder) {
            out.push((application, "application"));
        }
    }
    if let Ok(helpers) = std::fs::read_dir(HELPER_FOLDER) {
        let mut found: Vec<PathBuf> = helpers
            .flatten()
            .map(|h| h.path())
            .filter(|p| p.is_file())
            .collect();
        found.sort();
        out.extend(found.into_iter().map(|p| (p, "privileged_helper")));
    }
    out
}

pub struct CodeSignatures;

impl LiveCollector for CodeSignatures {
    fn artifact_id(&self) -> &'static str {
        "code_signatures"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn collect(&self) -> Result<Vec<Value>, LiveError> {
        native::signatures()
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// Runs `codesign` with `args`, giving back what it wrote to its
    /// error stream (where it writes everything) and whether it
    /// succeeded; `None` if it took longer than allowed.
    fn codesign(args: &[&str], path: &Path) -> Result<Option<(String, bool)>, LiveError> {
        let mut child = Command::new("/usr/bin/codesign")
            .args(args)
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|source| LiveError::Command {
                command: format!("codesign {} {}", args.join(" "), path.display()),
                source,
            })?;
        let mut stderr = child.stderr.take();
        // Read what is written as it comes, so that a program that
        // writes much does not stall; then wait, but not for ever.
        let reader = std::thread::spawn(move || {
            let mut said = String::new();
            if let Some(stderr) = stderr.as_mut() {
                let _ = std::io::Read::read_to_string(stderr, &mut said);
            }
            said
        });
        let began = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if began.elapsed() > Duration::from_secs(CHECK_SECONDS) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => break None,
            }
        };
        let said = reader.join().unwrap_or_default();
        Ok(status.map(|status| (said, status.success())))
    }

    fn one(path: &Path, kind: &str) -> Value {
        let mut entry = blank(path, kind);
        match codesign(&["-dvvv"], path) {
            Ok(Some((details, _))) => describe(&mut entry, &details),
            Ok(None) => {
                entry.insert("validity".into(), json!("unchecked"));
                entry.insert(
                    "error".into(),
                    json!(format!(
                        "codesign did not describe it within {CHECK_SECONDS} seconds"
                    )),
                );
                return Value::Object(entry);
            }
            Err(why) => {
                entry.insert("error".into(), json!(why.to_string()));
                return Value::Object(entry);
            }
        }
        if entry["validity"] == "unsigned" {
            return Value::Object(entry);
        }
        match codesign(&["--verify", "--verbose=2", "--no-strict"], path) {
            Ok(Some((said, succeeded))) => judge(&mut entry, &said, succeeded),
            Ok(None) => {
                entry.insert("validity".into(), json!("unchecked"));
                entry.insert(
                    "validity_detail".into(),
                    json!(format!(
                        "the check did not finish within {CHECK_SECONDS} seconds"
                    )),
                );
            }
            Err(why) => {
                entry.insert("error".into(), json!(why.to_string()));
            }
        }
        Value::Object(entry)
    }

    pub fn signatures() -> Result<Vec<Value>, LiveError> {
        let programs = programs();
        let waiting: Mutex<Vec<(usize, PathBuf, &'static str)>> = Mutex::new(
            programs
                .into_iter()
                .enumerate()
                .map(|(i, (p, k))| (i, p, k))
                .rev()
                .collect(),
        );
        let done: Mutex<Vec<(usize, Value)>> = Mutex::new(Vec::new());
        let workers = std::thread::available_parallelism().map_or(4, |n| n.get().min(6));
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let next = waiting.lock().unwrap().pop();
                    let Some((index, path, kind)) = next else {
                        break;
                    };
                    let entry = one(&path, kind);
                    done.lock().unwrap().push((index, entry));
                });
            }
        });
        let mut done = done.into_inner().unwrap();
        done.sort_by_key(|(index, _)| *index);
        Ok(done.into_iter().map(|(_, entry)| entry).collect())
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;

    pub fn signatures() -> Result<Vec<Value>, LiveError> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DETAILS: &str = "Executable=/Applications/Helper.app/Contents/MacOS/Helper\nIdentifier=org.example.helper\nFormat=app bundle with Mach-O universal (x86_64 arm64)\nCodeDirectory v=20500 size=104200 flags=0x10000(runtime) hashes=3245+7 location=embedded\nHash type=sha256 size=32\nCandidateCDHash sha256=5813437dea22b0ad1e7d63c73027f0ecd16d1c1a\nHash choices=sha256\nCDHash=5813437dea22b0ad1e7d63c73027f0ecd16d1c1a\nSignature size=9000\nAuthority=Developer ID Application: Example Ltd (ABCDE12345)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\nTimestamp=Nov 6, 2026 at 12:00:15 PM\nInfo.plist entries=30\nTeamIdentifier=ABCDE12345\nRuntime Version=27.0.0\nSealed Resources version=2 rules=13 files=167\nInternal requirements count=1 size=180\n";

    // Made with symbolic links as a Mac makes them, which Windows does not
    // let a test make without rights of its own.
    #[cfg(unix)]
    #[test]
    fn an_application_that_is_a_link_is_found_and_another_link_is_not_followed() {
        let base = std::env::temp_dir().join(format!("forensickle-apps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let apps = base.join("Applications");
        let kept = base.join("Elsewhere/Linked.app");
        std::fs::create_dir_all(apps.join("Plain.app")).unwrap();
        std::fs::create_dir_all(apps.join("Utilities/Inner.app")).unwrap();
        std::fs::create_dir_all(&kept).unwrap();
        std::os::unix::fs::symlink(&kept, apps.join("Linked.app")).unwrap();
        // A link to a folder of applications is not gone into.
        std::os::unix::fs::symlink(base.join("Elsewhere"), apps.join("Shortcut")).unwrap();
        let found: Vec<String> = applications_in(&apps)
            .iter()
            .map(|path| path.strip_prefix(&apps).unwrap().display().to_string())
            .collect();
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(found, ["Linked.app", "Plain.app", "Utilities/Inner.app"]);
    }

    #[test]
    fn a_signature_is_described_and_judged() {
        let path = Path::new("/Users/ada/Applications/Helper.app");
        let mut entry = blank(path, "application");
        describe(&mut entry, DETAILS);
        judge(
            &mut entry,
            "--prepared:/Applications/Helper.app/Contents/XPCServices/x.xpc\n--validated:/Applications/Helper.app/Contents/XPCServices/x.xpc\n/Applications/Helper.app: valid on disk\n/Applications/Helper.app: satisfies its Designated Requirement\n",
            true,
        );
        let entries = vec![Value::Object(entry.clone())];
        forensickle_parsers::assert_declared_fields(
            "code_signatures",
            CodeSignatures.fields(),
            &entries,
        );
        assert_eq!(
            (
                &entry["name"],
                &entry["kind"],
                &entry["username"],
                &entry["signed"]
            ),
            (
                &json!("Helper.app"),
                &json!("application"),
                &json!("ada"),
                &json!(true)
            )
        );
        assert_eq!(
            (&entry["identifier"], &entry["team_id"], &entry["signer"]),
            (
                &json!("org.example.helper"),
                &json!("ABCDE12345"),
                &json!("Developer ID Application: Example Ltd (ABCDE12345)")
            )
        );
        assert_eq!(entry["authorities"].as_array().unwrap().len(), 3);
        assert_eq!(entry["architectures"], json!(["x86_64", "arm64"]));
        assert_eq!(
            (&entry["flags"], &entry["flags_hex"]),
            (&json!(["runtime"]), &json!("0x10000"))
        );
        assert_eq!(
            (
                &entry["cdhash"],
                &entry["hash_type"],
                &entry["runtime_version"]
            ),
            (
                &json!("5813437dea22b0ad1e7d63c73027f0ecd16d1c1a"),
                &json!("sha256"),
                &json!("27.0.0")
            )
        );
        assert_eq!(entry["signed_text"], "Nov 6, 2026 at 12:00:15 PM");
        assert_eq!(
            (&entry["sealed_files"], &entry["info_plist_entries"]),
            (&json!(167), &json!(30))
        );
        assert_eq!(
            (
                &entry["validity"],
                &entry["requirement_met"],
                &entry["validity_detail"]
            ),
            (&json!("valid"), &json!(true), &Value::Null)
        );
    }

    #[test]
    fn an_altered_and_an_unsigned_program_are_said() {
        let mut altered = blank(Path::new("/Applications/Changed.app"), "application");
        describe(&mut altered, DETAILS);
        judge(
            &mut altered,
            "/Applications/Changed.app: a sealed resource is missing or invalid\nfile modified: /Applications/Changed.app/Contents/Resources/x.txt\n",
            false,
        );
        assert_eq!(
            (
                &altered["validity"],
                &altered["validity_detail"],
                &altered["requirement_met"]
            ),
            (
                &json!("invalid"),
                &json!("a sealed resource is missing or invalid"),
                &json!(false)
            )
        );
        let mut plain = blank(
            Path::new("/Library/PrivilegedHelperTools/org.example.helper"),
            "privileged_helper",
        );
        describe(
            &mut plain,
            "/Library/PrivilegedHelperTools/org.example.helper: code object is not signed at all\n",
        );
        assert_eq!(
            (
                &plain["signed"],
                &plain["validity"],
                &plain["username"],
                &plain["kind"]
            ),
            (
                &json!(false),
                &json!("unsigned"),
                &Value::Null,
                &json!("privileged_helper")
            )
        );
        // Apple's own: no team, and the format without architectures.
        let mut apple = blank(Path::new("/Applications/Safari.app"), "application");
        describe(
            &mut apple,
            "Identifier=com.apple.Safari\nFormat=app bundle with Mach-O universal (x86_64 arm64e)\nCodeDirectory v=20400 size=745 flags=0x2000(library-validation) hashes=13+7 location=embedded\nAuthority=Software Signing\nAuthority=Apple Code Signing Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=not set\n",
        );
        assert_eq!(
            (&apple["team_id"], &apple["signer"], &apple["flags"]),
            (
                &Value::Null,
                &json!("Software Signing"),
                &json!(["library-validation"])
            )
        );
        assert!(apple["signed_text"].is_null());
    }
}
