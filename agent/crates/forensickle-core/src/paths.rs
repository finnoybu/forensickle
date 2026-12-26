//! Turns a registry `source_paths` pattern into real paths on this endpoint.
//!
//! Patterns use `%VAR%` on Windows, a leading `~` on macOS and Linux, and
//! `*` / `?` wildcards within a path segment. Per-user locations expand to
//! every user profile on the machine, not just the account running the
//! agent: an investigation needs all of them. On Windows that is every
//! folder in `Users` on the system drive, and every profile the machine's
//! list of profiles has somewhere else: one kept on another drive, one
//! under a profiles folder that was moved, and the profiles of the
//! system's own accounts.
//!
//! Some programs keep their data in a folder of the user's profile unless
//! an environment variable names another (`CLAUDE_CONFIG_DIR`,
//! `CODEX_HOME`). A pattern that begins with such a variable expands to
//! the usual folder in every profile and to every folder the variable is
//! known to name: see [`RELOCATABLE`].

use std::path::{Path, PathBuf};

use crate::registry::Platform;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Expansion {
    pub paths: Vec<PathBuf>,
    /// Patterns that could not be expanded, with the reason.
    pub unresolved: Vec<String>,
}

/// The variables that move a program's data out of the user's profile,
/// each with the folder of the profile the data is in when the variable
/// is not set.
pub const RELOCATABLE: [(&str, &str); 2] =
    [("CLAUDE_CONFIG_DIR", ".claude"), ("CODEX_HOME", ".codex")];

/// The folder profiles are in unless they were put elsewhere.
pub fn users_folder(env: &dyn Fn(&str) -> Option<String>) -> String {
    let drive = env("SYSTEMDRIVE").unwrap_or_else(|| "C:".to_string());
    format!("{drive}\\Users")
}

/// The profile folders of this machine that are not where profiles are
/// by default, read once: on Windows from its list of profiles, outside
/// [`users_folder`]; on Linux the home folders `/etc/passwd` gives that
/// are not `/root` or a folder of `/home`, such as a service account's
/// `/var/www` or `/var/lib/postgresql`, where a key that lets someone in
/// can be kept as well as in a person's.
fn profiles_elsewhere() -> &'static [String] {
    static ELSEWHERE: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    ELSEWHERE.get_or_init(|| match Platform::current() {
        Platform::Windows => {
            let env = |name: &str| std::env::var(name).ok();
            crate::profiles::Profiles::load()
                .outside(&users_folder(&env))
                .into_iter()
                .map(|(folder, _)| folder)
                .collect()
        }
        Platform::Linux => std::fs::read("/etc/passwd")
            .map(|bytes| {
                linux_homes_elsewhere(&String::from_utf8_lossy(&bytes))
                    .into_iter()
                    .filter(|home| Path::new(if home.is_empty() { "/" } else { home }).is_dir())
                    .collect()
            })
            .unwrap_or_default(),
        Platform::Macos => Vec::new(),
    })
}

/// The home folders of a Linux `/etc/passwd` that `~` does not reach as
/// `/root` or `/home/*`, each once, without a trailing `/` (so `/` is
/// empty).
fn linux_homes_elsewhere(passwd: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in passwd.lines() {
        let Some(home) = line.split(':').nth(5) else {
            continue;
        };
        if !home.starts_with('/') {
            continue;
        }
        let home = home.trim_end_matches('/').to_string();
        let in_home = home
            .strip_prefix("/home/")
            .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'));
        if home == "/root" || home == "/home" || in_home || out.contains(&home) {
            continue;
        }
        out.push(home);
    }
    out
}

/// What a collection's log is to say of the profiles that are not in
/// [`users_folder`]: that each is searched too, or that it cannot be.
pub fn profile_notes(
    profiles: &crate::profiles::Profiles,
    env: &dyn Fn(&str) -> Option<String>,
) -> Vec<String> {
    let users = users_folder(env);
    if let Some(error) = &profiles.error {
        return vec![format!(
            "the machine's list of profiles could not be read ({error}): per-user artifacts \
             are looked for under {users} only, and a profile kept anywhere else is not collected"
        )];
    }
    profiles
        .outside(&users)
        .into_iter()
        .map(|(folder, sid)| match std::fs::read_dir(&folder) {
            Ok(_) => format!(
                "profile {sid} is at {folder}, outside {users}: per-user artifacts are looked for there too"
            ),
            Err(error) => format!(
                "profile {sid} is at {folder}, outside {users}, and cannot be searched ({error}): \
                 its per-user artifacts are not collected"
            ),
        })
        .collect()
}

/// Expands every pattern for the platform this binary runs on.
pub fn expand_all(patterns: &[String]) -> Expansion {
    expand_all_but(patterns, &[])
}

/// As [`expand_all`], with `**` and `*` not going into the folders `skip` names
/// (one a pattern names outright is still looked in):
/// each a folder's name, or a pattern with a `/` in it for where one is.
pub fn expand_all_but(patterns: &[String], skip: &[String]) -> Expansion {
    let platform = Platform::current();
    let windows = platform == Platform::Windows;
    let mut out = Expansion::default();
    let candidates_of = |pattern: &str| {
        candidate_patterns_profiles(
            pattern,
            platform,
            &|name: &str| std::env::var(name).ok(),
            &crate::user_env::values_of,
            profiles_elsewhere(),
        )
    };
    let mut skipped = Vec::new();
    for folder in skip {
        if !folder.contains(['/', '\\']) {
            skipped.push(folder.clone());
            continue;
        }
        match candidates_of(folder) {
            Ok(candidates) => skipped.extend(candidates),
            Err(reason) => out.unresolved.push(format!("{folder}: {reason}")),
        }
    }
    // The entry each path found is, by its folder's real path and its own
    // name. On macOS and Linux two patterns can reach one entry through
    // different folders (`/var/run` is a link to `/run` on Linux): it is
    // found once, by the first. Two links to one file are two entries,
    // and both are found.
    let mut targets: Vec<PathBuf> = Vec::new();
    for pattern in patterns {
        match candidates_of(pattern) {
            Ok(candidates) => {
                for candidate in candidates {
                    let found = glob_but(&candidate, &skipped, windows);
                    for path in found.paths {
                        if out.paths.contains(&path) {
                            continue;
                        }
                        if !windows {
                            let entry =
                                path.parent()
                                    .zip(path.file_name())
                                    .and_then(|(folder, name)| {
                                        std::fs::canonicalize(folder).ok().map(|f| f.join(name))
                                    });
                            if let Some(target) = entry {
                                if targets.contains(&target) {
                                    continue;
                                }
                                targets.push(target);
                            }
                        }
                        out.paths.push(path);
                    }
                    // Several patterns often pass through one folder (a
                    // database, its journal and its log): a folder that
                    // cannot be listed is said once.
                    for note in found.unresolved {
                        if !out.unresolved.contains(&note) {
                            out.unresolved.push(note);
                        }
                    }
                }
            }
            Err(reason) => out.unresolved.push(format!("{pattern}: {reason}")),
        }
    }
    out
}

/// Replaces variables and per-user tokens, leaving wildcards for `glob`.
/// Pure: the environment is passed in, so every platform is testable anywhere.
/// A variable of [`RELOCATABLE`] is looked for in that environment alone.
pub fn candidate_patterns(
    pattern: &str,
    platform: Platform,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<String>, String> {
    candidate_patterns_moved(pattern, platform, env, &|name| {
        env(name).into_iter().collect()
    })
}

/// As [`candidate_patterns`], with `moved` giving every folder a variable
/// of [`RELOCATABLE`] is known to name on this machine: for any account,
/// not only the one the agent runs as.
pub fn candidate_patterns_moved(
    pattern: &str,
    platform: Platform,
    env: &dyn Fn(&str) -> Option<String>,
    moved: &dyn Fn(&str) -> Vec<String>,
) -> Result<Vec<String>, String> {
    candidate_patterns_profiles(pattern, platform, env, moved, &[])
}

/// As [`candidate_patterns_moved`], with `elsewhere` giving the profile
/// folders that are not in the folder profiles are in by default. On
/// Windows a per-user pattern expands to every folder there and to each
/// of these.
pub fn candidate_patterns_profiles(
    pattern: &str,
    platform: Platform,
    env: &dyn Fn(&str) -> Option<String>,
    moved: &dyn Fn(&str) -> Vec<String>,
    elsewhere: &[String],
) -> Result<Vec<String>, String> {
    // A pattern that begins with a variable that moves a program's data:
    // the usual folder in every profile, and each folder the variable
    // names, each expanded in turn. A folder that cannot be expanded is
    // an error, so that it is said and not passed over.
    for (variable, usual) in RELOCATABLE {
        let token = format!("%{variable}%");
        let begins = pattern
            .get(..token.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(&token));
        if !begins {
            continue;
        }
        let rest = &pattern[token.len()..];
        let home = match platform {
            Platform::Windows => format!("%USERPROFILE%\\{usual}"),
            Platform::Macos | Platform::Linux => format!("~/{usual}"),
        };
        let mut roots = vec![home];
        for folder in moved(variable) {
            let folder = folder.trim().trim_end_matches(['\\', '/']).to_string();
            if !folder.is_empty()
                && !roots
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(&folder))
            {
                roots.push(folder);
            }
        }
        let mut out = Vec::new();
        for root in roots {
            let expanded = candidate_patterns_profiles(
                &format!("{root}{rest}"),
                platform,
                env,
                &|name| env(name).into_iter().collect(),
                elsewhere,
            )
            .map_err(|reason| format!("{variable} names {root}: {reason}"))?;
            for candidate in expanded {
                if !out.contains(&candidate) {
                    out.push(candidate);
                }
            }
        }
        return Ok(out);
    }
    match platform {
        Platform::Windows => {
            // The pattern with `profile` for the user's folder, and
            // whether it names anything of a user's at all.
            let with = |profile: &str| -> Result<(String, bool), String> {
                let mut out = String::new();
                let mut rest = pattern;
                let mut per_user = false;
                while let Some(start) = rest.find('%') {
                    let Some(len) = rest[start + 1..].find('%') else {
                        break;
                    };
                    let name = &rest[start + 1..start + 1 + len];
                    let upper = name.to_ascii_uppercase();
                    per_user |=
                        matches!(upper.as_str(), "USERPROFILE" | "APPDATA" | "LOCALAPPDATA");
                    let value = match upper.as_str() {
                        "USERPROFILE" => profile.to_string(),
                        "APPDATA" => format!("{profile}\\AppData\\Roaming"),
                        "LOCALAPPDATA" => format!("{profile}\\AppData\\Local"),
                        upper => env(upper)
                            .or_else(|| env(name))
                            .ok_or_else(|| format!("environment variable %{name}% is not set"))?,
                    };
                    out.push_str(&rest[..start]);
                    out.push_str(&value);
                    rest = &rest[start + len + 2..];
                }
                out.push_str(rest);
                Ok((out, per_user))
            };
            // Every folder where profiles are by default, then each
            // profile the machine's list has somewhere else.
            let (usual, per_user) = with(&format!("{}\\*", users_folder(env)))?;
            let mut out = vec![usual];
            if per_user {
                for folder in elsewhere {
                    let (there, _) = with(folder)?;
                    if !out.iter().any(|known| known.eq_ignore_ascii_case(&there)) {
                        out.push(there);
                    }
                }
            }
            Ok(out)
        }
        Platform::Macos | Platform::Linux => {
            let Some(tail) = pattern.strip_prefix('~') else {
                return Ok(vec![pattern.to_string()]);
            };
            if !(tail.is_empty() || tail.starts_with('/')) {
                return Err("'~user' paths are not supported".to_string());
            }
            let homes: [&str; 2] = if platform == Platform::Macos {
                ["/var/root", "/Users/*"]
            } else {
                ["/root", "/home/*"]
            };
            let mut out: Vec<String> = homes.iter().map(|home| format!("{home}{tail}")).collect();
            // A home elsewhere can be `/` or `/usr`: a pattern that goes
            // down folders from the home itself (`~/**`, `~/*/...`) is not
            // followed from there. One that names its first folder
            // (`~/.ollama/**`) stays inside that folder, and is.
            let first = tail
                .trim_start_matches('/')
                .split('/')
                .next()
                .unwrap_or_default();
            if !(tail.contains("**") && first.contains(['*', '?'])) {
                for home in elsewhere {
                    let there = format!("{home}{tail}");
                    if !out.contains(&there) {
                        out.push(there);
                    }
                }
            }
            Ok(out)
        }
    }
}

/// Splits a pattern into a root and its segments.
fn split(pattern: &str, windows: bool) -> (PathBuf, Vec<&str>) {
    let is_sep = |c: char| c == '/' || (windows && c == '\\');
    let mut segments: Vec<&str> = pattern.split(is_sep).filter(|s| !s.is_empty()).collect();
    if windows
        && segments
            .first()
            .is_some_and(|s| s.len() == 2 && s.ends_with(':'))
    {
        let drive = segments.remove(0);
        (PathBuf::from(format!("{drive}\\")), segments)
    } else if pattern.starts_with(is_sep) {
        (PathBuf::from(if windows { "\\" } else { "/" }), segments)
    } else {
        (PathBuf::new(), segments)
    }
}

/// Every existing path that matches the pattern, in sorted order.
pub fn glob(pattern: &str, windows: bool) -> Vec<PathBuf> {
    glob_reporting(pattern, windows).paths
}

/// As `glob`, and also says which locations could not be examined. A source
/// the agent was not allowed to look at must never read as "not there".
pub fn glob_reporting(pattern: &str, windows: bool) -> Expansion {
    glob_but(pattern, &[], windows)
}

/// As `glob_reporting`, with `**` not going into the folders `skip` names.
fn glob_but(pattern: &str, skip: &[String], windows: bool) -> Expansion {
    let (root, segments) = split(pattern, windows);
    let mut found = Expansion::default();
    walk(&root, &segments, skip, windows, &mut found);
    found.paths.sort();
    found.paths.dedup();
    found
}

/// Whether a folder is one of those `skip` names: by its own name, or, for
/// a pattern of a whole path, by every part of where it is.
fn is_skipped(folder: &Path, skip: &[String], windows: bool) -> bool {
    skip.iter().any(|skip| {
        if !skip.contains(['/', '\\']) {
            return folder
                .file_name()
                .is_some_and(|name| wildcard_match(skip, &name.to_string_lossy(), windows));
        }
        let folder = folder.to_string_lossy();
        let (root, wanted) = split(skip, windows);
        let (there, parts) = split(&folder, windows);
        root == there
            && wanted.len() == parts.len()
            && wanted
                .iter()
                .zip(&parts)
                .all(|(wanted, part)| wildcard_match(wanted, part, windows))
    })
}

fn walk(base: &Path, segments: &[&str], skip: &[String], windows: bool, found: &mut Expansion) {
    let Some((segment, rest)) = segments.split_first() else {
        // symlink_metadata: a dangling link is still evidence that exists.
        match base.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // A wildcard earlier in the pattern matched a file, and the
            // pattern went on to name something inside it. There is
            // nothing inside a file, so this names nothing.
            Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {}
            // Ok, or present but not readable by this account. The second is
            // kept so the attempt to read it is made and its failure recorded.
            _ => found.paths.push(base.to_path_buf()),
        }
        return;
    };
    // `name:stream` as the last part names a second stream of data that
    // NTFS keeps with a file. A folder's listing does not show streams, so
    // each file the name matches is asked whether it has one.
    let stream = (windows && rest.is_empty())
        .then(|| segment.split_once(':'))
        .flatten();
    if let Some((name, stream)) = stream {
        let mut files = Expansion::default();
        walk(base, &[name], skip, windows, &mut files);
        found.unresolved.extend(files.unresolved);
        for file in files.paths {
            // A file a cloud service holds is not opened, for a stream or
            // anything else (see `cloud`).
            if crate::cloud::is_cloud_only(&file) {
                found.unresolved.push(format!(
                    "{}:{stream} not looked for: the file's {}",
                    file.display(),
                    crate::cloud::NOT_READ
                ));
                continue;
            }
            let mut with_stream = file.into_os_string();
            with_stream.push(":");
            with_stream.push(stream);
            let with_stream = PathBuf::from(with_stream);
            if with_stream.symlink_metadata().is_ok() {
                found.paths.push(with_stream);
            }
        }
        return;
    }
    if !segment.contains(['*', '?']) {
        walk(&base.join(segment), rest, skip, windows, found);
        return;
    }
    // `**` stands for any number of folders, none included.
    let any_depth = *segment == "**";
    if any_depth {
        walk(base, rest, skip, windows, found);
    }
    let dir = if base.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base
    };
    // A folder a cloud service holds the listing of is not listed: that
    // would have the service fetch it (see `cloud`).
    if crate::cloud::is_cloud_only(dir) {
        found.unresolved.push(format!(
            "cannot list {}: the folder's listing is held by a cloud service and is not on \
             this disk; it was not listed, since listing it would have the service fetch it",
            dir.display()
        ));
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        // A file where the pattern goes on to name something inside it: a
        // wildcard matched a file, not a folder. There is nothing inside.
        // (Windows calls this "the directory name is invalid", error 267.)
        Err(e) if matches!(e.raw_os_error(), Some(267)) && cfg!(windows) => return,
        Err(_) if dir.is_file() => return,
        // The same, where the file is further up the path than `dir`.
        Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => return,
        // A link that refuses to be listed. Windows keeps such links for old
        // programs (`C:\Users\All Users`, `C:\ProgramData\Desktop`) and
        // denies everyone the right to list them; what they point at is
        // found under its real path, so nothing is missed by passing over.
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                && dir
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink()) =>
        {
            return
        }
        Err(e) => {
            found
                .unresolved
                .push(format!("cannot list {}: {e}", dir.display()));
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if any_depth {
            // Real folders only: a link to a folder could lead back here.
            let folder = base.join(&name);
            if entry.file_type().is_ok_and(|kind| kind.is_dir())
                && !is_skipped(&folder, skip, windows)
            {
                walk(&folder, segments, skip, windows, found);
            }
            continue;
        }
        if wildcard_match(segment, &name.to_string_lossy(), windows) {
            // A folder `skip` names is not gone into for what is below
            // it, as `**` does not go into it. The entry itself is still
            // found where the pattern ends with it.
            let entry = base.join(&name);
            if !rest.is_empty() && is_skipped(&entry, skip, windows) {
                continue;
            }
            walk(&entry, rest, skip, windows, found);
        }
    }
}

/// `*` matches any run of characters, `?` exactly one. Never crosses a
/// path separator because it is only ever given one segment.
pub fn wildcard_match(pattern: &str, name: &str, case_insensitive: bool) -> bool {
    let fold = |s: &str| -> Vec<char> {
        if case_insensitive {
            s.chars().flat_map(char::to_lowercase).collect()
        } else {
            s.chars().collect()
        }
    };
    let (p, n) = (fold(pattern), fold(name));
    let (mut pi, mut ni) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            backtrack = Some((pi, ni));
            pi += 1;
        } else if let Some((star, matched)) = backtrack {
            pi = star + 1;
            ni = matched + 1;
            backtrack = Some((star, matched + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_user_locations_cover_profiles_kept_outside_the_default_folder() {
        let nowhere = |_: &str| Vec::new();
        let elsewhere = [
            "D:\\Profiles\\ada".to_string(),
            "C:\\Windows\\ServiceProfiles\\LocalService".to_string(),
        ];
        let expanded = |pattern: &str| {
            candidate_patterns_profiles(pattern, Platform::Windows, &win_env, &nowhere, &elsewhere)
                .unwrap()
        };
        assert_eq!(
            expanded("%APPDATA%\\Made-Up\\history.txt"),
            [
                "C:\\Users\\*\\AppData\\Roaming\\Made-Up\\history.txt",
                "D:\\Profiles\\ada\\AppData\\Roaming\\Made-Up\\history.txt",
                "C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\Made-Up\\history.txt",
            ]
        );
        assert_eq!(
            expanded("%USERPROFILE%\\NTUSER.DAT"),
            [
                "C:\\Users\\*\\NTUSER.DAT",
                "D:\\Profiles\\ada\\NTUSER.DAT",
                "C:\\Windows\\ServiceProfiles\\LocalService\\NTUSER.DAT",
            ]
        );
        assert_eq!(
            expanded("%LOCALAPPDATA%\\Made-Up\\*.db")[1],
            "D:\\Profiles\\ada\\AppData\\Local\\Made-Up\\*.db"
        );
        // What is not a user's is where it was, once.
        assert_eq!(
            expanded("%SYSTEMROOT%\\System32\\winevt\\Logs\\*.evtx"),
            ["C:\\Windows\\System32\\winevt\\Logs\\*.evtx"]
        );
        // A program's folder that a variable can move is looked for in
        // those profiles too.
        assert_eq!(
            expanded("%CODEX_HOME%\\auth.json"),
            [
                "C:\\Users\\*\\.codex\\auth.json",
                "D:\\Profiles\\ada\\.codex\\auth.json",
                "C:\\Windows\\ServiceProfiles\\LocalService\\.codex\\auth.json",
            ]
        );
        // With no such profile, nothing changes.
        assert_eq!(
            candidate_patterns("%USERPROFILE%\\NTUSER.DAT", Platform::Windows, &win_env).unwrap(),
            ["C:\\Users\\*\\NTUSER.DAT"]
        );
    }

    #[test]
    fn a_profile_outside_the_default_folder_is_named_and_one_that_cannot_be_searched_is_said() {
        let there = std::env::temp_dir().join(format!(
            "forensickle-made-up-profile-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&there).unwrap();
        let gone = there.join("not-there");
        let profiles = crate::profiles::Profiles::from_pairs([
            (
                "C:\\Users\\ada".to_string(),
                "S-1-5-21-1-2-3-1001".to_string(),
            ),
            (
                there.display().to_string(),
                "S-1-5-21-1-2-3-1002".to_string(),
            ),
            (
                gone.display().to_string(),
                "S-1-5-21-1-2-3-1003".to_string(),
            ),
        ]);
        let notes = profile_notes(&profiles, &win_env);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("S-1-5-21-1-2-3-1002"));
        assert!(notes[0].ends_with("per-user artifacts are looked for there too"));
        assert!(notes[1].contains("S-1-5-21-1-2-3-1003"));
        assert!(notes[1].contains("cannot be searched"), "{}", notes[1]);
        assert!(notes[1].ends_with("its per-user artifacts are not collected"));
        std::fs::remove_dir_all(&there).unwrap();

        let mut unread = crate::profiles::Profiles::default();
        unread.error = Some("made up".to_string());
        let notes = profile_notes(&unread, &win_env);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("could not be read (made up)"));
        assert!(notes[0].contains("C:\\Users only"));
    }

    fn win_env(name: &str) -> Option<String> {
        match name {
            "SYSTEMROOT" => Some("C:\\Windows".into()),
            "SYSTEMDRIVE" => Some("C:".into()),
            "PROGRAMDATA" => Some("C:\\ProgramData".into()),
            _ => None,
        }
    }

    #[test]
    fn windows_variables_expand() {
        let got = candidate_patterns(
            "%SYSTEMROOT%\\System32\\winevt\\Logs\\*.evtx",
            Platform::Windows,
            &win_env,
        );
        assert_eq!(
            got.unwrap(),
            vec!["C:\\Windows\\System32\\winevt\\Logs\\*.evtx"]
        );
        assert!(candidate_patterns("%NOPE%\\x", Platform::Windows, &win_env).is_err());
    }

    #[test]
    fn linux_homes_outside_root_and_home_are_searched_too() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
            daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
            www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
            web2:x:34:34::/var/www/:/usr/sbin/nologin\n\
            ada:x:1000:1000:Ada:/home/ada:/bin/bash\n\
            deep:x:1001:1001::/home/team/deep:/bin/bash\n\
            nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
            odd:x:2:2::/:/usr/sbin/nologin\n\
            broken line\n";
        let elsewhere = linux_homes_elsewhere(passwd);
        assert_eq!(
            elsewhere,
            vec![
                "/usr/sbin",
                "/var/www",
                "/home/team/deep",
                "/nonexistent",
                ""
            ]
        );
        let none = |_: &str| None;
        let nowhere = |_: &str| Vec::new();
        let found = candidate_patterns_profiles(
            "~/.ssh/authorized_keys",
            Platform::Linux,
            &none,
            &nowhere,
            &elsewhere,
        )
        .unwrap();
        assert_eq!(
            found,
            vec![
                "/root/.ssh/authorized_keys",
                "/home/*/.ssh/authorized_keys",
                "/usr/sbin/.ssh/authorized_keys",
                "/var/www/.ssh/authorized_keys",
                "/home/team/deep/.ssh/authorized_keys",
                "/nonexistent/.ssh/authorized_keys",
                "/.ssh/authorized_keys",
            ]
        );
        let deep = candidate_patterns_profiles(
            "~/**/notes.txt",
            Platform::Linux,
            &none,
            &nowhere,
            &elsewhere,
        )
        .unwrap();
        assert_eq!(deep, vec!["/root/**/notes.txt", "/home/*/**/notes.txt"]);
        let named = candidate_patterns_profiles(
            "~/.ollama/models/**/*",
            Platform::Linux,
            &none,
            &nowhere,
            &elsewhere,
        )
        .unwrap();
        assert_eq!(named.len(), 7);
        assert_eq!(named[6], "/.ollama/models/**/*");
    }

    #[test]
    fn per_user_locations_cover_every_profile() {
        let roaming = candidate_patterns(
            "%APPDATA%\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt",
            Platform::Windows,
            &win_env,
        )
        .unwrap();
        assert_eq!(
            roaming,
            vec!["C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt"]
        );
        let none = |_: &str| None;
        assert_eq!(
            candidate_patterns("~/.ssh/authorized_keys", Platform::Linux, &none).unwrap(),
            vec!["/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys"]
        );
        assert_eq!(
            candidate_patterns("~/.DS_Store", Platform::Macos, &none).unwrap(),
            vec!["/var/root/.DS_Store", "/Users/*/.DS_Store"]
        );
        assert_eq!(
            candidate_patterns("/etc/hosts", Platform::Linux, &none).unwrap(),
            vec!["/etc/hosts"]
        );
    }

    #[test]
    fn windows_patterns_split_on_both_separators() {
        let (root, segs) = split("C:\\Users\\*\\AppData/Local\\x.db", true);
        assert_eq!(root, PathBuf::from("C:\\"));
        assert_eq!(segs, vec!["Users", "*", "AppData", "Local", "x.db"]);
        let (root, segs) = split("/var/log/auth.log.*", false);
        assert_eq!(root, PathBuf::from("/"));
        assert_eq!(segs, vec!["var", "log", "auth.log.*"]);
    }

    #[test]
    fn wildcards_match_within_a_segment() {
        assert!(wildcard_match("*.evtx", "Security.evtx", false));
        assert!(wildcard_match("auth.log.*", "auth.log.1", false));
        assert!(!wildcard_match("auth.log.*", "auth.log", false));
        assert!(wildcard_match("a?c", "abc", false));
        assert!(!wildcard_match("a?c", "ac", false));
        assert!(wildcard_match("*", "anything", false));
        assert!(wildcard_match("*a*b", "xxaxxaxb", false));
        assert!(!wildcard_match("*.EVTX", "Security.evtx", false));
        assert!(wildcard_match("*.EVTX", "Security.evtx", true));
    }

    #[test]
    fn a_folder_moved_by_a_variable_is_looked_in_as_well_as_the_usual_one() {
        let env = |name: &str| match name {
            "SYSTEMDRIVE" => Some("C:".to_string()),
            _ => None,
        };
        let nowhere = |_: &str| Vec::new();
        let pattern = "%CLAUDE_CONFIG_DIR%\\projects\\**\\*.jsonl";
        assert_eq!(
            candidate_patterns_moved(pattern, Platform::Windows, &env, &nowhere).unwrap(),
            vec!["C:\\Users\\*\\.claude\\projects\\**\\*.jsonl"]
        );
        // Named for two accounts, one of them by a path in its profile,
        // and once more with a trailing separator.
        let moved = |name: &str| match name {
            "CLAUDE_CONFIG_DIR" => vec![
                "E:\\ai\\claude".to_string(),
                "%USERPROFILE%\\cfg\\claude\\".to_string(),
                "e:\\AI\\claude\\".to_string(),
                " ".to_string(),
            ],
            _ => Vec::new(),
        };
        assert_eq!(
            candidate_patterns_moved(pattern, Platform::Windows, &env, &moved).unwrap(),
            vec![
                "C:\\Users\\*\\.claude\\projects\\**\\*.jsonl",
                "E:\\ai\\claude\\projects\\**\\*.jsonl",
                "C:\\Users\\*\\cfg\\claude\\projects\\**\\*.jsonl",
            ]
        );
        // The other variable has its own usual folder, and is not moved
        // by the first.
        assert_eq!(
            candidate_patterns_moved(
                "%codex_home%\\history.jsonl",
                Platform::Windows,
                &env,
                &moved
            )
            .unwrap(),
            vec!["C:\\Users\\*\\.codex\\history.jsonl"]
        );
        // A folder named with a variable that is not set is said, not
        // passed over.
        let odd = |_: &str| vec!["%NOWHERE%\\claude".to_string()];
        let error = candidate_patterns_moved(pattern, Platform::Windows, &env, &odd).unwrap_err();
        assert!(
            error.contains("CLAUDE_CONFIG_DIR names %NOWHERE%"),
            "{error}"
        );
        // With only the agent's own environment to go by.
        let set = |name: &str| match name {
            "CODEX_HOME" => Some("D:\\codex".to_string()),
            "SYSTEMDRIVE" => Some("C:".to_string()),
            _ => None,
        };
        assert_eq!(
            candidate_patterns("%CODEX_HOME%\\auth.json", Platform::Windows, &set).unwrap(),
            vec!["C:\\Users\\*\\.codex\\auth.json", "D:\\codex\\auth.json"]
        );
        assert_eq!(
            candidate_patterns_moved(
                "%CODEX_HOME%/history.jsonl",
                Platform::Linux,
                &env,
                &nowhere
            )
            .unwrap(),
            vec!["/root/.codex/history.jsonl", "/home/*/.codex/history.jsonl"]
        );
    }

    #[test]
    fn glob_finds_real_files_across_wildcard_directories() {
        let root = std::env::temp_dir().join(format!("forensickle-glob-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for user in ["alice", "bob"] {
            let dir = root.join("home").join(user).join(".ssh");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("authorized_keys"), "k").unwrap();
        }
        std::fs::create_dir_all(root.join("home/carol")).unwrap();

        let pattern = format!("{}/home/*/.ssh/authorized_keys", root.display());
        let found = glob(&pattern, false);
        assert_eq!(
            found,
            vec![
                root.join("home/alice/.ssh/authorized_keys"),
                root.join("home/bob/.ssh/authorized_keys"),
            ]
        );
        // Two stars reach any depth, the folder they are in included.
        let deep = root.join("home/alice/a/b");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("deep.txt"), "x").unwrap();
        std::fs::write(root.join("home/top.txt"), "x").unwrap();
        assert_eq!(
            glob(&format!("{}/home/**/*.txt", root.display()), false),
            vec![
                root.join("home/alice/a/b/deep.txt"),
                root.join("home/top.txt")
            ]
        );
        std::fs::remove_file(root.join("home/top.txt")).unwrap();
        std::fs::remove_dir_all(root.join("home/alice/a")).unwrap();
        // A wildcard that matches a file is not a folder to look inside.
        std::fs::write(root.join("home/notes.txt"), "x").unwrap();
        let past_a_file = glob_reporting(&format!("{}/home/*/*", root.display()), false);
        assert!(
            past_a_file.unresolved.is_empty(),
            "{:?}",
            past_a_file.unresolved
        );
        std::fs::remove_file(root.join("home/notes.txt")).unwrap();
        let missing = glob_reporting(&format!("{}/home/*/missing", root.display()), false);
        assert_eq!(missing, Expansion::default(), "absent is not an error");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn any_depth_passes_over_the_folders_it_is_told_to() {
        let root = std::env::temp_dir().join(format!("forensickle-skip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let kept = [
            "ada/Documents/a/b/.DS_Store",
            // Only the folder at the place named is passed over.
            "ada/Documents/Library/.DS_Store",
            "ada/.DS_Store",
        ];
        let passed = [
            "ada/Library/Caches/.DS_Store",
            "ada/Documents/code/node_modules/x/.DS_Store",
        ];
        for file in kept.iter().chain(&passed) {
            let file = root.join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"x").unwrap();
        }
        let root_text = root.display();
        let skip = ["node_modules".to_string(), format!("{root_text}/*/Library")];
        let found = glob_but(&format!("{root_text}/*/**/.DS_Store"), &skip, cfg!(windows));
        let mut wanted: Vec<PathBuf> = kept.iter().map(|file| root.join(file)).collect();
        wanted.sort();
        assert_eq!(found.paths, wanted);
        assert!(found.unresolved.is_empty(), "{:?}", found.unresolved);
        // Named outright, it is looked in.
        let named = format!("{root_text}/*/Library/*/.DS_Store");
        assert_eq!(glob_but(&named, &skip, cfg!(windows)).paths.len(), 1);
        // Reached by `*`, it is passed over as `**` passes over it, and
        // found where the pattern ends with it.
        let starred = format!("{root_text}/*/*/*/.DS_Store");
        let found = glob_but(&starred, &skip, cfg!(windows));
        assert_eq!(found.paths, vec![root.join("ada/Documents/Library/.DS_Store")]);
        let itself = glob_but(&format!("{root_text}/*/*"), &skip, cfg!(windows));
        assert!(itself.paths.contains(&root.join("ada/Library")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A folder of users' folders also holds files (macOS keeps one in
    /// `/Users`, and another in `/Applications`). A pattern that goes on
    /// past a wildcard names nothing inside them, and that is not an error.
    #[test]
    fn a_file_a_wildcard_matched_is_passed_over_when_the_pattern_goes_on() {
        let root =
            std::env::temp_dir().join(format!("forensickle-glob-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("ada/Library/Logs")).unwrap();
        std::fs::write(root.join("ada/.history"), b"x").unwrap();
        std::fs::write(root.join("ada/Library/Logs/one.log"), b"x").unwrap();
        std::fs::write(root.join("a-file"), b"x").unwrap();
        for pattern in ["*/.history", "*/Library/Logs/*.log", "*/Library/*/*.log"] {
            let found = glob_reporting(&format!("{}/{pattern}", root.display()), false);
            assert_eq!(found.paths.len(), 1, "{pattern}: {:?}", found.paths);
            assert!(found.paths[0].starts_with(root.join("ada")));
            assert!(
                found.unresolved.is_empty(),
                "{pattern}: {:?}",
                found.unresolved
            );
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_stream_is_found_on_each_file_that_has_one() {
        // Anywhere but NTFS a file can simply be named this way, which is
        // enough to show which files are asked.
        let dir = std::env::temp_dir().join(format!("forensickle-streams-{}", std::process::id()));
        let inner = dir.join("Downloads").join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        let marked = dir.join("Downloads").join("tool.zip");
        let deep = inner.join("setup.exe");
        std::fs::write(&marked, b"zip").unwrap();
        std::fs::write(&deep, b"exe").unwrap();
        std::fs::write(dir.join("Downloads").join("plain.txt"), b"text").unwrap();
        let stream = |file: &Path| PathBuf::from(format!("{}:Zone.Identifier", file.display()));
        if std::fs::write(stream(&marked), b"[ZoneTransfer]").is_err()
            || std::fs::write(stream(&deep), b"[ZoneTransfer]").is_err()
        {
            // A file system that takes neither streams nor such names.
            std::fs::remove_dir_all(&dir).unwrap();
            return;
        }
        // As for a Windows pattern, whatever this is run on.
        let streams = |segments: &[&str]| {
            let mut found = Expansion::default();
            walk(&dir, segments, &[], true, &mut found);
            found.paths.sort();
            found.paths
        };
        let mut found = streams(&["Downloads", "**", "*:Zone.Identifier"]);
        // Where the name is an ordinary one, the stream is itself listed
        // as a file, and asked for a stream of its own it has none.
        found.retain(|path| path.to_string_lossy().matches(":Zone.Identifier").count() == 1);
        let mut expected = vec![stream(&marked), stream(&deep)];
        expected.sort();
        assert_eq!(found, expected);
        assert_eq!(
            streams(&["Downloads", "tool.zip:Zone.Identifier"]),
            vec![stream(&marked)]
        );
        assert!(streams(&["Downloads", "plain.txt:Zone.Identifier"]).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_reached_by_two_paths_is_found_once_by_the_first() {
        let root = std::env::temp_dir().join(format!("forensickle-twice-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("run/ts")).unwrap();
        std::fs::write(root.join("run/ts/1000"), b"x").unwrap();
        std::os::unix::fs::symlink(root.join("run"), root.join("var-run")).unwrap();
        // A link to nothing is still found, once: it is evidence in
        // itself. And a second link to the file is an entry of its own.
        std::os::unix::fs::symlink(root.join("gone"), root.join("run/ts/dangling")).unwrap();
        std::os::unix::fs::symlink(root.join("run/ts/1000"), root.join("run/ts/again")).unwrap();
        let patterns = [
            format!("{}/run/ts/*", root.display()),
            format!("{}/var-run/ts/*", root.display()),
        ];
        let mut found = expand_all(&patterns).paths;
        found.sort();
        assert_eq!(
            found,
            vec![
                root.join("run/ts/1000"),
                root.join("run/ts/again"),
                root.join("run/ts/dangling")
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_location_that_cannot_be_examined_is_reported_not_skipped() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("forensickle-denied-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let locked = root.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("SYSTEM"), "hive").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root ignores directory permissions, so there is nothing to observe.
        let enforced = std::fs::read_dir(&locked).is_err();

        // A link to it that cannot be listed either is passed over quietly:
        // what it points at is reported under its real path, just above.
        let link = root.join("link");
        std::os::unix::fs::symlink(&locked, &link).unwrap();
        let through_link = glob_reporting(&format!("{}/link/*", root.display()), false);
        std::fs::remove_file(&link).unwrap();
        if enforced {
            assert!(through_link.paths.is_empty());
            assert!(
                through_link.unresolved.is_empty(),
                "{:?}",
                through_link.unresolved
            );
        }

        let listed = glob_reporting(&format!("{}/locked/*", root.display()), false);
        let twice = expand_all(&[
            format!("{}/locked/*/History", root.display()),
            format!("{}/locked/*/History-journal", root.display()),
        ]);
        let literal = glob_reporting(&format!("{}/locked/SYSTEM", root.display()), false);

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        if enforced {
            assert_eq!(twice.unresolved.len(), 1, "{:?}", twice.unresolved);
            assert!(listed.paths.is_empty());
            assert!(
                listed.unresolved[0].starts_with("cannot list "),
                "{:?}",
                listed.unresolved
            );
            assert_eq!(
                literal.paths,
                vec![locked.join("SYSTEM")],
                "kept so the read is attempted"
            );
        }
    }
}
