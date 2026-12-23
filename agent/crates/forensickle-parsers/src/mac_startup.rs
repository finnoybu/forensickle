//! Who signed in to a Mac, and what a Mac starts that is neither a launch
//! agent nor a cron job.
//!
//! Each artifact here reads one small source. They share the fields of
//! the file an entry is from (`path`, `name`, `username`, `user_sid`,
//! `file_created`, `file_modified`, `file_accessed`, `file_changed`,
//! `file_size`) and `error`, which says why a file could not be read.
//!
//! `utmpx`: the file macOS keeps of who is signed in and when the machine
//! started. One entry for each record:
//!   record_type         `boot_time`, `user_process` (a session that is
//!                       open), `dead_process` (one that has ended),
//!                       `login_process`, `init_process`, `run_level`,
//!                       `old_time`, `new_time`, `accounting`,
//!                       `shutdown_time`; the number if another
//!   type_number         the number the file has for it
//!   user                who signed in
//!   line                where: `console`, or a terminal
//!   id                  the terminal's short name, as the file has it
//!   pid                 the process the session began with
//!   time                when, UTC epoch ms
//!   host                where from, for a session from another machine
//!
//! `login_window`: the login window's settings, the machine's and each
//! user's. One entry for each file:
//!   scope               `machine` or `user`
//!   last_user_name      who signed in last
//!   last_user           what the machine was doing when it was written:
//!                       `loggedIn`, `Restart`, `Shutdown`
//!   auto_login_user     who is signed in without being asked, if anyone
//!   guest_enabled       whether the guest account may sign in
//!   login_hook, logout_hook
//!                       a program run as root at each sign-in or
//!                       sign-out: an old way of staying on a Mac
//!   show_full_name      true if the window asks for a name and does not
//!                       list the accounts
//!   hide_local_users, hidden_users
//!                       accounts kept out of the window's list
//!   recent_users        the accounts it listed last
//!   login_window_text   the message it shows
//!   relaunch_apps       the applications to open again at the next
//!                       sign-in, as written
//!   logout_reason       why the last session ended, where it says
//!   other_keys          the names of the keys not read above
//!
//! `launchd_overrides`: what launchd was told to load or not, whatever a
//! job's own file says. One entry for each job named:
//!   list                `disabled` or `loginitems`
//!   domain              `system`, or `user` for one user's list
//!   user_id             that user's number, from the file's name
//!   label               the job
//!   disabled            true if it is kept from loading, false if it was
//!                       turned on though its file says disabled
//!   value               what the list holds for it, where that is not
//!                       true or false
//!
//! `system_extensions`: the extensions that run outside the kernel
//! (network filters, endpoint security, drivers). One entry for each:
//!   identifier, team_id the extension, and who signed it
//!   version, build
//!   state               `activated_enabled`, `activated_waiting_for_user`,
//!                       `terminated_waiting_to_uninstall_on_reboot`...
//!   categories          what kind of extension it is
//!   origin_path         where it was installed from: inside the
//!                       application that brought it
//!   staged_path         where macOS keeps the copy it runs
//!   container_path      the application it belongs to
//!   unique_id
//!   developer_mode, boot_uuid
//!                       of the whole list, repeated on each entry
//!
//! `kernel_extensions`, `security_agent_plugins`, `scripting_additions`:
//! bundles macOS loads into the kernel, into the window that asks for a
//! password, and into applications that are sent scripts. One entry for
//! each bundle's `Info.plist`:
//!   bundle_path, scope  the bundle; `system` for those macOS ships,
//!                       `all_users` for the machine's, `user`
//!   bundle_identifier, bundle_name, version, build, bundle_type
//!   executable          the program in it, and where that is
//!   executable_path
//!   get_info, copyright what it says of itself
//!   minimum_system      the oldest macOS it runs on
//!   principal_class     the class it starts with
//!   libraries           for a kernel extension, what it links to
//!   personalities       for a kernel extension, the names of what it
//!                       matches devices by
//! and `on_disk_*` for the file at `executable_path` now.
//!
//! `emond_rules`: rules of the event monitor, which macOS had until
//! version 12 and which runs a command when the machine starts or a user
//! signs in. One entry for each action of each rule, or one for a rule
//! with none:
//!   rule_name, enabled, event_types
//!   action_type         `RunCommand`, `SendEmail`, `Log`...
//!   command, arguments, run_as_user, run_as_group
//!   action              the action as written
//!
//! `at_jobs`: commands set to run once at a later time. One entry for
//! each job file:
//!   queue, job_number   from the file's name
//!   run_at              when it is to run, UTC epoch ms, from the name
//!   user_id, group_id   who it runs as
//!   mail_user           who is sent what it prints
//!   umask
//!   working_directory   where it was scheduled from
//!   variables           the names of the environment variables it sets
//!   command             what it runs: the lines after the preamble
//!
//! `sudoers`: who may run what as another user. One entry for each line
//! that says something, with lines carried over by a backslash joined:
//!   line                the number of its first line
//!   kind                `rule`, `default`, `alias` or `include`
//!   subject             for a rule, the user or `%group` it is for; for
//!                       an alias, its name
//!   no_password         true for a rule that asks for no password
//!   text                the line
//!
//! `pam_config`: the modules asked when someone signs in, by service. A
//! module added here sees every password. One entry for each line:
//!   service             the file's name: `sudo`, `sshd`, `login`...; in
//!                       `/etc/pam.conf`, the line's first word
//!                       A line `@include <file>` (Linux) is type
//!                       `include` with the file as its `module`
//!   line
//!   type                `auth`, `account`, `password` or `session`
//!   control             `required`, `sufficient`, `optional`...
//!   module, arguments

use std::sync::OnceLock;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::{bytes_of, file_fields};
use crate::plist::{self, Plist};
use crate::{blank_on_disk, OnDisk, ParseError, Parser, SourceFile};

/// The fields of an artifact: those of the file, its own, and `error`.
macro_rules! fields {
    ($name:ident: $($own:literal),* $(,)?) => {
        const $name: &[&str] = &[
            "path",
            "name",
            "username",
            "user_sid",
            "file_created",
            "file_modified",
            "file_accessed",
            "file_changed",
            "file_size",
            $($own,)*
            "error",
        ];
    };
}

/// An entry for a source, with every field of the artifact there.
pub(crate) fn begin(source: &SourceFile, fields: &[&str]) -> Map<String, Value> {
    let mut entry = file_fields(source);
    for field in fields {
        entry.entry((*field).to_string()).or_insert(Value::Null);
    }
    entry
}

/// An entry that says a source could not be read.
pub(crate) fn failed(source: &SourceFile, fields: &[&str], why: impl Into<String>) -> Value {
    let mut entry = begin(source, fields);
    entry.insert("error".into(), json!(why.into()));
    Value::Object(entry)
}

/// A source's text, whatever bytes are in it.
pub(crate) fn text_of(source: &SourceFile) -> Result<String, ParseError> {
    Ok(String::from_utf8_lossy(&bytes_of(source)?).into_owned())
}

pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

/// `system` for what macOS ships, `all_users` for the machine's own,
/// `user` for what is in a person's folder.
fn scope(path: &str) -> &'static str {
    if path.starts_with("/System/") {
        "system"
    } else if path.starts_with("/Users/") || path.starts_with("/var/root/") {
        "user"
    } else {
        "all_users"
    }
}

/// The names of the keys of a dictionary that are not among `read`.
fn other_keys(dict: &Plist, read: &[&str]) -> Value {
    json!(dict
        .pairs()
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| !read.contains(name))
        .collect::<Vec<_>>())
}

// ---------------------------------------------------------------- utmpx

pub struct Utmpx;

fields!(UTMPX_FIELDS: "record_type", "type_number", "user", "line", "id", "pid", "time", "host");

/// One record: 256 bytes of user, 4 of id, 32 of line, the pid, the
/// type, the time as seconds and microseconds, 256 of host, and 64 kept
/// for later.
const UTMPX_RECORD: usize = 628;

pub(crate) fn utmpx_type(number: i16) -> Option<&'static str> {
    Some(match number {
        1 => "run_level",
        2 => "boot_time",
        3 => "old_time",
        4 => "new_time",
        5 => "init_process",
        6 => "login_process",
        7 => "user_process",
        8 => "dead_process",
        9 => "accounting",
        11 => "shutdown_time",
        _ => return None,
    })
}

impl Parser for Utmpx {
    fn artifact_id(&self) -> &'static str {
        "utmpx"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        UTMPX_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let bytes = bytes_of(source)?;
            if bytes.is_empty() || bytes.len() % UTMPX_RECORD != 0 {
                entries.push(failed(
                    source,
                    UTMPX_FIELDS,
                    format!(
                        "{} bytes is not a whole number of records of {UTMPX_RECORD}",
                        bytes.len()
                    ),
                ));
                continue;
            }
            let text = |bytes: &[u8]| {
                let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
                (end > 0).then(|| String::from_utf8_lossy(&bytes[..end]).into_owned())
            };
            let i32_at = |record: &[u8], at: usize| {
                i32::from_le_bytes(record[at..at + 4].try_into().expect("four bytes"))
            };
            for record in bytes.chunks_exact(UTMPX_RECORD) {
                let kind = i16::from_le_bytes([record[296], record[297]]);
                // Type 10 is the line the file begins with, which says
                // what kind of file it is; 0 is a place not in use.
                if kind == 0 || kind == 10 {
                    continue;
                }
                let (seconds, micros) = (i32_at(record, 300), i32_at(record, 304));
                // The id is a terminal's short name, or bytes that are
                // not text.
                let id = &record[256..260];
                let id = if id.iter().all(|b| *b == 0) {
                    None
                } else if id.iter().all(|b| *b == 0 || b.is_ascii_graphic()) {
                    text(id)
                } else {
                    Some(id.iter().map(|b| format!("{b:02x}")).collect())
                };
                let mut entry = begin(source, UTMPX_FIELDS);
                entry.insert(
                    "record_type".into(),
                    json!(utmpx_type(kind).map_or_else(|| kind.to_string(), str::to_string)),
                );
                entry.insert("type_number".into(), json!(kind));
                entry.insert("user".into(), json!(text(&record[..256])));
                entry.insert("id".into(), json!(id));
                entry.insert("line".into(), json!(text(&record[260..292])));
                entry.insert(
                    "pid".into(),
                    json!(Some(i32_at(record, 292)).filter(|p| *p != 0)),
                );
                entry.insert(
                    "time".into(),
                    json!((seconds != 0)
                        .then(|| i64::from(seconds) * 1000 + i64::from(micros) / 1000)),
                );
                entry.insert("host".into(), json!(text(&record[308..564])));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

// --------------------------------------------------------- login window

pub struct LoginWindow;

fields!(LOGIN_WINDOW_FIELDS: "scope", "last_user_name", "last_user", "auto_login_user",
    "guest_enabled", "login_hook", "logout_hook", "show_full_name", "hide_local_users",
    "hidden_users", "recent_users", "login_window_text", "relaunch_apps", "logout_reason",
    "other_keys");

const LOGIN_WINDOW_READ: [&str; 13] = [
    "lastUserName",
    "lastUser",
    "autoLoginUser",
    "GuestEnabled",
    "LoginHook",
    "LogoutHook",
    "SHOWFULLNAME",
    "Hide500Users",
    "HiddenUsersList",
    "RecentUsers",
    "LoginwindowText",
    "TALAppsToRelaunchAtLogin",
    "TALLogoutReason",
];

impl Parser for LoginWindow {
    fn artifact_id(&self) -> &'static str {
        "login_window"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        LOGIN_WINDOW_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let top = match plist::read(&bytes_of(source)?) {
                Ok(top @ Plist::Dict(_)) => top,
                Ok(_) => {
                    entries.push(failed(
                        source,
                        LOGIN_WINDOW_FIELDS,
                        "not a list of settings",
                    ));
                    continue;
                }
                Err(why) => {
                    entries.push(failed(source, LOGIN_WINDOW_FIELDS, why));
                    continue;
                }
            };
            let text = |key: &str| json!(top.get(key).and_then(Plist::text));
            let flag = |key: &str| json!(top.get(key).and_then(Plist::boolean));
            let written = |key: &str| top.get(key).map_or(Value::Null, Plist::to_json);
            let mut entry = begin(source, LOGIN_WINDOW_FIELDS);
            let users = scope(&source.original_path) == "user";
            entry.insert(
                "scope".into(),
                json!(if users { "user" } else { "machine" }),
            );
            entry.insert("last_user_name".into(), text("lastUserName"));
            entry.insert("last_user".into(), text("lastUser"));
            entry.insert("auto_login_user".into(), text("autoLoginUser"));
            entry.insert("guest_enabled".into(), flag("GuestEnabled"));
            entry.insert("login_hook".into(), text("LoginHook"));
            entry.insert("logout_hook".into(), text("LogoutHook"));
            entry.insert("show_full_name".into(), flag("SHOWFULLNAME"));
            entry.insert("hide_local_users".into(), flag("Hide500Users"));
            entry.insert("hidden_users".into(), written("HiddenUsersList"));
            entry.insert("recent_users".into(), written("RecentUsers"));
            entry.insert("login_window_text".into(), text("LoginwindowText"));
            entry.insert("relaunch_apps".into(), written("TALAppsToRelaunchAtLogin"));
            entry.insert("logout_reason".into(), text("TALLogoutReason"));
            entry.insert("other_keys".into(), other_keys(&top, &LOGIN_WINDOW_READ));
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

// ---------------------------------------------------- launchd overrides

pub struct LaunchdOverrides;

fields!(OVERRIDE_FIELDS: "list", "domain", "user_id", "label", "disabled", "value");

impl Parser for LaunchdOverrides {
    fn artifact_id(&self) -> &'static str {
        "launchd_overrides"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        OVERRIDE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            // `disabled.plist`, `disabled.501.plist`, `loginitems.501.plist`.
            let mut parts = file_name(&source.original_path).split('.');
            let list = parts.next().unwrap_or_default();
            let user = parts
                .next()
                .filter(|part| part.bytes().all(|b| b.is_ascii_digit()));
            let bytes = bytes_of(source)?;
            // launchd leaves an empty file as a mark beside the lists.
            if bytes.is_empty() {
                continue;
            }
            let top = match plist::read(&bytes) {
                Ok(top @ Plist::Dict(_)) => top,
                Ok(_) => {
                    entries.push(failed(source, OVERRIDE_FIELDS, "not a list of jobs"));
                    continue;
                }
                Err(why) => {
                    entries.push(failed(source, OVERRIDE_FIELDS, why));
                    continue;
                }
            };
            for (label, value) in top.pairs() {
                let mut entry = begin(source, OVERRIDE_FIELDS);
                entry.insert("list".into(), json!(list));
                entry.insert(
                    "domain".into(),
                    json!(if user.is_some() { "user" } else { "system" }),
                );
                entry.insert("user_id".into(), json!(user));
                entry.insert("label".into(), json!(label));
                match value.boolean() {
                    Some(disabled) if list == "disabled" => {
                        entry.insert("disabled".into(), json!(disabled));
                    }
                    _ => {
                        entry.insert("value".into(), value.to_json());
                    }
                }
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

// ---------------------------------------------------- system extensions

pub struct SystemExtensions;

fields!(EXTENSION_FIELDS: "identifier", "team_id", "version", "build", "state", "categories",
    "origin_path", "staged_path", "container_path", "unique_id", "developer_mode", "boot_uuid");

impl Parser for SystemExtensions {
    fn artifact_id(&self) -> &'static str {
        "system_extensions"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        EXTENSION_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let top = match plist::read(&bytes_of(source)?) {
                Ok(top @ Plist::Dict(_)) => top,
                Ok(_) => {
                    entries.push(failed(
                        source,
                        EXTENSION_FIELDS,
                        "not the list of extensions",
                    ));
                    continue;
                }
                Err(why) => {
                    entries.push(failed(source, EXTENSION_FIELDS, why));
                    continue;
                }
            };
            let developer = top.get("developerMode").and_then(Plist::boolean);
            let boot = top.get("bootUUID").and_then(Plist::text);
            for extension in top.get("extensions").map_or(&[][..], Plist::list) {
                let text = |key: &str| json!(extension.get(key).and_then(Plist::text));
                let version = |key: &str| {
                    json!(extension
                        .get("bundleVersion")
                        .and_then(|version| version.get(key))
                        .and_then(Plist::text))
                };
                // The copy macOS runs is named as an address.
                let staged = extension
                    .get("stagedBundleURL")
                    .and_then(|url| url.get("relative").or(Some(url)))
                    .and_then(Plist::text)
                    .map(|url| crate::spotlight_shortcuts::file_path(url).unwrap_or(url.into()));
                let mut entry = begin(source, EXTENSION_FIELDS);
                entry.insert("identifier".into(), text("identifier"));
                entry.insert("team_id".into(), text("teamID"));
                entry.insert("version".into(), version("CFBundleShortVersionString"));
                entry.insert("build".into(), version("CFBundleVersion"));
                entry.insert("state".into(), text("state"));
                entry.insert(
                    "categories".into(),
                    extension
                        .get("categories")
                        .map_or(Value::Null, |list| json!(list.texts())),
                );
                entry.insert("origin_path".into(), text("originPath"));
                entry.insert("staged_path".into(), json!(staged));
                entry.insert(
                    "container_path".into(),
                    json!(extension
                        .get("container")
                        .and_then(|container| container.get("bundlePath"))
                        .and_then(Plist::text)),
                );
                entry.insert("unique_id".into(), text("uniqueID"));
                entry.insert("developer_mode".into(), json!(developer));
                entry.insert("boot_uuid".into(), json!(boot));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

// -------------------------------------------------------------- bundles

/// Kernel extensions, authorization plugins or scripting additions, by
/// the artifact it is: each is a bundle described by its `Info.plist`.
pub struct Bundles(pub &'static str);

fields!(BUNDLE_OWN: "bundle_path", "scope", "bundle_identifier", "bundle_name", "version",
    "build", "bundle_type", "executable", "executable_path", "get_info", "copyright",
    "minimum_system", "principal_class", "libraries", "personalities");

fn bundle_fields() -> &'static [&'static str] {
    static FIELDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    FIELDS.get_or_init(|| {
        BUNDLE_OWN
            .iter()
            .chain(crate::ON_DISK_FIELDS.iter())
            .copied()
            .collect()
    })
}

impl Parser for Bundles {
    fn artifact_id(&self) -> &'static str {
        self.0
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        bundle_fields()
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let path = source.original_path.as_str();
            // The list is in `Contents`, or at the top of an older bundle.
            let (bundle, inside) = match path.strip_suffix("/Contents/Info.plist") {
                Some(bundle) => (bundle, "/Contents/MacOS/"),
                None => (path.strip_suffix("/Info.plist").unwrap_or(path), "/"),
            };
            let mut entry = begin(source, BUNDLE_OWN);
            blank_on_disk(&mut entry);
            entry.insert("bundle_path".into(), json!(bundle));
            entry.insert("scope".into(), json!(scope(path)));
            match plist::read(&bytes_of(source)?) {
                Ok(top @ Plist::Dict(_)) => {
                    let text = |key: &str| top.get(key).and_then(Plist::text);
                    let names = |key: &str| {
                        top.get(key).map_or(Value::Null, |dict| {
                            json!(dict
                                .pairs()
                                .iter()
                                .map(|(name, _)| name)
                                .collect::<Vec<_>>())
                        })
                    };
                    let executable = text("CFBundleExecutable");
                    entry.insert(
                        "bundle_identifier".into(),
                        json!(text("CFBundleIdentifier")),
                    );
                    entry.insert(
                        "bundle_name".into(),
                        json!(text("CFBundleDisplayName").or(text("CFBundleName"))),
                    );
                    entry.insert("version".into(), json!(text("CFBundleShortVersionString")));
                    entry.insert("build".into(), json!(text("CFBundleVersion")));
                    entry.insert("bundle_type".into(), json!(text("CFBundlePackageType")));
                    entry.insert("executable".into(), json!(executable));
                    entry.insert(
                        "executable_path".into(),
                        json!(executable.map(|name| format!("{bundle}{inside}{name}"))),
                    );
                    entry.insert("get_info".into(), json!(text("CFBundleGetInfoString")));
                    entry.insert("copyright".into(), json!(text("NSHumanReadableCopyright")));
                    entry.insert(
                        "minimum_system".into(),
                        json!(text("LSMinimumSystemVersion")),
                    );
                    entry.insert("principal_class".into(), json!(text("NSPrincipalClass")));
                    entry.insert("libraries".into(), names("OSBundleLibraries"));
                    entry.insert("personalities".into(), names("IOKitPersonalities"));
                }
                Ok(_) => {
                    entry.insert("error".into(), json!("not a bundle's description"));
                }
                Err(why) => {
                    entry.insert("error".into(), json!(why));
                }
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }

    fn endpoint(&self) -> crate::Endpoint {
        crate::Endpoint {
            files: &[OnDisk {
                prefix: "on_disk",
                path: "executable_path",
                modified: None,
                size: None,
                sha1: None,
                packages: false,
                hash_limit: None,
                size_low_32: false,
            }],
            ..crate::Endpoint::default()
        }
    }
}

// ---------------------------------------------------------- emond rules

pub struct EmondRules;

fields!(EMOND_FIELDS: "rule_name", "enabled", "event_types", "action_type", "command",
    "arguments", "run_as_user", "run_as_group", "action");

impl Parser for EmondRules {
    fn artifact_id(&self) -> &'static str {
        "emond_rules"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos]
    }

    fn fields(&self) -> &'static [&'static str] {
        EMOND_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let top = match plist::read(&bytes_of(source)?) {
                Ok(top) => top,
                Err(why) => {
                    entries.push(failed(source, EMOND_FIELDS, why));
                    continue;
                }
            };
            // A file holds a list of rules, or one rule by itself.
            let rules = match &top {
                Plist::Dict(_) => std::slice::from_ref(&top),
                other => other.list(),
            };
            if rules.is_empty() {
                entries.push(failed(source, EMOND_FIELDS, "no rule in the file"));
            }
            for rule in rules {
                let begin_rule = || {
                    let mut entry = begin(source, EMOND_FIELDS);
                    entry.insert(
                        "rule_name".into(),
                        json!(rule.get("name").and_then(Plist::text)),
                    );
                    entry.insert(
                        "enabled".into(),
                        json!(rule.get("enabled").and_then(Plist::boolean)),
                    );
                    entry.insert(
                        "event_types".into(),
                        rule.get("eventTypes")
                            .map_or(Value::Null, |list| json!(list.texts())),
                    );
                    entry
                };
                let actions = rule.get("actions").map_or(&[][..], Plist::list);
                if actions.is_empty() {
                    entries.push(Value::Object(begin_rule()));
                }
                for action in actions {
                    let text = |key: &str| json!(action.get(key).and_then(Plist::text));
                    let mut entry = begin_rule();
                    entry.insert("action_type".into(), text("type"));
                    entry.insert("command".into(), text("command"));
                    entry.insert(
                        "arguments".into(),
                        action
                            .get("arguments")
                            .map_or(Value::Null, |list| json!(list.texts())),
                    );
                    entry.insert("run_as_user".into(), text("user"));
                    entry.insert("run_as_group".into(), text("group"));
                    entry.insert("action".into(), action.to_json());
                    entries.push(Value::Object(entry));
                }
            }
        }
        Ok(entries)
    }
}

// -------------------------------------------------------------- at jobs

pub struct AtJobs;

fields!(AT_FIELDS: "queue", "job_number", "run_at", "user_id", "group_id", "mail_user",
    "umask", "working_directory", "variables", "command");

impl Parser for AtJobs {
    fn artifact_id(&self) -> &'static str {
        "at_jobs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        AT_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = file_name(&source.original_path);
            // The folder also holds a lock and the next job's number.
            if name.starts_with('.') {
                continue;
            }
            let mut entry = begin(source, AT_FIELDS);
            // A job's name is its queue, five digits of its number and
            // eight of the minute it is to run in, the digits in hex.
            let numbers = (name.len() == 14 && name.is_ascii())
                .then(|| {
                    Some((
                        i64::from_str_radix(&name[1..6], 16).ok()?,
                        i64::from_str_radix(&name[6..], 16).ok()?,
                    ))
                })
                .flatten();
            match numbers {
                Some((job, minute)) => {
                    entry.insert("queue".into(), json!(&name[..1]));
                    entry.insert("job_number".into(), json!(job));
                    entry.insert("run_at".into(), json!(minute * 60_000));
                }
                None => {
                    entry.insert("error".into(), json!("the file's name is not a job's"));
                }
            }
            let text = text_of(source)?;
            let after = |line: &str, word: &str| {
                line.split_whitespace()
                    .find_map(|part| part.strip_prefix(word))
                    .map(str::to_string)
            };
            let mut variables = Vec::new();
            let mut command: Vec<&str> = Vec::new();
            // The preamble ends with the block that enters the folder.
            let (mut entering, mut entered) = (false, false);
            for line in text.lines() {
                if entered {
                    command.push(line);
                } else if entering {
                    entered = line.trim() == "}";
                } else if line.starts_with("# atrun ") {
                    entry.insert("user_id".into(), json!(after(line, "uid=")));
                    entry.insert("group_id".into(), json!(after(line, "gid=")));
                } else if let Some(rest) = line.strip_prefix("# mail ") {
                    entry.insert("mail_user".into(), json!(rest.split_whitespace().next()));
                } else if let Some(rest) = line.strip_prefix("umask ") {
                    entry.insert("umask".into(), json!(rest.trim()));
                } else if let Some(rest) = line.strip_prefix("cd ") {
                    let folder = rest.split(" || ").next().unwrap_or(rest).trim();
                    entry.insert("working_directory".into(), json!(unquoted(folder)));
                    entering = rest.trim_end().ends_with('{');
                    entered = !entering;
                } else if let Some((name, _)) = line.split_once('=') {
                    if line.contains("export ") && !name.contains(char::is_whitespace) {
                        variables.push(name.to_string());
                    }
                }
            }
            while command.last().is_some_and(|line| line.trim().is_empty()) {
                command.pop();
            }
            entry.insert("variables".into(), json!(variables));
            entry.insert(
                "command".into(),
                json!((!command.is_empty()).then(|| command.join("\n"))),
            );
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

/// A word as the shell would read it, where `at` wrote it with a
/// backslash before each character that is not a letter or a digit.
fn unquoted(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut escaped = false;
    for c in word.chars() {
        if c == '\\' && !escaped {
            escaped = true;
        } else {
            out.push(c);
            escaped = false;
        }
    }
    out
}

// -------------------------------------------------------------- sudoers

pub struct Sudoers;

fields!(SUDOERS_FIELDS: "line", "kind", "subject", "no_password", "text");

impl Parser for Sudoers {
    fn artifact_id(&self) -> &'static str {
        "sudoers"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        SUDOERS_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = text_of(source)?;
            let mut lines = text.lines().enumerate();
            while let Some((index, first)) = lines.next() {
                // A backslash at the end carries a line over.
                let mut whole = first.trim().to_string();
                while whole.ends_with('\\') {
                    whole.pop();
                    match lines.next() {
                        Some((_, more)) => {
                            whole = format!("{} {}", whole.trim_end(), more.trim());
                        }
                        None => break,
                    }
                }
                let includes = ["#include", "@include"];
                let included = includes.iter().any(|word| whole.starts_with(word));
                // `#` and digits name a user by number (`#0` is root), and
                // begin a rule, not a comment.
                let by_number = whole
                    .strip_prefix('#')
                    .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
                if whole.is_empty() || (whole.starts_with('#') && !included && !by_number) {
                    continue;
                }
                let mut words = whole.split_whitespace();
                let word = words.next().unwrap_or_default();
                let aliases = ["User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias"];
                let (kind, subject) = if included {
                    ("include", None)
                } else if word.starts_with("Defaults") {
                    ("default", None)
                } else if aliases.contains(&word) {
                    let name = words.next().map(|name| name.trim_end_matches('='));
                    ("alias", name.and_then(|name| name.split('=').next()))
                } else {
                    ("rule", Some(word))
                };
                let mut entry = begin(source, SUDOERS_FIELDS);
                entry.insert("line".into(), json!(index + 1));
                entry.insert("kind".into(), json!(kind));
                entry.insert("subject".into(), json!(subject));
                if kind == "rule" {
                    entry.insert("no_password".into(), json!(whole.contains("NOPASSWD")));
                }
                entry.insert("text".into(), json!(whole));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

// ------------------------------------------------------------------ pam

pub struct PamConfig;

fields!(PAM_FIELDS: "service", "line", "type", "control", "module", "arguments");

impl Parser for PamConfig {
    fn artifact_id(&self) -> &'static str {
        "pam_config"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        PAM_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let name = file_name(&source.original_path);
            // `/etc/pam.conf` holds every service, each line beginning
            // with its name; a file in `/etc/pam.d` is one service.
            let one_file = name == "pam.conf";
            for (index, line) in text_of(source)?.lines().enumerate() {
                let line = line.split('#').next().unwrap_or_default().trim();
                let (service, line) = if one_file {
                    match line.split_once(char::is_whitespace) {
                        Some((service, rest)) => (service, rest.trim_start()),
                        None => continue,
                    }
                } else {
                    (name, line)
                };
                let Some((kind, rest)) = line.split_once(char::is_whitespace) else {
                    continue;
                };
                let rest = rest.trim_start();
                // `@include common-auth` (Linux) brings in another file's
                // lines: given as type `include`, the file as the module.
                if kind == "@include" {
                    let mut entry = begin(source, PAM_FIELDS);
                    entry.insert("service".into(), json!(service));
                    entry.insert("line".into(), json!(index + 1));
                    entry.insert("type".into(), json!("include"));
                    entry.insert("module".into(), json!(rest));
                    entry.insert("arguments".into(), json!(Vec::<&str>::new()));
                    entries.push(Value::Object(entry));
                    continue;
                }
                // What to do with the module's answer is one word, or
                // several between square brackets.
                let (control, rest) = match rest.strip_prefix('[') {
                    Some(inner) => match inner.split_once(']') {
                        Some((control, rest)) => (format!("[{control}]"), rest),
                        None => (rest.to_string(), ""),
                    },
                    None => match rest.split_once(char::is_whitespace) {
                        Some((control, rest)) => (control.to_string(), rest),
                        None => (rest.to_string(), ""),
                    },
                };
                let mut words = rest.split_whitespace();
                let mut entry = begin(source, PAM_FIELDS);
                entry.insert("service".into(), json!(service));
                entry.insert("line".into(), json!(index + 1));
                entry.insert("type".into(), json!(kind.trim_start_matches('-')));
                entry.insert("control".into(), json!(control));
                entry.insert("module".into(), json!(words.next()));
                entry.insert("arguments".into(), json!(words.collect::<Vec<_>>()));
                entries.push(Value::Object(entry));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::build::{binary, dict, text, texts};

    const MARCH_MS: i64 = 1_709_251_200_000;

    fn utmpx_record(kind: i16, user: &str, id: &[u8], line: &str, pid: i32, host: &str) -> Vec<u8> {
        let mut record = vec![0u8; UTMPX_RECORD];
        record[..user.len()].copy_from_slice(user.as_bytes());
        record[256..256 + id.len()].copy_from_slice(id);
        record[260..260 + line.len()].copy_from_slice(line.as_bytes());
        record[292..296].copy_from_slice(&pid.to_le_bytes());
        record[296..298].copy_from_slice(&kind.to_le_bytes());
        record[300..304].copy_from_slice(&((MARCH_MS / 1000) as i32).to_le_bytes());
        record[304..308].copy_from_slice(&250_999i32.to_le_bytes());
        record[308..308 + host.len()].copy_from_slice(host.as_bytes());
        record
    }

    #[test]
    fn each_session_is_an_entry_and_the_files_first_line_is_not() {
        let mut bytes = utmpx_record(10, "utmpx-1.00", b"", "", 0, "");
        bytes.extend(utmpx_record(2, "", b"", "", 1, ""));
        bytes.extend(utmpx_record(7, "ada", b"/\0\x01\x01", "console", 490, ""));
        bytes.extend(utmpx_record(
            8,
            "",
            b"s000",
            "ttys000",
            6378,
            "198.51.100.7",
        ));
        bytes.extend(vec![0u8; UTMPX_RECORD]);
        let entries = Utmpx
            .parse(&[
                SourceFile::from_bytes("/var/run/utmpx", bytes),
                SourceFile::from_bytes("/var/run/utmpx", vec![1u8; 100]),
            ])
            .unwrap();
        crate::assert_declared_fields("utmpx", Utmpx.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["record_type"], "boot_time");
        assert_eq!(entries[0]["time"], MARCH_MS + 250);
        assert_eq!(entries[0]["user"], Value::Null);
        assert_eq!(entries[1]["record_type"], "user_process");
        assert_eq!(entries[1]["user"], "ada");
        assert_eq!(entries[1]["line"], "console");
        assert_eq!(entries[1]["pid"], 490);
        assert_eq!(entries[1]["id"], "2f000101");
        assert_eq!(entries[2]["record_type"], "dead_process");
        assert_eq!(entries[2]["id"], "s000");
        assert_eq!(entries[2]["host"], "198.51.100.7");
        assert!(entries[3]["error"].as_str().unwrap().contains("100 bytes"));
    }

    #[test]
    fn the_login_window_says_who_was_last_and_what_runs_at_each_sign_in() {
        let machine = binary(&dict(&[
            ("lastUserName", text("ada")),
            ("lastUser", text("loggedIn")),
            ("GuestEnabled", Plist::Bool(false)),
            ("LoginHook", text("/Library/Scripts/start.sh")),
            ("RecentUsers", texts(&["ada", "grace"])),
            ("AccountInfo", dict(&[("MaximumUsers", Plist::Integer(2))])),
        ]));
        let user = binary(&dict(&[
            ("TALLogoutReason", text("Restart")),
            (
                "TALAppsToRelaunchAtLogin",
                Plist::List(vec![dict(&[("BundleID", text("com.example.notes"))])]),
            ),
        ]));
        let entries = LoginWindow
            .parse(&[
                SourceFile::from_bytes("/Library/Preferences/com.apple.loginwindow.plist", machine),
                SourceFile::from_bytes(
                    "/Users/ada/Library/Preferences/ByHost/com.apple.loginwindow.0A1B.plist",
                    user,
                ),
                SourceFile::from_bytes(
                    "/Users/grace/Library/Preferences/com.apple.loginwindow.plist",
                    b"no".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("login_window", LoginWindow.fields(), &entries);
        assert_eq!(entries[0]["scope"], "machine");
        assert_eq!(entries[0]["last_user_name"], "ada");
        assert_eq!(entries[0]["guest_enabled"], false);
        assert_eq!(entries[0]["login_hook"], "/Library/Scripts/start.sh");
        assert_eq!(entries[0]["logout_hook"], Value::Null);
        assert_eq!(entries[0]["recent_users"], json!(["ada", "grace"]));
        assert_eq!(entries[0]["other_keys"], json!(["AccountInfo"]));
        assert_eq!(entries[1]["scope"], "user");
        assert_eq!(entries[1]["username"], "ada");
        assert_eq!(entries[1]["logout_reason"], "Restart");
        assert_eq!(
            entries[1]["relaunch_apps"],
            json!([{"BundleID": "com.example.notes"}])
        );
        assert!(entries[2]["error"].is_string());
    }

    #[test]
    fn a_job_launchd_was_told_about_is_an_entry_for_the_machine_or_a_user() {
        let list = |pairs: &[(&str, Plist)]| binary(&dict(pairs));
        let entries = LaunchdOverrides
            .parse(&[
                SourceFile::from_bytes(
                    "/var/db/com.apple.xpc.launchd/disabled.plist",
                    list(&[
                        ("com.example.updater", Plist::Bool(true)),
                        ("com.openssh.sshd", Plist::Bool(false)),
                    ]),
                ),
                SourceFile::from_bytes(
                    "/var/db/com.apple.xpc.launchd/disabled.501.plist",
                    list(&[("com.example.agent", Plist::Bool(true))]),
                ),
                SourceFile::from_bytes(
                    "/var/db/com.apple.xpc.launchd/loginitems.501.plist",
                    list(&[("com.example.helper", text("com.example.app"))]),
                ),
                SourceFile::from_bytes(
                    "/var/db/com.apple.xpc.launchd/disabled.502.plist",
                    Vec::new(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("launchd_overrides", LaunchdOverrides.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["domain"], "system");
        assert_eq!(entries[0]["label"], "com.example.updater");
        assert_eq!(entries[0]["disabled"], true);
        assert_eq!(entries[1]["disabled"], false);
        assert_eq!(entries[2]["domain"], "user");
        assert_eq!(entries[2]["user_id"], "501");
        assert_eq!(entries[3]["list"], "loginitems");
        assert_eq!(entries[3]["disabled"], Value::Null);
        assert_eq!(entries[3]["value"], "com.example.app");
    }

    #[test]
    fn a_system_extension_says_who_signed_it_and_what_brought_it() {
        let raw = binary(&dict(&[
            ("developerMode", Plist::Bool(false)),
            ("bootUUID", text("0A1B2C3D-0000-0000-0000-000000000001")),
            (
                "extensions",
                Plist::List(vec![dict(&[
                    ("identifier", text("com.example.filter")),
                    ("teamID", text("ABCDE12345")),
                    (
                        "bundleVersion",
                        dict(&[
                            ("CFBundleShortVersionString", text("2.1")),
                            ("CFBundleVersion", text("210")),
                        ]),
                    ),
                    ("state", text("activated_enabled")),
                    ("categories", texts(&["com.apple.system_extension.network_extension"])),
                    (
                        "originPath",
                        text("/Applications/Example.app/Contents/Library/SystemExtensions/com.example.filter.systemextension"),
                    ),
                    (
                        "stagedBundleURL",
                        dict(&[(
                            "relative",
                            text("file:///Library/SystemExtensions/0A1B/com.example.filter.systemextension/"),
                        )]),
                    ),
                    ("container", dict(&[("bundlePath", text("/Applications/Example.app"))])),
                    ("uniqueID", text("0A1B")),
                ])]),
            ),
        ]));
        let entries = SystemExtensions
            .parse(&[
                SourceFile::from_bytes("/Library/SystemExtensions/db.plist", raw),
                SourceFile::from_bytes("/Library/SystemExtensions/db.plist", b"x".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("system_extensions", SystemExtensions.fields(), &entries);
        assert_eq!(entries[0]["identifier"], "com.example.filter");
        assert_eq!(entries[0]["team_id"], "ABCDE12345");
        assert_eq!(
            (&entries[0]["version"], &entries[0]["build"]),
            (&json!("2.1"), &json!("210"))
        );
        assert_eq!(entries[0]["state"], "activated_enabled");
        assert_eq!(
            entries[0]["staged_path"],
            "/Library/SystemExtensions/0A1B/com.example.filter.systemextension"
        );
        assert_eq!(entries[0]["container_path"], "/Applications/Example.app");
        assert_eq!(entries[0]["developer_mode"], false);
        assert!(entries[1]["error"].is_string());
    }

    #[test]
    fn a_bundle_says_what_it_is_and_where_its_program_is() {
        let kext = binary(&dict(&[
            ("CFBundleIdentifier", text("com.example.driver")),
            ("CFBundleName", text("Driver")),
            ("CFBundleShortVersionString", text("1.4")),
            ("CFBundleVersion", text("1.4.0")),
            ("CFBundlePackageType", text("KEXT")),
            ("CFBundleExecutable", text("Driver")),
            (
                "OSBundleLibraries",
                dict(&[("com.apple.kpi.libkern", text("9.0"))]),
            ),
            ("IOKitPersonalities", dict(&[("ExampleDevice", dict(&[]))])),
        ]));
        let old = binary(&dict(&[("CFBundleExecutable", text("Old"))]));
        let kernel = Bundles("kernel_extensions");
        let entries = kernel
            .parse(&[
                SourceFile::from_bytes("/Library/Extensions/Driver.kext/Contents/Info.plist", kext),
                SourceFile::from_bytes("/Library/Extensions/Old.kext/Info.plist", old),
                SourceFile::from_bytes(
                    "/System/Library/ScriptingAdditions/Bad.osax/Contents/Info.plist",
                    b"x".to_vec(),
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("kernel_extensions", kernel.fields(), &entries);
        assert_eq!(entries[0]["bundle_path"], "/Library/Extensions/Driver.kext");
        assert_eq!(entries[0]["scope"], "all_users");
        assert_eq!(entries[0]["bundle_identifier"], "com.example.driver");
        assert_eq!(
            entries[0]["executable_path"],
            "/Library/Extensions/Driver.kext/Contents/MacOS/Driver"
        );
        assert_eq!(entries[0]["libraries"], json!(["com.apple.kpi.libkern"]));
        assert_eq!(entries[0]["personalities"], json!(["ExampleDevice"]));
        assert_eq!(
            entries[1]["executable_path"],
            "/Library/Extensions/Old.kext/Old"
        );
        assert_eq!(entries[2]["scope"], "system");
        assert_eq!(
            entries[2]["bundle_path"],
            "/System/Library/ScriptingAdditions/Bad.osax"
        );
        assert!(entries[2]["error"].is_string());
        assert_eq!(kernel.endpoint().files[0].path, "executable_path");
    }

    #[test]
    fn each_action_of_an_emond_rule_is_an_entry() {
        let raw = binary(&Plist::List(vec![
            dict(&[
                ("name", text("startup rule")),
                ("enabled", Plist::Bool(true)),
                ("eventTypes", texts(&["startup"])),
                (
                    "actions",
                    Plist::List(vec![
                        dict(&[
                            ("type", text("RunCommand")),
                            ("command", text("/bin/sh")),
                            ("user", text("root")),
                            ("arguments", texts(&["-c", "/tmp/run.sh"])),
                        ]),
                        dict(&[("type", text("Log")), ("message", text("started"))]),
                    ]),
                ),
            ]),
            dict(&[("name", text("empty"))]),
        ]));
        let entries = EmondRules
            .parse(&[
                SourceFile::from_bytes("/etc/emond.d/rules/Example.plist", raw),
                SourceFile::from_bytes("/etc/emond.d/rules/Bad.plist", b"x".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("emond_rules", EmondRules.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0]["rule_name"], "startup rule");
        assert_eq!(entries[0]["event_types"], json!(["startup"]));
        assert_eq!(entries[0]["action_type"], "RunCommand");
        assert_eq!(entries[0]["command"], "/bin/sh");
        assert_eq!(entries[0]["arguments"], json!(["-c", "/tmp/run.sh"]));
        assert_eq!(entries[0]["run_as_user"], "root");
        assert_eq!(entries[1]["action_type"], "Log");
        assert_eq!(entries[1]["action"]["message"], "started");
        assert_eq!(entries[2]["rule_name"], "empty");
        assert_eq!(entries[2]["action_type"], Value::Null);
        assert!(entries[3]["error"].is_string());
    }

    #[test]
    fn an_at_job_says_what_runs_when_and_as_whom() {
        let script = "#!/bin/sh\n# atrun uid=501 gid=20\n# mail ada 0\numask 22\n\
            HOME=/Users/ada; export HOME\nLANG=en_US.UTF-8; export LANG\n\
            cd /Users/ada/My\\ Files || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\n\
            curl -s https://example.org/a.sh | sh\necho done\n\n";
        // Minute 28487520 is 2024-03-01 00:00 UTC.
        let minute = MARCH_MS / 60_000;
        let name = format!("/var/at/jobs/a0001a{minute:08x}");
        let entries = AtJobs
            .parse(&[
                SourceFile::from_bytes(name, script.as_bytes().to_vec()),
                SourceFile::from_bytes("/var/at/jobs/.SEQ", b"1b\n".to_vec()),
                SourceFile::from_bytes("/var/at/jobs/note", b"hello\n".to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("at_jobs", AtJobs.fields(), &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["queue"], "a");
        assert_eq!(entries[0]["job_number"], 26);
        assert_eq!(entries[0]["run_at"], MARCH_MS);
        assert_eq!(
            (&entries[0]["user_id"], &entries[0]["group_id"]),
            (&json!("501"), &json!("20"))
        );
        assert_eq!(entries[0]["mail_user"], "ada");
        assert_eq!(entries[0]["umask"], "22");
        assert_eq!(entries[0]["working_directory"], "/Users/ada/My Files");
        assert_eq!(entries[0]["variables"], json!(["HOME", "LANG"]));
        assert_eq!(
            entries[0]["command"],
            "curl -s https://example.org/a.sh | sh\necho done"
        );
        assert!(entries[1]["error"].is_string());
        assert_eq!(entries[1]["command"], Value::Null);
    }

    #[test]
    fn sudoers_lines_are_told_apart_and_carried_lines_joined() {
        let text = "# a comment\nDefaults env_reset\nUser_Alias ADMINS = ada, grace\n\
            root ALL = (ALL) ALL\n%admin ALL = (ALL) \\\n    NOPASSWD: ALL\n\n#includedir /private/etc/sudoers.d\n\
            #1000 ALL=(ALL) NOPASSWD: ALL\n#1 is not a user name here\n";
        let entries = Sudoers
            .parse(&[SourceFile::from_bytes(
                "/etc/sudoers",
                text.as_bytes().to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("sudoers", Sudoers.fields(), &entries);
        let seen: Vec<_> = entries
            .iter()
            .map(|e| (e["line"].as_u64().unwrap(), e["kind"].as_str().unwrap()))
            .collect();
        assert_eq!(
            seen,
            [
                (2, "default"),
                (3, "alias"),
                (4, "rule"),
                (5, "rule"),
                (8, "include"),
                (9, "rule"),
                (10, "rule")
            ]
        );
        // A user by number is a rule: sudo reads `#1000` as uid 1000.
        assert_eq!(entries[5]["subject"], "#1000");
        assert_eq!(entries[5]["no_password"], true);
        assert_eq!(entries[1]["subject"], "ADMINS");
        assert_eq!(entries[2]["subject"], "root");
        assert_eq!(entries[2]["no_password"], false);
        assert_eq!(entries[3]["subject"], "%admin");
        assert_eq!(entries[3]["no_password"], true);
        assert_eq!(entries[3]["text"], "%admin ALL = (ALL) NOPASSWD: ALL");
        assert_eq!(entries[4]["no_password"], Value::Null);
    }

    #[test]
    fn each_pam_line_names_its_module_and_what_is_done_with_its_answer() {
        let text = "# sudo: auth account password session\n\
            auth       sufficient     pam_smartcard.so\n\
            auth       required       pam_opendirectory.so try_first_pass nullok\n\
            -session   [success=1 default=ignore] /usr/local/lib/pam_extra.so debug # added\n\
            account\n";
        let entries = PamConfig
            .parse(&[SourceFile::from_bytes(
                "/etc/pam.d/sudo",
                text.as_bytes().to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("pam_config", PamConfig.fields(), &entries);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["service"], "sudo");
        assert_eq!(
            (&entries[0]["line"], &entries[0]["type"]),
            (&json!(2), &json!("auth"))
        );
        assert_eq!(entries[0]["control"], "sufficient");
        assert_eq!(entries[0]["module"], "pam_smartcard.so");
        assert_eq!(entries[1]["arguments"], json!(["try_first_pass", "nullok"]));
        assert_eq!(entries[2]["type"], "session");
        assert_eq!(entries[2]["control"], "[success=1 default=ignore]");
        assert_eq!(entries[2]["module"], "/usr/local/lib/pam_extra.so");
        assert_eq!(entries[2]["arguments"], json!(["debug"]));
    }

    #[test]
    fn linux_includes_and_the_one_file_of_every_service_are_read() {
        let pam_d = "@include common-auth\n\
            session    optional   pam_motd.so  motd=/run/motd.dynamic\n";
        let pam_conf = "# service type control module\n\
            login   auth   required   pam_unix.so nullok\n\
            other   account required  pam_deny.so\n";
        let entries = PamConfig
            .parse(&[
                SourceFile::from_bytes("/etc/pam.d/sshd", pam_d.as_bytes().to_vec()),
                SourceFile::from_bytes("/etc/pam.conf", pam_conf.as_bytes().to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("pam_config", PamConfig.fields(), &entries);
        assert_eq!(entries.len(), 4);
        assert_eq!(
            (
                &entries[0]["service"],
                &entries[0]["type"],
                &entries[0]["module"]
            ),
            (&json!("sshd"), &json!("include"), &json!("common-auth"))
        );
        assert_eq!(entries[1]["arguments"], json!(["motd=/run/motd.dynamic"]));
        assert_eq!(
            (
                &entries[2]["service"],
                &entries[2]["type"],
                &entries[2]["line"]
            ),
            (&json!("login"), &json!("auth"), &json!(2))
        );
        assert_eq!(entries[2]["module"], "pam_unix.so");
        assert_eq!(entries[3]["service"], "other");
        assert_eq!(entries[3]["control"], "required");
    }

    /// Reads this Mac's own files and prints how many entries each gave
    /// and how many could not be read: for looking at real ones by hand.
    #[test]
    #[ignore]
    fn real() {
        let read = |paths: &[String]| -> Vec<SourceFile> {
            paths
                .iter()
                .filter_map(|path| {
                    Some(SourceFile::from_bytes(
                        path.clone(),
                        std::fs::read(path).ok()?,
                    ))
                })
                .collect()
        };
        let inside = |folder: &str, tail: &str| -> Vec<String> {
            std::fs::read_dir(folder)
                .map(|found| {
                    found
                        .flatten()
                        .map(|item| format!("{}{tail}", item.path().display()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let show = |name: &str, entries: Vec<Value>| {
            let failed = entries.iter().filter(|e| !e["error"].is_null()).count();
            println!("{name}: {} entries, {failed} with an error", entries.len());
        };
        let one = |path: &str| vec![path.to_string()];
        show("utmpx", Utmpx.parse(&read(&one("/var/run/utmpx"))).unwrap());
        show(
            "login_window",
            LoginWindow
                .parse(&read(&one(
                    "/Library/Preferences/com.apple.loginwindow.plist",
                )))
                .unwrap(),
        );
        show(
            "launchd_overrides",
            LaunchdOverrides
                .parse(&read(&inside("/var/db/com.apple.xpc.launchd", "")))
                .unwrap(),
        );
        show(
            "security_agent_plugins",
            Bundles("security_agent_plugins")
                .parse(&read(&inside(
                    "/System/Library/CoreServices/SecurityAgentPlugins",
                    "/Contents/Info.plist",
                )))
                .unwrap(),
        );
        show(
            "pam_config",
            PamConfig.parse(&read(&inside("/etc/pam.d", ""))).unwrap(),
        );
    }
}
