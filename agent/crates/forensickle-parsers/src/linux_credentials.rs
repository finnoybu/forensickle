//! The files command-line tools keep a person's sign-ins and keys in:
//! cloud providers' tools, container registries, Git, package registries
//! and GnuPG (`credential_files`). Each holds what an intruder who had the
//! account could take to reach further, and what an examiner asks of it is
//! which accounts and places the person could reach, and with what.
//!
//! Every file gives a `file` entry: its `sha256`, and the file whole in
//! `text` where it is text (`is_text`). What it holds is then given an
//! entry for each sign-in or key in it (`credential`), as stored, secrets
//! included:
//!   `section`      the profile, context, registry, host or account it is
//!                  filed under
//!   `host`         where it signs in to: a registry, a server, a URL
//!   `login`        the account, key ID or user name
//!   `secret_kind`  the name the file gives the secret (`aws_secret_access_key`,
//!                  `token`, `password`, `refresh_token`, `private_key`...)
//!   `secret`       the secret as stored; a registry's `auth` is given
//!                  decoded, with the login apart
//!   `expires`      where the file says when it stops working
//!   `settings`     everything filed with it, as stored
//!
//! By `tool`:
//!   `aws`        `~/.aws/credentials` and `config`, a section each; the
//!                single sign-on and command-line caches, an entry each
//!   `gcloud`     `credentials.db` and `access_tokens.db`, a row each; the
//!                application default credentials and the service account
//!                keys gcloud keeps for each account (`login` is the account
//!                the folder is named for); its configurations, a section each
//!   `azure`      MSAL's token cache, a token or account each; the
//!                subscriptions in `azureProfile.json`; the service
//!                principals' secrets, and the older `accessTokens.json`
//!   `kubectl`    `~/.kube/config`, and the cluster's own kubeconfigs
//!                (k3s's and RKE2's, kubeadm's `/etc/kubernetes/*.conf`,
//!                its administrator's among them): each user, cluster
//!                and context
//!                (`settings.current` marks the one in use)
//!   `docker`, `containers` (Podman, Buildah, Skopeo): each registry
//!                signed in to, and each credential helper named
//!   `git`        `.git-credentials`, a URL a line
//!   `netrc`      `.netrc`, a machine each
//!   `npm`, `pypi`, `cargo`, `gh`, `terraform`: each registry or host's
//!                token or password
//!   `rclone`     each remote of `rclone.conf`: its storage, where it
//!                is, the account, and its password (shown as `rclone
//!                reveal` would; `settings` keeps it as stored) or token.
//!                A configuration encrypted with a password of its own
//!                has the file entry only
//!   `tomcat`     each account of `tomcat-users.xml`: its name, its
//!                password as stored (plain, or a digest where the
//!                server is set to keep one) and its roles, which
//!                `section` gives
//!   `wordpress`  `wp-config.php` (and Debian's `/etc/wordpress/
//!                config-*.php`): the database it signs in to, the
//!                account and the password, with every `define` of the
//!                file in `settings`, the keys and salts among them
//!   `gnupg`      the private keys, key rings and trust database: the
//!                file entry only, with what is text given whole
//!
//! `~/.kube/config` and `gh`'s `hosts.yml` are YAML; what is read of them
//! is YAML as tools write it (blocks, lists and maps in brackets, anchors
//! named but not followed). One that cannot be read so still has its
//! `file` entry, whole, with the `error`.
//!
//! A file under `/run/user/<uid>/` is a person's by that number; the
//! `username` is left empty there.
//!
//! These results hold live sign-ins: guard them as the files.
//! Times are UTC epoch ms.

use std::collections::BTreeMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::mac_startup::{begin, file_name};
use crate::sqlite::Database;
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
    "record",
    "tool",
    "section",
    "host",
    "login",
    "secret_kind",
    "secret",
    "expires",
    "settings",
    "sha256",
    "is_text",
    "text",
    "error",
];

type Entries = Vec<Value>;

pub struct CredentialFiles;

impl Parser for CredentialFiles {
    fn artifact_id(&self) -> &'static str {
        "credential_files"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        crate::drive_paths::with_slashes(sources, &[], read_all)
    }
}

fn read_all(sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
    let mut entries = Vec::new();
    let mut databases = Vec::new();
    for source in sources {
        let tool = tool(&source.original_path);
        let mut file = begin(source, FIELDS);
        file.insert("record".into(), json!("file"));
        file.insert("tool".into(), json!(tool));
        let bytes = match source.whole() {
            Ok(bytes) => bytes.into_owned(),
            Err(error) => {
                file.insert("error".into(), json!(error.to_string()));
                entries.push(Value::Object(file));
                continue;
            }
        };
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        file.insert("sha256".into(), json!(digest));
        if file.get("file_size").is_none_or(Value::is_null) {
            file.insert("file_size".into(), json!(bytes.len()));
        }
        if bytes.starts_with(b"SQLite format 3\0") {
            file.insert("is_text".into(), json!(false));
            entries.push(Value::Object(file));
            if tool == Some("gcloud") {
                databases.push(source.clone());
            }
            continue;
        }
        if crate::sqlite::is_side_file(&source.original_path) {
            file.insert("is_text".into(), json!(false));
            databases.push(source.clone());
            entries.push(Value::Object(file));
            continue;
        }
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => {
                file.insert("is_text".into(), json!(false));
                entries.push(Value::Object(file));
                continue;
            }
        };
        file.insert("is_text".into(), json!(true));
        file.insert("text".into(), json!(text));
        let new = |section: Option<&str>| {
            let mut entry = begin(source, FIELDS);
            entry.insert("record".into(), json!("credential"));
            entry.insert("tool".into(), json!(tool));
            entry.insert("section".into(), json!(section));
            entry
        };
        let mut found = Vec::new();
        let read = read_text(tool, &source.original_path, &text, &new, &mut found);
        if let Err(why) = read {
            file.insert("error".into(), json!(why));
        }
        entries.push(Value::Object(file));
        entries.extend(found);
    }
    for (source, opened) in crate::browser::databases(&databases)? {
        match opened {
            Ok(database) => gcloud_database(source, &database, &mut entries),
            Err(why) => {
                let mut entry = begin(source, FIELDS);
                entry.insert("record".into(), json!("credential"));
                entry.insert("tool".into(), json!("gcloud"));
                entry.insert("error".into(), json!(why.to_string()));
                entries.push(Value::Object(entry));
            }
        }
    }
    Ok(entries)
}

/// Which tool keeps a file, by where it is: by the tool's own folder in
/// the home, so that an account named `gh` or `gcloud` is not taken for it.
fn tool(path: &str) -> Option<&'static str> {
    let name = file_name(path);
    // On Windows some of the tools keep their folder in the profile's
    // roaming application data, under a name without the dot.
    let roaming = |folder: &str| {
        path.to_ascii_lowercase()
            .contains(&format!("/appdata/roaming/{folder}/"))
    };
    Some(if path.contains("/.aws/") {
        "aws"
    } else if path.contains("/.config/gcloud/") || roaming("gcloud") {
        "gcloud"
    } else if path.contains("/.azure/") {
        "azure"
    } else if path.contains("/.kube/")
        || path.ends_with("/rancher/k3s/k3s.yaml")
        || path.ends_with("/rancher/rke2/rke2.yaml")
        || path.starts_with("/etc/kubernetes/") && path.ends_with(".conf")
    {
        "kubectl"
    } else if path.contains("/.docker/") {
        "docker"
    } else if path.contains("/containers/") && name == "auth.json" {
        "containers"
    } else if name == ".git-credentials" || path.ends_with("/git/credentials") {
        "git"
    } else if name == ".netrc" || name == "_netrc" {
        "netrc"
    } else if name == ".npmrc" {
        "npm"
    } else if name == ".pypirc" {
        "pypi"
    } else if path.contains("/.cargo/") {
        "cargo"
    } else if path.contains("/.config/gh/") || roaming("github cli") {
        "gh"
    } else if path.contains("/.gnupg/") || roaming("gnupg") {
        "gnupg"
    } else if path.contains("/.terraform.d/") || roaming("terraform.d") {
        "terraform"
    } else if name == "rclone.conf" || name == ".rclone.conf" {
        "rclone"
    } else if name == "tomcat-users.xml" {
        "tomcat"
    } else if name == "wp-config.php"
        || path.starts_with("/etc/wordpress/") && name.starts_with("config-")
    {
        "wordpress"
    } else {
        return None;
    })
}

type New<'a> = dyn Fn(Option<&str>) -> Map<String, Value> + 'a;

fn read_text(
    tool: Option<&str>,
    path: &str,
    text: &str,
    new: &New,
    out: &mut Entries,
) -> Result<(), String> {
    let name = file_name(path);
    match tool {
        Some("aws") if name == "credentials" || name == "config" => {
            ini(
                text,
                new,
                out,
                &["aws_access_key_id", "sso_account_id"],
                &["aws_secret_access_key", "aws_session_token"],
            );
            Ok(())
        }
        Some("aws") if name.ends_with(".json") => aws_cache(&json_of(text)?, new, out),
        Some("gcloud") => {
            let from = out.len();
            if name.ends_with(".json") {
                google_key(&json_of(text)?, new, out);
            } else {
                // The configurations, and the Boto files gcloud writes for
                // gsutil, are INI.
                ini(
                    text,
                    new,
                    out,
                    &["account", "gs_service_client_id"],
                    &["gs_oauth2_refresh_token"],
                );
            }
            // What gcloud keeps for an account is in a folder named for it.
            let account = path
                .split_once("/legacy_credentials/")
                .and_then(|(_, rest)| rest.split_once('/'))
                .map(|(account, _)| account);
            if let Some(account) = account {
                for entry in &mut out[from..] {
                    entry["login"] = json!(account);
                }
            }
            Ok(())
        }
        Some("azure") => azure(name, &json_of(text)?, new, out),
        Some("kubectl") => kube(&yaml(text)?, new, out),
        Some("docker") | Some("containers") => {
            registries(&json_of(text)?, new, out);
            Ok(())
        }
        Some("git") => {
            git(text, new, out);
            Ok(())
        }
        Some("netrc") => {
            netrc(text, new, out);
            Ok(())
        }
        Some("npm") => {
            npm(text, new, out);
            Ok(())
        }
        Some("pypi") => {
            ini(text, new, out, &["username"], &["password"]);
            Ok(())
        }
        Some("cargo") => {
            ini(text, new, out, &[], &["token", "secret-key"]);
            Ok(())
        }
        Some("gh") => gh(&yaml(text)?, new, out),
        Some("terraform") => {
            terraform(&json_of(text)?, new, out);
            Ok(())
        }
        Some("rclone") => rclone(text, new, out),
        Some("tomcat") => tomcat(text, new, out),
        Some("wordpress") => {
            wordpress(text, new, out);
            Ok(())
        }
        _ => Ok(()),
    }
}

fn json_of(text: &str) -> Result<Value, String> {
    // Azure's files begin with a byte order mark.
    serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|error| format!("not JSON: {error}"))
}

fn text(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// The first of `names` the object has, and its value.
fn first(object: &Value, names: &[&str]) -> Option<(String, String)> {
    names.iter().find_map(|name| {
        text(object.get(*name))
            .filter(|value| !value.is_empty())
            .map(|value| (name.to_string(), value))
    })
}

fn put(entry: &mut Map<String, Value>, name: &str, value: impl Into<Value>) {
    entry.insert(name.into(), value.into());
}

/// A time written as text, or as seconds since 1970 in a number or text.
fn when(value: Option<&Value>) -> Option<i64> {
    let value = value?;
    if let Some(seconds) = value.as_i64() {
        return Some(seconds * 1000);
    }
    let text = value.as_str()?;
    if let Ok(seconds) = text.parse::<i64>() {
        return Some(seconds * 1000);
    }
    crate::docker::time(value)
}

fn secret(entry: &mut Map<String, Value>, found: Option<(String, String)>) {
    if let Some((kind, value)) = found {
        put(entry, "secret_kind", kind);
        put(entry, "secret", value);
    }
}

// ------------------------------------------------------ web applications

/// Tomcat's accounts: each `user` of `tomcat-users.xml`, with the roles
/// it holds. One with `manager-gui` or `manager-script` can put an
/// application of its own on the server.
fn tomcat(text: &str, new: &New, out: &mut Entries) -> Result<(), String> {
    let document = roxmltree::Document::parse(text).map_err(|error| format!("not XML: {error}"))?;
    for user in document
        .descendants()
        .filter(|node| node.tag_name().name() == "user")
    {
        let roles = user.attribute("roles");
        let mut entry = new(roles);
        // Tomcat before 7 named the attribute `name`.
        if let Some(login) = user.attribute("username").or(user.attribute("name")) {
            put(&mut entry, "login", login);
        }
        if let Some(password) = user.attribute("password") {
            put(&mut entry, "secret_kind", "password");
            put(&mut entry, "secret", password);
        }
        let settings: Map<String, Value> = user
            .attributes()
            .map(|attribute| (attribute.name().to_string(), json!(attribute.value())))
            .collect();
        put(&mut entry, "settings", Value::Object(settings));
        out.push(Value::Object(entry));
    }
    Ok(())
}

/// The text between the first pair of quotes in `text`, and what follows.
fn quoted(text: &str) -> Option<(String, &str)> {
    let start = text.find(['\'', '"'])?;
    let quote = text[start..].chars().next()?;
    let mut value = String::new();
    let mut chars = text[start + 1..].char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                if let Some((_, next)) = chars.next() {
                    value.push(next);
                }
            }
            c if c == quote => return Some((value, &text[start + at + 2..])),
            c => value.push(c),
        }
    }
    None
}

/// WordPress's settings: the database it signs in to, as one entry, with
/// every `define` of the file beside it. The keys and salts among them
/// are what its sign-in cookies are made with.
fn wordpress(text: &str, new: &New, out: &mut Entries) {
    let mut settings = Map::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with("//") || line.starts_with('*') || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("define") {
            let Some((name, rest)) = quoted(rest) else {
                continue;
            };
            let rest = rest.trim_start().trim_start_matches(',').trim_start();
            let value = match quoted(rest) {
                Some((value, _)) if rest.starts_with(['\'', '"']) => json!(value),
                // A value that is not text: `true`, a number, an expression.
                _ => json!(rest.split(')').next().unwrap_or(rest).trim()),
            };
            settings.insert(name, value);
        } else if let Some(rest) = line.strip_prefix("$table_prefix") {
            if let Some((prefix, _)) = quoted(rest) {
                settings.insert("table_prefix".into(), json!(prefix));
            }
        }
    }
    if settings.is_empty() {
        return;
    }
    let said = |name: &str| {
        settings
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let mut entry = new(said("DB_NAME").as_deref());
    if let Some(host) = said("DB_HOST") {
        put(&mut entry, "host", host);
    }
    if let Some(login) = said("DB_USER") {
        put(&mut entry, "login", login);
    }
    if let Some(password) = said("DB_PASSWORD") {
        put(&mut entry, "secret_kind", "DB_PASSWORD");
        put(&mut entry, "secret", password);
    }
    put(&mut entry, "settings", Value::Object(settings));
    out.push(Value::Object(entry));
}

// ------------------------------------------------------------------- INI

/// Each `[section]` of an INI file, with the keys under it. Keys before
/// any section are given under none. A line indented under a key with an
/// empty value (AWS's `s3 =` and the like) is kept with its own key.
fn ini(text: &str, new: &New, out: &mut Entries, logins: &[&str], secrets: &[&str]) {
    let mut sections: Vec<(Option<String>, Map<String, Value>)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().trim_matches('"');
            sections.push((Some(name.to_string()), Map::new()));
            continue;
        }
        let Some((key, value)) = line.split_once('=').or_else(|| line.split_once(':')) else {
            continue;
        };
        if sections.is_empty() {
            sections.push((None, Map::new()));
        }
        let value = unquote(value.trim());
        let settings = &mut sections.last_mut().expect("one at least").1;
        settings.insert(key.trim().to_string(), json!(value));
    }
    for (name, settings) in sections {
        let object = Value::Object(settings);
        let mut entry = new(name.as_deref());
        if let Some((_, login)) = first(&object, logins) {
            put(&mut entry, "login", login);
        }
        secret(&mut entry, first(&object, secrets));
        put(&mut entry, "settings", object);
        out.push(Value::Object(entry));
    }
}

/// A TOML or INI value in quotes, without them.
fn unquote(value: &str) -> String {
    let quoted = value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')));
    if quoted {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    }
}

// ------------------------------------------------------------------- AWS

/// The single sign-on cache's token, or the command line's cached role.
fn aws_cache(value: &Value, new: &New, out: &mut Entries) -> Result<(), String> {
    let mut entry = new(None);
    if let Some(credentials) = value.get("Credentials") {
        if let Some((_, login)) = first(credentials, &["AccessKeyId"]) {
            put(&mut entry, "login", login);
        }
        secret(
            &mut entry,
            first(credentials, &["SecretAccessKey", "SessionToken"]),
        );
        put(
            &mut entry,
            "expires",
            json!(when(credentials.get("Expiration"))),
        );
    } else {
        if let Some((_, host)) = first(value, &["startUrl"]) {
            put(&mut entry, "host", host);
        }
        if let Some((_, login)) = first(value, &["clientId"]) {
            put(&mut entry, "login", login);
        }
        secret(
            &mut entry,
            first(value, &["accessToken", "refreshToken", "clientSecret"]),
        );
        put(&mut entry, "expires", json!(when(value.get("expiresAt"))));
    }
    put(&mut entry, "settings", value.clone());
    out.push(Value::Object(entry));
    Ok(())
}

// ---------------------------------------------------------------- Google

/// An application default credential, or a service account's key.
fn google_key(value: &Value, new: &New, out: &mut Entries) {
    let section = text(value.get("type"));
    let mut entry = new(section.as_deref());
    if let Some((_, login)) = first(
        value,
        &[
            "client_email",
            "account",
            "client_id",
            "service_account_impersonation_url",
        ],
    ) {
        put(&mut entry, "login", login);
    }
    if let Some((_, host)) = first(value, &["token_uri", "audience"]) {
        put(&mut entry, "host", host);
    }
    secret(
        &mut entry,
        first(value, &["private_key", "refresh_token", "client_secret"]),
    );
    put(&mut entry, "settings", value.clone());
    out.push(Value::Object(entry));
}

/// gcloud's own databases: the credential kept for each account, and the
/// access tokens it has been given.
fn gcloud_database(source: &SourceFile, database: &Database, out: &mut Entries) {
    let new = |section: &str| {
        let mut entry = begin(source, FIELDS);
        put(&mut entry, "record", "credential");
        put(&mut entry, "tool", "gcloud");
        put(&mut entry, "section", section);
        entry
    };
    if database.has_table("credentials") {
        let _ = database.rows("credentials", &mut |_, row| {
            let mut entry = new("credentials");
            put(&mut entry, "login", json!(row.string("account_id")));
            let stored = row.string("value").unwrap_or_default();
            match serde_json::from_str::<Value>(&stored) {
                Ok(value) => {
                    secret(
                        &mut entry,
                        first(&value, &["private_key", "refresh_token", "client_secret"]),
                    );
                    if let Some((_, host)) = first(&value, &["token_uri"]) {
                        put(&mut entry, "host", host);
                    }
                    put(&mut entry, "settings", value);
                }
                Err(_) => {
                    put(&mut entry, "secret_kind", "value");
                    put(&mut entry, "secret", stored);
                }
            }
            out.push(Value::Object(entry));
            Ok(())
        });
    }
    if database.has_table("access_tokens") {
        let _ = database.rows("access_tokens", &mut |_, row| {
            let mut entry = new("access_tokens");
            put(&mut entry, "login", json!(row.string("account_id")));
            put(&mut entry, "secret_kind", "access_token");
            put(&mut entry, "secret", json!(row.string("access_token")));
            let expiry = row.string("token_expiry");
            put(
                &mut entry,
                "expires",
                json!(expiry.as_deref().and_then(utc)),
            );
            let mut settings = Map::new();
            for column in ["token_expiry", "rapt_token", "id_token"] {
                settings.insert(column.into(), json!(row.string(column)));
            }
            put(&mut entry, "settings", Value::Object(settings));
            out.push(Value::Object(entry));
            Ok(())
        });
    }
}

/// A time gcloud wrote without a zone, which it keeps in UTC.
fn utc(text: &str) -> Option<i64> {
    crate::ai_tools::written_time(text)
        .or_else(|| crate::ai_tools::written_time(&format!("{text}Z")))
}
// ----------------------------------------------------------------- Azure

fn azure(name: &str, value: &Value, new: &New, out: &mut Entries) -> Result<(), String> {
    match name {
        "msal_token_cache.json" => {
            // MSAL keeps each kind of thing under its own key, each item
            // under a key of its own making.
            for (kind, items) in value.as_object().into_iter().flatten() {
                for (_, item) in items.as_object().into_iter().flatten() {
                    let mut entry = new(Some(kind));
                    if let Some((_, host)) = first(item, &["environment"]) {
                        put(&mut entry, "host", host);
                    }
                    if let Some((_, login)) =
                        first(item, &["username", "home_account_id", "client_id"])
                    {
                        put(&mut entry, "login", login);
                    }
                    if let Some(found) = text(item.get("secret")) {
                        let kind =
                            text(item.get("credential_type")).unwrap_or_else(|| "secret".into());
                        secret(&mut entry, Some((kind, found)));
                    }
                    put(&mut entry, "expires", json!(when(item.get("expires_on"))));
                    put(&mut entry, "settings", item.clone());
                    out.push(Value::Object(entry));
                }
            }
        }
        "azureProfile.json" => {
            for subscription in value
                .get("subscriptions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let section = text(subscription.get("name"));
                let mut entry = new(section.as_deref());
                if let Some((_, host)) = first(subscription, &["environmentName"]) {
                    put(&mut entry, "host", host);
                }
                let user = subscription.get("user").cloned().unwrap_or(Value::Null);
                if let Some((_, login)) = first(&user, &["name"]) {
                    put(&mut entry, "login", login);
                }
                put(&mut entry, "settings", subscription.clone());
                out.push(Value::Object(entry));
            }
        }
        _ => {
            // The service principals' secrets, and the older token list:
            // each a list of objects.
            for item in value.as_array().into_iter().flatten() {
                let mut entry = new(None);
                if let Some((_, host)) = first(item, &["_authority", "tenant"]) {
                    put(&mut entry, "host", host);
                }
                if let Some((_, login)) =
                    first(item, &["userId", "servicePrincipalId", "client_id"])
                {
                    put(&mut entry, "login", login);
                }
                secret(
                    &mut entry,
                    first(
                        item,
                        &[
                            "client_secret",
                            "accessToken",
                            "refreshToken",
                            "certificate",
                        ],
                    ),
                );
                put(&mut entry, "expires", json!(when(item.get("expiresOn"))));
                put(&mut entry, "settings", item.clone());
                out.push(Value::Object(entry));
            }
        }
    }
    Ok(())
}

// --------------------------------------------------------------- kubectl

fn kube(config: &Value, new: &New, out: &mut Entries) -> Result<(), String> {
    let current = text(config.get("current-context"));
    for (list, inner) in [
        ("users", "user"),
        ("clusters", "cluster"),
        ("contexts", "context"),
    ] {
        for item in config
            .get(list)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let section = text(item.get("name"));
            let mut entry = new(section.as_deref());
            let mut body = item.get(inner).cloned().unwrap_or(Value::Null);
            match inner {
                "user" => {
                    if let Some((_, login)) = first(&body, &["username", "as"]) {
                        put(&mut entry, "login", login);
                    }
                    secret(
                        &mut entry,
                        first(
                            &body,
                            &[
                                "token",
                                "password",
                                "client-key-data",
                                "client-key",
                                "tokenFile",
                            ],
                        ),
                    );
                }
                "cluster" => {
                    if let Some((_, host)) = first(&body, &["server"]) {
                        put(&mut entry, "host", host);
                    }
                }
                _ => {
                    if let Some((_, login)) = first(&body, &["user"]) {
                        put(&mut entry, "login", login);
                    }
                    if let Some(object) = body.as_object_mut() {
                        let is = current.is_some() && current == section;
                        object.insert("current".into(), json!(is));
                    }
                }
            }
            let mut settings = Map::new();
            settings.insert("kind".into(), json!(inner));
            if let Value::Object(fields) = body {
                settings.extend(fields);
            }
            put(&mut entry, "settings", Value::Object(settings));
            out.push(Value::Object(entry));
        }
    }
    if !config.is_object() && !config.is_null() {
        return Err("not a kubeconfig".into());
    }
    Ok(())
}

// ------------------------------------------------------------ registries

/// Docker's `config.json` and the containers tools' `auth.json`: each
/// registry signed in to, and each credential helper named.
fn registries(value: &Value, new: &New, out: &mut Entries) {
    for (registry, item) in value
        .get("auths")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let mut entry = new(Some(registry));
        put(&mut entry, "host", registry.as_str());
        let auth = text(item.get("auth")).filter(|auth| !auth.is_empty());
        let decoded = auth
            .as_deref()
            .and_then(crate::timeline::base64)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        match decoded.as_deref().and_then(|pair| pair.split_once(':')) {
            Some((login, password)) => {
                put(&mut entry, "login", login);
                put(&mut entry, "secret_kind", "password");
                put(&mut entry, "secret", password);
            }
            None => {
                if let Some((_, login)) = first(item, &["username"]) {
                    put(&mut entry, "login", login);
                }
                secret(
                    &mut entry,
                    first(
                        item,
                        &["identitytoken", "registrytoken", "password", "auth"],
                    ),
                );
            }
        }
        put(&mut entry, "settings", item.clone());
        out.push(Value::Object(entry));
    }
    for (registry, helper) in value
        .get("credHelpers")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let mut entry = new(Some("credHelpers"));
        put(&mut entry, "host", registry.as_str());
        put(&mut entry, "settings", json!({ "helper": helper }));
        out.push(Value::Object(entry));
    }
    if let Some(store) = value.get("credsStore") {
        let mut entry = new(Some("credsStore"));
        put(&mut entry, "settings", json!({ "credsStore": store }));
        out.push(Value::Object(entry));
    }
}

// ------------------------------------------------------------------- Git

/// `.git-credentials`: a URL a line, the user and password in it.
fn git(text: &str, new: &New, out: &mut Entries) {
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut entry = new(None);
        let (scheme, rest) = line.split_once("://").unwrap_or(("", line));
        let (userinfo, place) = match rest.rsplit_once('@') {
            Some((userinfo, place)) if !userinfo.contains('/') => (Some(userinfo), place),
            _ => (None, rest),
        };
        let host = if scheme.is_empty() {
            place.to_string()
        } else {
            format!("{scheme}://{place}")
        };
        put(&mut entry, "host", host);
        if let Some(userinfo) = userinfo {
            let (login, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
            put(&mut entry, "login", crate::linux_files::percent(login));
            if !password.is_empty() {
                put(&mut entry, "secret_kind", "password");
                put(&mut entry, "secret", crate::linux_files::percent(password));
            }
        }
        put(&mut entry, "settings", json!({ "line": number + 1 }));
        out.push(Value::Object(entry));
    }
}

// ----------------------------------------------------------------- netrc

/// `.netrc`: words, read in pairs, a `machine` (or `default`) beginning
/// each. A `macdef` runs to the next empty line.
fn netrc(text: &str, new: &New, out: &mut Entries) {
    let mut machines: Vec<(Option<String>, Map<String, Value>)> = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let mut words = line.split_whitespace();
        while let Some(word) = words.next() {
            if word.starts_with('#') {
                break;
            }
            match word {
                "default" => machines.push((Some("default".into()), Map::new())),
                "machine" => {
                    let name = words.next().unwrap_or_default().to_string();
                    let mut settings = Map::new();
                    settings.insert("machine".into(), json!(name));
                    machines.push((Some(name), settings));
                }
                "macdef" => {
                    let name = words.next().unwrap_or_default().to_string();
                    let mut body = Vec::new();
                    for line in lines.by_ref() {
                        if line.trim().is_empty() {
                            break;
                        }
                        body.push(line);
                    }
                    if machines.is_empty() {
                        machines.push((None, Map::new()));
                    }
                    let settings = &mut machines.last_mut().expect("one at least").1;
                    settings.insert(format!("macdef {name}"), json!(body.join("\n")));
                    break;
                }
                key => {
                    let value = words.next().unwrap_or_default();
                    if machines.is_empty() {
                        machines.push((None, Map::new()));
                    }
                    let settings = &mut machines.last_mut().expect("one at least").1;
                    settings.insert(key.to_string(), json!(value));
                }
            }
        }
    }
    for (machine, settings) in machines {
        let object = Value::Object(settings);
        let mut entry = new(machine.as_deref());
        put(&mut entry, "host", json!(machine));
        if let Some((_, login)) = first(&object, &["login"]) {
            put(&mut entry, "login", login);
        }
        secret(&mut entry, first(&object, &["password", "account"]));
        put(&mut entry, "settings", object);
        out.push(Value::Object(entry));
    }
}

// ------------------------------------------------------------------- npm

/// `.npmrc`: a setting a line. One whose key is a registry's
/// (`//registry.npmjs.org/:_authToken`) is that registry's.
fn npm(text: &str, new: &New, out: &mut Entries) {
    let mut by_registry: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut general = Map::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), unquote(value.trim()));
        match key.rsplit_once(':') {
            Some((registry, name)) if registry.starts_with("//") => {
                by_registry
                    .entry(registry.to_string())
                    .or_default()
                    .insert(name.to_string(), json!(value));
            }
            _ => {
                general.insert(key.to_string(), json!(value));
            }
        }
    }
    for (registry, settings) in by_registry {
        let object = Value::Object(settings);
        let mut entry = new(Some(&registry));
        put(&mut entry, "host", registry.as_str());
        if let Some((_, login)) = first(&object, &["username", "email"]) {
            put(&mut entry, "login", login);
        }
        secret(
            &mut entry,
            first(
                &object,
                &["_authToken", "_auth", "_password", "certfile", "keyfile"],
            ),
        );
        put(&mut entry, "settings", object);
        out.push(Value::Object(entry));
    }
    if !general.is_empty() {
        let object = Value::Object(general);
        let mut entry = new(None);
        if let Some((_, host)) = first(&object, &["registry"]) {
            put(&mut entry, "host", host);
        }
        secret(
            &mut entry,
            first(&object, &["_authToken", "_auth", "_password"]),
        );
        put(&mut entry, "settings", object);
        out.push(Value::Object(entry));
    }
}

// -------------------------------------------------------- gh, Terraform

/// GitHub CLI's `hosts.yml`: each host, and each account kept for it.
fn gh(hosts: &Value, new: &New, out: &mut Entries) -> Result<(), String> {
    let Some(hosts) = hosts.as_object() else {
        return if hosts.is_null() {
            Ok(())
        } else {
            Err("not a list of hosts".into())
        };
    };
    for (host, item) in hosts {
        let mut entry = new(Some(host));
        put(&mut entry, "host", host.as_str());
        if let Some((_, login)) = first(item, &["user"]) {
            put(&mut entry, "login", login);
        }
        secret(&mut entry, first(item, &["oauth_token"]));
        put(&mut entry, "settings", item.clone());
        out.push(Value::Object(entry));
        for (user, account) in item
            .get("users")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let mut entry = new(Some(host));
            put(&mut entry, "host", host.as_str());
            put(&mut entry, "login", user.as_str());
            secret(&mut entry, first(account, &["oauth_token"]));
            put(&mut entry, "settings", account.clone());
            out.push(Value::Object(entry));
        }
    }
    Ok(())
}

/// Terraform's `credentials.tfrc.json`: a token for each host.
fn terraform(value: &Value, new: &New, out: &mut Entries) {
    for (host, item) in value
        .get("credentials")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let mut entry = new(Some(host));
        put(&mut entry, "host", host.as_str());
        secret(&mut entry, first(item, &["token"]));
        put(&mut entry, "settings", item.clone());
        out.push(Value::Object(entry));
    }
}

// ------------------------------------------------------------------ YAML

/// A line of YAML: how far in it starts, and what it says.
struct Line {
    indent: usize,
    text: String,
}

/// YAML as kubectl and gh write it: mappings and lists in blocks, plain
/// and quoted scalars, and `|` and `>` blocks of text. Values are given as
/// the text written (`null` and `~` as none). Flow collections other than
/// an empty `{}` or `[]` are given as written.
// ---------------------------------------------------------------- rclone

/// The key rclone hides its passwords with (`rclone obscure`). It is in
/// rclone's source: the hiding keeps a password from being read at a
/// glance, and is undone by `rclone reveal`.
const RCLONE_KEY: [u8; 32] = [
    0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d, 0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b,
    0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb, 0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38,
];

/// A password as `rclone obscure` wrote it, shown: base64 (for URLs) of a
/// 16-byte counter and the password in AES-256 counter mode.
fn rclone_reveal(obscured: &str) -> Option<String> {
    use aes::cipher::generic_array::GenericArray;
    use aes::cipher::{BlockEncrypt, KeyInit};
    let bytes = crate::timeline::base64(obscured)?;
    if bytes.len() < 16 {
        return None;
    }
    let cipher = aes::Aes256::new_from_slice(&RCLONE_KEY).ok()?;
    let mut counter: [u8; 16] = bytes[..16].try_into().ok()?;
    let mut plain = Vec::with_capacity(bytes.len() - 16);
    for chunk in bytes[16..].chunks(16) {
        let mut block = GenericArray::from(counter);
        cipher.encrypt_block(&mut block);
        plain.extend(chunk.iter().zip(block.iter()).map(|(c, k)| c ^ k));
        for byte in counter.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }
    String::from_utf8(plain).ok()
}

/// Each `[remote]`: `type` is its storage; the place, account and secret
/// are under the names its storage uses.
fn rclone(text: &str, new: &New, out: &mut Entries) -> Result<(), String> {
    if text.contains("RCLONE_ENCRYPT_V0:") {
        return Err("the configuration is encrypted with a password of its own".into());
    }
    let from = out.len();
    ini(text, new, out, &[], &[]);
    for entry in &mut out[from..] {
        let settings = entry["settings"].clone();
        if let Some((_, host)) = first(
            &settings,
            &["host", "url", "endpoint", "server", "hostname"],
        ) {
            entry["host"] = json!(host);
        }
        let logins = [
            "user",
            "username",
            "access_key_id",
            "account",
            "client_id",
            "client_email",
        ];
        if let Some((_, login)) = first(&settings, &logins) {
            entry["login"] = json!(login);
        }
        let hidden = ["pass", "password", "password2", "key_file_pass"];
        let plain = [
            "secret_access_key",
            "token",
            "key",
            "bearer_token",
            "client_secret",
            "sas_url",
            "service_account_credentials",
        ];
        if let Some((kind, value)) = first(&settings, &hidden) {
            entry["secret_kind"] = json!(kind);
            entry["secret"] = json!(rclone_reveal(&value).unwrap_or(value));
        } else if let Some((kind, value)) = first(&settings, &plain) {
            if kind == "token" {
                if let Ok(token) = serde_json::from_str::<Value>(&value) {
                    entry["expires"] = json!(when(token.get("expiry")));
                }
            }
            entry["secret_kind"] = json!(kind);
            entry["secret"] = json!(value);
        }
    }
    Ok(())
}

pub(crate) fn yaml(text: &str) -> Result<Value, String> {
    let mut lines: Vec<Line> = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" || trimmed == "..." {
            continue;
        }
        if raw.contains('\t') && raw.starts_with('\t') {
            return Err("indented with tabs, which YAML does not allow".into());
        }
        lines.push(Line {
            indent: raw.len() - trimmed.len(),
            text: trimmed.trim_end().to_string(),
        });
    }
    if lines.is_empty() {
        return Ok(Value::Null);
    }
    let mut at = 0;
    let indent = lines[0].indent;
    let value = block(&mut lines, &mut at, indent)?;
    if at < lines.len() {
        return Err(format!("could not read YAML from: {}", lines[at].text));
    }
    Ok(value)
}

fn is_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn block(lines: &mut [Line], at: &mut usize, indent: usize) -> Result<Value, String> {
    if is_item(&lines[*at].text) {
        list(lines, at, indent)
    } else {
        mapping(lines, at, indent)
    }
}

fn list(lines: &mut [Line], at: &mut usize, indent: usize) -> Result<Value, String> {
    let mut items = Vec::new();
    while *at < lines.len() && lines[*at].indent == indent && is_item(&lines[*at].text) {
        let rest = strip_properties(lines[*at].text[1..].trim_start()).to_string();
        if rest.starts_with('|') || rest.starts_with('>') {
            *at += 1;
            items.push(block_text(lines, at, indent, &rest));
        } else if rest.is_empty() || rest.starts_with('#') {
            *at += 1;
            if *at < lines.len() && lines[*at].indent > indent {
                let inner = lines[*at].indent;
                items.push(block(lines, at, inner)?);
            } else {
                items.push(Value::Null);
            }
        } else if is_item(&rest) || key_of(&rest).is_some() {
            // `- name: x`: the item is a mapping (or list) that begins on
            // this line, as far in as its first key.
            let inner = indent + (lines[*at].text.len() - rest.len());
            lines[*at].indent = inner;
            lines[*at].text = rest;
            items.push(block(lines, at, inner)?);
        } else {
            *at += 1;
            items.push(value_at(lines, at, indent, &rest));
        }
    }
    Ok(Value::Array(items))
}

/// A value written after a key or a dash: an anchor (`&name`) or tag
/// (`!!str`) before it passed over; a flow collection (`[...]`, `{...}`)
/// read, over as many lines as it takes; a quoted text or a plain one
/// continued on the lines after it that are further in than `indent`.
fn value_at(lines: &[Line], at: &mut usize, indent: usize, rest: &str) -> Value {
    let rest = strip_properties(rest);
    let mut text = rest.to_string();
    if text.starts_with('[') || text.starts_with('{') {
        while !balanced(&text) && *at < lines.len() {
            text.push(' ');
            text.push_str(&lines[*at].text);
            *at += 1;
        }
        return flow(&text).unwrap_or_else(|| json!(text));
    }
    let quote = text.chars().next().filter(|c| *c == '"' || *c == '\'');
    if let Some(quote) = quote {
        while !closed(&text, quote) && *at < lines.len() {
            text.push(' ');
            text.push_str(&lines[*at].text);
            *at += 1;
        }
        return scalar(&text);
    }
    while *at < lines.len()
        && lines[*at].indent > indent
        && !is_item(&lines[*at].text)
        && key_of(&lines[*at].text).is_none()
    {
        text.push(' ');
        text.push_str(&lines[*at].text);
        *at += 1;
    }
    scalar(&text)
}

/// A `|` or `>` block of text: the lines after it further in than
/// `indent`, kept as lines (`|`) or joined (`>`), with its last line break
/// unless `-` says not.
fn block_text(lines: &[Line], at: &mut usize, indent: usize, indicator: &str) -> Value {
    let mut body = Vec::new();
    let start = lines.get(*at).map_or(0, |line| line.indent);
    while *at < lines.len() && lines[*at].indent > indent {
        let extra = lines[*at].indent.saturating_sub(start);
        body.push(format!("{}{}", " ".repeat(extra), lines[*at].text));
        *at += 1;
    }
    let joined = if indicator.starts_with('|') {
        body.join("\n")
    } else {
        body.join(" ")
    };
    json!(if indicator.contains('-') {
        joined
    } else {
        joined + "\n"
    })
}

/// A value without the anchor or tag written before it.
fn strip_properties(mut rest: &str) -> &str {
    while rest.starts_with('&') || rest.starts_with('!') {
        rest = rest
            .split_once(' ')
            .map_or("", |(_, after)| after.trim_start());
    }
    rest
}

/// Whether a quoted text written from its first character is closed.
fn closed(text: &str, quote: char) -> bool {
    let mut chars = text.chars().skip(1).peekable();
    while let Some(c) = chars.next() {
        if quote == '"' && c == '\\' {
            chars.next();
        } else if c == quote {
            if quote == '\'' && chars.peek() == Some(&'\'') {
                chars.next();
            } else {
                return true;
            }
        }
    }
    false
}

/// Whether a flow collection's brackets are all closed, quotes minded.
fn balanced(text: &str) -> bool {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some('"') if c == '\\' => {
                chars.next();
            }
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '"' | '\'' => quote = Some(c),
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                _ => {}
            },
        }
    }
    depth <= 0 && quote.is_none()
}

/// A flow collection, `[a, "b", {c: d}]`, read whole.
fn flow(text: &str) -> Option<Value> {
    let chars: Vec<char> = text.chars().collect();
    let mut at = 0;
    let value = flow_value(&chars, &mut at)?;
    skip_space(&chars, &mut at);
    (at >= chars.len() || chars[at] == '#').then_some(value)
}

fn skip_space(chars: &[char], at: &mut usize) {
    while *at < chars.len() && chars[*at].is_whitespace() {
        *at += 1;
    }
}

fn flow_value(chars: &[char], at: &mut usize) -> Option<Value> {
    skip_space(chars, at);
    match chars.get(*at)? {
        '[' => {
            *at += 1;
            let mut items = Vec::new();
            loop {
                skip_space(chars, at);
                match chars.get(*at)? {
                    ']' => {
                        *at += 1;
                        return Some(Value::Array(items));
                    }
                    ',' => *at += 1,
                    _ => items.push(flow_value(chars, at)?),
                }
            }
        }
        '{' => {
            *at += 1;
            let mut map = Map::new();
            loop {
                skip_space(chars, at);
                match chars.get(*at)? {
                    '}' => {
                        *at += 1;
                        return Some(Value::Object(map));
                    }
                    ',' => *at += 1,
                    _ => {
                        let key = flow_scalar(chars, at, true)?;
                        skip_space(chars, at);
                        let value = if chars.get(*at) == Some(&':') {
                            *at += 1;
                            flow_value(chars, at)?
                        } else {
                            Value::Null
                        };
                        let key = match key {
                            Value::String(text) => text,
                            Value::Null => String::new(),
                            other => other.to_string(),
                        };
                        map.insert(key, value);
                    }
                }
            }
        }
        _ => flow_scalar(chars, at, false),
    }
}

/// A text in a flow collection: quoted, or plain up to the next `,`,
/// bracket, or (for a key) `: `.
fn flow_scalar(chars: &[char], at: &mut usize, key: bool) -> Option<Value> {
    skip_space(chars, at);
    let start = *at;
    if let Some(&quote) = chars.get(*at).filter(|c| **c == '"' || **c == '\'') {
        *at += 1;
        while *at < chars.len() {
            if quote == '"' && chars[*at] == '\\' {
                *at += 2;
                continue;
            }
            if chars[*at] == quote {
                if quote == '\'' && chars.get(*at + 1) == Some(&'\'') {
                    *at += 2;
                    continue;
                }
                *at += 1;
                let text: String = chars[start..*at].iter().collect();
                return Some(scalar(&text));
            }
            *at += 1;
        }
        return None;
    }
    while *at < chars.len() {
        let c = chars[*at];
        if c == ',' || c == ']' || c == '}' || c == '[' || c == '{' {
            break;
        }
        if key && c == ':' && chars.get(*at + 1).is_none_or(|n| n.is_whitespace()) {
            break;
        }
        *at += 1;
    }
    let text: String = chars[start..*at].iter().collect();
    Some(scalar(text.trim()))
}

/// The key of a `key: value` line, and where its value begins.
fn key_of(text: &str) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    let (key, after) = match bytes.first()? {
        quote @ (b'"' | b'\'') => {
            let close = text[1..].find(*quote as char)? + 1;
            (text[1..close].to_string(), close + 1)
        }
        _ => {
            let colon = text
                .match_indices(':')
                .map(|(at, _)| at)
                .find(|&at| at + 1 == text.len() || bytes[at + 1] == b' ')?;
            (text[..colon].trim_end().to_string(), colon)
        }
    };
    let rest = &text[after..];
    let rest = rest.strip_prefix(':')?;
    if !(rest.is_empty() || rest.starts_with(' ')) {
        return None;
    }
    Some((key, after + 1))
}

fn mapping(lines: &mut [Line], at: &mut usize, indent: usize) -> Result<Value, String> {
    let mut map = Map::new();
    while *at < lines.len() && lines[*at].indent == indent && !is_item(&lines[*at].text) {
        let Some((key, from)) = key_of(&lines[*at].text) else {
            return Err(format!("could not read YAML from: {}", lines[*at].text));
        };
        let rest = strip_properties(lines[*at].text[from..].trim()).to_string();
        *at += 1;
        let value = if rest.is_empty() || rest.starts_with('#') {
            match lines.get(*at) {
                Some(next) if next.indent > indent => {
                    let inner = next.indent;
                    block(lines, at, inner)?
                }
                // A list may sit as far in as the key it belongs to.
                Some(next) if next.indent == indent && is_item(&next.text) => {
                    list(lines, at, indent)?
                }
                _ => Value::Null,
            }
        } else if rest.starts_with('|') || rest.starts_with('>') {
            block_text(lines, at, indent, &rest)
        } else {
            value_at(lines, at, indent, &rest)
        };
        map.insert(key, value);
    }
    Ok(Value::Object(map))
}

fn scalar(text: &str) -> Value {
    if let Some(inner) = text.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => {}
                },
                c => out.push(c),
            }
        }
        return json!(out);
    }
    if let Some(inner) = text.strip_prefix('\'') {
        let inner = inner.strip_suffix('\'').unwrap_or(inner);
        return json!(inner.replace("''", "'"));
    }
    let plain = match text.find(" #") {
        Some(at) => text[..at].trim_end(),
        None => text,
    };
    match plain {
        "null" | "~" | "" => Value::Null,
        "{}" => json!({}),
        "[]" => json!([]),
        _ => json!(plain),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as Cell;

    #[test]
    fn the_tool_is_told_by_its_own_folder_not_an_account_name() {
        assert_eq!(tool("/home/gh/.kube/config"), Some("kubectl"));
        assert_eq!(tool("/home/gcloud/.gnupg/pubring.kbx"), Some("gnupg"));
        assert_eq!(tool("/home/ada/.config/gh/hosts.yml"), Some("gh"));
        assert_eq!(
            tool("/home/ada/.config/gcloud/credentials.db"),
            Some("gcloud")
        );
    }

    fn read(files: &[(&str, Vec<u8>)]) -> Vec<Value> {
        let sources: Vec<SourceFile> = files
            .iter()
            .map(|(path, bytes)| SourceFile::from_bytes(*path, bytes.clone()))
            .collect();
        let entries = CredentialFiles.parse(&sources).unwrap();
        crate::assert_declared_fields("credential_files", FIELDS, &entries);
        entries
    }

    fn one(path: &str, text: &str) -> Vec<Value> {
        read(&[(path, text.as_bytes().to_vec())])
    }

    fn creds(entries: &[Value]) -> Vec<&Value> {
        entries
            .iter()
            .filter(|e| e["record"] == "credential")
            .collect()
    }

    #[test]
    fn each_file_is_given_whole_with_its_hash() {
        let entries = one(
            "/home/ada/.netrc",
            "machine example.invalid login ada password pw\n",
        );
        let file = &entries[0];
        assert_eq!(file["record"], "file");
        assert_eq!(file["tool"], "netrc");
        assert_eq!(file["username"], "ada");
        assert_eq!(file["is_text"], true);
        assert_eq!(
            file["text"],
            "machine example.invalid login ada password pw\n"
        );
        assert_eq!(file["sha256"].as_str().unwrap().len(), 64);
        let binary = read(&[(
            "/home/ada/.gnupg/pubring.kbx",
            vec![0, 0, 0, 32, 1, 0xff, 0xfe],
        )]);
        assert_eq!(binary.len(), 1);
        assert_eq!(binary[0]["is_text"], false);
        assert_eq!(binary[0]["text"], Value::Null);
        assert_eq!(binary[0]["tool"], "gnupg");
    }

    #[test]
    fn aws_profiles_and_caches() {
        let entries = one(
            "/home/ada/.aws/credentials",
            "[default]\naws_access_key_id = AKIAEXAMPLE0000000001\naws_secret_access_key = made/up+secret\n\n[work]\naws_access_key_id=ASIAEXAMPLE0000000002\naws_secret_access_key=other\naws_session_token=tok\n",
        );
        let found = creds(&entries);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0]["section"], "default");
        assert_eq!(found[0]["login"], "AKIAEXAMPLE0000000001");
        assert_eq!(found[0]["secret_kind"], "aws_secret_access_key");
        assert_eq!(found[0]["secret"], "made/up+secret");
        assert_eq!(found[1]["settings"]["aws_session_token"], "tok");

        let config = one(
            "/home/ada/.aws/config",
            "[profile sso]\nsso_start_url = https://example.invalid/start\nsso_account_id = 000000000000\ns3 =\n  max_concurrent_requests = 20\n",
        );
        let found = creds(&config);
        assert_eq!(found[0]["section"], "profile sso");
        assert_eq!(found[0]["login"], "000000000000");
        assert_eq!(found[0]["secret"], Value::Null);
        assert_eq!(found[0]["settings"]["max_concurrent_requests"], "20");

        let sso = one(
            "/home/ada/.aws/sso/cache/0a.json",
            r#"{"startUrl":"https://example.invalid/start","region":"us-east-1","accessToken":"at","expiresAt":"2024-03-01T10:20:30Z"}"#,
        );
        let found = creds(&sso);
        assert_eq!(found[0]["host"], "https://example.invalid/start");
        assert_eq!(found[0]["secret_kind"], "accessToken");
        assert_eq!(found[0]["expires"], 1_709_288_430_000i64);

        let role = one(
            "/home/ada/.aws/cli/cache/1b.json",
            r#"{"Credentials":{"AccessKeyId":"ASIAEXAMPLE","SecretAccessKey":"s","SessionToken":"t","Expiration":"2024-03-01T10:20:30+00:00"},"AssumedRoleUser":{"Arn":"arn:aws:sts::000000000000:assumed-role/r/s"}}"#,
        );
        let found = creds(&role);
        assert_eq!(found[0]["login"], "ASIAEXAMPLE");
        assert_eq!(found[0]["secret"], "s");
        assert_eq!(found[0]["expires"], 1_709_288_430_000i64);
    }

    #[test]
    fn gcloud_databases_keys_and_configurations() {
        let credentials = database(&[(
            "credentials",
            "CREATE TABLE credentials (account_id TEXT PRIMARY KEY, value BLOB)",
            vec![(
                1,
                vec![
                    Cell::Text("ada@example.invalid".into()),
                    Cell::Text(r#"{"type":"authorized_user","refresh_token":"rt","client_id":"cid","token_uri":"https://oauth2.example.invalid/token"}"#.into()),
                ],
            )],
        )]);
        let tokens = database(&[(
            "access_tokens",
            "CREATE TABLE access_tokens (account_id TEXT PRIMARY KEY, access_token TEXT, token_expiry TIMESTAMP, rapt_token TEXT, id_token TEXT)",
            vec![(
                1,
                vec![
                    Cell::Text("ada@example.invalid".into()),
                    Cell::Text("ya29.made-up".into()),
                    Cell::Text("2024-03-01 10:20:30".into()),
                    Cell::Null,
                    Cell::Text("idt".into()),
                ],
            )],
        )]);
        let entries = read(&[
            ("/home/ada/.config/gcloud/credentials.db", credentials),
            ("/home/ada/.config/gcloud/access_tokens.db", tokens),
        ]);
        assert_eq!(entries.iter().filter(|e| e["record"] == "file").count(), 2);
        let found = creds(&entries);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0]["section"], "credentials");
        assert_eq!(found[0]["login"], "ada@example.invalid");
        assert_eq!(found[0]["secret_kind"], "refresh_token");
        assert_eq!(found[0]["secret"], "rt");
        assert_eq!(found[1]["secret"], "ya29.made-up");
        assert_eq!(found[1]["expires"], 1_709_288_430_000i64);
        assert_eq!(found[1]["settings"]["id_token"], "idt");

        let key = one(
            "/home/ada/.config/gcloud/legacy_credentials/sa@example.invalid/adc.json",
            r#"{"type":"service_account","client_email":"sa@example.invalid","private_key_id":"k1","private_key":"-----BEGIN PRIVATE KEY-----\nmadeup\n-----END PRIVATE KEY-----\n"}"#,
        );
        let found = creds(&key);
        assert_eq!(found[0]["section"], "service_account");
        assert_eq!(found[0]["login"], "sa@example.invalid");
        assert_eq!(found[0]["secret_kind"], "private_key");

        // A person's own: the account is the folder's name, not the
        // client the token was given to.
        let user = one(
            "/home/ada/.config/gcloud/legacy_credentials/ada@example.invalid/adc.json",
            r#"{"type":"authorized_user","client_id":"cid","client_secret":"cs","refresh_token":"rt"}"#,
        );
        let found = creds(&user);
        assert_eq!(found[0]["login"], "ada@example.invalid");
        assert_eq!(found[0]["secret"], "rt");
        let boto = one(
            "/home/ada/.config/gcloud/legacy_credentials/sa@example.invalid/.boto",
            "[Credentials]\ngs_service_key_file = /home/ada/.config/gcloud/legacy_credentials/sa@example.invalid/adc.json\n",
        );
        let found = creds(&boto);
        assert_eq!(found[0]["login"], "sa@example.invalid");
        assert_eq!(found[0]["secret"], Value::Null);

        let config = one(
            "/home/ada/.config/gcloud/configurations/config_default",
            "[core]\naccount = ada@example.invalid\nproject = made-up\n",
        );
        assert_eq!(found_login(&config), "ada@example.invalid");
    }

    fn found_login(entries: &[Value]) -> String {
        creds(entries)[0]["login"].as_str().unwrap().to_string()
    }

    #[test]
    fn azure_token_cache_and_subscriptions() {
        let cache = one(
            "/home/ada/.azure/msal_token_cache.json",
            r#"{"AccessToken":{"k1":{"credential_type":"AccessToken","secret":"at","home_account_id":"u.t","environment":"login.example.invalid","client_id":"c","target":"scope","expires_on":"1709288430"}},"RefreshToken":{"k2":{"credential_type":"RefreshToken","secret":"rt","home_account_id":"u.t","environment":"login.example.invalid"}},"Account":{"k3":{"username":"ada@example.invalid","home_account_id":"u.t"}}}"#,
        );
        let found = creds(&cache);
        assert_eq!(found.len(), 3);
        let access = found
            .iter()
            .find(|e| e["section"] == "AccessToken")
            .unwrap();
        assert_eq!(access["secret_kind"], "AccessToken");
        assert_eq!(access["secret"], "at");
        assert_eq!(access["expires"], 1_709_288_430_000i64);
        assert_eq!(access["host"], "login.example.invalid");
        let account = found.iter().find(|e| e["section"] == "Account").unwrap();
        assert_eq!(account["login"], "ada@example.invalid");

        let profile = one(
            "/home/ada/.azure/azureProfile.json",
            "\u{feff}{\"subscriptions\":[{\"id\":\"0000\",\"name\":\"Made Up\",\"environmentName\":\"AzureCloud\",\"user\":{\"name\":\"ada@example.invalid\",\"type\":\"user\"}}]}",
        );
        let found = creds(&profile);
        assert_eq!(found[0]["section"], "Made Up");
        assert_eq!(found[0]["login"], "ada@example.invalid");

        let principals = one(
            "/home/ada/.azure/service_principal_entries.json",
            r#"[{"client_id":"app","tenant":"t","client_secret":"cs"}]"#,
        );
        let found = creds(&principals);
        assert_eq!(found[0]["login"], "app");
        assert_eq!(found[0]["secret"], "cs");
    }

    const KUBECONFIG: &str = "apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: Q0E=
    server: https://192.0.2.10:6443
  name: lab
contexts:
- context:
    cluster: lab
    namespace: default
    user: ada
  name: ada@lab
- context:
    cluster: lab
    user: other
  name: other@lab
current-context: ada@lab
kind: Config
preferences: {}
users:
- name: ada
  user:
    client-certificate-data: Q0VSVA==
    client-key-data: S0VZ
- name: other
  user:
    token: made-up-token
- name: exec
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      args:
      - token
      - --cluster
      command: aws
";

    #[test]
    fn kubeconfig_users_clusters_and_contexts() {
        for path in ["/etc/rancher/k3s/k3s.yaml", "/etc/kubernetes/admin.conf"] {
            let entries = one(path, KUBECONFIG);
            assert!(
                entries
                    .iter()
                    .any(|e| e["record"] == "credential" && e["tool"] == "kubectl"),
                "{path}"
            );
        }
        let entries = one("/home/ada/.kube/config", KUBECONFIG);
        assert_eq!(entries[0]["error"], Value::Null);
        let found = creds(&entries);
        assert_eq!(found.len(), 6);
        let user = |name: &str| found.iter().find(|e| e["section"] == name).unwrap();
        assert_eq!(user("ada")["secret_kind"], "client-key-data");
        assert_eq!(user("ada")["secret"], "S0VZ");
        assert_eq!(user("other")["secret"], "made-up-token");
        assert_eq!(user("exec")["settings"]["exec"]["command"], "aws");
        assert_eq!(
            user("exec")["settings"]["exec"]["args"],
            json!(["token", "--cluster"])
        );
        assert_eq!(user("lab")["host"], "https://192.0.2.10:6443");
        assert_eq!(user("ada@lab")["settings"]["current"], true);
        assert_eq!(user("ada@lab")["login"], "ada");
        assert_eq!(user("other@lab")["settings"]["current"], false);
    }

    #[test]
    fn yaml_that_cannot_be_read_keeps_the_file() {
        let entries = one(
            "/home/ada/.kube/config",
            "clusters: [{name: a}]\n  stray: x\n",
        );
        assert_eq!(entries.len(), 1);
        assert!(entries[0]["error"].as_str().unwrap().contains("YAML"));
        assert!(entries[0]["text"].as_str().unwrap().starts_with("clusters"));
    }

    #[test]
    fn registries_signed_in_to() {
        let auth = "YWRhOm1hZGUtdXA6cGFzcw=="; // ada:made-up:pass
        let docker = one(
            "/home/ada/.docker/config.json",
            &format!(
                r#"{{"auths":{{"registry.example.invalid":{{"auth":"{auth}"}},"other.example.invalid":{{"identitytoken":"idt"}}}},"credHelpers":{{"gcr.io":"gcloud"}},"credsStore":"pass"}}"#
            ),
        );
        let found = creds(&docker);
        assert_eq!(found.len(), 4);
        let registry = found
            .iter()
            .find(|e| e["host"] == "registry.example.invalid")
            .unwrap();
        assert_eq!(registry["login"], "ada");
        assert_eq!(registry["secret"], "made-up:pass");
        let other = found
            .iter()
            .find(|e| e["host"] == "other.example.invalid")
            .unwrap();
        assert_eq!(other["secret_kind"], "identitytoken");
        assert!(found
            .iter()
            .any(|e| e["section"] == "credHelpers" && e["host"] == "gcr.io"));
        assert!(found.iter().any(|e| e["settings"]["credsStore"] == "pass"));

        let podman = one(
            "/run/user/1000/containers/auth.json",
            &format!(r#"{{"auths":{{"192.0.2.5:5000":{{"auth":"{auth}"}}}}}}"#),
        );
        assert_eq!(podman[0]["tool"], "containers");
        assert_eq!(found_login(&podman), "ada");
    }

    #[test]
    fn git_netrc_npm_pypi_cargo_gh_terraform() {
        let git = one(
            "/home/ada/.git-credentials",
            "https://ada:made%40up@example.invalid\nhttps://tok@example.invalid/org/repo.git\n",
        );
        let found_git = creds(&git);
        assert_eq!(found_git[0]["host"], "https://example.invalid");
        assert_eq!(found_git[0]["login"], "ada");
        assert_eq!(found_git[0]["secret"], "made@up");
        assert_eq!(found_git[1]["login"], "tok");
        assert_eq!(found_git[1]["host"], "https://example.invalid/org/repo.git");

        let netrc = one(
            "/root/.netrc",
            "machine example.invalid\n  login ada\n  password pw\nmacdef init\ncd /pub\nbinary\n\ndefault login anonymous password ada@example.invalid\n",
        );
        let found_netrc = creds(&netrc);
        assert_eq!(found_netrc.len(), 2);
        assert_eq!(found_netrc[0]["host"], "example.invalid");
        assert_eq!(found_netrc[0]["login"], "ada");
        assert_eq!(found_netrc[0]["secret"], "pw");
        assert_eq!(found_netrc[0]["settings"]["macdef init"], "cd /pub\nbinary");
        assert_eq!(found_netrc[1]["section"], "default");
        assert_eq!(found_netrc[1]["login"], "anonymous");

        let npm = one(
            "/home/ada/.npmrc",
            "registry=https://registry.example.invalid/\n//registry.example.invalid/:_authToken=npm_madeup\n",
        );
        let found_npm = creds(&npm);
        assert_eq!(found_npm[0]["host"], "//registry.example.invalid/");
        assert_eq!(found_npm[0]["secret_kind"], "_authToken");
        assert_eq!(found_npm[0]["secret"], "npm_madeup");
        assert_eq!(found_npm[1]["host"], "https://registry.example.invalid/");

        let pypi = one(
            "/home/ada/.pypirc",
            "[distutils]\nindex-servers = pypi\n\n[pypi]\nusername = __token__\npassword = pypi-madeup\n",
        );
        let found_pypi = creds(&pypi);
        assert_eq!(found_pypi[1]["login"], "__token__");
        assert_eq!(found_pypi[1]["secret"], "pypi-madeup");

        let cargo = one(
            "/home/ada/.cargo/credentials.toml",
            "[registry]\ntoken = \"cio_madeup\"\n\n[registries.lab]\ntoken = \"other\"\n",
        );
        let found_cargo = creds(&cargo);
        assert_eq!(found_cargo[0]["secret"], "cio_madeup");
        assert_eq!(found_cargo[1]["section"], "registries.lab");

        let gh = one(
            "/home/ada/.config/gh/hosts.yml",
            "github.com:\n    users:\n        ada:\n            oauth_token: gho_madeup\n    git_protocol: https\n    oauth_token: gho_madeup\n    user: ada\n",
        );
        let found_gh = creds(&gh);
        assert_eq!(found_gh.len(), 2);
        assert_eq!(found_gh[0]["host"], "github.com");
        assert_eq!(found_gh[0]["login"], "ada");
        assert_eq!(found_gh[0]["secret"], "gho_madeup");
        assert_eq!(found_gh[1]["login"], "ada");

        let terraform = one(
            "/home/ada/.terraform.d/credentials.tfrc.json",
            r#"{"credentials":{"app.example.invalid":{"token":"tf.madeup"}}}"#,
        );
        assert_eq!(creds(&terraform)[0]["secret"], "tf.madeup");
    }

    #[test]
    fn web_application_accounts() {
        let entries = one(
            "/etc/tomcat10/tomcat-users.xml",
            "<?xml version=\"1.0\"?>\n<tomcat-users xmlns=\"http://tomcat.apache.org/xml\" version=\"1.0\">\n\
             <!-- <user username=\"admin\" password=\"example\" roles=\"manager-gui\"/> -->\n\
             <role rolename=\"manager-gui\"/>\n\
             <user username=\"ada\" password=\"made-up &amp; quoted\" roles=\"manager-gui,admin-gui\"/>\n\
             </tomcat-users>",
        );
        let found = creds(&entries);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0]["tool"], "tomcat");
        assert_eq!(found[0]["login"], "ada");
        assert_eq!(found[0]["secret"], "made-up & quoted");
        assert_eq!(found[0]["section"], "manager-gui,admin-gui");

        let entries = one(
            "/var/www/shop/wp-config.php",
            "<?php\n/** The name of the database */\ndefine( 'DB_NAME', 'shop' );\n\
             define('DB_USER', \"shop_user\");\ndefine( 'DB_PASSWORD', 'it\\'s made up' );\n\
             define( 'DB_HOST', 'db.example:3307' );\n// define( 'DB_HOST', 'old' );\n\
             define( 'AUTH_KEY', 'a key' );\ndefine( 'WP_DEBUG', false );\n$table_prefix = 'wp_';\n",
        );
        let found = creds(&entries);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0]["tool"], "wordpress");
        assert_eq!(found[0]["section"], "shop");
        assert_eq!(found[0]["host"], "db.example:3307");
        assert_eq!(found[0]["login"], "shop_user");
        assert_eq!(found[0]["secret_kind"], "DB_PASSWORD");
        assert_eq!(found[0]["secret"], "it's made up");
        assert_eq!(found[0]["settings"]["AUTH_KEY"], "a key");
        assert_eq!(found[0]["settings"]["WP_DEBUG"], "false");
        assert_eq!(found[0]["settings"]["table_prefix"], "wp_");
        assert_eq!(
            tool("/etc/wordpress/config-shop.example.php"),
            Some("wordpress")
        );
    }

    #[test]
    fn rclone_remotes_with_passwords_shown() {
        let entries = one(
            "/home/ada/.config/rclone/rclone.conf",
            "[box]\ntype = sftp\nhost = 192.0.2.5\nuser = ada\npass = YmJiYmJiYmJiYmJiYmJiYp3gcEWbAw\n\n[cloud]\ntype = drive\ntoken = {\"access_token\":\"at\",\"refresh_token\":\"rt\",\"expiry\":\"2024-03-01T10:20:30Z\"}\n",
        );
        let found = creds(&entries);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0]["section"], "box");
        assert_eq!(found[0]["host"], "192.0.2.5");
        assert_eq!(found[0]["login"], "ada");
        assert_eq!(found[0]["secret_kind"], "pass");
        assert_eq!(found[0]["secret"], "potato");
        assert_eq!(
            found[0]["settings"]["pass"],
            "YmJiYmJiYmJiYmJiYmJiYp3gcEWbAw"
        );
        assert_eq!(found[1]["settings"]["type"], "drive");
        assert_eq!(found[1]["secret_kind"], "token");
        assert_eq!(found[1]["expires"], 1_709_288_430_000i64);
        let locked = one(
            "/home/ada/.config/rclone/rclone.conf",
            "# Encrypted rclone configuration File\n\nRCLONE_ENCRYPT_V0:\nAAAA\n",
        );
        assert!(creds(&locked).is_empty());
        assert!(locked[0]["error"].is_string());
    }

    #[test]
    fn yaml_scalars_and_blocks() {
        let value = yaml(
            "a: \"quoted: \\\"x\\\"\"\nb: 'it''s'\nc: plain # note\nd: ~\ne: |\n  one\n  two\nf:\n- x\n- y\ng:\n  - h: 1\n    i: 2\n",
        )
        .unwrap();
        assert_eq!(value["a"], "quoted: \"x\"");
        assert_eq!(value["b"], "it's");
        assert_eq!(value["c"], "plain");
        assert_eq!(value["d"], Value::Null);
        assert_eq!(value["e"], "one\ntwo\n");
        assert_eq!(value["f"], json!(["x", "y"]));
        assert_eq!(value["g"], json!([{"h": "1", "i": "2"}]));
    }

    #[test]
    fn yaml_flow_collections_continued_texts_and_anchors() {
        let value = yaml(
            "keys: [\"ssh-ed25519 AAAA lab\", b]\nmap: {expire: false, users: [{name: ada, password: 'x, y'}],\n  type: text}\nlong: a plain text\n  that goes on\nquoted: \"one\n  two\"\nlogs:\n - &base |\n   [loggers]\n   keys=root\n - *base\nempty: []\n",
        )
        .unwrap();
        assert_eq!(value["keys"], json!(["ssh-ed25519 AAAA lab", "b"]));
        assert_eq!(value["map"]["expire"], "false");
        assert_eq!(value["map"]["users"][0]["name"], "ada");
        assert_eq!(value["map"]["users"][0]["password"], "x, y");
        assert_eq!(value["map"]["type"], "text");
        assert_eq!(value["long"], "a plain text that goes on");
        assert_eq!(value["quoted"], "one two");
        assert_eq!(value["logs"][0], "[loggers]\nkeys=root\n");
        assert_eq!(value["logs"][1], "*base");
        assert_eq!(value["empty"], json!([]));
    }

    #[test]
    fn a_windows_profiles_files_are_told_by_where_windows_keeps_them() {
        for (path, kept_by) in [
            (r"C:\Users\ada\.aws\credentials", "aws"),
            (
                r"C:\Users\ada\AppData\Roaming\gcloud\credentials.db",
                "gcloud",
            ),
            (r"C:\Users\ada\.azure\msal_token_cache.bin", "azure"),
            (r"C:\Users\ada\.kube\config", "kubectl"),
            (r"C:\Users\ada\.docker\config.json", "docker"),
            (r"C:\Users\ada\_netrc", "netrc"),
            (r"C:\Users\ada\AppData\Roaming\GitHub CLI\hosts.yml", "gh"),
            (r"C:\Users\ada\AppData\Roaming\gnupg\pubring.kbx", "gnupg"),
            (
                r"C:\Users\ada\AppData\Roaming\terraform.d\credentials.tfrc.json",
                "terraform",
            ),
            (r"C:\Users\ada\AppData\Roaming\rclone\rclone.conf", "rclone"),
        ] {
            assert_eq!(tool(&path.replace('\\', "/")), Some(kept_by), "{path}");
        }
        // An account named for a tool is not the tool.
        assert_eq!(tool("C:/Users/gcloud/notes.txt"), None);

        let path = r"C:\Users\ada\_netrc";
        let entries = one(path, "machine example.invalid login ada password pw\r\n");
        assert_eq!(entries[0]["record"], "file");
        assert_eq!(entries[0]["path"], path);
        assert_eq!(entries[0]["username"], "ada");
        let found = creds(&entries);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["host"], "example.invalid");
        assert_eq!(found[0]["login"], "ada");
        assert_eq!(found[0]["secret"], "pw");
        assert_eq!(found[0]["path"], path);

        // What Windows keeps encrypted for the account is described, whole
        // in the package, and not read.
        let cache = read(&[(
            r"C:\Users\ada\.azure\msal_token_cache.bin",
            vec![1, 0, 0, 0, 0xd0, 0x8c, 0x9d, 0xdf],
        )]);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache[0]["tool"], "azure");
        assert_eq!(cache[0]["is_text"], false);
        assert!(cache[0]["error"].is_null());
    }
}
