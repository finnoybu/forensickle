//! The histories yum and zypper keep of what they did: the parts of
//! `package_manager_logs` that Red Hat 7 and before, and SUSE, have.
//! `linux_packages` says what the fields are.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::linux_packages::{begin, local, LOG_FIELDS};
use crate::linux_rpm::full_version;
use crate::sqlite::{open_beside, Database};
use crate::{ParseError, SourceFile};

// --------------------------------------------------------- yum's history

/// What yum did, in its own words, and as dnf names it.
const ACTIONS: &[(&str, &str)] = &[
    ("Install", "install"),
    ("True-Install", "install"),
    ("Dep-Install", "install"),
    ("Update", "upgrade"),
    ("Updated", "upgraded"),
    ("Downgrade", "downgrade"),
    ("Downgraded", "downgraded"),
    ("Reinstall", "reinstall"),
    ("Reinstalled", "reinstalled"),
    ("Erase", "remove"),
    ("Obsoleting", "obsolete"),
    ("Obsoleted", "obsoleted"),
];

struct Package {
    name: Option<String>,
    version: String,
    architecture: Option<String>,
    checksum: Option<String>,
}

struct Change {
    package: i64,
    /// As yum words it; none for a package it left out.
    action: Option<String>,
    state: &'static str,
}

/// The texts a table keeps for each transaction, in order.
fn texts(
    database: &Database,
    table: &str,
    column: &str,
) -> Result<BTreeMap<i64, Vec<String>>, String> {
    let mut out: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    if database.has_table(table) {
        database.rows(table, &mut |number, row| {
            out.entry(row.integer("tid").unwrap_or(number))
                .or_default()
                .push(row.text(column).unwrap_or_default());
            Ok(())
        })?;
    }
    Ok(out)
}

fn joined(lines: Option<Vec<String>>) -> Option<String> {
    lines.map(|lines| lines.join("\n"))
}

/// An entry for each package of each of yum's transactions, from
/// `/var/lib/yum/history/history-<date>.sqlite`, and one for each
/// transaction that changed no package, or that yum kept the output or an
/// error of.
pub(crate) fn yum(
    sources: &[SourceFile],
    source: &SourceFile,
    entries: &mut Vec<Value>,
) -> Result<(), ParseError> {
    let read =
        open_beside(sources, source)?.and_then(|database| transactions(&database, source, entries));
    if let Err(why) = read {
        let mut entry = begin(source, LOG_FIELDS);
        entry.insert("log".into(), json!("yum_history"));
        entry.insert("error".into(), json!(why));
        entries.push(Value::Object(entry));
    }
    Ok(())
}

fn transactions(
    database: &Database,
    source: &SourceFile,
    entries: &mut Vec<Value>,
) -> Result<(), String> {
    let mut packages = BTreeMap::new();
    database.rows("pkgtups", &mut |number, row| {
        let part = |name: &str| {
            row.text(name)
                .or_else(|| row.integer(name).map(|number| number.to_string()))
                .unwrap_or_default()
        };
        let epoch = part("epoch").parse::<u64>().ok().filter(|epoch| *epoch > 0);
        packages.insert(
            row.integer("pkgtupid").unwrap_or(number),
            Package {
                name: row.text("name"),
                version: full_version(epoch, &part("version"), &part("release")),
                architecture: row.text("arch"),
                checksum: row.text("checksum").filter(|sum| !sum.is_empty()),
            },
        );
        Ok(())
    })?;
    let mut repositories = BTreeMap::new();
    if database.has_table("pkg_yumdb") {
        database.rows("pkg_yumdb", &mut |_, row| {
            if row.text("yumdb_key").as_deref() == Some("from_repo") {
                if let Some(package) = row.integer("pkgtupid") {
                    repositories.insert(package, row.text("yumdb_val"));
                }
            }
            Ok(())
        })?;
    }
    let mut changes: BTreeMap<i64, Vec<Change>> = BTreeMap::new();
    database.rows("trans_data_pkgs", &mut |_, row| {
        // `TRUE`, as a word or as a number.
        let done = row
            .text("done")
            .map_or(row.integer("done") == Some(1), |done| {
                done.eq_ignore_ascii_case("true") || done == "1"
            });
        changes
            .entry(row.integer("tid").unwrap_or_default())
            .or_default()
            .push(Change {
                package: row.integer("pkgtupid").unwrap_or_default(),
                action: Some(row.text("state").unwrap_or_default()),
                state: if done { "done" } else { "not_done" },
            });
        Ok(())
    })?;
    if database.has_table("trans_skip_pkgs") {
        database.rows("trans_skip_pkgs", &mut |_, row| {
            changes
                .entry(row.integer("tid").unwrap_or_default())
                .or_default()
                .push(Change {
                    package: row.integer("pkgtupid").unwrap_or_default(),
                    action: None,
                    state: "skipped",
                });
            Ok(())
        })?;
    }
    let mut ends = BTreeMap::new();
    database.rows("trans_end", &mut |number, row| {
        ends.insert(
            row.integer("tid").unwrap_or(number),
            (row.integer("timestamp"), row.integer("return_code")),
        );
        Ok(())
    })?;
    let mut commands = texts(database, "trans_cmdline", "cmdline")?;
    let mut output = texts(database, "trans_script_stdout", "line")?;
    let mut errors = texts(database, "trans_error", "msg")?;
    for (id, problems) in texts(database, "trans_rpmdb_problems", "msg")? {
        errors.entry(id).or_default().extend(problems);
    }

    let give = |entry: &Map<String, Value>, change: &Change, all: &[Change]| {
        let mut entry = entry.clone();
        let package = packages.get(&change.package);
        let word = change.action.as_deref();
        let action = word.map(|word| {
            ACTIONS
                .iter()
                .find(|(yums, _)| *yums == word)
                .map_or(word, |(_, action)| *action)
        });
        let version = package.map(|package| package.version.clone());
        // What is taken away is the old version. What took its place is
        // told by the name.
        let gone = matches!(
            action,
            Some("upgraded" | "downgraded" | "reinstalled" | "remove" | "obsoleted")
        );
        let replaced = match action {
            Some("upgrade") => Some("Updated"),
            Some("downgrade") => Some("Downgraded"),
            _ => None,
        };
        let before: Vec<&str> = all
            .iter()
            .filter(|old| replaced.is_some() && old.action.as_deref() == replaced)
            .filter_map(|old| packages.get(&old.package))
            .filter(|old| {
                package
                    .is_some_and(|new| old.name == new.name && old.architecture == new.architecture)
            })
            .map(|old| old.version.as_str())
            .collect();
        let (old, new) = if gone {
            (version, None)
        } else {
            ((!before.is_empty()).then(|| before.join(", ")), version)
        };
        let dependency = word == Some("Dep-Install");
        for (field, value) in [
            ("action", json!(action)),
            ("package", json!(package.and_then(|p| p.name.clone()))),
            (
                "architecture",
                json!(package.and_then(|p| p.architecture.clone())),
            ),
            ("checksum", json!(package.and_then(|p| p.checksum.clone()))),
            ("old_version", json!(old)),
            ("version", json!(new)),
            ("reason", json!(dependency.then_some("dependency"))),
            ("automatic", json!(dependency.then_some(true))),
            ("state", json!(change.state)),
            (
                "repository",
                json!(repositories.get(&change.package).cloned().flatten()),
            ),
        ] {
            entry.insert(field.into(), value);
        }
        if package.is_none() {
            entry.insert(
                "error".into(),
                json!("the history names no package for this change"),
            );
        }
        Value::Object(entry)
    };

    database.rows("trans_beg", &mut |number, row| {
        let id = row.integer("tid").unwrap_or(number);
        let end = ends.get(&id);
        let milliseconds = |seconds: i64| seconds.saturating_mul(1000);
        // -1, or the same with no sign, where nobody was signed in.
        let user = row
            .integer("loginuid")
            .filter(|user| *user >= 0 && *user != 0xFFFF_FFFF);
        let code = end.and_then(|(_, code)| *code);
        let state = match (end, code) {
            (None, _) => Some("unfinished"),
            (_, Some(0)) => Some("done"),
            (_, Some(_)) => Some("error"),
            _ => None,
        };
        let failed = joined(errors.remove(&id));
        let said = joined(output.remove(&id));
        let mut entry = begin(source, LOG_FIELDS);
        for (field, value) in [
            ("log", json!("yum_history")),
            ("transaction", json!(id)),
            ("time", json!(row.integer("timestamp").map(milliseconds))),
            (
                "end_time",
                json!(end.and_then(|(time, _)| *time).map(milliseconds)),
            ),
            ("command_line", json!(joined(commands.remove(&id)))),
            ("requested_by", json!(user.map(|user| user.to_string()))),
            ("transaction_state", json!(state)),
            ("return_code", json!(code)),
            ("run_error", json!(failed)),
        ] {
            entry.insert(field.into(), value);
        }
        let changed = changes.remove(&id).unwrap_or_default();
        if changed.is_empty() || said.is_some() || failed.is_some() {
            let mut whole = entry.clone();
            whole.insert("output".into(), json!(said));
            entries.push(Value::Object(whole));
        }
        for change in &changed {
            entries.push(give(&entry, change, &changed));
        }
        Ok(())
    })?;
    // Changes whose transaction's own row is gone.
    for (id, changed) in &changes {
        let mut entry = begin(source, LOG_FIELDS);
        entry.insert("log".into(), json!("yum_history"));
        entry.insert("transaction".into(), json!(id));
        for change in changed {
            entries.push(give(&entry, change, changed));
        }
    }
    Ok(())
}

// ------------------------------------------------------ zypper's history

/// The parts of a line, between its bars. A bar or a backslash that
/// belongs to a part has a backslash before it.
fn parts(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut letters = line.chars();
    while let Some(letter) = letters.next() {
        match letter {
            '|' => out.push(String::new()),
            '\\' => out
                .last_mut()
                .expect("starts with one")
                .push(letters.next().unwrap_or('\\')),
            _ => out.last_mut().expect("starts with one").push(letter),
        }
    }
    out
}

/// The time a line of `#` starts with, where it starts a part of its own:
/// `# 2024-03-01 09:30:00 example-1.0-1.x86_64.rpm installed ok`.
fn noted_time(line: &str) -> Option<String> {
    local(line.strip_prefix("# ")?.get(..19)?)
}

/// What each place of a line is, after its time and its action.
fn places(action: &str) -> &'static [&'static str] {
    match action {
        "command" => &["requested_by", "command_line", "user_data"],
        "install" => &[
            "package",
            "version",
            "architecture",
            "requested_by",
            "repository",
            "checksum",
            "user_data",
        ],
        "remove" => &[
            "package",
            "old_version",
            "architecture",
            "requested_by",
            "user_data",
        ],
        "patch" => &[
            "package",
            "version",
            "architecture",
            "repository",
            "severity",
            "category",
            "old_state",
            "state",
            "user_data",
        ],
        "radd" | "rurl" => &["repository", "url", "user_data"],
        "rremove" => &["repository", "user_data"],
        "ralias" => &["old_repository", "repository", "user_data"],
        _ => &[],
    }
}

/// An entry for each line of `/var/log/zypp/history`, and one for each
/// run of `#` lines, which are what RPM and a package's scripts said.
pub(crate) fn zypp(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    let mut command: Option<String> = None;
    let mut said: Option<(usize, Vec<&str>)> = None;
    let close = |said: &mut Option<(usize, Vec<&str>)>, entries: &mut Vec<Value>| {
        let Some((at, lines)) = said.take() else {
            return;
        };
        let mut entry = begin(source, LOG_FIELDS);
        entry.insert("log".into(), json!("zypp_history"));
        entry.insert("line".into(), json!(at));
        entry.insert("action".into(), json!("output"));
        entry.insert("time_local".into(), json!(noted_time(lines[0])));
        entry.insert("text".into(), json!(lines.join("\n")));
        let plain: Vec<&str> = lines
            .iter()
            .map(|line| line.strip_prefix("# ").unwrap_or(&line[1..]))
            .collect();
        entry.insert("output".into(), json!(plain.join("\n").trim_end()));
        entries.push(Value::Object(entry));
    };
    for (at, line) in text.lines().enumerate() {
        if line.starts_with('#') {
            if noted_time(line).is_some() {
                close(&mut said, entries);
            }
            said.get_or_insert_with(|| (at + 1, Vec::new()))
                .1
                .push(line);
            continue;
        }
        close(&mut said, entries);
        if line.trim().is_empty() {
            continue;
        }
        let mut entry = begin(source, LOG_FIELDS);
        entry.insert("log".into(), json!("zypp_history"));
        entry.insert("line".into(), json!(at + 1));
        entry.insert("text".into(), json!(line));
        let parts = parts(line);
        let time = local(&parts[0]);
        if let (Some(_), Some(action)) = (&time, parts.get(1)) {
            let action = action.trim();
            entry.insert("action".into(), json!(action));
            for (field, value) in places(action).iter().zip(&parts[2..]) {
                if !value.is_empty() {
                    entry.insert((*field).into(), json!(value));
                }
            }
            match action {
                "command" => command = parts.get(3).cloned(),
                "install" | "remove" | "patch" => {
                    entry.insert("command_line".into(), json!(command));
                    if action != "patch" {
                        let asked = parts.get(5).is_some_and(|by| !by.is_empty());
                        entry.insert("automatic".into(), json!(!asked));
                    }
                }
                _ => {}
            }
        }
        entry.insert("time_local".into(), json!(time));
        entries.push(Value::Object(entry));
    }
    close(&mut said, entries);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux_packages::PackageManagerLogs;
    use crate::sqlite::build::database;
    use crate::sqlite::Value as V;
    use crate::Parser;

    /// 2024-03-01 09:30:00 UTC.
    const MARCH: i64 = 1_709_285_400;

    fn parse(path: &str, bytes: Vec<u8>) -> Vec<Value> {
        let entries = PackageManagerLogs
            .parse(&[SourceFile::from_bytes(path, bytes)])
            .unwrap();
        crate::assert_declared_fields("package_manager_logs", LOG_FIELDS, &entries);
        entries
    }

    #[test]
    fn yums_history_gives_each_package_of_each_transaction() {
        let i = V::Integer;
        let t = |text: &str| V::Text(text.into());
        let package = |name: &str, epoch: &str, version: &str| {
            vec![
                V::Null,
                t(name),
                t("x86_64"),
                t(epoch),
                t(version),
                t("1.el7"),
                t("sha256:00ff"),
            ]
        };
        let file = database(&[
            (
                "trans_beg",
                "CREATE TABLE trans_beg(tid INTEGER PRIMARY KEY, timestamp INTEGER, rpmdb_version TEXT, loginuid INTEGER)",
                vec![
                    (1, vec![V::Null, i(MARCH), t("1:a"), i(1000)]),
                    (2, vec![V::Null, i(MARCH + 60), t("1:a"), i(0xFFFF_FFFF)]),
                    (3, vec![V::Null, i(MARCH + 90), t("1:a"), i(1000)]),
                ],
            ),
            (
                "trans_end",
                "CREATE TABLE trans_end(tid INTEGER PRIMARY KEY, timestamp INTEGER, rpmdb_version TEXT, return_code INTEGER)",
                vec![
                    (1, vec![V::Null, i(MARCH + 5), t("1:b"), i(0)]),
                    (2, vec![V::Null, i(MARCH + 61), t("1:b"), i(1)]),
                ],
            ),
            (
                "trans_cmdline",
                "CREATE TABLE trans_cmdline(tid INTEGER, cmdline TEXT)",
                vec![(1, vec![i(1), t("-y update example")])],
            ),
            (
                "pkgtups",
                "CREATE TABLE pkgtups(pkgtupid INTEGER PRIMARY KEY, name TEXT, arch TEXT, epoch TEXT, version TEXT, release TEXT, checksum TEXT)",
                vec![
                    (1, package("example", "0", "1.0")),
                    (2, package("example", "2", "1.1")),
                    (3, package("libexample", "0", "1.0")),
                ],
            ),
            (
                "trans_data_pkgs",
                "CREATE TABLE trans_data_pkgs(tid INTEGER, pkgtupid INTEGER, done BOOL, state TEXT)",
                vec![
                    (1, vec![i(1), i(1), t("TRUE"), t("Updated")]),
                    (2, vec![i(1), i(2), t("TRUE"), t("Update")]),
                    (3, vec![i(1), i(3), t("TRUE"), t("Dep-Install")]),
                    (4, vec![i(2), i(3), t("FALSE"), t("Erase")]),
                    (5, vec![i(9), i(8), t("TRUE"), t("Install")]),
                ],
            ),
            (
                "trans_skip_pkgs",
                "CREATE TABLE trans_skip_pkgs(tid INTEGER, pkgtupid INTEGER)",
                vec![(1, vec![i(2), i(1)])],
            ),
            (
                "trans_error",
                "CREATE TABLE trans_error(mid INTEGER PRIMARY KEY, tid INTEGER, msg TEXT)",
                vec![(1, vec![V::Null, i(2), t("it failed")])],
            ),
            (
                "trans_script_stdout",
                "CREATE TABLE trans_script_stdout(lid INTEGER PRIMARY KEY, tid INTEGER, line TEXT)",
                vec![
                    (1, vec![V::Null, i(2), t("one")]),
                    (2, vec![V::Null, i(2), t("two")]),
                ],
            ),
            (
                "pkg_yumdb",
                "CREATE TABLE pkg_yumdb(pkgtupid INTEGER, yumdb_key TEXT, yumdb_val TEXT)",
                vec![
                    (1, vec![i(2), t("from_repo"), t("updates")]),
                    (2, vec![i(2), t("reason"), t("user")]),
                ],
            ),
        ]);
        let entries = parse("/var/lib/yum/history/history-2024-03-01.sqlite", file);
        assert_eq!(entries.len(), 8);
        assert_eq!(entries[0]["log"], "yum_history");
        assert_eq!(entries[0]["time"], MARCH * 1000);
        assert_eq!(entries[0]["end_time"], (MARCH + 5) * 1000);
        assert_eq!(entries[0]["command_line"], "-y update example");
        assert_eq!(entries[0]["requested_by"], "1000");
        assert_eq!(entries[0]["transaction_state"], "done");
        assert_eq!(entries[0]["action"], "upgraded");
        assert_eq!(entries[0]["old_version"], "1.0-1.el7");
        assert_eq!(entries[0]["version"], Value::Null);
        assert_eq!(entries[1]["action"], "upgrade");
        assert_eq!(entries[1]["old_version"], "1.0-1.el7");
        assert_eq!(entries[1]["version"], "2:1.1-1.el7");
        assert_eq!(entries[1]["repository"], "updates");
        assert_eq!(entries[1]["checksum"], "sha256:00ff");
        assert_eq!(entries[2]["action"], "install");
        assert_eq!(entries[2]["reason"], "dependency");
        // The one that failed: itself, then its packages.
        assert_eq!(entries[3]["output"], "one\ntwo");
        assert_eq!(entries[3]["run_error"], "it failed");
        assert_eq!(entries[3]["transaction_state"], "error");
        assert_eq!(entries[3]["return_code"], 1);
        assert_eq!(entries[3]["requested_by"], Value::Null);
        assert_eq!(entries[4]["action"], "remove");
        assert_eq!(entries[4]["state"], "not_done");
        assert_eq!(entries[5]["action"], Value::Null);
        assert_eq!(entries[5]["state"], "skipped");
        assert_eq!(entries[6]["transaction_state"], "unfinished");
        // One with no transaction and no package.
        assert_eq!(entries[7]["transaction"], 9);
        assert!(entries[7]["error"].as_str().unwrap().contains("no package"));
    }

    #[test]
    fn yums_history_that_is_not_a_database_says_so() {
        let entries = parse(
            "/var/lib/yum/history/history-2024-03-01.sqlite",
            b"not a database".to_vec(),
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["log"], "yum_history");
        assert!(entries[0]["error"].is_string());
    }

    #[test]
    fn zyppers_history_gives_each_line_and_what_scripts_said() {
        let text = "\
            2024-03-01 09:30:00|command|root@lab|'zypper' 'install' 'example'|\n\
            # 2024-03-01 09:30:01 example-1.0-1.x86_64.rpm installed ok\n\
            # Additional rpm output:\n\
            # said | this\n\
            #\n\
            2024-03-01 09:30:01|install|example|1.0-1|x86_64|root@lab|repo-oss|00ff|\n\
            2024-03-01 09:30:02|install|libexample|1.0-1|x86_64||repo-oss|00ee|ticket\n\
            2024-03-01 09:30:03|patch  |lab-2024-1|1|noarch|repo-oss|important|security|needed|applied|\n\
            2024-03-01 09:31:00|remove |example|1.0-1|x86_64|root@lab|\n\
            2024-03-01 09:32:00|radd   |a\\|b\\\\c|http://example.invalid/x|\n\
            2024-03-01 09:33:00|ralias |old|new|\n\
            2024-03-01 09:34:00|lockit|something|\n\
            not a dated line\n\
            # 2024-03-01 09:35:00 one\n\
            # 2024-03-01 09:35:01 two\n";
        let entries = parse("/var/log/zypp/history", text.as_bytes().to_vec());
        assert_eq!(entries.len(), 12);
        assert_eq!(entries[0]["log"], "zypp_history");
        assert_eq!(entries[0]["action"], "command");
        assert_eq!(entries[0]["requested_by"], "root@lab");
        assert_eq!(entries[0]["time"], Value::Null);
        assert_eq!(entries[0]["time_local"], "2024-03-01 09:30:00");
        assert_eq!(entries[1]["action"], "output");
        assert_eq!(entries[1]["line"], 2);
        assert_eq!(entries[1]["time_local"], "2024-03-01 09:30:01");
        assert!(entries[1]["output"]
            .as_str()
            .unwrap()
            .ends_with("said | this"));
        assert_eq!(entries[2]["package"], "example");
        assert_eq!(entries[2]["version"], "1.0-1");
        assert_eq!(entries[2]["checksum"], "00ff");
        assert_eq!(entries[2]["automatic"], false);
        assert_eq!(entries[2]["command_line"], "'zypper' 'install' 'example'");
        assert_eq!(entries[3]["automatic"], true);
        assert_eq!(entries[3]["requested_by"], Value::Null);
        assert_eq!(entries[3]["user_data"], "ticket");
        assert_eq!(entries[4]["severity"], "important");
        assert_eq!(entries[4]["category"], "security");
        assert_eq!(entries[4]["old_state"], "needed");
        assert_eq!(entries[4]["state"], "applied");
        assert_eq!(entries[5]["action"], "remove");
        assert_eq!(entries[5]["old_version"], "1.0-1");
        assert_eq!(entries[6]["repository"], "a|b\\c");
        assert_eq!(entries[6]["url"], "http://example.invalid/x");
        assert_eq!(entries[7]["old_repository"], "old");
        assert_eq!(entries[7]["repository"], "new");
        assert_eq!(entries[8]["action"], "lockit");
        assert_eq!(entries[9]["action"], Value::Null);
        assert_eq!(entries[9]["text"], "not a dated line");
        assert_eq!(entries[10]["output"], "2024-03-01 09:35:00 one");
        assert_eq!(entries[11]["time_local"], "2024-03-01 09:35:01");
    }
}
