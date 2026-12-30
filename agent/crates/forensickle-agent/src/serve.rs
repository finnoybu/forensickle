//! The report, served by the agent to a browser on the same machine.
//!
//! A report written as one HTML file holds every row inside the page, which
//! a browser manages for thousands of rows and not for millions. A file
//! table has millions, and the results of a full collection together come
//! to more than a browser will take in one page whatever each holds. So a
//! package too large for one file is viewed through the agent: it shows
//! the same page, with no rows in it, and the page asks for the rows it
//! needs, a screenful at a time, already searched, filtered and sorted.
//! Every row of every artifact is then in the report.
//!
//! To answer quickly the agent first puts every artifact's entries into a
//! database of its own (SQLite, compiled in), in the system's temporary
//! folder. A few artifacts hold nearly all the entries (a Mac's log alone
//! has tens of millions), so the report is opened once the others are in,
//! and those few are indexed while it is read, each in a database of its
//! own beside the first; the page says how far each has got. The package
//! is read and never changed. The database holds
//! the package's entries, so it is removed when the report is closed,
//! unless it is asked to be kept (`view --keep-index`) so that the same
//! package opens at once the next time. One that is kept is used again
//! only for a package of the same hash, and only if it is whole.
//!
//! What is served is evidence, so:
//! - the agent listens on this machine's own address only, and nothing
//!   from another machine can reach it;
//! - every address includes a key made for this one run, so another page
//!   open in the same browser cannot ask it for anything;
//! - a request that names another host is refused, which stops a web page
//!   from reaching it by pointing a name of its own at this machine.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, RwLock};

use crate::export::{Cell, Chunked, Format, How};
use forensickle_core::Registry;
use rusqlite::types::{Value as Sql, ValueRef};
use rusqlite::{params_from_iter, Connection, OpenFlags};
use serde_json::{json, Map, Value};

/// The most rows given in one answer.
const MOST_ROWS: usize = 1000;

/// One large artifact, as the database holds it.
#[derive(Clone)]
struct Table {
    /// The table's name in the database.
    name: String,
    /// The artifact's fields, in order. Field `n` is column `c<n>`.
    columns: Vec<String>,
    /// What each field holds: string, number, boolean or time.
    types: Vec<&'static str>,
    /// Fields that hold lists or objects, kept as JSON text.
    nested: Vec<bool>,
    /// Fields that hold lists of times, which are shown as times.
    time_lists: Vec<bool>,
    rows: u64,
    /// What each field has held, while the table is being filled.
    seen: Vec<Seen>,
    /// Whether the table is in a database of its own (see [`own_file`]).
    apart: bool,
}

struct Served {
    page: String,
    database: PathBuf,
    /// Every artifact whose rows can be asked for, by its id. One whose
    /// entries are still being indexed is added once they all are.
    tables: RwLock<BTreeMap<String, Table>>,
    /// The artifacts still to be indexed when the report was opened.
    waiting: BTreeMap<String, Waiting>,
    key: String,
    package: PathBuf,
    /// The source files the package holds, by the name each has in it, and
    /// the path each had on the endpoint. Nothing else in the package is
    /// given out by name.
    sources: BTreeMap<String, String>,
}

/// How far the indexing of one large artifact has got.
struct Waiting {
    /// How many entries its result says it has.
    total: u64,
    done: AtomicU64,
    /// Why it could not be indexed, once that is so.
    failed: std::sync::OnceLock<String>,
}

/// An artifact whose entries are in files of their own.
struct Large {
    artifact: String,
    /// What its table is called, here and in the name of its database.
    table: String,
    columns: Vec<String>,
    result: Value,
}

/// An index as far as it must be made before the report is opened: every
/// artifact but the large ones.
struct Started {
    tables: BTreeMap<String, Table>,
    results: Map<String, Value>,
    /// Those still to be indexed, none for an index made before.
    large: Vec<Large>,
    /// The message templates the machine's catalog gave.
    templates: Value,
}

/// Where a large artifact's table is kept: in a database of its own beside
/// the index, so that it can be filled while the others are read. (SQLite
/// lets one writer at a time into a database, and keeps readers out of one
/// while a large change is made to it.)
fn own_file(database: &Path, table: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(format!("-{table}"));
    PathBuf::from(name)
}

/// Opens a database of the index, made first as a file only its owner may
/// read: the index holds the package's entries, and the temporary folder
/// it is in may be shared by everyone on the machine.
fn open_private(path: &Path) -> rusqlite::Result<Connection> {
    let made = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path);
    #[cfg(unix)]
    if made.is_ok() {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    drop(made);
    Connection::open(path)
}

/// Every file an index is made of: the database, then each database beside
/// it.
fn index_files(database: &Path) -> Vec<PathBuf> {
    let mut files = vec![database.to_path_buf()];
    let name = database.file_name().unwrap_or_default().to_string_lossy();
    let beside = database
        .parent()
        .and_then(|folder| std::fs::read_dir(folder).ok());
    for entry in beside.into_iter().flatten().flatten() {
        let other = entry.file_name();
        let of_this = other
            .to_string_lossy()
            .strip_prefix(&*name)
            .and_then(|rest| rest.strip_prefix("-a"))
            .is_some_and(|number| number.bytes().all(|c| c.is_ascii_digit()));
        if of_this {
            files.push(entry.path());
        }
    }
    files
}

/// Nothing in an index needs to survive a crash: one left unfinished is
/// built again.
const UNSAFE_BUT_QUICK: &str =
    "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA temp_store = MEMORY;";

/// Serves the report for `package` until `stop` is set (Ctrl-C at the
/// command line sets it). `ready` is told the address once the report can
/// be opened.
///
/// The index made to serve it holds the package's entries, in the
/// system's temporary folder. It is removed when serving stops, unless
/// `keep` asks for it to be left so that the same package opens at once
/// the next time; either way `say` is told where it is.
pub fn serve(
    package: &Path,
    registry: &Registry,
    keep: bool,
    stop: &AtomicBool,
    say: &mut dyn FnMut(&str),
    ready: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let data = crate::view::frame(package, registry)?;
    let sha256 = data["package"]["sha256"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let database = std::env::temp_dir().join(format!(
        "forensickle-view-{}.sqlite",
        sha256.get(..16).unwrap_or("package")
    ));
    serve_from(package, data, &sha256, &database, keep, stop, say, ready)
}

/// As `serve`, given what `serve` works out for itself: the report's
/// frame, the package's hash, and where the index goes.
#[allow(clippy::too_many_arguments)]
fn serve_from(
    package: &Path,
    mut data: Value,
    sha256: &str,
    database: &Path,
    keep: bool,
    stop: &AtomicBool,
    say: &mut dyn FnMut(&str),
    ready: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let started = index(package, &data, database, sha256, say);
    let served = started.and_then(|started| {
        say(&if keep {
            format!(
                "the index is {} and is kept when the report is closed: it holds the \
                 package's entries, so delete it when it is no longer wanted",
                database.display()
            )
        } else {
            format!(
                "the index is {} and is removed when the report is closed (--keep-index \
                 keeps it, so that this package opens at once the next time)",
                database.display()
            )
        });
        answer_until(
            package,
            data.take(),
            started,
            database,
            sha256,
            stop,
            say,
            ready,
        )
    });
    // However serving ended, an index that was not asked to be kept is
    // not left behind, nor is one that was not finished: it could not be
    // used again.
    let whole = served.as_ref().is_ok_and(|whole| *whole);
    if keep && !whole {
        say("the report was closed before the index was whole, so it is not kept");
    }
    if !(keep && whole) {
        say(&match remove_index(database) {
            Ok(()) => "the index is removed".to_string(),
            Err(e) => format!(
                "the index could not be removed ({e}): delete {} yourself",
                database.display()
            ),
        });
    }
    served.map(|_| ())
}

/// Removes the index, trying for a moment while the last request that was
/// being answered lets go of it.
fn remove_index(database: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    let mut left = Ok(());
    for file in index_files(database) {
        loop {
            match std::fs::remove_file(&file) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                // The others are removed all the same.
                Err(e) if tries == 20 => {
                    left = Err(e);
                    break;
                }
                Err(_) => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    }
    left
}

/// What each field of a table holds, as the page is told it.
/// The fields of a table that hold lists of times, for the page, which
/// has no rows to work that out from.
fn time_lists_of(table: &Table) -> Value {
    table
        .columns
        .iter()
        .zip(&table.time_lists)
        .filter(|(_, lists)| **lists)
        .map(|(column, _)| json!(column))
        .collect()
}

fn types_of(table: &Table) -> Value {
    Value::Object(
        table
            .columns
            .iter()
            .zip(&table.types)
            .map(|(column, kind)| (column.clone(), json!(kind)))
            .collect(),
    )
}

/// Answers requests for the report until `stop` is set, and meanwhile
/// indexes the large artifacts. Gives back whether the index is whole.
#[allow(clippy::too_many_arguments)]
fn answer_until(
    package: &Path,
    mut data: Value,
    started: Started,
    database: &Path,
    sha256: &str,
    stop: &AtomicBool,
    say: &mut dyn FnMut(&str),
    ready: &mut dyn FnMut(&str),
) -> Result<bool, String> {
    let Started {
        tables,
        mut results,
        mut large,
        templates,
    } = started;
    // The page is told it is being served, and what each artifact's fields
    // hold, since it has no rows to work that out from.
    data["served"] = json!(true);
    for (artifact, table) in &tables {
        if let Some(result) = results.get_mut(artifact) {
            result["types"] = types_of(table);
            result["time_lists"] = time_lists_of(table);
        }
    }
    let total = |large: &Large| large.result["entry_count"].as_u64().unwrap_or(0);
    // The smallest first, so that there is soonest something more to read.
    large.sort_by_key(total);
    for one in &large {
        results.insert(one.artifact.clone(), one.result.clone());
    }
    data["results"] = Value::Object(results);
    data["indexing"] = large.iter().map(|one| json!(one.artifact)).collect();
    let sources = kept_sources(&data["manifest"]);
    let key =
        forensickle_core::guid::new_guid(forensickle_core::time::epoch_ms_now())?.replace('-', "");
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("cannot listen on this machine: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let served = Arc::new(Served {
        page: crate::view::render(&data),
        database: database.to_path_buf(),
        tables: RwLock::new(tables),
        waiting: large
            .iter()
            .map(|one| {
                let waiting = Waiting {
                    total: total(one),
                    done: AtomicU64::new(0),
                    failed: std::sync::OnceLock::new(),
                };
                (one.artifact.clone(), waiting)
            })
            .collect(),
        key,
        package: package.to_path_buf(),
        sources,
    });
    // Asked every so often whether to stop, between requests.
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot listen on this machine: {e}"))?;
    if !large.is_empty() {
        let last = large.last().expect("there is one");
        say(&format!(
            "the report can be read now; {} of its artifacts are still being indexed, the largest \
             {} ({} entries)",
            large.len(),
            last.artifact,
            total(last)
        ));
    }
    ready(&format!("http://127.0.0.1:{port}/{}/", served.key));
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(large.len());
    let next = AtomicUsize::new(0);
    let (tell, told) = mpsc::channel();
    let mut whole = large.is_empty();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let (tell, next, large, served, templates) =
                (tell.clone(), &next, &large, &served, &templates);
            scope.spawn(move || {
                while let Some((at, one)) = {
                    let at = next.fetch_add(1, Ordering::Relaxed);
                    large.get(at).map(|one| (at, one))
                } {
                    let done = &served.waiting[&one.artifact].done;
                    // A fault in one is that one's: the rest of the report
                    // can still be read.
                    let made = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        index_large(package, database, one, templates, stop, done)
                    }))
                    .unwrap_or_else(|_| Err("a fault in the viewer".to_string()));
                    if tell.send((at, made)).is_err() || stop.load(Ordering::Relaxed) {
                        return;
                    }
                }
            });
        }
        let mut made: Vec<(&Large, Table)> = Vec::new();
        let mut answered = 0;
        while !stop.load(Ordering::Relaxed) {
            while let Ok((at, result)) = told.try_recv() {
                let one = &large[at];
                answered += 1;
                match result {
                    Ok(Some(table)) => {
                        // Those done in a moment are not worth a line each.
                        if table.rows > 100_000 {
                            say(&format!("{} is indexed", one.artifact));
                        }
                        made.push((one, table.clone()));
                        served
                            .tables
                            .write()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .insert(one.artifact.clone(), table);
                    }
                    Ok(None) => {}
                    Err(why) => {
                        say(&format!("{} could not be indexed: {why}", one.artifact));
                        let _ = served.waiting[&one.artifact].failed.set(why);
                    }
                }
                if answered == large.len() && made.len() == large.len() {
                    match finish(database, &made, sha256) {
                        Ok(()) => {
                            whole = true;
                            say("every artifact is indexed");
                        }
                        Err(e) => say(&format!("the index could not be finished: {e}")),
                    }
                }
            }
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                }
                Err(_) => continue,
            };
            let served = served.clone();
            std::thread::spawn(move || {
                // A request that cannot be answered is dropped; the browser
                // shows that it failed.
                let _ = stream
                    .set_nonblocking(false)
                    .and_then(|()| answer(stream, &served, port));
            });
        }
    });
    Ok(whole)
}

/// How far each artifact that was still to be indexed has got, as the page
/// asks for it: what it needs to show one that is done is given with it.
fn progress(served: &Served) -> Value {
    let tables = served
        .tables
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let all: Map<String, Value> = served
        .waiting
        .iter()
        .map(|(artifact, waiting)| {
            let said = if let Some(table) = tables.get(artifact) {
                json!({ "state": "ready", "rows": table.rows,
                        "columns": table.columns, "types": types_of(table),
                        "time_lists": time_lists_of(table) })
            } else if let Some(why) = waiting.failed.get() {
                json!({ "state": "failed", "why": why })
            } else {
                json!({ "state": "indexing", "total": waiting.total,
                        "done": waiting.done.load(Ordering::Relaxed) })
            };
            (artifact.clone(), said)
        })
        .collect();
    Value::Object(all)
}

/// What marks a database as finished, and as made the way this version
/// makes one. A database without it, or with an earlier mark, is built
/// again.
const COMPLETE: &str = "complete, every artifact, large ones apart, lists of times known";

/// The artifacts a package has results for, by the name of each one's
/// result in the package.
fn result_names<R: Read + std::io::Seek>(archive: &zip::ZipArchive<R>) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = archive
        .file_names()
        .filter_map(|name| name.ok())
        .filter_map(|name| {
            let artifact = name.strip_prefix("results/")?.strip_suffix(".json")?;
            Some((artifact.to_string(), name.to_string()))
        })
        .collect();
    found.sort();
    found
}

/// Puts the entries of every artifact but the large ones into the
/// database, unless an earlier viewing of the same package already did it
/// for them all, and gives back each artifact's table with what its result
/// says apart from the entries. The large ones are left for
/// [`index_large`], which takes far longer: the report is opened first.
///
/// No entry is put in the page. A page that held them all could not be
/// opened once a package's results came to more than a browser will take
/// in one script, which a full collection's do; and the page then shows,
/// searches and sorts every artifact the same way, by asking for the rows.
/// Results are read one at a time, so the largest is the most held at once.
fn index(
    package: &Path,
    data: &Value,
    database: &Path,
    sha256: &str,
    say: &mut dyn FnMut(&str),
) -> Result<Started, String> {
    let file = std::fs::File::open(package)
        .map_err(|e| format!("cannot open {}: {e}", package.display()))?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file))
        .map_err(|e| format!("{} is not a Forensickle package: {e}", package.display()))?;
    let wanted = result_names(&archive);
    if let Some(known) = already_indexed(database, &wanted, sha256) {
        say("this package was indexed before; using that index");
        let (tables, results) = known;
        return Ok(Started {
            tables,
            results,
            large: Vec::new(),
            templates: Value::Null,
        });
    }
    let failed = |e: rusqlite::Error| format!("the viewer's database: {e}");
    for file in index_files(database) {
        let _ = std::fs::remove_file(file);
    }
    let mut db = open_private(database).map_err(failed)?;
    db.execute_batch(UNSAFE_BUT_QUICK).map_err(failed)?;
    db.execute_batch(
        "CREATE TABLE meta (artifact TEXT PRIMARY KEY, described TEXT NOT NULL,
                            result TEXT NOT NULL);",
    )
    .map_err(failed)?;
    let declared = |artifact: &str| -> Vec<String> {
        data["catalog"][artifact]["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|field| field.as_str().map(str::to_string))
            .collect()
    };
    let mut tables = BTreeMap::new();
    let mut results = Map::new();
    // Artifacts whose entries are in files of their own.
    let mut large: Vec<Large> = Vec::new();
    let mut templates_held = Value::Null;
    say(&format!(
        "indexing {} artifacts so that every entry can be shown...",
        wanted.len()
    ));
    for (number, (artifact, name)) in wanted.iter().enumerate() {
        let mut result: Value = {
            let entry = archive.by_name(name).map_err(|e| format!("{name}: {e}"))?;
            serde_json::from_reader(BufReader::with_capacity(1 << 20, entry))
                .map_err(|e| format!("{name}: {e}"))?
        };
        if result["entries_files"]
            .as_array()
            .is_some_and(|parts| !parts.is_empty())
        {
            let columns = declared(artifact);
            if columns.is_empty() {
                record(&db, artifact, None, &result).map_err(failed)?;
                results.insert(artifact.clone(), result);
                continue;
            }
            large.push(Large {
                artifact: artifact.clone(),
                table: format!("a{number}"),
                columns,
                result,
            });
            continue;
        }
        let entries = match result
            .as_object_mut()
            .and_then(|result| result.remove("entries"))
        {
            Some(Value::Array(entries)) => entries,
            // Not a list: left as it is.
            Some(other) => {
                result["entries"] = other;
                Vec::new()
            }
            None => Vec::new(),
        };
        if artifact == "event_message_catalog" {
            templates_held = json!({ "messages": entries });
        }
        // The fields the artifact declares that an entry has, in the order
        // declared, and then any other an entry has, in order of name.
        let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for entry in &entries {
            if let Some(fields) = entry.as_object() {
                seen.extend(fields.keys().map(String::as_str));
            }
        }
        let fields = declared(artifact);
        let mut columns: Vec<String> = fields
            .iter()
            .filter(|field| seen.contains(field.as_str()))
            .cloned()
            .collect();
        columns.extend(
            seen.iter()
                .filter(|field| !fields.iter().any(|known| known == *field))
                .map(|field| field.to_string()),
        );
        if columns.is_empty() {
            // Nothing to make a table of: no entries, or none with fields.
            result["entries"] = Value::Array(entries);
            record(&db, artifact, None, &result).map_err(failed)?;
            results.insert(artifact.clone(), result);
            continue;
        }
        let table = fill(
            &mut db,
            &format!("a{number}"),
            columns,
            &mut entries
                .iter()
                .map(|entry| Ok(std::borrow::Cow::Borrowed(entry))),
            None,
        )?;
        result["entry_count"] = json!(table.rows);
        result["columns"] = json!(table.columns);
        result["served_rows"] = json!(true);
        record(&db, artifact, Some(&table), &result).map_err(failed)?;
        tables.insert(artifact.clone(), table);
        results.insert(artifact.clone(), result);
    }
    Ok(Started {
        tables,
        results,
        large,
        templates: templates_held,
    })
}

/// Puts the entries of one large artifact into a database of its own, and
/// gives back its table. `None` if `stop` was set before it was done.
/// `done` is kept at how many entries are in.
fn index_large(
    package: &Path,
    database: &Path,
    large: &Large,
    templates_held: &Value,
    stop: &AtomicBool,
    done: &AtomicU64,
) -> Result<Option<Table>, String> {
    let file = std::fs::File::open(package)
        .map_err(|e| format!("cannot open {}: {e}", package.display()))?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file))
        .map_err(|e| format!("{} is not a Forensickle package: {e}", package.display()))?;
    let mut db = open_private(&own_file(database, &large.table))
        .map_err(|e| format!("the viewer's database: {e}"))?;
    db.execute_batch(UNSAFE_BUT_QUICK)
        .map_err(|e| format!("the viewer's database: {e}"))?;
    // Event logs collected on Windows carry their message templates;
    // each event's message is put together here, so it is shown,
    // searched and sorted like any other field.
    // Where they were parsed away from the machine, the templates the
    // machine's catalog gave stand in.
    let held = if large.result["summary"]["messages"].is_array() {
        &large.result["summary"]
    } else {
        templates_held
    };
    let templates = forensickle_parsers::event_messages::templates(held);
    let with_message = |entry: &mut Value| {
        if !templates.is_empty() && entry["message"].is_null() {
            let message = forensickle_parsers::event_messages::template_for(&templates, entry)
                .and_then(|template| {
                    forensickle_parsers::event_messages::render(template, &entry["data"])
                });
            if let Some(message) = message {
                entry["message"] = message.into();
            }
        }
    };
    // Every line of every file, one entry to a line.
    let mut table = empty_table(&mut db, &large.table, large.columns.clone())?;
    table.apart = true;
    for part in large.result["entries_files"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let entry = archive
            .by_name(part)
            .map_err(|_| format!("{part} is missing from the package"))?;
        let mut lines = BufReader::with_capacity(1 << 20, entry)
            .lines()
            .take_while(|_| !stop.load(Ordering::Relaxed))
            .filter_map(|line| match line {
                Err(e) => Some(Err(format!("{part} cannot be read: {e}"))),
                Ok(line) if line.trim().is_empty() => None,
                Ok(line) => {
                    done.fetch_add(1, Ordering::Relaxed);
                    Some(
                        serde_json::from_str::<Value>(&line)
                            .map(std::borrow::Cow::Owned)
                            .map_err(|e| format!("{part} holds a line that is not an entry: {e}")),
                    )
                }
            });
        table = more(&mut db, table, &mut lines, Some(&with_message))?;
        if stop.load(Ordering::Relaxed) {
            return Ok(None);
        }
    }
    if table.rows == 0 {
        table.types = table.seen.iter().map(|_| "string").collect();
        table.nested = vec![false; table.columns.len()];
        table.time_lists = vec![false; table.columns.len()];
    }
    Ok(Some(table))
}

/// Marks an index as whole, once every large artifact's entries are in:
/// what each of those holds is written down with the rest, and then, last,
/// the mark and the whole hash of the package it was made from.
fn finish(database: &Path, large: &[(&Large, Table)], sha256: &str) -> rusqlite::Result<()> {
    let mut db = Connection::open(database)?;
    let all = db.transaction()?;
    for (large, table) in large {
        record(&all, &large.artifact, Some(table), &large.result)?;
    }
    all.execute("INSERT INTO meta VALUES ('', ?1, ?2)", [COMPLETE, sha256])?;
    all.commit()
}

/// Writes down an artifact's table, if it has one, and what its result
/// says apart from its entries.
fn record(
    db: &Connection,
    artifact: &str,
    table: Option<&Table>,
    result: &Value,
) -> rusqlite::Result<usize> {
    db.execute(
        "INSERT INTO meta VALUES (?1, ?2, ?3)",
        (
            artifact,
            table
                .map(|table| describe(table).to_string())
                .unwrap_or_default(),
            result.to_string(),
        ),
    )
}

/// Entries to put into a table: ones already held, or ones read a line at
/// a time, any of which may fail to be read.
type Entries<'a> = dyn Iterator<Item = Result<std::borrow::Cow<'a, Value>, String>> + 'a;

/// Makes the table `name` with a column for each of `columns` and puts
/// `entries` into it. `each`, if there is one, is given every entry before
/// it is stored.
fn fill(
    db: &mut Connection,
    name: &str,
    columns: Vec<String>,
    entries: &mut Entries,
    each: Option<&dyn Fn(&mut Value)>,
) -> Result<Table, String> {
    let table = empty_table(db, name, columns)?;
    more(db, table, entries, each)
}

/// Makes the table `name` with a column for each of `columns`.
fn empty_table(db: &mut Connection, name: &str, columns: Vec<String>) -> Result<Table, String> {
    let failed = |e: rusqlite::Error| format!("the viewer's database: {e}");
    let listed: Vec<String> = (0..columns.len()).map(|n| format!("c{n}")).collect();
    db.execute_batch(&format!("CREATE TABLE {name} ({});", listed.join(", ")))
        .map_err(failed)?;
    Ok(Table {
        name: name.to_string(),
        types: Vec::new(),
        nested: Vec::new(),
        time_lists: Vec::new(),
        seen: vec![Seen::default(); columns.len()],
        columns,
        rows: 0,
        apart: false,
    })
}

/// Puts more entries into a table already made.
fn more(
    db: &mut Connection,
    mut table: Table,
    entries: &mut Entries,
    each: Option<&dyn Fn(&mut Value)>,
) -> Result<Table, String> {
    let failed = |e: rusqlite::Error| format!("the viewer's database: {e}");
    let transaction = db.transaction().map_err(failed)?;
    {
        let marks = vec!["?"; table.columns.len()].join(", ");
        let mut insert = transaction
            .prepare(&format!("INSERT INTO {} VALUES ({marks})", table.name))
            .map_err(failed)?;
        for entry in entries {
            let mut entry = entry?;
            if let Some(each) = each {
                each(entry.to_mut());
            }
            let seen = &mut table.seen;
            let values = table.columns.iter().enumerate().map(|(n, column)| {
                let value = &entry[column];
                seen[n].note(value);
                stored(value)
            });
            insert.execute(params_from_iter(values)).map_err(failed)?;
            table.rows += 1;
        }
    }
    transaction.commit().map_err(failed)?;
    table.types = table
        .columns
        .iter()
        .zip(&table.seen)
        .map(|(column, seen)| seen.kind(column))
        .collect();
    table.nested = table.seen.iter().map(|seen| seen.nested).collect();
    table.time_lists = table
        .columns
        .iter()
        .zip(&table.seen)
        .map(|(column, seen)| seen.lists_times(column))
        .collect();
    Ok(table)
}

/// The index an earlier viewing left at `database`, if it is this
/// package's and is whole: it says it was finished, it was made from a
/// package of this hash (its file's name carries only the start of the
/// hash), it has the artifacts this package has results for, and each of
/// its tables holds as many rows as it says. Anything else is not used,
/// and the index is built again.
fn already_indexed(
    database: &Path,
    wanted: &[(String, String)],
    sha256: &str,
) -> Option<(BTreeMap<String, Table>, Map<String, Value>)> {
    let db = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    let mut tables = BTreeMap::new();
    let mut results = Map::new();
    let mut complete = false;
    let mut all = db
        .prepare("SELECT artifact, described, result FROM meta")
        .ok()?;
    let rows = all
        .query_map((), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .ok()?;
    for row in rows {
        let (artifact, described, result) = row.ok()?;
        if artifact.is_empty() {
            complete = described == COMPLETE && result == sha256;
            continue;
        }
        if !described.is_empty() {
            tables.insert(artifact.clone(), described_table(&described)?);
        }
        results.insert(artifact, serde_json::from_str(&result).ok()?);
    }
    let same = results.len() == wanted.len()
        && wanted
            .iter()
            .all(|(artifact, _)| results.contains_key(artifact));
    if !(complete && same) {
        return None;
    }
    for table in tables.values() {
        let apart;
        let db = if table.apart {
            let file = own_file(database, &table.name);
            apart = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
            &apart
        } else {
            &db
        };
        let held: i64 = db
            .query_row(&format!("SELECT count(*) FROM {}", table.name), (), |row| {
                row.get(0)
            })
            .ok()?;
        if u64::try_from(held).ok() != Some(table.rows) {
            return None;
        }
    }
    Some((tables, results))
}

fn describe(table: &Table) -> Value {
    json!({
        "name": table.name, "columns": table.columns, "types": table.types,
        "nested": table.nested, "time_lists": table.time_lists,
        "rows": table.rows, "apart": table.apart,
    })
}

fn described_table(text: &str) -> Option<Table> {
    let value: Value = serde_json::from_str(text).ok()?;
    let texts = |field: &str| -> Option<Vec<String>> {
        value[field]
            .as_array()?
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect()
    };
    Some(Table {
        name: value["name"].as_str()?.to_string(),
        columns: texts("columns")?,
        types: texts("types")?
            .iter()
            .map(|kind| match kind.as_str() {
                "number" => "number",
                "boolean" => "boolean",
                "time" => "time",
                _ => "string",
            })
            .collect(),
        nested: value["nested"]
            .as_array()?
            .iter()
            .map(|item| item.as_bool().unwrap_or(false))
            .collect(),
        time_lists: value["time_lists"]
            .as_array()?
            .iter()
            .map(|item| item.as_bool().unwrap_or(false))
            .collect(),
        rows: value["rows"].as_u64()?,
        seen: Vec::new(),
        apart: value["apart"].as_bool()?,
    })
}

/// What one field has held so far, to say what kind of field it is.
#[derive(Clone, Default)]
struct Seen {
    booleans: u64,
    numbers: u64,
    times: u64,
    others: u64,
    nested: bool,
    /// The items of the lists it has held, and how many of them were
    /// times.
    listed: u64,
    listed_times: u64,
}

impl Seen {
    fn note(&mut self, value: &Value) {
        match value {
            Value::Null => {}
            Value::Bool(_) => self.booleans += 1,
            Value::Number(number) => {
                self.numbers += 1;
                // Milliseconds since 1970 that fall between 1973 and 2286.
                if number.as_f64().is_some_and(|n| n > 1e11 && n < 1e13) {
                    self.times += 1;
                }
            }
            Value::String(text) => self.others += u64::from(!text.is_empty()),
            Value::Array(_) | Value::Object(_) => {
                self.others += 1;
                self.nested = true;
                for item in value.as_array().into_iter().flatten() {
                    self.listed += 1;
                    if item.as_f64().is_some_and(|n| n > 1e11 && n < 1e13) {
                        self.listed_times += 1;
                    }
                }
            }
        }
    }

    /// Whether the field holds lists of times: its name says it holds
    /// times, and every item of every list in it could be one. The same
    /// rule the page uses for the rows it holds itself.
    fn lists_times(&self, column: &str) -> bool {
        names_a_time(column) && self.listed > 0 && self.listed_times == self.listed
    }

    /// The same rule the page uses for the rows it holds itself.
    fn kind(&self, column: &str) -> &'static str {
        let (b, n, s) = (self.booleans > 0, self.numbers > 0, self.others > 0);
        if b && !n && !s {
            "boolean"
        } else if n && !s && !b {
            if names_a_time(column) && self.times == self.numbers {
                "time"
            } else {
                "number"
            }
        } else {
            "string"
        }
    }
}

/// Whether a field's name says it holds a time: the same list the page has.
fn names_a_time(column: &str) -> bool {
    const ENDINGS: [&str; 18] = [
        "time",
        "used",
        "date",
        "write",
        "created",
        "modified",
        "accessed",
        "changed",
        "terminated",
        "timestamp",
        "started",
        "finished",
        "run",
        "runs",
        "installed",
        "connected",
        "removed",
        "mounted",
    ];
    let last = column.rsplit('_').next().unwrap_or(column);
    ENDINGS.contains(&last)
}

/// A value as the database keeps it.
fn stored(value: &Value) -> Sql {
    match value {
        Value::Null => Sql::Null,
        Value::Bool(truth) => Sql::Integer(i64::from(*truth)),
        Value::Number(number) => match (number.as_i64(), number.as_f64()) {
            (Some(whole), _) => Sql::Integer(whole),
            // Too large for the database's whole numbers: kept as written.
            (None, _) if number.is_u64() => Sql::Text(number.to_string()),
            (None, Some(real)) => Sql::Real(real),
            (None, None) => Sql::Text(number.to_string()),
        },
        Value::String(text) => Sql::Text(text.clone()),
        nested => Sql::Text(nested.to_string()),
    }
}

/// Reads one request and answers it.
fn answer(mut stream: TcpStream, served: &Served, port: u16) -> std::io::Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut first = String::new();
    reader.by_ref().take(16 * 1024).read_line(&mut first)?;
    let mut host = String::new();
    let mut limit = 64;
    loop {
        let mut line = String::new();
        reader.by_ref().take(16 * 1024).read_line(&mut line)?;
        limit -= 1;
        if line.trim().is_empty() || limit == 0 {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                host = value.trim().to_ascii_lowercase();
            }
        }
    }
    let mut parts = first.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let here = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    if method != "GET" || !here.contains(&host) {
        return respond(&mut stream, "403 Forbidden", "text/plain", b"refused");
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let Some(rest) = path
        .strip_prefix('/')
        .and_then(|path| path.strip_prefix(served.key.as_str()))
    else {
        return respond(&mut stream, "404 Not Found", "text/plain", b"not found");
    };
    match rest {
        "/" | "" => respond(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            served.page.as_bytes(),
        ),
        "/progress" => respond(
            &mut stream,
            "200 OK",
            "application/json",
            progress(served).to_string().as_bytes(),
        ),
        "/source" => source(&mut stream, served, &parameters(query)),
        "/export" => export(&mut stream, served, &parameters(query)),
        "/rows" => {
            let (status, body) = match rows(served, &parameters(query)) {
                Ok(found) => ("200 OK", found),
                Err(why) => ("400 Bad Request", json!({ "error": why })),
            };
            respond(
                &mut stream,
                status,
                "application/json",
                body.to_string().as_bytes(),
            )
        }
        _ => respond(&mut stream, "404 Not Found", "text/plain", b"not found"),
    }
}

/// The source files a package holds, as its manifest lists them.
fn kept_sources(manifest: &Value) -> BTreeMap<String, String> {
    manifest["artifacts"]
        .as_object()
        .into_iter()
        .flat_map(|artifacts| artifacts.values())
        .flat_map(|artifact| artifact["source_files"].as_array().into_iter().flatten())
        .filter_map(|source| {
            let kept = source["package_path"].as_str()?;
            let original = source["original_path"].as_str().unwrap_or(kept);
            Some((kept.to_string(), original.to_string()))
        })
        .collect()
}

/// How much of a file is looked at to say what it is, and how much of one
/// that is not text is written out.
const LOOKED_AT: usize = 64 * 1024;
/// The largest property list written out as text.
const LARGEST_LIST: u64 = 32 * 1024 * 1024;

/// What a source file is shown as.
enum Shown {
    /// As it is, in the character set named.
    Text(&'static str),
    /// Written out by the viewer.
    Written(String),
}

/// Says how to show a file that begins with `head` and is `size` long.
fn shown(head: &[u8], size: u64) -> Shown {
    if head.starts_with(&[0xff, 0xfe]) {
        return Shown::Text("utf-16le");
    }
    if head.starts_with(&[0xfe, 0xff]) {
        return Shown::Text("utf-16be");
    }
    // Text has no zero in it, and little that is not printed. Letters
    // outside the plain alphabet are all past 127 and are not counted.
    let odd = head
        .iter()
        .filter(|&&c| c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b))
        .count();
    if !head.contains(&0) && odd * 50 <= head.len() {
        return Shown::Text("utf-8");
    }
    Shown::Written(dump(head, size))
}

/// Bytes as a reader of files shows them: where, in hexadecimal, and the
/// letters among them.
fn dump(head: &[u8], size: u64) -> String {
    use std::fmt::Write;
    let mut out = format!("This file is not text. It is {size} bytes long");
    out.push_str(&if size > head.len() as u64 {
        format!(
            "; the first {} are shown. Save a copy to open it in another program.\n\n",
            head.len()
        )
    } else {
        ".\n\n".to_string()
    });
    for (n, line) in head.chunks(16).enumerate() {
        let _ = write!(out, "{:08x}  ", n * 16);
        for at in 0..16 {
            match line.get(at) {
                Some(byte) => {
                    let _ = write!(out, "{byte:02x} ");
                }
                None => out.push_str("   "),
            }
            if at == 7 {
                out.push(' ');
            }
        }
        out.push(' ');
        out.extend(line.iter().map(|&byte| match byte {
            0x20..=0x7e => byte as char,
            _ => '.',
        }));
        out.push('\n');
    }
    out
}

/// One of the package's source files: to look at, or (`save`) to keep a
/// copy of as it is.
///
/// A source is whatever was on the endpoint, so a browser is never given
/// one to make sense of. To look at it is always plain text, whatever it
/// is: a page shows its markup and a script its lines. The browser is told
/// too to run nothing in it, to guess at nothing, and to treat it as from
/// somewhere else than the report, so that nothing in it could ask the
/// agent for the rest of the package.
fn source(
    stream: &mut TcpStream,
    served: &Served,
    asked: &BTreeMap<String, String>,
) -> std::io::Result<()> {
    let name = asked.get("p").map(String::as_str).unwrap_or_default();
    let Some(original) = served.sources.get(name) else {
        return respond(
            stream,
            "404 Not Found",
            "text/plain",
            b"no such source in this package",
        );
    };
    let unread = |stream: &mut TcpStream, why: String| {
        let why = format!("{name} cannot be read from the package: {why}");
        respond(
            stream,
            "500 Internal Server Error",
            "text/plain; charset=utf-8",
            why.as_bytes(),
        )
    };
    let archive = std::fs::File::open(&served.package)
        .map_err(|e| e.to_string())
        .and_then(|file| zip::ZipArchive::new(BufReader::new(file)).map_err(|e| e.to_string()));
    let mut archive = match archive {
        Ok(archive) => archive,
        Err(why) => return unread(stream, why),
    };
    let mut entry = match archive.by_name(name) {
        Ok(entry) => entry,
        Err(e) => return unread(stream, e.to_string()),
    };
    let size = entry.size();
    let save = asked.contains_key("save");
    let mut head = Vec::new();
    if let Err(e) = entry.by_ref().take(LOOKED_AT as u64).read_to_end(&mut head) {
        return unread(stream, e.to_string());
    }
    let (kind, held) = if save {
        ("application/octet-stream".to_string(), None)
    } else if head.starts_with(b"bplist") && size <= LARGEST_LIST {
        if let Err(e) = entry.read_to_end(&mut head) {
            return unread(stream, e.to_string());
        }
        let text = match forensickle_parsers::property_list(&head) {
            Some(list) => format!(
                "A property list in Apple's binary form, written out here as JSON: times are \
                 milliseconds since 1970, and raw bytes are in hexadecimal, shortened past 64. Save a \
                 copy for the file itself.\n\n{}\n",
                serde_json::to_string_pretty(&list).unwrap_or_default()
            ),
            None => dump(&head[..head.len().min(LOOKED_AT)], size),
        };
        ("text/plain; charset=utf-8".to_string(), Some(text))
    } else {
        match shown(&head, size) {
            Shown::Text(set) => (format!("text/plain; charset={set}"), None),
            Shown::Written(text) => ("text/plain; charset=utf-8".to_string(), Some(text)),
        }
    };
    let length = held.as_ref().map_or(size, |text| text.len() as u64);
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {length}\r\n\
         Content-Security-Policy: default-src 'none'; sandbox\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\nReferrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n"
    )?;
    if save {
        write!(
            stream,
            "Content-Disposition: attachment; filename*=UTF-8''{}\r\n",
            file_name(original)
        )?;
    }
    stream.write_all(b"\r\n")?;
    match held {
        Some(text) => stream.write_all(text.as_bytes())?,
        None => {
            stream.write_all(&head)?;
            std::io::copy(&mut entry, stream)?;
        }
    }
    stream.flush()
}

/// The name a copy of a source is saved under: the one it had, with every
/// character but the plainest written as `%xx`.
fn file_name(original: &str) -> String {
    let name = original
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or("source");
    name.bytes()
        .map(|c| match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' => (c as char).to_string(),
            c => format!("%{c:02X}"),
        })
        .collect()
}

fn respond(stream: &mut TcpStream, status: &str, kind: &str, body: &[u8]) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

/// The parts of a query, with `%xx` and `+` undone.
fn parameters(query: &str) -> BTreeMap<String, String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (decoded(name), decoded(value)))
        .collect()
}

fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = |at: usize| {
            bytes
                .get(at..at + 2)
                .and_then(|pair| std::str::from_utf8(pair).ok())
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        };
        match (bytes[at], hex(at + 1)) {
            (b'%', Some(byte)) => {
                out.push(byte);
                at += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                at += 1;
            }
            (byte, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A time as the page writes it, for searching by what is shown.
fn shown_time(column: &str) -> String {
    format!(
        "(strftime('%Y-%m-%d %H:%M:%S', {column} / 1000, 'unixepoch') || '.' || \
         printf('%03d', {column} % 1000))"
    )
}

/// The first and last millisecond a time can be if it is shown starting
/// with `text`, as in `2024-03` or `2024-03-01 1`. The range can be a
/// little too wide (it takes every month to have 31 days), never too
/// narrow. `None` if `text` is not the start of a date.
fn time_range(text: &str) -> Option<(i64, i64)> {
    const SHAPE: &[u8] = b"0000-00-00 00:00:00.000";
    let typed = text.as_bytes();
    if typed.len() < 4 || typed.len() > SHAPE.len() {
        return None;
    }
    let fits = typed.iter().zip(SHAPE).all(|(c, shape)| match shape {
        b'0' => c.is_ascii_digit(),
        b' ' => *c == b' ' || *c == b'T',
        mark => c == mark,
    });
    if !fits {
        return None;
    }
    // What is not typed is as low as it can be, then as high.
    let filled = |with: u8| -> Vec<i64> {
        let mut whole = typed.to_vec();
        whole.extend(
            SHAPE[typed.len()..]
                .iter()
                .map(|shape| if *shape == b'0' { with } else { *shape }),
        );
        [
            (0, 4),
            (5, 7),
            (8, 10),
            (11, 13),
            (14, 16),
            (17, 19),
            (20, 23),
        ]
        .iter()
        .map(|&(from, to)| {
            std::str::from_utf8(&whole[from..to])
                .ok()
                .and_then(|digits| digits.parse().ok())
                .unwrap_or(0)
        })
        .collect()
    };
    let (low, high) = (filled(b'0'), filled(b'9'));
    let moment = |part: &[i64]| {
        // Days since 1970 for a date, by the usual reckoning.
        let (year, month, day) = (part[0], part[1], part[2]);
        let year = if month <= 2 { year - 1 } else { year };
        let era = year.div_euclid(400);
        let of_era = year.rem_euclid(400);
        let of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
        let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
        (((days * 24 + part[3]) * 60 + part[4]) * 60 + part[5]) * 1000 + part[6]
    };
    let low = [
        low[0],
        low[1].max(1),
        low[2].max(1),
        low[3],
        low[4],
        low[5],
        low[6],
    ];
    let high = [
        high[0],
        high[1].min(12),
        high[2].min(31),
        high[3].min(23),
        high[4].min(59),
        high[5].min(59),
        high[6],
    ];
    // A month of 13 or an hour of 24 is the start of no date at all.
    if low[1] > 12 || low[2] > 31 || low[3] > 23 || low[4] > 59 || low[5] > 59 {
        return Some((1, 0));
    }
    Some((moment(&low), moment(&high)))
}

/// `text` as a pattern for LIKE that matches it wherever it occurs.
fn pattern(text: &str, before: bool, after: bool) -> Sql {
    let mut escaped = String::new();
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    Sql::Text(format!(
        "{}{escaped}{}",
        if before { "%" } else { "" },
        if after { "%" } else { "" }
    ))
}

/// The conditions a request asks for, and the values that go in them.
fn conditions(
    table: &Table,
    asked: &BTreeMap<String, String>,
) -> Result<(String, Vec<Sql>), String> {
    let mut clauses: Vec<String> = Vec::new();
    let mut values: Vec<Sql> = Vec::new();
    // What a column is compared as when it is searched as text.
    let as_text = |n: usize| {
        if table.types[n] == "time" {
            shown_time(&format!("c{n}"))
        } else if table.time_lists[n] {
            // A list of times, as the page shows it: each as a time, with
            // `, ` between them. Anything in the field that is not a list
            // is looked at as it is.
            format!(
                "(CASE WHEN json_valid(c{n}) AND json_type(c{n}) = 'array' THEN \
                 (SELECT group_concat({}, ', ') FROM json_each(c{n})) ELSE c{n} END)",
                shown_time("value")
            )
        } else {
            format!("c{n}")
        }
    };
    let search = asked.get("q").map(|q| q.trim()).unwrap_or_default();
    if !search.is_empty() {
        // Text is looked for where there is text. Numbers and times are
        // looked through only for something that could be in one, which
        // spares most searches most of the work.
        let could_be_a_number = search
            .chars()
            .all(|c| c.is_ascii_digit() || "-:. ".contains(c));
        let any: Vec<String> = (0..table.columns.len())
            .filter(|&n| match table.types[n] {
                "string" => true,
                "boolean" => false,
                _ => could_be_a_number,
            })
            .map(|n| {
                values.push(pattern(search, true, true));
                let like = format!("{} LIKE ?{} ESCAPE '\\'", as_text(n), values.len());
                // The start of a date says between which two moments a
                // time must lie, which is far quicker to check than its
                // text, so that is checked first.
                match time_range(search).filter(|_| table.types[n] == "time") {
                    Some((from, to)) => format!("(c{n} BETWEEN {from} AND {to} AND {like})"),
                    None => like,
                }
            })
            .collect();
        clauses.push(if any.is_empty() {
            "0".to_string()
        } else {
            format!("({})", any.join(" OR "))
        });
    }
    let filters: Value = match asked.get("f") {
        Some(text) if !text.is_empty() => {
            serde_json::from_str(text).map_err(|e| format!("the filters are not JSON: {e}"))?
        }
        _ => Value::Null,
    };
    for (column, filter) in filters.as_object().into_iter().flatten() {
        let n = table
            .columns
            .iter()
            .position(|known| known == column)
            .ok_or_else(|| format!("no field named {column}"))?;
        let c = format!("c{n}");
        let op = filter["op"].as_str().unwrap_or_default();
        let blank = format!("({c} IS NULL OR {c} = '' OR {c} = '[]')");
        // A filter that says what a value is or holds may name several
        // (`values`); any other has one (`value`).
        let as_text_of = |value: &Value| match value {
            Value::String(text) => text.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        let many = matches!(
            op,
            "contains"
                | "not_contains"
                | "equals"
                | "not_equals"
                | "starts_with"
                | "ends_with"
                | "eq"
                | "neq"
        ) && table.types[n] != "boolean";
        let texts: Vec<String> = match filter["values"].as_array() {
            Some(several) if many && !several.is_empty() => {
                several.iter().map(as_text_of).collect()
            }
            _ => vec![as_text_of(&filter["value"])],
        };
        let mut bind = |value: Sql| {
            values.push(value);
            format!("?{}", values.len())
        };
        let mut each = Vec::with_capacity(texts.len());
        for text in &texts {
            each.push(match (table.types[n], op) {
                (_, "empty") => blank.clone(),
                (_, "not_empty") => format!("NOT {blank}"),
                ("boolean", _) => format!("{c} = {}", i64::from(text == "true")),
                ("number", "eq" | "neq" | "gte" | "lte" | "gt" | "lt") => {
                    let number: f64 = text
                        .parse()
                        .map_err(|_| format!("{text} is not a number"))?;
                    let sign = match op {
                        "eq" => "=",
                        "neq" => "<>",
                        "gte" => ">=",
                        "lte" => "<=",
                        "gt" => ">",
                        _ => "<",
                    };
                    format!(
                        "({c} IS NOT NULL AND {c} {sign} {})",
                        bind(Sql::Real(number))
                    )
                }
                ("time", "after" | "before") => {
                    let when = filter["when"].as_i64().ok_or("that is not a time")?;
                    let sign = if op == "after" { ">=" } else { "<=" };
                    format!(
                        "({c} IS NOT NULL AND {c} {sign} {})",
                        bind(Sql::Integer(when))
                    )
                }
                (_, "contains") => format!(
                    "{} LIKE {} ESCAPE '\\'",
                    as_text(n),
                    bind(pattern(text, true, true))
                ),
                (_, "not_contains") => format!(
                    "({c} IS NULL OR {} NOT LIKE {} ESCAPE '\\')",
                    as_text(n),
                    bind(pattern(text, true, true))
                ),
                (_, "equals") => format!(
                    "{} LIKE {} ESCAPE '\\'",
                    as_text(n),
                    bind(pattern(text, false, false))
                ),
                (_, "not_equals") => format!(
                    "({c} IS NULL OR {} NOT LIKE {} ESCAPE '\\')",
                    as_text(n),
                    bind(pattern(text, false, false))
                ),
                (_, "starts_with") => format!(
                    "{} LIKE {} ESCAPE '\\'",
                    as_text(n),
                    bind(pattern(text, false, true))
                ),
                (_, "ends_with") => format!(
                    "{} LIKE {} ESCAPE '\\'",
                    as_text(n),
                    bind(pattern(text, true, false))
                ),
                (_, other) => return Err(format!("no such filter as {other}")),
            });
        }
        // A row passes a filter that says what a value is if it matches any
        // of the values, and one that says what a value is not if it
        // matches none of them: "does not equal SAM or SYSTEM" leaves both
        // out. The page does the same with the rows it holds itself.
        let leaves_out = matches!(op, "not_contains" | "not_equals" | "neq");
        let clause = if each.len() == 1 {
            each.remove(0)
        } else {
            format!("({})", each.join(if leaves_out { " AND " } else { " OR " }))
        };
        clauses.push(clause);
    }
    let sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    Ok((sql, values))
}

/// The table a request names, and the database it is in.
fn asked_table(
    served: &Served,
    asked: &BTreeMap<String, String>,
) -> Result<(Table, PathBuf), String> {
    let artifact = asked.get("a").map(String::as_str).unwrap_or_default();
    let found = served
        .tables
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(artifact)
        .cloned();
    let Some(table) = found else {
        return Err(if served.waiting.contains_key(artifact) {
            "this artifact's entries are still being indexed".to_string()
        } else {
            "no such artifact in this report".to_string()
        });
    };
    let database = if table.apart {
        own_file(&served.database, &table.name)
    } else {
        served.database.clone()
    };
    Ok((table, database))
}

/// The order a request asks for its rows in. Empty values last whichever
/// way the rest are sorted, as the page does with the rows it holds itself.
fn ordered(table: &Table, asked: &BTreeMap<String, String>) -> String {
    match asked
        .get("s")
        .and_then(|column| table.columns.iter().position(|known| known == column))
    {
        Some(n) => format!(
            " ORDER BY (c{n} IS NULL OR c{n} = '') ASC, c{n} COLLATE NOCASE {}, rowid",
            if asked.get("d").map(String::as_str) == Some("desc") {
                "DESC"
            } else {
                "ASC"
            }
        ),
        None => " ORDER BY rowid".to_string(),
    }
}

/// One screenful of an artifact's rows, as a request asks for them.
fn rows(served: &Served, asked: &BTreeMap<String, String>) -> Result<Value, String> {
    let (table, database) = asked_table(served, asked)?;
    let table = &table;
    let number = |name: &str| asked.get(name).and_then(|text| text.parse::<usize>().ok());
    let offset = number("o").unwrap_or(0);
    let limit = number("n").unwrap_or(200).clamp(1, MOST_ROWS);
    let (wanted, values) = conditions(table, asked)?;
    let order = ordered(table, asked);
    let failed = |e: rusqlite::Error| format!("the viewer's database: {e}");
    let open =
        || Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(failed);
    // How many rows match is counted while the screenful is fetched: each
    // looks at every row, and together they take the time of one.
    let count = || -> Result<u64, String> {
        if wanted.is_empty() {
            return Ok(table.rows);
        }
        open()?
            .query_row(
                &format!("SELECT COUNT(*) FROM {}{wanted}", table.name),
                params_from_iter(values.iter()),
                |row| row.get::<_, i64>(0),
            )
            .map(|rows| rows.max(0) as u64)
            .map_err(failed)
    };
    let (matched, out) = std::thread::scope(|scope| {
        let counting = scope.spawn(count);
        let fetched = fetch(&open()?, table, &wanted, &order, &values, limit, offset);
        let matched = counting
            .join()
            .map_err(|_| "the count could not be made".to_string())??;
        Ok::<_, String>((matched, fetched?))
    })?;
    Ok(json!({ "matched": matched, "all": table.rows, "rows": out }))
}

/// The rows of one screenful.
fn fetch(
    db: &Connection,
    table: &Table,
    wanted: &str,
    order: &str,
    values: &[Sql],
    limit: usize,
    offset: usize,
) -> Result<Vec<Value>, String> {
    let failed = |e: rusqlite::Error| format!("the viewer's database: {e}");
    let mut select = db
        .prepare(&format!(
            "SELECT * FROM {}{wanted}{order} LIMIT {limit} OFFSET {offset}",
            table.name
        ))
        .map_err(failed)?;
    let mut found = select
        .query(params_from_iter(values.iter()))
        .map_err(failed)?;
    let mut out = Vec::new();
    while let Some(row) = found.next().map_err(failed)? {
        let mut entry = Map::new();
        for (n, column) in table.columns.iter().enumerate() {
            let value = match row.get_ref(n).map_err(failed)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(whole) if table.types[n] == "boolean" => json!(whole != 0),
                ValueRef::Integer(whole) => json!(whole),
                ValueRef::Real(real) => json!(real),
                ValueRef::Text(text) => {
                    let text = String::from_utf8_lossy(text);
                    // A list or an object comes back as what it was.
                    match table.nested[n]
                        .then(|| serde_json::from_str::<Value>(&text).ok())
                        .flatten()
                    {
                        Some(nested) if nested.is_array() || nested.is_object() => nested,
                        _ => json!(text),
                    }
                }
                ValueRef::Blob(_) => Value::Null,
            };
            entry.insert(column.clone(), value);
        }
        out.push(Value::Object(entry));
    }
    Ok(out)
}

/// What an export is to hold, as a request asks for it.
struct Export {
    table: Table,
    database: PathBuf,
    /// The fields to write, in the order asked for.
    fields: Vec<usize>,
    how: How,
    wanted: String,
    order: String,
    values: Vec<Sql>,
    name: String,
}

/// A list of fields' names a request gives, as JSON.
fn named_fields(table: &Table, text: &str) -> Result<Vec<usize>, String> {
    let names: Vec<String> =
        serde_json::from_str(text).map_err(|e| format!("the columns are not a list: {e}"))?;
    names
        .iter()
        .map(|name| {
            table
                .columns
                .iter()
                .position(|known| known == name)
                .ok_or_else(|| format!("no field named {name}"))
        })
        .collect()
}

/// Reads what an export is asked to hold: the table, search, filters and
/// order as for a screenful of rows, and beside them the columns to write
/// (`c`, in order), the format (`t`), and whether text a spreadsheet would
/// read as a formula is to be neutralised (`x`).
fn asked_export(served: &Served, asked: &BTreeMap<String, String>) -> Result<Export, String> {
    let (table, database) = asked_table(served, asked)?;
    let format = asked
        .get("t")
        .and_then(|name| Format::named(name))
        .ok_or("the format must be csv or tsv")?;
    let fields = match asked.get("c") {
        Some(text) => named_fields(&table, text)?,
        None => (0..table.columns.len()).collect(),
    };
    if fields.is_empty() {
        return Err("no column is shown, so there is nothing to export".to_string());
    }
    let (wanted, values) = conditions(&table, asked)?;
    let narrowed = !wanted.is_empty();
    Ok(Export {
        order: ordered(&table, asked),
        how: How {
            format,
            neutralise: asked.get("x").map(String::as_str) == Some("1"),
        },
        name: format!(
            "{}{}.{}",
            asked.get("a").map(String::as_str).unwrap_or_default(),
            if narrowed { "_filtered" } else { "" },
            format.extension()
        ),
        wanted,
        values,
        fields,
        database,
        table,
    })
}

/// One value of a row as the table shows it.
fn shown_value(value: ValueRef, kind: &str, nested: bool, time_list: bool) -> Cell {
    match value {
        ValueRef::Null | ValueRef::Blob(_) => Cell::plain(""),
        ValueRef::Integer(whole) => Cell::plain(match kind {
            "boolean" => (whole != 0).to_string(),
            "time" => crate::export::time(whole),
            _ => whole.to_string(),
        }),
        ValueRef::Real(real) => Cell::plain(if kind == "time" && real.abs() <= 8.64e15 {
            crate::export::time(real.trunc() as i64)
        } else {
            crate::export::number(real)
        }),
        ValueRef::Text(text) => {
            let text = String::from_utf8_lossy(text);
            // A list or an object comes back as what it was.
            match nested
                .then(|| serde_json::from_str::<Value>(&text).ok())
                .flatten()
            {
                Some(held) if held.is_array() || held.is_object() => {
                    Cell::text(crate::export::nested(&held, time_list))
                }
                _ => Cell::text(text),
            }
        }
    }
}

/// Writes every row an export holds, a piece at a time, and gives back how
/// many there were.
fn write_export<W: Write>(export: &Export, body: &mut Chunked<W>) -> Result<u64, String> {
    let failed = |e: rusqlite::Error| format!("the viewer's database: {e}");
    let unsent = |e: std::io::Error| format!("the browser stopped listening: {e}");
    let table = &export.table;
    let db = Connection::open_with_flags(&export.database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(failed)?;
    let columns: Vec<String> = export.fields.iter().map(|n| format!("c{n}")).collect();
    let mut select = db
        .prepare(&format!(
            "SELECT {} FROM {}{}{}",
            columns.join(", "),
            table.name,
            export.wanted,
            export.order
        ))
        .map_err(failed)?;
    let mut found = select
        .query(params_from_iter(export.values.iter()))
        .map_err(failed)?;
    body.held().extend_from_slice(crate::export::MARK);
    let names: Vec<&str> = export
        .fields
        .iter()
        .map(|&n| table.columns[n].as_str())
        .collect();
    crate::export::heading(body.held(), &names, export.how);
    let mut written = 0;
    let mut values = Vec::with_capacity(export.fields.len());
    while let Some(row) = found.next().map_err(failed)? {
        values.clear();
        for (at, &n) in export.fields.iter().enumerate() {
            values.push(shown_value(
                row.get_ref(at).map_err(failed)?,
                table.types[n],
                table.nested[n],
                table.time_lists[n],
            ));
        }
        crate::export::row(body.held(), &values, export.how);
        written += 1;
        body.sent_if_full().map_err(unsent)?;
    }
    Ok(written)
}

/// Answers a request for a table as a file: the view the page has of it,
/// every row and not only a screenful. The file is sent as it is read from
/// the database, so one of millions of rows takes no more memory than one
/// of ten. If it cannot be finished the answer is left unfinished, which
/// the browser reports as a download that failed, and keeps no file of.
fn export(
    stream: &mut TcpStream,
    served: &Served,
    asked: &BTreeMap<String, String>,
) -> std::io::Result<()> {
    let export = match asked_export(served, asked) {
        Ok(export) => export,
        Err(why) => {
            return respond(
                stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                why.as_bytes(),
            )
        }
    };
    // A long file may take longer to send than a request may take to read.
    stream.set_write_timeout(None)?;
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\n\
         Content-Disposition: attachment; filename*=UTF-8''{}\r\n\
         Content-Security-Policy: default-src 'none'; sandbox\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\nReferrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        export.how.format.content_type(),
        file_name(&export.name)
    )?;
    let mut body = Chunked::new(std::io::BufWriter::new(&mut *stream));
    match write_export(&export, &mut body) {
        Ok(_) => body.finish(),
        // Dropped unfinished: see above.
        Err(why) => Err(std::io::Error::other(why)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table of five entries, as an artifact's would be indexed.
    fn served() -> (Served, PathBuf) {
        let database = std::env::temp_dir().join(format!(
            "forensickle-serve-test-{}-{:?}.sqlite",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&database);
        let db = Connection::open(&database).unwrap();
        db.execute_batch("CREATE TABLE a0 (c0, c1, c2, c3, c4);")
            .unwrap();
        let entries = [
            json!({"path": r"C:\Windows\notepad.exe", "size": 1000, "in_use": true, "created": 1_709_251_200_000i64, "tags": ["a", "b"]}),
            json!({"path": r"C:\Users\analyst\50%_done.txt", "size": 20, "in_use": true, "created": 1_709_337_600_000i64, "tags": []}),
            json!({"path": r"C:\Users\analyst\gone.doc", "size": 300, "in_use": false, "created": null, "tags": null}),
            json!({"path": r"C:\Tools\a_b.exe", "size": null, "in_use": false, "created": 1_709_164_800_000i64, "tags": ["z"]}),
            json!({"path": "", "size": 5, "in_use": true, "created": 1_709_251_200_500i64, "tags": null}),
        ];
        let columns: Vec<String> = ["path", "size", "in_use", "created", "tags"]
            .iter()
            .map(|c| c.to_string())
            .collect();
        let mut seen = vec![Seen::default(); columns.len()];
        for entry in &entries {
            let values: Vec<Sql> = columns
                .iter()
                .enumerate()
                .map(|(n, column)| {
                    seen[n].note(&entry[column]);
                    stored(&entry[column])
                })
                .collect();
            db.execute(
                "INSERT INTO a0 VALUES (?, ?, ?, ?, ?)",
                params_from_iter(values),
            )
            .unwrap();
        }
        let table = Table {
            name: "a0".into(),
            types: columns.iter().zip(&seen).map(|(c, s)| s.kind(c)).collect(),
            nested: seen.iter().map(|s| s.nested).collect(),
            time_lists: columns
                .iter()
                .zip(&seen)
                .map(|(c, s)| s.lists_times(c))
                .collect(),
            columns,
            rows: entries.len() as u64,
            seen: Vec::new(),
            apart: false,
        };
        assert_eq!(
            table.types,
            ["string", "number", "boolean", "time", "string"]
        );
        // What is written down about a table reads back the same.
        let again = described_table(&describe(&table).to_string()).unwrap();
        assert_eq!(
            (again.types, again.nested, again.rows),
            (table.types.clone(), table.nested.clone(), 5)
        );
        let served = Served {
            page: String::new(),
            database: database.clone(),
            tables: RwLock::new([("files".to_string(), table)].into_iter().collect()),
            waiting: BTreeMap::new(),
            package: PathBuf::new(),
            sources: BTreeMap::new(),
            key: "key".into(),
        };
        (served, database)
    }

    fn ask(served: &Served, query: &str) -> Value {
        rows(served, &parameters(query)).unwrap()
    }

    fn paths(found: &Value) -> Vec<&str> {
        found["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["path"].as_str().unwrap())
            .collect()
    }

    /// The file an export gives for a request, as text: what is asked of
    /// the agent over a connection, and what it sends back, taken out of
    /// the pieces it was sent in. None if the answer was left unfinished.
    fn exported(served: &Served, query: &str) -> (String, Option<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut answer_ = Vec::new();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (stream, _) = listener.accept().unwrap();
                let _ = answer(stream, served, port);
            });
            let mut asking = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(
                asking,
                "GET /key/export?{query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            )
            .unwrap();
            asking.read_to_end(&mut answer_).unwrap();
        });
        let split = answer_.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8(answer_[..split].to_vec()).unwrap();
        let mut rest = &answer_[split + 4..];
        if !head.contains("Transfer-Encoding: chunked") {
            return (head, Some(rest.to_vec()));
        }
        let mut body = Vec::new();
        loop {
            let Some(end) = rest.windows(2).position(|w| w == b"\r\n") else {
                return (head, None);
            };
            let size =
                usize::from_str_radix(std::str::from_utf8(&rest[..end]).unwrap(), 16).unwrap();
            rest = &rest[end + 2..];
            if size == 0 {
                return (head, (rest == b"\r\n").then_some(body));
            }
            if rest.len() < size + 2 {
                return (head, None);
            }
            body.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
        }
    }

    /// The text of an export that was finished, without its mark.
    fn file(served: &Served, query: &str) -> String {
        let (head, body) = exported(served, query);
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        let body = body.expect("the export was left unfinished");
        assert!(body.starts_with(b"\xEF\xBB\xBF"));
        String::from_utf8(body[3..].to_vec()).unwrap()
    }

    /// A query's value, written so that it can go in an address.
    fn in_address(text: &str) -> String {
        text.bytes().map(|c| format!("%{c:02X}")).collect()
    }

    #[test]
    fn a_table_is_exported_as_the_page_shows_it_every_row_of_it() {
        let (served, database) = served();
        // Every row and every column, in the order they are held: times
        // and lists as the page shows them, and nothing where there is no
        // value.
        assert_eq!(
            file(&served, "a=files&t=csv"),
            "path,size,in_use,created,tags\r\n\
             C:\\Windows\\notepad.exe,1000,true,2024-03-01 00:00:00.000,\"a, b\"\r\n\
             C:\\Users\\analyst\\50%_done.txt,20,true,2024-03-02 00:00:00.000,\r\n\
             C:\\Users\\analyst\\gone.doc,300,false,,\r\n\
             C:\\Tools\\a_b.exe,,false,2024-02-29 00:00:00.000,z\r\n\
             ,5,true,2024-03-01 00:00:00.500,\r\n"
        );
        // The columns asked for, in the order asked for; the rows that
        // pass the filter, in the order they are sorted; and more of them
        // than a screenful would be made to hold.
        let narrowed = format!(
            "a=files&t=tsv&s=size&d=desc&n=1&o=1&c={}&f={}",
            in_address(r#"["size","path"]"#),
            in_address(r#"{"in_use":{"op":"is","value":"true","type":"boolean"}}"#)
        );
        assert_eq!(
            file(&served, &narrowed),
            "size\tpath\r\n\
             1000\tC:\\\\Windows\\\\notepad.exe\r\n\
             20\tC:\\\\Users\\\\analyst\\\\50%_done.txt\r\n\
             5\t\r\n"
        );
        // A search narrows it as it narrows the page.
        assert_eq!(
            file(&served, "a=files&t=csv&q=ANALYST&c=%5B%22path%22%5D"),
            "path\r\nC:\\Users\\analyst\\50%_done.txt\r\nC:\\Users\\analyst\\gone.doc\r\n"
        );
        // The file's name says which artifact it is of, and whether it is
        // all of it.
        let (head, _) = exported(&served, "a=files&t=csv");
        assert!(head.contains("filename*=UTF-8''files.csv\r\n"), "{head}");
        assert!(head.contains("Content-Type: text/csv; charset=utf-8\r\n"));
        let (head, _) = exported(&served, "a=files&t=tsv&q=exe");
        assert!(
            head.contains("filename*=UTF-8''files_filtered.tsv\r\n"),
            "{head}"
        );
        assert!(head.contains("Content-Type: text/tab-separated-values; charset=utf-8\r\n"));
        // What cannot be exported is refused before anything is sent, with
        // why.
        for (query, why) in [
            ("a=files", "the format must be csv or tsv"),
            ("a=files&t=xls", "the format must be csv or tsv"),
            ("a=files&t=csv&c=%5B%5D", "no column is shown"),
            ("a=files&t=csv&c=%5B%22nope%22%5D", "no field named nope"),
            ("a=none&t=csv", "no such artifact in this report"),
        ] {
            let (head, body) = exported(&served, query);
            assert!(head.starts_with("HTTP/1.1 400 Bad Request"), "{query}");
            assert!(String::from_utf8(body.unwrap()).unwrap().contains(why));
        }
        let _ = std::fs::remove_file(database);
    }

    #[test]
    fn an_export_writes_text_as_collected_unless_asked_to_neutralise_formulas() {
        let database = std::env::temp_dir().join(format!(
            "forensickle-export-test-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database);
        let db = Connection::open(&database).unwrap();
        db.execute_batch("CREATE TABLE a0 (c0, c1, c2, c3, c4);")
            .unwrap();
        let entries = [
            json!({"command": "=cmd|' /C calc'!A0", "change": -5, "ratio": 0.25, "runs": [1_709_251_200_000i64], "last_runs": [1_709_251_200_000i64, 1_709_251_200_500i64]}),
            json!({"command": "-a, \"b\"\r\nc\td", "change": 7, "ratio": -1.5, "runs": [{"at": 1}, "x"], "last_runs": []}),
            json!({"command": "@SUM(1)", "change": null, "ratio": 1e21, "runs": ["-n"], "last_runs": null}),
        ];
        let columns: Vec<String> = ["command", "change", "ratio", "runs", "last_runs"]
            .iter()
            .map(|c| c.to_string())
            .collect();
        let mut seen = vec![Seen::default(); columns.len()];
        for entry in &entries {
            let values: Vec<Sql> = columns
                .iter()
                .enumerate()
                .map(|(n, column)| {
                    seen[n].note(&entry[column]);
                    stored(&entry[column])
                })
                .collect();
            db.execute(
                "INSERT INTO a0 VALUES (?, ?, ?, ?, ?)",
                params_from_iter(values),
            )
            .unwrap();
        }
        let table = Table {
            name: "a0".into(),
            types: columns.iter().zip(&seen).map(|(c, s)| s.kind(c)).collect(),
            nested: seen.iter().map(|s| s.nested).collect(),
            time_lists: columns
                .iter()
                .zip(&seen)
                .map(|(c, s)| s.lists_times(c))
                .collect(),
            columns,
            rows: entries.len() as u64,
            seen: Vec::new(),
            apart: false,
        };
        let served = Served {
            page: String::new(),
            database: database.clone(),
            tables: RwLock::new([("shell".to_string(), table)].into_iter().collect()),
            waiting: BTreeMap::new(),
            package: PathBuf::new(),
            sources: BTreeMap::new(),
            key: "key".into(),
        };
        // A list is shown as times only where every item of every list
        // in the field could be one, and the page is told which those are.
        {
            let tables = served.tables.read().unwrap();
            assert_eq!(time_lists_of(&tables["shell"]), json!(["last_runs"]));
        }
        // As collected: the file says what the report says.
        assert_eq!(
            file(&served, "a=shell&t=csv"),
            "command,change,ratio,runs,last_runs\r\n\
             =cmd|' /C calc'!A0,-5,0.25,1709251200000,\"2024-03-01 00:00:00.000, 2024-03-01 00:00:00.500\"\r\n\
             \"-a, \"\"b\"\"\r\nc\td\",7,-1.5,\"{\"\"at\"\":1}, x\",\r\n\
             @SUM(1),,1e+21,-n,\r\n"
        );
        // Neutralised: text that begins as a formula does has a quote
        // before it, and a number is still the number it was.
        assert_eq!(
            file(&served, "a=shell&t=csv&x=1"),
            "command,change,ratio,runs,last_runs\r\n\
             '=cmd|' /C calc'!A0,-5,0.25,1709251200000,\"2024-03-01 00:00:00.000, 2024-03-01 00:00:00.500\"\r\n\
             \"'-a, \"\"b\"\"\r\nc\td\",7,-1.5,\"{\"\"at\"\":1}, x\",\r\n\
             '@SUM(1),,1e+21,'-n,\r\n"
        );
        assert_eq!(
            file(&served, "a=shell&t=tsv&x=1&c=%5B%22command%22%5D"),
            "command\r\n'=cmd|' /C calc'!A0\r\n'-a, \"b\"\\r\\nc\\td\r\n'@SUM(1)\r\n"
        );
        // A list of times is searched and filtered by what is shown, as a
        // time is, and a list that is not of times by what it holds.
        let commands = |query: &str| -> Vec<String> {
            rows(&served, &parameters(query)).unwrap()["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["command"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(commands("a=shell&q=2024-03-01"), ["=cmd|' /C calc'!A0"]);
        assert_eq!(
            commands("a=shell&q=00.000%2C+2024-03-01+00:00:00.500"),
            ["=cmd|' /C calc'!A0"]
        );
        assert_eq!(commands("a=shell&q=1709251200000"), ["=cmd|' /C calc'!A0"]);
        let filtered = format!(
            "a=shell&f={}",
            in_address(r#"{"last_runs":{"op":"contains","value":"00.500","type":"string"}}"#)
        );
        assert_eq!(commands(&filtered), ["=cmd|' /C calc'!A0"]);
        let empty = format!(
            "a=shell&f={}",
            in_address(r#"{"last_runs":{"op":"empty","type":"string"}}"#)
        );
        assert_eq!(commands(&empty).len(), 2);
        let _ = std::fs::remove_file(database);
    }

    #[test]
    fn an_export_that_cannot_be_finished_is_left_unfinished() {
        let (served, database) = served();
        // The table is gone from under the report: nothing can be read.
        Connection::open(&database)
            .unwrap()
            .execute_batch("DROP TABLE a0;")
            .unwrap();
        let (head, body) = exported(&served, "a=files&t=csv");
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(body, None);
        let _ = std::fs::remove_file(database);
    }

    #[test]
    fn rows_come_a_screenful_at_a_time_searched_filtered_and_sorted() {
        let (served, database) = served();
        let all = ask(&served, "a=files");
        assert_eq!(
            (all["matched"].as_u64(), all["all"].as_u64()),
            (Some(5), Some(5))
        );
        // Values come back as what they were.
        let first = &all["rows"][0];
        assert_eq!(first["in_use"], true);
        assert_eq!(first["size"], 1000);
        assert_eq!(first["tags"], json!(["a", "b"]));
        assert_eq!(all["rows"][2]["created"], Value::Null);

        let page = ask(&served, "a=files&o=1&n=2");
        assert_eq!(paths(&page).len(), 2);
        assert_eq!(page["matched"], 5);

        // Sorted either way, the empty ones are last.
        let up = ask(&served, "a=files&s=size&d=asc");
        assert_eq!(up["rows"][0]["size"], 5);
        assert_eq!(up["rows"][4]["size"], Value::Null);
        let down = ask(&served, "a=files&s=size&d=desc");
        assert_eq!(down["rows"][0]["size"], 1000);
        assert_eq!(down["rows"][4]["size"], Value::Null);
        assert_eq!(paths(&ask(&served, "a=files&s=path&d=asc"))[4], "");

        // A search looks in every field, whatever the letters' case, and
        // for a time, at what the page shows.
        assert_eq!(paths(&ask(&served, "a=files&q=ANALYST")).len(), 2);
        assert_eq!(paths(&ask(&served, "a=files&q=2024-03-01")).len(), 2);
        assert_eq!(paths(&ask(&served, "a=files&q=00.500")).len(), 1);
        // The marks a pattern gives meaning to are searched for as written.
        assert_eq!(
            paths(&ask(&served, "a=files&q=50%25_")),
            [r"C:\Users\analyst\50%_done.txt"]
        );
        assert_eq!(paths(&ask(&served, "a=files&q=a_b")), [r"C:\Tools\a_b.exe"]);

        let filtered = |filters: Value| {
            let mut asked = parameters("a=files");
            asked.insert("f".into(), filters.to_string());
            rows(&served, &asked).unwrap()
        };
        assert_eq!(
            paths(&filtered(
                json!({"path": {"op": "ends_with", "value": ".EXE"}})
            ))
            .len(),
            2
        );
        assert_eq!(
            paths(&filtered(
                json!({"path": {"op": "starts_with", "value": r"c:\users"}})
            ))
            .len(),
            2
        );
        assert_eq!(
            paths(&filtered(
                json!({"path": {"op": "not_contains", "value": "analyst"}})
            ))
            .len(),
            3
        );
        assert_eq!(paths(&filtered(json!({"path": {"op": "empty"}}))), [""]);
        assert_eq!(paths(&filtered(json!({"tags": {"op": "empty"}}))).len(), 3);
        assert_eq!(
            paths(&filtered(json!({"size": {"op": "gte", "value": "300"}}))).len(),
            2
        );
        assert_eq!(
            paths(&filtered(json!({"size": {"op": "not_empty"}}))).len(),
            4
        );
        assert_eq!(
            paths(&filtered(json!({"in_use": {"op": "is", "value": "false"}}))).len(),
            2
        );
        assert_eq!(
            paths(&filtered(
                json!({"created": {"op": "after", "when": 1_709_251_200_000i64}})
            ))
            .len(),
            3
        );
        // Two filters and a search together.
        let mut asked = parameters("a=files&q=users&s=size&d=desc");
        asked.insert(
            "f".into(),
            json!({"in_use": {"op": "is", "value": "true"}, "size": {"op": "lt", "value": "100"}})
                .to_string(),
        );
        assert_eq!(
            paths(&rows(&served, &asked).unwrap()),
            [r"C:\Users\analyst\50%_done.txt"]
        );

        // A filter of several values. One that says what a value is shows
        // a row that matches any of them; one that says what a value is
        // not leaves out a row that matches any of them.
        let several = |filter: Value| -> Vec<String> {
            let mut asked = parameters("a=files");
            asked.insert("f".into(), filter.to_string());
            paths(&rows(&served, &asked).unwrap())
                .iter()
                .map(|path| path.to_string())
                .collect()
        };
        assert_eq!(
            several(json!({"path": {"op": "ends_with", "values": [".exe", ".DOC"]}})),
            [
                r"C:\Windows\notepad.exe",
                r"C:\Users\analyst\gone.doc",
                r"C:\Tools\a_b.exe"
            ]
        );
        assert_eq!(
            several(json!({"path": {"op": "not_contains", "values": ["analyst", "tools"]}})),
            [r"C:\Windows\notepad.exe", ""]
        );
        assert_eq!(
            several(json!({"path": {"op": "equals", "values": [r"c:\tools\a_b.exe", "nothing"]}})),
            [r"C:\Tools\a_b.exe"]
        );
        assert_eq!(
            several(json!({"size": {"op": "eq", "values": ["20", "300", "7"]}})),
            [
                r"C:\Users\analyst\50%_done.txt",
                r"C:\Users\analyst\gone.doc"
            ]
        );
        // A size that is not 20 and not 300; a row with no size is not
        // one that has another size.
        assert_eq!(
            several(json!({"size": {"op": "neq", "values": ["20", "300"]}})),
            [r"C:\Windows\notepad.exe", ""]
        );
        // One value in the list is the filter it always was, and a
        // filter that compares takes its one value whatever else is sent.
        assert_eq!(
            several(json!({"path": {"op": "contains", "values": ["notepad"]}})),
            [r"C:\Windows\notepad.exe"]
        );
        assert_eq!(
            several(json!({"size": {"op": "gte", "value": "300", "values": ["1", "2"]}})).len(),
            2
        );
        // Each value is a value and nothing more.
        let mut asked = parameters("a=files");
        asked.insert(
            "f".into(),
            json!({"size": {"op": "eq", "values": ["20", "1; DROP TABLE a0"]}}).to_string(),
        );
        assert!(rows(&served, &asked).is_err());

        // What cannot be asked is refused, never run.
        assert!(rows(&served, &parameters("a=other")).is_err());
        let mut asked = parameters("a=files");
        asked.insert(
            "f".into(),
            json!({"path; DROP TABLE a0": {"op": "empty"}}).to_string(),
        );
        assert!(rows(&served, &asked).is_err());
        asked.insert(
            "f".into(),
            json!({"size": {"op": "gt", "value": "1; DROP TABLE a0"}}).to_string(),
        );
        assert!(rows(&served, &asked).is_err());
        assert_eq!(ask(&served, "a=files&s=path;DROP&n=99999")["matched"], 5);
        let _ = std::fs::remove_file(database);
    }

    /// A package of made-up results: one artifact with its entries in its
    /// result, one with none, and one with its entries in files of their
    /// own.
    fn package(name: &str) -> (PathBuf, PathBuf, Value) {
        use zip::write::SimpleFileOptions;
        let dir = std::env::temp_dir().join(format!(
            "forensickle-serve-{name}-{}",
            forensickle_core::guid::new_guid(forensickle_core::time::epoch_ms_now()).unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("made_up.zip");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        let mut put = |name: &str, text: String| {
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(text.as_bytes()).unwrap();
        };
        put(
            "manifest.json",
            json!({"artifacts": {"small": {}, "none": {}, "large": {}}}).to_string(),
        );
        put(
            "results/small.json",
            json!({"artifact_id": "small", "summary": {"kept": 1}, "entries": [
                {"name": "made-up-name", "size": 2, "extra": true},
                {"name": "another", "size": 10, "tags": ["a"]},
            ]})
            .to_string(),
        );
        put(
            "results/none.json",
            json!({"artifact_id": "none", "entries": []}).to_string(),
        );
        put(
            "results/large.json",
            json!({"artifact_id": "large", "entry_count": 3,
                   "entries_files": ["results/large.1.jsonl", "results/large.2.jsonl"]})
            .to_string(),
        );
        put(
            "results/large.1.jsonl",
            format!(
                "{}\n\n{}\n",
                json!({"path": "a", "size": 1}),
                json!({"path": "b", "size": 2})
            ),
        );
        put(
            "results/large.2.jsonl",
            format!("{}\n", json!({"path": "c", "size": 3})),
        );
        zip.finish().unwrap();
        let data = json!({"catalog": {
            "small": {"fields": ["size", "name", "never_seen"]},
            "none": {"fields": ["x"]},
            "large": {"fields": ["path", "size"]},
        }});
        (dir, path, data)
    }

    /// An index of every artifact, the large ones included, as it is once
    /// a report has been open for a while.
    fn index_all(
        package: &Path,
        data: &Value,
        database: &Path,
        hash: &str,
        say: &mut dyn FnMut(&str),
    ) -> (BTreeMap<String, Table>, Map<String, Value>) {
        let mut started = index(package, data, database, hash, say).unwrap();
        let mut made = Vec::new();
        for large in &started.large {
            let (stop, done) = (AtomicBool::new(false), AtomicU64::new(0));
            let table = index_large(package, database, large, &started.templates, &stop, &done)
                .unwrap()
                .unwrap();
            assert_eq!(done.into_inner(), table.rows);
            started.tables.insert(large.artifact.clone(), table.clone());
            started
                .results
                .insert(large.artifact.clone(), large.result.clone());
            made.push((large, table));
        }
        if !made.is_empty() {
            finish(database, &made, hash).unwrap();
        }
        (started.tables, started.results)
    }

    #[test]
    fn every_artifact_is_indexed_and_no_entry_is_left_for_the_page() {
        let (dir, package, data) = package("all");
        let database = dir.join("index.sqlite");
        let mut said = Vec::new();
        let (tables, results) =
            index_all(&package, &data, &database, "made-up-hash", &mut |line| {
                said.push(line.to_string())
            });
        // The large artifact is in a database of its own.
        assert!(tables["large"].apart && !tables["small"].apart);
        assert_eq!(index_files(&database).len(), 2);
        assert_eq!(tables.keys().collect::<Vec<_>>(), ["large", "small"]);

        // Entries held in a result: a column for each declared field one
        // of them has, in the order declared, then any other.
        let small = &tables["small"];
        assert_eq!(small.columns, ["size", "name", "extra", "tags"]);
        assert_eq!(small.types, ["number", "string", "boolean", "string"]);
        assert_eq!(small.rows, 2);
        assert_eq!(results["small"]["entry_count"], 2);
        assert_eq!(results["small"]["served_rows"], true);
        assert_eq!(results["small"]["columns"], json!(small.columns));
        // What else the result says is kept, and its entries are not.
        assert_eq!(results["small"]["summary"], json!({"kept": 1}));
        assert!(results["small"].get("entries").is_none());
        assert!(!Value::Object(results.clone())
            .to_string()
            .contains("made-up-name"));
        // An artifact with no entries has no table, and says so itself.
        assert_eq!(results["none"]["entries"], json!([]));
        // Entries in files of their own: every line of every file.
        assert_eq!(tables["large"].rows, 3);
        assert_eq!(tables["large"].columns, ["path", "size"]);
        let (small_columns, large_table) = (
            tables["small"].columns.clone(),
            tables["large"].name.clone(),
        );

        let served = Served {
            page: String::new(),
            database: database.clone(),
            tables: RwLock::new(tables),
            waiting: BTreeMap::new(),
            package: PathBuf::new(),
            sources: BTreeMap::new(),
            key: "key".into(),
        };
        let found = ask(&served, "a=small&s=size&d=desc");
        assert_eq!(found["matched"], 2);
        assert_eq!(found["rows"][0]["name"], "another");
        assert_eq!(found["rows"][0]["tags"], json!(["a"]));
        assert_eq!(found["rows"][1]["extra"], true);
        assert_eq!(ask(&served, "a=small&q=made-up")["matched"], 1);
        assert_eq!(
            ask(&served, "a=large&s=size&d=desc")["rows"][0]["path"],
            "c"
        );
        assert!(rows(&served, &parameters("a=none")).is_err());

        // Opened again, nothing is read a second time and the same is
        // given.
        said.clear();
        let (again, results_again) =
            index_all(&package, &data, &database, "made-up-hash", &mut |line| {
                said.push(line.to_string())
            });
        assert_eq!(said, ["this package was indexed before; using that index"]);
        assert_eq!(results_again, results);
        assert_eq!(again["small"].columns, small_columns);
        assert_eq!(again["large"].rows, 3);

        // An index made from another package is not this one's, though
        // the start of its hash, and so its file's name, be the same.
        let again = |hash: &str| {
            let mut said = Vec::new();
            index_all(&package, &data, &database, hash, &mut |line| {
                said.push(line.to_string())
            });
            said
        };
        assert!(again("made-up-hash-of-another")[0].starts_with("indexing 3 artifacts"));
        assert_eq!(
            again("made-up-hash-of-another"),
            ["this package was indexed before; using that index"]
        );

        // Only its owner may read the index: it holds the package's entries.
        #[cfg(unix)]
        for file in index_files(&database) {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", file.display());
        }

        // One that has lost rows since it was made is made again.
        let table = &large_table;
        let db = Connection::open(own_file(&database, table)).unwrap();
        db.execute(&format!("DELETE FROM {table} WHERE rowid = 1"), ())
            .unwrap();
        drop(db);
        assert!(again("made-up-hash-of-another")[0].starts_with("indexing 3 artifacts"));

        // A database made by an earlier version, or for other artifacts,
        // is made again.
        let db = Connection::open(&database).unwrap();
        db.execute(
            "UPDATE meta SET described = 'complete' WHERE artifact = ''",
            (),
        )
        .unwrap();
        drop(db);
        assert!(again("made-up-hash-of-another")[0].starts_with("indexing 3 artifacts"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_index_is_removed_when_serving_stops_unless_it_is_asked_for() {
        let (dir, package, data) = package("closing");
        let database = dir.join("index.sqlite");
        let serve = |keep: bool| {
            let stop = AtomicBool::new(false);
            let (mut said, mut address) = (Vec::new(), String::new());
            // One made before is whole as it is opened.
            let whole = database.exists();
            serve_from(
                &package,
                data.clone(),
                "made-up-hash",
                &database,
                keep,
                &stop,
                // The reader closes the report once all of it is there.
                &mut |line| {
                    said.push(line.to_string());
                    if line == "every artifact is indexed" {
                        stop.store(true, Ordering::Relaxed);
                    }
                },
                // The report is open: the index is there.
                &mut |at| {
                    assert!(database.exists());
                    address = at.to_string();
                    if whole {
                        stop.store(true, Ordering::Relaxed);
                    }
                },
            )
            .unwrap();
            assert!(address.starts_with("http://127.0.0.1:"));
            said.join("\n")
        };
        // By default nothing is left, and the reader was told where it was.
        let said = serve(false);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "the package");
        let place = database.display().to_string();
        assert!(said.contains(&place) && said.contains("is removed when the report is closed"));
        assert!(said.ends_with("the index is removed"), "{said}");

        // Asked for, it is kept, said to be, and used the next time.
        let said = serve(true);
        assert!(database.exists());
        assert!(said.contains(&place) && said.contains("is kept when the report is closed"));
        assert!(!said.contains("the index is removed"));
        assert!(serve(true).starts_with("this package was indexed before"));

        // Closed before the large artifact is in, it cannot be used again
        // and is not kept.
        remove_index(&database).unwrap();
        let stop = AtomicBool::new(false);
        let mut said = Vec::new();
        serve_from(
            &package,
            data.clone(),
            "made-up-hash",
            &database,
            true,
            &stop,
            &mut |line| said.push(line.to_string()),
            &mut |_| stop.store(true, Ordering::Relaxed),
        )
        .unwrap();
        assert!(said.join("\n").contains("so it is not kept"), "{said:?}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "the package");

        // A package that cannot be indexed leaves nothing either.
        let stop = AtomicBool::new(true);
        let failed = serve_from(
            &dir.join("no_such.zip"),
            data.clone(),
            "made-up-hash",
            &database,
            false,
            &stop,
            &mut |_| {},
            &mut |_| {},
        );
        assert!(failed.is_err() && !database.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_source_is_shown_as_text_and_never_as_what_it_is() {
        use zip::write::SimpleFileOptions;
        let (served, database) = served();
        let dir = database.with_extension("dir");
        std::fs::create_dir_all(&dir).unwrap();
        let package = dir.join("made_up.zip");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&package).unwrap());
        let page = "<html><script>alert(1)</script></html>";
        let files: [(&str, &str, &[u8]); 4] = [
            (
                "sources/00/page.html",
                "/Users/ada/page.html",
                page.as_bytes(),
            ),
            (
                "sources/01/tool",
                "C:\\Users\\ada\\a \"b\".exe",
                b"MZ\x00\x01 made up",
            ),
            ("sources/02/wide.txt", r"C:\wide.txt", b"\xff\xfeh\x00i\x00"),
            ("sources/03/empty", "/empty", b""),
        ];
        for (name, _, bytes) in files {
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(bytes).unwrap();
        }
        // In the package, and not one of its sources.
        zip.start_file("collection.log", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"not a source").unwrap();
        zip.finish().unwrap();
        let listed: Vec<Value> = files
            .iter()
            .map(|(name, original, _)| json!({"package_path": name, "original_path": original}))
            .chain([json!({"package_path": null, "original_path": "/not/kept"})])
            .collect();
        let sources = kept_sources(&json!({"artifacts": {"made_up": {"source_files": listed}}}));
        assert_eq!(sources.len(), 4);
        let served = Served {
            package,
            sources,
            ..served
        };
        let get = |query: &str| {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let mut near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut far, _) = listener.accept().unwrap();
            source(&mut far, &served, &parameters(query)).unwrap();
            drop(far);
            let mut answer = Vec::new();
            near.read_to_end(&mut answer).unwrap();
            String::from_utf8_lossy(&answer).into_owned()
        };
        let shown = get("p=sources/00/page.html");
        assert!(shown.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(shown.contains("Content-Security-Policy: default-src 'none'; sandbox\r\n"));
        assert!(shown.contains("nosniff") && shown.ends_with(page));
        let shown = get("p=sources/01/tool");
        assert!(shown.contains("text/plain") && shown.contains("It is 12 bytes long."));
        assert!(shown.contains("00000000  4d 5a 00 01 20"), "{shown}");
        assert!(shown.contains("MZ.. made up"));
        assert!(get("p=sources/02/wide.txt").contains("charset=utf-16le"));
        assert!(get("p=sources/03/empty").contains("Content-Length: 0\r\n"));

        // A copy is the file as it is, under the name it had, and no
        // character of that name ends the line it is written on.
        let saved = get("p=sources/01/tool&save=1");
        assert!(saved.contains("Content-Type: application/octet-stream"));
        assert!(saved.contains("attachment; filename*=UTF-8''a%20%22b%22.exe\r\n"));
        assert!(saved.ends_with("MZ\0\u{1} made up"));

        // Nothing but a source is given out.
        for other in ["collection.log", "../made_up.zip", "/not/kept", ""] {
            assert!(
                get(&format!("p={other}")).starts_with("HTTP/1.1 404"),
                "{other}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
        let _ = std::fs::remove_file(database);
    }

    /// What a page open since before a large artifact was indexed is told
    /// of it.
    #[test]
    fn the_page_is_told_how_far_each_large_artifact_has_got() {
        let (served, database) = served();
        let waiting = |done: u64| Waiting {
            total: 9,
            done: AtomicU64::new(done),
            failed: std::sync::OnceLock::new(),
        };
        let served = Served {
            waiting: ["files", "later", "broken"]
                .map(|id| (id.to_string(), waiting(4)))
                .into_iter()
                .collect(),
            ..served
        };
        let _ = served.waiting["broken"].failed.set("made up".into());
        let said = progress(&served);
        assert_eq!(said["files"]["state"], "ready");
        assert_eq!(said["files"]["rows"], 5);
        assert_eq!(said["files"]["types"]["created"], "time");
        assert_eq!(
            said["later"],
            json!({"state": "indexing", "done": 4, "total": 9})
        );
        assert_eq!(said["broken"], json!({"state": "failed", "why": "made up"}));
        // Its rows cannot be asked for yet, and the answer says why.
        let refused = rows(&served, &parameters("a=later")).unwrap_err();
        assert!(refused.contains("still being indexed"));
        let _ = std::fs::remove_file(database);
    }

    #[test]
    fn a_request_is_answered_only_with_the_key_and_for_this_machine() {
        let (served, database) = served();
        let served = Arc::new(Served {
            page: "<p>report</p>".into(),
            ..served
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let background = served.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = answer(stream, &background, port);
            }
        });
        let get = |target: &str, host: &str| {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(stream, "GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            answer
        };
        let here = format!("127.0.0.1:{port}");
        assert!(get("/key/", &here).ends_with("<p>report</p>"));
        assert!(get("/key/rows?a=files&n=1", &here).contains(r#""matched":5"#));
        assert!(get("/key/rows?a=nothing", &here).starts_with("HTTP/1.1 400"));
        // Without the key, or under another name, there is nothing.
        assert!(get("/", &here).starts_with("HTTP/1.1 404"));
        assert!(get("/wrong/rows?a=files", &here).starts_with("HTTP/1.1 404"));
        assert!(get("/key/", "evil.example").starts_with("HTTP/1.1 403"));
        assert!(get("/key/other", &here).starts_with("HTTP/1.1 404"));
        let _ = std::fs::remove_file(database);
    }

    #[test]
    fn queries_are_decoded_and_names_say_what_holds_a_time() {
        assert_eq!(decoded("a%20b+c%25%zz"), "a b c%%zz");
        assert_eq!(parameters("a=x&q=50%25&bad")["q"], "50%");
        assert!(names_a_time("fn_created") && names_a_time("last_run") && names_a_time("created"));
        assert!(names_a_time("last_used") && names_a_time("deleted_time"));
        // 2024-03-01 00:00:00 UTC is 1,709,251,200,000.
        let day = 86_400_000;
        assert_eq!(
            time_range("2024-03-01"),
            Some((1_709_251_200_000, 1_709_251_200_000 + day - 1))
        );
        assert_eq!(
            time_range("2024-03-01 1"),
            Some((
                1_709_251_200_000 + 10 * 3_600_000,
                1_709_251_200_000 + 20 * 3_600_000 - 1
            ))
        );
        assert_eq!(
            time_range("2024-03-01T00:00:00.5"),
            Some((1_709_251_200_500, 1_709_251_200_599))
        );
        let (from, to) = time_range("2024").unwrap();
        assert_eq!((from, to - from), (1_704_067_200_000, 366 * day - 1));
        // "2024-1" is October to December.
        let (from, to) = time_range("2024-1").unwrap();
        assert_eq!(
            (from, to),
            (1_727_740_800_000, 1_704_067_200_000 + 366 * day - 1)
        );
        assert_eq!(time_range("2024-13"), Some((1, 0)));
        assert_eq!(time_range("04-05"), None);
        assert_eq!(time_range("202"), None);
        assert_eq!(time_range("2024/03"), None);
        assert!(!names_a_time("size") && !names_a_time("runner"));
    }
}
