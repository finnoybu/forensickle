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
//! folder. The package is read and never changed. The database holds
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
use std::sync::Arc;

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
    rows: u64,
    /// What each field has held, while the table is being filled.
    seen: Vec<Seen>,
}

struct Served {
    page: String,
    database: PathBuf,
    tables: BTreeMap<String, Table>,
    key: String,
}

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
    stop: &std::sync::atomic::AtomicBool,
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
    stop: &std::sync::atomic::AtomicBool,
    say: &mut dyn FnMut(&str),
    ready: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let indexed = index(package, &data, database, sha256, say);
    let served = indexed.and_then(|indexed| {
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
        answer_until(data.take(), indexed, database, stop, ready)
    });
    // However serving ended, an index that was not asked to be kept is
    // not left behind.
    if !keep {
        say(&match remove_index(database) {
            Ok(()) => "the index is removed".to_string(),
            Err(e) => format!(
                "the index could not be removed ({e}): delete {} yourself",
                database.display()
            ),
        });
    }
    served
}

/// Removes the index, trying for a moment while the last request that was
/// being answered lets go of it.
fn remove_index(database: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::remove_file(database) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if tries == 20 => return Err(e),
            Err(_) => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

/// Answers requests for the report until `stop` is set.
fn answer_until(
    mut data: Value,
    indexed: Indexed,
    database: &Path,
    stop: &std::sync::atomic::AtomicBool,
    ready: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let (tables, mut results) = indexed;
    // The page is told it is being served, and what each artifact's fields
    // hold, since it has no rows to work that out from.
    data["served"] = json!(true);
    for (artifact, table) in &tables {
        let types: Map<String, Value> = table
            .columns
            .iter()
            .zip(&table.types)
            .map(|(column, kind)| (column.clone(), json!(kind)))
            .collect();
        if let Some(result) = results.get_mut(artifact) {
            result["types"] = Value::Object(types);
        }
    }
    data["results"] = Value::Object(results);
    let key =
        forensickle_core::guid::new_guid(forensickle_core::time::epoch_ms_now())?.replace('-', "");
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("cannot listen on this machine: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let served = Arc::new(Served {
        page: crate::view::render(&data),
        database: database.to_path_buf(),
        tables,
        key,
    });
    // Asked every so often whether to stop, between requests.
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot listen on this machine: {e}"))?;
    ready(&format!("http://127.0.0.1:{port}/{}/", served.key));
    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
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
    Ok(())
}

/// Each artifact's table, and what each one's result says apart from its
/// entries.
type Indexed = (BTreeMap<String, Table>, Map<String, Value>);

/// What marks a database as finished, and as made the way this version
/// makes one. A database without it, or with an earlier mark, is built
/// again.
const COMPLETE: &str = "complete, every artifact";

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

/// Puts the entries of every artifact into the database, unless an earlier
/// viewing of the same package already did, and gives back each artifact's
/// table with what its result says apart from the entries.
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
) -> Result<Indexed, String> {
    let file = std::fs::File::open(package)
        .map_err(|e| format!("cannot open {}: {e}", package.display()))?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file))
        .map_err(|e| format!("{} is not a Forensickle package: {e}", package.display()))?;
    let wanted = result_names(&archive);
    if let Some(known) = already_indexed(database, &wanted, sha256) {
        say("this package was indexed before; using that index");
        return Ok(known);
    }
    let failed = |e: rusqlite::Error| format!("the viewer's database: {e}");
    let _ = std::fs::remove_file(database);
    let mut db = Connection::open(database).map_err(failed)?;
    // Built once and never changed: nothing here needs to survive a crash,
    // since a database left unfinished is built again.
    db.execute_batch(
        "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA temp_store = MEMORY;
         CREATE TABLE meta (artifact TEXT PRIMARY KEY, described TEXT NOT NULL,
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
    // Artifacts whose entries are in files of their own, left until the
    // rest have been read: an event log's messages may need the templates
    // another artifact holds.
    let mut large: Vec<(usize, String, Value)> = Vec::new();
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
            large.push((number, artifact.clone(), result));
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
    for (number, artifact, result) in large {
        let columns = declared(&artifact);
        if columns.is_empty() {
            record(&db, &artifact, None, &result).map_err(failed)?;
            results.insert(artifact, result);
            continue;
        }
        say(&format!(
            "indexing {artifact} ({} entries)...",
            result["entry_count"]
        ));
        let parts: Vec<String> = result["entries_files"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|part| part.as_str().map(str::to_string))
            .collect();
        // Event logs collected on Windows carry their message templates;
        // each event's message is put together here, so it is shown,
        // searched and sorted like any other field.
        // Where they were parsed away from the machine, the templates the
        // machine's catalog gave stand in.
        let held = if result["summary"]["messages"].is_array() {
            &result["summary"]
        } else {
            &templates_held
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
        let mut table: Option<Table> = None;
        for part in &parts {
            let entry = archive
                .by_name(part)
                .map_err(|_| format!("{part} is missing from the package"))?;
            let mut lines = BufReader::with_capacity(1 << 20, entry)
                .lines()
                .filter_map(|line| match line {
                    Err(e) => Some(Err(format!("{part} cannot be read: {e}"))),
                    Ok(line) if line.trim().is_empty() => None,
                    Ok(line) => Some(
                        serde_json::from_str::<Value>(&line)
                            .map(std::borrow::Cow::Owned)
                            .map_err(|e| format!("{part} holds a line that is not an entry: {e}")),
                    ),
                });
            let name = format!("a{number}");
            table = Some(match table.take() {
                None => fill(
                    &mut db,
                    &name,
                    columns.clone(),
                    &mut lines,
                    Some(&with_message),
                )?,
                Some(before) => more(&mut db, before, &mut lines, Some(&with_message))?,
            });
        }
        let Some(table) = table else {
            record(&db, &artifact, None, &result).map_err(failed)?;
            results.insert(artifact, result);
            continue;
        };
        record(&db, &artifact, Some(&table), &result).map_err(failed)?;
        tables.insert(artifact.clone(), table);
        results.insert(artifact, result);
    }
    // Written last: a database without it was not finished. With it, the
    // whole hash of the package the database was made from.
    db.execute("INSERT INTO meta VALUES ('', ?1, ?2)", [COMPLETE, sha256])
        .map_err(failed)?;
    Ok((tables, results))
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
    let failed = |e: rusqlite::Error| format!("the viewer's database: {e}");
    let listed: Vec<String> = (0..columns.len()).map(|n| format!("c{n}")).collect();
    db.execute_batch(&format!("CREATE TABLE {name} ({});", listed.join(", ")))
        .map_err(failed)?;
    let table = Table {
        name: name.to_string(),
        types: Vec::new(),
        nested: Vec::new(),
        seen: vec![Seen::default(); columns.len()],
        columns,
        rows: 0,
    };
    more(db, table, entries, each)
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
    Ok(table)
}

/// The tables and results of a database an earlier viewing finished, if it
/// was made for exactly the artifacts wanted now.
/// The index an earlier viewing left at `database`, if it is this
/// package's and is whole: it says it was finished, it was made from a
/// package of this hash (its file's name carries only the start of the
/// hash), it has the artifacts this package has results for, and each of
/// its tables holds as many rows as it says. Anything else is not used,
/// and the index is built again.
fn already_indexed(database: &Path, wanted: &[(String, String)], sha256: &str) -> Option<Indexed> {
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
        "nested": table.nested, "rows": table.rows,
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
        rows: value["rows"].as_u64()?,
        seen: Vec::new(),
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
            }
        }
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
        let text = match &filter["value"] {
            Value::String(text) => text.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        let mut bind = |value: Sql| {
            values.push(value);
            format!("?{}", values.len())
        };
        let clause = match (table.types[n], op) {
            (_, "empty") => blank,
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
                bind(pattern(&text, true, true))
            ),
            (_, "not_contains") => format!(
                "({c} IS NULL OR {} NOT LIKE {} ESCAPE '\\')",
                as_text(n),
                bind(pattern(&text, true, true))
            ),
            (_, "equals") => format!(
                "{} LIKE {} ESCAPE '\\'",
                as_text(n),
                bind(pattern(&text, false, false))
            ),
            (_, "not_equals") => format!(
                "({c} IS NULL OR {} NOT LIKE {} ESCAPE '\\')",
                as_text(n),
                bind(pattern(&text, false, false))
            ),
            (_, "starts_with") => format!(
                "{} LIKE {} ESCAPE '\\'",
                as_text(n),
                bind(pattern(&text, false, true))
            ),
            (_, "ends_with") => format!(
                "{} LIKE {} ESCAPE '\\'",
                as_text(n),
                bind(pattern(&text, true, false))
            ),
            (_, other) => return Err(format!("no such filter as {other}")),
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

/// One screenful of an artifact's rows, as a request asks for them.
fn rows(served: &Served, asked: &BTreeMap<String, String>) -> Result<Value, String> {
    let table = asked
        .get("a")
        .and_then(|artifact| served.tables.get(artifact))
        .ok_or("no such artifact in this report")?;
    let number = |name: &str| asked.get(name).and_then(|text| text.parse::<usize>().ok());
    let offset = number("o").unwrap_or(0);
    let limit = number("n").unwrap_or(200).clamp(1, MOST_ROWS);
    let (wanted, values) = conditions(table, asked)?;
    // Empty values last whichever way the rest are sorted, as the page does
    // with the rows it holds itself.
    let order = match asked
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
    };
    let failed = |e: rusqlite::Error| format!("the viewer's database: {e}");
    let open = || {
        Connection::open_with_flags(&served.database, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(failed)
    };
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
            columns,
            rows: entries.len() as u64,
            seen: Vec::new(),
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
            tables: [("files".to_string(), table)].into_iter().collect(),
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

    #[test]
    fn every_artifact_is_indexed_and_no_entry_is_left_for_the_page() {
        let (dir, package, data) = package("all");
        let database = dir.join("index.sqlite");
        let mut said = Vec::new();
        let (tables, results) = index(&package, &data, &database, "made-up-hash", &mut |line| {
            said.push(line.to_string())
        })
        .unwrap();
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

        let served = Served {
            page: String::new(),
            database: database.clone(),
            tables,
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
            index(&package, &data, &database, "made-up-hash", &mut |line| {
                said.push(line.to_string())
            })
            .unwrap();
        assert_eq!(said, ["this package was indexed before; using that index"]);
        assert_eq!(results_again, results);
        assert_eq!(again["small"].columns, served.tables["small"].columns);
        assert_eq!(again["large"].rows, 3);

        // An index made from another package is not this one's, though
        // the start of its hash, and so its file's name, be the same.
        let again = |hash: &str| {
            let mut said = Vec::new();
            index(&package, &data, &database, hash, &mut |line| {
                said.push(line.to_string())
            })
            .unwrap();
            said
        };
        assert!(again("made-up-hash-of-another")[0].starts_with("indexing 3 artifacts"));
        assert_eq!(
            again("made-up-hash-of-another"),
            ["this package was indexed before; using that index"]
        );

        // One that has lost rows since it was made is made again.
        let db = Connection::open(&database).unwrap();
        let table = &served.tables["large"].name;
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
            let stop = std::sync::atomic::AtomicBool::new(false);
            let (mut said, mut address) = (Vec::new(), String::new());
            serve_from(
                &package,
                data.clone(),
                "made-up-hash",
                &database,
                keep,
                &stop,
                &mut |line| said.push(line.to_string()),
                // The report is open: the index is there, and the reader
                // closes it at once.
                &mut |at| {
                    assert!(database.exists());
                    address = at.to_string();
                    stop.store(true, std::sync::atomic::Ordering::Relaxed);
                },
            )
            .unwrap();
            assert!(address.starts_with("http://127.0.0.1:"));
            said.join("\n")
        };
        // By default nothing is left, and the reader was told where it was.
        let said = serve(false);
        assert!(!database.exists());
        let place = database.display().to_string();
        assert!(said.contains(&place) && said.contains("is removed when the report is closed"));
        assert!(said.ends_with("the index is removed"), "{said}");

        // Asked for, it is kept, said to be, and used the next time.
        let said = serve(true);
        assert!(database.exists());
        assert!(said.contains(&place) && said.contains("is kept when the report is closed"));
        assert!(!said.contains("the index is removed"));
        assert!(serve(true).starts_with("this package was indexed before"));

        // A package that cannot be indexed leaves nothing either.
        std::fs::remove_file(&database).unwrap();
        let stop = std::sync::atomic::AtomicBool::new(true);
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
