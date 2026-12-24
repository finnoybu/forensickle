//! One timeline from a package: every time in every artifact's entries,
//! in one order.
//!
//! A package reports each artifact on its own. An investigation wants them
//! together: the program that ran, the file it wrote, the page that was
//! open and the event the system logged, in the order they happened. This
//! reads a package that has already been written, on any machine, and
//! writes one line for each time it finds. Nothing is collected and the
//! package is not changed.
//!
//! What counts as a time, and what a time means, is not decided here. It
//! is in `forensickle/registry/timeline.json`, which is built into the
//! agent: a field is a time when its name ends in a word that list knows
//! and its value is a number of milliseconds that could be a date. An
//! artifact can be given its own answers there.
//!
//! A line has:
//!
//!   time         when, in UTC. Text in a CSV file
//!                (`2026-03-04T09:12:44.123Z`), milliseconds since 1970 in
//!                a file of JSON lines, which also has `time_utc`
//!   meaning      what happened then: `created`, `modified`, `run`,
//!                `visited`, `logged` and so on
//!   artifact     the artifact the entry is from
//!   time_field   the field of the entry the time was in. An entry with
//!                four times makes four lines, and this tells them apart:
//!                `file_created` is when the file an entry was read from
//!                was created, which is not when what it records happened
//!   source       the file or key the entry was read from
//!   user         the account the entry belongs to, where it has one
//!   description  what the entry is, in a line
//!   entry_file, entry_index
//!                where the whole entry is: the file in the package and
//!                the entry's place in it, counted from 0
//!
//! Every time is UTC, since every number a parser reports is. Where a
//! source records local time without saying which zone, its parser keeps
//! that as text in a field of its own, and text is not put on the
//! timeline: the summary names the fields left out for that reason, so
//! that nothing is silently moved by some hours.
//!
//! The file table, the change journal and the other artifacts with an
//! entry for every file are left out unless asked for by name or with
//! `--all`: they are millions of lines that bury the rest.
//!
//! The lines are sorted without being held at once. They are written in
//! sorted runs to files beside the output, and the runs are merged.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

/// The map of time fields, as the repository keeps it.
const MAP: &str = include_str!("../../../../forensickle/registry/timeline.json");

/// The first and last moment taken for a date: 1980, before which no file
/// system here kept a time, and 2200. A number outside them is a count, a
/// size or a time in some other unit.
const EARLIEST: i64 = 315_532_800_000;
const LATEST: i64 = 7_258_118_400_000;

/// How many lines are sorted in memory before they are written as a run.
const RUN: usize = 400_000;

/// The longest description, in characters.
const DESCRIPTION: usize = 300;

/// What to make, as the command line gives it.
#[derive(Default)]
pub struct Wanted {
    /// Only these artifacts. One named here is read even if it is among
    /// those left out unless asked for.
    pub artifacts: Vec<String>,
    /// Also the artifacts left out unless asked for.
    pub all: bool,
    /// Only times at or after this, and before this.
    pub from: Option<i64>,
    pub to: Option<i64>,
}

/// What was made.
pub struct Made {
    pub lines: u64,
    pub first: Option<i64>,
    pub last: Option<i64>,
    /// Lines from each artifact that gave any.
    pub by_artifact: BTreeMap<String, u64>,
    /// Artifacts with entries that were left out as too large.
    pub left_out: Vec<String>,
    /// `artifact.field` for each field named like a time that held text.
    pub text_times: Vec<String>,
}

/// One artifact's own answers in the map.
#[derive(Default)]
struct Own {
    fields: HashMap<String, Option<String>>,
    describe: Vec<String>,
}

/// The map, read once.
struct Rules {
    default_meaning: String,
    time_words: HashMap<String, String>,
    qualifiers: HashMap<String, String>,
    never_first: BTreeSet<String>,
    never_words: BTreeSet<String>,
    fields: HashMap<String, Option<String>>,
    only_when_asked: BTreeSet<String>,
    describe: Vec<String>,
    sources: Vec<String>,
    users: Vec<String>,
    artifacts: HashMap<String, Own>,
}

impl Rules {
    fn read(text: &str) -> Result<Rules, String> {
        let map: Value =
            serde_json::from_str(text).map_err(|e| format!("the timeline map is not JSON: {e}"))?;
        let words = |name: &str| -> HashMap<String, String> {
            map[name]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(word, meaning)| Some((word.clone(), meaning.as_str()?.to_string())))
                .collect()
        };
        let list = |value: &Value| -> Vec<String> {
            value
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        };
        let artifacts = map["artifacts"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(artifact, own)| {
                let fields = own["fields"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(field, meaning)| (field.clone(), meaning.as_str().map(str::to_string)))
                    .collect();
                (
                    artifact.clone(),
                    Own {
                        fields,
                        describe: list(&own["describe"]),
                    },
                )
            })
            .collect();
        Ok(Rules {
            default_meaning: map["default_meaning"]
                .as_str()
                .unwrap_or("logged")
                .to_string(),
            time_words: words("time_words"),
            qualifiers: words("qualifiers"),
            never_first: list(&map["never_first_words"]).into_iter().collect(),
            never_words: list(&map["never_words"]).into_iter().collect(),
            fields: map["fields"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(field, meaning)| (field.clone(), meaning.as_str().map(str::to_string)))
                .collect(),
            only_when_asked: list(&map["only_when_asked"]).into_iter().collect(),
            describe: list(&map["describe"]),
            sources: list(&map["sources"]),
            users: list(&map["users"]),
            artifacts,
        })
    }

    /// What a time in `field` of `artifact` means, or nothing if the field
    /// is not one that holds a time of something happening.
    fn meaning(&self, artifact: &str, field: &str) -> Option<String> {
        if let Some(own) = self
            .artifacts
            .get(artifact)
            .and_then(|own| own.fields.get(field))
        {
            return own.clone();
        }
        if let Some(everywhere) = self.fields.get(field) {
            return everywhere.clone();
        }
        let mut words: Vec<&str> = field.split('_').collect();
        if words.iter().any(|word| self.never_words.contains(*word)) {
            return None;
        }
        let last = words.pop()?;
        if words
            .first()
            .is_some_and(|first| self.never_first.contains(*first))
        {
            return None;
        }
        let meaning = self.time_words.get(last)?;
        if !meaning.is_empty() {
            return Some(meaning.clone());
        }
        // `visit_time`, `created_at`: the word before says what.
        Some(
            words
                .iter()
                .rev()
                .find_map(|word| self.qualifiers.get(*word))
                .unwrap_or(&self.default_meaning)
                .clone(),
        )
    }

    /// Whether a field is named like a time, whatever it holds: its last
    /// word is one a time's name ends in, or says only how a time is
    /// written (`time_text`, `timestamp_local`).
    fn named_like_a_time(&self, field: &str) -> bool {
        let mut words: Vec<&str> = field.split('_').collect();
        if words.len() > 1 && ["text", "local", "raw"].contains(words.last().unwrap()) {
            words.pop();
        }
        words
            .last()
            .is_some_and(|last| self.time_words.contains_key(*last))
            && !(words.len() > 1 && self.never_first.contains(words[0]))
    }
}

/// A value as a moment, if it is a whole number that could be one.
fn moment(value: &Value) -> Option<i64> {
    let number = value.as_i64()?;
    (EARLIEST..LATEST).contains(&number).then_some(number)
}

/// Whether text has something written like a date or a time of day in
/// it: three numbers with `-`, `/`, `:` or `.` between them, the middle
/// one of one or two digits. An identifier with dashes in it has no such
/// run, and nor has a word.
fn has_a_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    let digits = |from: usize| {
        bytes
            .get(from..)
            .unwrap_or(&[])
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let between = |at: usize| matches!(bytes.get(at), Some(b'-' | b'/' | b':'));
    (0..bytes.len()).any(|start| {
        if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
            return false;
        }
        let first = digits(start);
        if !(1..=4).contains(&first) || !between(start + first) {
            return false;
        }
        let middle = digits(start + first + 1);
        let after = start + first + 1 + middle;
        (1..=2).contains(&middle) && between(after) && (1..=4).contains(&digits(after + 1))
    })
}

/// A value as a word or two for a description: text and numbers as they
/// are, nothing for what is empty or has parts.
fn word(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_string()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// The first of `fields` an entry has something in.
fn first_of(entry: &Map<String, Value>, fields: &[String]) -> Option<String> {
    fields
        .iter()
        .find_map(|field| entry.get(field).and_then(word))
}

/// What an entry is, in a line: the fields its artifact names for that,
/// or failing them the first three it has of those any artifact may have.
fn description(rules: &Rules, artifact: &str, entry: &Map<String, Value>) -> String {
    let own = rules
        .artifacts
        .get(artifact)
        .map(|own| own.describe.as_slice())
        .unwrap_or(&[]);
    let mut parts: Vec<String> = own
        .iter()
        .filter_map(|field| entry.get(field).and_then(word))
        .collect();
    if parts.is_empty() {
        parts = rules
            .describe
            .iter()
            .filter_map(|field| entry.get(field).and_then(word))
            .take(3)
            .collect();
    }
    let mut text = parts.join(" | ").replace(['\r', '\n', '\t'], " ");
    if text.chars().count() > DESCRIPTION {
        text = text.chars().take(DESCRIPTION).collect::<String>() + "...";
    }
    text
}

/// A field for a CSV file: quoted where it has to be.
fn csv(text: &str) -> String {
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

const COLUMNS: [&str; 9] = [
    "time",
    "meaning",
    "artifact",
    "time_field",
    "source",
    "user",
    "description",
    "entry_file",
    "entry_index",
];

/// The lines being gathered: sorted and written out as a run whenever
/// there are `RUN` of them.
struct Sorter {
    held: Vec<(i64, u64, String)>,
    runs: Vec<PathBuf>,
    beside: PathBuf,
    count: u64,
}

impl Sorter {
    fn push(&mut self, time: i64, line: String) -> Result<(), String> {
        self.held.push((time, self.count, line));
        self.count += 1;
        if self.held.len() >= RUN {
            self.spill()?;
        }
        Ok(())
    }

    /// Writes what is held as one sorted run: a line of time and number,
    /// then the line itself.
    fn spill(&mut self) -> Result<(), String> {
        if self.held.is_empty() {
            return Ok(());
        }
        self.held.sort_unstable_by_key(|line| (line.0, line.1));
        let mut name = self.beside.as_os_str().to_owned();
        name.push(format!(".run{}", self.runs.len()));
        let path = PathBuf::from(name);
        let failed = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
        let mut out = BufWriter::new(File::create(&path).map_err(failed)?);
        // Kept in the list before anything is written, so that it is
        // removed whatever happens next.
        self.runs.push(path.clone());
        for (time, number, line) in self.held.drain(..) {
            writeln!(out, "{time} {number}\n{line}").map_err(failed)?;
        }
        out.flush().map_err(failed)
    }
}

impl Drop for Sorter {
    fn drop(&mut self) {
        for run in &self.runs {
            let _ = std::fs::remove_file(run);
        }
    }
}

/// One run being read back: the line it is at.
struct Reading {
    lines: std::io::Lines<BufReader<File>>,
}

impl Reading {
    fn next(&mut self) -> Result<Option<(i64, u64, String)>, String> {
        let Some(head) = self.lines.next() else {
            return Ok(None);
        };
        let head = head.map_err(|e| format!("a sorted run cannot be read: {e}"))?;
        let line = self
            .lines
            .next()
            .ok_or("a sorted run ends in the middle of a line")?
            .map_err(|e| format!("a sorted run cannot be read: {e}"))?;
        let (time, number) = head.split_once(' ').ok_or("a sorted run is damaged")?;
        Ok(Some((
            time.parse().map_err(|_| "a sorted run is damaged")?,
            number.parse().map_err(|_| "a sorted run is damaged")?,
            line,
        )))
    }
}

/// Reads `package` and writes its timeline to `output`: a CSV file if the
/// name ends in `.csv`, and otherwise JSON, one line to a line.
pub fn make(
    package: &Path,
    output: &Path,
    wanted: &Wanted,
    say: &mut dyn FnMut(&str),
) -> Result<Made, String> {
    let file =
        File::open(package).map_err(|e| format!("cannot open {}: {e}", package.display()))?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file))
        .map_err(|e| format!("{} is not a Forensickle package: {e}", package.display()))?;
    make_from(&mut archive, output, wanted, say)
}

fn make_from<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    output: &Path,
    wanted: &Wanted,
    say: &mut dyn FnMut(&str),
) -> Result<Made, String> {
    let rules = Rules::read(MAP)?;
    let as_csv = output
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("csv"));
    let mut results: Vec<(String, String)> = archive
        .file_names()
        .filter_map(|name| name.ok())
        .filter_map(|name| {
            let artifact = name.strip_prefix("results/")?.strip_suffix(".json")?;
            Some((artifact.to_string(), name.to_string()))
        })
        .collect();
    results.sort();
    for artifact in &wanted.artifacts {
        if !results.iter().any(|(known, _)| known == artifact) {
            return Err(format!("the package has no result for '{artifact}'"));
        }
    }

    let mut made = Made {
        lines: 0,
        first: None,
        last: None,
        by_artifact: BTreeMap::new(),
        left_out: Vec::new(),
        text_times: Vec::new(),
    };
    let mut sorter = Sorter {
        held: Vec::new(),
        runs: Vec::new(),
        beside: output.to_path_buf(),
        count: 0,
    };
    let mut text_times = BTreeSet::new();

    for (artifact, name) in &results {
        if !wanted.artifacts.is_empty() && !wanted.artifacts.contains(artifact) {
            continue;
        }
        let mut result: Value = {
            let entry = archive.by_name(name).map_err(|e| format!("{name}: {e}"))?;
            serde_json::from_reader(BufReader::with_capacity(1 << 20, entry))
                .map_err(|e| format!("{name}: {e}"))?
        };
        let parts: Vec<String> = result["entries_files"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|part| part.as_str().map(str::to_string))
            .collect();
        let entries = result
            .as_object_mut()
            .and_then(|result| result.remove("entries"))
            .and_then(|entries| match entries {
                Value::Array(entries) => Some(entries),
                _ => None,
            })
            .unwrap_or_default();
        if entries.is_empty() && parts.is_empty() {
            continue;
        }
        if rules.only_when_asked.contains(artifact)
            && !wanted.all
            && !wanted.artifacts.contains(artifact)
        {
            made.left_out.push(artifact.clone());
            continue;
        }

        let before = sorter.count;
        let mut take = |entry: &Value, file: &str, index: u64| -> Result<(), String> {
            let Some(entry) = entry.as_object() else {
                return Ok(());
            };
            let mut described: Option<(String, String, String)> = None;
            for (field, value) in entry {
                let times: Vec<i64> = match value {
                    Value::Number(_) => moment(value).into_iter().collect(),
                    Value::Array(items) => items.iter().filter_map(moment).collect(),
                    Value::String(text) => {
                        if rules.named_like_a_time(field) && has_a_date(text) {
                            text_times.insert(format!("{artifact}.{field}"));
                        }
                        continue;
                    }
                    _ => continue,
                };
                if times.is_empty() {
                    continue;
                }
                let Some(meaning) = rules.meaning(artifact, field) else {
                    continue;
                };
                for time in times {
                    if wanted.from.is_some_and(|from| time < from)
                        || wanted.to.is_some_and(|to| time >= to)
                    {
                        continue;
                    }
                    let (source, user, description) = described.get_or_insert_with(|| {
                        (
                            first_of(entry, &rules.sources).unwrap_or_default(),
                            first_of(entry, &rules.users).unwrap_or_default(),
                            description(&rules, artifact, entry),
                        )
                    });
                    let line = if as_csv {
                        [
                            forensickle_core::time::utc_iso(time),
                            meaning.clone(),
                            artifact.clone(),
                            field.clone(),
                            source.clone(),
                            user.clone(),
                            description.clone(),
                            file.to_string(),
                            index.to_string(),
                        ]
                        .iter()
                        .map(|field| csv(&field.replace(['\r', '\n'], " ")))
                        .collect::<Vec<_>>()
                        .join(",")
                    } else {
                        json!({
                            "time": time,
                            "time_utc": forensickle_core::time::utc_iso(time),
                            "meaning": meaning,
                            "artifact": artifact,
                            "time_field": field,
                            "source": source,
                            "user": user,
                            "description": description,
                            "entry_file": file,
                            "entry_index": index,
                        })
                        .to_string()
                    };
                    made.first = Some(made.first.map_or(time, |first: i64| first.min(time)));
                    made.last = Some(made.last.map_or(time, |last: i64| last.max(time)));
                    sorter.push(time, line)?;
                }
            }
            Ok(())
        };

        for (index, entry) in entries.iter().enumerate() {
            take(entry, name, index as u64)?;
        }
        for part in &parts {
            let entry = archive
                .by_name(part)
                .map_err(|_| format!("{part} is missing from the package"))?;
            for (index, line) in BufReader::with_capacity(1 << 20, entry).lines().enumerate() {
                let line = line.map_err(|e| format!("{part} cannot be read: {e}"))?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: Value = serde_json::from_str(&line)
                    .map_err(|e| format!("{part}, line {}: {e}", index + 1))?;
                take(&entry, part, index as u64)?;
            }
        }
        let gave = sorter.count - before;
        if gave > 0 {
            made.by_artifact.insert(artifact.clone(), gave);
            say(&format!("{artifact}: {gave}"));
        }
    }
    made.lines = sorter.count;
    made.text_times = text_times.into_iter().collect();

    // The runs, merged: the earliest line of any of them, again and again.
    sorter.spill()?;
    let failed = |e: std::io::Error| format!("cannot write {}: {e}", output.display());
    let mut out = BufWriter::new(File::create(output).map_err(failed)?);
    if as_csv {
        writeln!(out, "{}", COLUMNS.join(",")).map_err(failed)?;
    }
    let mut readers = Vec::new();
    for run in &sorter.runs {
        let file = File::open(run).map_err(|e| format!("cannot read {}: {e}", run.display()))?;
        readers.push(Reading {
            lines: BufReader::with_capacity(1 << 20, file).lines(),
        });
    }
    let mut heap = BinaryHeap::new();
    for (number, reader) in readers.iter_mut().enumerate() {
        if let Some((time, order, line)) = reader.next()? {
            heap.push(Reverse((time, order, number, line)));
        }
    }
    while let Some(Reverse((_, _, number, line))) = heap.pop() {
        writeln!(out, "{line}").map_err(failed)?;
        if let Some((time, order, line)) = readers[number].next()? {
            heap.push(Reverse((time, order, number, line)));
        }
    }
    out.flush().map_err(failed)?;
    Ok(made)
}

/// A moment given on the command line: a date (`2026-03-04`), or a date
/// and a time of day in UTC (`2026-03-04T09:12` or `2026-03-04 09:12:44`).
pub fn moment_of(text: &str) -> Result<i64, String> {
    let wrong = || {
        format!("'{text}' is not a date such as 2026-03-04, or a date and time such as 2026-03-04T09:12:44")
    };
    let text = text.trim().trim_end_matches('Z');
    let (date, clock) = match text.split_once(['T', ' ']) {
        Some((date, clock)) => (date, clock),
        None => (text, "00:00:00"),
    };
    let numbers = |text: &str, by: char| -> Option<Vec<i64>> {
        text.split(by).map(|part| part.parse().ok()).collect()
    };
    let date = numbers(date, '-')
        .filter(|date| date.len() == 3)
        .ok_or_else(wrong)?;
    let clock = numbers(clock, ':')
        .filter(|clock| (2..=3).contains(&clock.len()))
        .ok_or_else(wrong)?;
    let (year, month, day) = (date[0], date[1], date[2]);
    let (hour, minute, second) = (clock[0], clock[1], clock.get(2).copied().unwrap_or(0));
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..60).contains(&second)
    {
        return Err(wrong());
    }
    // Days since 1970 of a date in the calendar used now.
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let of_era = shifted.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Ok(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const MARCH: i64 = 1_772_615_564_123; // 2026-03-04T09:12:44.123Z

    fn rules() -> Rules {
        Rules::read(MAP).unwrap()
    }

    /// A package of the results given: name in the package, and text.
    fn package(files: &[(&str, String)]) -> zip::ZipArchive<Cursor<Vec<u8>>> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, text) in files {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(text.as_bytes()).unwrap();
        }
        zip::ZipArchive::new(writer.finish().unwrap()).unwrap()
    }

    fn output(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("fs-timeline-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        folder.join(name)
    }

    #[test]
    fn the_map_is_read_and_says_what_a_field_means() {
        let rules = rules();
        for (field, meaning) in [
            ("created", "created"),
            ("file_created", "created"),
            ("key_last_write", "modified"),
            ("last_run", "run"),
            ("previous_runs", "run"),
            ("visit_time", "visited"),
            ("last_visit_time", "visited"),
            ("start_time", "started"),
            ("created_at", "created"),
            ("install_date", "installed"),
            ("last_access_time", "accessed"),
            ("deleted_time", "deleted"),
            ("link_date", "compiled"),
            ("timestamp", "logged"),
            ("time", "logged"),
            ("last_logon", "logon"),
        ] {
            assert_eq!(
                rules.meaning("anything", field).as_deref(),
                Some(meaning),
                "{field}"
            );
        }
        // Not times of something happening, whatever they hold.
        for field in [
            "expires",
            "icon_expires",
            "expiration_time",
            "foreground_cycle_time",
            "face_time",
            "app_timestamp",
            "times_used",
            "tokens_used",
            "bytes_received",
            "name",
            "size",
            "run_count",
        ] {
            assert_eq!(rules.meaning("anything", field), None, "{field}");
        }
        // An artifact's own answer comes first.
        assert_eq!(rules.meaning("event_logs", "written"), None);
        assert_eq!(
            rules.meaning("anything", "written").as_deref(),
            Some("modified")
        );
    }

    #[test]
    fn every_artifact_and_field_the_map_names_is_spelt_as_a_name() {
        let map: Value = serde_json::from_str(MAP).unwrap();
        let plain = |name: &str| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        };
        for list in [
            "only_when_asked",
            "describe",
            "sources",
            "users",
            "never_words",
        ] {
            for name in map[list].as_array().unwrap() {
                assert!(plain(name.as_str().unwrap()), "{list}: {name}");
            }
        }
        for (artifact, own) in map["artifacts"].as_object().unwrap() {
            assert!(plain(artifact), "{artifact}");
            for key in own.as_object().unwrap().keys() {
                assert!(key == "fields" || key == "describe", "{artifact}: {key}");
            }
        }
        for (word, meaning) in map["time_words"].as_object().unwrap() {
            assert!(plain(word) && meaning.is_string(), "{word}");
        }
    }

    #[test]
    fn text_is_taken_for_a_time_only_if_it_has_a_date_in_it() {
        for text in [
            "2026-03-04",
            "04/03/2026 09:12",
            "09:12:44",
            "Wed, 4 Mar 2026 09:12:44 GMT",
        ] {
            assert!(has_a_date(text), "{text}");
        }
        for text in [
            "",
            "typed",
            "10.0.19045",
            "{a1b2c3d4-1234-5678-9abc-def012345678}",
            "C:\\Windows\\notepad.exe",
        ] {
            assert!(!has_a_date(text), "{text}");
        }
    }

    #[test]
    fn a_number_is_a_time_only_if_it_could_be_a_date() {
        assert_eq!(moment(&json!(MARCH)), Some(MARCH));
        assert_eq!(moment(&json!(0)), None);
        assert_eq!(moment(&json!(4096)), None);
        // Microseconds, and a time as text.
        assert_eq!(moment(&json!(MARCH * 1000)), None);
        assert_eq!(moment(&json!("2026-03-04")), None);
        assert_eq!(moment(&json!(1.5e12)), None);
    }

    #[test]
    fn times_from_every_artifact_come_out_in_one_order() {
        let ran = json!({"schema_version": 1, "artifact_id": "prefetch", "entries": [
            {"source": "C:\\Windows\\Prefetch\\NOTEPAD.EXE-11111111.pf", "executable_name": "NOTEPAD.EXE",
             "executable_path": "\\VOLUME{1}\\WINDOWS\\NOTEPAD.EXE", "run_count": 3,
             "last_run": MARCH + 2000, "previous_runs": [MARCH - 5000, MARCH - 9000],
             "file_created": MARCH - 9000, "error": null},
        ]});
        let logged = json!({"artifact_id": "event_logs", "entry_count": 2,
            "entries_files": ["results/event_logs.1.jsonl"]});
        let lines = [
            json!({"source": "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx", "timestamp": MARCH,
                   "written": MARCH, "provider": "Microsoft-Windows-Security-Auditing", "event_id": 4624,
                   "label": "An account was logged on", "target_account": "ada", "time_text": "2026-03-04 09:12"}),
            json!({"source": "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx", "timestamp": MARCH + 1000,
                   "provider": "Microsoft-Windows-Security-Auditing", "event_id": 4634}),
        ]
        .map(|line| line.to_string())
        .join("\n");
        let mut archive = package(&[
            ("manifest.json", "{}".into()),
            ("results/prefetch.json", ran.to_string()),
            ("results/event_logs.json", logged.to_string()),
            ("results/event_logs.1.jsonl", lines),
        ]);
        let out = output("order.jsonl");
        let made = make_from(&mut archive, &out, &Wanted::default(), &mut |_| {}).unwrap();
        assert_eq!(made.lines, 6);
        assert_eq!(made.by_artifact["prefetch"], 4);
        assert_eq!(made.by_artifact["event_logs"], 2);
        assert_eq!(
            (made.first, made.last),
            (Some(MARCH - 9000), Some(MARCH + 2000))
        );
        // A time kept as text is not placed, and is named.
        assert_eq!(made.text_times, ["event_logs.time_text"]);

        let lines: Vec<Value> = std::fs::read_to_string(&out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let shape: Vec<(i64, &str, &str)> = lines
            .iter()
            .map(|line| {
                (
                    line["time"].as_i64().unwrap() - MARCH,
                    line["artifact"].as_str().unwrap(),
                    line["time_field"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            shape[2..],
            [
                (-5000, "prefetch", "previous_runs"),
                (0, "event_logs", "timestamp"),
                (1000, "event_logs", "timestamp"),
                (2000, "prefetch", "last_run"),
            ]
        );
        // The two at the same moment, in either order of field.
        assert_eq!(shape[0].0, -9000);
        assert_eq!(shape[1].0, -9000);
        let logon = &lines[3];
        assert_eq!(logon["meaning"], "logged");
        assert_eq!(logon["time_utc"], "2026-03-04T09:12:44.123Z");
        assert_eq!(logon["user"], "");
        assert_eq!(
            logon["description"],
            "Microsoft-Windows-Security-Auditing | 4624 | An account was logged on | ada"
        );
        assert_eq!(logon["entry_file"], "results/event_logs.1.jsonl");
        assert_eq!(logon["entry_index"], 0);
        let run = &lines[5];
        assert_eq!(run["meaning"], "run");
        assert_eq!(
            run["description"],
            "NOTEPAD.EXE | \\VOLUME{1}\\WINDOWS\\NOTEPAD.EXE"
        );
        assert_eq!(run["entry_file"], "results/prefetch.json");
        let _ = std::fs::remove_file(out);
    }

    #[test]
    fn a_csv_file_has_a_heading_and_quotes_what_needs_it() {
        let result = json!({"artifact_id": "shell_history", "entries": [
            {"path": "/home/ada/.bash_history", "username": "ada", "shell": "bash",
             "command": "echo \"a, b\"", "time": MARCH},
        ]});
        let mut archive = package(&[("results/shell_history.json", result.to_string())]);
        let out = output("quoted.csv");
        make_from(&mut archive, &out, &Wanted::default(), &mut |_| {}).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next().unwrap(), COLUMNS.join(","));
        assert_eq!(
            lines.next().unwrap(),
            "2026-03-04T09:12:44.123Z,logged,shell_history,time,/home/ada/.bash_history,ada,\
             \"bash | echo \"\"a, b\"\"\",results/shell_history.json,0"
        );
        let _ = std::fs::remove_file(out);
    }

    #[test]
    fn the_file_table_is_left_out_unless_asked_for_and_a_range_is_kept_to() {
        let table = json!({"artifact_id": "mft_system", "entries": [
            {"path": "C:\\a.txt", "created": MARCH, "modified": MARCH + 10},
        ]});
        let ran = json!({"artifact_id": "bam", "entries": [
            {"program": "a.exe", "last_run": MARCH + 5}, {"program": "b.exe", "last_run": MARCH + 50},
        ]});
        let files = [
            ("results/mft_system.json", table.to_string()),
            ("results/bam.json", ran.to_string()),
        ];
        let out = output("asked.jsonl");
        let made = make_from(&mut package(&files), &out, &Wanted::default(), &mut |_| {}).unwrap();
        assert_eq!(
            (made.lines, made.left_out.as_slice()),
            (2, &["mft_system".to_string()][..])
        );

        let all = Wanted {
            all: true,
            ..Wanted::default()
        };
        assert_eq!(
            make_from(&mut package(&files), &out, &all, &mut |_| {})
                .unwrap()
                .lines,
            4
        );

        let named = Wanted {
            artifacts: vec!["mft_system".into()],
            ..Wanted::default()
        };
        let made = make_from(&mut package(&files), &out, &named, &mut |_| {}).unwrap();
        assert_eq!((made.lines, made.left_out.len()), (2, 0));

        let between = Wanted {
            all: true,
            from: Some(MARCH + 5),
            to: Some(MARCH + 50),
            ..Wanted::default()
        };
        assert_eq!(
            make_from(&mut package(&files), &out, &between, &mut |_| {})
                .unwrap()
                .lines,
            2
        );

        let unknown = Wanted {
            artifacts: vec!["nothing".into()],
            ..Wanted::default()
        };
        assert!(make_from(&mut package(&files), &out, &unknown, &mut |_| {}).is_err());
        let _ = std::fs::remove_file(out);
    }

    #[test]
    fn more_lines_than_are_held_at_once_are_still_in_order() {
        let mut sorter = Sorter {
            held: Vec::new(),
            runs: Vec::new(),
            beside: output("runs.jsonl"),
            count: 0,
        };
        // Two runs by hand, their times interleaved.
        for time in [5, 1, 9] {
            sorter.push(time, format!("line {time}")).unwrap();
        }
        sorter.spill().unwrap();
        for time in [4, 8, 2] {
            sorter.push(time, format!("line {time}")).unwrap();
        }
        sorter.spill().unwrap();
        assert_eq!(sorter.runs.len(), 2);
        let mut first = Reading {
            lines: BufReader::new(File::open(&sorter.runs[0]).unwrap()).lines(),
        };
        assert_eq!(first.next().unwrap().unwrap(), (1, 1, "line 1".to_string()));
        assert_eq!(first.next().unwrap().unwrap().0, 5);
        let runs = sorter.runs.clone();
        drop(sorter);
        assert!(runs.iter().all(|run| !run.exists()));
    }

    #[test]
    fn a_moment_on_the_command_line_is_a_date_or_a_date_and_time() {
        assert_eq!(moment_of("2026-03-04T09:12:44").unwrap(), MARCH - 123);
        assert_eq!(moment_of("2026-03-04 09:12:44Z").unwrap(), MARCH - 123);
        assert_eq!(
            moment_of("2026-03-04").unwrap(),
            MARCH - 123 - (9 * 3600 + 12 * 60 + 44) * 1000
        );
        assert_eq!(moment_of("1970-01-01").unwrap(), 0);
        assert_eq!(moment_of("2000-02-29T00:00").unwrap(), 951_782_400_000);
        for wrong in [
            "",
            "yesterday",
            "2026-13-01",
            "2026-03-04T25:00",
            "04/03/2026",
        ] {
            assert!(moment_of(wrong).is_err(), "{wrong}");
        }
    }
}
