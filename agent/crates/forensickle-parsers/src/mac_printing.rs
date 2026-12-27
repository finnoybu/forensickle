//! What was printed from a Mac or a Linux machine, and the printers it
//! knows.
//!
//! Both print through CUPS, which writes a file about each job and
//! keeps the last several hundred of them after printing. What was
//! printed is in other files beside (their names begin with `d`), kept
//! for a day by default; those are people's documents and are not
//! taken.
//!
//! `print_jobs`: one entry for each job, from its own file
//! (`c00012`) and from the service's list of jobs (`job.cache`), each
//! of which may have a job the other has lost.
//!   source
//!   record_type         `job_file` or `job_list`
//!   job_id, job_uuid
//!   name                what the job was called, as a rule the
//!                       document's name
//!   document_name       the document's file name, where it was given
//!   username            who printed it
//!   user_host           the machine it was sent from
//!   application         the program it was printed from
//!   printer, printer_uri
//!   state               `pending`, `held`, `processing`, `stopped`,
//!                       `cancelled`, `aborted` or `completed`
//!   document_format, copies
//!   sheets              how many sheets came out
//!   kilobytes           the size of what was sent
//!   created, started, completed
//!                       UTC epoch ms
//!   options             what else the file says, by name; a password
//!                       set on a job is said to be there and not given
//!   file_modified, error
//!
//! `printers`: one entry for each printer and each class of printers,
//! from the service's settings.
//!   source
//!   record_type         `printer` or `class`
//!   name, uuid, info, location, make_model
//!   device_uri          where it is; a password in it is not given
//!   default             whether it is the one used unless told
//!   state, accepting, shared
//!   state_time, config_time
//!                       when it last changed, UTC epoch ms
//!   members             the printers of a class
//!   options             the other settings, by name
//!   file_modified, error

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::lnk::bytes_of;
use crate::mac_databases::blank;
use crate::mac_startup::{file_name, text_of};
use crate::{ParseError, Parser, SourceFile};

const JOB_FIELDS: &[&str] = &[
    "source",
    "record_type",
    "job_id",
    "job_uuid",
    "name",
    "document_name",
    "username",
    "user_host",
    "application",
    "printer",
    "printer_uri",
    "state",
    "document_format",
    "copies",
    "sheets",
    "kilobytes",
    "created",
    "started",
    "completed",
    "options",
    "file_modified",
    "error",
];

const PRINTER_FIELDS: &[&str] = &[
    "source",
    "record_type",
    "name",
    "uuid",
    "info",
    "location",
    "make_model",
    "device_uri",
    "default",
    "state",
    "accepting",
    "shared",
    "state_time",
    "config_time",
    "members",
    "options",
    "file_modified",
    "error",
];

/// What stands in a result where a secret was.
const WITHHELD: &str = "(withheld)";
/// How deep one collection of options is followed into another.
const DEEPEST: usize = 16;

fn start(source: &SourceFile, fields: &[&str], kind: &str) -> Map<String, Value> {
    let mut entry = blank(source, fields);
    entry.remove("user_sid");
    if !fields.contains(&"username") {
        entry.remove("username");
    }
    entry.insert("record_type".into(), json!(kind));
    entry.insert("file_modified".into(), json!(source.modified));
    entry
}

/// An address without the password it may carry.
fn without_password(address: &str) -> String {
    let Some((scheme, rest)) = address.split_once("://") else {
        return address.into();
    };
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let Some(at) = rest[..end].rfind('@') else {
        return address.into();
    };
    match rest[..at].split_once(':') {
        Some((user, _)) => format!("{scheme}://{user}:{WITHHELD}{}", &rest[at..]),
        None => address.into(),
    }
}

fn is_secret(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    (name.contains("password") && !name.contains("supported")) || name.contains("auth-info")
}

/// A count of seconds, where there is one, as milliseconds.
fn millis(value: &Value) -> Value {
    json!(value
        .as_i64()
        .filter(|seconds| *seconds > 0)
        .and_then(|seconds| seconds.checked_mul(1000)))
}

fn state(number: i64) -> Value {
    match number {
        3 => json!("pending"),
        4 => json!("held"),
        5 => json!("processing"),
        6 => json!("stopped"),
        7 => json!("cancelled"),
        8 => json!("aborted"),
        9 => json!("completed"),
        other => json!(other.to_string()),
    }
}

/// Reads the form printers and print services speak in, which is also
/// how a job is kept in its file.
struct Ipp<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Ipp<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], String> {
        let bytes = self
            .data
            .get(self.at..)
            .and_then(|rest| rest.get(..size))
            .ok_or("the job's file is cut short")?;
        self.at += size;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn sized(&mut self) -> Result<&'a [u8], String> {
        let size = self.take(2)?;
        self.take(usize::from(u16::from_be_bytes([size[0], size[1]])))
    }

    /// Adds a value to what a name already has, which makes a list.
    fn add(held: &mut Map<String, Value>, name: &str, value: Value) {
        match held.get_mut(name) {
            None => {
                held.insert(name.to_string(), value);
            }
            Some(Value::Array(values)) => values.push(value),
            Some(one) => *one = json!([one.take(), value]),
        }
    }

    /// A value, by the kind its tag gives.
    fn value(&mut self, tag: u8, depth: usize) -> Result<Value, String> {
        let bytes = self.sized()?;
        let number = |at: usize| {
            bytes
                .get(at..at + 4)
                .map(|four| i32::from_be_bytes([four[0], four[1], four[2], four[3]]))
        };
        let text = |bytes: &[u8]| json!(String::from_utf8_lossy(bytes));
        Ok(match tag {
            // Unknown, or no value.
            0x10..=0x1f => Value::Null,
            0x21 | 0x23 => json!(number(0)),
            0x22 => json!(bytes.first().map(|flag| *flag != 0)),
            0x31 => match bytes {
                [y1, y2, month, day, hour, minute, second, _, sign, off_h, off_m, ..] => {
                    json!(format!(
                        "{:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{}{off_h:02}:{off_m:02}",
                        u16::from_be_bytes([*y1, *y2]),
                        char::from(*sign)
                    ))
                }
                _ => Value::Null,
            },
            0x32 => match (number(0), number(4), bytes.get(8)) {
                (Some(across), Some(along), Some(unit)) => json!(format!(
                    "{across}x{along}{}",
                    if *unit == 4 { "dpcm" } else { "dpi" }
                )),
                _ => Value::Null,
            },
            0x33 => json!([number(0), number(4)]),
            // Text with its language before it.
            0x35 | 0x36 => {
                let mut parts = Ipp { data: bytes, at: 0 };
                parts.sized()?;
                text(parts.sized()?)
            }
            0x34 => self.collection(depth + 1)?,
            _ => text(bytes),
        })
    }

    /// Options kept together under one name.
    fn collection(&mut self, depth: usize) -> Result<Value, String> {
        if depth > DEEPEST {
            return Err("the job's options go too deep".into());
        }
        let mut held = Map::new();
        let mut member = String::new();
        loop {
            let tag = self.byte()?;
            self.sized()?;
            match tag {
                0x37 => {
                    self.sized()?;
                    return Ok(Value::Object(held));
                }
                0x4a => member = String::from_utf8_lossy(self.sized()?).into_owned(),
                _ => {
                    let value = self.value(tag, depth)?;
                    let value = if is_secret(&member) {
                        json!(WITHHELD)
                    } else {
                        value
                    };
                    Self::add(&mut held, &member, value);
                }
            }
        }
    }

    /// Everything the file says, by name.
    fn read(data: &[u8]) -> Result<Map<String, Value>, String> {
        let mut ipp = Ipp { data, at: 0 };
        // The version, what was asked for and the request's number.
        let head = ipp.take(8)?;
        if !(1..=2).contains(&head[0]) {
            return Err("not a file about a print job".into());
        }
        let mut held = Map::new();
        let mut name = String::new();
        loop {
            let tag = ipp.byte()?;
            match tag {
                0x03 => return Ok(held),
                // A group of values begins.
                0x00..=0x0f => continue,
                _ => {}
            }
            let given = ipp.sized()?;
            // A value with no name is another of the one before.
            if !given.is_empty() {
                name = String::from_utf8_lossy(given).into_owned();
                held.remove(&name);
            }
            let value = ipp.value(tag, 0)?;
            let value = if is_secret(&name) {
                json!(WITHHELD)
            } else {
                value
            };
            Self::add(&mut held, &name, value);
        }
    }
}

fn job_file(source: &SourceFile, bytes: &[u8]) -> Result<Value, String> {
    let mut held = Ipp::read(bytes)?;
    let mut entry = start(source, JOB_FIELDS, "job_file");
    for (name, field) in [
        ("job-id", "job_id"),
        ("job-uuid", "job_uuid"),
        ("job-name", "name"),
        ("document-name-supplied", "document_name"),
        ("job-originating-user-name", "username"),
        ("job-originating-host-name", "user_host"),
        ("com.apple.print.JobInfo.PMApplicationName", "application"),
        ("DestinationPrinterID", "printer"),
        ("printer-uri", "printer_uri"),
        ("document-format", "document_format"),
        ("copies", "copies"),
        ("job-media-sheets-completed", "sheets"),
        ("job-k-octets", "kilobytes"),
    ] {
        if let Some(value) = held.remove(name) {
            entry.insert(field.into(), value);
        }
    }
    for (name, field) in [
        ("time-at-creation", "created"),
        ("time-at-processing", "started"),
        ("time-at-completed", "completed"),
    ] {
        if let Some(value) = held.remove(name) {
            entry.insert(field.into(), millis(&value));
        }
    }
    if let Some(number) = held.remove("job-state").and_then(|value| value.as_i64()) {
        entry.insert("state".into(), state(number));
    }
    for value in held.values_mut().chain(entry.get_mut("printer_uri")) {
        if let Some(address) = value.as_str().filter(|text| text.contains("://")) {
            *value = json!(without_password(address));
        }
    }
    // The printer's name is the last part of its address, for a job
    // that did not come through macOS's own printing.
    if entry["printer"].is_null() {
        let name = entry["printer_uri"].as_str().map(file_name);
        let name = json!(name.filter(|name| !name.is_empty()));
        entry.insert("printer".into(), name);
    }
    // A file that does not give the job's number is named for it.
    if entry["job_id"].is_null() {
        let number = file_name(&source.original_path)
            .get(1..)
            .and_then(|digits| digits.parse::<u32>().ok());
        entry.insert("job_id".into(), json!(number));
    }
    if !held.is_empty() {
        entry.insert("options".into(), Value::Object(held));
    }
    Ok(Value::Object(entry))
}

/// One part of a settings file: what it is, what it is called, and its
/// settings in the order written.
struct Section<'a> {
    kind: &'a str,
    name: &'a str,
    settings: Vec<(&'a str, &'a str)>,
}

/// The parts of a file written as `<Kind name>`, settings, `</Kind>`.
fn sections(text: &str) -> Vec<Section<'_>> {
    let mut sections: Vec<Section<'_>> = Vec::new();
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("</") {
            inside = false;
        } else if let Some(head) = line.strip_prefix('<') {
            let head = head.trim_end_matches('>');
            let (kind, name) = head.split_once(' ').unwrap_or((head, ""));
            sections.push(Section {
                kind,
                name: name.trim(),
                settings: Vec::new(),
            });
            inside = true;
        } else if let Some(section) = sections.last_mut().filter(|_| inside) {
            let (key, value) = line.split_once(' ').unwrap_or((line, ""));
            section.settings.push((key, value.trim()));
        }
    }
    sections
}

fn job_list(source: &SourceFile, text: &str, entries: &mut Vec<Value>) {
    for section in sections(text) {
        if section.kind != "Job" {
            continue;
        }
        let mut entry = start(source, JOB_FIELDS, "job_list");
        entry.insert("job_id".into(), json!(section.name.parse::<u32>().ok()));
        let mut options = Map::new();
        for (key, value) in section.settings {
            let number = json!(value.parse::<i64>().ok());
            let (field, value) = match key {
                "Name" => ("name", json!(value)),
                "Username" => ("username", json!(value)),
                "Destination" => ("printer", json!(value)),
                "State" => ("state", number.as_i64().map(state).unwrap_or_default()),
                "KOctets" => ("kilobytes", number),
                "Sheets" => ("sheets", number),
                "Created" => ("created", millis(&number)),
                "Processing" => ("started", millis(&number)),
                "Completed" => ("completed", millis(&number)),
                // The file's number, what it holds and how it was packed.
                "File" => ("document_format", json!(value.split_whitespace().nth(1))),
                _ => {
                    options.insert(key.to_string(), json!(value));
                    continue;
                }
            };
            entry.insert(field.into(), value);
        }
        if !options.is_empty() {
            entry.insert("options".into(), Value::Object(options));
        }
        entries.push(Value::Object(entry));
    }
}

pub struct PrintJobs;

impl Parser for PrintJobs {
    fn artifact_id(&self) -> &'static str {
        "print_jobs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        JOB_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            if file_name(&source.original_path).starts_with("job.cache") {
                job_list(source, &text_of(source)?, &mut entries);
                continue;
            }
            let bytes = bytes_of(source)?;
            // A file the service had begun and not yet written.
            if bytes.is_empty() {
                continue;
            }
            entries.push(job_file(source, &bytes).unwrap_or_else(|why| {
                let mut entry = start(source, JOB_FIELDS, "job_file");
                entry.insert("error".into(), json!(why));
                Value::Object(entry)
            }));
        }
        Ok(entries)
    }
}

pub struct Printers;

impl Parser for Printers {
    fn artifact_id(&self) -> &'static str {
        "printers"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        PRINTER_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let text = text_of(source)?;
            for section in sections(&text) {
                let kind = section.kind.strip_prefix("Default");
                let (kind, default) = match kind.unwrap_or(section.kind) {
                    "Printer" => ("printer", kind.is_some()),
                    "Class" => ("class", kind.is_some()),
                    _ => continue,
                };
                let mut entry = start(source, PRINTER_FIELDS, kind);
                entry.insert("name".into(), json!(section.name));
                entry.insert("default".into(), json!(default));
                let (mut members, mut options) = (Vec::new(), Map::new());
                for (key, value) in section.settings {
                    let yes = value.eq_ignore_ascii_case("yes");
                    let time = millis(&json!(value.parse::<i64>().ok()));
                    let (field, value) = match key {
                        "UUID" => ("uuid", json!(value)),
                        "Info" => ("info", json!(value)),
                        "Location" => ("location", json!(value)),
                        "MakeModel" => ("make_model", json!(value)),
                        "DeviceURI" => ("device_uri", json!(without_password(value))),
                        "State" => ("state", json!(value.to_ascii_lowercase())),
                        "Accepting" => ("accepting", json!(yes)),
                        "Shared" => ("shared", json!(yes)),
                        "StateTime" => ("state_time", time),
                        "ConfigTime" => ("config_time", time),
                        "Printer" => {
                            members.push(json!(value));
                            continue;
                        }
                        _ => {
                            let value = if is_secret(key) { WITHHELD } else { value };
                            Ipp::add(&mut options, key, json!(value));
                            continue;
                        }
                    };
                    entry.insert(field.into(), value);
                }
                if !members.is_empty() {
                    entry.insert("members".into(), Value::Array(members));
                }
                if !options.is_empty() {
                    entry.insert("options".into(), Value::Object(options));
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

    /// One value as a job's file holds it.
    fn value(tag: u8, name: &str, bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(bytes);
        out
    }

    fn made() -> Vec<u8> {
        let number = |name: &str, number: i32| value(0x21, name, &number.to_be_bytes());
        [
            vec![2, 0, 0, 2, 0, 0, 0, 1, 0x01],
            value(
                0x45,
                "printer-uri",
                b"ipp://ada:letmein@localhost/printers/Office",
            ),
            vec![0x02],
            value(0x42, "job-name", "Quarterly r\u{e9}sum\u{e9}".as_bytes()),
            value(0x42, "job-originating-user-name", b"ada"),
            value(
                0x42,
                "com.apple.print.JobInfo.PMApplicationName",
                b"Preview",
            ),
            value(0x23, "job-state", &9i32.to_be_bytes()),
            number("time-at-creation", 1_700_000_000),
            value(0x13, "time-at-processing", b""),
            number("time-at-completed", 1_700_000_009),
            value(0x30, "job-password", b"letmein"),
            value(0x44, "job-printer-state-reasons", b"none"),
            value(0x44, "", b"toner-low"),
            value(0x22, "PreserveJob", &[1]),
            value(0x33, "page-ranges", &[0, 0, 0, 1, 0, 0, 0, 3]),
            value(0x32, "printer-resolution", &[0, 0, 2, 88, 0, 0, 2, 88, 3]),
            value(0x34, "media-col", b""),
            value(0x4a, "", b"media-size"),
            value(0x34, "", b""),
            value(0x4a, "", b"x-dimension"),
            value(0x21, "", &21_000i32.to_be_bytes()),
            value(0x37, "", b""),
            value(0x4a, "", b"media-type"),
            value(0x44, "", b"stationery"),
            value(0x37, "", b""),
            number("copies", 2),
            vec![0x03],
        ]
        .concat()
    }

    #[test]
    fn a_job_s_file_gives_who_printed_what_and_when() {
        let made = made();
        let cut = made[..made.len() - 20].to_vec();
        let entries = PrintJobs
            .parse(&[
                SourceFile::from_bytes("/var/spool/cups/c00012", made),
                SourceFile::from_bytes("/var/spool/cups/c00013", cut),
                SourceFile::from_bytes("/var/spool/cups/c00014", Vec::new()),
            ])
            .unwrap();
        crate::assert_declared_fields("print_jobs", JOB_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let job = &entries[0];
        assert_eq!(
            (&job["job_id"], &job["name"], &job["username"]),
            (
                &json!(12),
                &json!("Quarterly r\u{e9}sum\u{e9}"),
                &json!("ada")
            )
        );
        assert_eq!(
            (&job["application"], &job["printer"], &job["state"]),
            (&json!("Preview"), &json!("Office"), &json!("completed"))
        );
        assert_eq!(
            (&job["created"], &job["started"], &job["completed"]),
            (
                &json!(1_700_000_000_000_i64),
                &Value::Null,
                &json!(1_700_000_009_000_i64)
            )
        );
        assert_eq!(job["copies"], json!(2));
        assert_eq!(
            job["options"],
            json!({
                "job-password": WITHHELD,
                "job-printer-state-reasons": ["none", "toner-low"],
                "PreserveJob": true,
                "page-ranges": [1, 3],
                "printer-resolution": "600x600dpi",
                "media-col": {"media-size": {"x-dimension": 21000}, "media-type": "stationery"},
            })
        );
        assert!(!job.to_string().contains("letmein"));
        assert!(entries[1]["error"].is_string());
    }

    #[test]
    fn the_service_s_list_gives_each_job() {
        let list = "# Job cache file\nNextJobId 14\n<Job 12>\nState 9\nCreated 1700000000\nCompleted 1700000009\nPriority 50\nUsername ada\nName Plan for May\nDestination Office\nDestType 0\nKOctets 120\nNumFiles 1\nFile 1 application/pdf 0\n</Job>\n<Job 13>\nState 4\n</Job>\n";
        let entries = PrintJobs
            .parse(&[SourceFile::from_bytes(
                "/var/spool/cups/cache/job.cache",
                list.as_bytes().to_vec(),
            )])
            .unwrap();
        crate::assert_declared_fields("print_jobs", JOB_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            (
                &entries[0]["job_id"],
                &entries[0]["name"],
                &entries[0]["document_format"]
            ),
            (
                &json!(12),
                &json!("Plan for May"),
                &json!("application/pdf")
            )
        );
        assert_eq!(entries[0]["completed"], json!(1_700_000_009_000_i64));
        assert_eq!(entries[1]["state"], json!("held"));
    }

    #[test]
    fn printers_and_classes_are_entries_without_passwords() {
        let printers = "# Printer configuration file\nNextPrinterId 3\n<DefaultPrinter Office>\nUUID urn:uuid:0000-11\nInfo Office Laser\nLocation Second floor\nMakeModel Example 100\nDeviceURI smb://ada:letmein@192.0.2.7/laser\nState Idle\nStateTime 1700000000\nAccepting Yes\nShared No\nOption sides two-sided\nOption media a4\n</Printer>\n<Printer Spare>\nDeviceURI usb://Example/200\n</Printer>\n";
        let classes = "<Class All>\nPrinter Office\nPrinter Spare\n</Class>\n";
        let entries = Printers
            .parse(&[
                SourceFile::from_bytes("/etc/cups/printers.conf", printers.as_bytes().to_vec()),
                SourceFile::from_bytes("/etc/cups/classes.conf", classes.as_bytes().to_vec()),
            ])
            .unwrap();
        crate::assert_declared_fields("printers", PRINTER_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let office = &entries[0];
        assert_eq!(
            (&office["name"], &office["default"], &office["shared"]),
            (&json!("Office"), &json!(true), &json!(false))
        );
        assert_eq!(
            office["device_uri"],
            json!("smb://ada:(withheld)@192.0.2.7/laser")
        );
        assert_eq!(
            office["options"],
            json!({"Option": ["sides two-sided", "media a4"]})
        );
        assert!(!json!(entries).to_string().contains("letmein"));
        assert_eq!(entries[1]["default"], json!(false));
        assert_eq!(
            (&entries[2]["record_type"], &entries[2]["members"]),
            (&json!("class"), &json!(["Office", "Spare"]))
        );
    }

    /// Reads the job files `FS_PRINT_JOBS` names (separated by `:`) and
    /// prints what they give.
    #[test]
    #[ignore]
    fn real() {
        let Ok(paths) = std::env::var("FS_PRINT_JOBS") else {
            return;
        };
        let sources: Vec<SourceFile> = paths
            .split(':')
            .map(|path| SourceFile::from_bytes(path, std::fs::read(path).unwrap()))
            .collect();
        for entry in PrintJobs.parse(&sources).unwrap() {
            println!("{}", serde_json::to_string_pretty(&entry).unwrap());
        }
    }
}
