//! What was printed on Windows, and the printers it knows.
//!
//! `printers`: the SOFTWARE hive has a key for each printer under
//! `Microsoft\Windows NT\CurrentVersion\Print\Printers` (the SYSTEM
//! hive's `Control\Print\Printers` is a link to it; older Windows kept
//! them there, and they are read there too, in each control set). Each
//! port a printer sends to over the network has a key of its own in the
//! SYSTEM hive, under `Control\Print\Monitors\Standard TCP/IP
//! Port\Ports`, with the address. A printer the machine
//! was lent by a Remote Desktop client is named `... (redirected N)`: it
//! is one of the client machine's own printers, and its name says so.
//!   source, hive_state
//!   control_set, current
//!                       for a printer read from the SYSTEM hive
//!   record_type         `printer`
//!   name, uuid          the printer's name; its queue's identifier
//!   info, location      its description and place, as typed
//!   make_model          the driver
//!   port, port_address  the port it prints to; for a network port, the
//!                       address and port number
//!   shared, share_name  whether it is offered to other machines, and as
//!                       what
//!   state               `paused` or `not paused`
//!   attributes          what the printer is set to be, by name
//!   redirected          true for a printer lent by a Remote Desktop client
//!   creator_sid         the account that added it
//!   config_time         when its key was last written
//!   options             every other value of its key, by name
//!   key_path
//!
//! `print_jobs`: a job waiting to print, or kept after printing where
//! the printer is set to, has two files in the spool folder: a shadow
//! file (`.SHD`) that says what the job is, and the spool file (`.SPL`)
//! with what is to be printed. Only the shadow file is read here; the
//! spool file is a person's document and is not taken. A job that has
//! printed and is not kept leaves neither.
//!
//! A shadow file from Windows 2000 on starts with `0x5123` and the size of
//! its header; the header gives offsets to the job's texts, written in
//! UTF-16 further on, and the time it was sent, in UTC.
//!   source
//!   record_type         `job_file`
//!   job_id, name        the job's number, and what it was called (as a
//!                       rule the document's name)
//!   username, user_sid  who printed it
//!   user_host           the machine it was sent from
//!   printer, driver, print_processor, document_format
//!   copies, pages       as asked for, and as counted
//!   spool_size          the size of the spool file, in bytes
//!   created             when the job was sent, UTC epoch ms
//!   spool_file          where the spool file is, where the record says
//!   options             what else the record says, by name
//!   file_modified, error

use forensickle_core::Platform;
use serde_json::{json, Map, Value};

use crate::amcache::{hive_state, load_hives};
use crate::hive::{self, Hive};
use crate::network_config::{control_sets, under};
use crate::run_keys::{HiveKind, Place};
use crate::services::{current_control_set, Values};
use crate::{ParseError, Parser, SourceFile};

pub struct WindowsPrinters;
pub struct WindowsPrintJobs;

const PRINTER_FIELDS: &[&str] = &[
    "source",
    "hive_state",
    "control_set",
    "current",
    "record_type",
    "name",
    "uuid",
    "info",
    "location",
    "make_model",
    "port",
    "port_address",
    "shared",
    "share_name",
    "state",
    "attributes",
    "redirected",
    "creator_sid",
    "config_time",
    "options",
    "key_path",
];

const JOB_FIELDS: &[&str] = &[
    "source",
    "record_type",
    "job_id",
    "name",
    "username",
    "user_sid",
    "user_host",
    "printer",
    "driver",
    "print_processor",
    "document_format",
    "copies",
    "pages",
    "spool_size",
    "created",
    "spool_file",
    "options",
    "file_modified",
    "error",
];

/// What a printer's `Attributes` say (`PRINTER_ATTRIBUTE_*`).
const ATTRIBUTES: &[(u64, &str)] = &[
    (0x1, "queued"),
    (0x2, "direct"),
    (0x4, "default"),
    (0x8, "shared"),
    (0x10, "network"),
    (0x20, "hidden"),
    (0x40, "local"),
    (0x80, "enable_devq"),
    (0x100, "keep_printed_jobs"),
    (0x200, "do_complete_first"),
    (0x400, "work_offline"),
    (0x800, "enable_bidi"),
    (0x1000, "raw_only"),
    (0x2000, "published"),
    (0x4000, "fax"),
    (0x8000, "terminal_server"),
    (0x2_0000, "pushed_user"),
    (0x4_0000, "pushed_machine"),
    (0x8_0000, "machine"),
    (0x10_0000, "friendly_name"),
    (0x20_0000, "terminal_server_generic_driver"),
];

/// Values a printer's key holds that have columns of their own, or that
/// are not settings (the queue's security, the default page settings).
const TAKEN: &[&str] = &[
    "name",
    "queueinstanceid",
    "description",
    "location",
    "printer driver",
    "port",
    "share name",
    "status",
    "attributes",
    "redirected",
    "creatorsid",
    "security",
    "default devmode",
];

/// Where each network port sends, by the port's name.
fn ports(set: &hive::Key<'_>) -> Result<Map<String, Value>, hive::HiveError> {
    let mut out = Map::new();
    let Some(ports) = under(set, r"Control\Print\Monitors\Standard TCP/IP Port\Ports")? else {
        return Ok(out);
    };
    for port in ports.subkeys()? {
        let (values, _) = Values::of(&port, false)?;
        let host = values
            .text("HostName")
            .filter(|h| !h.is_empty())
            .or_else(|| values.text("IPAddress").filter(|h| !h.is_empty()));
        if let Some(host) = host {
            let address = match values.number("PortNumber") {
                Some(number) => format!("{host}:{number}"),
                None => host,
            };
            out.insert(port.name().to_ascii_lowercase(), json!(address));
        }
    }
    Ok(out)
}

/// Where Windows keeps its printers: the SOFTWARE hive, of which
/// `Control\Print\Printers` in the SYSTEM hive is only a link. Older
/// Windows kept them in the SYSTEM hive itself, under each control set.
const SOFTWARE_PRINTERS: &str = r"Microsoft\Windows NT\CurrentVersion\Print\Printers";
const SYSTEM_PRINTERS: &str = r"Control\Print\Printers";

fn printer_entry(
    printer: &hive::Key<'_>,
    key_path: String,
    addresses: &Map<String, Value>,
) -> Result<Map<String, Value>, hive::HiveError> {
    let (values, names) = Values::of(printer, false)?;
    let key_name = printer.name();
    let attributes = values.number("Attributes");
    let port = values.text("Port");
    let redirected = values.number("Redirected").is_some_and(|r| r != 0)
        || attributes.is_some_and(|a| a & 0x8000 != 0)
        || key_name.contains("(redirected ");
    let mut options = Map::new();
    for name in &names {
        if TAKEN.contains(&name.to_ascii_lowercase().as_str()) {
            continue;
        }
        if let Some(value) = values.get(name) {
            let shown = match value.number() {
                Some(n) if value.kind == 4 || value.kind == 11 => json!(n),
                _ => json!(values.list(name).or_else(|| value.string())),
            };
            options.insert(name.clone(), shown);
        }
    }
    options.insert("status".into(), json!(values.number("Status")));
    let entry = json!({
        "record_type": "printer",
        "name": values.text("Name").unwrap_or_else(|| key_name.clone()),
        "uuid": values.text("QueueInstanceId"),
        "info": values.text("Description").filter(|t| !t.is_empty()),
        "location": values.text("Location").filter(|t| !t.is_empty()),
        "make_model": values.text("Printer Driver"),
        "port_address": port.as_ref().and_then(|p| addresses.get(&p.to_ascii_lowercase())),
        "port": port,
        "shared": attributes.map(|a| a & 0x8 != 0),
        "share_name": values.text("Share Name").filter(|t| !t.is_empty()),
        "state": values.number("Status").map(|s| if s & 0x1 != 0 { "paused" } else { "not paused" }),
        "attributes": attributes.map(|a| ATTRIBUTES
            .iter()
            .filter(|(bit, _)| a & bit != 0)
            .map(|(_, name)| *name)
            .collect::<Vec<_>>()),
        "redirected": redirected,
        "creator_sid": values
            .get("CreatorSid")
            .and_then(|v| crate::srum::sid(&v.data)),
        "config_time": printer.last_write(),
        "options": options,
        "key_path": key_path,
    });
    let Value::Object(entry) = entry else {
        unreachable!("built as an object")
    };
    Ok(entry)
}

fn printers(sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
    let hives = load_hives(sources)?;
    let kind = |source: &SourceFile| Place::of(&source.original_path, None).kind;
    let malformed = |source: &SourceFile, e: hive::HiveError| {
        ParseError::Malformed(format!("{}: {e}", source.original_path))
    };
    let blank = |source: &SourceFile, hive: &Hive| -> Map<String, Value> {
        let mut entry: Map<String, Value> = PRINTER_FIELDS
            .iter()
            .map(|f| (f.to_string(), Value::Null))
            .collect();
        entry.insert("source".into(), json!(source.original_path));
        entry.insert("hive_state".into(), json!(hive_state(hive)));
        entry
    };
    // The ports' addresses, from the control set in use.
    let mut addresses = Map::new();
    let mut out = Vec::new();
    for (source, hive) in hives.iter().filter(|(s, _)| kind(s) == HiveKind::System) {
        let current = current_control_set(hive);
        for (number, set) in control_sets(hive).map_err(|e| malformed(source, e))? {
            if current.is_none_or(|c| c == number) {
                addresses.extend(ports(&set).map_err(|e| malformed(source, e))?);
            }
            let Some(printers) = under(&set, SYSTEM_PRINTERS).map_err(|e| malformed(source, e))?
            else {
                continue;
            };
            for printer in printers.subkeys().map_err(|e| malformed(source, e))? {
                let path = format!(r"{}\{SYSTEM_PRINTERS}\{}", set.name(), printer.name());
                let mut entry = blank(source, hive);
                entry.extend(
                    printer_entry(&printer, path, &Map::new()).map_err(|e| malformed(source, e))?,
                );
                entry.insert("control_set".into(), json!(number));
                entry.insert("current".into(), json!(current == Some(number)));
                out.push(entry);
            }
        }
    }
    for (source, hive) in hives.iter().filter(|(s, _)| kind(s) == HiveKind::Software) {
        let Some(printers) = hive
            .open(SOFTWARE_PRINTERS)
            .map_err(|e| malformed(source, e))?
        else {
            continue;
        };
        for printer in printers.subkeys().map_err(|e| malformed(source, e))? {
            let path = format!(r"{SOFTWARE_PRINTERS}\{}", printer.name());
            let mut entry = blank(source, hive);
            entry.extend(
                printer_entry(&printer, path, &addresses).map_err(|e| malformed(source, e))?,
            );
            out.push(entry);
        }
    }
    // A printer read from the SYSTEM hive before the ports were all known.
    for entry in &mut out {
        if entry["port_address"].is_null() {
            if let Some(Value::String(port)) = entry.get("port") {
                if let Some(address) = addresses.get(&port.to_ascii_lowercase()) {
                    let address = address.clone();
                    entry.insert("port_address".into(), address);
                }
            }
        }
    }
    Ok(out.into_iter().map(Value::Object).collect())
}

impl Parser for WindowsPrinters {
    fn artifact_id(&self) -> &'static str {
        "printers"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        PRINTER_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        printers(sources)
    }
}

// ------------------------------------------------------------ shadow files

const SIGNATURE: u32 = 0x5123;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// The text the header points at, UTF-16 to its nought; none for an
/// offset of nought or past the file.
fn text_at(bytes: &[u8], offset: u64) -> Option<String> {
    let start = usize::try_from(offset).ok().filter(|&o| o > 0)?;
    let rest = bytes.get(start..)?;
    let units: Vec<u16> = rest
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// A `SYSTEMTIME` (UTC) as epoch ms.
fn system_time(bytes: &[u8], at: usize) -> Option<i64> {
    let part = |n: usize| u16_at(bytes, at + n * 2);
    let (year, month, day) = (part(0)?, part(1)?, part(3)?);
    if year == 0 {
        return None;
    }
    let (hour, minute, second, ms) = (part(4)?, part(5)?, part(6)?, part(7)?);
    crate::ai_tools::written_time(&format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z"
    ))
}

/// A job's shadow file, laid out as a 64-bit spooler writes it: after the
/// signature and the header's size, the status, the job's number and its
/// priority; then offsets of eight bytes to its texts, the time it was
/// sent, the spool file's size and pages, the security descriptor, and
/// offsets to the machine it came from, the user's SID and the spool file.
fn shadow(bytes: &[u8], entry: &mut Map<String, Value>) -> Result<(), String> {
    if u32_at(bytes, 0) != Some(SIGNATURE) {
        return Err(
            "not a shadow file of Windows 2000 or later: it does not begin with 0x5123".into(),
        );
    }
    let header = u32_at(bytes, 4).unwrap_or(0) as usize;
    if header < 0xe0 || bytes.len() < header {
        return Err(format!(
            "a shadow file whose header ({header} bytes) is not the 64-bit spooler's"
        ));
    }
    let offset = |at: usize| u64_at(bytes, at).unwrap_or(0);
    let text = |at: usize| text_at(bytes, offset(at)).filter(|t| !t.is_empty());
    entry.insert("job_id".into(), json!(u32_at(bytes, 0x0c)));
    entry.insert("name".into(), json!(text(0x28)));
    entry.insert("username".into(), json!(text(0x20)));
    entry.insert("printer".into(), json!(text(0x38)));
    entry.insert("driver".into(), json!(text(0x40)));
    entry.insert("print_processor".into(), json!(text(0x50)));
    entry.insert("document_format".into(), json!(text(0x58)));
    entry.insert("created".into(), json!(system_time(bytes, 0x68)));
    entry.insert("spool_size".into(), json!(u32_at(bytes, 0x80)));
    entry.insert("pages".into(), json!(u32_at(bytes, 0x84)));
    entry.insert("user_host".into(), json!(text(0xa8)));
    entry.insert("user_sid".into(), json!(text(0xb8)));
    entry.insert("spool_file".into(), json!(text(0xc0)));
    let mut options = Map::new();
    options.insert("status".into(), json!(u16_at(bytes, 0x08)));
    options.insert("priority".into(), json!(u32_at(bytes, 0x10)));
    options.insert("notify_name".into(), json!(text(0x18)));
    options.insert("output_file".into(), json!(text(0x30)));
    options.insert("parameters".into(), json!(text(0x60)));
    // The page settings the job was sent with (a DEVMODE): copies, and
    // the paper's name.
    let devmode = usize::try_from(offset(0x48)).ok().filter(|&o| o >= header);
    if let Some(at) = devmode {
        entry.insert("copies".into(), json!(u16_at(bytes, at + 64 + 22)));
        options.insert("form".into(), json!(text_at(bytes, (at + 102) as u64)));
    }
    entry.insert("options".into(), Value::Object(options));
    Ok(())
}

impl Parser for WindowsPrintJobs {
    fn artifact_id(&self) -> &'static str {
        "print_jobs"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        JOB_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            if !source.original_path.to_ascii_lowercase().ends_with(".shd") {
                continue;
            }
            let mut entry: Map<String, Value> = JOB_FIELDS
                .iter()
                .map(|f| (f.to_string(), Value::Null))
                .collect();
            entry.insert("source".into(), json!(source.original_path));
            entry.insert("record_type".into(), json!("job_file"));
            entry.insert("file_modified".into(), json!(source.modified));
            let read = crate::lnk::bytes_of(source)
                .map_err(|e| e.to_string())
                .and_then(|bytes| shadow(&bytes, &mut entry));
            if let Err(why) = read {
                entry.insert("error".into(), json!(why));
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::build::{Builder, Data};

    const T: u64 = 133_537_248_000_000_000;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn software() -> Vec<u8> {
        let mut b = Builder::new();
        let creator = vec![
            1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xe9, 3, 0, 0,
        ];
        let office = [
            b.value("Name", Data::Text("Office Printer")),
            b.value("Share Name", Data::Text("Office")),
            b.value("Port", Data::Text("IP_192.0.2.50")),
            b.value("Printer Driver", Data::Text("Generic / Text Only")),
            b.value("Location", Data::Text("Room 2")),
            b.value("Description", Data::Text("made-up printer")),
            b.value("Attributes", Data::Dword(0x8)),
            b.value("Status", Data::Dword(0x81)),
            b.value("Print Processor", Data::Text("winprint")),
            b.value("Datatype", Data::Text("RAW")),
            b.value("CreatorSid", Data::Raw(3, creator)),
            b.value("Security", Data::Raw(3, vec![1, 0, 4, 0x80])),
        ];
        let office = b.key("Office Printer", T, &office, &[]);
        let lent = [
            b.value("Name", Data::Text("Example Laser (redirected 2)")),
            b.value("Port", Data::Text("TS001")),
            b.value("Attributes", Data::Dword(0x8240)),
        ];
        let lent = b.key("Example Laser (redirected 2)", T, &lent, &[]);
        let printers = b.key("Printers", T, &[], &[office, lent]);
        let print = b.key("Print", T, &[], &[printers]);
        let version = b.key("CurrentVersion", T, &[], &[print]);
        let nt = b.key("Windows NT", T, &[], &[version]);
        let microsoft = b.key("Microsoft", T, &[], &[nt]);
        let root = b.key("ROOT", T, &[], &[microsoft]);
        b.finish(root, 1, 1)
    }

    /// The ports, and a printer where older Windows kept them.
    fn system() -> Vec<u8> {
        let mut b = Builder::new();
        let old = [
            b.value("Name", Data::Text("Old Printer")),
            b.value("Port", Data::Text("IP_192.0.2.50")),
        ];
        let old = b.key("Old Printer", T, &old, &[]);
        let printers = b.key("Printers", T, &[], &[old]);
        let port_values = [
            b.value("HostName", Data::Text("192.0.2.50")),
            b.value("PortNumber", Data::Dword(9100)),
        ];
        let port = b.key("IP_192.0.2.50", T, &port_values, &[]);
        let ports = b.key("Ports", T, &[], &[port]);
        let tcp = b.key("Standard TCP/IP Port", T, &[], &[ports]);
        let monitors = b.key("Monitors", T, &[], &[tcp]);
        let print = b.key("Print", T, &[], &[printers, monitors]);
        let control = b.key("Control", T, &[], &[print]);
        let set = b.key("ControlSet001", T, &[], &[control]);
        let current = b.value("Current", Data::Dword(1));
        let select = b.key("Select", T, &[current], &[]);
        let root = b.key("ROOT", T, &[], &[set, select]);
        b.finish(root, 1, 1)
    }

    #[test]
    fn each_printer_with_its_port_and_who_added_it() {
        let sources = [
            SourceFile::from_bytes(r"C:\Windows\System32\config\SOFTWARE", software()),
            SourceFile::from_bytes(r"C:\Windows\System32\config\SYSTEM", system()),
        ];
        let entries = WindowsPrinters.parse(&sources).unwrap();
        crate::assert_declared_fields("printers", PRINTER_FIELDS, &entries);
        assert_eq!(entries.len(), 3);
        let old = &entries[0];
        assert_eq!(old["name"], "Old Printer");
        assert_eq!(old["control_set"], 1);
        assert_eq!(old["current"], true);
        assert_eq!(old["port_address"], "192.0.2.50:9100");
        let office = &entries[1];
        assert_eq!(office["source"], r"C:\Windows\System32\config\SOFTWARE");
        assert_eq!(office["control_set"], Value::Null);
        assert_eq!(office["name"], "Office Printer");
        assert_eq!(office["port_address"], "192.0.2.50:9100");
        assert_eq!(office["shared"], true);
        assert_eq!(office["share_name"], "Office");
        assert_eq!(office["state"], "paused");
        assert_eq!(office["attributes"], json!(["shared"]));
        assert_eq!(office["creator_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(office["redirected"], false);
        assert_eq!(office["options"]["Print Processor"], "winprint");
        assert_eq!(office["options"]["status"], 0x81);
        assert!(office["options"].get("Security").is_none());
        let lent = &entries[2];
        assert_eq!(lent["redirected"], true);
        assert_eq!(lent["port_address"], Value::Null);
        assert_eq!(
            lent["attributes"],
            json!(["local", "do_complete_first", "terminal_server"])
        );
    }

    /// A shadow file as a 64-bit spooler writes one.
    fn shd() -> Vec<u8> {
        let mut b = vec![0u8; 0x630];
        b[0..4].copy_from_slice(&SIGNATURE.to_le_bytes());
        b[4..8].copy_from_slice(&0xe0u32.to_le_bytes());
        b[0x0c..0x10].copy_from_slice(&5u32.to_le_bytes());
        b[0x10..0x14].copy_from_slice(&1u32.to_le_bytes());
        // The page settings: the printer's name, then copies and form.
        b[0x48..0x50].copy_from_slice(&0xe0u64.to_le_bytes());
        b[0xe0 + 64 + 22] = 2;
        let form = wide("Letter");
        b[0xe0 + 102..0xe0 + 102 + form.len()].copy_from_slice(&form);
        // Sent 2026-12-28 14:54:20.804 UTC.
        for (n, part) in [2026u16, 12, 1, 28, 14, 54, 20, 804].iter().enumerate() {
            b[0x68 + n * 2..0x6a + n * 2].copy_from_slice(&part.to_le_bytes());
        }
        b[0x80..0x84].copy_from_slice(&2096u32.to_le_bytes());
        b[0x84..0x88].copy_from_slice(&1u32.to_le_bytes());
        let put = |at: usize, text: &str, b: &mut Vec<u8>| {
            let offset = b.len() as u64;
            b[at..at + 8].copy_from_slice(&offset.to_le_bytes());
            b.extend(wide(text));
        };
        put(0x18, "ada", &mut b);
        put(0x20, "ada", &mut b);
        put(0x28, "quarterly-figures.txt", &mut b);
        put(0x38, "Office Printer", &mut b);
        put(0x40, "Generic / Text Only", &mut b);
        put(0x50, "winprint", &mut b);
        put(0x58, "NT EMF 1.008", &mut b);
        put(0xa8, r"\\LAB-PC", &mut b);
        put(0xb8, "S-1-5-21-1-2-3-1001", &mut b);
        put(
            0xc0,
            r"C:\WINDOWS\system32\spool\PRINTERS\FP00001.SPL",
            &mut b,
        );
        b
    }

    #[test]
    fn a_shadow_file_says_who_printed_what_where_and_when() {
        let sources = [
            SourceFile::from_bytes(r"C:\Windows\System32\spool\PRINTERS\FP00001.SHD", shd()),
            SourceFile::from_bytes(
                r"C:\Windows\System32\spool\PRINTERS\FP00001.SPL",
                vec![1, 2],
            ),
            SourceFile::from_bytes(r"C:\Windows\System32\spool\PRINTERS\00009.SHD", vec![0; 8]),
        ];
        let entries = WindowsPrintJobs.parse(&sources).unwrap();
        crate::assert_declared_fields("print_jobs", JOB_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let job = &entries[0];
        assert_eq!(job["job_id"], 5);
        assert_eq!(job["name"], "quarterly-figures.txt");
        assert_eq!(job["username"], "ada");
        assert_eq!(job["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(job["user_host"], r"\\LAB-PC");
        assert_eq!(job["printer"], "Office Printer");
        assert_eq!(job["document_format"], "NT EMF 1.008");
        assert_eq!(job["copies"], 2);
        assert_eq!(job["pages"], 1);
        assert_eq!(job["spool_size"], 2096);
        assert_eq!(job["created"], 1_798_469_660_804i64);
        assert_eq!(job["options"]["form"], "Letter");
        assert_eq!(job["options"]["output_file"], Value::Null);
        assert!(job["error"].is_null());
        assert!(entries[1]["error"].as_str().unwrap().contains("0x5123"));
    }
}

