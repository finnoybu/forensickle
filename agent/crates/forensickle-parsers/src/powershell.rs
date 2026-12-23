//! PowerShell beside its command history (`psreadline`): the scripts it
//! runs each time it starts, and what it remembers of the modules it has
//! seen.
//!
//! # `powershell_profiles`
//!
//! A profile is a script PowerShell runs every time it starts, before
//! anything is typed. There is one for all users and one for each user,
//! each either for every host or for one host (the console, the ISE,
//! VS Code's terminal), in the folders Windows PowerShell and PowerShell 7
//! each look in. Nothing is needed to write one's own, so it is a known
//! place to put something that should run again.
//!
//! One entry for each profile found. Entry fields:
//!   path, name, username, user_sid, file_created, file_modified,
//!   file_accessed, file_changed, file_size
//!                       the file. `username` is empty for a profile all
//!                       users share
//!   scope               `all_users` (in PowerShell's own folder) or `user`
//!   edition             `windows_powershell` or `powershell` (6 and later)
//!   wow64               true for the 32-bit Windows PowerShell's folder
//!   host                `all` for `profile.ps1`; for `<id>_profile.ps1`
//!                       `console`, `ise`, `vscode` or `other`; empty for
//!                       a file PowerShell does not run by its name
//!   host_id             the `<id>` of `<id>_profile.ps1`, as named
//!   sha256, lines       the file's SHA-256 and how many lines it has
//!   error               why the file could not be read
//!
//! # `powershell_module_cache`
//!
//! PowerShell keeps a cache of the modules it has looked into and the
//! commands each makes available, so that a command can be found without
//! loading every module again. A module stays in it after it is removed
//! from the disk until PowerShell next tidies the cache, so it can name a
//! module, and the commands it gave, that is no longer there.
//!
//! The cache is `PSMODULECACHE` and a version byte (1), then a count of
//! modules, each with its file's modified time (in .NET ticks, as the
//! machine's clock showed it), its path, the commands it exports with
//! their kinds, and the .NET types it defines. Numbers are little-endian;
//! texts are a 32-bit length and that many bytes of UTF-8.
//!
//! One entry for each module. Entry fields:
//!   source, username, user_sid
//!                       the cache file and whose it is
//!   edition             `windows_powershell` or `powershell` (6 and later)
//!   module_path, module_name
//!                       the module's file, and its name without the
//!                       folder or the extension
//!   time_local          the module file's modified time when it was
//!                       looked into, as the machine's clock showed it,
//!                       with no time zone
//!   command_count, commands
//!                       the commands, each as `Name (Kind)`, the kind
//!                       being Alias, Function, Filter, Cmdlet,
//!                       ExternalScript, Application, Script, Workflow
//!                       or Configuration, joined by `|` when it is more
//!                       than one
//!   types_analysed      false when PowerShell had not looked for types
//!   type_count, types   the .NET types the module defines
//!   error               why the rest of the cache could not be read: what
//!                       was read before is given, and this entry says
//!                       where reading stopped

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::lnk::{self, FILE_FIELDS};
use crate::psreadline::username_from_path;
use crate::{ParseError, Parser, SourceFile};

pub struct PowerShellProfiles;
pub struct PowerShellModuleCache;

const PROFILE_FIELDS: [&str; 17] = [
    FILE_FIELDS[0],
    FILE_FIELDS[1],
    FILE_FIELDS[2],
    FILE_FIELDS[3],
    FILE_FIELDS[4],
    FILE_FIELDS[5],
    FILE_FIELDS[6],
    FILE_FIELDS[7],
    FILE_FIELDS[8],
    "scope",
    "edition",
    "wow64",
    "host",
    "host_id",
    "sha256",
    "lines",
    "error",
];

const CACHE_FIELDS: [&str; 14] = [
    "source",
    "username",
    "user_sid",
    "edition",
    "module_path",
    "module_name",
    "time_local",
    "command_count",
    "commands",
    "types_analysed",
    "type_count",
    "types",
    "error",
    "offset",
];

/// The edition a path belongs to: Windows PowerShell keeps its files under
/// a `WindowsPowerShell` folder or `Microsoft\Windows\PowerShell`.
fn edition_of(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    if lower.contains("\\windowspowershell\\")
        || lower.contains("\\microsoft\\windows\\powershell\\")
    {
        "windows_powershell"
    } else {
        "powershell"
    }
}

/// What a profile's file name says of the hosts it is for, and the host's
/// own name for itself.
fn host_of(name: &str) -> (Option<&'static str>, Option<&str>) {
    let lower = name.to_ascii_lowercase();
    if lower == "profile.ps1" {
        return (Some("all"), None);
    }
    let Some(id) = lower
        .strip_suffix("_profile.ps1")
        .filter(|id| !id.is_empty())
        .map(|id| &name[..id.len()])
    else {
        return (None, None);
    };
    let host = match id.to_ascii_lowercase().as_str() {
        "microsoft.powershell" => "console",
        "microsoft.powershellise" => "ise",
        "microsoft.vscode" => "vscode",
        _ => "other",
    };
    (Some(host), Some(id))
}

/// True for a profile in PowerShell's own folder, which every user's
/// PowerShell runs: `...\WindowsPowerShell\v1.0` under the system folder,
/// or a version's folder under `Program Files\PowerShell`.
fn for_all_users(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    let folder = lower.rsplit_once('\\').map_or("", |(folder, _)| folder);
    folder.ends_with("\\windowspowershell\\v1.0")
        || folder.rsplit_once('\\').is_some_and(|(parent, _)| {
            parent.ends_with("\\program files\\powershell")
                || parent.ends_with("\\program files (x86)\\powershell")
        })
}

impl Parser for PowerShellProfiles {
    fn artifact_id(&self) -> &'static str {
        "powershell_profiles"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &PROFILE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let mut entry = lnk::file_fields(source);
            for field in &PROFILE_FIELDS[FILE_FIELDS.len()..] {
                entry.insert(field.to_string(), Value::Null);
            }
            let path = source.original_path.as_str();
            let all = for_all_users(path);
            if all {
                // A profile in PowerShell's own folder is no one user's,
                // whatever the folder it is in is called.
                entry.insert("username".into(), Value::Null);
                entry.insert("user_sid".into(), Value::Null);
            }
            entry.insert(
                "scope".into(),
                json!(if all { "all_users" } else { "user" }),
            );
            entry.insert("edition".into(), json!(edition_of(path)));
            entry.insert(
                "wow64".into(),
                json!(path.to_ascii_lowercase().contains("\\syswow64\\")),
            );
            let name = entry["name"].as_str().unwrap_or_default().to_string();
            let (host, id) = host_of(&name);
            entry.insert("host".into(), json!(host));
            entry.insert("host_id".into(), json!(id));
            match lnk::bytes_of(source) {
                Ok(bytes) => {
                    let digest: String = Sha256::digest(&bytes)
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    entry.insert("sha256".into(), json!(digest));
                    entry.insert(
                        "lines".into(),
                        json!(crate::wer::text_of(&bytes).lines().count()),
                    );
                }
                Err(error) => {
                    entry.insert("error".into(), json!(error.to_string()));
                }
            }
            entries.push(Value::Object(entry));
        }
        Ok(entries)
    }
}

/// The most PowerShell itself reads: a text of more than 10 KB, or more
/// than 20,480 modules, commands or types, is a damaged cache.
const MAX_TEXT: usize = 10 * 1024;
const MAX_COUNT: usize = 20 * 1024;

/// The kinds of command (`CommandTypes`), by their bit.
const KINDS: [(i32, &str); 9] = [
    (1, "Alias"),
    (2, "Function"),
    (4, "Filter"),
    (8, "Cmdlet"),
    (16, "ExternalScript"),
    (32, "Application"),
    (64, "Script"),
    (128, "Workflow"),
    (256, "Configuration"),
];

fn kind_of(value: i32) -> String {
    let named: Vec<&str> = KINDS
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    let known = KINDS.iter().fold(0, |all, (bit, _)| all | bit);
    if named.is_empty() || value & !known != 0 {
        format!("{value}")
    } else {
        named.join("|")
    }
}

/// Reads a cache a value at a time, saying where it stopped if it is cut
/// short or a value is not possible.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, length: usize, what: &str) -> Result<&[u8], String> {
        let end = self
            .at
            .checked_add(length)
            .filter(|&end| end <= self.data.len())
            .ok_or_else(|| format!("the cache ends in {what}"))?;
        let bytes = &self.data[self.at..end];
        self.at = end;
        Ok(bytes)
    }

    fn int(&mut self, what: &str) -> Result<i32, String> {
        let bytes = self.take(4, what)?;
        Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn long(&mut self, what: &str) -> Result<i64, String> {
        let bytes = self.take(8, what)?;
        let mut eight = [0u8; 8];
        eight.copy_from_slice(bytes);
        Ok(i64::from_le_bytes(eight))
    }

    fn count(&mut self, what: &str) -> Result<usize, String> {
        let at = self.at;
        let count = self.int(what)?;
        usize::try_from(count)
            .ok()
            .filter(|&count| count <= MAX_COUNT)
            .ok_or_else(|| format!("{what} ({count}) at offset {at} is not possible"))
    }

    fn text(&mut self, what: &str) -> Result<String, String> {
        let at = self.at;
        let length = self.int(what)?;
        let length = usize::try_from(length)
            .ok()
            .filter(|&length| length <= MAX_TEXT)
            .ok_or_else(|| {
                format!("the length of {what} ({length}) at offset {at} is not possible")
            })?;
        let bytes = self.take(length, what)?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// .NET ticks (100 ns from 0001-01-01), as the clock showed them, written
/// as `YYYY-MM-DD HH:MM:SS.fffffff`.
fn ticks_text(ticks: i64) -> Option<String> {
    const TICKS_PER_SECOND: i64 = 10_000_000;
    // From 0001-01-01 to 1970-01-01.
    const UNIX_START: i64 = 621_355_968_000_000_000;
    // The largest a .NET time can be: the end of 9999.
    if !(0..=3_155_378_975_999_999_999).contains(&ticks) {
        return None;
    }
    let since = ticks - UNIX_START;
    let seconds = since.div_euclid(TICKS_PER_SECOND);
    let fraction = since.rem_euclid(TICKS_PER_SECOND);
    let days = seconds.div_euclid(86_400);
    let of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    Some(format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{fraction:07}",
        of_day / 3600,
        of_day / 60 % 60,
        of_day % 60
    ))
}

/// The year, month and day `days` after 1970-01-01, in the calendar used
/// now, carried back.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let of_era = z.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * of_year + 2) / 153;
    let day = of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn module_name(path: &str) -> &str {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    file.rsplit_once('.').map_or(file, |(stem, _)| stem)
}

/// Reads one module's record into `entry`.
fn read_module(reader: &mut Reader<'_>, entry: &mut Map<String, Value>) -> Result<(), String> {
    let ticks = reader.long("a module's time")?;
    let path = reader.text("a module's path")?;
    entry.insert("module_name".into(), json!(module_name(&path)));
    entry.insert("module_path".into(), json!(path));
    entry.insert("time_local".into(), json!(ticks_text(ticks)));
    let count = reader.count("a module's count of commands")?;
    let mut commands = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let name = reader.text("a command's name")?;
        let kind = reader.int("a command's kind")?;
        commands.push(format!("{name} ({})", kind_of(kind)));
    }
    entry.insert("command_count".into(), json!(count));
    entry.insert("commands".into(), json!(commands));
    // -1 when the module's types were not looked for.
    let at = reader.at;
    let types = reader.int("a module's count of types")?;
    if types == -1 {
        entry.insert("types_analysed".into(), json!(false));
        entry.insert("type_count".into(), json!(0));
        entry.insert("types".into(), json!(Vec::<String>::new()));
        return Ok(());
    }
    let types = usize::try_from(types)
        .ok()
        .filter(|&types| types <= MAX_COUNT)
        .ok_or_else(|| {
            format!("a module's count of types ({types}) at offset {at} is not possible")
        })?;
    let mut names = Vec::with_capacity(types.min(1024));
    for _ in 0..types {
        names.push(reader.text("a type's name")?);
        reader.int("a type's attributes")?;
    }
    entry.insert("types_analysed".into(), json!(true));
    entry.insert("type_count".into(), json!(types));
    entry.insert("types".into(), json!(names));
    Ok(())
}

impl Parser for PowerShellModuleCache {
    fn artifact_id(&self) -> &'static str {
        "powershell_module_cache"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }

    fn fields(&self) -> &'static [&'static str] {
        &CACHE_FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        let mut entries = Vec::new();
        for source in sources {
            let blank = || {
                let mut entry: Map<String, Value> = CACHE_FIELDS
                    .iter()
                    .map(|field| (field.to_string(), Value::Null))
                    .collect();
                entry.insert("source".into(), json!(source.original_path));
                entry.insert(
                    "username".into(),
                    json!(username_from_path(&source.original_path)),
                );
                entry.insert("user_sid".into(), json!(source.user_sid));
                entry.insert("edition".into(), json!(edition_of(&source.original_path)));
                entry
            };
            let failed = |reason: String, at: usize| {
                let mut entry = blank();
                entry.insert("error".into(), json!(reason));
                entry.insert("offset".into(), json!(at));
                Value::Object(entry)
            };
            let data = match lnk::bytes_of(source) {
                Ok(data) => data,
                Err(error) => {
                    entries.push(failed(error.to_string(), 0));
                    continue;
                }
            };
            if !data.starts_with(b"PSMODULECACHE") {
                entries.push(failed("not a PowerShell module cache".into(), 0));
                continue;
            }
            let mut reader = Reader {
                data: &data,
                at: 13,
            };
            let read = (|| -> Result<(), String> {
                let version = reader.take(1, "the version")?[0];
                if version != 1 {
                    return Err(format!(
                        "the cache's version ({version}) is not one that is read"
                    ));
                }
                let modules = reader.count("the count of modules")?;
                for _ in 0..modules {
                    let mut entry = blank();
                    read_module(&mut reader, &mut entry)?;
                    entries.push(Value::Object(entry));
                }
                if reader.at != data.len() {
                    return Err(format!(
                        "{} bytes follow the last module",
                        data.len() - reader.at
                    ));
                }
                Ok(())
            })();
            if let Err(reason) = read {
                entries.push(failed(reason, reader.at));
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cache as PowerShell writes one: `(time, path, commands, types)`,
    /// with `None` for types not looked for.
    #[allow(clippy::type_complexity)]
    fn cache(modules: &[(i64, &str, &[(&str, i32)], Option<&[&str]>)]) -> Vec<u8> {
        fn text(out: &mut Vec<u8>, value: &str) {
            out.extend_from_slice(&(value.len() as i32).to_le_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        let mut out = b"PSMODULECACHE\x01".to_vec();
        out.extend_from_slice(&(modules.len() as i32).to_le_bytes());
        for (ticks, path, commands, types) in modules {
            out.extend_from_slice(&ticks.to_le_bytes());
            text(&mut out, path);
            out.extend_from_slice(&(commands.len() as i32).to_le_bytes());
            for (name, kind) in *commands {
                text(&mut out, name);
                out.extend_from_slice(&kind.to_le_bytes());
            }
            match types {
                None => out.extend_from_slice(&(-1i32).to_le_bytes()),
                Some(types) => {
                    out.extend_from_slice(&(types.len() as i32).to_le_bytes());
                    for name in *types {
                        text(&mut out, name);
                        out.extend_from_slice(&1i32.to_le_bytes());
                    }
                }
            }
        }
        out
    }

    const CACHE: &str =
        r"C:\Users\ada\AppData\Local\Microsoft\Windows\PowerShell\ModuleAnalysisCache";
    /// 2024-04-01 03:22:43.5287037, as the clock showed it.
    const TICKS: i64 = 638_475_385_635_287_037;

    #[test]
    fn each_module_in_the_cache_is_an_entry_with_its_commands() {
        let bytes = cache(&[
            (
                TICKS,
                r"C:\Program Files\WindowsPowerShell\Modules\Helper\1.0\Helper.psd1",
                &[
                    ("Get-Helper", 8),
                    ("Invoke-Helper", 2),
                    ("gh", 1),
                    ("Odd-Thing", 10),
                ],
                None,
            ),
            (
                TICKS,
                r"C:\Users\ada\Documents\WindowsPowerShell\Modules\Gone\Gone.psm1",
                &[],
                Some(&["Gone.Widget"]),
            ),
        ]);
        let entries = PowerShellModuleCache
            .parse(&[SourceFile::from_bytes(CACHE, bytes)])
            .unwrap();
        crate::assert_declared_fields("powershell_module_cache", &CACHE_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let helper = &entries[0];
        assert_eq!(helper["source"], CACHE);
        assert_eq!(helper["username"], "ada");
        assert_eq!(helper["edition"], "windows_powershell");
        assert_eq!(helper["module_name"], "Helper");
        assert_eq!(helper["time_local"], "2024-04-01 03:22:43.5287037");
        assert_eq!(helper["command_count"], 4);
        assert_eq!(
            helper["commands"],
            json!([
                "Get-Helper (Cmdlet)",
                "Invoke-Helper (Function)",
                "gh (Alias)",
                "Odd-Thing (Function|Cmdlet)"
            ])
        );
        assert_eq!(helper["types_analysed"], false);
        assert_eq!(helper["error"], Value::Null);
        let gone = &entries[1];
        assert_eq!(gone["command_count"], 0);
        assert_eq!(gone["types_analysed"], true);
        assert_eq!(gone["types"], json!(["Gone.Widget"]));

        // PowerShell 7's cache is in a folder of its own.
        let seven = PowerShellModuleCache
            .parse(&[SourceFile::from_bytes(
                r"C:\Users\ada\AppData\Local\Microsoft\PowerShell\ModuleAnalysisCache",
                cache(&[]),
            )])
            .unwrap();
        assert!(seven.is_empty());
    }

    #[test]
    fn a_cache_cut_short_gives_what_was_read_and_says_where_it_stopped() {
        let whole = cache(&[
            (TICKS, r"C:\m\One.psd1", &[("Get-One", 8)], None),
            (TICKS, r"C:\m\Two.psd1", &[("Get-Two", 8)], None),
        ]);
        let cut = &whole[..whole.len() - 6];
        let entries = PowerShellModuleCache
            .parse(&[SourceFile::from_bytes(CACHE, cut.to_vec())])
            .unwrap();
        crate::assert_declared_fields("powershell_module_cache", &CACHE_FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["module_name"], "One");
        assert!(entries[1]["error"].as_str().unwrap().contains("ends in"));
        assert!(entries[1]["offset"].as_u64().unwrap() > 14);

        // Not a cache at all, another version, and a count past what
        // PowerShell reads.
        let other = PowerShellModuleCache
            .parse(&[SourceFile::from_bytes(CACHE, b"MZ\x90\x00".to_vec())])
            .unwrap();
        assert_eq!(other[0]["error"], "not a PowerShell module cache");
        let mut later = cache(&[]);
        later[13] = 2;
        let later = PowerShellModuleCache
            .parse(&[SourceFile::from_bytes(CACHE, later)])
            .unwrap();
        assert!(later[0]["error"].as_str().unwrap().contains("version (2)"));
        let mut many = cache(&[]);
        many[14..18].copy_from_slice(&1_000_000i32.to_le_bytes());
        let many = PowerShellModuleCache
            .parse(&[SourceFile::from_bytes(CACHE, many)])
            .unwrap();
        assert!(many[0]["error"].as_str().unwrap().contains("not possible"));
    }

    /// A real cache: how many modules and commands it gives, and any
    /// error. `FS_PSCACHE` is the cache file.
    #[test]
    #[ignore]
    fn real() {
        let Ok(path) = std::env::var("FS_PSCACHE") else {
            return;
        };
        let entries = PowerShellModuleCache
            .parse(&[SourceFile::new(path.clone(), &path)])
            .unwrap();
        let commands: u64 = entries
            .iter()
            .filter_map(|entry| entry["command_count"].as_u64())
            .sum();
        let errors: Vec<&Value> = entries
            .iter()
            .filter(|entry| !entry["error"].is_null())
            .collect();
        println!("{} modules, {commands} commands, errors {errors:?}", entries.len());
    }

    #[test]
    fn damage_is_an_error_and_never_a_panic() {
        let whole = cache(&[
            (
                TICKS,
                r"C:\m\One.psd1",
                &[("Get-One", 8), ("Set-One", 8)],
                Some(&["One.T"]),
            ),
            (i64::MAX, r"C:\m\Two.psd1", &[], None),
        ]);
        for end in 0..whole.len() {
            let _ = PowerShellModuleCache
                .parse(&[SourceFile::from_bytes(CACHE, whole[..end].to_vec())]);
        }
        for at in 0..whole.len() {
            for value in [0x00, 0x7F, 0x80, 0xFF] {
                let mut damaged = whole.clone();
                damaged[at] = value;
                let _ = PowerShellModuleCache.parse(&[SourceFile::from_bytes(CACHE, damaged)]);
            }
        }
        // A time past what .NET can hold is left empty, not made up.
        let entries = PowerShellModuleCache
            .parse(&[SourceFile::from_bytes(CACHE, whole)])
            .unwrap();
        assert_eq!(entries[1]["time_local"], Value::Null);
    }

    #[test]
    fn each_profile_says_whose_it_is_and_which_hosts_run_it() {
        let parse = |path: &str, text: &[u8]| {
            let entries = PowerShellProfiles
                .parse(&[SourceFile::from_bytes(path, text.to_vec())])
                .unwrap();
            crate::assert_declared_fields("powershell_profiles", &PROFILE_FIELDS, &entries);
            entries.into_iter().next().unwrap()
        };
        let all = parse(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1",
            b"Set-Alias ll Get-ChildItem\r\n",
        );
        assert_eq!(all["scope"], "all_users");
        assert_eq!(all["username"], Value::Null);
        assert_eq!(all["edition"], "windows_powershell");
        assert_eq!(all["wow64"], false);
        assert_eq!(all["host"], "all");
        assert_eq!(all["host_id"], Value::Null);
        assert_eq!(all["lines"], 1);
        assert_eq!(
            all["sha256"],
            "8b3dcabd961f1ccc902db249981cf696b3164cc0dddc3b42b989d2948ec2a7df"
        );

        let wow = parse(
            r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
            b"",
        );
        assert_eq!(wow["scope"], "all_users");
        assert_eq!(wow["wow64"], true);
        assert_eq!(wow["host"], "console");
        assert_eq!(wow["host_id"], "Microsoft.PowerShell");
        assert_eq!(wow["lines"], 0);
        assert_eq!(
            wow["sha256"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let seven = parse(
            r"C:\Program Files\PowerShell\7\Microsoft.VSCode_profile.ps1",
            b"a\nb\n",
        );
        assert_eq!(seven["scope"], "all_users");
        assert_eq!(seven["edition"], "powershell");
        assert_eq!(seven["host"], "vscode");

        let mine = parse(
            r"C:\Users\ada\OneDrive - Example\Documents\PowerShell\Microsoft.PowerShellISE_profile.ps1",
            b"x",
        );
        assert_eq!(mine["scope"], "user");
        assert_eq!(mine["username"], "ada");
        assert_eq!(mine["edition"], "powershell");
        assert_eq!(mine["host"], "ise");

        let other = parse(
            r"C:\Users\ada\Documents\WindowsPowerShell\Made.Up_profile.ps1",
            b"x",
        );
        assert_eq!(other["edition"], "windows_powershell");
        assert_eq!(other["host"], "other");
        assert_eq!(other["host_id"], "Made.Up");

        let not_run = parse(r"C:\Users\ada\Documents\PowerShell\oldprofile.ps1", b"x");
        assert_eq!(not_run["host"], Value::Null);
    }
}
