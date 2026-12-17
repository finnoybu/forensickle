//! Bringing an ESE database that was copied while in use up to date.
//!
//! Windows does not write a change to an ESE database straight away: it
//! writes it to a log file beside the database, and to the database
//! itself later. A database copied from a running machine is therefore
//! behind (for SRUM, by up to an hour or so), and says so in its header:
//! its state is "dirty".
//!
//! The engine that wrote the database can bring it up to date from the
//! logs, and Windows ships a program that asks it to: `esentutl /r`. So
//! for a dirty database the agent
//!
//!   1. writes the copy it already took (the one it hashed, and kept if
//!      asked to) into a folder of its own under the working folder,
//!   2. copies the database's log files there, after the database,
//!   3. runs `esentutl /r` there, with every path it takes pointed at that
//!      folder, so that nothing where Windows keeps the database is touched,
//!   4. has the parser read the result, and
//!   5. removes the folder when the collection is over.
//!
//! What is collected and hashed is the database and the logs as they were
//! on disk. The recovered copy is only read.
//!
//! The order matters. The engine writes a change to the log before it
//! writes it to the database, so logs copied after the database hold
//! every change the copy of the database has, and more. The checkpoint
//! file, which says how far into the logs the database is known to have
//! caught up, is not copied: it would be newer than the copy of the
//! database, and could have the engine skip changes that copy lacks.
//! Without it the engine goes through every log there is.
//!
//! The copies are not taken at one instant, so recovery can fail. Then
//! the database is read as it was copied, as it would be without any of
//! this, and what `esentutl` said is in the collection's log.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use forensickle_core::hash;
use forensickle_parsers::SourceFile;

/// A log file copied for a recovery.
#[derive(Clone)]
pub struct LogFile {
    pub original_path: String,
    /// The copy, as it was read and untouched by the recovery. It is
    /// removed with the folder it is in.
    pub local: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub read_from_volume: bool,
}

/// What a recovery came to.
#[derive(Clone, Default)]
pub struct Recovered {
    /// The recovered copy of each database, by the database's own path.
    /// Empty if recovery was not needed, not possible, or failed.
    pub files: HashMap<String, PathBuf>,
    /// The log files copied, which are sources of the artifact too.
    pub logs: Vec<LogFile>,
    /// For the collection's log: what was done, step by step.
    pub log: Vec<String>,
    /// For the artifact's own messages: what went wrong, which a reader
    /// of the results has to weigh.
    pub messages: Vec<String>,
    /// For the artifact's notes: what was done, so that the results are
    /// read rightly.
    pub notes: Vec<String>,
}

/// Opens a file on the endpoint, saying whether it had to be read from the
/// volume.
pub type Open<'a> = &'a dyn Fn(&Path) -> io::Result<(Box<dyn Read>, bool)>;

/// The recoveries of one collection. A database several artifacts read is
/// recovered once; the folders are removed when this is dropped.
pub struct Recovery {
    /// The program that recovers, where there is one.
    tool: Option<PathBuf>,
    folders: Vec<PathBuf>,
    /// By the folder the databases are in and the hash of each.
    done: HashMap<String, Recovered>,
}

impl Drop for Recovery {
    fn drop(&mut self) {
        for folder in &self.folders {
            let _ = std::fs::remove_dir_all(folder);
        }
    }
}

/// The state an ESE database's header gives: `Some(true)` for one copied
/// with changes still in its logs, `None` for a file that is no ESE
/// database.
fn dirty(mut file: impl Read) -> Option<bool> {
    let mut header = [0u8; 56];
    file.read_exact(&mut header).ok()?;
    (header[4..8] == [0xEF, 0xCD, 0xAB, 0x89])
        .then(|| u32::from_le_bytes([header[52], header[53], header[54], header[55]]) == 2)
}

impl Recovery {
    /// With Windows' own program, where this is Windows and it is there.
    pub fn new() -> Self {
        // Where Windows says its programs are, not where the environment
        // says: the agent runs this with administrator rights.
        let tool = cfg!(windows)
            .then(|| forensickle_core::elevate::system_program("esentutl.exe"))
            .flatten()
            .filter(|tool| tool.is_file());
        Recovery::with_tool(tool)
    }

    pub fn with_tool(tool: Option<PathBuf>) -> Self {
        Recovery {
            tool,
            folders: Vec::new(),
            done: HashMap::new(),
        }
    }

    /// Recovers the dirty ESE databases among `sources`, each given with
    /// the hash of its copy, folder by folder.
    pub fn recover(
        &mut self,
        sources: &[(&SourceFile, &str)],
        work_dir: &Path,
        open: Open<'_>,
    ) -> Recovered {
        let mut all = Recovered::default();
        let Some(tool) = self.tool.clone() else {
            return all;
        };
        // The databases that need it, by the folder they are in: one set
        // of logs serves every database in a folder.
        let mut folders: Vec<(PathBuf, Vec<(&SourceFile, &str)>)> = Vec::new();
        for (source, sha256) in sources {
            if source.open().ok().and_then(dirty) != Some(true) {
                continue;
            }
            let Some(folder) = Path::new(&source.original_path).parent() else {
                continue;
            };
            match folders.iter_mut().find(|(known, _)| known == folder) {
                Some((_, databases)) => databases.push((source, sha256)),
                None => folders.push((folder.to_path_buf(), vec![(source, sha256)])),
            }
        }
        for (folder, databases) in folders {
            let mut key = folder.display().to_string().to_lowercase();
            for (_, sha256) in &databases {
                key.push('|');
                key.push_str(sha256);
            }
            let one = match self.done.get(&key) {
                Some(done) => {
                    let mut again = done.clone();
                    again.log = vec![format!(
                        "{}: recovered earlier in this collection; that copy is read again",
                        folder.display()
                    )];
                    again
                }
                None => {
                    // In full: the engine is run in the folder and given
                    // the folder's path, which must mean the same there.
                    let work_dir =
                        std::path::absolute(work_dir).unwrap_or_else(|_| work_dir.to_path_buf());
                    // Numbered across the whole process: two lanes of a
                    // collection each have a recovery of their own.
                    static NEXT: std::sync::atomic::AtomicU32 =
                        std::sync::atomic::AtomicU32::new(0);
                    let made = work_dir.join(format!(
                        "forensickle_ese_{}_{}",
                        std::process::id(),
                        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    ));
                    self.folders.push(made.clone());
                    let one = recover_folder(&tool, &folder, &databases, &made, open);
                    self.done.insert(key, one.clone());
                    one
                }
            };
            all.files.extend(one.files);
            all.logs.extend(one.logs);
            all.log.extend(one.log);
            all.messages.extend(one.messages);
            all.notes.extend(one.notes);
        }
        all
    }
}

fn recover_folder(
    tool: &Path,
    folder: &Path,
    databases: &[(&SourceFile, &str)],
    made: &Path,
    open: Open<'_>,
) -> Recovered {
    let mut out = Recovered::default();
    let names: Vec<String> = databases
        .iter()
        .map(|(source, _)| source.original_path.clone())
        .collect();
    let named = names.join(", ");
    let gave_up = |out: &mut Recovered, why: String| {
        out.log.push(format!(
            "{named}: copied while in use and not recovered: {why}. Read as copied"
        ));
        out.messages.push(format!(
            "{named} was in use when it was copied, and its newest changes could not be \
             brought in from its log files ({why}). It is read as it was copied, so its \
             newest rows may be missing"
        ));
        out.files.clear();
    };
    // The logs are named with a few letters that the checkpoint file has
    // too (SRU.chk, SRU.log, SRU00012.log); the engine is asked for them
    // by those letters.
    let listed: Vec<PathBuf> = match std::fs::read_dir(folder) {
        Ok(entries) => entries.flatten().map(|entry| entry.path()).collect(),
        Err(e) => {
            gave_up(&mut out, format!("cannot list {}: {e}", folder.display()));
            return out;
        }
    };
    let extension = |path: &Path| {
        path.extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default()
    };
    let checkpoints: Vec<&PathBuf> = listed.iter().filter(|p| extension(p) == "chk").collect();
    let [checkpoint] = checkpoints.as_slice() else {
        gave_up(
            &mut out,
            format!(
                "{} has {} checkpoint files where one was expected, so its logs cannot be told",
                folder.display(),
                checkpoints.len()
            ),
        );
        return out;
    };
    let base = checkpoint
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let is_log = |path: &Path| {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        !base.is_empty()
            && name.starts_with(&base.to_ascii_lowercase())
            && matches!(extension(path).as_str(), "log" | "jrs")
    };
    if let Err(e) = std::fs::create_dir_all(made) {
        gave_up(&mut out, format!("cannot create {}: {e}", made.display()));
        return out;
    }
    // The databases first, as they were copied; then the logs.
    for (source, _) in databases {
        let name = Path::new(&source.original_path)
            .file_name()
            .unwrap_or_default();
        let local = made.join(name);
        let copied = source.open().and_then(|mut from| {
            File::create(&local).and_then(|mut to| io::copy(&mut from, &mut to))
        });
        if let Err(e) = copied {
            gave_up(&mut out, format!("cannot write {}: {e}", local.display()));
            return out;
        }
        out.files.insert(source.original_path.clone(), local);
    }
    let mut log_bytes = 0u64;
    let mut logs: Vec<&PathBuf> = listed.iter().filter(|path| is_log(path)).collect();
    logs.sort();
    for path in logs {
        // Two copies: the recovery writes to the logs it is given, and what
        // is kept as evidence is the log as it was read, with the hash it
        // had then. That one is put where the engine does not look.
        let name = path.file_name().unwrap_or_default();
        let local = made.join("as_read").join(name);
        let copied = open(path).and_then(|(from, from_volume)| {
            std::fs::create_dir_all(made.join("as_read"))?;
            let (sha256, size) = hash::copy_and_hash(from, File::create(&local)?)?;
            std::fs::copy(&local, made.join(name))?;
            Ok((sha256, size, from_volume))
        });
        match copied {
            Ok((sha256, size, read_from_volume)) => {
                log_bytes += size;
                out.logs.push(LogFile {
                    original_path: path.display().to_string(),
                    local,
                    sha256,
                    size,
                    read_from_volume,
                });
            }
            Err(e) => {
                gave_up(&mut out, format!("cannot copy {}: {e}", path.display()));
                return out;
            }
        }
    }
    if out.logs.is_empty() {
        gave_up(&mut out, format!("{} has no log files", folder.display()));
        return out;
    }
    // Every path the engine takes is this folder: where the logs are, where
    // its own files go, and where the databases are (which it would
    // otherwise look for where the logs say they were). /i has it pass over
    // databases the logs speak of that are not here.
    let here = made.display().to_string();
    let arguments = [
        "/r".to_string(),
        base.clone(),
        format!("/l{here}"),
        format!("/s{here}"),
        format!("/d{here}"),
        "/i".to_string(),
        "/o".to_string(),
    ];
    let began = std::time::Instant::now();
    let limit = time_allowed(log_bytes);
    let ran = run_within(Command::new(tool).args(&arguments).current_dir(made), limit);
    let command = format!("{} {}", tool.display(), arguments.join(" "));
    let said = |output: &std::process::Output| {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    match ran {
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => gave_up(
            &mut out,
            format!(
                "`{command}` had not finished after {} s and was ended",
                limit.as_secs()
            ),
        ),
        Err(e) => gave_up(&mut out, format!("`{command}` could not be run: {e}")),
        Ok(output) if !output.status.success() => {
            let code = output
                .status
                .code()
                .map_or("no exit code".to_string(), |code| {
                    format!("exit code {code}")
                });
            gave_up(
                &mut out,
                format!("`{command}` failed with {code}: {}", said(&output)),
            );
        }
        Ok(output) => {
            // Believed only if each database now says it is up to date.
            let still: Vec<&String> = out
                .files
                .iter()
                .filter(|(_, local)| File::open(local).ok().and_then(dirty) != Some(false))
                .map(|(name, _)| name)
                .collect();
            if !still.is_empty() {
                gave_up(
                    &mut out,
                    format!(
                        "`{command}` ended well but left the copy as it was: {}",
                        said(&output)
                    ),
                );
                return out;
            }
            out.log.push(format!(
                "{named}: copied while in use. Its {} log files ({log_bytes} bytes) were copied \
                 after it and replayed into a working copy in {} by `{command}`, exit code 0, \
                 in {:.1} s. The working copy is what is parsed; what was hashed and collected \
                 is the database and the logs as they were on disk",
                out.logs.len(),
                made.display(),
                began.elapsed().as_secs_f64()
            ));
            out.notes.push(format!(
                "{named} was in use when it was copied. Its {} log files were replayed into a \
                 working copy by Windows' own esentutl before it was read, so the rows include \
                 changes Windows had not yet written to the database",
                out.logs.len()
            ));
        }
    }
    out
}

/// How long the engine is given to replay `log_bytes` of logs: five minutes,
/// and a minute more for every 64 MiB. It replays far faster than that; the
/// limit is for an engine that has stopped answering, so that one database
/// cannot hold up the whole collection.
fn time_allowed(log_bytes: u64) -> std::time::Duration {
    std::time::Duration::from_secs(300 + 60 * (log_bytes / (64 << 20)))
}

/// Runs a program and gathers what it says, ending it if it has not
/// finished within `limit`. An ended program is a `TimedOut` error.
fn run_within(
    command: &mut Command,
    limit: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = forensickle_core::elevate::without_a_window(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Read as it goes, so a program with much to say never waits on a full
    // pipe.
    fn gather(pipe: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut said = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut said);
            }
            said
        })
    }
    let stdout = gather(child.stdout.take());
    let stderr = gather(child.stderr.take());
    let began = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if began.elapsed() >= limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("ended after {} s", limit.as_secs()),
            ));
        }
        // The program has a limit of its own; the work that runs it is not
        // stuck while it waits (see `watch`).
        crate::watch::keep_alive();
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    Ok(std::process::Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The start of an ESE database in the state given: 2 is dirty.
    fn database(state: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; 4096];
        bytes[4..8].copy_from_slice(&[0xEF, 0xCD, 0xAB, 0x89]);
        bytes[52..56].copy_from_slice(&state.to_le_bytes());
        bytes
    }

    /// A folder as Windows keeps one, and a stand-in for esentutl that
    /// does what `script` says in the folder it is run in.
    fn fixture(name: &str, script: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("fk_recover_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (sru, work) = (root.join("sru"), root.join("work"));
        std::fs::create_dir_all(&sru).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        for (file, content) in [
            ("SRU.chk", "checkpoint"),
            ("SRU.log", "newest"),
            ("SRU00001.log", "older"),
            ("SRUres00001.jrs", "reserve"),
            ("other.log", "someone else's"),
        ] {
            std::fs::write(sru.join(file), content).unwrap();
        }
        let tool = root.join("esentutl");
        std::fs::write(&tool, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        (sru, work, tool)
    }

    fn open(path: &Path) -> io::Result<(Box<dyn Read>, bool)> {
        Ok((Box::new(File::open(path)?), false))
    }

    /// Marks the database as up to date, and notes what it was asked.
    const MENDS: &str = "echo \"$@\" > asked; ls > had; echo written >> SRU.log; printf '\\003' | dd of=SRUDB.dat bs=1 seek=52 conv=notrunc 2>/dev/null";

    #[test]
    fn a_program_that_does_not_finish_in_time_is_ended() {
        let began = std::time::Instant::now();
        let ended = run_within(
            Command::new("sleep").arg("30"),
            std::time::Duration::from_millis(300),
        )
        .unwrap_err();
        assert_eq!(ended.kind(), std::io::ErrorKind::TimedOut);
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
        let done = run_within(
            Command::new("sh").args(["-c", "echo said; echo also >&2"]),
            std::time::Duration::from_secs(10),
        )
        .unwrap();
        assert!(done.status.success());
        assert_eq!(done.stdout, b"said\n");
        assert_eq!(done.stderr, b"also\n");
        assert_eq!(time_allowed(0).as_secs(), 300);
        assert_eq!(time_allowed(640 << 20).as_secs(), 900);
    }

    #[test]
    fn a_dirty_database_is_recovered_in_a_folder_of_its_own_from_its_logs() {
        let (sru, work, tool) = fixture("mends", MENDS);
        let path = sru.join("SRUDB.dat").display().to_string();
        let source = SourceFile::from_bytes(path.clone(), database(2));
        let asked;
        let had;
        {
            let mut recovery = Recovery::with_tool(Some(tool));
            let done = recovery.recover(&[(&source, "abc")], &work, &open);
            let local = &done.files[&path];
            assert!(local.starts_with(&work));
            assert_eq!(File::open(local).ok().and_then(dirty), Some(false));
            // The logs that are this database's, and not the checkpoint.
            let mut names: Vec<String> = done
                .logs
                .iter()
                .map(|log| log.original_path.rsplit('/').next().unwrap().to_string())
                .collect();
            names.sort();
            assert_eq!(names, ["SRU.log", "SRU00001.log", "SRUres00001.jrs"]);
            let newest = done
                .logs
                .iter()
                .find(|log| log.original_path.ends_with("SRU.log"))
                .unwrap();
            assert_eq!(newest.size, 6);
            assert_eq!(
                newest.sha256,
                hash::copy_and_hash(&b"newest"[..], io::sink()).unwrap().0
            );
            // The engine wrote to the log it was given. What is kept is the
            // log as it was read, which is what the hash is of.
            assert_eq!(std::fs::read(&newest.local).unwrap(), b"newest");
            let given = newest.local.parent().unwrap().parent().unwrap();
            assert_eq!(
                std::fs::read(given.join("SRU.log")).unwrap(),
                b"newestwritten\n"
            );
            // Recovered: nothing went wrong, and what was done is noted.
            assert_eq!(
                (done.log.len(), done.messages.len(), done.notes.len()),
                (1, 0, 1)
            );
            let folder = local.parent().unwrap();
            asked = std::fs::read_to_string(folder.join("asked")).unwrap();
            had = std::fs::read_to_string(folder.join("had")).unwrap();
            let here = folder.display();
            assert_eq!(
                asked.trim(),
                format!("/r SRU /l{here} /s{here} /d{here} /i /o")
            );
            assert!(
                had.contains("SRU00001.log")
                    && !had.contains("SRU.chk")
                    && !had.contains("other.log")
            );

            // A second artifact reading the same copy gets the same result
            // without the work being done again.
            std::fs::remove_file(folder.join("asked")).unwrap();
            let again = recovery.recover(&[(&source, "abc")], &work, &open);
            assert_eq!(again.files[&path], *local);
            assert_eq!(again.logs.len(), 3);
            assert!(!folder.join("asked").exists());
            // What Windows has is as it was.
            assert_eq!(
                std::fs::read_to_string(sru.join("SRU.log")).unwrap(),
                "newest"
            );
        }
        // And nothing is left behind.
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
    }

    #[test]
    fn a_recovery_that_fails_leaves_the_database_to_be_read_as_copied() {
        for (name, script, why) in [
            (
                "fails",
                "echo 'Operation terminated with error -501'; exit 1",
                "exit code 1",
            ),
            ("idles", "exit 0", "left the copy as it was"),
        ] {
            let (sru, work, tool) = fixture(name, script);
            let source =
                SourceFile::from_bytes(sru.join("SRUDB.dat").display().to_string(), database(2));
            let mut recovery = Recovery::with_tool(Some(tool));
            let done = recovery.recover(&[(&source, "abc")], &work, &open);
            assert!(done.files.is_empty());
            assert!(done.log[0].contains(why), "{}", done.log[0]);
            assert!(done.messages[0].contains("newest rows may be missing"));
        }
    }

    #[test]
    fn what_needs_no_recovery_or_cannot_have_one_is_left_alone() {
        let (sru, work, tool) = fixture("alone", MENDS);
        let path = sru.join("SRUDB.dat").display().to_string();
        let clean = SourceFile::from_bytes(path.clone(), database(3));
        let other =
            SourceFile::from_bytes(sru.join("SOFTWARE").display().to_string(), b"regf".to_vec());
        let dirty_one = SourceFile::from_bytes(path, database(2));
        let mut recovery = Recovery::with_tool(Some(tool.clone()));
        let done = recovery.recover(&[(&clean, "a"), (&other, "b")], &work, &open);
        assert!(done.files.is_empty() && done.log.is_empty() && done.messages.is_empty());
        // No program to do it with: nothing is done and nothing said.
        let done = Recovery::with_tool(None).recover(&[(&dirty_one, "a")], &work, &open);
        assert!(done.files.is_empty() && done.log.is_empty());
        // No way to tell which logs are the database's.
        std::fs::remove_file(sru.join("SRU.chk")).unwrap();
        let done = Recovery::with_tool(Some(tool)).recover(&[(&dirty_one, "a")], &work, &open);
        assert!(done.files.is_empty());
        assert!(done.log[0].contains("0 checkpoint files"));
    }
}
