//! Forensickle agent.
//!
//! Today this is the standalone collector: run a profile once, write one
//! package. The installed, tenant-managed mode (enrolment, check-in,
//! scheduled and on-demand tasks, streamed upload) builds on the same core.

mod enrich;
mod export;
mod extract;
#[cfg(feature = "gui")]
mod gui;
mod layout;
mod package;
mod recover;
mod serve;
mod shadow;
mod timeline;
mod view;
mod watch;

/// `println!` that does not panic when stdout is closed early (`| head`).
macro_rules! outln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use forensickle_core::plan::{resolve, Profile, RunMode};
use forensickle_core::{Identity, Platform, Registry};

#[derive(Parser)]
#[command(
    name = "forensickle-agent",
    // Said once and kept for as long as the program runs.
    version = &*Box::leak(forensickle_core::build::describe().into_boxed_str()),
    about = "Forensickle endpoint forensics data harvester"
)]
struct Cli {
    /// Load artifact definitions from this directory instead of the built-in set.
    #[arg(long, global = true, value_name = "DIR")]
    registry: Option<PathBuf>,

    /// Set by the agent itself when it starts an elevated copy on Windows:
    /// the file that copy writes its output to.
    #[arg(long, global = true, hide = true, value_name = "FILE")]
    elevated_relay: Option<PathBuf>,

    /// What to do. With no command, the window opens.
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// List the artifacts available on a platform.
    List {
        /// windows, macos or linux. Defaults to this machine's platform.
        #[arg(long)]
        platform: Option<Platform>,
    },
    /// Print the fields each ported artifact reports, as JSON.
    Schema {
        #[arg(long)]
        platform: Option<Platform>,
    },
    /// Print a profile as a config file that can be edited and passed to `collect`.
    Profile {
        /// triage, standard, full, or a path to a config file.
        name: String,
        #[arg(long)]
        platform: Option<Platform>,
    },
    /// Run a profile once and write a single package (standalone mode).
    ///
    /// Needs administrator or root rights. Started without them, it asks
    /// for them and runs again.
    Collect {
        /// triage, standard, full, or a path to a config file.
        #[arg(short, long)]
        profile: String,
        /// Directory to write the package to. Use external media where possible.
        #[arg(short, long, value_name = "DIR")]
        output: PathBuf,
        /// Tenant this collection belongs to, if known.
        #[arg(long, default_value = "")]
        tenant_id: String,
    },
    /// Print what this machine reports about itself: its instance ID, the
    /// values it is calculated from, and its boot history. Writes nothing.
    Identity,
    /// Print what the file system records about how much of a file is
    /// initialized. A development check on reading locked files.
    #[command(hide = true)]
    Probe {
        /// The files to ask about.
        files: Vec<PathBuf>,
    },
    /// Print every value an environment variable has on this machine: in
    /// this program's own environment, for the machine, and for each
    /// account signed in. A development check on how a program's data
    /// folder is found when a variable has moved it.
    #[command(hide = true)]
    Variable {
        /// The variable's name, without the percent signs.
        name: String,
    },
    /// Run one artifact's parser over files already collected and write its
    /// entries, one to a line. A development check: it is how a parser is
    /// compared with another tool on exactly the same bytes.
    #[command(hide = true)]
    Parse {
        /// The artifact whose parser to run.
        artifact: String,
        /// Where to write the entries.
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,
        /// Each source as `<path it had on the endpoint>=<file to read>`,
        /// or `@<file>` for a file that lists sources one to a line, each
        /// as the path it had, a tab, and the file to read: more sources
        /// than a command line can hold, or a path with `=` in it.
        sources: Vec<String>,
    },
    /// Write one timeline from a package: every time in every artifact's
    /// entries, in one order, each with what it means and where the whole
    /// entry is. Nothing is collected and the package is not changed.
    Timeline {
        /// A package written by `collect`.
        package: PathBuf,
        /// Where to write it: a CSV file if the name ends in .csv, and
        /// otherwise JSON, one line to a line. Defaults to the package's
        /// name with _timeline.csv.
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Only this artifact. May be given more than once.
        #[arg(short, long, value_name = "ID")]
        artifact: Vec<String>,
        /// Also the artifacts with an entry for every file (the file
        /// table, the change journal and the like), which are left out
        /// unless named.
        #[arg(long)]
        all: bool,
        /// Only times at or after this, in UTC: 2026-03-04 or
        /// 2026-03-04T09:12:44.
        #[arg(long, value_name = "TIME")]
        from: Option<String>,
        /// Only times before this, in UTC.
        #[arg(long, value_name = "TIME")]
        to: Option<String>,
    },
    /// Read the files a package kept from shadow copies with the parsers
    /// of the artifacts they belong to, and write what the copies hold
    /// that the volume no longer does. The package must have been
    /// collected with shadow_copy_files. Nothing is collected and the
    /// package is not changed.
    Shadow {
        /// A package written by `collect`.
        package: PathBuf,
        /// The folder to write a file for each artifact under. Defaults
        /// to the package's name with _shadow.
        #[arg(short, long, value_name = "FOLDER")]
        output: Option<PathBuf>,
        /// Only this artifact. May be given more than once.
        #[arg(short, long, value_name = "ID")]
        artifact: Vec<String>,
        /// Also the entries that are on the volume too, and the artifacts
        /// with an entry for every record of every log or key of a hive,
        /// which are left out unless named.
        #[arg(long)]
        all: bool,
    },
    /// Show the report for a package. For a small package that is one
    /// self-contained HTML file, written beside the package. A package with
    /// an artifact of millions of entries, or with more results than one
    /// page can hold, is served from this command to a browser on this
    /// machine, so that every entry can be shown.
    View {
        /// A package written by `collect`.
        package: PathBuf,
        /// Write the one-file report here. Defaults to the package's name
        /// with .html; given for a package that would otherwise be served,
        /// it writes the file, which then shows counts for the largest
        /// artifacts and not their entries.
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Open the report in the default browser when it is written.
        #[arg(long)]
        open: bool,
        /// For a report that is served: keep the index it is served from
        /// when the report is closed, so that the same package opens at
        /// once the next time. The index is in the temporary folder and
        /// holds the package's entries; without this it is removed.
        #[arg(long)]
        keep_index: bool,
    },
    /// Write a package out as files, with every source back at the path
    /// it had on the endpoint, and check each against the hash the
    /// manifest records for it.
    ///
    /// Inside a package the sources are under short names, so that any
    /// program can open it. This puts them where a tool that expects the
    /// original folder layout will look: `C:\Windows\x` is written to
    /// `sources\C\Windows\x` in the folder given. Paths longer than
    /// Windows takes by default are written all the same.
    Extract {
        /// A package written by `collect`.
        package: PathBuf,
        /// The folder to write to. It must be empty or not yet there. A
        /// short path leaves more room for the tools that will read it.
        #[arg(short, long, value_name = "DIR")]
        to: PathBuf,
    },
}

/// Why the agent will not run without administrator or root rights.
const NEEDS_RIGHTS: &str = "without administrator or root rights, locked system files, other \
    users' profiles, and the path, owner and hashes of most processes cannot be read, and the \
    machine cannot be identified";

fn main() -> ExitCode {
    // Before anything else: either may start the process over.
    forensickle_core::elevate::leave_the_background();
    forensickle_core::elevate::answer_for_itself();
    let cli = Cli::parse();
    if let Some(relay) = &cli.elevated_relay {
        // This is the elevated copy: its console is hidden, so what it
        // prints goes to the file the first copy is waiting to show.
        let _ = forensickle_core::elevate::redirect_output(relay);
    }
    let reads_the_machine = matches!(
        cli.command,
        Some(Command::Collect { .. } | Command::Identity | Command::Probe { .. })
    );
    if reads_the_machine && forensickle_core::privilege::is_elevated() == Some(false) {
        if cli.elevated_relay.is_some() {
            eprintln!("error: still not elevated after asking for administrator rights");
            return ExitCode::FAILURE;
        }
        return run_again_elevated();
    }
    let code = match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    };
    forensickle_core::elevate::end_own_job();
    code
}

/// Asks for administrator or root rights and runs the same command with
/// them. The agent never collects without them: an unelevated collection is
/// not a smaller one, it is a misleading one.
fn run_again_elevated() -> ExitCode {
    // A name no one can have put a file at beforehand; the elevated copy
    // refuses to write to one that is already there.
    let unique = forensickle_core::guid::new_guid(forensickle_core::time::epoch_ms_now())
        .unwrap_or_else(|_| std::process::id().to_string());
    let relay = std::env::temp_dir().join(format!("forensickle-{unique}.out"));
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    args.push("--elevated-relay".into());
    args.push(relay.clone().into());
    eprintln!("This needs administrator or root rights. Asking for them...");
    match forensickle_core::elevate::run_elevated(&args, &relay) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            eprintln!("error: {e}. Not run: {NEEDS_RIGHTS}.");
            ExitCode::FAILURE
        }
    }
}

/// Started with no command: the window, where this build has one.
#[cfg(feature = "gui")]
fn open_window(registry: Registry) -> Result<(), String> {
    gui::run(registry)
}

#[cfg(not(feature = "gui"))]
fn open_window(_registry: Registry) -> Result<(), String> {
    Err("this build has no window. Give a command: see --help".to_string())
}

fn run(cli: Cli) -> Result<(), String> {
    let registry = match &cli.registry {
        Some(dir) => Registry::from_dir(dir),
        None => Registry::embedded(),
    }
    .map_err(|e| e.to_string())?;

    let Some(command) = cli.command else {
        return open_window(registry);
    };
    match command {
        Command::List { platform } => {
            let platform = platform.unwrap_or_else(Platform::current);
            outln!(
                "{:<26} {:<34} {:<9} IN RUST",
                "ARTIFACT",
                "CATEGORY",
                "PARSE AT"
            );
            let mut ported = 0;
            let mut total = 0;
            for def in registry.for_platform(platform) {
                let has_parser = forensickle_parsers::lookup(&def.artifact_id, platform).is_some()
                    || forensickle_live::lookup(&def.artifact_id, platform).is_some();
                total += 1;
                ported += usize::from(has_parser);
                let parse_at = match (def.can_parse, def.parse_location) {
                    (false, _) => "-",
                    (true, forensickle_core::ParseLocation::Client) => "endpoint",
                    (true, forensickle_core::ParseLocation::Server) => "server",
                };
                let parser = match (def.can_parse, has_parser, def.only_when_asked) {
                    (false, _, true) => "n/a (collect only, and only when asked)",
                    (false, _, false) => "n/a (collect only)",
                    (true, true, _) => "ported",
                    (true, false, _) => "pending",
                };
                outln!(
                    "{:<26} {:<34} {:<9} {}",
                    def.artifact_id,
                    def.category,
                    parse_at,
                    parser
                );
            }
            outln!(
                "\n{total} artifacts on {}, {ported} ported to Rust",
                platform.as_str()
            );
            Ok(())
        }
        Command::Schema { platform } => {
            let platform = platform.unwrap_or_else(Platform::current);
            let mut schema = std::collections::BTreeMap::new();
            for parser in forensickle_parsers::all()
                .iter()
                .filter(|p| p.platforms().contains(&platform))
            {
                schema.insert(parser.artifact_id(), parser.fields());
            }
            for live in forensickle_live::all()
                .iter()
                .filter(|c| c.platforms().contains(&platform))
            {
                schema.insert(live.artifact_id(), live.fields());
            }
            outln!(
                "{}",
                serde_json::to_string_pretty(&schema).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Profile { name, platform } => {
            let platform = platform.unwrap_or_else(Platform::current);
            let profile = Profile::load(&name, &registry, platform).map_err(|e| e.to_string())?;
            outln!("{}", profile.to_json());
            Ok(())
        }
        Command::Collect {
            profile,
            output,
            tenant_id,
        } => {
            let platform = Platform::current();
            let profile =
                Profile::load(&profile, &registry, platform).map_err(|e| e.to_string())?;
            let (registry, profile) = profile
                .with_asked(&registry, platform)
                .map_err(|e| e.to_string())?;
            let active = profile
                .artifacts
                .iter()
                .filter(|(id, setting)| {
                    registry
                        .get(id)
                        .is_some_and(|def| !resolve(def, **setting, RunMode::Standalone).is_noop())
                })
                .count();
            if active == 0 {
                return Err(format!(
                    "profile '{}' selects nothing that can run on {}",
                    profile.name,
                    platform.as_str()
                ));
            }
            if forensickle_core::privilege::full_disk_access() == Some(false) {
                eprintln!(
                    "warning: {} The collection goes on without it.",
                    forensickle_core::privilege::NEEDS_DISK_ACCESS
                );
            }
            let (identity, history) = Identity::detect_with_history(&tenant_id);
            // Ctrl-C asks the collection to stop: it finishes the
            // artifacts under way and writes a package of what it has.
            let stop = forensickle_core::interrupt::watch();
            let mut told = false;
            let run = package::collect_watched(
                &registry,
                &profile,
                &identity,
                history,
                &output,
                &mut |_| {
                    if !told && stop.load(std::sync::atomic::Ordering::Relaxed) {
                        told = true;
                        eprintln!(
                            "Stopping: the artifacts under way are finished and a package of \
                             what was collected is written. Ctrl-C again ends the agent now, \
                             and leaves an unfinished package for the next collection to remove."
                        );
                    }
                },
                stop,
            )
            .map_err(|e| format!("collection failed: {e}"))?;
            if run.manifest.cancelled {
                outln!("stopped before every artifact was collected: the package is incomplete");
            }

            outln!(
                "{:<26} {:<22} {:>8} {:>8}",
                "ARTIFACT",
                "STATUS",
                "ENTRIES",
                "SOURCES"
            );
            for (id, outcome) in &run.manifest.artifacts {
                let entries = outcome.entries.map_or("-".to_string(), |n| n.to_string());
                let status = if outcome.incomplete {
                    format!("{} INCOMPLETE", outcome.status)
                } else {
                    outcome.status.to_string()
                };
                outln!(
                    "{:<26} {:<22} {:>8} {:>8}",
                    id,
                    status,
                    entries,
                    outcome.source_files.len()
                );
                for message in &outcome.messages {
                    outln!("    {message}");
                }
            }
            outln!("\npackage: {}", run.package_path.display());
            Ok(())
        }
        Command::Identity => {
            let (identity, history) = Identity::detect_with_history("");
            let mut shown = serde_json::to_value(&identity).map_err(|e| e.to_string())?;
            shown["history"] = serde_json::to_value(&history).map_err(|e| e.to_string())?;
            outln!(
                "{}",
                serde_json::to_string_pretty(&shown).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Parse {
            artifact,
            output,
            sources,
        } => {
            use std::io::Write;
            // This system's parser first; then another's, since the files
            // may have come from anywhere.
            let parser = [
                Platform::current(),
                Platform::Windows,
                Platform::Macos,
                Platform::Linux,
            ]
            .into_iter()
            .find_map(|platform| forensickle_parsers::lookup(&artifact, platform))
            .ok_or_else(|| format!("no parser for '{artifact}'"))?;
            // On the command line a source is split at its first `=`. A
            // name on the endpoint can hold one, so a list in a file is
            // split at a tab, which no name on Windows can hold.
            let owned = |(original, local): (&str, &str)| (original.to_string(), local.to_string());
            let mut pairs = Vec::new();
            for given in &sources {
                match given.strip_prefix('@') {
                    Some(list) => {
                        let text = std::fs::read_to_string(list)
                            .map_err(|e| format!("cannot read {list}: {e}"))?;
                        for line in text.lines().filter(|line| !line.trim().is_empty()) {
                            pairs.push(line.split_once('\t').map(owned).ok_or_else(|| {
                                format!("'{line}' in {list} is not <original path>, a tab, <file>")
                            })?);
                        }
                    }
                    None => pairs.push(
                        given
                            .split_once('=')
                            .map(owned)
                            .ok_or_else(|| format!("'{given}' is not <original path>=<file>"))?,
                    ),
                }
            }
            let sources: Vec<_> = pairs
                .iter()
                .map(|(original, local)| forensickle_parsers::SourceFile::new(original, local))
                .collect();
            let file = std::fs::File::create(&output)
                .map_err(|e| format!("cannot write {}: {e}", output.display()))?;
            let mut out = std::io::BufWriter::new(file);
            let mut count = 0u64;
            forensickle_parsers::notes::take();
            parser
                .parse_each(&sources, &mut |entry| {
                    serde_json::to_writer(&mut out, &entry)
                        .map_err(std::io::Error::other)
                        .and_then(|()| out.write_all(b"\n"))
                        .map_err(|e| forensickle_parsers::ParseError::Malformed(e.to_string()))?;
                    count += 1;
                    Ok(())
                })
                .map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            for note in forensickle_parsers::notes::take() {
                outln!("note: {note}");
            }
            outln!("{count} entries written to {}", output.display());
            Ok(())
        }
        Command::Variable { name } => {
            let values = forensickle_core::user_env::values_of(&name);
            outln!("{name}: {} value(s)", values.len());
            for value in values {
                outln!("  {value}");
            }
            Ok(())
        }
        Command::Probe { files } => {
            for file in files {
                outln!("{}", file.display());
                match forensickle_core::rawread::probe(&file) {
                    Ok(text) => {
                        for line in text.lines() {
                            outln!("  {line}");
                        }
                    }
                    Err(e) => outln!("  cannot be examined: {e}"),
                }
            }
            Ok(())
        }
        Command::Timeline {
            package,
            output,
            artifact,
            all,
            from,
            to,
        } => {
            let output = output.unwrap_or_else(|| {
                let stem = package
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_default();
                package.with_file_name(format!("{stem}_timeline.csv"))
            });
            let wanted = timeline::Wanted {
                artifacts: artifact,
                all,
                from: from.as_deref().map(timeline::moment_of).transpose()?,
                to: to.as_deref().map(timeline::moment_of).transpose()?,
            };
            let made = timeline::make(&package, &output, &wanted, &mut |progress| {
                outln!("  {progress}")
            })?;
            outln!(
                "\n{} lines from {} artifacts written to {}",
                made.lines,
                made.by_artifact.len(),
                output.display()
            );
            if let (Some(first), Some(last)) = (made.first, made.last) {
                outln!(
                    "from {} to {}, all in UTC",
                    forensickle_core::time::utc_iso(first),
                    forensickle_core::time::utc_iso(last)
                );
            }
            if !made.left_out.is_empty() {
                outln!(
                    "left out, having an entry for every file (name one with --artifact, or \
                     give --all): {}",
                    made.left_out.join(", ")
                );
            }
            if !made.text_times.is_empty() {
                outln!(
                    "not placed, being times kept as text (local time, or as the source \
                     wrote them): {}",
                    made.text_times.join(", ")
                );
            }
            Ok(())
        }
        Command::Shadow {
            package,
            output,
            artifact,
            all,
        } => {
            let output = output.unwrap_or_else(|| {
                let stem = package
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_default();
                package.with_file_name(format!("{stem}_shadow"))
            });
            let wanted = shadow::Wanted {
                artifacts: artifact,
                all,
            };
            let made = shadow::read(&package, &output, &wanted, &mut |progress| {
                outln!("  {progress}")
            })?;
            let written: u64 = made.by_artifact.values().map(|counts| counts.written).sum();
            outln!(
                "\n{written} entries of {} artifacts written under {}",
                made.by_artifact.len(),
                output.display()
            );
            for (artifact, counts) in &made.by_artifact {
                for error in &counts.errors {
                    outln!("{artifact}: not read: {error}");
                }
            }
            if made.not_in_package > 0 {
                outln!(
                    "{} files in the copies are as they are on the volume now, which this \
                     package did not keep, and were read without them: collect the artifacts \
                     themselves in the same run to have them",
                    made.not_in_package
                );
            }
            if !made.left_out.is_empty() {
                outln!(
                    "left out, being large (name one with --artifact, or give --all): {}",
                    made.left_out.join(", ")
                );
            }
            Ok(())
        }
        Command::Extract { package, to } => {
            let done = extract::extract(&package, &to, &mut |progress| outln!("{progress}"))?;
            outln!(
                "{} sources ({} bytes) and {} other files written to {}",
                done.sources,
                done.source_bytes,
                done.others,
                to.display()
            );
            outln!(
                "{} of the sources given the times the manifest records for them",
                done.timed
            );
            for note in &done.notes {
                outln!("note: {note}");
            }
            if done.differing.is_empty() {
                outln!("Every source has the SHA-256 the manifest records for it.");
                Ok(())
            } else {
                for line in &done.differing {
                    outln!("DIFFERS: {line}");
                }
                Err(format!(
                    "{} of the sources do not agree with the manifest",
                    done.differing.len()
                ))
            }
        }
        Command::View {
            package,
            output,
            open,
            keep_index,
        } => {
            // A package too large for one page is shown by the agent
            // itself, which hands the page its rows as they are asked
            // for. Asking for a file still writes one, where one can hold
            // the package's results.
            if output.is_none() && view::is_served(&package) {
                // Ctrl-C, or closing the window, stops the serving, and
                // the index is then removed unless it was asked for.
                let stop = forensickle_core::interrupt::watch_with_close();
                let served = serve::serve(
                    &package,
                    &registry,
                    keep_index,
                    stop,
                    &mut |progress| outln!("{progress}"),
                    &mut |address| {
                        outln!("report: {address}");
                        outln!("The report is served from this window. Close it, or press Ctrl+C, when you are done.");
                        if open {
                            if let Err(e) = view::open_in_browser(address) {
                                outln!("it could not be opened for you ({e}); open that address in a browser");
                            }
                        }
                    },
                );
                // What was to be done on the way out is done.
                forensickle_core::interrupt::finished();
                return served;
            }
            let written = write_report(&package, output, &registry)?;
            outln!("report: {}", written.display());
            if view::has_large(&package) {
                outln!(
                    "note: this package has an artifact with more entries than one file can hold. \
                     The file shows its counts; run `view` without --output to see every entry."
                );
            }
            if open {
                view::open_in_browser(&written)
                    .map_err(|e| format!("the report was written but could not be opened: {e}"))?;
            }
            Ok(())
        }
    }
}

/// Writes the HTML report for a package and returns where it went.
fn write_report(
    package: &std::path::Path,
    output: Option<PathBuf>,
    registry: &Registry,
) -> Result<PathBuf, String> {
    let page = view::build(package, registry)?;
    let output = output.unwrap_or_else(|| package.with_extension("html"));
    std::fs::write(&output, page).map_err(|e| format!("cannot write {}: {e}", output.display()))?;
    Ok(output)
}

#[cfg(test)]
mod pending_parsers {
    use forensickle_core::{Platform, Registry};

    /// The artifacts marked as parsable on a platform that have no parser
    /// there yet: none today. One added before its parser is written is
    /// named here, and the test below says so if it is left in after.
    const MACOS: &[&str] = &[];
    const LINUX: &[&str] = &[];

    /// A definition that says an artifact can be parsed on a platform has
    /// a parser there, or is one of those known to be waiting for one.
    #[test]
    fn a_definition_claims_a_parser_only_where_there_is_one_or_it_is_known_to_wait() {
        let registry = Registry::embedded().unwrap();
        for (platform, waiting) in [
            (Platform::Windows, &[][..]),
            (Platform::Macos, MACOS),
            (Platform::Linux, LINUX),
        ] {
            let mut without: Vec<String> = registry
                .for_platform(platform)
                .filter(|def| def.can_parse)
                .filter(|def| {
                    forensickle_parsers::lookup(&def.artifact_id, platform).is_none()
                        && forensickle_live::lookup(&def.artifact_id, platform).is_none()
                })
                .map(|def| def.artifact_id.clone())
                .collect();
            without.sort();
            assert_eq!(
                without,
                waiting,
                "on {}: the artifacts marked as parsable that have no parser are not the ones \
                 listed as waiting for one",
                platform.as_str()
            );
        }
    }
}
