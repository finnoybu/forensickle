# Parity standard

Forensickle's collected data must be on par with Eric Zimmerman's tools and
Velociraptor on Windows, and with Velociraptor, mac_apt, osquery and Apple's
own commands on macOS. This document says what that means,
how it is checked, and where each ported artifact stands.

It is about the artifacts Forensickle has. What the reference tools read
that Forensickle does not is in `docs/COVERAGE.md` for Windows, in
`docs/COVERAGE_MACOS.md` for macOS, and in `docs/COVERAGE_LINUX.md` for
Linux.

## What "on par" means

An artifact is at parity when all three hold on the same machine at the same
time:

1. **Fields.** Every piece of information a reference tool reports for the
   artifact is present in Forensickle's entries. Forensickle uses its own
   field names; this document maps each reference field to ours. Reporting
   more than the references is fine. Reporting less is a gap.
2. **Records.** Forensickle finds the same records. Differences are explained
   (for example, a process that started between the two runs) or fixed.
3. **Values.** For matched records, the values agree after normalizing
   formats (timestamps to UTC epoch milliseconds, paths, case).

## Which reference applies

| Kind of artifact | Primary reference | Also compared with |
|---|---|---|
| On-disk Windows artifacts (Prefetch, Amcache, ShimCache, registry, MFT, USN, LNK, Jump Lists, Recycle Bin, SRUM, event logs, ShellBags) | Zimmerman's tools | Velociraptor |
| Live state (processes, sockets, DNS cache, ARP, sessions) | Velociraptor | none |
| macOS live state (processes, sockets, signed-in users, mounts) | Velociraptor | osquery |
| macOS files on disk (property lists, SQLite databases, the shared file lists, FSEvents, the Spotlight store) | mac_apt | Velociraptor, where it has the artifact |
| macOS sources Apple alone defines (the unified log, the background task list, the keychain) | Apple's own commands on the same machine (`log show`, `sfltool`, `security`) | mac_apt |
| Linux sources systemd alone defines (the journal) | systemd's own commands on the same machine (`journalctl`) | none |
| Other Linux artifacts | Velociraptor | none |

Zimmerman's tools parse files and have no equivalent for live state, so
Velociraptor is the reference there.

The macOS references were chosen on 2026-12-11. mac_apt is to macOS what
Zimmerman's tools are to Windows: it reads the files themselves, one plugin
to a source, and can be run on a package's kept sources once
`forensickle-agent extract` has written them out. osquery answers from the
running system, as Velociraptor does. Eighteen comparisons with mac_apt,
two with osquery and one with `log show` have been made (2026-12-13,
below), and those with mac_apt and `log show` made again on a second Mac.
Six more comparisons with mac_apt were made on the first Mac on
2026-12-15.
The same day every macOS artifact that another tool at hand reads
was set beside that tool: sixteen more, twelve with osquery and four
with mac_apt.
osquery was used for live state: it could be run from its package
without being installed. Velociraptor was set beside thirteen macOS
artifacts on 2026-12-20, below.

## The rule

An artifact is not done until it is at parity or every remaining gap is
listed here with a reason.

## How it is checked

1. **Declared fields.** Each parser and live collector declares the fields it
   emits (`Parser::fields`, `LiveCollector::fields`). Tests fail if an entry
   carries a field that is not declared or lacks one that is.
   `forensickle-agent schema` prints the declarations as JSON.
2. **Mappings.** `parity/mappings/<artifact>.json` lists each reference
   tool's fields and the Forensickle field that carries the same information.
   A reference field mapped to `null` is a known gap. A test checks that every
   mapping names only declared fields.
3. **Harness.** `parity/compare.py` takes a Forensickle package and a
   reference tool's output from the same machine and reports field coverage,
   record match, and value match, with a verdict:

   ```
   python parity/compare.py --artifact process_list --reference velociraptor \
       --ours var\demo\run\packages\forensickle_HOST_....zip --theirs pslist.json
   ```

   `parity/run.py --velociraptor <path>` does the whole thing: it builds the
   agent, collects with both tools back to back, compares every artifact that
   has a Velociraptor mapping, and prints one verdict each.

   It reads JSON, JSON lines, CSV, and TSV, including files redirected by
   Windows PowerShell. Without `--ours` and `--theirs` it reports field
   coverage alone. Reference columns that are missing from a mapping are
   flagged, so a mapping that was written from documentation gets corrected
   the first time it meets real output.

Each mapping carries the command that produces the reference data, the fields
that identify a record, and how much difference is tolerated. Live state
changes between two runs, so those artifacts allow a small share of unmatched
records; file-based artifacts allow none.

The other tools in `parity/`, each of which says in its first lines how it
is run:

- `run_zimmerman.py` compares with Eric Zimmerman's tools: it collects each
  artifact, keeping the source files, runs the matching tool on those same
  files, and compares. Most of the artifacts below were compared with it.
- `run_autopsy.py` compares a package with what Autopsy made of the same
  files, and `run_odl.py` compares OneDrive's logs with odl.py's reading.
- `run_mac_apt.py` compares a package from a Mac with mac_apt's reading of
  the sources kept in it, one plugin at a time.
- `run_osquery.py` collects a Mac's live state with the agent and with
  osquery, one after the other, and compares.
- `run_log_show.py` compares a package's unified log with Apple's reading
  of the same files: it puts the kept trace, time and wording files
  together as an archive `log show` will open, pairs every record, and
  compares the values of a sample. It runs on a Mac alone.
- `check_ai_tools.py <package.zip>` checks the AI tool artifacts against
  the transcripts kept in the package, which it reads a second time in
  its own way. It prints counts and positions, and nothing a transcript
  holds. With `--totals` it prints the totals it reads from the files
  alone, to be set beside another reader's. For some artifacts that
  second reading is independent of the parser's and for the rest it is
  not: see "The AI tool artifacts: how far each check is independent".
- `check_session_shapes.py <package.zip>` looks in the transcripts a
  package kept for the shapes that four counting rules of the Codex and
  Claude Code session summaries could get wrong, and says how often each
  is there and which versions of each tool wrote the files. It prints
  counts, versions and the names of fields, and nothing a transcript
  holds.
- `check_package.py <package.zip>` checks a package against its own
  manifest: every kept source is read out and hashed, and must have the
  hash the agent recorded when it read it from the endpoint, and every
  artifact has as many entries as it says.
- `source_sizes.py <package.zip>` checks nothing. It lists the artifacts
  of a package by the size of their largest source, with the most memory
  the collection held at one time as the package's log records it: what
  is needed to say which parsers cannot afford to hold a source whole.
- `hive_check.py --ez-tools <folder>` checks that the registry hives the
  agent collects are whole: it collects the system hives, which are
  locked and so read from the volume, and has RECmd load each with its
  logs and walk it from the root.
- `check_event_labels.py <package.zip>` checks the event definitions
  against the events of a real package: a definition that names a value
  no event of its kind has is reported.

The other tools are given a package written out by `forensickle-agent extract`,
which puts every kept source back at the path it had on the endpoint. Until
2026-12-08 a package held its sources at those paths itself; since then it
holds each under its own name in a folder named for the folder it was in (see
ARCHITECTURE). Both whole-package checks were run again on packages in the
new layout that day, with the results they had before it: `run_zimmerman.py`
compared the same 104 artifacts or tables and found every one at parity, and
`check_ai_tools.py` found all 50 AI-tool artifacts in agreement with the files
kept. The dates in the tables below are those of each artifact's own check.

Not built yet: `forensickle-agent list` does not show a `validated` state.

## Where the ported artifacts stand

The first five artifacts, live state and text files, were compared with
Velociraptor in side-by-side runs:

| Artifact | vs Velociraptor (fields) | Status |
|---|---|---|
| `process_list` | 30 of 30, at parity on real output | At parity |
| `network_connections` | 27 of 27, at parity on real output | At parity |
| `dns_cache` | 9 of 9, at parity on real output | At parity |
| `psreadline` | 10 of 10, at parity on real output | At parity |
| `hosts_file` | 3 of 3, at parity on real output | At parity |

### Registry artifacts, compared with Eric Zimmerman's tools

`parity/run_zimmerman.py --ez-tools <folder>` collects each artifact with
Forensickle, keeping the source files, then runs the matching Zimmerman tool
on those same collected files. Both tools read identical bytes, so every
difference is a difference in parsing.

| Artifact | Reference | Fields | Result on real output (2026-11-29) |
|---|---|---|---|
| `amcache` | AmcacheParser 2026.11.0, file entries | 27 of 27 | At parity: 6,898 of 6,898 records matched, every compared value equal |
| `amcache_programs` | AmcacheParser, program entries | 29 of 29 | At parity: 438 of 438 |
| `amcache_shortcuts` | AmcacheParser, shortcuts | 6 of 6 | At parity: 120 of 120 |
| `amcache_device_containers` | AmcacheParser, device containers | 17 of 17 | At parity: 28 of 28 |
| `amcache_device_pnps` | AmcacheParser, plug and play devices | 35 of 35 | At parity: 221 of 221 |
| `amcache_driver_binaries` | AmcacheParser, driver binaries | 20 of 20 | At parity: 442 of 442 |
| `amcache_driver_packages` | AmcacheParser, driver packages | 17 of 17 | At parity: 49 of 49 |
| `shimcache` | AppCompatCacheParser 2026.11.0 | 7 of 7 | At parity on real output (2026-11-30): 1,050 of 1,050 records matched, every compared value equal. Forensickle also reports 5 slack entries the reference leaves out |
| `services` | RECmd 2026.11.0, Services plugin | 12 of 12 | At parity on real output (2026-11-30): 834 of 834 records matched, including 3 deleted services both tools recover, every compared value equal |
| `usb_device_history` | RECmd, USBSTOR plugin | 12 of 12 | At parity on real output (2026-11-30): 10 of 10 records, every compared value equal |
| `usb_devices` | RECmd, USB plugin | 13 of 13 | At parity: 42 of 42 records, every compared value equal |
| `mounted_devices` | RECmd, MountedDevices plugin | 2 of 2 | At parity: 23 of 23 records |
| `portable_devices` | RECmd, WindowsPortableDevices plugin | 6 of 6 | At parity: 13 of 13 records, every compared value equal |
| `mount_points` | RECmd, MountPoints2 key | 3 of 3 | At parity: 21 of 21 records, every compared value equal |
| `installed_software` | RECmd, Uninstall plugin | 11 of 11 | At parity: 261 of 261 records, every compared value equal |
| `prefetch` | PECmd | 25 of 25 | At parity: 366 of 366 files, every compared value equal |
| `mft_system` | MFTECmd | 35 of 35 | At parity: 1,816,226 of 1,816,226 rows of a 1.8 GB table, every compared value equal |
| `mft_data` | MFTECmd | 35 of 35 | At parity on three data drives (7,173,524 rows): 896,702 of 896,702 sampled rows, every compared value equal |
| `usn_journal_system` | MFTECmd | 12 of 12 | At parity: 363,974 of 363,974 records, every compared value equal |
| `usn_journal_data` | MFTECmd | 12 of 12 | At parity: 270,094 of 270,094 records, every compared value equal |
| `ntfs_security` | Windows' own reading of each descriptor; MFTECmd | every descriptor; 9 of 9 | Equal (2026-12-04): 5,600 of 5,600 descriptors on the system drive say what Windows reads them to say, 4,208 of them in the same words. At parity with MFTECmd: 5,984 of 5,984 descriptors on 4 drives, every compared value equal |
| `usn_journal_settings` | Windows' own answer about the journal | 4 of 4 | Equal (2026-12-04) on the system drive |
| `ntfs_boot` | MFTECmd | 13 of 13 | At parity (2026-12-04): 4 of 4 drives, every compared value equal |
| `ntfs_logfile` | MFTECmd 2026.11.1 | 36 of 36 | At parity (2026-12-04): 1,811,326 of 1,811,326 records on 4 drives, every compared value equal |
| `ntfs_indexes` | Windows' own listing of five folders | every name | Equal (2026-12-04): 7,292 of 7,292 names in the five folders; the system drive gave 2,115,594 current names and 832,626 from slack, in 245,520 folders |
| `event_logs` | EvtxECmd | 15 of 15 | At parity: 510,531 of 510,531 events in 270 logs, every compared value equal; 807 more recovered. Labels (2026-12-03): every one of the 13,559 sampled events EvtxECmd has a map for has a Forensickle definition too |
| `scheduled_tasks` | Velociraptor, Windows.System.TaskScheduler | 18 of 18 | At parity: 288 of 288 tasks, every compared value equal |
| `arp_cache` | Velociraptor, Windows.Network.ArpCache | 6 of 6 | At parity: 217 of 217 neighbours, every compared value equal |
| `bam` | RECmd, BamDam plugin | 5 of 5 | At parity: 80 of 80 records, every compared value equal |
| `typed_paths` | RECmd, TypedPaths key | 5 of 5 | At parity: 26 of 26 records, every compared value equal |
| `word_wheel_query` | RECmd, WordWheelQuery plugin | 6 of 6 | At parity: 201 of 201 records, every compared value equal |
| `mru_lists` | RECmd: RunMRU, RecentDocs, OpenSavePidlMRU, LastVisitedPidlMRU, CIDSizeMRU and FirstFolder plugins | every column of each | At parity on all six (2026-12-05): 1, 633, 312, 21, 27 and 3 records, every compared value equal |
| `shellbags` | SBECmd | 17 of 17 | At parity: 1,933 of 1,933 folders compared; 89 named by identifier set aside |
| `lnk_files` | LECmd | 31 of 31 | At parity: 588 of 588 shortcuts, every compared value equal |
| `jumplist` | JLECmd, automatic and custom lists | 37 of 37 and 24 of 24 | At parity on both: 5,691 and 193 entries; three record numbers on an exFAT drive differ |
| `recycle_bin` | RBCmd | 4 of 4 | At parity: 42 of 42 records, every compared value equal |
| `startup_folders` | Velociraptor, Windows.Sys.StartupItems | 5 of 5 | At parity: 3 of 3 files |
| `powershell_profiles` | Velociraptor, Windows.Persistence.PowershellProfile | 7 of 7 | Not yet compared. Velociraptor looks in fewer folders (not the 32-bit one, PowerShell 7's or a Documents folder in OneDrive) |
| `powershell_module_cache` | Velociraptor, Windows.System.Powershell.ModuleAnalysisCache | 4 of 4 | Not yet compared. Checked against a reading written from PowerShell's own source on two caches PowerShell wrote (102 and 118 modules, every byte read). Velociraptor's reader steps over a module's types unread and its dates are fifteen days off, so it is expected to differ |
| `zone_identifier` | Velociraptor, Windows.Analysis.EvidenceOfDownload | 9 of 9 | At parity: 1,023 of 1,023 streams, every compared value equal |
| `chrome_history` | SQLECmd, visits, downloads and searches | 12, 21 and 7 | At parity on all three: 21,840 visits, 7,958 downloads, 526 searches |
| `edge_history` | SQLECmd, the same three maps | 12, 21 and 7 | At parity on all three: 532, 21 and 24 |
| `brave_history` | SQLECmd, the same three maps | 12, 21 and 7 | At parity on all three: 220, 2 and 45 |
| `opera_history` | SQLECmd, the same three maps | 12, 21 and 7 | At parity on all three: 89, 4 and 11 |
| `firefox_history` | SQLECmd, visits and downloads | 14 and 6 | At parity on both: 94 visits, 3 downloads |
| `windows_timeline` | WxTCmd, activities and pending changes | 22 and 22 | At parity on activities (14); no pending changes on the test machine to compare |
| `srum` | SrumECmd, application resource usage | 24 of 24 | At parity on real output (2026-12-02): 151,215 of 151,215 rows, every compared value equal |
| `srum_network_usage` | SrumECmd, network usage | 16 of 16 | At parity: 40,987 of 40,987 rows |
| `srum_network_connections` | SrumECmd, network connections | 16 of 16 | At parity: 1,510 of 1,510 rows |
| `srum_app_timeline` | SrumECmd, application timeline | 19 of 19 | At parity: 63,199 of 63,199 rows, plus 14 columns SrumECmd does not write |
| `srum_energy_usage` | SrumECmd, energy usage, each of its two tables | 24 of 24 | At parity on both: 3,383 and 53 rows |
| `srum_push_notifications` | SrumECmd, push notifications | 12 of 12 | At parity: 274 of 274 rows |
| `srum_vfu` | SrumECmd, the VFU provider | 12 of 12 | At parity: 2,728 of 2,728 rows |
| `srum_processor_time`, `srum_size_in_bytes`, `srum_total_used`, `srum_network_bytes` | SrumECmd, the four newer providers | mapped | Not compared on real output: the test machine's database has none of these tables. Read correctly from a sample database, by eye |
| `srum_other` | none | n/a | Every row of any table no tool has a reader for |
| `windows_search_index` | SIDR's published results for its two sample databases | every property | Equal on every value SIDR reports from the SQLite sample (839 items, 21,659 values) and the ESE sample (1,182 items, 8,572 values). Not yet compared on a live machine |
| `user_access_logging` | SumECmd and Velociraptor, not yet run | n/a | Not compared: only Windows Server keeps these databases. Checked by eye on a sample server database |
| `ie_history` | none found | n/a | Not compared: no reference tool at hand and no sample. Tested on databases the tests build |
| `onedrive_logs` | odl.py (Yogesh Khatri), every line, on each folder of logs | 4 of 4 | Every line matched (2026-12-02): 2,224,896 of 2,224,896, with time, code file and function equal on all. Text equal on 97.1%; the rest is text Forensickle reports and odl.py does not (62,930 lines) or bytes odl.py takes for text (1,700 lines) |
| `teamviewer` | Velociraptor, Windows.Applications.TeamViewer.Incoming | 8 of 8 | At parity on real output (2026-12-02): the one incoming connection on the test machine, every compared value equal. Outgoing connections and the running log have no reference |
| `anydesk` | none found | n/a | Not compared. Checked by eye on a real connection: the list, the log's 1,469 lines, and the address the connection came from |
| `onedrive_files` | SQLite's own reading of the same database | every value reported | Equal (2026-12-02): 7 files, 4 folders, 2 libraries and 3,042 operations, every value and every path. No forensic tool was run against it |
| `google_drive_logs` | SQLite's own reading of the same two databases | every value reported | Equal (2026-12-02): 50 items, every value, property and path. The 652 log lines were checked by eye. No forensic tool was run against it |
| `rdp_cache` | none run | n/a | Not compared. On a real cache, 1,255 tiles were walked and the last one ended on the file's last byte |
| `logmein`, `dropbox_metadata` | none | n/a | Collected, not parsed: neither program could be installed to make files to test a parser against |
| `wer_dumps` | Velociraptor, Windows.System.WindowsErrorReporting (artifact exchange), report rows | 9 of 9 | **At parity** (2026-12-02): 467 reports, every value, 380 with a SHA-1. Times compared to the second, which is all the reference keeps |
| `recentfilecache` | RecentFileCacheParser's two sample files and the paths its own tests expect of them | every path | Equal: 6 of 6 and 2 of 2 paths, in order. Not run on a live machine: only Windows 7 and 8.0 keep the file |
| `volume_shadow_copies` | Velociraptor, given this project's one-line query of the same WMI class | 24 of 24 | **At parity** (2026-12-02): 7 copies, every value. Checks what is made of each value, not which copies exist |
| `system_info` | RECmd, with this project's batch file for the values the facts are read from | 6 of 6 | **At parity** (2026-12-03): 24 of 24 values, every time, type and content equal. The time zone values were not compared: the reference answers that key through a plugin of its own |
| `defender_quarantine` | none run here. Checked against Defender's own account (`Get-MpThreatDetection`) and the published hash of the test file | n/a | Checked (2026-12-03): one detection of two files, each with the path, threat, threat ID and time Defender itself reports, and a SHA-256 of the removed file equal to the EICAR test file's published hash |
| `thumbnail_cache`, `icon_cache` | none run here. Checked against a separate reading of the same files | n/a | Checked (2026-12-03): 37,364 records in copies of the cache files were read a second way, and every one is in the results with the same identifier, width, height, size and SHA-256. `IconCache.db` was walked to its last byte, 281 paths in three lists |
| `browser_bookmarks` | none run here. Checked against a separate reading of the same files | n/a | See the entry below |
| `browser_sessions` | none run here. Checked against a separate reading of the same files | n/a | See the entry below |
| `shim_databases` | Velociraptor (`Windows.Sys.AppcompatShims`) | 6 of 6 | **At parity** (2026-12-03): 6 of 6 programs, every value equal: the database each is recorded against, its path, description and type, and when it was installed. Velociraptor reads the registry's record only; what a database holds has nothing to be compared with |
| `task_cache` | RECmd, its plugin for the task cache | 16 of 16 | **At parity** (2026-12-03): 302 of 302 tasks, every value equal. RECmd could not read one task's actions; Forensickle reads them. 37 entries are tasks only the tree names, which RECmd does not report |
| `firewall_rules` | RECmd, its plugin for firewall rules | 11 of 11 | **At parity** (2026-12-03): 1,134 of 1,134 rules. RECmd's rows carry no rule ID, so a rule is matched on every column it reports. Profile settings and three stores of rules RECmd does not read are not compared |
| `rdp_connections` | RECmd, its plugin for the remote desktop client | 7 of 7 | **At parity** (2026-12-03): 1 of 1 machine, every value equal. The test machine has one |
| `typed_urls` | RECmd, its plugin for typed URLs | 6 of 6 | **At parity** (2026-12-03): 4 of 4 addresses. None has a time kept for it on the test machine, so times were not compared |
| `office_mru` | RECmd, its plugin for Office's recent documents | 7 of 7 | **At parity** (2026-12-03): 222 of 222 entries, every value equal, with 198 last-opened and 16 last-closed times. RECmd writes each entry of an account's list twice; its repeats are counted once. Templates and reading locations are not compared |
| `office_trusted_documents` | RECmd, its plugin for Office's trusted documents | 7 of 7 | **At parity** (2026-12-03): 24 of 24 documents, every value equal. Trusted folders are not compared |
| `archiver_history` | RECmd has plugins for 7-Zip and WinRAR | n/a | Not compared: none of the three archivers is installed on the test machine. Tested on made-up data only |
| `browser_cookies` | SQLECmd, its maps for Chromium and Firefox cookies | 13 of 13 and 10 of 10 | **At parity** (2026-12-03) on both: 8,427 of 8,427 Chromium cookies and 248 of 248 Firefox cookies, every value equal |
| `browser_autofill` | SQLECmd, its maps for Chromium and Firefox form entries | 8 of 8 (Firefox) | **At parity** (2026-12-03) for Firefox: 7 of 7. Chromium not compared: SQLECmd's map does not recognise the current database and returned nothing; Forensickle read 398 entries |
| `browser_extensions` | Velociraptor (`Windows.Applications.Chrome.Extensions`) | 10 of 10 | **At parity** (2026-12-03): 16 of 16 extensions of Chrome, Edge and Brave, every value equal. Opera's and Firefox's, and what each profile's settings say, are not compared |
| `local_accounts` | RECmd, its plugin for the accounts in the SAM hive | 28 of 28 | **At parity** (2026-12-03): 8 of 8 accounts, every value equal: names, times, counts, flags, groups and what is kept for resetting a password |
| `registry_system` | RECmd, with this project's batch file for every key of a hive | 6 of 6 | **At parity** (2026-12-03): 911,847 of 911,855 keys and values matched, every key's time equal and 99.9% of values. The 8 not matched are values taken off a key, which the reference lists as present and Forensickle marks deleted. Device properties and what either tool recovers of deleted keys are set aside |
| `registry_user` | RECmd, with this project's batch file for every key of a hive | 6 of 6 | **At parity** (2026-12-03): 93,058 of 93,062 keys and values matched, every key's time and type equal and 99.8% of values. The values that differ are text the reference gives past its end, and values larger than 4 KiB |
| `handles` | Velociraptor, Windows.System.Handles (files, sections, keys) | 6 of 6 | **At parity** (2026-12-02): 26,955 of the reference's 27,017 handles matched, names equal on all but 2 of 23,375 (both pipes that gave no name in time); the rest opened or closed between the two runs. Forensickle listed 2,583 more of those three kinds |
| `net_sessions` | Velociraptor, given this project's one-line query of Windows' SMB management class | 3 of 3 | **At parity** (2026-12-02), on one session made from the machine to itself. Open files not compared, and none were open |
| `network_history` | RECmd, KnownNetworks plugin, for the networks in the hive | 9 of 9 | **At parity** (2026-12-02): 2 networks, every value |
| `local_groups` | RECmd, its plugin for the groups in the SAM hive | 3 of 3 | **At parity** (2026-12-05): 22 of 22 groups, every comment and every list of members equal |
| `network_interfaces` | RECmd, its plugin for network settings | 11 of 11 | **At parity** (2026-12-05): 8 of 8 interfaces, every address, DHCP value and lease time equal |
| `network_adapters` | RECmd, its plugin for network adapters | 7 of 7 | **At parity** (2026-12-05): 15 of 15 adapters, every driver's description, date, version and provider equal |
| `user_profiles` | RECmd, its plugin for the list of profiles | 5 of 5 | **At parity** (2026-12-05): 5 of 5 profiles, every path and time equal |
| `recent_apps` | RECmd, with this project's batch file for the key | n/a | Nothing to compare (2026-12-05): neither tool found the key in any of the test machine's four user hives. Windows 10 stopped writing it after its early builds. Tested on made-up data only |
| `security_settings` | RECmd, with this project's batch file for the keys | 6 of 6 | **At parity** (2026-12-05): 53 of 53 values, every type, value and time equal |
| `program_hijacks` | RECmd, with this project's batch file for the keys | 6 of 6 | **At parity** (2026-12-05): 1 of 1 value. None of the places held a debugger, a monitor or an AutoRun on the test machine; those are tested on made-up data only |
| `port_proxy` | RECmd, with this project's batch file for the key | n/a | Nothing to compare (2026-12-05): the key is there on the test machine with no rules in it. Tested on made-up data only |
| `logging_settings` | RECmd, with this project's batch file for the keys | 4 of 4 | **At parity** (2026-12-05): 2,296 of 2,296 channels, providers and providers' filters, every Enabled value and time equal |
| `sysinternals_tools`, `ssh_clients`, `mapped_drives` | RECmd, with this project's batch files for the keys | n/a | Nothing to compare (2026-12-05): neither tool found any on the test machine. Tested on made-up data only |
| `feature_usage` | RECmd, its FeatureUsage plugin | every column | **At parity** (2026-12-06): 167 of 167 counts, every count and group equal |
| `jumplist_data` | RECmd, its JumplistData plugin | every column | **At parity** (2026-12-06): 87 of 87, every time equal |
| `taskbar_pins` | RECmd, its Taskband plugin | n/a | Not compared (2026-12-06): the plugin writes nothing for the Windows 11 layout. Read whole on the test machine (18 pins, every byte of the value accounted for) and checked by eye against its taskbar: the same pins, in the same order |
| `app_paths` | RECmd, its AppPaths plugin | every column | **At parity** (2026-12-06): 68 of 68, including two keys recovered after deletion; every value equal |
| `app_compat_flags` | RECmd, its AppCompatFlags2 plugin (users' lists) and AppCompatFlags plugin (CIT) | every column | **At parity** (2026-12-06) on the users' lists: 352 of 352. The test machine has no CIT key: nothing to compare. Tested on made-up data only |
| `radar_heap_leaks` | RECmd, its RADAR plugin | every column | **At parity** (2026-12-06): 51 of 51, every program, list and time equal |
| `file_extensions` | RECmd, its FileExts plugin | every column | **At parity** (2026-12-06): 362 of 362 extensions, every list and choice equal |
| `desktop_icons` | RECmd, its IconLayouts plugin | every column | **At parity** (2026-12-06): 33 of 33 icons, every text as stored equal. Each icon's place on the grid is Forensickle's own |
| `taskflow_activities` | RECmd, its TaskFlowShellActivities plugin | n/a | Nothing to compare (2026-12-06): the key is not there on the test machine, which runs Windows 11. Tested on made-up data only |
| `scsi_devices` | RECmd, its SCSI plugin | 10 of 12 | **At parity** (2026-12-06): 8 of 8 disks, every compared value equal. The disk identifier and first-seen time are not compared: the plugin gives every disk of a model the first one's (see below) |
| `swd_devices` | RECmd, its SWD plugin | every column | **At parity** (2026-12-06): 67 of 67 devices, one of them deleted, every value equal |
| `bluetooth_devices` | RECmd, its Bluetooth plugin | n/a | Nothing to compare (2026-12-06): no device is paired with the test machine. Tested on made-up data only |
| `device_interfaces` | RECmd, its DeviceClasses plugin | every column | **At parity** (2026-12-07): 104 of 104 interfaces, every value equal, among them a volume whose key had been removed, which the reference lists as present and Forensickle marks deleted |
| `volume_info_cache` | RECmd, its VolumeInfoCache plugin | every column | **At parity** (2026-12-06): 6 of 6 drive letters, every value equal |
| `installer_products` | RECmd, its Products plugin | every column | **At parity** (2026-12-06): 165 of 165 installed products and 154 of 154 advertised ones, every value equal. The products in each user's own hive are Forensickle's own |
| `packaged_apps` | RECmd, its WindowsApp plugin | n/a | Nothing to compare (2026-12-06): the plugin reads the packages listed under `Families`, and the test machine, which runs Windows 11, has no such key. Forensickle reported 293 packages from `Packages`. The install time is tested on made-up data only |
| `app_settings` | RECmd, its ApplicationSettingsContainer plugin | every column | **At parity** (2026-12-06): 952 of 952 values in 27 settings hives, every value, type and time equal, among them 6 that had been deleted (see below) |
| `adobe_recent_files`, `adobe_trusted_sites` | RECmd, its Adobe and AdobeTrustManager plugins | n/a | Nothing to compare (2026-12-06): neither key is on the test machine. Tested on made-up data only |
| `ares` | RECmd, its Ares plugin | n/a | Nothing to compare (2026-12-06): the program is not on the test machine. Tested on made-up data only |
| `amcache_mare` | RECmd, its Mare plugin | every column | **At parity** (2026-12-06): 397 of 397 keys, every value equal |
| `syscache` | RECmd, its SyscacheObjectTable plugin | n/a | Not compared: Windows 7 and Server 2008 R2 keep the hive, and no such machine has been tested. Tested on made-up data only |
| `cryptnet_url_cache` | Velociraptor, Windows.Forensics.CertUtil | 5 of 5 | **At parity** (2026-12-06): 107 of 107 records, every value equal. Forensickle reported 254 in five profiles: the rest are addresses of certificate authorities, which the reference leaves out. The version and signature of a downloaded program are the reference's own |
| `notepad_tabs` | Velociraptor, Windows.Forensics.NotepadParser | 4 of 4 | **At parity** (2026-12-06) on the one tab the test machine has, and only on the file it names: the tab holds no text. The reference read past the end of that file (see below). Text, times and changes are tested on made-up data only |
| `notepad_windows` | Velociraptor, Windows.Forensics.NotepadParser | n/a | Nothing to compare (2026-12-06): the test machine has no window file. Tested on made-up data only |
| `cbs_log` | Velociraptor, Windows.Forensics.CBS | every column | **At parity** (2026-12-06): 270 of 270 feature changes and the 1 package change, every value equal |
| `dism_log` | Velociraptor, Windows.Forensics.CBS | every column | **At parity** (2026-12-06) on the 1 operation that changes anything. Forensickle also reported 35 calls that only read, which the reference leaves out unless asked |
| `partition_table` | Velociraptor, Windows.Forensics.PartitionTable | 2 of 6 | **At parity** (2026-12-06) on the first disk, the only one the reference reads: 4 of 4 partitions at the same place, every name equal. Forensickle reported 11 partitions on five disks, one of them with 4,096-byte sectors and two with an MBR. The reference's size in words, guess at the contents and list of the top folder are not compared |
| `bitlocker_volumes` | Velociraptor, Windows.Forensics.BitLocker | 8 of 8 | **At parity** (2026-12-06): 6 of 6 volumes, every value equal. None of the six is encrypted, so only the answers for a volume BitLocker was never set up on have been compared |
| `bitlocker_policy` | Velociraptor, Windows.Forensics.BitLocker | n/a | Nothing to compare (2026-12-06): the test machine has no value directly under either key, which is all the reference reads. Forensickle reported 8 values from the keys below. Tested on made-up data only |
| `outlook_data_files` | none | n/a | No reference lists these files, and the test machine has none. Tested on made-up data only |
| `network_interfaces` | Velociraptor, Windows.Sys.Interfaces | 6 of 6 | **At parity** (2026-12-06): 3 of 3 adapters, every value equal. The reference reads the adapters ipconfig prints as Ethernet adapters; Forensickle reported 47, most of them hidden or not present |
| `shares` | Velociraptor, Windows.System.Shares | 6 of 6 | **At parity** (2026-12-06): 6 of 6 shares, every value equal. No share on the test machine has a limit or an install date to compare |
| `physical_disks` | Velociraptor, Windows.Sys.DiskInfo | 7 of 7 | **At parity** (2026-12-06): 5 of 5 disks, every value equal |
| `process_modules` | Velociraptor, Windows.System.DLLs | 2 of 2 | **At parity** (2026-12-06): 21,327 of 21,354 modules in the same process at the same place, every name equal. The 27 not matched belong to the reference tool's own process and to processes that started or loaded something between the two runs |
| `audit_policy` | Velociraptor, Windows.System.AuditPolicy | 2 of 2 | **At parity** (2026-12-06): 60 of 60 subcategories, every setting equal |
| `certificate_stores` | Velociraptor, Windows.System.RootCAStore | 2 of 2 | **At parity** (2026-12-06) on the machine's trusted roots, which is what was matched: 12 of 12 certificates, every name and time equal. Forensickle read 82 certificates in ten stores with none it could not parse. What each certificate says (subject, issuer, dates, uses) is not compared: the reference gives it as one object |
| `windows_notifications` | SQLECmd, its map for notifications | 23 of 23 | **At parity** (2026-12-06): 162 of 162 notifications, every value equal. SQLECmd writes a payload as the digits of its bytes and handler times month first; both are read as what they stand for. Forensickle also gives the words shown, picked out of the payload |
| `notification_handlers` | SQLECmd, its map for push channels | 7 of 7 | **At parity** (2026-12-06): 6 of 6 apps with a push channel, every value equal. Forensickle lists every app that may notify, 315 in all |
| `update_store` | SQLECmd, its map for Windows Update's store | 9 of 9 | **At parity** (2026-12-06): 674 of 674 updates, every value equal. The first run gave no time for any: the database keeps it as a number written in text, which is read now |
| `sticky_notes`, `photos_items`, `photos_folders` | SQLECmd, its maps for Sticky Notes and Photos | n/a | Nothing to compare (2026-12-06): the test machine has neither database. Tested on made-up data only, with columns named as SQLECmd's maps name them |
| `phone_link_messages`, `phone_link_subscriptions`, `phone_link_contacts`, `phone_link_notifications`, `phone_link_photos`, `phone_link_apps` | SQLECmd, its five maps for Phone Link | n/a | Nothing to compare (2026-12-06): no phone is linked to the test machine. Tested on made-up data only, with columns named as SQLECmd's maps name them. Contacts are given one entry to a contact with lists of numbers and addresses, where SQLECmd writes a row for each combination, and have no comparison written |
| `diagnostic_data_events` | SQLECmd, its two maps for EventTranscript.db | n/a | Not compared (2026-12-06): the test machine has no such database, and SQLECmd's rows carry nothing to match one event with another. Tested on made-up data only |
| `browser_addresses` | SQLECmd, its map for Chromium's saved addresses | n/a | Nothing to compare (2026-12-06): SQLECmd's map reads tables the browsers stopped using in 2023 and returned nothing. Checked against the databases themselves, read with SQLite: 3 of 3 addresses, in two Chrome profiles. The names of an address's numbered parts are Forensickle's own; a part with a number not known is given with the number alone |
| `browser_payment_cards`, `edge_collections`, `edge_navigation_history` | SQLECmd, its maps for each | n/a | Nothing to compare (2026-12-06): the tables are empty on the test machine, and both tools report nothing. Tested on made-up data only |
| `browser_media_history`, `edge_history_screenshots` | SQLECmd, its maps for each | n/a | Nothing to compare (2026-12-06): no browser on the test machine has a Media History file, and its Edge keeps no pictures of pages. Tested on made-up data only |
| `applet_history` | Autopsy, Recent Documents | n/a | **At parity** (2026-12-06): the 4 consoles and the Registry Editor's last key that Autopsy reported are all there. See Against Autopsy |
| `claude_code_messages`, `claude_code_sessions`, `claude_code_history` | The files themselves, read a second time by `parity/check_ai_tools.py`, and a second reader's totals | n/a | **Agrees with the files** (2026-12-06): 39,577 of 39,577 lines of 31 transcripts each have an entry with the same kind, time, session, role, who the line is from, model, text, commands, files named and tool calls and results; all 31 sessions' counts, token sums and times, 21 of them helper sessions; 507 of 507 typed requests. Five versions of Claude Code (2.1.319 to 2.1.337), run from VS Code and from a terminal. No other tool reads these, and the check is by the same hand as the parser, so it cannot catch a misunderstanding of what a field means. A second reading, written separately, did: see "The AI tool artifacts, a second reader" below |
| `codex_events`, `codex_sessions`, `codex_history` | The files themselves, as above | n/a | **Agrees with the files** (2026-12-06): 3,296 of 3,296 lines of 11 session files, with the same kind, item type, time, text, tool name, output, command and exit code, and whether the program wrote the line as the user; all 11 sessions' counts and times; 5 of 5 typed requests. Four versions of Codex (0.119 to 0.174), run from VS Code and from a terminal. The same caution applies |
| The AI tool artifacts, a second reader | Totals counted from the same files by scripts written separately from the parser and from the check above, on a package of 30 transcripts and 10 Codex sessions | n/a | **Agrees, after corrections** (2026-12-06). The first reading agreed with the files line for line and was still wrong in what some counts meant: lines the program writes as the user (tool results, notifications, summaries) were counted as requests, 973 for about 565; a reply written over several lines was counted once a line, 9,111 for 4,470; stored copies of what was sent to the service were read as turns, which raised the counts of tool calls and commands; a helper's session did not name its parent; an older Codex, which records no end of a command, showed no commands run; and the newest Codex's requests and replies were not read. All are corrected, and the check above now holds those rules. On the same package the two readings then agree on every total the second reader gave: 558 typed requests, 7 slash commands, 7 turns of attachments only, 280 notifications, 81 notices, 21 summaries, 21 helper tasks, 5 outputs of commands, the output tokens, and 680 Codex commands. Two differences are left, both meant. Requests typed while the program was busy: 68 for its 62, since 6 have the same words as a typed line in the same file and nothing in the file says whether they are the same request; they are counted on their own in `queued_prompts` and not added to `user_prompts`. Replies: 4,469 for its 4,470, since one is an error from the service written as a reply, which is marked as that and not counted |
| `codex_threads`, `codex_turns`, `codex_logs` | Codex's databases, read by SQLite itself from the copies kept in the package, in `parity/check_ai_tools.py` | n/a | **Agrees with the databases** (2026-12-06): 10 of 10 sessions in every column given, with the session that started each helper; 43 of 43 turns, with how many items each has; 5,972 of 5,972 log lines. The parser reads the database files with Forensickle's own reader, and the check with SQLite, so the two share no code. Codex's tables of goals, memories, queued requests, projects and attachments were empty and are not read The address of a session's repository (`git_origin_url`) was for a time given without any name or token written in it; since 2026-12-07 it is given as stored, and agrees with the database (2026-12-08): 11 of 11 |
| `claude_code_file_history` | The kept copies and transcripts, read again by the same script | n/a | **Agrees with the files** (2026-12-06): 589 of 589 copies have the size and SHA-256 of the file kept, the manifest's hash, and the file, version and time the transcript gives for them. 386 copies a transcript names are not there, all of one long session that still has 522; they are reported as missing, and why they are gone is not established. 467 files are recorded at some version with no copy and have one entry each. The check is by the same hand as the parser |
| `claude_code_tool_results` | The kept outputs and transcripts, as above | n/a | **Agrees with the files** (2026-12-06): 14 of 14 outputs, 13 of text and one PDF, have the size, SHA-256 and words of the file kept, and each is named by a line of its session's transcript; for the 5 a line records by path, the call and the size recorded agree. The first reading joined none of them, because the artifact was given its files one at a time; it is now given them together |
| `claude_code_running_sessions` | The kept files, as above | n/a | **Agrees with the files** (2026-12-06): 3 of 3 in every field. Three small files beside them, named by a process id and 64 hexadecimal digits, are not read: what they hold is not known |
| `codex_turn_items`, `codex_session_names`, `codex_sandbox_logs` | The database read by SQLite itself, and the kept files read again, in `parity/check_ai_tools.py` | n/a | **Agrees** (2026-12-06): 562 of 562 items with the item whole, its words and, for the 326 that are commands, the command, folder, exit code, duration, state and output; 10 of 10 session names; 3,176 of 3,176 lines of 14 sandbox logs. 1,482 of those lines begin with a date and time in a square bracket, which says no zone and is given as written and not made a UTC time; the others are the rest of a line before them |
| `claude_code_memory`, `claude_code_helpers`, `claude_code_plans` | The kept files, read again by the same script | n/a | **Agrees with the files** (2026-12-06): 488 of 488 notes of 25 projects with the size, SHA-256 and words of the file kept and what each says of itself at its head; 21 of 21 helper files in every field, each naming the call that started the helper; 1 of 1 plan |
| `claude_code_settings_files` | The kept files, read again by `parity/check_ai_tools.py` | n/a | Checked (2026-12-06) as the artifact then was, hashed and not read: 7 of 7 files, 5 dated copies of the settings and 2 saved shell environments, had the hash the manifest records. Since 2026-12-07 each file is kept and given whole. **Agrees with the files** (2026-12-08): 8 of 8 in size, SHA-256 (the manifest's and the kept file's), whether it is text and its words |
| `claude_desktop_messages`, `claude_desktop_transcripts` | The kept files, read again by `parity/check_ai_tools.py`, and the app's two records of each session set against each other | n/a | **Agrees with the files** (2026-12-07): 17,277 of 17,277 lines of 61 files, and all 61 summaries. The app keeps each agent session twice, as its own record (`audit.jsonl`) and as a Claude Code transcript in the session's folder, with a file to each helper. The first reading, by the rules made for Claude Code, counted 36 requests typed in one session's record where its transcript has 14: the app's record writes each request a second time marked as a replay, writes what a helper was asked as a request, and marks requests it made up. Those are now `replay`, `helper_task` and `notice`. With that, the two records give the same count of requests typed in all 17 sessions that have both. Replies, tool calls and commands are the same in 7; in 5 the app's record holds the helpers' work as well, which the transcript keeps in the helpers' files, and in the other 5 the two differ by one or two replies, for a reason not established. A session being kept twice, summaries added across files count it twice |
| `claude_desktop_sessions` | The kept files, read again by `parity/check_ai_tools.py` | n/a | **Agreed with the files** (2026-12-07) as the artifact then was: 17 of 17 in every field then given, and each names a session that a kept record is of. Since 2026-12-07 the files are kept; the instructions a session ran under are given as stored, with their length and SHA-256; addresses and connectors are given as stored; and every other field of the file is given, whatever it is named. **Agrees with the files** (2026-12-08): 17 of 17 in every field, those among them |
| `claude_desktop_logs` | The kept files, as above | n/a | **Agrees with the files** (2026-12-07): 639,448 of 639,448 lines of 25 logs from three folders, with the time each begins with, its level and the part of the app that wrote it. The logs say no zone, so the time is given as written |
| `claude_desktop_scheduled_tasks`, `claude_desktop_pending_uploads` | The kept files, as above | n/a | **Agrees with the files** (2026-12-07): 8 of 8 tasks' instructions with size, SHA-256, words and heading; 17 of 17 uploads with size, SHA-256 and the id and time in the name. The app's list of tasks was found in two files and was empty in both, so a reading of a task in that list has been checked on made-up data only |
| `claude_code_connector_logs` | The kept files, as above | n/a | **Agrees with the files** (2026-12-07): 13,974 of 13,974 lines of 1,652 logs |
| `ollama_messages`, `ollama_settings` | Ollama's database, read by SQLite itself from the copy kept in the package, in `parity/check_ai_tools.py` | n/a | **Agrees with the database** (2026-12-07): 6 of 6 messages of one conversation and a conversation with nothing said, in every column; the one row of settings and the account. The first reading gave no time for any message and nothing for one setting. The table's definition has comments in it (`remote TEXT, -- deprecated`), and Forensickle's reader, which takes the names of columns from the definition, took a comment for the name of the column after it, so that column could not be found and was given as empty. The reader now leaves comments out. It is the reader every SQLite artifact uses. No message on the machine had a tool call or a file sent with it, so those are checked on made-up data only |
| `ollama_history`, `ollama_models`, `ollama_logs` | The kept files, read again by the same script | n/a | **Agrees with the files** (2026-12-07): 4 of 4 lines typed; 2 of 2 records of a model fetched, with its parts and their sizes; 605 of 605 log lines, of which the server's lines for requests made of it give the time as written, the address, the method, the path and the outcome. Lines a model's own code writes into the server's log say no time and are given as written |
| `antigravity_steps`, `antigravity_history`, `antigravity_step_outputs`, `antigravity_logs`, `antigravity_settings` | The kept files, read again by `parity/check_ai_tools.py` | n/a | **Agrees with the files** (2026-12-07), on one conversation of three requests: 27 of 27 steps, read from the transcript in full and not a second time from the one cut short, with the 4 commands and 5 paths its tool calls name; 4 of 4 lines typed; 7 of 7 step outputs with size, SHA-256 and words; 509 of 509 log lines, 506 of them in the log's own form and 3 that are not, given as written; 4 of 4 settings files in what such a file has been seen to hold, with nothing else in them to name. Since 2026-12-07 the settings files are kept and given as stored, and agree with the kept files (2026-12-08): 4 of 4 in their content. The commands and paths are taken from the two names seen for them in that conversation's tool calls (`CommandLine`, `Path`); a tool that names them otherwise has them in `tool_calls` only. One conversation is little to go on |
| `antigravity_conversations` | The database read by SQLite itself | n/a | **Agrees with the database** (2026-12-07): 1 of 1 conversation in every column that is not packed data, with both its times. The database Antigravity keeps for each conversation holds its steps packed and is not read |
| `grok_build_transcripts`, `grok_build_tool_outputs`, `grok_build_workspaces` | The kept files, read again by `parity/check_ai_tools.py` | n/a | **Agrees with the files** (2026-12-07), on one conversation: 18 of 18 transcript lines with their words, tool calls, commands and paths; 1 of 1 tool output with size, SHA-256 and words; 1 of 1 workspace. The commands and paths are taken from the two names seen for them in that conversation's tool calls (`command`, `path`) |
| `grok_build_ai_code` | The database read by SQLite itself from the copy kept in the package | n/a | **Agrees with the database** (2026-12-07): 7 of 7 pieces of code noted, in every column. The table of deleted files was empty |
| `grok_build_conversations`, `grok_build_messages` | The editor's own database, read by SQLite itself: the kept copy, or where it is on the machine with `--live` | n/a | **Agrees with the database** (2026-12-07), read where it was on the machine with the editor closed from collection to check: 6 of 6 conversations in every field then given. Since 2026-12-07 the database is kept, and a conversation's other fields, its two keys among them, are given as stored in `other`: read again from the kept copy (2026-12-08), 6 of 6 conversations agree in every field, `other` among them, and 33 of 33 messages. As first checked: 33 of 33 messages and parts of messages, with times, model, tokens and each tool call's arguments, result and error. That a message numbered 1 is the user's and 2 the model's is an inference, set against the agent's transcript, a separate file: every message the database has as the user's is in the transcript as the user's, for the one conversation that is in both |
| `copilot_cli_events`, `copilot_cli_sessions`, `copilot_cli_checkpoints`, `copilot_cli_logs` | The kept files, read again by `parity/check_ai_tools.py` | n/a | **Agrees with the files** (2026-12-07), on two sessions held from VS Code: 3,118 of 3,118 events of 16 kinds, every one with its time, and with the 288 commands and 474 paths among what tools were given; both sessions, with what their files say of them and what their events add up to; 5 of 5 checkpoints with size, SHA-256 and words; 126 of 126 log lines of 26 logs. An event's packed and bulky parts (encrypted reasoning, telemetry) are named in `other_fields` and left in the file |
| `copilot_cli_todos`, `copilot_cli_store` | The databases read by SQLite itself from the copies kept in the package | n/a | **Agrees with the databases** (2026-12-07): 6 of 6 tasks; 1 of 1 session and 7 of 7 turns of the index, each turn with its time. The index holds one of the two sessions. A task's times are given as stored, since the database does not say what zone they are in |
| `ai_tool_credentials` | The kept files, read again by `parity/check_ai_tools.py` | n/a | Checked (2026-12-06) as the artifact then was, hashed and not read: 3 of 3 sign-in files reported with the SHA-256 the manifest records. Since 2026-12-07 each file is kept and given whole. **Agrees with the files** (2026-12-08): 5 of 5 in size, SHA-256 (the manifest's and the kept file's), whether it is text and its words |
| The AI tool artifacts, a data folder moved by a variable | A folder made for the purpose | n/a | Checked (2026-12-06): with `CODEX_HOME` naming a second folder holding a copy of the history file, `codex_history` read both, 10 entries from 2 files for 5 from 1, and nothing else changed. The variable was set in the agent's own environment. That the machine's and each signed-in account's settings are read was checked on a variable every account has: all three values came back, the accounts' as stored and not expanded. No account on the test machine has either variable set in its own settings |
| `wmi_persistence` | Velociraptor, Windows.Persistence.PermanentWMIEvents | 10 of 10 | **At parity** (2026-12-02), on the one subscription Windows ships with. No command-line or script consumer was there to compare |
| `wmi_repository` | none | n/a | No reference tool was run. Checked against `wmi_persistence` on the same machine (2026-12-24): the binding, filter and consumer of the one subscription Windows ships with, all 22 fields the two share equal and every property equal. All 2,567 objects the index lists, of every class, were read to their exact length. Nothing was in unused space on that machine, so reading records there is checked only by tests on a made-up repository |
| `bits_jobs` | Velociraptor, Windows.Forensics.BITS | 17 of 17 | **At parity** (2026-12-02): 92 of 93 job records matched with every value equal, and all 136 file records equal, the files checked by hand. The one job that differs had an error, and the reference reads its times from the wrong place |
| `defender_logs` | Velociraptor, Windows.Forensics.MPLog, its line rows | 10 of 10 | **At parity** (2026-12-02): all 6,832 lines of a known kind matched, kinds and times equal on every one. 28 differ where the reference misreads an empty program name. No detection was in the log, so threat names and hashes in lines were not compared. The detection file was checked against its own bytes, not a tool |
| `iis_logs` | none run | n/a | Not compared. Checked against a plain reading of the collected files (2026-12-02): 17 lines in two logs, every value equal |
| `windows_firewall_log` | none found | n/a | Not compared, and not yet run on a log with anything in it: the test machine's held only its heading |
| `av_logs` | none | n/a | Collected, not parsed: there are many products, each with its own formats, and none was installed to test against |
| `drivers` | Velociraptor, Windows.Sys.Drivers, its running drivers | 14 of 14 | **At parity** (2026-12-02): 198 of 201 running drivers matched, hashes and trust equal on every one. Two drivers signed twice differ in which signer is named: Windows gives the one it prefers, the reference the first in the file. The 3 not matched are services that share a file with one that was: every running driver's file is in the kernel's list |
| `environment_vars` | RECmd, with this project's batch file for the environment keys | 6 of 6 | **At parity** (2026-12-02): all 45 variables matched, every value, type and time equal, among them a removed variable the reference lists as present and Forensickle marks deleted. The reference does not look in the DEFAULT hive |
| `run_keys` | RECmd, with this project's batch file, on each hive | 6 of 6 | At parity on real output (2026-11-30), every compared value equal |
| `userassist` | RECmd, UserAssist plugin, on each user's hive | 8 of 8 | At parity on real output (2026-11-30): 297 of 297 records, every compared value equal |

How the two differ, by design:

- AmcacheParser writes `False` or `0` where the hive records no value (for
  `IsOsComponent`, `IsPeFile`, `Size`, `Usn`, `Language`). Forensickle reports
  nothing there. Those columns are compared only where the reference holds a
  real value.
- Windows sometimes stores a version string where the link date belongs (17
  of 4,000 on the test machine). AmcacheParser writes `0001-01-01` for those.
  Forensickle reports no `link_date` and keeps the stored text in
  `link_date_text`.
- AmcacheParser writes the key's last-write time to the second; Forensickle
  keeps the millisecond.
- `Sha256`, `Description` and `LongPathHash` were empty in every reference
  row, so they are covered but unproven. A registry value Forensickle does not
  name is kept under `other`, which was empty for every record.

- The same holds for `HiddenArp` and `InboxModernApp` on programs: the
  reference writes `False` where the hive has no value.
- AmcacheParser reports a driver binary's `DriverId` without its four leading
  zeros. Forensickle reports that as `sha1` and the stored value as
  `driver_id`.
- A date Windows stored wrongly is reported as no date, with the stored text
  kept under `other`. One program on the test machine has an install date of
  `35/19/2026`.

All seven Amcache artifacts work from one reading of the hive (see "Reading
once" in ARCHITECTURE.md).

Shimcache, and how it differs from AppCompatCacheParser:

- **Whether a file ran.** An entry's data is a list of numbered settings.
  Setting 0x100 with the value 1 marks a file Windows ran. Reading it that way
  agrees with AppCompatCacheParser on all 1,050 entries. Reading the last four
  bytes of the data, as the format is often described, was wrong for 2 of
  1,024 entries on the test machine: a different setting came last and
  happened to be 1.
- **Slack.** When the cache shrinks, the end of the longer cache it replaced
  stays in the unused space after it. Both tools recover whole entries from
  there (26 on the test machine). AppCompatCacheParser leaves out a recovered
  entry when the cache still holds one with the same path and time;
  Forensickle reports it, marked `repeats_cache_entry`, because its data can
  differ. There were 5.
- **More than the reference.** Forensickle also reports when the cache was
  last written to the hive, whether the control set is the current one, each
  entry's data, and whether the hive needed its transaction logs.
- **Hashes of the files named.** On the endpoint, the agent looks up each
  path an entry names and reports the file there now: size, modified time,
  created, accessed and record-changed times, MD5, SHA-1, SHA-256, and
  whether it still matches what the cache recorded.
  The same is done for Amcache file entries. AppCompatCacheParser and
  AmcacheParser work from the hive alone and report none of this.
- **Packaged apps.** For a Store app Windows records seven tab-separated
  values where the path would be. AppCompatCacheParser shows them as they
  are. Forensickle also reports them apart: package name, version,
  architecture, publisher ID and resource ID. On the test machine, 105 of the
  196 such entries give the full name of a package installed there, and 90 of
  the remaining 91 are another version of an installed package. The first
  value and a second version number are reported but not yet understood.
- **Whether a packaged app is still installed.** On the endpoint, the agent
  looks each packaged app up where Windows installs them
  (`Program Files\WindowsApps`, `Windows\SystemApps` and its `SxS` folder) and reports whether
  the exact version the cache names is installed now, the folder it is in,
  and every version of the same package that is installed. An entry whose
  version is gone while a newer one is present is an app that has been
  updated since it ran. For a version that is installed, the hashes are
  those of the package's `AppxManifest.xml`. Packages installed outside
  those folders are not found.
- Only the Windows 10 and 11 cache format is read. A cache in an older format
  is refused with an error.
- Only slack directly after the cache value is searched, not unallocated
  space elsewhere in the hive.

Services, and how it differs from RECmd's Services plugin:

- **Everything under `Services`, in every control set.** One entry for each
  key, whether or not it configures a service. RECmd writes Disabled and
  Adapter for a key with no Start or Type value; Forensickle reports nothing
  there, because the key says nothing.
- **Deleted records in other artifacts.** The same is done for the Amcache
  inventories, local accounts and the task cache (see the second machine
  under "How narrow the sample is"), with one difference: there a value of
  a deleted key is given only where its record and its data are both still
  unused space.
- **Deleted services.** Both tools look through the hive's free space for
  keys Windows has deleted and not yet written over. Forensickle marks each
  with `deleted`. Such a key's values were stored apart and may have been
  reused, so they are a lead: on the test machine one recovered service's
  image path is text from a firewall rule, in both tools.
- **The file that is the service.** `binary` is the service's own code as an
  ordinary path: the library for a service hosted in a shared process,
  otherwise the program or driver with quotes and arguments removed and the
  Windows folder filled in. On the endpoint the agent hashes it. RECmd
  reports the stored strings only.
- **A second start setting.** Some drivers have a `StartOverride` key that
  Windows uses in place of `Start`. Both are reported, so a boot-start driver
  that in practice loads on demand is not mistaken for one that loads at
  boot. RECmd reports `Start` alone.
- **What only the endpoint knows.** Whether each service is running and in
  which process, from the service manager; the words behind a name stored
  as a reference into a file; and, for the service's file and for the
  program hosting it, the four file times and three hashes. These are added
  on the endpoint and are empty when the hive is parsed anywhere else.
- **More of the key.** The account it runs as, what it depends on, delayed
  start, failure actions in words, its protection level, and the names of
  every value the key holds.
- **Two places for a ServiceDll.** A few services have one in their own key
  as well as in `Parameters`. RECmd writes both in one column; Forensickle
  reports them apart.
- RECmd's plugin also runs on `BTHPORT\Parameters\Services`, which is a list
  of Bluetooth profiles and not services. Forensickle does not report it.

USB devices and mounted devices, and how they differ from RECmd's plugins:

- **One record joined from three keys.** A storage device's entry carries
  its USB vendor and product numbers from `Enum\USB`, and the volumes and
  drive letters `MountedDevices` records for it. RECmd reports the three
  keys apart.
- **The serial number itself.** RECmd's SerialNumber is the name of the
  device's key, with the suffix Windows adds. Forensickle reports that as
  `instance_id`, the serial number apart, and whether it is the device's
  own or one Windows made up from the port, in which case the same device
  in another port appears as another device.
- **Each device's own disk identifier.** Where several devices share a
  make and model, RECmd repeats one device's DiskId for all of them.
  Forensickle reads each device's own, so that column is not compared.
- **Devices whose record is gone.** Deleted device keys are recovered from
  the hive's free space, and each `mounted_devices` entry that names a USB
  storage device says whether that device still has a record. A volume
  with no device behind it is a device whose history was removed or has
  aged out. On the test machine that was 10 of 19.
- **What each mounted value identifies**, apart from the bytes: a device's
  name, a partition's identifier, or a disk signature and offset.
- **The name shown and who mounted it.** A storage device's entry carries
  the name Windows showed for it, from the SOFTWARE hive's list of portable
  devices, and the users whose own hives record one of its volumes, with
  the latest time. Both sources are artifacts of their own as well:
  `portable_devices`, and `mount_points`, which also lists the drive
  letters and network shares each user has had mounted.
- Not read yet: the device setup log (`setupapi.dev.log`), and the volume
  labels the search index keeps (`VolumeInfoCache`).

Autostart registry keys, and how they differ from RECmd:

- **The program, not only the command.** `binary` is the program a value
  runs as an ordinary path, with a user's own folders filled in for a
  user's hive, and on the endpoint the agent hashes it.
- **Whether an entry is switched on.** Disabling an entry in Task Manager
  leaves it in Run and records the switch in another key, as binary data.
  Forensickle reads the switch and puts `enabled` and the time it was
  switched off on the entry itself. RECmd's batch output lists those
  values without showing what they hold, so their bytes are not compared.
- **More places.** Besides the Run keys: Active Setup's command for each
  component, the session manager's boot programs from the SYSTEM hive, and
  the hives of the built-in accounts (the system's own, LocalService and
  NetworkService), which hold Run keys like any user's.
- **Whose hive it is.** Each user's entries carry the profile folder and
  the account's SID, taken from the machine's own list of profiles.
- **Libraries run through rundll32.** `binary` names the library, since
  rundll32 itself says nothing.
- **Empty keys.** A key that is there and empty is reported, as RECmd does,
  because its time says when its last entry was added or taken out.
- Not recovered yet: a single value deleted from a key that still exists.
  Deleted keys are recovered; a deleted value leaves different traces.

UserAssist, and how it differs from RECmd's plugin:

- **The file, as a path.** RECmd shows a folder Windows knows by a name of
  its own (`{System}\mmc.exe`). Forensickle keeps the name as the registry
  holds it and reports the file apart as an ordinary path
  (`C:\Windows\System32\mmc.exe`), which on the endpoint the agent hashes.
- **Whose it is.** The profile folder and the account's SID.
- **Focus time to the millisecond**, where RECmd shows whole seconds.
- UserAssist records what was started through Explorer, not everything
  that ran. An entry outlives the file it names.

Installed software, and how it differs from RECmd's plugin:

- **Everything in the key.** RECmd reports eight values of each Uninstall
  key. Forensickle reports those, the other values Windows itself reads
  (size, version numbers, the commands that change or quietly remove a
  program, whether it is hidden from the list of programs, whether Windows
  Installer installed it) and keeps every remaining value by name.
- **The files, hashed.** The program the uninstall command runs and the
  file the icon comes from, which is very often the program itself, are
  reported as ordinary paths, and on the endpoint the agent hashes them.
- **Whose it is.** A program installed for one user carries the profile
  folder and the account's SID. 32-bit entries are marked.
- **Deleted keys are marked.** A key recovered from the hive's free space
  is an uninstalled program, or the earlier key of one since updated. On
  the test machine it was the previous version of a program updated two
  days before. RECmd lists such a key among the others; Forensickle marks
  it `deleted`.
- It is what installers registered, not everything on the disk.

Prefetch, and how it differs from PECmd:

- **The same reading of every file.** Run counts, all eight run times, the
  volumes, and every file and folder listed are equal on the 366 files of
  the test machine, as is which program path reproduces the file's hash.
  Windows 10 and 11 compress these files; Forensickle decompresses them
  with its own code, written from Microsoft's published format, and does
  not call Windows to do it, so a tenant on any system can read them.
- **The file's own times.** PECmd reads the times of whatever copy it is
  given. Forensickle records the times each prefetch file had on the
  endpoint when it was collected: created close to the first run, written
  close to the last.
- **Renamed files.** `name_matches` says whether a file is still named for
  the program and hash it holds inside.
- **Times to the millisecond**, where PECmd's CSV has whole seconds.
- **A damaged file is one entry with an error**, and whatever could be read
  from it; the other files are still reported.
- **The program, hashed.** Prefetch names a volume by its serial number,
  not a drive letter. On the endpoint the agent finds which drive that
  volume is and looks the program up there, so each entry carries the
  file's size, times and hashes as they are now. A program on a volume no
  longer attached is left without.
- The parser also reads the formats of Windows XP through 8.1. Those were
  checked against the sample files published with PECmd's own tests, not
  on a machine of that age.

The Master File Table, and how it differs from MFTECmd:

- **The same rows.** One for each name of each file and one for each
  alternate data stream, as MFTECmd writes them, so the two can be laid
  side by side. On the test machine's system drive (1,785,542 records) all
  1,816,226 rows are in both and every compared value is equal.
- **Written as it is read.** MFTECmd holds the whole table in memory.
  Forensickle goes through it twice, once for folder names and once for
  the records, writes each entry to the package as it goes, and holds only
  the folders.
- **Read from the running volume, once.** No driver, no shadow copy: the
  table is read from where it lies on the disk into a working copy beside
  the package, and the hash, the entries and the kept copy are all of that
  one reading.
- **Every row in the report.** The agent serves the report and hands the
  page its rows as they are asked for, searched and sorted.
- **Where a link points.** A symbolic link stores the target Windows
  follows and a second form to show. Forensickle reports the one Windows
  follows; MFTECmd reads whichever comes first in the record.
- **The path whole**, in `path`, with the drive it is on.
- The comparison is made on the same bytes: MFTECmd is given the copy
  Forensickle kept, and Forensickle's parser is run on that copy again.
- By default the comparison takes one record in eight. All sixteen slices
  of one-in-sixteen were also compared, which is every row.
- Not yet: the contents of small files kept inside their records, and
  entries recovered from the unused space of a record.
- `mft_data` reads every drive but the one Windows is on. A drive that is
  not formatted as NTFS has no file table and is noted, not counted as a
  failure.

`usn_journal_system` and `usn_journal_data` (the NTFS change journal) are
compared with MFTECmd on every record, with no sampling:

- **Only the part that holds anything is read.** The journal file on the
  machine compared was 14.8 GB long, of which the last 39.5 MB had contents.
  The rest has no place on the volume and is passed over; where the copy
  starts is in the manifest (`starts_at`) and the log. For every record,
  `usn` less `offset` came to exactly that figure.
- **Six fields MFTECmd does not report:** the kinds of change and the
  attributes in words as well as the number stored, the security
  identifier, who made the change where it was Windows or a sync service
  (`source_info`), the record's layout version and its length.
- **Counts for the report:** files created, deleted and renamed, taken from
  the record that closes each use of a file.
- The comparison is made on the same bytes, as for the file table.
- Not yet: the folder's path. A record names its folder by record number,
  to be looked up in `mft_system` or `mft_data`. MFTECmd fills the path
  only when it is also given the file table.
- Version 4 records (range tracking, off by default) carry no name. They
  are counted and not reported, which is also what MFTECmd does.
- `usn_journal_data` reads every drive but the one Windows is on. A drive
  with no journal is noted, not counted as a failure.

`ntfs_security` (`$Secure:$SDS`, the file permissions NTFS keeps) is
checked against Windows itself, on every descriptor of the system drive:

- **What each descriptor says.** Windows puts the stored bytes into SDDL;
  Windows reads Forensickle's SDDL back and puts that into SDDL the same
  way. The two must be the same (a Windows test in
  `forensickle-live/src/win_sddl_check.rs`). SDDL can say one thing more
  than one way, an account by its alias or by its full SID, so the
  comparison is of what is said, not of the wording.
- **Each entry checked twice over.** The hash NTFS stores with each
  descriptor is worked out again, and each entry is compared with the copy
  NTFS keeps of it. An entry whose own place is damaged is read from the
  copy, and says so.
- **In words too.** The owner, group, and each entry of the DACL and SACL
  are given in words: who, what they may do, what the entry applies to,
  and whether it was inherited. Accounts every Windows machine has are
  named; others are given by SID.
- **Conditions and attributes too.** An entry can carry a condition
  (Windows puts `WIN://SYSAPPID Contains "..."` on the folders of its own
  apps) or a resource attribute. Both are stored in a binary form and are
  put into SDDL like the rest. A descriptor any part of which cannot be
  read has an empty `sddl`, and `note` says why.
- **Against MFTECmd too**: every descriptor on four drives, by number,
  with its offset, hash, owner, group, flags and the count of entries in
  each list equal. Where a descriptor has no list, MFTECmd counts 0 and
  Forensickle leaves the count empty; the comparison takes them as equal.

`usn_journal_settings` (`$Extend\$UsnJrnl:$Max`) is checked against what
the file system says of its journal when asked (`FSCTL_QUERY_USN_JOURNAL`,
the same as `fsutil usn queryjournal`): maximum size, allocation delta,
journal identifier and lowest valid usn must all be equal. The identifier
is the time the journal was made, and is given as that time too.

`ntfs_boot` (`$Boot`) is compared with MFTECmd on each drive: every value
of the layout, and the serial number as stored. Forensickle also gives the
serial number as `vol` shows it and a hash of the boot code.

`ntfs_logfile` (`$LogFile`) is compared with MFTECmd, record by record by
LSN, on every value both give: the record's header and operations, the file
and attribute it changes, and the name, times, size and attributes its data
holds. Each tool says what a record does in its own words, which are not
compared. How the two find records is the same: from the start of each
page, following each run of records across pages, then any record header
whose LSN says it is where it is (left from an earlier pass round the log).
The cluster size, which the file a record changes is worked out from, is
the one that gives the file records written to the log the numbers they
carry. A change to a file's `$STANDARD_INFORMATION` times (what setting a
file's times back looks like) is said with the times before it.

`ntfs_indexes` (every folder's `$I30`) is checked against Windows: for five
folders of the Windows folder, the names the index has now are the names
Windows lists. MFTECmd reads only an `$I30` that has been taken out of one
folder, and there is no file for each folder in the package to give it,
so it is not run. What is found in an index's slack is checked as a name
must be (a length, a kind of name, characters a name can have, times
between 1980 and 2108) at every eight bytes, where entries start; MFTECmd
takes any run of three letters. A name found more than once in one folder's
slack is given once.

`event_logs` (every `.evtx` on the machine) is compared with EvtxECmd:

- **The same events.** All 510,531 events in the test machine's 270 logs,
  matched by log, chunk and record number, with every compared value equal.
  By default the comparison takes one event in eight; all of them were also
  compared.
- **Events from before a log wrapped.** A log of fixed size starts over at
  its oldest chunk when it is full. The events the new ones have not yet
  covered are still in the file, and are older than anything the log still
  counts as its own. Forensickle reads them and marks them `recovered`: 807
  on the test machine, 781 of them whole and 26 given with the reason they
  could not be read (the template they were written against is gone).
  EvtxECmd does not report them.
- **Every value under its own name**, in `data`. EvtxECmd's `MapDescription`,
  `UserName`, `RemoteHost`, `ExecutableInfo` and `PayloadData1` to `6` are
  not in the log: it fills them from its own maps, a file for each kind of
  event. Forensickle has no such labels yet.
- **Sixteen fields EvtxECmd does not report**, among them the task, opcode,
  version and qualifiers, the provider's identifier, the activity
  identifiers that tie one operation's events together, when the event was
  written as well as when it happened, and the message of an event that
  was forwarded with one.
- **A list is a list.** Where one value holds several strings, Windows shows
  one element for each; Forensickle does the same and EvtxECmd joins them
  with commas.
- The payload is compared on the letters and digits of each event's values,
  because the two tools nest, name and punctuate them differently.
- A record cut short by damage is an entry with an `error`, not a gap.
- Checked as well against a second, independent parser on 28 published
  sample logs (about 100,000 events).
- The text of an event's message is not in the log but in the program that
  logged it. The templates are collected from the endpoint
  (`event_message_catalog`) and each message is put together from them.

`scheduled_tasks` (the task files under `System32\Tasks`) is compared with
Velociraptor, there being no Zimmerman tool for them:

- **The same tasks.** All 288 on the test machine, in every folder under
  Tasks, with every compared value equal.
- **One entry for each action.** A task that runs three programs is three
  entries, so that each program is looked up and hashed. Velociraptor writes
  one row for a task; each task's first action is what is compared.
- **Every trigger, in full**, and the task's other settings. Velociraptor
  reports the first trigger's start time or state change.
- **The command as the file gives it.** Velociraptor's `Command` column is
  its own reading of it: lower case, quotes removed, and on some paths cut
  at a space. The comparison uses the command in the XML it returns with
  each row. Forensickle's reading of which program that is goes in `binary`.
- **The program on disk**: whether it is there, its size, times and hashes.
- Not yet: the signature of that program, which Velociraptor checks.
- The registry's copy of each task (`TaskCache`), which holds when it last
  ran and is where a task whose file was deleted can still be found, is an
  artifact of its own: `task_cache`.

`arp_cache` (the neighbour table, IPv4 and IPv6) is compared with
Velociraptor: the same 217 neighbours, with interface, address family,
hardware address and state equal on each. Velociraptor writes a neighbour
once for each address its interface has, so the first of each is compared.
Forensickle adds whether a neighbour is a router, whether Windows has marked
it unreachable, and how long ago it was last heard from. Velociraptor gives
the interface's own address and hardware address beside each neighbour,
which Forensickle does not.

The artifacts that record what a user did in Explorer (`bam`,
`typed_paths`, `word_wheel_query`, `mru_lists`, `shellbags`):

- **Whose it is.** Every entry carries the user and, where the machine's
  SOFTWARE hive is collected with it, the account's SID.
- **One time for a key, said as such.** The registry keeps when a key was
  last written, not when each value was. That time is given as `last_used`
  on the most recent entry of a list only, and left empty on the others.
- **`bam`**: the program is given as stored, by volume, and again with the
  drive letter that volume has on this machine, and the file is looked up
  and hashed. Every control set is read, and `dam` beside `bam`.
- **`mru_lists`** is six lists in one artifact; RECmd writes a table for
  each, and each is compared with its own. An entry of the Open and Save
  lists is stored as the steps to a file, each a copy of what the file
  system said of it then, so those entries carry the file's size, its
  times and its record in the file table: on the test machine 300 entries,
  which RECmd describes in a sentence in its `Details` column.
- **`shellbags`**: the same steps, for every folder a user opened. Compared
  with SBECmd on 1,933 folders, among them 183 inside zip files opened as
  folders. `first_opened` and `last_used` are what SBECmd calls
  FirstInteracted and LastInteracted.
- A place Windows knows by an identifier (a desktop folder, a control panel
  entry, a search) is named by the Zimmerman tools from a long table of
  identifiers. Forensickle names the common ones and gives the identifier
  for the rest. Those 89 shellbag rows are set aside, and a path is
  compared from the drive or server on.
- Not compared: SBECmd's `HasExplored`. How it is reached is not published.
  Forensickle reports whether a folder has saved view settings.
- Not yet read: eight items of one kind on the test machine (type 0x79, a
  "frequent places" view), the contents of archives other than zip, and
  phones and cameras. Each is reported by its type number, in its place.

Remote-control programs (`teamviewer`, `anydesk`):

- Each keeps a short list of connections and a long running log; every
  line of each is an entry, told apart by `record`.
- **TeamViewer**: connections made to the machine, each user's connections
  made from it, and the log. The lists are in UTC. The log is in local
  time and says how far that is from UTC each time TeamViewer starts; the
  times are put on UTC by that, and the local text is kept beside them. A
  log that never says is not guessed at.
- **AnyDesk**: each connection with how it was let in (accepted by
  someone at the machine, a password, a token, or refused), and the log.
  Where a log line names the other side, the address a connection came
  from, or the machine's own address as AnyDesk's servers saw it, that is
  given a field of its own: the list has no addresses, and the log is
  where they are.
- Each entry carries the times of the file it came from, since a list
  written to once says by its own times when the connection ended.
- Read from a real incoming connection to each. Not seen on real data: a
  TeamViewer connection made from the machine, an AnyDesk file transfer
  (whose lines are reported whole), and AnyDesk installed as a service,
  which keeps a second log under ProgramData.

OneDrive's logs (`onedrive_logs`):

- One entry for each line of each log, in every folder of logs OneDrive
  keeps: about 2.2 million on the test machine, from nine months, read in
  23 seconds. They are written to the package a line at a time.
- **Names are put back.** OneDrive encrypts the names of files and folders
  in its logs with a key it keeps beside them, one for each folder. The
  key is collected with the logs and the names decrypted: 442,508 of them
  on the test machine. Logs from before 2022, which swap names for words
  from a list, are read with the list; none were on the test machine to
  compare.
- **Text is found by its length.** A line's values are stored with no
  account of what kind each is. Forensickle takes for text what a length
  says is four or more ordinary characters, or two or three letters and
  digits. odl.py takes any run of four or more plain characters, which
  misses short values (the `GET` of a request, the `120` of a setting)
  unless what follows happens to be printable, and takes some bytes of
  numbers for text. Where the two differ on the test machine it is those
  two things; the comparison lists both.
- Not reported: values of one character, which cannot be told from a
  number, and numbers stored as bytes.
- The comparison has its own script, `parity/run_odl.py`: the logs are too
  many to hold at once, so they are compared a log at a time.
- Logs are also looked for where OneDrive kept them before Windows 10,
  under `Microsoft\Windows\OneDrive` and `Microsoft\Windows\SkyDrive`.

Cloud storage (`onedrive_files`, `google_drive_logs`):

- **OneDrive** keeps a database of everything it syncs. From it come each
  file and folder with its full path on the machine, its size, when it
  last changed, who created and last changed it, whether it is shared,
  and whether it was deleted here or on the server; each library with its
  web address and local folder; how often and when a file kept online was
  downloaded; and OneDrive's own record of recent operations with their
  result codes.
- **Google Drive** keeps two databases, one for files streamed from the
  cloud and one for folders mirrored to it. From them come each item with
  its path, type, size and times, whether it is owned, shared, starred or
  in the bin, when it arrived on this machine, whether it was deleted
  here, and where a downloaded file came from. Each line of Drive's
  running log is an entry too.
- Both databases are copied while in use, with the changes not yet written
  into them, and read from the copy.
- Both were checked against SQLite's own reading of the same files, value
  by value. That shows the files are read correctly. It does not show the
  meaning given to each column is right: that comes from published
  research and from the files on one test machine with one account each.
- Not reported: the contents of files Google Drive keeps in its cache, and
  rows deleted from either database.
- `dropbox_metadata` and `logmein` are collected and not parsed. Dropbox
  no longer has a free plan and LogMeIn no longer offers the product, so
  there were no files to write a parser against, and none was written
  from descriptions alone.

Remote Desktop's picture cache (`rdp_cache`):

- When a user connects out to another machine by Remote Desktop, Windows
  keeps small squares of what was on the screen. Each is an entry: where
  it is in the file, its size, its key, and whether it is blank.
- The pictures themselves are not drawn. The cache files are kept in the
  package when the profile asks for sources, and can be put together with
  tools made for it.
- The files' own times say when the user last connected out, which the
  event logs do not always keep.
- Read from a real connection in the current format (`.bin`). The older
  format (`.bmc`) is read from files the tests build, and not from a real
  one.

Open handles (`handles`):

- One entry for every handle of every process: the kind of object, its
  name where it has one, and for a handle to a process or thread, which
  process it is to. A file on a drive is also given as a drive path.
- To learn what a handle is to, it is copied into the collector for a
  moment and the copy asked. Nothing about the object or its owner is
  changed. The collector's own handles are left out.
- A process Windows protects does not allow that. Its handles are listed
  with their kind and no name, and say so.
- A file that is a pipe someone is waiting on never says its name. Each
  file is given a short time to answer and is listed without a name if it
  does not.
- Some kinds of handle cannot be copied at all (most are the kernel's
  own bookkeeping for event tracing). They are listed by kind, with no
  name.
- On the test machine: 183,282 handles in about 12 seconds, 55 files
  that gave no name in time.
- This is the moment of collection and nothing else. Compared with
  Velociraptor on files, sections and registry keys, with an allowance for
  the handles opened and closed between the two tools running.

Sessions (`net_sessions`):

- Each connection to this machine's shares: the machine and account it
  comes from, how long it has been connected and idle, and how many files
  it has open. Each file open over the network is an entry too.
- When a session began and was last active are counted back from the time
  of collection, to the second.
- Connections this machine has made to others are not here.
- Checked on one session, with nothing open. Open files are read from
  values the tests build, and not yet from a real one.

Networks (`network_history`):

- From the SOFTWARE hive: every network Windows keeps a profile of, of
  any kind, with when it was first and last connected and the hardware
  address of the gateway there.
- **Those two times are in the machine's local time as it was then**, and
  the hive does not say which zone that was. They are reported as written
  and named `_local`; they are not UTC like every other time.
- From the files Windows keeps for each wireless adapter: each saved
  Wi-Fi network, how it is secured, and whether it is joined without
  asking. The file's times say when it was saved.
- The saved key is never reported. The profile files, which hold it
  encrypted for the machine, are kept in the package when the profile
  asks for sources.
- Compared with RECmd on the networks from the hive. The profile files
  have no reference.
- A profile for a network the machine itself offered (a hotspot) is read
  the same way and marked `AP`.

WMI subscriptions (`wmi_persistence`, `wmi_repository`):

- Read through WMI itself, in every namespace under `ROOT`, where the
  reference tools look in one or two.
- One entry for each binding, with its filter's question and its
  consumer's command or script on the same row, and one for each filter,
  consumer and timer, bound or not.
- **`wmi_persistence` does not report a subscription that has been
  deleted.** Traces of one can remain in the repository's files, which
  `wmi_repository` reads without asking WMI. It gives the same objects in
  the same fields, and with them every record of a subscription class it
  finds in space no longer in use: in a page the map no longer lists, or
  in a listed page outside the records it lists. Each says whether an
  object in use has the same class and properties (an old copy) or none
  has (deleted, or changed since).
- A record found in unused space does not say which namespace it was in.
  It is given the namespace of the object in use it matches, and none
  otherwise. A record that runs past the end of its page is read from
  the bytes that follow in the file, which need not be its own.
- Only the layout Windows Vista and later write is read. A repository in
  the older layout is reported as an error. Objects held inside a
  property are not read.
- A machine whose WMI service is not running or is damaged reports
  nothing, and says why.

BITS jobs (`bits_jobs`):

- Each job and each file in the service's database, with the command a
  job runs when done, its owner, its state and its times.
- The database is searched whole as well as read through its tables, so
  earlier copies of a job and jobs since removed are reported where they
  are still in the file. `in_table` says which records are the current
  rows, and `job_exists` whether the job a record is of is still there,
  which is what the reference reports.
- A file is tied to its job only while both are in the tables: a file
  found by searching carries nothing that says whose it was.
- A record that lies across two pages of the database and is no longer in
  a table may be found cut short, with its later values empty.
- **A job that has had an error is read differently from the reference.**
  On the test machine the one such job's times lay 21 bytes on for the
  error, where the reference allows 25 and so reported the year 5089.
  That is one job on one machine: a job with two or more errors has not
  been seen, and for it whichever length puts a time where the job's
  creation time belongs is taken.
- What the service keeps about the error itself (what looks like its
  error code) is not reported.
- The layout of these records is not published. It is as worked out by
  others (Mandiant's BitsParser, ANSSI's bits_parser), and the times read
  are the three whose place is established: created, changed, expires.
- The older `qmgr0.dat` and `qmgr1.dat` (before Windows 10) are searched
  the same way, on files the tests build and not on a real one.

Defender's logs (`defender_logs`):

- Every line of the engine's running log (`MPLog`) is an entry, with its
  time. Twelve kinds of line whose layout is known have their parts set
  out: what made the engine scan and the file it spent longest on,
  detections, memory scans, blocked files, exclusions, and lookups.
  Every other line is kept as text.
- A line is taken to be of a kind by a mark in it, in a fixed order, as
  the reference does. A line that has the mark and does not fit the
  layout is given the kind and no parts.
- Three kinds of block that run over many lines are not put together:
  their lines are reported one by one.
- The file Defender keeps for each detection is read: the threat, what
  it was detected on, that file's hashes and size, when it was first
  seen, and the account and program involved.
- **That file's layout is not published, and no tool was run against
  it.** It was worked out from one detection on the test machine,
  alongside what others have written about it. A detection on something
  other than a file, or on several things, has been read only from files
  the tests build. Every value in the file is also reported in the order
  it stands in, and the times in it are given without saying which is
  which.
- These logs are large. The whole of each file is read at once.

Web server logs (`iis_logs`):

- Each request in each site's log is an entry, read by the list of
  columns that stands above it in the file, which can change part way
  through. A column with no field of its own is kept by name.
- The logs of the HTTP service beneath IIS (`HTTPERR`) are read the same
  way.
- Times are UTC, as these logs always are. Text the client sent is left
  as IIS wrote it, with `+` for a space.
- Only the W3C format is read, which is what IIS writes unless told
  otherwise. A site set to the older IIS or NCSA formats has its logs
  collected and reported as not readable.
- A site whose logs were moved from the usual folder is not found.

Firewall log (`windows_firewall_log`):

- Each connection the firewall logged is an entry. The firewall logs
  nothing unless logging has been turned on, which it is not by default.
- **Its times are the machine's local time** and the log does not say
  which zone. They are reported as written, in a field named
  `time_local`, and are not UTC.

Loaded drivers (`drivers`):

- What the kernel has loaded at the moment of collection, from the
  kernel's own list: each driver, the kernel itself and the libraries it
  loads. Which drivers are set to load is in `services`.
- Each file is hashed and its signature checked **as it is on disk at
  collection**, which is the file that was loaded only if it has not been
  replaced since.
- A driver that hides itself from the kernel's list is not found this
  way. Finding one takes a look at memory, which is not done.

Environment variables (`environment_vars`):

- The machine's variables from every control set of the SYSTEM hive, and
  each user's from their own hive, with what Windows set for their
  session.
- Values are as stored: a reference to another variable is not followed.
- **A variable that has been removed** is reported, marked `deleted`,
  while its record is still in the hive. What it was set to is read from
  space the hive no longer keeps, and may have been written over.
- This is what a new program is given. What a running program has made
  of its own copy is not shown.

Error reports (`wer_dumps`):

- One entry for each file Windows Error Reporting keeps: a report, the
  metadata beside a queued report, a memory dump, or anything else.
- **A report** gives the program, the file it ran from, when it failed,
  the library it failed in with the exception code, every library it had
  loaded, and the SHA-1 Windows recorded for the program where it did.
  Every other line of the report is kept under `other`, by its own name.
- **Metadata** gives the process, its parent, and the chain above it.
- **Dumps** are described by their first bytes (kind, and for a minidump
  when it was written) and not read into. They are kept in the package
  when the profile asks for sources, and can be large.
- Looked for under `ProgramData` and each user's profile (`ReportArchive`,
  `ReportQueue`, `Temp`), in each user's and the system account's
  `CrashDumps`, and in `Windows\Minidump`. `MEMORY.DMP`, a full dump of
  the machine's memory, is not collected.
- The names of a crash's values (`Fault Module Name`, `Exception Code`)
  are taken as Windows writes them in English. On a system in another
  language, if they differ, they are still under `signature` and the
  fields named for them are empty.
- Compared with Velociraptor on reports only. The metadata and dumps have
  no reference.
- On the test machine every metadata file was for a kernel event, which
  names no process. The process and its parents are read from files the
  tests build, and not yet from a real one.

`RecentFileCache.bcf` (`recentfilecache`):

- Each path in the file is an entry, in the file's order. The file is
  kept only by Windows 7, Server 2008 R2 and Windows 8.0.
- Read equal to RecentFileCacheParser on the two sample files that come
  with it. Not reported: whether the file's checksum is right.

Shadow copies (`volume_shadow_copies`):

- Lists the shadow copies the machine has: when each was made, the device
  it can be read through, the volume and drive it is a copy of, what made
  it, and its state. One more entry for each volume says how much space
  is set aside for copies and how much is used.
- **Nothing is read out of them.** Collecting earlier versions of hives
  and logs from each copy is not done.
- Read through WMI. The comparison asks Velociraptor for the same WMI
  class, so it checks how each value is reported and that no copy is
  dropped; it is not an independent count of the copies.

The NTFS log (`ntfs_logfile`):

- `$LogFile` is collected whole from the system drive and not parsed.
- Windows lets no one open this file, even to ask where it is. Where it
  lies on the volume is read from its own record in the file table, and
  its contents from there.
- For the same reason the file's own times are not recorded with it.

The ESE databases (`srum` and the eleven other `srum_` artifacts,
`windows_search_index`, `user_access_logging`, `ie_history`):

- **One reader for all of them.** Windows keeps these in its own database
  format (ESE). The agent has its own reader for it: small and large
  pages, values kept apart from their rows, compressed values, columns
  that hold several values. It reads a database as it is on disk and does
  not ask Windows to open it.
- **A database in use is behind, and is brought up to date.** Windows
  keeps the latest changes in log files beside the database until it next
  writes them in. The agent
  copies the database, then its logs, and has Windows' own `esentutl`
  replay the logs into a working copy, in a folder of its own that is
  removed afterwards. Nothing where Windows keeps the database is touched.
  The working copy is what is parsed; what is hashed and collected is the
  database and the logs as they were on disk. `collection.log` has the
  command, how long it took and what it said.
- On the test machine (2026-12-02) the WebCache database was in use: its
  7 log files were replayed in 0.1 s, the working copy came out clean and
  was read without error, and the working folder was gone afterwards. The
  SRUM database was not in use when copied, so it needed no recovery.
- SRUM is written to its database about once an hour; the hour in
  progress is in Windows' memory, not in the database or its logs, and no
  tool reading the files has it.
- If recovery fails (the copies are not taken at one instant, so it can),
  the database is read as it was copied, every row says `dirty`, and the
  artifact says that its newest rows may be missing. The same holds for a
  database parsed anywhere but on the Windows machine it came from, and
  for the search index of Windows 10 and before, which is read by the
  path that does not recover yet.
- **SRUM** is one artifact for each table Windows keeps (each "provider"),
  since each has its own columns. Programs and accounts are named from the
  database's own list, and the SOFTWARE hive is read with it for the name
  of each account's profile folder and of each Wi-Fi network, as SrumECmd
  does when given the hive. For the comparison SrumECmd is given the
  database, logs and hive that Forensickle kept, and replays the logs
  itself.
- The test machine has no Wi-Fi networks, so `profile_name` was never
  compared with a value in it. It is read by code that is tested.
- **The search index** is an ESE database through Windows 10 and a SQLite
  database on Windows 11. Both are read, and give the same entries: one
  for each indexed item, with the properties most often wanted as fields
  and every other property under `properties`. SIDR, the reference, sorts
  items into three reports and writes a chosen few properties of each from
  an ESE database; Forensickle writes them all from both. Two values SIDR
  picks out of an activity's address (a volume and an object identifier)
  are not picked out here: the address is reported whole.
- An index has an entry for every indexed file, so it is written to the
  package a line at a time, as the file table is.
- **User Access Logging** exists only on Windows Server. Every row of
  every table is reported, with each role named from the server's own
  list and each day's count given its date.
- **`ie_history`** reads the database Windows' own web library keeps,
  which outlived Internet Explorer. It follows the database's own column
  names; nothing was at hand to compare it with.

The browser and timeline databases (`chrome_history`, `edge_history`,
`brave_history`, `opera_history`, `firefox_history`, `windows_timeline`):

- **One reader for all of them.** Each is a SQLite database, read by the
  agent's own reader. A program that has its database open keeps its newest
  changes in a log beside it (`-wal`); the log is collected with the
  database and read with it, so what is reported is the database as the
  program itself would see it. On the test machine Firefox was running
  with its newest visits and all of its downloads only in a 2.4 MB log,
  and one activity database had a log too; both matched the reference
  tools row for row.
- **Held against SQLite itself.** `parity/check_sqlite_reader.py` reads a
  database with the agent's reader and with SQLite, and reports every
  table, row and value on which the two differ. It also makes databases of
  the kinds that are easy to read wrongly and checks each: columns added to
  a table that already had rows (an older row has the column's default,
  not nothing), columns worked out when read (not in the row, so the
  columns after them must not shift), the row number's column declared in
  every way SQLite accepts, logs not yet folded in, and changes left half
  made. For the last, the journal beside the database (`-journal`) is
  collected and read with it, and the pages a change never finished with
  are read as they were before it, as SQLite itself puts them back. 180
  made databases, 552 tables, 47,079 rows and 277,150 values agreed
  (2026-12-07).
- **Chrome, Edge, Brave and Opera** are the same program underneath and
  keep the same database, read by the same code. One artifact each, with
  three kinds of record told apart by `record`: visits, downloads and
  searches. SQLECmd has a map for each kind, and each is compared with its
  own. Beyond SQLECmd's columns: how the user got to each page and what the
  browser noted about it (typed, a link, a redirect and of which kind), the
  page a visit came from, the hash the browser took of a download, and the
  extension that started one.
- **Firefox** keeps a download as notes against the page downloaded from.
  SQLECmd writes a row for each note; Forensickle reports the download
  once, with where the file went as a path and how the download ended.
- **Windows Timeline**: every activity, with the program picked out of the
  names Windows stores for it, what the program said the activity was, and
  the text among what was copied to the clipboard, decoded.
- **Downloads are looked up on the machine**: whether the file is still at
  the path the browser saved it to, its size, times and hashes (no hashes
  for a file over 2 GiB).
- A browser that is running holds its database open. The agent reads it
  anyway, from the volume where Windows refuses, as it does a registry
  hive.
- Timeline's pending changes had no rows on the test machine, so that
  table is read by code that is tested but has not been compared on real
  data.
- Not yet: rows deleted and not yet overwritten, and the older copies of
  pages a log still holds. The reference tools do not read these either.
- Not yet: other things these databases hold (Firefox's bookmarks and form
  history, Chromium's logins, cookies and autofill, which are in files of
  their own), and other Chromium browsers such as Vivaldi.

The shortcut family (`lnk_files`, `jumplist`, `recycle_bin`,
`zone_identifier`, `startup_folders`):

- **One reading of a shortcut.** A `.lnk` file, an entry of a jump list and
  a shortcut in a Startup folder are the same record, read by the same code
  and reported under the same field names.
- **`lnk_files`** covers each user's Recent folders (Windows' and Office's),
  desktop, Start menu and taskbar, and the ones all users share. Compared
  with LECmd on 588 shortcuts. Beyond LECmd's columns: the hotkey, the icon
  number, the application identifier and every stored property, the drive
  letter and kind of network of a share, and the Windows folder the target
  is in.
- **`jumplist`** is both kinds of list in one artifact; JLECmd writes a
  table for each, and each is compared with its own. 5,691 entries of
  automatic lists and 193 of custom lists on the test machine. Forensickle
  also reports the shortcuts left in a file that the list's table no longer
  mentions (193 there), which JLECmd does not write.
- **`recycle_bin`** reads every drive's bin, not only the system drive's.
  Beyond RBCmd: whose bin it is, and the deleted content itself, looked up
  beside the record: whether it is still there, its size, times and hashes.
  On the test machine all 42 records had outlived their content.
- **`startup_folders`**: every file, with what a shortcut runs and that
  file's hashes. Velociraptor's artifact lists the autostart registry values
  with them; only the folders' rows are compared here.
- **`zone_identifier`** reads the stream itself from each user's Downloads
  and Desktop folders (under `Users` on every drive, and under OneDrive) and
  every drive's recycle bin, and hashes the file it is attached to.
  Compared with Velociraptor on the 1,023 streams in the one folder both
  look at on the test machine: the same files, zone, addresses, text and
  hashes. Velociraptor looks only on the drive Windows is on; the streams
  Forensickle finds elsewhere were checked against the file table
  (`mft_data`, itself at parity with MFTECmd): the same files, and the same
  text for every stream the file table holds. Sixty-one streams are too
  large to be kept in the file table, which only this artifact can show.
  Some programs write the terminator of their text into the stream;
  Forensickle drops it, so that an address does not end in one.
- A folder that can be reached by two paths (a Downloads folder under the
  profile that is a link to one on another drive) is reported under both.
- **The file a record names** is looked up on the machine by all five:
  whether it is there, its times, size and hashes, and for a shortcut
  whether the size and modified time it recorded still hold. A file larger
  than 2 GiB is found and described but not hashed.
- Where a shortcut's steps do not lead to a file or folder (a control panel
  page, the results of a search, a name kept as a reference into a
  program), each tool has its own name for the place; that one column is
  not compared for those rows.
- A file on a drive that is not NTFS has no file table record. The number
  stored in its place is read differently by Forensickle and the Zimmerman
  tools: three jump list entries and one shellbag on the test machine's
  exFAT drive.
- Not yet: the name of the application a jump list belongs to (JLECmd has
  a table of known identifiers; Forensickle gives the identifier), the
  maker of a network card from its address, and the product and feature
  codes inside a Windows Installer shortcut's identifier.
- Not yet: a Desktop or Downloads folder moved somewhere other than
  `Users` on another drive or OneDrive. The registry says where; the agent
  does not ask it yet.

The comparison report now lists, for every artifact, the fields Forensickle
reports that the reference does not.

Not covered yet: the `Root\File` layout used before Windows 10 1709, and the
smaller inventories AmcacheParser does not report either (device interfaces,
media classes, USB hub classes and the miscellaneous keys).

The hive reader itself was checked against RECmd on the SYSTEM and SOFTWARE
hives of the test machine: it replayed the same transaction log entries, in
the same order, and reported the same keys and last-write times.

### macOS files on disk, compared with mac_apt (2026-12-13)

`parity/run_mac_apt.py --package <package.zip> --mac-apt <folder>` writes a
package out with `forensickle-agent extract`, runs mac_apt's plugins one at
a time on the kept sources (`mac_apt_artifact_only.py`, JSON lines out), and
compares each table with the artifact that reads the same files. mac_apt
1.39.0 was run on a `full` package from one Mac (Apple silicon, macOS 27).
Every record mac_apt gave is in Forensickle's results, and every value
compared is equal:

| Artifact | mac_apt plugin | mac_apt records | Matched | Status |
|---|---|---|---|---|
| `quarantine_events` | QUARANTINE | 30 | 30 | At parity |
| `tcc_database` | TCC | 12 | 12 | At parity |
| `spotlight_shortcuts` | SPOTLIGHTSHORTCUTS | 4 | 4 | At parity |
| `recent_items` | RECENTITEMS | 52 | 52 | At parity |
| `login_items` | AUTOSTART | 9 | 9 | At parity |
| `installed_apps` (the install history) | INSTALLHISTORY | 73 | 73 | At parity |
| `biome` | BIOME | 42,576 | 42,576 | At parity |
| `network_history` (known Wi-Fi networks) | WIFI | 1 | 1 | At parity |
| `chrome_history` (visits) | CHROMIUM | 68 | 68 | At parity |
| `chrome_history` (downloads) | CHROMIUM | 5 | 5 | At parity |
| `edge_history` (visits) | CHROMIUM | 50 | 50 | At parity |
| `brave_history` (visits) | CHROMIUM | 33 | 33 | At parity |
| `browser_extensions` (Chromium browsers) | CHROMIUM | 11 | 11 | At parity |
| `firefox_history` (visits) | FIREFOX | 58 | 58 | At parity |
| `browser_autofill` (Firefox) | FIREFOX | 2 | 2 | At parity |
| `safari_history` (visits) | SAFARI | 326 | 326 | At parity |
| `browser_bookmarks` (Safari) | SAFARI | 11 | 11 | At parity |
| `browser_cookies` (Safari) | SAFARICOOKIES | 58 | 58 | At parity |

What the comparison found, and what was changed for it:

- **A time was given a millisecond late about half the time.** macOS keeps
  most times as seconds with a fraction, and they were rounded to the
  nearest millisecond where every other time in a package has what is
  less than a millisecond dropped. Half of Safari's visits did not pair
  with mac_apt's for that reason, and half of Biome's times differed. They
  are now kept to the microsecond and cut.
- **A Chromium extension's folder on a Mac was written with backslashes.**
  It now has the slashes of the machine it is from.
- **Five things mac_apt reports were not reported** and now are:
  `origin_alias` in `quarantine_events`, `identifier` in
  `spotlight_shortcuts`, `content_type` in the install history, and
  `last_discovered` and `system_mode` for a known network.

What the two tools do differently, and the comparison allows for:

- Forensickle has more entries in five artifacts, none of them in dispute:
  25 more in `login_items` (the launch agents and daemons, which mac_apt
  was not asked for here), 56 more extensions of the Chromium browsers
  (those a profile's settings name and no folder holds; the 30 of
  Firefox, Safari and Opera are left out of the comparison), 10 more
  recent items (a list mac_apt's plugin did not give), three database
  records in
  `tcc_database`, and in `biome` the 5,574 records marked as removed.
- For a place that is no file (AirDrop, the computer, iCloud Drive)
  mac_apt makes a recent item's name from its address or its mark;
  Forensickle gives both and leaves the name empty. Nine of 50 names
  differ so, and the mapping allows it.
- mac_apt gives where a Biome record starts and Forensickle where what it
  holds starts, eight bytes on in the current form of the file. Its values
  are not compared: mac_apt gives them numbered as they are stored, and
  Forensickle names those of the streams it knows.
- For a known network mac_apt's last connection is the later of the two
  times it was joined, both of which are compared. Eleven of its columns
  belong to the file older versions of macOS kept; it fills them with a
  default for the current file, no older file was on the test Mac, and
  they are left out.

Not compared: the Trash (the package had no `.DS_Store` for it), Safari's
downloads, the unified log as mac_apt reads it, and every artifact mac_apt
has no plugin for. The older forms of these files (Biome before its second
format, the Wi-Fi settings file, an alias in a quarantine event) are tested
on made-up data only. This is one Mac; a second, on Intel and macOS 12,
is below.

### More macOS files on disk, compared with mac_apt (2026-12-15)

Six more artifacts were compared on a `full` package from the same Mac.
Four are in `run_mac_apt.py` with mappings of their own:

| Artifact | mac_apt plugin | mac_apt records | Matched | Status |
|---|---|---|---|---|
| `asl_log` | ASL | 37,911 | 37,911 | At parity |
| `dock_items` | DOCKITEMS | 31 | 31 | At parity |
| `notifications` | NOTIFICATIONS | 4 | 4 | At parity |
| `internet_accounts` | INETACCOUNTS | 7 | 7 | At parity |

Two were compared by hand, since what mac_apt writes of them is too
large for the harness to hold or is not a table:

| Artifact | mac_apt plugin | mac_apt records | Compared | Result |
|---|---|---|---|---|
| `fsevents` | FSEVENTS | 5,926,920 | one record in 64, those whose number divides by 64: 92,375 | Every record found; flags, file number and the changes named are equal in all |
| `spotlight_store` | SPOTLIGHT | 200,979 items of the volume's store | all | Every item found. The path is equal for all but 536 items whose folders the store does not have, which neither tool can place. Name, kind, type, size, the dates made, changed, added and last used, the count of uses and where a file came from are equal wherever mac_apt has a value |

What the comparison found, and what was changed for it:

- **A Dock item's time was about 97 years late.** The Dock counts
  seconds from the start of 1904 and they were read as from 2001. Some
  items keep more above the four bytes of seconds, and that is now left
  out of the time, as mac_apt's reading has it.
- **Three things mac_apt reports of a Dock item were not reported** and
  now are: the kind of thing as the Dock numbers it, the item's own
  number, and when the folder it is in was last changed.
- **A hard link was called a file.** A change to a hard link is marked
  as a file too, and the first mark was taken. 711,590 of the changes on
  the test Mac are now `hard_link`. The flags themselves were right.
- **A Spotlight item's display name was a list.** It is now the name,
  and where the store has it in several languages the rest are kept
  with the item's other attributes.
- **The flags of a message in the system log were not reported** and
  now are.
- mac_apt's recent items plugin also reads what Finder remembers from
  its preferences, which is `finder_recents` here; those rows are left
  out of the `recent_items` comparison.

Not compared: the keychain, which mac_apt reads only from a whole disk
(the older keychain files agree with `security dump-keychain` on how
many passwords and keys each holds); messages, call history and notes,
of which the test Mac has none; and document revisions, whose database
mac_apt could not open from loose files.

### Every macOS artifact another tool reads (2026-12-15)

Each macOS artifact not yet compared was looked up in mac_apt's plugins
and osquery's tables, and compared where one of them reads the same
thing and the test Mac had something of it. A `full` package from the
first Mac was written out; mac_apt 1.39.0 was run on the kept sources,
and osquery 5.24.1 was asked on the same Mac about an hour after the
package was made, from its package and without root. These were
compared by hand, record for record, and are not yet in the harness.

| Artifact | Reference | Their records | Matched | Result |
|---|---|---|---|---|
| `launch_agents`, `launch_daemons` | osquery `launchd` | 932 | 932 | At parity: label, program, arguments, run at load, disabled, user, group, the paths for output, the folders and the rest of 19 values equal on every item |
| `authorization_db` | osquery `authorizations` | 204 | 204 | At parity after two changes (below): class, comment, both times, timeout, tries, version and the four yes-or-no values |
| `login_history` | osquery `last` | 108 | 107 | At parity: one record on each side is the restart, which the two time differently. The user and terminal are equal wherever osquery gives them |
| `utmpx` | mac_apt UTMPX | 7 | 7 | At parity |
| `mount_info` | osquery `mounts` | 12 | 12 | At parity: device, kind, block size and flags; the counts of blocks and files had moved on one volume |
| `known_hosts` | osquery `known_hosts` | 3 | 3 | At parity |
| `ssh_config` | osquery `ssh_configs` | 1 | 1 | At parity; osquery reads the user's file only |
| `event_taps` | osquery `event_taps` | 4 taps | 4 | At parity: both processes and whether it is on. osquery gives a row for each kind of event and Forensickle a list |
| `xprotect` | osquery `xprotect_entries`, `xprotect_meta` | 93 families, 129 extensions, 7 minimums | all | At parity after one change (below) |
| `crash_reports` | osquery `crashes` | 4 | 4 | Process id, path, parent, user and exception codes equal. osquery gives the program and the one held to answer for it the wrong way round for a report in the current form; Forensickle's agree with the report's own name |
| `keychain` | osquery `keychain_items` | 65 passwords | 62 | Name, account, both times, comment and description equal on the 62; the count for each keychain file is the same. Three on each side did not pair |
| `managed_preferences` | osquery `managed_policies` | 1 | 1 | At parity |
| `document_revisions` | mac_apt DOCUMENTREVISIONS | 2 | 2 | At parity |
| `ds_store` (where what is in the Trash came from) | mac_apt TRASH | 96 | 96 | At parity: the name and folder each thing was in |
| `shell_history` | mac_apt TERMSESSIONS | 13 files | 13 | The same commands; a command that runs over several lines is one entry here and a line each there |
| `routing_table` | osquery `routes` | 48 | 34 | Gateway, size of packet and flags equal on nearly all that paired; the table had changed in the hour between, and osquery adds the interface to a gateway that is a link-local address |

What the comparison found, and what was changed for it:

- **A rule that asks plugins was called `mechanism`.** Its class is
  now `evaluate-mechanisms`, as `security authorizationdb` and osquery
  have it.
- **Four things osquery reports of a rule were not reported** and now
  are, read out of the flags: `shared`, `allow_root`, `session_owner`
  and `authenticate_user`.
- **The least version of Java let run in a browser was not reported**
  and now is, as the kind `java_minimum` of `xprotect`.
- **The thread a program crashed in was not reported** and now is
  (`crashed_thread`).

Not compared, and why:

- Nothing of it on the test Mac: `cron_jobs`, `at_jobs`,
  `authorized_keys`, `startup_items`, `system_extensions`,
  `kernel_extensions`, `time_machine` destinations, `messages`,
  `call_history`, `notes`, `facetime_links`, `network_usage`,
  `screen_time`, `device_backups`, `saved_application_state`,
  `office_settings`.
- The other tool could not read it: mac_apt's plugin for
  `sudo_timestamps` stops on the current form of the file, its
  keychain plugin wants a whole disk, and osquery without root is
  given no `sudoers`, no launch overrides of the current kind and no
  list of the apps Gatekeeper has let through.
- Read from a running machine at different times: `open_files`,
  `dns_resolvers`, `dhcp_leases`. They want a run of both tools
  together as root, as `run_osquery.py` does for processes.
- Not the same thing: osquery's `user_ssh_keys` lists private keys,
  which are never collected; `ssh_keys` lists the public ones.
- No tool at hand reads it: the 54 artifacts of the AI tools (checked
  against the files by scripts of their own, above), `power_log`,
  `install_log`, `system_log`, `knowledgec`, `core_analytics`,
  `exec_policy`, `gatekeeper_rules`, `kext_policy`,
  `notarization_tickets`, `pam_config`, `anydesk`, `apfs_volumes`,
  `volume_snapshots`, `configuration_profiles`, `login_window`,
  `remote_management`, `scripting_additions`,
  `privileged_helper_tools`, `security_agent_plugins`, `file_origins`,
  `finder_recents`, `browser_sessions`, `browser_suggestions`,
  `browser_favicons`.

### What launchd holds (`launchd_services`, 2026-12-15)

No other tool at hand reads this, so it was set beside launchd's own
count of each domain on the test Mac, read in the same minute: 429
services in the system's domain with 222 running, 471 in the session
at the screen with 264 running, and 83 in the user's other domain.
Forensickle listed as many of each, and every one of them has the file
it was loaded from. The services someone has a setting for and launchd
does not hold are 13 more.

### The files a process has mapped (`process_modules` on macOS, 2026-12-15)

Set beside the system's own `lsof`, which marks a mapped file `txt`,
for four running programs on the test Mac, read one after the other
and without root: Finder (206 files), Safari (100), Terminal (72) and
the Dock (18). Both name the same files for each, with none on either
side alone. Without root 699 of 1,060 processes could be read, with
10,727 files between them. osquery's `process_memory_map` gives
nothing without root and has not been compared.

### Three more things asked of a running Mac (2026-12-15)

Set beside osquery 5.24.1 and the system's own tools on the test Mac,
without root:

| Artifact | Reference | Their records | Matched | Result |
|---|---|---|---|---|
| `setuid_programs` | `find` over the same folders | 26 | 26 | The same programs, none on either side alone |
| `setuid_programs` | osquery `suid_bin` | 18 | 18 | All of osquery's are found; it looks in fewer folders |
| `process_environment` | osquery `process_envs` | 36 processes | 35 | Without root the kernel gives the variables of few processes. In the 35 that both tools read, every variable Forensickle names osquery names too. osquery names eight more in each, the same eight (`ptr_munge`, `executable_cdhash` and others): what the kernel hands the loader after the variables end, which are not variables and are left out. Two processes were in Forensickle's answer alone and one in osquery's; the two were not asked at the same moment. Names were compared, not values |

`disk_images` had nothing to compare: no image was attached. It is
tested on made-up data.

Two more are read from files, and were set beside the same tools:

| Artifact | Reference | Their records | Matched | Result |
|---|---|---|---|---|
| `software_packages` | osquery `homebrew_packages` | 20 | 20 | 13 formulae and 7 casks on both sides |
| `software_packages` | osquery `python_packages` | 9 | 9 | The same distributions, in the same two folders |
| `software_packages` | `sqlite3` on MacPorts' registry | 64 | 64 | MacPorts' own `port` would not run on the test Mac's system version, so the registry was counted directly |
| `app_network_cache` | `sqlite3` on each `Cache.db` | 539 | 539 | 39 caches; 398 responses kept in a file beside, on both sides |

No package had been installed by npm, so that reading is tested on
made-up data, and osquery's `npm_packages` did not answer within two
minutes.

### Who may use a keychain item, printing and location (2026-12-15)

| Artifact | Reference | Their records | Matched | Result |
|---|---|---|---|---|
| `keychain_access` | `security dump-keychain -a` | 45 lists | 45 | Every item of the login and system keychains: for each rule the same purposes, the same programs, whether any program may, and the same groups. The rule that only guards the list against changes is left out |
| `keychain_access` | osquery `keychain_acls` | 42 programs | 42 | osquery leaves the names of two keys empty, and leaves out one group of programs that Apple's tool shows |
| `print_jobs` | mac_apt PRINTJOBS | 2 | 2 | Two job files with made-up values, written with CUPS's own library. All 16 values mac_apt gives are the same |

A third keychain, the push service's, is one `security` asks a password
for before it shows any list, so its 40 were read by Forensickle alone.

The test Mac has no printer and had printed nothing, so `print_jobs` and
`printers` have not met a file the print service wrote.

`location_services` has no second tool. Its entries were checked against
the property lists kept in the package, on two Macs: 31 programs and 20
times on macOS 27, and 21 programs and 13 times on macOS 12, all the same.
On macOS 12 `Registered` is a text and not a flag, and was left out; it is
now in `details`.

### What the browsers hold in their caches (`browser_cache`, 2026-12-17)

The caches of Chrome, Edge, Brave, Opera and Firefox on the test Mac, read
where they were: 11,619 things in 1.5 seconds, none with an error.

| Browsers | Compared with | Things | Found | Result |
|---|---|---|---|---|
| Chrome, Edge, Brave, Opera | `ccl_chromium_reader` 0.4.1 | 8,166 | 8,166 | At parity. The key, the address, when it was asked for and answered and the kind are equal for all, and the hash of the body for the 8,145 not fetched in pieces |
| Firefox | A short script that shares nothing with the parser | 3,453 | 3,453 | Every value compared is equal. Each file's name is the SHA-1 of the key read from it |

- **When each was last used** comes from the cache's own index, and is
  there for every Chromium entry. `ccl_chromium_reader` does not give it
  with the entries, so it was compared by script.
- **A newer Chromium keeps the hash of what an answer depended on in a
  new form.** The old form is read too, on made-up data only.
- **Not seen on a real machine**: Vivaldi, which was not
  installed, a Firefox entry encrypted by the browser (said to be so and
  not read), and Firefox entries from before version 4.
- **Not read**: Safari's cache, the layout Chromium uses on Windows, and
  the caches of applications built on Chromium.

### macOS beside Velociraptor (2026-12-20)

`sudo python3 parity/run.py --velociraptor <velociraptor> --agent <agent>`
runs the agent and then Velociraptor for every artifact with a reference
named `velociraptor_macos`, one after the other and both as root, from a
terminal that has Full Disk Access. Velociraptor 0.77.5 on the test Mac
(Apple silicon, macOS 27.2):

| Artifact | Velociraptor's | Its records | Matched | Status |
|---|---|---|---|---|
| `hosts_file` | `Generic.System.HostsFile` | 3 | 3 | At parity |
| `process_list` | `MacOS.Sys.Pslist` | 843 | 828 | At parity: path, parent, command line, start and the three hashes equal on all but one command line; the rest started or ended between the two readings |
| `network_connections` | `MacOS.Network.Netstat` | 28 | 28 | At parity |
| `network_interfaces` | `Generic.Network.InterfaceAddresses` | 28 | 28 | At parity |
| `launch_agents` | `MacOS.Detection.Autoruns` | 491 | 491 | At parity: the program and its three hashes equal on all |
| `launch_daemons` | `MacOS.Detection.Autoruns` | 429 | 429 | At parity, the same |
| `setuid_programs` | `MacOS.Sys.SUID` | 18 | 18 | At parity; Forensickle finds eight more, in the folders of applications |
| `installed_apps` (the installer's history) | `MacOS.Detection.InstallHistory` | 75 | 75 | At parity |
| `quarantine_events` | `MacOS.System.QuarantineEvents` | 33 | 33 | At parity |
| `tcc_database` | `MacOS.System.TCC` | 17 | 17 | At parity, on all thirteen of its values |
| `dock_items` | `MacOS.System.Dock` | 27 | 27 | At parity after two fields were added (below) |
| `chrome_history` | `MacOS.Applications.Chrome.History` | 63 addresses | 63 | At parity |
| `local_accounts` | `MacOS.System.Users` | 4 | 4 | Every value equal. One of its columns was not reported then: the Apple account an account is joined to, which no account of the test Mac has. It is reported since 2026-12-22 (`apple_account`) |
| `fsevents` | `MacOS.Forensics.FSEvents` | 245,700 | 245,700 | At parity: the path, the file's number and the flags equal on every record. Both read the files kept in one package |
| `browser_cache` (Chrome, Edge, Brave) | `Generic.Applications.Chrome.Cache` | 6,968 | 6,968 | At parity: address, key, site, status, kind, encoding and the four times equal on all; the size of the body on all but 15 fetched in pieces. Velociraptor run without root on the caches as they were two hours after the package |

What the comparison found, and what was changed for it:

- **Two things Velociraptor reports of a Dock item were not reported**
  and now are: whether a tile is a program's own addition
  (`dock_extra`), and the Dock's own record of where the item is
  (`bookmark`).
- **The parent of the first process was given as nothing** for each of
  its connections, where the process list gives 0. The library says
  nothing of a parent that is the kernel's own; it is 0 now.
- **Ten launch agents are links** into a part of the system kept apart
  from the rest. Velociraptor gives the time the link was made, and
  Forensickle the time of the file the link leads to, which is the file
  it read. Three in a hundred of those times are let differ.
- **A process's name and user are not the same thing in the two.**
  Velociraptor's name is what the program was started as, and
  Forensickle's the kernel's: they differ for a shell started as `sh`
  or as a login shell (5 of 817 in one run). Velociraptor's user is the
  one the process acts as, and Forensickle's the one that owns it, with
  the number of the other beside (`effective_user_id`): they differ for
  a program that changes user, such as the login window (5 of 817).
  Two in a hundred of each are let differ.
- Velociraptor gives the kernel's own process the hashes of nothing and
  its name as its command line. Forensickle gives it neither, and it is
  left out.

Not compared, and why:

- Nothing to compare on the test Mac: `MacOS.System.TimeMachine` (no
  backups are set up, and every value is empty).
- Velociraptor gave nothing, run as root: `MacOS.System.Wifi`, which
  reads a file this version of macOS no longer has, and
  `MacOS.System.Packages`.
- Not the same thing: `MacOS.Applications.MRU` gives every value of
  Finder's preferences by its place in the file, where `finder_recents`
  gives the places it names; `Generic.Client.Info` is of Velociraptor's
  own client.

#### The unified log beside Velociraptor's own reader (2026-12-20)

Velociraptor reads the log's trace files with a reader of its own
(`MacOS.Logs.UnifiedLogsHunter`), so it is a third reading beside
Forensickle's and Apple's. It was pointed at the files kept in one
package, written back out, so that both read the same bytes.

- **It gave records from 2 of the 268 trace files, and nothing from the
  rest, with no word of why.** The two are the only ones whose chunks
  are packed with LZ4; they were written before that Mac was upgraded
  to macOS 27. The other 266 are packed with LZBITMAP, as everything
  macOS 27 writes is. Velociraptor 0.77.5 cannot be a reference for
  the log of a current Mac.
- **On those two files, every log line it gives is among
  Forensickle's**: 58,544 of 58,544, with the same second, thread,
  wording, level, subsystem, category, sending library and process.
  Its 84 records of a program's state are matched in number by
  Forensickle's 84.
- **Forensickle has 73 log lines more in those files.** Apple's
  `log show` gives the same 73: it gave every log line Forensickle has
  for both files when the whole store was paired with it.
- **The message is the same in 57,375 of the 58,544** (98.0%). In the
  other 1,169 a value is set out differently, and in each kind seen
  Forensickle's is as `log show` writes it: a number the program
  called unsigned is given as 4294967295 where Velociraptor writes -1;
  a decimal has six places; a value the program asked to have hidden
  behind a hash is written `<mask.hash: '...'>`; and a missing text is
  `(null)`.

Not compared, and why:

- A harness would have to hold millions of records, and with
  Velociraptor reading so little of a current log there is nothing for
  it to check: the unified log has no reference named
  `velociraptor_macos`.

The same comparisons were made on the second Mac, on macOS 12: see
"A second Mac" below.

### macOS live state, compared with osquery (2026-12-13)

`parity/run_osquery.py --osquery <osqueryd>` collects the two artifacts
that read a running Mac, asks osquery the question each mapping names
straight after, and compares. osquery 5.24.1 was run from its package
written out with `pkgutil --expand-full`, not installed, on one Mac (Apple
silicon, macOS 27), both tools as root:

| Artifact | osquery table | osquery records | Matched | Status |
|---|---|---|---|---|
| `process_list` | `processes` | 1,003 | 1,001 | At parity |
| `network_connections` | `process_open_sockets` | 90 | 87 | At parity |

The records not matched on either side are processes and connections
that began or ended between the two readings.

For processes, 21 values are compared one for one and all are equal: the
ids of the process, its parent and its group; name, path, command line
and working directory; the real, effective and saved user and group;
nice, start, whether the executable is still on disk, whether it runs
through Rosetta, the processor's type and subtype, and the two unique
ids. The root directory is mapped too, and no process on the test Mac
had one. State, the thread count, the memory sizes, the processor times and
the bytes read and written are reported by both and change from one
moment to the next, so they are not compared value for value. For
connections the process, protocol, both addresses and ports and the state
are compared.

What the comparison found, and what was changed for it:

- **The kernel and processes that had ended were not listed.** The
  library the collector uses leaves out pid 0 and every process that has
  ended and waits to be collected by its parent. Seven such were on the
  test Mac. They are now read from the kernel's own table, with the state
  `zombie`, and the first process has the kernel as its parent.
- **`path` was the path a process was started by**, which may be a link;
  47 processes differed. It is now the file the kernel is running.
- **A process owned by one of the system's own accounts had no user
  name** (130 processes). The name is now looked up where the library
  does not have it.
- **Nineteen things osquery reports were not reported** and now are:
  `working_directory`, `root_directory`, `group_id`, `effective_user_id`,
  `effective_group_id`, `saved_user_id`, `saved_group_id`, `process_group`,
  `nice`, `virtual_memory`, `wired_memory`, `translated`, `cpu_type`,
  `cpu_subtype`, `on_disk`, `unique_id`, `parent_unique_id`, and on macOS
  the two parts of the processor time, `user_time_ms` and
  `kernel_time_ms`. `executable_uuid` is given besides, and a start to
  the millisecond where osquery has it to the second.

What the comparison allows for:

- Only internet sockets are asked of osquery. Its table also lists the
  sockets processes on the one machine talk to each other by, which
  `network_connections` does not collect, and the two numbers a process
  knows a socket by (`fd`, `socket`), which it does not report.
- A connection may close between the readings and be listed by both: one
  state in twenty may differ. One of 47 did in an earlier run.
- For a process that has ended osquery writes -1 for its unique ids and
  processor type and gives it no name; Forensickle gives none of the
  first and the name the kernel's table has.

Without root both tools see less, and not the same: osquery gives a
placeholder for most of what it may not read of another user's process,
where Forensickle gives nothing. The comparison is fair only as root.
Linux fills the new fields the library has (the folders and the group
and effective ids) and has not been compared.

### The unified log, compared with Apple's `log show` (2026-12-13)

The trace files of one collection were parsed (25,127,803 entries) and one
minute of them set beside `log show` for the same minute on the same Mac
(23,238 lines). All 19,267 log lines, 3,143 activities and 396 signposts
that paired have the same time, process, process id, subsystem, category,
level and identifiers. The message differs in 328 log lines, nearly all of
them values the mDNS responder formats by its own rules, which are given
as numbers; the sending library differs in 26 log lines and 11 activities;
and a signpost's telemetry mark is given as its value. 431 lines of
`log show` had no entry: records macOS had not yet written to disk when
the files were collected, 47 of which were found in a file written after.

#### Records that `log show` does not give (2026-12-20)

The comparison above was of one minute. Over the whole of a store the two
do not give the same records. A collection of the test Mac (macOS 27.2)
had 23,759,313 entries; `log show`, asked for everything about an hour
later, gave 22,700,781 records beside its own marks of time. Every
record of both was paired on machine time and thread:

| | Records |
|---|---|
| In both | 21,003,258 |
| Forensickle's alone, in trace files `log show` gives nothing from | 2,755,822 |
| Forensickle's alone, in files `log show` does give | 233 |
| `log show`'s alone | 1,697,523 |

- **What `log show` has alone was written after the collection.** It
  gave 1,739,244 records for the hour and nine minutes between the end
  of the collection and the end of its own run.
- **What Forensickle has alone is whole files.** Of the 259 trace files
  collected, `log show` gave not one record from 121 (117 of `Special`,
  three of `Persist`, one of `Signpost`), and those hold all but 233 of
  the entries it did not give. From the other 138 files it gave every
  record but those 233, fewer than one in 90,000, most of them a
  program's account of its own state, which the two key differently.
- **So in every file Apple's reader reads, the two agree record for
  record,** and Forensickle reads no record wrongly there. The files
  it passes over are whole, are of the same form, and are read without
  an error; macOS has not yet deleted them.
- Two days were also paired with the values to hand, thirteen and seven
  days before the collection: every record `log show` gave was among
  Forensickle's with the same time (79 of 79, and 515,894 of 517,512,
  the rest being state records), and every record it left out was in a
  file it gave nothing from.

So Forensickle gives what is in the files, which is more than `log show`
gives, and an examiner setting the two side by side should expect it.

What decides which files Apple's reader passes over was not found:

- **Not their number or their age.** The files passed over are mostly
  the older ones, but three of the oldest are given, and for some days
  files given and files passed over lie between one another.
- **Not a record's own days.** Each record may say for how many days
  it is to be kept, and that is now reported (`time_to_live_days`;
  1 to 30 on the test Mac). Records marked 8 to 30 days are left out
  at thirteen days old, and records marked 1 to 3 days are given at
  seven.
- **Not the cut-offs macOS keeps.** `/private/var/db/diagnostics/version.plist`
  holds, for each of five classes (1, 3, 7, 14 and 30 days), the
  earliest moment still kept, and `log show` writes a mark at each
  ("TTL less than 7 days begins"). Neither hiding each record before
  its class's cut-off, nor giving a file if any record in it is past
  its cut-off, gives what was seen.
- What the files passed over have in common is that they are smaller
  (1.0 to 1.4 MB, where a full one is 2 MB) and hold no record marked
  for three days or fewer, as if already thinned. The rest of that
  folder, where macOS's own account may be, can be read by root alone
  and is not collected.

`version.plist` is collected with the log since 2026-12-20, so that the
cut-offs are in the package; it is kept and not read. Still to do: say
of each entry whether Apple's reader would give it, which needs the
rule.

`parity/run_log_show.py` could not be used for this on macOS 27: the
archive it puts together is one `log show` of that version will not
open (it stops at once, having warned of missing metadata), where that
of macOS 12 did. The pairing was made against the running system.

#### The log's compression, set for set, and the log read off a Mac (2026-12-30)

macOS 27 packs the log's chunk sets with LZBITMAP, which Apple has not
described. Forensickle decodes it with a decoder of its own, so that a
Mac's log can be read on a machine that is not a Mac. Two things were
checked: that the decoder gives what Apple's gives, and that the log
parsed on another system is the log parsed on the Mac.

- **Every compressed set of one Mac's log, by both decoders.** The test
  Mac (macOS 27.2.1, Apple silicon) held 495 trace files with 74,745
  LZBITMAP sets, 4.48 GB once decoded. Forensickle's decoder and the
  system's (`compression_decode_buffer`) gave the same bytes for all
  74,745. Every one was of the kind the fourth byte calls 12.
- **Only macOS 27 writes it.** The same test was run inside macOS
  14.8.7, 15.7.7 and 26.6.2: their 37, 40 and 24 trace files hold LZ4
  sets alone (9,100, 9,793 and 7,196) and none of LZBITMAP. So one Mac
  is what the first point rests on; no second Mac on macOS 27 was to
  hand.
- **The tests' own blocks are of the kind the log uses.** Apple's
  encoder writes only the other kind, 9, so the tests pack made-up log
  text as kind 12 themselves, and on a Mac give each block to the
  system's decoder as well: it takes them all. Two things it insists
  on were learned this way, and are in the decoder's notes.
- **The same log, parsed on four systems.** One collection of the test
  Mac's log (2,118 files: the trace files, the clock, and the wordings)
  was written out with `extract` on each system and parsed there from
  the files. Each gave 27,227,787 entries, and the entries are the
  same bytes in the same order, by SHA-256 of all of them together:

  | Where it was parsed | Entries | Same as on the Mac |
  |---|---|---|
  | macOS 27.2.1, ARM64 (the collection itself, and again from the files) | 27,227,787 | the reference |
  | Ubuntu 26.04, ARM64 | 27,227,787 | yes |
  | Windows 11 26H2, ARM64 (in 25 portions) | 27,227,787 | yes, each portion |
  | Windows 11 26H2, x64 | 27,227,787 | yes |

- The decoder's own tests pass on each of the four as well.
- On Windows the files were written under `C:\zbm\x\sources\private\var\db`,
  with `\` where the Mac has `/`; the longest path was 78 characters.
- The entries of the whole log are 26 GB, more than the ARM64 Windows
  machine had free, so there the log was parsed 20 trace files at a
  time, each time with every clock and wording file, and each of the
  25 results set beside the same portion parsed on the Mac: the same
  number of entries, the same size and the same SHA-256, all 25. On
  the Mac the 25 one after another are the whole, byte for byte.
- The package carried to the other systems was the collection's own
  with the entries taken out of it (0.84 GB in place of 2.0); `extract`
  checked every source against the manifest on each system.

### A second Mac: Intel, macOS 12 (2026-12-13)

The comparisons above were made again on an Intel Mac running macOS 12.7,
which keeps several things in an earlier form: the log's chunks are packed
with LZ4, the background items are in each user's `backgrounditems.btm`,
Biome files are of the first version, and Core Analytics is written out as
files with no `state.sqlite`.

- mac_apt, on a full package: fourteen comparisons at parity, after two
  things it showed were fixed (the earlier background items list was
  collected and not read; an installed extension with no state was given as
  neither on nor off). Three more had nothing to compare: that Mac has no
  Firefox form entries, no Safari bookmarks and no Brave visits. There is no
  Edge for macOS 12.
- `log show`, on every record of the same files
  (`parity/run_log_show.py`): all 2,386,157 records pair, with none on
  either side alone. On one record in sixteen (149,164), the time, process,
  process id, sending library, subsystem, category, level, activity,
  signpost id and wording are the same on every record. The message is the
  same on 99.0%. Seven faults in how a message was put together were found
  this way and fixed: a whole number's precision, a width filled out for a
  value the system did not keep, `%#x` of nought, `%g` and `%e`, nought to
  no digits, the end of a message logged whole, and a text the system cut
  short, which was given as `<private>`.
- What still differs from `log show`: a value of a kind a program names
  for itself (`mdns:`, `network:tcp_flags`, `odtypes:`, `location:`) is
  given as its number where `log show` gives a word, in about one message
  in a hundred. Of a program's account of its state only the title was
  read; what the program gave is now read too, as values where it is a
  property list (164 of the 258 there) and as its bytes, with the names
  of what reads them, where it is a kind of the program's own. `log show`
  writes it as text, and the two are not compared.
- Fifteen artifacts added on macOS 27 the same day were collected there:
  all that have a source on macOS 12 are read without an error. One had
  none: the Gatekeeper rules are in `/var/db/SystemPolicy` on that
  version, which the definition now names (2,740 entries). With Brave
  opened once, mac_apt's comparisons at parity are fifteen.
- osquery, read once beside a collection, without root and before
  `run_osquery.py` was there to use: launch agents and daemons agree in
  every field both report, and the hosts file and shell history agree. It
  showed that two folders of launch items were not named, which is fixed.
- Core Analytics has no second tool. Its entries were counted against the
  lines of the files: 99 for 99.
- Two lists of applications added on this Mac (2026-12-20), compared
  with mac_apt 1.39.0 on the package they were first collected in:
  `spotlight_app_list` (APPLIST), 342 of 342 applications, the name,
  bundle identifier and path equal on all; and `launchpad_items`
  (LAUNCHPAD), 117 of 117 applications, the title, path, category and
  time equal on all. Forensickle also gives each application's page,
  place and folder in Launchpad, the folders themselves, what is being
  downloaded, and the Dashboard's widgets where a Mac still has them,
  which mac_apt does not read. A third list, `launch_services`, is what
  Launch Services itself has registered, by the system's own
  `lsregister -dump` run as each person signed in; no reference tool
  here reads it, and it was checked against the dump's own counts: the
  490 applications, 3,832 claims, 7 handler preferences, 8 containers
  and 216 plugins of one person's dump are each an entry, with root's
  own store beside it, in 12.5 seconds for both; the kinds of document,
  the entries of the Services menu and the extension points are left
  out on purpose.
- **The whole unified log beside Velociraptor's reader** (2026-12-20,
  `parity/run_velociraptor_log.py`). macOS 12 packs every trace file
  with LZ4, so on this Mac Velociraptor 0.77.4 reads all 43 of them,
  and the comparison the first Mac could make on two files is made on
  the whole store: 7,873,724 records in Forensickle's reading and
  7,873,162 in Velociraptor's, from the same bytes written out of one
  package. Paired on the second, the thread, the process, the sending
  library, the subsystem, the category, the level, the kind of event
  and the wording: 7,868,459, which is 99.94% of Velociraptor's
  records. Forensickle has 5,265 more and Velociraptor 4,703, among
  them the records of a program's state, the records of loss, and a
  sending library the two name differently. Of the paired records the
  message is the same on 5,189,718 (66%), and where it differs the
  wording says why. In each kind Apple's `log show`, paired with the
  same store on 2026-12-13, writes it as Forensickle does, but one:
  - Velociraptor keeps a line's ending newline (23% of the differences)
    and gives a pointer without `0x` and in capitals, a hexadecimal
    number in capitals, a decimal with every digit it has, and an
    unsigned number as signed (20%); Apple writes none of these so.
  - For a signpost Velociraptor puts a heading with the signpost's
    number and a name, and the kind of each value, into the message
    (26%); Apple gives the message alone and the rest in fields of
    their own, as Forensickle does.
  - A value hidden behind a hash is `<mask.hash: '...'>` in Apple's
    and Forensickle's, and the bare hash in Velociraptor's; a UUID has
    its dashes in the first two and none in the third (16%).
  - **Where Velociraptor is nearer Apple:** a value of a kind a program
    names for itself (`mdns:rrtype`, `mdns:addrmv`, `network:tcp_flags`,
    `odtypes:`, `location:`) is a word in Apple's and Velociraptor's
    output and its number in Forensickle's: 5% of the differences, one
    message in sixty. This was known from the `log show` comparison,
    and is the one thing of the log's wording left to do.
  - The rest (10%) is wording with a `%{public}@` value, where the two
    differ for one of the reasons above inside the same second and the
    pairing cannot say which.
  Velociraptor read the store in 24 minutes and wrote 5.4 GB; the agent
  read it in 73 seconds during the collection.
- **The log's wording brought to Apple's** (2026-12-20, later the same
  day, `parity/run_log_show.py` on a fresh collection of the log alone,
  7,988,035 records, every one paired with `log show`'s, one in sixteen
  compared value by value): the message is the same on 499,163 of
  499,324 (99.97%), from 99.0% on 2026-12-13. What changed: a value of a
  kind a program names for itself is now the word the system writes for
  it, where the kind is known: the mDNS kinds (record type, add or
  remove, yes or no, acceptable, protocol, negative reason, options, the
  header's id, flags and counts), the network kinds (TCP state and
  flags, IPv4 and IPv6 addresses), Open Directory's errors, Core
  Location's authorization, reachability, IOKit messages and SQLite
  results; `errno` 0 is `Success`; and a value hidden behind a hash is
  the hash whatever its kind. The tables were taken from the pairing
  with `log show` itself on this Mac and checked back against it. A
  signpost now carries its name and whether it is unique within the
  process, the system or a thread, as `log show` gives them. Left: 161
  messages in the sample (3 in 10,000), among them a Core Location state
  given as bytes where the system writes a JSON object; 18 activities
  whose sending library the two name differently, and 5 log lines
  likewise, all in one boot.
- **Code signatures** (`code_signatures`, added 2026-12-20, the first of
  the macOS first tier): who signed each application in the applications
  folders and each privileged helper tool, by `codesign`, and whether the
  signature still holds against the program on disk. Compared with
  osquery's `signature` table for every application its `apps` table
  lists in those folders: 69 of 69, the identifier, the signer, the
  team and the code's hash equal on all, and osquery's `signed` equal to
  whether Forensickle found the signature valid on all, the two it found
  altered included (a modified Info.plist in one, a sealed resource
  missing or changed in another), with the reason given. Seventy
  programs in 41 seconds, so in standard. osquery's 205 rows for the
  helper applications inside other applications and the system's own
  folders are not compared; Forensickle does not look there yet. osquery
  reads the entitlements as well, which Forensickle does not.
- **Contact interactions, application sandboxes and XProtect reports**
  (2026-12-20, the second and third of the first tier). `app_sandboxes`
  reads the container manager's record beside every container, 677 on
  this Mac for two users, and the older `Container.plist` where one is
  left; osquery's `sandboxes` table reads the older file alone and only
  with its longer key names, so it gave 5: all 5 are among
  Forensickle's, the identifier, the program's path, the user and the
  sandbox build equal on each. `contact_interactions` reads the
  machine's `interactionC.db`, which on this Mac holds no interaction
  and no person, so the parser has run on made-up data alone until a
  Mac with some is seen; a person's own database, where a version keeps
  one, is named too. `xprotect_reports` reads the report files older
  versions of macOS wrote; this Mac has none, and the parser keeps every
  key of a report so that a version's differences are not lost.
- **Terminal's saved state, the Quick Look cache, the directory
  bindings and the less history** (2026-12-20, the rest of the first
  tier's mac_apt items). `terminal_saved_state` decrypts each window's
  record with the key its list holds and gives every tab's text, folder
  and profile: on this Mac 14 tabs of 9 windows, 808 lines in the
  longest. mac_apt's TERMINALSTATE plugin, run on the same two files,
  gave 5 windows: all 5 pair on the title and the folder, and the text
  is the same on the 3 windows with one tab; on the 2 with more mac_apt
  runs the tabs together where Forensickle gives each, and the text is
  compared without spaces and line breaks, since mac_apt keeps none.
  `directory_services` read this Mac's two search policies; mac_apt's
  DOMAINS reads the Active Directory bindings alone, and this Mac has
  none, so the binding is on made-up data. `quicklook_cache` is refused
  on macOS 12 to root with Full Disk Access, like the network usage and
  Screen Time stores, and is now given as kept by macOS; the parser is
  on made-up data from mac_apt's reading of the schema. `less_history`
  has no file on this Mac; the format is plain and tested on made-up
  data.
- **The password policy** (`password_policy`, 2026-12-21, in triage):
  the rules the directory node holds for every account and any an
  account holds of its own, from the policy data each keeps, with each
  rule as the system evaluates it and in English, how many old
  passwords may not be reused and whether the node records sign-in
  times. Compared with osquery's `password_policy` table through the
  harness (`parity/mappings/password_policy.json`): 1 of 1 on this Mac,
  the identifier, the category, the rule and its description equal.
  osquery gives the node's rules alone, with no account's own and no
  table for the node's settings, so Forensickle's settings entry is left
  out of the comparison. The two accounts of this Mac hold no rules of
  their own, so that side is on made-up data.
- **The sharing settings and the NFS exports** (`sharing_settings`,
  `nfs_exports`, 2026-12-21, both in triage). `sharing_settings` gives
  the ten sharing services as osquery's `sharing_preferences` has them
  (screen sharing, remote management, file sharing, remote login,
  remote Apple events, DVD sharing, printer sharing, internet sharing,
  Bluetooth sharing and content caching), each as an entry that says
  where the answer was read, and the screen lock as osquery's
  `screenlock` has it. Compared through the harness
  (`parity/mappings/sharing_settings.json`, which turns osquery's one
  row into a row for each service): 10 of 10 equal on this Mac, every
  service off; the screen lock, compared by hand, on with a grace period
  of 300 seconds on both. The ways differ where they can: osquery asks
  the private ServiceManagement call whether a launchd service is
  enabled, where Forensickle reads launchd's own list of disabled
  services and, for one not on it, the service's file; osquery asks the
  print server through its library, Forensickle through `cupsctl`. A
  Mac with a service switched on is still to be seen. `nfs_exports`
  reads the exports file in its macOS form (options after a dash) and
  its Linux form (each client with its options in parentheses); this
  Mac has no exports file, so it is on made-up data, and osquery's
  `nfs_shares` mapping is written and unrun.
- **Running applications** (`running_applications`, 2026-12-21, in
  triage): the applications each signed-in person has running, asked of
  Launch Services with `lsappinfo` in that person's session, with the
  kind of each (a full application, a menu bar item, background only)
  and which is in front. Compared with osquery's `running_apps` through
  the harness: 64 of 64 on this Mac, the bundle identifier equal on
  every one that has one and the front application equal on all. Known
  limit: asked by root in another person's session, `lsappinfo front`
  gave no answer on this Mac, so `frontmost` was false throughout; osquery
  run from a shell gave `is_active` 0 throughout the same way. In a
  collection started from the window, the person's own session answers.
- **Automator workflows and the browsers' session storage**
  (`automator_workflows`, `browser_session_storage`, 2026-12-21, the
  last two of the first tier). `automator_workflows` reads each
  workflow document and the actions installed beside Apple's own: on
  this Mac 22 entries from 6 documents, three quick actions of one
  person, each a Run Shell Script with its command given, and Apple's
  three example workflows with their 13 actions in order; the
  installed-action form is on made-up data, as none is installed here.
  Velociraptor's `MacOS.Sys.Automator` reads the same files through its
  plist reader and is not run. `browser_session_storage` reads the
  `Session Storage` store of each Chromium profile with the LevelDB
  reader the Claude desktop artifacts use. Compared by hand with
  Velociraptor's `Generic.Applications.Chrome.SessionStorage`, run on
  the same two profiles (Chrome and Brave): it gives a row for each
  session and site, 16, of which 7 hold values; Forensickle's 17 values
  make the same 7 mappings, each equal, and no pair of session and site
  that Velociraptor lacks. Velociraptor writes a session's id with
  underscores where the store has them; so does Forensickle.
- Velociraptor 0.77.4, run beside the agent with `parity/run.py`
  (2026-12-20): twelve of the thirteen artifacts of the macOS 27 run were
  compared, eleven at parity, and `local_accounts` as there, with the
  Apple account column not reported (it is since 2026-12-22). Records
  matched, of the reference's:
  hosts file 3 of 3, connections 24 of 25 (one closed between the two
  readings), interfaces 21 of 21, launch agents 359 of 359 after one was
  left out (below), launch daemons 385 of 385, setuid programs 18 of 18,
  the installer's history 148 of 148, quarantine events 207 of 207, the
  TCC databases 93 of 93, the Dock 18 of 18, Chrome 86 of 86 and accounts
  5 of 5. Two mappings were corrected by this Mac. Velociraptor names the
  owner of a TCC permission as the word System for the machine's database
  and as the account's name for a person's, which only shows where root
  may read a person's database (macOS 12 lets it, macOS 27 does not); the
  name is now compared with Forensickle's `username`. And a launch agent
  on this Mac names a folder as its program: Velociraptor gives the
  hashes of nothing for it, Forensickle no hash, and such rows are left
  out. The process list was not compared: that build of Velociraptor
  says its process plugin is not implemented for the architecture, and
  gives no rows.
- The artifacts added since were collected there on 2026-12-16, from the
  window, in 1 min 35 s: 191 artifacts, with no new error. Five property
  lists that macOS 12 keeps beside Biome's records were said not to be
  readable, and are now passed over.

### The first Mac again, with what the second built (2026-12-20)

The artifacts built on the Intel Mac were run on the first (Apple
silicon, macOS 27.2), and the reference tools were run there beside
them: mac_apt 1.39.0 on a full package's kept sources, and osquery
5.24.1 and Velociraptor 0.77.5 as root just after the agent.

- **mac_apt: 22 comparisons at parity**, every one that has a mapping
  and a source on that Mac: quarantine events, the permissions
  database, Spotlight shortcuts, recent items, login items, the history
  of Chrome (visits and downloads), Edge, Brave, Firefox and Safari,
  extensions, Firefox's form entries, Safari's bookmarks and cookies,
  the installer's history, Biome, known Wi-Fi networks, the older
  system log, the Dock, notifications and internet accounts.
- **osquery: six at parity.** `password_policy` (1 of 1),
  `process_list` (825 of 846, the rest started or ended between the
  readings), `running_applications` (85 of 85), `sharing_settings`
  (10 of 10, with screen sharing and remote login on, which the Intel
  Mac could not show), `code_signatures` (85 of 85) and
  `network_connections` (63 of 67).
- **Velociraptor: 14 of 15 at parity**, the fifteenth being
  `local_accounts` and its one column that is not reported.

What the comparison found, and what was changed for it:

- **Safari was not among the signatures.** On macOS 27 `Safari.app` in
  `/Applications` is a link to where the system keeps it, and a link
  was not taken for an application. One that leads to an application
  is now; any other link is still not followed.
- **Saved application state was not found at all.** macOS 27 keeps it
  in a container of the system's own, in folders named by an
  identifier, with a file beside them that says whose each is.
  `saved_application_state` and `terminal_saved_state` read it there
  now (29 windows of 16 applications, and 13 Terminal tabs). mac_apt's
  plugin for Terminal looks where an older macOS kept it, so there is
  nothing of mac_apt's to set beside it on this system.
- A connection's state may move between two readings: one in ten is
  let differ beside osquery, as beside Velociraptor.

Not compared there, and why:

- osquery's `sandboxes` gave no row on macOS 27: it reads the file an
  older macOS wrote. `app_sandboxes` gave 1,042 from the newer one.
- Nothing of it on that Mac: `nfs_exports`, `less_history`,
  `xprotect_reports`, `launchpad_items` (Launchpad is gone from this
  macOS) and `spotlight_app_list`.
- `quicklook_cache` is refused to root with Full Disk Access on macOS
  27 as on macOS 12.
- `siri_sessions`: the store holds no session on that Mac, so mac_apt
  gave no row and there was nothing to set beside it. Its mapping is
  written from the columns mac_apt's plugin gives, and has not been
  run.

Three artifacts added the same day were then set beside mac_apt on the
same package:

| Artifact | mac_apt plugin and table | mac_apt records | Matched | Status |
|---|---|---|---|---|
| `authkit` (applications) | AKD, `AKD_Auths` | 26 | 26 | At parity: name, developer, private address and when |
| `authkit` (devices) | AKD, `AKD_Devices` | 4 | 4 | At parity: serial number, model, system, build, trust, services and when last updated |
| `authkit` (private addresses) | AKD, `AKD_Emails` | 3 | 3 | At parity |
| `wifi_intelligence` (joins) | WIFI_INTELLIGENCE | 2 | 2 | At parity |
| `wifi_intelligence` (leaves) | WIFI_INTELLIGENCE | 1 | 1 | At parity |
| `calculator_history` | CALCULATOR | 4 | 4 | At parity, after numbers were written out (below) |
| `messages` | IMESSAGE | 20 | 20 | At parity (2026-12-22), every value equal |

- mac_apt lists an application where the App Store's name for it is
  kept under its own identifier: 26. Forensickle lists every one signed
  in to, 76, and names the other 50 by the application each belongs
  with.
- Run on loose files, mac_apt's AKD plugin looks for the devices and
  the addresses in `device.db` and `email.db`, where macOS names the
  files `devicelist.db` and `privateEmails.db`, and so reads neither.
  `run_mac_apt.py` gives it a copy of each under the name it looks for.
- **Calculator keeps a number as digits and a power of ten** (`42E+0`),
  and Forensickle gave it so, where mac_apt writes it out. It is
  written out now, as a person reads it, with the stored form beside
  where the two differ (`expression_stored`, `result_stored`). mac_apt
  keeps eight places after the point at most; Forensickle rounds
  nothing.
- **Messages had never been set beside mac_apt.** When it was, mac_apt
  gave two things Forensickle did not: the person's own account a
  message went through, and a file's name as it was sent. Both are given
  now (`account`, `sent_to`, and `name` on each file), with all 20
  messages of that Mac equal on every value. mac_apt writes the account
  as the address the message was sent to with the account in brackets;
  Forensickle gives the two apart. Forensickle also gives now what was
  done to a message afterwards (edited, taken back, deleted, recovered),
  replies, tapbacks, the message's flags and what happened in a group.
  On that Mac 8 replies and 1 tapback are read. A message was then
  edited there and another deleted: the edit's time is read, and with it
  each wording the message has had (`edits`), the first as it was sent
  and the last equal to the text as it stands; the deleted one is given
  with when it was put in Recently Deleted. No message there has been
  taken back or recovered, nor set to be sent later, and nothing
  happened in a group, so those fields are tested on made-up data only.
- Siri was asked a question on that Mac and the store still held no
  session: what is said to Siri in the ordinary way is not kept there.
  `less` was run and left a history with nothing in it, so there was
  nothing to compare.
- mac_apt sets each join of a network beside the leave that follows as
  one stay. Forensickle gives the two events, and each is compared with
  its own kind.

### The systemd journal, compared with `journalctl` (2026-12-17)

The first Linux artifact compared. One collection on a Debian 13 machine
(systemd 257) kept 18 journal files, all of the compact format with
fields compressed by ZSTD, four of them set aside by journald as not
closed cleanly. `parity/run_journalctl.py` writes each file out of the
package, has `journalctl --file ... -o json --all` give every entry of it,
and pairs the entries by file, sequence number and time.

All 168,269 entries pair, with none on only one side. Every field of
every pair agrees: about 3.1 million values, the ones given a name of
their own (`message`, `unit`, `pid` and the rest) and those kept in
`fields`, with the time in microseconds, the time since the machine
started and the boot. That machine's journal had no value that is not
text and no field given twice in one entry; both are read in the tests,
from made-up files, and not yet seen in a real one. Files compressed with
XZ or LZ4 (older systemd) are likewise tested from made-up files only.

### Linux accounts and sign-ins (2026-12-17)

On the same Debian 13 machine, from one collection:

- `local_accounts`: all 28 accounts of `/etc/passwd` and `/etc/shadow`
  agree with `getent passwd` and `getent shadow`: number, group, comment,
  home, shell, password hash and the day the password was last set.
- `local_groups`: all 56 groups agree with `getent group`: number and
  members.
- `login_records`: the 47 rows of the wtmpdb store (`/var/log/wtmp.db`,
  which replaces `wtmp` on Debian 13): its 17 starts of the machine and
  30 sessions agree with `wtmpdb last --json` on user, terminal, time
  signed in and time signed out. The 37 records of the binary `wtmp`
  (21 sign-in prompts, 16 sessions) agree with `utmpdump` from Debian 12's
  util-linux 2.38.1, run on the collected copy, on type, process, terminal
  id, user, terminal, host, address and time, to the millisecond.
  `utmpdump` does not print the session, end of process or exit status
  fields, so those are not compared. `utmpdump` gives microseconds and 16
  of the 37 times carry detail below the millisecond that Forensickle
  did not give.
- `sudo_timestamps`: on Linux `sudo` counts its times from when the
  machine started, not as dates; they are given in fields of their own
  (`session_started_since_boot`, `authenticated_since_boot`). The one
  file there was first collected twice, as `/run/sudo/ts/...` and as
  `/var/run/sudo/ts/...`, `/var/run` being a link to `/run`: since then
  a file two patterns reach through different folders is found once, on
  macOS and Linux.
- `sudo_timestamps` and the Rust `sudo` (2026-12-26): Ubuntu 26.04 runs
  sudo-rs 0.2.13 by default, which keeps its files in `/run/sudo-rs/ts`
  in a form of its own, so the artifact found nothing there. The folder
  is now read and the form parsed. On a real machine the one file, 264
  bytes, gave five `tty` records and no errors, which is what its size
  allows (a 4-byte header and five records of 52 bytes), and the
  terminal's device number was that of the first pseudo-terminal. Not
  compared with another tool: none was found that reads this form.
- Remote access tools (2026-12-26): WireGuard and ZeroTier in `tunnels`,
  and RustDesk, NoMachine and MeshAgent in the new
  `remote_desktop_tools`. Read on Ubuntu 26.04 with each tool installed
  from its maker and started once: wireguard-tools 1.0.20250521,
  ZeroTier 1.16.2, RustDesk 1.5.5, NoMachine 10.3.10 and a MeshAgent
  enrolled with MeshCentral 1.3.3. `tunnels` gave 12 entries from 12
  files and `remote_desktop_tools` 142 from 15, none with an error. Set
  beside the files themselves: the WireGuard interface and its one peer
  with the private and preshared keys held back; the ZeroTier node's
  address, the one network it had asked to join and its six saved
  peers; RustDesk's identity for the service and for the person signed
  in, the rendezvous server, and all 87 lines of its three logs with
  their times; NoMachine's 32 settings in force, one section, the one
  session it had served (the desktop itself) and 16 log lines; and the
  MeshAgent's server and device group. No other tool was run: UAC
  copies these files and reads none of them. Not yet seen on real
  records: a RustDesk peer file, which needs a connection made from
  the machine, and a NoMachine session that came from another address.
- Server and database logs (2026-12-26): `database_logs`,
  `mail_server_logs`, `ftp_server_logs`, `samba_logs` and `fail2ban`,
  all new. Read on Ubuntu 26.04 with each server installed, used a
  little and stopped: MariaDB 11.8.6, MySQL 8.4.13 (in its maker's
  container, logging to the usual folder), PostgreSQL 18.7, MongoDB
  8.0.40, Redis 8.0.5, Valkey 9.0.6, Exim 4.99.1, Dovecot 2.4.2, vsftpd
  3.0.5, Samba 4.23.6 and fail2ban 1.1.0. `database_logs` gave 28,368
  records from 10 files, none unread: the three logs of MariaDB and of
  MySQL each, with the refused sign-ins of both in their error and
  general logs and statements over several lines whole; PostgreSQL's
  connections, statements, one error and four refused sign-ins;
  MongoDB's 183 records with its refused sign-in; and the logs of Redis
  and Valkey, which record no sign-ins. `mail_server_logs` gave 30 from
  2 files: three messages followed in and out of Exim, one of them
  undeliverable, and two sign-ins Dovecot refused. `ftp_server_logs`
  gave 46 from 2: a download in both logs and a refused sign-in.
  `fail2ban` gave 84 log records and 5 rows of its database: five
  failed sign-ins found, the block they earned with the five journal
  lines kept beside it, and a block made by hand. `samba_logs` gave 48
  from 13 files, with four refused sign-ins in words and as JSON and a
  file opened and closed by a guest; 22 of them were lines Samba's
  smaller services write with no header, counted as unread on that run
  and since read as records with no time. No other tool was run: UAC
  copies these files and reads none of them. Not yet seen on real
  records: a recipient Exim refuses (it refuses none from the machine
  itself), a host signing in to Exim, an upload or a deletion in an FTP
  log, and a Samba sign-in that was let in for a named account.
- Desktop activity (2026-12-26): `gnome_app_usage`,
  `gnome_session_activity`, `gvfs_metadata`, `tracker_file_index` and
  `editor_recent_files`, all new, and GNOME Text Editor's own list
  added to `recently_used`. Read on the GNOME 50 desktop of Ubuntu
  26.04, none unread. `gnome_app_usage` gave the 11 programs the
  desktop had tallied. `gnome_session_activity` gave 10 changes between
  active and away over four hours. `tracker_file_index` gave 6,093
  rows for the 6,062 files LocalSearch 3.11 had indexed, 2,334 of them
  with text, from a 37 MB database read with its write-ahead log.
  `gvfs_metadata` gave 5 files with something noted, from GVfs 1.60: a
  note, an emblem, an icon's place and a folder's sort order, set for
  the purpose. Four of the five came from a store whose times cannot be
  true, a fault of the library that writes it, and are given without
  one; the fifth has its time. Both journals were empty when collected,
  the stores having just been rewritten; the journal's form was taken
  from the bytes of a real one holding three changes, and is checked by
  a test. `editor_recent_files` gave 8: the two documents LibreOffice
  26.2 had opened, in order, and from Visual Studio Code 1.151 the
  folder opened, its window, and the files opened and left open in it.
  `recently_used` gave the two files opened in GNOME Text Editor, whose
  visited time is written with an offset from UTC and was not read
  before. No other tool was run: UAC copies these files and reads none
  of them. Not yet seen on real files: the list behind Visual Studio
  Code's Open Recent and its saved versions, which the editor did not
  write when it was started and stopped by a script, and a store for a
  volume other than the machine's own.
- The last round for version 0.5 (2026-12-26): Thunderbird's mail in
  `mail_messages`, `browser_local_storage`, `browser_indexeddb`,
  `locate_database` and `zfs_pool_history`, with more programs in
  `program_histories`, `shell_history` and `credential_files`. All read
  on Ubuntu 26.04. No other tool was run beside them: each was set
  beside the machine's own commands or the files themselves.
  `mail_messages` gave the 7 messages Thunderbird 154 held of a mailbox
  made for the purpose: the 5 in the inbox, with the attachment's name
  and a subject written outside ASCII; the one moved to Trash given
  twice, marked deleted in the inbox, where its text still is, and
  present in Trash; the one answered marked replied; and the answer in
  Sent. A first reading took the marks from each message's own header
  and gave neither the deletion nor the reply, because for an account
  whose mail stays on a server Thunderbird records them only in the
  index beside the folder; the index is read now. `locate_database`
  gave 669,448 names from plocate 1.1.23, 59,555 of them folders with
  their times, and the settings; among the names was a file made
  before the rebuild and removed after it, which `ls` no longer shows.
  `plocate -c` run by an ordinary person counts 639,827, since it
  leaves out what that person may not see. `zfs_pool_history` gave the
  61 records `zpool history -il` prints for a pool made for the
  purpose, each command with who ran it, and none unread; a first run
  left 13 lines unread, the lines a record of a call into ZFS runs
  over, which are now joined to their record. `browser_local_storage`
  gave 299 values across Chrome, Chromium, Edge, Brave and Vivaldi, 71
  of them earlier values since replaced and one removed.
  `browser_indexeddb` gave 67 records of 10 sites' databases; 15 hold a
  kind of value that is not read and say so. `credential_files` gave
  both accounts of Tomcat 10's manager with their roles, and the
  database account of a WordPress 7.2. `program_histories` gave the
  lines typed into PHP and MongoDB's shell and nano's searches,
  replacement and the place the cursor was left in a file. Not seen on
  real files: `.ash_history`, which Ubuntu's BusyBox does not write;
  Ruby's history, which was empty; the older MongoDB shell's
  `.dbshell`; an mlocate database; a plocate database with a
  dictionary; the two browser stores on Windows and macOS; and
  Thunderbird with a POP account or with one file a message.
- Thunderbird's mail on Windows and macOS (2026-12-30): `mail_messages`
  takes Thunderbird's folders there too, from
  `%APPDATA%\Thunderbird\Profiles` and `~/Library/Thunderbird/Profiles`,
  with the reader that reads them on Linux. On a Mac the artifact already
  had Apple's Mail, so the rows of both programs are in one table, and
  the columns only Thunderbird fills are empty in a row from Mail. Not
  read on real files on either system: the tests give it a made-up
  folder as Windows keeps one (the path written with backslashes, each
  line ended with a carriage return and a line feed) and a made-up Mac
  profile, and nothing has been compared with what Thunderbird shows.
  A mailbox's name is written with `/` on every system, so that a folder
  has one name wherever it was collected.
- Thunderbird's mail on real files on Windows (2026-12-31):
  Thunderbird 162 on Windows 11 Pro, with an IMAP account, a POP
  account, an IMAP account whose folders keep one file a message, and
  Local Folders, all on a mail server in the lab. Each account was sent
  the same messages, and in each one a message was read, answered,
  starred, moved to a folder and deleted. Collected once with
  Thunderbird open and once after it was closed: 33 and 35 messages.
  The read, answered, starred and deleted flags agree with what the
  server holds, message for message, in all three accounts.
  - Folders kept as one file a message were not read before this
    round, only their indexes were collected. They are read now: each
    file under the folder's `cur` is one message, and its flags come
    from the folder's index by the file's name. Thunderbird named that
    account's inbox `INBOX-1` on disk, and the mailbox is shown so.
  - A file the index no longer lists is shown as deleted. After the
    restart Thunderbird fetched a folder again and left the file it had
    fetched before beside the two new ones, so that folder gave three
    rows, one of them deleted.
  - The POP account's inbox still held the moved and the deleted
    message, marked deleted, because the file had not been compacted.
    Both are shown, marked deleted.
- Snap and Flatpak (2026-12-26): `snap_packages`, `snap_changes` and
  `flatpak_packages`, all new. Read on Ubuntu 26.04 with snapd 2.78 and
  Flatpak 1.16, none unread. `snap_packages` gave 24 rows, the same 24
  that `snap list --all` gives, with the same versions and revisions:
  21 snaps, three of them with the revision before the current one
  kept. `snap_changes` gave the 9 changes `snap changes` lists, each
  with the same status, among them a snap installed and removed for the
  purpose, which is in neither list of what is installed; its install
  names the two revisions fetched with the address, size and SHA3-384
  of each. Nothing of the store sign-in the state file holds is in the
  results, which was checked by searching them. `flatpak_packages` gave
  14 rows: the 10 applications and runtimes `flatpak list -a` gives,
  for the machine and for a person, each with the remote it came from
  and the time it was put in place, which matched when the installs
  were run; both remotes; and both overrides, with the permissions as
  the applications' own metadata and the override files say. A first
  run gave 12: two translation packs were missed, which the collector
  had reached through the link to the build in use and the parser then
  passed over. The parser now reads a build by either way and gives it
  once, and a test holds it to that. Not seen
  on real files: a change that failed, a snap installed from a file, a
  remote other than Flathub. Flatpak's own record of installs and
  removals is in the systemd journal, among the records `journal`
  gives, and is not given a table of its own.
- `sudoers` and `pam_config` read with no errors. Not compared with
  another tool.

#### Sign-ins from other addresses (2026-12-18)

The machine's sign-in records had no host or address, so those fields had
only been compared empty. Three test users were made and each signed in
once over SSH with a key, from `127.0.0.1`, `::1` and the machine's own
address on the local network, and the machine was collected again.
`login_records` now also gives `time_usec` and `logout_time_usec`: the
same times in microseconds since 1970, as `wtmp`, `btmp`, `utmp` and
`wtmpdb` keep them (`lastlog` and `lastlog2` keep whole seconds and leave
them empty).

- `wtmp`: all 40 records agree with `utmpdump` on every field it prints,
  three of them with an IPv4 or IPv6 address, and `time_usec` agrees with
  its microseconds on all 40.
- `lastlog`: all 4 users signed in agree with `lastlog` from Debian 12's
  login 4.13 on time, terminal (the 8 characters it prints) and host. Its
  other 27 users have never signed in, and Forensickle gives no record
  for them.
- `wtmpdb`: its 33 sessions agree with `wtmpdb last --json` on user,
  terminal, host, time signed in and time signed out, to the second, the
  most it prints; 19 have a host.
- `local_accounts` and `local_groups`: 31 accounts and 59 groups, still
  equal to `getent`.

A failed sign-in, which would be written to `btmp`, was not made, so
`btmp` is still read only from made-up files in the tests.

### Linux services, packages and SSH (2026-12-18)

On the same Debian 13 machine, from one collection:

- `installed_packages`: all 1,029 packages of `/var/lib/dpkg/status`
  agree with `dpkg-query` on name, version, architecture, status and
  installed size, all 582 settings files on path, MD5 and whether dpkg
  marks them obsolete, and all 1,029 descriptions' first lines. Two of
  those first lines end in a space, which dpkg keeps; it is kept too.
  The copy dpkg keeps from before its last change and the seven copies
  in `/var/backups` are read as well (8,187 entries); they are not
  compared.
- `package_manager_logs`: all 14,229 lines of `dpkg.log` and its older
  parts, gzip ones included, are read and dated. apt's `history.log`
  gives 201 runs; the packages each list names, by action (1,049
  installed, 342 upgraded, 131 removed, 50 purged), agree with a count
  of the file's own lines. Both logs write the machine's clock time
  with no zone, so `time` is empty and `time_local` is given.
- `authorized_keys` and `known_hosts`: the fingerprint of each of the 1
  and 5 keys agrees with `ssh-keygen -l`. `ssh_config`: 22 settings,
  one for each line of the 3 files that says something.
- `systemd_services`, `systemd_timers`: 245 and 20 files read: 168 and
  11 units' own files, 8 drop-ins, 69 and 9 links that enable a unit.
  The units the links in `/etc/systemd/system` enable are the ones
  `systemctl list-unit-files --state=enabled` gives: 8 of 8 timers, and
  24 of 24 services once a template (`name@.service`) is matched with
  the instance its link names (`name@tty1.service`). Of the system units
  that one file describes with no drop-in, all 127 services and 10
  timers have the `Description` that `systemctl show` gives.

A unit masked by a link to `/dev/null` (5 here, in
`/usr/lib/systemd/system`) was at first not collected: the collector
passed over any path that was not an ordinary file. Such a path is now
recorded and not opened (see `docs/ARCHITECTURE.md`): all 5 are in the
package as `character_device`, with `/dev/null` as their `link_target`,
the same 5 `systemctl list-unit-files --state=masked` gives, and each is
a unit with no settings in the results. The other 40 artifacts collected
the same sources as before, and the same entries apart from the three
read from the running system (processes, connections, the journal),
which change between runs; 99 sources were links and say where they
point.

### Linux AI tools: Claude Code and Ollama (2026-12-18)

The Claude Code and Ollama parsers of macOS and Windows run on Linux too,
with the same checks as there. On the same Debian 13 machine:

- Claude Code: the prompt history (32), the transcript's messages (3,899)
  and the connector logs (362, in 21 files) give one entry for each line
  of the copies the package kept. The connector logs are in
  `~/.cache/claude-cli-nodejs/<project>/` on Linux, as in
  `~/Library/Caches/claude-cli-nodejs/<project>/` on macOS, with no
  `Cache` folder before the project's as on Windows; the project and the
  connector were read only from the Windows form until now, and are read
  from all three.
- Ollama: on Linux it runs as a service whose home is
  `/usr/share/ollama`, so its models are there. All 4 models were found
  there and agree with `ollama list` by name and tag; the service's own
  key was found among the sign-in files. A per-user pattern that names
  its first folder (`~/.ollama/...`) is now followed into such homes even
  when it goes on with `**`; one that goes down from the home itself
  (`~/**`) is still not, as the home can be `/`. Its log is in the
  journal, and its desktop app (conversations, settings) does not exist
  on Linux.
- Not found on this machine, so read only from made-up files: Claude
  Code's helpers and plans.

### Linux of Red Hat's kind: Rocky Linux 9 and 10 (2026-12-19)

Two virtual machines, from the publisher's images of Rocky Linux 9.9 and
10.3. On each, by script: packages installed and one removed, firewalld
rules, a person added, a service, a cron job and an `at` job, a file
SELinux refused, and failed sign-ins over SSH, with `su` and with `sudo`.

- **RPM's packages** are read from its database, 492 on Rocky 10 and 467
  on Rocky 9. Name, version, architecture, time installed, size, signing
  key and build host agree with `rpm -qa` for every one, as do the 433
  and 434 settings files with their hashes and flags, the number of files
  (59,891 and 57,047), and the 230 and 222 scripts packages run.
- **A signature is not checked.** `signed`, `signing_key` and
  `signed_time` are what the package's record says. The names and hashes
  of all the files are in the database and are not given.
- **dnf's history** agrees with a second reading of its database by
  SQLite: 492 and 498 changes, each with its transaction, package,
  architecture and action. The dates and command lines were compared by
  eye with `dnf history`. Upgrades, and failed transactions, are tested
  on made-up data only. The version dnf 5 keeps (Fedora) is below.
- **firewalld's** zones were read by eye against the files. What it ships
  in `/usr/lib/firewalld` is read too, since a zone nobody has changed is
  only there. What each service a zone names covers is given with it
  (see below).
- **Failed sign-ins** over SSH and with `su` are in `btmp` on both, which
  on Debian 13 only those with `su` were.
- **Unchanged parsers** agree with the machines' own commands: accounts
  28 and 26 (`getent`), groups 48 and 46, loaded modules 66 and 66
  (`lsmod`), and the 297 and 250 units `systemctl` lists of the kinds
  read (services, timers, sockets and paths) were all found.
- **Rocky 9 has a second journal**, in `/run`, under the number the
  machine had when it first started. Most of what it holds is in the
  other one too. `journalctl` gives such entries once; here each file is
  read, so they are given for each file.
- **More logs** are collected as `syslog`: `cron`, `maillog`, and the
  `cron.log`, `mail.log`, `kern.log`, `daemon.log` and `user.log` of
  Debian's kind.
- **A build for any Linux.** The agent built on Debian 13 does not start
  on Rocky 9, which has an older C library. Built for
  `x86_64-unknown-linux-musl` it has no need of one, and that build made
  both of these collections. `agent/linux/build.sh` makes it, and it is the
  standard Linux build.

### RPM's older databases: Rocky Linux 8, CentOS 7, openSUSE Leap 15.6 (2026-12-20)

Three virtual machines, from the publishers' images. On each, packages
were installed and one removed, the database was copied, and `rpm` was
asked what it held. Before this, these databases were collected and not
read.

- **Berkeley DB** (`Packages`) is what all three have: 495 packages on
  Rocky 8, 312 on CentOS 7 and 381 on openSUSE. Name, version,
  architecture, time installed, size, signing key and build host agree
  with `rpm -qa` for every one, as do the 499, 390 and 581 settings files
  with their hashes and flags, the number of files (58,247, 40,095 and
  28,121), and the 378, 430 and 580 scripts.
- **RPM's own form** (`Packages.db`, called `ndb`), which newer SUSE
  systems have, was made by `rpmdb` from openSUSE's database, with two
  packages then taken out. All 379 that were left agree in the same way.
  It has not been seen on a system that uses it from the start.
- **Damage** is tested on made-up files only, as is a database written by
  a big-endian machine. A part that cannot be read is said, and the rest
  is given.
- **What was removed** is not looked for in the parts of the file no
  longer in use.
- The standard Linux build ran a full collection on all three, and the
  packages in each collection agree with `rpm` too. The other artifacts
  were not compared there.
- **Not collected yet:** the history yum keeps on CentOS 7
  (`/var/lib/yum/history`) and the one zypper keeps on openSUSE
  (`/var/log/zypp/history`).

### What yum, zypper and dnf 5 did: CentOS 7, openSUSE Leap 15.6, Fedora 45 (2026-12-20)

Three virtual machines, from the publishers' images. On each, by script:
packages installed, removed, upgraded, downgraded and reinstalled, a
group or a pattern of them installed, one whose script fails before it
is installed and one whose script fails after.

- **yum's history** (CentOS 7, 13 transactions): all 83 changes agree
  with a second reading of the database by SQLite, and in transaction,
  action, package and version with `yum history info`. For 11 packages
  replaced by an upgrade `yum` prints a repository with a question mark
  (`@?base`). The history does not hold it, so it is empty here.
- **dnf 5's history** (Fedora 45, 17 transactions): all 1,084 changes
  agree with SQLite and with `dnf history info`, reasons and repositories
  included. dnf 5 left every package's own state at `started`, in
  transactions that went well too, so `transaction_state` is the one to
  go by. It also left its table of what replaced what empty, so
  `old_version` is told by the package's name.
- **A failed script is not a failed install.** dnf 5 gives the whole
  transaction as `error` where a script failed after its package was put
  in place; yum gives the same case as done. `installed_packages` says
  what is there.
- **zypper's history** (openSUSE): every line is an entry, 676 of them,
  with the 1,883 lines of what scripts said in 387 more. The 524 installs
  and 97 patches agree with the file split a second way; zypper has no
  command that shows this history. An upgrade is written as an install,
  with no version before. A package that failed to install has no line of
  its own, only what its script said. Adding, renaming and removing a
  repository are in it.
- **Fedora's packages**: 521, the same as `rpm -qa`.
- Tested on made-up data only: a yum transaction that never ended,
  packages yum skipped and errors yum kept. A repository whose address
  was changed (`rurl`) is not tested at all. No older part of zypper's
  history (`history-<date>.xz`) was seen.

### What a firewalld service lets in: Rocky Linux 9 and 10 (2026-12-20)

On each machine a zone was made that names every service firewalld
ships (225 on Rocky 9, 263 on Rocky 10), and one of the machine's own,
with a range of ports, a protocol, an address it is limited to, and a
service it includes. The shipped `ssh` was given a second port by a file
of the machine's own, and a rich rule refuses `samba` to some addresses.

- **Every service agrees with `firewall-cmd --info-service`**, 226 of
  226 and 264 of 264: ports, protocols, source ports, helpers and the
  addresses a service is limited to. Each service a service includes is
  given with its own parts, as firewalld applies them, and those agree
  too.
- **A file of the machine's own is used in place of the one shipped**,
  as firewalld does: `ssh` is given with ports 22 and 2222, and
  `service_file` says which file was used.
- **A service file that is not XML** has an entry that says so, and the
  service is given with what the shipped file of that name says. What
  firewalld does then differs: on Rocky 9 it did not start at all, and
  on Rocky 10 it set aside every file of the machine's own and used only
  what it ships. Neither is worked out here; the error entry is the sign.
- **The shipped services have no entries of their own.** There are over
  200 and most are not used. Those a zone names are given with it.

### Each process's environment variables on Linux (`process_environment`, 2026-12-20)

Read from `/proc/<pid>/environ`, on Debian 13 and Rocky Linux 10, with a
process started for the test with variables of known values: one that
holds `=`, one of two lines, an empty one, `LD_PRELOAD` and `PATH`.

- **Every process agrees** with the same files read by `tr` at the same
  time, 40 processes on Debian and 43 on Rocky, variable for variable.
  The only differences were values of more than one line, which `tr`
  counts as more than one. The test process's five variables came back
  as they were given, the two lines and the empty value included.
- **What some programs write over their variables is given as it is.**
  `dhcpcd` and `sshd` write the name they show in the process list into
  that part of their memory, so text with no `=` in it is given whole as
  `variable`. Variables a program set after it started are not there.
- **A process caught as it starts** can have what systemd had before it
  became the program: once, just after Rocky started, two `agetty`
  processes, still named `(agetty)`, had two variables, and a moment
  later seven.
- **Without root** the agent asks for it, as it does for everything, so
  a process the kernel will not give was seen only on made-up data.

### Audit rules and SSH host keys (`audit_rules`, `ssh_host_keys`, 2026-12-20)

On Rocky Linux 10, CentOS 7 and openSUSE Leap 15.6, eight rules were
added in a file of `/etc/audit/rules.d` and loaded with `augenrules`:
watches with and without permissions and keys, system calls with
filters and two keys, and an exclusion. Debian 13, which runs the audit
daemon with no rules, was read as it was.

- **Every rule the kernel had loaded** (`auditctl -l`: 8, 8, 9 and none)
  is in `/etc/audit/audit.rules` as read, with what it watches, its
  permissions, its system calls, filters and keys. The kernel gives two
  things back in its own words: `auid!=unset` as `auid!=-1`, and
  `task,never` as `never,task`. Both orders mean the same, and the rule
  is given as written.
- **The files `audit.rules` is made from**, the daemon's settings and
  its plugins' are given too, on all four, with no errors.
- **The host keys' fingerprints** agree with `ssh-keygen -l` for every
  key: 3, 3, 4 and 3.
- **Not checked:** rules loaded by hand with `auditctl` are in no file,
  and are not read. A host key that `sshd_config` keeps somewhere else
  is not followed.

### Neovim's ShaDa file (`program_histories`, 2026-12-20)

Checked on Debian 13 (Neovim 0.10.4) and Rocky Linux 10 (Neovim 0.10.1
from EPEL), after a person and root edited files through a terminal:
searches, a substitution, yanks into named registers, marks set by hand,
an `input()` answered, a global variable set, a file written elsewhere.

- **Item by item**: every item in `main.shada` (40 on each machine) agrees
  with Python's `msgpack` reading the same file: its kind, the time it
  was written, and what it holds (the text, the register's name, type and
  lines, the mark's name, file, line and column).
- **Agrees with Neovim's own**: the command, search and input history
  with `:history`, the registers with `:registers`, the file marks with
  `:marks`.
- **Kept as stored**: Neovim folds repeated jumps as it reads the file
  (5 shown by `:jumps` of the 7 stored); all 7 are given, as for vim.
- **Times**: each item has the time Neovim wrote it, where vim's file
  gives times only to some lines.

### Credential files (`credential_files`, 2026-12-20)

Checked on Debian 13, after making the files with the tools themselves
and made-up values: AWS CLI 2.44 (`aws configure set`: two profiles with
keys, one with a session token, one for single sign-on, and root's own);
kubectl 1.38 (`kubectl config`: a cluster, a user with a token, one with
an embedded certificate and key, one signed in through a command, two
contexts); the Google Cloud CLI 596 (a configuration, and a service
account and a person's account stored by gcloud's own credential store,
which writes `credentials.db`, `access_tokens.db` and the per-account
folder; `gcloud auth activate-service-account` itself asks Google before
it stores anything, so it could not be used with a made-up account);
Podman 5 signing in to a local registry that asks for a password, into
`/run/user`, `~/.config/containers` and `~/.docker/config.json`; Git's
store helper (`git credential approve`, for the person and root, one with
its path kept); npm (`npm config set`); Cargo (`cargo login`); GnuPG
(`gpg --quick-gen-key`); and `.netrc` and `.pypirc` written by hand, as
people write them.

- **Agrees with the tools' own readers**: every profile, key ID and
  secret with `aws configure list-profiles` and `aws configure get`
  (root's too); every user's token, key and command, and the context in
  use, with `kubectl config view --raw`; the accounts with `gcloud auth
  list`, and the access tokens' expiry with what was stored; the
  passwords with `git credential fill`, a password with `@`, `:` and `/`
  in it included; the registry logins with `podman login --get-login`;
  the private keys' file names with the keygrips `gpg --list-secret-keys
  --with-keygrip` gives. npm will not give a token back (`npm config
  get` says it is protected), so the `.npmrc` entry was compared with the
  file's own line, as were Cargo's, `.netrc`'s and `.pypirc`'s.
- **Gone at sign-out**: rootless Podman keeps its sign-ins in
  `/run/user/<uid>/containers/auth.json`, which is removed when the
  person's last session ends. It was collected while the person was
  signed in and was gone from the next collection, after they had signed
  out: it is there to be found only on a machine collected live.
- **Made-up only**: Azure's files (MSAL's token cache, `azureProfile.json`,
  the service principals' secrets), the GitHub CLI's `hosts.yml`,
  Terraform's `credentials.tfrc.json` and AWS's single sign-on and role
  caches are read from made-up files in the form the tools document;
  each needs a sign-in to a real service to be written by the tool.
- **YAML**: `~/.kube/config` and `hosts.yml` are read as kubectl and gh
  write them; a file in another form of YAML keeps its `file` entry,
  whole, with the error.

### Podman (`podman_containers`, 2026-12-20)

Checked on Rocky Linux 10 (Podman 6.1) and Rocky Linux 9 (Podman 5.8),
both keeping their state in SQLite, after running containers as root and
as a person: one left running with a port, a folder of the host given
read only and a made-up secret in its environment, keeping its own log;
one privileged, sharing the host's processes and network, that exited
with an error; one made and then removed; a pod with a container; a
named volume; and two run without root, one keeping its own log.

- **Agrees with `podman inspect`, for root and the person**: every
  container's name, image, state, process, exit code, the times it was
  made and started, the command it was made with, whether it was
  privileged or shared the host's processes, its ports, the host's
  folders it was given and its pod. Its environment agrees but for
  `HOME` and `HOSTNAME`, which `inspect` works out as it runs and which
  are not stored. The images, pods and volumes agree with `podman
  images`, `pod ps` and `volume ls`, and the containers' own logs with
  `podman logs`.
- **A removed container is still seen**: Podman keeps the exit of a
  container after it is removed, with its identifier and time, and it
  is given with `removed` true.
- **The state is the one in each container's record**: the number in the
  column beside it was 1 for every container, whatever its state.
- **BoltDB**: an older Podman's database (`bolt_state.db`) is read too;
  see the Rocky Linux 8 section below. Logs kept in the systemd journal,
  Podman's default, are in the journal artifact, not here.

### Ubuntu 26.04 desktop, side by side with Velociraptor and the system's commands (2026-12-27)

On an Ubuntu 26.04.1 desktop in a virtual machine (kernel 7.0, snap
Firefox and Thunderbird, Flatpak, Docker, a ZFS pool, the lab's servers
and remote access tools installed and stopped), build 0.5.457. One
`full` collection, then 26 of Velociraptor 0.77.5's artifacts and the
system's own commands, all within four minutes. Records were matched by
key, not counted.

The same records on both sides:

- `hosts_file` (8 address and name pairs), `network_interfaces` (8
  interface and address pairs), `package_sources` (23 combinations of
  file, type, address, suite and component), `mount_info` (51 mounts),
  `kernel_modules` (96 loaded, with size, use count and address, and
  the same names as `lsmod`), `authorized_keys` (1), `known_hosts` (2,
  both hashed), `local_accounts` (70, also beside `getent passwd`),
  `local_groups` (105, and the 11 memberships beside `getent group`),
  `cron_jobs` (21 scripts), `login_records` (1 sign-in, same time),
  `process_modules` (170 processes seen by both, the same set of mapped
  files in every one).
- `installed_packages`: 2,379 packages, name, version, architecture and
  state the same as `dpkg-query`.
- `snap_packages` beside `snap list --all` (15, revision and version),
  `snap_changes` beside `snap changes` (10, status and summary),
  `flatpak_packages` beside `flatpak list -a` for the machine and the
  account (9), `docker_containers` beside `docker ps -a` (3),
  `zfs_pool_history` beside `zpool history` (5 commands; the agent also
  gives 53 internal records and 3 ioctls), `fail2ban` beside its
  database (2 blocks).
- `process_list`: 380 processes seen by both, with the same parent,
  program, user and command line in each. The rest started or ended
  between the runs.
- `systemd_journal`: 18,176 entries; `journalctl` gives 18,090 up to
  the collection's start and 18,187 up to its end.
- `locate_database`: 568,656 names; `plocate -c` counts 568,654.

Where the two differ, and which is right:

- **A program inside a snap.** One process (a `sleep` started by the
  cups snap) has a different hash in each. Velociraptor hashes the file
  at the program's path as the machine sees it; the process runs in the
  snap's own mount namespace, where that path is another file. The
  agent hashes the file the process is running, and `sha256sum
  /proc/<pid>/exe` gives the agent's value.
- **A user's crontab.** For `17 3 * * * /bin/true # comment`
  Velociraptor reads the command as the user and the comment as the
  command; a file under the spool has no user column. The agent gives
  the command.
- **Package versions.** Velociraptor gives `1.28` for seven GStreamer
  packages whose version is `1.28.2-1ubuntu0.6` and the like, and for
  one package a line of its description as its name. `dpkg-query`
  agrees with the agent on all nine.
- **An IPv6 listener.** Velociraptor gives `::100:0` for a socket
  listening on `::1`.
- **Sockets.** The agent has every TCP socket Velociraptor has, and
  12 more: a listener shared by several processes once for each (nine
  web server workers), and the one systemd holds for a service it
  starts on demand. Beside `ss`, one connection differs, opened between
  the runs.
- **Neighbours.** `Proc.Arp` gives 8 IPv4 rows from `/proc/net/arp`;
  the agent gives those and the IPv6 and multicast entries the kernel
  holds (29). Six entries that never resolved have no hardware address
  in the agent and zeros in Velociraptor.
- **Set-user and set-group files.** Velociraptor looks under `/usr`
  only: 92 files, all in `file_listing` with the same bits, and 21 more
  that are the same files again through the link `/usr/bin/X11`. The
  agent has 8 outside `/usr` (four browsers' sandbox helpers under
  `/opt`, one under `/etc`, three inside a container's layer).
- **History files.** `Sys.BashHistory` takes every `.*_history` file as
  shell history, so it lists the PHP, Python and SQLite prompts with
  Bash's. The agent has the same lines, Bash's 6 in `shell_history` and
  the other 12 in `program_histories`.

Gaps this run confirms, all listed before in
`docs/COVERAGE_LINUX.md`:

- `Sys.Services` gives what systemd says of 101 loaded service units
  now. `systemd_services` has the unit file of 96 of them; the other
  five are instances of a template or made at run time and have no file
  of their own. It does not give the state.
- `systemd_services` read service, socket and path units and
  `systemd_timers` the timers; target, mount and slice units were not
  read.
- `Syslog.SSHLogin` and `Applications.Chrome.Extensions` returned
  nothing on this machine (the agent gives 4,281 lines in `auth_log`
  and 12 extensions). The machine starts through BIOS, so there was
  nothing for either tool's Secure Boot artifact.

Not compared through the harness: there are no mapping files for these
artifacts, so the fields were set beside each other by hand.

Two things changed the same day because of this run, and were checked
on the same machine:

- `systemd_services` reads mount, automount, swap, target, slice and
  scope units too. Of the 665 units `systemctl list-unit-files` gives,
  every one is in `systemd_services` or `systemd_timers` (501 before).
- `process_list` gives `mount_namespace`, the kernel's number for the
  set of mounts a process sees, and `host_mount_namespace`, whether it
  is the first process's. The numbers agree with `readlink
  /proc/<pid>/ns/mnt`. 30 of 380 processes have their own: the snap's
  processes, the `sleep` above among them, and services systemd starts
  with a view of their own (`ProtectSystem=` and the like), whose
  programs are the machine's files all the same.

### Linux on ARM64: Ubuntu 26.04 beside the same release on x86_64 (2026-12-30)

Every Linux run above was on x86_64. This one sets an ARM64 system
beside an x86_64 one of the same release: Ubuntu 26.04.1 desktop in a
virtual machine on each (kernel 7.0 on both, the ARM64 one on Apple
silicon). The same commit was built on each with `agent/linux/build.sh`,
on its own processor: `forensickle-linux-aarch64` and
`forensickle-linux-x86_64`, build 511.

The x86_64 machine is the lab of the run of 2026-12-27 above. The ARM64
machine was set up by the same scripts, with made-up values throughout.
What could not be set up there: Chrome, Edge, Opera and Dropbox have no
build for Linux on ARM64. VS Code came from its maker's ARM64 package,
since its snap has none.

One `full` collection as root on each:

- The same 191 artifacts on both. None failed on either, and neither
  package's manifest has a message against any artifact.
- 136 artifacts found sources on both. Nine found sources on x86_64 and
  none on ARM64: the six of a command-line tool that is not part of the
  lab's scripts, `dropbox_metadata`, `browser_indexeddb` (no page the
  browser was shown there made such a store) and
  `grok_build_transcripts`. One found sources on ARM64 only,
  `gnome_session_activity`. 45 found none on either.
- 1,476,195 entries on ARM64 and 1,411,961 on x86_64. Six on ARM64 say
  they could not be read, and they are the same six on x86_64: kernel
  settings the kernel refuses to give. x86_64 has three more, values in
  the IndexedDB store ARM64 does not have.

What reads the kernel and what depends on the processor, on the ARM64
machine before the lab was set up on it, beside the system's own
commands. Records were matched by key.

- `process_list`: 257 processes seen by both, the same parent and user
  in every one (`ps`). The rest started or ended between the two.
- `kernel_modules`: 51 loaded, the same names, sizes and addresses as
  `/proc/modules`.
- `mount_info`: 42 mounts, the same numbers and mount points as
  `/proc/1/mountinfo`.
- `bpf_programs`: 25 programs, the same numbers, names and tags as
  `bpftool prog show`.
- `uefi_boot_entries`: the 4 entries `efibootmgr` gives, and the same
  one as the entry the machine started from. `secure_boot`: 6
  certificates in `db`, 2 in `KEK` and 1 in `PK`, as `mokutil` counts
  them.
- `network_interfaces`: both interfaces with the same hardware
  addresses, and the same 4 addresses (`ip addr`). `arp_cache`: both of
  the neighbours `ip neigh` gives, and 10 more that the kernel holds
  for IPv6 and multicast, as on x86_64.
- `network_connections`: all 12 listening sockets `ss` gives, and one
  more that is not a listener, the DHCP client's connected socket.
  `unix_sockets`: 564 of 569 by inode, the rest opened or closed
  between the two.
- `connection_tracking`: nothing while the kernel tracked nothing. With
  a firewall table that makes it track, 7 connections, one of them a
  ping just sent, with its addresses, its one packet each way and its
  84 bytes.
- `process_modules`: the same set of mapped files as
  `/proc/<pid>/maps` in each of the 88 processes still running.
- `installed_packages`: 1,550 packages, name, version and architecture
  the same as `dpkg-query`. `local_accounts`: the 49 names in
  `/etc/passwd`.
- `systemd_journal`: 7,704 entries, which is what `journalctl` gives up
  to the moment the collection started (7,707 up to its end).

One fault was found, and it is the kind this run was for:

- **Sign-in records.** `wtmp`, `btmp`, `utmp` and `lastlog` are the C
  library's own structures written to disk, and they are not the same
  on both processors. A record of the first three is 384 bytes on
  x86_64 and 400 on ARM64, where the session and the time are 64-bit
  numbers and what follows them is further on; a `lastlog` record is
  292 bytes and 296. `login_records` read every file as x86_64's, so
  one written on ARM64 came out as records that started in the wrong
  places. It now reads each file in the layout that makes sense of more
  of its records. Ubuntu 26.04 no longer writes these files, so the
  collection did not show it. It was checked with records the C library
  itself wrote on each machine, the same made-up sign-ins on both
  (1,600 and 296,296 bytes on ARM64, 1,536 and 292,292 on x86_64): the
  entries are the same.

No other reader was found that takes a structure of the C library's
from disk. The rest read formats laid out the same on every processor,
or ask the kernel, which the comparisons above cover.

The desktop build (`agent/linux/desktop.sh`) on the same ARM64
machine: started from the desktop, it asked for root through the
desktop's own dialog, opened its window, ran a `triage` collection (45
artifacts, none failed) and opened the report in the browser as the
account signed in, not as root. Started from a remote session it opens
without root rights and says so, since the desktop's dialog cannot be
shown there.

Not done: no other tool was run beside the agent on ARM64. No other
distribution was tried on ARM64, and none that still writes `wtmp`, so
the sign-in records were read from files made for the test and not
from a system's own. The machine was a virtual one.

### What Linux had that macOS did not (2026-12-27)

Artifacts added for Linux whose programs run on a Mac too. On an Intel
Mac with macOS 26, each program installed from its maker and used once,
then one collection of the five artifacts.

- `virtual_machines`, VMware Fusion (new): 5 machines, each with its
  disk, adapter and, for four, the port its screen is shown on over
  VNC; one shared folder and one snapshot, whose time is the second
  `vmrun snapshot` ran; Fusion's 2 networks with their address ranges;
  the 1 address its DHCP server gave, tied to the machine whose adapter
  has that address; and the 3,431 lines of one machine's two logs, each
  with its time, 6 of them changes of power state.
- `virtual_machines`, Fusion machines kept elsewhere (added later the
  same day): four of the five machines above were in a folder named
  `VMs` and not on Fusion's list, and the first collection had them only
  through a changed copy of the registry. That folder is now collected.
  The logs VMware's tools keep under `Library/Logs/VMware` are read as
  well, one `use` row for each machine a log names. Of 16 such logs 3
  name a machine, and each gave one row with the line and time of the
  first mention, the last power state and the process that ran the
  machine, the same as `grep` finds in the log. A fourth row came from
  another account's log and named a machine whose settings file is no
  longer there, which the row says.
- `virtual_machines`, VirtualBox: the machine `VBoxManage` made, with
  its disk, read-only shared folder, forwarded port and snapshot, the
  same as `VBoxManage showvminfo` gives, from its settings and from the
  copy kept before the last change; and the 135 lines of the service's
  log.
- `tunnels`: ngrok's agent settings and 2 tunnels (`ngrok config check`
  passes on the file), cloudflared's tunnel, credentials file and 3
  ingress rules (`cloudflared tunnel ingress validate` passes), and
  ZeroTier's node, port, the network joined and 6 peers, one for each
  file. No token or secret is in the results.
- `remote_desktop_tools`: RustDesk's identity, settings with the
  rendezvous server it chose, and the 45 lines of its two logs.
- `web_server_logs`: the 5 requests made to the Apache that comes with
  macOS and the 4 lines of its error log.
- `editor_recent_files`: the document opened in LibreOffice, and for
  Visual Studio Code the folder opened, the window, the file opened and
  the one left open.

On an Apple silicon Mac with macOS 27, MySQL, PostgreSQL, MongoDB, Redis
and nginx installed with Homebrew (which no longer installs on an Intel Mac), each
started once, used and stopped:

- `database_logs`: every line of the four logs, 86 of MySQL's error
  log, 16 of PostgreSQL's, 263 of MongoDB's and 81 of Redis's, with no
  line unread. MongoDB's 2 refused sign-ins have their user, database
  and client, and every one of its lines a time in UTC. The
  2 sign-ins MySQL refused have their user and client; PostgreSQL's
  refused role, missing database and failed query are there with their
  level. PostgreSQL writes its times with a zone's short name there,
  and Redis with none, so those lines have the time as written and no
  time in UTC, as on Linux.
- `web_server_logs`: nginx's 4 requests, each with its status, referer
  and user agent, and the 3 lines of its error log.

Not added on macOS, and why: the paths Homebrew used on Intel Macs, under `/usr/local`, which were
not seen; NoMachine and MeshCentral's agent
(not installed); Tailscale, WireGuard and VS Code's Remote Tunnels (not
set up, so their files were not seen); `vnc_config` (a Mac's own screen
sharing is in `remote_management`); `docker_containers` (on a Mac the
containers are inside a Linux disk image); `cloud_agents` (needs a
machine registered to a cloud account).

### Windows: cloud agents (2026-12-28)

`cloud_agents` reads, on Windows, the logs of AWS's Systems Manager
agent and Azure's Windows agent, and the SSM agent's settings. Both
agents were installed on Windows Server 2022 from their makers' signed
installers (SSM agent 3.3.6133.0; Azure's Windows VM agent
2.7.41491.1117), on a machine that is in neither cloud, so each started,
looked for its cloud and wrote what it found.

- The SSM agent's logs (`C:\ProgramData\Amazon\SSM\Logs`) are in the
  same form as on Linux: all 138 lines of its log and 43 of its error
  log, each with its time and level, and the 6 lines of its audit file.
- Azure's agent writes its own form on Windows (`C:\WindowsAzure\Logs`):
  `[thread] time [level] message`, and in its monitoring log, which is
  UTF-16, `[process:thread, date, time, level] message` in local time.
  Both are read now: every line of the four logs that is not blank,
  4,415 in all, the network tables the agent writes under a dated line
  kept as they are, each a line of its own as on Linux.
- Collected by the agent on the same machine an hour later: all seven
  log files the agents had written by then, with no error.
- Then the SSM agent was registered to an AWS account with a hybrid
  activation, and a PowerShell command was sent with Run Command. SSM
  keeps what it ran under `C:\ProgramData\Amazon\SSM\InstanceData`,
  laid out as in `/var/lib/amazon/ssm`: the command, with its script
  (`_script.ps1`, which SSM writes with a byte-order mark, now taken
  off), all 57 lines of its output, and the two copies of the output
  SSM keeps on Windows (`stdoutConsole`, `stderrConsole`) among the
  folder's files; and the registration, with the managed instance id
  the console showed, from both the registration file and the key in
  the vault. No private key is in the results. The record of each
  document is read from the same place; none was left once the command
  had finished.
- Then the same machine was joined to Azure Arc (Connected Machine agent
  1.71), which runs Azure's extensions on a machine outside Azure as
  Azure's own agent does on an Azure machine, in the same place: a
  script was run with the Custom Script Extension (1.10.24) and another
  with Run Command (2.0.23). Each run's settings, its report and Run
  Command's script are read from `C:\Packages\Plugins`; the reports
  start with a byte-order mark, now taken off, and the Custom Script
  Extension reports what the script printed as sub-statuses (`StdOut`,
  `StdErr`), now given as the row's output; Run Command's is the
  report's message. Arc keeps each handler's log, in a fourth line form
  (`[pid+thread] [month/day/year time] [level] message`), and the output
  of the handler's own commands in `C:\ProgramData\GuestConfig\extension_logs`,
  and its agent's logs in `C:\ProgramData\AzureConnectedMachineAgent\Log`:
  all read, every line.
- Then a Session Manager session was opened on the machine from the
  console, a few commands typed and the session ended (2026-12-29). The
  agent left a folder for the session under `InstanceData\<instance>\
  session\orchestration`, named for the session, which begins with the
  name of the AWS user who opened it, with four stream files, all empty:
  no session logging was set, and no transcript was left on the
  machine. The folder is now collected, a row to each file with the
  session and the files' times. The session worker's log
  (`ssm-session-worker.log`) was already read: all 44 lines. The agent
  signed the session in as `ssm-user`, a local account it made in
  Administrators the first time; `local_accounts` gives it, with its
  creation time and group, disabled once the session had ended.
- Then a Windows Server 2022 machine was made in Azure itself (Azure
  Edition, VM agent as Azure installs it), with no public address, and
  a script was run on it with Run Command (the handler
  `Microsoft.CPlat.Core.RunCommandWindows` 1.1.23) and another with the
  Custom Script Extension (1.10.24) (2026-12-29). The collector was run
  on it with the full profile, with no error. Each run's settings,
  report and Run Command's script were already read from
  `C:\Packages\Plugins`, as on the Arc machine, and the agent's logs
  in `C:\WindowsAzure\Logs`: 1,852 lines. Each handler keeps its log
  in `C:\WindowsAzure\Logs\Plugins\<handler>\<version>`, in the
  handler line form seen under Arc, and a record of each command it ran
  (`CommandExecution.log`), whose timed lines are
  `[2026-12-29T13:31:44.123Z] message`. Both are now collected and
  read, every line, the timed lines in UTC.

### Windows: Tailscale (2026-12-28)

`tunnels` reads Tailscale's state on Windows by the same reader as on
Linux. Tailscale for Windows 1.106.6 was installed on Windows 10 22H2
and Windows 11 Pro and signed in to a headscale control server in the
lab, as on Linux: no account with Tailscale is needed for a real state.
The Windows 10 machine offered itself as an exit node; the Windows 11
one shared a folder with `tailscale serve`, which the other read over
the tailnet.

- The state is `C:\ProgramData\Tailscale\server-state.conf`, in the
  same form as `tailscaled.state` on Linux, except that the profile in
  use is kept for each Windows user (`_current/<SID>`) and not once.
  Both are read now.
- On each machine the profile agrees with `tailscale status`: the
  account, the control server and the tailnet; the exit node offered
  agrees with `tailscale debug prefs`; the shared folder and its address
  agree with `tailscale serve status`. No private key from the state is
  in the results.

### Windows: Docker containers (2026-12-28)

`docker_containers` is read on Windows by the same reader as on Linux,
with Windows paths: Docker's engine keeps a Windows container's files in
`C:\ProgramData\docker` as it keeps a Linux one's in
`/var/lib/docker`, in the same form. Checked on Windows Server 2022
Standard with the Containers feature and Docker's engine 29.10.2, and
three made-up containers of `nanoserver:ltsc2022`, run with process
isolation: one left running with an environment variable, a published
port, a bind mount, a label and a restart policy; one that wrote 12
lines and exited with code 3; one made and never started.

- All 3, each the same as `docker inspect` gives it: state, exit code,
  process, isolation (in `host_config`), address, and what the host let
  it do. Both names of the image.
- Every log line: 1,392 from the running container and 12 from the one
  that exited, the same as `docker logs`. A Windows container ends its
  lines with `\r\n`; both are taken off, where only `\n` was.
- Docker Desktop's Linux containers are kept inside the disk of its own
  virtual machine and are not read.

### Windows: virtual machines (2026-12-28)

`virtual_machines` is read on Windows by the same reader as on Linux and
macOS, with Windows paths. VMware Workstation 26H2 and VirtualBox 7.2
were installed in the Windows 11 virtual machine. A machine was made in
each, from the command line: a disk, a writable and a read-only shared
folder, a NAT and a bridged adapter, a forwarded port and a snapshot,
then booted from a small Linux CD for 100 seconds so that VMware's DHCP
server gave it an address. A second VirtualBox machine was made and
taken off VirtualBox's list. A port was passed in through VMware's NAT
as its Virtual Network Editor writes it, and the VMware machine was
opened in Workstation, which writes its list of machines.

- Everything was found as made: both machines with their disks (and the
  CD, looked up where it is), folders, adapters, forwarded ports and
  snapshots; the machine taken off VirtualBox's list as not registered;
  VMware's two networks from the settings of its DHCP server, the NAT one
  as such; the lease, with the name the guest gave and the machine whose
  adapter has its address; the port passed in.
- The logs, line for line: 5,319 rows from VirtualBox's (each machine's
  and the service's) and 3,276 from VMware's, the same as the lines in the
  files. 39 logs of `vmrun` and `vmcli` each name the machine they worked
  with, with the path it had then.
- Workstation keeps one file of leases for all its networks, where Fusion
  keeps one for each; a lease is given the network whose range its address
  is in. `vmnetnat.conf` names its network (`device = vmnet8`) where
  Fusion's `nat.conf` is in a folder named for it.
- Two faults found on the way, on every system: VirtualBox writes
  `enabled` only for an adapter that is switched on, and one without it
  was listed as an adapter (8 a machine, where 1 was in use); and a
  machine on VirtualBox's list written with `\` was named by its whole
  path.
- Hyper-V's machines are not read.

### Windows: printers and print jobs (2026-12-28)

`printers` and `print_jobs` have readers of their own on Windows
(`win_printing`). In the Windows 11 virtual machine a made-up network
printer was added (Generic / Text Only, on a TCP/IP port to
`192.0.2.50:9100`, shared, paused), and four jobs were sent to it: from
PowerShell, through its share with `print`, and twice from a .NET
program that names its document (once with 2 copies, once with the
machine's time zone set to Pacific for the time check).

- `printers`: Windows keeps them in the SOFTWARE hive, under
  `Microsoft\Windows NT\CurrentVersion\Print\Printers`; the SYSTEM
  hive's `Control\Print\Printers` is a link to it (`reg export` follows
  it, a saved hive does not have it). The ports and their addresses are in
  the SYSTEM hive. Read on the machine's saved hives: 5 printers, the same
  as `Get-Printer` and the key's subkeys, the lab printer with its port's
  address, share name, state and the SID of the account that added it.
  Three were lent by the Remote Desktop client that signed in to the
  machine (`... (redirected N)`, ports `TS001` to `TS003`), and their keys
  were still there after it left: each names a printer of the client
  machine's own.
- `print_jobs`: from the shadow files (`.SHD`) in the spool folder, both
  the numbered ones and Windows 11's `FP` ones, which the spooler holds
  open but lets be read. All 4 jobs, each the same
  as `Get-PrintJob` in number, document name, user, time (to the
  millisecond) pages and size, with copies, paper, the machine sent from
  (`\\[::1]` for the job sent through the share) and the user's SID. The
  time is in UTC: with the machine set to Pacific time, the record said
  14:57 where the clock said 06:57. The spool files (`.SPL`), which hold
  what was printed, are not taken.

### Windows: the backup right, routes and process environment (2026-12-28)

**Files only SYSTEM may open.** The collector turns on Windows' backup
right (`SeBackupPrivilege`) at the start of an elevated collection, and
says in its log whether it holds it. A file whose permissions refuse an
administrator is opened again for backup, which reads it whatever they
say; every other file is opened as before. Such a read cannot ask
Windows to leave the file's last-access time alone (that takes the right
to write its attributes). WireGuard's `lab0.conf.dpapi`, refused before,
is now in the package: 478 bytes, starting with the fixed header of a
DPAPI blob. It is not decrypted, and the tunnel is still named and said
to be encrypted.

**`routing_table`** is read on Windows through `GetIpForwardTable2`, the
table `route print` and `Get-NetRoute` show, with what made each route
(`protocol`, `origin`) as columns of their own. In the Windows 11
virtual machine, with one route added by `route -p` and one by
`New-NetRoute`: 33 routes, IPv4 and IPv6, each the same as
`Get-NetRoute -PolicyStore ActiveStore` gives in destination, gateway,
interface, metric and protocol, both added routes among them as
`netmgmt`, and ZeroTier's default route from the tunnels above.

**`process_environment`** is read on Windows from each process's own
memory (its environment block, found through the PEB), with the debug
right switched on, as the modules of a process are. 6,037 variables of
191 processes. A process started with two made-up variables of its own,
and the program it ran, both had them. Its 41 variables were the 40
`set` lists in a process started the same way, and `=C:`, the drive's
current folder, which `set` does not show. 19 processes refused, each a
protected one (`lsass.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`,
`services.exe`, Defender's, some `svchost.exe`) or one with no
environment of its own (`Registry`, `Memory Compression`).

### Windows: database and web server logs (2026-12-28)

`database_logs` and `web_server_logs` are read on Windows by the readers
written for Linux, through `drive_paths::with_slashes_each` (the same as
`with_slashes`, for a reader that hands on each entry as it reads it),
with the places Windows keeps the logs. Checked in the Windows 11
virtual machine, each server installed with its own installer or from
its maker's download and used with made-up values: MySQL 8.4.13,
MariaDB 13.1.2, PostgreSQL 17.12, Apache 2.4.72 (the Apache Lounge
build), nginx 1.31.11 and Tomcat 11.0.30. Each had sign-ins refused,
statements run (a table made, read and dropped, a slow query, an account
made with every right) or requests made (some of them probes), and each
log's records were counted beside the file:

- MySQL in `ProgramData\MySQL\MySQL Server 8.4\Data`, its logs named
  for the computer: 17 error log records, 9,484 general log records (most
  of them from setting up the data folder) and 3 slow log records, the
  same as the records the files hold. A refused sign-in shows in the
  general log with the user and where from; MySQL 8.4 writes it to the
  error log only at a higher verbosity. MySQL writes a password in a
  statement as `<secret>`, and that is given as stored.
- MariaDB in `Program Files\MariaDB 13.1\data`: 24 error log records
  (the refused sign-in with its user and host), 19 general log records
  and 2 slow log records. Two binary files there with a log's name,
  `ddl_recovery.log` and `tc.log`, are passed over. On Windows the
  second line of the banner a query log starts with is `TCP Port: 3307,
  Named Pipe: MySQL`, where Linux writes `Tcp port:`; it was given as a
  record of its own, and is now read as part of the banner.
- PostgreSQL in `Program Files\PostgreSQL\17\data\log`: 26 records. Its
  installer sets `log_line_prefix = '%t '`, the time alone, so a line does
  not say who; a refused sign-in names the user in its message
  (`password authentication failed for user "..."`), and that is now
  read into `user`. The same holds on Linux where the prefix leaves the
  user out, as the default on RHEL and Fedora (`%m [%p] `) does.
- Apache in `C:\Apache24\logs` (`access_log`, `error_log`): 8 requests
  and 8 error lines. nginx in its unpacked folder at the top of the
  drive: 8 requests and 4 error lines. Tomcat under `Program
  Files\Apache Software Foundation\Tomcat 11.0\logs`: 7 requests, the
  refused sign-in to its manager among them with its user and status.
  Tomcat was told apart by `tomcat` in the path, which Windows writes
  as `Tomcat 11.0`; it is now matched whatever the case.

Neither reader gave an error on any line. MongoDB and Redis are not
read on Windows: Redis is not made for it, and MongoDB was not tried.

### Windows: tunnels and remote desktop tools (2026-12-28)

`tunnels` and `remote_desktop_tools` are read on Windows by the readers
written for Linux, through `drive_paths::with_slashes`, with the places
Windows keeps the files. Checked in a Windows 11 virtual machine (build
26300, with Secure Boot and a TPM), each tool installed from its maker
and used once with made-up values: WireGuard 1.1.1, ZeroTier 1.16.2,
ngrok 3.3.1, cloudflared 2026.12.2, RustDesk 1.5.5, NoMachine 10.3.10,
and a MeshAgent enrolled with a MeshCentral 1.3.3 server on the machine
itself. Each file's entries were set beside the file:

- `tunnels`: ngrok's agent settings and its tunnel; cloudflared's tunnel,
  credentials and 2 ingress rules; ZeroTier's node, port, token, the
  network joined (which `zerotier-one -q listnetworks` shows) and 2
  peers, one for each file.
- WireGuard on Windows keeps a tunnel imported in its window as
  `Data\Configurations\<name>.conf.dpapi`, encrypted by Windows for
  the SYSTEM account. The collector was refused it even as an
  administrator (it now reads it with the backup right; see above), so
  the tunnel is not in the results; the file's place
  is in the registry, and a tunnel read from it is named and said to be
  encrypted. Its log, `Data\log.bin`, is a ring of 2,048 lines of 512
  bytes, each with its time in nanoseconds. All 41 lines written were
  read, in order, the same as decoding the ring by script gives: the
  tunnel's start, the peer it tried at `192.0.2.10:51820` and each
  handshake retried, its shutdown, and the manager starting the window
  for `ada`.
- `remote_desktop_tools`: RustDesk's identity, settings and window
  settings, both the person's (`%APPDATA%\RustDesk`) and the service's
  (in the LocalService account's profile), and every line of its four
  logs (6, 17, 27 and 3); NoMachine's 23 node and 11 server settings in
  force and its one server section; MeshAgent's server
  (`wss://127.0.0.1:8443/agent.ashx`) and device group, as its `.msh`
  file has them.
- NoMachine's logs on Windows come in two forms Linux's do not: the
  service's log writes a time with no date, and the USB log writes the
  day first (`28.12.2026 01:58:46  - ...`). Both are read now, times
  kept as written: 39 lines of the service's 44, the other 5 being the
  continuations of the lines before them, and the USB log's 4. A
  session's log also says in `Session:` lines when the session started;
  these were joined to the line before them on Linux too, and now stand
  by themselves.

Not added on Windows, and why: Tailscale (installed, but its state is
filled only once an account signs in, so a signed-in state was not
seen; added since, see "Windows: Tailscale"); a RustDesk peer file and a NoMachine session from another
address (both need a connection made from another machine); cloudflared
installed as a service, and ngrok's older `.ngrok2` folder (not seen).

### What Windows and macOS had that Linux did not (2026-12-27)

Artifacts the other two systems had and Linux lacked, though the same
programs run there: printers and print jobs, shares, Bluetooth devices,
TeamViewer, Dropbox, Grok Build (formerly Cursor) and Antigravity. On
the same Ubuntu 26.04.1 virtual machine, with each installed and used,
one `full` collection.

- `printers`: 3 printers and 1 class, the same names and addresses as
  `lpstat -v`, the default the one `lpstat -d` names, and the copy CUPS
  kept from before the last printer was added, which has 2. One printer
  is a real network printer set up without a driver (IPP Everywhere),
  the others raw queues.
- `print_jobs`: the 3 jobs of `lpstat -W all -o`, each from its own
  file with its name, sender, printer, copies and state (one held, two
  completed, one of those printed on paper), and again from the
  service's list and its earlier copy.
- `shares`: the 4 sections `testparm -s` gives, `[global]` as the
  server's row, and the user share `net usershare info` gives, with the
  same folder, comment and guest setting.
- `bluetooth_devices`: two adapters paired with each other (virtual
  ones, `btvirt`), so each has the other as a device. 2 adapters, 2
  paired devices and 2 seen, one for each `settings`, `info` and
  `cache` file under `/var/lib/bluetooth`. Each paired device names the
  five keys held; no key is in the results.
- `teamviewer`: the 79 lines of the service's log that begin with a
  time, each with its time, process and thread. The other 19 lines of
  the file are the continuation of a line before. No connection was
  made, so there are no connection lists to read.
- `antigravity_*`, signed in and with one conversation that wrote a
  file and ran a command: the 1 conversation of the summaries database,
  the 5 lines of `history.jsonl`, the 12 steps of the full transcript
  (the cut transcript beside it is left, as it should be), both step
  output files with their text, the settings file, and the 474 lines of
  the three logs.
- `grok_build_*`, signed in on an account with no paid plan, which the
  editor refuses to answer: the 3 conversation records of the state
  database, the one line of the transcript it wrote for the refused
  question (`turn_ended`, `error`), the workspace opened and 270 values
  of its state databases. Its code tracking database has no rows yet,
  and `grok_build_ai_code` gives none. A conversation with replies and
  tool output was not read on Linux; that reader is the one checked on
  Windows and macOS, and the files are in the same places.
- `dropbox_metadata`: the client's databases are collected and not
  parsed, as on the other two systems.

### What a Linux machine logs, and what it enforces (2026-12-24)

On Debian 13, Ubuntu 24.04, Rocky 9 and CentOS 7, with made-up rsyslog
rules (a rule that throws messages away, a forwarding rule inside an
`if` block, a legacy `@@` forward), a journald drop-in keeping the
journal in memory, sudo set to record sessions, and on Rocky 9 and
CentOS 7 `setenforce 0` with a boolean turned on, then all taken away.

- `log_config`: rsyslog's stock files on Ubuntu 24.04, Rocky 9 and
  CentOS 7, statement for statement (Rocky 9's `rsyslog.conf` has 12,
  RainerScript objects over several lines among them), and the made-up
  rules with their conditions, forwards and the messages thrown away;
  Ubuntu's own rule that throws away cloud-init's messages is marked.
  The journal's settings agree with `systemd-analyze cat-config
  systemd/journald.conf`. Debian's default `syslog-ng.conf`, from its
  package, gives its 68 statements, each source, destination, filter and
  log path.
- `sudo_sessions`, beside `sudoreplay -l`: every session (19, 14, 8 and
  12), with the same user, run-as user, folder, terminal and command;
  what was typed and shown, uncompressed, and how long each ran from
  the timing file. sudo 1.9 writes `log.json` beside `log`; CentOS 7's
  sudo 1.8 writes only `log`, which is read in its place.
- `security_modules`: on Rocky 9, 366 booleans as `getsebool -a` gives
  them and 441 policy modules as `semodule -lfull` gives them, priority,
  language and whether enabled the same; on CentOS 7, 316 and 407, its
  policy store under `/etc/selinux`. `setenforce 0` shows as not
  enforcing though set to at start, as `sestatus` says. On Debian 13 and
  Ubuntu 24.04, 112 and 118 AppArmor profiles and their modes, and 1 and
  13 confined processes, as `aa-status --json` gives them. The loaded
  modules agree with `/sys/kernel/security/lsm` on all but CentOS 7,
  whose kernel has no such list.

### Other ways to start a program or keep a way in, on Linux (2026-12-24)

On Debian 13, Ubuntu 24.04, Rocky 9 and CentOS 7, made-up entries were
written for each (a TCP wrappers rule that runs a command, a `+ +` line
in `.rhosts`, an xinetd service that starts a shell, an Upstart job and
an inittab line that respawn, a user's own D-Bus service, a polkit rule,
launchers, a TigerVNC password set with `vncpasswd`, Git repositories
with hooks), read beside each system's own files, then taken away.

- `access_lists`, beside `tcpdchk -v` on Debian 13 and Ubuntu 24.04: the
  same rules in the same order, daemons and clients the same. tcpdchk
  gives a rule continued with `\` by its last line, Forensickle by its
  first. Rocky 9 and CentOS 7 have no tcpdchk.
- `inetd_services`: every service block of every file in
  `/etc/xinetd.d`, as many as `grep -c service` counts (Debian's
  `chargen` file holds two), and each line of `/etc/inetd.conf`.
- `dbus_services`, beside the names the bus says it can start
  (`ListActivatableNames`, by `dbus-send` or `busctl`): Debian 13 16
  system and 6 session, Ubuntu 24.04 16 and 8, Rocky 9 14 system,
  CentOS 7 10 and 2, the same names each time.
- `polkit_rules`: the made-up rule that answers yes is marked as
  granting, and `pkcheck` lets the user do that action without a
  password while it still refuses another, on all four.
- `desktop_entries`, beside Python's `configparser` reading the same
  files: every file, with the same name and command.
- `vnc_config`: the password `vncpasswd` was given, and the view-only
  one, decoded. TigerVNC 1.14's log, after a connection and a failed
  sign-in made on purpose: both connections, their ends and the failure,
  with where from and when. Debian's `vncserver-config-defaults`, which
  is Perl, is read as Perl.
- `git_config`, beside `git config --file <file> --list`: 17, 16 and 16
  settings on Debian 13, Ubuntu 24.04 and CentOS 7, every name and value
  the same; every hook `find` lists but the samples. Rocky 9 has no Git.
- `init_jobs`: the made-up job, its override and the inittab lines, and
  Ubuntu's own Upstart files.

### How a Linux machine starts (2026-12-24)

Ubuntu 24.04 was started a second time under UEFI with Secure Boot on
(OVMF with Microsoft's keys), beside Debian 13, Rocky 9 and CentOS 7,
which start from a BIOS.

- `secure_boot`, beside `mokutil --pk`, `--kek`, `--db`, `--dbx` and
  `--list-enrolled`: PK 1 certificate, KEK 2, db 2, dbx 372 hashes,
  shim's MokList 1 certificate and MokListX 1 hash, every SHA-1
  fingerprint and hash the same; Secure Boot on, setup mode off, as
  `mokutil --sb-state` says. On the BIOS machines it gives only the
  kernel's lockdown mode, as `/sys/kernel/security/lockdown` has it.
- `uefi_boot_entries`, beside `efibootmgr -v`: 8 of 8 boot options agree
  on name, whether active, place in the order and which started the
  system, and each disk and file path is written the same. The network
  options' addresses are written in full where efibootmgr runs the two
  together. The firmware's own recovery option, which efibootmgr does
  not list, is given as well.
- `boot_config`, beside `grubby --info=ALL` on Rocky 9 (Boot Loader
  Specification entries) and CentOS 7 (`linux16` entries in grub.cfg):
  every entry's title, kernel and options agree, `root=` among the
  options where grubby gives it apart. On Debian 13 and Ubuntu 24.04
  every kernel in grub.cfg is found, submenus included. The settings in
  `/etc/default/grub` agree with what bash has after reading the file,
  except `GRUB_DISTRIBUTOR`, a command bash runs, which is given as
  written.
- `boot_files`, beside `find /boot /efi -type f` and `sha256sum`: 634,
  385, 317 and 587 files, every hash the same, the EFI partition's files
  marked as on it. On Rocky 9 the EFI partition is mounted on demand,
  with systemd's placeholder beneath it; the files are given as on the
  FAT volume.
- `initramfs_config`: every dracut, initramfs-tools and mkinitcpio file
  `find` lists is read, but for settings files holding only comments,
  which give no row; every dracut setting a line sets is given.

### Linux package files (2026-12-24)

`package_files` gives every file each package put in place. Beside
`dpkg -L` for every package: 136,736 of 136,736 on Debian 13 and
140,181 of 140,181 on Ubuntu 24.04. Beside `rpm -qa --qf` with each
file's name, size, mode, owner, group, digest, time and link target:
57,210 of 57,210 on Rocky 9 and 44,007 of 44,007 on CentOS 7 agree on
every one.

### Linux container file changes (2026-12-23)

`container_file_changes` walks each container's writable layer and
looks for each thing in the image's layers beneath. Set beside
`docker diff` on Debian 13 (Docker 26, overlay2), with a stopped and a
running Alpine container that dropped a program, changed `passwd`,
deleted `motd`, added an SSH key and deleted and remade a folder: 16 of
16 paths agree, change for change, the image's files the remade folder
hides among them. Beside `podman diff` on Rocky 9: four root containers
and two rootless ones agree. The places the engine makes to mount the
container's names and secrets on (`/etc/resolv.conf`,
`/run/.containerenv`, `/run/secrets`) and the folders every container
mounts over (`/run`, `/dev`) are given and marked `by_engine`, since
both `diff`s leave them out. The dropped program is hashed.

### Linux file listing: folders held in memory (2026-12-23)

`file_listing` stayed on the machine's disk volumes and kept out of
`/dev`, so it passed over `/dev/shm` and, where `/tmp` is a tmpfs (Debian
13, Fedora), `/tmp`: the usual places a dropped program is left. Both
are listed now. On Debian 13, with a program copied into each, the
entries under `/dev/shm`, `/tmp` and `/var/tmp` agree with
`find -xdev` (25 of 25), and both copies are hashed as `/usr/bin/true`.

### Linux kubelet settings (2026-12-23)

`kubelet_config` reads the kubelet's settings files, flags files, and
k3s's and RKE2's own settings. On Ubuntu 24.04 with k3s, each setting of
k3s's `kubelet.conf.d` file was set beside what the running kubelet
reports at `/configz`: 44 of 45 agree, and the other is an empty
`crashLoopBackOff: {}` the kubelet fills with its default. With a lab
`/etc/rancher/k3s/config.yaml` (a `kubelet-arg` opening the read-only
port, and `write-kubeconfig-mode: "0644"`) and k3s restarted, `/configz`
showed the port as the flag row gives it, and both rows carry their
concern; the file was removed and k3s restarted after.

### Linux firewall rules loaded (2026-12-23)

`firewall_state` reads the rules in force by the system's
`nft -a list ruleset`, and `iptables-save -c` where the kernel's older
iptables tables are in use. Set beside `nft -j list ruleset`: on Debian
13 (iptables on nf_tables, libvirt's rules, and a lab table added on
the command line and removed after) 34 rules and 25 chains, on Ubuntu
24.04 (Kubernetes' rules) 237 rules and 85 chains, on Rocky 9
(firewalld) 153 rules and 105 chains; every rule's handle, counters and
action, and every base chain's hook and policy, agree. On CentOS 7
(legacy iptables, no `nft`), with a lab IPv4 and IPv6 rule loaded and
removed after, the rules and policies agree with `iptables -S` and
`iptables -L -v -x`.

### Linux eBPF programs (2026-12-23)

`bpf_programs` asks the kernel for each eBPF program, map and link by
the `bpf` system call, and set beside `bpftool -j -f prog`, `map` and
`link show`: on Debian 13, 17 programs, 5 maps (one a lab map pinned
in `/sys/fs/bpf`, removed after) and 2 links; on Ubuntu 24.04, 51
programs, a map and a link; on Rocky 9, 12 programs. Type, name, tag,
GPL, user, maps used, sizes, load time, pins, holding processes, and a
link's program and attach type all agree. On Rocky `bpftool` lists 3
maps more: its own, made while it runs (they take new ids each time
and `bpftool` holds them).

### Linux kernel hooks (2026-12-23)

`kernel_hooks` reads what UAC's `ftrace` artifacts read. On Debian 13,
with a kprobe event and a uprobe event defined, the function tracer on
for one function and a module loaded: the hooked functions agree with
`enabled_functions`, the probe events with `kprobe_events` and
`uprobe_events`, the kprobe registered with `kprobes/list`; and on
Debian, Ubuntu 24.04 and Rocky 9, each module's function count agrees
with UAC's count from `available_filter_functions` and its symbol count
with UAC's from `/proc/kallsyms`. After the tracer was turned off,
`touched_functions` still named the function it had hooked. A first
reading gave `bpf` and `__builtin__ftrace` as modules missing from
`/proc/modules`, which would read as hidden ones; they are the kernel's
names for code no module owns, and are now marked so.

### Linux connection tracking (2026-12-23)

`connection_tracking` reads the kernel's table of tracked connections
over netlink (ctnetlink), as `conntrack -L` does. Ubuntu 24.04's kernel
has no `/proc/net/nf_conntrack`; Debian 13's and Rocky 9's do; netlink
answers on all three. After some web requests and pings, collected and
set beside `conntrack -L` for IPv4 and IPv6 at once: 13 of 13 on
Debian, 45 of 45 on Rocky, and 143 in both lists of Ubuntu's 144 and
146 (connections began and were forgotten between the two readings)
agree in state, the reply's addresses and ports, the `UNREPLIED` and
`ASSURED` marks and the firewall's mark.

### Linux packet and raw sockets (2026-12-23)

`raw_sockets` lists the packet and raw sockets open now, from
`/proc/net/packet`, `raw` and `raw6`, with their holders. On Ubuntu
24.04, with `tcpdump -i any` running and a raw ICMP socket held open
beside systemd-networkd's own: each of the four agrees with `ss -0ap`
and `ss -wap` in kind, frame type or protocol, interface, address, state
and the process and descriptor holding it. A raw socket bound to an
interface with `SO_BINDTODEVICE` (`*%ens3` in `ss`) does not say so in
`/proc`; the filter a packet socket has attached is not given either.

### Linux Unix sockets (2026-12-23)

`unix_sockets` lists the Unix sockets open now, from `/proc/net/unix`,
with the processes holding each from `/proc/<pid>/fd`. On Ubuntu 24.04,
Debian 13 and Rocky 9, collected and then set beside `ss -xap` at once:
every socket either lists (411, 147 and 84) agrees in type, state, name
and the processes and descriptors holding it. Sockets opened or closed
in the moment between the two are in one list only. The socket at the
other end, which `ss` asks the kernel for over netlink, is not given.

### Linux VS Code Remote Tunnels (2026-12-23)

`tunnels` also reads what `code tunnel` keeps in `~/.vscode/cli`: the
tunnel it registered (`code_tunnel.json`), its sign-in (`token.json`),
and the unit `code tunnel service install` writes. The forms are taken
from the command line's source (`cli/src`). On Ubuntu 24.04 with VS Code
1.151, `code tunnel user login` with a made-up token wrote a real
`token.json`, sealed; it is given exactly as stored. Registering a
tunnel and installing the service need a sign-in GitHub accepts, so
those two files were checked against made-up ones in the source's form
only.

### Linux AI agent skills (2026-12-23)

`ai_agent_skills` reads the skills AI coding agents load. On Ubuntu 24.04
with osquery 5.24, a made-up skill was placed in each folder an agent
might look in (and some no agent does), for ada, for root and for the
whole machine; osquery's `ai_agent_skills` table, asked as each user,
reported nine. For each of the nine, the name, description, version,
licence, compatibility, allowed tools, file and script counts, user and
scope agree, and the SHA-256 of `SKILL.md` agrees with `sha256sum`.
Codex's bundled skills, under `~/.codex/skills/.system`, which osquery
passes over, are given too.

### Linux VS Code extensions (2026-12-23)

`vscode_extensions` reads each editor's list of extensions and each
extension's `package.json`. On Ubuntu 24.04 with VS Code 1.151 and
osquery 5.24, six extensions installed with `code --install-extension`
(one at a version asked for, which left the newer version's folder
behind), and one folder copied in by hand: for the six osquery lists,
the id, gallery id, version, publisher, publisher id, install time,
pre-release mark and edition agree with its `vscode_extensions` table.
osquery reads the list only; the folder copied in and the one left
behind are given here, marked as not listed. A first reading missed the
gallery id of the extension installed at a version asked for, which VS
Code files only in its metadata.

### Linux tunnels (2026-12-23)

`tunnels` reads ngrok's, cloudflared's and Tailscale's settings. On
Ubuntu 24.04 with ngrok 3.39, cloudflared 2026.12.2 and Tailscale
1.106.6, all installed from their makers: an ngrok file with tunnels and
an endpoint that `ngrok config check` passes; a cloudflared
configuration that `cloudflared tunnel ingress validate` passes, with
its credentials, and the token and unit `cloudflared service install`
writes; and a Tailscale node signed in to a headscale control server
on the same machine, with Tailscale SSH, routes and an exit node
offered, and a port served with `tailscale serve`. ngrok's tunnels agree
with PyYAML; each ingress rule's service with `cloudflared tunnel
ingress rule`; the service's account and tunnel with its token decoded;
all 28 Tailscale preferences with `tailscale debug prefs`; the account
and tailnet with `tailscale status`; the served port with `tailscale
serve status`. No private key from Tailscale's state is in the results.

### Linux rclone (2026-12-23)

`credential_files` reads `rclone.conf`: each remote with its storage,
place, account and secret. rclone hides passwords with a key in its own
source; they are shown as `rclone reveal` shows them, and kept as stored
in `settings`. On Debian 13 with rclone 1.60, four remotes made with
`rclone config create` (SFTP, crypt with two passwords, S3, WebDAV):
each remote's settings agree with Python's reading of the file, and each
password shown agrees with `rclone reveal`.

### Linux cloud agents (2026-12-23)

`cloud_agents` reads what AWS's Systems Manager agent and Azure's Linux
agent were told to do and wrote. The places and forms were taken from
the agents' own source (SSM's `appconfig`, `runscript` and `contracts`;
both Azure run-command handlers' `exec` and `cmds`). With the real
agents installed, SSM on Ubuntu 24.04 (255 lines) and `waagent` on
Debian 13 (14 lines), every log line is given, and each one's time,
level and message agree with a regular-expression reading; SSM's times
are given as written, waagent's in UTC. The agents run commands only
when their cloud sends them, so a command folder, a state record, a
session file and a registration were made by hand in SSM's layout on
Ubuntu: each is collected and read. The command came out first as three
rows, one per file, until the parser asked to be given its files
together. The registration's private key is not in the results.

### Linux web server logs (2026-12-23)

`web_server_logs` reads each line of Apache's, nginx's and Tomcat's
access logs and of Apache's and nginx's error logs, rotated ones and
those compressed with gzip included. Apache on Debian 13 (Debian's
layout) and Rocky 9 (RHEL's), and nginx on Ubuntu 24.04 with RHEL's
`main` form, were sent the same requests (pages, missing pages, a query,
a POST, HTTP/1.0, a quoted user agent, a forwarded address, bytes of TLS
sent to the plain port, a path climbing out of the site), and the logs
rotated twice. Every line of every file is given, and in each access
line (42, 44 and 45 of them) the client, time, request, status, size,
user, referer and user agent agree with a reading of the line by a
regular expression for the combined form. A first reading took
Apache's start-up line (`AH00558`, written before its log form is set)
for an access line it could not read; a file's name now says which log
it is.

### Linux cloud-init (2026-12-23)

`cloud_init` gives each document cloud-init was given or made, each
thing a cloud-config asks for (commands at each start and at the first,
users, SSH keys, files, packages, passwords), and each script in
cloud-init's folders. On Debian 13, Ubuntu 24.04 and Rocky 9, each built
from a NoCloud seed, the user data matches `cloud-init query userdata`,
and in every cloud-config file (user data, the `cloud-config.txt`
cloud-init wrote, and `/etc/cloud`) the users, keys and passwords are
those PyYAML reads. A made-up `per-boot` script is listed. A first
reading failed on what the YAML reader it shares with the credential
readers did not take: lists and maps written in flow style, plain texts
continued on the next line (as cloud-init writes long keys), and
anchors; the reader takes them now.

### Linux kernel settings and sysctl files (2026-12-23)

`kernel_settings` gives each setting under `/proc/sys` with its value
now; `sysctl_config` gives the settings of `/etc/sysctl.conf` and the
`sysctl.d` folders in the order they are applied, with the one in
effect for each key. On Debian 13 (1194 settings) and Rocky 9 (1044),
every setting `sysctl -a` lists is given, with the same value, but for
counters that move between two readings and values of several lines,
which `sysctl -a` writes a line at a time. Given here and not by
`sysctl -a`: those procps calls deprecated (`base_reachable_time`,
`retrans_time`), those that read as empty, and on Rocky 9 the parallel
port's `autoprobe`, which `sysctl -a` cannot read. The files' order is
that of `systemd-sysctl --cat-config`. Each setting in effect has the
value the kernel has, written in decimal or hex, but for one written to
a made-up file and not applied; `net.ipv4.ip_forward`, changed live
with `sysctl -w`, shows only in `kernel_settings`. A first reading took
`-net.ipv4.conf.all.rp_filter`, with no value, for a setting: in
`sysctl.d` it keeps the key out of a `*` setting above it, and is marked
`excluded`.

### Linux network hook scripts (2026-12-23)

`network_hook_scripts` gives the scripts ifupdown, NetworkManager,
networkd-dispatcher, dhclient and ppp run as an interface or connection
changes, and RHEL's `ifup-local`, with whether the runner runs a file of
that name. On Debian 13 and Ubuntu 24.04, the scripts are those `find`
lists in those folders, and for each folder run-parts runs, the scripts
whose name runs and that are executable are those `run-parts --test`
lists: a made-up `lab` in `if-up.d` is listed and `lab.sh` beside it is
not. On Rocky 9 and CentOS 7 the scripts are those of NetworkManager's
dispatcher, RHEL's `dhclient.d` and ppp's scripts. RHEL's own
`run-parts` is another program, with other rules, but ifupdown, which
the rule is for, is Debian's. ppp's `.local` files, which RHEL's
`ip-up` and `ip-down` call, are read too.

### Linux udev rules (2026-12-23)

`udev_rules` gives each rule of each udev rules file, with what it
matches and sets, the programs it runs, and which file of the same name
replaces another. On Ubuntu 24.04, with a made-up rule added in
`/etc/udev/rules.d`, it reads 2437 rules in 106 files, the 106 files
`udevadm verify` checks (which fails 5 of them for style only: spacing
and commas, which udev accepts). `udevadm test` run on 60 devices (USB,
network, block, terminal and input) cites 61 rule lines; each is a rule
here, of a file in effect. Each of the 18 programs and builtins it would
run is one of the rules' `runs` with its `%k` and like fields filled in.
A first reading failed on `ENV{.md.newdevice} = "$result"`, with spaces
around the operator, which udev allows; they are allowed here too.

### Linux binfmt_misc handlers (2026-12-23)

`binfmt_handlers` reads the handlers registered in the kernel
(`/proc/sys/fs/binfmt_misc`) and the lines of the `binfmt.d` files
systemd registers at start. On Debian 13, three made-up lines (one with
`\x` escapes and a mask, one at an offset, one by extension) and
Debian's own `python3.13.conf` were registered by `systemd-binfmt`; for
each, the type, offset, magic, mask, extension, interpreter and flags
read from the file are those the kernel gives for the handler it made.
The kernel's `register` file, which can only be written, is passed over
by the collector, as is any file of `/proc` or `/sys` no one can read.

### Linux account copies, SSH sign-in files, Kubernetes manifests (2026-12-23)

`local_accounts` and `local_groups` read the copies `/etc/passwd-`,
`/etc/shadow-`, `/etc/group-` and `/etc/gshadow-` the account tools keep
before each change, marked `previous`, with `matches_current`. On
Debian 13, after adding a user to `sudo`, the copies hold the 38
accounts and 66 groups from before; the one entry marked as not matching
is `sudo`, as a line-by-line comparison of the files gives, and the new
account is only in the current files.

`shell_configs` reads `~/.ssh/rc`, `/etc/ssh/sshrc` and
`~/.ssh/environment`, with `runs` set to `ssh_login`.

`kubernetes_manifests` reads static pods and the manifests k3s and RKE2
apply at start. On Ubuntu 24.04 with k3s, its 44 documents in 16 files
agree with PyYAML on kind, name, namespace, images, commands,
privileges, the node's namespaces and the node's paths mounted. A static
pod written by hand in k3s's `agent/pod-manifests`, with a command in
flow style and a mount of `/`, is the pod the cluster runs, and
`traefik.yaml` is marked `skipped` with `traefik.yaml.skip` beside it.

### Linux changed package files (2026-12-23)

`package_file_changes` hashes each file dpkg or RPM recorded a sum for
and gives those that no longer match, are gone, or were replaced by a
link, without running `debsums` or `rpm`. With a packaged program
changed, a packaged manual page deleted and a settings file edited, it
gives on Debian 13 the same changed and missing files as `debsums -c`,
and the same changed settings files as `debsums -ce`. On Rocky 9 and
CentOS 7 the changed and missing files are those `rpm -Va` marks with
`5` or `missing`, and on CentOS 7 the five PAM files authconfig turned
into links are those `rpm -Va` marks with `L`. As `rpm -V` does, it
passes over `%ghost` files, files RPM did not install, and files whose
package says their content is not checked (`/etc/passwd`, `/etc/group`
and the like); without that last, Rocky 9 gave 19 more. Each run took
about 14 seconds on these small machines.

### Linux package keys (2026-12-23)

`package_keys` reads the OpenPGP keys apt and RPM trust, from the key
files (armoured, binary, or GnuPG's keybox) and from the `gpg-pubkey`
packages in RPM's database, without running `gpg`. On Debian 13, the 92
keys of the 32 key files agree with `gpg --show-keys --with-colons` on
fingerprint, creation, expiry, revocation, size and the count of user
IDs. Debian's archive keys carry later signatures over the key itself
with no expiry after the user ID's, which sets one; the expiry is read
as `gpg` reads it, from the user ID's signature for a version 4 key. Each
`.gpg` in `/usr/share/keyrings` is a link to a `.pgp`, and is read once.
A keybox written to `/etc/apt/trusted.gpg` gives the two keys `gpg`
lists from it. On Rocky 9 the one imported key agrees with
`rpm -q gpg-pubkey`, and the key files with `gpg`, but for Rocky's
post-quantum key (version 6), which that `gpg` cannot read and whose
fingerprint is given here.

### Linux package sources and package manager hooks (2026-12-23)

Two new Linux artifacts. `package_sources` reads apt's sources (the
one-line `.list` form and the newer `.sources` stanzas) and the `.repo`
files of dnf, yum and zypper. `package_hooks` reads the commands apt runs
around its operations (`Pre-Invoke`, `Post-Invoke`, `Pre-Install-Pkgs`),
the actions of dnf's and yum's post-transaction plugin and of dnf5's,
the plugins' settings and the files of plugin code. On Debian 13, with a
lab source marked `trusted=yes` and two lab hooks added, the 4 commands
are the 4 that `apt-config dump` gives, and the 4 sources give the 6
suites that `apt-get update --print-uris` would fetch. On Rocky 9, with a
lab repository with `gpgcheck=0` and a lab action added, the 40
repositories agree with `dnf repolist all` by name and by whether each
is enabled, and the plugin files with the folders they are in.

### SSH private keys (2026-12-23)

`ssh_keys` reads every file of each person's `.ssh` folder that holds a
key, private keys included, on Linux and macOS. A private key is
described and not given: its format, whether a passphrase protects it,
its cipher and key derivation, and where OpenSSH's or PuTTY's format
keeps them in the open, its type, fingerprint and comment. The key file
is kept in the package when the profile asks. On Debian 13, four keys of
a person (OpenSSH with and without a passphrase, an older PEM key and a
PKCS #8 key from OpenSSL) and one of root's were made. Whether each has
a passphrase agrees with `ssh-keygen -y -P ''`, which is UAC's test, and
each fingerprint with `ssh-keygen -l`, including that of the key behind
a passphrase. No result holds a private key's text; the key files are in
the package's sources.

### Linux file flags and capabilities (2026-12-23)

`file_listing` gives on Linux the flags `lsattr` shows (`immutable`,
`append_only`, `compressed`, `no_dump`), from `statx` without opening the
file, or where the kernel is older than 4.11 from the `FS_IOC_GETFLAGS`
call `lsattr` makes; and a file's capabilities from its
`security.capability` attribute, as `getcap` writes them. On Debian 13
(kernel 6.12) a file was made immutable, a log append-only, and two
copies of programs given capabilities. Of 186,898 entries, the 3 with
flags are the 3 `lsattr` lists across the disk, with the same flags, and
the 3 with capabilities are the 3 `getcap -r /` lists, written the same.
On CentOS 7 (kernel 3.10, no `statx`) the same was done: the 2 marked
files agree with `lsattr`, and the 8 programs with capabilities, the
system's 6 among them, agree with `getcap`. Its older libcap writes `+`
where current libcap starts with `=` (`cap_net_raw+p`, here
`cap_net_raw=p`); the capabilities and marks are the same.

### Linux CA certificates (2026-12-23)

`certificate_stores` is read on Linux from the folders the system's trust
is built from and the bundles built from them. On Ubuntu 24.04 a lab
authority was added in `/usr/local/share/ca-certificates` and the bundle
built again with `update-ca-certificates`, one of the system's
certificates was deselected in `/etc/ca-certificates.conf`, and a second
lab authority was written into the bundle by hand. The 113 certificates
the collection gives as trusted are, by SHA-256, the 113 that openssl
reads from the bundle. The deselected one is given as not trusted, the
added one as `added`, and the one written by hand as only in the bundle.
On Rocky 9, with the lab authority in `/etc/pki/ca-trust/source/anchors`
and `update-ca-trust` run, the 399 certificates of the p11-kit file and
the anchors agree with the three bundles Red Hat builds: 119 for
websites, 88 for email and 302 for code signing. The one in none of them
is listed by `trust list` in the category `other-entry`, not as an
authority, which is why the tool leaves it out.

### Linux wtmpdb at openSUSE's place (2026-12-23)

`login_records` names `/var/lib/wtmpdb/wtmp.db` as well as
`/var/log/wtmp.db`. On Debian 13 with wtmpdb installed the first is a link
to the second: both were collected, and the database gave its one row
(the start of the machine, as `wtmpdb last` gives it) once, not twice. A
database found by two names is read once, by comparing what each holds.

### Linux: SSH public keys, AnyDesk, Codex, Copilot CLI and packages (2026-12-23)

Five readers that worked on a Mac or Windows were given their Linux
places, on Ubuntu 24.04:

- `ssh_keys`: two keys made with `ssh-keygen` (Ed25519 and RSA 3072).
  Both rows give the same key type, fingerprint and comment as
  `ssh-keygen -l`.
- `software_packages`: a package installed with `pip install --user` and
  one with `npm install -g`. npm's agrees with `npm ls -g`. The Python
  rows agree with what Python itself lists (`importlib.metadata`): 78 of
  78 distributions, by name and version, the system's own in
  `/usr/lib/python3/dist-packages` included. 51 of those are kept the
  older way, in `.egg-info`, a folder or a single file, which the Linux
  places name as well as `.dist-info`.
- `anydesk`: AnyDesk 8.1.1 from its own repository, as a service. It
  writes its trace to `/var/log/anydesk.trace` and `/root/.anydesk`. The
  301 rows are the 231 and 70 lines of the two traces that begin with a
  level; the rest are blank lines and banners of asterisks.
- The `codex_` and `copilot_cli_` artifacts: neither tool works without
  signing in, so a session file of each was written by hand in the
  layout the tests use, in `~/.codex` and `~/.copilot`. Each was read
  from the Linux home folder, with the person's name, the session and
  every event.

### Linux USB devices (2026-12-23)

`usb_devices` is read on Linux from `/sys/bus/usb/devices`: the devices
attached at the moment of collection, as on a Mac. On Ubuntu 24.04
(kernel 6.8), a USB controller, a made-up USB stick with the serial
number `LAB0123456789` and a tablet were added to the running virtual
machine. The collection gave 4 devices, the two buses' own hubs and the
two added, and each agreed with `lsusb -v` on its vendor and product
numbers, version, class, USB version, its own maker, product and serial
strings, and with `lsusb -t` on its speed and driver (`usb-storage`,
`usbhid`). The Debian 13 machine runs Debian's cloud kernel, which has no
USB support and no `/sys/bus/usb` to read.

### Linux process modules (2026-12-23)

`process_modules` is read on Linux from each process's
`/proc/<pid>/maps`: one row for each file mapped into it, its parts put
together as on a Mac. On Debian 13, two lab processes were started
first: `sleep` with a copy of a system library preloaded and then
deleted, and `sleep` run from a `memfd_create` file. The collection, as
root, gave 1,307 rows for 45 processes, and the maps of each were then
read again separately:

- 41 processes had the same files. One differed: the `sudo` that ran the
  check, which had become another program in between. Three had exited.
- The preloaded library was given as `/tmp/libz-lab.so (deleted)`, and
  the program run from memory as `/memfd:lab-payload (deleted)`. Its
  process name was `3`, the number of the descriptor it was run through,
  which is what the kernel keeps.
- Ordinary deleted entries were there too: PostgreSQL's shared memory
  (`/dev/zero (deleted)`, `/SYSV00060f00 (deleted)`) and udev's
  database, replaced by an update while udev had it open.
- Kernel threads, which have no memory of their own, give no rows.

### Linux network interfaces, neighbours and routes (2026-12-23)

`network_interfaces`, `arp_cache` and `routing_table` were read on
macOS and Windows only. On Linux they are read with no command run: the
interfaces from `/sys/class/net`, with their addresses and live flags
from `getifaddrs`; the neighbours, IPv4 and IPv6, asked of the kernel
over netlink; the routes from `/proc/net/route` and
`/proc/net/ipv6_route`. osquery and Velociraptor read the neighbours from
`/proc/net/arp`, which has no IPv6 ones.

Each was collected as root and set beside `ip` run straight after:

| | Debian 13 (kernel 6.12) | CentOS 7 (kernel 3.10) |
|---|---|---|
| Neighbours, with MAC and state | 18 of 18 the same as `ip neigh show nud all` | 9 of 9 |
| Routes | 12 of 12 (`ip route show table main`, `ip -6 route show table all`) | 18 of 18 |
| Interfaces, with index, MAC, MTU, state and addresses | 3 of 3 (`ip addr`) | 2 of 2 |

- `ip neigh` leaves out the entries that need no lookup (multicast
  addresses, and those on the loopback) unless asked for `nud all`. They
  are in the kernel's table and are given, marked `no_arp`.
- `/proc/net/ipv6_route` lists the kernel's root entry, an unreachable
  `::/0` on `lo` with the highest metric. It is not a route anyone set,
  newer `ip` does not show it, and it is left out.
- Linux keeps no time at which a neighbour entry goes. It keeps how long
  ago each was used, confirmed and changed, given as times.
- The IPv4 routes' use counts are 0 on both kernels: Linux has not
  counted them since 3.6.

### The rest of the browsers on Linux (2026-12-23)

Seventeen browser artifacts read on Windows and macOS were given their
Linux folders: `browser_cookies`, `browser_logins`, `browser_autofill`,
`browser_addresses`, `browser_payment_cards`, `browser_bookmarks`,
`browser_extensions`, `browser_favicons`, `browser_sessions`,
`browser_suggestions`, `browser_media_history`, `browser_cache`,
`edge_history`, `vivaldi_history` and Edge's own records. Their files are
the same on every system, so the parsers are unchanged; the folders are
each browser's under `~/.config` (Firefox's under `~/.mozilla` or
`~/.config/mozilla`), and those of its snap and Flatpak copies. Rows of
Chromium now say `chromium`. `browser_cache` reads `~/.cache`.

On Debian 13, Chromium 156 and Firefox 153 ESR were run on a virtual
screen against a made-up shop on the machine (cookies, a form, a sign-in)
and three public sites, a bookmark was made in each, and a password was
saved in each. Collected as root, every artifact ran with no error row.

| | Forensickle | Reference |
|---|---|---|
| Chromium cookies | 2 | Hindsight 2026.11: 2 |
| Firefox cookies | 14 | `moz_cookies`: 14 |
| Form entries, Chromium and Firefox | 4 and 4 | Hindsight 4; `moz_formhistory` 4 |
| Saved sign-ins, Chromium and Firefox | 1 and 1 | Hindsight 1; `logins.json` 1 |
| Bookmarks, Chromium and Firefox | 1 and 5 | Hindsight 1; `moz_bookmarks` 5 |
| Chromium extensions | 2 | `Preferences`: 2 |
| Firefox add-ons | 10 | `extensions.json`: 10 |
| Site pictures, Chromium and Firefox | 8 and 11 | `icon_mapping` 8; `moz_icons` 11 |
| Chromium suggestions | 2, 7 and 27 | `omni_box_shortcuts` 2, `top_sites` 7, `network_action_predictor` 27 |
| Chromium closed tabs | 35 navigations | Hindsight: 35 tab navigations |
| Chromium cache | 120 entries, 118 addresses | Hindsight: the same 118; 120 files |
| Firefox cache | 182 entries | 182 files in `cache2/entries` |

- Chromium on Linux without a keyring encrypts with a fixed key, and the
  saved password begins `v10`. It is given as stored, as on the other
  systems.
- Chromium records an extension loaded from a folder on its command line
  in `Preferences` only, with location `command_line` and the folder. Its
  name is in the folder's manifest, which is not read, so it is empty.
- Firefox 153 makes a `logins.db` beside `logins.json`, and keeps its
  sign-ins in `logins.json` while the setting that copies them across
  (`signon.rustMirror.enabled`) is off, as it is in this ESR. With it on,
  the database stayed empty. It is not read.
- Cookies with no expiry are gone from Chromium's database once it
  closes, as Chromium does, and are not there to read.
- Chromium's `Session Storage` held only its version key, and
  `browser_session_storage` gave no rows, which is right. Chromium was
  missing from its Linux folders until this check.

### Version 0.4.1 on eight Linux systems (2026-12-23)

The standard Linux build of 0.4.1 (`dev` `bd797a2`) was built on Debian 13,
where the workspace's tests and the comparison tools' own tests pass, and
run with each built-in profile as root on virtual machines of Debian 13,
Ubuntu 24.04, Rocky Linux 8, 9 and 10, CentOS 7, openSUSE Leap 15.6 and
Fedora 45: 24 packages.

- Every collection ended with success, and no artifact failed or gave an
  error entry. A full collection took 6 to 30 seconds.
- Every entry was read back out of the packages, 1,224,604 of them, and
  each artifact holds as many as its manifest says.
  `parity/check_package.py` finds every kept source with the SHA-256 the
  manifest records (triage keeps none, so there is nothing to check).
- `view` wrote a report for each, and served the largest to a browser on
  the same machine.

What it found, and what was changed for it: the index `view` makes to
serve a large package holds the package's entries and was left in the
temporary folder when the terminal closed or the process was asked to
end, where only Ctrl-C removed it; and it could be read by every account
on the machine, the temporary folder on Linux being shared. A hang-up or a
request to end now stops the serving as Ctrl-C does, and the index is
removed; its files are made readable by their owner only.

### A Kubernetes cluster's store (`kubernetes_objects`, 2026-12-21)

Checked on Ubuntu 24.04 running k3s 1.37 (its SQLite database, kine),
and with etcd 3.5 given objects copied from it, after a cluster used on
purpose: a deployment, a privileged pod with the node's `/` mounted, a
failed pod, a job, a CronJob fetching and running a script, a
StatefulSet given a secret in its environment and extra capabilities, a
debugging container added with `kubectl debug`, a binding of the
default service account to `cluster-admin`, and a secret and a
ConfigMap made and deleted.

- **Each revision agrees with the store**: for each of 1,648 rows of
  k3s's database, the key, revisions, lease, whether it made, changed or
  deleted the object, and the bytes stored agree with SQLite's own
  reading of the same file; for each of etcd's 9 revisions, the key,
  revisions, version, lease, deletes and value agree with `etcdctl
  watch` from the first revision.
- **Each object agrees with `kubectl`**: for each of 621 objects whose
  newest revision `kubectl get --show-managed-fields` also gave (its
  `resourceVersion`), the name, namespace, uid, creation and deletion
  times, labels, annotations, owners, finalizers and the programs that
  set its fields agree; and, by kind, the data of 9 Secrets and 13
  ConfigMaps, the pod spec of 13 Pods and of every Deployment,
  ReplicaSet, StatefulSet, DaemonSet, Job and CronJob (containers,
  ephemeral ones too, images, commands, environment, security context,
  mounts, volumes, the node's network and processes), each Pod's phase,
  addresses and start, the rules of 88 roles, the subjects and role of
  77 bindings, and 236 events.
- **What was deleted**: the deleted Secret and ConfigMap are given as
  they were when deleted, data included.
- **Compaction**: the store drops old revisions and deletes as it
  compacts (k3s every few minutes, past a window of revisions); a pod
  deleted a day before was no longer kept.
- **Not checked here**: 40 objects `kubectl` gives in a newer version
  than the one stored were not compared field by field. A cluster
  encrypting secrets at rest is read as in the tests: such a value is
  given as stored, with how it was encrypted.

### containerd and Kubernetes on Linux (`containerd_containers`, 2026-12-20)

Checked on Ubuntu 24.04 running k3s 1.37 (containerd 2), after pods made
on purpose: a deployment with a made-up secret in its environment, a
privileged pod sharing the host's network and processes with the host's
`/` mounted, a pod that failed with exit code 7, a job, a pod deleted
soon after it ran, and containers started with `ctr`, in a namespace of
their own and in Kubernetes' own.

- **Containers, pods and images agree with `crictl` and `ctr`**: for
  each of the 13 containers `crictl inspect` lists, the name, attempt,
  pod, state, created, started and finished times, exit code, image,
  labels, annotations, log path, process, privileged, network and
  process namespaces, command, environment, user, capabilities, mounts
  and working folder agree; for each of the 12 pods `crictl inspectp`
  lists, the name, namespace, uid, created, labels, annotations,
  privileged and the host's network and processes agree; for each of
  the 27 `ctr containers info` gives (every namespace), the image, the
  runtime spec whole, labels, runtime, snapshotter and times agree; the
  28 image names agree with `ctr images ls`, digests included; and each
  of the 13 pod logs gives as many lines as the file holds.
- **What `crictl` and `kubectl` do not show**: a container started with
  `ctr` in Kubernetes' own namespace is not listed by either; it is
  given here with the rest.
- **`created`**: for a Kubernetes container, as the runtime interface
  has it (what `crictl` shows), a few milliseconds after containerd's
  own record (`updated` is that record's).
- **`reason`**: as written. Where none was written, `crictl` shows
  `Completed` or `Error` by the exit code.
- **The node's own kubeconfig**: `credential_files` now reads k3s's
  `/etc/rancher/k3s/k3s.yaml` (and RKE2's, and kubeadm's
  `/etc/kubernetes/*.conf`), the cluster administrator's sign-in. Its
  client key, certificate and certificate authority agree with `kubectl
  config view --raw`.
- **Not checked here**: a deleted pod's sandbox was gone from the
  database, and its logs from `/var/log/pods`, by the time it was read.
  A rotated log's gzip is read as in the tests; none was rotated here.

### Crashes on Linux (`crash_reports`, 2026-12-20)

Checked on Debian 13 (systemd-coredump, cores compressed with zstd) and
on Ubuntu 24.04 (apport, a new test machine), after crashes made on
purpose: programs killed with SIGSEGV, SIGABRT and SIGBUS by a person and
by root, one renamed with a space and a dot in its name, and Python
reading address 0, a real fault.

- **Cores agree with systemd and gdb**: each core's program, process,
  user, group, boot, time and executable agree with the extended
  attributes systemd-coredump sets on the file and with `coredumpctl
  info`; the signal, its code, the faulting address (`0x0` for the real
  fault) and, for a signal sent with `kill`, the sending process and
  user agree with `gdb`'s `$_siginfo` read from the same core.
- **Who sent a signal**: for a signal another process sent, the kernel
  keeps the sender where a fault keeps its address; it is given as
  `sender_pid` and `sender_uid`, not as an address.
- **apport's reports agree with apport's own reader**: every field of
  both reports agrees with `problem_report` reading the same file; the
  core each holds, read the same way as a core file, agrees with `gdb`
  run on the core `apport-unpack` takes out. apport encodes each line of
  the core on its own, padding and all.
- **Not read**: a core compressed with LZ4 is given from its name only.
  ABRT, which Red Hat's systems no longer ship, is not read. The extended
  attributes systemd sets are not collected; what they say is in the
  core's name and notes.

### Thumbnails on Linux (`thumbnail_cache`, 2026-12-20)

Checked on Debian 13, after GNOME's own thumbnail factory (the one the
file manager uses, through `GnomeDesktop.DesktopThumbnailFactory`) made
thumbnails of four pictures at two sizes, one with a space and one with
an accented letter in its name, and failed on a broken one; one picture
was then deleted.

- **Agrees with the images' own text and with GNOME**: all 9 thumbnails,
  every `Thumb::` key (file, its modified time, type, the image's size,
  the software) agrees with Pillow reading the same PNG, and each
  thumbnail's name with GNOME's own `lookup` from the file's address
  and time; the failed one is the one `has_valid_failed_thumbnail`
  finds.
- **A deleted file is still named**: the deleted picture's two
  thumbnails name it, and the lookup where the agent ran says it is not
  there.
- **No size from GNOME**: GNOME's factory does not write `Thumb::Size`,
  so `on_disk_unchanged` is empty for its thumbnails; `target_modified`
  is given beside `on_disk_modified` to compare (the thumbnail keeps
  whole seconds).

### Podman's BoltDB database: Rocky Linux 8 (`podman_containers`, 2026-12-20)

Podman before 4.8 kept its state in BoltDB (`libpod/bolt_state.db`), and
a machine upgraded since keeps it: Podman moves to SQLite only on a new
install. Rocky Linux 8.10's Podman 4.9 was set to BoltDB
(`database_backend = "boltdb"`) and the same containers run as on Rocky
Linux 9 and 10, by root and by a person. BoltDB is read by a reader of
its own (pages, meta pages by checksum and transaction, branch and leaf
pages, buckets inline and on pages, values running over pages), with no
new dependency.

- **Agrees with `podman inspect`, for root and the person**: every
  container's name, identifier, image, state, process, exit code, the
  times it was made, started and finished, the command it was made
  with, whether it was privileged or shared the host's processes, its
  network mode and networks, ports, the host's folders and its pod.
  Pods and volumes agree with `podman pod ps` and `volume ls`. Rocky
  Linux 10's SQLite database was compared again in the same way, with
  no difference.
- **Where Podman 4 leaves things out**: an exit code of 0 is not in the
  container's record (Go leaves a zero out); it is taken from the exits
  Podman recorded, or 0 where the record says it exited. The network
  mode is not kept for a container on the host's network or another's;
  it is told as `inspect` tells it (`host`, `container:<id>`). The
  networks are kept in a bucket of their own and given in the same form
  as from SQLite.
- **The environment**: Podman 4 keeps `HOSTNAME` in the environment it
  stored; `inspect` leaves it out. It is given as stored.
- **The state names are Podman's**: a container set up and not yet
  created (state 1) is `created`, as Podman shows it; the number is in
  `container_state`.
- **Exits are pruned**: the exit of a removed container was in the first
  collection and gone a few minutes later, as Podman 4 prunes them.

### Other programs' histories and GTK's recent files (`program_histories`, `recently_used`, 2026-12-20)

Checked on Debian 13 and Rocky Linux 10, after typing into each program
through a terminal as a person would: vim (9.1), Python, SQLite, psql,
the MariaDB client on Debian and MySQL's name for it on Rocky, Node,
redis-cli on Debian and valkey-cli on Rocky, less and wget, and adding
files to GTK's list of recent files, one of them then deleted.

- **vim agrees with vim**: the commands, searches and input lines, the
  registers' text and the marks and jumps agree with what vim itself
  shows of the same file (`:history`, `:registers`, `:marks`,
  `:jumps`). vim folds repeated marks and jumps when it reads the file;
  each is given as stored. The times are vim's own, in whole seconds.
  A `viminfo` from before Vim 8 has no times, and is tested on made-up
  data only; Neovim's file (`main.shada`) is not read.
- **The other histories agree with their files' lines**, MySQL's and
  MariaDB's with libedit's escapes undone (`\040` is a space). None of
  them keeps times; the order is the file's.
- **less**: searches were seen; its shell commands and marks (kept only
  when less is told to) are tested on made-up data only.
- **wget**: the site it reached is in its list with the time and lifetime
  the file gives.
- **GTK's recent files agree with GTK** (`Gtk.RecentManager`): every
  file, type, the times added, changed and visited, each program, its
  count and time, and whether the file is still there. The command a
  program is run with is given as stored (`'gedit %u'`), where GTK puts
  the file in.
- **less**: its history is read by `less_history` (macOS and Linux), no
  longer by `program_histories`. A real file of less 668, with marks
  kept (`--save-marks`), writes each mark `m <letter> <screen line>
  <byte position> <file>`, which `less_history` now reads as mac_apt
  does (the byte position in `file_position`, the file in `value` too);
  it had read the letter from just after the `m`. `less_history` is in
  Linux triage, where the less history was before.

### Virtual machines on Linux (`virtual_machines`, 2026-12-20)

What libvirt and VirtualBox keep of the machines they run, checked on a
Debian 13 test machine running libvirt 11.3 (QEMU 10.0) and VirtualBox
7.2. Activity was made for it: machines run, stopped, saved, given a
snapshot, given folders of the machine and forwarded ports, taken off
VirtualBox's list with their files left, and removed from libvirt with
their logs left; one person's own libvirt machine as well as the
system's.

- **Agrees with `virsh` and `VBoxManage`**: every machine, with its
  identifier, memory, processors and state (`virsh list --all`,
  `dominfo`), each disk (`domblklist`, `VBoxManage list hdds`, including
  a differencing disk and where it is attached), each adapter and its
  address (`domiflist`, `showvminfo`), the snapshots (`snapshot-list`),
  the DHCP leases (`net-dhcp-leases`), VirtualBox's port forward and
  shared folders and the time a machine's state last changed
  (`showvminfo --machinereadable`), and the machines on VirtualBox's list
  (`list vms`). The lines of VirtualBox's logs agree in number with the
  files (6,671 for the machines, 456 for its service), and libvirt's
  starts (4) and stops (3) with the lines that say so.
- **What the commands no longer show is kept**: a VirtualBox machine
  taken off the list is still read from its folder, with `registered`
  false, and a libvirt machine removed has its log, whose start names its
  network address and so the lease it was given.
- **Only the usual folder is collected**: a VirtualBox machine kept
  elsewhere is named in the list and its own files are not read, and a
  disk image or saved memory is looked up where it is and not collected.
- **Not covered**: VMware, Hyper-V, Proxmox, GNOME Boxes' own files and
  any other hypervisor; libvirt's machines kept by other services (LXC,
  Xen). These were not seen here, and nothing is claimed for them.

### Linux audit log, mounts, names, trash and more of systemd (2026-12-19)

With these, every artifact defined for Linux has a parser. Each was read
from what the machine's own programs wrote, on the same Debian 13 machine.

- `auditd`: the daemon was installed, two rules set, and commands, file
  changes, `sudo` and failed sign-ins made. All 216 records pair with
  those `ausearch -i` gives for the same file, and every value compared
  agrees (it prints the records of one event in reverse). Texts the
  kernel wrote as hexadecimal are given as text. An event's records are
  entries of their own, joined by `serial`. Names are given where the log
  holds them (its `ENRICHED` format, the default); in a `RAW` log only
  the numbers are. The daemon's rules are not read.
- `mount_info`: 30 of 30 mounts agree with `findmnt` on device, place,
  kind and parent. `/proc/mounts` is no longer collected: it is the same
  table with less in it. Sizes and free space, given on macOS, are not.
- `dns_config`: the resolver's, `nsswitch.conf`'s and `host.conf`'s lines,
  13, each read by eye. systemd-resolved and dnsmasq are not on the
  machine: made-up files only.
- `freedesktop_trash`: six things put in the trash with `gio trash`, from
  a home and from another volume, one of them then deleted for good, are
  given with where they were, when, and whether they are still there. The
  time is the desktop's own, with no zone. Files in a folder that was
  trashed are not listed.
- `systemd_services` now reads `.socket` and `.path` units, which start a
  service when something connects or a file appears, and drop-ins that
  change every unit of a type (`service.d`). The 23 such units
  `systemctl` lists are all there. Mounts, targets and slices, which run
  nothing themselves, are not read.
- **Failed sign-ins on Debian 13 are mostly not in `btmp`.** Ones over SSH
  and at a console prompt left it empty, and the programs that take them
  do not name the file; they are in the journal, and in the audit log
  where there is one. A wrong password given to `su` is in it: two such
  records agree with `utmpdump`.

### Linux beside Velociraptor, and real browser history (2026-12-19)

Velociraptor 0.77.5, run as root on the same Debian 13 machine close to
the collection, with its built-in Linux artifacts.

| Artifact | Compared | Agree |
|---|---|---|
| `installed_packages` | package, version, architecture | 1028 of 1029 |
| `kernel_modules` (loaded) | name, size, users, state | 166 of 166 |
| `local_accounts` | name, ids, home, shell, description | 28 of 28 |
| `local_groups` | name, id, members | 56 of 56 |
| `login_records` (sessions) | user, terminal, times, host or address | 52 of 52 |
| `cron_jobs` | schedule, user, command | 6 of 7 jobs, 9 of 9 scripts |
| `shell_history` | file, command | 377 of 377 |
| `authorized_keys`, `known_hosts` | type, key | 1 of 1, 5 of 5 |
| `network_connections` | TCP listeners | all |
| `process_list` | user, command line, start | 547 of 547 in both lists |

- The package that differs: Velociraptor takes a word of a description
  for a field. The cron job: it reads a person's own crontab as if it
  named a user, so the command's first word is given as one, and lists
  the job twice. Its 5 further lines of history are empty.
- **Processes were missing.** The kernel's own threads (512 of 555
  processes) were left out with the threads of programs. They are listed
  now; a program that calls itself `kworker` is told by having a path.
- **The wrong file could be hashed.** A process whose file had been
  deleted or replaced since it started, or that runs in a container, had
  the file now at its path hashed, or none, and `on_disk` could say it was
  still there. What is hashed is now the file that is running, which Linux
  keeps under `/proc/<pid>/exe`. In the next collection all 33 hashes
  compared were those of the running files, and `on_disk` was false for the
  11 processes the kernel says run a deleted file.
- A process's `name` is the kernel's, cut at 15 characters. Velociraptor
  gives a longer one for some.

Chromium 156 and Firefox 153 ESR were then installed and used on a virtual
screen: addresses typed, a page read again, the back button, a redirect
and a download.

- **Firefox had moved.** It now keeps its profiles in
  `~/.config/mozilla/firefox`, where they were not looked for; the made-up
  files of 2026-12-18 were in the old place. Both are read now. The same
  change is allowed for in the snap and flatpak places, which have not been
  seen.
- Chromium: 8 visits and 1 download, the same as Hindsight 2026.11 (visits:
  address, title, time, transition) and SQLECmd 2026.11 (which has times to
  the second only).
- Firefox: 9 visits, the same as SQLECmd.

Still missing beside other tools, not yet done:

- Whether a systemd service is running now. What is read is its files.
- The file a loaded kernel module came from.
- The machine's own public SSH host keys.

### Linux environment variables and desktop autostart (2026-12-19)

On the same Debian 13 machine, from one collection: 134 environment
entries from 30 files and 5 autostart entries from 5. Besides the
machine's own files, a made-up file of each awkward form (quotes,
comments, lines carried over, names that are not valid) was put in one
home for the collection and removed.

- The files PAM and systemd read do not follow a shell's rules, so each
  is read as its own program reads it, and what is expected in the tests
  is what `pam_env` 1.7.0 and systemd 257 gave for the same lines. For
  PAM a `#` ends a value even inside quotes; for systemd it does not end
  one at all. A line the program would not take is given as `ignored`.
- Two lines are given where the program took nothing: `NAME=` in
  `environment.d`, given as set to nothing, and a line of `pam_env.conf`
  with a comment after it, which that version of PAM rejects for the space
  before the `#`.
- A value is given as written: `${NAME}` in one is not followed.
- The autostart entries agree with GLib's reading of the same files on
  every setting given. Where `Exec` is written twice, GLib takes the last
  and systemd's own generator the first, so different desktops start
  different programs from one file. The last is given as `exec`, and
  `earlier_values` gives the lines before it.
- What each running process was given (`/proc/<pid>/environ`) is not read
  on Linux. On macOS that is `process_environment`.

### Linux browsers, and who an entry's user is (2026-12-18)

The browsers keep the same databases on Linux as on Windows and macOS,
so the parsers read them unchanged; only where they are differs. No
browser is installed on the machine, so small Chrome, Chromium and
Firefox databases (the latter both as installed and as a snap) were made
in those places in one home, collected, and removed: each gave its two
visits, with the right profile and times. Brave and Opera, which read as
Chrome does, are found by their Linux definitions but were not tried.

That collection showed that no Linux entry had had a user: a user was
read only from a `Users` folder, as Windows and macOS have. It is now
read from `/home/<name>` (and `/var/home/<name>`), and `root` from
`/root`. Of the 6,758 entries from a home in the next collection, 6,745
give a user, every one the home's owner by `/etc/passwd`. The other 13
are from `open_files` and `process_list`, where `path` is a file a
process has open, not where the entry was read. A home elsewhere (a
service account's) still gives none, which its path alone does not tell.

### Linux firewall rules (2026-12-18)

On the same Debian 13 machine, which runs ufw, from one collection: 444
entries from 29 files (ufw's rules, their backups, settings, start-up
scripts and 39 application profiles, and an nftables file that is not
loaded).

- The 4 rules given to ufw agree with `ufw status numbered` on action,
  port and protocol, and the 39 profiles with `ufw app list`.
- ufw's three current IPv4 and three IPv6 rule files were loaded
  together into a namespace of their own, and what iptables made of them
  read back with `iptables-save`: the same number of rules in every
  chain (42 and 80), and every rule agrees on protocol, ports, action,
  interfaces and connection state. Two things differ only in how
  iptables writes them back: it names `icmpv6` as `ipv6-icmp`, and it
  adds `-m tcp` and `/32`, so a rule's text is not word for word what
  the file says. Forensickle gives what the file says.
- ufw makes some chains in its own code rather than in its files, so
  loading its files alone fails; they were declared first for the check.

### Linux text logs: auth_log and syslog (2026-12-18)

The machine keeps its log only in the systemd journal, so rsyslog was
installed for the check, a few messages written (with `logger`, and by
using `sudo`), the machine collected, and rsyslog and the files it wrote
then removed. rsyslog writes each line with an RFC 3339 time, which
gives `time` in UTC; the older form without a year or zone, which
`system_log` reads on macOS, is read the same way here.

- `auth_log`: 16 lines, 16 entries, and every one is in the journal with
  the same program, process and message, its time within a second.
- `syslog`: 2,335 lines, 2,335 entries. The 8 that are not the kernel's
  are in the journal the same way. The other 2,327 are the kernel's own
  messages since the machine started, which rsyslog read from the
  kernel's buffer as it started: every one is in the journal word for
  word (the journal has 108 more the buffer no longer held), but
  rsyslog wrote them all with the second it started, not when each
  happened. An examiner should take a kernel line's time in such a file
  as when it was written down, and the journal's as when it happened.
- Both are read a line at a time, so a large log is not held whole; a
  line that does not begin with a time is more of the message before.

### Linux persistence: preload, shell files, init scripts, modules and at (2026-12-18)

On the same Debian 13 machine, from one collection, as root:

- `at_jobs`: the machine had no `at`, so it was installed for the check
  and one job queued for 2030. The job's number, queue, time to run and
  command agree with `atq` and `at -c`. Linux `at` writes the same job
  files as macOS, so the macOS parser reads both. `at`, and the mail
  server it brought with it, were then removed.
- `kernel_modules`: 166 loaded modules, the same names as `lsmod`, and
  all 166 agree on size and number of users. The 19 `blacklist` and 8
  `options` settings are the ones `modprobe -c` gives. Its 68 `softdep`
  lines are not in any settings file: depmod writes them from the
  modules themselves into `modules.softdep`, which is not read here.
- `ld_preload`: no `/etc/ld.so.preload` on this machine. Every folder
  `ldconfig -v` takes from the settings files is given; of the two given
  that it does not list, one does not exist and the other it searches
  anyway.
- `initd_scripts`: every script in `/etc/init.d` (all with an LSB
  header), and the 66 links in the `rc` folders, the same by runlevel,
  start or stop, order and script as the folders hold.
- `shell_configs`: all 15 start-up files on the machine, in `/etc` and
  in every home `/etc/passwd` names, are read. For each, the lines given
  equal those `grep` finds that are not blank and not only a comment.

### Linux system, open files, networks and Docker (2026-12-18)

On the same Debian 13 machine, from one collection, as root:

- `system_info` (read from `/proc`, `/sys` and `/etc`): 20 facts. The 14
  that a tool on the machine also gives agree with it: the host's name
  and the kernel's release, version and architecture (`hostname`,
  `uname`), the system's name (`/etc/os-release`), the time zone
  (`timedatectl`), the logical and physical processors (`nproc`,
  `lscpu`), the memory (`free`), when it started (`uptime -s`, to the
  second), the machine's and this start's identifiers, and the
  firmware's model and identifier.
- `open_files` (from `/proc/<pid>/fd` and `fdinfo`): 559, of the 35
  processes with any. Against `lsof` a few minutes later, for the 32
  processes in both: 538 of 540 descriptors are in both, and all 158
  files among them have the same path. The one file open after it was
  deleted is the one `lsof +L1` gives as a descriptor; its other 29 are
  deleted files mapped into memory or running programs replaced since,
  which are not descriptors.
- `network_history`: the machine gets its address from dhcpcd, and no
  NetworkManager or wpa_supplicant is there. The one lease agrees with
  `dhcpcd -U` on all 7 fields read from it (address, mask, router, name
  servers, DHCP server, lease time, domain). NetworkManager's files,
  dhclient's and systemd-networkd's leases and wpa_supplicant's networks
  are read only from made-up files.
- `docker_containers` (from the engine's own files): the one container
  agrees with `docker inspect` on all 17 fields compared (name, image
  and its identifier, the times it was made, started and stopped,
  whether it runs, its process, exit code, privileged, network mode,
  binds, environment, command, restarts, mounts and networks), its 12
  log lines with `docker logs` by their times, and the one image name
  with `docker images`. A container's `hostconfig.json` is read beside
  its `config.v2.json`; at first a collection, which gives a streamed
  parser one source at a time, made two half containers of them.

### First Windows run (unelevated, 2026-11-29)

- 364 processes, 348 sockets, 4,130 PSReadLine lines, 0 DNS cache entries.
- Without administrator rights only 212 of 364 processes had a path, start
  time, memory figure, and hashes, and only 208 had an owner. The agent now
  refuses to run unelevated unless told to, and records `elevated` in the
  manifest. Parity runs must be elevated.
- `state` was `runnable` for every process. It carries no information on
  Windows.
- Repeated socket rows (same address, port, and process) are real: several
  sockets bound to one multicast port. 46 `TIME_WAIT` rows belong to pid 0.
- The empty DNS cache result is unexplained and is being checked.

### Elevated Windows run (2026-11-29)

- 351 of 357 processes had a path and hashes; the six without are kernel
  pseudo-processes (System, Registry, Memory Compression, and so on).
- The DNS cache returned 22 entries elevated and 0 unelevated on the same
  machine minutes apart. `Get-DnsClientCache` counted 23 at about the same
  time, so the elevated result is right. Whether `ipconfig /displaydns`
  returns nothing when unelevated on this Windows build is not confirmed.
- Processes owned by SYSTEM and NETWORK SERVICE were named after the
  computer account (`WORKSTATION$`). Fixed for the three built-in service
  accounts. Other owners are still reported without their domain or computer
  name; the references report `DOMAIN\user`.
- The SYSTEM hive failed with a sharing violation, as expected: reading it
  needs a raw volume read or a shadow copy.

### First side-by-side run: process_list vs Velociraptor (2026-11-29)

Velociraptor 0.77.4 `Windows.System.Pslist` and Forensickle, both elevated,
seconds apart on the same machine.

| Measure | Result |
|---|---|
| Records | 352 of Velociraptor's 353 matched. The one not found was Velociraptor itself. |
| Name, executable path | Equal on every matched record |
| MD5, SHA-1, SHA-256 | Equal on all 333 records where Velociraptor has a hash |
| Parent pid | Equal except pid 4, where Velociraptor reports 0 and Forensickle null |
| Memory | Same figure as Velociraptor's `WorkingSetSize` |
| Owner | Service accounts equal. Ordinary accounts lack the computer or domain name (`analyst` against `WORKSTATION\analyst`). |
| Command line | 151 of 328 equal. 162 differ only in quoting, because Forensickle rebuilds the line from its arguments. 14 are empty where Velociraptor has a value. |
| Start time | None equal. Forensickle is accurate to the second, Velociraptor to 100 nanoseconds. |
| Not reported | Token elevation, token details (groups, integrity level, profile folder), Authenticode signature status |

Verdict: below par. The values Forensickle does report are right; the gaps
are fidelity (raw command line, start time, account domain) and three missing
fields. All of them need the process collector rewritten on direct Windows
API calls.

In response the Windows process collector was rewritten on direct Windows
API calls (`forensickle-live/src/win.rs`): the command line as started, start time to
the millisecond, owner with its domain, thread and handle counts, I/O
operation counts, user and kernel CPU time, and the token's elevation,
integrity level, primary group, profile folder, groups, and privileges.
Authenticode signature status was still not collected at that point.

### Second run: process_list vs Velociraptor, native collector (2026-11-29)

| Measure | Result |
|---|---|
| Records | 354 of Velociraptor's 355 matched; the one not found was Velociraptor itself |
| Name, path, parent pid, start time | Equal on every matched record |
| MD5, SHA-1, SHA-256 | Equal on all 335 with a hash |
| Owner, owner SID, primary group, profile folder, elevation | Equal on every record where Velociraptor has a value |
| Command line | 326 of 330 equal. In the other four the process had split its own command line with NULs; Velociraptor stops at the first, Forensickle keeps every argument (and now writes the separators as spaces). |
| Token elevation | Differs only for pid 4 (System), whose token cannot be opened: Velociraptor reports false, Forensickle null. |
| Not reported | Authenticode: nine fields |

Every field Forensickle reports is at parity with Velociraptor. The verdict
stays below par until Authenticode is collected.

Authenticode checking has since been added (`forensickle-live/src/win_sign.rs`):
embedded signatures first, then catalog files, with the signer's subject,
issuer and serial number, the publisher's program name and links, and the
countersignature time. It never uses the network: revocation is not checked
and certificates are only looked up in the machine's cache.

### Third run: process_list vs Velociraptor, with signatures (2026-11-29)

**At parity.** 29 of 29 fields covered, 353 of Velociraptor's 354 records
matched (the other was Velociraptor itself), and every compared field within
tolerance.

| Measure | Result |
|---|---|
| Signature verdict (trusted or untrusted) | Equal on all 348 |
| Signer subject and issuer | Same content on all 343 |
| Signer serial number | Same number on 340 of 343 |
| Program name, more-info link | Equal, bar one that Velociraptor's output garbled |
| Everything from the second run | Unchanged |

Where the two differ, and why it is not counted against parity:

- **Name rendering.** Forensickle keeps the string Windows produces
  (`S=Washington`, values with commas quoted). Velociraptor writes `ST=`,
  does not quote, labels the certificate's `SERIALNUMBER` attribute `SN`, and
  for attributes it has no name for (the jurisdiction and business category
  on extended-validation certificates) prints the identifier without its
  value. The harness compares the names by content.
- **Serial numbers.** Velociraptor drops a leading zero. 111 serials differ
  only in that.
- **A different certificate for a few files.** A system file can be listed in
  more than one catalog. For some processes (3 in one run, 10 in another) the
  two tools were handed different catalogs, each validly signed by Microsoft
  with a different certificate. The harness compares signer details only
  where both tools read the same catalog, and reports how many it set aside.
- **Countersignature time.** Forensickle reports one for 345 processes;
  Velociraptor reports none.

The process list takes about 4.3 seconds on this machine, hashing and
verifying roughly 200 distinct executables.

Zimmerman's tools do not cover this artifact.

### process_list

- At parity with Velociraptor on Windows (third run, above).
- Groups and privileges are collected but not compared value for value,
  because Velociraptor reports them in a different shape.
- On macOS and Linux the collector uses a cross-platform library, and on
  macOS the kernel besides (see the comparison with osquery below). The
  token and signature fields are null, and on Linux the start time has
  one-second resolution.

### network_connections

**At parity with Velociraptor** (`Windows.Network.NetstatEnriched`, first run,
2026-11-29): 27 of 27 fields covered and every compared field equal on the
matched records.

- Rewritten on the Windows TCP and UDP tables (`forensickle-live/src/win_net.rs`). It
  reports when each socket was bound and, for the owning process, its parent,
  owner, hashes, and signature.
- 254 of Velociraptor's 261 sockets matched. All seven that did not were bound
  in the seconds between the two tools' snapshots.
- Velociraptor writes `ESTAB` for `ESTABLISHED` and gives bind times in whole
  seconds; Forensickle gives milliseconds. The harness allows for both.
- Forensickle also lists 30 `TIME_WAIT` rows under pid 0 that Velociraptor
  leaves out.
- On macOS and Linux the bind time and signature fields are null.

### dns_cache

- Reads the cache through WMI (`MSFT_DNSClientCache`, the class behind
  `Get-DnsClientCache`), as Velociraptor does. It does not depend on the
  system language and reports failed lookups with their status. Field coverage
  against Velociraptor's `Windows.System.DNSCache` is 9 of 9.
- A first attempt read the cache through `DnsGetCacheDataTable`, the
  undocumented function `ipconfig` was built on. On Windows build 10.0.26300
  it returned nothing even when elevated, so it was dropped.
- The WMI code is the only Windows module that cannot be type-checked off
  Windows.
- **At parity with Velociraptor** (2026-11-29). In the first run all 24 of
  Forensickle's records matched, with type, section, and status equal, and
  Velociraptor had 8 more: every address of one name, which Forensickle did
  not list at all. The tools ran about 8 seconds apart, so the likeliest
  cause is a lookup made in between; that is not proven. In a second run both
  tools returned the same 8 records and agreed on every compared field.
- Time to live is not compared value for value, because it counts down
  between the two tools.
- Unelevated, Windows returns an empty cache; the collector reports that as
  an error instead of an empty result.

### psreadline

- Velociraptor (`Windows.System.Powershell.PSReadline`) reports the line
  number and line per user plus the history file's stat record. Forensickle
  now reports the file's size and access time as well as its created and
  modified times.
- First run against Velociraptor (2026-11-29, 4,499 lines): command, path,
  user name, size, created and modified times equal on every matched line.
  Two gaps: Forensickle skipped 145 blank lines that Velociraptor reports,
  and Velociraptor's `Ctime` is the file's change time, which Forensickle
  did not collect. It now reports blank lines and a `file_changed` time
  (`forensickle-core/src/filetimes.rs`).
- **At parity with Velociraptor** on the second run: all 4,519 lines
  matched and every compared field equal.
- Access time is not compared. Forensickle reads it before opening the file;
  Velociraptor's value was the moment Forensickle read the file.
- `user_sid` is filled from the registry's profile list
  (`forensickle-core/src/profiles.rs`): the SID of the account whose profile folder
  the history file sits in. It is resolved on the endpoint at collection and
  recorded with the source, so a tenant can parse the file later and still
  know whose it was.
- `username` is the profile folder's name. Where an account has been renamed
  this differs from the account name the references report.
- Forensickle reads every profile folder on disk. A tool that only walks
  loaded user hives reports logged-in users alone, so Forensickle can
  legitimately return more.

### hosts_file

- Mapped against Velociraptor's `Windows.System.HostsFile` (address, host
  name, comment), which reports one record per host name. Forensickle reports one per line with a
  list of names, and the harness splits the list to compare.
- **At parity with Velociraptor** (2026-11-29): 3 of 3 records matched with
  address, host name, and comment equal. The test machine's hosts file
  holds only comments, so three lines were added for the run, including one
  naming two hosts and one with a comment. A small sample.

### The whole registry (`registry_system`, `registry_user`)

Every key and every value of the machine's hives and of each account's,
beside the artifacts that read particular keys and say what they mean.

- **A key with no values** has an entry of its own, so every key is there
  with the time it was last written.
- **Deleted keys and values** are reported and marked `deleted`: keys found
  in space the hive no longer uses, and values taken off a key whose record
  is still reachable. What is read through either may have been written
  over.
- **A value larger than 4 KiB** is given as its first 4 KiB, with its size
  and the SHA-256 of all of it. All of it is in the hive, which is kept.
- **A device's properties** are kept with types of their own, which are not
  the registry's. They are read as what they are: text, lists, numbers,
  times, identifiers. The reference tool reads them as the registry types
  with the same numbers, which they are not.
- **A type with a marker in its upper half**, as Windows sets in the store
  of driver packages, is read as the type it marks, and `value_type_raw`
  gives the number as the hive has it.
- **A hive caught mid-write** is read with its transaction logs, and each
  entry says whether they were needed and whether they were all there.
- **A hive that cannot be read** is an entry that says why. The others are
  still read.

### Local accounts (`local_accounts`)

- **Whether a password is stored** is said for each kind of hash, by the
  length of what the hive keeps: an account with no password has the
  heading of a hash and nothing after it. The hashes are not reported.
- **The account's SID** is given, from the machine's own at the end of the
  domain's record and the account's number.
- **Groups** are those of the machine: the ones Windows comes with and any
  made on it. A domain's groups are not in the hive.
- **When an account was made** is when the key of its name was written,
  which Windows writes once.
- **Counts of sign-ins** are Windows's own, and it does not count every
  kind: an account signed in with a Microsoft account or a PIN can show
  none.

### Settings an attacker changes (`security_settings`, `program_hijacks`, `port_proxy`, `logging_settings`)

- **One entry for each value**, with what the value means and, where a
  setting can weaken the machine, `notable` true when it is set that
  way. That judgement is Forensickle's own; the values, types and times
  are what is compared.
- **Every control set is read**, not only the current one, and each
  entry says which it came from and whether that set is the current one.
- **RECmd finds nothing** when a recursive search for one value is given
  `ControlSet00*`, and says nothing of it. The batch files name
  ControlSet001 to ControlSet003 one by one.
- **RECmd writes a row with no value** for the top key of a recursive
  search when that key holds no values. That is the key, not a value of
  it, and is set aside.
- **The keys below an event log provider are read too.** The first
  comparison found 9 the parser did not read: the filters of Defender's
  providers, whose `Enabled` says whether events are kept out of the
  log. They are now entries of their own.

### What Windows keeps of what users did (`feature_usage`, `taskbar_pins`, `app_paths`, `desktop_icons` and others)

- **Keys recovered after deletion are reported.** RECmd puts keys it
  recovers from a hive's free space back under their parent, so its
  plugins report them with the live ones. The first comparison of
  `app_paths` found two such keys Forensickle had not reported: the
  entries an app had before it was updated. They are now entries of their
  own, marked `deleted`; a recovered key the same as a live one, name and
  time, is a stale copy and is left out.
- **Taskbar pins on Windows 11.** Where `FavoritesVersion` is 3, each pin
  is a byte of 0, the size of its list not counting the size, and the
  list, with a byte of 0xff after the last. RECmd's plugin reads the
  earlier layout, where the size counts itself and pins are five bytes
  apart, and writes nothing for this one. The layout was worked out from
  the test machine's value and is checked as it is read: every byte must
  be accounted for, or what is left is reported as an error. An app pin is
  named by its application identifier, from the property store in its
  item. The pins' order is the taskbar's, left to right.
- **Desktop icons.** Each name is stored with a `>` and two characters
  after it (two spaces, ` |`, or a backslash first for a folder). RECmd
  reports the text whole; Forensickle reports the name without them, the
  two characters as `marker`, and the text as stored. After the names is
  a table of each icon's column and row on the desktop's grid, which is
  read only if it holds every name exactly once at a whole column and row.
- **LZNT1.** The list of programs in `CIT\System` is compressed as NTFS
  compresses files; Forensickle decompresses it itself.

### Devices outside USB (`scsi_devices`, `swd_devices`, `bluetooth_devices`, `device_interfaces`)

- **SCSI and software devices are read as USB devices are**: every control
  set, the same times from each device's properties, and devices whose
  keys were deleted.
- **What was under a deleted device is found by its parent.** When a
  device's key is deleted with what is under it, its list of subkeys goes
  too, but each key under it still says which key it was under. The first
  comparison of `swd_devices` found a deleted print queue whose times
  RECmd reported and Forensickle did not; the hive reader now finds a
  deleted key's children that way, for these artifacts and the USB ones.
- **An interface whose key was removed.** A later comparison of
  `device_interfaces` found 103 of the reference's 104: a volume's key
  written the night before had been removed, and was no longer under its
  class in the hive or at any point in its logs. RECmd recovers such a key
  and lists it with the rest, with nothing to say it is gone. Forensickle
  now reads it from the space it left and marks it `deleted`. What such a
  key pointed to may have been reused, so the device it belonged to can
  be missing, and a key written over is not found at all.
- **Each disk's own identifier.** RECmd's SCSI plugin reads `DiskId` and
  `InitialTimestamp` from the first device under each make and model and
  gives them to every device under it. On the test machine it gave six
  virtual disks one identifier and one time, and two drives of one model
  the same. Forensickle reads each device's own and agrees with the
  plugin on the first device of each model. The two are not compared.
- **Bluetooth.** RECmd's plugin leaves out a device whose key has no keys
  under it; Forensickle reports every key with a name. A name is read as
  UTF-8, and as Windows-1252 where it is not.

### What programs keep of themselves (`installer_products`, `app_settings`, `amcache_mare` and others)

- **Windows Installer's products.** RECmd's plugin reads two lists with
  one set of columns: for what was installed, its PackageName column holds
  the version; for what is advertised, its DisplayName is the product's
  name and its InstallSource where it was last installed from. Each list
  is compared under the names Forensickle gives its fields. Forensickle
  also unpacks the product code from the key's name, gives the copy of
  the package Windows kept, and reads the list in each user's own hive.
- **Packaged apps' settings are typed.** A value in a `settings.dat` hive
  carries a type of its own and ends with when it was written. The plugin
  writes every value as text; Forensickle gives numbers, true or false,
  text and lists, and the two are compared as the same values.
- **Every key, not two levels.** The plugin reads `LocalState`,
  `RoamingState` and the keys directly under them. Forensickle reads the
  whole hive: on the test machine 2,541 values against the plugin's 952.
- **Composite values are taken apart.** A composite value holds other
  values under names of their own: a colour as A, R, G and B, say. The
  plugin gives its bytes and says it cannot be deciphered. Forensickle
  gives the values by name, and the bytes as well, which are what is
  compared. The layout was worked out from the test machine's hives: each
  value is its length, its type, the length of its name, the name and the
  data, and each begins at a multiple of eight bytes.
- **Deleted settings.** The first comparison found six values RECmd
  reported and Forensickle did not: five taken off their key, and one
  under a key that had been deleted. RECmd puts what it recovers back in
  place, so its plugin lists them with the live ones. Forensickle now
  reports both kinds, marked deleted, and reports a value once where the
  hive holds more than one copy of its deleted key. On the test machine
  that is 273 values, most of them an app's earlier experiment flags.
  What a deleted value pointed to may have been written over: 4 of the
  273 carry a time that cannot be right.
- **A hive that cannot be read does not cost the others.** Each app's
  hive is loaded on its own, and one that fails is reported as an entry
  with the error.
- **Points, sizes and rectangles** are numbers with fractions. The plugin
  drops the fractions, and reads each rectangle of a list from the wrong
  place; Forensickle gives the numbers as stored.
- **Amcache's Mare key.** The plugin writes a row only for a key whose
  `restore` value has a `|` in it; Forensickle reports every key (401 on
  the test machine against 397) with its other values.
- **Syscache.** The plugin works out a file record number above
  4,294,967,295 wrongly; Forensickle gives the number stored.

### Smaller sources (`cryptnet_url_cache`, `notepad_tabs`, `cbs_log`, `dism_log`)

- **The servicing logs give times with no time zone.** Velociraptor turns
  them into UTC using the zone of the machine it runs on, which is a
  guess for evidence from another machine. Forensickle reports them as
  written. The comparison reads Forensickle's as times in the zone of the
  machine it runs on, which is the machine both tools read.
- **Calls that change nothing are kept.** Velociraptor leaves out calls to
  the servicing interface that only read unless asked for them.
  Forensickle reports every call and marks those `reads_only`.
- **The download cache keeps the file.** Forensickle collects what was
  fetched with its record, gives its size and SHA-256 and says whether it
  begins as a program does. Velociraptor reads the version and signature
  of one that is a program, which Forensickle does not.
- **A Notepad tab can end after the file it names.** The one tab on the
  test machine holds a path and nothing of the cursor or the text: the
  file stops there, with a checksum. Velociraptor read on past the end
  and gave a cursor position of 147,991,138. Forensickle takes a tab to
  end there only where the last four bytes are the checksum of all before
  them, as they are in this one, and leaves the later fields empty.
- **Every change to a tab.** Velociraptor stops reading what was typed
  since at the first change that added nothing, a deletion, and at 100
  changes; Forensickle reads them all, each with its checksum.
- **The two smaller files of a tab**, which hold where the cursor was, are
  read as well; Velociraptor reads the main file only.
- **Every disk, at its own sector size.** Velociraptor reads the first
  disk and takes sectors as 512 bytes. Forensickle reads each disk
  Windows numbers and finds the sector size from where the table is; on
  the test machine one of five disks has 4,096-byte sectors. It follows
  the logical partitions inside an extended one, checks a GPT's own
  checksums, and reads each partition's first sector, which shows a
  volume encrypted with BitLocker as it lies on the disk.
- **BitLocker's keys below the first level.** Velociraptor lists what is
  directly under the policy key and the control key: on the test machine
  five key names and no values. Forensickle reads the values in those
  keys from the hives, in every control set.
- **Nothing is run to ask.** Velociraptor runs `ipconfig` and `auditpol`
  and reads what they print, which depends on the machine's language.
  Forensickle asks Windows what those programs ask, so it starts no
  process on the endpoint and reads the same on any machine.
- **Hidden adapters.** The first comparison of `network_interfaces` read
  the adapters from WMI and missed a virtual machine's adapter, which
  Windows hides and WMI's adapter class leaves out. It now asks as
  ipconfig does, for every interface. On the test machine that is 47
  against the three the reference reports.
- **The system's processes.** The first comparison of `process_modules`
  was refused by 157 processes and missed 6,663 of their modules: the
  processes of the system are only opened for a caller that has switched
  on the debug privilege. It is switched on now, as it is for `handles`.
  Twenty processes still refuse, which protected processes do: the
  anti-malware service, the isolated credential store, the kernel's own.
  Each is reported with the reason.
- **Certificates are read from the hives.** Velociraptor reads the root
  stores of the running registry. Forensickle reads every store from the
  SOFTWARE hive and each user's hive, so the same reading works on a
  collected machine, and parses each certificate itself: whom it names,
  who signed it, its dates, whether it may sign others and what for.
- **Outlook's data files are listed, not read.** Velociraptor's artifact
  reads the mail in a PST. Forensickle finds every PST and OST in a
  profile and reads the header of each: which kind it is, its layout and
  how its contents are encoded.

### What the machine says of itself (`system_info`)

- **A fact is said as a person would say it**, and what the registry has is
  kept beside it: a time in UTC from seconds or from eight bytes, an offset
  from UTC from a number of minutes, a setting in words.
- **Windows 11 is called Windows 11.** It still calls itself Windows 10 in
  the value that names it; a build of 22000 or later is named for what it
  is in the fact that gives name, version and build together. The value as
  the hive has it is a fact of its own.
- **Every control set** is read, and each fact says which it is from and
  whether that is the one in use.
- **What an earlier Windows left** when this one was installed over it is
  reported, with the key that says when.
- **A value that is there and empty is a fact**: a machine in no domain
  has a `Domain` with nothing in it, and that is reported.
- **Not compared**: the time zone values, which the reference reads
  through a plugin of its own, and what an earlier Windows left, which the
  test machine does not have.

### Scheduled tasks in the registry (`task_cache`)

- **Read from the SOFTWARE hive**, where the Task Scheduler keeps every
  task beside its file. A task whose file was deleted is still here, and
  still runs.
- **Whether a task is shown** is reported: a task with no key in the tree
  the scheduler's tools walk, or whose key there has lost its security
  descriptor, is hidden from them. A key in the tree that names a task
  the cache does not have is an entry too.
- **Every action** a task takes is given, in order: each program with its
  arguments, and each handler by its class ID. What cannot be read of a
  task's actions is said, not dropped.
- **Not read**: what starts a task. The task's file has it, and
  `scheduled_tasks` reads that.

### Firewall rules (`firewall_rules`)

- **Every store of rules** in every control set: rules made on the
  machine, rules for packaged apps, rules that hold Windows services to
  what they need, rules set by device management and by policy.
- **Ports and addresses** are those under the rule format's plain names.
  Ranges and keywords that later versions of the format name differently
  are listed with the rule's other parts.
- **A rule is taken apart and kept whole**: its action, direction,
  protocol, ports, addresses, program and service are fields, every other
  part is listed, and the rule as stored is beside them.
- **Each profile's settings** are entries of their own: whether the
  firewall is on, and whether and where it logs.
- **Names that point into a Windows file** (`@FirewallAPI.dll,-28502`)
  are given as stored. They are not looked up.

### Remote desktop connections (`rdp_connections`)

- **A machine is one entry**, from the list of the last ten and from the
  key kept for each machine ever connected to. A machine that has dropped
  off the list, or was removed from it, is still reported from its key.
- **The time is a key's**: when a user name was last kept for the
  machine. The registry has no time for each connection; the event logs
  do.

### Typed URLs (`typed_urls`)

- **The time kept for each address** is read from the key beside the
  list, where Windows has one.

### Office documents (`office_mru`, `office_trusted_documents`)

- **Every version and program** of Office in the hive is read, and the
  lists kept for a signed-in account as well as those kept for none.
- **When a Word document was closed** is reported twice: as the time of
  day Word wrote down, which has no zone and is given as text, and as
  when Word last wrote the document's reading location, in UTC.
- **A trusted document says what was allowed**: editing, or content,
  which lets its macros run.
- **Trusted folders** are reported beside trusted documents. Office sets
  up a few of its own; they are not told apart from one that was added.

### Archivers (`archiver_history`)

- **7-Zip, WinRAR and WinZip**, from the lists each keeps in the user's
  hive.
- **Not yet seen on real output**: none of the three is installed on the
  test machine. 7-Zip's and WinRAR's lists follow their published
  layouts; WinZip's are read as numbered values under the keys it is
  known to use.

### Browser cookies, form entries and extensions

- **One artifact for each, across browsers**: `browser_cookies`,
  `browser_autofill` and `browser_extensions` read Chrome, Edge, Brave,
  Opera and Firefox, and each entry says which.
- **Cookie values the browser encrypts are left encrypted.** The Chromium
  browsers seal them with a key tied to the user's Windows account;
  Forensickle reports that a value is there and its size. Firefox stores
  values in the clear, and they are reported.
- **Saved addresses and payment cards are not read.**
- **An extension is its folder and what the profile says of it**: what it
  may do comes from its own manifest; when and how it was installed, and
  whether it is on, from the profile's settings. An extension the settings
  name that has no folder in the profile (part of the browser, or loaded
  from a folder elsewhere) is an entry from the settings alone.
- **Opera's extensions** are read from their folders. On the test machine
  the profile's settings did not name them, so when and how each was
  installed is not reported for Opera; where Opera keeps that has not
  been looked into.
- **An extension's name in its own language file** is looked up in its
  default language where that is English, and left as stored otherwise.

### True-or-false values in events (`event_logs`)

- **True where any of the four bytes is set.** An event stores such a
  value as four bytes. Group Policy's event 5126 has been seen to store
  `00 00 01 00`: EvtxECmd reads the first byte and says False; Windows
  itself, asked with `wevtutil`, says true, and so does Forensickle. On
  the test machine 2 of 61,863 compared payloads differ for this reason,
  and on a second machine 10 of 22,285. There the Group Policy log was
  read with `wevtutil` too: it holds 1,237 of these values, and Windows
  shows every one as Forensickle does. The comparison allows one payload
  in a thousand for it.

### What an event is (`event_logs`)

- **Definitions of Forensickle's own** say what 633 events are and which
  of their values say who did it, to whom, from where and with what. They
  are in `forensickle/registry/events/windows.json`, one for each event by
  channel, provider and event ID, and fill seven fields of an entry:
  `label`, `activity`, `subject_account`, `target_account`, `remote_host`,
  `program` and `summary`.
- **Nothing is taken from an event to fill them.** Every value stays in
  `data` under its own name, and an event with no definition is reported
  exactly as before, with the seven fields empty.
- **Chosen by what an investigator reaches for first**: logons and failed
  logons, accounts and groups, processes, services, scheduled tasks,
  remote desktop, PowerShell, Defender, the firewall, cleared logs, WMI,
  BITS, devices and networks.
- **Checked against real events.** `parity/check_event_labels.py` reads a
  package and says which values a definition names that no event of its
  kind had. On the test machine 273 of the 633 definitions have an event
  to be checked against. The rest are of events that machine never
  logged: it is in no domain, has no auditing of processes or file access
  turned on, and runs neither Sysmon nor the other vendors' products
  whose events are defined. Those are written from the events' published
  layouts and are not checked against a real event. Of the 251
  definitions added on 2026-12-06, one has an event there. The last
  three of those (the DHCP client's lease refused and lease assigned,
  and the Desktop Window Manager's exit) were added so that every event
  Velociraptor's event log artifacts pick out has a definition; their
  values are named as those artifacts name them, and the test machine
  has logged none of the three.
- **Compared with EvtxECmd for coverage, not wording**: of the events it
  has a map for, how many Forensickle has a definition for. The two word
  their descriptions differently and set out values their own way, so
  nothing else of the two is compared.
  On the test machine, comparing one event in eight: 13,559 of 13,559.
  That is of the events that machine logged. EvtxECmd has maps for events
  it never logged; since 2026-12-06 Forensickle has a definition for each
  of those too, counted by channel, provider and event ID.
- **A line of text is given whole.** Several vendors' products log one
  long line, and EvtxECmd's maps pick parts out of it with patterns.
  Forensickle's definitions say what the event is and give the line as
  it is; nothing is picked out of it.

### Shim databases (`shim_databases`)

- **The databases themselves are read**, not only the registry's record
  of them: which programs each is for, which fixes each program gets and
  with what command line, what a file must match to be taken for the
  program, and whether the program is blocked.
- **Custom databases only.** Windows' own database, which holds tens of
  thousands of programs, is not read.
- **Joined to the registry**: when each database was installed, where the
  registry says its file is, and when it was recorded against each
  program's name. A database the registry records whose file was not
  found is reported as that.
- **The time a database says it was made is given as it says it.** Two
  databases made on the test machine with Microsoft's Compatibility
  Administrator both carry 22 April 2021; when a database was installed
  is in the registry, and is the time to go by.
- **Tested on three real databases**: two made for the purpose, and one
  Windows itself had installed, which blocks three programs and defines a
  fix of its own. A fix given a command line (a library to load, a
  program to run instead) and a patch of a program's memory are tested on
  made-up data only.
- **Not read**: what a database asks of the registry before it applies
  to a program, and the text of the message a blocked program shows.

### Defender quarantine (`defender_quarantine`)

- **Read from the quarantine itself**: the record of each detection, and
  for each file it removed, the file as Defender kept it. It is still
  there after the user clears the protection history, until Defender
  purges it.
- **Unscrambled with Defender's own key**, which is the same on every
  machine and has been published by several forensic tools. The layout of
  the files was first set out by others (Fox-IT's and NCC Group's
  "Reverse, Reveal, Recover", and Nikola Knezevic's defender-dump); the
  code that reads them is this project's own.
- **What was removed is described, not extracted.** An entry gives the
  removed file's size, its SHA-256, the account that owned it and, where
  it had one, its note of where it was downloaded from. Its contents are
  not written to the results. Where sources are kept, the quarantine's
  files go into the package as they are, still scrambled.
- **The record checks itself**: each of its two parts carries a checksum,
  and an entry says whether both match.
- **Contents with no record** are reported: the record of the detection
  has gone and what it removed is still there.
- **Checked on one real detection**, of two copies of the EICAR test
  file: paths, threat name, threat ID and time as Defender reports them,
  and a SHA-256 equal to that file's published hash. A file with a
  download note, a detection of something other than a file, and
  contents with no record are tested on made-up data only.
- **No reference tool was run.** Neither Velociraptor as shipped nor
  Zimmerman's tools read the quarantine; Velociraptor has a contributed
  artifact for it, which was not run.

### Event messages (`event_logs`)

- **A log keeps an event's values, not its message.** The sentence is in
  the provider that logged it. While collecting on Windows, the agent
  asks Windows for the template of each kind of event it read, once a
  kind (`EvtOpenPublisherMetadata`, `EvtFormatMessage`), and keeps the
  templates in the result's summary with the names of the values each
  place in it stands for. The report fills each event's values in when
  it shows the event, so the message can be searched like any field.
- **The templates are the examined machine's own**, in its language, from
  the provider files installed on it when it was collected. A provider
  updated since may word an older event differently, and a machine whose
  files were tampered with gives what the tampering made them say. Each
  template says whether it came from a provider's description of its
  events or an older program's table of messages.
- **For parsing away from the machine**, `event_message_catalog` takes
  the template of every event every registered provider describes,
  whether or not any log holds one. The report uses it for event logs
  whose result has no templates of its own. Older programs that keep a
  table of messages instead of describing their events cannot be listed
  this way, so their messages come only from the lookup made while
  parsing on the machine (102 of the 1,299 kinds on one machine).
- **An event that carries qualifiers of 0 finds its manifest's template
  without them.** Some providers that describe their events in a
  manifest still write a qualifiers value into each event, while the
  catalog keeps the manifest's template with none. Six kinds on one
  machine (two of CAPI2's, four of DCOM's) were missed by the catalog for
  this, and are found now; the templates are the same either way.
- **Not filled in**: kinds whose provider is not installed or registers
  no message, and the codes some values hold for words kept elsewhere
  (`%%1842`), which are shown as they are. A package with neither
  templates nor a catalog still has its events labelled by the
  definitions in `forensickle/registry/events/windows.json`.

### Browser bookmarks (`browser_bookmarks`)

- **Each bookmark and each folder is an entry**, with the folders it is
  in, its place among them, and when it was made, from Chrome, Edge,
  Brave, Opera and Firefox.
- **The copies are read as well as the live files**: `Bookmarks.bak`,
  and the compressed copies Firefox writes to `bookmarkbackups`. A
  bookmark removed since may still be in a copy, and every entry says
  whether it came from one.
- **Firefox's own compression is undone by the parser** (`mozLz4`, one
  LZ4 block), with nothing else needed on the endpoint.
- **No reference tool was run.** Checked by reading the same files a
  second way, with a short script that shares nothing with the parser.

### Browser sessions (`browser_sessions`)

- **One entry for each page of each tab**: the windows and tabs that
  were open, the tabs and windows closed lately, and for each tab the
  pages gone back and forward through, with the one it was showing.
  Chrome, Edge, Brave, Opera and Firefox.
- **Chromium's session files are logs**, read through to the state they
  end in: which window each tab was in, its place, whether it was
  pinned, when it was last shown and when it was closed. Each page has
  its address, title, how it was reached, when it was loaded, the
  status the server answered with, and the address first asked for
  where a redirect led elsewhere. The `Tabs_` files, of tabs offered for
  reopening, number their commands differently and are read by their
  own numbering.
- **Firefox's session file** and its copies are read for the same, with
  no time, status or transition for a page, which Firefox does not keep.
- **Not done**: a page a later command pruned from a tab's list is still
  given, and what the browser kept of each page's own state (scroll
  position, form text) is counted, not read.
- **No reference tool was run.** Checked by reading the same files a
  second way, with a short script that shares nothing with the parser.

### Saved sign-ins, site pictures and the address bar (`browser_logins`, `browser_favicons`, `browser_suggestions`)

- **Saved sign-ins**: each sign-in a Chromium browser or Firefox saved,
  with the site, the user name, the fields it was typed into, how it was
  saved (sent in a form, made up by the browser, imported), when it was
  saved, last used, last filled in and changed, how often it was used,
  and what the browser found wrong with the password (leaked, phished,
  weak, reused). Also each site the browser was told never to save one
  for, and each site where the offer to save was turned down and how
  often. Sign-ins saved to the user's online account are told apart.
- **Nothing is decrypted.** Whether a password is stored is said; the
  password is not read. Firefox encrypts the user name as well, so for
  Firefox it is said to be stored and is not given.
- **Site pictures**: each page a picture was shown for, with where the
  picture came from, its kind and sizes, and when it was last fetched and
  shown; and each picture no page still points to, whose page may be
  gone from the history.
- **The address bar**: each shortcut (what was typed, the page taken,
  how it was reached, the kind of suggestion, when last taken and how
  often), each pair the predictor keeps of what was typed and a page it
  did or did not lead to, and the new tab page's sites in their order.
- **No reference tool was run.** Checked on one machine's files by reading
  them a second way with Python's own SQLite: every row was found
  (16 sign-in entries, 10,045 picture entries, 1,431 address bar entries),
  and each Chrome shortcut was compared field by field (405 of 405 the
  same). No Firefox sign-ins were on the machine; Firefox's file is
  covered by the tests only.

### Shadow copies: the file table (2026-12-30)

On the same machine and the same two copies, with a profile asking for
`%SYSTEMDRIVE%\$MFT` with `"shadow_copies": true` beside
`volume_shadow_copies`, `shadow_copy_files` and `mft_system`, run as
administrator.

- **Read from each copy.** Both copies' file tables were read from the
  copies' devices by their records and kept, 115,605,504 bytes each, with
  the state `kept without comparing`. The collection took 28 s.
- **Read back.** `forensickle-agent shadow` read both tables in 15 s.
  Of their entries 141,545 are also in the drive's table today and were
  left out; 368 were written, 315 from the later copy and 53 from the
  earlier. Among them are the test folder's files: the two older states
  of the changed file, one from each copy, and the deleted file from the
  earlier copy, marked in use there.

### Shadow copies: older hives and asked files (2026-12-29)

`shadow_copy_files` and `forensickle-agent shadow` were checked on
Windows Server 2022 with two shadow copies made for the purpose. Before
the first copy a Run value was set in the machine's `SOFTWARE` hive and
another in a user's `NTUSER.DAT`, and two files were written in a test
folder; before the second, the machine's value was changed, the user's
deleted, one file changed and the other deleted; after it, the machine's
value was deleted and the file changed again. Windows wrote each change
to the hives within three minutes, not within the ten seconds first
allowed, so the copies were made three minutes after each change.

- **The survey of hives, corrected.** It took both copies of `SOFTWARE`
  and of `SOFTWARE.LOG2` for the files now, though each copy's SHA-256
  differs from the other's: neither the modified time nor the hive's
  first block, which the survey compared, had changed. Hives and their
  logs are now compared by SHA-256. Since then the survey's state for
  each of the 12 hive and log files of the two copies agrees with their
  hashes, and it took 27.5 s in place of 16.6 s.
- **What the copies held, read back.** `forensickle-agent shadow` gives
  all three Run values no longer on the volume, each from the copy that
  held it and marked as not on the volume now: the machine's first and
  second values and the user's deleted one. Before the correction it
  gave two, the first being in a log the survey passed over.
- **Files asked for.** A folder named in a profile with
  `"shadow_copies": true` was looked for in both copies: the deleted file
  from the first copy and the two older states of the changed one were
  kept, and the file as it is now was collected as usual.

### Codex: archived and compressed sessions (2026-12-29)

`codex_events` and `codex_sessions` read the sessions a person archived
and those Codex compressed, checked on Debian 13 with Codex 0.180.0.
The sessions were real: Codex ran each turn against a small model served
on the same machine (Codex's own open-model setting, with Ollama), so
no account was needed and nothing left the machine.

- Three sessions were made. One was archived with `codex archive`:
  Codex moved its file from `sessions/<year>/<month>/<day>` into
  `archived_sessions`, at the top of that folder with no dated folders,
  under the same name and with the same SHA-256.
- Codex's `local_thread_store_compression` switch, which is off unless
  turned on, was turned on, and a session file was given a modified
  time nine days back: the next run of Codex rewrote it as `.jsonl.zst`.
- Collected and read with no error: all three sessions, 16 lines each,
  48 entries, the archived session's entries and session saying
  `archived`, the others not, and the compressed file read as the 16
  lines it holds, as `zstd` unpacks it.

### The AI tool artifacts: how far each check is independent

No other forensic tool reads these 50 artifacts, so each is held against the
files it was read from by `parity/check_ai_tools.py`, which was written
alongside the parsers. "Agrees with the files" in the table above does not
mean the same thing for all of them. There are two kinds of check, and they
differ in what they can catch.

**Checked against an independent reading (19).** The check reads the source
by other means than the parser does, so a fault in the parser's reading shows
as a difference.

- A database read through SQLite itself (Python's `sqlite3`), where the parser
  uses Forensickle's own reader. The two share no code: `codex_threads`,
  `codex_turns`, `codex_logs`, `codex_turn_items`, `ollama_messages`,
  `ollama_settings`, `antigravity_conversations`, `grok_build_conversations`,
  `grok_build_messages`, `grok_build_ai_code`, `copilot_cli_todos`,
  `copilot_cli_store`. This is independent as far as rows and columns go. Where
  a column holds a structure of its own (the JSON that Grok Build keeps a
  conversation in), what the parser takes from inside it is restated by the
  check, as for the artifacts under the next heading.
- A file given whole, checked by its bytes: its size, its SHA-256 against both
  the manifest and the kept copy, whether it is text and its words:
  `ai_tool_credentials`, `claude_code_plans`, `claude_code_settings_files`,
  `claude_desktop_pending_uploads`, `antigravity_step_outputs`,
  `grok_build_tool_outputs`, `copilot_cli_checkpoints`. What an entry says of
  a file beyond its bytes (the parts of an upload's name, the project a file
  is under) is restated.

**Checked against a restatement of the same reading (31).** The check reads
the same file again and applies the same understanding of the format, written
a second time by the same hand. It catches a slip in the parser (a line
passed over, a field dropped, a count off by one). It cannot catch a
misunderstanding of what a field means, because the check shares it.

- Claude Code: `claude_code_messages`, `claude_code_sessions`,
  `claude_code_history`, `claude_code_file_history`,
  `claude_code_tool_results`, `claude_code_running_sessions`,
  `claude_code_memory`, `claude_code_helpers`, `claude_code_connector_logs`.
- Codex: `codex_events`, `codex_sessions`, `codex_history`,
  `codex_session_names`, `codex_sandbox_logs`.
- The Claude desktop app: `claude_desktop_messages`,
  `claude_desktop_transcripts`, `claude_desktop_sessions`,
  `claude_desktop_logs`, `claude_desktop_scheduled_tasks`.
- Ollama: `ollama_history`, `ollama_models`, `ollama_logs`.
- Antigravity: `antigravity_steps`, `antigravity_history`, `antigravity_logs`,
  `antigravity_settings`.
- Grok Build: `grok_build_transcripts`, `grok_build_workspaces`.
- GitHub Copilot CLI: `copilot_cli_events`, `copilot_cli_sessions`,
  `copilot_cli_logs`.

Where one of these has an entry to a file (`claude_code_memory`,
`claude_code_helpers`, `claude_desktop_sessions`,
`claude_desktop_scheduled_tasks`, `ollama_models`, `antigravity_settings`,
`grok_build_workspaces`, and the kept copies and outputs of
`claude_code_file_history` and `claude_code_tool_results`), the file's size
and hash are checked by its bytes, which is independent. The fields read out
of it are not.

One restated reading has been held against a separate one. The totals of
`claude_code_sessions` and `codex_sessions` were counted from the same files
by scripts written apart from both the parser and the check (the row "The AI
tool artifacts, a second reader" above). That reading found six
misunderstandings that the restatement had agreed with line for line. The
other restated artifacts have had no such second reading, and should be read
with that in mind.

**How narrow the sample is.** Every parser here was written from, and has
been run against, the files of one install of each tool, all on the one test
machine. One package from a second machine has since been set beside
Eric Zimmerman's tools (2026-12-24, below); nothing from a second machine has
been set beside any other tool.

A second machine has been collected from once (2026-12-11), to see that the
agent runs where it was not written: Windows 10 (build 19045) with the `full`
profile, where the test machine runs Windows 11. All 236 artifacts of the
profile ended without a failure or a timeout, in 518 seconds: 149 parsed and
kept, 18 parsed from the running system, 3 kept unparsed and 66 with nothing
to read. `check_package.py` agreed with the manifest on 3,520 kept sources
and 3,777,785 lines of entries. Of 3.86 million entries, 49 carry an error,
all of two kinds that are expected: a process whose modules Windows would
not give, and an event provider that could not be opened. This shows the
agent ran and that the package is whole. It does not show that what was
parsed is right; for that the package was later set beside a reference
tool, as told below.
`dns_cache` gave no entries, the machine having been asleep for some hours
before it was woken to run the collection. It was then checked on both
machines against Windows' own count, taken in the same minute after three
names were looked up: 10 entries where `Get-DnsClientCache` listed 10 on
Windows 10, and 46 where it listed 46 on Windows 11.

That package was then compared with Eric Zimmerman's tools (2026-12-24),
with `run_zimmerman.py --package`: nothing is collected again, each artifact
is read once more from the files the package kept by the parsers as they are
now, and the other tool is run on those same files. Of the artifacts the
comparison knows, 104 had their files in the package and 11 did not (the file
table and the change journal, which that collection did not keep, and
programs the machine does not have). They make 126 comparisons, some
artifacts being compared a table at a time:

| Result | Comparisons |
|---|---|
| At parity, every record found and every compared value equal | 95 |
| Nothing to compare: neither tool found a record | 21 |
| Not compared: the other tool gave nothing for what Forensickle read | 8 |
| Below par | 2 |

That is how it stands since 2026-12-25. On the first run (2026-12-24) 90
were at parity and 7 below par; four of the seven were one gap, since
closed, and a fifth (`event_logs`) was found to be the other tool's reading
and not a fault, which the comparison now allows for.

The eight not compared are the ones not compared on the test machine either,
for the reasons given in the tables above: `browser_addresses`, Chromium form
entries in `browser_autofill` and `taskbar_pins`, where the other tool's map
or plugin does not read the layout found; and `office_mru`,
`office_trusted_documents`, Firefox downloads, the first-folder list of
`mru_lists` and the operations of `windows_timeline`, where Forensickle found
nothing either and the other tool wrote no file to say so.

The seven below par on the first run were each followed to their cause:

- `amcache` (285 records), `amcache_programs` (12), `local_accounts` (2) and
  `task_cache` (2 values): the other tool also reports keys and values that
  have been deleted and are still in a hive's unused space. Every one of
  these was found in an unused cell of its hive, and Forensickle did not
  look there for these artifacts. It does now (2026-12-25), and all four are
  at parity on this package:
  - `amcache`: 1,434 of 1,434 records, 286 of them deleted. `amcache_programs`:
    143 of 143, 12 deleted. Each deleted record is marked `deleted`. A deleted
    record is compared for being there and not value by value: what it
    pointed to is unused space as well, part of it written over since, and
    the two tools differ in what they make of that. Forensickle gives a
    value of a deleted record only where the value's record and its data
    are both still unused space, so text that now belongs to something else
    is not given as the record's own; the other tool gives whatever is
    there. 233 of the deleted file records still have their path.
  - `local_accounts`: 7 of 7 accounts, 2 of them deleted, every value equal,
    the deleted two included: name, times, counts and flags.
  - `task_cache`: 266 of 266 tasks, every value equal. The two security
    descriptors had been taken off tasks that are still there. Forensickle
    gives such a value apart, in `removed_values`, and not as if the key
    still had it; the comparison reads it from there. A deleted task is
    reported too and marked `deleted`; this hive holds none.
- `event_logs` (10 of 22,285 payloads): one true-or-false value of a Group
  Policy event, stored in four bytes of which the lowest is zero and another
  is not. Forensickle calls it true and the other tool false. Windows
  itself, asked with `wevtutil` for the same log (2026-12-25), shows true:
  all 1,237 of that log's values are shown as Forensickle shows them. Not a
  fault, and the comparison now allows for it.
- `prefetch` (1 of 242): the program's path. The other tool takes the first
  file of that name the prefetch file lists and says the path does not match
  the file's hash; Forensickle takes the one whose path does. Not a fault.
- `user_profiles` (1 of 3 times): the other tool gives a time of last logoff
  in the year 1627 where Forensickle gives one in 2024. Not a fault.

One real fault was found and corrected. `word_wheel_query` read the search
terms in the `WordWheelQuery` key and not those in a key beneath it, where
Windows 10 can keep a second list; it reads both now, and is at parity on
this package.

The comparison itself needed correcting in seven places before a package from
another machine could be read fairly, none of which changed what a parser
reports: sources are passed to the agent in a file, a profile's shortcuts
being more than a command line holds; the other tools are given only the
files of the artifacts compared, a full package holding databases of the same
kind that belong to other artifacts; a database's log files are not handed to
a parser as databases; a drive is the same place with its backslash or
without; the 32-bit system folder is known by its name as by its identifier;
rows of Edge's navigation history are told apart by number and
address together; and a `TypedPaths` key with no values is not a typed path.

This is one more machine, not many: one install of Windows 10, with the
programs one person uses.

Code that every platform shares was then changed while the macOS parsers
were written, on a Mac where the Windows parts cannot be built: how far a
user's file is hashed, how a wildcard in a path is matched, how a database is
kept with its log files, and how an artifact's notes are told apart from its
errors. The result was built and collected with on the Windows 11 test
machine (2026-12-12, the `full` profile). All 236 artifacts ended without a
failure or a timeout, and `check_package.py` agreed with the manifest on
10,752 kept sources and 26,041,641 lines of entries. Set beside a package
taken two days before with the older build, no artifact changed status and
none lost sources in a way the machine's own use does not explain; the
larger differences were each followed to a change on the machine (a new
servicing log, logs a program had rotated away, a table a browser trims).

| Tool | Installs | Versions seen | What the install held |
|---|---|---|---|
| Claude Code | 1 | 5 (2.1.319 to 2.1.337) | 31 transcripts, run from VS Code and from a terminal |
| Codex | 1 | 4 (0.119 to 0.174) | 11 session files, run from VS Code and from a terminal |
| Claude desktop app | 1 | 1, not recorded | 17 agent sessions |
| Ollama | 1 | 1, not recorded | One conversation of 6 messages and one with nothing said |
| Antigravity CLI | 1 | 1, not recorded | One conversation of three requests |
| Grok Build | 1 | 1, not recorded | One conversation |
| GitHub Copilot CLI | 1 | 1, not recorded | Two sessions, held from VS Code |

A format that changed between versions not in this table, a setting that
moves or reshapes the files, and anything a tool writes only in use that this
install never saw (a message with a file attached, a tool call of a kind not
made here) are untested except on made-up data. This is why the family is
marked experimental.

One gap of this kind has been narrowed from another side. Codex publishes its
source, so how each version writes a session file can be read from the code
where no file of that version is to be had. How a command is recorded was
read at several releases between 0.20 and 0.174, and the counting of
`commands_requested`, `commands_run` and `commands_failed` in `codex_sessions`
was corrected to it (2026-12-11): a command is counted once by the id of its
call, whether the file holds the event that ends it, the item that records
it, the answer to its call, or a mix of them. The shapes were written as
made-up sessions, on which the parser and `parity/check_ai_tools.py` agree.
No session file of the older versions has been read.

`parity/tests/test_checkers.py` holds the checker itself to account: a
made-up package that agrees must pass, the same package with a value changed
or an entry missing must fail, and a package with nothing to compare is not
reported as agreeing.

### Against Autopsy

Autopsy 4.23.1 was given the source files of a `full` package as a
folder of logical files, and its Recent Activity module run on them
(2026-12-04, one Windows 11 machine). `parity/run_autopsy.py` reads the
case database and the package and compares the areas where both report
something, entry by entry.

| Area | Autopsy | Forensickle | In both | Autopsy only | Forensickle only |
|---|---|---|---|---|---|
| USB devices, by instance | 42 | 42 | 42 | 0 | 0 |
| Prefetch runs, by program and second | 1,613 | 1,613 | 1,613 | 0 | 0 |
| BAM, by account and program | 120 | 120 | 120 | 0 | 0 |
| Shellbags, by key | 2,024 | 2,045 | 2,024 | 0 | 21 |
| Firefox visits, by address and second | 73 | 92 | 73 | 0 | 19 |
| Installed programs, by name and version | 249 | 257 | 249 | 0 | 8 |
| Recent documents: shortcuts, by shortcut and target | 354 | 1,216 | 354 | 0 | 862 |
| Recent documents: jump lists, by list and target | 3,377 | 6,266 | 3,377 | 0 | 2,889 |
| Recent documents: Office, by path | 196 | 232 | 196 | 0 | 36 |
| Office trusted documents and reading places, by path | 74 | 84 | 74 | 0 | 10 |
| Recent documents: other programs, by path | 6 | 8 | 6 | 0 | 2 |
| Firefox cookies, by site, name, time made and value | 248 | 248 | 248 | 0 | 0 |
| Firefox form entries, by field, value and first use | 7 | 7 | 7 | 0 | 0 |
| Firefox downloads, by address and file | 3 | 3 | 3 | 0 | 0 |
| Firefox bookmarks, by address and title | 4 | 4 | 4 | 0 | 0 |
| Firefox searches, by the words | 9 | 9 | 9 | 0 | 0 |
| Operating system: name, product, product ID, owner, folder | 5 | 5 | 5 | 0 | 0 |

- **Everything Autopsy reported in these areas is in the package.**
- **BAM's last-run times**: 87 agree to the second and 33 are later in
  the package, none earlier. The package's entries say the hive was read
  with its transaction logs replayed; a hive read without them shows the
  times as they last reached the hive file.
- **The installed programs only Forensickle has** are mostly ones a user
  installed for themselves, kept in that user's own hive.
- **Autopsy hashed all 4,947 source files** and every SHA-256 is the one
  the package's manifest records.
- **Recent documents** (2026-12-06). A shortcut names what it points to
  in several ways, and Forensickle's count here is of every shortcut
  with each of those, so it is more than the number of shortcuts.
  Autopsy gives no target for 189 of
  the shortcuts, which are matched on the shortcut alone. It reads 7
  jump list targets from a shortcut's older, single-byte copy of the
  path and shows their characters outside ASCII garbled; those are
  matched on the rest of the path. It cuts 3 Office names at " - ".
  Under Office's trusted documents it also lists the places reading was
  left off, which Forensickle has in `office_mru`.
- **Other programs' recent documents** were 6: 4 consoles opened in the
  Management Console, the key the Registry Editor was left at, and an
  archive opened in 7-Zip. Only the last was read before; `applet_history`
  was added for the rest.
- **Firefox searches.** Autopsy picks the words searched for out of the
  addresses visited. Forensickle does not; it reports the addresses, and
  each of the 9 searches is in one of them.
- **A package older than an artifact.** The package compared was made on
  2026-12-04. `applet_history` and `browser_bookmarks` were read from its
  own source files by the current agent's parsers, so the comparison is
  of the same bytes Autopsy read.
- **Not compared.** Autopsy reported no Chrome, Edge, Brave or Opera
  history from the folder, so those went uncompared, as did cookies
  beyond Firefox's. Autopsy made no thumbnail output from these files.
  Why the 21 shellbag keys and 19 Firefox visits are missing from
  Autopsy was not looked into.
- **Entries are matched on what identifies them**, not on every field.

### Thumbnail and icon caches (`thumbnail_cache`, `icon_cache`)

- **Every record of every size's file is an entry**: the picture's
  identifier, its width and height, how many bytes it is, whether it is
  a bitmap, PNG or JPEG, and its SHA-256. The identifier is the one the
  Windows Search index keeps against a file's path, which is how a
  picture is tied to a name after the file has gone.
- **The index is read with them.** An entry says whether the cache's
  index still points at its record. One it does not point at is a
  picture the cache replaced or let go of and has not yet written over.
  An identifier the index has with no picture left is an entry too.
- **`IconCache.db` is read for its paths**: the programs, libraries and
  shortcuts Explorer drew an icon for, including ones on drives no
  longer attached. Its layout from Windows 8 on is not published; the
  outline for earlier versions is in Lee and others, "Structure and
  application of IconCache.db files for digital forensics" (2014), and
  the rest was worked out from one real file. The number kept with each
  path is the icon's number where the path is a library; what it is for
  a shortcut is not known, and it is reported as it is.
- **Pictures are described, not extracted.** Where sources are kept the
  cache files go into the package whole.
- **The two checksums each record carries are reported and not
  checked**: the way they are calculated was not found.
- **Checked on one Windows 11 machine**: 24,514 thumbnails and 39,635
  icon entries, none with an error. Copies of the files were read a
  second way, by a short script that shares nothing with the parser,
  and all 37,364 records in them agree. The layouts of Windows 7 and
  earlier are tested on made-up data only, and an index older than the
  current version is not read (the pictures still are).
- **No reference tool was run.** Zimmerman's tools do not read these
  caches. Velociraptor has a contributed artifact for them, which was
  not run.

### macOS 14, 15 and 26, beside three tools at once

2026-12-22, agent built from this repository that day. Three virtual
machines on Apple silicon, macOS 14.8.7, 15.7.7 and 26.6.2, each
installed fresh and with each feature used once. Velociraptor 0.77.5,
osquery 5.24.1 and the agent were run inside each as root with Full Disk
Access, over SSH, and compared on another Mac (`--ssh`, since the
machines have no Python); mac_apt v.1.39.0 was run on the package each
collection made. Until then the three had been compared on macOS 12 and
27 alone.

| Tool | macOS 14 | macOS 15 | macOS 26 |
|---|---|---|---|
| Velociraptor (15 comparisons) | 10 at parity | 10 at parity | 10 at parity |
| osquery (8) | 5 at parity | 5 at parity | 5 at parity |
| mac_apt | 10 at parity | 11 at parity | 9 at parity |

What is not at parity is the same on all three, and none of it is
something the agent reads wrongly:

- **Nothing to compare.** No Chrome and no downloaded file on these
  machines, so the browser's history and cache and the quarantine events
  are empty for both tools. No known network and no Wi-Fi events either,
  so mac_apt gives nothing to set beside `network_history` and
  `wifi_intelligence`. osquery's `sandboxes` table gives nothing, as on
  macOS 27, and there is no `/etc/exports`.
- **`local_accounts`:** Velociraptor's column for the Apple account,
  which Forensickle did not have. It has it since (`apple_account`, and
  `apple_id` for the name signed in with), and the artifact is at parity
  on macOS 14 and 27. No account on any Mac tried has such a tie, one
  signed in to iCloud included, so no value of it has been compared.
- **`network_connections`:** each tool was started over a connection of
  its own, and the connections that differ are those: the remote login's
  own, to port 22, under a different process each time.
- **`process_list` on 14 and 15** was below par on the first run and at
  parity on a second (428 of 432 on macOS 15, 374 of 378 on 14). The
  first was made within a minute of the machine starting, while the
  system's own helpers were still coming and going between one tool's
  run and the other's.
- **`recent_items`:** five favourites of the Finder's own (AirDrop, the
  computer, a saved search) have no name of their own. mac_apt puts what
  kind each is where the name goes; Forensickle gives that in its own
  field. On a machine with few favourites those five are more than the
  mapping allows to differ.
- **`launchpad_items`:** one path of 59 differs, Safari's, where mac_apt
  writes the start of the path twice.

**What it found in the agent.** Both tools were run from outside the
signed-in person's session, which is how a service runs and not how the
earlier comparisons were made. There `running_applications` gave one
entry holding an error where osquery gave 30 applications, and
`launch_services` gave none of the person's registrations: both gave up
root's rights before moving into the person's session, which only root
may do. Fixed the same day; `running_applications` is 32 of 32 beside
osquery on macOS 26, and the person's 1,874 registrations are read.
Looking for entries that hold an error, and not only for artifacts that
failed, is what would have shown it sooner: the two were counted as
parsed.
