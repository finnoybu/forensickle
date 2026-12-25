# Coverage against the reference tools

`docs/PARITY.md` says how well Forensickle reads each artifact it has. This
says what the reference tools read that Forensickle does not: every tool in
Eric Zimmerman's suite and every Windows artifact Velociraptor ships with,
one by one.

Inventoried 2026-12-03, and kept up as artifacts are added, against the
copies used for the parity runs: the Zimmerman tools as downloaded then (RECmd 2026.11.0), and Velociraptor
v0.77.4 (205 Windows artifact definitions).

Each item is one of:

- **Covered.** Forensickle has an artifact that reads the same source and
  reports the same things. The artifact is named.
- **Raw only.** The data is in a Forensickle result, but as it is stored
  and not interpreted: a registry key that `registry_system` or
  `registry_user` lists value by value, or an event that `event_logs`
  reports with no account of what that event means. It can be searched
  for. It is not set out as the reference tool sets it out.
- **Not covered.** Forensickle does not read it.
- **Out of scope.** Not something a forensic collector does: watching an
  endpoint over time, hunting for a pattern, changing the endpoint, or
  running another vendor's tool.

## Summary

| | Covered | Raw only | Not covered | Out of scope |
|---|---|---|---|---|
| Zimmerman tools that read evidence (17, SQLECmd apart) | 15 | 0 | 2 | n/a |
| RECmd plugins (70) | 70 | 0 | 0 | n/a |
| SQLECmd maps for Windows (73) | 40 | 0 | 33 | n/a |
| Velociraptor Windows artifacts (205) | 95 | 1 | 19 | 90 |

A tool or artifact is counted as covered where Forensickle reads its main
source, and the table for it says what part is not read.

The gaps that matter most, in the order they are planned:

1. **Interpreting registry keys that are raw only.** Done 2026-12-06.
   Accounts' groups, network settings, profiles and the security,
   hijacking and logging settings an attacker changes are interpreted,
   then the keys Windows keeps of what users did and of devices, then the
   keys programs keep of themselves (all listed below). Every RECmd plugin
   now has an artifact that reads what it reads.
2. **Naming more events.** Done 2026-12-06. Forensickle reports every
   event of every log, at parity with EvtxECmd on the events themselves,
   and has definitions of its own for 633 events that say what each is
   and which of its values say who, from where and with what. Every event
   EvtxECmd has one of its 477 maps for now has a definition, Sysmon's
   and those of other vendors' products among them. An event with no
   definition is still reported, with every value, and without a
   description.
3. **Files NTFS keeps besides the file table:** done 2026-12-04. Every
   folder's index (`ntfs_indexes`), the transaction log (`ntfs_logfile`)
   and the boot sector (`ntfs_boot`) are read on every drive and parsed.
4. **Smaller sources.** Read since 2026-12-06: the certutil download
   cache (`cryptnet_url_cache`), Windows 11 Notepad's tabs
   (`notepad_tabs`, `notepad_windows`) and the servicing logs (`cbs_log`,
   `dism_log`), BitLocker's state and policy (`bitlocker_volumes`,
   `bitlocker_policy`), the partition table of every disk
   (`partition_table`), Outlook's data files (`outlook_data_files`), and
   PowerShell's module cache and profile scripts
   (`powershell_module_cache`, `powershell_profiles`).
5. **More of the running system.** Read since 2026-12-06: network
   interfaces (`network_interfaces`), the modules each process has loaded
   (`process_modules`), shares (`shares`), the audit policy
   (`audit_policy`), physical disks (`physical_disks`) and the
   certificate stores (`certificate_stores`, which is read from the
   hives and so from a collected machine as well).
6. **Databases of Windows' own apps and more of the browsers'.** Read
   since 2026-12-06: notifications (`windows_notifications`,
   `notification_handlers`), the Diagnostic Data Viewer's events
   (`diagnostic_data_events`), Windows Update's store (`update_store`),
   Sticky Notes (`sticky_notes`), the older Photos app's library
   (`photos_items`, `photos_folders`), what Phone Link copied from a
   phone (six artifacts named `phone_link_`), browsers' saved addresses
   and payment cards (`browser_addresses`, `browser_payment_cards`),
   what was played in them (`browser_media_history`), and Edge's
   Collections, navigation history and pictures of pages
   (`edge_collections`, `edge_navigation_history`,
   `edge_history_screenshots`). With these, every SQLECmd map for a
   database Windows or a browser keeps has an artifact. The maps left
   are for other vendors' programs.
7. **What Autopsy reports.** Compared in full since 2026-12-06: see
   PARITY. One thing Autopsy read was not read before: the lists the
   Management Console, Paint, WordPad and the Registry Editor keep
   (`applet_history`).

Not planned, and undecided: capturing memory.

### What is left, counted again on 2026-12-06

After the seven items above, each list was counted again against the
tools' own lists of what they read:

- **Zimmerman's tools:** 2 of 17 not covered. bstrings (strings in any
  file) and VSCMount (reading files out of shadow copies; since 2026-12-24
  `shadow_copy_files` reads a chosen set of files out of each copy, which
  is part of what mounting one is for and not all of it).
- **RECmd plugins:** none.
- **SQLECmd maps:** 33 of 73, all for other vendors' programs: Dropbox
  (11), the older Google Drive client (4), Bitdefender (4), TeraCopy (2)
  and one each for twelve more.
- **Velociraptor:** 16 of 205 not covered and 1 raw only. Memory (4:
  acquisition, threads, the memory map of a process, physical memory
  ranges). Recovering what was deleted (3: deleted files, change journal
  records carved from free space, searching shadow copies). Package
  managers and one sync client (3: Chocolatey, WinGet, MegaSync). NTFS extended
  attributes, catalog files, the domain role, Recall, UEFI and two
  views of event tracing (one each).
- **Forensickle's own artifacts collected and not parsed:** 5.
  `logmein`, `dpapi_keys`, `av_logs`, `defender_support_logs` and
  `dropbox_metadata`.

Recommended for what is left, 2026-12-06. Nothing here is decided:

- **Next.** Small, and squarely a collector's work: parsing
  `defender_support_logs` and `av_logs`; the domain role; NTFS extended
  attributes; WinGet and Chocolatey. `dpapi_keys` to stay unparsed,
  since nothing is decrypted.
- **Later.** Worth doing, and each a project of its own: searching
  shadow copies, and reading out of them more than the chosen files
  `shadow_copy_files` takes (2026-12-24: the registry hives, the event
  logs, the usage monitor's database and the prefetch files, each kept
  where it differs from the file as it is now and from the later copies.
  Since 2026-12-25 the kept files are parsed, by `forensickle-agent
  shadow <package>`, and a config file can name more files to look for in
  every copy. The file table of a copy is still not read); recovering
  deleted files and
  carving change journal records; Dropbox, once it is
  known what its current client leaves readable; Recall, UEFI and
  catalog files.
- **To be decided, not scheduled.** Memory: acquisition, threads, a
  process's memory map and physical memory ranges.
- **Left out unless asked for.** SQLECmd's other 22 maps for other
  vendors' programs, MegaSync, the older Google Drive client, bstrings,
  `logmein`, and the two views of event tracing.

Fifteen of the artifacts added under item 6 have been run on made-up
data only, because the test machine has nothing for them to read, and
more than half the event definitions are of events that machine never
logged. PARITY says which.

### Added since the first count

Added 2026-12-03, each of which was raw only or not covered before:

- `mru_lists` now reads CIDSizeMRU, as its `dialog_size` list
- `task_cache`: the registry's record of scheduled tasks
- `firewall_rules`: the firewall's rules and each profile's settings
- `rdp_connections`: connections made by remote desktop
- `office_mru` and `office_trusted_documents`
- `typed_urls`
- `archiver_history`: what 7-Zip, WinRAR and WinZip keep of the archives
  and folders they were used on. None of the reference tools reads
  WinZip's lists
- `browser_cookies`, `browser_autofill` and `browser_extensions`, for
  Chrome, Edge, Brave, Opera and Firefox
- `event_logs` now says what 633 events are, from definitions of its
  own
- `shim_databases`: custom shim databases, read themselves and joined
  to the registry's record of them
- `defender_quarantine`: what Defender removed and still holds
- `thumbnail_cache` and `icon_cache`: the pictures and icons Explorer
  drew, and the paths it drew icons for

Added 2026-12-06, each of which was raw only before:

- `scsi_devices`: every disk on a SCSI bus (NVMe, SATA and many external
  enclosures), with each disk's own identifier and times
- `swd_devices`: devices set up through a software enumerator, such as
  portable devices and volumes
- `bluetooth_devices`: each paired device, with when it was last seen
- `device_interfaces`: disks, volumes, portable devices, USB devices and
  storage ports registered as device interfaces, with those whose keys
  have been removed and not yet written over
- `volume_info_cache`: the label and kind of the volume each drive letter
  last had

- `installer_products`: Windows Installer's own record of each package
- `packaged_apps`: the packaged (Store) apps registered for each user
- `app_settings`: what each packaged app keeps in its settings hive
- `adobe_recent_files`, `adobe_trusted_sites`: Acrobat and Reader's recent
  files and the sites allowed or blocked
- `ares`: the Ares file sharing program's settings and searches
- `amcache_mare`, `syscache`: two more records of program files

- `feature_usage`: how often each program was started from the taskbar,
  switched to, and so on
- `jumplist_data`: when each program was last started
- `taskbar_pins`: each pin, in the taskbar's order, an app by its
  identifier and package or a shortcut by its file, with the program it
  starts and how it was pinned
- `app_paths`: what a program's name starts, for the machine and each
  user, with keys recovered after they were deleted
- `app_compat_flags`: compatibility settings given to programs, the
  Program Compatibility Assistant's lists of programs run, and the list in
  CIT, decompressed
- `radar_heap_leaks`: programs Windows found leaking memory
- `file_extensions`: what opens each extension, and when the default was
  chosen
- `desktop_icons`: each icon on the desktop, and where it is
- `taskflow_activities`: windows users worked in, from a key Windows 10
  wrote
- `mru_lists` gains `first_folder`: the folder each program's Open or Save
  dialog first showed

Added 2026-12-05, each of which was raw only before:

- `local_groups`: each group of the machine, with its members
- `network_interfaces` and `network_adapters`: each adapter's addresses,
  DHCP leases and the networks it has been on, and the adapters
  themselves
- `user_profiles`: every account with a profile, and when it was last
  loaded and let go
- `recent_apps`: apps opened from the Start menu's search on earlier
  Windows 10
- `security_settings`: WDigest, the Lsa settings, what backups leave
  out, and Outlook rules allowed to start programs, each with what it
  means and whether it weakens the machine
- `program_hijacks`: Image File Execution Options, programs run when
  another ends, the libraries that run 32-bit programs, and cmd.exe's
  AutoRun
- `port_proxy`: forwarding rules set with netsh
- `logging_settings`: whether each event log, each provider of the
  sessions that start with Windows, and each provider's filter is
  switched on
- `sysinternals_tools`, `ssh_clients` (PuTTY and WinSCP) and
  `mapped_drives`

### Files an examiner commonly wants

Eight artifacts take files an examiner commonly wants beside what was
already parsed (added 2026-12-04). Six are now parsed; `dpapi_keys` and
`defender_support_logs` are collected and not parsed:

- `browser_bookmarks`, `browser_sessions`, `browser_favicons`,
  `browser_suggestions` and `browser_logins`: the bookmarks, session
  files, site pictures, address bar data and saved-login databases of
  Chrome, Edge, Brave, Opera and Firefox. All five are now parsed.
- `dpapi_keys`: each user's DPAPI master keys.
- `defender_support_logs`: Defender's detection, device control and
  scan-skip logs. Its binary trace files are not taken.
- `ntfs_boot`: `$Boot` on every drive. Now parsed.

Three more read what NTFS keeps for itself on every drive, and are parsed:

- `ntfs_security`: `$Secure:$SDS`, every set of file permissions on the
  drive, which the file table and change journal name by number.
- `usn_journal_settings`: `$Extend\$UsnJrnl:$Max`, the change journal's
  settings and when the journal was made.
- `ntfs_indexes`: every folder's `$I30`, gathered from the volume, with the
  names left in each index by files deleted or moved.

`browser_logins` and `dpapi_keys` hold saved passwords in encrypted form
and the keys that protect them. Nothing is decrypted: the saved sign-ins
are parsed for everything but the passwords (and, for Firefox, the user
names, which it encrypts too).

A package that holds both holds what is needed, with the user's password,
to recover every password the user saved. Until 2026-12-07 `dpapi_keys` was
in no built-in profile for that reason. It is now collected like any other
artifact: the full profile has it, and any profile can name it. No source
that is there is held back from an examiner; the README says what a package
can hold to whoever handles one.

Decided (2026-12-11): Forensickle does not decrypt saved passwords,
cookies or payment cards, on the endpoint or from a package. The reasons:

- From a package alone it cannot be done. The keys collected are
  themselves locked with a key made from the user's password, so the
  agent would have to be handed that password, its hash, or a domain's
  backup key. Those are for the examiner to hold, and not for a triage
  tool to take in.
- On the endpoint it could be done without a password while the user is
  signed in, and that is the reason not to: an agent that hands out
  working passwords and session tokens is a different kind of tool, and
  a package holding them would be far more costly to lose.
- An examiner who has the authority and the password is not held back.
  The package keeps the encrypted stores and the keys, and other tools
  recover the secrets from those.

The saved sign-ins go on being given by presence or length only.

Not collected, and why:

- `$T`, the log of Transactional NTFS, which few programs use and which
  holds little that the file table and change journal do not.
- A browser's whole profile folder. History, cookies, form entries and
  the files above are taken; the rest is the browser's cache and
  settings.
- The transaction logs and checkpoint beside an ESE database that was
  not caught mid-write. A database's logs are kept when it needed them,
  and the checkpoint is left out on purpose (see "Locked files" in
  `docs/ARCHITECTURE.md`).

### To come back to

Noted 2026-12-03, from going through what investigators commonly ask
for. None is started, and none is decided:

1. **One timeline across artifacts**: done 2026-12-24. It is made
   afterwards from a package, by `forensickle-agent timeline`, and not by
   the agent as it collects: a package already taken can be put in order,
   and what a time means can be corrected without collecting again.
   Every artifact feeds it but those with an entry for every file, which
   are added when asked for. Which fields are times and what each means
   is in `forensickle/registry/timeline.json`. Run on a full package
   from the second machine it gave 424,628 lines from 114 artifacts in 6
   seconds. Not done: the report does not show the timeline; it is a
   file to open in another program.
2. **Browsers' saved logins and sessions**: done 2026-12-04
   (`browser_logins`, `browser_sessions`).
3. **Outlook data files**: done 2026-12-06 (`outlook_data_files`), each
   OST and PST with its account, size and times. Reading the mail
   inside is a separate question. Added 2026-12-08: the files themselves
   are kept in the package when a profile asks for the artifact's
   sources (`"collect": "upload"`), each with its hash, and read from
   the volume where Outlook holds one open. The `full` profile keeps
   them, as it keeps every source, though one mail file is often many
   gigabytes; a profile that wants the rest without them sets this
   artifact's `collect` to `none`. The artifact's notes say how much was
   kept. No ceiling is set on a file's size: a file is left
   out, and named in the artifact's notes, only where keeping it would
   leave less than the reserve free on the drive the package is written
   to.
4. **Teams**: what the client keeps on the machine, once that has been
   looked into.
5. **Other antivirus vendors' logs**, which are collected and not parsed.
6. **VPN clients' logs**, and **browsers' caches**.

Not for the collector: Microsoft 365 audit logs, Azure sign-in logs, and
SharePoint and Exchange records. They are often the most useful sources
in a modern incident, and they are read from the customer's tenant with
an administrator's account, not from an endpoint. That would be a
companion to the collector, and is undecided.

### Records of AI tools

Decided 2026-12-06: this family is next, ahead of the lists under "What
is left". None of the reference tools reads these, so there is nothing
to be at parity with: each artifact is to be checked against the files
themselves, for each version of the program seen, and the family is to
be marked experimental in the report.

Built 2026-12-06, the first part of item 1: `claude_code_messages`,
`claude_code_sessions`, `claude_code_history`, `codex_events`,
`codex_sessions`, `codex_history` and `ai_tool_credentials`, in a group
of their own, AI Tools. PARITY says how they were checked.

Reworked 2026-12-06 after a second reading of the same files, written
separately, showed that some counts did not mean what their names
said. A line now says who it is really from (`speaker`), a session's
requests are those a person typed, a reply is counted once however many
lines it is written over, and a helper's session names its parent.
PARITY has what was found and the two differences that are left.

A data folder moved by `CLAUDE_CONFIG_DIR` or `CODEX_HOME` is looked in
as well as the usual one (2026-12-06). The variable is looked for in
the agent's own environment, in the machine's settings and in those of
each account signed in. Two cases are not found: an account that is
not signed in, whose settings are in a hive that is not loaded; and a
variable set only in a shell's start-up script or in the command that
starts the program, which is in no hive.

Built 2026-12-06, what the two programs keep besides transcripts:
`codex_threads`, `codex_turns` and `codex_logs` from Codex's databases,
and `claude_code_file_history`, `claude_code_tool_results` and
`claude_code_running_sessions` from the files Claude Code sets beside a
session.

Built 2026-12-06, the rest of what was found on the machine these were
built on: `claude_code_memory`, `claude_code_helpers`,
`claude_code_plans` and `claude_code_settings_files` (a shell's saved
environment and dated copies of the settings; hashed and not read when
built, and since 2026-12-07 given whole and kept, as the sign-in files
are), and `codex_turn_items`, `codex_session_names`
and `codex_sandbox_logs`.

Built 2026-12-07, the Claude desktop app (tier 2), from the Store build
on the machine these were built on, which keeps its data under
`%LOCALAPPDATA%\Claude-Data`: `claude_desktop_messages` and
`claude_desktop_transcripts` (its agent sessions are kept in the form of
Claude Code's transcripts and are read by the same code),
`claude_desktop_sessions`, `claude_desktop_logs`,
`claude_desktop_scheduled_tasks` and `claude_desktop_pending_uploads`;
and for Claude Code, `claude_code_connector_logs`. The same paths under
`%APPDATA%\Claude` are in the definitions and have not been seen on a
machine.

Checked 2026-12-09 against a second install, from the Microsoft Store,
which keeps the same folders inside the app's package folder
(`%LOCALAPPDATA%\Packages\AnthropicPBC.Claude_*\LocalCache`): the
definitions now name them there too, and `claude_desktop_sessions` also
reads the session files of the app's Code tab. Built 2026-12-10:
`claude_desktop_state_files`, the app's own settings and state given
whole (some hold a token), and the app's cookie stores and keys added to
`ai_tool_credentials`. Built 2026-12-10 too:
`claude_desktop_cached_conversations`, the copies the app caches of its
ordinary conversations, which the service keeps. They are in the
`IndexedDB` store of the browser engine the app is built on, a LevelDB
store, and Forensickle now reads LevelDB itself. Each cached
conversation is given with when it was fetched and last opened, each
conversation the app recorded as deleted with when, and each message
with its sender, its times, its text and its content as stored. Records
that were replaced or removed and are still in the store's files are
read as well, so a message changed or removed since may still be given.
A long conversation is kept in a file of its own beside the store, and
is read from there. The store and those files are kept when sources are
kept. The reading was checked in shape against one install: all 21
conversations cached there were read, 7 of them from files of their
own, with 304 messages, and the records still in the files of
conversations since deleted gave 17 messages more. An older record
whose value was in a file of its own says only that the file is gone,
since the engine deletes it (32 of those). Field by field the reading
is checked on made-up data only: nothing else reads this cache to
compare with. Still unread:
the rest of what the app keeps in LevelDB (drafts and the state of its
window), the browser engine's caches, and the system disks of the
virtual machine it runs agent sessions in.

Built 2026-12-10 too: `claude_desktop_session_disk`, a copy of the one
disk of that virtual machine that holds what the sessions worked on
(`vm_bundles\claudevm.bundle\sessiondata.vhdx` in the app's data
folder). A file a session made and never copied out is nowhere else.
The disk was 2.4 GB on the machine it was seen on and grows with use,
so the artifact is the first that is run only when asked for: it is in
no built-in profile, `full` among them, and is collected where a config
file names it or it is ticked in the window. It is collect only. It
goes into the package in one pass and is never held in memory, and
nothing reads inside it: an examiner mounts the copy with other tools.
The machine's other disks, about 12 GB, are its own system (a kernel,
a root file system, the tools put into it) and are not collected.
Checked 2026-12-11 on one machine: the disk of 2.4 GB was collected in
19 seconds into a package of 568 MB, the copy had the size and the hash
recorded for it and began as a virtual disk does, and the file was not
locked, so it was read as a file. Not checked: a collection while a
session is at work. The copy is of the file as it was read, and a disk
its machine was writing to at that moment may not be whole inside; and
where the file is locked it is read from the volume, as any locked
source is.

Built 2026-12-07, Ollama (tier 1): `ollama_messages` and
`ollama_settings` from the app's database, `ollama_history` (what is
typed at its prompt in a terminal, which keeps no times),
`ollama_models` and `ollama_logs`. Its key is added to the sign-in
files. Not yet done for Ollama: a machine where
the models are kept somewhere other than the profile (`OLLAMA_MODELS`
says where), and the model data itself, which is not collected.

Built 2026-12-07, Antigravity CLI (tier 1), Google's coding agent for
the terminal, which took the place of Gemini CLI in 2026 and keeps what
it does under `.gemini\antigravity-cli`: `antigravity_steps`,
`antigravity_conversations`, `antigravity_history`,
`antigravity_step_outputs`, `antigravity_logs` and
`antigravity_settings`. The sign-in file is added to the sign-in files.
Not yet done for it: the database it keeps for
each conversation, which holds each step in a packed form (the same
steps are read from the transcript).

Added 2026-12-08: `.gemini\settings.json`, the settings Gemini CLI and
Antigravity CLI share, is one of the files of `antigravity_settings`,
given as stored and kept when sources are kept. It may hold a key, as
the sign-in files do. Its name in the results is `settings.json`; the
Antigravity CLI's own is `antigravity-cli\settings.json`.

Gemini CLI itself is backlogged. Since June 2026 it serves only
organisations with a licence and paid keys, a personal account cannot
sign in to it, and so nothing could be made on the machine these were
built on to check a reading against. A machine used before then may
still hold its conversations, under `.gemini\tmp`.

Changed 2026-12-07, for every artifact above: no source that is there
is held back. The two things a definition says of itself mean one thing
each: an artifact cannot be parsed where there is no parser for it, and
its source cannot be kept where there is no file to copy (what is read
from the running system). The sign-in files, the settings files, the
desktop app's session files, the Antigravity account files and Grok
Build's database, none of which was kept before, are now kept when a
profile asks, and what is parsed from them is given as stored: the
sign-in and settings files whole, a session's system prompt and its
connectors as stored, and addresses as written. PARITY says which of
these readings have been checked again since.

Built 2026-12-07, Grok Build (tier 1), the code editor that was Cursor
until it was renamed on 2026-11-30. Its folders still carry the old
name, and the artifacts read those: `grok_build_transcripts`,
`grok_build_tool_outputs`, `grok_build_conversations`,
`grok_build_messages`, `grok_build_ai_code` and
`grok_build_workspaces`. The editor's own database (`state.vscdb`)
holds keys beside the conversations, and in older versions the sign-in.
When built, the two artifacts read from it took named fields only and
the database was never kept. Since 2026-12-07 the database is kept like
any other source and a conversation is given whole, its keys with it.
Built 2026-12-10: `grok_build_state`, every other key of that database
and of each workspace's own, each with its value as stored.
Not yet done for it, and
backlogged: the state of files before the agent changed them
(`checkpoints`), the editor's own history of files, its logs, the
search index of conversations, and the tables of commits and summaries
in `ai-tracking`, which were empty.

Built 2026-12-07, GitHub Copilot's coding agent for the terminal, which
was not on the list and was found on the machine these were built on,
under `.copilot`: `copilot_cli_events`, `copilot_cli_sessions`,
`copilot_cli_checkpoints`, `copilot_cli_todos`, `copilot_cli_store`
and `copilot_cli_logs`. Not yet done for it: its settings and the
small files it keeps under `%LOCALAPPDATA%\copilot`, the skills
installed for it, and the tables of its index that were empty (usage,
files and references by session).

Looked at 2026-12-07 and not built, the two chat apps from the
Microsoft Store:

- ChatGPT's desktop app installs as the package `OpenAI.Codex`. After a
  conversation it held four small logs and a browser's profile whose
  stores of conversations (`IndexedDB`, `Local Storage`) are LevelDB
  and held about 2 KB. The conversations are kept by the service. There
  is a LevelDB reader now (built for the Claude desktop app's cached
  conversations), and nothing yet reads this app's stores with it.
  Whether its agent sessions are written under
  `.codex`, which is read, has not been established.
- Microsoft Copilot installs as the package
  `Microsoft.MicrosoftOfficeHub`, the Microsoft 365 app under its new
  name, so a search for a package named for Copilot does not find it.
  After a conversation it held an embedded browser's profile
  (`LocalState\EBWebView`) and nothing else of the user's: about 1.8 MB
  of `Local Storage` and a little `IndexedDB`, both LevelDB. The
  conversations are kept by the service. Nothing yet reads its stores
  either.
- Both apps are a browser inside a window, and a profile of that kind
  holds what a browser's does (history, cookies, sessions). Forensickle
  reads those for the browsers themselves and not for a browser
  embedded in another app.

The view of AI conversation addresses from browser history, planned as
a third tier, was dropped: every visit is already in the browser
history artifacts, and picking them out is the analyst's filter.

Not yet done for the desktop app, and backlogged:

- The drafts and the state of its window, which it keeps in LevelDB
  stores (`Local Storage`, `Session Storage`, and the object stores of
  `IndexedDB` other than the two that cache conversations). The cached
  conversations themselves are read (see above). A conversation the
  app never cached, or whose cached copy the store has since tidied
  away, is with the service and not on the machine.
- Its own settings (`claude_desktop_config.json` and the files beside
  it), which hold the folders each kind of session was granted.
- Never read: the `.audit-key` beside each session's record, the cookie
  store, and the file of SSH state, which hold keys or tokens.

Not yet done for Claude Code and Codex, and backlogged:

- Claude Code's settings (`settings.json`, and `.claude.json` in the
  profile): the hooks set to run commands and the servers it is set to
  start are persistence worth reading, and both files may hold a secret,
  so which fields to report has to be decided first.
- Claude Code's `ide` folder, whose files hold a token, and three small
  files under `sessions` named by a process id and 64 hexadecimal
  digits, whose contents are not known.
- Codex's `archived_sessions` folder, and session files Codex has
  compressed, on a machine. Both are collected and read
  (`codex_events`, `codex_sessions`): a session a person archives is
  moved into that folder out of `sessions` under the same file name, and
  its entries say `archived`; a switch that is off unless turned on
  (`local_thread_store_compression`) rewrites a session file untouched
  for a week as `.jsonl.zst`, which is unpacked and read as the lines it
  holds. Both are from Codex's published source and are covered by tests
  on made-up files. Neither has been seen on a machine.
- Two small files in Codex's `.sandbox` folder, not yet looked at.
- Codex's tables of goals, memories, queued requests, projects and
  attachments, which were empty on that machine and are not read until
  there is something to check a reading against. No path of any other program below has been confirmed on
a machine.

In this order:

1. **Transcripts kept as files.** Claude Code, Codex, Cursor, Gemini CLI
   and Ollama's prompt history. A coding agent's transcript holds the
   prompts and replies, the commands it ran and the files it changed.
   Where a program lets its folder be moved by an environment variable,
   that folder is to be looked in as well as the usual one.
2. **Desktop apps.** Claude Desktop (its logs first), ChatGPT and
   Copilot, in both the places a Windows app's data can be, once it is
   known what each leaves readable.
3. **A view over what is already collected.** The addresses of AI
   conversations picked out of the browsers' history, which covers the
   tools used only in a browser.

Backlog, for after those three: OpenClaw (and the two names it had
before), n8n, LM Studio, Mistral Vibe, DeepL, and Perplexity with its
Comet browser.

## Eric Zimmerman's tools

| Tool | Reads | Status |
|---|---|---|
| AmcacheParser | `Amcache.hve` | Covered: `amcache` and its six inventories |
| AppCompatCacheParser | the shim cache | Covered: `shimcache` |
| EvtxECmd | event logs | Covered for the events: `event_logs`. Every event one of its 477 maps names has a definition of Forensickle's own, among 633 in all. Where a map picks parts out of one long line of text with a pattern, as it does for several vendors' products, the definition gives the line whole |
| JLECmd | jump lists | Covered: `jumplist` |
| LECmd | shortcut files | Covered: `lnk_files` |
| MFTECmd | `$MFT`, `$J`, `$LogFile`, `$Boot`, `$SDS`, `$I30` | Covered: `mft_system`, `mft_data`, `usn_journal_system`, `usn_journal_data`, `ntfs_logfile`, `ntfs_boot`, `ntfs_security`, `ntfs_indexes`. MFTECmd reads one folder's `$I30` that has been taken out; `ntfs_indexes` reads every folder's |
| PECmd | prefetch files | Covered: `prefetch` |
| RBCmd | the recycle bin | Covered: `recycle_bin` |
| RecentFileCacheParser | `RecentFileCache.bcf` | Covered: `recentfilecache` |
| RECmd | registry hives | Covered for every key and value: `registry_system`, `registry_user`. Its plugins are listed below |
| SBECmd | shellbags | Covered: `shellbags` |
| SQLECmd | SQLite databases, by map | Its maps are listed below |
| SrumECmd | `SRUDB.dat` | Covered: `srum` and its eleven tables |
| SumECmd | User Access Logging | Covered: `user_access_logging` |
| WxTCmd | the Windows timeline | Covered: `windows_timeline` |
| bstrings | strings in any file | Not covered |
| VSCMount | mounts shadow copies, to read files out of them | Covered in part. `volume_shadow_copies` lists the copies a machine has, and `shadow_copy_files` reads a chosen set of files out of each without mounting it, keeping the states that differ from the file as it is now, and `forensickle-agent shadow` reads what was kept with the artifacts' own parsers. A config file can name other files to look for in every copy. A copy's file table is not read |
| rla | replays a hive's transaction logs | Covered: every registry artifact does this as it reads |

Hasher, TimeApp, iisGeolocate, XWFIM and the Explorer programs (Timeline,
Registry, ShellBags, JumpList, MFT, SDB and EZViewer) are viewers and
helpers and read no evidence of their own. SDB Explorer opens shim
databases, which Forensickle does not read.

### RECmd plugins

A plugin sets out one key as what it means. Where Forensickle has no
artifact for the key, the key's values are still in `registry_system` or
`registry_user`, as stored.

| Plugin | Status |
|---|---|
| 7-ZipCopyHistory, 7-ZipFolderHistory, 7-ZipHistory, 7-ZipPathHistory | Covered: `archiver_history` |
| Adobe, Adobe.TrustManger-Websites | Covered: `adobe_recent_files`, `adobe_trusted_sites` |
| Amcache-InventoryApplication | Covered: `amcache_programs` |
| Amcache-InventoryApplicationFile | Covered: `amcache` |
| Amcache-InventoryApplicationShortcut | Covered: `amcache_shortcuts` |
| Amcache-InventoryDeviceContainer | Covered: `amcache_device_containers` |
| Amcache-InventoryDevicePnp | Covered: `amcache_device_pnps` |
| Amcache-InventoryDriverBinary | Covered: `amcache_driver_binaries` |
| Amcache-Mare | Covered: `amcache_mare` |
| AppCompatCache | Covered: `shimcache` |
| AppCompatFlags, AppCompatFlags2 | Covered: `app_compat_flags`, with the machine's Layers key, which has no plugin |
| AppPaths | Covered: `app_paths`, with the 32-bit view and keys recovered after deletion |
| ApplicationSettingsContainer | Covered: `app_settings`, which reads every key of each settings hive and takes composite values apart, neither of which the plugin does |
| Ares | Covered: `ares` |
| BamDam | Covered: `bam` |
| BluetoothServicesBthPort | Covered: `bluetooth_devices`, with devices the plugin leaves out (those whose key has no keys under it) |
| CIDSizeMRU | Covered: `mru_lists` |
| DHCPNetworkHint | Covered: `network_interfaces`, each network's name and its lease |
| DeviceClasses | Covered: `device_interfaces`, with the device each interface belongs to |
| DsrmAdminLogonBehaviour | Covered: `security_settings` |
| ETW | Covered: `logging_settings`. Providers are named from the machine's own list of publishers |
| FeatureUsage | Covered: `feature_usage` |
| FileExts | Covered: `file_extensions` |
| FirewallRules | Covered: `firewall_rules` |
| FirstFolder | Covered: `mru_lists`, as its `first_folder` list |
| IconLayouts | Covered: `desktop_icons`, with each icon's place on the desktop's grid |
| JumplistData | Covered: `jumplist_data` |
| KnownNetworks | Covered: `network_history` |
| LastVisitedMRU, LastVisitedPidlMRU | Covered: `mru_lists` |
| MountedDevices | Covered: `mounted_devices` |
| NetworkAdapters, NetworkSettings, NetworkSetup2 | Covered: `network_adapters`, `network_interfaces` |
| OfficeMRU | Covered: `office_mru` |
| OpenSaveMRU, OpenSavePidlMRU | Covered: `mru_lists` |
| Products | Covered: `installer_products`, with the products in each user's own hive as well |
| ProfileList | Covered: `user_profiles` |
| RADAR | Covered: `radar_heap_leaks` |
| RecentApps | Covered: `recent_apps` |
| RecentDocs | Covered: `mru_lists` |
| RunMRU | Covered: `mru_lists` |
| SAM | Covered: `local_accounts` |
| SAMBuiltin | Covered: `local_groups`, each group with its members |
| SCSI, SWD | Covered: `scsi_devices`, `swd_devices`. Each disk's own identifier and first-seen time, where the SCSI plugin gives every disk of a model the first one's |
| Services | Covered: `services` |
| SyscacheObjectTable | Covered: `syscache`. Windows 7 and Server 2008 R2 keep the hive |
| TaskCache | Covered: `task_cache` |
| TaskFlowShellActivities | Covered: `taskflow_activities` |
| Taskband | Covered: `taskbar_pins`, which also reads the layout of Windows 11, where the plugin writes nothing |
| TerminalServerClient | Covered: `rdp_connections` |
| TimeZoneInformation | Covered: `system_info` |
| TrustedDocuments | Covered: `office_trusted_documents` |
| TypedURLs | Covered: `typed_urls` |
| USB, USBSTOR | Covered: `usb_devices` |
| Uninstall | Covered: `installed_software` |
| UserAssist | Covered: `userassist` |
| VolumeInfoCache | Covered: `volume_info_cache` |
| WinRAR | Covered: `archiver_history` |
| WindowsApp | Covered: `packaged_apps` |
| WindowsPortableDevices | Covered: `portable_devices` |
| WordWheelQuery | Covered: `word_wheel_query` |

Forensickle reads some keys RECmd has no plugin for: autostart keys
(`run_keys`), paths typed into Explorer (`typed_paths`), each user's mount
points (`mount_points`), environment variables (`environment_vars`).

### SQLECmd maps

A map reads one table of one program's database. The suite has 95: 15 are
for phones, 5 are test files and 2 are a guide and a template. That leaves
73 for Windows.

| Maps | Status |
|---|---|
| ChromiumBrowser: HistoryVisits, Downloads, KeywordSearches | Covered: `chrome_history`, `edge_history`, `brave_history`, `opera_history` |
| ChromiumBrowser: AutofillEntries, Cookies | Covered: `browser_autofill`, `browser_cookies` |
| ChromiumBrowser: Favicons, NetworkActionPredictor, OmniboxShortcuts, TopSites | Covered: `browser_favicons`, `browser_suggestions` |
| ChromiumBrowser: AutofillProfiles, MaskedCreditCards | Covered: `browser_addresses`, `browser_payment_cards`. The map for addresses reads the tables browsers used until 2023; Forensickle reads those and the tables used since. Card numbers are not read |
| ChromiumBrowser: MediaHistoryPlayback, MediaHistoryPlaybackSession | Covered: `browser_media_history` |
| EdgeBrowser: NavigationHistory, Collections, HistoryScreenshots | Covered: `edge_navigation_history`, `edge_collections`, `edge_history_screenshots`. A picture is given by its size and SHA-256 and left in the History file, which is kept |
| Firefox: History, HistoryLegacy, Downloads-Downloads, Downloads-Places | Covered: `firefox_history` |
| Firefox: Cookies, FormHistory | Covered: `browser_cookies`, `browser_autofill` |
| Firefox: Bookmarks, Favicons | Covered: `browser_bookmarks`, `browser_favicons` |
| ActivitiesCache | Covered: `windows_timeline` |
| Search_Index_Windows_db, Search_Index_Windows_gather_db | Covered: `windows_search_index` |
| GoogleDrive: Changes, CloudGraphDB, SnapshotDB, SyncConfigDB, metadata_sqlite_db | Covered for the current client's two databases: `google_drive_logs`. The older client's databases (Changes, CloudGraphDB, SnapshotDB, SyncConfigDB) are not read |
| Dropbox (11 maps) | Not covered. `dropbox_metadata` collects the files and parses nothing |
| WPNDatabase: Notifications, WNSPushChannel | Covered: `windows_notifications`, `notification_handlers` |
| EventTranscriptDB (2 maps) | Covered: `diagnostic_data_events`, every event with its tags, where the maps write a table for each of six tags |
| WindowsUpdate_StoreDB | Covered: `update_store` |
| MicrosoftStickyNotes | Covered: `sticky_notes` |
| SimpleStickyNotes | Not covered: another vendor's program |
| YourPhone (5 maps) | Covered: `phone_link_messages`, `phone_link_subscriptions`, `phone_link_contacts`, `phone_link_notifications`, `phone_link_photos`, `phone_link_apps` |
| Photos | Covered: `photos_items`, `photos_folders` |
| Bitdefender (4 maps), Cylance, Ivanti, Nessus | Not covered |
| 4KVideoDownloader, FastStoneImageViewer, FileZilla_Queue, Idrive, Msty, Notion, RemoteDesktopManager, TeraCopy (2 maps), pCloud | Not covered |

## Velociraptor

Velociraptor is a collector, a monitor and a response tool at once, and
half its Windows artifacts are of the second and third kinds. Those are
listed at the end, by group, as out of scope.

### Forensics

| Artifact | Status |
|---|---|
| Forensics.Amcache | Covered: `amcache` |
| Forensics.BITS | Covered: `bits_jobs` |
| Forensics.Bam | Covered: `bam` |
| Forensics.BitLocker | Covered: `bitlocker_volumes` for how each volume stands, `bitlocker_policy` for what is set, and the BitLocker logs in `event_logs` |
| Forensics.CBS | Covered: `cbs_log`, `dism_log`. Times are reported as the logs give them, with no time zone |
| Forensics.CertUtil | Covered: `cryptnet_url_cache`, which keeps the downloaded file as well. The version and signature of a downloaded program are not read |
| Forensics.JumpLists | Covered: `jumplist` |
| Forensics.Lnk | Covered: `lnk_files` |
| Forensics.MPLog | Covered: `defender_logs` |
| Forensics.NotepadParser | Covered: `notepad_tabs`, `notepad_windows` |
| Forensics.PartitionTable | Covered: `partition_table`, for every disk. A partition's top folder is not listed |
| Forensics.Prefetch | Covered: `prefetch` |
| Forensics.Pst | Covered in part: `outlook_data_files` lists each data file with what its header says. The mail in the files is not read |
| Forensics.RDPCache | Covered for the tiles' places and sizes: `rdp_cache`. The pictures are not put back together |
| Forensics.Recall | Not covered |
| Forensics.RecentApps | Covered: `recent_apps` |
| Forensics.RecycleBin | Covered: `recycle_bin` |
| Forensics.SAM, Forensics.SAM.Enriched | Covered: `local_accounts` |
| Forensics.SRUM | Covered: `srum` |
| Forensics.Shellbags | Covered: `shellbags` |
| Forensics.Timeline | Covered: `windows_timeline` |
| Forensics.UEFI | Not covered |
| Forensics.UserAccessLogs | Covered: `user_access_logging` |
| Forensics.Usn | Covered: `usn_journal_system`, `usn_journal_data` |
| Forensics.BulkExtractor, Forensics.FilenameSearch, Forensics.LocalHashes.Usn, Forensics.SolarwindsSunburst | Out of scope |

### Registry

| Artifact | Status |
|---|---|
| Registry.AppCompatCache | Covered: `shimcache` |
| Registry.BackupRestore | Covered: `security_settings` |
| Registry.EnableUnsafeClientMailRules | Covered: `security_settings` |
| Registry.EnabledMacro | Covered: `office_trusted_documents` |
| Registry.MountPoints2 | Covered: `mount_points` |
| Registry.NTUser | Covered: `registry_user` |
| Registry.NTUser.Upload | Covered: `registry_user` keeps the hives |
| Registry.PortProxy | Covered: `port_proxy` |
| Registry.PuttyHostKeys | Covered: `ssh_clients`, with PuTTY's and WinSCP's saved sessions |
| Registry.RDP | Covered: `rdp_connections` |
| Registry.RecentDocs | Covered: `mru_lists` |
| Registry.Sysinternals.Eulacheck | Covered: `sysinternals_tools` |
| Registry.TaskCache | Covered: `task_cache` |
| Registry.UserAssist | Covered: `userassist` |
| Registry.WDigest | Covered: `security_settings` |
| Timeline.Registry.RunMRU | Covered: `mru_lists` |
| Persistence.Debug | Covered: `program_hijacks` |
| Persistence.Wow64cpu | Covered: `program_hijacks` |
| Sys.AppcompatShims | Covered: `shim_databases` |
| Sys.FirewallRules | Covered: `firewall_rules` |
| Sys.PhysicalMemoryRanges | Raw only |
| EventLogs.Modifications | Covered: `logging_settings` |

### NTFS and files

| Artifact | Status |
|---|---|
| NTFS.MFT, Timeline.MFT | Covered: `mft_system`, `mft_data` |
| NTFS.ADSHunter, Analysis.EvidenceOfDownload | Covered for where a file came from: `zone_identifier`. `mft_system` and `mft_data` list every stream of every file |
| NTFS.ExtendedAttributes | Not covered |
| NTFS.I30 | Covered: `ntfs_indexes`, for every folder |
| NTFS.Recover | Not covered |
| Triage.SDS | Covered: `ntfs_security` |
| Carving.Evtx | Covered within a log: `event_logs` recovers events left from before a log wrapped. Not across a disk |
| Carving.USN | Not covered |
| Search.VSS | Not covered |

### The running system

| Artifact | Status |
|---|---|
| System.Pslist | Covered: `process_list` |
| System.Handles | Covered: `handles` |
| System.DNSCache | Covered: `dns_cache` |
| System.HostsFile | Covered: `hosts_file` |
| System.Services | Covered: `services` |
| System.TaskScheduler | Covered: `scheduled_tasks` |
| System.Powershell.PSReadline | Covered: `psreadline` |
| System.Powershell.ModuleAnalysisCache | Covered: `powershell_module_cache` |
| System.DLLs | Covered: `process_modules`. The modules are not hashed or checked for a signature |
| System.Threads, System.VAD | Not covered |
| System.Shares | Covered: `shares` |
| System.AuditPolicy | Covered: `audit_policy` |
| System.DomainRole | Not covered |
| System.LocalAdmins | Covered: `local_groups` lists each group's members, those of a domain by SID |
| System.RootCAStore, Sys.CertificateAuthorities | Covered: `certificate_stores`, for every store kept in the registry |
| System.CatFiles | Not covered |
| Sys.Drivers | Covered: `drivers` |
| Sys.Programs | Covered: `installed_software` |
| Sys.StartupItems | Covered: `run_keys`, `startup_folders` |
| Sys.Users | Covered: `user_profiles` |
| Sys.AllUsers | Covered for local accounts: `local_accounts`. Domain accounts are not looked up |
| Sys.DiskInfo | Covered: `physical_disks` |
| Sys.Interfaces | Covered: `network_interfaces` |
| Network.ArpCache | Covered: `arp_cache` |
| Network.Netstat, Network.NetstatEnriched, Network.ListeningPorts | Covered: `network_connections` |
| Persistence.PermanentWMIEvents | Covered: `wmi_persistence` |
| Persistence.PowershellProfile | Covered: `powershell_profiles` |
| Memory.ProcessInfo | Covered in part: `process_list` gives each process's command line and working details. Its environment is not read |
| Memory.Acquisition | Not covered |
| ETW.ViewSessions, ETW.DotNetRundown | Not covered |

### Programs

| Artifact | Status |
|---|---|
| Applications.Chrome.History, Applications.Edge.History | Covered: `chrome_history`, `edge_history`, `brave_history`, `opera_history` |
| Applications.Firefox.History, Applications.Firefox.Downloads | Covered: `firefox_history` |
| Applications.Chrome.Cookies, Applications.Chrome.Extensions | Covered: `browser_cookies`, `browser_extensions` |
| Applications.Edge.Favicons | Covered: `browser_favicons` |
| Applications.TeamViewer.Incoming | Covered: `teamviewer` |
| Applications.IISLogs | Covered: `iis_logs` |
| Applications.ChocolateyPackages, Applications.WinGet, Applications.MegaSync | Not covered |
| Applications.OfficeMacros | Covered: `office_macros`, in the folders it names and not the whole disk. Macros written as formulas in a sheet are not read |

### Event logs

`event_logs` reports every event of every log, so the events these read
are all in its result, and since 2026-12-06 it has a definition for every
event they pick out: what the event is, and which of its values say who,
from where and with what. They are counted as covered for that. What
Velociraptor's artifacts still do that Forensickle does not is leave the
other events out: each of theirs is a table of one kind of event, and
`event_logs` is every event, with `activity` to pick a kind by.

| Artifact | Status |
|---|---|
| EventLogs.Evtx | Covered: `event_logs` |
| EventLogs.AlternateLogon, EventLogs.ExplicitLogon | Covered: `event_logs`, Security 4648, with the account that did it, the account used and the machine |
| EventLogs.Cleared | Covered: `event_logs`, Security 1102 and System 104, with the account and the log |
| EventLogs.DHCP | Covered: `event_logs`, the DHCP client's 1002 (lease refused) and 60000 (lease assigned), with the address and the server written out from the numbers the events store |
| EventLogs.PowershellModule, EventLogs.PowershellScriptblock | Covered: `event_logs`, PowerShell's 4103 and 4104. A script logged in several blocks is given block by block, not joined |
| EventLogs.RDPAuth | Covered: `event_logs`, the fifteen events it reads in the Security and System logs and the two Terminal Services logs. Logons are not narrowed to the remote kinds: every logon is given with its type |
| EventLogs.ScheduledTasks | Covered: `event_logs`, Security 4698 to 4702 and the Task Scheduler log's own events. The task's XML is in the event's values and is not taken apart; `scheduled_tasks` and `task_cache` read the tasks themselves |
| EventLogs.Kerberoasting, EventLogs.ServiceCreationComspec, EventLogs.Symantec, EventLogs.Telerik, EventLogs.EvtxHunter, Sigma.EventLogs | Out of scope |

### Out of scope

90 artifacts: the 10 marked so in the tables above, and these 80.

- **Watching an endpoint over time.** Every client event artifact:
  `Events.EventLogModifications`, `Events.Kerberoasting`, `Events.Mutants`,
  `Events.ProcessCreation`, `Events.ServiceCreation`,
  `Events.TrackProcesses`, `Events.TrackProcessesBasic`,
  `Events.TrackProcessesETW`, `Events.Trackaccount`, `ETW.DNS`,
  `ETW.DNSQueriesServer`, `ETW.ETWSessions`, `ETW.EdgeURLs`,
  `ETW.KernelFile`, `ETW.KernelNetwork`, `ETW.KernelProcess`,
  `ETW.Registry`, `ETW.WMIProcessCreate`, `Detection.ProcessCreation`,
  `Detection.PsexecService`, `Detection.PsexecService.Kill`,
  `Detection.Registry`, `Detection.Service.Upload`,
  `Detection.Thumbdrives.List`, `Detection.Thumbdrives.OfficeKeywords`,
  `Detection.Thumbdrives.OfficeMacros`, `Detection.Usn`,
  `Detection.WMIProcessCreation`, `Remediation.QuarantineMonitor`,
  `Sysinternals.SysmonLogForward`.
- **Hunting for a pattern, an indicator or a known attack.**
  `Attack.ParentProcess`, `Attack.Prefetch`, `Attack.UnexpectedImagePath`,
  `Carving.CobaltStrike`, `Detection.Amcache`, `Detection.BinaryHunter`,
  `Detection.BinaryRename`, `Detection.EnvironmentVariables`,
  `Detection.ForwardedImports`, `Detection.Impersonation`,
  `Detection.Mutants`, `Detection.TemplateInjection`,
  `Detection.Yara.Device`, `Detection.Yara.NTFS`,
  `Detection.Yara.PhysicalMemory`, `Detection.Yara.Process`,
  `Detection.Yara.UEFI`, `Detection.YaraX.Glob`, `Packs.LateralMovement`,
  `Packs.Persistence`, `Persistence.PowershellRegistry`,
  `Search.FileFinder`, `Search.SMBFileFinder`, `Search.WSLFileFinder`,
  `Search.Yara`, `System.CriticalServices`, `System.SVCHost`,
  `System.Signers`, `System.UntrustedBinaries`, and `Timeline.Prefetch`,
  which is `Forensics.Prefetch` set out again.
- **Changing the endpoint, or running a command on it.**
  `Remediation.Quarantine`, `Remediation.ScheduledTasks`,
  `Remediation.Sinkhole`, `System.CmdShell`, `System.PowerShell`,
  `System.VBScript`, `System.WMIQuery`, `Network.PacketCapture`.
- **Running another tool.** `ActiveDirectory.SharpHound`,
  `Applications.NirsoftBrowserViewer`, `Applications.SBECmd`,
  `Memory.Intezer`, `OSQuery.Generic`, `Sysinternals.Autoruns`,
  `Sysinternals.SysmonInstall`.
- **Taking memory out of a process.** `Memory.PEDump`,
  `Memory.ProcessDump`.
- **Working on a collection already made.** `Collectors.Remapping`, and
  two that do the same for packages made by another collector.
