# Coverage against the reference tools: macOS

`docs/COVERAGE.md` says what the reference tools read on Windows that
Forensickle does not. This says the same for macOS: every macOS artifact
of eight tools and collections, one by one, against the 213 artifacts
Forensickle has for macOS, 211 of them read by a parser.

Inventoried 2026-12-11 from each project's public repository as it stood
that day: Velociraptor (release v0.77.4, and its artifact exchange),
mac_apt (v1.39.0), osquery (5.24.1), UAC (v3.5.0), Aftermath (v2.3.0),
APOLLO, and the ForensicArtifacts definitions. Only the names of their
artifacts and what each says it reads were taken. No code of theirs is
used.

It was first written as a list of work to do, when Forensickle had 28
definitions for macOS and three parsers. Nearly all of that work is done,
and the rows below have been kept up as each artifact was added. They
were last gone through as a whole on 2026-12-20.

"Covered" here says the source is read. Whether the reading agrees with
another tool's is for `docs/PARITY.md`, which records the comparisons
made so far on two Macs: with mac_apt, with osquery, with Apple's
`log show`, for the browsers' caches with `ccl_chromium_reader`, and
since 2026-12-20 with Velociraptor, for thirteen artifacts.

Each item is one of:

- **Covered.** Forensickle has an artifact that reads the same source on
  macOS and reports the same things. The artifact is named.
- **Defined, not parsed.** Forensickle has a definition that names the
  source on macOS, and a collection can keep the files. No parser reads
  them yet, so nothing is reported from them. Two are left:
  `dropbox_metadata`, and `claude_desktop_session_disk`, a virtual disk
  that is kept whole by design and only when asked for.
- **Windows only.** Forensickle reads the same kind of thing on Windows
  and its definition names no source on macOS. Where the file is the
  same on both, as with a browser's cookies, the parser is written and
  the definition needs a macOS location; where macOS keeps it another
  way, as with accounts, a reader is needed as well.
- **Not covered.** Forensickle does not read it on any platform.
- **Out of scope.** Not something a forensic collector does: watching an
  endpoint over time, hunting for a pattern, changing the endpoint,
  running another vendor's tool, or a reading of the hardware at one
  moment that is evidence of nothing.

## Summary

| | Covered | Defined, not parsed | Windows only | Not covered | Out of scope |
|---|---|---|---|---|---|
| Velociraptor's own macOS artifacts (28) | 21 | 0 | 0 | 2 | 5 |
| Velociraptor's exchange, macOS artifacts (27) | 19 | 0 | 0 | 3 | 5 |
| mac_apt plugins for macOS (58) | 53 | 0 | 0 | 5 | 0 |
| osquery tables that a Mac has (158) | 91 | 0 | 3 | 34 | 30 |
| UAC artifacts for macOS (231) | 97 | 1 | 2 | 109 | 22 |
| Aftermath modules (33) | 27 | 0 | 0 | 3 | 3 |
| APOLLO databases a Mac has (14) | 14 | 0 | 0 | 0 | 0 |
| ForensicArtifacts definitions for macOS (201) | 89 | 1 | 1 | 96 | 14 |

One item is one artifact, plugin, table or definition of the tool named.
A row of a table below that names several counts as several. Where a
tool reads more of a source than the definition names, the item is
counted under the definition's status and the table says what part is
not read; an item covered in part is counted as covered.

What the counts say:

- **Two hundred and eleven artifacts are covered,** 53 of them the
  AI tool artifacts and 158 the rest: `process_list`,
  `network_connections`, `hosts_file`, the history of seven browsers
  (`chrome_history`, `edge_history`, `brave_history`, `opera_history`,
  `vivaldi_history`,
  `firefox_history`, `safari_history`), `launch_agents`,
  `launch_daemons`, `installed_apps`, `launch_services`,
  `launchpad_items`, `spotlight_app_list`, `code_signatures`,
  `contact_interactions`, `authkit`, `siri_sessions`,
  `calculator_history`,
  `wifi_intelligence`, `app_sandboxes`, `xprotect_reports`,
  `terminal_saved_state`, `quicklook_cache`, `directory_services`,
  `less_history`, `file_listing`,
  `quarantine_events`,
  `tcc_database`, `knowledgec`, `biome`, `shell_history`,
  `cron_jobs`, `install_log`, `login_items`, `network_history`,
  `recent_items`, `spotlight_shortcuts`, `ds_store`,
  `environment_vars`, `core_analytics`, `unified_log`, what the Mac
  says of itself and its state as it runs (`system_info`,
  `mount_info`, `open_files`, `local_accounts`, `local_groups`, `password_policy`,
  `sharing_settings`, `nfs_exports`, `running_applications`, `automator_workflows`,
  `browser_session_storage`,
  `shares`, `bluetooth_devices`, `usb_devices`, `drivers`,
  `security_settings`), how it is joined to its networks
  (`network_interfaces`, `arp_cache`, `routing_table`, `dns_config`,
  `firewall_rules`, `ssh_config`, `authorized_keys`, `known_hosts`),
  what was let
  run and what failed (`exec_policy`, `kext_policy`,
  `gatekeeper_rules`, `notarization_tickets`, `xprotect`,
  `crash_reports`), the sign-ins
  (`utmpx`, `login_window`), what starts beside launch agents and cron
  (`launchd_overrides`, `system_extensions`, `kernel_extensions`,
  `security_agent_plugins`, `scripting_additions`, `emond_rules`,
  `at_jobs`, `authorization_db`, `sudoers`, `pam_config`,
  `privileged_helper_tools`), who else has a hand on it
  (`managed_preferences`, `configuration_profiles`,
  `remote_management`, `sudo_timestamps`,
  `gatekeeper_last_rejection`, `startup_items`, `dhcp_leases`,
  `apfs_volumes`, `dns_resolvers`), what a person keeps and does
  (`dock_items`, `finder_recents`, `ssh_keys`, `messages`,
  `call_history`, `notifications`, `notes`, `network_usage`, `mail_messages`,
  `internet_accounts`, `facetime_links`, `device_backups`), what
  changed on the volume (`fsevents`), what the system's search knows
  of every file (`spotlight_store`), what is in the Trash
  (`trash_items`), what the browsers hold in their caches
  (`browser_cache`), the snapshots each volume holds
  (`volume_snapshots`), the files that say where they came from
  (`file_origins`), who listens to the keyboard (`event_taps`), what launchd holds and
  runs (`launchd_services`), the files each process has mapped
  (`process_modules`), what each process was given when it started
  (`process_environment`), the programs that run as their owner
  (`setuid_programs`), the disk images attached (`disk_images`), what the
  command-line package managers installed (`software_packages`), what
  each application fetched and kept (`app_network_cache`), who may use
  each keychain item (`keychain_access`), which programs asked where
  the Mac is (`location_services`), what was printed and on what
  (`print_jobs`, `printers`), the
  power log
  (`power_log`), the windows each application had open
  (`saved_application_state`), the remote-control programs (`anydesk`,
  `teamviewer`), what each keychain holds and never the secrets
  (`keychain`), the older system log
  (`asl_log`) and the sign-ins in it (`login_history`), the system log
  kept as text (`system_log`), the periodic scripts' settings and output
  (`periodic`), Time Machine's settings (`time_machine`), the sync
  clients and Office (`onedrive_files`, `onedrive_logs`,
  `google_drive_logs`, `office_file_access`, `office_settings`), how the Mac was used and what it stopped
  (`document_revisions`, `screen_time`, `xprotect_events`), and
  what the browsers keep beside their history, read by the parsers
  written for Windows (`browser_cookies`, `browser_logins`,
  `browser_extensions`, `browser_bookmarks`, `browser_sessions`,
  `browser_autofill`, `browser_addresses`, `browser_payment_cards`,
  `browser_favicons`, `browser_media_history`, `browser_suggestions`,
  `edge_collections`, `edge_navigation_history`,
  `edge_history_screenshots`). The AI tool artifacts are those of Claude
  Code, the Claude desktop app, Codex, Ollama, Antigravity CLI, Grok
  Build and GitHub Copilot CLI, read by the parsers written for Windows
  from the folders the tools use on a Mac. All seven tools were seen
  working on the test Mac on 2026-12-13, each after one or two short
  sessions. Ollama's app on a Mac, as of the version tested (0.40),
  has no window to talk in, so the conversations its Windows app keeps
  have nothing to read. Not seen there, for want of anything to read:
  Grok Build's workspaces and tool outputs, Copilot CLI's task lists, the Claude desktop app's cached
  conversations and scheduled tasks, and Codex's sandbox logs, which
  Codex on a Mac does not seem to write.
  The two artifacts left, `dropbox_metadata` and
  `claude_desktop_session_disk`, are kept and not read.
- **A full collection reads most of them on one Mac.** On the test Mac
  (macOS 27.2, 2026-12-20), run as an administrator with Full Disk
  Access, the full profile ran 191 artifacts: 157 gave entries, 32 had
  nothing to read there (a program not installed, a thing never used)
  and 2 were refused by macOS (`network_usage`, `screen_time`). Such an
  artifact is now reported as kept by macOS and not as an error.
- **What is still missing is listed by tool below.** What the tools
  agree on and Forensickle lacked is under "The gaps that matter most",
  with what has been done about each.
- **Much of the Windows work carries over.** A browser's files, an AI
  tool's transcripts and a sync client's logs are the same files on a
  Mac, in another folder.

## Where the artifacts are, version by version

Every path a macOS definition names was checked against a listing of
every file on eighteen systems: macOS 12, 13, 14, 15 and 26 on Intel, and
13, 14, 15, 26 and 27 on Apple silicon, each of 13 to 26 both freshly
installed and after each feature had been used once. All were read as
root with Full Disk Access. The collector was then run whole on 13, 14,
15, 26 and 27, and came to no error on any. The scripts are in `probe/`
on the branch `probe/macos-paths`.

Of the 186 artifacts kept in files, 162 were found on at least one of the
systems. The 24 found on none are programs or features none of them had:
browsers, AI tools and cloud storage not installed, a device backup, a
system extension, a startup item.

Where a definition did not name the place, it now does:

| Artifact | What was found | Since |
|---|---|---|
| `notifications` | The database is in the person's own temporary folder through macOS 14, and in the Group Container from 15. Only the second was named | 2026-12-21 |
| `xprotect_events` | The database moves into a `db` folder once XProtect has brought itself up to date. Only the first place was named. macOS 14 and 15 keep that folder from every program; 13, 26 and 27 let it be read | 2026-12-21 |

Where a parser did not read what a version keeps, it now does:

| Artifact | What was found | Since |
|---|---|---|
| `quicklook_cache` | The cache macOS has now names no file: it keeps the file's number, and in the version the thumbnail was made of its size, when it was changed, its extension and the generator. The parser knew only the older cache and read nothing | 2026-12-22 |
| `wifi_intelligence` | macOS 14 has the database and not yet the table of Wi-Fi events. That gave an entry with an error where there is nothing to give | 2026-12-22 |

What changes from one version to another, and is as it should be:

| Artifact | What changes |
|---|---|
| `saved_application_state`, `terminal_saved_state` | In the person's Library through macOS 14. From 15 in a container of the system's, under a folder named by a number, with a list beside saying which application each is |
| `cron_jobs`, `periodic` | macOS 15 took away the periodic scripts and their settings. The tables of cron are still read |
| `spotlight_app_list` | The list is gone from macOS 26 |
| `launchpad_items` | Refused from macOS 26 |
| `emond_rules` | Gone from macOS 13 |
| `startup_items` | None of the eighteen systems, 12 to 27, has one. The two folders are there and empty on every version; nothing is read from them |
| `network_usage`, `screen_time`, `quicklook_cache` | Kept from every program while System Integrity Protection is on, on every version. With it off they are read |

The structure of 67 databases was set side by side across the systems.
Wherever a version lacks a table or a column a parser reads, the parser
already allowed for it: Notes' account column on macOS 12, the tables of
the Bluetooth and Gatekeeper databases that came later, and the columns
later versions added to the permissions and FaceTime databases, which
come out empty on a version without them. The six tables and 24 columns
read from Messages are on every version from 12 to 27.

What this does not show: the virtual machines had been used very little,
so Messages, Notes, Call History and Mail held nothing there, and those
parsers were checked against the structure and not against data on
macOS 13 to 26. A column Apple renamed would come out empty and not as an
error, and only data would show it.

## References for parity

Velociraptor alone is enough for live state and thin for files on disk:
it has 19 macOS artifacts of its own, and most of them hand back a
file's rows as they are stored. The references chosen on 2026-12-11,
which `docs/PARITY.md` records:

| Kind of artifact | Primary reference | Also compared with |
|---|---|---|
| Live state (processes, sockets, signed-in users, mounts) | Velociraptor | osquery |
| Files on disk (property lists, SQLite databases, the shared file lists, FSEvents, the Spotlight store) | mac_apt | Velociraptor, where it has the artifact |
| Sources Apple alone defines (the unified log, the background task list, the keychain) | Apple's own commands on the same machine (`log show`, `sfltool`, `security`) | mac_apt |

mac_apt is to macOS what Eric Zimmerman's tools are to Windows: it reads
the files themselves, one plugin to a source, and can be run on a
package's kept sources once `forensickle-agent extract` has written them
out. osquery answers from the running system and returns rows that can
be set beside ours as Velociraptor's are.

UAC, Aftermath and the ForensicArtifacts definitions collect files and
do not interpret them. They are lists of what to collect, and nothing a
reading can be compared with. APOLLO is a set of queries over databases;
it says which tables and columns of `knowledgeC.db` and its neighbours
carry meaning.

## The gaps that matter most

In the order they are proposed:

1. **Correct the definitions that name a wrong or old path.** Listed
   under "Definitions to check" below. A definition that matches no file
   collects nothing, whatever parser is written for it.
2. **Parse what is defined.** Done: no definition marked as parsed is
   left without a parser for macOS, nor for Linux, and the entry that
   said so is gone from `docs/KNOWN_ISSUES.md`. The reader of property lists is written and serves
   `launch_agents`, `launch_daemons` and `installed_apps`;
   `login_items` is read with it, as a keyed archive, and so is
   `network_history`. The SQLite databases are parsed
   (`quarantine_events`, `tcc_database`, `knowledgec`). The text is parsed (`shell_history`,
   `cron_jobs`, `install_log`); and so is the format that needed a reader of its own
   (`unified_log`).
3. **Give the Windows artifacts whose files are the same a macOS
   location.** Done for the browsers' cookies, sign-ins, extensions,
   bookmarks, sessions and form entries, for the AI tool artifacts,
   and since 2026-12-13 for
   Safari, whose files are its own: its cookies, bookmarks and reading
   list, tabs, extensions, site pictures and the sites of its start
   page are read into the same artifacts. Safari keeps saved sign-ins,
   addresses and cards in the keychain and not in files. Vivaldi and
   the trial channels of Chrome, Edge and Brave are read from their
   own folders (2026-12-14). OneDrive and Google Drive are read by
   the parsers written for Windows (`onedrive_files`, `onedrive_logs`,
   `google_drive_logs`), and the files Office was let open are
   `office_file_access`, with the settings database Office keeps, its
   recent files among them, as `office_settings` (2026-12-15); none of
   these programs was on the test Mac,
   so they are tested on made-up data only. Dropbox's files are kept
   and not read. AnyDesk and TeamViewer are read on a Mac by
   the parsers written for Windows (2026-12-14), AnyDesk checked on
   the test Mac and TeamViewer not yet.
4. **What the machine says of itself, and live state.** Begun
   2026-12-13: `system_info`, `mount_info` and `open_files` are asked of
   the kernel; `local_accounts`, `local_groups` and `shares` are read
   from the directory service's files (an account's password hash is
   said to be there, and of what kind, and is not given);
   `bluetooth_devices` from the two databases of the Bluetooth service.
   Seen on a collection of the test Mac: 134 accounts, 163 groups, one
   shared folder, 10 volumes, 10 Bluetooth devices, and 8,736 open
   things across every process. The Bluetooth databases give when a
   device was last seen as small numbers that are not times since 1970;
   they are given as they are. Added 2026-12-14, all asked of the
   running system: `usb_devices` (the devices attached now; macOS keeps
   no file of past devices), `drivers` (the kernel extensions loaded)
   and `security_settings` (System Integrity Protection with each part
   of it switched off, Gatekeeper, the kernel's start arguments and
   whether its policies are enforced). Seen on the test Mac: 11 USB
   devices, 256 kernel extensions, and both protections on, each as
   the system's own tools say. FileVault was added to
   `security_settings` the same day, read from the volumes the kernel
   has, which are given whole as `apfs_volumes`.
5. **Sign-ins.** Begun 2026-12-13: the `utmpx` file (`utmpx`: who is
   signed in now, the sessions that ended since the machine started,
   and when it started) and the login window's preferences
   (`login_window`). Added 2026-12-14: `sudo_timestamps`, the records
   `sudo` keeps of each user's last use of it. Sign-ins before
   the last start are read from the older system log as
   `login_history` (2026-12-14): 86 records on the test Mac, sign-ins,
   sign-outs and one start.
6. **Persistence outside launch agents and cron.** Begun 2026-12-13:
   system extensions (`system_extensions`), the kernel extensions
   installed beside macOS's own (`kernel_extensions`), emond rules
   (`emond_rules`), login and logout hooks (in `login_window`),
   authorization plugins and the authorization database
   (`security_agent_plugins`, `authorization_db`), scripting additions
   (`scripting_additions`), launchd's lists of disabled jobs
   (`launchd_overrides`), `at` jobs (`at_jobs`), and who may use `sudo`
   and the modules asked at each sign-in (`sudoers`, `pam_config`). The
   background task list is in `login_items`, the periodic scripts in
   `cron_jobs`, and the shells' startup files in `environment_vars`.
   Added 2026-12-14: `privileged_helper_tools` (each hashed),
   `managed_preferences` (the settings configuration profiles put in
   effect), `configuration_profiles` (the files that say whether the
   Mac is enrolled in device management, and the store's own files by
   name) and `gatekeeper_last_rejection`. The test Mac has no helper
   tools, no profiles installed, and Gatekeeper has refused nothing on
   it, so those are tested on made-up files only; `sudo_timestamps`
   read 25 records of the test Mac with no errors. `startup_items`, which macOS no longer runs,
   are read where someone has put one; the test Mac has none. Seen on a
   collection of the test Mac (2026-12-13): 208 authorization rules, the
   sign-in rule with its 16 plugins in order; 102 PAM lines; 18 lines of
   `sudoers`; 14 launchd overrides; 12 authorization plugins. The emond
   rules, the system extensions' list, `at` jobs and kernel extensions
   are tested on made-up files only: the test Mac has none.
7. **What ran and what was let run.** Begun 2026-12-13: the ExecPolicy
   database (`exec_policy`: each program macOS assessed, measured or
   noted the origin of), the KextPolicy database (`kext_policy`),
   Gatekeeper's rules and the tickets of notarized programs
   (`gatekeeper_rules`, `notarization_tickets`), XProtect's definitions
   (`xprotect`) and crash reports in both forms macOS writes
   (`crash_reports`). Seen on a collection of the test Mac: 1,340
   assessments, 533 origins, 2,718 rules, 105 tickets and 18 reports,
   each count the same as the database's own. Its KextPolicy has
   settings only, so the rows of that database are tested on made-up
   files. Gatekeeper's last rejection is read since 2026-12-14
   (`gatekeeper_last_rejection`), and the database of XProtect's
   behavior service the same day (`xprotect_events`). Still to do: the
   names of the numbers ExecPolicy keeps for what it found, which are
   given as they are.
8. **What the system keeps of what was done.** Biome is read record
   by record since 2026-12-12; the values of some 30
   streams are named, and the other streams' are still to be. Since
   2026-12-17 those are named too that macOS 12 calls by other names
   (`AppLaunch`, `Backlight`, `DeviceMetadata`), and Safari's page
   views, Wi-Fi networks and intents. Since macOS 13 it holds much of what
   `knowledgeC.db` held, and the machine's own `knowledgeC.db` is in a
   folder macOS keeps from every program. The network use database
   is read as `network_usage` where macOS allows it. On both Macs
   tried, macOS 12 and macOS 27, its folder was refused to an
   administrator with Full Disk Access, and the collection says so; no
   real row of it has been read yet, and the same holds for
   `screen_time`. Notification Center is read as `notifications`,
   and Finder's recent folders and the Dock as `finder_recents` and
   `dock_items` (all 2026-12-14). The power log is `power_log` and the
   windows each application had open are `saved_application_state`
   (2026-12-14); the test Mac kept no saved state, so that one is
   tested on made-up data only. The Spotlight store is
   `spotlight_store` (2026-12-14): the volume's store and each
   person's, in the layout that keeps its names in files beside it
   and compresses with LZ4. On the test Mac the volume's store gave
   198,258 items, the count mac_apt gives for it, with a full path
   worked out for all but some 600. A store of the older layout, or
   one compressed another way, is said to be so and is not read.
9. **Network.** Begun 2026-12-13: the interfaces, the neighbour cache
   and the routes are asked of the kernel (`network_interfaces`,
   `arp_cache`, `routing_table`); the resolver files and the system's
   network preferences are read as `dns_config`; the application
   firewall and the packet filter's files as `firewall_rules`; and SSH
   as `ssh_config`, `authorized_keys` and `known_hosts`, each key with
   the fingerprint `ssh-keygen` gives it. The name servers in effect, those a
   network handed out among them, are asked of the system's record of
   its network state as `dns_resolvers`, and the leases the Mac was
   given are read as `dhcp_leases` (both 2026-12-14). The settings of screen sharing and remote
   management are read as `remote_management` (2026-12-14); the screen
   sharing password's file is said to be there and is not given.
10. **Apple's own applications.** Begun 2026-12-14: `messages` and
    `call_history`, written from the databases' known tables and tested
    on made-up databases; a collection of the test Mac (2026-12-14) read both
    databases with no error and found the tables and columns as
    written, but that Mac has no messages and no calls, so no real
    row has been read yet. A
    message whose text is kept only as an archived string has it read
    out of the archive. Beside them `dock_items`, `finder_recents` and
    `ssh_keys` (public keys only) are read, and seen on the test Mac:
    30 Dock items, 15 places, one key. Added the same day: `notes`, with the text of each note
    taken out of its packing, and `notifications`. Then `mail_messages` from Mail's index,
    `internet_accounts`, `facetime_links`, and `device_backups` from
    what describes each backup of a phone or tablet. Still to do: iCloud
    Drive, and the bodies of mail. These are large and hold what people wrote; they belong to
    the fullest profile and not to triage.
11. **The older logs.** The Apple System Log is read as `asl_log`
    (2026-12-14; 889 messages on the test Mac), and the text system
    log as `system_log` (904 messages there). The periodic scripts'
    settings and output are `periodic`, for the Macs that still have
    them, and Time Machine's settings are `time_machine`. Still to do: the BSM
    audit trail where it is still written.

## Definitions to check

First seen on one Mac running macOS 27 on 2026-12-11, without root and
without Full Disk Access, by asking only whether each named path exists.
Each correction below has since been borne out by full collections run
as an administrator with Full Disk Access: on the test Mac on 2026-12-20
every artifact in this table had sources and gave entries. The last
four rows are folders macOS refused to such a collection.

| Artifact | What was seen |
|---|---|
| `unified_log` | Corrected 2026-12-11. `/private/var/db/diagnostics/*.tracev3` matched no file: the trace files are one folder further down, in `Persist`, `Special`, `Signpost` and the others. `/private/var/db/uuidtext/*` matched folders and no file. The definition now names the trace files at any depth, the `timesync` files their times are read with, and the files inside each `uuidtext` folder |
| `login_items` | Corrected 2026-12-13: the named file was not there. Current versions keep the background task list under `/private/var/db/com.apple.backgroundtaskmanagement/`, one file for all users up to macOS 26 and one for each user from macOS 27. The definition names those and keeps the old file |
| `recent_items` | Corrected 2026-12-13: it named `*.sfl2` at the top of the folder and matched no file. macOS 27 writes `.sfl4`, and keeps each application's own list in a folder below. The definition takes any version at either level |
| `network_history` | Corrected 2026-12-13: its two files were marked as live data, so neither was collected. They are collected as files now. `com.apple.wifi.known-networks.plist` is there once the Mac has joined a Wi-Fi network |
| `spotlight_shortcuts` | Corrected 2026-12-13: the named file was not there. macOS 27 keeps it as `~/Library/Group Containers/group.com.apple.spotlight/com.apple.spotlight.Shortcuts.v3`; the older places are still named |
| `fsevents` | Corrected 2026-12-13: it named `/.fseventsd` alone, which a Mac with a sealed system volume does not have, and nothing was collected on macOS 12. `/System/Volumes/Data/.fseventsd`, where the data volume's events are kept, is now named beside it |
| `launch_agents` | Corrected 2026-12-12: `/System/Library/LaunchAgents` is now named beside each user's and the machine's. Corrected 2026-12-13: `/Library/Apple/System/Library/LaunchAgents`, which holds what macOS ships apart from the sealed system, is named too, as osquery has it |
| `launch_daemons` | Corrected 2026-12-13: `/Library/Apple/System/Library/LaunchDaemons` is now named beside the machine's and the system's, as osquery has it |
| `core_analytics` | Corrected 2026-12-13: the places it named hold nothing on macOS 27, which keeps the counts in `/private/var/db/analyticsd/state.sqlite` and what names them in `config.sqlite` beside it. Both are now named, with the older places |
| `ds_store` | Widened 2026-12-13: it named four folders. It now names the home folder, each folder in it, the Trash, the top of iCloud Drive, and the top and the Trash of each attached volume. Widened 2026-12-17: it now names every folder of the home folder, of iCloud Drive and of `/Users/Shared`, at any depth, but for those inside `~/Library`, `node_modules` and `.git`. An attached volume's is still read at its top only |
| `installed_apps` | Corrected 2026-12-12: it named `/Applications` one level down only. It now also names `/System/Applications`, a folder inside either, a user's own `Applications` folder, and `InstallHistory.plist` |
| `tcc_database` | Corrected 2026-12-12: macOS 27 moved each user's database to `/private/var/containers/Data/ProtectedSystem/<UUID>/Data/Library/Application Support/com.apple.TCC/`, and the old folder is gone. The definition names both, and `REG.db` beside the machine's database, the list macOS keeps of the permissions databases it has known, read as `database` records. On the machine seen it lists a user's at the older place, last seen the day it was moved, and not the container. The container is refused to a program run as root with Full Disk Access (seen on macOS 27.2), so only the machine's database is read there, and the artifact says so |
| `shell_history` | Corrected 2026-12-12: it named four history files. It now also names the session files zsh and bash keep under `.zsh_sessions` and `.bash_sessions`, and fish's history |
| `environment_vars` | Corrected 2026-12-13: it was marked as parsed from files and named none for macOS. It now names the shells' start-up files and the lists of folders for the search path, for the machine and each person |
| `saved_application_state`, `terminal_saved_state` | Corrected 2026-12-20: on macOS 27 the folder they named is not there. Saved state is kept in a container of the system's own, `~/Library/Daemon Containers/<UUID>/Data/Library/Saved Application State/`, in folders named by an identifier, with `ApplicationMapping.plist` beside them saying which application each is of. Both definitions name it, and the application is taken from that file. On the test Mac: 29 windows of 16 applications, and 13 Terminal tabs with their text, where both had found nothing |
| `knowledgec` | The machine's own database, in `/private/var/db/CoreDuet/Knowledge`, is refused on macOS 12 and macOS 27. Each person's is read. The artifact says which was not |
| `network_usage` | `/var/networkd/db` is refused on macOS 12 and macOS 27, so nothing is read and the artifact's outcome is `kept_by_macos`, with a note that says so |
| `screen_time` | Each person's `com.apple.ScreenTimeAgent/Store` under `/var/folders` is refused on macOS 12 and macOS 27, so nothing is read and the artifact's outcome is `kept_by_macos`, with a note that says so |
| `configuration_profiles` | `/var/db/ConfigurationProfiles/Store` could not be listed on macOS 27. The settings files beside it are read |

## Velociraptor

Its 19 artifacts under `MacOS`, and the nine under `Generic` that read
evidence on a Mac. The process list it compares with is its own
`pslist`, which the two `Generic.System` artifacts set out.

| Artifact | Status |
|---|---|
| `Applications.Chrome.History` | Covered: `chrome_history`, `brave_history`, `edge_history`, `opera_history` |
| `Applications.MRU` | Covered: `finder_recents`, and `recent_items` for the shared file lists |
| `Detection.Autoruns` | Covered in part: `launch_agents`, `launch_daemons`. Covered: `cron_jobs`, with the periodic scripts, and `login_items`. Also covered since 2026-12-13: scripting additions (`scripting_additions`), emond rules (`emond_rules`), the list of disabled launchd jobs (`launchd_overrides`), startup items (`startup_items`) and the background items file macOS 10.13 to 12 kept for each user (in `login_items`). Not read: `rc.common`, and the login items of versions older than that |
| `Detection.InstallHistory` | Covered: `installed_apps`, which reads `InstallHistory.plist` with the receipts |
| `Forensics.AppleDoubleZip` | Not covered |
| `Forensics.FSEvents` | Covered: `fsevents` |
| `Network.Netstat` | Covered: `network_connections` |
| `System.Dock` | Covered: `dock_items` |
| `System.Packages` | Covered: `installed_apps`. Velociraptor asks `system_profiler`; the definition reads each application's `Info.plist` and the receipts |
| `System.Plist` | Covered: a profile's `files` (2026-12-21) asks for any file by pattern, read as a property list, a database or text; every key of a list is given |
| `System.QuarantineEvents` | Covered: `quarantine_events` |
| `System.TCC` | Covered: `tcc_database` |
| `System.TimeMachine` | Covered: `time_machine` |
| `System.Users` | Covered: `local_accounts` |
| `System.Wifi` | Covered: `network_history` |
| `Generic.System.HostsFile` | Covered: `hosts_file` |
| `Generic.System.Pstree`, `Generic.System.ProcessSiblings` | Covered: `process_list`. Each process names its parent |
| `Generic.Network.InterfaceAddresses` | Covered: `network_interfaces` |
| `Generic.Client.Info` | Covered: `system_info` |
| `Generic.Applications.Chrome.Cache` | Covered: `browser_cache` |
| `Generic.Applications.Chrome.SessionStorage` | Covered: `browser_session_storage` (2026-12-21), each value of each tab's map with its session and site, for Chrome, Edge, Brave, Opera and Vivaldi |
| `Generic.System.EfiSignatures` | Not covered |

Out of scope:

- **Watching the endpoint.** `Network.PacketCapture`.
- **Hunting for a pattern.** `Search.FileFinder`,
  `Generic.Applications.Office.Keywords`.
- **Changing the endpoint.** `Remediation.Quarantine`.
- **Running another tool.** `OSQuery.Generic`.

The rest of `Generic` manages the client, hashes or searches files a
query names, or works on results already collected.

### The artifact exchange

Artifacts others have written for Velociraptor, kept apart from it. All
27 whose names begin with `MacOS`, the prefix left off.

| Artifact | Status |
|---|---|
| `Applications.Firefox.History` | Covered: `firefox_history` |
| `Applications.Safari.History` | Covered: `safari_history` |
| `Applications.KnowledgeC` | Covered: `knowledgec` |
| `Network.RecentWifiNetworks` | Covered: `network_history` |
| `Sys.BashHistory` | Covered: `shell_history`, with the shells' session files |
| `UnifiedLogParser`, `UnifiedLogHunter` | Covered: `unified_log`. Each record with its message put together; a program's account of its own state is given by its name only |
| `Applications.Cache` | Covered: `app_network_cache` |
| `Applications.NetworkUsage` | Covered: `network_usage`, where macOS lets the file be read |
| `Applications.Notes` | Covered: `notes` |
| `Applications.Safari.Downloads` | Covered: `safari_history`, as its `download` records |
| `Applications.SavedState` | Covered: `saved_application_state`, the list of windows. What was in them is not read |
| `Forensics.ASL` | Covered: `asl_log` |
| `Network.ApplicationLayerFirewall` | Covered: `firewall_rules` |
| `Network.Bluetooth` | Covered: `bluetooth_devices` |
| `Network.DHCP` | Covered: `dhcp_leases` |
| `Network.LittleSnitch` | Not covered |
| `ParallelsVM.SuspendedMemory` | Not covered |
| `Sys.Automator` | Covered: `automator_workflows` (2026-12-21), each workflow and each action in it, with the command a script action runs, and the actions installed beside Apple's own |
| `System.LocationServices` | Covered: `location_services` |
| `System.Man` | Not covered |
| `System.MountedDiskImages` | Covered: `disk_images` |

Out of scope:

- **Hunting for a pattern.** `Detection.DylibHijacking`.
- **Watching the endpoint, or reading the log of a tool that does.**
  `Events.InfostealerExec`, `Files.FileMonitor`, `Logs.MacMonitor`.
- **Running another tool.** `Collection.Aftermath`.

## mac_apt

Every plugin that reads a Mac. Its two for phones (`ios_apps`,
`ios_wifi`) are left out.

| Plugin | Status |
|---|---|
| `airport_preferences` | Covered in part: `network_history`. The Wi-Fi agent's own preference file is not named |
| `autostart` | Covered in part: `launch_agents`, `launch_daemons`, `cron_jobs`, `login_items`. The other places it looks are in the Velociraptor table above, under `Detection.Autoruns` |
| `chrome` | Covered: `chrome_history`, `brave_history`, `edge_history`, `opera_history`. History, downloads and searches. Its top sites, sessions and extensions are read too (`browser_suggestions`, `browser_sessions`, `browser_extensions`). Vivaldi is read too (`vivaldi_history`); Arc and Island are not named |
| `firefox` | Covered: `firefox_history`, and its extensions (`browser_extensions`) |
| `safari` | Covered: `safari_history` for history and downloads, and Safari's part of `browser_bookmarks` (with the reading list), `browser_suggestions` (the sites of its start page), `browser_extensions`, `browser_sessions` (closed tabs and windows, tab groups, tabs on other devices) and `browser_cookies`. The last session is read where Safari still writes it, which the test Mac's does not |
| `fsevents` | Covered: `fsevents`. Read on the test Mac 2026-12-14: 2,085 files, 5.58 million changes, none that could not be read |
| `keychains` | Covered: `keychain`, for what each item is and when it was made and changed (337 items on the test Mac 2026-12-15, the older files' counts the same as `security dump-keychain` gives). Secrets are not read |
| `quarantine` | Covered: `quarantine_events`, the ExecPolicy database in `exec_policy`, and Gatekeeper's last rejection in `gatekeeper_last_rejection` |
| `recentitems` | Covered: `recent_items`. The shared file lists only, with what each item's bookmark says of the file and its volume. What Finder remembers in its preferences (folders lately opened, Go to Folder, where files were moved to) is `finder_recents`; its recent searches are not read |
| `spotlight` | Covered: `spotlight_store`, the volume's store and each person's |
| `spotlightshortcuts` | Covered: `spotlight_shortcuts` |
| `installhistory` | Covered: `installed_apps`, which reads the installer's history |
| `tcc` | Covered: `tcc_database` |
| `term_sessions` | Covered: `shell_history`, which reads the session files |
| `unifiedlogexport` | Covered: `unified_log`. Each record with its message put together; a program's account of its own state is given by its name only |
| `basicinfo` | Covered: `system_info` |
| `networking` | Covered: `network_interfaces`, `dns_config` |
| `bluetooth` | Covered: `bluetooth_devices` |
| `users` | Covered: `local_accounts` |
| `filesharing` | Covered: `shares` |
| `msoffice` | Covered: `office_file_access`, the files each Office program was let open, and `office_settings`, every key and value of the settings database, the recent files among them |
| `trash` | Covered: `ds_store` reads the Trash's own file, which gives where each thing in it was put there from, and `trash_items` lists what is in each Trash |
| `biome` | Covered: `biome`. The values of some 30 streams are named; the rest are given by field number |
| `crashreporter`, `xprotect` | Covered: `crash_reports`, `xprotect` |
| `sudo_lastrun` | Covered: `sudo_timestamps` |
| `callhistory`, `dockitems`, `imessage` | Covered: `call_history`, `dock_items`, `messages`. `messages` is at parity with the plugin on the test Mac running macOS 27 (2026-12-22): 20 of 20, every value equal |
| `netusage`, `notes`, `notifications` | Covered: `network_usage`, `notes`, `notifications` |
| `facetime`, `iDevice_backups`, `inetaccounts` | Covered: `facetime_links`, `device_backups`, `internet_accounts` |
| `asl` | Covered: `asl_log` |
| `documentrevisions`, `screentime` | Covered: `document_revisions`, `screen_time` |
| `savedstate` | Covered: `saved_application_state` |
| `printjobs` | Covered: `print_jobs`, with the service's own list of jobs, which mac_apt does not read. The printed documents are not taken |
| `cfurl_cache` | Covered: `app_network_cache`. On the test Mac 2026-12-15: 539 responses in 39 caches, the count `sqlite3` gives |
| `applist`, `launchpad` | Covered: `spotlight_app_list`, `launchpad_items` (2026-12-20). Beside them `launch_services` reads what Launch Services itself has registered, which no tool here reads |
| `quicklook`, `terminalstate`, `domains`, `lesshst` | Covered: `quicklook_cache`, `terminal_saved_state`, `directory_services`, `less_history` (2026-12-20). The thumbnail cache's folder is kept from every program on macOS 12 and 27, so the cache is read where a version lets it be, or from an image |
| `akd` | Covered: `authkit` (2026-12-20). On the test Mac running macOS 27: 76 applications signed in to with the Apple account, each named, 4 devices and 3 private addresses. It also gives what the plugin leaves: the scopes, the identifiers and the devices removed. At parity with the plugin on all three of its tables |
| `wifi_intelligence` | Covered: `wifi_intelligence` (2026-12-20), an entry for each join and each leave, 3 on the test Mac. The plugin pairs them into stays on a network; the events are the same, and at parity with it |
| `siri` | Covered: `siri_sessions` (2026-12-20). The store is there on macOS 27 and holds no session on the test Mac, so it is read on made-up data |
| `calculator` | Covered: `calculator_history` (2026-12-20), once sums had been done in Calculator on the test Mac running macOS 27: 4, at parity with the plugin. Numbers the store keeps as digits and a power of ten are written out, with the stored form beside |
| `ard`, `iCloud`, `iDeviceInfo`, `msrdc`, `screensharing` | Not covered: none of these has a source on either test Mac, looked for with Full Disk Access on macOS 12 and macOS 27 (no Remote Desktop caches, iCloud Drive session database, iPod preferences, Screen Sharing client preferences or Microsoft Remote Desktop), so they wait for a Mac that has them |
| `utmpx` | Covered: `utmpx` |
| `safaricookies` | Covered: `browser_cookies`, from Safari's own file of cookies. The list of sites Safari will reach only securely, which the plugin reads beside it, is not read |

## osquery

The tables osquery has for macOS alone, for macOS and Linux together,
and for every platform. Left out: the tables for containers, for cloud
instances and for another vendor's product, and the tables that answer
only about a file the query names (`file`, `hash` and the like).

| Table | Status |
|---|---|
| `processes`, `process_open_sockets`, `listening_ports` | Covered: `process_list`, `network_connections` |
| `etc_hosts` | Covered: `hosts_file` |
| `apps`, `package_receipts` | Covered: `installed_apps` |
| `launchd`, `startup_items` | Covered: `launch_agents`, `launch_daemons`, `login_items` |
| `crontab` | Covered: `cron_jobs` |
| `shell_history` | Covered: `shell_history` |
| `unified_log` | Covered: `unified_log`. Each record with its message put together; a program's account of its own state is given by its name only |
| `wifi_networks` | Covered: `network_history` |
| `keychain_items` | Covered: `keychain` |
| `keychain_acls` | Covered: `keychain_access`. On the test Mac 2026-12-15 every program osquery lists (42) is found |
| `os_version`, `platform_info`, `system_info`, `uptime`, `kernel_info` | Covered: `system_info` |
| `users` | Covered: `local_accounts` |
| `groups`, `user_groups` | Covered: `local_groups` |
| `interface_addresses`, `interface_details`, `interface_ipv6` | Covered: `network_interfaces` |
| `arp_cache` | Covered: `arp_cache` |
| `process_open_files` | Covered: `open_files` |
| `process_memory_map` | Covered: `process_modules`, every file mapped into each process |
| `usb_devices` | Covered: `usb_devices` |
| `certificates`, `certificate_trust_settings` | Windows only: `certificate_stores` |
| `chrome_extensions`, `chrome_extension_content_scripts`, `firefox_addons` | Covered in part: `browser_extensions`. Each extension and add-on, not the scripts it puts in pages |
| `shared_folders` | Covered: `shares` |
| `block_devices` | Windows only: `physical_disks` |
| `managed_policies` | Covered: `managed_preferences` |
| `account_policy_data`, `password_policy`, `ad_config` | Covered: `local_accounts` (each account's creation, password set and failed sign-in times and count), `password_policy` (2026-12-21; the node's rules and an account's own, agreeing with osquery on the one rule of the test Mac) and `directory_services` (the directory a Mac is joined to) |
| `alf`, `alf_exceptions`, `alf_explicit_auths` | Covered: `firewall_rules` |
| `authorization_mechanisms`, `authorizations`, `sudoers` | Covered: `authorization_db`, `sudoers` |
| `suid_bin` | Covered: `setuid_programs`. On the test Mac 2026-12-15: 26, the 18 osquery lists among them |
| `authorized_keys`, `known_hosts`, `ssh_configs`, `sshd_config` | Covered: `authorized_keys`, `known_hosts`, `ssh_config` |
| `user_ssh_keys` | Covered: `ssh_keys`, from the public keys. Private keys are not collected, so whether one is kept without a passphrase is not said |
| `gatekeeper_approved_apps`, `xprotect_entries`, `xprotect_meta` | Covered: `gatekeeper_rules`, `xprotect` |
| `gatekeeper`, `sip_config` | Covered: `security_settings` |
| `signature` | Covered: `code_signatures` (2026-12-20), for the applications in the applications folders and the privileged helper tools, with the check of each signature against the program on disk, which the table does not make |
| `xprotect_reports`, `sandboxes` | Covered: `xprotect_reports`, `app_sandboxes` (2026-12-20). The sandboxes are read from the container manager's record on current versions, which osquery does not read, as well as the older `Container.plist`; no XProtect report file was on the test Macs, so that parser is on made-up data |
| `system_extensions`, `launchd_overrides` | Covered: `system_extensions`, `launchd_overrides` |
| `kernel_extensions` | Covered: `drivers` |
| `event_taps` | Covered: `event_taps`. On the test Mac 2026-12-14: 5 taps, all the system's own |
| `crashes` | Covered: `crash_reports` |
| `asl` | Covered: `asl_log` |
| `kernel_panics` | Not covered: of a panic report more than its first lines |
| `safari_extensions` | Covered: `browser_extensions`, from Safari's own lists of them: the identifier, the developer's team, whether it is on, since when, and the sites it may read |
| `homebrew_packages`, `macports_packages`, `npm_packages`, `python_packages` | Covered: `software_packages`. On the test Mac 2026-12-15: 13 formulae and 7 casks, as osquery lists; 64 ports, as the registry holds; 9 Python distributions, as osquery lists. No package was installed by npm |
| `package_install_history` | Covered: `installed_apps`, which reads the installer's history |
| `vscode_extensions`, `ai_agent_skills` | Covered: `vscode_extensions` and `ai_agent_skills`, the readers written for Linux, from the same folders in each home. On the test Mac 2026-12-26: one extension of one editor and seven skills, no errors |
| `package_bom`, `jetbrains_plugins`, `browser_plugins`, `chrome_search_engines`, `app_schemes` | Not covered: what was installed, and what programs added to other programs |
| `logged_in_users` | Covered: `utmpx` |
| `location_services` | Covered: `location_services`, which also gives each program that asked |
| `last` | Covered: `login_history` |
| `screenlock` | Covered: `sharing_settings` (2026-12-21), its `screen_lock` entry, asked of the keybag as osquery asks it |
| `running_apps` | Covered: `running_applications` (2026-12-21), each signed-in person's applications from Launch Services, with the kind of each and the one in front |
| `process_envs` | Covered: `process_environment`. `environment_vars` reads the files that set them for a shell, which is not the same thing |
| `dns_resolvers`, `routes` | Covered: `dns_resolvers`, `dns_config`, `routing_table` |
| `nfs_shares`, `sharing_preferences` | Covered: `nfs_exports` and `sharing_settings` (2026-12-21), the ten sharing services as a row each |
| `wifi_status`, `wifi_scan`, `etc_protocols`, `etc_services` | Not covered: network settings |
| `mounts` | Covered: `mount_info` |
| `disk_encryption` | Covered: `apfs_volumes`, and FileVault in `security_settings` |
| `time_machine_destinations` | Covered: `time_machine` |
| `extended_attributes` | Covered: `file_origins`, for the two attributes that say where a file came from, with the names of the rest |
| `quicklook_cache` | Covered: `quicklook_cache` (2026-12-20) |
| `time_machine_backups` | Covered: `time_machine` (2026-12-21), a `backup` record for each backup a destination holds |
| `cups_destinations`, `cups_jobs` | Covered: `printers`, `print_jobs` |
| `plist`, `preferences` | Covered: a profile's `files` (2026-12-21) reads any property list by pattern, every key given |
| `nvram`, `system_controls`, `ulimit_info`, `augeas`, `magic` | Not covered: settings, read by name |
| `system_profiler`, `device_firmware`, `ibridge_info`, `iokit_devicetree`, `iokit_registry`, `connected_displays`, `pci_devices`, `smbios_tables`, `acpi_tables`, `oem_strings`, `memory_devices`, `memory_arrays`, `memory_array_mapped_addresses`, `memory_device_mapped_addresses`, `memory_error_info`, `cpu_info`, `cpuid`, `gpu_info`, `secureboot` | Not covered: what the hardware is |

Out of scope:

- **Watching the endpoint.** `es_process_events`,
  `es_process_file_events`, `disk_events`, `file_events`,
  `hardware_events`, `process_events`, `socket_events`, `user_events`,
  `user_interaction_events`.
- **Hunting for a pattern, or fetching what a query names.** `mdfind`,
  `mdls`, `yara_events`, `yara_file`, `yara_process`, `device_file`,
  `device_hash`, `device_partitions`, `carves`, `curl`,
  `curl_certificate`.
- **Readings of the hardware at one moment.** `fan_speed_sensors`,
  `power_sensors`, `temperature_sensors`, `smc_keys`, `battery`,
  `cpu_time`, `load_average`, `virtual_memory_info`, `gpu_metrics`,
  `prometheus_metrics`.

## UAC

Every artifact UAC runs on macOS: those it marks for macOS, and those it
marks for every system that a Mac can answer. The names are its own,
with `live_response/` left off the front of the commands it runs. Left
out: three that read folders only Linux has, and its search of logs for
a pattern.

| Artifact | Status |
|---|---|
| `process/ps`, `process/hash_running_processes` | Covered: `process_list` |
| `network/netstat` | Covered: `network_connections` |
| `files/browsers/chrome`, `files/browsers/brave`, `files/browsers/edge`, `files/browsers/opera` | Covered: `chrome_history`, `brave_history`, `edge_history`, `opera_history`, with cookies, sign-ins, extensions, bookmarks, sessions and form entries in the `browser_` artifacts and the cache in `browser_cache`. UAC takes each browser's whole profile; what is not named above is not read |
| `files/browsers/firefox` | Covered: `firefox_history`, with Firefox's part of the `browser_` artifacts and of `browser_cache` |
| `files/browsers/safari` | Covered: `safari_history` for history and downloads; cookies, bookmarks, tabs, extensions and site pictures in the `browser_` artifacts the other browsers' are in |
| `files/system/tcc` | Covered: `tcc_database` |
| `files/system/quarantine_events` | Covered: `quarantine_events` |
| `files/system/knowledgec` | Covered: `knowledgec` |
| `files/system/coreanalytics` | Covered: `core_analytics`, from the database current versions keep the counts in, and from the files older versions wrote |
| `files/system/ds_store` | Covered: `ds_store`, for every folder of a home folder but those inside `Library`, and for the Trash and the top of attached volumes; UAC looks in every folder |
| `files/system/macos_mru` | Covered: `recent_items` |
| `files/system/keychain` | Covered: `keychain` |
| `files/system/job_scheduler` | Covered: `launch_agents`, `launch_daemons`, `cron_jobs` |
| `files/system/macos_btm` | Covered: `login_items` |
| `files/logs/macos_unified_logs`, `logs/log_collect` | Covered: `unified_log`. Each record with its message put together; a program's account of its own state is given by its name only |
| `files/logs/var_log` | Covered in part: `install_log`, `system_log`, `asl_log`, `periodic`. Not the rest of what is under `/var/log` |
| `files/packages/installed_applications`, `packages/macos_applications`, `packages/pkgutil` | Covered: `installed_apps` |
| `files/shell/bash`, `files/shell/zsh`, `files/shell/common`, `files/shell/fish` | Covered: `shell_history`, the history and session files, and `environment_vars`, the start-up files |
| `system/env` | Not covered: UAC asks a running shell. `environment_vars` reads the files that set them for a shell |
| `files/system/system_version`, `system/sw_vers`, `system/uname`, `system/uptime`, `system/date`, `network/hostname`, `hardware/hostinfo` | Covered: `system_info` |
| `files/system/user_accounts` | Covered: `local_accounts`, `local_groups` |
| `files/system/bluetooth` | Covered: `bluetooth_devices` |
| `network/arp` | Covered: `arp_cache` |
| `network/lsof`, `process/lsof` | Covered: `open_files` |
| `storage/df` | Covered: `mount_info`, each file system with its size and free space |
| `storage/diskutil`, `storage/pdisk` | Windows only: `physical_disks`, `partition_table`. The APFS volumes are in `apfs_volumes` |
| `files/applications/anydesk` | Covered: `anydesk`. Read on the test Mac 2026-12-14: 841 entries, 2 of them connections |
| `files/applications/teamviewer` | Covered: `teamviewer`, by the parser written for Windows; no log of TeamViewer's has been seen on a Mac yet |
| `files/applications/microsoft_office_mru` | Covered: `office_file_access`, `office_settings` |
| `files/applications/google_drive` | Covered: `google_drive_logs` |
| `files/applications/dropbox` | Defined, not parsed: `dropbox_metadata`. Kept and not read |
| `files/applications/ai_tools/claude_code`, `files/applications/ai_tools/claude_desktop`, `files/applications/ai_tools/codex`, `files/applications/ai_tools/copilot` | Covered: the Claude Code, Claude desktop app, Codex and Copilot CLI artifacts |
| `files/applications/ai_tools/amp`, `files/applications/ai_tools/codebuff`, `files/applications/ai_tools/cursor`, `files/applications/ai_tools/droid`, `files/applications/ai_tools/gemini`, `files/applications/ai_tools/goose`, `files/applications/ai_tools/hermes`, `files/applications/ai_tools/kilo`, `files/applications/ai_tools/kimi`, `files/applications/ai_tools/kiro`, `files/applications/ai_tools/openclaw`, `files/applications/ai_tools/opencode`, `files/applications/ai_tools/pi_agent`, `files/applications/ai_tools/qwen` | Not covered: AI tools Forensickle reads on no platform |
| `files/browsers/vivaldi` | Covered: `vivaldi_history`, and Vivaldi's files in the artifacts every Chromium browser shares |
| `files/browsers/cache` | Covered: `browser_cache` lists what Chromium browsers and Firefox hold, with a hash of each; the cached files are not collected. Safari's cache is not read |
| `files/system/macos_system_extensions`, `files/system/macos_emond`, `files/system/macos_security_agent_plugins`, `files/system/macos_scripting_additions`, `system/security_authorizationdb` | Covered: `system_extensions`, `emond_rules`, `security_agent_plugins`, `scripting_additions`, `authorization_db`. UAC copies the folders whole; Forensickle reads each bundle's description and hashes its program |
| `files/system/macos_privilegedhelpertools` | Covered: `privileged_helper_tools` |
| `files/system/startup_items` | Covered: `startup_items` |
| `system/systemextensionsctl`, `system/launchctl`, `system/sfltool` | Covered: `system_extensions`, `launchd_services`, `login_items`. UAC asks the commands; Forensickle reads the files they answer from, and asks launchd itself |
| `system/profiles` | Covered in part: `configuration_profiles`, `managed_preferences`. Whether the Mac is enrolled and the settings in effect are read; the store of the profiles themselves was refused on macOS 27 |
| `files/system/xprotect` | Covered: `xprotect` |
| `system/spctl`, `system/csrutil`, `system/kextstat` | Covered: `security_settings`, `drivers` |
| `files/system/biome` | Covered: `biome`. The values of some 30 streams are named; the rest are given by field number |
| `files/system/network_application_usage` | Covered: `network_usage` |
| `files/system/trash` | Covered: `trash_items` lists each Trash and `ds_store` reads its own file; the things in a Trash are not collected |
| `files/system/powerlog` | Covered: `power_log` |
| `files/system/saved_application_state` | Covered: `saved_application_state` |
| `files/applications/spotlight` | Covered: `spotlight_store` |
| `files/system/findmy` | Not covered: what the system keeps of what was done |
| `files/system/macos_keychain_devicelist`, `files/system/recovery_account_info`, `files/system/library_preferences`, `files/system/etc`, `files/system/var_spool`, `files/system/tmp`, `files/system/var_tmp` | Not covered: accounts' other files, every preference file, and the folders `/etc`, `/var/spool` and the temporary folders taken whole |
| `files/logs/apache` | Covered: `web_server_logs` (since 2026-12-27), the logs of the Apache that comes with macOS, under `/var/log/apache2` |
| `files/logs/macos`, `files/logs/wazuh`, `files/logs/nginx`, `files/logs/tomcat` | Not covered: other logs. nginx and Tomcat on a Mac come from Homebrew, which no longer installs on an Intel Mac, so their logs could not be made on the test machine |
| `files/ssh/authorized_keys`, `files/ssh/known_hosts`, `files/ssh/config` | Covered: `authorized_keys`, `known_hosts`, `ssh_config` |
| `files/ssh/public_keys` | Covered: `ssh_keys` |
| `files/ssh/environment`, `files/ssh/rc`, `files/system/rhosts`, `system/sshd` | Not covered: SSH |
| `files/shell/ash`, `files/shell/dash`, `files/shell/elvish`, `files/shell/ion`, `files/shell/ksh`, `files/shell/mksh`, `files/shell/osh`, `files/shell/powershell`, `files/shell/tcsh`, `files/shell/xonsh` | Not covered: other shells |
| `files/applications/lesshst`, `files/applications/viminfo`, `files/applications/wget`, `files/applications/git`, `files/applications/nano`, `files/applications/screen`, `files/applications/sqlite`, `files/applications/mysql`, `files/applications/postgresql`, `files/applications/mongodb`, `files/applications/redis`, `files/applications/python`, `files/applications/ruby`, `files/applications/php`, `files/applications/nodejs`, `files/applications/calc`, `files/applications/mail`, `files/applications/atftp` | Not covered: the history files command-line programs keep |
| `files/applications/messages` | Covered: `messages` |
| `files/applications/apple_notes` | Covered: `notes` |
| `files/applications/addressbook`, `files/applications/photos`, `files/applications/icloud` | Not covered: Apple's own applications |
| `files/applications/itunes_backup` | Covered in part: `device_backups` reads what describes each backup and does not collect the backup |
| `files/applications/slack`, `files/applications/discord`, `files/applications/signal`, `files/applications/telegram`, `files/applications/whatsapp`, `files/applications/viber`, `files/applications/skype`, `files/applications/facebook_messenger`, `files/applications/microsoft_teams`, `files/applications/thunderbird` | Not covered: messaging and mail |
| `files/applications/box`, `files/applications/synology_drive`, `files/applications/qnap_qsync`, `files/applications/rclone`, `files/applications/aspera_connect`, `files/applications/filezilla` | Not covered: file transfer and sync |
| `files/applications/rustdesk` | Covered: `remote_desktop_tools` (since 2026-12-27), its settings and logs under each person's `Library` |
| `files/applications/ngrok`, `files/applications/cloudflared`, `files/applications/zerotier` | Covered: `tunnels` (since 2026-12-27) |
| `files/applications/screenconnect`, `files/applications/splashtop`, `files/applications/nomachine`, `files/applications/meshagent`, `files/applications/thinlinc`, `files/applications/vnc` | Not covered: remote access. A Mac's own screen sharing is in `remote_management` |
| `files/applications/vscode`, `files/applications/libreoffice_mru` | Covered: `editor_recent_files` (since 2026-12-27) |
| `files/applications/jenkins`, `files/applications/steam`, `files/applications/google_earth`, `files/applications/wps_office_mru` | Not covered: other programs |
| `network/scutil`, `network/macos_network_preferences` | Covered: `dns_resolvers`, `dns_config` |
| `network/wg`, `network/showmount`, `network/nfsstat`, `network/tailscale`, `network/zerotier-cli` | Not covered: network settings and state |
| `system/who` | Covered: `utmpx` |
| `system/last` | Covered: `login_history` |
| `system/sudo_lectured` | Not covered: who has used `sudo` |
| `hardware/nvram`, `hardware/ioreg`, `hardware/dmesg`, `hardware/systemstats`, `system/system_profiler`, `system/sysctl`, `system/ulimit`, `system/tmutil`, `storage/zfs`, `storage/zpool` | Not covered: hardware, kernel settings and backups |
| `packages/brew`, `packages/pip` | Covered: `software_packages`, from each tool's own record. Of Python, the distributions in the folders shared by all projects |
| `vms/virtualbox` | Covered: `virtual_machines` (since 2026-12-27), from VirtualBox's files and not its command, with VMware Fusion's machines beside them |
| `packages/lsappinfo`, `packages/softwareupdate`, `packages/cargo`, `containers/docker`, `system/socket_files` | Not covered: what is installed and running besides processes |
| `system/suid`, `system/sgid` | Covered in part: `setuid_programs`, in the folders programs are kept in and each user's own. UAC looks through the whole disk |
| `bodyfile/bodyfile`, `hash_executables/hash_executables` | Covered: `file_listing` (2026-12-20), every file and folder of the machine's own volumes with its times, owner, mode and flags, and the hashes of every program by its first bytes, in the full profile. UAC's bodyfile form is not written yet |

Out of scope:

- **Hunting for a pattern.** `chkrootkit/chkrootkit`,
  `hash_executables/pam_nss_modules`,
  `ssh/private_keys_with_null_passphrases`, `system/hidden_files`, `system/hidden_directories`,
  `system/world_writable_files`, `system/world_writable_directories`,
  `system/group_writable_files`, `system/group_writable_directories`,
  `system/user_name_unknown_files`,
  `system/user_name_unknown_directories`,
  `system/group_name_unknown_files`,
  `system/group_name_unknown_directories`, `system/bodyfile2filelists`.
- **Readings of one moment, and memory taken out of processes.**
  `process/top`, `process/strings_running_processes`, `system/vm_stat`,
  `storage/fs_usage`.
- **Asking another vendor's agent for its state.** `system/falconctl`,
  `system/sentinelctl`, `system/mdatp`, `system/elastic-agent`.

## Aftermath

| Module | Status |
|---|---|
| `Processes`, `Pids` | Covered: `process_list` |
| `NetworkConnections` | Covered: `network_connections` |
| `Chrome`, `Brave`, `Edge` | Covered: `chrome_history`, `brave_history`, `edge_history` |
| `Firefox` | Covered: `firefox_history` |
| `Safari` | Covered: `safari_history` |
| `LSQuarantine` | Covered: `quarantine_events` |
| `TCC` | Covered: `tcc_database` |
| `ShellHistoryAndProfiles` | Covered: `shell_history`, and `environment_vars` for the shells' start-up files |
| `LogFiles` | Covered in part: `install_log`, `system_log`, `asl_log` |
| `UnifiedLog` | Covered: `unified_log`. Each record with its message put together; a program's account of its own state is given by its name only |
| `LaunchItems`, `Cron`, `LoginItems` | Covered: `launch_agents`, `launch_daemons`, `cron_jobs`, `login_items` |
| `BTM` | Covered: `login_items` |
| `SystemRecon` | Covered: `system_info` |
| `Arc` | Not covered: Arc is no longer developed, and its history was dropped on 2026-12-25 |
| `Slack` | Not covered |
| `ProvenanceTracking` | Covered: `exec_policy` |
| `ConfigurationProfiles` | Covered: `configuration_profiles`, `managed_preferences` |
| `XProtectBehavioralService` | Covered: `xprotect_events`. Read on the test Mac 2026-12-14: 355 events under 15 rules |
| `SystemConfig` | Covered in part: `hosts_file`, `ssh_config`, `sudoers`, `dns_config`, `environment_vars`, and of the `.ssh` folder `authorized_keys`, `known_hosts` and `ssh_keys`. Not read: `/etc/kcpassword`, which holds the password of an account that signs in by itself |
| `Emond`, `LoginHooks`, `Overrides`, `SystemExtensions` | Covered: `emond_rules`, `login_window`, `launchd_overrides`, `system_extensions` |
| `Periodic` | Covered: `periodic`, the settings and what the scripts printed. The scripts themselves are in `cron_jobs` |
| `FileWalker` | Not covered: a listing of the files in the folders malware uses, with their times |

Out of scope:

- **Watching the endpoint.** `ESLogs`.
- **Working on a collection already made.** `Storyline`, `Timeline`.

## APOLLO

APOLLO is 93 queries for macOS over 14 databases. It is listed by
database, since a database is what Forensickle would read.

| Database | Status |
|---|---|
| `knowledgeC.db` | Covered: `knowledgec`. 32 of its queries |
| `History.db` | Covered: `safari_history` |
| `TCC.db` | Covered: `tcc_database` |
| `QuarantineEventsV2` | Covered: `quarantine_events` |
| `CurrentPowerlog.PLSQL` | Covered: `power_log`, for the tables on programs, applications, sleep and wake, the network and devices (33,445 rows on the test Mac 2026-12-14). The tables on the battery and the display's brightness are not read |
| `ExecPolicy`, `KextPolicy` | Covered: `exec_policy`, `kext_policy` |
| `interactionC.db` | Covered: `contact_interactions` (2026-12-20). The test Macs had nothing in it; read on made-up data |
| `netusage.sqlite` | Covered: `network_usage`, where macOS lets the file be read |
| `RMAdminStore` | Covered: `screen_time`, where macOS lets the store be read; macOS 27 does not |
| `chat.db` | Covered: `messages` |
| `CallHistory.storedata` | Covered: `call_history` |
| Notification Center's database | Covered: `notifications` |
| Launchpad's database | Covered: `launchpad_items` |

## ForensicArtifacts

The 120 definitions of its macOS file, and those of its shared files
that name macOS: shells, browsers, accounts, applications, sync clients
and settings.

| Definition | Status |
|---|---|
| `UnixHostsFile` | Covered: `hosts_file` |
| `MacOSAirportPreferencesPlistFile` | Covered: `network_history` |
| `MacOSCoreAnalyticsFile` | Covered: `core_analytics`. The files it names are read; none was on the Mac it was tried on, which keeps the counts in a database |
| `MacOSCronTabs` | Covered: `cron_jobs` |
| `MacOSDuetKnowledgeCSQLiteDatabaseFile` | Covered: `knowledgec` |
| `MacOSFSEventsFile` | Covered: `fsevents` |
| `MacOSInstallationLogFile` | Covered: `install_log` |
| `MacOSLaunchAgentsPlistFile`, `MacOSLaunchDaemonsPlistFile` | Covered: `launch_agents`, `launch_daemons` |
| `MacOSQuarantineEventsSQLiteDatabaseFile` | Covered: `quarantine_events` |
| `MacOSTCCSQLiteDatabaseFile` | Covered: `tcc_database` |
| `MacOSUnifiedLogging` | Covered: `unified_log`. Each record with its message put together; a program's account of its own state is given by its name only |
| `MacOSUserKeychainFile` | Covered: `keychain` |
| `MacOSContentsInfoPlistFile` | Covered: `installed_apps` |
| `MacOSApplicationsRecentItems` | Covered: `recent_items` |
| `BashShellHistoryFile`, `BourneShellHistoryFile`, `ZShellHistoryFile`, `ShellHistoryFile`, `RootUserShellHistory` | Covered: `shell_history`. `~` in a definition is root's own folder as well as each user's |
| `BrowserHistory`, `ChromiumBasedBrowsersHistoryDatabaseFile`, `FirefoxHistory`, `FirefoxDownloads`, `OperaHistoryFile` | Covered: `chrome_history`, `brave_history`, `edge_history`, `opera_history`, `firefox_history` |
| `SafariHistory`, `SafariHistorySQLiteDatabaseFile`, `SafariHistoryPlistFile`, `SafariDownloadsPlistFile` | Covered: `safari_history`. The property list older versions kept (`SafariHistoryPlistFile`) is not read |
| `ChromiumBasedBrowsersCookiesDatabaseFile`, `ChromiumBasedBrowsersExtensions`, `ChromiumBasedBrowsersFaviconsDatabaseFile`, `ChromiumBasedBrowsersLoginDataDatabaseFile`, `ChromiumBasedBrowsersWebDataDatabaseFile`, `FirefoxCookies`, `FirefoxAddOns` | Covered: `browser_cookies`, `browser_extensions`, `browser_favicons`, `browser_logins`, `browser_autofill` |
| `MacOSBluetoothPlistFile` | Covered: `bluetooth_devices`, from the databases current versions keep in place of that file |
| `MacOSSystemVersionPlistFile` | Covered: `system_info`, asked of the kernel |
| `MacOSUserPasswordHashesPlistFile`, `MacOSDirectoryServicesLocalNodesSQLiteDatabaseFile` | Covered: `local_accounts` |
| `AnyDeskLogFile` | Covered: `anydesk` |
| `MicrosoftOfficeMRU` | Windows only: `office_mru` |
| `CloudStorageClients`, `GoogleDriveClient` | Covered: `onedrive_files`, `onedrive_logs`, `google_drive_logs` |
| `DropboxClient` | Defined, not parsed: `dropbox_metadata`. Kept and not read |
| `MacOSMailEnvelopIndex` | Covered: `mail_messages` |
| `MacOSMailAccounts`, `MacOSMailBackupTOC`, `MacOSMailboxes`, `MacOSMailDownloadAttachments`, `MacOSMailIMAP`, `MacOSMailMainDirectory`, `MacOSMailOpenedAttachments`, `MacOSMailPOP`, `MacOSMailPreferences`, `MacOSMailRecentContacts`, `MacOSMailSignatures` | Not covered: Mail |
| `MacOSiOSBackupInfo`, `MacOSiOSBackupManifest`, `MacOSiOSBackupStatus` | Covered: `device_backups` |
| `MacOSiDevices`, `MacOSiOSBackupMbdb`, `MacOSiOSBackupsMainDirectory`, `MacOSXcodeiOSDeviceLogsSQLiteDatabaseFile` | Not covered: backups of phones and tablets, and the devices a Mac has met |
| `MacOSDuetActivitySchedulerSQLiteDatabaseFile`, `MacOSDuetinteractionCSQLiteDatabaseFile`, `MacOSDuetSQLiteDatabaseFile`, `MacOSDuetSystemEventsSQLiteDatabaseFile`, `MacOSSiriAnalyticsSQLiteDatabaseFile`, `MacOSSiriSuggestionsEntitiesSQLiteDatabaseFile`, `MacOSSiriSuggestionsPendingQueueSQLiteDatabaseFile`, `MacOSSiriSuggestionsSnippetsSQLiteDatabaseFile` | Not covered: Siri and the other databases beside KnowledgeC |
| `MacOSUserAccountsSQLiteDatabaseFile` | Covered: `internet_accounts` |
| `MacOSAddressBookImagesSQLiteDatabaseFile`, `MacOSApplePushServiceSQLiteDatabaseFile`, `MacOSiCloudAccounts`, `MacOSiCloudPreferences`, `MacOSIdentityServicesSQLiteDatabaseFile`, `MacOSWalletSQLiteDatabaseFile`, `SafariCloudAutoFillCorrectionsSQLiteDatabaseFile` | Not covered: iCloud, accounts and identity |
| `MacOSCallHistoryCacheSQLiteDatabaseFile`, `MacOSMessageChatSQLiteDatabaseFile` | Covered: `call_history`, `messages` |
| `MacOSNotesSQLiteDatabaseFile`, `MacOSNotificationCenterSQLiteDatabaseFile` | Covered: `notes`, `notifications` |
| `MacOSCalendarCacheSQLiteDatabaseFile`, `MacOSTextReplacementsSQLiteDatabaseFile` | Not covered: Messages, calls, notes, the calendar and notifications |
| `MacOSUserKeychainOCSPCacheSQLiteDatabaseFile`, `MacOSUserLocalItemsKeychainKeybagSQLiteDatabaseFile`, `MacOSUserLocalItemsKeychainRecordsSQLiteDatabaseFile` | Not covered: the keychain's other files |
| `MacOSAppleSystemLogFile` | Covered: `asl_log` |
| `MacOSLastlogFile` | Covered: `login_history` |
| `MacOSSystemLogFile` | Covered: `system_log` |
| `MacOSTimeMachinePlistFile` | Covered: `time_machine` |
| `MacOSAuditLogFile`, `MacOSLogFile`, `MacOSUserApplicationLogFile`, `UnixUtmpFile` | Not covered: logs and sign-ins |
| `MacOSUtmpxFile` | Covered: `utmpx` |
| `MacOSAuthorizationRulesSQLiteDatabaseFile`, `MacOSAtJobs`, `MacOSKernelExtensionFile`, `MacOSLoginWindowPlistFile` | Covered: `authorization_db`, `at_jobs`, `kernel_extensions`, `login_window`. Of the kernel extensions, those installed beside macOS's own are read and not the ones macOS ships |
| `MacOSLoadedKexts` | Covered: `drivers` |
| `MacOSStartupItemsPlistFile` | Covered: `startup_items` |
| `MacOSPeriodicSystemFunctionConfigurationFile` | Covered: `periodic` |
| `MacOSUserLoginItemsPlistFile` | Covered: `login_items`, for the background items files it names. The login items preference file older versions kept is not read |
| `MacOSInstallationHistoryPlistFile` | Covered: `installed_apps` |
| `MacOSAppleSetupDoneFile`, `MacOSApplicationBundleCacheSQLiteDatabaseFile`, `MacOSAssetCacheInfoSQLiteDatabaseFile`, `MacOSGatekeeperOpaqueConfigurationSQLiteDatabaseFile`, `MacOSSoftwareUpdatePreferencesPlistFile` | Not covered: Gatekeeper's other database and what was installed |
| `MacOSSystemPolicySQLiteDatabaseFile` | Covered: `gatekeeper_rules` |
| `SafariCookies`, `SafariExtensions`, `SafariFaviconsCacheSQLiteDatabaseFile` | Covered: `browser_cookies`, `browser_extensions`, `browser_favicons` |
| `SafariAutoFillCorrectionsSQLiteDatabaseFile`, `SafariCacheSQLiteDatabaseFile`, `SafariPerSitePreferencesSQLiteDatabaseFile`, `SafariTabSnapshotsMetadataSQLiteDatabaseFile`, `SafariTouchIconCacheSettingsSQLiteDatabaseFile`, `WebKitPubSubSQLiteDatabaseFile` | Not covered: Safari's other files |
| `BrowserCache`, `ChromiumBasedBrowsersCache`, `FirefoxCache` | Covered: `browser_cache`, which lists what is in them and does not copy it |
| `ChromeFileSystem`, `ChromeIndexedDB`, `ChromeLocalStorage`, `ChromeStorage`, `ChromePlatformNotifications`, `ChromePreferences`, `ChromiumBasedBrowsersExtensionActivitySQLiteDatabaseFile` | Not covered: the browsers' other stores |
| `ChromeSessionStorage` | Covered: `browser_session_storage` (2026-12-21) |
| `BashShellSessionFile`, `FishShellHistoryFile` | Covered: `shell_history` |
| `BashShellConfigurationFile`, `ShellProfileFile`, `ZShellConfigurationFile`, `ShellConfigurationFile` | Covered in part: `environment_vars`, for the start-up files of zsh, bash and fish and the machine's profile. The files read at sign-out are not named |
| `CShellConfigurationFile`, `KornShellConfigurationFile`, `RootUserShellConfigs`, `ShellLogoutFile`, `TeeShellConfigurationFile` | Not covered: the start-up files of other shells, and the files read at sign-out |
| `CupsJobCacheFile` | Covered: `print_jobs` |
| `UnixGroupsFile`, `UnixLocalTimeConfigurationFile`, `UnixPasswdFile`, `UnixShadowFile`, `UnixShadowBackupFile`, `UnixUsersGroups` | Not covered: accounts and groups |
| `UnixSudoersConfigurationFile` | Covered: `sudoers` |
| `NodeJSPackageManagerCacheFiles`, `JupyterConfigFile`, `NfsExportsFile`, `RedisConfigFile` | Not covered: other programs' settings |
| `SshdConfigFile`, `SshUserConfigFile` | Covered: `ssh_config` |
| `SkypeChatSync`, `SkypeDb`, `SkypeMainDirectory`, `SkypePreferences`, `SkypeUserProfile` | Not covered: Skype |
| `MacOSDockConfigurationPlistFile` | Covered: `dock_items` |
| `MacOSMountedDMGs` | Covered: `disk_images` |
| `MacOSUserTrashDirectory` | Covered: `trash_items`, which lists what is in each Trash and does not collect it |
| `MacOSRecentItemsPlistFile`, `MacOSSidebarListsPlistFile`, `MacOSSpotlightStoreVolumeConfigurationPlistFile`, `MacOSSpotlightVolumeConfigurationPlistFile`, `MacOSUserDockDesktopPictureSQLiteDatabaseFile`, `MacOSVolumeInformationDatabaseFile` | Not covered: the Dock's picture, the sidebar, recent items of older versions, and what Spotlight and the volume keep of their own settings |
| `MacOSNetworkUsageSQLiteDatabaseFile` | Covered: `network_usage` |
| `MacOSRemoteDesktopAdministratorSystem`, `MacOSRemoteDesktopClientSystem`, `MacOSWirelessDiagnosticDataPersistentSQLiteDatabaseFile` | Not covered: network use, Wi-Fi diagnostics and remote desktop |
| `MacOSApplicationResourcesStringsPlistFile`, `MacOSCodeSignatureCodeResourcesPlistFile`, `MacOSContentsVersionPlistFile`, `MacOSGlobalPreferencesPlistFile`, `MacOSiTunesInterfaceBuilderDocumentPlistFile`, `MacOSKeyboardLayoutPlistFile`, `MacOSResourcesInfoStringsPlistFile`, `MacOSResourcesLocalizableStringsPlistFile`, `MacOSSystemPreferencesPlistFile`, `MacOSUserGlobalPreferencesPlistFile` | Not covered: preference files |
| `MacOSSystemConfigurationPreferencesPlistFile` | Covered: `dns_config`, for each network service in it |

Out of scope:

- **Whole folders of a user's files, and memory written to disk.**
  `MacOSApplicationsDirectory`, `MacOSUserApplicationSupportDirectory`,
  `MacOSUserDesktopDirectory`, `MacOSUserDocumentsDirectory`,
  `MacOSUserLibraryDirectory`, `MacOSUserMoviesDirectory`,
  `MacOSUserMusicDirectory`, `MacOSUserPicturesDirectory`,
  `MacOSUserPreferencesDirectory`, `MacOSUserPublicDirectory`,
  `UserDownloadsDirectory`, `UsersDirectory`, `MacOSSleepimageFile`,
  `MacOSSwapFile`.
