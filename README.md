<a name="top"></a>

<!-- PROJECT LOGO -->
![Forensickle: Endpoint Forensics Data Harvester](/images/svg/logo.svg)

## About The Project

**Forensickle** is an endpoint forensics data harvester for Windows, macOS and Linux. It gathers forensic artifacts from a machine, parses them into structured results, and writes everything into a single package that can be reviewed offline or sent to a server for analysis.

It is built for people who need forensic data without a forensics department: solo incident response consultants, small and midsize businesses, and organizations with no dedicated forensics staff.

Forensickle is a forensics tool only. It does not monitor endpoints, block threats, or replace an EDR or XDR product.

> **Status: early development.** On Windows the collector parses nearly every artifact it defines and produces verified packages today. macOS and Linux have their artifacts defined and only a few parsed, and the server side is a prototype. Expect things to change.

## Get Started Quick

Want to try it before reading about it? On a Windows machine, this takes you from nothing to a report in about ten minutes.

> **This is alpha software.** It is being tested, not released. It only reads from the machine it runs on, but run it on a machine you are free to experiment with, and expect rough edges. Windows is the platform that works today.

1. **Install Rust.** Get it from [rustup.rs](https://rustup.rs/) and accept the defaults. On Windows the installer also sets up the Microsoft C++ build tools if they are missing.
2. **Get the code.** Clone this repository, or download it as a zip and unpack it.
3. **Build it.** Open a command prompt in the folder you just got, then:
   ```
   cd agent
   cargo build --release
   ```
   The first build downloads what it needs and takes several minutes. Later builds are much quicker.
4. **Run a collection.** Open a command prompt **as administrator** (a collection needs administrator rights, and asks for them if started without), go back to the same `agent` folder, and run:
   ```
   target\release\forensickle-agent.exe collect --profile triage --output C:\forensickle-out --report
   ```
   `triage` is the quickest profile. `standard` and `full` gather more and take longer.
5. **Read the report.** When it finishes it names the package it wrote. Beside it, in `C:\forensickle-out`, is an HTML report: open that in any browser. No server and no internet connection are needed.

Prefer a window to a command line? Run `target\release\forensickle-agent.exe` with nothing after it, pick where the package goes and which profile to use, and press the button.

Two things to know before you share what it produces:

- **A package holds sensitive data.** Browser history, account names, event logs and more from the machine it ran on. Treat it as you would the machine itself.
- **Tell us what breaks.** Open an issue with what you ran and what happened. That is what an alpha is for.

The sections below say how it works, what it collects and how each artifact was checked.

## How It Works

- **Agent.** A single native program, written in [Rust](https://www.rust-lang.org/), that runs on the endpoint. It can run on its own from a command prompt, or (planned) as a managed agent that reports to a server.
- **Package.** Each run produces one zip file holding a manifest, the parsed results, a report, and any source files that were collected. Every source file is hashed. Inside the package each collected file is stored under its own name, in a folder named for the folder it came from, which keeps every name short enough for any program that opens zip files; the manifest records the full path each one had. The agent's `extract` command writes a package out with every file back at the path it had on the endpoint, so other forensic tools can be pointed at it.
- **Offline report.** Every package carries its own report, `report.html`. Open it from the zip in any browser, with no server and no internet connection, then point it at the package to read the entries. The window shows the report of any package: **View a Package...** on its first page, or **View Report** when a collection ends. It serves the report to a browser on the same machine, says how far it has got while it prepares, and needs no administrator rights to do so. For a small package the agent can also write one self-contained HTML file.
- **Tenant server.** (Prototype) Receives packages, verifies them against their manifest, and stores them per organization.
- **Registration server.** (Planned) Tells a new agent which tenant it belongs to and how to reach it.

## Design Principles

- **Small footprint.** The agent installs nothing and changes no setting on the endpoint. What it writes is the package, in the location you choose, with working files beside it that it removes when the collection ends, and a short-lived file in the temporary folder when it has to ask for administrator rights. Ctrl-C asks a collection to stop: it finishes the artifacts under way, writes a package of what it has, marked as stopped, and removes its working files. A second Ctrl-C, or ending the process, stops it where it stands and can leave its working files behind. It always leaves 1 GiB free on the drive it writes to, and stops before it would take the last of a drive's room.
- **Read once.** Each source file is read a single time. The hash, the preserved copy and the parsed results all come from the same bytes.
- **No dependence on Windows to read its own files.** Registry hives are parsed directly, with their transaction logs replayed, so the same parser runs on the endpoint or on a server.
- **Locked files included.** Files the operating system holds open, such as registry hives, are read directly from the volume. Such a read sees what is on the disk: what a program wrote in the last moments, and Windows still holds in memory, is not in it. The agent does not force it to the disk, because that would be a change to the endpoint.
- **Data on par with established tools.** Each artifact is compared, field by field and on the same machine, against established forensic tools before it is considered done. See [docs/PARITY.md](docs/PARITY.md).
- **Elevated runs only.** A collection always runs with administrator rights, and asks for them if started without. On macOS that is not enough by itself: the system keeps some files from every program, root included, until the person gives it Full Disk Access in System Settings (Privacy & Security). The agent checks for it when it starts, says so if it is missing, and opens that list on request. Give it to Forensickle, or to the terminal the agent is run from. A collection made without it goes on, and its manifest and report say so.

## Current State

| Area | State |
| --- | --- |
| Artifact definitions | 276 defined across Windows, macOS and Linux |
| Windows artifacts parsed on the endpoint | 230 of 237, listed by group below |
| macOS and Linux artifacts parsed | Process list, network connections, the hosts file, shell history and cron jobs, and on macOS the history of Chrome, Edge, Brave, Opera, Firefox and Safari, launch agents and daemons, installed applications, quarantine events, the permissions database, KnowledgeC, Biome, the install log, login items, known Wi-Fi networks, and what the browsers keep beside their history (cookies, sign-ins, extensions, bookmarks, sessions and form entries). The rest are collected and not yet parsed |
| Comparison with other tools | Each parsed Windows artifact is compared with Eric Zimmerman's tools, Velociraptor, Autopsy or more than one of them. Results are in [docs/PARITY.md](docs/PARITY.md), and what those tools read that Forensickle does not is in [docs/COVERAGE.md](docs/COVERAGE.md) |
| Collection speed | Artifacts are read side by side, and each drive's file table on its own physical disk. A full collection of the test machine, with two file tables, every folder's index on both drives and the whole registry, took 3 minutes 2 seconds (2026-12-04); most of that is reading the folders' indexes on its hard disk |
| Source file collection | Working, including locked files on Windows (NTFS) |
| Offline HTML report | Working |
| Tenant server | Prototype (package verification and storage) |
| Managed agent, registration server | Planned |

### Windows artifacts by group

| Group | Artifacts |
| --- | --- |
| Program Execution | Running processes' loaded modules, Prefetch, Amcache (files, programs, shortcuts, devices, drivers, Mare), Shimcache, Syscache, UserAssist, Background Activity Moderator, SRUM (application, network and energy use), Windows Timeline, RecentFileCache, PowerShell history, error reports, apps opened from Start's search, Sysinternals tools run, taskbar and jump list use, programs the compatibility features saw, the process list |
| File and Folder Activity | LNK files, jump lists, shellbags, recently used lists, typed paths, Explorer searches, Office recent and trusted documents, Adobe recent files, Notepad tabs and windows, Outlook data files, archiver history, what Windows' own applets opened, Sticky Notes, the Photos app's library, the Recycle Bin, the Windows Search index, thumbnail and icon caches, file associations, desktop icons and their places, Windows 10 task activity |
| File System | For every drive: the Master File Table, every folder's index (with names of deleted files), the change journal and its settings, the transaction log, the file permissions NTFS keeps and the boot sector; shadow copies |
| Web Activity | History of Chrome, Edge, Brave, Opera, Firefox and Internet Explorer, bookmarks, open and recently closed tabs, saved sign-ins (not decrypted), site pictures, address bar data, browser cookies, form entries, saved addresses, payment cards (numbers not read), media history and extensions, Edge's Collections and its own record of pages, typed URLs, Mark of the Web |
| AI Tools (experimental: checked on one install of each tool, and most of them only against a second reading by the same hand; see "The AI tool artifacts: how far each check is independent" in [docs/PARITY.md](docs/PARITY.md)) | Claude Code and Codex: every line of every session transcript (requests, replies, commands run, files changed), a summary of each session, the requests typed, and the sign-in files' presence and hash (their contents are not read). Besides the transcripts: Codex's own record of each session and turn and its program log, and from Claude Code the copy it keeps of each file before changing it, the tool output it keeps whole, the sessions it has running, its notes, plans, helpers and connector logs. Codex's turn items, session names and sandbox logs. The Claude desktop app's agent sessions, logs, scheduled tasks and pending uploads, and the copies it caches of its ordinary conversations, message by message, with those it recorded as deleted. On request only, a copy of the disk its agent sessions work on. Ollama's conversations, prompt history, settings, models fetched and logs. Antigravity CLI's conversations step by step, prompt history, step outputs, logs, accounts and trusted folders. Grok Build's (formerly Cursor's) agent transcripts, conversations and messages, tool outputs, AI-written code and workspaces. GitHub Copilot CLI's events, sessions, checkpoints, task lists, session index and logs |
| Cloud Storage | OneDrive logs and synced files, Google Drive |
| Remote Access | Remote desktop connections and bitmap cache, TeamViewer, AnyDesk, PuTTY and WinSCP, User Access Logging |
| Network | Network connections, network interfaces as they stand, shares, DNS cache, ARP cache, sessions, network history, network interfaces and adapters, port forwarding rules, mapped drives, firewall rules, the hosts file, the certificate download cache (certutil), Adobe trusted sites, Ares file sharing |
| External Devices | USB devices, USB storage, SCSI disks (NVMe, SATA and enclosures), software-enumerated devices, Bluetooth devices, device interfaces, mounted devices, portable devices, mount points, the labels drive letters have had, what Phone Link copied from a phone (messages, contacts, notifications, photos, apps, SIMs) |
| Persistence | Autostart registry keys, services and drivers, scheduled tasks from their files and from the registry, startup folders, shim databases, BITS jobs, WMI, programs started in place of others (debuggers, exit monitors, cmd.exe AutoRun, App Paths), taskbar pins |
| System and Software | System information, local accounts and groups, user profiles, security settings, installed software, partition tables, physical disks, BitLocker's state and policy, certificate stores, Windows Installer products, packaged apps and their settings, notifications and the apps that raise them, Windows Update's history, environment variables, loaded drivers, handles, the whole registry of the machine and of each user |
| Logs | Windows event logs with their messages, Defender logs and quarantine, IIS logs, the firewall log, the servicing logs (CBS and DISM), the audit policy, the Diagnostic Data Viewer's events, whether each log and its providers are switched on |

### What a package can give away

A package is evidence, and it holds what the machine held. Handle it as you would an image of the disk.

- **Saved sign-ins.** The agent does not decrypt saved passwords, cookies or payment cards, and its results give them by presence or length only. A package that keeps source files still holds the browsers' own databases, as they were. With the keys Windows protects them with (`dpapi_keys`) and the user's password, the passwords in them can be recovered. The full profile collects those keys with everything else, and any profile can name them. A package that holds both should be guarded accordingly.
- **Cookies, form entries and clipboard text** are given as stored. They can include live session tokens and things a person typed once.
- **Records of AI tools** give requests, replies, commands and their output whole. A key or password typed into a command, or printed by one, is in the results. The copies an assistant keeps of files it edited are kept too, and can include a settings file with keys in it.
- **Nothing is held back.** Where there is a file, the agent can parse it, keep a copy of it, or both, and its results give what the file says. That includes the sign-in files of AI tools, Claude Code's settings files, the Claude desktop app's session files, the database where Grok Build keeps its conversations beside its keys, and the account files of Antigravity: the results give them whole, live keys and tokens among them, and a package that keeps sources holds the files. The only artifacts with no source to keep are those read from the running system, such as the process list, which are written to no file. One source is taken only when asked for, because of its size: the disk the Claude desktop app's agent sessions work on, which is gigabytes. No built-in profile includes it; name it in a config file or tick it in the window and it is collected like any other.

### Opening and extracting a package

A package is an ordinary zip file and opens in any program that reads them. Its layout:

- `manifest.json`, `collection.log` and `report.html` at the top.
- `results/`, one file for each parsed artifact.
- `sources/<folder>/<file name>`, the collected files. `<folder>` is the first sixteen hexadecimal digits of the SHA-256 of the path of the folder the file was in, written with `/` between its parts, the drive as its letter alone, and in small letters for a Windows endpoint (`C:\Windows\System32\config` is hashed as `c/windows/system32/config`). Files that sat together on the endpoint sit together in the package: a registry hive beside its logs, a database beside its journal.

The folders are named this way because paths on an endpoint are often longer than the 260 characters many Windows programs accept, and a package that mirrored those paths could not be opened in full by them. To get the original layout back, use the agent:

```
forensickle-agent extract <package> --to D:\case
```

This writes every source to `sources\<drive>\<original path>` under the folder you name, however long the path, hashes each file as it is written, and tells you if any does not match the SHA-256 the manifest records. Each file is then given the modified and accessed times it had on the endpoint, and on Windows its created time, as the manifest records them, so a tool that shows file times shows the endpoint's and not the time of extracting. The time a file's record last changed cannot be set by a program; it is in the manifest. Extract to a short path: the tools you run afterwards may have limits of their own.

## Getting Started

The short version is [Get Started Quick](#get-started-quick), above. In more detail: you need a current [Rust toolchain](https://rustup.rs/) (run `rustup update` if the build asks for a newer one). Python 3 is needed only for the demo, the comparison tools and the prototype server.

```
cd agent
cargo build --release
```

The program is written to `agent/target/release/forensickle-agent` (`forensickle-agent.exe` on Windows).

For a build with the command line only and no window, add `--no-default-features`.

## Usage

Start the program with no command and it opens a window: choose where the package goes, pick a profile (or tick the artifacts yourself), watch the collection run, then open the report.

```
forensickle-agent
```

Everything the window does is also a command, for scripts and remote sessions:

```
forensickle-agent list                     List the artifacts available on this platform
forensickle-agent profile triage           Print a collection profile you can edit
forensickle-agent collect --profile triage --output <folder> --report
                                           Run a collection, write the package and its report
forensickle-agent view <package> --open    Show the report for an existing package. For a very
                                           large one it builds an index in the temporary folder
                                           and removes it on closing; --keep-index keeps it
forensickle-agent extract <package> --to <folder>
                                           Write a package out as files, each source back at the
                                           path it had, and check every one against its hash
forensickle-agent identity                 Show how this machine identifies itself
```

To see a whole run from collection to server, including the report:

```
python demo/demo.py
```

## Repository Layout

| Path | Contents |
| --- | --- |
| `agent/` | The Rust agent |
| `forensickle/registry/` | Artifact definitions |
| `server/tenant/` | Prototype tenant server |
| `parity/` | Tools that compare Forensickle's results against other forensic tools |
| `demo/` | End-to-end demonstration |
| `docs/` | [Architecture](docs/ARCHITECTURE.md), [parity](docs/PARITY.md) and [coverage](docs/COVERAGE.md) notes, and the [known issues](docs/KNOWN_ISSUES.md) |
| `images/` | The logo and icons, used by the agent's window and this page |
| `legacy/` | The original Python prototype |

The original Python prototype (a desktop app and collectors for Windows, macOS and Linux) is in `legacy/`. The Rust agent has replaced its Windows collector; its macOS and Linux collectors are kept until they are ported.

## License

Forensickle is free software, distributed under the GNU Affero General Public License, version 3 only (AGPL-3.0-only). You may use, study, change and share it under that license; if you distribute it, or let others use a changed version over a network, you must make the source of your version available under the same license. See [`LICENSE`](LICENSE) for the full terms.

Copyright (C) 2023-2026 Finnoybu IP, LLC.

Contributions are welcome under the terms in [`CONTRIBUTING.md`](CONTRIBUTING.md).

***
[[top]]

<!-- Relative Links -->
[top]: #top
