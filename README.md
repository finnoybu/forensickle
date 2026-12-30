<a name="top"></a>

<!-- PROJECT LOGO -->
![Forensickle: Endpoint Forensics Data Harvester](/images/svg/logo.svg)

## About The Project

**Forensickle** is an endpoint forensics data harvester for Windows, macOS and Linux. It gathers forensic artifacts from a machine, parses them into structured results, and writes everything into a single package that can be reviewed offline or sent to a server for analysis.

It is built for people who need forensic data without a forensics department: solo incident response consultants, small and midsize businesses, and organizations with no dedicated forensics staff.

Forensickle is a forensics tool only. It does not monitor endpoints, block threats, or replace an EDR or XDR product.

> **Where it stands.** On Windows it parses 265 of the 271 artifacts it defines, each compared with Eric Zimmerman's tools, Velociraptor or Autopsy where one of them reads the same thing (see `docs/PARITY.md`). On macOS it parses 225 of the 227 artifacts it defines. It has been run on macOS 12 to 27, on Apple silicon and on Intel (two Macs, and virtual machines of macOS 13, 14, 15 and 26), and checked against mac_apt, osquery and Velociraptor, and the unified log against Apple's own command. Where each artifact is kept was checked on every one of those versions (see `docs/COVERAGE_MACOS.md`). On Linux it parses 190 of the 191 artifacts it defines, checked on Debian, Ubuntu, Rocky Linux, CentOS, Fedora and openSUSE against the systems' own commands and other tools (see `docs/PARITY.md`), with what four other tools read listed in `docs/COVERAGE_LINUX.md`. The server side is a prototype.

## Get Started Quick

Want to try it before reading about it? On a Windows machine, this takes you from nothing to a report in about ten minutes. For a Mac, see [On a Mac](#on-a-mac) below, and for Linux, [On Linux](#on-linux).

> **It only reads.** A collection changes nothing on the machine it runs on: it writes the package where you choose, with working files beside it that it removes when it ends (see [Design Principles](#design-principles)).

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
   target\release\forensickle-agent.exe collect --profile triage --output C:\forensickle-out
   ```
   `triage` is the quickest profile. `standard` and `full` gather more and take longer.
5. **Read the report.** When it finishes it names the package it wrote. Run `target\release\forensickle-agent.exe view <package>` with that name, and it writes an HTML report beside the package: open that in any browser. No internet connection is needed. (A large package is shown to your browser by the program itself instead.)

Prefer a window to a command line? Run `target\release\forensickle-agent.exe` with nothing after it, pick where the package goes and which profile to use, and press the button.

### On a Mac

The steps are the same with two differences: the program is best run as an application, and macOS has to be told it may read the disk.

1. **Install Rust and get the code**, as above. Apple's command line tools are needed too; macOS offers to install them the first time they are asked for.
2. **Build the application.** In Terminal, from the folder you got:
   ```
   agent/macos/bundle.sh
   ```
   This builds the agent and writes `agent/target/release/Forensickle.app`. Add `--universal` for one application that runs on both Apple silicon and Intel Macs.
3. **Give it Full Disk Access.** Open Forensickle. If it says Full Disk Access is missing, let it open System Settings (Privacy & Security, Full Disk Access), switch Forensickle on there, then quit and reopen it. Without it macOS keeps much of what matters from every program, the administrator included; a collection still runs, and says what it could not read.
4. **Run a collection.** Pick where the package goes and a profile, and press the button. Triage is the quickest. Standard adds browser history, applications, text logs and devices. Full adds the unified log, the record of changed files, a list of every file, messages, mail and the AI tools, and is the only one that also keeps a copy of the files it read. macOS asks for an administrator's password, because a collection runs with administrator rights.
5. **Read the report**, as above.

The application is signed for the Mac that built it only. Sent to another Mac it will not open until the person there allows it (Privacy & Security, Open Anyway). If your keychain holds a Developer ID Application certificate, the script signs with that instead: macOS then knows each build as the same program, so Full Disk Access given once stays given. With `--notarize` it is then sent to Apple to be notarized, which is what lets another Mac open it without being told to; that needs credentials of your own kept in the keychain first (the script says how). From a command line, the same collection is `sudo agent/target/release/forensickle-agent collect --profile triage --output ~/forensickle-out`, with Full Disk Access given to the terminal it is run from.

### On Linux

The standard Linux build is one file with everything it needs inside it. Build it once, on any Linux machine you like, and copy it to the machines you collect from, older ones included.

1. **Install Rust and get the code**, as above, then add what a self-contained build needs (on Debian or Ubuntu):
   ```
   sudo apt install musl-tools
   rustup target add x86_64-unknown-linux-musl
   ```
   That is for a machine with an Intel or AMD processor (x86_64). On one with an ARM processor (ARM64), write `aarch64` wherever these steps say `x86_64`: the build names its file for the processor it was built on, and a file built for one does not run on the other.
2. **Build it.** From the folder you got:
   ```
   agent/linux/build.sh
   ```
   This writes `agent/target/release/forensickle-linux-x86_64` and says its SHA-256.
3. **Run a collection**, on that machine or on one you copied the file to:
   ```
   sudo ./forensickle-linux-x86_64 collect --profile triage --output ~/forensickle-out
   ```
   `triage` has processes, connections, accounts, sign-ins, sudo, shell history, SSH keys and settings, firewall and audit rules, and everything that starts by itself. `standard` adds the journal and logs, packages, browser history and extensions, trash, thumbnails and crashes, open files, the containers of Docker, Podman, containerd and Kubernetes, and virtual machines. `full` adds the AI tools, the files sign-ins and keys are kept in, the rest of what the browsers keep (cookies, saved sign-ins, form entries, tabs, caches), the objects a Kubernetes cluster stores (its secrets among them) and a list of every file, and is the only one that also keeps a copy of the files it read.
4. **Read the report.** When it finishes it names the package it wrote. This writes the report beside it, as an HTML file to open in any browser:
   ```
   sudo ./forensickle-linux-x86_64 view <package>
   ```
   A large package is shown by the program itself instead, to a browser on the same machine. To read one from a machine with no browser, copy the package to one that has.

It builds and runs on x86_64 and on ARM64. On x86_64 it has been run on Debian 13, Ubuntu 24.04 and 26.04, Rocky Linux 8, 9 and 10, CentOS 7, Fedora 45 and openSUSE Leap 15.6, and on ARM64 on Ubuntu 26.04, beside the same release on x86_64 (see `docs/PARITY.md`). It is for the command line and has no window.

**With a window.** On a Linux desktop Forensickle has the same window as on Windows and on a Mac: tick what to collect, press the button, read the report. That is a second build, since a self-contained file cannot load what a desktop draws with:

```
agent/linux/desktop.sh
```

This writes one file, `agent/target/release/forensickle-desktop-x86_64` (`-aarch64` on ARM64). Like the other builds it is not installed: copy it to the machine, or to media you bring to it, and start it from where it is, from the file manager or a terminal. It asks for your password through the desktop's own dialog, since collecting needs root rights; refuse and the window still opens, to read a package collected elsewhere. A collection is written beside the program unless you choose another folder. It needs a C library at least as new as that of the machine that built it, so build it on the oldest system it has to run on, and a desktop on Wayland or X11 with `pkexec`, which the common ones have. It has been run on Ubuntu 26.04 with GNOME on Wayland.

Two things to know:

- **A package holds sensitive data.** Browser history, account names, event logs and more from the machine it ran on. Treat it as you would the machine itself.
- **Report a problem** by opening an issue with what you ran and what happened.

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
| Artifact definitions | 443 defined across Windows, macOS and Linux |
| Windows artifacts parsed on the endpoint | 265 of 271, listed by group below |
| macOS artifacts parsed on the endpoint | 225 of 227, listed by group below. The rest are collected and not yet parsed |
| Linux artifacts parsed on the endpoint | 190 of 191, listed by group below. The other is collected and not yet parsed |
| Comparison with other tools | Each parsed Windows artifact is compared with Eric Zimmerman's tools, Velociraptor, Autopsy or more than one of them, but one: Thunderbird's mail is read on Windows and macOS by the reader checked on Linux, and has not yet been compared on either. On macOS, each artifact another tool reads is compared with mac_apt, osquery or Velociraptor, and the unified log with Apple's `log show`; the three were run beside the agent on macOS 14, 15, 26 and 27. On Linux, artifacts are compared with Velociraptor, Hindsight and SQLECmd where they read the same thing, and otherwise with the system's own commands (`journalctl`, `dpkg-query`, `rpm`, `docker inspect`, `kubectl` and the like). Results are in [docs/PARITY.md](docs/PARITY.md). What other tools read that Forensickle does not is in [docs/COVERAGE.md](docs/COVERAGE.md) for Windows, in [docs/COVERAGE_MACOS.md](docs/COVERAGE_MACOS.md) for eight macOS tools and collections, and in [docs/COVERAGE_LINUX.md](docs/COVERAGE_LINUX.md) for four Linux ones |
| Collection speed | Artifacts are read side by side, and each drive's file table on its own physical disk. A full collection of the Windows test machine, with two file tables, every folder's index on both drives and the whole registry, took 3 minutes 2 seconds (2026-12-04); most of that is reading the folders' indexes on its hard disk. A full collection of the macOS 27 test Mac took 95 seconds (2026-12-21), and of a lightly used macOS 13 to 26 in a virtual machine between half a minute and a minute and a half |
| Source file collection | Working, including locked files on Windows (NTFS). On macOS it needs Full Disk Access, and two folders macOS keeps from every program even then (the machine's KnowledgeC and, from macOS 27, each user's permissions database) are reported as not read. An artifact macOS keeps every source of is reported as kept by macOS and not as an error: it is there, and only an image of the disk has it. That is so of network use, Screen Time and the Quick Look thumbnail cache on every version tried while System Integrity Protection is on, and of the built-in malware protection's events on macOS 14 and 15; with that protection off they are read |
| Offline HTML report | Working |
| Tenant server | Prototype (package verification and storage) |
| Managed agent, registration server | Planned |

### Windows artifacts by group

| Group | Artifacts |
| --- | --- |
| Program Execution | Running processes' loaded modules and environment variables, Prefetch, Amcache (files, programs, shortcuts, devices, drivers, Mare), Shimcache, Syscache, UserAssist, Background Activity Moderator, SRUM (application, network and energy use), Windows Timeline, RecentFileCache, the cache of translated code on Windows for ARM, PowerShell history and the modules PowerShell has cached, error reports, the macros Office documents hold, apps opened from Start's search, Sysinternals tools run, taskbar and jump list use, programs the compatibility features saw, the process list, what was typed into Vim, Python, Node and the database clients, and into the `less` pager |
| File and Folder Activity | LNK files, jump lists, shellbags, recently used lists, typed paths, Explorer searches, Office recent and trusted documents, Adobe recent files, Notepad tabs and windows, Outlook data files, Thunderbird's mail message by message, archiver history, what Windows' own applets opened, Sticky Notes, the Photos app's library, the Recycle Bin, the Windows Search index, thumbnail and icon caches, file associations, desktop icons and their places, Windows 10 task activity, the files and folders Visual Studio Code (and the editors built from it) and LibreOffice remember |
| File System | For every drive: the Master File Table, every folder's index (with names of deleted files), the change journal and its settings, the transaction log, the file permissions NTFS keeps and the boot sector; shadow copies, and the registry, event logs, usage database and prefetch files as they were in each |
| Web Activity | History of Chrome, Edge, Brave, Opera, Firefox and Internet Explorer, bookmarks, open and recently closed tabs, saved sign-ins (not decrypted), site pictures, address bar data, browser cookies, session storage (what open tabs' pages kept), local storage and IndexedDB (what sites kept on the machine, with earlier values still held), form entries, saved addresses, payment cards (numbers not read), media history and extensions, Edge's Collections and its own record of pages, typed URLs, Mark of the Web, and the browsers' caches: what each fetched, for which site, when and what the server answered |
| AI Tools (experimental: checked on one install of each tool, and most of them only against a second reading by the same hand; see "The AI tool artifacts: how far each check is independent" in [docs/PARITY.md](docs/PARITY.md)) | Claude Code and Codex: every line of every session transcript (requests, replies, commands run, files changed), a summary of each session, the requests typed, and the sign-in files' presence and hash (their contents are not read). Besides the transcripts: Codex's own record of each session and turn and its program log, and from Claude Code the copy it keeps of each file before changing it, the tool output it keeps whole, the sessions it has running, its notes, plans, helpers and connector logs. Codex's turn items, session names and sandbox logs. The Claude desktop app's agent sessions, logs, scheduled tasks and pending uploads, and the copies it caches of its ordinary conversations, message by message, with those it recorded as deleted. On request only, a copy of the disk its agent sessions work on. Ollama's conversations, prompt history, settings, models fetched and logs. Claude Code and Ollama are read on Linux too. Antigravity CLI's conversations step by step, prompt history, step outputs, logs, accounts and trusted folders. Grok Build's (formerly Cursor's) agent transcripts, conversations and messages, tool outputs, AI-written code and workspaces. GitHub Copilot CLI's events, sessions, checkpoints, task lists, session index and logs. The skill packages Claude Code, Codex, Cursor and Copilot load, each whole with its hash |
| Cloud Storage | OneDrive logs and synced files, Google Drive |
| Remote Access | Remote desktop connections and bitmap cache, TeamViewer, AnyDesk, PuTTY and WinSCP, User Access Logging; OpenSSH: the server's and each person's settings, the keys that may sign in, the hosts each person has connected to, the keys each person holds and the machine's own; the sign-in files of command-line tools for cloud services, clusters, registries and code hosting; tunnels that open the machine from the inside (ngrok, Cloudflare's cloudflared, Tailscale, ZeroTier, and WireGuard's log of each tunnel and the peers it reached); RustDesk, NoMachine and MeshCentral's agent, with the server each answers to and their logs; the logs of AWS's and Azure's agents |
| Network | Network connections, network interfaces as they stand, the routing table, shares, DNS cache, ARP cache, sessions, network history, network interfaces and adapters, port forwarding rules, mapped drives, firewall rules, the hosts file, the certificate download cache (certutil), Adobe trusted sites, Ares file sharing |
| External Devices | USB devices, USB storage, SCSI disks (NVMe, SATA and enclosures), software-enumerated devices, Bluetooth devices, device interfaces, mounted devices, portable devices, mount points, the labels drive letters have had, what Phone Link copied from a phone (messages, contacts, notifications, photos, apps, SIMs) |
| Persistence | Autostart registry keys, services and drivers, scheduled tasks from their files and from the registry, startup folders, PowerShell profile scripts, shim databases, BITS jobs, WMI subscriptions (from the running system, and from the repository files with what was deleted), programs started in place of others (debuggers, exit monitors, cmd.exe AutoRun, App Paths), taskbar pins, Git's settings and hooks, the extensions of Visual Studio Code and the editors built on it |
| System and Software | System information, local accounts and groups, user profiles, security settings, installed software, partition tables, physical disks, BitLocker's state and policy, certificate stores, Windows Installer products, packaged apps and their settings, notifications and the apps that raise them, Windows Update's history, environment variables, loaded drivers, handles, the whole registry of the machine and of each user, the printers set up (those a Remote Desktop client lent among them) and the print jobs left in the spool folder; the virtual machines VMware Workstation and VirtualBox keep, with what each could reach and when each ran; Docker's Windows containers, with how each ran and what each wrote |
| Logs | Windows event logs with their messages, Defender logs and quarantine, IIS logs, the logs of Apache, nginx and Tomcat, of MySQL, MariaDB and PostgreSQL, the firewall log, the servicing logs (CBS and DISM), the audit policy, the Diagnostic Data Viewer's events, whether each log and its providers are switched on |

### macOS artifacts by group

| Group | Artifacts |
| --- | --- |
| Program Execution | Biome (what was in front, used and shown, record by record, with the values of some 30 streams named, and what was removed and by which program), KnowledgeC, shell history (zsh, bash, fish and Terminal's own for each window), the process list, the applications each signed-in person has running and which is in front, Core Analytics (the system's counts of events by program and result, over a day or a week), the execution policy database (each program macOS assessed before letting it run, measured, or noted the origin of), the tickets of notarized programs, and the reports macOS writes when a program crashes, hangs or is stopped. Screen Time's count of the time spent in each program, and what the built-in malware protection noted programs doing. The power log: every program started and ended, the application in front, each sleep and wake, and what each program sent and received. The reports the malware protection wrote for the person on older versions of macOS, with what was found and what the person chose. What was on the screen in each Terminal window when Terminal was last left, every line of each tab. What was searched for and run from the less pager. What was typed into vim, Python and the database clients, kept in their own history files. |
| File and Folder Activity | Recent items: the documents, applications and servers opened lately, each application's own recent documents, and what is pinned in the Finder, with the path, the volume and when the file was made, and whether it is still there. Spotlight shortcuts: what was typed into Spotlight and the result picked for it, with when. `.DS_Store` files: the names the Finder kept something for in a folder, which outlast the files, and for the Trash where each thing was put there from, what is in each person's Dock, the places Finder remembers (folders opened, paths typed, where files were moved), Messages (each message with who it was with and what was sent with it, and what was done to it afterwards: when it was edited, with each wording it has had, taken back, or put in Recently Deleted; what it answers, and the tapbacks on it), call history, Notes, the notifications shown, Mail's index of messages and Thunderbird's mail message by message, and the links made to FaceTime calls. The files and folders each Microsoft Office program was let open, and the settings Office keeps, its recent documents among them. The files that carry a note of where they were downloaded from. The windows each application had open. The system's own record of who was in touch with whom and through which application (each message, call, mail or share with its direction, times, sender, recipients and attachments, and each person with how often and when), kept for the suggestions it makes. The files a person has had Quick Look make a thumbnail of, with how often and when last. Siri sessions on a current macOS: each thing said by the person and by the assistant, with the words and when, and the files a session made. The sums done in Calculator, with what each came to and when. What LibreOffice and Visual Studio Code (and the editors built from it) remember of the files and folders a person worked on. |
| File System | The record the system keeps of what changed on the volume (FSEvents): each file or folder created, removed, renamed or modified. The earlier versions of documents the system has kept. What is in each Trash. The snapshots each volume holds. The Spotlight store: what the system's search knows of every file on the volume, and of what each person's programs gave it, with names, kinds, sizes, dates, how often and when a file was opened and where it was downloaded from. Every file, folder and link on the machine's own volumes, with its times, owner, permissions and flags, and a hash of every program among them, in the full profile |
| Web Activity | History of Chrome, Edge, Brave, Opera, Vivaldi, Firefox and Safari with Safari's downloads, bookmarks, open and recently closed tabs, saved sign-ins (not decrypted), site pictures, address bar data, browser cookies, session storage (what open tabs' pages kept), local storage and IndexedDB (what sites kept on the machine, with earlier values still held), form entries, saved addresses, payment cards (numbers not read), media history and extensions, Edge's Collections and its own record of pages, quarantine events. What Chrome, Edge, Brave, Opera, Arc, Vivaldi and Firefox hold in their caches: each thing's address, the site it was fetched for, when, the server's answer, its kind, size and hash. The cached pages and pictures themselves are not copied. From Safari, besides its history: cookies, bookmarks and the reading list, closed tabs and windows, tab groups, tabs open on the person's other devices, extensions, site pictures and the sites of its start page. Safari keeps saved sign-ins, addresses and cards in the keychain, which is not opened |
| AI Tools (experimental, as on Windows) | The same artifacts as on Windows, listed in the table above, from the folders the tools use on a Mac. All seven tools were checked on the test Mac after a short session or two in each, which is less than the Windows check; a few artifacts had nothing to read there (see [docs/COVERAGE_MACOS.md](docs/COVERAGE_MACOS.md)). The skills installed for the coding agents. |
| Cloud Storage | OneDrive's logs and its record of synced files, Google Drive: by the parsers written for Windows, on made-up data only so far. Dropbox's files are kept and not read |
| Persistence | The kernel extensions someone was asked to allow, launch agents and daemons, login items and background tasks as macOS lists them, Automator's quick actions, folder actions and workflows with the commands they run, cron jobs, at jobs, what launchd was told to load or not whatever a job's own file says, system extensions, kernel extensions installed beside macOS's own, authorization plugins and the authorization database (the rule for each right, with the plugins asked at sign-in), scripting additions, event monitor rules, who may use sudo, the modules asked at each sign-in (PAM), and the helper tools applications installed to run as root, and startup items. The programs listening to the keyboard and mouse. What launchd holds and is running now, with the file each service was loaded from. The programs that run as their owner whoever starts them. Git's settings and hooks, for the machine, each person and each repository, and the extensions of VS Code and the editors built on it. |
| System and Software | What the Mac says of itself (version, model, when it started, time zone), its accounts and groups, the mounted volumes, every file each process has open and every file it has mapped into its memory (its program, its libraries, the data it reads as memory), the environment variables each process was started with, the kernel extensions loaded, whether System Integrity Protection, Gatekeeper and FileVault are on, the APFS volumes, the last program Gatekeeper refused, the settings an organisation manages, each user's last use of sudo, Gatekeeper's rules with those someone added, the malware definitions XProtect has (their version, families and rules), who is signed in and the sessions since the machine started (utmpx), the login window's settings with its login and logout hooks, installed applications with package receipts and the install history, the permissions database (TCC), which programs asked where the Mac is, who may use each keychain item, the printers and what was printed, environment variables as the shells' start-up files and the search path's lists set them. What Homebrew, MacPorts, npm and Python's installer put on the Mac. Also the internet accounts set up on the Mac, and the sign-ins, sign-outs and starts of about the last year. Three lists of the applications on the Mac beside the installed ones: what Launch Services has registered for each person signed in (every application it knows, with its path, signing team, version and when it was registered, what each claims to open by kind of document and address scheme, the handlers a person chose, the volumes and disk images applications were registered from, and the plugins), which remembers an application after it is gone; what Launchpad shows each person, by page and folder; and the applications Spotlight will offer each person. Who signed each application and privileged helper tool, with the certificate chain, the identifier, the code's hash and when it was signed, and whether the signature still holds against the program on disk. What each sandboxed program may do, from the record kept beside its container: its entitlements, and the paths let through to it. How the Mac looks accounts up and which directory it is joined to. What the Apple account has been used to sign in to, with the address made for each developer, and every device on the same account. The virtual machines VMware Fusion and VirtualBox keep: what each was given, the folders of the Mac it could reach, its snapshots, the port its screen is shown on, and when it ran. |
| Network | Network connections, the interfaces with their addresses, the neighbours lately spoken to (ARP and IPv6), the routes, the name servers set and those in effect, each network service's settings, the DHCP leases the Mac was given, how much each program sent and received, the application firewall and the packet filter's rules, the folders shared from the Mac and served over NFS, the hosts file, the Wi-Fi networks the Mac has joined, with each access point and where macOS took the Mac to be. The addresses each application fetched and kept in its cache. Each time the Mac joined or left a Wi-Fi network, as the system's intelligence noted it. |
| Remote Access | SSH: the server's and each person's settings, the keys that may sign in and the host keys kept, each with its fingerprint; the settings of screen sharing and remote management, and which sharing services are on and whether the screen locks; the public keys each person holds; AnyDesk's and TeamViewer's connections and logs. The Mac's own SSH host keys. The files command-line tools keep sign-ins and keys in (AWS, Kubernetes, Docker, npm, the GitHub CLI and the like), in the full profile. Tunnels that open the Mac from the inside (ngrok, cloudflared and ZeroTier) and RustDesk's settings, identity and logs. |
| External Devices | The USB devices attached, the Bluetooth devices the Mac is paired with or has seen, the backups of phones and tablets it keeps, and the disk images attached now |
| Logs | The install log, with the steps of each install named. The older Apple System Log and the text system log. The unified log: every record with its message put together from the wording and the values, its time, process, sending library, subsystem and category, activities, signposts and what was lost. On current versions of macOS its records are compressed in a way only the system's own decoder reads, so it is parsed on the Mac itself. The access and error logs of the Apache that comes with macOS and of nginx, and the logs of MySQL, PostgreSQL, MongoDB and Redis, where Homebrew installed them |

The keychains are read for what they hold and never for the secrets: each item's name, account, service and dates where the keychain keeps them in the clear, and for the newer keychain database the group of programs an item belongs to, its dates and how it is protected. Who may use each item of the older keychains is read too: the programs listed for it, and whether any other has to ask.

### Linux artifacts by group

| Group | Artifacts |
| --- | --- |
| Program Execution | The process list, with the environment variables each process was started with and the files mapped into its memory, deleted and memory-only ones marked. Shell history, and what other programs keep of what was typed: vim's and Neovim's history, registers and marks, the database clients', Python's and Node's lines, the sites wget reached, and less's searches, with nano's searches and file positions and what was typed into PHP, Ruby and MongoDB's shell. The programs that crashed, from systemd-coredump's cores and Ubuntu's apport reports: the signal, the address faulted at or who sent the signal, the command line and every file the program had mapped. The sessions sudo recorded, with who ran what as whom, what was typed and what the screen showed. On a GNOME desktop, the programs used with when each was last in front, and when someone was at the desktop and when away |
| File and Folder Activity | The desktop's trash, GTK's list of recently used files and GNOME Text Editor's own, the thumbnails kept of files shown, deleted ones included, and the files each Docker and Podman container added, changed or deleted over its image, Thunderbird's mail message by message with removed messages still in a folder's file, the `locate` database's name of every file as of its last daily rebuild (files removed since among them). What the desktop notes about files a person handled, its search index with each file's times and the start of each document's text, and the files and folders LibreOffice and Visual Studio Code remember |
| File System | Every file, folder and link on the machine's own volumes, with its times, owner, permissions, immutable and append-only flags and capabilities, and a hash of every program among them, in the full profile. Every file the machine starts from, in `/boot` and on the EFI System Partition, each hashed |
| External Devices | The USB devices attached at the moment of collection, with what each says it is, its serial number and the driver it was given. The Bluetooth devices BlueZ keeps a record of, paired or only seen, with whether each is trusted or blocked and which keys are held for it (the keys are not given) |
| Cloud Storage | Dropbox's client databases, collected and not yet parsed |
| Web Activity | History of Chrome (Chromium too), Edge, Firefox, Brave, Opera and Vivaldi, snap and flatpak installs included. The browsers' cookies, saved sign-ins, form entries, addresses and cards, bookmarks, extensions, site pictures, open and recently closed tabs, address-bar suggestions and caches, the Chromium browsers' session storage (what open tabs' pages kept), their local storage and IndexedDB (what sites kept on the machine, with earlier values still held), and Edge's collections and its other records of pages |
| AI Tools (experimental, as on Windows) | Claude Code (its transcripts, sessions, prompt history, file copies, tool output, running sessions, notes, plans, helpers, settings snapshots and connector logs), Codex and the Copilot CLI (their sessions, events, prompt history and logs), Ollama's prompt history and models, and the AI tools' sign-in files. On Linux, Ollama runs as a service that writes its log to the journal, and its desktop app, which keeps conversations and settings, does not exist. Grok Build (formerly Cursor) and Antigravity CLI as on Windows and macOS; on Linux, Antigravity was checked on a real conversation, and Grok Build on an account it would not answer, so its replies and tool output are read there by the reader checked on the other two systems |
| Remote Access | SSH: the server's and each person's settings, authorized keys and known hosts, each person's public keys, and the machine's own host keys, each with its fingerprint. AnyDesk's trace files. Tunnels that open the machine from the inside: ngrok, Cloudflare's cloudflared, Tailscale and VS Code's Remote Tunnels, with the account each is tied to and what it exposes. The commands AWS's and Azure's agents were sent from the cloud, with their output, and the agents' logs. The files command-line tools keep sign-ins and keys in: the cloud tools (AWS, gcloud, Azure), kubectl, Docker's and Podman's registries, Git, `.netrc`, npm, PyPI, Cargo, the GitHub CLI, Terraform, rclone and GnuPG. VNC servers' settings, start-up scripts and passwords (decoded), with the connections and failed sign-ins they logged. WireGuard's and ZeroTier's settings among the tunnels, and the remote desktop tools RustDesk, MeshCentral's agent and NoMachine: their settings, the machines they are paired with and the sessions they logged. TeamViewer's logs and connection lists |
| Network | Network connections, the Unix, packet and raw sockets open with the processes holding them, the connections the kernel's firewall is tracking (closed ones among them), the network interfaces with their addresses, the ARP and neighbour table, the routing table, the hosts file, where the machine looks for names, the networks it has joined and the leases DHCP gave it, the firewall rules in force in the kernel and those it loads as it starts (iptables, nftables, firewalld and ufw), the folders served over NFS, and what Samba shares: each section of its settings and each share a user made |
| Persistence | systemd services, the sockets and paths that start them, the mount, target and slice units beside them, and timers; cron jobs and jobs queued with `at`; init scripts and their runlevel links; libraries preloaded into every program; the shells' start-up files and those sshd runs at each sign-in; the programs a desktop session starts; the static pods a Kubernetes node runs and the manifests k3s and RKE2 apply at each start, with the kubelet's own settings (who may ask it to run things); the interpreters the kernel runs files with (binfmt_misc); udev's rules and the programs they run as devices appear; the scripts network tools run as an interface comes up or goes down; what cloud-init was given and runs; the extensions of VS Code, its forks and its remote servers; the skills AI coding agents load; what the initramfs is built from (dracut, initramfs-tools and mkinitcpio settings and hooks, each hashed); the eBPF programs loaded, with their maps, links, pins and holders; the hooks in the running kernel (ftrace, kprobes and uprobes) and modules whose code is there but which the module lists do not show; the modules asked at each sign-in (PAM); who may use sudo; and the commands and plugins package managers run around each install or update. Older ways to start a program: Upstart's jobs and `/etc/inittab`, and the services xinetd and inetd start on a connection. The programs D-Bus starts when asked, the application launchers a desktop shows, and Git's settings and hooks in every repository. The lists that let people in by name, or keep them out: TCP wrappers (with the commands they run on a connection), the rsh trust files (`.rhosts`, `hosts.equiv`), Kerberos's `.k5login`, `access.conf`, netgroups, and who may use cron and at |
| System and Software | What the machine says of itself (its system, hardware and time zone), local accounts and groups (with the copies kept before the last change), sudo's timestamps, installed packages (dpkg and RPM, the older RPM databases included, and what npm, Python's installer and Homebrew put in shared folders), the snaps held with each revision kept and what snapd did to them (each install, removal and update it remembers, with what was downloaded), the applications Flatpak installed for the machine and for each person with where they came from and what they may reach, the repositories the package managers install from and the keys they trust, every file each package installed, and those that no longer match what was installed, the certificate authorities the machine trusts, those an administrator added and any written into the bundle by hand, kernel modules loaded and set to load, the kernel's settings now and as written to be set at start, what is mounted, the files each process has open, the environment variables set by the shells' files, PAM and systemd, and the audit daemon's rules and settings, and who polkit lets do what without a password, and the history each ZFS pool keeps of the commands run on it. SELinux's and AppArmor's state now and as set for start, every boolean and policy module, every profile with its mode, and the processes AppArmor confines. How the machine starts: whether Secure Boot is on and every key and hash it trusts (shim's too), the firmware's boot entries and their order, GRUB's settings and menu, Boot Loader Specification entries, and the kernel's command line, with options that turn off SELinux, AppArmor, auditing or module signing marked. Containers: Docker's and Podman's containers, logs and images (Podman's pods and volumes too, from its SQLite database or an older Podman's BoltDB), and containerd's containers and Kubernetes pods with their logs (k3s and RKE2 included, and those started with `ctr`, which `kubectl` does not show). Every object a Kubernetes cluster stores, read from k3s's database or etcd's on a control plane node, each revision kept with what was deleted: pods and what makes them, secrets, roles and who is bound to them, and events. The virtual machines libvirt and VirtualBox keep, with what each could reach and when each ran. The printers set up and what was printed: each job's name, who sent it, to which printer and when |
| Logs | The systemd journal, the text logs a syslog daemon keeps (`auth.log` or `secure`, and `syslog` or `messages`), the audit daemon's log, sign-in records (`wtmp`, `btmp`, `lastlog` and wtmpdb), and the package managers' logs and histories (apt, dpkg, dnf, yum and zypper), and the access and error logs of Apache, nginx and Tomcat. The servers' own logs: MySQL, MariaDB, PostgreSQL, MongoDB, Redis and Valkey, Exim and Dovecot, vsftpd, Samba, and fail2ban with the addresses it blocked. What the logging daemons are set to keep, throw away and send elsewhere: rsyslog's rules, syslog-ng's log paths and the journal's settings, with every machine logs go to |

Each Linux artifact was set beside another reading of the same machine. Processes, connections, sign-ins, accounts, packages, kernel modules, cron jobs, shell history and SSH keys agree with Velociraptor, Chromium's history, cookies, form entries, sign-ins, bookmarks, tabs and cache with Hindsight, both browsers' history with SQLECmd, and the rest of Firefox's with its own databases. The rest agree with the system's own commands: the network interfaces, neighbours and routes with `ip`, the USB devices with `lsusb`, the journal with `journalctl` on every field of every entry, sign-ins with `utmpdump`, `lastlog` and `wtmpdb`, packages with `dpkg-query`, `rpm`, `yum history` and `dnf history`, services with `systemctl`, the audit log with `ausearch`, containers with `docker inspect`, `podman inspect`, `crictl` and `ctr`, the cluster's store with `kubectl`, `etcdctl` and SQLite, virtual machines with `virsh` and `VBoxManage`, crashes with `coredumpctl`, `gdb` and apport's own reader, and the thumbnails with GNOME's own thumbnail factory. Each comparison, with the machine it was made on, is in [docs/PARITY.md](docs/PARITY.md).

### What a package can give away

A package is evidence, and it holds what the machine held. Handle it as you would an image of the disk.

- **Saved sign-ins.** The agent does not decrypt saved passwords, cookies or payment cards, and its results give them by presence or length only. A package that keeps source files still holds the browsers' own databases, as they were. With the keys Windows protects them with (`dpapi_keys`) and the user's password, the passwords in them can be recovered. The full profile collects those keys with everything else, and any profile can name them. A package that holds both should be guarded accordingly. On a Mac the browsers' keys are in the user's keychain, which a profile can collect as a file and which opens with the user's password. On Linux a Chromium browser keeps its key in the desktop's keyring, or uses a fixed one where there is none (its values then begin `v10`), and Firefox keeps its key in the profile's `key4.db`, which a package that keeps source files holds with the sign-ins.
- **SSH private keys.** The results describe each private key in a person's `.ssh` folder, including whether a passphrase protects it, without the key itself. A package that keeps source files holds the key files, and a key with no passphrase works for whoever has the package.
- **Cookies, form entries and clipboard text** are given as stored. They can include live session tokens and things a person typed once.
- **Where a Mac has been.** The record of Wi-Fi networks a Mac has joined holds, for each access point, where macOS took the Mac to be at the time. The results give it.
- **Records of AI tools** give requests, replies, commands and their output whole. A key or password typed into a command, or printed by one, is in the results. The copies an assistant keeps of files it edited are kept too, and can include a settings file with keys in it.
- **Nothing is held back.** Where there is a file, the agent can parse it, keep a copy of it, or both, and its results give what the file says. That includes the sign-in files of AI tools, Claude Code's settings files, the Claude desktop app's session files, the database where Grok Build keeps its conversations beside its keys, the account files of Antigravity, the files command-line tools on Linux keep sign-ins and keys in, and the secrets a Kubernetes cluster stores: the results give them whole, live keys and tokens among them, and a package that keeps sources holds the files. The only artifacts with no source to keep are those read from the running system, such as the process list, which are written to no file. Two are taken only when asked for, because of their size: the disk the Claude desktop app's agent sessions work on, which is gigabytes, and the earlier versions of files in shadow copies, which grow with the number of copies a machine has. No built-in profile includes them; name one in a config file or tick it in the window and it is collected like any other.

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

The program is written to `agent/target/release/forensickle-agent` (`forensickle-agent.exe` on Windows). On a Mac, `agent/macos/bundle.sh` builds it and wraps it as `Forensickle.app`.

For a build with the command line only and no window, add `--no-default-features`.

On Linux, `agent/linux/build.sh` makes the standard build, one file that runs on any Linux of the same processor (see [On Linux](#on-linux)). It is for the command line only. `cargo build --release` makes one with the window, which needs a C library at least as new as the one it was built with and so may not start on an older system.

### One timeline from a package

A package reports each artifact on its own. To see them together, in the order things happened:

```
forensickle-agent timeline <package>
```

This writes `<package>_timeline.csv` beside the package, with one line for every time in every artifact's entries: when (in UTC), what the time means (`created`, `modified`, `run`, `visited`, `logged` and so on), the artifact, the field the time was in, the file or key it was read from, the account, a line saying what the entry is, and where the whole entry is in the package. Nothing is collected and the package is not changed, so it works on a package from any machine, made at any time.

- An entry with several times makes several lines. `time_field` tells them apart: `last_run` is when a program ran, and `file_created` on the same entry is when the file that records it was created.
- Every time is UTC. A source that records local time without saying which zone has that kept as text by its parser, and text is not put on the timeline; the command names the fields it left out for that reason.
- Artifacts with an entry for every file (the file table, the change journal, the registry read whole) are left out, since they are millions of lines that bury the rest. Name one with `--artifact`, or give `--all`.
- `--from` and `--to` keep it to a span of time, `--artifact` to chosen artifacts, and an `--output` ending in anything but `.csv` writes JSON, one line to a line.

Which fields are times and what each means is not built into the program's code. It is in `forensickle/registry/timeline.json`, where an artifact can be given its own answers.

### What the shadow copies add

A package collected with `shadow_copy_files` holds earlier versions of registry hives, event logs and other files, taken from the machine's shadow copies. To read them:

```
forensickle-agent shadow <package>
```

This writes a folder `<package>_shadow` beside the package, with one file for each artifact those files belong to. Each earlier version is read with the same parser as the live file, and each entry says which copy it came from (`shadow_copy`), when that copy was made, and whether the entry is on the drive today (`also_now`).

- An entry is written once. The copies are read from the latest to the earliest, and an entry a later copy already gave is not repeated. So an entry names the last copy that still held it.
- Entries that are on the drive today are left out, so what remains is what the copies add: a deleted account, a removed service, a program whose trace was cleared. Give `--all` to see them too.
- That needs the live files in the same package. Collect the artifacts you care about (or a whole profile) in the same run as `shadow_copy_files`. Without them every entry is written and `also_now` is empty, since nothing says which are new.
- The event logs and the registry read whole are left out unless named with `--artifact` or `--all`, because they are millions of lines.

A config file can also name files of your own to look for in every copy: under `files`, give the file `"shadow_copies": true`.

## Usage

Start the program with no command and it opens a window: choose where the package goes, pick a profile (or tick the artifacts yourself), watch the collection run, then open the report.

```
forensickle-agent
```

Everything the window does is also a command, for scripts and remote sessions:

```
forensickle-agent list                     List the artifacts available on this platform
                                           (--platform windows, macos or linux for another)
forensickle-agent schema                   Print the fields each artifact reports, as JSON
forensickle-agent profile triage           Print a collection profile you can edit
forensickle-agent collect --profile triage --output <folder>
                                           Run a collection and write the package, with its report inside
forensickle-agent view <package> --open    Show the report for an existing package. For a very
                                           large one it builds an index in the temporary folder
                                           and removes it on closing; --keep-index keeps it;
                                           it opens at once, and the largest artifacts are
                                           indexed while it is read
forensickle-agent extract <package> --to <folder>
                                           Write a package out as files, each source back at the
                                           path it had, and check every one against its hash
forensickle-agent timeline <package>       Write every time in a package's results as one
                                           timeline, in order (--from, --to, --artifact, --all)
forensickle-agent shadow <package>         Read the files kept from shadow copies and write what
                                           they hold that the drive no longer does (--artifact,
                                           --all)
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
| `probe/` | Scripts that check where each macOS artifact is kept, version by version, on real and virtual Macs |
| `site/` | The two sites, `www` and `docs`. The reference is generated from the agent and the definitions (see [site/README.md](site/README.md)) |
| `demo/` | End-to-end demonstration |
| `docs/` | [Architecture](docs/ARCHITECTURE.md), [parity](docs/PARITY.md) and coverage notes for [Windows](docs/COVERAGE.md), [macOS](docs/COVERAGE_MACOS.md) and [Linux](docs/COVERAGE_LINUX.md), and the [known issues](docs/KNOWN_ISSUES.md) |
| `images/` | The logo and icons, used by the agent's window and this page |
| `legacy/` | The original Python prototype |

The original Python prototype (a desktop app and collectors for Windows, macOS and Linux) is in `legacy/`. The Rust agent has replaced its Windows and Linux collectors and most of its macOS collector; the rest of that is kept until it is ported.

## License

Forensickle is free software, distributed under the GNU Affero General Public License, version 3 only (AGPL-3.0-only). You may use, study, change and share it under that license; if you distribute it, or let others use a changed version over a network, you must make the source of your version available under the same license. See [`LICENSE`](LICENSE) for the full terms.

Copyright (C) 2023-2026 Finnoybu IP, LLC.

Contributions are welcome under the terms in [`CONTRIBUTING.md`](CONTRIBUTING.md).

***
[[top]]

<!-- Relative Links -->
[top]: #top
