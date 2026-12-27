# Coverage against the reference tools: Linux

`docs/COVERAGE.md` says what the reference tools read on Windows that
Forensickle does not, and `docs/COVERAGE_MACOS.md` the same for macOS.
This says it for Linux: every Linux artifact of four tools and
collections, one by one, against the 71 artifacts Forensickle has for
Linux, all of them read by a parser.

Inventoried 2026-12-22 and 2026-12-23 from each project's public
repository as it stood then: Velociraptor (release v0.77.5, and its
artifact exchange), osquery (the table specs at commit `f7ff4d1`), UAC
(v3.5.0) and the ForensicArtifacts definitions. Only the names of their
artifacts and what each says it reads were taken. No code of theirs is
used.

"Covered" here says the source is read. Whether the reading agrees with
another tool's is for `docs/PARITY.md`, which records the comparisons
made so far on eight Linux systems (Debian 13, Ubuntu 24.04, Rocky Linux
8, 9 and 10, CentOS 7, Fedora and openSUSE 15.6): with Velociraptor,
Hindsight and SQLECmd where they read the same thing, and otherwise with
the system's own commands.

Each item is one of:

- **Covered.** Forensickle has an artifact that reads the same source on
  Linux and reports the same things. The artifact is named. An item
  covered in part is counted as covered, and the row says what part is
  not read.
- **Windows or macOS only.** Forensickle reads the same kind of thing on
  Windows or macOS, and its definition names no source on Linux. Where
  the file is the same on every system, as with a browser's cookies, the
  parser is written and the definition needs a Linux location; where
  Linux keeps it another way, as with the network interfaces, a reader
  is needed as well.
- **Not covered.** Forensickle does not read it on any platform. Each
  such row says whether it is worth adding, maybe worth it, or of low
  worth to an examiner.
- **Out of scope.** Not something a forensic collector does: watching an
  endpoint over time, hunting for a pattern, changing the endpoint,
  running another vendor's tool, or a reading of the system at one
  moment that is evidence of nothing.

## Summary

| | Covered | Windows or macOS only | Not covered | Out of scope |
|---|---|---|---|---|
| Velociraptor's own Linux artifacts (63) | 39 | 0 | 3 | 21 |
| Velociraptor's exchange, Linux artifacts (61) | 29 | 0 | 1 | 31 |
| osquery tables that Linux has (169) | 79 | 2 | 59 | 29 |
| UAC artifacts for Linux (350) | 196 | 8 | 121 | 25 |
| ForensicArtifacts definitions for Linux (244) | 166 | 0 | 75 | 3 |

One item is one artifact, table, UAC file or definition of the tool
named. A row of a table below that names several counts as several. The
24 ForensicArtifacts definitions that only group others are not counted.

What the counts say:

- **What an intruder leaves on a Linux machine is mostly read.**
  Accounts and groups, sign-ins (`wtmp`, `btmp`, `lastlog`, `wtmpdb`),
  sudo, PAM, SSH keys and settings, shell history, cron, at, systemd
  units and timers, init scripts, `ld.so.preload`, kernel modules, the
  system's logs and the journal, audit logs, installed packages,
  containers (Docker, Podman, containerd, Kubernetes), browsers, and
  the live state of processes, connections and open files.
- **Many "not covered" items are of low worth.** UAC copies whole
  folders of many programs and runs many commands whose output is a
  reading of the hardware; osquery has tables for Gentoo, LXD, RAID
  devices and memory chips. Each is listed and marked.
- **The gaps that matter are below.** Most are small: a Linux location
  for a parser already written, or a file of a kind already read.
- **Linux is complete for version 0.5.** As of 2026-12-26 every gap
  listed as mattering is closed, and the rows below still marked
  "maybe" are left out of 0.5 on purpose, not overlooked. Each is one
  of four kinds: a program too few machines run to earn a table in the
  results (KDE's programs, Arch's and Alpine's packages, Proxmox, LXD,
  hosting panels, Elasticsearch and OpenSearch, Jenkins, Evolution); a
  store that is encrypted or taken whole with nothing to parse (Signal,
  the desktop messaging programs); something asked of a service and
  not read from the machine (the clouds' metadata); or a tool no real
  files could be made for (ScreenConnect, Splashtop, ProFTPD and
  Pure-FTPd, the AI tools read on no platform). They are kept in the
  tables so that the choice can be made again for a later version.

## The gaps that matter most

In the order they are proposed:

1. **Give the artifacts read on Windows or macOS a Linux location.** Done
   for the browsers on 2026-12-23: their cookies, sign-ins, form entries,
   addresses and cards, site pictures, extensions, bookmarks, open and
   closed tabs, suggestions and caches, Edge and Vivaldi history, and
   Edge's own records, from each browser's folder and its snap and
   Flatpak copies. Firefox 153 also makes a `logins.db` beside
   `logins.json`; it was empty on the test machine and is not read. If
   Firefox begins to keep sign-ins there, it will need a reader. The ARP
   and neighbour table, the routing table and the network interfaces were
   added the same day, from `/sys`, `/proc` and the kernel, and each
   process's mapped files from `/proc/<pid>/maps`, and the USB devices
   attached, from `/sys`. Users' SSH public keys, AnyDesk's trace files,
   Codex and Copilot CLI sessions, and the packages npm and Python's
   installer put in shared folders followed, and the certificate
   authorities the system trusts, and users' SSH private keys, described
   and not given, with whether a passphrase protects each.
   The
   sign-in database at `/var/lib/wtmpdb/wtmp.db`, where openSUSE keeps
   it, is read since the same day.
2. **The file system's own marks on a file.** Done on 2026-12-23:
   `file_listing` gives on Linux the immutable and append-only flags
   (`chattr +i`, `+a`), which an intruder sets on a planted file so that
   root cannot remove it, and file capabilities (the
   `security.capability` attribute), a way back to root that a search
   for set-user programs does not find.
3. **Where packages come from.** apt, dnf, yum and zypper sources
   (`package_sources`) and the hooks apt, dnf and yum run before or after
   each package operation (`package_hooks`), and the keys they trust
   (`package_keys`), and each file a package put in place that no longer
   matches the sum the package recorded, or is gone
   (`package_file_changes`, full profile), all since 2026-12-23.
4. **Places a program is started from that are not read.** udev rules
   with `RUN+=`, the `/etc/network/if-*.d` scripts, `~/.ssh/rc` and
   `~/.ssh/environment`, cloud-init's per-boot scripts and user data,
   `binfmt_misc` handlers, Kubernetes static pods and kubelet settings,
   the kernel's settings (`sysctl`, with `kernel.core_pattern`), and the
   copies of the account files kept before the last change
   (`/etc/shadow-` and the like). Done on 2026-12-23: the copies of the
   account files (`local_accounts`, `local_groups`), the SSH sign-in
   files (`shell_configs`), static pods and k3s's manifests
   (`kubernetes_manifests`), `binfmt_misc` handlers (`binfmt_handlers`),
   udev rules (`udev_rules`), the scripts network tools run as an
   interface changes (`network_hook_scripts`), the kernel's settings,
   live and as written to be set at start (`kernel_settings`,
   `sysctl_config`), what cloud-init was given and runs
   (`cloud_init`), and the kubelet's own settings (`kubelet_config`).
5. **Server logs.** Apache, nginx and Tomcat, the usual record of a
   break-in to a Linux server; and the logs of the AWS and Azure agents,
   which keep the commands run on the machine from the cloud's console.
   Done on 2026-12-23: Apache's, nginx's and Tomcat's access logs and
   Apache's and nginx's error logs (`web_server_logs`), and the AWS and
   Azure agents, with the commands they ran (`cloud_agents`).
6. **Tools for remote access and for taking data out.** ngrok,
   cloudflared, Tailscale, rclone, VS Code's remote tunnels and its
   extensions, and the skills AI agents load. Done on 2026-12-23: rclone
   (`credential_files`), ngrok, cloudflared and Tailscale (`tunnels`),
   VS Code's extensions (`vscode_extensions`) and Remote Tunnels
   (`tunnels`), and the agents' skills (`ai_agent_skills`).
7. **Live state.** Done on 2026-12-23: Unix sockets (`unix_sockets`),
   raw and packet sockets (`raw_sockets`), connection tracking
   (`connection_tracking`), kernel probes and ftrace hooks
   (`kernel_hooks`), loaded eBPF programs, maps and links
   (`bpf_programs`), and the firewall rules loaded in the kernel, as
   against the saved files `firewall_rules` reads (`firewall_state`).
8. **How the machine starts.** Of the rows marked "maybe" below. Done on
   2026-12-24: Secure Boot's settings, keys and hashes, shim's included
   (`secure_boot`), the firmware's boot entries (`uefi_boot_entries`),
   GRUB's settings and menu and the kernel's command line
   (`boot_config`), every file in `/boot` and on the EFI System
   Partition, hashed (`boot_files`), and what the initramfs is built from
   (`initramfs_config`).
9. **Other places a program is started from, or a way in kept.** Of the
   rows marked "maybe" below. Done on 2026-12-24: TCP wrappers, the rsh
   trust files, cron's and at's lists, `access.conf`, `.k5login` and
   netgroups (`access_lists`), xinetd and inetd (`inetd_services`),
   Upstart's jobs and `/etc/inittab` (`init_jobs`), D-Bus's services
   (`dbus_services`), polkit's rules (`polkit_rules`), application
   launchers (`desktop_entries`), VNC's settings, start-up scripts,
   passwords and logged connections (`vnc_config`), and Git's settings
   and hooks (`git_config`).
10. **What is logged, and what is enforced.** Of the rows marked "maybe"
   below. Done on 2026-12-24: rsyslog's, syslog-ng's and the journal's
   settings, with what they throw away and where they send logs
   (`log_config`), sudo's session recordings, keystrokes and screen
   included (`sudo_sessions`), and SELinux's and AppArmor's state,
   booleans, policy modules, profiles and confined processes
   (`security_modules`).

## Velociraptor

Velociraptor release v0.77.5: all 54 of its own artifacts under `Linux`,
and the nine under `Generic` that read evidence on a Linux machine. The
rest of `Generic` manages the client, hashes or searches files a query
names, or works on results already collected. Each artifact is counted
once, also where two share a row; the prefix `Linux.` is left off.
`Detection.Yara.Glob` is the name under which Velociraptor ships
`Generic.Detection.Yara.Glob` for Linux, and is counted here once.
Artifacts that are out of scope are listed below the table, not in it.

| Artifact | Status |
|---|---|
| `Generic.Applications.Chrome.Cache` | Covered: `browser_cache` (since 2026-12-23) |
| `Generic.Applications.Chrome.SessionStorage` | Covered: `browser_session_storage`, for Chrome, Brave, Edge, Vivaldi and Opera |
| `Generic.Client.Info` | Covered: `system_info` |
| `Generic.Network.InterfaceAddresses` | Covered: `network_interfaces` (since 2026-12-23) |
| `Generic.System.EfiSignatures` | Covered: `secure_boot` (since 2026-12-24), every certificate and hash in PK, KEK, db and dbx under `/sys/firmware/efi/efivars`, with shim's own lists |
| `Generic.System.HostsFile` | Covered: `hosts_file` |
| `Generic.System.Pstree`, `Generic.System.ProcessSiblings` | Covered: `process_list`. Each process names its parent |
| `Applications.Chrome.Extensions`, `Applications.Chrome.Extensions.Upload` | Covered: `browser_extensions` (since 2026-12-23) |
| `Applications.Docker.Info`, `Applications.Docker.Version` | Not covered, low. The engine's own summary, settings and version, asked of its socket. The containers and images themselves are read from the engine's files by `docker_containers` |
| `Debian.AptSources` | Covered: `package_sources`, apt's one-line and `.sources` files and the `.repo` files of dnf, yum and zypper, and `package_keys`, the keys they trust (since 2026-12-23) |
| `Debian.Packages` | Covered: `installed_packages`, from dpkg's status file and its older copies, and `snap_packages` (since 2026-12-26) for the snaps, which Velociraptor asks snapd for and the agent reads from snapd's state |
| `Detection.AnomalousFiles` | Covered: `file_listing` (full profile) gives the size, the leading dot and the set-user bit of every file, which are what it filters on |
| `Forensics.ImmutableFiles` | Covered: `file_listing` (full profile), the `immutable`, `append_only`, `no_dump` and `compressed` flags of each file and folder (since 2026-12-23) |
| `Forensics.Journal`, `Forensics.Journal.Fields` | Covered: `systemd_journal`, every entry with every field it has, read from the files. The list of field names and values follows from them |
| `Mounts` | Covered: `mount_info`, from `/proc/self/mountinfo`, which holds what `/proc/mounts` does, and `fstab` |
| `Network.Netstat`, `Network.NetstatEnriched` | Covered: `network_connections`, each socket with its process |
| `Proc.Arp` | Covered: `arp_cache`, IPv4 and IPv6 (since 2026-12-23) |
| `Proc.Modules` | Covered: `kernel_modules`, its `loaded` records |
| `RHEL.Packages` | Covered: `installed_packages`, from the RPM database. Velociraptor asks `dnf` or `yum` |
| `Ssh.AuthorizedKeys` | Covered: `authorized_keys` |
| `Ssh.KnownHosts` | Covered: `known_hosts` |
| `Ssh.PrivateKeys` | Covered: `ssh_keys`, each private key in `.ssh` with its format, whether a passphrase protects it and how, and its type and fingerprint where the format keeps them in the open (since 2026-12-23). The key itself is kept as a file when the profile asks, not given in the results |
| `SuSE.Packages` | Covered: `installed_packages`, from the RPM database. Velociraptor asks `zypper` |
| `Sys.ACPITables` | Not covered, low |
| `Sys.BashHistory` | Covered: `shell_history`. Velociraptor greps the history files; its default pattern gives every line |
| `Sys.CPUTime` | Not covered, low |
| `Sys.Crontab` | Covered: `cron_jobs`, with users' crontabs under `/var/spool/cron/crontabs` (Debian), `/var/spool/cron` (Red Hat, Fedora) and `/var/spool/cron/tabs` (SUSE) since 2026-12-23. `/var/at/tabs` is BSD's |
| `Sys.Groups` | Covered: `local_groups` |
| `Sys.LastUserLogin` | Covered in part: `login_records`, wtmp and wtmpdb, at `/var/log/wtmp.db` and at `/var/lib/wtmpdb/wtmp.db`, where openSUSE keeps it (since 2026-12-23); on Debian 13 the second is a link to the first, and the database is read once |
| `Sys.Maps` | Covered: `process_modules`, each file mapped into each process, with deleted and memory-only files marked (since 2026-12-23) |
| `Sys.Pslist` | Covered: `process_list`, with the hashes of the file each process runs |
| `Sys.SUID` | Covered: `file_listing` (full profile) gives every file's mode with the set-user and set-group bits. `setuid_programs`, which looks only in the program folders, is macOS only |
| `Sys.Services` | Covered in part: `systemd_services`, the unit files and the links that enable them. What `systemctl` says of each now (loaded, active, running) is not given |
| `Sys.Users` | Covered: `local_accounts` |
| `Syslog.SSHLogin` | Covered in part: `auth_log` gives each line of `auth.log` and `secure` with its program and message. The result, method, user and address of each SSH sign-in are not taken out of the message |
| `Users.InteractiveUsers` | Covered: `local_accounts`, with each account's shell |
| `Users.RootUsers` | Covered: `local_groups`, the members of `sudo` and every other group |

Out of scope:

- **Watching the endpoint.** `Events.DNS`, `Events.EBPF`,
  `Events.HTTPConnections`, `Events.Journal`, `Events.ProcessExecutions`,
  `Events.SSHBruteforce`, `Events.SSHLogin`, `Events.TrackProcesses`,
  `Network.PacketCapture`.
- **Hunting for a pattern.** `Detection.Yara.Glob`,
  `Detection.Yara.Process`, `Search.FileFinder`, `Sys.LogGrep`,
  `Sys.LogHunter`, `Generic.Applications.Office.Keywords`.
- **Changing the endpoint.** `Remediation.Quarantine`,
  `Utils.InstallDeb`.
- **Running another tool.** `OSQuery.Generic`, `Sysinternals.Autoruns`,
  `Sys.BashShell` (any command).
- **Memory acquisition.** `Triage.ProcessMemory`.

### The artifact exchange

Artifacts others have written for Velociraptor, kept apart from it, as of
velociraptor-docs commit 235622c (2026-12-23): all 61 that run on Linux,
the prefix `Linux.` left off. Most of the `Collection` artifacts copy
whole lists of files; for those the row names what is read and the main
things that are not.

| Artifact | Status |
|---|---|
| `Sys.Getcap` | Covered: `file_listing` (full profile), the `capabilities` of each file, as `getcap` writes them (since 2026-12-23) |
| `Persistence.LdPreload` | Covered: `ld_preload` for `/etc/ld.so.preload`, and `process_environment` for `LD_PRELOAD` in each running process |
| `Applications.Docker.Ps` | Covered: `docker_containers`, running and stopped, from the engine's files |
| `Applications.WgetHSTS` | Covered: `program_histories`, which reads `~/.wget-hsts` |
| `Collection.Autoruns` | Covered in part: `cron_jobs`, `at_jobs`, `systemd_services`, `systemd_timers`, `initd_scripts`. Not read: `/etc/anacrontab` and `/var/spool/anacron` |
| `Collection.BrowserExtensions` | Covered: `browser_extensions` (since 2026-12-23) |
| `Collection.BrowserHistory` | Covered in part: `chrome_history` (with Chromium, the snap's too), `brave_history`, `opera_history`, `firefox_history`. Not read: Yandex, the profiles of Chrome Remote Desktop, `Archived History`, and old Opera's `global_history.dat` |
| `Collection.DBConfig` | Covered in part: `database_logs` (since 2026-12-26), the logs of MySQL, MariaDB, PostgreSQL, MongoDB, Redis and Valkey. Not read: their settings, and OpenSearch |
| `Collection.History` | Covered in part: `shell_history`, `program_histories`, `less_history`, `shell_configs`. Not read: `~/.zhistory` |
| `ExtractKthread` | Covered: `process_list`. A kernel thread has no path and descends from pid 2, so one that claims a kernel thread's name and has a path shows |
| `Collection.NetworkConfig` | Covered: `dns_config`, `hosts_file`, `firewall_rules`, the hostname in `system_info`, `/etc/hosts.allow` and `/etc/hosts.deny` in `access_lists` (since 2026-12-24), and the settings under `/proc/sys/net` in `kernel_settings` |
| `Collection.SysConfig` | Covered in part: `installed_packages`, `kernel_modules`, `mount_info`, `ld_preload`, `initd_scripts`, `pam_config`, `local_accounts`, `local_groups`, `sudoers`, `ssh_config`, `ssh_host_keys`, `nfs_exports`, `system_info`, `certificate_stores`, `package_sources`, `package_keys`, `boot_config` and `boot_files` (GRUB and the initrd), `sysctl_config`, `access_lists` (the cron and at lists), `inetd_services` (xinetd), and `log_config` (the rsyslog, syslog-ng and journald settings) (since 2026-12-24). Not read: Samba and NTP settings, the locate database, ACPI tables |
| `Collection.SysLogs` | Covered in part: `auth_log`, `syslog`, `auditd`, `systemd_journal`, `login_records`, `package_manager_logs`, and sudo's session recordings in `sudo_sessions` (since 2026-12-24). Samba's logs are in `samba_logs` (since 2026-12-26). Not read: `ufw.log`, apt's `term.log` |
| `Collection.UserConfig` | Covered in part: `shell_configs`, `environment_vars`, `authorized_keys`, `known_hosts`, `ssh_config`, and `~/.rhosts` in `access_lists` (since 2026-12-24). Not read: Chrome's `Preferences`, Jupyter's settings, Signal's files, the Korn shell's files |
| `Debian.GPGKeys` | Covered: `package_keys`, read from the key files without running `gpg`, with RPM's imported keys too (since 2026-12-23) |
| `Detection.IncorrectPermissions` | Covered: `file_listing` (full profile) gives every file's owner, group and mode, which are what it checks |
| `Detection.MemFD` | Covered: `process_list`. A process run from `memfd_create` has `on_disk` false, and the file it runs is still hashed |
| `Detection.SSHKeyFileCmd` | Covered in part: `authorized_keys` gives each key's options, `command=` among them. The public key files beside them (`~/.ssh/*.pub`) are not read on Linux |
| `Forensics.EnvironmentVariables` | Covered: `environment_vars`, `shell_configs` |
| `Forensics.ProcFD` | Covered: `open_files` |
| `Forensics.RecentlyUsed` | Covered: `recently_used` |
| `Forensics.Targets` | Covered in part: what the rows above name for logs, cron, systemd, SSH, accounts, packages, browsers and shell files, the GRUB settings and initrd (`boot_config`, `boot_files`), and the rsyslog settings (`log_config`) (since 2026-12-24). Not read: anacron, netplan and `/etc/network/interfaces`, `ufw.log` |
| `Network.NM.Connections` | Covered in part: `network_history`, each NetworkManager connection with when it was last used and the access points seen. The live state Velociraptor asks `nmcli` for (active connections, addresses, routes) is not read |
| `Sys.APTHistory` | Covered: `package_manager_logs` |
| `Sys.JournalCtl` | Covered: `systemd_journal`, read from the files rather than from `journalctl` |
| `Sys.SystemdTimer` | Covered: `systemd_timers` |
| `System.BashLogout` | Covered: `shell_configs`, which reads `~/.bash_logout` |
| `System.PAM` | Covered: `pam_config` |
| `PSList.VTLookup` | Covered: `process_list`, with each executable's hashes. The VirusTotal lookup is done on the results |
| `Sys.Modinfo` | Covered in part: `kernel_modules`, the modules loaded. What `modinfo` gives of each module's file (path, version, signer) is not read |

Out of scope:

- **Hunting for a pattern.** `Detection.ConfluenceLogs`,
  `Generic.Detection.Confluence_CVE_2023_22527`,
  `Detection.CopyFail.Exploitation`, `Detection.CVE20214034`,
  `Detection.CVE202514847.MongoBleed`,
  `Detection.CVE202685706.GitLabFileRead`,
  `Detection.vRealizeLogInsightExploitation`,
  `Generic.Detection.ManageEngineLog`, `Carving.SSHLogs` (carves the raw
  disk for log lines).
- **Watching the endpoint, or reading the log of a tool that does.**
  `Detection.Honeyfiles`, `Event.Network.Nethogs`, `Network.Nethogs`,
  `Events.EBPFEnriched`, `Network.Netstat.Watcher`,
  `Sysinternals.Sysmon`, `Sysinternals.SysmonEvent`,
  `Exchange.Linux.Kunai`.
- **Changing the endpoint.** `Remediation.Quarantine.IPTables`.
- **Running another tool.** `Generic.Collection.UAC`,
  `Collection.CatScale`, `Generic.Detection.LunasecLog4shell`,
  `Generic.Forensics.StarShieldLevelDB`, `Detection.BruteForce` (a script
  over wtmp and btmp, which `login_records` reads),
  `LogAnalysis.ChopChopGo`, `Volatility.Create.Profile`.
- **Memory acquisition and imaging.** `Memory.AVML`,
  `Docker.Image.Export`.
- **Working on results already collected.**
  `Exchange.Windows.EventLogs.Hayabusa.Takajo`,
  `Server.PostProcess.FluentBit`,
  `Server.Analysis.Windows.EventLogs.HayabusaEngine`,
  `Server.Monitor.Windows.EventLogs.HayabusaEngine`.

### Worth adding

- **`Forensics.ImmutableFiles`**: the inode flags `lsattr` shows, read
  with the `FS_IOC_GETFLAGS` call on ext4, XFS and Btrfs: `i`
  (immutable) and `a` (append only), on any file. An attacker sets `i`
  on `authorized_keys`, a crontab, `/etc/ld.so.preload` or a planted
  program so that it cannot be removed or changed, even by root, until
  the flag is cleared. Done: `file_listing` gives it on Linux since
  2026-12-23.
- **`Debian.AptSources`**: the package sources, `/etc/apt/sources.list`
  and `/etc/apt/sources.list.d/*.list` and `*.sources`, with the keys
  apt trusts in `/etc/apt/trusted.gpg`, `/etc/apt/trusted.gpg.d/`,
  `/etc/apt/keyrings/` and `/usr/share/keyrings/`; on RPM systems
  `/etc/yum.repos.d/*.repo` and `/etc/zypp/repos.d/*.repo`. A source an
  attacker adds, or one marked `trusted=yes`, installs code as root at
  the next update, and it is where each installed package came from.
  Done: `package_sources` and `package_keys` since 2026-12-23.
- **`Sys.Getcap`**: file capabilities, the `security.capability`
  extended attribute on any file. A copy of a program given
  `cap_setuid` or `cap_dac_override` is a way back to root that a search
  for set-user programs does not find. Done: `file_listing` gives it as
  `capabilities` since 2026-12-23.

`browser_extensions`, `browser_cache`, `arp_cache`, `network_interfaces`
and `process_modules`, here Windows and macOS only at first, were given a
Linux source on 2026-12-23.

Counts. Velociraptor's own (63): Covered 39 / Windows or macOS only 0 /
Not covered 3 / Out of scope 21. The exchange (61): Covered 29 / Windows
or macOS only 0 / Not covered 1 / Out of scope 31.

## osquery

The table specs at commit `f7ff4d1` (2026-12-22): every table a Linux
build of osquery has, from the platform list in `specs/CMakeLists.txt`.
That is the cross-platform tables in `specs/` (55), `specs/linux` (56),
`specs/posix` (57, all built for Linux and macOS) and `specs/linwin`
(`intel_me_info`, Linux and Windows): 169 tables, one count each. At
this commit there are no separate `lldpd`, `yara`, `sleuthkit` or
`smart` folders: the YARA and Sleuth Kit tables sit in `specs/`, and
there is no SMART table. Left out of the count: the 128 tables built
only for macOS or Windows (`darwin` 71, `windows` 56, `macwin` 1), the
template `example.table` (never built), and `specs/utility` (`file`,
`time` and seven tables about osquery itself). The BPF, AWS and dpkg
tables are counted, though each needs its build option.

| Table | Status |
|---|---|
| `ai_agent_skills` | Covered: `ai_agent_skills` (since 2026-12-23), the same places, and Codex's bundled skills. Project skills are not looked for |
| `arp_cache` | Covered: `arp_cache` (since 2026-12-23) |
| `azure_instance_metadata`, `azure_instance_tags` | Not covered: maybe. Asked of the cloud's metadata service, not read from disk |
| `carbon_black_info` | Not covered: low |
| `certificates` | Covered: `certificate_stores`, each certificate in the folders the trust is built from and in the bundles (since 2026-12-23) |
| `chrome_extension_content_scripts`, `chrome_extensions` | Covered: `browser_extensions` (since 2026-12-23) |
| `chrome_search_engines` | Not covered: maybe |
| `cpu_info` | Covered in part: `system_info` (model, logical and physical counts). Not read: speed, sockets, cache sizes |
| `cpuid` | Not covered: low |
| `ec2_instance_metadata`, `ec2_instance_tags` | Not covered: maybe. Asked of the cloud's metadata service |
| `etc_hosts` | Covered: `hosts_file` |
| `etc_protocols`, `etc_services` | Not covered: low |
| `firefox_addons` | Covered: `browser_extensions` (since 2026-12-23) |
| `gpu_info` | Not covered: low |
| `groups` | Covered: `local_groups` |
| `interface_addresses`, `interface_details` | Covered: `network_interfaces` (since 2026-12-23) |
| `jetbrains_plugins` | Not covered: maybe |
| `kernel_info` | Covered: `system_info` (kernel release and version) and `boot_config` (the running kernel's command line, `/proc/cmdline`, which names its image; since 2026-12-24) |
| `listening_ports` | Covered: `network_connections` for TCP and UDP, and `unix_sockets` for Unix sockets (since 2026-12-23) |
| `logged_in_users` | Covered: `login_records` (`utmp`) |
| `memory_devices` | Not covered: low |
| `npm_packages` | Covered: `software_packages`, the packages npm installed for every user (since 2026-12-23) |
| `os_version` | Covered: `system_info` |
| `platform_info` | Not covered: low (firmware vendor, version and date in `/sys/class/dmi/id/bios_*`) |
| `process_memory_map` | Covered in part: `process_modules` (since 2026-12-23), the files mapped. Memory with no file behind it is not listed |
| `process_open_sockets` | Covered: `network_connections`, TCP and UDP with the owning process, and `unix_sockets`, Unix sockets with the processes holding them (since 2026-12-23) |
| `processes` | Covered: `process_list` |
| `python_packages` | Covered: `software_packages`, the distributions in the shared folders, `~/.local` and pipx (since 2026-12-23) |
| `routes` | Covered in part: `routing_table` (since 2026-12-23), the main table. The routes of other tables are not read |
| `secureboot` | Covered: `secure_boot` (since 2026-12-24) |
| `ssh_configs` | Covered: `ssh_config` |
| `startup_items` | Covered: `xdg_autostart`, `systemd_services` |
| `system_info` | Covered in part: `system_info` (host name, vendor, model, hardware UUID, CPU, memory). Not read: serial numbers and board details |
| `uptime` | Covered: `system_info` (`boot_time`) |
| `user_groups` | Covered: `local_groups` (members), `local_accounts` (primary group) |
| `user_ssh_keys` | Covered: `ssh_keys`, the private keys and whether each is encrypted, with their type (since 2026-12-23) |
| `users` | Covered: `local_accounts` |
| `vscode_extensions` | Covered: `vscode_extensions` (since 2026-12-23). Folders its list does not name are given too |
| `ycloud_instance_metadata` | Not covered: maybe. Asked of the cloud's metadata service |
| `apparmor_profiles` | Covered: `security_modules`, each profile with its mode, attachment and hash (since 2026-12-24) |
| `apt_sources` | Covered: `package_sources` (since 2026-12-23) |
| `containerd_container_envs`, `containerd_container_labels`, `containerd_container_specs`, `containerd_containers` | Covered: `containerd_containers`, read from containerd's own database, so stopped containers are included |
| `containerd_image_labels`, `containerd_images` | Covered: `containerd_containers` (`image` records, with labels) |
| `containerd_namespace_labels` | Not covered: low |
| `containerd_namespaces` | Covered in part: `containerd_containers` gives each record's namespace. Not read: the namespace's own labels |
| `containerd_snapshot_labels`, `containerd_snapshots` | Not covered: low |
| `cpu_features` | Not covered: low (filled only on ARM) |
| `deb_package_files` | Covered: `package_files` (full profile), with `package_file_changes` for the files that no longer match (since 2026-12-24) |
| `deb_packages` | Covered: `installed_packages`, with the older status copies too |
| `flatpak_packages` | Covered: `flatpak_packages` (since 2026-12-26), with each application's permissions, the remotes and the overrides, which the table does not give |
| `iptables` | Covered: `firewall_state`, the rules loaded in the kernel now (nftables, and iptables' older tables), with `firewall_rules` for the saved rule sets of iptables, nftables, ufw and firewalld (since 2026-12-23) |
| `kernel_keys` | Not covered: low |
| `kernel_modules` | Covered: `kernel_modules` (`/proc/modules`, with what is set to load at boot) |
| `lxd_certificates`, `lxd_cluster`, `lxd_cluster_members`, `lxd_images`, `lxd_instance_config`, `lxd_instance_devices`, `lxd_instances`, `lxd_networks`, `lxd_storage_pools` | Not covered: maybe. `virtual_machines` reads libvirt and VirtualBox, not LXD |
| `md_devices`, `md_drives`, `md_personalities` | Not covered: low |
| `memory_info` | Covered in part: `system_info` (`memory_bytes`). Not read: the rest of `/proc/meminfo` |
| `memory_map` | Not covered: low |
| `msr` | Not covered: low |
| `pacman_packages` | Not covered: maybe (Arch) |
| `portage_keywords`, `portage_packages`, `portage_use` | Not covered: low (Gentoo) |
| `process_namespaces` | Not covered: maybe |
| `process_open_pipes` | Covered in part: `open_files` lists each pipe end with its inode. The process at the other end is not matched |
| `rpm_package_files` | Covered: `package_files` (full profile), with size, mode, owner, group and digest, and `package_file_changes` (since 2026-12-24) |
| `rpm_packages` | Covered: `installed_packages` |
| `secureboot_certificates` | Covered: `secure_boot` (since 2026-12-24), with what each certificate says |
| `selinux_settings` | Covered: `security_modules`, the settings and booleans of `/sys/fs/selinux`, with `/etc/selinux/config` and the policy modules (since 2026-12-24) |
| `shadow` | Covered: `local_accounts` |
| `shared_memory` | Not covered: low |
| `snap_packages` | Covered: `snap_packages` (since 2026-12-26), every revision held and not only the current one. `snap_changes` beside it gives the installs, removals and updates snapd remembers |
| `systemd_units` | Covered in part: `systemd_services`, `systemd_timers` (unit files for services, sockets, paths, mounts, automounts, swap, targets, slices, scopes and timers, with drop-ins and enabling links; the kinds past paths since 2026-12-27). Not read: each unit's running state |
| `yum_sources` | Covered: `package_sources` (since 2026-12-23) |
| `acpi_tables` | Not covered: low |
| `authorized_keys` | Covered: `authorized_keys` |
| `block_devices` | Windows only: `physical_disks` |
| `crontab` | Covered: `cron_jobs` |
| `disk_encryption` | Windows only: `bitlocker_volumes`. LUKS is not read |
| `dns_resolvers` | Covered: `dns_config` |
| `docker_container_envs` | Covered: `docker_containers` |
| `docker_container_fs_changes` | Covered: `container_file_changes`, Docker's and Podman's containers, rootless ones included (since 2026-12-23) |
| `docker_container_labels`, `docker_container_mounts`, `docker_container_networks`, `docker_container_ports` | Covered: `docker_containers`, read from the engine's files, so removed or stopped containers are included |
| `docker_container_processes` | Not covered: low. The processes are in `process_list`, not tied to their container |
| `docker_containers` | Covered: `docker_containers` |
| `docker_image_history`, `docker_image_labels`, `docker_image_layers` | Not covered: maybe |
| `docker_images` | Covered in part: `docker_containers` (`image` records: name and ID). Not read: size, creation time |
| `docker_info` | Not covered: low |
| `docker_network_labels`, `docker_networks` | Not covered: low |
| `docker_version` | Not covered: low |
| `docker_volume_labels`, `docker_volumes` | Not covered: low |
| `extended_attributes` | Covered in part: `file_listing` gives the file system's flags and, from the extended attributes, `security.capability` (since 2026-12-23). Other extended attributes are not read |
| `homebrew_packages` | Covered: `software_packages`, Homebrew on Linux under `/home/linuxbrew` (since 2026-12-23) |
| `interface_ipv6` | Covered: `network_interfaces` (since 2026-12-23) |
| `known_hosts` | Covered: `known_hosts` |
| `last` | Covered: `login_records` (`wtmp`, `btmp`, `lastlog`, `wtmpdb`) |
| `memory_array_mapped_addresses`, `memory_arrays`, `memory_device_mapped_addresses`, `memory_error_info` | Not covered: low |
| `mounts` | Covered: `mount_info` |
| `oem_strings` | Not covered: low |
| `pci_devices` | Not covered: low |
| `process_envs` | Covered: `process_environment` |
| `process_open_files` | Covered: `open_files` |
| `shell_history` | Covered: `shell_history` |
| `smbios_tables` | Not covered: low |
| `sshd_config` | Covered: `ssh_config` |
| `sudoers` | Covered: `sudoers` |
| `suid_bin` | Covered: `file_listing` (full profile), whose `mode` keeps the set-user and set-group bits, with every program hashed |
| `system_controls` | Covered: `kernel_settings`, each setting under `/proc/sys` with its value now, and `sysctl_config`, those written to be set at start (since 2026-12-23) |
| `ulimit_info` | Not covered: low |
| `usb_devices` | Covered: `usb_devices`, the devices attached now (since 2026-12-23) |
| `intel_me_info` | Not covered: low |

Out of scope:

- **Watching the endpoint.** `apparmor_events`, `bpf_process_events`,
  `bpf_socket_events`, `process_file_events`, `seccomp_events`,
  `selinux_events`, `syslog_events`, `file_events`, `hardware_events`,
  `process_events`, `socket_events`, `user_events`, `yara_events`.
  (`syslog`, `systemd_journal` and `auditd` read what these record,
  after the fact.)
- **Hunting for a pattern, or fetching what a query names.**
  `yara_file`, `yara_process`, `hash`, `magic`, `device_file`,
  `device_hash`, `device_partitions` (the last three read a raw disk
  through The Sleuth Kit), `carves`, `curl`, `curl_certificate`.
- **Running another tool.** `augeas`, which parses any configuration
  file through the Augeas library.
- **Readings of the system at one moment.** `cpu_time`,
  `load_average`, `gpu_metrics`, `docker_container_stats`,
  `prometheus_metrics`.

### Worth adding

- `ai_agent_skills`: skill packages AI agents load, each a folder with a
  `SKILL.md` and often scripts. User scope `~/.claude/skills/*/`,
  `~/.codex/skills/*/`, `~/.agents/skills/*/`, Cursor and Copilot
  folders, plugin folders, and `.claude/skills/` in a project. A planted
  skill runs commands with the agent's rights each time it is used.
  Done since 2026-12-23, but for the skills in a project.
- `vscode_extensions`: extensions of VS Code and its forks (VSCodium,
  Cursor, Windsurf). `~/.vscode/extensions/extensions.json` and each
  extension's `package.json`, the same under `~/.vscode-oss`,
  `~/.cursor`, `~/.windsurf`, `~/.vscode-server`. Malicious extensions
  are a known way in and a way to stay. Done since
  2026-12-23.
- `apt_sources`: the repositories apt installs from. `/etc/apt/sources.list`,
  `/etc/apt/sources.list.d/*.list` and `*.sources`, with the keys in
  `/etc/apt/trusted.gpg.d/` and `/etc/apt/keyrings/`. A repository an
  attacker adds puts their packages in with every upgrade. Done:
  `package_sources` and `package_keys`.
- `yum_sources`: the same for dnf and yum. `/etc/yum.repos.d/*.repo`,
  `/etc/yum.conf`, `/etc/dnf/dnf.conf`, keys in `/etc/pki/rpm-gpg/`.
  Done: `package_sources` and `package_keys`.
- `deb_package_files`: the files each package put in place and their
  MD5 sums. `/var/lib/dpkg/info/*.list` and `*.md5sums`. Lets an
  examiner see which system programs were replaced since install, and
  which files on disk no package owns. Done: `package_file_changes`
  gives the files that no longer match, and `package_files` (since
  2026-12-24) every package's files.
- `rpm_package_files`: the same for RPM, from the database
  `installed_packages` already reads (`/var/lib/rpm/rpmdb.sqlite`,
  `Packages`): each file's path, size, hash and mode. Done:
  `package_file_changes` and `package_files`, as for dpkg.
- `docker_container_fs_changes`: what each container wrote or deleted
  over its image. The writable layer, `/var/lib/docker/overlay2/<id>/diff/`
  (the layer is named in `/var/lib/docker/image/overlay2/layerdb/mounts/<container>/mount-id`).
  It is the record of what was done inside a container, which no host
  log keeps. Done: `container_file_changes` since 2026-12-23.
- `system_controls`: the kernel's settings. `/proc/sys/**` live, and
  `/etc/sysctl.conf`, `/etc/sysctl.d/*.conf`, `/usr/lib/sysctl.d/*.conf`,
  `/run/sysctl.d/*.conf`. An attacker changes `kernel.core_pattern` (a
  program run as root at each crash), `net.ipv4.ip_forward` (to pivot),
  `kernel.randomize_va_space`, `kernel.yama.ptrace_scope` and the
  logging settings. Done: `kernel_settings` and `sysctl_config` since
  2026-12-23.

Counts: Covered 79 (10 of them in part) / Windows or macOS only 2 /
Not covered 59 (none worth adding, 21 maybe, 38 low) / Out of scope 29.

## UAC

UAC v3.5.0, at commit `04c24b9` of 2026-12-07. Every artifact file whose
`supported_os` takes in Linux, by name or as `all`: 350 of them. Each
file is one item, however many collectors it has. Where a file also
has collectors for other systems (macOS folders, `/proc/*/object` on AIX
and so on), those collectors are left out and the item is judged by its
Linux part; no item is left out whole. The names are UAC's paths under
`artifacts/`, with `live_response/` left off the front of the commands it
runs. Many items copy a program's whole folder: they count as covered
only where Forensickle parses that source on Linux. A profile's `files`
patterns can take any file by name and read it as text, a property list
or a database, but that is not counted as covering anything here.

| Item | Status |
|---|---|
| `bodyfile/bodyfile`, `hash_executables/hash_executables` | Covered: `file_listing` (full profile), each file and folder of the machine's own volumes with its times, owner and mode, and the hashes of every program found by its first bytes. UAC's bodyfile form is not written |
| `chkrootkit/hidden_etc_ld_so_preload` | Covered in part: `ld_preload` reads `/etc/ld.so.preload` through the file system. UAC also reads it from the raw disk with `debugfs` or `xfs_db`, so a rootkit that hides the file cannot hide it; Forensickle does not |
| `files/applications/ai_tools/amp`, `files/applications/ai_tools/codebuff`, `files/applications/ai_tools/cursor`, `files/applications/ai_tools/droid`, `files/applications/ai_tools/goose`, `files/applications/ai_tools/hermes`, `files/applications/ai_tools/kilo`, `files/applications/ai_tools/kimi`, `files/applications/ai_tools/kiro`, `files/applications/ai_tools/openclaw`, `files/applications/ai_tools/opencode`, `files/applications/ai_tools/pi_agent`, `files/applications/ai_tools/qwen` | Not covered, maybe: AI tools Forensickle reads on no platform |
| `files/applications/ai_tools/claude_code` | Covered in part: the `claude_code_` artifacts (transcripts, sessions, prompt history, tool results, memory notes, plans, file history, shell snapshots, settings backups) and the sign-in in `ai_tool_credentials`. Not read: `settings.json` with its hooks, `~/.claude.json`, and the plugins folder with the plugins' hooks |
| `files/applications/ai_tools/codex` | Covered: the `codex_` artifacts (since 2026-12-23) |
| `files/applications/ai_tools/copilot` | Covered in part: the `copilot_cli_` artifacts (since 2026-12-23). Copilot Chat's transcripts in VS Code's storage are read on no platform |
| `files/applications/ai_tools/gemini` | Covered in part: `ai_tool_credentials` reads `~/.gemini/oauth_creds.json`. The chats, prompt history and checkpoints are not read |
| `files/applications/anydesk` | Covered: `anydesk`, the trace files in `~/.anydesk`, `/etc/anydesk` and `/var/log` (since 2026-12-23) |
| `files/applications/ark`, `files/applications/dolphin`, `files/applications/dragon_player`, `files/applications/gwenview`, `files/applications/katesession`, `files/applications/okular`, `files/applications/kde_mru` | Not covered, maybe: the recent files of KDE programs |
| `files/applications/aspera_connect`, `files/applications/filezilla`, `files/applications/synology_drive`, `files/applications/qnap_qsync` | Not covered, maybe: file transfer and sync |
| `files/applications/atftp`, `files/applications/calc` | Not covered, low: history files of little-used programs |
| `files/applications/cloudflared`, `files/applications/ngrok` | Covered: `tunnels`, each tunnel with its account, token, what it serves and where it is reached; cloudflared's ingress rules, credentials and service token (since 2026-12-23) |
| `files/applications/thunderbird` | Covered: `mail_messages` (since 2026-12-26), each message of each folder, those removed and not yet compacted away among them |
| `files/applications/discord`, `files/applications/microsoft_teams`, `files/applications/signal`, `files/applications/skype`, `files/applications/slack`, `files/applications/telegram`, `files/applications/viber` | Not covered, maybe: messaging, mostly caches and databases taken whole. What these keep as web applications is in `browser_local_storage` and `browser_indexeddb` only where they run in a browser |
| `files/applications/dropbox` | Covered in part: `dropbox_metadata` (since 2026-12-27), the client's databases under `~/.dropbox`, kept and not parsed, as on Windows and macOS |
| `files/applications/gnome_text_editor` | Covered: `recently_used` (since 2026-12-26) reads the list GNOME Text Editor keeps for itself. Its session file and unsaved drafts are not read |
| `files/applications/libreoffice_mru` | Covered: `editor_recent_files` (since 2026-12-26), the documents behind LibreOffice's Recent Documents menu, in order |
| `files/applications/gedit`, `files/applications/geany`, `files/applications/wps_office_mru`, `files/applications/vlc` | Not covered, maybe: the recent files of other editors, office programs and players. None is installed with Ubuntu 26.04, so no real files were at hand on 2026-12-26 |
| `files/applications/git` | Covered in part: `git_config`, the settings and hooks of the repositories under the homes, `/srv`, `/opt` and `/var/www` (since 2026-12-24). UAC searches the whole disk for repositories |
| `files/applications/google_earth`, `files/applications/steam` | Not covered, low |
| `files/applications/jenkins` | Not covered, maybe |
| `files/applications/lesshst` | Covered: `less_history`. `~/.local/share/lesshst` is not looked for; `~/.lesshst` and `~/.local/state/lesshst` are |
| `files/applications/mail`, `files/applications/screen` | Not covered, low: settings files |
| `files/applications/meshagent`, `files/applications/nomachine` | Covered: `remote_desktop_tools` (since 2026-12-26), the MeshCentral server and device group an agent was enrolled with, and NoMachine's settings in force, served sessions and server, daemon and session logs |
| `files/applications/rustdesk` | Covered in part: `remote_desktop_tools` (since 2026-12-26), its identity, the server it registers with, saved peers and logs. Not read: the session recordings in `~/Videos/RustDesk` |
| `files/applications/screenconnect`, `files/applications/splashtop`, `files/applications/thinlinc` | Not covered, maybe: remote access. Left out on 2026-12-26 because no real files could be made to read: ScreenConnect's installer is built by a paid instance, and Splashtop's needs an account |
| `files/applications/vnc` | Covered: `vnc_config`, with the start-up script, the password decoded and the connections logged (since 2026-12-24) |
| `files/applications/mongodb`, `files/applications/php`, `files/applications/ruby`, `files/applications/nano` | Covered: `program_histories` (since 2026-12-26), the history files of the MongoDB shell, PHP, irb and nano |
| `files/applications/mysql`, `files/applications/nodejs`, `files/applications/postgresql`, `files/applications/redis`, `files/applications/sqlite`, `files/applications/viminfo`, `files/applications/wget` | Covered: `program_histories` |
| `files/applications/python` | Covered in part: `program_histories` reads `~/.python_history`. Python's start-up hooks (`.pth` files, `sitecustomize.py`, `usercustomize.py`), which run each time Python starts, are not read |
| `files/applications/rclone` | Covered: `credential_files`, each remote of `rclone.conf` with its password shown as `rclone reveal` does (since 2026-12-23) |
| `files/applications/teamviewer` | Covered: `teamviewer` (since 2026-12-27), the service's log under `/var/log/teamviewer*` and each person's under `~/.local/share/teamviewer*`, with the connection lists where there are any |
| `files/applications/vscode` | Covered in part: `vscode_extensions`, the extensions of VS Code, its forks and its servers, and `tunnels`, the Remote Tunnel `code tunnel` registered with its sign-in and service (since 2026-12-23), and `editor_recent_files` (since 2026-12-26), the folders and files it remembers and each copy it kept when a file was saved. The server's logs are not read |
| `files/applications/zerotier` | Covered: `tunnels` (since 2026-12-26), the node's address, each network joined with what it is let do to the machine, the saved peers, the port and the control token |
| `network/zerotier-cli` | Covered in part: `tunnels`, from the node's files. Not read: the peers and paths of the running node, which only the node itself can list |
| `files/browsers/brave`, `files/browsers/opera` | Covered in part: `brave_history`, `opera_history`, `browser_session_storage`, and since 2026-12-23 the `browser_` artifacts (cookies, saved logins, form data, bookmarks, extensions, sessions, site pictures, suggestions, caches). Brave's Flatpak copy is read; its history is not |
| `files/browsers/cache` | Covered: `browser_cache` (since 2026-12-23) |
| `files/browsers/chrome`, `files/browsers/chromium` | Covered: `chrome_history` (Chrome and Chromium, Flatpak and Snap included), `browser_session_storage`, and since 2026-12-23 the rest of the profile, as for Brave |
| `files/browsers/edge`, `files/browsers/vivaldi` | Covered: `browser_session_storage`, and since 2026-12-23 `edge_history`, `vivaldi_history`, Edge's own records and the `browser_` artifacts |
| `files/browsers/firefox` | Covered in part: `firefox_history`, Flatpak and Snap included. Cookies, logins, extensions and the rest are read on macOS and Windows only |
| `files/browsers/konqueror` | Not covered, low |
| `files/logs/apache`, `files/logs/nginx` | Covered: `web_server_logs`, each access and error line, rotated and compressed logs included (since 2026-12-23) |
| `files/logs/cloudlinux`, `files/logs/imunify360` | Not covered, low |
| `files/logs/tomcat` | Covered in part: `web_server_logs`, Tomcat's access logs (`localhost_access_log*`). `catalina.out` and its other logs are not read |
| `files/logs/cpanel`, `files/logs/directadmin`, `files/logs/litespeed`, `files/logs/modsecurity`, `files/logs/plesk` | Not covered, maybe: hosting panels and other web servers |
| `files/logs/fail2ban` | Covered: `fail2ban` (since 2026-12-26), each failed sign-in found and each address blocked, and from its database the blocks with the log lines that earned them, which UAC does not collect |
| `files/logs/csf_lfd` | Not covered, maybe: what blocked logins and addresses |
| `files/logs/dovecot`, `files/logs/exim` | Covered: `mail_server_logs` (since 2026-12-26), each message Exim took in, delivered or refused, and each sign-in to a mailbox in Dovecot's own log. What they send to syslog is read in `syslog` |
| `files/logs/vsftpd` | Covered: `ftp_server_logs` (since 2026-12-26), vsftpd's own log and the transfer log in the shared `xferlog` form |
| `files/logs/proftpd`, `files/logs/pureftpd` | Not covered, maybe: these FTP servers' own logs. Left out on 2026-12-26 because neither installs beside vsftpd, so no real files could be made to read |
| `files/logs/journal`, `files/logs/run_log` | Covered: `systemd_journal`, from `/var/log/journal` and `/run/log/journal` |
| `files/logs/postfix` | Covered in part: `syslog` reads `mail.log` and `maillog`. `mail.err`, `mail.warn`, `mail.info` and `postfix*` are not read |
| `files/logs/var_adm` | Not covered, low: `/var/adm` is rarely used on Linux |
| `files/logs/var_log` | Covered in part: `syslog`, `auth_log`, `auditd`, `login_records`, `package_manager_logs`, `systemd_journal`, `crash_reports`, the libvirt logs in `virtual_machines`, and sudo's session recordings in `sudo_sessions` (since 2026-12-24). Not the rest of `/var/log` |
| `files/logs/wazuh` | Not covered, maybe |
| `files/packages/apt`, `files/packages/dnf`, `files/packages/yum` | Covered: `package_hooks`, the commands and plugins package managers run, and `package_sources` (since 2026-12-23) |
| `files/packages/dpkg` | Covered: `installed_packages`, `package_manager_logs` |
| `files/shell/ash` | Covered: `shell_history` (since 2026-12-26), `.ash_history` (BusyBox and Alpine) |
| `files/shell/bash` | Covered in part: `shell_history`, `shell_configs`, `environment_vars`. Not read: the rotated and backup copies of the history (`.bash_history~`, `.bash_history.*`), `.bash_sessions`, `.bash_aliases`, and a history kept elsewhere by `HISTFILE` |
| `files/shell/common` | Covered in part: `shell_configs`, `environment_vars` read `/etc/profile` and `/etc/profile.d`. `/etc/shells`, `/etc/.login` and a `HISTFILE` set there are not read |
| `files/shell/dash` | Covered in part: `.profile` in `shell_configs`. `.dash_history` is not read |
| `files/shell/elvish`, `files/shell/ion`, `files/shell/mksh`, `files/shell/osh`, `files/shell/xonsh` | Not covered, low: other shells |
| `files/shell/fish` | Covered: `shell_history`, and the `config.fish` files in `environment_vars`. Rotated copies of the history are not read |
| `files/shell/ksh` | Covered in part: `.sh_history` in `shell_history`, `.profile` and `/etc/environment`. `.kshrc` and `.shrc` are not read |
| `files/shell/powershell` | Windows only: `psreadline`. PowerShell's history on Linux is not read |
| `files/shell/tcsh` | Covered: `.history` in `shell_history`; `.cshrc`, `.tcshrc`, `.login`, `/etc/csh.cshrc` and `/etc/csh.login` in `environment_vars`. The logout files are not read |
| `files/shell/zsh` | Covered in part: `shell_history`, `shell_configs`. `.zhistory`, the backup copies and `.zsh_sessions` are not read |
| `files/ssh/authorized_keys` | Covered: `authorized_keys` |
| `files/ssh/config` | Covered: `ssh_config` |
| `files/ssh/environment`, `files/ssh/rc` | Covered: `shell_configs`, with `runs` set to `ssh_login`, reads `~/.ssh/rc`, `/etc/ssh/sshrc` and `~/.ssh/environment` (since 2026-12-23) |
| `files/ssh/known_hosts` | Covered: `known_hosts` |
| `files/ssh/public_keys` | Covered: `ssh_keys` (since 2026-12-23). The machine's own keys are in `ssh_host_keys` |
| `files/system/aws_ssm_agent`, `files/system/azure_vm_agent` | Covered: `cloud_agents`, the agents' logs and settings, and the scripts and output of commands sent from the cloud, with SSM's records of each run (since 2026-12-23) |
| `files/system/boot` | Covered: `boot_config` (GRUB's settings, menu, environment and scripts) and `boot_files` (every file in `/boot`, hashed), since 2026-12-24 |
| `files/system/cloud_init` | Covered in part: `cloud_init`, the user and vendor data of each instance, what cloud-config asks for, the scripts cloud-init runs, its settings and the NoCloud seed (since 2026-12-23). Its logs are not read |
| `files/system/dbus`, `files/system/polkit` | Covered in part: `dbus_services`, every service file of the system and session buses, and `polkit_rules`, its rules and .pkla files (since 2026-12-24). Not read: the buses' own policies in `/etc/dbus-1`, and the defaults polkit's actions declare |
| `files/system/dracut` | Covered: `initramfs_config` (since 2026-12-24), dracut's settings and every file of its modules, hashed |
| `files/system/desktop` | Covered in part: `desktop_entries` reads those in each home's applications folder and on its Desktop (since 2026-12-24), and `xdg_autostart` those in the autostart folders. UAC takes any `.desktop` file in a home folder |
| `files/system/dev_shm`, `files/system/run_shm` | Covered in part: `file_listing` lists `/dev/shm`, `/run/shm` and a `/tmp` held in memory, with every program in them hashed (since 2026-12-23). The files are not taken |
| `files/system/efi` | Covered: `boot_files` (since 2026-12-24) lists and hashes every file on the EFI System Partition where it is mounted |
| `files/system/etc` | Covered in part: some 30 artifacts read the files of `/etc` they are about (accounts, sudo, PAM, SSH, cron, systemd, firewall, DNS, modules and others). The folder is not taken whole |
| `files/system/gvfs_metadata` | Covered: `gvfs_metadata` (since 2026-12-26), the stores read into each file and what is noted for it, and the journals into each change with its time. UAC copies the files and reads none of them |
| `files/system/tracker` | Covered in part: `tracker_file_index` (since 2026-12-26), the index Tracker 3 and LocalSearch keep, with each file's times, kind and the start of its text. Tracker 2's index and Tracker 3's before 3.8, which is spread over several files, are not read |
| `files/system/kactivitymanagerd` | Not covered, maybe: what KDE keeps of files used |
| `files/system/job_scheduler` | Covered in part: `cron_jobs`, `at_jobs`. anacron's record of when each job last ran is not read |
| `files/system/kubernetes` | Covered: `kubernetes_manifests`, the static pods of kubeadm, k3s and RKE2 and the manifests k3s and RKE2 apply at start, and `kubelet_config`, the kubelet's settings (`config.yaml`, `kubeadm-flags.env`, k3s's and RKE2's `kubelet.conf.d` and own settings) (since 2026-12-23) |
| `files/system/linux_mru` | Covered: `recently_used`, from `~/.local/share/recently-used.xbel` and GNOME Text Editor's own list. UAC looks anywhere in the home folder |
| `files/system/networkmanager` | Covered: `network_history` |
| `files/system/rhosts` | Covered: `access_lists` (since 2026-12-24) |
| `files/system/systemd` | Covered in part: `systemd_services`, `systemd_timers`, the units that run programs and the links that enable them, from every folder. Not read: systemd's own settings files, `~/.local/share/systemd`, and logind's sessions in `/run/systemd/sessions` |
| `files/system/tmp`, `files/system/var_tmp` | Covered in part: `file_listing` (full profile) lists them with the hashes of any program, where they are on the machine's own volumes; a `/tmp` that is a volume of its own (tmpfs) is not listed. The files are not taken |
| `files/system/trash`, `files/system/trash_info` | Covered: `freedesktop_trash` |
| `files/system/udev` | Covered: `udev_rules`, each rule of each file, with the programs it runs and which file replaces another (since 2026-12-23) |
| `files/system/upstart` | Covered: `init_jobs` (since 2026-12-24) |
| `files/system/utmp` | Covered: `login_records` |
| `files/system/var_spool` | Covered in part: `cron_jobs`, `at_jobs`. The print jobs are in `print_jobs` (since 2026-12-27), without the documents printed. Mail spools are not read |
| `files/system/vyatta`, `system/show` | Not covered, low: VyOS |
| `files/system/xdg_autostart` | Covered in part: `xdg_autostart`. `~/.local/share/autostart` and KDE's `~/.config/autostart-scripts` are not read |
| `files/system/xsession_errors` | Not covered, low |
| `hash_executables/pam_nss_modules` | Covered: `file_listing` (full profile) hashes every `.so` file, PAM modules and NSS libraries among them |
| `containers/containerd` | Not covered, maybe: containerd's own settings |
| `containers/crictl` | Covered: `containerd_containers`, the CRI's containers and pods, from containerd's files |
| `containers/docker` | Covered in part: `docker_containers`. The live readings (`stats`, `top`) are not taken |
| `containers/kubectl` | Covered: `kubernetes_objects`, on a control plane node, from the cluster's store. UAC asks the API server, which it can do from any machine with a kubeconfig |
| `containers/lxc` | Not covered, maybe: LXD and Incus |
| `containers/pct`, `vms/qm` | Not covered, maybe: Proxmox's containers and VMs |
| `containers/podman` | Covered in part: `podman_containers`. The live readings are not taken |
| `hardware/cpuinfo`, `hardware/lscpu` | Covered: `system_info` |
| `hardware/dmesg` | Covered in part: kernel messages in `syslog` (`kern.log`) and `systemd_journal`. The kernel's buffer itself is not read |
| `hardware/dmidecode` | Covered in part: `system_info` gives the maker, model and hardware UUID. The rest of the tables are not read |
| `hardware/hwinfo`, `hardware/lshw`, `hardware/lspci` | Not covered, low: hardware |
| `hardware/lsscsi` | Windows only: `scsi_devices` |
| `hardware/lsusb` | Covered: `usb_devices` (since 2026-12-23) |
| `network/arp` | Covered: `arp_cache` (since 2026-12-23) |
| `network/conntrack` | Covered: `connection_tracking`, from the kernel over netlink, `/proc/net/nf_conntrack` or not (since 2026-12-23) |
| `network/firewall-cmd`, `network/iptables`, `network/ip6tables`, `network/nft`, `network/ufw` | Covered: `firewall_state` reads the rules in the kernel now, by `nft list ruleset` and `iptables-save` (firewalld's and ufw's are among them), and `firewall_rules` the rules the machine loads as it starts (iptables' saved sets, nftables, firewalld, ufw) (since 2026-12-23) |
| `network/hostname` | Covered: `system_info` |
| `network/ifconfig`, `network/ip` | Covered in part: `network_interfaces`, `arp_cache` and `routing_table` (since 2026-12-23). Not read: the routes of tables other than the main one, policy rules, the details of tunnels, and IPsec state. NetworkManager's saved profiles are in `network_history` |
| `network/lsof` | Covered: `open_files`, `network_connections`, and `unix_sockets`, which gives a Unix socket's name beside its inode |
| `network/netstat`, `network/ss` | Covered in part: `network_connections`, each TCP and UDP socket with its process. Unix sockets are in `unix_sockets`, and raw and packet sockets (those sniffers and some backdoors use) in `raw_sockets` (since 2026-12-23); routes in `routing_table`. Not read: interface counts |
| `network/nfsstat` | Not covered, low |
| `network/nmcli` | Covered in part: `network_history`, the saved profiles. The devices' state now is not read |
| `network/procfs_information` | Covered in part: `network_connections` reads the host's own sockets. Those in other network namespaces (containers) are not read |
| `network/resolvectl` | Covered in part: `dns_config`, systemd-resolved's settings. Its cache of names lately looked up is not read (`dns_cache` reads Windows') |
| `network/showmount` | Not covered, maybe: which clients have mounted this machine's NFS exports. The exports are in `nfs_exports` |
| `network/tailscale` | Covered: `tunnels`, each signed-in account with its control server, tailnet and preferences, and what serve or funnel exposes; the private keys are not given (since 2026-12-23) |
| `network/wg` | Covered in part: `tunnels` (since 2026-12-26), each interface and peer in `/etc/wireguard`, with the commands run as an interface comes up; those NetworkManager keeps are in `network_history`. Not read: the peers and last handshakes of an interface that is up, which are in the kernel and in no file |
| `packages/0install`, `packages/conary`, `packages/equo`, `packages/guix`, `packages/ipkg`, `packages/kiss`, `packages/nix`, `packages/opkg`, `packages/paludis`, `packages/pisi`, `packages/portage`, `packages/qlist`, `packages/soar`, `packages/swupd`, `packages/synopkg`, `packages/tazpkg`, `packages/xbps`, `packages/slackpkg` | Not covered, low: package managers of less common distributions |
| `packages/apk`, `packages/pacman`, `packages/yay` | Not covered, maybe: Alpine's and Arch's packages |
| `packages/cargo` | Not covered, low |
| `packages/dnf`, `packages/yum`, `packages/zypper` | Covered: `installed_packages` from RPM's database; dnf and yum history and zypper's log in `package_manager_logs` |
| `packages/dpkg` | Covered: `installed_packages`, and `package_file_changes` (full profile), the files `dpkg -V` and `debsums` find changed or missing (since 2026-12-23) |
| `packages/flatpak` | Covered: `flatpak_packages` (since 2026-12-26), read from the installations' own files where UAC runs `flatpak list` |
| `packages/snap` | Covered: `snap_packages` and `snap_changes` (since 2026-12-26), read from snapd's state where UAC runs `snap list` |
| `packages/npm`, `packages/pip` | Covered: `software_packages` (since 2026-12-23) |
| `packages/package_owns_file` | Covered: `package_files` (full profile) gives the package of every file dpkg and RPM put in place (since 2026-12-24) |
| `packages/rpm` | Covered: `installed_packages`, and `package_file_changes` (full profile), the files whose content `rpm -V` finds changed, missing, or replaced by a link (since 2026-12-23) |
| `process/deleted` | Covered in part: `process_list` says when a running program is no longer on disk and hashes the file that runs; `open_files` marks deleted files held open. The program and the files are not copied out |
| `process/hash_running_processes`, `process/ps`, `process/pstree`, `process/top` | Covered: `process_list` |
| `process/lsof` | Covered: `open_files`, with files deleted while open marked |
| `process/procfs_information` | Covered in part: `process_list` (program, working folder, command line, state), `open_files`, `process_environment`, and `/proc/modules` in `kernel_modules`. Not read: each process's mounts, its stack, and the check for processes hidden from `ps` |
| `storage/arcstat`, `storage/iscsiadm`, `storage/lvdisplay`, `storage/lvs`, `storage/mdadm`, `storage/pvdisplay`, `storage/pvesm`, `storage/pvs`, `storage/vgdisplay`, `storage/vgs`, `storage/zfs` | Not covered, low: volume managers and storage |
| `storage/blkid`, `storage/fdisk`, `storage/ls_dev_disk`, `storage/lsblk` | Windows only: `physical_disks`, `partition_table` |
| `storage/btrfs` | macOS only: `volume_snapshots`. Btrfs snapshots and deleted subvolumes are not read |
| `storage/df`, `storage/findmnt`, `storage/mount` | Covered: `mount_info` |
| `storage/zpool` | Covered: `zfs_pool_history` (since 2026-12-26), the commands run on each pool and what ZFS noted of each, from `zpool history -il` |
| `system/aa-status`, `system/getenforce`, `system/sestatus` | Covered: `security_modules`, from the files these commands read (since 2026-12-24) |
| `system/auditctl` | Covered in part: `audit_rules` reads the rules files. The rules the kernel has now and its audit status are not read |
| `system/binfmt_misc` | Covered: `binfmt_handlers`, the handlers in the kernel and those the `binfmt.d` files register at start (since 2026-12-23) |
| `system/bpftool`, `system/ebpf` | Covered: `bpf_programs`, from the kernel by the `bpf` system call, with pins and holders; the instructions are not dumped, the tag and sizes identify them (since 2026-12-23) |
| `system/chkconfig`, `system/runlevel`, `system/service` | Covered in part: `initd_scripts`, the scripts and their runlevel links. Which run now is not read |
| `system/coredump` | Covered: `crash_reports` reads systemd-coredump's files, and `kernel_settings` gives `kernel.core_pattern`, which can hand each crash to a program (since 2026-12-23) |
| `system/date`, `system/hwclock` | Not covered, low |
| `system/efibootmgr`, `system/efivars`, `system/mokutil` | Covered: `uefi_boot_entries` (what efibootmgr shows) and `secure_boot` (Secure Boot's settings and enrolled keys, shim's included), since 2026-12-24 |
| `system/env` | Covered: `process_environment`, every process's |
| `system/ftrace` | Covered: `kernel_hooks`, every item: ftrace's hooked and touched functions, kprobe and uprobe events, the kprobe list, and each module's functions and symbols beside the module lists (since 2026-12-23) |
| `system/getent` | Covered in part: `local_accounts`, `local_groups` from the local files. Accounts from LDAP, SSSD or NIS are not read |
| `system/ha-manager`, `system/pvecm`, `system/pvesubscription`, `system/pveversion` | Not covered, low: Proxmox |
| `system/pveum` | Not covered, maybe: Proxmox's users and groups |
| `system/journalctl` | Covered: `systemd_journal`, each entry with its boot |
| `system/kernel_modules`, `system/kernel_tainted_state`, `system/lsmod`, `system/modinfo` | Covered in part: `kernel_modules`, `/proc/modules` with each module's taint marks. Not read: `/sys/module` (where a module hidden from `/proc/modules` can show), the kernel's taint value, and each module's file and signer |
| `system/last`, `system/lastb`, `system/lastlog`, `system/utmpdump`, `system/who` | Covered: `login_records` |
| `system/loginctl` | Covered in part: `login_records`, from utmp. logind's own sessions are not read |
| `system/mdatp` | Windows only: `defender_logs`, `defender_quarantine`. Defender for Endpoint on Linux is not read |
| `system/password_status` | Covered: `local_accounts`, from `/etc/shadow` |
| `system/socket_files` | Covered in part: `file_listing` (full profile) lists sockets as a kind. It does not go into `/run`, where most are |
| `system/sshd` | Covered in part: `ssh_config` reads the server's files. The settings in effect after defaults and `Match` blocks are not worked out |
| `system/sudo_lectured` | Not covered, maybe: who has used sudo at least once. When they last did is in `sudo_timestamps` |
| `system/sysctl` | Covered: `kernel_settings` and `sysctl_config` (since 2026-12-23) |
| `system/systemctl` | Covered in part: `systemd_services`, `systemd_timers`. Which units are loaded and running, and when each timer next runs, are not read |
| `system/timedatectl` | Covered in part: `system_info` gives the time zone. Whether the clock is kept by the network is not read |
| `system/ulimit`, `system/vmstat`, `system/free` | Not covered, low: readings of one moment |
| `system/uname`, `system/uptime` | Covered: `system_info`, the kernel and the time it started |
| `vms/virsh` | Covered in part: `virtual_machines`, libvirt's machines, networks, leases and snapshots. Live readings are not taken |
| `vms/virt-top` | Not covered, low |
| `vms/virtualbox` | Covered: `virtual_machines` |
| `memory_dump/coredump` | Covered in part: `crash_reports` describes systemd-coredump's core files and apport's reports. ABRT's, kdump's and those in `/var/core` are not read, and the dumps themselves are not taken |
| `system/getcap` | Covered: `file_listing`, `capabilities` (since 2026-12-23) |
| `system/immutable_files` | Covered: `file_listing`, `flags` (since 2026-12-23) |
| `ssh/private_keys_with_null_passphrases` | Covered: `ssh_keys`, `encrypted` false for a private key with no passphrase, and its public key where the format keeps it (since 2026-12-23) |
| `system/suid`, `system/sgid` | Covered: `file_listing` (full profile), each file's mode with the set-user and set-group bits |

Out of scope:

- **Running another tool.** `chkrootkit/chkrootkit`, `osquery/osquery`.
- **Hunting for a pattern.** `files/logs/advanced_log_search`,
  `system/hidden_files`,
  `system/hidden_directories`, `system/world_writable_files`,
  `system/world_writable_directories`, `system/group_writable_files`,
  `system/group_writable_directories`, `system/user_name_unknown_files`,
  `system/user_name_unknown_directories`,
  `system/group_name_unknown_files`,
  `system/group_name_unknown_directories`, `system/bodyfile2filelists`,
  `webserver/webroot_recent_files`, `webserver/webroot_scripts`. The
  owners, modes and names these look through are all in `file_listing`.
- **Changing the endpoint.** `modifiers/disable_ftrace`,
  `modifiers/revel_hidden_processes`.
- **Memory.** `memory_dump/avml`,
  `memory_dump/process_memory_sections_strings`,
  `memory_dump/process_memory_strings`,
  `process/strings_running_processes`.
- **Asking another vendor's agent for its state.** `system/elastic-agent`,
  `system/falconctl`, `system/sentinelctl`.

### Worth adding

- **Tunnels** (`files/applications/ngrok`, `files/applications/cloudflared`,
  `network/tailscale`): `~/.config/ngrok/ngrok.yml`, `~/.ngrok2/ngrok.yml`;
  `/etc/cloudflared/*.yml`, `~/.cloudflared/*.yml`;
  `/var/lib/tailscale/tailscaled.state`. The account and the services
  opened to the internet, a common way in and out for an intruder. Done:
  `tunnels` since 2026-12-23.
- **rclone** (`files/applications/rclone`): `~/.config/rclone/rclone.conf`.
  The remote stores set up, the usual tool for taking data out. Done:
  `credential_files` since 2026-12-23.
- **VS Code remote access** (`files/applications/vscode`):
  `~/.vscode/cli/code_tunnel.json`, `~/.vscode-server/data/logs`,
  `~/.vscode*/extensions/extensions.json`. A registered tunnel gives
  remote access; the server's logs show Remote-SSH sessions; an extension
  runs as the user. Done in part:
  `vscode_extensions` and `tunnels` since 2026-12-23; the server's logs
  are not read.
- **Web server logs** (`files/logs/apache`, `files/logs/nginx`):
  `/var/log/apache2`, `/var/log/httpd`, `/var/log/nginx`. The requests
  that reached a web shell or an exploited site, the usual way into a
  Linux server. Done: `web_server_logs` since 2026-12-23.
- **Package manager hooks** (`files/packages/apt`, `files/packages/dnf`,
  `files/packages/yum`): `/etc/apt/apt.conf.d/*`, `/etc/dnf/pluginconf.d`,
  the `dnf-plugins` folders under `/usr/lib/python3*/site-packages`,
  `/etc/yum/pluginconf.d`, `/usr/lib/yum-plugins`. A command set to run
  before or after each package operation runs as root, a known way of
  staying on the machine.
- **SSH login scripts** (`files/ssh/rc`, `files/ssh/environment`):
  `~/.ssh/rc`, `/etc/ssh/sshrc`, `~/.ssh/environment`. Run, or set the
  environment (`LD_PRELOAD`), at every SSH login. Done: `shell_configs`
  since 2026-12-23.
- **Cloud agents** (`files/system/aws_ssm_agent`,
  `files/system/azure_vm_agent`): `/var/log/amazon/ssm/*.log`,
  `/etc/amazon/ssm`; `/var/log/waagent.log`, `/var/log/azure`,
  `/var/lib/waagent/run-command/download`. The commands and scripts run on
  the machine from the cloud's console, with their output. Done:
  `cloud_agents` since 2026-12-23.
- **cloud-init** (`files/system/cloud_init`):
  `/var/lib/cloud/scripts/per-{boot,instance,once}`,
  `/var/lib/cloud/instances/*/user-data.txt`, `/var/lib/cloud/data`. The
  per-boot scripts run at every start; user-data shows what ran when the
  machine was made. Done in part:
  `cloud_init` since 2026-12-23; the logs are not read.
- **Kubernetes node files** (`files/system/kubernetes`):
  `/var/lib/kubelet/config.yaml`, `/var/lib/kubelet/kubeadm-flags.env`,
  `/var/lib/rancher/{k3s,rke2}/server/manifests`,
  `/var/lib/rancher/{k3s,rke2}/agent/pod-manifests`,
  `/var/lib/rancher/{k3s,rke2}/agent/etc`. A static pod runs whether or not
  the cluster knows of it; a manifest is applied again at every start; an
  anonymous kubelet lets anyone run containers. Done:
  `kubernetes_manifests` and `kubelet_config` since 2026-12-23.
- **udev rules** (`files/system/udev`): `/etc/udev/rules.d`,
  `/usr/lib/udev/rules.d`, `/run/udev/rules.d`. A `RUN+=` rule runs a
  program as root when a device appears, a known way of staying on the
  machine. Done: `udev_rules` since 2026-12-23.
- **Shared memory folders** (`files/system/dev_shm`,
  `files/system/run_shm`): `/dev/shm`, `/run/shm`, and `/tmp` where it is
  tmpfs. Where intruders put programs so as to leave nothing on disk; a
  listing with hashes, as `file_listing` makes elsewhere, would show them.
- **Connection tracking** (`network/conntrack`): `/proc/net/nf_conntrack`.
  Recent connections that have closed or have no socket on the machine
  (forwarded or NATed), such as short beacons. Done:
  `connection_tracking` since 2026-12-23.
- **binfmt_misc** (`system/binfmt_misc`): `/proc/sys/fs/binfmt_misc/*`,
  `/etc/binfmt.d`, `/usr/lib/binfmt.d`. A handler registered here runs a
  program of the intruder's whenever a file of a given kind is run.
  Done: `binfmt_handlers` since 2026-12-23.
- **eBPF programs** (`system/bpftool`, `system/ebpf`): the kernel's list
  of loaded programs, and `/sys/fs/bpf`. eBPF is how current Linux
  rootkits and backdoors hide and listen. Done: `bpf_programs` since
  2026-12-23.
- **ftrace and kprobes** (`system/ftrace`): `/sys/kernel/tracing/enabled_functions`,
  `kprobe_events`, `uprobe_events`, `/sys/kernel/debug/kprobes/list`.
  Kernel rootkits hook system calls this way, and the hook's owner is
  often named. Done: `kernel_hooks` since 2026-12-23.
- **File capabilities** (`system/getcap`): the `security.capability`
  attribute of each file. A program given `cap_setuid` is a way back to
  root as good as a setuid file, and is not seen in the mode. Done:
  `file_listing`, since 2026-12-23.
- **Immutable files** (`system/immutable_files`): the inode flags
  (`chattr +i`, `+a`) of each file. Intruders mark their persistence files
  and changed `authorized_keys` immutable so they cannot be removed;
  done: `file_listing` gives them on Linux since 2026-12-23.

Counts (350 items): Covered 196 (65 of them in part) / Windows or macOS only 8 / Not covered 121 / Out of scope 25.

## ForensicArtifacts

The 268 definitions of the ForensicArtifacts repository (commit 3879588,
2026-12-22) whose `supported_os` includes Linux, across all its data files:
system files, logs, shells, browsers, containers and Kubernetes, server
applications, and AI coding tools. Each definition is one item, in the
repository's order; definitions next to each other with the same status
share a row. The 24 group definitions, which only name other
definitions, have a row each saying which of their Linux members are
covered, and are left out of the counts.

| Definition | Status |
|---|---|
| `AiderConfigurationAndHistory`, `AmpCLIData` | Not covered, maybe: an AI tool Forensickle reads on no platform |
| `ClaudeCodeData` | Covered in part: the `claude_code_` artifacts (transcripts, prompt history, plans, memory notes, helpers, file history, tool results, running sessions, shell snapshots and backups) and `ai_tool_credentials`. Not read: `~/.claude.json` (settings, MCP servers, projects) and `settings.json` |
| `ClineData`, `ContinueData`, `CursorIDEData` | Not covered, maybe: an AI tool Forensickle reads on no platform |
| `GeminiCLIData` | Covered in part: `ai_tool_credentials`, the sign-in file only. Sessions, history and settings are not read |
| `GitHubCopilotData` | Covered in part: the `copilot_cli_` artifacts read `~/.copilot` (since 2026-12-23). Copilot Chat's sessions in VS Code's storage are read on no platform |
| `GooseData`, `KiroData` | Not covered, maybe: an AI tool Forensickle reads on no platform |
| `OpenAICodexData` | Covered: the `codex_` artifacts (since 2026-12-23), and `auth.json` and the sandbox secrets in `ai_tool_credentials` |
| `OpenClawData`, `OpenCodeData`, `RooCodeData`, `WindsurfData`, `ZedEditorData` | Not covered, maybe: an AI tool Forensickle reads on no platform |
| `CrowdstrikeAgentID` | Out of scope: asks another vendor's agent |
| `AnyDeskLogFile` | Covered: `anydesk` (since 2026-12-23) |
| `GnomeEvolution` | Not covered, maybe: mail clients (`mail_messages` reads Apple Mail and Thunderbird) |
| `NodeJSPackageManagerCacheFiles` | Not covered, low |
| `MozillaThunderbird` | Covered: `mail_messages` (since 2026-12-26) |
| `CloudStorageClients` | Group: none of its members is read on Linux |
| `DropboxClient` | Covered in part: `dropbox_metadata` (since 2026-12-27), kept and not parsed |
| `JupyterConfigFile` | Not covered, low |
| `NfsExportsFile` | Covered: `nfs_exports` |
| `RedisConfigFile` | Not covered, low: other programs' settings |
| `SambaConfigFile` | Covered: `shares` (since 2026-12-27), each section of `/etc/samba/smb.conf` and each user share under `/var/lib/samba/usershares` |
| `SshdConfigFile`, `SshUserConfigFile` | Covered: `ssh_config` |
| `ContainerdConfig` | Covered in part: `containerd_containers` reads `meta.db`. Not read: `config.toml`, the overlayfs snapshotter's `metadata.db`, and the running tasks' `config.json` and `options.json` |
| `ContainerdLogs` | Covered in part: `syslog` reads `daemon.log`, `syslog` and `messages`. The running tasks' `log.json` is not read |
| `ContainerdRootDirectory` | Covered in part: `containerd_containers`, for the metadata database and the CRI state files; the rest of the folder is not read |
| `ElasticsearchAccessLog`, `ElasticsearchAuditLog` | Not covered, maybe: server application logs |
| `ElasticsearchGCLog` | Not covered, low |
| `ElasticsearchLogs`, `ElasticsearchServerLog` | Not covered, maybe: server application logs |
| `MongoDBConfigurationFile` | Not covered, low: other programs' settings |
| `MongoDBDatabasePath` | Not covered, low: a database's data folder, nothing to parse |
| `MongoDBLogFiles` | Covered: `database_logs` (since 2026-12-26) |
| `MySQLConfigurationFiles` | Not covered, low: other programs' settings |
| `MySQLDataDictionary`, `MySQLDataDirectory` | Not covered, low: a database's data folder, nothing to parse |
| `MySQLLogFiles` | Covered: `database_logs` (since 2026-12-26), the error, general query and slow query logs of MySQL and MariaDB |
| `OpenSearchLogFiles` | Not covered, maybe: database server logs |
| `PostgreSQLConfigurationFiles` | Not covered, low: other programs' settings |
| `PostgreSQLDataDirectory` | Not covered, low: a database's data folder, nothing to parse |
| `PostgreSQLLogFiles` | Covered: `database_logs` (since 2026-12-26) |
| `RedisConfigurationFile` | Not covered, low: other programs' settings |
| `RedisDataDirectory` | Not covered, low: a database's data folder, nothing to parse |
| `RedisLogFiles` | Covered: `database_logs` (since 2026-12-26), Valkey's too |
| `DockerContainerConfig` | Covered: `docker_containers`. The `config.json` of Docker before 1.10 is not read |
| `GKEDockerContainerLogs` | Covered: `docker_containers`, each line of each container's log |
| `HadoopAppLogs`, `HadoopAppRoot`, `HadoopYarnLogs` | Not covered, low |
| `FlatpakAppPaths` | Covered: `flatpak_packages` (since 2026-12-26) |
| `NpmPackagesPath`, `PythonDistInfoPath` | Covered: `software_packages` (since 2026-12-23) |
| `VSCodeExtensionsPath` | Covered: `vscode_extensions` (since 2026-12-23) |
| `PythonDistInfo` | Covered: `software_packages` (since 2026-12-23) |
| `PythonEggInfo`, `PythonWheelInfo`, `RubyGems` | Not covered, low |
| `SignalApplicationContent`, `SignalDatabase` | Not covered, maybe: Signal's database is encrypted with a key kept beside it |
| `XChatLogs`, `JavaCacheFiles` | Not covered, low |
| `KubernetesCertificates` | Covered: `credential_files`, which reads `/etc/kubernetes/*.conf` |
| `KubernetesClusterDatabase` | Covered: `kubernetes_objects` |
| `KubernetesKubelet` | Covered in part: `kubelet_config` reads its settings files (`config.yaml`, `kubeadm-flags.env`); the rest of the folder is not read |
| `KubernetesKubeletConfiguration` | Covered: `kubelet_config` reads `/var/lib/kubelet/config.yaml` and the kubelet's other settings files, `credential_files` the kubeconfig `/etc/kubernetes/kubelet.conf` (since 2026-12-23) |
| `KubernetesKubeletNetworkPKI` | Not covered, low: certificates and keys, nothing to parse |
| `KubernetesKubeletPod` | Not covered, low: a whole folder |
| `KubernetesKubeletPodManifest` | Covered: `kubernetes_manifests` (since 2026-12-23) |
| `KubernetesKubeletPodContainer`, `KubernetesKubeletPodVolumes` | Not covered, low: a whole folder |
| `KubernetesKubeletPodLogs` | Covered: `containerd_containers`, each line of each pod's log, rotated logs included |
| `KubernetesLogs` | Covered: `syslog` |
| `LinuxRelease` | Not covered, low: the same facts come from `/etc/os-release` in `system_info` |
| `LinuxWtmp` | Covered: `login_records` |
| `AnacronFiles` | Covered in part: `cron_jobs` reads the `cron.daily`, `cron.hourly`, `cron.weekly` and `cron.monthly` folders. Not read: `/etc/anacrontab` and anacron's last-run stamps in `/var/spool/anacron` |
| `AptitudeLogFiles` | Not covered, low: aptitude's log, rarely present |
| `APTSources` | Covered: `package_sources` (since 2026-12-23) |
| `APTTrustKeys` | Covered: `package_keys` (since 2026-12-23) |
| `CronAtAllowDenyFiles` | Covered: `access_lists` (since 2026-12-24) |
| `DebianPackagesLogFiles` | Covered in part: `package_manager_logs` reads `dpkg.log` and apt's `history.log`. apt's `term.log` is not read |
| `DebianPackagesStatus` | Covered: `installed_packages` |
| `DebianVersion` | Not covered, low: the same facts come from `/etc/os-release` in `system_info` |
| `DNSResolvConfFile` | Covered: `dns_config` |
| `GnomeApplicationState` | Covered: `gnome_app_usage` (since 2026-12-26), each program with GNOME's score for it and when it last had the focus. Beside it `gnome_session_activity` reads when the session was active and when not, which this list does not name |
| `FreeDesktopTrashInfoFiles`, `FreeDesktopTrashFiles` | Covered: `freedesktop_trash` |
| `GnomeTracker` | Covered in part: `tracker_file_index` (since 2026-12-26) reads the index of Tracker 3 and LocalSearch in `~/.cache/tracker3`. The paths this names are Tracker 2's, which are not read |
| `GTKRecentlyUsedDatabase` | Covered: `recently_used` |
| `HostAccessPolicyConfiguration` | Covered: `access_lists`, with the commands `spawn` and `twist` run (since 2026-12-24) |
| `IPTablesRules` | Covered: `firewall_state` (since 2026-12-23) |
| `KernelModules` | Covered in part: `kernel_modules` reads `/etc/modprobe.d`. The old `/etc/modules.conf` is not read |
| `LessHistoryFile` | Covered: `less_history` |
| `LinuxAtJobs` | Covered: `at_jobs` |
| `LinuxAtJobsTemporaryOutputs` | Not covered, low: what at jobs wrote while running |
| `LinuxAuditLogs` | Covered: `auditd` |
| `LinuxAuthLogs` | Covered: `auth_log` |
| `LinuxCACertificates` | Covered: `certificate_stores`, the bundles and the certificates added under `/usr/local/share/ca-certificates` and the other folders (since 2026-12-23) |
| `LinuxCronLogs` | Covered: `syslog`, which reads `cron.log` |
| `LinuxCronTabs` | Covered: `cron_jobs` reads `/etc/crontab`, `/etc/cron.d` and the users' crontabs where Debian (`/var/spool/cron/crontabs`), Red Hat (`/var/spool/cron`) and SUSE (`/var/spool/cron/tabs`) keep them (since 2026-12-23) |
| `LinuxDaemonLogFiles` | Covered: `syslog`, which reads `daemon.log` |
| `LinuxDHCPConfigurationFile` | Not covered, low |
| `LinuxDistributionRelease` | Not covered, low: the same facts come from `/etc/os-release` in `system_info` |
| `LinuxDSDTTable` | Not covered, low: firmware tables |
| `LinuxFstab` | Covered: `mount_info` |
| `LinuxGrubConfiguration` | Covered: `boot_config` (since 2026-12-24) |
| `LinuxHostnameFile` | Covered: `system_info` |
| `LinuxIfUpDownScripts` | Covered: `network_hook_scripts`, with NetworkManager's, networkd-dispatcher's, dhclient's and ppp's too (since 2026-12-23) |
| `LinuxInitrdFiles` | Covered in part: `boot_files` lists and hashes the images and `initramfs_config` reads what they are built from (since 2026-12-24); the images are not unpacked |
| `LinuxIssueFile` | Not covered, low |
| `LinuxKerberosConfiguration` | Not covered, maybe: Kerberos settings |
| `LinuxKernelLogFiles` | Covered: `syslog`, which reads `kern.log` |
| `LinuxLastlogFile` | Covered: `login_records` |
| `LinuxLoaderSystemPreloadFile` | Covered: `ld_preload` |
| `LinuxLSBInit` | Covered in part: `initd_scripts` reads `/etc/init.d`. `insserv.conf` and its folder are not read |
| `LinuxLocalTime` | Covered: `system_info`, as `time_zone` |
| `LinuxLSBRelease` | Not covered, low: the same facts come from `/etc/os-release` in `system_info` |
| `LinuxMessagesLogFiles` | Covered: `syslog` |
| `LinuxMountCmd` | Covered: `mount_info`, from `/proc/self/mountinfo`, the table `mount` prints |
| `LinuxMountInfo` | Group: all its members are covered |
| `LinuxNetworkManager` | Covered in part: `network_history` reads the saved connections, `timestamps`, `seen-bssids` and the leases. `NetworkManager.conf`, `conf.d` and `NetworkManager-intern.conf` are not read |
| `LinuxNssCachePasswdFile` | Not covered, low |
| `LinuxPamConfigs` | Covered: `pam_config` |
| `LinuxPasswdFile` | Covered: `local_accounts` |
| `LinuxReleaseInfo` | Group: covered `LinuxSystemdOSRelease`; 2 of its 3 members are not |
| `LinuxRsyslogConfigs` | Covered: `log_config` (since 2026-12-24) |
| `LinuxScheduleFiles` | Group: all its members are covered (`AnacronFiles` in part) |
| `LinuxServices` | Group: covered `LinuxLSBInit` (in part), `LinuxSysVInit`, `LinuxSystemdServices`; 1 of its 4 members is not |
| `LinuxSSDTTables` | Not covered, low: firmware tables |
| `LinuxSudoReplayLogs` | Covered: `sudo_sessions`, with what was typed and shown (since 2026-12-24) |
| `LinuxSysctlConfigurationFiles` | Covered: `sysctl_config`, in the order applied, with the setting in effect for each key (since 2026-12-23) |
| `LinuxSysLogFiles` | Covered: `syslog` |
| `LinuxSyslogNgConfigs`, `LinuxSystemdJournalConfig` | Covered: `log_config` (since 2026-12-24) |
| `LinuxSystemdJournalLogs` | Covered: `systemd_journal` |
| `LinuxSystemdOSRelease` | Covered: `system_info`. `/usr/lib/os-release`, read where `/etc/os-release` is missing, is not |
| `LinuxSystemdServices` | Covered: `systemd_services`, for every system and user unit folder and their drop-ins, those of `system.control` included. The definition's `/etc/systemd/systemd.attached` is not a folder systemd uses; its `system.attached` (portable services) is not read |
| `LinuxSystemdTimers` | Covered: `systemd_timers`, for every system and user unit folder and their drop-ins. `system.control` and `system.attached` are not read; `systemctl set-property` does not apply to timers |
| `LinuxSysVInit` | Covered: `initd_scripts` |
| `LinuxTimezoneFile` | Covered: `system_info`, as `time_zone` |
| `LinuxUdevRules` | Covered: `udev_rules` (since 2026-12-23) |
| `LinuxUtmpFiles` | Covered: `login_records` |
| `LinuxXinetd` | Covered: `inetd_services` (since 2026-12-24) |
| `ListProcessesPsCommand` | Covered: `process_list` |
| `LoadedKernelModules` | Covered: `kernel_modules`, from `/proc/modules`, which `lsmod` prints |
| `LocateDatabase` | Covered: `locate_database` (since 2026-12-26), the names of every file at the last `updatedb` run, removed ones included, from plocate's database or mlocate's |
| `LoginPolicyConfiguration` | Covered: `local_accounts` (`passwd`, `shadow`), `dns_config` (`nsswitch.conf`), and `access_lists` (`/etc/netgroup`, `/etc/security/access.conf`, `/root/.k5login`) (since 2026-12-24) |
| `MySQLHistoryFile` | Covered: `program_histories` |
| `NanoHistoryFile` | Covered: `program_histories` (since 2026-12-26) |
| `NetgroupConfiguration` | Covered: `access_lists` (since 2026-12-24) |
| `NtpConfFile`, `PCIDevicesInfoFiles` | Not covered, low |
| `PostgreSQLHistoryFile` | Covered: `program_histories`. `~` reaches every home folder in `/etc/passwd`, so the `postgres` account's is read |
| `PythonHistoryFile` | Covered: `program_histories` |
| `RHostsFile` | Covered: `access_lists` (since 2026-12-24) |
| `SambaLogFiles` | Covered: `samba_logs` (since 2026-12-26), with sign-ins and files opened in columns of their own |
| `SecretsServiceDatabaseFile` | Not covered, maybe: SSSD's store of secrets |
| `SQLiteHistoryFile` | Covered: `program_histories` |
| `SSHAuthorizedKeysFiles` | Covered: `authorized_keys` |
| `SSHHostPubKeys` | Covered: `ssh_host_keys` |
| `SSHKnownHostsFiles` | Covered: `known_hosts`. The definition's `/etc/ssh/known_hosts` is not a name OpenSSH uses; `/etc/ssh/ssh_known_hosts` is read |
| `ThumbnailCacheFolder` | Covered: `thumbnail_cache` |
| `UFWConfigFiles` | Covered: `firewall_rules` |
| `UFWLogFile` | Not covered, maybe: what UFW blocked or let through (also in `kern.log`, which `syslog` reads) |
| `Viminfo`, `WgetHSTSdatabase` | Covered: `program_histories` |
| `XDGAutostartEntries` | Covered: `xdg_autostart` |
| `YumSources` | Covered: `package_sources` (since 2026-12-23) |
| `ZeitgeistDatabase` | Not covered, maybe: files and applications a user opened, with times, on desktops that run Zeitgeist |
| `LinuxASLREnabled`, `LinuxIgnoreICMPBroadcasts`, `LinuxKernelBootloader`, `LinuxKernelModuleRestrictions`, `LinuxKernelModuleTaintStatus`, `LinuxNetworkIpForwardingState`, `LinuxNetworkPathFilteringSettings`, `LinuxNetworkRedirectState` | Covered: `kernel_settings`, which reads all of `/proc/sys` |
| `LinuxProcArp` | Covered: `arp_cache` (since 2026-12-23) |
| `LinuxProcMounts` | Covered: `mount_info`, from `/proc/self/mountinfo`, the fuller form of the same table |
| `LinuxProcSysHardeningSettings` | Group: none of its members is read on Linux |
| `LinuxRestrictedDmesgReadPrivileges`, `LinuxRestrictedKernelPointerReadPrivileges`, `LinuxSecureFsLinks`, `LinuxSecureSuidCoreDumps`, `LinuxSyncookieState`, `LinuxSysctlCmd` | Covered: `kernel_settings`, which gives every setting under `/proc/sys` (since 2026-12-23) |
| `ApacheKafkaLogFiles` | Not covered, low |
| `HAProxyLogFiles`, `JenkinsLogFile` | Not covered, maybe: server application logs |
| `OsqueryLogFiles` | Out of scope: the log of a tool that watches the endpoint |
| `BashShellConfigurationFile` | Covered: `shell_configs` |
| `BashShellHistoryFile`, `BourneShellHistoryFile` | Covered: `shell_history` |
| `CShellConfigurationFile` | Covered in part: `environment_vars` reads `~/.cshrc`, `/etc/csh.cshrc` and `/etc/csh.login`. `/etc/csh.logout` is not read |
| `FishShellConfigurationFile` | Covered: `environment_vars` |
| `FishShellHistoryFile` | Covered: `shell_history` |
| `KornShellConfigurationFile` | Not covered, low: start-up files of a shell rarely used on Linux |
| `RootUserShellConfigs` | Covered in part: `shell_configs` and `environment_vars`. Not read: `.ksh`, `.logout`, `.tcsh` |
| `RootUserShellHistory` | Covered in part: `shell_history`. `.zhistory` is not read |
| `ShellConfigurationFile` | Group: covered `BashShellConfigurationFile`, `CShellConfigurationFile` (in part), `FishShellConfigurationFile`, `ShellProfileFile`, `ZShellConfigurationFile`; 3 of its 8 members are not |
| `ShellHistoryFile` | Group: all its members are covered (`ZShellHistoryFile` in part) |
| `ShellLogoutFile` | Not covered, low: the file csh reads at sign-out |
| `ShellProfileFile` | Covered: `shell_configs`, `environment_vars` |
| `TeeShellConfigurationFile` | Not covered, low: tcsh reads `~/.tcshrc`, which `environment_vars` reads; `~/.tcsh` is not a name it uses |
| `ZShellConfigurationFile` | Covered: `shell_configs` |
| `ZShellHistoryFile` | Covered in part: `shell_history` reads `~/.zsh_history`. `~/.zhistory` is not read |
| `TomcatFiles` | Group: its password file and access logs are read |
| `TomcatLogFiles` | Covered in part: `web_server_logs`, Tomcat's access logs. `catalina.out` and its other logs are not read |
| `TomcatPasswordFile` | Covered: `credential_files` (since 2026-12-26), each account of Tomcat's manager with its roles |
| `TriageApplicationConfigsAndLogs` | Group: none of its members is read on Linux |
| `TriageDatabaseConfigsAndLogs` | Group: none of its members is read on Linux |
| `TriageHistoryFiles` | Group: all its members are covered (`RootUserShellHistory` in part, `ZShellHistoryFile` in part) |
| `TriageInteractiveActivity` | Group: covered `FreeDesktopTrashInfoFiles`, `GnomeApplicationState`, `GnomeTracker` (in part), `GTKRecentlyUsedDatabase`, `ThumbnailCacheFolder`, `Viminfo`, `WgetHSTSdatabase`; 4 of its 11 members are not |
| `TriageNetwork` | Group: covered `DNSResolvConfFile`, `LinuxHostnameFile`, `UFWConfigFiles`, `UnixHostsFile`; 7 of its 11 members are not |
| `TriagePersistence` | Group: all its members are covered (`AnacronFiles` in part) |
| `TriageSystemConfiguration` | Group: covered `APTSources`, `APTTrustKeys`, `CronAtAllowDenyFiles`, `DebianPackagesStatus`, `KernelModules` (in part), `LinuxASLREnabled`, `LinuxCACertificates`, `LinuxFstab`, `LinuxGrubConfiguration`, `LinuxInitrdFiles` (in part), `LinuxKernelBootloader`, `LinuxKernelModuleRestrictions`, `LinuxKernelModuleTaintStatus`, `LinuxLoaderSystemPreloadFile`, `LinuxLocalTime`, `LinuxLSBInit` (in part), `LinuxNetworkManager` (in part), `LinuxPamConfigs`, `LinuxPasswdFile`, `LinuxProcMounts`, `LinuxRestrictedDmesgReadPrivileges`, `LinuxRestrictedKernelPointerReadPrivileges`, `LinuxRsyslogConfigs`, `LinuxSecureFsLinks`, `LinuxSecureSuidCoreDumps`, `LinuxSysctlConfigurationFiles`, `LinuxSyslogNgConfigs`, `LinuxSystemdJournalConfig`, `LinuxSystemdOSRelease`, `LinuxTimezoneFile`, `LinuxXinetd`, `LoginPolicyConfiguration`, `NetgroupConfiguration`, `NfsExportsFile`, `SshdConfigFile`, `SSHHostPubKeys`, `UnixGroupsFile`, `UnixLocalTimeConfigurationFile`, `UnixPasswdFile`, `UnixShadowFile`, `UnixSudoersConfigurationFile`, `YumSources`; 14 of its 56 members are not, two of them Windows registry files |
| `TriageSystemLogs` | Group: covered `DebianPackagesLogFiles` (in part), `LinuxAuditLogs`, `LinuxAuthLogs`, `LinuxCronLogs`, `LinuxDaemonLogFiles`, `LinuxKernelLogFiles`, `LinuxLastlogFile`, `LinuxMessagesLogFiles`, `LinuxSysLogFiles`, `LinuxSystemdJournalLogs`, `LinuxUtmpFiles`, `LinuxWtmp`, `UnixUtmpFile`; 3 of its 16 members are not |
| `TriageUserConfiguration` | Group: covered `BashShellConfigurationFile`, `CShellConfigurationFile` (in part), `FishShellConfigurationFile`, `RHostsFile`, `RootUserShellConfigs` (in part), `ShellProfileFile`, `SSHAuthorizedKeysFiles`, `SSHKnownHostsFiles`, `SshUserConfigFile`, `ZShellConfigurationFile`; 6 of its 16 members are not |
| `TriageWebBrowserExtensions` | Group: none of its members is read on Linux |
| `CupsJobCacheFile` | Covered: `print_jobs` (since 2026-12-27), from `/var/cache/cups/job.cache` and each job's own file under `/var/spool/cups`; `printers` gives the printers set up |
| `UnixGroupsFile` | Covered: `local_groups` |
| `UnixHostsFile` | Covered: `hosts_file` |
| `UnixLocalTimeConfigurationFile` | Covered: `system_info`, as `time_zone` |
| `UnixPasswdFile`, `UnixShadowFile` | Covered: `local_accounts` |
| `UnixShadowBackupFile` | Covered: `local_accounts` and `local_groups` read `/etc/passwd-`, `/etc/shadow-`, `/etc/group-` and `/etc/gshadow-`, marked `previous`, with whether each entry matches the current files (since 2026-12-23) |
| `UnixSudoersConfigurationFile` | Covered: `sudoers` |
| `UnixUsersGroups` | Group: all its members are covered |
| `UnixUtmpFile` | Covered: `login_records` |
| `UserDownloadsDirectory` | Out of scope: a whole folder of a user's files |
| `VNCPasswordFile` | Covered: `vnc_config`, with the password decoded (since 2026-12-24) |
| `VNCPassword` | Group: covered `VNCPasswordFile`; its other member is a Windows registry value |
| `BrowserCache` | Group: covered `ChromiumBasedBrowsersCache`, `FirefoxCache`; its other members are of Internet Explorer and Safari |
| `BrowserHistory` | Group: covered `ChromiumBasedBrowsersHistoryDatabaseFile` (in part), `FirefoxHistory`; 2 of its 4 members are not |
| `ChromeIndexedDB`, `ChromeLocalStorage` | Covered: `browser_indexeddb` and `browser_local_storage` (since 2026-12-26), on Windows and macOS too |
| `ChromeFileSystem` | Not covered, maybe: the browsers' other stores |
| `ChromeStorage` | Group: covered `ChromeSessionStorage`; 3 of its 4 members are not |
| `ChromePlatformNotifications` | Not covered, maybe: the browsers' other stores |
| `ChromePreferences` | Covered in part: `browser_extensions` reads it for the extensions (since 2026-12-23). The other settings are not given |
| `ChromeSessionStorage` | Covered: `browser_session_storage` for Session Storage, and since 2026-12-23 `browser_sessions` for the `Sessions` files (open tabs and windows) |
| `ChromiumBasedBrowsersCache` | Covered: `browser_cache` (since 2026-12-23) |
| `ChromiumBasedBrowsersCookiesDatabaseFile` | Covered: `browser_cookies` (since 2026-12-23) |
| `ChromiumBasedBrowsersExtensions` | Covered: `browser_extensions` (since 2026-12-23) |
| `ChromiumBasedBrowsersExtensionActivitySQLiteDatabaseFile` | Not covered, maybe: the browsers' other stores |
| `ChromiumBasedBrowsersFaviconsDatabaseFile` | Covered: `browser_favicons` (since 2026-12-23) |
| `ChromiumBasedBrowsersHistoryDatabaseFile` | Covered in part: `chrome_history` (Chrome and Chromium), `brave_history`, `opera_history`. Edge and Vivaldi are read since 2026-12-23. Not read on Linux: Yandex, Chrome Remote Desktop's profiles, Chrome's `Snapshots`, and `Archived History` |
| `ChromiumBasedBrowsersLoginDataDatabaseFile` | Covered: `browser_logins` (since 2026-12-23) |
| `ChromiumBasedBrowsersWebDataDatabaseFile` | Covered: `browser_autofill`, `browser_addresses`, `browser_payment_cards` (since 2026-12-23) |
| `FirefoxCache` | Covered: `browser_cache` (since 2026-12-23) |
| `FirefoxCookies` | Covered: `browser_cookies` (since 2026-12-23) |
| `FirefoxDownloads` | Not covered, low: Firefox before version 26 kept downloads here; `firefox_history` reads them from `places.sqlite` |
| `FirefoxHistory` | Covered: `firefox_history` |
| `FirefoxAddOns` | Covered: `browser_extensions` (since 2026-12-23) |
| `OperaHistoryFile` | Not covered, low: the history of Opera before version 15 |
| `ApacheAccessLogs` | Covered: `web_server_logs` |
| `ApacheConfigurationFolder`, `ApacheDefaultSiteConfigurationFile` | Not covered, maybe: web server settings |
| `ApacheErrorLogs`, `NginxAccessLogs`, `NginxErrorLogs` | Covered: `web_server_logs` |
| `WordpressConfigFile` | Covered: `credential_files` (since 2026-12-26), the database's name, account and password |

Out of scope:

- **Asking another vendor's agent for its state.** `CrowdstrikeAgentID`
  (runs `falconctl`).
- **Reading the log of a tool that watches the endpoint.**
  `OsqueryLogFiles`.
- **Whole folders of a user's files.** `UserDownloadsDirectory`.

### Worth adding

- `KubernetesKubeletPodManifest`: static pod manifests,
  `/etc/kubernetes/manifests/*.yaml`. The kubelet runs every pod defined
  there without asking the API server, so a file dropped there runs a
  container on every start of the node and passes no admission control.
  Done: `kubernetes_manifests`.
- `APTSources`, `YumSources`: package sources, `/etc/apt/sources.list`,
  `/etc/apt/sources.list.d/*` (`.list` and `.sources`), `/etc/yum.conf`,
  `/etc/yum.repos.d/*.repo`. A source an attacker adds supplies every
  later install and upgrade. Velociraptor reads the APT sources. Done:
  `package_sources`.
- `IPTablesRules`: the firewall rules loaded in the kernel (`iptables`
  and `nftables`), as opposed to the saved files `firewall_rules`
  reads. An attacker who opens a port or redirects traffic often does
  not save the change, so only the loaded rules show it. Done:
  `firewall_state`.
- `LinuxIfUpDownScripts`: `/etc/network/if-up.d/*`,
  `/etc/network/if-down.d/*` (with `if-pre-up.d` and `if-post-down.d`).
  Run as root each time an interface comes up or goes down: a known
  place for persistence. Done: `network_hook_scripts`.
- `LinuxUdevRules`: `/etc/udev/rules.d/*`, `/usr/lib/udev/rules.d/*`
  (and `/lib/udev/rules.d`, `/run/udev/rules.d`). A rule with `RUN+=`
  runs a program as root on a device event, at every start: a known
  place for persistence. Done: `udev_rules`.
- `UnixShadowBackupFile`: `/etc/shadow-`, with `/etc/passwd-`,
  `/etc/group-` and `/etc/gshadow-` beside it. The copies kept before
  the last change to accounts; set against the current files they show
  an account added or removed, or a password or group changed. Done:
  `local_accounts` and `local_groups`.
- `ApacheAccessLogs`, `ApacheErrorLogs`, `NginxAccessLogs`,
  `NginxErrorLogs`, `TomcatLogFiles`: web server logs,
  `/var/log/apache2/*`, `/var/log/httpd/*`, `/var/log/nginx/*`,
  `/opt/tomcat*/logs/*`, `/var/lib/tomcat*/logs/*`. On a server these
  are the record of exploitation, of web shells being used, and of
  data taken. Done: `web_server_logs` since 2026-12-23, Tomcat's access
  logs only.

Counts: Covered 166 (144 whole, 22 in part) / Windows or macOS only 0 / Not covered 75 / Out of scope 3. Groups, not counted: 24.
