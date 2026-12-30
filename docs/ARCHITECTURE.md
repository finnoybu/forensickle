# Forensickle architecture

This records the decisions made so far, what the code does today, and what
is still open.

## What Forensickle is

An endpoint forensics data harvester with a tenant server behind it, built
for solo DFIR consultants, small and midsize businesses, and organizations
with no forensics staff.

**Scope boundary: forensics only.** The agent never watches, detects, or
responds. No real-time monitoring, no alerts, no host isolation. It collects
when it is told to (on demand or on a schedule) and reports back. Forensickle
is not an EDR or XDR product and will not become one.

## Components

| Component | Role | Holds evidence? |
|---|---|---|
| **Registration server** (multitenant) | Tenant directory and agent registration by tenant ID | Never |
| **Tenant server** (one per organization, hosted or self-hosted) | Agent profiles and policies; collects, ingests, and processes data for its agents | Yes |
| **Agent** (Windows, macOS, Linux) | Installed and managed by a tenant, or run once as a standalone collector | Only in transit |

A self-hosted tenant still registers with the registration server so agents
can be registered to it. Evidence never passes through the registration server.

Registration is provisioning: it assigns an agent to a tenant and tells the
agent the tenant's address (its fully qualified domain name). After that the
agent talks to its tenant directly.

The agent has two modes that share one core:

- **Standalone.** Run a profile once and write a single package (a zip) to a
  location the operator chooses, for later transfer to a tenant. The operator
  can pick or edit the profile.
- **Managed.** Installed from a tenant. Idle until the tenant's configuration
  gives it an on-demand or scheduled task.

The agent is always obtained from a tenant, in either mode. A standalone
package can be viewed locally, kept on removable media and viewed later, or
uploaded to a tenant at any later time.

## Decisions

| Area | Decision |
|---|---|
| Agent language | Rust, one codebase for all three operating systems |
| Parsers | Rust, written once as a library and used by both the agent and the tenant's parse workers |
| Artifact definitions | JSON registry (`forensickle/registry/artifacts/`), the single source of truth for what an artifact is and where it lives |
| Tenant server | Python (FastAPI) |
| What a tenant can send an agent | Data (definitions, profiles, tasks). Never code. |
| Where parsing happens | On the endpoint for most artifacts. On the tenant for heavy ones (event logs, MFT, USN journal, full hives, and their macOS and Linux equivalents). The registry holds the default and a profile can override it. |
| Endpoint storage | No long-term storage on the endpoint. Sources are sent now or not preserved. |
| Device identity | The tenant issues the device ID. The endpoint calculates an instance ID and stores nothing. See "Identity" below. |
| Standalone results | Must be viewable locally with no tenant connection |
| Data parity | Collected data must be on par with Zimmerman's tools and Velociraptor. An artifact is not done until it is. See [PARITY.md](PARITY.md). Forensickle defines its own field names per artifact. |

## Identity

In a tenant with thousands of endpoints, the device ID is the only thing that
links evidence back to a machine. If two machines ever shared one, their
evidence would be merged and could not be used.

No value calculated on a machine can be guaranteed unique, because a copy of
the machine calculates the same value. So the two jobs are split:

| | Made by | What it is |
|---|---|---|
| **Device ID** | The tenant, once, the first time it sees a machine | A GUID. The tenant's key for the device. Unique because the tenant issues each one once. Never changes. |
| **Instance ID** | The endpoint, on every run | A calculation over four values read from the machine. Nothing is stored on the endpoint. |

The endpoint describes itself the same way every time. The tenant decides
which device that is. A package never carries a device ID.

### The instance ID

```
instance_id = SHA-256( firmware UUID | TPM key hash | OS install ID | VM generation ID )
```

Each input is trimmed and lower-cased, in this order, with `0` in place of a
value the machine does not have.

| Input | On Windows | Separates |
|---|---|---|
| Firmware UUID | From the firmware | Different hardware, virtual machines cloned by their hypervisor, cloud instances |
| TPM key hash | SHA-256 of the TPM's endorsement public key | Boards shipped with the same UUID |
| OS install ID | `MachineGuid` | Two installs on one machine |
| VM generation ID | The `VmGenerationCounter` device (`forensickle-core/src/vmgen.rs`) | Copies of a virtual machine that kept its UUID |

The generation ID is a value a hypervisor gives a virtual machine and changes
whenever it stops being the same continuous instance: cloned, copied,
imported, restored from backup, or started from a snapshot.

Every package records the four inputs beside the ID, and a grade:

- **strong**: a TPM key or a generation ID is among the inputs, so a
  manufacturer or a hypervisor vouches for it.
- **weak**: neither is. A copy of the machine could calculate the same ID.
- **incomplete**: an input could not be read, normally because the agent was
  not elevated. No ID is given: a wrong ID is worse than none.

Left out on purpose: network adapters, addresses, and disks. They change when
a laptop moves networks, a dock is plugged in, or a disk is replaced, which
would turn one machine into many. They belong in the configuration data
gathered with each collection.

### Boot history

Every manifest carries the machine's boot history as its own logs record it:
when the running system started, and every start still in the log. On one
machine this only ever grows. Two copies of a machine share it up to the copy
and differ afterwards. It is read, never written.

The log it is read from rolls over: on the test machine the oldest boot aged
out between two runs minutes apart. So a continuity check compares only the
entries two packages have in common and what follows them. An old entry that
is missing from the newer package is not a break.

### What the tenant does with them (not built)

| A package arrives with | The tenant |
|---|---|
| An instance ID and inputs it has never seen | Issues a new device ID. A weak grade is flagged for a person to confirm. |
| An instance ID it knows, whose history continues the last package's | Files it under that device |
| An instance ID it knows, whose history forks from the last package's | Holds it and issues a second device ID. This is a copy no calculation could tell apart. |
| A new instance ID whose first three inputs match a known device | Attaches it to that device as a new generation: a rollback, restore, or failover. If the earlier generation reports again it was a clone, and the new one moves to its own device. |
| No instance ID | Holds it for a person to assign |

Evidence is kept per instance, so a wrong guess can be corrected without
anything having been merged.

This gives one permanent ID per device that survives rollbacks, keeps clones
apart, is the same whether the agent runs standalone or installed, and does
not depend on the formula: if the formula ever had to change, the tenant
would map old and new instance IDs to the same device.

### To verify before the formula is frozen

- Which operations change the generation ID on each hypervisor. Confirmed
  from documentation for Hyper-V, vSphere, and QEMU (where it must be
  enabled per machine); reported for Citrix Hypervisor, Proxmox, and AWS
  Nitro; unknown for VirtualBox, VMware Workstation, Google Cloud, Oracle
  Cloud, Nutanix, and Parallels.
- That a TPM's endorsement key is stable across firmware updates on
  firmware-based TPMs.
- That the firmware UUID is assigned per instance on each cloud.
- The history check itself: log retention, cleared logs, clock changes.
  On Windows most starts appear as two log entries about a minute apart;
  what the second one is has not been established.

Not read yet: the TPM key and the generation ID on Linux, and boot history on
macOS. Reading the generation ID on Windows has only been type-checked; it
needs a Hyper-V or VMware guest to confirm.

## Profile settings

Each artifact in a profile has three settings:

| Setting | Values | Notes |
|---|---|---|
| `parse` | true / false | Ignored for artifacts that cannot be parsed |
| `collect` | `none` / `upload` | `none` still records each source's hash, size, and modified time |
| `parse_location` | `client` / `server` | Optional. Defaults to the registry value |

Rules applied when a profile is turned into tasks (`forensickle-core/src/plan.rs`):

1. Standalone runs always parse on the endpoint. There is no tenant to do it.
2. Parsing on the server needs the source there, so it forces collection and
   the tenant keeps what was uploaded.
3. An artifact's `can_parse` and `can_retain` flags cap what a profile can ask for.

This is what makes a two-pass investigation possible: a parse-only triage for
fast answers with little upload, then source collection from the machines that
matter. The caveat belongs in front of the investigator: a source that was
parsed but not collected may have changed or gone by the time it is collected.
The recorded hash shows whether it did.

Config files written by the Python collector (version 1.0, with a boolean
`retain`) still load.

## Package and result format

A standalone package is one zip, written in a single pass:

```
manifest.json             identity, collection ID, boot history, profile, and
                          the outcome for every artifact
collection.log            what the agent did, step by step, with times
report.html               the report, made from the manifest and the log; it
                          reads the results from the package (see Offline
                          report)
results/<artifact>.json   one result envelope per parsed artifact
results/<artifact>.<n>.jsonl
                          the entries of an artifact with too many to hold at
                          once, one to a line, written as they are read: a
                          file for each source, or one file where the entries
                          come from the running system or from sources that
                          have to be read together; the macOS unified log,
                          read together but divided, has one for each trace
                          file
sources/<folder>/<name>   collected source files, each under its own name
                          in a folder named for the folder it was in
```

`collection.log` is the agent's own account of the run: every source it
opened and how it was read, its size and hash, how long each step took, and
anything that went wrong. It is in the package so that how the evidence was
gathered can be examined with the evidence. What the manifest says of each
artifact is kept for what an investigator needs in order to read the
results; the telling of what was done is in the log.

The manifest says it in two lists, so that what needs weighing is not lost
among what only explains:

- `messages` is what went wrong or was left out: a file that could not be
  read, a pattern that could not be expanded, work that was stopped, a parse
  that failed, a file found and not hashed because it could not be opened.
- `notes` is how to read what is there, where nothing went wrong: a place
  passed over because it could hold nothing, how many of the files the
  entries name were looked up and found, a file past the size that is
  hashed, a database brought up to date from its logs, an artifact that no
  parser reads yet.

The report colours an artifact and counts it by its `messages` alone, and
shows its `notes` on the artifact's own page under "How to read this". The
log has both, each marked as what it is. A package made before the two were
told apart has everything in `messages`; the manifest's version did not
change, since a reader that knows nothing of `notes` loses nothing it had.

An artifact none of whose sources could be read, for the one reason that
macOS keeps them from every program, has the outcome `kept_by_macos` and
not `error` (since 2026-12-20). Its `messages` name each folder kept. It
is not counted among the errors: nothing went wrong that the collection
or the person running it could have put right, and the data is there, to
be had only from an image of the disk. It is given only where every
failure of the artifact is of that kind, and for the folders macOS has
merely been seen to refuse, only where the collection had Full Disk
Access; one other failure, or no such access, leaves it an `error`. An
artifact that read some of its sources keeps its outcome and names the
folder kept in its `messages`. The manifest's version did not change: a
reader that does not know the outcome shows it as one it does not know.

A collected source is stored under its own name, in a folder named for the
folder it was in on the endpoint: the first sixteen hexadecimal digits of the
SHA-256 of that folder's path. The path is written for hashing with `/`
between its parts and the drive as its letter alone, and in small letters
where the endpoint takes no notice of case, so `C:\Windows\System32\config\SAM`
is `sources/<hash of "c/windows/system32/config">/SAM`. Two folders of one
collection whose hashes begin alike are told apart by eight more digits. Files
that lay together stay together, so a registry hive sits beside its
transaction logs. The manifest records, for every source, the path it had
(`original_path`) and where it is in the package (`package_path`).

Paths are not mirrored in the package because they can be far longer than the
260 characters that many programs for opening archives accept on Windows: such
a program shows an error for a package with longer names in it and hides those
files. A full collection of one test machine held 341 such sources, the longest
of 500 characters. With this layout the longest name in that collection would
be under 200.

`forensickle-agent extract <package> --to <folder>` writes a package out with
every source back at the path it had, the drive letter as a folder:
`sources/C/Windows/System32/config/SAM`. That is the layout third-party tools
expect. It writes paths of any length, hashes each source as it is written,
and reports any that does not have the SHA-256 the manifest records.

When two artifacts name the same file it is kept once. If the file changed
between the two reads, the second read is kept as well, under
`sources_reread/<artifact>/`, and the manifest says so.

Sources are streamed from the endpoint into the package and hashed in the same
pass. Nothing is staged on the endpoint, and the package is written under a
`.partial` name until it is complete.

Several lanes are worked at the same time. The tables NTFS keeps of a whole
drive (`$MFT`, every folder's index, the change journal, `$LogFile`) take longer than every other
artifact together and share no source with any of them, so they have lanes
of their own. The other artifacts are sorted into groups that share no
source with one another: two artifacts that name the same file are in one
group, with anything that shares a file with either. A lane takes the next
group and works through it in order, so a shared file is still read once
and kept once, while different groups go forward side by side. How many
lanes there are follows from the processors the machine has: one for the
tables and one for the rest on a small machine, up to four and three on a
large one.

The tables are shared out a drive at a time, by the physical disk each
drive is on. Two tables on one disk that seeks (a spinning one) are read one
after the other, because two readers there only get in each other's way; a
disk that does not seek serves two at once; tables on different disks are
read side by side. Where Windows cannot say what disk a volume is on, that
volume's tables are read one at a time. A disk is let go as soon as a
table has been read from it, while what was read is still being parsed and
written, so the next table on that disk does not wait for that.

One artifact is also divided within itself: macOS's unified log, some
twenty-five million records. Each of its trace files is read, put into
words and compressed on one thread, as many at once as there are
processors, and goes into the package as a file of entries of its own, in
the order the files are read in. The entries are those one thread would
give, in the same order. On the test Mac (2026-12-15) writing the same 201
trace files took 30 s so and 104 s as one piece. Only compressed parts
wait for their turn, at most twice as many as there are threads.

Working side by side costs memory, since each lane holds what its artifact
is holding. Measured on a test machine with four NTFS drives on 2026-12-09:
the agent holds 11 to 13 MiB before it reads anything, an artifact read from
registry hives 270 to 300 MiB (the hives as collected and little more), and
each drive's `$LogFile` or folder indexes about 230 MiB while it is parsed,
so those two artifacts hold about 900 MiB with four drives at once. A
collection of the full profile held 1.7 GiB at its most, where it had held
2.1 to 2.5 GiB before a hive stopped being held twice and the larger
artifacts began writing their entries as they read them. The collection log
says the most memory held at one time, and `parity/source_sizes.py` prints
it beside the sizes of a package's largest sources.

Every folder's index (`ntfs_indexes`) needs the drive's whole file table to
find the folders. Where the file table is collected too, the copy of it
read for `mft_system` or `mft_data` is kept for the indexes, which wait for
it, and is let go once they have read it: each drive's table is read from
the drive once.

What the drives' tables come to is
still one artifact: `mft_data` has one outcome and one result, with a file
of entries for each drive, numbered by the drive's place among the
artifact's sources so that a drive has the same number on every run. Its
time is from the first drive begun to the last finished.

One lane writes the package itself. Each of the others writes a file beside
it, also under a `.partial` name, and a lane for the tables writes two (one
for parsed entries and one for the tables themselves, so that a table is
kept while it is being parsed). When all lanes are done, what those files
hold is moved into the package as it was compressed, and they are removed.
For as long as the run lasts they take up, beside the package, the
compressed size of what those lanes collected. `collection.log` is one
account in the order things happened, whichever lane they happened in.

A source too large to hold in memory while it is parsed is the exception. A
volume's file table is one to several gigabytes and changes all the time, so
it is read once into a working copy in the folder the package is being
written to, never the system drive unless the operator chose it. The copy is
hashed, parsed, put in the package if the profile keeps sources, and removed.
One table is worked on at a time, so the folder never holds more than the
largest. The hash, the kept copy and the entries are all of that one reading.

A volume's change journal is read the same way, with one difference. The
journal file is as long as everything ever written to it, often more than ten
gigabytes, but Windows gives the oldest part back to the volume and only the
last stretch holds anything. The part with no place on the volume is not
read: the working copy, the hash and the kept copy start where the journal's
contents start. The source's record in the manifest says where that is, in
`starts_at`, and the log says so too. Each journal record carries its own
place in the whole journal (`usn`), so nothing is lost by the shorter copy.

Event logs are ordinary files, several hundred of them, with more events
between them than should be held at once. They are worked through the same
way, one log at a time: read once, hashed, kept if the profile keeps sources,
parsed, and its events written to the package as they are read. A log with no
events in it gets no file of entries.

Every parsed artifact uses the same result envelope (schema version 2):
`schema_version`, `artifact_id`, `identity`, `parse_time`, `parsed_on`,
`parser_version`, `source_files`, `entries`. All timestamps are UTC epoch
milliseconds. This replaces the shape the Python collector writes, so the
existing HTML viewer does not read it yet.

An artifact with more entries than should be held at once (a file table has
one for every file on a drive) leaves `entries` empty and names its
`entries_files` instead, with an `entry_count` and a `summary` of counts.

## Viewing a package

`forensickle-agent view <package>` shows the report. For most packages that
is one HTML file with everything inside it, which opens anywhere with no
agent and no network.

A page cannot hold millions of rows. A package with an artifact that large is
shown by the agent itself: it serves the same page to a browser on the same
machine, and the page asks it for rows a screenful at a time, already
searched, filtered and sorted, so every row is in the report. The agent first
puts those entries into a SQLite database in the system's temporary folder
and says where it is. The database holds the package's entries, so it is
removed when the report is closed (Ctrl-C, or closing the window).
`view --keep-index` keeps it, so that the same package opens at once the next
time; a kept database is used again only for a package with the same hash,
and only if it still holds every row it was built with. The package is never
changed.

What is served is evidence. The agent listens on the machine's own address
only, every address carries a key made for that run, and a request naming
any other host is refused.

`view --output <file>` still writes the one-file report for such a package;
it shows the large artifact's counts and says where its entries are.

## Reading what was kept from shadow copies

`forensickle-agent shadow <package>` reads the files `shadow_copy_files`
kept with the parsers of the artifacts they belong to. Like the timeline it
is made from a package and not during a collection.

- **Which file a copy held.** The survey says of every file in every copy
  whether it was kept, is the same as in a later copy, or is the same as
  the file on the volume. Following that gives the artifact's whole set of
  files as the copy had it: a hive from one place and its logs from
  another. A file that is as on the volume is read from the package where
  another artifact of the same collection kept it.
- **Which artifacts.** Every Windows definition with a parser whose source
  paths name a kept file. Nothing is listed for this in the code: a
  definition's own paths decide it.
- **What is written.** Copies are read from the latest to the earliest and
  an entry is written the first time it is seen, with the copy's number
  and time. Entries that the files on the volume give too are marked
  `also_now` and left out unless `--all` is given. Two entries are the
  same when everything the parser reports is the same, how the hive had to
  be read aside.
- **What it cannot say.** Without the artifact's live files in the package
  nothing says which entries are new, and all are written. A copy whose
  files are all as on the volume, or all read already for a later copy, is
  passed over.

How a hive in a copy is told from the hive on the volume matters here.
Windows writes to a registry hive and its logs without changing the
files' modified time, so the survey compares those by their contents, by
SHA-256. The first version compared size and time alone and took every
older `SYSTEM`, `SAM` and `NTUSER.DAT` for the file as it is now; the
second compared a hive's first block as well (its sequence numbers, time
of last write and checksum), which still took two copies of `SOFTWARE`
and of its log with different contents for the file now, since that
block need not change when the rest does. Both were found by running
this command on real copies and are corrected.

A copy's file table is kept only where a profile asks for it, as a file
named `%SYSTEMDRIVE%\$MFT` with `"shadow_copies": true`: it is the size
of the drive's own table for each copy. No one may open it, in a copy or
on the drive, so it is read from the copy's device by its record as the
live table is from the drive (`forensickle_core::rawread`), and kept from
every copy without being compared, since it changes whenever any file
does. Read back, it goes to the parser of `mft_system`, whose source path
it fits, and the rule above does the rest: a file or folder is written
once, from the latest copy that shows it so, and left out where the
drive's table today shows it the same way. The entry that asks for it
collects the drive's table too, which is what it is compared with. A
copy of another drive is read by the same parser, and its entries are
under `mft_system`.

## One timeline from a package

`forensickle-agent timeline <package>` writes every time in every
artifact's entries as one file, in order. It is made from a package and not
during a collection: a package already taken can be put in order on another
machine, and what a time means can be corrected without collecting again.

- **What is a time.** A field whose name ends in a word that names one
  (`created`, `last_run`, `visit_time`, `key_last_write`) and whose value is
  a whole number of milliseconds between 1980 and 2200, or a list of them.
  A length of time (`foreground_cycle_time`) and a time not yet come
  (`expires`) are not.
- **What it means.** One word for each line: `created`, `modified`,
  `accessed`, `run`, `visited`, `logged` and so on, from the field's name.
  Both rules are data, in `forensickle/registry/timeline.json`, built into
  the agent; an artifact can be given its own answers there, and its own
  choice of the fields that describe an entry in a line.
- **A line.** `time`, `meaning`, `artifact`, `time_field`, `source`, `user`,
  `description`, and `entry_file` with `entry_index`: the file in the
  package the whole entry is in and its place there, counted from 0.
- **UTC only.** Every number a parser reports is UTC. Local time with no
  zone is kept as text by the parser that meets it, and text is not placed;
  the command names the fields left out for that reason.
- **Size.** Artifacts with an entry for every file are left out unless
  named or `--all` is given. Lines are sorted in runs of 400,000 written
  beside the output and merged, so the whole is never held at once.

## Repository layout

```
legacy/                      the Python prototype: app, GUI and collectors (macOS and Linux still only here)
forensickle/registry/        artifact definitions, shared by the Rust agent and the prototype
agent/                       Rust workspace
  crates/forensickle-core             registry, profiles and plans, envelope, hashing, paths, identity, account SIDs
  crates/forensickle-parsers          the Parser trait and the parsers
  crates/forensickle-live             live collectors: what exists only on a running system
  crates/forensickle-agent            the forensickle-agent binary
server/tenant/               tenant server (FastAPI)
parity/                      reference mappings and the comparison harness
demo/                        end-to-end demo script
docs/                        this document, the parity standard and the coverage notes
images/                      the logo and icons, built into the agent's window
```

## What works today

Agent (`forensickle-agent`):

- `list`: every artifact for a platform, where it parses by default, and
  whether it has been ported to Rust.
  Artifacts are listed in thirteen groups, in this order: Program
  Execution, File and Folder Activity, File System, Web Activity, AI
  Tools, Cloud Storage, Remote Access, Network, External Devices,
  Persistence, System and Software, Logs, and Asked for (the files a
  config file names by pattern, below). The order is the registry's
  (`GROUPS`), and the report and the window follow it. Artifacts read from one source (the Amcache
  hive, the SRUM database) are shown together as a family, and one read
  from the running system is marked `live`.
- `profile <name>`: print a built-in profile as an editable config file.
  A config file (version 2.1) selects artifacts by name, each with
  `parse` and `collect`, and may also ask for files of its own under
  `files`: each with a `name` (letters, digits, `_` and `-`), the
  `patterns` to look for, written as a definition's source paths are
  (`~` for each person's home, `*` and `**` for anything), how to `parse`
  what is found (`plist`, `sqlite`, `text`, or `none` to keep the files
  unread), and whether to `collect` them (`upload`, the default, or
  `none`). Each becomes an artifact named `asked_<name>` for that
  collection: collected like any other, read with a reader for its kind
  that gives everything the file holds (every key, every row of every
  table, every line), shown in the report under "Asked for", and written
  into the manifest with its patterns under `asked`, so a package says
  what was asked for. Patterns reach the machine's own volumes alone, as
  every definition's do. A file with `"shadow_copies": true` is looked
  for in every shadow copy as well, by the same patterns, where the
  collection takes `shadow_copy_files`. Example:

  ```json
  {"forensickle_config": true, "version": "2.1", "profile_name": "case 12",
   "artifacts": {"hosts_file": {"parse": true, "collect": "upload"}},
   "files": [{"name": "example_prefs",
              "patterns": ["~/Library/Preferences/org.example.*.plist"],
              "parse": "plist"}]}
  ```
- `collect --profile <name|file> --output <dir>`: standalone collection into a
  package. The package carries its report; `view` shows it.
- `collect` and `identity` only run with administrator or root rights.
  Started without them, the agent asks for them (the Windows consent prompt,
  or `sudo`) and runs again with the same arguments. There is no way to
  collect unelevated: such a collection would be missing locked files, most
  process details, and the machine's identity.
- `identity`: print what this machine reports about itself: its instance ID,
  the values it is calculated from, and its boot history.
- `view <package>`: write a self-contained HTML report from a package, for
  viewing offline. `--open` opens it in the default browser.
- All 425 registry definitions load. Per-user paths (`%APPDATA%`, `~`, and so
  on) expand to every user profile on the machine, with `*` and `?` wildcards
  and `**` for any depth of folders. `%ALLDRIVES%` stands for every drive
  (each has a recycle bin of its own), and a last part written
  `name:stream` names a second stream of data NTFS keeps with a file
  (`*:Zone.Identifier`).
- Parsers (`forensickle-parsers`): 227 of the 233 Windows artifacts, listed
  by group in the README. `hosts_file` is also parsed on macOS and Linux.
- Live collectors (`forensickle-live`): processes, network connections, the
  DNS and ARP caches, drivers, handles, SMB sessions, shadow copies, WMI
  event subscriptions, the event message catalog, each disk's partition
  table and physical disks, BitLocker's state, Outlook's data files,
  network interfaces, shares, each process's loaded modules and the
  audit policy. `process_list` and
  `network_connections` also run on macOS and Linux; the rest are Windows
  only.

Tenant server:

- `POST /api/v1/packages`: receive a package, verify it, store it unchanged.
  Verification rejects unsafe entry names, a package for another tenant, a
  result from a different endpoint than the manifest, and any source whose
  bytes do not match its recorded hash.
- `GET /api/v1/packages` and `GET /api/v1/packages/{id}`.
- Requires a bearer token. A tenant with no token configured accepts nothing.

## Offline report

`forensickle-agent view <package>` writes one HTML file holding the package's
manifest, every parsed result, and the page that displays them. It loads
nothing from the network, so it can be copied to removable media and opened
on any machine with a browser, with no tenant and no Forensickle installed.
The package is read and never changed; the report records the package's
SHA-256 so the two can be tied together.

One file can hold only so much. A browser gives up on a page whose data runs
to several hundred megabytes: a page of 740 MiB was seen to open with nothing
in it. So where a package's results, manifest and log together come to more
than 100 MiB, or it has an artifact whose entries are in files of their own,
`view` does not write a file. It serves the report to a browser on the same
machine instead: the page then holds no entries at all and asks the agent for
the rows it shows, a screenful at a time, for every artifact. Asked for a file
all the same (`--output`), it refuses a package past that size and says why.

The window's View Results button opens the report the package carries
(below), written out beside the package. It needs nothing left running and
shows a package of any size.

The report shows the collection overview (endpoint, profile, whether the run
was elevated, on macOS whether it had Full Disk Access (`full_disk_access`, absent where it cannot be told), and each artifact's outcome with its notes), and for each
artifact its entries and its source files with their hashes and timestamps.
Tables can be searched, filtered per column, sorted, and trimmed to chosen
columns; selecting a row shows every field in full. Times are shown in UTC.

A column's filter is one condition, and where the condition says what a
value is or holds (equals, contains, starts with, ends with, and their
opposites) it takes as many values as the reader adds. A row is shown if it
matches any of them: "equals SAM or SYSTEM". Where the condition says what
a value is not, a row that matches any of them is left out: "does not equal
SAM or SYSTEM" leaves out both. A condition that compares (at least,
before) or asks for true or false has one value. The page filters the rows
it holds and the agent the rows it serves, by the same rule. What narrows a
table is said under its tabs: each column's filter in words and the
search, each with a cross that takes it off. Choosing one opens its dialog.

Each table has an Export button, which saves the reader's view of it as a
`.csv` or a `.tsv` file: the rows that pass the search and the filters, every
one of them and not only the page in view, in the order they are sorted, with
the columns that are shown, in the order they are shown. The first row names
the columns. Each value is written as the table shows it, so the file can be
checked against the report, and the file's name says which artifact it is of
(`prefetch.csv`, or `prefetch_filtered.csv` where a search or a filter
narrows it).

- The file is UTF-8 and begins with a byte order mark, without which some
  spreadsheet programs read it in the machine's own code page and garble
  names outside ASCII without saying so. A few command-line tools read the
  mark as part of the first column's name.
- `.csv` follows RFC 4180: a value holding a comma, a quote or a line break
  is quoted, a quote inside it is doubled, and rows end with CRLF.
- `.tsv` has no quoting, so a tab is written as `\t`, a line break as `\n`
  or `\r`, and a backslash as `\\`. One row stays one line and the value can
  be had back. Rows end with CRLF.
- Every value is written exactly as collected. A spreadsheet program reads
  text that begins with `=`, `+`, `-` or `@` as a formula, and such text
  comes from the machine examined (file names, command lines, browsing
  history), so the dialog has a checkbox, not ticked by default: "Neutralise
  formulas for spreadsheet programs". Ticked, each such text is written with
  a single quote before it. Numbers, times and booleans are never changed,
  so a negative number stays a number. With the box unticked, every value in
  the file equals the value in the report.
- There is no limit on rows. Served by the agent, the file is written as it
  is read from the index and takes no more memory for millions of rows than
  for ten. Where the page holds the rows, or reads them from the package, the
  browser writes it. An export that cannot be finished saves no file, or is
  reported by the browser as a download that failed: a file cut short could
  be taken for a whole one. Changing the view while the browser is writing a
  file stops the export for the same reason.

Everything in a package came from an endpoint and may be hostile. The page
writes values as text only, and the data is escaped so that nothing in it can
end the script it is embedded in.

### The report inside the package

Every package also carries the report, as `report.html`, written last, after
the manifest. It is the same page holding the manifest, the log and what the
registry says of each artifact, and none of the results: the package already
holds those, and a page with every entry of a large machine in it is more than
a browser can open. A browser does not let a page opened from disk read any
other file, so the page asks the reader to pick the package (or drop it on the
page). It checks that the package is the collection it describes, by its
collection ID, and then reads each artifact out of the zip when it is opened,
unpacking it in the browser. Nothing is sent anywhere.

- The overview, the artifact list, every note and every source file's hash
  are shown before the package is picked: they are in the manifest.
- An artifact whose entries are in files of their own (event logs, the file
  table) is never held whole. The page reads it through once for a search, a
  filter or a sort, keeping only each matching row's number and the value it
  is sorted by, and then reads the rows of the page shown. Every row can be
  reached. Going on to the next page carries on where the last one stopped;
  going back, or to rows far apart, unpacks a file again from its start.
- Event messages are put together from the templates in the package, by the
  same rules the agent uses.
- The report cannot record the package's own SHA-256, since it is inside
  what is hashed. It carries the collection ID, and the manifest names it in
  its `report` field. It is made from the evidence and is not evidence.

It is the size of the page alone, a few hundred kilobytes, and takes no
measurable time to write.

Limits today: there is no export to CSV, and the page does not verify the
package's source hashes.

## Locked files

Windows keeps some files open for itself and refuses everyone else, even an
administrator: the registry hives above all. `forensickle-core/src/rawread.rs`
reads them from the disk underneath:

1. Open the file for its attributes only, which Windows allows on a locked
   file.
2. Ask the file system where the file's data lies on the volume.
3. Open the volume and read those clusters.

A source is opened the ordinary way first and read from the volume only when
that fails with a sharing violation. A file another program has locked part
of (a byte-range lock: sync clients and remote-access tools keep such lock
files) opens the ordinary way and then fails part-way through reading; what
was written of it to the package is taken back, and it is read again, whole,
from the volume. Either way the source's record in the manifest says
`read_from_volume`, and the log says why. Nothing is written, and no driver or
shadow copy is needed.

Every source's record also has `read_method`: `file` for one opened the
ordinary way, `volume` for one read from the clusters of the volume. The two
differ in what they can leave behind. Reading a file the ordinary way sets
its last-access time, where Windows is set to keep those; reading the volume
cannot. So a file opened the ordinary way is opened with Windows told to
leave that time alone for whatever is read through that opening
(`forensickle-core/src/last_access.rs`). Telling it takes the right to
write the file's attributes, so the file is opened with that right beside
the right to read; nothing is written to the file or its attributes. Where a
file cannot be opened that way (the account has no such right, or the volume
cannot be written to) it is opened to read only, and its time may then be
set. The manifest's `last_access` says how the machine was set when the collection ran:
`setting` is the registry's `NtfsDisableLastAccessUpdate` as stored, and
`meaning` says whether the times are kept and whether a person or Windows
chose. It is null where the setting could not be read. A source's own
`accessed` time is read before the agent opens the file, so it is the time as
the agent found it either way.

On macOS and Linux a source may be a link, or not an ordinary file at all. A
link's record has `link_target`: where it points, as the link says it, whether
or not anything is there; its content is that of what it points at. A path a
pattern matched that is neither a folder nor an ordinary file is recorded and
not opened, since a device can give bytes without end (`/dev/zero`) and a fifo
can wait for ever: its record has `kind` (`character_device`, `block_device`,
`fifo`, `socket`, or `link_to_nothing` for a link whose target is not there),
`size` 0, an empty `sha256`, and the path's own times, and the log says so.
The parser is given it as an empty file, so that it is in the results too.
A unit masked by a link to `/dev/null`, or a shell history sent there, is
found this way. A folder a wildcard matched is passed over, as before.

What an investigator should know about a file read this way: it is what was
on the disk at that moment. Changes Windows was still holding in memory are
not in it, and the file may have changed while it was read. A hive collected
this way is like one from a machine that lost power, so each hive's
transaction logs (`.LOG1`, `.LOG2`) are collected with it.

A hive is read from the copy that was collected and no second copy of it is
made. Where its logs change it, only the blocks they change (a hive is made
of blocks of 4,096 bytes or a multiple of that, and nothing in it lies
across two) are held apart with the changes made in them, and everything
else is read where it is. A hive whose blocks cannot be told apart, or more
than half of which the logs change, is copied whole as before.

A file small enough that NTFS keeps its contents inside its own record (up
to about 700 bytes: lock files, small settings) has no clusters of its own;
its contents are read from that record, which is on the volume too.

A path can name one of a file's streams (`a.txt:Zone.Identifier`), and the
stream it names is what is read, whether it is kept in the record or in
clusters of its own.

The files NTFS keeps for itself at the root of a drive (`$LogFile`,
`$Boot`, `$Secure` and the others) cannot be opened even for their
attributes. Each has a record number that is the same on every NTFS volume,
so its record is read by that number and its streams found in it: that is
how `$Secure:$SDS`, where NTFS keeps every set of file permissions, is read.
A stream that has grown in many pieces can need more records than its own to
list where they all are. The record then holds a list of the other records,
and the stream is put together from each, in order; if the pieces do not
follow on from one another, nothing is read and the log says why.

Every folder's index (`$I30`) is read the same way, and gathered into one
source for each drive (`forensickle-core/src/ntfs_index.rs`). There is no
file to open: the drive's file table is read record by record, and for
each folder in use its index root, the bitmap of its index records in use,
and its index records from where they lie on the volume, are written one
folder after another. A folder whose index is spread over more than one
record is put together once the whole table has been read. Index records
are read only after the whole table has been, in the order they lie on the
volume: on a spinning disk, reading each folder's as its record came up
sent the disk back and forth and took six minutes for one drive. Places
close together are read in one go, the gaps between them and all, up to
16 MiB at a time. How large a gap is read through is chosen for each drive
from where its index records lie: the gap that makes the fewest reads and
the fewest bytes read, counting a read as costing what about 100 KiB of
reading does. How long the index records of a spinning disk take is
set by how much of the disk they are spread over more than by how they are
read: on the drive this was measured on, the index records of 143,000
folders lay across about 13 GB of it, and reading each folder on its own
(136 s), reading through gaps of up to 1 MiB (13.1 GB read, 119 s) and
through the gap chosen this way (128 KiB: 5.4 GB read, 118 s) all took
about the time the disk takes to pass that stretch under its head. What could not
be read of a folder is written with it, and reported with its entries.

Not handled, and refused with a message saying so: files NTFS has compressed
or encrypted, and volumes that are not NTFS.

## Reading once

A source that is parsed on the endpoint is read exactly once
(`forensickle-core/src/snapshot.rs`). The hash, the copy kept in the package
and the parser all work from those same bytes. So what was analyzed is what
was preserved, and anyone who parses the preserved copy gets the same
entries. This matters most for a file that is changing while it is read.

The bytes are held in memory, up to 256 MB for one source. A larger source
is copied to a temporary file in the folder the package is being written to
and removed as soon as it has been parsed; the manifest notes when that
happened. With the package going to external media, nothing is written to
the endpoint's disk.

A source that nothing on the endpoint will parse is not held at all: it is
streamed into the package and hashed in the same pass.

The same holds across artifacts. Before a collection starts, the agent works
out which sources more than one artifact in the profile will read: a
registry hive is the usual case, since many artifacts come out of the same
one. Each of those is read once, when the first artifact reaches it, and that
one reading is handed to the rest. They all describe the same bytes at the
same moment, the source is hashed once and kept in the package once, and the
reading is let go as soon as the last artifact that wants it has had it. The
manifest notes which artifacts were handed a reading an earlier one took.

Parsers are handed something to read, never a path. On an endpoint that is
the snapshot; on a tenant it is the uploaded copy. This is also what lets a
locked file be parsed.

A snapshot is not atomic. A file can still change while it is being read,
as with any live collection.

## Room on the drive written to

A collection writes to one folder: the package, and while it runs the
working copy of any source too large to hold in memory. On a drive that is
nearly full that could take the last of its room, which harms the machine
being examined. So 1 GiB is always left free on the drive written to:

- A collection is not started on a drive that already has less than that.
- A large table is kept in the package only where keeping it leaves the
  reserve. Where it would not, the table is still read and parsed, and the
  log and the artifact's messages say it was not kept.
- As a working copy or a file of the package is written, the room left is
  looked at again every 64 MiB. Lanes write side by side and none knows
  what the others are about to write, so a look before writing is not
  enough. A working copy that would cross the reserve is stopped and
  removed, and that source is reported as not read. A file of the package
  that would cross it stops the collection, which removes its unfinished
  files: they are what is using the room.
- The log's opening lines say how much was free at the start.

Not yet run on a drive that is in fact nearly full: the checks are tested
each on its own, with a reserve set above what the test drive has.

## Looking files up on the endpoint

Some artifacts name a file and say little or nothing about its contents.
Shimcache records a path and a modified time; Amcache records a path, a size
and a SHA-1 that Windows took when it first saw the file. While the agent is
on the endpoint it goes to each path those entries name and records what is
there now (`forensickle-agent/src/enrich.rs`): whether a file exists, its
size, its modified time, and its MD5, SHA-1 and SHA-256.

Those `on_disk_*` fields describe the file at that path at collection time.
It is not necessarily the file the artifact recorded, because a file can be
replaced. `on_disk_unchanged` says whether what the artifact recorded still
matches: the modified time for Shimcache, the SHA-1 for Amcache (for files
under about 31 MB; Windows hashes only the start of a larger file, and the
size it records is often not the size on disk).
A `false` there is worth an analyst's attention.

This step belongs to the agent, not to a parser. A parser never touches the
endpoint, which is what lets the same parser read an uploaded hive on a
tenant; there the `on_disk_*` fields stay empty. Each distinct path is read
once in a collection, however many artifacts name it, so every artifact
reports the same reading of a file; up to eight files are read at a time.
The files are opened so that reading them does not set their last-access
times (see `read_method` above).

Shortcuts, jump lists, the recycle bin and Zone.Identifier streams name
files a user opened, deleted or downloaded, which can be any size. Those
are looked up the same way, with two differences: a folder at the path is
reported as found (with no size or hashes), and a file larger than 2 GiB
is found and described but not hashed, so that one disk image in a
Downloads folder does not hold a collection up. The artifact's notes say
how many were passed over. A path on a network share is never looked up,
and neither is a path on a drive letter that is not one of the machine's
own fixed or removable drives (a mapped network drive): that would reach
another machine. The notes count those too.

## Files a cloud service holds

OneDrive's Files On-Demand, and the same in Google Drive, Dropbox and
others, leave a placeholder for each file that looks like any other: its
name, size and times are on the disk, its contents are not. Reading one has
Windows download it there and then. For an examination that would change the
machine (the file is downloaded and kept, and the service records that it
was), could wait on the network without end, and would give the hash of
whatever arrived, not of anything that was on the disk.

So the agent asks for a file's attributes from its directory entry first,
which does not open it (`forensickle-core/src/cloud.rs`), and never reads a
file marked as held elsewhere (offline, recall on open, recall on data
access):

- a source that is such a file is not collected, and the artifact's notes
  say so and why;
- a file an entry names is described from its directory entry (size and
  times) and not hashed, and the notes count how many;
- a folder whose listing a cloud service holds is not listed, and a
  stream is not looked for on such a file. The notes say which.

## Work that gets no further

A collection must finish on any machine. A read from a failing disk, a call
into the system that never answers, or a parser that has lost its way in a
damaged file must not hold up the rest. Slow work that is getting somewhere
is never stopped: a file table of millions of records takes as long as it
takes. So work counts its progress, and a watchdog stops work whose count
has not moved for the stall limit, 5 minutes (`forensickle-agent/src/watch.rs`):

- **Reading a source** counts each read. A read the thread is blocked in is
  cancelled (`CancelSynchronousIo`), so it fails at once.
- **Parsing** runs on a thread of its own and counts each entry it hands
  over. A parser that hands over nothing more is left to itself, and what
  it gave before is kept. A parser that gives all its entries at once has
  nothing to count while it works, and is given three times the limit.
- **Looking files up** counts each file; files not yet got to when it is
  stopped are left not looked for, not reported missing.
- **A live collector** (processes, handles, network state) that has not
  answered within the limit is left, and nothing of it is kept.
- **`esentutl`**, which brings a database copied in use up to date, is
  given five minutes and a minute more for every 64 MiB of logs, and is
  ended if it has not finished. The database is then parsed as it was
  copied.

An artifact any of whose work was stopped is marked `incomplete` in the
manifest, and its notes say what was stopped and how far it had got. The
window, the command line and the report show it as incomplete, never as
complete. A stopped thread may hold a working copy open, which is then
left in the working folder. The registry's per-artifact `timeout` is not
used by the agent.

## A fault in the agent itself

A file that is damaged, or made to be, can find a mistake in the code that
reads it. Such a mistake must cost one artifact and not the collection:

- **The fault is caught where the artifact is run.** A parser or a live
  collector runs on a thread of its own, and one that fails is reported as
  failed. The rest of the work on an artifact (finding its sources, reading
  and keeping them) is caught too. Either way the artifact's status is
  `error`, its notes say the agent failed and with what words, and the
  other artifacts, the log and the manifest are written as they would have
  been. The release build does not end the program on a fault.
- **Arithmetic is checked in the release build**, as it is under test. A
  number in a file too large for what is done with it is a fault that is
  caught, not a wrong answer that passes for a right one. Where a file can
  honestly hold such a number (a time far out of range), the code gives no
  value for it in place of failing.
- **What a file says about its own size is not trusted with memory.** Room
  is made for what is there to read, not for what a count or a length
  claims, and lists and templates that refer to one another are followed
  only as far as the file could really hold.

## Known gaps in what is ported

- `process_list` on macOS and Linux has one-second start times and no token
  or signature details.
- `dns_cache` reads WMI through a library that only builds on Windows, so
  that module is the one piece of Windows code not type-checked elsewhere.
- A user's Desktop and Downloads folders are looked for under `Users` on
  every drive and under OneDrive, which covers the usual ways they are
  moved. Where they have been moved somewhere else, the agent does not yet
  ask the registry where; `user_sid` is filled in only for folders under
  the profile itself.
- `psreadline` reports the profile folder's name as the user name, which is
  not the account name where an account has been renamed.
- The Python collector's `endpoint_id` (firmware UUID, disk serial, and MAC)
  has no equivalent in the Rust agent, by design. See "Identity".

## What does not exist yet

- **Parsers.** 238 of 244 Windows artifacts are ported. Each is compared with a
  reference tool where one could be run; `docs/PARITY.md` says which were
  and which were not. The other 6 are collected and not parsed:
  sources no reference tool reads, no product was installed to test
  against, or files an examiner commonly wants that have no parser
  yet.
- **Collection methods.** Plain files, locked files (see "Locked files"),
  the NTFS file table and change journal, event logs, SQLite databases
  (each with the log of changes beside it), ESE databases (brought up to date from
  their logs by Windows' `esentutl`), the files NTFS keeps for itself (the
  transaction log, every folder's index, the boot sector and the security
  descriptors), and the live collectors. Live registry reads are not
  implemented.
- **Managed mode.** Enrolment, check-in, tasking, scheduling, streamed upload.
- **Registration server.** Not started.
- **Tenant.** No database, no parse workers, no web interface, no user
  accounts. The bearer token is a placeholder for real agent authentication.
- **Agent.** No installer or
  service.

## Build and run

Agent (needs a Rust toolchain, https://rustup.rs):

```
cd agent
cargo test
cargo build --release
target/release/forensickle-agent list
target/release/forensickle-agent collect --profile triage --output E:\cases\001
```

On Windows, run `cargo test` from a prompt opened as administrator.
Sixteen of the tests there read the volume itself or ask what only an
administrator is told (most are in `forensickle-core/src/rawread.rs` and
the `win_*_check.rs` files of `forensickle-live`), and without the rights
each skips itself. A test that skips itself passes, so a run from an
ordinary prompt reports no failure and has not run them. The suite is
also run on GitHub for every change to `dev`, on Windows with
administrator rights, on macOS and on Linux
(`.github/workflows/tests.yml`); that run stops before the tests if it
does not have the rights. No test on macOS or Linux skips itself for
want of root.

Five development aids are built as examples of the parsers' crate, for
looking at a file the way the parsers read it:

```
cargo run --release -p forensickle-parsers --example hivedump -- <hive> [--key PATH] [log ...]
cargo run --release -p forensickle-parsers --example hivetree -- <hive> <key path> <depth> [log ...]
cargo run --release -p forensickle-parsers --example hivevalue -- <hive> <key path> <value name> [log ...]
cargo run --release -p forensickle-parsers --example hiveshared -- <folder>
cargo run --release -p forensickle-parsers --example parse -- <artifact> <original path>=<local file> ...
```

`hivedump` loads a hive with its logs and says what replaying them did;
`hivetree` prints a key and what is under it; `hivevalue` prints one value
in full, as hex beside text, for working out a layout that is not
published; `hiveshared` checks that every hive under a folder reads the
same from a shared copy, with only the changed blocks held apart, as it does
copied whole, and prints counts only; `parse` runs one parser over files on
disk.

Every build knows which it is. Its version is the release's, the one in
`agent/Cargo.toml`, which is also the tag's and the one the sites give.
Beside it is the build's number: the count of commits behind the source it
was built from, which goes up with each commit and is the same wherever
that commit is built. With them go the commit, a mark if the source had
been changed since that commit, and the time of the build:
`forensickle-agent --version` prints
`0.5.6 (build 490, f2f2bbe, modified, built 2026-12-04 03:01 UTC)`. The
window's title gives the version and its About page all of it. The same is
in the first line of the collection log and the package's manifest
(`agent_version`, and `agent_build` with the number, the commit, the mark
and the time), so a package says which source made it. Builds between
commits share a number and differ in the time and the mark. A build made
without git, or from a download or a clone without its history, has no
number and says the commit is not known.

### Where release builds are made

A build to hand to someone else is made from the tagged commit, on a
machine of the kind it is for. None is cross-compiled: a build made on
another kind of machine is one no test has run.

- **Linux.** On GitHub, one machine for each processor, x86_64 and
  ARM64, by `agent/linux/build.sh`. The workflow in
  `.github/workflows/tests.yml` already makes both this way for every
  change and runs the tests on both. The standard build has SQLite and
  Zstandard inside it, compiled with musl's C compiler, which is one more
  reason to build where it will run: building for the other processor
  would need a second C toolchain kept in step. A Linux build is not
  signed. Its SHA-256, which the script prints, goes with it.
- **macOS.** On a Mac that holds the signing key, by
  `agent/macos/bundle.sh --universal --notarize`, which makes one
  application for Apple silicon and Intel, signs it with the Developer
  ID in the keychain and has Apple notarize it. Apple's
  tools build both halves on either kind of Mac. The key stays on that
  Mac and is not given to GitHub, which only runs the tests.
- **Windows.** On GitHub's Windows machine, for x64. That build also
  runs on Windows for ARM, where Windows translates it. The agent builds
  for ARM64 as well and passes its tests there, and that is not a
  release build for now. Signing waits on a certificate, and where the
  certificate has to be kept will decide which machine signs.

Nothing is published yet: Forensickle is given out as source, and the
builds above are made to check that they can be. Ready-made builds wait
on licensing and signing being settled.

Tenant server:

```
cd server/tenant
pip install -e .[dev]
pytest
uvicorn --factory forensickle_tenant.app:create_app
```

The server reads `FORENSICKLE_TENANT_ID`, `FORENSICKLE_INGEST_TOKEN`, and
`FORENSICKLE_DATA_DIR` (default `var/forensickle-tenant`) from the environment.

Set `FORENSICKLE_AGENT_BIN` to the built agent to include the end-to-end test
that uploads a real package.

## Demo

`python demo/demo.py` builds the agent, runs a small standalone collection on
this machine, starts a local tenant, uploads the package, and then shows the
tenant refusing a tampered copy. It installs the tenant's Python dependencies
into `var/demo/venv` on the first run and writes only under `var/demo/`.

## Roadmap

1. **Windows standalone collector.** Largely in place: locked files, the
   NTFS artifacts, and 238 of 244 Windows artifacts parsed, each compared
   with Zimmerman's tools or Velociraptor where one could be run. What is
   left: the six artifacts not yet parsed, live registry reads, an
   installer, and the gaps listed in [COVERAGE.md](COVERAGE.md).
2. **Tenant ingest and viewing.** Database, parse workers that run the same
   Rust parsers, a web interface for packages and results.
3. **Managed agent.** Registration, check-in, on-demand and scheduled tasks,
   streamed upload, profiles and policies edited on the tenant.
4. **macOS and Linux agents.**

Smaller things waiting their turn:

- Export of any one table from the report as CSV, so that an investigator
  can hand a single table to someone else.
- A way to get a kept source file out of the report: a package can hold the
  sources its results were read from, but the report only lists them.
- A window that does not need OpenGL: the window is drawn with it, and a
  machine with no graphics driver (some servers, bare virtual machines,
  some Remote Desktop sessions) may not open it. The command line does
  not need it. To be researched: another way of drawing, or a fallback.
- A viewer of its own: a lightweight program that opens a package
  directly, keeps an index beside it, and shows every row of any artifact
  at once, without the limits a browser puts on a page (a package has to
  be picked by hand, and a search or a sort of a large artifact reads all
  of it first). It shows the timeline: every entry with a time, from
  every artifact, in one order. The timeline belongs to the viewer, not
  the collector, and the first half of that is built: the `timeline`
  command makes it from a package as a file (see "One timeline from a
  package"). The viewer is to be the foundation of the tenant's viewer
  later.

## Open questions

1. Is AI-assisted timeline correlation and narrative the core of what a
   tenant does with the data, or secondary to collection and management?
   Undecided.
2. Should the registry move from `forensickle/registry/` to a top-level
   `registry/` directory, now that the Python prototype has moved to
   `legacy/` and the registry is all that folder holds?
