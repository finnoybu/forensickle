# Known Issues

Confirmed defects in the current version of Forensickle that are not yet
fixed. Each entry says what happens, what it affects, and what to do in
the meantime. An entry is removed when its fix is released.

## Parsing

### KI-1: A time of zero is reported as 1601-01-01

Where Windows stores no time (a value of zero), some artifacts report
1601-01-01 00:00:00 UTC instead of leaving the field empty.

- **Affects:** `key_last_write` in registry artifacts; the four file times
  in `mft_data` and `mft_system`; prefetch files in formats 17 and 23;
  `usn_journal_data` and `usn_journal_system`.
- **Workaround:** treat a time of 1601-01-01 in these fields as "not
  recorded".
- **Issue:** #1

### KI-2: Text files saved as UTF-16 are not read correctly

A hosts file or PowerShell history file saved as UTF-16 produces
unreadable entries, and no error is reported.

- **Affects:** `hosts_file`, `psreadline`.
- **Workaround:** the source file is in the package when sources are
  kept; open it directly.
- **Issue:** #2

### KI-3: Some characters in registry names are wrong

Key and value names that Windows stores one byte to a character are read
as Latin-1. Characters in the range 0x80 to 0x9F (for example curly
quotes and the euro sign) are reported as control characters.

- **Affects:** key and value names in all registry artifacts. Names
  stored as UTF-16, and all value data, are not affected.
- **Workaround:** none in the results; the hive is in the package when
  sources are kept.
- **Issue:** #3

### KI-4: One unreadable registry subkey hides its siblings

If one subkey of a key cannot be read, the whole list of that key's
subkeys is treated as unreadable, and several artifacts then report the
key as having none.

- **Affects:** damaged hives only. Seen in `network_history`,
  `local_accounts`, `run_keys`, `mru_lists`, `bam` and `srum`.
- **Workaround:** `registry_system` and `registry_user` report the read
  error for the key; check them when a hive is known to be damaged.
- **Issue:** #4

### KI-5: One unreadable page ends an ESE table

If a page of a table in an ESE database cannot be read, reading of that
table stops there. If the page belongs to the database's catalog, no
table is read.

- **Affects:** damaged ESE databases only: `srum` and its related
  artifacts, `user_access_logging`, `ie_history`, `bits_jobs`,
  `windows_search_index` (older format).
- **Workaround:** none in the results; the database is in the package
  when sources are kept.
- **Issue:** #5

### KI-6: A damaged event record ends its chunk

If an event record has an invalid header, the remaining records in the
same 64 KiB chunk are not read and are not counted as skipped. Chunk
checksums are not verified.

- **Affects:** damaged `.evtx` files only: `event_logs`.
- **Workaround:** none in the results; the log is in the package when
  sources are kept.
- **Issue:** #6

## Collection

### KI-7: User profiles outside the default folder are not collected

Per-user artifacts are looked for under `Users` on the system drive. A
profile stored on another drive, or under a relocated profiles folder,
is not collected, and the log does not mention it.

- **Affects:** every per-user artifact, for such profiles only.
- **Workaround:** add the profile's paths to a custom profile.
  `user_profiles` lists every profile and its folder.
- **Issue:** #7

### KI-8: A stopped collection leaves working files behind

If a collection is stopped with Ctrl-C or its process is ended, the
unfinished package (`.partial`), any working files beside it, and any
folder used to recover a database remain in the output folder.

- **Affects:** interrupted collections only.
- **Workaround:** delete the `.partial` files and any
  `forensickle_ese_*` folder from the output folder.
- **Issue:** #8

### KI-9: Two packages made in the same second share a name

Package names are stamped to the second. A second collection that
finishes within the same second, into the same folder, replaces the
first.

- **Affects:** back-to-back collections into one folder.
- **Workaround:** use a different output folder for each collection.
- **Issue:** #9

### KI-10: Locked files with paths over 260 characters are not read

A file that must be read from the volume because another program has it
locked fails to read if its path is longer than 260 characters. The
artifact reports the error.

- **Affects:** locked files with long paths only.
- **Workaround:** none.
- **Issue:** #10

### KI-11: Reading a file can update its last-access time

Files opened in the ordinary way have their last-access time updated on
machines where Windows has last-access updates turned on. Files read
from the volume are not affected. The access time recorded in the
package is the one read before the file was opened.

- **Affects:** the endpoint's own file times after a collection, where
  last-access updates are on.
- **Workaround:** `system_info` reports the
  `NtfsDisableLastAccessUpdate` setting in force.
- **Issue:** #11

## Viewing

### KI-12: The viewer leaves an index in the temporary folder

Opening a large package in the viewer builds an index of its rows in the
system's temporary folder, named `forensickle-view-*.sqlite`. It holds
data from the package and is not removed when the viewer closes.

- **Affects:** the machine the package is viewed on.
- **Workaround:** delete the file after viewing.
- **Issue:** #12

## Platforms

### KI-13: macOS and Linux artifacts listed without a parser

Fifty-seven artifact definitions for macOS and Linux are marked as
parsable but have no parser for that platform. The agent reports them as
pending.

- **Affects:** macOS and Linux collections.
- **Workaround:** sources are still collected when a profile keeps them.
- **Issue:** #13
