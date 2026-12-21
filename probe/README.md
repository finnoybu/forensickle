# Probing where the macOS artifacts are, version by version

The registry (`forensickle/registry/artifacts/*.json`) names where each
artifact is kept with path patterns, and has no notion of a macOS
version: when a version of macOS moves a file, the definition gains the
new place beside the old. These scripts check every macOS pattern against
real Macs running macOS 13, 14, 15, 26 and 27, on Intel and on Apple
silicon, and say for each one where it matched, where it matched nothing,
and when it matched nothing whether the file is somewhere else.

Nothing here needs anything installed on the Mac probed: the two scripts
that run there are zsh, using `find`, `stat`, `sqlite3` and `plutil`, all
of which a fresh macOS has (a fresh macOS has no Python). The analysis
runs on the host in Python 3.

## What each script does

| Script | Runs on | Does |
|---|---|---|
| `listing.zsh` | the Mac probed, as root | lists every entry of the system and data volumes, with what macOS refused to show |
| `matrix.py candidates <label>` | the host | picks the matched databases and property lists whose structure is worth capturing |
| `schemas.zsh <candidates>` | the Mac probed, as root | captures each database's schema (read immutable, never touched) and the top of each property list |
| `matrix.py matrix` | the host | builds `var/probe/MATRIX.md` and `matrix.json` from every Mac listed so far |
| `nudge.zsh` | the Mac probed, as root | uses each feature once so the files a fresh Mac has not yet made appear, before a second listing |
| `run.sh <host> <label>` | the host | all of the above over SSH, in order |

## Preparing a Mac to be probed

Once per Mac, in the baseline snapshot of a VM:

1. An administrator account, and Remote Login on (System Settings >
   General > Sharing, or `sudo systemsetup -setremotelogin on`).
2. Full Disk Access for SSH sessions: System Settings > Privacy &
   Security > Full Disk Access, add `/usr/libexec/sshd-keygen-wrapper`
   (press Cmd-Shift-G in the file dialog to type the path). Without it,
   even root over SSH is refused Safari's history, Mail, Messages and the
   rest, and the listing would read them as absent. `system.tsv` says
   whether the probe had it.
3. Passwordless sudo for that account, so the probe can run unattended:
   `echo "$USER ALL=(ALL) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/probe`
   then `sudo chmod 440 /etc/sudoers.d/probe`.
4. An SSH key from the host in the account's `authorized_keys`, and a
   `Host` entry for it in the host's `~/.ssh/config`.

## Running

```
probe/run.sh ventura-vm 13-intel
probe/run.sh local 12-intel          # this Mac, with sudo if it is passwordless
```

Everything lands under `var/probe/<label>/` (ignored by git): the
listing, the errors, the schemas and the candidates file. Results are
never committed here: a listing is a real machine's file inventory. To
share them between machines, `PROBE_RESULTS=~/dev/claude-memory/forensickle-probe/results probe/share.sh <label>`
copies the compressed archives into the private claude-memory repository,
and `matrix.py`, given the same `PROBE_RESULTS`, reads them from there. The matrix is
rebuilt over every label present, so one run per Mac, then read
`var/probe/MATRIX.md`.

A first listing of a fresh Mac shows which files do not exist until the
feature is used. Run `nudge.zsh` on the Mac, then `run.sh` again under a
second label (`13-intel-used`) to see what appeared.

## Reading the matrix

- **✓ n** the artifact has files at a path its definition names: `n` of
  them, `/kd` folders.
- **→** nothing matched, but a file of the pattern's own name sits in a
  folder that also carries the pattern's distinctive folder name: the
  likely new place, listed under "Patterns that matched nothing".
- **⊘** nothing matched and macOS refused a folder the pattern passes
  through: not evidence of absence. Fix Full Disk Access and run again.
- **·** nothing matched and nothing of that name is anywhere: the program
  is not installed, the feature unused, or the definition wrong.
- **live** the artifact is read from the running system and has no file.

"Schema differences" lists, for each database captured on more than one
Mac, the tables and columns present on some and not others.

## How patterns are matched

As `forensickle-core`'s `paths.rs` expands them: `~` is `/var/root` and
every folder of `/Users`; `*` and `?` stay within one segment; `**`
crosses any number of folders. `/var`, `/etc` and `/tmp` are read as
their `/private` targets, and paths under `/System/Volumes/Data` as the
paths they are reached by.

## Limits

- A VM has no Secure Enclave and no Apple Intelligence: what depends on
  them is probed on a real Mac only (the Apple silicon mini, natively).
- Guests before macOS 15 cannot sign in to iCloud in a VM, so what iCloud
  makes is seen on 15 and later only.
- The listing is of names, types and sizes. Whether a file still holds
  what the parser expects is a question for the parity checks, with the
  schemas captured here as the first hint.
