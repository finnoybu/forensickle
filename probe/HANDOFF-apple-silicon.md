# Handoff: the macOS path probe on the Apple silicon Mac mini

Written 2026-12-21 on the Intel MacBook Pro (macOS 12), where the Intel
half of this work runs. This is what the mini (Apple silicon, macOS 27)
needs to do the same work for Apple silicon, in parallel, with results
that merge into one matrix. Everything referenced is on the branch
`probe/macos-paths`.

## What the work is

Forensickle's registry (`forensickle/registry/artifacts/*.json`) names
where each macOS artifact lives with path patterns and has no notion of a
macOS version. The probe checks every macOS pattern (1,224 of them, for
213 artifacts) against real Macs running each version, and builds a
matrix saying per artifact and per Mac: found at a named path, found
elsewhere (where), refused by macOS, or absent; plus the schema of every
database found, diffed across Macs. The registry and its tests get fixed
from that matrix. `probe/README.md` explains the scripts and the matrix.

## What is done on the Intel side

| Column | Mac | State |
|---|---|---|
| `12-intel` | the MacBook itself, macOS 12.7.6 | done |
| `13-intel` | Ventura 13.7.8 VM, fresh install | done |
| `13-intel-used` | the same after `nudge.zsh` | done |
| `14-intel`, `14-intel-used` | Sonoma 14.8.9 VM | done |
| `15-intel`, `15-intel-used` | Sequoia 15.8.4 VM | done |
| `26-intel`, `26-intel-used` | Tahoe 26.7.4 VM | done |

All nine Intel columns are in claude-memory under `forensickle-probe/results/`; the matrix built from them is `var/probe/MATRIX.md` on the MacBook (not in git), summarised in the memory leaf `project_forensickle_macos_path_probe`.

## What the mini should produce

Labels, by convention `<major>-arm` for a fresh system and `<major>-arm-used`
after the nudges, plus `27-arm-host` for the mini's own macOS 27:

| Column | How |
|---|---|
| `27-arm-host` | the probe run on the mini itself, as root, read-only (the listing only reads; the nudge is not run on a real machine) |
| `13-arm`, `14-arm`, `15-arm`, `26-arm`, `27-arm` | VMs on the mini |
| `*-arm-used` | the same VMs after `probe/nudge.zsh` |

The nudge was widened on 2026-12-21 (shell histories read interactively,
less, an SSH key and a known host, a crontab, sudo with a password, a
printer, an NFS export, Remote Management, DHCP; `sudo -H` from a
daemon). The Intel used columns were rerun with it; the Arm ones were
made with the earlier nudge, so a rerun of `<major>-arm-used` with the
current `probe/nudge.zsh` would close the same gaps there.

Apple silicon is where the hardware-gated and iCloud artifacts can be
seen: iCloud sign-in works in VMs from macOS 15 guests on a 15 or later
host; Secure Enclave and Apple Intelligence exist only on the host itself.

## Step 1: the mini's own macOS 27

```
git pull && git switch probe/macos-paths
probe/run.sh local 27-arm-host
```

Needs: passwordless sudo for the account (`/etc/sudoers.d/`), and Full
Disk Access for the process running it (the Claude app, or Terminal),
otherwise protected folders read as refusals. `run.sh local` uses sudo
when it is passwordless. About five minutes for a used Mac with a couple
of million files; the listing is ~0.5 GB uncompressed under `var/probe/`.

## Step 2: VMs on Apple silicon

Do not use the Intel scripts under `probe/vm/` for this: they are VMware
Fusion plus Apple's InstallAssistant packages, an Intel path. On Apple
silicon, macOS VMs come from IPSW restore images through Apple's
Virtualization framework, and the simplest tool for that from the
command line is Tart (`brew trust openai/tools`, then
`brew install openai/tools/tart`: it left the Cirrus Labs tap in 2026).
`probe/tart/pipeline.sh <name> <major>` does everything below for one
VM, and `probe/tart/vm.sh` each step of it. Two routes:

**Fast route, prebuilt images.** Cirrus Labs publish "vanilla" images
with Setup Assistant done, an `admin` user (password `admin`) and SSH on:

```
tart clone ghcr.io/cirruslabs/macos-ventura-vanilla:latest  macos13
tart clone ghcr.io/cirruslabs/macos-sonoma-vanilla:latest   macos14
tart clone ghcr.io/cirruslabs/macos-sequoia-vanilla:latest  macos15
tart clone ghcr.io/cirruslabs/macos-tahoe-vanilla:latest    macos26
tart run --no-graphics macos13 &
tart ip macos13                      # then: ssh admin@<ip>
```

Check each image's macOS version against the Intel column it should
pair with (13.7.x, 14.8.x, 15.8.x, 26.7.x); a point release behind is
fine, say so in the label if it differs by more. A macOS 27 guest comes
from Apple's IPSW: `tart create --from-ipsw=latest macos27`, which then
needs Setup Assistant once (`tart run macos27` opens a window; create
the `admin` user, turn on Remote Login in System Settings > General >
Sharing). One VM at a time if the mini has 16 GB; two with 32 GB.

**What each VM needs before the probe** (the SSH route, which works on
Apple silicon where it did not on the Intel host):

1. passwordless sudo for `admin`:
   `echo 'admin ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/probe; sudo chmod 440 /etc/sudoers.d/probe`
2. Full Disk Access for SSH sessions: System Settings > Privacy &
   Security > Full Disk Access, add `/usr/libexec/sshd-keygen-wrapper`
   (Cmd-Shift-G in the file dialog to type the path). Without it even root
   over SSH is refused Safari, Mail, Messages and the rest, and the probe
   reads them as refused. `system.tsv` in the result says whether the run
   had it (`full_disk_access yes`).
   From the command line: the vanilla images have System Integrity
   Protection off, so root in the guest can write the row itself, which
   is what `probe/tart/vm.sh <name> prepare` does. The offline route of
   the Intel side does not work here: an Apple silicon guest's data
   volume is encrypted with a key the host does not have.
   (The Intel route, for reference: the row `probe/vm/provision.sh`'s
   `fda` stage inserts into `/Library/Application Support/com.apple.TCC/TCC.db`
   on the guest's data volume; Tart's disk is `~/.tart/vms/<name>/disk.img`,
   attachable with `hdiutil attach -imagekey diskimage-class=CRawDiskImage -nomount`.
   Attach a `cp -c` clone of it, never the file itself, and swap the clone
   in afterwards: the host's page cache lies about a file a VM has written.)
3. the host's key in `~admin/.ssh/authorized_keys` (or use `sshpass`).

Then, per VM, with the VM running:

```
SSH_OPTS="-i ~/.ssh/probe_ed25519 -o StrictHostKeyChecking=no" probe/run.sh admin@<ip> 13-arm
```

For the `-used` column, run the nudges in the VM (they need a user
logged in at the console, which the vanilla images have at the window)
and probe again under a second label:

```
ssh admin@<ip> 'sudo -n zsh -s' < probe/nudge.zsh
SSH_OPTS=... probe/run.sh admin@<ip> 13-arm-used
```

Keep a `tart clone` of the clean VM before the nudges, so a VM can be
reset. If you ever edit a VM's disk offline (the TCC rows), do it on a VM
without snapshots: a snapshot sends the guest's writes to a delta and the
base disk stops being the truth, which cost the Intel side an hour.

iCloud: on the 15, 26 and 27 guests, signing in with a test
Apple account before the `-used` probe is what makes the iCloud-backed
stores appear (Notes, Passwords, iCloud Drive); note in the label's
`system.tsv` whether an account was signed in. Do not use a personal
Apple account for this.

## Step 3: sharing results

`var/` is ignored by git, and results are **not** committed to this
repository: it is public, its history is kept, and a listing names every
file of a Mac, with its accounts and its host. Results go through a
private folder that both machines sync, named by `PROBE_RESULTS`:

```
export PROBE_RESULTS=<the private shared folder>
probe/share.sh 27-arm-host 13-arm 13-arm-used ...   # copies the tgz files to $PROBE_RESULTS/<label>/
```

then commit and push that folder where it lives. `probe/matrix.py matrix`
with the same `PROBE_RESULTS` reads `var/probe/*` and extracts what the
other machine shared into `var/probe/` when it is newer; a Mac probed
from this machine is left as it is. Where the folder is on each machine
is in the memory leaf `project_forensickle_macos_path_probe`.

## What to look at when reading the matrix

- `→ found elsewhere` rows are the drift. On 12 and 13 the notification
  database is under `/private/var/folders/<xx>/<yyy>/0/com.apple.notificationcenter/db2/db`,
  not the Group Container the registry names: check what 14 to 27 do.
- `⊘ refused` with Full Disk Access on is macOS keeping the folder from
  everyone (`/private/var/networkd/db`, Screen Time's store, the
  QuickLook thumbnail cache, the system knowledge database): record, do
  not fight.
- "Schema differences" lists tables and columns present on some Macs
  only; so far knowledgeC's ZOBJECT lost three columns between 12 and 13
  and Notes gained account columns.
- Many `·` absent rows on a fresh VM are features never used; the
  `-used` column is the one to compare against the host.

## Coordination

The Intel side keeps `probe/vm/*` (Fusion) and the `*-intel` labels. If
`probe/matrix.py`, `listing.zsh`, `schemas.zsh` or `nudge.zsh` need a
change for Apple silicon, make it on `probe/macos-paths` and push;
both sides pull before each run. Questions and findings go in the memory
leaf `project_forensickle_macos_path_probe` in `claude-memory`.
