#!/usr/bin/env python3
"""Compare Forensickle's reading of the systemd journal with journalctl's.

    python3 parity/run_journalctl.py --package forensickle_HOST_....zip

Writes each journal file the package kept out under var/parity/journalctl/
(git ignores it), has `journalctl --file` give every entry of it as JSON,
and compares those with the package's own results. Both read the same
bytes, so every difference is a difference in reading.

Every entry of both is paired, by its file, its sequence number and its
time, and every field of every pair is compared: the ones Forensickle
gives a name of its own (`message` for MESSAGE and so on) and those it
keeps in `fields`. journalctl gives a value that is not text as a list of
byte values, and Forensickle as base64; both are taken as bytes.

It runs on Linux with systemd. The journalctl of one version of systemd
may not read the files of a later one, so run it on the machine the
package is from, or one as new.

It prints counts and the names of fields. With --values it also prints,
for each field that differs, a few of the values from both sides: those
are from the machine the package was made on.
"""
from __future__ import annotations

import argparse
import base64
import json
import shutil
import subprocess
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Forensickle's own name for a journal field, and whether it gives it as
# a number. Must agree with NAMED in systemd_journal.rs.
NAMED = {
    "_HOSTNAME": "hostname",
    "PRIORITY": "priority",
    "SYSLOG_FACILITY": "facility",
    "SYSLOG_IDENTIFIER": "identifier",
    "_PID": "pid",
    "_UID": "uid",
    "_GID": "gid",
    "_COMM": "comm",
    "_EXE": "exe",
    "_CMDLINE": "cmdline",
    "_SYSTEMD_UNIT": "unit",
    "_SYSTEMD_USER_UNIT": "user_unit",
    "_TRANSPORT": "transport",
    "MESSAGE": "message",
    "MESSAGE_ID": "message_id",
}

# What journalctl adds that is not a field of the entry, or that
# Forensickle gives from the entry object itself.
OUTSIDE = {"__CURSOR", "__SEQNUM_ID", "__SEQNUM", "__REALTIME_TIMESTAMP", "__MONOTONIC_TIMESTAMP", "_BOOT_ID"}


def as_bytes(value) -> bytes:
    """One value of a field, from either side, as bytes."""
    if isinstance(value, dict) and set(value) == {"base64"}:
        return base64.b64decode(value["base64"])
    if isinstance(value, list) and all(isinstance(b, int) for b in value):
        return bytes(value)
    if isinstance(value, int):
        return str(value).encode()
    return str(value).encode("utf-8")


def values(value) -> list[bytes]:
    """A field's values, in order: one, or a list of them."""
    if isinstance(value, list) and value and not all(isinstance(b, int) for b in value):
        return [as_bytes(v) for v in value]
    return [as_bytes(value)]


def ours_as_fields(entry: dict) -> dict[str, list[bytes]]:
    """A Forensickle entry's fields as the journal names them."""
    fields: dict[str, list[bytes]] = defaultdict(list)
    for journal, name in NAMED.items():
        if entry.get(name) is not None:
            fields[journal].append(as_bytes(entry[name]))
    for journal, value in (entry.get("fields") or {}).items():
        fields[journal].extend(values(value))
    return dict(fields)


def theirs_as_fields(entry: dict) -> dict[str, list[bytes]]:
    return {name: values(value) for name, value in entry.items() if name not in OUTSIDE}


def load_package(package: Path, work: Path):
    """The package's journal entries, and its journal files written out."""
    with zipfile.ZipFile(package) as z:
        manifest = json.loads(z.read("manifest.json"))
        artifact = manifest["artifacts"].get("systemd_journal")
        if not artifact:
            sys.exit("the package has no systemd_journal artifact")
        files = {}
        for source in artifact["source_files"]:
            if not source.get("package_path"):
                continue
            target = work / "sources" / source["package_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(source["package_path"]) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            files[source["original_path"]] = target
        ours = []
        for name in sorted(z.namelist()):
            if name.startswith("results/systemd_journal.") and name.endswith(".jsonl"):
                for line in z.read(name).splitlines():
                    if line.strip():
                        ours.append(json.loads(line))
    return files, ours


def journalctl(path: Path) -> list[dict]:
    run = subprocess.run(
        ["journalctl", "--file", str(path), "-o", "json", "--all", "--no-pager"],
        capture_output=True,
    )
    if run.returncode != 0 and not run.stdout:
        print(f"  journalctl could not read {path.name}: {run.stderr.decode(errors='replace').strip()}")
    return [json.loads(line) for line in run.stdout.splitlines() if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--package", type=Path, required=True, help="a package collected on Linux, with its sources kept")
    parser.add_argument("--work", type=Path, default=ROOT / "var" / "parity" / "journalctl")
    parser.add_argument("--values", action="store_true", help="also print values that differ, from both sides")
    args = parser.parse_args()

    if args.work.exists():
        shutil.rmtree(args.work)
    files, ours = load_package(args.package, args.work)

    by_key: dict[tuple, dict] = {}
    errors = 0
    for entry in ours:
        if entry.get("seqnum") is None:
            errors += 1
            continue
        by_key[(entry["source"], entry["seqnum"], entry["realtime_usec"])] = entry
    print(f"Forensickle: {len(ours)} entries from {len(files)} files ({errors} file-level errors)")

    theirs_total = 0
    only_theirs: Counter = Counter()
    paired = 0
    differing: Counter = Counter()
    examples: dict[str, list] = defaultdict(list)
    matched_keys = set()
    for original, path in sorted(files.items()):
        for entry in journalctl(path):
            theirs_total += 1
            key = (original, int(entry["__SEQNUM"]), int(entry["__REALTIME_TIMESTAMP"]))
            mine = by_key.get(key)
            if mine is None:
                only_theirs[Path(original).name.split("@")[0]] += 1
                continue
            matched_keys.add(key)
            paired += 1
            if int(entry["__MONOTONIC_TIMESTAMP"]) != mine["monotonic_usec"]:
                differing["__MONOTONIC_TIMESTAMP"] += 1
            if entry.get("_BOOT_ID") != mine["boot_id"]:
                differing["_BOOT_ID"] += 1
            a, b = ours_as_fields(mine), theirs_as_fields(entry)
            for name in set(a) | set(b):
                if a.get(name) != b.get(name):
                    differing[name] += 1
                    if len(examples[name]) < 3:
                        examples[name].append((b.get(name), a.get(name)))
    only_ours = Counter(Path(k[0]).name.split("@")[0] for k in by_key if k not in matched_keys)

    print(f"journalctl:  {theirs_total} entries")
    print(f"paired:      {paired}")
    print(f"only journalctl: {sum(only_theirs.values())} {dict(only_theirs) or ''}")
    print(f"only Forensickle: {sum(only_ours.values())} {dict(only_ours) or ''}")
    if not differing:
        print("every field of every paired entry agrees")
    else:
        print("fields that differ (entries):")
        for name, count in differing.most_common():
            print(f"  {name}: {count}")
            if args.values:
                for theirs, mine in examples[name]:
                    print(f"    journalctl:  {theirs!r:.200}")
                    print(f"    Forensickle: {mine!r:.200}")
    same = not differing and not only_theirs and not only_ours
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
