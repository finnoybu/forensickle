#!/usr/bin/env python3
"""Compare Forensickle's reading of the unified log with Velociraptor's.

    python3 parity/run_velociraptor_log.py --package <package.zip> \\
        --velociraptor ~/tools/bin/velociraptor

Writes the package out (`forensickle-agent extract`), has Velociraptor's
own reader (`parse_unified_logs`) read the trace files it kept, and pairs
every record of the two readings, trace file by trace file. Both read the
same bytes, so every difference is a difference in parsing. Needs no root.

A record is paired on what both readings give of it besides the message:
the second, the thread, the process, the sending library, the subsystem,
the category, the level, the kind of event and the wording the message was
made from. The messages of paired records are then compared, and where
they differ the first few of each file are printed, so that the kind of
difference can be seen.

Velociraptor reads trace files packed with LZ4, as macOS up to 13 writes
them, and gives nothing from those packed with LZBITMAP; a file it gives
nothing from is listed, not counted against either side.

Everything is written under var/parity/velociraptor_log/, which git
ignores, or under --work. Velociraptor's output is kept there and used
again on a second run; remove it to read again.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

QUERY = (
    "SELECT Time, Subsystem, ThreadID, PID, EUID, Library, ActivityID, ParentActivityID, "
    "Category, EventType, LogType, Process, Message, RawMessage, BootUUID, Evidence "
    "FROM parse_unified_logs(base='{base}')"
)

# Velociraptor's names for the kinds of event, and Forensickle's.
EVENT_TYPES = {
    "log": "log",
    "activity": "activity",
    "signpost": "signpost",
    "loss": "loss",
    "statedump": "state",
    "simpledump": "log",
}


def second_of_iso(text: str) -> int | None:
    """The whole second of a time Velociraptor writes, `2023-01-01T23:32:56.965265642Z`."""
    match = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", str(text))
    if not match:
        return None
    when = datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return int(when.timestamp())


def basename(path: object) -> str:
    return str(path or "").rsplit("/", 1)[-1]


SIGNPOST_LEVELS = {"start": "begin", "end": "end", "event": "event"}


def level_theirs(row: dict) -> str:
    """Velociraptor's level as Forensickle names it: an activity's `Create`
    is nothing, and a signpost's `ProcessSignpostStart` is `begin`."""
    kind = str(row.get("EventType") or "").lower()
    level = str(row.get("LogType") or "")
    if kind == "activity":
        return ""
    # A record launchd writes whole: a log line of the default level,
    # which Velociraptor names for the chunk it was in.
    if kind == "simpledump":
        return "default"
    if kind == "signpost":
        for ending, ours in SIGNPOST_LEVELS.items():
            if level.lower().endswith(ending):
                return ours
    return level.lower()


def key_theirs(row: dict) -> tuple:
    written = str(row.get("EventType") or "").lower()
    kind = EVENT_TYPES.get(written, written)
    # An activity has a name and no wording; Velociraptor writes the name
    # in both places.
    wording = row.get("RawMessage") or ""
    # Velociraptor gives such a record no sending library; the process
    # is its own sender.
    library = row.get("Library") or (row.get("Process") if written == "simpledump" else "")
    return (
        second_of_iso(row.get("Time")),
        row.get("ThreadID"),
        row.get("PID"),
        basename(row.get("Process")),
        basename(library),
        row.get("Subsystem") or "",
        row.get("Category") or "",
        level_theirs(row),
        kind,
        wording,
    )


def key_ours(row: dict) -> tuple:
    time = row.get("time")
    kind = str(row.get("event_type") or "").lower()
    wording = row.get("format") or ""
    if kind == "activity":
        wording = row.get("message") or ""
    return (
        time // 1000 if isinstance(time, int) else None,
        row.get("thread_id"),
        row.get("pid"),
        basename(row.get("process")),
        basename(row.get("sender")),
        row.get("subsystem") or "",
        row.get("category") or "",
        str(row.get("level") or "").lower(),
        kind,
        wording,
    )


def kind_of_difference(format_text: str, ours: str, theirs: str) -> str:
    """A name for why two messages made from the same wording differ: the
    kinds of value the wording asks for, or what else was seen."""
    if ours.rstrip() == theirs.rstrip():
        return "trailing whitespace"
    specs = sorted(set(re.findall(r"%\{([^}]*)\}", format_text or "")))
    if specs:
        return "value kinds: " + ", ".join(specs)
    if re.search(r"%[-+ #0-9.]*[pP]", format_text or ""):
        return "a pointer (%p)"
    if re.search(r"%[-+ #0-9.l]*[xX]", format_text or ""):
        return "a hexadecimal number (%x)"
    if re.search(r"%[-+ #0-9.l]*[uU]", format_text or ""):
        return "an unsigned number (%u)"
    return "plain wording"


def bucket(lines, name_of, work: Path, side: str) -> dict[str, int]:
    """Writes each record to a file named for the trace file it is from."""
    folder = work / "buckets" / side
    folder.mkdir(parents=True, exist_ok=True)
    handles: dict[str, object] = {}
    counts: Counter = Counter()
    try:
        for line in lines:
            if not line.strip():
                continue
            row = json.loads(line)
            name = name_of(row)
            if name not in handles:
                handles[name] = open(folder / f"{name}.jsonl", "w", encoding="utf-8")
            handles[name].write(line if line.endswith("\n") else line + "\n")
            counts[name] += 1
    finally:
        for handle in handles.values():
            handle.close()
    return dict(counts)


def ours_lines(package: Path):
    import zipfile

    with zipfile.ZipFile(package) as z:
        parts = sorted(
            n for n in z.namelist() if re.fullmatch(r"results/unified_log\.\d+\.jsonl", n)
        )
        if not parts and "results/unified_log.jsonl" in z.namelist():
            parts = ["results/unified_log.jsonl"]
        for part in parts:
            with z.open(part) as handle:
                for line in handle:
                    yield line.decode("utf-8")


def rows_of(path: Path):
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def compare_file(ours_path: Path | None, theirs_path: Path | None, samples: int):
    """Pairs the records of one trace file."""
    ours: Counter = Counter()
    ours_messages: dict[tuple, list[str]] = defaultdict(list)
    if ours_path:
        for row in rows_of(ours_path):
            key = key_ours(row)
            ours[key] += 1
            ours_messages[key].append(row.get("message") or "")
    theirs: Counter = Counter()
    theirs_messages: dict[tuple, list[str]] = defaultdict(list)
    if theirs_path:
        for row in rows_of(theirs_path):
            key = key_theirs(row)
            theirs[key] += 1
            theirs_messages[key].append(row.get("Message") or "")
    matched = sum(min(n, ours.get(k, 0)) for k, n in theirs.items())
    only_theirs = sum(theirs.values()) - matched
    only_ours = sum(ours.values()) - matched
    # The messages of paired records, taken in order within each key.
    same = differ = 0
    kinds: Counter = Counter()
    examples: dict[str, tuple[str, str, str]] = {}
    for key, n in theirs.items():
        if key not in ours:
            continue
        mine = sorted(ours_messages[key])
        yours = sorted(theirs_messages[key])
        for a, b in zip(mine, yours):
            if a == b:
                same += 1
            else:
                differ += 1
                kind = kind_of_difference(key[9], a, b)
                kinds[kind] += 1
                examples.setdefault(kind, (key[9], a, b))
    unmatched_theirs = [k for k in theirs if k not in ours][:3]
    unmatched_ours = [k for k in ours if k not in theirs][:3]
    return {
        "ours": sum(ours.values()),
        "theirs": sum(theirs.values()),
        "matched": matched,
        "only_ours": only_ours,
        "only_theirs": only_theirs,
        "same": same,
        "differ": differ,
        "kinds": kinds,
        "examples": examples,
        "unmatched_theirs": unmatched_theirs,
        "unmatched_ours": unmatched_ours,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--package", type=Path, required=True, help="a package with the unified log's files kept")
    parser.add_argument("--velociraptor", type=Path, required=True, help="the Velociraptor executable")
    parser.add_argument("--agent", type=Path, default=ROOT / "agent" / "target" / "release" / "forensickle-agent")
    parser.add_argument("--work", type=Path, default=ROOT / "var" / "parity" / "velociraptor_log")
    parser.add_argument("--samples", type=int, default=3, help="messages that differ to print, per file")
    parser.add_argument("--values", action="store_true", help="print the messages that differ (they are from the machine)")
    args = parser.parse_args()

    extracted = args.work / "root"
    if not (extracted / "sources").is_dir():
        args.work.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(args.agent), "extract", str(args.package), "--to", str(extracted)], check=True)
    base = next((p for p in [extracted / "sources/private/var/db", extracted / "sources/var/db"] if p.is_dir()), None)
    if base is None:
        print("the package kept no unified log files", file=sys.stderr)
        return 2

    theirs_out = args.work / "velociraptor.jsonl"
    if not theirs_out.is_file() or theirs_out.stat().st_size == 0:
        with open(theirs_out, "w") as out, open(args.work / "velociraptor.err", "w") as err:
            subprocess.run(
                [str(args.velociraptor), "query", QUERY.format(base=base), "--format", "jsonl"],
                stdout=out, stderr=err, check=True,
            )

    buckets = args.work / "buckets"
    if not buckets.is_dir():
        with open(theirs_out, encoding="utf-8") as handle:
            theirs_counts = bucket(handle, lambda r: basename(r.get("Evidence")), args.work, "theirs")
        ours_counts = bucket(ours_lines(args.package), lambda r: basename(r.get("source")), args.work, "ours")
        json.dump({"ours": ours_counts, "theirs": theirs_counts}, open(buckets / "counts.json", "w"))
    counts = json.load(open(buckets / "counts.json"))
    ours_counts, theirs_counts = counts["ours"], counts["theirs"]

    names = sorted(set(ours_counts) | set(theirs_counts))
    silent = [n for n in names if n in ours_counts and n not in theirs_counts]
    total = Counter()
    kinds: Counter = Counter()
    examples: dict[str, tuple[str, str, str]] = {}
    print(f"{'trace file':<28} {'ours':>9} {'theirs':>9} {'paired':>9} {'ours only':>9} {'theirs only':>11} {'same msg':>9} {'differ':>8}")
    for name in names:
        if name in silent:
            continue
        ours_path = buckets / "ours" / f"{name}.jsonl" if name in ours_counts else None
        theirs_path = buckets / "theirs" / f"{name}.jsonl" if name in theirs_counts else None
        r = compare_file(ours_path, theirs_path, args.samples)
        for k in ("ours", "theirs", "matched", "only_ours", "only_theirs", "same", "differ"):
            total[k] += r[k]
        print(f"{name:<28} {r['ours']:>9} {r['theirs']:>9} {r['matched']:>9} {r['only_ours']:>9} {r['only_theirs']:>11} {r['same']:>9} {r['differ']:>8}")
        kinds.update(r["kinds"])
        for kind, example in r["examples"].items():
            examples.setdefault(kind, example)
        if args.values:
            for k in r["unmatched_theirs"]:
                print(f"    theirs alone: {k}")
            for k in r["unmatched_ours"][:1]:
                print(f"    ours alone:   {k}")
    print(f"{'TOTAL':<28} {total['ours']:>9} {total['theirs']:>9} {total['matched']:>9} {total['only_ours']:>9} {total['only_theirs']:>11} {total['same']:>9} {total['differ']:>8}")
    if silent:
        print(f"\nVelociraptor gave nothing from {len(silent)} trace file(s) Forensickle read "
              f"({sum(ours_counts[n] for n in silent)} of Forensickle's records): {', '.join(silent[:8])}"
              + (" ..." if len(silent) > 8 else ""))
    if total["theirs"]:
        print(f"\npaired: {total['matched']} of {total['theirs']} of Velociraptor's records "
              f"({100 * total['matched'] / total['theirs']:.2f}%); Forensickle alone: {total['only_ours']}")
    if total["matched"]:
        print(f"messages the same on {total['same']} of {total['same'] + total['differ']} paired "
              f"({100 * total['same'] / (total['same'] + total['differ']):.2f}%)")
    if kinds:
        print("\nwhy the messages differ, by the wording they were made from:")
        for kind, n in kinds.most_common(40):
            print(f"  {n:>9}  {kind}")
            if args.values:
                wording, a, b = examples[kind]
                print(f"             wording: {wording[:120]!r}\n             ours:    {a[:120]!r}\n             theirs:  {b[:120]!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
