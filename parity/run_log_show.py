#!/usr/bin/env python3
"""Compare Forensickle's reading of the unified log with Apple's own.

    python3 parity/run_log_show.py --package forensickle_HOST_....zip

Writes the package's kept sources back out (`forensickle-agent extract`),
puts the log's files together as an archive that macOS's `log` command
will open, has `log show` write every record of it, and compares those
with the package's own results. Both read identical bytes, so every
difference is a difference in parsing.

It runs on a Mac alone: `log` is part of macOS. The `log` of one version
of macOS may not read the files of a later one, so run it on the Mac
the package is from, or one as new.

Every record of both is counted and paired. Values are compared on a
sample, one record in --sample by the tick it was logged at, which is
the same records on both sides. Everything is written under
var/parity/log_show/, which git ignores, or under --work.

It prints counts and the names of fields. With --values it also prints,
for each field that differs, a few of the values from both sides: those
are from the machine the package was made on.
"""
from __future__ import annotations

import argparse
import json
import plistlib
import re
import shutil
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare as harness  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LOG = "/usr/bin/log"

# What `log show` calls each kind of record, and what Forensickle does.
KINDS = {
    "logEvent": "log",
    "activityCreateEvent": "activity",
    "userActionEvent": "activity",
    "signpostEvent": "signpost",
    "stateEvent": "state",
    "traceEvent": "trace",
    "lossEvent": "loss",
}

# Lines `log show` writes that are no record of the log: where one start
# of the machine ends and the next begins.
NOT_RECORDS = {"timesyncEvent"}

# How `log show` marks a signpost's value that a tool is to pick out: the
# value stands between marks that name what it is. The message as logged
# has the value alone.
MARKED = re.compile(r"__##__[^#]+#____#[^#]+#_##_#(.*?)##__##", re.S)


def archive(sources: Path, made: Path) -> None:
    """Puts the collected files together as `log` expects an archive: the
    trace and time files and the wordings in one folder, with a note of
    what it is. A package keeps the files `log` reads and not the note,
    which `log collect` would have written."""
    if made.exists():
        shutil.rmtree(made)
    made.mkdir(parents=True)
    held = sources / "private" / "var" / "db"
    for folder in ("diagnostics", "uuidtext"):
        if not (held / folder).is_dir():
            raise harness.BadInput(f"the package kept nothing of /private/var/db/{folder}")
        shutil.copytree(held / folder, made, dirs_exist_ok=True)
    with open(made / "Info.plist", "wb") as stream:
        plistlib.dump({"OSArchiveVersion": 4}, stream)


def show(made: Path, out: Path) -> None:
    """Has `log show` write every record of the archive, one to a line."""
    with open(out, "wb") as stream:
        subprocess.run(
            [LOG, "show", "--archive", str(made), "--style", "ndjson",
             "--info", "--debug", "--signpost"],
            stdout=stream, check=True)


def reference_rows(out: Path):
    """The records `log show` wrote, each with the names this comparison
    goes by. A signpost's level is whether it begins, ends or stands alone,
    as Forensickle gives it."""
    with open(out, encoding="utf-8", errors="replace") as stream:
        for line in stream:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line.rstrip(","))
            except ValueError:
                continue
            kind = row.get("eventType")
            if kind in NOT_RECORDS or "machTimestamp" not in row:
                continue
            message = row.get("eventMessage")
            if kind == "signpostEvent" and message:
                message = MARKED.sub(r"\1", message)
            if kind == "stateEvent" and message:
                # After the title `log show` writes out what the program
                # gave, in a form of its own. Forensickle gives that as
                # values in `state`; the title is what is compared.
                message = message.split("\n", 1)[0]
            # A record within no activity has 0 for it. The activity a
            # log or signpost's own activity was begun within is not in
            # the record: `log show` takes it from that activity's.
            begun = kind in ("activityCreateEvent", "userActionEvent")
            yield {
                "BootUUID": row.get("bootUUID"),
                "MachTimestamp": row.get("machTimestamp"),
                # A program's account of its state is from no thread.
                "ThreadID": None if kind == "stateEvent" else row.get("threadID"),
                "EventType": KINDS.get(kind, kind),
                "Level": row.get("signpostType") if kind == "signpostEvent" else row.get("messageType"),
                "Timestamp": row.get("timestamp"),
                "ProcessID": row.get("processID"),
                "ProcessImagePath": row.get("processImagePath"),
                "ProcessImageUUID": row.get("processImageUUID"),
                "SenderImagePath": row.get("senderImagePath"),
                "SenderImageUUID": row.get("senderImageUUID"),
                "Subsystem": row.get("subsystem"),
                "Category": row.get("category"),
                "ActivityIdentifier": row.get("activityIdentifier") or None,
                "ParentActivityIdentifier": (row.get("parentActivityIdentifier") or None) if begun else None,
                "SignpostID": row.get("signpostID"),
                "EventMessage": message,
                "FormatString": row.get("formatString"),
            }


def our_rows(package: Path):
    """The package's own records, one at a time: there are too many to
    hold at once."""
    with zipfile.ZipFile(package) as held:
        name = "results/unified_log.json"
        if name not in held.namelist():
            raise harness.BadInput(f"{package.name} has no parsed result for 'unified_log'")
        data = json.loads(held.read(name))
        for row in data.get("entries") or []:
            yield row
        for part in data.get("entries_files") or []:
            with held.open(part) as stream:
                for line in stream:
                    if line.strip():
                        yield json.loads(line)


def mark(boot, tick, thread, kind) -> int:
    """What pairs a record of one with a record of the other: the start of
    the machine, the tick, the thread and the kind. Kept as a number, so
    that millions can be held."""
    return hash((str(boot).upper(), int(tick), int(thread or 0), kind))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--package", type=Path, required=True, help="a package collected on a Mac, with its sources kept")
    parser.add_argument("--agent", type=Path, default=ROOT / "agent" / "target" / "release" / "forensickle-agent")
    parser.add_argument("--work", type=Path, default=ROOT / "var" / "parity" / "log_show")
    parser.add_argument("--sample", type=int, default=16, metavar="N",
                        help="compare the values of one record in N (default 16); 1 compares every record's")
    parser.add_argument("--values", action="store_true", help="also print values that differ, from both sides")
    args = parser.parse_args()
    if sys.platform != "darwin":
        print("error: `log show` is part of macOS; this comparison runs on a Mac alone", file=sys.stderr)
        return 2

    # A folder for each package: what is written out is that package's.
    work = args.work / args.package.stem
    extracted = work / "root"
    if not (extracted / "sources").is_dir():
        work.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(args.agent), "extract", str(args.package), "--to", str(extracted)], check=True)
    out = work / "log_show.ndjson"
    try:
        if not out.is_file():
            made = work / "collected.logarchive"
            archive(extracted / "sources", made)
            partial = out.with_suffix(".partial")
            show(made, partial)
            partial.rename(out)

        # Every record of both: how many of each kind, and which pair.
        ours_kinds: Counter = Counter()
        ours_marks: Counter = Counter()
        ours_sample = []
        unread = lost = 0
        for row in our_rows(args.package):
            if row.get("mach_time") is None:
                # A file or a chunk that could not be read, said as an entry.
                unread += 1
                continue
            if row.get("event_type") == "loss":
                # Where the system says records were lost. `log show`
                # writes no line for it in this style.
                lost += 1
                continue
            ours_kinds[row.get("event_type")] += 1
            its = mark(row.get("boot_uuid"), row["mach_time"], row.get("thread_id"), row.get("event_type"))
            ours_marks[its] += 1
            if harness.sampled(row["mach_time"], args.sample):
                # Records one thread logged at one tick are told apart by
                # their order, which is the same in both.
                row["nth"] = ours_marks[its]
                ours_sample.append(row)
        theirs_kinds: Counter = Counter()
        theirs_marks: Counter = Counter()
        theirs_sample = []
        for row in reference_rows(out):
            theirs_kinds[row["EventType"]] += 1
            its = mark(row["BootUUID"], row["MachTimestamp"], row["ThreadID"], row["EventType"])
            theirs_marks[its] += 1
            if harness.sampled(row["MachTimestamp"], args.sample):
                row["Nth"] = theirs_marks[its]
                theirs_sample.append(row)
        report = harness.compare("unified_log", "log_show", ours_sample, theirs_sample)
    except harness.BadInput as error:
        print(f"unified_log vs log_show\n\nNOT COMPARED  {error}\n")
        return 2

    paired = sum((ours_marks & theirs_marks).values())
    only_ours = sum((ours_marks - theirs_marks).values())
    only_theirs = sum((theirs_marks - ours_marks).values())
    total_ours, total_theirs = sum(ours_kinds.values()), sum(theirs_kinds.values())
    print("unified_log vs log_show, every record\n")
    print(f"RECORDS  ours {total_ours:,}, theirs {total_theirs:,}, paired {paired:,}"
          f" ({paired / total_theirs:.1%} of theirs)" if total_theirs else "RECORDS  the reference gave none")
    print(f"  only in ours {only_ours:,}, only in theirs {only_theirs:,}")
    if lost:
        print(f"  {lost:,} more of Forensickle's say where the system lost records; `log show` writes no line for those")
    if unread:
        print(f"  {unread:,} of Forensickle's entries say what could not be read, and are no record")
    print("  by kind, ours and theirs:")
    for kind in sorted(set(ours_kinds) | set(theirs_kinds), key=str):
        print(f"    {str(kind):<10} {ours_kinds[kind]:>12,} {theirs_kinds[kind]:>12,}")
    print(f"\nunified_log vs log_show, the values of one record in {args.sample}\n")
    said = harness.render(report)
    if not args.values:
        said = "\n".join(line for line in said.splitlines()
                         if not re.match(r"\s+(missing: |.*: ours=)", line))
    print(said)
    every = only_ours == 0 and only_theirs == 0
    print(f"\nunified_log vs log_show  {'at parity' if every and report['at_parity'] else 'BELOW PAR'}")
    return 0 if every and report["at_parity"] else 1


if __name__ == "__main__":
    sys.exit(main())
