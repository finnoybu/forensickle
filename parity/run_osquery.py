#!/usr/bin/env python3
"""Collect live state with Forensickle and with osquery, then compare.

    sudo python3 parity/run_osquery.py --osquery /path/to/osqueryd

Runs the agent for every artifact that has an osquery mapping, then asks
osquery the question each mapping names (its "source", a query), as close
together as possible, and prints one verdict per artifact. Everything it
writes goes under var/parity/, which git ignores.

Run it as root: both tools see only the caller's own processes and
sockets in full without it, and a comparison is only fair if they ran
with the same rights. osquery need not be installed: the `osqueryd` inside
its package, written out with `pkgutil --expand-full`, is enough.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare as harness  # noqa: E402
from remote import Machine  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def mapped() -> dict[str, str]:
    """artifact id -> the query its osquery reference is the answer to."""
    found = {}
    for path in sorted(harness.MAPPINGS.glob("*.json")):
        mapping = json.loads(path.read_text(encoding="utf-8"))
        query = mapping.get("references", {}).get("osquery", {}).get("source")
        if query:
            found[mapping.get("artifact_id", path.stem)] = query
    return found


def without_values(report: str) -> str:
    """The report without the lines that quote a value from the machine."""
    return "\n".join(line for line in report.splitlines() if "ours=" not in line and "theirs=" not in line)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--osquery", type=Path, required=True, help="path to osqueryd or osqueryi")
    parser.add_argument("--agent", type=Path, help="path to forensickle-agent (default: the release build)")
    parser.add_argument("--only", action="append", help="limit to this artifact; may be repeated")
    parser.add_argument("--entries", action="append", default=[], metavar="ARTIFACT=FILE",
                        help="take an artifact's entries from a JSON file and do not run the agent for it")
    parser.add_argument("--work", type=Path, default=ROOT / "var" / "parity",
                        help="folder to write under (default: var/parity)")
    parser.add_argument("--values", action="store_true",
                        help="show the values that differ, which are the machine's own")
    parser.add_argument("--ssh", metavar="OPTIONS AND MACHINE",
                        help="run both tools on another machine over SSH, as root, and compare here: what "
                             "would follow `ssh` on a command line. --agent and --osquery are then paths "
                             "on that machine")
    args = parser.parse_args()
    sys.stdout.reconfigure(errors="replace")
    machine = Machine(args.ssh)
    if not machine.here and args.agent is None:
        print("error: with --ssh, give --agent as a path on the other machine", file=sys.stderr)
        return 2

    agent = args.agent or ROOT / "agent" / "target" / "release" / "forensickle-agent"
    given = dict(item.split("=", 1) for item in args.entries)
    artifacts = {a: q for a, q in mapped().items() if not args.only or a in args.only}
    if not artifacts:
        print("error: no artifacts to compare", file=sys.stderr)
        return 2
    for tool in [args.osquery] + ([agent] if set(artifacts) - set(given) else []):
        if not machine.has(tool):
            print(f"error: {tool} not found", file=sys.stderr)
            return 2

    out = args.work / time.strftime("%Y%m%d_%H%M%S")
    (out / "ours").mkdir(parents=True)
    package = None
    to_collect = [a for a in artifacts if a not in given]
    if to_collect:
        profile = out / "profile.json"
        profile.write_text(json.dumps({
            "forensickle_config": True, "version": "2.0", "profile_name": "parity",
            "artifacts": {a: {"parse": True, "collect": "none"} for a in to_collect},
        }), encoding="utf-8")
        print(f"Collecting {', '.join(to_collect)} with Forensickle...")
        collected = machine.collect(agent, profile, out / "ours")
        if collected.returncode != 0:
            print(f"error: the agent failed: {collected.stderr.strip() or collected.stdout.strip()}", file=sys.stderr)
            return 2
        [package] = (out / "ours").glob("forensickle_*.zip")

    verdicts = {}
    for artifact, query in artifacts.items():
        print(f"Asking osquery for {artifact}...")
        theirs_path = out / f"{artifact}.osquery.json"
        with theirs_path.open("wb") as sink:
            ran = machine.run([str(args.osquery), "-S", "--json", query], stdout=sink, stderr=subprocess.PIPE)
        if ran.returncode != 0:
            verdicts[artifact] = f"NOT COMPARED: osquery failed ({ran.stderr.decode(errors='replace').strip()[:200]})"
            continue
        try:
            theirs = harness.load_theirs(theirs_path)
            if artifact in given:
                ours = json.loads(Path(given[artifact]).read_text(encoding="utf-8"))
            else:
                ours = harness.load_ours(package, artifact)
            report = harness.compare(artifact, "osquery", ours, theirs)
        except (harness.BadInput, OSError, KeyError, ValueError) as error:
            verdicts[artifact] = f"NOT COMPARED: {error}"
            continue
        text = harness.render(report)
        print(text if args.values else without_values(text))
        print()
        verdicts[artifact] = "at parity" if report.get("at_parity") else "BELOW PAR"

    for artifact, verdict in verdicts.items():
        print(f"{artifact:<22} {verdict}")
    return 0 if all(v == "at parity" for v in verdicts.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
