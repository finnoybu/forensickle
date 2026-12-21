#!/usr/bin/env python3
"""Collect with Forensickle and a reference tool side by side, then compare.

    python parity/run.py --velociraptor var/tools/velociraptor.exe
    sudo python3 parity/run.py --velociraptor ~/tools/bin/velociraptor \
        --agent agent/target/release/forensickle-agent

Runs the agent, then Velociraptor for every artifact that has a Velociraptor
mapping for the system it is run on, as close together as possible, and
prints one verdict per artifact. Everything it writes goes under
var/parity/, which git ignores.

On a Mac or on Linux give --agent: without it the agent is built first,
and a build made as root leaves files in the build folder that only root
can replace. On a Mac the terminal it is run from needs Full Disk Access,
or both tools are refused the same files and the comparison says little.

Run it elevated: both tools need it, and a comparison is only fair if they
ran with the same rights.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare as harness  # noqa: E402
from remote import Machine  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"


# What this system is called in a mapping.
PLATFORM = "windows" if WINDOWS else "macos" if sys.platform == "darwin" else "linux"


def here(ref: dict) -> bool:
    """Whether a reference is for the system this is run on. One that
    names its system ("platform") is for that system alone; one that names
    none is as it was before any did, and is for Windows."""
    return ref.get("platform", "windows") == PLATFORM


def mapped_artifacts(reference: str) -> dict[str, dict[str, str]]:
    """artifact id -> the reference tool's name for it, under each
    reference it is compared by. An artifact compared with several tables
    of one of the tool's artifacts has a reference for each, named
    <reference>_<table>."""
    found: dict[str, dict[str, str]] = {}
    for path in sorted(harness.MAPPINGS.glob("*.json")):
        mapping = json.loads(path.read_text(encoding="utf-8"))
        for name, ref in mapping.get("references", {}).items():
            if (name == reference or name.startswith(reference + "_")) and ref.get("source") and here(ref):
                found.setdefault(mapping["artifact_id"], {})[name] = ref["source"]
    return found


class Unreadable(Exception):
    """Forensickle's result for an artifact is not there to be read, or cannot be."""


def read_ours(package: Path, artifact: str) -> list[dict]:
    """Forensickle's entries for an artifact, from a package. No entries is
    an answer (the machine has none of what the artifact reads) only where
    the package itself says so: its manifest lists the artifact, without an
    error. A result that is missing where one should be, that is not what a
    result is, or that cannot be read at all is `Unreadable`, which is a
    failure and not an empty answer."""
    try:
        with zipfile.ZipFile(package) as held:
            names = set(held.namelist())
            manifest = json.loads(held.read("manifest.json"))
    except (OSError, KeyError, ValueError, zipfile.BadZipFile) as error:
        raise Unreadable(f"the package cannot be read ({error})") from error
    outcome = (manifest.get("artifacts") or {}).get(artifact) if isinstance(manifest, dict) else None
    if not isinstance(outcome, dict):
        raise Unreadable("the package's manifest does not list the artifact")
    # An artifact macOS kept every source of was not collected either.
    if outcome.get("status") in ("error", "kept_by_macos"):
        # Packages made before the two were told apart have only messages.
        said = "; ".join(
            str(m) for m in (outcome.get("messages") or []) + (outcome.get("notes") or [])
        ) or "no reason given"
        raise Unreadable(f"the agent could not collect it ({said})")
    if f"results/{artifact}.json" not in names:
        if outcome.get("entries"):
            raise Unreadable(f"the manifest counts {outcome['entries']} entries and the package has no result")
        return []
    try:
        return harness.load_ours(package, artifact)
    except (harness.BadInput, OSError, KeyError, ValueError, zipfile.BadZipFile) as error:
        raise Unreadable(f"its result cannot be read ({error})") from error


AT_PARITY = "AT PARITY"
NOTHING = "NOTHING TO COMPARE"
NOT_LOADED = "RESULT NOT LOADED"


def passed(label: str, verdict: str, allow_empty: set[str]) -> bool:
    """Whether one artifact's verdict counts towards a successful run. Only
    parity does, and nothing to compare for an artifact named as known to be
    empty on the machine: two tools that both found nothing have agreed, but
    have shown nothing about any field. A label is the artifact, or the
    artifact and one of its tables (`artifact.table`); naming the artifact
    allows each of its tables."""
    if verdict == AT_PARITY:
        return True
    return verdict.startswith(NOTHING) and bool({label, label.split(".", 1)[0]} & allow_empty)


def summary(results: dict[str, str], allow_empty: set[str]) -> tuple[list[str], int]:
    """The lines that close a run, and what it exits with: 0 only if every
    artifact passed."""
    lines = []
    for label, verdict in results.items():
        allowed = verdict.startswith(NOTHING) and passed(label, verdict, allow_empty)
        lines.append(f"{label:<22} {verdict}{' (allowed by name)' if allowed else ''}")
    counts = {
        "at parity": sum(v == AT_PARITY for v in results.values()),
        "below par": sum(v.startswith("BELOW PAR") for v in results.values()),
        "nothing to compare": sum(v.startswith(NOTHING) for v in results.values()),
        "result not loaded": sum(v.startswith(NOT_LOADED) for v in results.values()),
        "not compared": sum(v.startswith("NOT COMPARED") for v in results.values()),
    }
    lines.append("")
    lines.append(", ".join(f"{count} {what}" for what, count in counts.items()))
    failed = [label for label, verdict in results.items() if not passed(label, verdict, allow_empty)]
    unused = sorted(name for name in allow_empty
                    if not any(v.startswith(NOTHING) and name in (label, label.split(".", 1)[0])
                               for label, v in results.items()))
    if unused:
        lines.append(f"allowed to be empty and was not: {', '.join(unused)}")
    if failed:
        lines.append(f"NOT A SUCCESS: {len(failed)} of {len(results)} did not pass ({', '.join(failed)})")
    elif not results:
        lines.append("NOT A SUCCESS: nothing was compared")
    return lines, 0 if results and not failed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--velociraptor", type=Path, required=True, help="path to the Velociraptor executable")
    parser.add_argument("--agent", type=Path, help="path to forensickle-agent (default: the release build)")
    parser.add_argument("--only", nargs="*", help="limit to these artifacts")
    parser.add_argument("--allow-empty", nargs="*", default=[], metavar="ARTIFACT",
                        help="artifacts known to have no records on this machine: for these, and only these, "
                             "'nothing to compare' does not fail the run")
    parser.add_argument("--ssh", metavar="OPTIONS AND MACHINE",
                        help="run both tools on another machine over SSH, as root, and compare here: what "
                             "would follow `ssh` on a command line. --agent and --velociraptor are then "
                             "paths on that machine")
    args = parser.parse_args()
    sys.stdout.reconfigure(errors="replace")
    machine = Machine(args.ssh)
    if not machine.here and args.agent is None:
        print("error: with --ssh, give --agent as a path on the other machine", file=sys.stderr)
        return 2

    agent = args.agent
    if agent is None:
        # Always compare what the source says now, not a stale build.
        built = subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ROOT / "agent")
        if built.returncode != 0:
            print("error: the agent did not build", file=sys.stderr)
            return 2
        agent = ROOT / "agent" / "target" / "release" / ("forensickle-agent.exe" if WINDOWS else "forensickle-agent")
    for tool in (agent, args.velociraptor):
        if not machine.has(tool):
            print(f"error: {tool} not found", file=sys.stderr)
            return 2

    artifacts = mapped_artifacts("velociraptor")
    if args.only:
        artifacts = {a: s for a, s in artifacts.items() if a in args.only}
    if not artifacts:
        print("error: no artifacts to compare", file=sys.stderr)
        return 2

    out = ROOT / "var" / "parity" / time.strftime("%Y%m%d_%H%M%S")
    (out / "ours").mkdir(parents=True)
    profile = out / "profile.json"
    profile.write_text(json.dumps({
        "forensickle_config": True, "version": "2.0", "profile_name": "parity",
        "artifacts": {a: {"parse": True, "collect": "none"} for a in artifacts},
    }), encoding="utf-8")

    print(f"Collecting {', '.join(artifacts)} with Forensickle...")
    collected = machine.collect(agent, profile, out / "ours")
    if collected.returncode != 0:
        print(f"error: the agent failed: {collected.stderr.strip() or collected.stdout.strip()}", file=sys.stderr)
        return 2
    [package] = (out / "ours").glob("forensickle_*.zip")

    results = {}
    # One run of Velociraptor serves every reference that reads the same
    # artifact with the same parameters.
    ran_already: dict[tuple, tuple] = {}
    for artifact, reference, source in [(a, r, s) for a, refs in artifacts.items() for r, s in refs.items()]:
        label = artifact if reference == "velociraptor" else f"{artifact}.{reference.split('_', 1)[1]}"
        mapping = harness.load_mapping(artifact, reference)
        run_key = (source, tuple(mapping.get("args", [])))
        theirs = ran_already.get(run_key, (out / f"{label}.velociraptor.json",))[0]
        if run_key not in ran_already:
            print(f"Collecting {source} with Velociraptor...")
            # An artifact Velociraptor does not ship with is read from a folder
            # of definitions the mapping names, relative to the repository.
            extra = []
            if mapping.get("definitions"):
                folder = ROOT / mapping["definitions"]
                if not any(folder.glob("*.yaml")):
                    results[label] = (f"NOT COMPARED: {source} is not built into Velociraptor, and "
                                      f"{mapping['definitions']} holds no definition of it")
                    continue
                extra = ["--definitions", str(folder)]
            # Captured as bytes: a shell redirect would re-encode the output.
            with theirs.open("wb") as sink:
                ran = machine.run(
                    # A mapping may give the artifact parameters ("args").
                    [str(args.velociraptor), *extra, "artifacts", "collect", source, "--format=json",
                     *mapping.get("args", [])],
                    stdout=sink, stderr=subprocess.PIPE,
                )
            ran_already[run_key] = (theirs, ran)
        ran = ran_already[run_key][1]
        try:
            ours = read_ours(package, artifact)
        except Unreadable as error:
            # Not the same as no records: nothing can be said of it at all.
            results[label] = f"{NOT_LOADED}: {error}"
            continue
        if ran.returncode == 0 and theirs.stat().st_size == 0 and not ours:
            # Agreement of a kind, but it proves nothing about the fields.
            results[label] = f"{NOTHING}: neither tool found a record on this machine"
            continue
        if ran.returncode != 0 or theirs.stat().st_size == 0:
            tail = ran.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
            results[label] = f"NOT COMPARED: Velociraptor produced nothing ({' / '.join(tail) or 'no message'})"
            continue
        try:
            report = harness.compare(artifact, reference, ours, harness.load_theirs(theirs))
        except (harness.BadInput, OSError, json.JSONDecodeError) as error:
            results[label] = f"NOT COMPARED: {error}"
            continue
        (out / f"{label}.report.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        (out / f"{label}.report.txt").write_text(harness.render(report), encoding="utf-8")
        print("\n" + harness.render(report) + "\n")
        if report.get("nothing_to_compare"):
            # Both had records, and the mapping set every one of them aside.
            results[label] = f"{NOTHING}: no record of either tool was left to compare"
        else:
            results[label] = AT_PARITY if report["at_parity"] else "BELOW PAR: " + "; ".join(report["reasons"])

    print("=" * 72)
    lines, code = summary(results, set(args.allow_empty))
    print("\n".join(lines))
    print(f"\nreports and both tools' output: {out.relative_to(ROOT)}")
    return code


if __name__ == "__main__":
    sys.exit(main())
