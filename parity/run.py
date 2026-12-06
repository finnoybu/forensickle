#!/usr/bin/env python3
"""Collect with Forensickle and a reference tool side by side, then compare.

    python parity/run.py --velociraptor var/tools/velociraptor.exe

Runs the agent, then Velociraptor for every artifact that has a Velociraptor
mapping, as close together as possible, and prints one verdict per artifact.
Everything it writes goes under var/parity/, which git ignores.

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
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare as harness  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"


def mapped_artifacts(reference: str) -> dict[str, dict[str, str]]:
    """artifact id -> the reference tool's name for it, under each
    reference it is compared by. An artifact compared with several tables
    of one of the tool's artifacts has a reference for each, named
    <reference>_<table>."""
    found: dict[str, dict[str, str]] = {}
    for path in sorted(harness.MAPPINGS.glob("*.json")):
        mapping = json.loads(path.read_text(encoding="utf-8"))
        for name, ref in mapping.get("references", {}).items():
            if (name == reference or name.startswith(reference + "_")) and ref.get("source"):
                found.setdefault(mapping["artifact_id"], {})[name] = ref["source"]
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--velociraptor", type=Path, required=True, help="path to the Velociraptor executable")
    parser.add_argument("--agent", type=Path, help="path to forensickle-agent (default: the release build)")
    parser.add_argument("--only", nargs="*", help="limit to these artifacts")
    args = parser.parse_args()
    sys.stdout.reconfigure(errors="replace")

    agent = args.agent
    if agent is None:
        # Always compare what the source says now, not a stale build.
        built = subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ROOT / "agent")
        if built.returncode != 0:
            print("error: the agent did not build", file=sys.stderr)
            return 2
        agent = ROOT / "agent" / "target" / "release" / ("forensickle-agent.exe" if WINDOWS else "forensickle-agent")
    for tool in (agent, args.velociraptor):
        if not tool.is_file():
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
    collected = subprocess.run(
        [str(agent), "collect", "--profile", str(profile), "--output", str(out / "ours")],
        capture_output=True, encoding="utf-8", errors="replace",
    )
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
                ran = subprocess.run(
                    # A mapping may give the artifact parameters ("args").
                    [str(args.velociraptor), *extra, "artifacts", "collect", source, "--format=json",
                     *mapping.get("args", [])],
                    stdout=sink, stderr=subprocess.PIPE,
                )
            ran_already[run_key] = (theirs, ran)
        ran = ran_already[run_key][1]
        try:
            have_ours = bool(harness.load_ours(package, artifact))
        except harness.BadInput:
            have_ours = False
        if ran.returncode == 0 and theirs.stat().st_size == 0 and not have_ours:
            # Agreement of a kind, but it proves nothing about the fields.
            results[label] = "NOTHING TO COMPARE: neither tool found a record on this machine"
            continue
        if ran.returncode != 0 or theirs.stat().st_size == 0:
            tail = ran.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
            results[label] = f"NOT COMPARED: Velociraptor produced nothing ({' / '.join(tail) or 'no message'})"
            continue
        try:
            report = harness.compare(artifact, reference, harness.load_ours(package, artifact),
                                     harness.load_theirs(theirs))
        except (harness.BadInput, OSError, json.JSONDecodeError) as error:
            results[label] = f"NOT COMPARED: {error}"
            continue
        (out / f"{label}.report.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        (out / f"{label}.report.txt").write_text(harness.render(report), encoding="utf-8")
        print("\n" + harness.render(report) + "\n")
        results[label] = "AT PARITY" if report["at_parity"] else "BELOW PAR: " + "; ".join(report["reasons"])

    print("=" * 72)
    for artifact, verdict in results.items():
        print(f"{artifact:<22} {verdict}")
    print(f"\nreports and both tools' output: {out.relative_to(ROOT)}")
    return 0 if all(v == "AT PARITY" or v.startswith("NOTHING") for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
