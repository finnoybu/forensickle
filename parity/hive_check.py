#!/usr/bin/env python3
"""Check that the registry hives Forensickle collects are whole.

    python parity/hive_check.py --ez-tools var/tools/ez-tools

Collects the system hives (they are locked, so they are read from the
volume), extracts them in the package's own layout, where each sits beside its
transaction logs, and opens it with Eric Zimmerman's RECmd. A hive that RECmd loads, replaying the
logs, and can walk from the root is complete.

Everything is written under var/parity/, which git ignores: hives hold
password hashes and other secrets and must never be committed.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"
ARTIFACT = "registry_system"


def tail_report(hive: Path) -> str:
    """Describes the bytes after a hive's last bin. A hive file is larger
    than what the registry has written to it, and the rest must read as
    zeros: anything else is other files' data picked up from the disk."""
    data = hive.read_bytes()
    end = 4096 + struct.unpack_from("<I", data, 0x28)[0]
    # The registry may have written bins its header does not count yet.
    while data[end:end + 4] == b"hbin":
        size = struct.unpack_from("<I", data, end + 8)[0]
        if size == 0 or size % 4096:
            break
        end += size
    tail = data[end:]
    stray = sum(1 for byte in tail if byte)
    verdict = "OK, all zeros" if stray == 0 else f"DEFECT: {stray:,} bytes are not zero"
    return f"{hive.name:<10} {len(data):>12,} bytes, bins end at {end:,}, {len(tail):,} after: {verdict}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--ez-tools", type=Path, required=True, help="folder holding Eric Zimmerman's tools")
    parser.add_argument("--agent", type=Path, help="path to forensickle-agent (default: the release build)")
    args = parser.parse_args()
    sys.stdout.reconfigure(errors="replace")

    recmd = args.ez_tools / "RECmd" / "RECmd.exe"
    if not recmd.is_file():
        print(f"error: {recmd} not found", file=sys.stderr)
        return 2
    agent = args.agent
    if agent is None:
        built = subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ROOT / "agent")
        if built.returncode != 0:
            print("error: the agent did not build", file=sys.stderr)
            return 2
        agent = ROOT / "agent" / "target" / "release" / ("forensickle-agent.exe" if WINDOWS else "forensickle-agent")

    out = ROOT / "var" / "parity" / ("hives_" + time.strftime("%Y%m%d_%H%M%S"))
    (out / "package").mkdir(parents=True)
    profile = out / "profile.json"
    profile.write_text(json.dumps({
        "forensickle_config": True, "version": "2.0", "profile_name": "hive-check",
        "artifacts": {ARTIFACT: {"parse": False, "collect": "upload"}},
    }), encoding="utf-8")

    print("Collecting the system hives with Forensickle...")
    collected = subprocess.run(
        [str(agent), "collect", "--profile", str(profile), "--output", str(out / "package")],
        capture_output=True, encoding="utf-8", errors="replace",
    )
    if collected.returncode != 0:
        print(f"error: the agent failed: {collected.stderr.strip() or collected.stdout.strip()}", file=sys.stderr)
        return 2
    [package] = (out / "package").glob("forensickle_*.zip")

    # Extracted as the package lays it out, which mirrors the endpoint: each
    # hive sits beside its transaction logs, as the tools that replay them expect.
    hives_dir = out / "extracted"
    hives: list[tuple[Path, dict]] = []
    with zipfile.ZipFile(package) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        outcome = manifest["artifacts"][ARTIFACT]
        for note in outcome.get("messages", []):
            print(f"  note: {note}")
        for source in outcome["source_files"]:
            if not source.get("preserved"):
                continue
            target = hives_dir / source["package_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(source["package_path"]))
            how = "from the volume" if source.get("read_from_volume") else "opened normally"
            print(f"  {source['package_path']:<48} {source['size']:>12,} bytes  {how}")
            if "." not in target.name:
                hives.append((target, source))
    if not hives:
        print("error: no hives were collected", file=sys.stderr)
        return 1

    print("\nWhat follows each hive's last bin (hive files are larger than their contents):")
    stray = 0
    for hive, source in hives:
        report = tail_report(hive)
        stray += "DEFECT" in report
        print("  " + report)

    failures = 0
    for hive, _ in hives:
        print(f"\n=== {hive.name}: opening with RECmd " + "=" * 30)
        ran = subprocess.run(
            [str(recmd), "-f", str(hive), "--kn", "ROOT"],
            capture_output=True, encoding="utf-8", errors="replace",
        )
        text = (ran.stdout + "\n" + ran.stderr).strip()
        lines = [line.rstrip() for line in text.splitlines() if line.strip()]
        for line in lines[:40]:
            print("  " + line)
        if len(lines) > 40:
            print(f"  ... {len(lines) - 40} more lines")
        refused = ran.returncode != 0 or any("Aborting" in line or "Error" in line for line in lines)
        print(f"  => {'REFUSED' if refused else 'opened'} (exit code {ran.returncode})")
        failures += refused

    print("\n" + "=" * 72)
    print(f"{len(hives) - failures} of {len(hives)} hives opened in RECmd")
    print(f"hives and package: {out.relative_to(ROOT)}  (contains secrets: do not share)")
    if stray:
        print(f"{stray} hive(s) carry data from other files after their last bin")
    return 0 if failures == 0 and stray == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
