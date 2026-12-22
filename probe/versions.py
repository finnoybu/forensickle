#!/usr/bin/env python3
"""Writes, for each macOS artifact kept in files, the versions of macOS it
was found on, from the matrix probe/matrix.py builds.

    python3 probe/versions.py

It reads var/probe/matrix.json and writes
forensickle/registry/versions/macos.json: the versions that were looked
at, and for each artifact the ones where at least one of its files was
there. Only version numbers leave the matrix. An artifact that is absent
from a version may simply belong to a program that system did not have.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
matrix = json.loads((ROOT / "var" / "probe" / "matrix.json").read_text(encoding="utf-8"))
major = {mac["label"]: int(mac["product_version"].split(".")[0]) for mac in matrix["macs"]}
found = {}
for name, artifact in sorted(matrix["artifacts"].items()):
    seen = sorted({major[label] for label, cell in artifact["macs"].items() if cell.get("status") == "found"})
    if seen:
        found[name] = seen
out = ROOT / "forensickle" / "registry" / "versions" / "macos.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps({"looked_at": sorted(set(major.values())), "found_on": found}, indent=1) + "\n", encoding="utf-8")
print(f"{out.relative_to(ROOT)}: {len(found)} artifacts, versions {sorted(set(major.values()))}")
