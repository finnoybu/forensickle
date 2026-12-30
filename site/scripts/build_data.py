#!/usr/bin/env python3
"""Everything the sites say about an artifact, gathered into one file.

    python3 site/scripts/build_data.py --agent agent/target/release/forensickle-agent

It is usually run through npm, which finds Python by whichever name the
machine has for it: `npm run data`, in the `site` folder. Without
`--agent` it uses the release build in `agent/target/release`.

The knowledge base is generated, so that it cannot say something the
agent does not do. This asks the agent itself what it has (its artifacts,
the columns each reports, what each profile collects), joins that with
the artifact definitions and the comparison mappings, and writes
site/data/artifacts.json for the site to build its pages from. Nothing
here is written by hand, and the file it writes is not committed.

It fails, and says why, when the agent and the definitions disagree:
a parsed artifact with no columns, or columns for an artifact that has
no definition.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
REGISTRY = ROOT / "forensickle" / "registry" / "artifacts"
MAPPINGS = ROOT / "parity" / "mappings"
FIELDS = ROOT / "forensickle" / "registry" / "fields"
ARTICLES = ROOT / "forensickle" / "registry" / "articles"
VERSIONS = ROOT / "forensickle" / "registry" / "versions"
PLATFORMS = ("windows", "macos", "linux")
PROFILES = ("triage", "standard", "full")

# The tool a comparison was made with, by the start of the reference's name.
TOOLS = (
    ("velociraptor", "Velociraptor"),
    ("mac_apt", "mac_apt"),
    ("osquery", "osquery"),
    ("zimmerman", "Eric Zimmerman's tools"),
    ("autopsy", "Autopsy"),
    ("hindsight", "Hindsight"),
    ("sqlecmd", "SQLECmd"),
    ("log_show", "Apple's log show"),
    ("journalctl", "journalctl"),
)


def ask(agent: Path, *args: str) -> str:
    done = subprocess.run([str(agent), *args], capture_output=True, text=True)
    if done.returncode != 0:
        sys.exit(f"error: {agent.name} {' '.join(args)} failed: {done.stderr.strip()[:300]}")
    return done.stdout


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def tool_of(reference: str) -> str | None:
    for start, name in TOOLS:
        if reference == start or reference.startswith(start + "_"):
            return name
    return None


def compared(artifact: str) -> dict[str, list[str]]:
    """platform -> the tools a mapping sets the artifact beside there. A
    reference that names no platform is for Windows, as the harness has it."""
    path = MAPPINGS / f"{artifact}.json"
    if not path.is_file():
        return {}
    found: dict[str, list[str]] = {}
    for name, ref in json.loads(path.read_text(encoding="utf-8")).get("references", {}).items():
        tool = tool_of(name)
        if not tool:
            continue
        if name.startswith(("mac_apt", "log_show")) or name.endswith("_macos"):
            platform = "macos"
        elif name.endswith("_linux") or name.startswith("journalctl"):
            platform = "linux"
        else:
            platform = ref.get("platform", "macos" if name.startswith("osquery") else "windows")
        tools = found.setdefault(platform, [])
        if tool not in tools:
            tools.append(tool)
    return found


def described(artifact: str, shared: dict) -> tuple[dict, dict]:
    """What is written of an artifact's table: the columns by name, each
    with a description and an example, and what is said of
    the table as a whole. A column the artifact's own file does not
    describe takes what is said of it for every table, if anything is."""
    path = FIELDS / f"{artifact}.json"
    own = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    columns = {**shared, **own.get("columns", {})}
    told = ARTICLES / f"{artifact}.json"
    article = json.loads(told.read_text(encoding="utf-8")) if told.is_file() else None
    if article:
        article.pop("artifact_id", None)
    about = {"row": own.get("row"), "article": article, "written": path.is_file()}
    return columns, about


def fitted(name: str, told: dict, from_shared: bool, platform: str, where: dict) -> dict:
    """A column as one table shows it. What is said of a column for every
    table has an example from one system; in a table of another system
    that example would mislead, so it is fitted to the table or left out."""
    column = {"name": name, **told}
    if not from_shared:
        return column
    if name == "user_sid" and platform != "windows":
        column.pop("example", None)
    if name == "source":
        column.pop("example", None)
        paths = [p for p in where.get("source_paths", []) if "*" not in p and "?" not in p]
        if paths:
            home = "C:\\Users\\ada" if platform == "windows" else "/Users/ada" if platform == "macos" else "/home/ada"
            example = paths[0].replace("~", home)
            for variable, value in (("%SYSTEMROOT%", "C:\\Windows"), ("%SYSTEMDRIVE%", "C:"),
                                    ("%USERPROFILE%", "C:\\Users\\ada"), ("%PROGRAMDATA%", "C:\\ProgramData")):
                example = example.replace(variable, value)
            if "%" not in example:
                column["example"] = example
    return column


def versions_seen() -> dict:
    """For each system that was looked at version by version, the
    versions each artifact's files were found on, in words. Found on the
    oldest and the newest looked at is said as the span between them."""
    said = {}
    for path in sorted(VERSIONS.glob("*.json")):
        told = json.loads(path.read_text(encoding="utf-8"))
        said[path.stem] = {}
        for name, seen in told["found_on"].items():
            runs = []
            for version in told["looked_at"]:
                if version in seen:
                    if runs and runs[-1][2]:
                        runs[-1][1] = version
                    else:
                        runs.append([version, version, True])
                elif runs:
                    runs[-1][2] = False
            if seen[0] == told["looked_at"][0] and seen[-1] == told["looked_at"][-1]:
                runs = [[seen[0], seen[-1], False]]
            said[path.stem][name] = ", ".join(str(a) if a == b else f"{a} to {b}" for a, b, _ in runs)
    return said


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    # The program has `.exe` after its name on Windows and nothing elsewhere.
    built = "forensickle-agent.exe" if sys.platform == "win32" else "forensickle-agent"
    parser.add_argument("--agent", type=Path, default=ROOT / "agent" / "target" / "release" / built)
    parser.add_argument("--out", type=Path, default=ROOT / "site" / "data" / "artifacts.json")
    args = parser.parse_args()
    if not args.agent.is_file():
        sys.exit(f"error: no agent at {args.agent}; build it first")

    said = ask(args.agent, "--version")
    version = said.split()[1]
    # The agent says `0.5.6 (build 490, ...)`: the release's version, and
    # the build's number beside it. The sites speak of the release, and an
    # agent of another release would describe other artifacts.
    number = re.search(r"\(build (\d+)", said)
    manifest = (ROOT / "agent" / "Cargo.toml").read_text(encoding="utf-8")
    release = re.search(r'^version\s*=\s*"([^"]+)"', manifest, re.M).group(1)
    if release != version:
        sys.exit(f"error: the agent is a build of {version} and the workspace says {release}; build the agent again")

    schema = {p: json.loads(ask(args.agent, "schema", "--platform", p)) for p in PLATFORMS}
    profiles: dict[str, dict[str, str]] = {p: {} for p in PLATFORMS}
    for platform in PLATFORMS:
        # The smallest profile an artifact is in: each larger one has it too.
        for profile in reversed(PROFILES):
            config = json.loads(ask(args.agent, "profile", profile, "--platform", platform))
            for artifact in config["artifacts"]:
                profiles[platform][artifact] = profile

    shared = json.loads((FIELDS / "_shared.json").read_text(encoding="utf-8"))["columns"]
    artifacts = []
    problems = []
    defined = set()
    seen_on = versions_seen()
    for path in sorted(REGISTRY.glob("*.json")):
        d = json.loads(path.read_text(encoding="utf-8"))
        name = d["artifact_id"]
        defined.add(name)
        tools = compared(name)
        meanings, about = described(name, shared)
        own_file = FIELDS / f"{name}.json"
        own_columns = set(json.loads(own_file.read_text(encoding="utf-8")).get("columns", {})) if own_file.is_file() else set()
        reported = set()
        systems = {}
        for platform in PLATFORMS:
            where = d["platforms"].get(platform)
            if not where:
                continue
            columns = schema[platform].get(name)
            if d.get("can_parse") and columns is None and where.get("source_type") != "collect_only":
                # Collected and not yet read: said on the page, not an error.
                pass
            systems[platform] = {
                "paths": where.get("source_paths", []),
                "source_type": where.get("source_type"),
                "parsed": columns is not None,
                "columns": [fitted(c, meanings.get(c, {}), c in shared and c not in own_columns, platform, where)
                            for c in (columns or [])],
                "profile": profiles[platform].get(name),
                "compared_with": tools.get(platform, []),
                "versions": seen_on.get(platform, {}).get(name),
            }
            reported.update(columns or [])
            if columns is not None and not columns:
                problems.append(f"{name} on {platform} is parsed and reports no columns")
        # A column described and not reported is a description gone stale.
        own_path = FIELDS / f"{name}.json"
        if own_path.is_file():
            for column in json.loads(own_path.read_text(encoding="utf-8")).get("columns", {}):
                if column not in reported:
                    problems.append(f"{name}: the column {column} is described and the agent does not report it")
        artifacts.append({
            "id": name,
            "name": d["display_name"],
            "category": d["category"],
            "category_slug": slug(d["category"]),
            "description": d["description"],
            "tags": d.get("investigative_tags", []),
            "family": d.get("family"),
            "only_when_asked": bool(d.get("only_when_asked")),
            "row": about["row"],
            "article": about["article"],
            "systems": systems,
        })
    for platform in PLATFORMS:
        for name in schema[platform]:
            # The readers for a file a person asks for by path have no
            # artifact of their own.
            if name not in defined and not name.startswith("asked_"):
                problems.append(f"the agent reports columns for {name} on {platform}, which has no definition")
    if problems:
        sys.exit("error: the agent and the definitions disagree:\n  " + "\n  ".join(problems))

    categories = {}
    for a in artifacts:
        c = categories.setdefault(a["category"], {"name": a["category"], "slug": a["category_slug"], "total": 0,
                                                  **{p: 0 for p in PLATFORMS}})
        c["total"] += 1
        for platform in a["systems"]:
            c[platform] += 1
    out = {
        "version": release,
        "build": int(number.group(1)) if number else None,
        "counts": {
            "artifacts": len(artifacts),
            **{p: {"defined": sum(p in a["systems"] for a in artifacts),
                   "parsed": sum(a["systems"].get(p, {}).get("parsed", False) for a in artifacts)} for p in PLATFORMS},
        },
        "categories": sorted(categories.values(), key=lambda c: (-c["total"], c["name"])),
        "artifacts": artifacts,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    every = [c for a in artifacts for s in a["systems"].values() for c in s["columns"]]
    told = sum(1 for c in every if c.get("description"))
    out_tables = sum(1 for a in artifacts for s in a["systems"].values() if s["parsed"])
    done_tables = sum(1 for a in artifacts for s in a["systems"].values()
                      if s["parsed"] and all(c.get("description") for c in s["columns"]))
    print(f"{args.out.relative_to(ROOT)}: {len(artifacts)} artifacts, version {release}")
    print(f"columns explained: {told} of {len(every)}; tables with every column explained: {done_tables} of {out_tables}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
