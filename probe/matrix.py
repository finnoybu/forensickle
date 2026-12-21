#!/usr/bin/env python3
"""Checks the registry's macOS patterns against the listings of real Macs.

    python3 probe/matrix.py candidates <label>   pick the files whose structure
                                                 schemas.zsh should capture
    python3 probe/matrix.py matrix               build var/probe/MATRIX.md and
                                                 matrix.json from every listing

A listing is what probe/listing.zsh wrote, extracted under
var/probe/<label>/. For each pattern of each macOS artifact in the
registry this says, Mac by Mac, whether it matched anything, how much,
and when it matched nothing whether the file is somewhere else under
another path (looked up by name), or whether macOS refused the folder it
would be in, which is not the same as its being absent.

Patterns are expanded as the agent expands them (forensickle-core's
paths.rs): `~` is /var/root and every folder of /Users, `*` and `?` stay
within one path segment, `**` crosses any number of folders. /var, /etc
and /tmp are read as /private/var, /private/etc and /private/tmp, and the
data volume's paths as the paths they are reached by.
"""
from __future__ import annotations

import os
import bisect
import collections
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "forensickle" / "registry" / "artifacts"
VAR = ROOT / "var" / "probe"
DATA_VOLUME = "/System/Volumes/Data"
ALIASES = (("/var", "/private/var"), ("/etc", "/private/etc"), ("/tmp", "/private/tmp"))
WILD = set("*?[")
SIDE_FILES = ("-wal", "-shm", "-journal")
SAMPLE = 3


# ---------------------------------------------------------------- registry

def load_registry():
    """Every macOS artifact, and every pattern with the artifacts naming it."""
    artifacts = {}
    patterns = collections.OrderedDict()
    for file in sorted(REGISTRY.glob("*.json")):
        d = json.loads(file.read_text())
        m = d["platforms"].get("macos")
        if not m:
            continue
        artifacts[d["artifact_id"]] = {
            "category": d["category"],
            "source_type": m["source_type"],
            "patterns": list(m.get("source_paths", [])),
        }
        for p in m.get("source_paths", []):
            e = patterns.setdefault(p, {"artifacts": [], "source_types": set()})
            e["artifacts"].append(d["artifact_id"])
            e["source_types"].add(m["source_type"])
    return artifacts, patterns


# ---------------------------------------------------------------- listings

def normalize(path: str) -> str:
    if path == DATA_VOLUME:
        return "/"
    if path.startswith(DATA_VOLUME + "/"):
        path = path[len(DATA_VOLUME):]
    for alias, real in ALIASES:
        if path == alias or path.startswith(alias + "/"):
            path = real + path[len(alias):]
            break
    return path


def alias_pattern(pattern: str) -> str:
    # The data volume's paths are listed as the paths they are reached by.
    if pattern.startswith(DATA_VOLUME + "/"):
        pattern = pattern[len(DATA_VOLUME):]
    for alias, real in ALIASES:
        if pattern == alias or pattern.startswith(alias + "/"):
            return real + pattern[len(alias):]
    return pattern


class Listing:
    def __init__(self, folder: Path):
        self.label = folder.name
        self.folder = folder
        self.system = {}
        for line in (folder / "system.tsv").read_text(errors="replace").splitlines():
            if "\t" in line:
                k, v = line.split("\t", 1)
                self.system[k] = v
        kinds = {}
        with open(folder / "listing.tsv", errors="replace") as fh:
            for line in fh:
                parts = line.rstrip("\n").split("\t", 2)
                if len(parts) != 3:
                    continue
                kind, _size, path = parts
                kinds[normalize(path)] = kind[:1]  # D(irectory) R(egular) S(ymlink) ...
        self.kinds = kinds
        self.sorted = sorted(kinds)
        # Every home `~` reaches: root's, and each folder of /Users that
        # the listing has anything of (a partial listing may hold a home's
        # files without the home itself).
        homes = {p.split("/", 3)[2] for p in self.sorted if p.startswith("/Users/") and p.count("/") >= 2}
        self.homes = ["/private/var/root"] + sorted("/Users/" + h for h in homes if h)
        self.by_name = collections.defaultdict(list)
        for p in self.sorted:
            self.by_name[p.rsplit("/", 1)[-1]].append(p)
        self.refused = []
        errors = folder / "errors.txt"
        if errors.exists():
            for line in errors.read_text(errors="replace").splitlines():
                m = re.match(r"^(?:\[[^\]]*\] )?(?:find|stat): (.+?): (Operation not permitted|Permission denied)", line)
                if m:
                    self.refused.append(normalize(m.group(1)))
        self.refused = sorted(set(self.refused))

    def version(self) -> str:
        return self.system.get("product_version", "?")

    def under(self, prefix: str):
        """Every listed path equal to or below the literal prefix."""
        if not prefix:
            return self.sorted
        lo = bisect.bisect_left(self.sorted, prefix)
        hi = bisect.bisect_left(self.sorted, prefix + "\U0010ffff")
        return self.sorted[lo:hi]

    def refusal_on(self, concrete: str):
        """A refused folder the concrete pattern would have to pass through:
        one above its literal prefix, or one its own segments match."""
        segments = [s for s in concrete.split("/") if s]
        for r in self.refused:
            r_segments = [s for s in r.split("/") if s]
            if len(r_segments) > len(segments):
                continue
            ok = True
            for seg, pat in zip(r_segments, segments):
                if pat == "**":
                    break
                if not re.fullmatch(segment_regex(pat), seg):
                    ok = False
                    break
            if ok:
                return r
        return None


# ---------------------------------------------------------------- matching

def segment_regex(seg: str) -> str:
    out = []
    for ch in seg:
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
    return "".join(out)


def pattern_regex(pattern: str) -> re.Pattern:
    regex = "^"
    segments = [s for s in pattern.split("/") if s]
    for i, seg in enumerate(segments):
        if seg == "**":
            regex += "(?:/[^/]+)+" if i == len(segments) - 1 else "(?:/[^/]+)*"
        else:
            regex += "/" + segment_regex(seg)
    return re.compile(regex + "$")


def literal_prefix(pattern: str) -> str:
    out = []
    for seg in pattern.split("/"):
        if WILD & set(seg):
            break
        out.append(seg)
    return "/".join(out)


def concrete_patterns(pattern: str, listing: Listing):
    pattern = alias_pattern(pattern)
    if pattern == "~" or pattern.startswith("~/"):
        return [home + pattern[1:] for home in listing.homes]
    return [pattern]


def generalize(path: str) -> str:
    """A path with the user's home folder written as ~."""
    m = re.match(r"^(/Users/[^/]+|/private/var/root)(/.*)?$", path)
    if m:
        return "~" + (m.group(2) or "")
    return path


def match_pattern(pattern: str, listing: Listing):
    """What one registry pattern matches in one listing."""
    hits = []
    for concrete in concrete_patterns(pattern, listing):
        prefix = literal_prefix(concrete)
        regex = pattern_regex(concrete)
        for p in listing.under(prefix):
            if regex.match(p):
                hits.append(p)
    refused = None
    for concrete in concrete_patterns(pattern, listing):
        refused = listing.refusal_on(concrete)
        if refused:
            break
    return {
        "hits": hits,
        "files": sum(1 for h in hits if listing.kinds.get(h) == "R"),
        "folders": sum(1 for h in hits if listing.kinds.get(h) == "D"),
        "refused": refused,
    }


# Folder names that say nothing about which program a path belongs to.
GENERIC = {
    "Library", "Contents", "Data", "Default", "User Data", "Application Support", "Preferences",
    "Caches", "Logs", "logs", "log", "Containers", "Group Containers", "MacOS", "Resources",
    "private", "var", "db", "etc", "Users", "System", "Volumes", "config", ".config", "state",
    "streams", "Store", "Archives", "Documents", "Local", "Current", "tmp", "Shared", "Saved Application State",
    "Profiles", "Profile", "Sessions", "Session", "Extensions", "Support", "Frameworks", "Settings",
}


def specific(seg: str) -> bool:
    """A name that reads as a program's or a store's, not a common word:
    `com.apple.akd`, `.claude`, `StartupItems`, `Brave-Browser`."""
    return any(c in seg for c in "._-") or any(c.isupper() or c.isdigit() for c in seg)


def distinctive(segments, strict: bool = False):
    """The last literal segment that names a program or a store, not a
    generic folder: what to look for when the whole pattern matched nothing.
    With `strict`, only a name that is specific enough to look up alone."""
    for seg in reversed(segments):
        if WILD & set(seg) or seg in GENERIC or seg in ("~", "") or len(seg) < 3:
            continue
        if strict and not specific(seg):
            continue
        return seg
    return None


def hunt(pattern: str, listing: Listing, limit: int = 5):
    """Where the pattern's file is when it matched nothing: (precise, places).

    The file's own name is looked up over the whole listing, and kept to
    the places that also hold the pattern's distinctive folder (precise).
    When the name is only a wildcard and an extension, the distinctive
    folder itself is looked up instead. With nothing distinctive to go on,
    the places are by name alone and not precise."""
    segments = [s for s in alias_pattern(pattern).split("/") if s]
    if not segments:
        return False, []
    last = segments[-1]
    bare = last.replace("*", "").replace("?", "")
    anchored = last not in ("**", "*") and not (WILD & set(last) and (bare.startswith(".") or len(bare) < 3))
    disc = distinctive(segments[:-1]) if anchored else distinctive(segments, strict=True)
    places = collections.Counter()
    refused = tuple(r + "/" for r in listing.refused)

    def usable(p):
        return not p.startswith(refused) and p not in listing.refused

    if anchored:
        if WILD & set(last):
            regex = re.compile("^" + segment_regex(last) + "$")
            names = [n for n in listing.by_name if regex.match(n)]
        else:
            names = [last] if last in listing.by_name else []
        paths = [p for n in names for p in listing.by_name[n] if usable(p)]
        if disc:
            precise = [p for p in paths if f"/{disc}/" in p]
            if precise:
                for p in precise:
                    places[generalize(p.rsplit("/", 1)[0])] += 1
                return True, [f"{f} ({n})" if n > 1 else f for f, n in places.most_common(limit)]
        for p in paths:
            places[generalize(p.rsplit("/", 1)[0])] += 1
        return False, [f"{f} ({n})" if n > 1 else f for f, n in places.most_common(limit)]
    if disc:
        for p in listing.by_name.get(disc, []):
            if usable(p):
                places[generalize(p)] += 1
        return True, [f"{f} ({n})" if n > 1 else f for f, n in places.most_common(limit)]
    return False, []


# ---------------------------------------------------------------- schemas

def parse_schema(sql: str):
    """Tables and their columns, roughly, from sqlite3's .schema output."""
    tables = {}
    for stmt in re.split(r";\s*\n", sql):
        m = re.match(r'\s*CREATE\s+(?:VIRTUAL\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"\[]?([\w.]+)[`"\]]?\s*(?:USING\s+\w+)?\s*\((.*)\)\s*$',
                     stmt, re.S | re.I)
        if not m:
            continue
        name, body = m.group(1), m.group(2)
        columns, depth, current = [], 0, []
        for ch in body:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "," and depth == 0:
                columns.append("".join(current))
                current = []
            else:
                current.append(ch)
        columns.append("".join(current))
        cols = []
        for c in columns:
            word = c.strip().split()
            if not word:
                continue
            first = word[0].strip('`"[]')
            if first.upper() in ("PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "CONSTRAINT"):
                continue
            cols.append(first)
        tables[name] = set(cols)
    return tables


def load_schemas(listing: Listing):
    """Schemas captured for this Mac, keyed by the generalized path."""
    out = {}
    folder = listing.folder / "schemas"
    if not folder.is_dir():
        return out
    for file in folder.glob("*.sql"):
        path = "/" + file.name[:-4].replace("__", "/").lstrip("/")
        text = file.read_text(errors="replace")
        if text.strip():
            out[generalize(path)] = parse_schema(text)
    return out


# ---------------------------------------------------------------- commands

# Where results are shared between machines: a private folder both sync,
# never this repository, which is public and whose history is kept. A
# listing names every file of a Mac.
RESULTS = Path(os.environ["PROBE_RESULTS"]).expanduser() if os.environ.get("PROBE_RESULTS") else None


def unpack_shared():
    """Results another machine put under $PROBE_RESULTS/<label>/:
    extracted into var/probe/<label>/ when newer than what is there. A
    Mac probed from this machine is left as it is: what is here is the
    original."""
    import tarfile
    if RESULTS is None or not RESULTS.is_dir():
        return
    for folder in sorted(RESULTS.iterdir()):
        listing = folder / "listing.tgz"
        if not listing.is_file():
            continue
        target = VAR / folder.name
        stamp = target / ".shared-mtime"
        if (target / "listing.tgz").exists() and not stamp.exists():
            continue
        if stamp.exists() and float(stamp.read_text() or 0) >= listing.stat().st_mtime:
            continue
        target.mkdir(parents=True, exist_ok=True)
        with tarfile.open(listing) as t:
            t.extractall(target)
        schemas = folder / "schemas.tgz"
        if schemas.is_file():
            with tarfile.open(schemas) as t:
                t.extractall(target)
        stamp.write_text(str(listing.stat().st_mtime))
        print(f"unpacked shared results for {folder.name}", file=sys.stderr)


def listings():
    unpack_shared()
    if not VAR.is_dir():
        return []
    found = [Listing(f) for f in sorted(VAR.iterdir()) if (f / "listing.tsv").exists()]
    return sorted(found, key=lambda l: [int(x) if x.isdigit() else x for x in re.split(r"[.\-]", l.version())])


def candidates(label: str):
    """The matched files whose structure is worth capturing: every database
    of a sqlite_database artifact (not its side files) and every property
    list of a file artifact, a few per pattern."""
    listing = Listing(VAR / label)
    artifacts, patterns = load_registry()
    lines = []
    seen = set()
    for pattern, info in patterns.items():
        result = match_pattern(pattern, listing)
        files = [h for h in result["hits"] if listing.kinds.get(h) == "R"]
        for path in files[:SAMPLE]:
            if path in seen:
                continue
            if path.endswith((".gz", ".zip", ".bz2", ".xz", ".zst")):
                continue
            if "sqlite_database" in info["source_types"] and not path.endswith(SIDE_FILES):
                lines.append(f"sqlite\t{path}")
                seen.add(path)
            elif path.endswith(".plist"):
                lines.append(f"plist\t{path}")
                seen.add(path)
    (VAR / label / "candidates.txt").write_text("\n".join(lines) + ("\n" if lines else ""))
    print(f"{label}: {len(lines)} candidates for schema capture", file=sys.stderr)


def status_of(results):
    """One word for an artifact on one Mac from its patterns' results."""
    if not results:
        return "live"
    if any(r["hits"] for r in results):
        return "found"
    if any(r["refused"] for r in results):
        return "refused"
    if any(r["elsewhere"] and r["precise"] for r in results):
        return "elsewhere"
    return "absent"


def matrix():
    runs = listings()
    if not runs:
        sys.exit(f"no listings under {VAR}")
    artifacts, patterns = load_registry()
    schemas = {run.label: load_schemas(run) for run in runs}

    per_pattern = {}
    for pattern in patterns:
        per_pattern[pattern] = {}
        for run in runs:
            r = match_pattern(pattern, run)
            r["precise"], r["elsewhere"] = hunt(pattern, run) if not r["hits"] else (False, [])
            r["samples"] = [generalize(h) for h in r["hits"][:SAMPLE]]
            per_pattern[pattern][run.label] = r

    rows = []
    for aid, art in artifacts.items():
        cells = {}
        for run in runs:
            results = [per_pattern[p][run.label] for p in art["patterns"]]
            cells[run.label] = {
                "status": status_of(results),
                "files": sum(r["files"] for r in results),
                "folders": sum(r["folders"] for r in results),
            }
        rows.append((aid, art, cells))

    # Schema differences between Macs for the same generalized path.
    schema_diffs = []
    all_paths = sorted({p for s in schemas.values() for p in s})
    for path in all_paths:
        have = [(run.label, schemas[run.label][path]) for run in runs if path in schemas[run.label]]
        if len(have) < 2:
            continue
        tables = sorted({t for _, s in have for t in s})
        notes = []
        for t in tables:
            labels_with = [l for l, s in have if t in s]
            if len(labels_with) != len(have):
                notes.append(f"table `{t}` only on {', '.join(labels_with)}")
                continue
            cols = [s[t] for _, s in have]
            union = set().union(*cols)
            for col in sorted(union):
                labels_with = [l for (l, s) in have if col in s[t]]
                if len(labels_with) != len(have):
                    notes.append(f"`{t}.{col}` only on {', '.join(labels_with)}")
        if notes:
            schema_diffs.append((path, notes))

    out = {
        "macs": [{"label": r.label, **r.system, "refused_folders": len(r.refused)} for r in runs],
        "artifacts": {aid: {"category": art["category"], "source_type": art["source_type"], "macs": cells}
                      for aid, art, cells in rows},
        "patterns": {p: {"artifacts": info["artifacts"], "macs": per_pattern[p]} for p, info in patterns.items()},
        "schema_differences": [{"path": p, "notes": n} for p, n in schema_diffs],
    }
    VAR.mkdir(parents=True, exist_ok=True)
    (VAR / "matrix.json").write_text(json.dumps(out, indent=1, default=sorted))
    (VAR / "MATRIX.md").write_text(render(runs, rows, per_pattern, patterns, schema_diffs))
    print(f"wrote {VAR / 'MATRIX.md'} and matrix.json for {len(runs)} Macs", file=sys.stderr)


def render(runs, rows, per_pattern, patterns, schema_diffs) -> str:
    marks = {"found": "✓", "elsewhere": "→", "refused": "⊘", "absent": "·", "live": "live"}
    md = ["# Where the macOS artifacts are, Mac by Mac", ""]
    md.append("Built by `probe/matrix.py` from the listings under `var/probe/`.")
    md.append("")
    md.append("| Label | macOS | Build | Arch | Model | Ran as | Full Disk Access | Refused folders |")
    md.append("|---|---|---|---|---|---|---|---|")
    for r in runs:
        s = r.system
        md.append(f"| {r.label} | {s.get('product_version','?')} | {s.get('build','?')} | {s.get('arch','?')} | "
                  f"{s.get('model','?')} | {s.get('user','?')} | {s.get('full_disk_access','?')} | {len(r.refused)} |")
    md.append("")
    md.append("✓ found at a path the definition names (files/folders matched) · → nothing matched, "
              "but a file of that name is elsewhere (see below) · ⊘ nothing matched and macOS refused "
              "a folder it would be in · · nothing matched · live: no file to look for")
    md.append("")

    md.append("## Artifacts")
    md.append("")
    head = "| Artifact | Category | " + " | ".join(r.label for r in runs) + " |"
    md.append(head)
    md.append("|---|---|" + "---|" * len(runs))
    for aid, art, cells in rows:
        line = f"| `{aid}` | {art['category']} |"
        for r in runs:
            c = cells[r.label]
            mark = marks[c["status"]]
            if c["status"] == "found":
                mark += f" {c['files']}" + (f"/{c['folders']}d" if c["folders"] else "")
            line += f" {mark} |"
        md.append(line)
    md.append("")

    md.append("## Patterns that matched nothing on some Mac")
    md.append("")
    md.append("Each pattern that matched on no Mac, or on some Macs only, with where a file of its name "
              "was found instead. A pattern that matches nothing on a fresh Mac may simply need the "
              "feature used once: that is what `probe/nudge.zsh` is for.")
    md.append("")
    def describe(c):
        if c["hits"]:
            return f"✓ {c['files']} files" + (f", e.g. `{c['samples'][0]}`" if c["samples"] else "")
        note = "nothing"
        if c["refused"]:
            note += f"; refused: `{c['refused']}`"
        if c["elsewhere"]:
            note += ("; found under: " if c["precise"] else "; same name only under: ") + \
                    ", ".join(f"`{e}`" for e in c["elsewhere"])
        return note

    nothing_anywhere = []
    for pattern, info in patterns.items():
        cells = per_pattern[pattern]
        if all(cells[r.label]["hits"] for r in runs):
            continue
        notes = {r.label: describe(cells[r.label]) for r in runs}
        if all(n == "nothing" for n in notes.values()):
            nothing_anywhere.append((pattern, info))
            continue
        md.append(f"- `{pattern}` ({', '.join(info['artifacts'])})")
        if len(set(notes.values())) == 1:
            md.append(f"  - every Mac: {next(iter(notes.values()))}")
        else:
            for r in runs:
                md.append(f"  - {r.label}: {notes[r.label]}")
    md.append("")
    md.append("### Nothing on any Mac, and no file of that name anywhere")
    md.append("")
    md.append("The program is not installed or the feature was never used on these Macs, or the "
              "definition is wrong: a listing from a Mac that has it decides which.")
    md.append("")
    by_artifact = collections.defaultdict(list)
    for pattern, info in nothing_anywhere:
        by_artifact[", ".join(info["artifacts"])].append(pattern)
    for arts, pats in sorted(by_artifact.items()):
        md.append(f"- {arts}: " + ", ".join(f"`{p}`" for p in pats))
    md.append("")

    md.append("## Schema differences")
    md.append("")
    if not schema_diffs:
        md.append("None between the databases captured, or only one Mac captured so far.")
    for path, notes in schema_diffs:
        md.append(f"- `{path}`")
        for n in notes:
            md.append(f"  - {n}")
    md.append("")

    md.append("## Folders refused")
    md.append("")
    for r in runs:
        md.append(f"- {r.label}: " + (", ".join(f"`{x}`" for x in r.refused[:40]) +
                                      (f" … and {len(r.refused) - 40} more" if len(r.refused) > 40 else "")
                                      if r.refused else "none"))
    md.append("")
    return "\n".join(md)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "candidates":
        candidates(sys.argv[2])
    elif len(sys.argv) == 2 and sys.argv[1] == "matrix":
        matrix()
    else:
        sys.exit(__doc__)
