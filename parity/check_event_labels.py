"""Checks the event definitions against the events of a real package.

A definition names values of an event (`{TargetUserName}`). A name that is
misspelt, or that the event does not have, silently fills nothing. This
reads the event logs of a package Forensickle wrote and says, for each
definition whose event the package has, which of the names it uses no
event of that kind had.

    py parity\\check_event_labels.py <package.zip>

It reads the definitions from forensickle/registry/events/windows.json, so
it checks them as they are now, whatever the package was written with.

It ends in failure if any definition names a value none of its events had,
and also if no definition had an event at all: then nothing was checked.
"""
import collections
import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ("subject", "target", "remote_host", "program", "summary")


def names(definition):
    """The values a definition names: (path, index, key)."""
    found = []
    for field in TEMPLATES:
        for inside in re.findall(r"\{([^}]*)\}", definition.get(field, "")):
            path = inside.split("|")[0]
            path, _, key = path.partition("~")
            index = None
            if path.endswith("]") and "," not in path:
                path, _, number = path[:-1].rpartition("[")
                index = int(number)
            found.append((path, index, key or None))
    return found


def one(path, index):
    """One of several names given for a value, with its own position."""
    if path.endswith("]"):
        path, _, number = path[:-1].rpartition("[")
        return path, int(number)
    return path, index


def lookup(data, path, index, key):
    if not isinstance(data, dict):
        return None
    if "/" in path:
        element, name = path.split("/", 1)
        value = (data.get(element) or {}).get(name) if isinstance(data.get(element), dict) else None
    else:
        value = data.get(path)
        if value is None:
            for inner in data.values():
                if isinstance(inner, dict) and inner.get(path) is not None:
                    value = inner[path]
                    break
    if index is not None:
        value = value[index] if isinstance(value, list) and len(value) > index else None
    if key and value is not None:
        for line in str(value).splitlines():
            name, sep, rest = line.strip().partition("=")
            if sep and name.strip().lower() == key.lower():
                return rest.strip()
        return None
    return value


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    definitions = json.loads((ROOT / "forensickle/registry/events/windows.json").read_text(encoding="utf-8"))
    return check(sys.argv[1], definitions)


def check(package_path, definitions):
    """Holds `definitions` against the events of a package. Returns what to
    exit with: 0 only if at least one definition had an event and every name
    each such definition uses was filled by one of its events."""
    by_event = collections.defaultdict(list)
    for definition in definitions["events"]:
        by_event[(definition["channel"].lower(), definition["id"])].append(definition)

    seen = collections.Counter()
    filled = collections.Counter()
    total = labelled = 0
    with zipfile.ZipFile(package_path) as package:
        parts = [n for n in package.namelist() if re.fullmatch(r"results/event_logs\.\d+\.jsonl", n)]
        if not parts:
            print("the package has no event log results")
            return 1
        for part in parts:
            with package.open(part) as lines:
                for line in lines:
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    total += 1
                    known = by_event.get((str(event.get("channel") or "").lower(), event.get("event_id")))
                    if not known:
                        continue
                    provider = {str(event.get(f) or "").lower() for f in ("provider", "event_source_name")}
                    definition = next((d for d in known if d.get("provider", "").lower() in provider), None) \
                        or next((d for d in known if "provider" not in d), None)
                    if definition is None:
                        continue
                    labelled += 1
                    mark = (definition["channel"], definition.get("provider"), definition["id"])
                    seen[mark] += 1
                    for name in names(definition):
                        path, index, key = name
                        if any(lookup(event.get("data"), *one(alternative, index), key) not in (None, "", "-", [])
                               for alternative in path.split(",")):
                            filled[(mark, name)] += 1

    print(f"{total} events, {labelled} with a definition ({labelled * 100 / max(total, 1):.1f}%)")
    print(f"{len(seen)} of {len(definitions['events'])} definitions have an event in this package\n")
    wrong = 0
    for definition in definitions["events"]:
        mark = (definition["channel"], definition.get("provider"), definition["id"])
        if not seen[mark]:
            continue
        never = [name for name in dict.fromkeys(names(definition)) if not filled[(mark, name)]]
        if never:
            wrong += 1
            shown = ", ".join(p + (f"[{i}]" if i is not None else "") + (f"~{k}" if k else "") for p, i, k in never)
            print(f"  {definition['channel']} {definition['id']} ({definition['label']}): "
                  f"{seen[mark]} events, never filled: {shown}")
    if not seen:
        # No definition was held against any event: nothing was found to be
        # right, and it is not said that anything was.
        print("NOTHING WAS CHECKED: no event in this package has a definition")
        return 1
    print(f"\n{wrong} definition(s) name a value no event of theirs had" if wrong
          else "every name a definition uses was filled by at least one event")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
