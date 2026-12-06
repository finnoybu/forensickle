"""Checks the AI tool artifacts of a package against the files they were
read from.

No other tool reads Claude Code's and Codex's transcripts as artifacts, so
there is nothing to compare Forensickle's reading with but the files. This
reads each transcript the package kept, a second time and in its own way,
and says where the package's entries differ: a line with no entry, a kind,
a time, the words, the commands and the files named. It prints counts and
where a difference is, by file and line. It prints nothing a transcript
holds.

    py parity\\check_ai_tools.py <package.zip>

The package must have been collected with sources kept.
"""
import collections
import json
import re
import sys
import zipfile
from datetime import datetime, timezone

ARTIFACTS = ("claude_code_messages", "claude_code_sessions", "claude_code_history",
             "codex_events", "codex_sessions", "codex_history", "ai_tool_credentials")


def entries(package, artifact):
    """An artifact's entries, whether the package holds them in one file or
    in parts of a line to an entry."""
    names = set(package.namelist())
    parts = sorted((n for n in names if re.fullmatch(rf"results/{artifact}\.\d+\.jsonl", n)),
                   key=lambda n: int(n.rsplit(".", 2)[1]))
    found = []
    for part in parts:
        with package.open(part) as lines:
            found += [json.loads(line) for line in lines if line.strip()]
    if not parts and f"results/{artifact}.json" in names:
        found = json.load(package.open(f"results/{artifact}.json")).get("entries") or []
    return found


def millis(value):
    """UTC epoch milliseconds from a time as text or as a count."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return None if value <= 0 else int(value * 1000) if value < 100_000_000_000 else int(value)
    match = re.fullmatch(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:?\d\d)?", str(value).strip())
    if not match:
        return None
    day, clock, fraction, zone = match.groups()
    zone = "+00:00" if zone in (None, "Z") else zone if ":" in zone else zone[:3] + ":" + zone[3:]
    moment = datetime.fromisoformat(f"{day}T{clock}{zone}").astimezone(timezone.utc)
    return int(moment.timestamp()) * 1000 + int((fraction or "0")[:3].ljust(3, "0"))


def stored_lines(package, path):
    """(line number, the line read as JSON or None) for each line of a kept
    source that is not empty."""
    for number, line in enumerate(package.read(path).split(b"\n"), 1):
        text = line.decode("utf-8", errors="replace").strip()
        if not text:
            continue
        try:
            yield number, json.loads(text)
        except ValueError:
            yield number, None


def claude_expected(line):
    """What a Claude Code line says, read here independently."""
    message = line.get("message") if isinstance(line.get("message"), dict) else {}
    content = message.get("content")
    texts, commands, files, calls, results = [], [], [], 0, 0
    if isinstance(content, str):
        texts.append(content)
    for block in content if isinstance(content, list) else []:
        kind = block.get("type")
        if kind == "text" and isinstance(block.get("text"), str):
            texts.append(block["text"])
        elif kind == "tool_use":
            calls += 1
            given = block.get("input") if isinstance(block.get("input"), dict) else {}
            if isinstance(given.get("command"), str):
                commands.append(given["command"])
            files += [given[name] for name in ("file_path", "path", "notebook_path") if isinstance(given.get(name), str)]
        elif kind == "tool_result":
            results += 1
    text = "\n".join(texts) if texts else line.get("content") if isinstance(line.get("content"), str) else None
    return {
        "record": line.get("type"), "timestamp": millis(line.get("timestamp")), "session_id": line.get("sessionId"),
        "role": message.get("role"), "model": message.get("model"), "text": text, "commands": commands,
        "file_paths": files, "calls": calls, "results": results, "cwd": line.get("cwd"),
        "version": line.get("version"), "entrypoint": line.get("entrypoint"),
    }


def codex_expected(line):
    payload = line.get("payload") if isinstance(line.get("payload"), dict) else {}
    texts = [part["text"] for part in payload.get("content") or [] if isinstance(part, dict) and isinstance(part.get("text"), str)] \
        if isinstance(payload.get("content"), list) else []
    text = "\n".join(texts) if texts else next(
        (payload[name] for name in ("message", "last_agent_message", "input") if isinstance(payload.get(name), str)), None)
    return {
        "record": line.get("type"), "kind": payload.get("type"), "timestamp": millis(line.get("timestamp")),
        "text": text, "exit_code": payload.get("exit_code") if isinstance(payload.get("exit_code"), int) else None,
        "command": payload.get("command") if isinstance(payload.get("command"), list) else None,
        "name": payload.get("name") if isinstance(payload.get("name"), str) else None,
        "output": payload.get("output") if isinstance(payload.get("output"), str) else None,
        "stdout": payload.get("stdout") if isinstance(payload.get("stdout"), str) else None,
    }


class Tally:
    def __init__(self, name):
        self.name, self.same, self.differ, self.where = name, collections.Counter(), collections.Counter(), {}

    def check(self, field, ours, theirs, place):
        if ours == theirs or (ours in (None, [], "") and theirs in (None, [], "")):
            self.same[field] += 1
        else:
            self.differ[field] += 1
            self.where.setdefault(field, place)

    def report(self):
        fields = sorted(set(self.same) | set(self.differ))
        bad = sum(self.differ.values())
        print(f"\n{self.name}: {'AGREES WITH THE FILES' if not bad else 'DIFFERS'}")
        for field in fields:
            total = self.same[field] + self.differ[field]
            line = f"  {field:22} {self.same[field]} of {total} the same"
            if self.differ[field]:
                line += f"   first difference at {self.where[field]}"
            print(line)
        return bad


def short(path):
    return path.replace("\\", "/").rsplit("/", 1)[-1][:13] + "..."


def sources(manifest, artifact):
    return [s for s in manifest["artifacts"].get(artifact, {}).get("source_files", [])]


def lines_artifact(package, manifest, artifact, expected, compare):
    """Compares an artifact that has an entry for each line of its sources."""
    tally = Tally(artifact)
    ours = collections.defaultdict(dict)
    for entry in entries(package, artifact):
        ours[entry.get("source")][entry.get("line")] = entry
    kept = [s for s in sources(manifest, artifact) if s.get("package_path") in set(package.namelist())]
    lines = 0
    for source in kept:
        mine = ours.get(source["original_path"], {})
        stored = list(stored_lines(package, source["package_path"]))
        lines += len(stored)
        tally.check("entries for the file", len(mine), len(stored), short(source["original_path"]))
        for number, line in stored:
            place = f"{short(source['original_path'])} line {number}"
            entry = mine.get(number)
            if entry is None:
                tally.check("line has an entry", False, True, place)
                continue
            tally.check("line has an entry", True, True, place)
            if line is None:
                tally.check("unreadable line says so", bool(entry.get("error")), True, place)
                continue
            if not isinstance(line, dict):
                continue
            want = expected(line)
            for field, value in compare(entry).items():
                tally.check(field, value, want[field], place)
    print(f"\n{artifact}: {len(kept)} files kept in the package, {lines} lines")
    return tally.report() if kept else 0


def sessions(package, manifest, artifact, lines_of, counts):
    """Compares the summing-up of each file with its lines counted here."""
    tally = Tally(artifact)
    names = set(package.namelist())
    ours = {entry.get("source"): entry for entry in entries(package, artifact)}
    kept = [s for s in sources(manifest, artifact) if s.get("package_path") in names]
    for source in kept:
        place = short(source["original_path"])
        entry = ours.get(source["original_path"])
        if entry is None:
            tally.check("file has an entry", False, True, place)
            continue
        tally.check("file has an entry", True, True, place)
        stored = [line for _, line in stored_lines(package, source["package_path"])]
        want = counts([lines_of(line) for line in stored if isinstance(line, dict)])
        want["lines"] = len(stored)
        for field, value in want.items():
            tally.check(field, entry.get(field), value, place)
    return tally.report() if kept else 0


def claude_counts(found):
    times = [f["timestamp"] for f in found if f["timestamp"] is not None]
    files = []
    for f in found:
        files += [p for p in f["file_paths"] if p not in files]
    return {
        "user_prompts": sum(1 for f in found if f["record"] == "user" and f["text"] and not f["results"]),
        "assistant_messages": sum(1 for f in found if f["record"] == "assistant"),
        "tool_calls": sum(f["calls"] for f in found),
        "commands_run": sum(len(f["commands"]) for f in found),
        "files_named": len(files),
        "first_time": min(times) if times else None,
        "last_time": max(times) if times else None,
        "versions": list(dict.fromkeys(f["version"] for f in found if f["version"])),
        "entrypoints": list(dict.fromkeys(f["entrypoint"] for f in found if f["entrypoint"])),
        "cwds": list(dict.fromkeys(f["cwd"] for f in found if f["cwd"])),
    }


def codex_counts(found):
    times = [f["timestamp"] for f in found if f["timestamp"] is not None]
    of = lambda record, kinds: sum(1 for f in found if f["record"] == record and f["kind"] in kinds)
    return {
        "user_messages": of("event_msg", ("user_message",)),
        "agent_messages": of("event_msg", ("agent_message",)),
        "tool_calls": of("response_item", ("function_call", "custom_tool_call")),
        "commands_run": of("event_msg", ("exec_command_end",)),
        "commands_failed": sum(1 for f in found if f["kind"] == "exec_command_end" and f["exit_code"] not in (None, 0)),
        "first_time": min(times) if times else None,
        "last_time": max(times) if times else None,
    }


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    bad = 0
    with zipfile.ZipFile(sys.argv[1]) as package:
        manifest = json.load(package.open("manifest.json"))
        for artifact in ARTIFACTS:
            state = manifest["artifacts"].get(artifact, {})
            print(f"{artifact}: {state.get('status')}, {state.get('entries')} entries")
        bad += lines_artifact(
            package, manifest, "claude_code_messages", claude_expected,
            lambda e: {"record": e.get("record"), "timestamp": e.get("timestamp"), "session_id": e.get("session_id"),
                       "role": e.get("role"), "model": e.get("model"), "text": e.get("text"),
                       "commands": e.get("commands"), "file_paths": e.get("file_paths"),
                       "calls": len(e.get("tool_calls") or []), "results": len(e.get("tool_results") or []),
                       "cwd": e.get("cwd"), "version": e.get("version"), "entrypoint": e.get("entrypoint")})
        bad += sessions(package, manifest, "claude_code_sessions", claude_expected, claude_counts)
        bad += lines_artifact(
            package, manifest, "claude_code_history",
            lambda line: {"display": line.get("display"), "timestamp": millis(line.get("timestamp")),
                          "project": line.get("project"), "pasted": len(line.get("pastedContents") or {})},
            lambda e: {"display": e.get("display"), "timestamp": e.get("timestamp"), "project": e.get("project"),
                       "pasted": len(e.get("pasted") or [])})
        bad += lines_artifact(
            package, manifest, "codex_events", codex_expected,
            lambda e: {"record": e.get("record"), "kind": e.get("kind"), "timestamp": e.get("timestamp"),
                       "text": e.get("text"), "exit_code": e.get("exit_code"), "command": e.get("command"),
                       "name": e.get("name"), "output": e.get("output"), "stdout": e.get("stdout")})
        bad += sessions(package, manifest, "codex_sessions", codex_expected, codex_counts)
        bad += lines_artifact(
            package, manifest, "codex_history",
            lambda line: {"text": line.get("text"), "timestamp": millis(line.get("ts")), "session_id": line.get("session_id")},
            lambda e: {"text": e.get("text"), "timestamp": e.get("timestamp"), "session_id": e.get("session_id")})

        # The sign-in files: reported, hashed as the manifest hashed them,
        # and not in the package.
        tally = Tally("ai_tool_credentials")
        names = set(package.namelist())
        recorded = {s["original_path"]: s for s in sources(manifest, "ai_tool_credentials")}
        for entry in entries(package, "ai_tool_credentials"):
            source = recorded.get(entry.get("source"), {})
            place = short(entry.get("source") or "")
            tally.check("sha256 is the manifest's", entry.get("sha256"), source.get("sha256"), place)
            tally.check("file is not in the package", source.get("package_path") in names, False, place)
        bad += tally.report() if recorded else 0
    print("\nEVERY ARTIFACT AGREES WITH THE FILES IT WAS READ FROM" if not bad else f"\n{bad} DIFFERENCE(S)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
