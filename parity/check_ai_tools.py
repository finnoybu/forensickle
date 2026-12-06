"""Checks the AI tool artifacts of a package against the files they were
read from.

No other tool reads Claude Code's and Codex's transcripts as artifacts, so
there is nothing to compare Forensickle's reading with but the files. This
reads each transcript the package kept, a second time and in its own way,
and says where the package's entries differ: a line with no entry, a kind,
a time, the words, who said them, the commands and the files named. It prints
counts and where a difference is, by file and line. It prints nothing a
transcript holds.

It is written by the same hand as the parser, so it shares the parser's
understanding of what a line means. Where that understanding was first
wrong (which lines a person typed, how a reply in several lines is
counted, how an older Codex records a command), another reader found it,
and those rules are now checked here. With --totals it prints the totals
it reads from the files alone, to be set beside another reader's.

    py parity\\check_ai_tools.py <package.zip> [--totals]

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


HARNESS_TAGS = ("task-notification", "local-command-stdout", "local-command-stderr", "local-command-caveat",
                "system-reminder", "bash-stdout", "bash-stderr", "bash-input", "user-prompt-submit-hook")


def lead_tag(text):
    """The tag text begins with, if it begins with one."""
    match = re.match(r"\s*<([A-Za-z_-]+)[> ]", text or "")
    return match.group(1) if match else None


def joined(content):
    """Text as it is, or the text parts of a list joined."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        texts = [part["text"] for part in content if isinstance(part, dict) and isinstance(part.get("text"), str)]
        return "\n".join(texts) if texts else None
    return None


def claude_speaker(line, helper_file, blocks, first):
    """Who a user or assistant line is from. Claude Code writes much into
    the conversation as the user that no person typed."""
    kind = line.get("type")
    helper = helper_file or line.get("isSidechain") is True
    if kind == "assistant":
        return "api_error" if line.get("isApiErrorMessage") is True else "assistant_helper" if helper else "assistant"
    if kind != "user":
        return None
    origin = line["origin"].get("kind") if isinstance(line.get("origin"), dict) else None
    tag = lead_tag(first)
    if any(block.get("type") == "tool_result" for block in blocks):
        return "tool_result"
    if line.get("isCompactSummary") is True:
        return "compact_summary"
    if helper:
        return "helper_notice" if line.get("isMeta") is True else "helper_task"
    if line.get("isMeta") is True:
        return "notice"
    if origin not in (None, "human"):
        return "notification"
    if tag in HARNESS_TAGS:
        return "program_output"
    if tag in ("command-name", "command-message"):
        return "slash_command"
    if not blocks and first is None:
        return "empty"
    return "human_attachment" if first is None else "human"


PEOPLE = ("human", "slash_command", "human_attachment", "queued_human")


def claude_expected(line, helper_file=False):
    """What a Claude Code line says, read here independently."""
    kind = line.get("type")
    found = {
        "record": kind, "timestamp": millis(line.get("timestamp")), "session_id": line.get("sessionId"),
        "role": None, "model": None, "text": None, "commands": [], "file_paths": [], "calls": 0, "results": 0,
        "cwd": line.get("cwd"), "version": line.get("version"), "entrypoint": line.get("entrypoint"),
        "speaker": None, "other_paths": [], "request": None, "tokens": (0, 0), "agent_id": line.get("agentId"),
    }
    if kind == "attachment":
        attached = line.get("attachment") if isinstance(line.get("attachment"), dict) else {}
        if isinstance(attached.get("filename"), str):
            found["other_paths"].append(attached["filename"])
        if attached.get("type") == "queued_command":
            found["timestamp"] = found["timestamp"] or millis(attached.get("timestamp"))
            found["text"] = joined(attached.get("prompt"))
            origin = attached["origin"].get("kind") if isinstance(attached.get("origin"), dict) else None
            if origin in (None, "human") and lead_tag(found["text"]) not in HARNESS_TAGS \
                    and attached.get("commandMode") in (None, "prompt"):
                found["speaker"] = "queued_human"
        return found
    if kind == "file-history-delta":
        if isinstance(line.get("trackingPath"), str):
            found["other_paths"].append(line["trackingPath"])
        return found
    if kind == "file-history-snapshot":
        snapshot = line.get("snapshot") if isinstance(line.get("snapshot"), dict) else {}
        found["timestamp"] = found["timestamp"] or millis(snapshot.get("timestamp"))
        return found
    if kind not in ("user", "assistant", "system"):
        return found
    message = line.get("message") if isinstance(line.get("message"), dict) else {}
    content = message.get("content")
    blocks = [block for block in content if isinstance(block, dict)] if isinstance(content, list) else []
    texts = [content] if isinstance(content, str) else \
        [block["text"] for block in blocks if block.get("type") == "text" and isinstance(block.get("text"), str)]
    for block in blocks:
        if block.get("type") == "tool_use":
            found["calls"] += 1
            given = block.get("input") if isinstance(block.get("input"), dict) else {}
            if isinstance(given.get("command"), str):
                found["commands"].append(given["command"])
            found["file_paths"] += [given[name] for name in ("file_path", "path", "notebook_path")
                                    if isinstance(given.get(name), str)]
        elif block.get("type") == "tool_result":
            found["results"] += 1
    counted = blocks or ([{"type": "text"}] if texts else [])
    found["speaker"] = claude_speaker(line, helper_file, counted, texts[0] if texts else None)
    found["role"], found["model"] = message.get("role"), message.get("model")
    found["text"] = "\n".join(texts) if texts else line.get("content") if isinstance(line.get("content"), str) else None
    found["request"] = line.get("requestId") or message.get("id")
    usage = message.get("usage") if isinstance(message.get("usage"), dict) else {}
    found["tokens"] = (usage.get("input_tokens") or 0, usage.get("output_tokens") or 0)
    return found


CODEX_INJECTED = ("environment_context", "subagent_notification", "user_instructions", "turn_aborted",
                  "user_shell_command", "INSTRUCTIONS")
CODEX_SHELLS = ("shell_command", "shell", "exec_command", "local_shell", "container.exec")


def codex_command(arguments):
    """The command a call to a tool was given, from its arguments."""
    try:
        given = json.loads(arguments) if isinstance(arguments, str) else None
    except ValueError:
        return None
    command = given.get("command") if isinstance(given, dict) else None
    return command if isinstance(command, list) else [command] if isinstance(command, str) else None


def codex_exit(output):
    """The exit code a tool's output states."""
    if not isinstance(output, str):
        return None
    match = re.match(r"\s*Exit code:\s*(-?\d+)", output)
    if match:
        return int(match.group(1))
    if output.lstrip().startswith("{"):
        try:
            read = json.loads(output)
        except ValueError:
            return None
        code = (read.get("metadata") or {}).get("exit_code") if isinstance(read, dict) else None
        return code if isinstance(code, int) and not isinstance(code, bool) else None
    return None


def codex_expected(line):
    payload = line.get("payload") if isinstance(line.get("payload"), dict) else {}
    item = payload.get("item") if isinstance(payload.get("item"), dict) else {}
    summary = payload.get("summary")
    notes = item.get("summary_text")
    text = joined(payload.get("content")) if isinstance(payload.get("content"), list) else None
    text = text or (joined(item.get("content")) if isinstance(item.get("content"), list) else None)
    text = text or (joined(summary) if isinstance(summary, list) else None)
    text = text or ("\n".join(n for n in notes if isinstance(n, str)) or None if isinstance(notes, list) else None)
    text = text or next((payload[name] for name in ("message", "last_agent_message") if isinstance(payload.get(name), str)), None)
    kind, record = payload.get("type"), line.get("type")
    output = payload.get("output") if isinstance(payload.get("output"), str) else None
    command = payload.get("command") if isinstance(payload.get("command"), list) else codex_command(payload.get("arguments"))
    exit_code = payload.get("exit_code") if isinstance(payload.get("exit_code"), int) else codex_exit(output)
    source = payload.get("source")
    return {
        "record": record, "kind": kind, "timestamp": millis(line.get("timestamp")), "text": text,
        "exit_code": exit_code, "command": command,
        "name": payload.get("name") if isinstance(payload.get("name"), str) else None,
        "output": output, "stdout": payload.get("stdout") if isinstance(payload.get("stdout"), str) else None,
        "item_type": item.get("type"), "role": payload.get("role"), "call_id": payload.get("call_id"),
        "injected": (lead_tag(text) in CODEX_INJECTED) if kind == "message" and payload.get("role") == "user" else None,
        "session_source": (source if isinstance(source, str) else next(iter(source), None) if isinstance(source, dict) else None)
        if record == "session_meta" else None,
        "shell_call": kind == "function_call" and payload.get("name") in CODEX_SHELLS and command is not None,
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
            want = expected(line, source["original_path"])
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
        want = counts([lines_of(line, source["original_path"]) for line in stored if isinstance(line, dict)])
        want["lines"] = len(stored)
        for field, value in want.items():
            tally.check(field, entry.get(field), value, place)
    return tally.report() if kept else 0


def helper_file(path):
    return "subagents" in path.replace("\\", "/").lower().split("/")


def claude_counts(found):
    times = [f["timestamp"] for f in found if f["timestamp"] is not None]
    files = []
    for f in found:
        files += [p for p in f["file_paths"] if p not in files]
    replies = {}
    for number, f in enumerate(found):
        if f["record"] == "assistant" and f["speaker"] != "api_error":
            replies.setdefault(f["request"] or f"line {number}", f["tokens"])
    users = [f for f in found if f["record"] == "user"]
    queued = sum(1 for f in found if f["speaker"] == "queued_human")
    sessions = list(dict.fromkeys(f["session_id"] for f in found if f["session_id"]))
    agents = list(dict.fromkeys(f["agent_id"] for f in found if f["agent_id"]))
    return {
        "session_id": sessions[0] if sessions else None,
        "agent_id": agents[0] if agents else None,
        "user_prompts": sum(1 for f in users if f["speaker"] in PEOPLE),
        "queued_prompts": queued,
        "written_as_user": sum(1 for f in users if f["speaker"] not in PEOPLE and f["speaker"] != "tool_result"),
        "assistant_messages": len(replies),
        "assistant_lines": sum(1 for f in found if f["record"] == "assistant" and f["speaker"] != "api_error"),
        "tool_calls": sum(f["calls"] for f in found),
        "commands_run": sum(len(f["commands"]) for f in found),
        "files_named": len(files),
        "input_tokens": sum(tokens[0] for tokens in replies.values()),
        "output_tokens": sum(tokens[1] for tokens in replies.values()),
        "first_time": min(times) if times else None,
        "last_time": max(times) if times else None,
        "versions": list(dict.fromkeys(f["version"] for f in found if f["version"])),
        "entrypoints": list(dict.fromkeys(f["entrypoint"] for f in found if f["entrypoint"])),
        "cwds": list(dict.fromkeys(f["cwd"] for f in found if f["cwd"])),
    }


def codex_counts(found):
    times = [f["timestamp"] for f in found if f["timestamp"] is not None]
    of = lambda record, kinds: sum(1 for f in found if f["record"] == record and f["kind"] in kinds)
    items = lambda kind: sum(1 for f in found if f["kind"] == "item_completed" and f["item_type"] == kind)
    ended = of("event_msg", ("exec_command_end",))
    shells = {f["call_id"] for f in found if f["shell_call"]}
    called = sum(1 for f in found if f["shell_call"])
    return {
        "user_messages": of("event_msg", ("user_message",)) or items("UserMessage"),
        "agent_messages": of("event_msg", ("agent_message",)) or items("AgentMessage"),
        "written_as_user": sum(1 for f in found if f["injected"]),
        "tool_calls": of("response_item", ("function_call", "custom_tool_call")),
        "commands_run": ended or called,
        "commands_failed": sum(1 for f in found if f["kind"] == "exec_command_end" and f["exit_code"] not in (None, 0))
        if ended else sum(1 for f in found if f["kind"] == "function_call_output" and f["call_id"] in shells
                          and f["exit_code"] not in (None, 0)),
        "first_time": min(times) if times else None,
        "last_time": max(times) if times else None,
    }


def totals(package, manifest):
    """What this reads from the kept files alone, summed over them: for
    setting beside another reader's count, whatever the package says."""
    names = set(package.namelist())
    speakers, sums = collections.Counter(), collections.Counter()
    for source in sources(manifest, "claude_code_sessions"):
        if source.get("package_path") not in names:
            continue
        helper = helper_file(source["original_path"])
        found = [claude_expected(line, helper) for _, line in stored_lines(package, source["package_path"])
                 if isinstance(line, dict)]
        speakers.update(f["speaker"] for f in found if f["speaker"])
        sums.update({k: v for k, v in claude_counts(found).items() if isinstance(v, int) and "time" not in k})
        sums["files"] += 1
        sums["helper files"] += helper
    print("Claude Code, read from the files:")
    print("  lines by who they are from: " + ", ".join(f"{k} {v}" for k, v in speakers.most_common()))
    print("  " + ", ".join(f"{k} {v}" for k, v in sorted(sums.items())))
    sums = collections.Counter()
    for source in sources(manifest, "codex_sessions"):
        if source.get("package_path") not in names:
            continue
        found = [codex_expected(line) for _, line in stored_lines(package, source["package_path"])
                 if isinstance(line, dict)]
        sums.update({k: v for k, v in codex_counts(found).items() if isinstance(v, int) and "time" not in k})
        sums["files"] += 1
    print("Codex, read from the files:")
    print("  " + ", ".join(f"{k} {v}" for k, v in sorted(sums.items())))


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--totals"):
        sys.exit(__doc__)
    bad = 0
    with zipfile.ZipFile(sys.argv[1]) as package:
        manifest = json.load(package.open("manifest.json"))
        if len(sys.argv) == 3:
            totals(package, manifest)
            return 0
        for artifact in ARTIFACTS:
            state = manifest["artifacts"].get(artifact, {})
            print(f"{artifact}: {state.get('status')}, {state.get('entries')} entries")
        bad += lines_artifact(
            package, manifest, "claude_code_messages", lambda line, path: claude_expected(line, helper_file(path)),
            lambda e: {"record": e.get("record"), "timestamp": e.get("timestamp"), "session_id": e.get("session_id"),
                       "role": e.get("role"), "model": e.get("model"), "text": e.get("text"),
                       "commands": e.get("commands"), "file_paths": e.get("file_paths"),
                       "calls": len(e.get("tool_calls") or []), "results": len(e.get("tool_results") or []),
                       "cwd": e.get("cwd"), "version": e.get("version"), "entrypoint": e.get("entrypoint"),
                       "speaker": e.get("speaker"), "other_paths": e.get("other_paths")})
        bad += sessions(package, manifest, "claude_code_sessions",
                        lambda line, path: claude_expected(line, helper_file(path)), claude_counts)
        bad += lines_artifact(
            package, manifest, "claude_code_history",
            lambda line, path: {"display": line.get("display"), "timestamp": millis(line.get("timestamp")),
                                "project": line.get("project"), "pasted": len(line.get("pastedContents") or {})},
            lambda e: {"display": e.get("display"), "timestamp": e.get("timestamp"), "project": e.get("project"),
                       "pasted": len(e.get("pasted") or [])})
        codex = lambda line, path: codex_expected(line)
        bad += lines_artifact(
            package, manifest, "codex_events", codex,
            lambda e: {"record": e.get("record"), "kind": e.get("kind"), "timestamp": e.get("timestamp"),
                       "text": e.get("text"), "exit_code": e.get("exit_code"), "command": e.get("command"),
                       "name": e.get("name"), "output": e.get("output"), "stdout": e.get("stdout"),
                       "item_type": e.get("item_type"), "injected": e.get("injected"),
                       "session_source": e.get("session_source")})
        bad += sessions(package, manifest, "codex_sessions", codex, codex_counts)
        bad += lines_artifact(
            package, manifest, "codex_history",
            lambda line, path: {"text": line.get("text"), "timestamp": millis(line.get("ts")),
                                "session_id": line.get("session_id")},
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
