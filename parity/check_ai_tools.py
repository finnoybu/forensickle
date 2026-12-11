"""Checks the AI tool artifacts of a package against the files they were
read from.

No other tool reads Claude Code's and Codex's transcripts as artifacts, so
there is nothing to compare Forensickle's reading with but the files. This
reads each transcript the package kept, a second time and in its own way,
and says where the package's entries differ: a line with no entry, a kind,
a time, the words, who said them, the commands and the files named. It prints
counts and where a difference is, by file and line. It prints nothing a
transcript holds.

Codex's databases are read by SQLite itself, which the parser does not
use, and set beside the package's entries row by row. The copies Claude
Code keeps of files, the outputs it keeps whole and its files of running
sessions are hashed and read again from the package.

It is written by the same hand as the parser, so it shares the parser's
understanding of what a line means. Where that understanding was first
wrong (which lines a person typed, how a reply in several lines is
counted, how an older Codex records a command), another reader found it,
and those rules are now checked here. With --totals it prints the totals
it reads from the files alone, to be set beside another reader's.

    py parity\\check_ai_tools.py <package.zip> [--totals | --live]

The package must have been collected with sources kept. For a source a
package did not keep, --live reads it from where it is on this machine
instead, and compares it only if it is still the file that was collected:
so that check has to be run on the machine the package was collected from.
"""
import collections
import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
import zipfile
from datetime import datetime, timezone

ARTIFACTS = ("claude_code_messages", "claude_code_sessions", "claude_code_history",
             "codex_events", "codex_sessions", "codex_history", "ai_tool_credentials",
             "codex_threads", "codex_turns", "codex_logs", "claude_code_file_history",
             "claude_code_tool_results", "claude_code_running_sessions",
             "codex_turn_items", "codex_session_names", "codex_sandbox_logs", "claude_code_memory",
             "claude_code_helpers", "claude_code_plans", "claude_code_settings_files",
             "claude_desktop_messages", "claude_desktop_transcripts", "claude_desktop_sessions",
             "claude_desktop_logs", "claude_desktop_scheduled_tasks", "claude_desktop_pending_uploads",
             "claude_desktop_state_files",
             "claude_code_connector_logs",
             "ollama_messages", "ollama_settings", "ollama_history", "ollama_models", "ollama_logs",
             "antigravity_steps", "antigravity_conversations", "antigravity_history", "antigravity_step_outputs",
             "antigravity_logs", "antigravity_settings",
             "grok_build_transcripts", "grok_build_tool_outputs", "grok_build_conversations",
             "grok_build_messages", "grok_build_ai_code", "grok_build_workspaces", "grok_build_state",
             "copilot_cli_events", "copilot_cli_sessions", "copilot_cli_checkpoints", "copilot_cli_todos",
             "copilot_cli_store", "copilot_cli_logs")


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


# The first second of 1990 and the last of 9999, as seconds since 1970.
FIRST_SECOND, LAST_SECOND = 631_152_000, 253_402_300_799


def counted(value, per_second=None):
    """UTC epoch milliseconds from a count of seconds, milliseconds,
    microseconds or nanoseconds. A count that falls between 1990 and 9999 in
    one of these falls outside them in the others, so its size says which it
    is; one in range in none is no time. With `per_second`, the unit is
    known and is not guessed."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or value <= 0:
        return None
    if value >= 2 ** 63 - 1:
        return None
    for per in ([per_second] if per_second else [1, 1_000, 1_000_000, 1_000_000_000]):
        if FIRST_SECOND * per <= int(value) <= min(LAST_SECOND * per, 2 ** 63 - 1):
            if isinstance(value, float):
                # Rounded to the nearest, a half going up.
                return int(value * 1000 / per + 0.5)
            return value * 1000 // per
    return None


def millis(value):
    """UTC epoch milliseconds from a time as text or as a count."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return counted(value)
    match = re.fullmatch(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d+))?([Zz]|[+-]\d\d(?::?\d\d)?)?",
                         str(value).strip())
    if not match:
        return None
    day, clock, fraction, zone = match.groups()
    if zone is None:
        # A time that does not say its zone is not a time in UTC.
        return None
    zone = "+00:00" if zone in "Zz" else zone if ":" in zone else (zone[:3] + ":" + (zone[3:] or "00"))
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


# What Claude Code writes as the user, and nothing else, when a person stops
# a request.
INTERRUPTIONS = ("[Request interrupted by user]", "[Request interrupted by user for tool use]")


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
    if isinstance(first, str) and first.strip() in INTERRUPTIONS:
        return "interruption"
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
    # Most tools name it `command`, and `exec_command` names it `cmd`.
    command = (given["command"] if "command" in given else given.get("cmd")) if isinstance(given, dict) else None
    return command if isinstance(command, list) else [command] if isinstance(command, str) else None


def codex_local_command(payload):
    """The command of a `local_shell_call`, as an older Codex wrote it."""
    action = payload.get("action") if isinstance(payload.get("action"), dict) else {}
    return action["command"] if isinstance(action.get("command"), list) else None


def codex_exec_header(output):
    """The lines `exec_command` and `write_stdin` put in front of a
    command's output, up to the one that says `Output:`."""
    output = output.lstrip()
    if not output.startswith(("Chunk ID:", "Wall time:")):
        return []
    header = []
    for line in output.splitlines()[:8]:
        if line.rstrip() == "Output:":
            break
        header.append(line.rstrip())
    return header


def codex_running(output):
    """The number a command still running was given."""
    lead = "Process running with session ID "
    if not isinstance(output, str):
        return None
    return next((line[len(lead):].strip() for line in codex_exec_header(output) if line.startswith(lead)), None)


def codex_waits_on(payload):
    """The number of the running command a call to `write_stdin` names."""
    if payload.get("type") != "function_call" or payload.get("name") != "write_stdin":
        return None
    try:
        given = json.loads(payload.get("arguments")) if isinstance(payload.get("arguments"), str) else None
    except ValueError:
        return None
    process = given.get("session_id") if isinstance(given, dict) else None
    if isinstance(process, bool) or not isinstance(process, (str, int)):
        return None
    return str(process)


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
    for line in codex_exec_header(output):
        match = re.match(r"Process exited with code (-?\d+)", line)
        if match:
            return int(match.group(1))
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
    command = command if command is not None else codex_local_command(payload)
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
        "shell_call": (kind in ("function_call", "custom_tool_call") and payload.get("name") in CODEX_SHELLS
                       and codex_command(payload.get("arguments")) is not None)
        or (kind == "local_shell_call" and codex_local_command(payload) is not None),
        # An older Codex gave a call to its shell an id under either name.
        "shell_id": payload.get("call_id") or (payload.get("id") if kind == "local_shell_call" else None),
        "running": codex_running(output), "waits_on": codex_waits_on(payload),
        "command_source": source if isinstance(source, str) else None,
        "item_id": item.get("id") if isinstance(item.get("id"), str) else None,
        "item_status": item.get("status"), "item_source": item.get("source"),
        "item_exit_code": item.get("exit_code") if isinstance(item.get("exit_code"), int)
        and not isinstance(item.get("exit_code"), bool) else None,
        # The session that started a helper, from the first line that says what the session is.
        "parent": (((source.get("subagent") or {}) if isinstance(source.get("subagent"), dict) else {})
                   .get("thread_spawn") or {}).get("parent_thread_id")
        if record == "session_meta" and isinstance(source, dict) else None,
        "is_meta": record == "session_meta",
    }


# How many comparisons were made for each artifact, so that one for which
# none was made is never counted among those that agree.
COMPARED = collections.Counter()
# Sources read from where they are on this machine (--live) that have
# changed since they were collected, and so were not compared.
CHANGED_SINCE = collections.Counter()
# Artifacts only some of whose files could be read again: (read, recorded).
PARTLY = {}


def nothing(value):
    """What kind of nothing a value is, if it is one: a field with no
    value, an empty text, an empty list or an empty object. Each is the
    same as no value, and not the same as another kind."""
    return {"": "text", "[]": "list", "{}": "object"}.get(json.dumps(value)) if value in ("", [], {}) else None


class Tally:
    def __init__(self, name):
        self.name, self.same, self.differ, self.where = name, collections.Counter(), collections.Counter(), {}

    def check(self, field, ours, theirs, place):
        # No value agrees with an empty one; an empty text does not agree
        # with an empty list.
        both_nothing = (ours is None or nothing(ours)) and (theirs is None or nothing(theirs)) and (
            ours is None or theirs is None or nothing(ours) == nothing(theirs))
        if ours == theirs or both_nothing:
            self.same[field] += 1
        else:
            self.differ[field] += 1
            self.where.setdefault(field, place)

    def report(self):
        fields = sorted(set(self.same) | set(self.differ))
        bad = sum(self.differ.values())
        COMPARED[self.name] += sum(self.same.values()) + bad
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
    twice = 0
    for entry in entries(package, artifact):
        twice += entry.get("line") in ours[entry.get("source")]
        ours[entry.get("source")][entry.get("line")] = entry
    tally.check("no line is given twice", twice, 0, "the count")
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
    if kept:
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
        "commands_requested": sum(len(f["commands"]) for f in found),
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
    called = sum(1 for f in found if f["shell_call"])
    # A command that ran to an end is written as an event, as an item, and
    # as the answer to its call, in any mix of the three. Each carries the
    # id of the call, so each command is counted once.
    ran, unnamed = {}, []
    shells, running, waits = set(), {}, {}

    def note(call, code):
        if isinstance(call, str):
            ran[call] = ran[call] if ran.get(call) is not None else code
        else:
            unnamed.append(code)

    for f in found:
        interaction = "unified_exec_interaction"
        if f["record"] == "event_msg" and f["kind"] == "exec_command_end":
            if f["command_source"] != interaction:
                note(f["call_id"], f["exit_code"])
        elif f["record"] == "event_msg" and f["kind"] == "item_completed" and f["item_type"] == "CommandExecution":
            # An item is written for a command that was refused as well.
            if f["item_status"] != "declined" and f["item_source"] != interaction:
                note(f["item_id"], f["item_exit_code"])
        elif f["record"] != "response_item":
            continue
        elif f["shell_call"]:
            if isinstance(f["shell_id"], str):
                shells.add(f["shell_id"])
        elif f["waits_on"] is not None and isinstance(f["call_id"], str):
            waits[f["call_id"]] = f["waits_on"]
        elif f["kind"] == "function_call_output" and isinstance(f["call_id"], str):
            # A call whose answer states an exit code ran to an end. One
            # still running is ended by a later answer, which names it.
            if f["call_id"] in shells:
                if f["exit_code"] is not None:
                    note(f["call_id"], f["exit_code"])
                elif f["running"] is not None:
                    running[f["running"]] = f["call_id"]
            elif f["call_id"] in waits and f["exit_code"] is not None:
                note(running.get(waits[f["call_id"]], f["call_id"]), f["exit_code"])
    codes = list(ran.values()) + unnamed
    # What a helper was asked came from the session that started it.
    first = next((f for f in found if f["is_meta"]), None)
    helper = bool(first and isinstance(first["parent"], (str, int)) and not isinstance(first["parent"], bool))
    asked = of("event_msg", ("user_message",)) or items("UserMessage")
    injected = sum(1 for f in found if f["injected"])
    return {
        "user_messages": 0 if helper else asked,
        "agent_messages": of("event_msg", ("agent_message",)) or items("AgentMessage"),
        "written_as_user": injected + (asked if helper else 0),
        "tool_calls": of("response_item", ("function_call", "custom_tool_call", "local_shell_call")),
        "commands_requested": called,
        "commands_run": len(codes),
        "commands_failed": sum(1 for code in codes if code not in (None, 0)),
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

def plain(path):
    return (path or "").replace("/", "\\").lower()


def parts_after(path, folder):
    """(what comes before the folder named, the parts after it)."""
    parts = (path or "").replace("/", "\\").split("\\")
    lowered = [p.lower() for p in parts]
    if folder not in lowered:
        return None, []
    at = lowered.index(folder)
    return "\\".join(lowered[:at]), parts[at + 1:]


def after_projects(path):
    """As parts_after, for Claude Code's `projects`. The settings folder may
    have been moved to under another folder of that name: the first that is
    followed by a folder named as a project's is (a letter and two dashes,
    or a dash to begin with) is taken, and failing that the first."""
    parts = (path or "").replace("/", "\\").split("\\")
    lowered = [p.lower() for p in parts]
    places = [at for at, part in enumerate(lowered) if part == "projects"]
    if not places:
        return None, []
    named = [at for at in places if at + 1 < len(parts)
             and re.match(r"-|[A-Za-z]--", parts[at + 1])]
    at = named[0] if named else places[0]
    return "\\".join(lowered[:at]), parts[at + 1:]


def transcript_session(path):
    """(the folder everything is kept in, the session) of a transcript."""
    if not plain(path).endswith(".jsonl"):
        return None
    root, parts = after_projects(path)
    if len(parts) == 2:
        return root, parts[1].rsplit(".", 1)[0].lower()
    return (root, parts[1].lower()) if len(parts) > 2 else None


def seconds_or_ms(value):
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    return counted(value)


# With --live, a source the package did not keep is read from where it
# is on this machine.
LIVE = False


def database_rows(package, manifest, artifact, table, extra=()):
    """For each kept database of an artifact: (where it was, its rows of a
    table by column name, the rows of each other table asked for), read by
    SQLite itself with the log kept beside the database."""
    names = set(package.namelist())
    kept = {plain(s["original_path"]): s for s in sources(manifest, artifact)}

    def held(source):
        """A source's bytes: from the package, or with --live from where
        it is on this machine, for a database the package did not keep."""
        if source is None:
            return None
        if source.get("package_path") in names:
            return package.read(source["package_path"])
        if LIVE and os.path.isfile(source["original_path"]):
            with open(source["original_path"], "rb") as file:
                return file.read()
        return None

    for source in kept.values():
        path = source["original_path"]
        if plain(path).endswith(("-wal", "-shm", "-journal")):
            continue
        main_file = held(source)
        if main_file is None:
            continue
        with tempfile.TemporaryDirectory() as work:
            with open(os.path.join(work, "d.sqlite"), "wb") as out:
                out.write(main_file)
            log = held(kept.get(plain(path) + "-wal"))
            if log is None and LIVE and source.get("package_path") not in names and os.path.isfile(path + "-wal"):
                with open(path + "-wal", "rb") as file:
                    log = file.read()
            if log is not None:
                with open(os.path.join(work, "d.sqlite-wal"), "wb") as out:
                    out.write(log)
            db = sqlite3.connect(os.path.join(work, "d.sqlite"))
            db.row_factory = sqlite3.Row
            there = {r[0] for r in db.execute("select name from sqlite_master where type = 'table'")}
            read = lambda name: [dict(r) for r in db.execute(f'select * from "{name}"')] if name in there else []
            found = read(table), [read(name) for name in extra]
            db.close()
            yield path, found[0], found[1]


def text_of(value):
    """A column as the package gives it: text as text, a number in a
    column of text as its digits."""
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except ValueError:
            return None
    return None if value is None else value if isinstance(value, str) else str(value)


THREAD_TEXT = ("name", "title", "preview", "first_user_message", "cwd", "rollout_path", "thread_source", "originator",
               "cli_version", "model_provider", "model", "reasoning_effort", "approval_mode", "sandbox_policy",
               "memory_mode", "history_mode", "git_sha", "git_branch", "git_origin_url", "agent_nickname",
               "agent_role", "agent_path", "attached_thread_parent_id", "project_id", "thread_section_id",
               "creator_user_id", "creator_account_id")


def codex_databases(package, manifest):
    bad = 0
    tally, seen = Tally("codex_threads"), 0
    ours = {(plain(e.get("source")), e.get("thread_id")): e for e in entries(package, "codex_threads")}
    for path, rows, (edges,) in database_rows(package, manifest, "codex_threads", "threads", ("thread_spawn_edges",)):
        seen += 1
        parents = {e["child_thread_id"]: e for e in edges}
        tally.check("rows", sum(1 for k in ours if k[0] == plain(path)), len(rows), short(path))
        for row in rows:
            entry, place = ours.get((plain(path), row["id"])), f"{short(path)} thread {str(row['id'])[:8]}"
            tally.check("row has an entry", entry is not None, True, place)
            if entry is None:
                continue
            for column in THREAD_TEXT:
                want = text_of(row.get(column))
                tally.check(column, entry.get(column), want, place)
            tally.check("session_source", entry.get("session_source"), text_of(row.get("source")), place)
            for field in ("created_at", "updated_at", "recency_at"):
                want = seconds_or_ms(row.get(field + "_ms")) or seconds_or_ms(row.get(field))
                tally.check(field, entry.get(field), want, place)
            tally.check("archived_at", entry.get("archived_at"), seconds_or_ms(row.get("archived_at")), place)
            tally.check("tokens_used", entry.get("tokens_used"), row.get("tokens_used"), place)
            for field in ("has_user_event", "archived", "is_pinned", "daybreak_enabled"):
                want = None if row.get(field) is None else bool(row[field])
                tally.check(field, entry.get(field), want, place)
            edge = parents.get(row["id"], {})
            tally.check("parent_thread_id", entry.get("parent_thread_id"), edge.get("parent_thread_id"), place)
            tally.check("spawn_status", entry.get("spawn_status"), edge.get("status"), place)
    bad += tally.report() if seen else 0

    tally, seen = Tally("codex_turns"), 0
    ours = {(plain(e.get("source")), e.get("thread_id"), e.get("turn_id")): e for e in entries(package, "codex_turns")}
    for path, rows, (items,) in database_rows(package, manifest, "codex_turns", "thread_turns", ("thread_items",)):
        seen += 1
        counts = collections.Counter((i["thread_id"], i["turn_id"]) for i in items)
        tally.check("rows", sum(1 for k in ours if k[0] == plain(path)), len(rows), short(path))
        for row in rows:
            key = (row["thread_id"], row["turn_id"])
            entry, place = ours.get((plain(path),) + key), f"{short(path)} turn {str(row['turn_id'])[:8]}"
            tally.check("row has an entry", entry is not None, True, place)
            if entry is None:
                continue
            for column in ("root_turn_id", "status", "first_user_item_id", "final_agent_item_id"):
                tally.check(column, entry.get(column), text_of(row.get(column)), place)
            tally.check("turn_error", entry.get("turn_error"), text_of(row.get("error_json")), place)
            for column in ("rollout_ordinal", "duration_ms", "rollout_byte_offset", "rollout_end_ordinal",
                           "rollout_end_byte_offset"):
                tally.check(column, entry.get(column), row.get(column), place)
            tally.check("started_at", entry.get("started_at"), seconds_or_ms(row.get("started_at")), place)
            tally.check("completed_at", entry.get("completed_at"), seconds_or_ms(row.get("completed_at")), place)
            tally.check("items", entry.get("items"), counts[key], place)
    bad += tally.report() if seen else 0

    tally, seen = Tally("codex_logs"), 0
    ours = {(plain(e.get("source")), e.get("id")): e for e in entries(package, "codex_logs")}
    for path, rows, _ in database_rows(package, manifest, "codex_logs", "logs"):
        seen += 1
        tally.check("rows", sum(1 for k in ours if k[0] == plain(path)), len(rows), short(path))
        for row in rows:
            entry, place = ours.get((plain(path), row["id"])), f"{short(path)} log {row['id']}"
            tally.check("row has an entry", entry is not None, True, place)
            if entry is None:
                continue
            want = row["ts"] * 1000 + (row.get("ts_nanos") or 0) // 1_000_000 if row.get("ts") else None
            tally.check("timestamp", entry.get("timestamp"), want, place)
            tally.check("message", entry.get("message"), text_of(row.get("feedback_log_body")), place)
            for column in ("level", "target", "module_path", "file", "thread_id", "process_uuid"):
                tally.check(column, entry.get(column), text_of(row.get(column)), place)
            tally.check("line", entry.get("line"), row.get("line"), place)
            tally.check("estimated_bytes", entry.get("estimated_bytes"), row.get("estimated_bytes"), place)
    bad += tally.report() if seen else 0
    return bad


def raw_lines(package, path):
    """(line number, the line as written) for each line of a kept source."""
    for number, line in enumerate(package.read(path).split(b"\n"), 1):
        yield number, line.decode("utf-8", errors="replace")


def file_history(package, manifest):
    names = set(package.namelist())
    recorded = sources(manifest, "claude_code_file_history")
    if not recorded:
        return 0
    tally = Tally("claude_code_file_history")
    # What the transcripts say, read here in its own way.
    said, none = {}, {}
    for source in recorded:
        key = transcript_session(source["original_path"])
        if key is None or source.get("package_path") not in names:
            continue
        for _, line in stored_lines(package, source["package_path"]):
            if not isinstance(line, dict):
                continue
            pairs = []
            if line.get("type") == "file-history-delta" and isinstance(line.get("backup"), dict):
                pairs = [(line.get("trackingPath"), line["backup"])]
            elif line.get("type") == "file-history-snapshot" and isinstance(line.get("snapshot"), dict):
                tracked = line["snapshot"].get("trackedFileBackups")
                pairs = [(p, b) for p, b in (tracked or {}).items() if isinstance(b, dict)]
            for path, backup in pairs:
                name = backup.get("backupFileName")
                if isinstance(name, str):
                    known = said.setdefault(key + (name.lower(),), {"path": path, "version": backup.get("version"),
                                                                    "time": millis(backup.get("backupTime")), "n": 0})
                    known["n"] += 1
                else:
                    none.setdefault(key + (path or "",), set()).add(backup.get("version"))
    ours = entries(package, "claude_code_file_history")
    by_source = {plain(e.get("source")): e for e in ours if e.get("state") in ("kept", "kept_unnamed")}
    copies = set()
    for source in recorded:
        root, parts = parts_after(source["original_path"], "file-history")
        if transcript_session(source["original_path"]) is not None or len(parts) != 2:
            continue
        key, place = (root, parts[0].lower(), parts[1].lower()), short(source["original_path"])
        copies.add(key)
        entry = by_source.get(plain(source["original_path"]))
        tally.check("copy has an entry", entry is not None, True, place)
        if entry is None:
            continue
        known = said.get(key)
        tally.check("state", entry.get("state"), "kept" if known else "kept_unnamed", place)
        tally.check("file_path", entry.get("file_path"), known and known["path"], place)
        tally.check("backup_time", entry.get("backup_time"), known and known["time"], place)
        tally.check("times_named", entry.get("times_named"), known and known["n"], place)
        tally.check("session_id", entry.get("session_id"), parts[0], place)
        tally.check("backup_name", entry.get("backup_name"), parts[1], place)
        version = parts[1].rsplit("@v", 1)[1] if "@v" in parts[1] else None
        tally.check("version", entry.get("version"), int(version) if version and version.isdigit() else None, place)
        tally.check("sha256 is the manifest's", entry.get("sha256"), source.get("sha256"), place)
        if source.get("package_path") in names:
            held = package.read(source["package_path"])
            tally.check("sha256 is the kept file's", entry.get("sha256"), hashlib.sha256(held).hexdigest(), place)
            tally.check("size", entry.get("size"), len(held), place)
    missing = {k for k in said if k not in copies}
    theirs = {(e.get("session_id"), e.get("backup_name")) for e in ours if e.get("state") == "missing"}
    tally.check("copies named and not there", sorted(theirs), sorted((k[1], k[2]) for k in missing), "the list")
    theirs = sorted((e.get("session_id"), e.get("file_path") or "", e.get("versions_without_copy")) for e in ours
                    if e.get("state") == "none_taken")
    wanted = sorted((k[1], k[2], sorted(v for v in versions if v is not None)) for k, versions in none.items())
    tally.check("files with versions and no copy", theirs, wanted, "the list")
    tally.check("entries", len(ours), len(copies) + len(missing) + len(none), "the count")
    return tally.report()


def tool_results(package, manifest):
    names = set(package.namelist())
    recorded = sources(manifest, "claude_code_tool_results")
    if not recorded:
        return 0
    tally = Tally("claude_code_tool_results")
    ours = entries(package, "claude_code_tool_results")
    by_source = {plain(e.get("source")): e for e in ours if e.get("state") != "missing"}
    talks = collections.defaultdict(list)
    for source in recorded:
        key = transcript_session(source["original_path"])
        if key is not None and source.get("package_path") in names:
            talks[key].append(source)
    files = 0
    for source in recorded:
        path = source["original_path"]
        root, parts = after_projects(path)
        if transcript_session(path) is not None or len(parts) != 4 or parts[2].lower() != "tool-results":
            continue
        files += 1
        entry, place = by_source.get(plain(path)), short(path)
        tally.check("file has an entry", entry is not None, True, place)
        if entry is None:
            continue
        tally.check("project", entry.get("project"), parts[0], place)
        tally.check("session_id", entry.get("session_id"), parts[1], place)
        tally.check("name", entry.get("name"), parts[3], place)
        tally.check("sha256 is the manifest's", entry.get("sha256"), source.get("sha256"), place)
        if source.get("package_path") in names:
            held = package.read(source["package_path"])
            tally.check("sha256 is the kept file's", entry.get("sha256"), hashlib.sha256(held).hexdigest(), place)
            tally.check("size", entry.get("size"), len(held), place)
            try:
                words = held.decode("utf-8")
            except ValueError:
                words = None
            tally.check("is_text", entry.get("is_text"), words is not None, place)
            tally.check("text", entry.get("text"), words, place)
        # The lines of the session's transcripts that name the file.
        naming, recorded_as = [], None
        for talk in talks.get((root, parts[1].lower()), []):
            for number, written in raw_lines(package, talk["package_path"]):
                if "tool-results" not in written and "persistedOutputPath" not in written:
                    continue
                try:
                    line = json.loads(written)
                except ValueError:
                    continue
                result = line.get("toolUseResult") if isinstance(line.get("toolUseResult"), dict) else {}
                exact = plain(result.get("persistedOutputPath")) == plain(path)
                if exact or parts[3] in written:
                    naming.append((plain(talk["original_path"]), number))
                if exact:
                    content = (line.get("message") or {}).get("content")
                    calls = [b.get("tool_use_id") for b in content if isinstance(b, dict) and b.get("tool_use_id")] \
                        if isinstance(content, list) else []
                    recorded_as = (calls[0] if calls else None, result.get("persistedOutputSize"))
        tally.check("state", entry.get("state"), "kept" if naming else "kept_unnamed", place)
        tally.check("times_named", entry.get("times_named"), len(naming) or None, place)
        named = (plain(entry.get("named_in")), entry.get("line")) if entry.get("named_in") else None
        tally.check("the line named does name it", named is None or named in naming, True, place)
        tally.check("tool_use_id", entry.get("tool_use_id"), recorded_as and recorded_as[0], place)
        tally.check("recorded_size", entry.get("recorded_size"), recorded_as and recorded_as[1], place)
    tally.check("kept entries", len(by_source), files, "the count")
    return tally.report()


RUNNING = {"pid": "pid", "sessionId": "session_id", "name": "name", "nameSource": "name_source", "kind": "kind",
           "entrypoint": "entrypoint", "version": "version", "cwd": "cwd", "status": "status",
           "procStart": "proc_start", "pidDomain": "pid_domain", "messagingSocketPath": "messaging_socket_path",
           "peerProtocol": "peer_protocol", "peerFeatures": "peer_features",
           "asksForConvertedSkills": "asks_for_converted_skills"}
RUNNING_TIMES = {"nameSince": "name_since", "statusUpdatedAt": "status_updated_at", "startedAt": "started_at",
                 "updatedAt": "updated_at"}


def running_sessions(package, manifest):
    names = set(package.namelist())
    recorded = sources(manifest, "claude_code_running_sessions")
    if not recorded:
        return 0
    tally = Tally("claude_code_running_sessions")
    ours = {plain(e.get("source")): e for e in entries(package, "claude_code_running_sessions")}
    tally.check("entries", len(ours), len(recorded), "the count")
    for source in recorded:
        entry, place = ours.get(plain(source["original_path"])), short(source["original_path"])
        tally.check("file has an entry", entry is not None, True, place)
        if entry is None or source.get("package_path") not in names:
            continue
        try:
            held = json.loads(package.read(source["package_path"]))
        except ValueError:
            tally.check("a file that is not JSON says so", bool(entry.get("error")), True, place)
            continue
        for stored, field in RUNNING.items():
            tally.check(field, entry.get(field), held.get(stored), place)
        for stored, field in RUNNING_TIMES.items():
            tally.check(field, entry.get(field), millis(held.get(stored)), place)
        rest = {k: v for k, v in held.items() if k not in RUNNING and k not in RUNNING_TIMES}
        tally.check("other", entry.get("other"), rest or None, place)
    return tally.report()

def turn_items(package, manifest):
    tally, seen = Tally("codex_turn_items"), 0
    ours = {(plain(e.get("source")), e.get("thread_id"), e.get("turn_id"), e.get("item_id")): e
            for e in entries(package, "codex_turn_items")}
    for path, rows, _ in database_rows(package, manifest, "codex_turn_items", "thread_items"):
        seen += 1
        tally.check("rows", sum(1 for k in ours if k[0] == plain(path)), len(rows), short(path))
        for row in rows:
            entry = ours.get((plain(path), row["thread_id"], row["turn_id"], row["item_id"]))
            place = f"{short(path)} item {str(row['item_id'])[:8]}"
            tally.check("row has an entry", entry is not None, True, place)
            if entry is None:
                continue
            stored = text_of(row.get("item_json"))
            try:
                item = json.loads(stored) if stored is not None else None
            except ValueError:
                item = stored
            tally.check("item", entry.get("item"), item, place)
            held = item if isinstance(item, dict) else {}
            words = held.get("text") if isinstance(held.get("text"), str) else None
            if words is None and isinstance(held.get("content"), list):
                parts = [p["text"] for p in held["content"] if isinstance(p, dict) and isinstance(p.get("text"), str)]
                words = "\n".join(parts) if parts else None
            tally.check("text", entry.get("text"), words, place)
            for field, stored in (("phase", "phase"), ("command", "command"), ("cwd", "cwd"),
                                  ("command_source", "source"), ("status", "status"), ("exit_code", "exitCode"),
                                  ("duration_ms", "durationMs"), ("output", "aggregatedOutput")):
                tally.check(field, entry.get(field), held.get(stored), place)
            tally.check("item_type", entry.get("item_type"), text_of(row.get("item_type")), place)
            for column in ("rollout_ordinal", "updated_at_ordinal"):
                tally.check(column, entry.get(column), row.get(column), place)
            for field in ("created_at", "started_at", "completed_at"):
                tally.check(field, entry.get(field), seconds_or_ms(row.get(field + "_ms")), place)
    return tally.report() if seen else 0


def kept_files(package, manifest, artifact):
    """(the manifest's record, the file's bytes) for each source of an
    artifact that the package kept."""
    names = set(package.namelist())
    for source in sources(manifest, artifact):
        if source.get("package_path") in names:
            yield source, package.read(source["package_path"])
        elif LIVE and os.path.isfile(source["original_path"]):
            # Not kept in this package: read where it is, and compared
            # only if it is still the file that was collected.
            with open(source["original_path"], "rb") as file:
                held = file.read()
            if hashlib.sha256(held).hexdigest() == source.get("sha256"):
                yield source, held
            else:
                CHANGED_SINCE[artifact] += 1


def session_names(package, manifest):
    if not sources(manifest, "codex_session_names"):
        return 0
    tally = Tally("codex_session_names")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "codex_session_names")}
    lines = 0
    for source, _ in kept_files(package, manifest, "codex_session_names"):
        for number, line in stored_lines(package, source["package_path"]):
            lines += 1
            entry, place = ours.get((plain(source["original_path"]), number)), f"line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None or not isinstance(line, dict):
                continue
            tally.check("thread_id", entry.get("thread_id"), line.get("id"), place)
            tally.check("thread_name", entry.get("thread_name"), line.get("thread_name"), place)
            tally.check("updated_at", entry.get("updated_at"), millis(line.get("updated_at")), place)
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()


def sandbox_logs(package, manifest):
    if not sources(manifest, "codex_sandbox_logs"):
        return 0
    tally = Tally("codex_sandbox_logs")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "codex_sandbox_logs")}
    lines = 0
    for source, held in kept_files(package, manifest, "codex_sandbox_logs"):
        if held[:2] == b"\xff\xfe":
            words = held[2:len(held) - (len(held) % 2)].decode("utf-16-le", errors="replace")
        else:
            words = (held[3:] if held[:3] == b"\xef\xbb\xbf" else held).decode("utf-8", errors="replace")
        day = re.search(r"\.(\d{4}-\d\d-\d\d)\.", source["original_path"].rsplit("\\", 1)[-1])
        for number, line in enumerate(words.split("\n"), 1):
            line = line.rstrip("\r")
            if not line.strip():
                continue
            lines += 1
            entry, place = ours.get((plain(source["original_path"]), number)), f"{short(source['original_path'])} line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("text", entry.get("text"), line, place)
            tally.check("log_date", entry.get("log_date"), day.group(1) if day else None, place)
            tally.check("timestamp", entry.get("timestamp"), millis(line.split()[0].strip("[]")), place)
            stamp = re.match(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})", line)
            tally.check("time_written", entry.get("time_written"), stamp.group(1) if stamp else None, place)
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()


def head_of(words):
    """What a note says of itself between two lines of `---` at its head."""
    lines = words.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    held = {}
    for line in lines[1:]:
        if line.strip() == "---":
            return held
        name, colon, value = line.partition(":")
        if colon and name and name[0] not in " \t-#":
            held[name.strip()] = value.strip()
    return None


def whole_files(package, manifest, artifact, more):
    """Checks an artifact with an entry to a file: that each kept file has
    one with its size, hash and words, and whatever `more` adds."""
    recorded = sources(manifest, artifact)
    if not recorded:
        return 0
    files = list(kept_files(package, manifest, artifact))
    if not files:
        # No file to hold the entries against: not checked, and said so
        # at the end, never counted as agreeing.
        return 0
    tally = Tally(artifact)
    ours = {plain(e.get("source")): e for e in entries(package, artifact)}
    tally.check("entries", len(ours), len(recorded), "the count")
    if len(files) < len(recorded):
        PARTLY[artifact] = (len(files), len(recorded))
    for source, held in files:
        entry, place = ours.get(plain(source["original_path"])), short(source["original_path"])
        tally.check("file has an entry", entry is not None, True, place)
        if entry is not None:
            more(tally, entry, source, held, place)
    return tally.report()


def hashed_text(tally, entry, source, held, place):
    tally.check("sha256 is the manifest's", entry.get("sha256"), source.get("sha256"), place)
    tally.check("sha256 is the kept file's", entry.get("sha256"), hashlib.sha256(held).hexdigest(), place)
    tally.check("size", entry.get("size"), len(held), place)
    try:
        words = held.decode("utf-8")
    except ValueError:
        words = None
    tally.check("text", entry.get("text"), words, place)
    return words


def whole_text(tally, entry, source, held, place):
    """A file given whole: its hash, its size, whether it is text and, where
    it is, its words."""
    words = hashed_text(tally, entry, source, held, place)
    tally.check("is_text", entry.get("is_text"), words is not None, place)


def memory_note(tally, entry, source, held, place):
    words = hashed_text(tally, entry, source, held, place)
    tally.check("front_matter", entry.get("front_matter"), head_of(words) if words is not None else None, place)
    _, parts = after_projects(source["original_path"])
    tally.check("project", entry.get("project"), parts[0] if parts else None, place)
    lowered = [p.lower() for p in parts]
    tally.check("name", entry.get("name"), "\\".join(parts[lowered.index("memory") + 1:]), place)


def helper_file_entry(tally, entry, source, held, place):
    _, parts = after_projects(source["original_path"])
    tally.check("session_id", entry.get("session_id"), parts[1] if len(parts) > 1 else None, place)
    try:
        said = json.loads(held)
    except ValueError:
        tally.check("a file that is not JSON says so", bool(entry.get("error")), True, place)
        return
    named = {"agentType": "agent_type", "description": "description", "toolUseId": "tool_use_id", "model": "model",
             "finished": "finished", "isBuiltIn": "is_built_in", "spawnDepth": "spawn_depth",
             "spawnMode": "spawn_mode"}
    for stored, field in named.items():
        tally.check(field, entry.get(field), said.get(stored), place)
    rest = {k: v for k, v in said.items() if k not in named}
    tally.check("other", entry.get("other"), rest or None, place)


def as_claude_code(line):
    """A line of Claude Desktop's record of a session, with its time and
    session under the names Claude Code uses, where they are under the
    app's own."""
    if isinstance(line, dict):
        line = dict(line)
        for usual, other in (("timestamp", "_audit_timestamp"), ("sessionId", "session_id")):
            if usual not in line and other in line:
                line[usual] = line[other]
    return line


def desktop_expected(line, helper):
    """What a line of the app's record says: as Claude Code's, but for
    what the app marks as a request written a second time, a request to
    a helper, and a request it made up."""
    found = claude_expected(as_claude_code(line), helper)
    if line.get("type") == "user" and found.get("speaker") in ("human", "slash_command", "human_attachment",
                                                              "queued_human"):
        if line.get("isReplay") is True:
            found["speaker"] = "replay"
        elif isinstance(line.get("parent_tool_use_id"), str):
            found["speaker"] = "helper_task"
        elif line.get("isSynthetic") is True:
            found["speaker"] = "notice"
    return found


SESSION_AS_STORED = {
    "sessionId": "session_id", "cliSessionId": "cli_session_id", "title": "title",
    "initialMessage": "initial_message", "cwd": "cwd", "model": "model", "sessionType": "session_type",
    "accountName": "account_name", "emailAddress": "email_address", "isArchived": "is_archived",
    "scheduledTaskId": "scheduled_task_id", "processName": "process_name", "vmProcessName": "vm_process_name",
    "userSelectedFolders": "user_selected_folders", "userApprovedFileAccessPaths": "user_approved_file_access_paths",
    "fileDeleteApprovedMounts": "file_delete_approved_mounts", "folderMountNames": "folder_mount_names",
    "resolvedFolderKinds": "resolved_folder_kinds", "egressAllowedDomains": "egress_allowed_domains",
    "webFetchAllowedUrls": "web_fetch_allowed_urls", "fsDetectedFiles": "fs_detected_files",
    "memoryEnabled": "memory_enabled", "pluginsEnabled": "plugins_enabled", "skillsEnabled": "skills_enabled",
    "hostLoopMode": "host_loop_mode", "chromeTabGroupId": "chrome_tab_group_id", "slashCommands": "slash_commands"}


def desktop_session(tally, entry, source, held, place):
    try:
        said = json.loads(held)
    except ValueError:
        said = None
    if not isinstance(said, dict):
        tally.check("a file that is not a JSON object says so", bool(entry.get("error")), True, place)
        return
    for stored, field in SESSION_AS_STORED.items():
        tally.check(field, entry.get(field), said.get(stored), place)
    tally.check("created_at", entry.get("created_at"), millis(said.get("createdAt")), place)
    tally.check("last_activity_at", entry.get("last_activity_at"), millis(said.get("lastActivityAt")), place)
    tally.check("mcp_servers", entry.get("mcp_servers"), said.get("remoteMcpServersConfig"), place)
    tools = said.get("enabledMcpTools")
    want = sorted(k for k, v in tools.items() if v is True) if isinstance(tools, dict) else None
    tally.check("enabled_tools", sorted(entry.get("enabled_tools") or []) or None, want or None, place)
    # Every switch as stored: a tool switched off is not one never listed.
    tally.check("tool_switches", entry.get("tool_switches"), tools, place)
    prompt = said.get("systemPrompt")
    tally.check("system_prompt", entry.get("system_prompt"), prompt, place)
    if prompt is not None:
        # Text as its own bytes; anything else as the JSON the agent's
        # reader writes for it (names in order, nothing between the parts).
        raw = (prompt if isinstance(prompt, str)
               else json.dumps(prompt, sort_keys=True, separators=(",", ":"), ensure_ascii=False)).encode("utf-8")
        tally.check("system_prompt_length", entry.get("system_prompt_length"), len(raw), place)
        if isinstance(prompt, str):
            tally.check("system_prompt_sha256", entry.get("system_prompt_sha256"),
                        hashlib.sha256(raw).hexdigest(), place)
    # Everything else the file holds is given as stored, whatever it is
    # named.
    named = set(SESSION_AS_STORED) | {
        "createdAt", "lastActivityAt", "remoteMcpServersConfig", "enabledMcpTools", "systemPrompt"}
    tally.check("other", entry.get("other"), {k: v for k, v in said.items() if k not in named} or None, place)


STAMP = re.compile(r"\[?(\d{4}([-/])\d\d\2\d\d \d\d:\d\d:\d\d(?:\.\d+)?)(.*)$", re.S)
IN_BRACKETS = re.compile(r"\s*\[([^\[\]]{1,64})\](.*)$", re.S)


def decoded(held):
    if held[:2] == b"\xff\xfe":
        return held[2:len(held) - (len(held) % 2)].decode("utf-16-le", errors="replace")
    return (held[3:] if held[:3] == b"\xef\xbb\xbf" else held).decode("utf-8", errors="replace")


def desktop_logs(package, manifest):
    if not sources(manifest, "claude_desktop_logs"):
        return 0
    tally = Tally("claude_desktop_logs")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "claude_desktop_logs")}
    lines = 0
    for source, held in kept_files(package, manifest, "claude_desktop_logs"):
        path = source["original_path"]
        for number, line in enumerate(decoded(held).split("\n"), 1):
            line = line.rstrip("\r")
            if not line.strip():
                continue
            lines += 1
            entry, place = ours.get((plain(path), number)), f"{short(path)} line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("text", entry.get("text"), line, place)
            stamp = STAMP.match(line)
            level = IN_BRACKETS.match(stamp.group(3)) if stamp else None
            part = IN_BRACKETS.match(level.group(2)) if level else None
            tally.check("time_written", entry.get("time_written"), stamp.group(1) if stamp else None, place)
            tally.check("level", entry.get("level"), level.group(1) if level else None, place)
            tally.check("component", entry.get("component"), part.group(1) if part else None, place)
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()


def scheduled_tasks(package, manifest):
    if not sources(manifest, "claude_desktop_scheduled_tasks"):
        return 0
    tally = Tally("claude_desktop_scheduled_tasks")
    ours = entries(package, "claude_desktop_scheduled_tasks")
    skills = {plain(e.get("source")): e for e in ours if e.get("record") == "skill"}
    listed = collections.defaultdict(list)
    for entry in ours:
        if entry.get("record") == "schedule":
            listed[plain(entry.get("source"))].append(entry.get("task"))
    wanted = 0
    files = list(kept_files(package, manifest, "claude_desktop_scheduled_tasks"))
    if not files:
        return 0
    for source, held in files:
        path, place = source["original_path"], short(source["original_path"])
        if path.replace("/", "\\").rsplit("\\", 1)[-1].lower() == "skill.md":
            wanted += 1
            entry = skills.get(plain(path))
            tally.check("skill has an entry", entry is not None, True, place)
            if entry is None:
                continue
            words = hashed_text(tally, entry, source, held, place)
            tally.check("front_matter", entry.get("front_matter"), head_of(words) if words is not None else None, place)
            tally.check("task_name", entry.get("task_name"), path.replace("/", "\\").split("\\")[-2], place)
            continue
        try:
            said = json.loads(held)
        except ValueError:
            said = None
        tasks = said.get("scheduledTasks") if isinstance(said, dict) else None
        tasks = tasks if isinstance(tasks, list) else []
        wanted += len(tasks)
        tally.check("tasks of the file", listed.get(plain(path), []), tasks, place)
    tally.check("entries", len(ours), wanted, "the count")
    return tally.report()


def pending_upload(tally, entry, source, held, place):
    tally.check("sha256 is the manifest's", entry.get("sha256"), source.get("sha256"), place)
    tally.check("sha256 is the kept file's", entry.get("sha256"), hashlib.sha256(held).hexdigest(), place)
    tally.check("size", entry.get("size"), len(held), place)
    name = source["original_path"].replace("/", "\\").rsplit("\\", 1)[-1]
    tally.check("name", entry.get("name"), name, place)
    found = re.match(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:-(\d+)(?=[_.]|$))?",
                     name)
    tally.check("upload_id", entry.get("upload_id"), found.group(1) if found else None, place)
    stamp = int(found.group(2)) if found and found.group(2) and counted(int(found.group(2)), 1_000) else None
    tally.check("stamp", entry.get("stamp"), stamp, place)


def connector_logs(package, manifest):
    if not sources(manifest, "claude_code_connector_logs"):
        return 0
    tally = Tally("claude_code_connector_logs")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "claude_code_connector_logs")}
    lines = 0
    for source, _ in kept_files(package, manifest, "claude_code_connector_logs"):
        path = source["original_path"]
        _, parts = parts_after(path, "cache")
        for number, line in stored_lines(package, source["package_path"]):
            lines += 1
            entry, place = ours.get((plain(path), number)), f"{short(path)} line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("project_folder", entry.get("project_folder"), parts[0] if parts else None, place)
            connector = parts[1][len("mcp-logs-"):] if len(parts) > 1 and parts[1].startswith("mcp-logs-") else None
            tally.check("connector", entry.get("connector"), connector, place)
            if not isinstance(line, dict):
                tally.check("a line that is not an object is given whole", bool(entry.get("raw")), True, place)
                continue
            tally.check("timestamp", entry.get("timestamp"), millis(line.get("timestamp")), place)
            tally.check("session_id", entry.get("session_id"), line.get("sessionId"), place)
            tally.check("cwd", entry.get("cwd"), line.get("cwd"), place)
            tally.check("debug", entry.get("debug"), line.get("debug"), place)
            tally.check("error_text", entry.get("error_text"), line.get("error"), place)
            more = set(line) - {"timestamp", "sessionId", "cwd", "debug", "error"}
            tally.check("a line with more is given whole", bool(entry.get("raw")), bool(more), place)
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()

WRITTEN = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|z|[+-]\d\d(?::?\d\d)?)?$")


def stored_millis(value):
    """A time a database holds as text with its zone, or as a count of
    seconds or milliseconds, as UTC milliseconds."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return counted(value)
    found = WRITTEN.match(value.strip()) if isinstance(value, str) else None
    if not found:
        return None
    import datetime
    year, month, day, hour, minute, second = (int(found.group(i)) for i in range(1, 7))
    try:
        whole = datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    zone, moved = found.group(8), 0
    if not zone:
        # A time that does not say its zone is not a time in UTC.
        return None
    if zone not in "Zz":
        digits = zone[1:].replace(":", "")
        moved = (int(digits[:2]) * 60 + int(digits[2:] or 0)) * (1 if zone[0] == "+" else -1)
    fraction = int((found.group(7) or "0")[:3].ljust(3, "0"))
    return int(whole.timestamp()) * 1000 + fraction - moved * 60_000


def truth(value):
    return None if value is None else bool(value)


def ollama_database(package, manifest):
    bad = 0
    tally, seen = Tally("ollama_messages"), 0
    ours = entries(package, "ollama_messages")
    by_id = {(plain(e.get("source")), e.get("message_id")): e for e in ours if e.get("message_id") is not None}
    for path, rows, (chats, calls, sent) in database_rows(package, manifest, "ollama_messages", "messages",
                                                          ("chats", "tool_calls", "attachments")):
        seen += 1
        titles = {c["id"]: c for c in chats}
        spoken = {r["chat_id"] for r in rows}
        mine = [e for e in ours if plain(e.get("source")) == plain(path)]
        tally.check("entries", len(mine), len(rows) + sum(1 for c in chats if c["id"] not in spoken), short(path))
        empty = sorted(e.get("chat_id") for e in mine if e.get("message_id") is None)
        tally.check("conversations with nothing said", empty, sorted(c["id"] for c in chats if c["id"] not in spoken),
                    short(path))
        for row in rows:
            entry, place = by_id.get((plain(path), row["id"])), f"{short(path)} message {row['id']}"
            tally.check("row has an entry", entry is not None, True, place)
            if entry is None:
                continue
            chat = titles.get(row["chat_id"], {})
            tally.check("chat_id", entry.get("chat_id"), row["chat_id"], place)
            tally.check("chat_title", entry.get("chat_title"), chat.get("title"), place)
            tally.check("chat_created_at", entry.get("chat_created_at"), stored_millis(chat.get("created_at")), place)
            for field, column in (("role", "role"), ("text", "content"), ("thinking", "thinking"),
                                  ("model", "model_name"), ("tool_result", "tool_result")):
                tally.check(field, entry.get(field), text_of(row.get(column)), place)
            for field, column in (("model_cloud", "model_cloud"), ("model_ollama_host", "model_ollama_host"),
                                  ("stream", "stream")):
                tally.check(field, entry.get(field), truth(row.get(column)), place)
            for field, column in (("created_at", "created_at"), ("updated_at", "updated_at"),
                                  ("thinking_started_at", "thinking_time_start"),
                                  ("thinking_ended_at", "thinking_time_end")):
                tally.check(field, entry.get(field), stored_millis(row.get(column)), place)
            tally.check("a time stored is a time given", entry.get("created_at") is not None,
                        row.get("created_at") not in (None, "", 0), place)
            want = [{"type": c["type"], "function_name": c["function_name"],
                     "function_arguments": c["function_arguments"], "function_result": c["function_result"]}
                    for c in calls if c["message_id"] == row["id"]]
            tally.check("tool_calls", entry.get("tool_calls"), want or None, place)
            want = []
            for a in sent:
                if a["message_id"] == row["id"]:
                    data = a["data"].encode("utf-8") if isinstance(a["data"], str) else a["data"]
                    want.append({"id": a["id"], "filename": a["filename"], "size": None if data is None else len(data),
                                 "sha256": None if data is None else hashlib.sha256(data).hexdigest()})
            tally.check("attachments", entry.get("attachments"), want or None, place)
    bad += tally.report() if seen else 0

    tally, seen = Tally("ollama_settings"), 0
    ours = {plain(e.get("source")): e for e in entries(package, "ollama_settings")}
    text_columns = ("device_id", "selected_model", "models", "working_dir", "remote", "think_level")
    flags = ("expose", "browser", "agent", "tools", "airplane_mode", "turbo_enabled", "websearch_enabled",
             "think_enabled", "auto_update_enabled")
    numbers = ("context_length", "schema_version")
    for path, rows, (users,) in database_rows(package, manifest, "ollama_settings", "settings", ("users",)):
        seen += 1
        entry, place = ours.get(plain(path)), short(path)
        tally.check("rows", 1 if entry else 0, len(rows), place)
        if entry is None or not rows:
            continue
        row, user = rows[0], users[0] if users else {}
        for column in text_columns:
            tally.check(column, entry.get(column), text_of(row.get(column)), place)
        for column in flags:
            tally.check(column, entry.get(column), truth(row.get(column)), place)
        for column in numbers:
            tally.check(column, entry.get(column), row.get(column), place)
        tally.check("account_name", entry.get("account_name"), user.get("name"), place)
        tally.check("account_email", entry.get("account_email"), user.get("email"), place)
        tally.check("account_plan", entry.get("account_plan"), user.get("plan"), place)
        tally.check("account_cached_at", entry.get("account_cached_at"), stored_millis(user.get("cached_at")), place)
        rest = {k: v for k, v in row.items() if k not in text_columns + flags + numbers and not isinstance(v, bytes)}
        tally.check("other", entry.get("other"), rest or None, place)
    bad += tally.report() if seen else 0
    return bad


def ollama_history(package, manifest):
    if not sources(manifest, "ollama_history"):
        return 0
    tally = Tally("ollama_history")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "ollama_history")}
    lines = 0
    for source, held in kept_files(package, manifest, "ollama_history"):
        for number, line in enumerate(decoded(held).split("\n"), 1):
            line = line.rstrip("\r")
            if not line:
                continue
            lines += 1
            entry = ours.get((plain(source["original_path"]), number))
            tally.check("line has an entry", entry is not None, True, f"line {number}")
            if entry is not None:
                tally.check("text", entry.get("text"), line, f"line {number}")
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()


def ollama_model(tally, entry, source, held, place):
    _, parts = parts_after(source["original_path"], "models")
    if len(parts) >= 4:
        tally.check("store", entry.get("store"), parts[0], place)
        tally.check("registry", entry.get("registry"), parts[1], place)
        tally.check("namespace", entry.get("namespace"), "/".join(parts[2:-2]) or None, place)
        tally.check("model", entry.get("model"), parts[-2], place)
        tally.check("tag", entry.get("tag"), parts[-1], place)
    try:
        said = json.loads(held)
    except ValueError:
        said = None
    if not isinstance(said, dict):
        tally.check("a file that is not a JSON object says so", bool(entry.get("error")), True, place)
        return
    tally.check("schema_version", entry.get("schema_version"), said.get("schemaVersion"), place)
    tally.check("media_type", entry.get("media_type"), said.get("mediaType"), place)
    config = said.get("config") if isinstance(said.get("config"), dict) else {}
    tally.check("config_digest", entry.get("config_digest"), config.get("digest"), place)
    layers = said.get("layers") if isinstance(said.get("layers"), list) else None
    want = [{"media_type": l.get("mediaType"), "digest": l.get("digest"), "size": l.get("size")}
            for l in layers] if layers is not None else None
    tally.check("layers", entry.get("layers"), want, place)
    sizes = [p["size"] for p in [config] + (layers or []) if isinstance(p.get("size"), int)]
    tally.check("total_size", entry.get("total_size"), sum(sizes) if sizes else None, place)
    rest = {k: v for k, v in said.items() if k not in ("schemaVersion", "mediaType", "config", "layers")}
    tally.check("other", entry.get("other"), rest or None, place)


LOGFMT = re.compile(r'([^\s="]+)=("((?:[^"\\]|\\.)*)"|\S*)')


def ollama_logs(package, manifest):
    if not sources(manifest, "ollama_logs"):
        return 0
    tally = Tally("ollama_logs")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "ollama_logs")}
    lines = 0
    for source, held in kept_files(package, manifest, "ollama_logs"):
        path = source["original_path"]
        for number, line in enumerate(decoded(held).split("\n"), 1):
            line = line.rstrip("\r")
            if not line.strip():
                continue
            lines += 1
            entry, place = ours.get((plain(path), number)), f"{short(path)} line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("text", entry.get("text"), line, place)
            want = dict.fromkeys(("timestamp", "level", "origin", "message", "time_written", "http_status",
                                  "http_method", "http_path", "client", "duration"))
            if line.startswith("[GIN] "):
                parts = [p.strip() for p in line[6:].split("|")]
                if len(parts) == 5:
                    method, _, asked = parts[4].partition(" ")
                    want.update(time_written=parts[0], http_status=int(parts[1]) if parts[1].isdigit() else None,
                                duration=parts[2], client=parts[3], http_method=method,
                                http_path=asked.strip().strip('"') or None)
            elif line.startswith("time="):
                said = {}
                for name, raw, quoted in LOGFMT.findall(line):
                    value = re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), quoted) \
                        if raw.startswith('"') else raw
                    said.setdefault(name, value)
                want.update(timestamp=stored_millis(said.get("time")), level=said.get("level"),
                            origin=said.get("source"), message=said.get("msg"))
            for field, value in want.items():
                tally.check(field, entry.get(field), value, place)
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()

STEP_NAMED = {"step_index": "step_index", "type": "type", "source": "origin", "status": "status", "model": "model",
              "content": "text", "thinking": "thinking", "error": "step_error", "input_tokens": "input_tokens",
              "output_tokens": "output_tokens", "cache_read_tokens": "cache_read_tokens",
              "truncated_fields": "truncated_fields"}


def antigravity_steps(package, manifest):
    recorded = sources(manifest, "antigravity_steps")
    if not recorded:
        return 0
    tally = Tally("antigravity_steps")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "antigravity_steps")}
    folder = lambda path: plain(path).rsplit("\\", 1)[0]
    name = lambda path: plain(path).rsplit("\\", 1)[-1]
    full = {folder(s["original_path"]) for s in recorded if name(s["original_path"]) == "transcript_full.jsonl"}
    lines = 0
    for source, _ in kept_files(package, manifest, "antigravity_steps"):
        path = source["original_path"]
        cut = name(path) == "transcript.jsonl"
        if not (name(path) == "transcript_full.jsonl" or cut and folder(path) not in full):
            tally.check("a transcript not read gives nothing", any(k[0] == plain(path) for k in ours), False, short(path))
            continue
        _, parts = parts_after(path, "brain")
        for number, line in stored_lines(package, source["package_path"]):
            lines += 1
            entry, place = ours.get((plain(path), number)), f"{short(path)} line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("conversation_id", entry.get("conversation_id"), parts[0] if parts else None, place)
            tally.check("cut_short", entry.get("cut_short"), cut, place)
            if not isinstance(line, dict):
                tally.check("a line that is not an object is given whole", bool(entry.get("raw")), True, place)
                continue
            for stored, field in STEP_NAMED.items():
                tally.check(field, entry.get(field), line.get(stored), place)
            tally.check("created_at", entry.get("created_at"), stored_millis(line.get("created_at")), place)
            calls = line.get("tool_calls") if isinstance(line.get("tool_calls"), list) else None
            tally.check("tool_calls", entry.get("tool_calls"), calls, place)
            given = lambda key: [c["args"][key] for c in calls or [] if isinstance(c, dict)
                                 and isinstance(c.get("args"), dict) and isinstance(c["args"].get(key), str)]
            tally.check("commands", entry.get("commands") or [], given("CommandLine"), place)
            tally.check("file_paths", entry.get("file_paths") or [], given("Path"), place)
            more = set(line) - set(STEP_NAMED) - {"created_at", "tool_calls"}
            tally.check("a line with more is given whole", bool(entry.get("raw")), bool(more), place)
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()


def antigravity_conversations(package, manifest):
    tally, seen = Tally("antigravity_conversations"), 0
    ours = {(plain(e.get("source")), e.get("conversation_id")): e
            for e in entries(package, "antigravity_conversations")}
    texts = ("title", "preview", "workspace_uris", "status", "project_id", "agent_name", "app_data_dir", "battle_id",
             "winning_conversation_id", "parent_conversation_id")
    numbers = ("step_count", "nesting_depth", "last_user_input_step_index")
    times = ("last_modified_time", "last_user_input_time")
    flags = ("not_fully_idle", "killed")
    for path, rows, _ in database_rows(package, manifest, "antigravity_conversations", "conversation_summaries"):
        seen += 1
        tally.check("rows", sum(1 for k in ours if k[0] == plain(path)), len(rows), short(path))
        for row in rows:
            entry, place = ours.get((plain(path), row["conversation_id"])), f"conversation {row['conversation_id'][:8]}"
            tally.check("row has an entry", entry is not None, True, place)
            if entry is None:
                continue
            for column in texts:
                tally.check(column, entry.get(column), text_of(row.get(column)), place)
            tally.check("conversation_source", entry.get("conversation_source"), text_of(row.get("source")), place)
            for column in numbers:
                tally.check(column, entry.get(column), row.get(column), place)
            for column in times:
                tally.check(column, entry.get(column), stored_millis(row.get(column)), place)
                tally.check("a time stored is a time given", entry.get(column) is not None,
                            row.get(column) not in (None, "", 0), place)
            for column in flags:
                tally.check(column, entry.get(column), truth(row.get(column)), place)
            named = set(texts + numbers + times + flags) | {"conversation_id", "source"}
            rest = {k: v for k, v in row.items() if k not in named and not isinstance(v, bytes)}
            tally.check("other", entry.get("other"), rest or None, place)
    return tally.report() if seen else 0


def antigravity_history(package, manifest):
    if not sources(manifest, "antigravity_history"):
        return 0
    tally = Tally("antigravity_history")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "antigravity_history")}
    lines = 0
    for source, _ in kept_files(package, manifest, "antigravity_history"):
        for number, line in stored_lines(package, source["package_path"]):
            lines += 1
            entry, place = ours.get((plain(source["original_path"]), number)), f"line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None or not isinstance(line, dict):
                continue
            tally.check("timestamp", entry.get("timestamp"), stored_millis(line.get("timestamp")), place)
            for stored, field in (("display", "display"), ("workspace", "workspace"),
                                  ("conversationId", "conversation_id"), ("type", "type")):
                tally.check(field, entry.get(field), line.get(stored), place)
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()


def step_output(tally, entry, source, held, place):
    hashed_text(tally, entry, source, held, place)
    path = source["original_path"].replace("/", "\\").split("\\")
    _, parts = parts_after(source["original_path"], "brain")
    tally.check("conversation_id", entry.get("conversation_id"), parts[0] if parts else None, place)
    tally.check("step_index", entry.get("step_index"), int(path[-2]) if path[-2].isdigit() else None, place)


GLOG = re.compile(r"([IWEF])(\d{4} \d\d:\d\d:\d\d\.\d*)\s+(\d+) (.*?)\](?: (.*))?$", re.S)


def antigravity_logs(package, manifest):
    if not sources(manifest, "antigravity_logs"):
        return 0
    tally = Tally("antigravity_logs")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "antigravity_logs")}
    lines = 0
    for source, held in kept_files(package, manifest, "antigravity_logs"):
        path = source["original_path"]
        for number, line in enumerate(decoded(held).split("\n"), 1):
            line = line.rstrip("\r")
            if not line.strip():
                continue
            lines += 1
            entry, place = ours.get((plain(path), number)), f"{short(path)} line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("text", entry.get("text"), line, place)
            found = GLOG.match(line) if len(line) >= 21 else None
            # The place in the program ends at the first `] `, or at a
            # `]` that ends the line.
            want = dict.fromkeys(("level", "time_written", "thread", "origin", "message"))
            if found:
                rest = line[found.end(3) + 1:]
                origin, mark, words = rest.partition("] ")
                if not mark and rest.endswith("]"):
                    origin, mark, words = rest[:-1], "]", ""
                if mark:
                    want.update(level=found.group(1), time_written=found.group(2), thread=int(found.group(3)),
                                origin=origin, message=words)
            for field, value in want.items():
                got = entry.get(field)
                tally.check(field, got if got != "" or value != "" else "", value, place)
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()


def antigravity_setting(tally, entry, source, held, place):
    try:
        said = json.loads(held)
    except ValueError:
        tally.check("a file that is not JSON says so", bool(entry.get("error")), True, place)
        return
    _, parts = parts_after(source["original_path"], ".gemini")
    name = "\\".join(parts)
    tally.check("name", entry.get("name"), name, place)
    # The file is given as stored, whatever it holds.
    tally.check("content", entry.get("content"), said, place)


def json_value(value):
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except ValueError:
            return None
    try:
        return json.loads(value) if isinstance(value, str) else None
    except ValueError:
        return None


def dig(value, *path):
    for name in path:
        value = value.get(name) if isinstance(value, dict) else None
    return value


CONVERSATION_AS_STORED = {
    "name": "name", "subtitle": "subtitle", "status": "status", "unifiedMode": "unified_mode",
    "forceMode": "force_mode", "isAgentic": "is_agentic", "isDraft": "is_draft",
    "contextTokensUsed": "context_tokens_used", "contextTokenLimit": "context_token_limit",
    "totalLinesAdded": "total_lines_added", "totalLinesRemoved": "total_lines_removed",
    "filesChangedCount": "files_changed_count", "addedFiles": "added_files", "removedFiles": "removed_files",
    "newlyCreatedFiles": "newly_created_files", "subComposerIds": "sub_composer_ids",
    "subagentComposerIds": "subagent_composer_ids", "todos": "todos"}
MESSAGE_PATHS = {
    "text": ("text",), "thinking": ("thinking", "text"), "thinking_duration_ms": ("thinkingDurationMs",),
    "model": ("modelInfo", "modelName"), "request_id": ("requestId",), "checkpoint_id": ("checkpointId",),
    "is_agentic": ("isAgentic",), "unified_mode": ("unifiedMode",), "input_tokens": ("tokenCount", "inputTokens"),
    "output_tokens": ("tokenCount", "outputTokens"), "tool_name": ("toolFormerData", "name"),
    "tool_call_id": ("toolFormerData", "toolCallId"), "tool_index": ("toolFormerData", "toolIndex"),
    "tool_status": ("toolFormerData", "status"), "tool_params": ("toolFormerData", "params"),
    "tool_raw_args": ("toolFormerData", "rawArgs"), "tool_result": ("toolFormerData", "result"),
    "tool_error": ("toolFormerData", "error")}


def message_other(said, bubble):
    """What a message holds beyond the fields it is given under: those are
    left out, and of an object one of them was taken from, what is left of it
    is given. So is the message's id where it is the one its key has, and
    whatever holds nothing."""
    whole = {"type", "createdAt", "startedAtMs", "completedAtMs"} | {w[0] for w in MESSAGE_PATHS.values() if len(w) == 1}
    partly = collections.defaultdict(set)
    for where in MESSAGE_PATHS.values():
        if len(where) == 2:
            partly[where[0]].add(where[1])
    rest = {}
    for name, value in said.items():
        if name in whole or (name == "bubbleId" and value == bubble):
            continue
        if name in partly and isinstance(value, dict):
            value = {k: v for k, v in value.items() if k not in partly[name]}
        if value is None or (isinstance(value, (str, list, dict)) and not value):
            continue
        rest[name] = value
    return rest or None


def grok_build_state(package, manifest):
    """The editor's own database against the package: the copy the
    package kept or, with --live, the one on this machine."""
    bad = 0
    conversations = {(plain(e.get("source")), e.get("composer_id")): e
                     for e in entries(package, "grok_build_conversations")}
    messages = {(plain(e.get("source")), e.get("composer_id"), e.get("bubble_id"), e.get("part")): e
                for e in entries(package, "grok_build_messages")}
    one, two, seen = Tally("grok_build_conversations"), Tally("grok_build_messages"), 0
    typed = collections.defaultdict(list)
    for path, rows, _ in database_rows(package, manifest, "grok_build_conversations", "cursorDiskKV"):
        seen += 1
        wanted = [r for r in rows if str(r["key"]).startswith("composerData:")]
        one.check("rows", sum(1 for k in conversations if k[0] == plain(path)), len(wanted), short(path))
        for row in wanted:
            ident = row["key"][len("composerData:"):]
            entry, place = conversations.get((plain(path), ident)), f"conversation {ident[:8]}"
            one.check("row has an entry", entry is not None, True, place)
            said = json_value(row["value"])
            if entry is None or not isinstance(said, dict):
                continue
            for stored, field in CONVERSATION_AS_STORED.items():
                one.check(field, entry.get(field), said.get(stored), place)
            one.check("created_at", entry.get("created_at"), stored_millis(said.get("createdAt")), place)
            one.check("last_updated_at", entry.get("last_updated_at"), stored_millis(said.get("lastUpdatedAt")), place)
            one.check("model", entry.get("model"), dig(said, "modelConfig", "modelName"), place)
            one.check("workspace_id", entry.get("workspace_id"), dig(said, "workspaceIdentifier", "id"), place)
            one.check("workspace_uri", entry.get("workspace_uri"), dig(said, "workspaceIdentifier", "uri"), place)
            one.check("draft_text", entry.get("draft_text"), said.get("text"), place)
            listed = said.get("fullConversationHeadersOnly")
            one.check("bubbles", entry.get("bubbles"), len(listed) if isinstance(listed, list) else None, place)
            # Everything else the conversation holds is given as stored.
            named = set(CONVERSATION_AS_STORED) | {"createdAt", "lastUpdatedAt", "text"}
            one.check("other", entry.get("other"), {k: v for k, v in said.items() if k not in named} or None, place)
        wanted = [r for r in rows if str(r["key"]).startswith("bubbleId:")]
        two.check("rows", sum(1 for k in messages if k[0] == plain(path)), len(wanted), short(path))
        for row in wanted:
            ids, slash, part = row["key"][len("bubbleId:"):].partition("/")
            composer, _, bubble = ids.partition(":")
            entry = messages.get((plain(path), composer, bubble, part if slash else None))
            place = f"message {bubble[:8]} {part}"
            two.check("row has an entry", entry is not None, True, place)
            said = json_value(row["value"])
            if entry is None or not isinstance(said, dict):
                continue
            two.check("type", entry.get("type"), said.get("type"), place)
            two.check("role", entry.get("role"), {1: "user", 2: "assistant"}.get(said.get("type")), place)
            two.check("created_at", entry.get("created_at"), stored_millis(said.get("createdAt")), place)
            two.check("started_at", entry.get("started_at"), stored_millis(said.get("startedAtMs")), place)
            two.check("completed_at", entry.get("completed_at"), stored_millis(said.get("completedAtMs")), place)
            for field, where in MESSAGE_PATHS.items():
                two.check(field, entry.get(field), dig(said, *where), place)
            # Everything else the message holds that is not empty.
            two.check("other", entry.get("other"), message_other(said, bubble), place)
            if said.get("type") == 1 and not slash and isinstance(said.get("text"), str) and said["text"].strip():
                typed[composer].append(said["text"].strip())
    if seen:
        bad += one.report() + two.report()
        # What the database calls a user's message is set against what the
        # agent's transcript, a separate file, has the user saying.
        said = collections.defaultdict(list)
        for entry in entries(package, "grok_build_transcripts"):
            if entry.get("role") == "user" and entry.get("text"):
                said[entry.get("conversation_id")].append(entry["text"])
        both = [c for c in typed if c in said]
        cross = Tally("grok_build_messages against grok_build_transcripts")
        for composer in both:
            inside = sum(1 for text in typed[composer] if any(text in line for line in said[composer]))
            cross.check("a message typed is in the transcript as the user's", inside, len(typed[composer]),
                        f"conversation {composer[:8]}")
        if both:
            bad += cross.report()
        else:
            print("\ngrok_build_messages: no conversation is in both the database and a transcript")
    return bad


def grok_build_other_keys(package, manifest):
    """Every key of the editor's databases that is not a conversation or a
    message, read by SQLite itself, against `grok_build_state`: that each
    has an entry, with the size and hash of its value and, where the value
    is text, the value."""
    ours = {(plain(e.get("source")), e.get("table"), e.get("key")): e for e in entries(package, "grok_build_state")}
    tally, seen, expected = Tally("grok_build_state"), 0, 0
    for path, items, (pairs,) in database_rows(package, manifest, "grok_build_state", "ItemTable", ("cursorDiskKV",)):
        seen += 1
        for table, rows in (("ItemTable", items), ("cursorDiskKV", pairs)):
            for number, row in enumerate(rows, 1):
                key, value = row.get("key"), row.get("value")
                if not isinstance(key, str):
                    continue
                if table == "cursorDiskKV" and key.startswith(("composerData:", "bubbleId:")):
                    continue
                expected += 1
                entry, place = ours.get((plain(path), table, key)), f"{short(path)}, {table}, key {number}"
                tally.check("key has an entry", entry is not None, True, place)
                if entry is None:
                    continue
                held = value.encode("utf-8") if isinstance(value, str) else value if isinstance(value, bytes)                     else b"" if value is None else str(value).encode("utf-8")
                try:
                    words = held.decode("utf-8") if value is not None else None
                except ValueError:
                    words = None
                tally.check("size", entry.get("size"), len(held), place)
                if isinstance(value, (str, bytes)):
                    tally.check("sha256", entry.get("sha256"), hashlib.sha256(held).hexdigest(), place)
                tally.check("is_text", bool(entry.get("is_text")), words is not None, place)
                tally.check("value", entry.get("value"), words, place)
    if not seen:
        return 0
    tally.check("no entry without a key", len(ours), expected, "the count")
    return tally.report()


def grok_build_transcripts(package, manifest):
    if not sources(manifest, "grok_build_transcripts"):
        return 0
    tally = Tally("grok_build_transcripts")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "grok_build_transcripts")}
    lines = 0
    for source, _ in kept_files(package, manifest, "grok_build_transcripts"):
        path = source["original_path"]
        _, parts = parts_after(path, "projects")
        for number, line in stored_lines(package, source["package_path"]):
            lines += 1
            entry, place = ours.get((plain(path), number)), f"{short(path)} line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("project", entry.get("project"), parts[0] if parts else None, place)
            # project, `agent-transcripts`, the conversation's folder, the file.
            tally.check("conversation_id", entry.get("conversation_id"), parts[2] if len(parts) > 3 else None, place)
            if not isinstance(line, dict):
                tally.check("a line that is not an object is given whole", bool(entry.get("raw")), True, place)
                continue
            for name in ("role", "type", "status"):
                tally.check(name, entry.get(name), line.get(name), place)
            content = dig(line, "message", "content")
            content = [p for p in content if isinstance(p, dict)] if isinstance(content, list) else []
            words = [p["text"] for p in content if isinstance(p.get("text"), str)]
            tally.check("text", entry.get("text"), "\n".join(words) if words else None, place)
            calls = [{"name": p.get("name"), "input": p.get("input")} for p in content if p.get("type") == "tool_use"]
            tally.check("tool_calls", entry.get("tool_calls"), calls or None, place)
            given = lambda key: [p["input"][key] for p in content if isinstance(p.get("input"), dict)
                                 and isinstance(p["input"].get(key), str)]
            tally.check("commands", entry.get("commands") or [], given("command") if calls else [], place)
            tally.check("file_paths", entry.get("file_paths") or [], given("path") if calls else [], place)
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()


def grok_build_output(tally, entry, source, held, place):
    hashed_text(tally, entry, source, held, place)
    _, parts = parts_after(source["original_path"], "projects")
    tally.check("project", entry.get("project"), parts[0] if parts else None, place)
    tally.check("name", entry.get("name"), parts[-1] if parts else None, place)


def grok_build_ai_code(package, manifest):
    tally, seen = Tally("grok_build_ai_code"), 0
    ours = entries(package, "grok_build_ai_code")
    for path, rows, (deleted,) in database_rows(package, manifest, "grok_build_ai_code", "ai_code_hashes",
                                                ("ai_deleted_files",)):
        seen += 1
        mine = [e for e in ours if plain(e.get("source")) == plain(path)]
        tally.check("entries", len(mine), len(rows) + len(deleted), short(path))
        by_hash = {e.get("hash"): e for e in mine if e.get("record") == "code_hash"}
        for row in rows:
            entry, place = by_hash.get(row["hash"]), f"hash {row['hash']}"
            tally.check("row has an entry", entry is not None, True, place)
            if entry is None:
                continue
            for field, column in (("origin", "source"), ("file_name", "fileName"), ("file_extension", "fileExtension"),
                                  ("request_id", "requestId"), ("conversation_id", "conversationId"),
                                  ("model", "model")):
                tally.check(field, entry.get(field), text_of(row.get(column)), place)
            tally.check("timestamp", entry.get("timestamp"), seconds_or_ms(row.get("timestamp")), place)
            tally.check("created_at", entry.get("created_at"), seconds_or_ms(row.get("createdAt")), place)
        gone = sorted((e.get("git_path"), e.get("deleted_at")) for e in mine if e.get("record") == "deleted_file")
        tally.check("deleted files", gone, sorted((d["gitPath"], seconds_or_ms(d["deletedAt"])) for d in deleted),
                    short(path))
    return tally.report() if seen else 0


def grok_build_workspace(tally, entry, source, held, place):
    try:
        said = json.loads(held)
    except ValueError:
        tally.check("a file that is not JSON says so", bool(entry.get("error")), True, place)
        return
    tally.check("folder", entry.get("folder"), said.get("folder") if isinstance(said, dict) else None, place)
    tally.check("content", entry.get("content"),
                None if isinstance(said, dict) and set(said) <= {"folder"} else said, place)
    tally.check("workspace_id", entry.get("workspace_id"), source["original_path"].replace("/", "\\").split("\\")[-2],
                place)

EVENT_DATA = {"turnId": "turn_id", "interactionId": "interaction_id", "messageId": "message_id",
              "requestId": "request_id", "role": "role", "content": "text", "transformedContent": "transformed_text",
              "toolCallId": "tool_call_id", "toolName": "tool_name", "arguments": "arguments",
              "toolRequests": "tool_requests", "success": "success", "outputTokens": "output_tokens",
              "copilotVersion": "copilot_version", "agentMode": "agent_mode", "reasoningEffort": "reasoning_effort",
              "hookType": "hook_type", "shutdownType": "shutdown_type", "codeChanges": "code_changes"}
EVENT_INNER = {"result_text": ("result", "content"), "result_detail": ("result", "detailedContent"),
               "error_code": ("error", "code"), "error_message": ("error", "message"), "cwd": ("context", "cwd"),
               "git_root": ("context", "gitRoot"), "branch": ("context", "branch"),
               "head_commit": ("context", "headCommit")}


def copilot_given(data, name):
    """The command lines or paths among what tools were given."""
    found = []
    own = data.get("arguments")
    if isinstance(own, dict) and isinstance(own.get(name), str):
        found.append(own[name])
    for request in data.get("toolRequests") or []:
        given = request.get("arguments") if isinstance(request, dict) else None
        if isinstance(given, dict) and isinstance(given.get(name), str):
            found.append(given[name])
    return found


def session_folder(path):
    _, parts = parts_after(path, "session-state")
    return parts[0] if len(parts) > 1 else None


def copilot_events(package, manifest):
    """Checks each event, and gives what each session's events add up to."""
    counts = {}
    if not sources(manifest, "copilot_cli_events"):
        return 0, counts
    tally = Tally("copilot_cli_events")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "copilot_cli_events")}
    lines = 0
    for source, _ in kept_files(package, manifest, "copilot_cli_events"):
        path = source["original_path"]
        mine = counts.setdefault((session_folder(path) or "").lower(), collections.Counter())
        times, models, versions = [], [], []
        for number, line in stored_lines(package, source["package_path"]):
            lines += 1
            # A line that cannot be read is not an event.
            mine["events"] += line is not None
            entry, place = ours.get((plain(path), number)), f"{short(path)} line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("session_id", entry.get("session_id"), session_folder(path), place)
            if not isinstance(line, dict):
                tally.check("a line that is not an object is given whole", bool(entry.get("raw")), True, place)
                continue
            tally.check("id", entry.get("id"), line.get("id"), place)
            tally.check("parent_id", entry.get("parent_id"), line.get("parentId"), place)
            tally.check("timestamp", entry.get("timestamp"), stored_millis(line.get("timestamp")), place)
            tally.check("type", entry.get("type"), line.get("type"), place)
            if stored_millis(line.get("timestamp")) is not None:
                times.append(stored_millis(line.get("timestamp")))
            data = line.get("data") if isinstance(line.get("data"), dict) else {}
            for stored, field in EVENT_DATA.items():
                tally.check(field, entry.get(field), data.get(stored), place)
            model = next((data[n] for n in ("model", "currentModel", "selectedModel") if isinstance(data.get(n), str)),
                         None)
            tally.check("model", entry.get("model"), model, place)
            for field, where in EVENT_INNER.items():
                tally.check(field, entry.get(field), dig(data, *where), place)
            tally.check("commands", entry.get("commands") or [], copilot_given(data, "command"), place)
            tally.check("file_paths", entry.get("file_paths") or [], copilot_given(data, "path"), place)
            named = set(EVENT_DATA) | {"model", "result", "error", "context", "currentModel", "selectedModel"}
            tally.check("other_fields", sorted(entry.get("other_fields") or []), sorted(set(data) - named), place)
            kind = line.get("type")
            mine["user_messages"] += kind == "user.message"
            mine["assistant_messages"] += kind == "assistant.message"
            mine["tool_calls"] += kind == "tool.execution_start"
            mine["commands_run"] += kind == "tool.execution_start" and isinstance(dig(data, "arguments", "command"), str)
            for name in ("model", "currentModel", "selectedModel"):
                if isinstance(data.get(name), str) and data[name] not in models:
                    models.append(data[name])
            if isinstance(data.get("copilotVersion"), str) and data["copilotVersion"] not in versions:
                versions.append(data["copilotVersion"])
        mine["first_time"], mine["last_time"] = (min(times), max(times)) if times else (None, None)
        mine["models"], mine["copilot_versions"] = models, versions
    tally.check("entries", len(ours), lines, "the count")
    return tally.report(), counts


def yaml_top(words):
    """`name: value` at the top of a small YAML file, read in its own way."""
    held, running = {}, None
    for line in words.splitlines():
        indented = line[:1] in (" ", "\t")
        if running is not None and (indented or not line.strip()):
            held[running] = (held[running] + "\n" if held[running] else "") + line.strip()
            continue
        running = None
        name, colon, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if indented or not colon or not name or name[0] in "#-":
            continue
        if value in ("|", ">", "|-", ">-", "|+", ">+"):
            running, held[name] = name, ""
        elif len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            held[name] = value[1:-1]
        else:
            held[name] = value
    return held


def copilot_sessions(package, manifest, counts):
    if not sources(manifest, "copilot_cli_sessions"):
        return 0
    tally = Tally("copilot_cli_sessions")
    ours = {(e.get("session_id") or "").lower(): e for e in entries(package, "copilot_cli_sessions")}
    seen = set()
    for source, held in kept_files(package, manifest, "copilot_cli_sessions"):
        path = source["original_path"]
        session = (session_folder(path) or "").lower()
        seen.add(session)
        entry, place = ours.get(session), f"session {session[:8]}"
        tally.check("session has an entry", entry is not None, True, place)
        if entry is None:
            continue
        name = path.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        if name == "workspace.yaml":
            said = yaml_top(decoded(held))
            for field in ("name", "summary", "cwd", "git_root", "branch"):
                tally.check(field, entry.get(field), said.get(field), place)
            tally.check("user_named", entry.get("user_named"),
                        {"true": True, "false": False}.get(said.get("user_named")), place)
            count = said.get("summary_count", "")
            tally.check("summary_count", entry.get("summary_count"),
                        int(count) if count.lstrip("-").isdigit() else None, place)
            for field in ("created_at", "updated_at"):
                tally.check(field, entry.get(field), stored_millis(said.get(field)), place)
        elif name == "vscode.metadata.json":
            try:
                said = json.loads(held)
            except ValueError:
                continue
            tally.check("first_user_message", entry.get("first_user_message"), said.get("firstUserMessage"), place)
            tally.check("origin", entry.get("origin"), said.get("origin"), place)
            tally.check("archived", entry.get("archived"), said.get("archived"), place)
        elif name == "events.jsonl" and session in counts:
            for field, value in counts[session].items():
                tally.check(field, entry.get(field), value, place)
    tally.check("entries", len(ours), len(seen), "the count")
    return tally.report()


def copilot_checkpoint(tally, entry, source, held, place):
    hashed_text(tally, entry, source, held, place)
    name = source["original_path"].replace("/", "\\").rsplit("\\", 1)[-1]
    tally.check("session_id", entry.get("session_id"), session_folder(source["original_path"]), place)
    tally.check("name", entry.get("name"), name, place)
    found = re.match(r"(\d+)-", name)
    tally.check("number", entry.get("number"), int(found.group(1)) if found else None, place)


def copilot_databases(package, manifest):
    bad = 0
    tally, seen = Tally("copilot_cli_todos"), 0
    ours = {(plain(e.get("source")), e.get("todo_id")): e for e in entries(package, "copilot_cli_todos")}
    for path, rows, (deps,) in database_rows(package, manifest, "copilot_cli_todos", "todos", ("todo_deps",)):
        seen += 1
        tally.check("rows", sum(1 for k in ours if k[0] == plain(path)), len(rows), short(path))
        for row in rows:
            entry, place = ours.get((plain(path), row["id"])), f"{short(path)} task {str(row['id'])[:10]}"
            tally.check("row has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("session_id", entry.get("session_id"), session_folder(path), place)
            for field, column in (("title", "title"), ("description", "description"), ("status", "status"),
                                  ("created_written", "created_at"), ("updated_written", "updated_at")):
                tally.check(field, entry.get(field), text_of(row.get(column)), place)
            tally.check("depends_on", entry.get("depends_on"),
                        [d["depends_on"] for d in deps if d["todo_id"] == row["id"]] or None, place)
    bad += tally.report() if seen else 0

    tally, seen = Tally("copilot_cli_store"), 0
    ours = entries(package, "copilot_cli_store")
    for path, rows, (turns,) in database_rows(package, manifest, "copilot_cli_store", "sessions", ("turns",)):
        seen += 1
        mine = [e for e in ours if plain(e.get("source")) == plain(path)]
        tally.check("entries", len(mine), len(rows) + len(turns), short(path))
        held = {e.get("session_id"): e for e in mine if e.get("record") == "session"}
        for row in rows:
            entry, place = held.get(row["id"]), f"session {str(row['id'])[:8]}"
            tally.check("row has an entry", entry is not None, True, place)
            if entry is None:
                continue
            for column in ("cwd", "repository", "host_type", "branch", "summary"):
                tally.check(column, entry.get(column), text_of(row.get(column)), place)
            for column in ("created_at", "updated_at"):
                tally.check(column, entry.get(column), stored_millis(row.get(column)), place)
        held = {(e.get("session_id"), e.get("turn_index")): e for e in mine if e.get("record") == "turn"}
        for row in turns:
            entry, place = held.get((row["session_id"], row["turn_index"])), f"turn {row['turn_index']}"
            tally.check("turn has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("user_message", entry.get("user_message"), text_of(row.get("user_message")), place)
            tally.check("assistant_response", entry.get("assistant_response"),
                        text_of(row.get("assistant_response")), place)
            tally.check("timestamp", entry.get("timestamp"), stored_millis(row.get("timestamp")), place)
            tally.check("a time stored is a time given", entry.get("timestamp") is not None,
                        row.get("timestamp") not in (None, ""), place)
    bad += tally.report() if seen else 0
    return bad


COPILOT_LOG = re.compile(r"(\S+) \[([^\]]{1,64})\] ?(?:\[([^\]]{1,64})\] ?)?(.*)$", re.S)


def copilot_logs(package, manifest):
    if not sources(manifest, "copilot_cli_logs"):
        return 0
    tally = Tally("copilot_cli_logs")
    ours = {(plain(e.get("source")), e.get("line")): e for e in entries(package, "copilot_cli_logs")}
    lines = 0
    for source, held in kept_files(package, manifest, "copilot_cli_logs"):
        path = source["original_path"]
        named = re.match(r"process-(\d{12,})-(\d+)\.log$", path.replace("/", "\\").rsplit("\\", 1)[-1])
        for number, line in enumerate(decoded(held).split("\n"), 1):
            line = line.rstrip("\r")
            if not line.strip():
                continue
            lines += 1
            entry, place = ours.get((plain(path), number)), f"{short(path)} line {number}"
            tally.check("line has an entry", entry is not None, True, place)
            if entry is None:
                continue
            tally.check("text", entry.get("text"), line, place)
            tally.check("started_at", entry.get("started_at"), int(named.group(1)) if named else None, place)
            tally.check("pid", entry.get("pid"), int(named.group(2)) if named else None, place)
            found = COPILOT_LOG.match(line)
            when = stored_millis(line.split(" ", 1)[0]) if " " in line else None
            found = found if found and when is not None else None
            tally.check("timestamp", entry.get("timestamp"), when, place)
            tally.check("level", entry.get("level"), found.group(2) if found else None, place)
            tally.check("component", entry.get("component"), found.group(3) if found else None, place)
            got, want = entry.get("message"), found.group(4) if found else None
            tally.check("message", got if got != "" or want != "" else "", want, place)
    tally.check("entries", len(ours), lines, "the count")
    return tally.report()


def main():
    global LIVE
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] not in ("--totals", "--live")):
        sys.exit(__doc__)
    LIVE = sys.argv[-1] == "--live"
    bad = 0
    with zipfile.ZipFile(sys.argv[1]) as package:
        manifest = json.load(package.open("manifest.json"))
        if sys.argv[-1] == "--totals":
            totals(package, manifest)
            return 0
        for artifact in ARTIFACTS:
            state = manifest["artifacts"].get(artifact)
            # A package need not hold every artifact this checks.
            if state is not None:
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

        bad += whole_files(package, manifest, "ai_tool_credentials", whole_text)
        bad += codex_databases(package, manifest)
        bad += file_history(package, manifest)
        bad += tool_results(package, manifest)
        bad += running_sessions(package, manifest)
        bad += turn_items(package, manifest)
        bad += session_names(package, manifest)
        bad += sandbox_logs(package, manifest)
        bad += whole_files(package, manifest, "claude_code_memory", memory_note)
        bad += whole_files(package, manifest, "claude_code_helpers", helper_file_entry)
        bad += whole_files(package, manifest, "claude_code_plans", hashed_text)
        bad += whole_files(package, manifest, "claude_code_settings_files", whole_text)
        bad += whole_files(package, manifest, "claude_desktop_state_files", whole_text)
        desktop = lambda line, path: desktop_expected(line, helper_file(path))
        bad += lines_artifact(
            package, manifest, "claude_desktop_messages", desktop,
            lambda e: {"record": e.get("record"), "timestamp": e.get("timestamp"), "session_id": e.get("session_id"),
                       "role": e.get("role"), "model": e.get("model"), "text": e.get("text"),
                       "commands": e.get("commands"), "file_paths": e.get("file_paths"),
                       "calls": len(e.get("tool_calls") or []), "results": len(e.get("tool_results") or []),
                       "cwd": e.get("cwd"), "version": e.get("version"), "entrypoint": e.get("entrypoint"),
                       "speaker": e.get("speaker"), "other_paths": e.get("other_paths")})
        bad += sessions(package, manifest, "claude_desktop_transcripts", desktop, claude_counts)
        bad += whole_files(package, manifest, "claude_desktop_sessions", desktop_session)
        bad += desktop_logs(package, manifest)
        bad += scheduled_tasks(package, manifest)
        bad += whole_files(package, manifest, "claude_desktop_pending_uploads", pending_upload)
        bad += connector_logs(package, manifest)
        bad += ollama_database(package, manifest)
        bad += ollama_history(package, manifest)
        bad += whole_files(package, manifest, "ollama_models", ollama_model)
        bad += ollama_logs(package, manifest)
        bad += antigravity_steps(package, manifest)
        bad += antigravity_conversations(package, manifest)
        bad += antigravity_history(package, manifest)
        bad += whole_files(package, manifest, "antigravity_step_outputs", step_output)
        bad += antigravity_logs(package, manifest)
        bad += whole_files(package, manifest, "antigravity_settings", antigravity_setting)
        bad += grok_build_transcripts(package, manifest)
        bad += whole_files(package, manifest, "grok_build_tool_outputs", grok_build_output)
        bad += grok_build_ai_code(package, manifest)
        bad += whole_files(package, manifest, "grok_build_workspaces", grok_build_workspace)
        bad += grok_build_state(package, manifest)
        bad += grok_build_other_keys(package, manifest)
        differences, counts = copilot_events(package, manifest)
        bad += differences
        bad += copilot_sessions(package, manifest, counts)
        bad += whole_files(package, manifest, "copilot_cli_checkpoints", copilot_checkpoint)
        bad += copilot_databases(package, manifest)
        bad += copilot_logs(package, manifest)
        # An artifact with entries for which nothing was compared has not
        # been found to agree, and is never said to have.
        unchecked = []
        for artifact in ARTIFACTS:
            state = manifest["artifacts"].get(artifact) or {}
            if (state.get("entries") or 0) > 0 and not COMPARED[artifact]:
                kept = any(s.get("package_path") for s in state.get("source_files", []))
                why = ("its sources have changed since they were collected" if CHANGED_SINCE[artifact]
                       else "nothing was compared" if kept or LIVE
                       else "the package did not keep its sources: collect with sources kept, or run this on "
                            "the machine they were collected from, with --live, to read them where they are")
                unchecked.append((artifact, state.get("entries"), why))
        for artifact, (read, recorded) in PARTLY.items():
            if COMPARED[artifact]:
                changed = CHANGED_SINCE[artifact]
                unchecked.append((artifact, manifest["artifacts"][artifact].get("entries"),
                                  f"only {read} of its {recorded} files could be read again"
                                  + (f" ({changed} have changed since they were collected)" if changed else "")))
    checked = sum(1 for artifact in ARTIFACTS if COMPARED[artifact])
    total = sum(COMPARED.values())
    if unchecked:
        print("\nNOT CHECKED:")
        for artifact, count, why in unchecked:
            print(f"  {artifact}: {count} entries; {why}")
    if bad:
        print(f"\n{bad} DIFFERENCE(S)")
    elif not total:
        print("\nNOTHING WAS COMPARED")
    elif unchecked:
        print(f"\n{checked} ARTIFACT(S) AGREE WITH THE FILES THEY WERE READ FROM ({total} comparisons); "
              f"{len(unchecked)} NOT CHECKED")
    else:
        print(f"\nEVERY ARTIFACT AGREES WITH THE FILES IT WAS READ FROM ({checked} artifacts, {total} comparisons)")
    return 1 if bad or unchecked or not total else 0


if __name__ == "__main__":
    sys.exit(main())
