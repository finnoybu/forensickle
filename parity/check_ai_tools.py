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

    py parity\\check_ai_tools.py <package.zip> [--totals]

The package must have been collected with sources kept.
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
             "claude_code_connector_logs",
             "ollama_messages", "ollama_settings", "ollama_history", "ollama_models", "ollama_logs")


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


def transcript_session(path):
    """(the folder everything is kept in, the session) of a transcript."""
    if not plain(path).endswith(".jsonl"):
        return None
    root, parts = parts_after(path, "projects")
    if len(parts) == 2:
        return root, parts[1].rsplit(".", 1)[0].lower()
    return (root, parts[1].lower()) if len(parts) > 2 else None


def seconds_or_ms(value):
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        return None
    return value if value >= 100_000_000_000 else value * 1000


def database_rows(package, manifest, artifact, table, extra=()):
    """For each kept database of an artifact: (where it was, its rows of a
    table by column name, the rows of each other table asked for), read by
    SQLite itself with the log kept beside the database."""
    names = set(package.namelist())
    kept = {plain(s["original_path"]): s for s in sources(manifest, artifact)}
    for source in kept.values():
        path = source["original_path"]
        if plain(path).endswith(("-wal", "-shm", "-journal")) or source.get("package_path") not in names:
            continue
        with tempfile.TemporaryDirectory() as work:
            with open(os.path.join(work, "d.sqlite"), "wb") as out:
                out.write(package.read(source["package_path"]))
            log = kept.get(plain(path) + "-wal")
            if log and log.get("package_path") in names:
                with open(os.path.join(work, "d.sqlite-wal"), "wb") as out:
                    out.write(package.read(log["package_path"]))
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
                tally.check(column, entry.get(column), text_of(row.get(column)), place)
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
        root, parts = parts_after(path, "projects")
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
    tally = Tally(artifact)
    ours = {plain(e.get("source")): e for e in entries(package, artifact)}
    tally.check("entries", len(ours), len(recorded), "the count")
    for source, held in kept_files(package, manifest, artifact):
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


def memory_note(tally, entry, source, held, place):
    words = hashed_text(tally, entry, source, held, place)
    tally.check("front_matter", entry.get("front_matter"), head_of(words) if words is not None else None, place)
    _, parts = parts_after(source["original_path"], "projects")
    tally.check("project", entry.get("project"), parts[0] if parts else None, place)
    lowered = [p.lower() for p in parts]
    tally.check("name", entry.get("name"), "\\".join(parts[lowered.index("memory") + 1:]), place)


def helper_file_entry(tally, entry, source, held, place):
    _, parts = parts_after(source["original_path"], "projects")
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


def settings_files(package, manifest):
    recorded = {plain(s["original_path"]): s for s in sources(manifest, "claude_code_settings_files")}
    if not recorded:
        return 0
    tally, names = Tally("claude_code_settings_files"), set(package.namelist())
    ours = entries(package, "claude_code_settings_files")
    tally.check("entries", len(ours), len(recorded), "the count")
    for entry in ours:
        source, place = recorded.get(plain(entry.get("source")), {}), short(entry.get("source") or "")
        tally.check("sha256 is the manifest's", entry.get("sha256"), source.get("sha256"), place)
        tally.check("file is not in the package", source.get("package_path") in names, False, place)
        allowed = {"source", "username", "user_sid", "kind", "name", "backup_time", "size", "created", "modified",
                   "accessed", "changed", "sha256", "error"}
        tally.check("nothing of the file is given", set(entry) <= allowed, True, place)
    return tally.report()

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
SESSION_NOT_GIVEN = ("coworkSyspromptMap", "spVariantPrompts", "memoryGuidelinesTemplate",
                     "systemPromptRendererAppends", "orgCliExecPolicies")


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
    servers = said.get("remoteMcpServersConfig")
    want = [{"name": s.get("name"), "url": s.get("url"), "uuid": s.get("uuid"),
             "tools": len(s["tools"]) if isinstance(s.get("tools"), list) else None}
            for s in servers] if isinstance(servers, list) else None
    tally.check("mcp_servers", entry.get("mcp_servers"), want, place)
    tools = said.get("enabledMcpTools")
    want = sorted(k for k, v in tools.items() if v is True) if isinstance(tools, dict) else None
    tally.check("enabled_tools", sorted(entry.get("enabled_tools") or []) or None, want or None, place)
    prompt = said.get("systemPrompt")
    if isinstance(prompt, str):
        raw = prompt.encode("utf-8")
        tally.check("system_prompt_length", entry.get("system_prompt_length"), len(raw), place)
        tally.check("system_prompt_sha256", entry.get("system_prompt_sha256"), hashlib.sha256(raw).hexdigest(), place)
    tally.check("not_given", entry.get("not_given"), [n for n in SESSION_NOT_GIVEN if n in said] or None, place)
    named = set(SESSION_AS_STORED) | set(SESSION_NOT_GIVEN) | {
        "createdAt", "lastActivityAt", "remoteMcpServersConfig", "enabledMcpTools", "systemPrompt"}
    tally.check("other", entry.get("other"), {k: v for k, v in said.items() if k not in named} or None, place)
    given = json.dumps(entry)
    tally.check("the instructions are not given", isinstance(prompt, str) and len(prompt) > 200 and prompt in given,
                False, place)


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
    for source, held in kept_files(package, manifest, "claude_desktop_scheduled_tasks"):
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
    stamp = int(found.group(2)) if found and found.group(2) and int(found.group(2)) >= 100_000_000_000 else None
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

WRITTEN = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|z|[+-]\d\d:?\d\d)?$")


def stored_millis(value):
    """A time a database holds as text with its zone, or as a count of
    seconds or milliseconds, as UTC milliseconds."""
    if isinstance(value, int) and not isinstance(value, bool):
        return None if value <= 0 else value if value >= 100_000_000_000 else value * 1000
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
    if zone and zone not in "Zz":
        digits = zone[1:].replace(":", "")
        moved = (int(digits[:2]) * 60 + int(digits[2:])) * (1 if zone[0] == "+" else -1)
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
        bad += settings_files(package, manifest)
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
    print("\nEVERY ARTIFACT AGREES WITH THE FILES IT WAS READ FROM" if not bad else f"\n{bad} DIFFERENCE(S)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
