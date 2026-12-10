"""Looks in a package's kept transcripts for the shapes four counting rules
could get wrong.

The summaries of Codex and Claude Code sessions count by rules that rest
on the shapes of file seen so far. This reads the transcripts a package
kept and says, for each rule, how often the shape that would break it is
there, and which versions of each tool wrote the files it read. It prints
counts, versions and the names of fields. It prints nothing a transcript
holds.

    py parity\\check_session_shapes.py <package.zip>

The package must have been collected with sources kept.

1. A Codex file with events for some commands and only calls for others:
   the summary takes the count of events where there is any, so the rest
   would go uncounted.
2. A Codex tool's output that states its exit code some way other than
   `Exit code: N` at its start or `metadata.exit_code` in JSON.
3. A Claude Code line counted as typed by a person that a program wrote.
4. A Claude Code reply in several lines whose count of tokens grows from
   line to line: the summary takes the first line's.
"""
import collections
import json
import re
import sys
import zipfile

import check_ai_tools as base


def kept(package, manifest, artifact):
    names = set(package.namelist())
    return [s for s in base.sources(manifest, artifact) if s.get("package_path") in names]


def versions(counter):
    return ", ".join(f"{version} ({files} file(s))" for version, files in sorted(counter.items())) or "none stated"


def mark(value):
    """A field's value where it is plainly one of a few fixed words, and
    otherwise only what kind of thing it is."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{name}: {mark(inner)}" for name, inner in sorted(value.items())) + "}"
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z_-]{0,29}", value):
        return value
    return type(value).__name__


# The notices Claude Code writes as the user when a request is stopped.
INTERRUPTED = re.compile(r"\[Request interrupted by user(?: for tool use)?\]")
MARKS = ("origin", "promptSource", "turnOrigin", "userType")


def codex(package, manifest):
    files = kept(package, manifest, "codex_events")
    by_version = collections.Counter()
    shapes = collections.Counter()
    short_of_calls = short_of_asked = 0
    outputs = collections.Counter()
    for source in files:
        raw = [line for _, line in base.stored_lines(package, source["package_path"]) if isinstance(line, dict)]
        found = [base.codex_expected(line) for line in raw]
        stated = {(line.get("payload") or {}).get("cli_version") for line in raw
                  if line.get("type") == "session_meta" and isinstance(line.get("payload"), dict)}
        for version in stated or {None}:
            by_version[str(version) if version else "not stated"] += 1
        ended = sum(1 for f in found if f["record"] == "event_msg" and f["kind"] == "exec_command_end")
        items = sum(1 for f in found if f["kind"] == "item_completed" and f["item_type"] == "CommandExecution")
        shells = {f["call_id"] for f in found if f["shell_call"]}
        answers = [f for f in found if f["kind"] == "function_call_output" and f["call_id"] in shells]
        answered = sum(1 for f in answers if f["exit_code"] is not None)
        shapes[("events" if ended else "") + ("+items" if items else "") + ("+calls" if answered else "")
               or "no commands"] += 1
        # Rule 1: events are there, and more commands ran than they count.
        if ended and max(items, answered) > ended:
            short_of_calls += 1
        asked = sum(1 for f in found if f["record"] == "event_msg" and f["kind"] == "user_message")
        asked_items = sum(1 for f in found if f["kind"] == "item_completed" and f["item_type"] == "UserMessage")
        if asked and asked_items > asked:
            short_of_asked += 1
        # Rule 2: how each shell call's answer states its exit code.
        for f in answers:
            output = f["output"] or ""
            if re.match(r"\s*Exit code:\s*-?\d+", output):
                outputs["`Exit code: N` at the start"] += 1
            elif f["exit_code"] is not None:
                outputs["JSON with metadata.exit_code"] += 1
            elif re.search(r"exit[ _-]?(code|status)", output[:400], re.IGNORECASE):
                outputs["NOT READ: speaks of an exit code in its first 400 characters"] += 1
            elif not output:
                outputs["no output"] += 1
            else:
                outputs["states none that can be seen"] += 1
    print(f"Codex: {len(files)} session file(s) kept; versions: {versions(by_version)}")
    print("  1. where the commands of a file are counted from:")
    for shape, count in sorted(shapes.items()):
        print(f"       {count:>6}  {shape}")
    print(f"     files with events that count fewer commands than its items or calls: {short_of_calls}")
    print(f"     files with events that count fewer requests than its items: {short_of_asked}")
    print("  2. how the answers to shell calls state an exit code:")
    for shape, count in sorted(outputs.items()):
        print(f"       {count:>6}  {shape}")
    if not outputs:
        print("            0  answers to shell calls")


def claude(package, manifest):
    files = kept(package, manifest, "claude_code_messages")
    by_version = collections.Counter()
    people = collections.Counter()
    fields = collections.Counter()
    tags = collections.Counter()
    marks = collections.defaultdict(collections.Counter)
    replies = collections.Counter()
    sums = collections.Counter()
    for source in files:
        helper = base.helper_file(source["original_path"])
        seen = set()
        lines_of = collections.defaultdict(list)
        for _, line in base.stored_lines(package, source["package_path"]):
            if not isinstance(line, dict):
                continue
            found = base.claude_expected(line, helper)
            if isinstance(found["version"], str):
                seen.add(found["version"])
            # Rule 3: lines counted as typed, and the marks of one a program wrote.
            if found["record"] == "user" and found["speaker"] == "human":
                text = (found["text"] or "").strip()
                people["counted as typed by a person"] += 1
                group = "the rest"
                if text.startswith("[") and text.endswith("]"):
                    people["  of them, the whole text in square brackets (a notice, as a rule)"] += 1
                    group = "in square brackets"
                    if INTERRUPTED.fullmatch(text):
                        people["    of those, the notice that a request was interrupted and nothing more"] += 1
                tag = base.lead_tag(text)
                if tag:
                    people["  of them, beginning with a tag the parser does not know as a program's"] += 1
                    group = "beginning with a tag"
                    # A tag's name only where it is plainly a name.
                    tags[tag if re.fullmatch(r"[a-z][a-z0-9_-]{1,39}", tag) else "(not plainly a name)"] += 1
                marks[group][", ".join(f"{name}={mark(line.get(name))}" for name in MARKS)] += 1
                fields[", ".join(sorted(name for name in line if name not in ("message",)))] += 1
            if found["record"] == "assistant" and found["speaker"] != "api_error" and found["request"]:
                lines_of[found["request"]].append(found["tokens"])
        for version in seen or {"not stated"}:
            by_version[version] += 1
        # Rule 4: the count of tokens on the lines of one reply.
        for tokens in lines_of.values():
            replies["replies"] += 1
            sums["by the first line (the rule)"] += tokens[0][1]
            sums["by the last line"] += tokens[-1][1]
            sums["by the largest line"] += max(t[1] for t in tokens)
            if len(tokens) > 1:
                replies["replies in several lines"] += 1
                if len({t[1] for t in tokens}) > 1:
                    replies["  of them, lines that differ in output tokens"] += 1
                if tokens[-1][1] > tokens[0][1]:
                    replies["  of them, the last line states more than the first"] += 1
                if len({t[0] for t in tokens}) > 1:
                    replies["  of them, lines that differ in input tokens"] += 1
    print(f"\nClaude Code: {len(files)} transcript(s) kept; versions: {versions(by_version)}")
    print("  3. lines written as the user:")
    for name in ("counted as typed by a person",
                 "  of them, the whole text in square brackets (a notice, as a rule)",
                 "    of those, the notice that a request was interrupted and nothing more",
                 "  of them, beginning with a tag the parser does not know as a program's"):
        print(f"       {people[name]:>6}  {name}")
    print("     the tags those lines begin with (names only; one seen once is not named):")
    for tag, count in tags.most_common():
        print(f"       {count:>6}  {tag if count > 1 or tag.startswith('(') else '(a tag seen once)'}")
    print("     what the lines of each kind say of where they came from:")
    for group in ("in square brackets", "beginning with a tag", "the rest"):
        for said, count in marks[group].most_common(6):
            print(f"       {count:>6}  {group}: {said}")
    print("     the fields those lines carry beside the message (names only), by how many lines:")
    for names, count in fields.most_common(8):
        print(f"       {count:>6}  {names}")
    print("  4. tokens on the lines of a reply:")
    for name in ("replies", "replies in several lines", "  of them, lines that differ in output tokens",
                 "  of them, the last line states more than the first", "  of them, lines that differ in input tokens"):
        print(f"       {replies[name]:>6}  {name}")
    for name in ("by the first line (the rule)", "by the last line", "by the largest line"):
        print(f"       output tokens summed {name}: {sums[name]}")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with zipfile.ZipFile(sys.argv[1]) as package:
        manifest = json.load(package.open("manifest.json"))
        codex(package, manifest)
        claude(package, manifest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
