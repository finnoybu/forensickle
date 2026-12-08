"""The checkers that stand in for a second tool: each must be able to fail.

A checker that cannot fail proves nothing by passing. For each of the four
there is a small made-up input that passes, the same input with one
difference planted that must not, and an input with nothing in it, which
must not be reported as a pass either.
"""
from __future__ import annotations

import collections
import hashlib
import json
import sqlite3
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_ai_tools  # noqa: E402
import check_event_labels  # noqa: E402
import check_package  # noqa: E402
import check_sqlite_reader  # noqa: E402


def write_package(path: Path, manifest: dict, files: dict) -> Path:
    with zipfile.ZipFile(path, "w") as held:
        held.writestr("manifest.json", json.dumps(manifest))
        for name, content in files.items():
            held.writestr(name, content if isinstance(content, (str, bytes)) else json.dumps(content))
    return path


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


# --- check_package: a package against its own manifest ---------------------

HOSTS = b"192.0.2.7 printer.example.com\n"
LINES = b'{"id": 1}\n{"id": 2}\n{"id": 3}\n'


def whole_package(tmp_path, kept=HOSTS, recorded_hash=None, entry_count=3, lines=LINES):
    manifest = {"artifacts": {
        "hosts_file": {
            "source_files": [{"original_path": "C:\\made-up\\hosts", "size": len(HOSTS),
                              "sha256": recorded_hash or sha256(HOSTS), "package_path": "sources/hosts"}],
            "result_path": "results/hosts_file.json",
        },
        "widgets": {"source_files": [], "result_path": "results/widgets.json"},
    }}
    return write_package(tmp_path / "package.zip", manifest, {
        "sources/hosts": kept,
        "results/hosts_file.json": {"entries": [{"address": "192.0.2.7"}]},
        "results/widgets.json": {"entries": [], "entries_files": ["results/widgets.1.jsonl"],
                                 "entry_count": entry_count},
        "results/widgets.1.jsonl": lines,
    })


def test_a_package_that_is_what_its_manifest_says_passes(tmp_path, capsys):
    assert check_package.check(whole_package(tmp_path))
    said = capsys.readouterr().out
    assert "1 kept sources hashed, 3 lines of entries counted" in said
    assert "the package agrees with its manifest" in said


def test_a_kept_source_that_is_not_what_was_read_fails(tmp_path, capsys):
    # One byte of the kept file changed.
    assert not check_package.check(whole_package(tmp_path, kept=HOSTS.replace(b"7", b"8")))
    assert "sources/hosts is not what was read from the endpoint" in capsys.readouterr().out
    # The same bytes, and a byte more than the manifest's size.
    assert not check_package.check(whole_package(tmp_path, kept=HOSTS + b"\n"))


def test_a_count_of_entries_off_by_one_fails(tmp_path, capsys):
    assert not check_package.check(whole_package(tmp_path, entry_count=4))
    assert "widgets: 3 lines of entries, 4 recorded" in capsys.readouterr().out
    # A line gone from the file.
    assert not check_package.check(whole_package(tmp_path, lines=b'{"id": 1}\n{"id": 2}\n'))


def test_a_kept_source_missing_from_the_package_fails(tmp_path):
    made = whole_package(tmp_path)
    with zipfile.ZipFile(made) as held:
        manifest = json.loads(held.read("manifest.json"))
    manifest["artifacts"]["hosts_file"]["source_files"][0]["package_path"] = "sources/gone"
    again = write_package(tmp_path / "again.zip", manifest, {
        "results/hosts_file.json": {"entries": []},
        "results/widgets.json": {"entries": []},
    })
    assert not check_package.check(again)


def test_a_package_with_nothing_to_check_is_not_a_pass(tmp_path, capsys):
    empty = write_package(tmp_path / "empty.zip", {"artifacts": {}}, {})
    assert not check_package.check(empty)
    assert "NOTHING WAS CHECKED" in capsys.readouterr().out
    # Artifacts, and none with a kept source or entries in a file of lines.
    bare = write_package(tmp_path / "bare.zip",
                         {"artifacts": {"widgets": {"source_files": [], "result_path": None}}}, {})
    assert not check_package.check(bare)


# --- check_event_labels: the event definitions against real events ---------

DEFINITIONS = {"events": [
    {"channel": "Security", "id": 4624, "label": "A sign-in",
     "subject": "{TargetUserName}", "remote_host": "{IpAddress}", "summary": "{TargetUserName} signed in"},
    {"channel": "System", "id": 7045, "label": "A service was installed", "summary": "{ServiceName} was installed"},
]}
EVENTS = [
    {"channel": "Security", "event_id": 4624, "provider": "Made-Up-Auditing",
     "data": {"EventData": {"TargetUserName": "ada", "IpAddress": "192.0.2.7"}}},
    {"channel": "Security", "event_id": 4624, "provider": "Made-Up-Auditing",
     "data": {"EventData": {"TargetUserName": "grace", "IpAddress": "-"}}},
    {"channel": "Application", "event_id": 1000, "provider": "Made-Up", "data": {}},
]


def events_package(tmp_path, events):
    lines = "".join(json.dumps(event) + "\n" for event in events)
    return write_package(tmp_path / "events.zip", {"artifacts": {}}, {"results/event_logs.1.jsonl": lines})


def test_definitions_whose_names_are_all_filled_pass(tmp_path, capsys):
    assert check_event_labels.check(events_package(tmp_path, EVENTS), DEFINITIONS) == 0
    said = capsys.readouterr().out
    assert "3 events, 2 with a definition" in said
    assert "every name a definition uses was filled by at least one event" in said


def test_a_definition_that_names_a_value_no_event_has_fails(tmp_path, capsys):
    # One letter of one name changed.
    misspelt = json.loads(json.dumps(DEFINITIONS))
    misspelt["events"][0]["remote_host"] = "{IpAdress}"
    assert check_event_labels.check(events_package(tmp_path, EVENTS), misspelt) == 1
    said = capsys.readouterr().out
    assert "never filled: IpAdress" in said
    assert "1 definition(s) name a value no event of theirs had" in said


def test_a_value_every_event_leaves_empty_fails(tmp_path):
    # The value is there and never holds anything.
    events = [dict(event) for event in EVENTS]
    events[0] = dict(EVENTS[0], data={"EventData": {"TargetUserName": "ada", "IpAddress": "-"}})
    assert check_event_labels.check(events_package(tmp_path, events), DEFINITIONS) == 1


def test_events_none_of_which_has_a_definition_are_not_a_pass(tmp_path, capsys):
    assert check_event_labels.check(events_package(tmp_path, EVENTS[2:]), DEFINITIONS) == 1
    assert "NOTHING WAS CHECKED" in capsys.readouterr().out
    # No events at all, and no event log results at all.
    assert check_event_labels.check(events_package(tmp_path, []), DEFINITIONS) == 1
    bare = write_package(tmp_path / "bare.zip", {"artifacts": {}}, {})
    assert check_event_labels.check(bare, DEFINITIONS) == 1


# --- check_sqlite_reader: the agent's reader against SQLite itself ---------

def made_database(tmp_path) -> str:
    path = str(tmp_path / "made.sqlite")
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE widgets (id INTEGER PRIMARY KEY, name TEXT, weight REAL, picture BLOB)")
    db.executemany("INSERT INTO widgets VALUES (?, ?, ?, ?)",
                   [(1, "cog", 1.5, b"\x00\xff"), (2, "gear", 2.0, None), (3, None, 0.25, b"")])
    db.commit()
    db.close()
    return path


def as_the_reader_gives(path, tmp_path) -> dict:
    """What the agent's reader would write out for a database it reads
    rightly, made here from SQLite's own reading so that the test does not
    build the agent. A test then changes it to plant a misreading."""
    theirs = check_sqlite_reader.sqlite_rows(path, str(tmp_path))
    return {name: {"columns": list(table["columns"]), "keyed": not table["without"],
                   "rows": [(number, list(values)) for number, values in table["rows"]], "stopped": None}
            for name, table in theirs.items() if "error" not in table}


def checked(monkeypatch, tmp_path, path, reading):
    monkeypatch.setattr(check_sqlite_reader, "reader_rows", lambda _: (reading, None))
    return check_sqlite_reader.check(path, str(tmp_path), False)


def test_a_reading_that_is_sqlites_own_passes(monkeypatch, tmp_path):
    path = made_database(tmp_path)
    tables, rows, values, faults, _ = checked(monkeypatch, tmp_path, path, as_the_reader_gives(path, tmp_path))
    assert (tables, rows, values, faults) == (1, 3, 12, [])


def test_a_value_the_reader_read_wrongly_fails(monkeypatch, tmp_path):
    path = made_database(tmp_path)
    # The columns are id, name, weight, picture.
    reading = as_the_reader_gives(path, tmp_path)
    reading["widgets"]["rows"][0][1][1] = "cag"
    faults = checked(monkeypatch, tmp_path, path, reading)[3]
    assert faults == ["widgets.name: 1 values differ"]
    # An empty value read where there is none is a difference too.
    reading = as_the_reader_gives(path, tmp_path)
    reading["widgets"]["rows"][2][1][1] = ""
    assert checked(monkeypatch, tmp_path, path, reading)[3] == ["widgets.name: 1 values differ"]


def test_a_missing_row_and_a_row_too_many_fail(monkeypatch, tmp_path):
    path = made_database(tmp_path)
    reading = as_the_reader_gives(path, tmp_path)
    del reading["widgets"]["rows"][1]
    assert checked(monkeypatch, tmp_path, path, reading)[3] == [
        "widgets: 1 rows SQLite has are not read; 0 read are not SQLite's"]
    reading = as_the_reader_gives(path, tmp_path)
    reading["widgets"]["rows"].append((9, [9, "spare", {"real": "1.0"}, None]))
    assert checked(monkeypatch, tmp_path, path, reading)[3] == [
        "widgets: 0 rows SQLite has are not read; 1 read are not SQLite's"]


def test_a_missing_table_a_missing_column_and_a_reader_that_stopped_fail(monkeypatch, tmp_path):
    path = made_database(tmp_path)
    assert checked(monkeypatch, tmp_path, path, {})[3] == ["widgets: the reader does not list this table"]
    reading = as_the_reader_gives(path, tmp_path)
    reading["widgets"]["columns"].remove("picture")
    assert "columns differ" in checked(monkeypatch, tmp_path, path, reading)[3][0]
    reading = as_the_reader_gives(path, tmp_path)
    reading["widgets"]["stopped"] = "a page could not be read"
    assert checked(monkeypatch, tmp_path, path, reading)[3] == ["widgets: the reader stopped: a page could not be read"]


def test_a_reader_that_does_not_open_the_database_fails(monkeypatch, tmp_path):
    path = made_database(tmp_path)
    monkeypatch.setattr(check_sqlite_reader, "reader_rows", lambda _: (None, ["it would not open"]))
    tables, _, values, faults, _ = check_sqlite_reader.check(path, str(tmp_path), False)
    assert (tables, values) == (0, 0) and "the reader did not open it" in faults[0]


def run_sqlite_main(monkeypatch, tmp_path, path, reading):
    monkeypatch.setattr(check_sqlite_reader, "reader_rows", lambda _: (reading, None))
    monkeypatch.setattr(sys, "argv", ["check_sqlite_reader.py", path])
    return check_sqlite_reader.main()


def test_the_run_ends_in_success_only_when_something_was_compared_and_agreed(monkeypatch, tmp_path, capsys):
    path = made_database(tmp_path)
    assert run_sqlite_main(monkeypatch, tmp_path, path, as_the_reader_gives(path, tmp_path)) == 0
    reading = as_the_reader_gives(path, tmp_path)
    reading["widgets"]["rows"][0][1][2] = {"real": "9.5"}
    assert run_sqlite_main(monkeypatch, tmp_path, path, reading) == 1
    capsys.readouterr()

    # A database with no table, and one whose only table has no rows: no
    # value was compared, and that is not agreement.
    for name, setup in (("no_table.sqlite", "PRAGMA user_version = 1"),
                        ("no_rows.sqlite", "CREATE TABLE widgets (id INTEGER PRIMARY KEY, name TEXT)")):
        empty = str(tmp_path / name)
        db = sqlite3.connect(empty)
        db.execute(setup)
        db.commit()
        db.close()
        assert run_sqlite_main(monkeypatch, tmp_path, empty, as_the_reader_gives(empty, tmp_path)) == 1
        assert "0 values compared" in capsys.readouterr().out


# --- check_ai_tools: the AI tool artifacts against their own files ---------

HISTORY = "C:\\Users\\ada\\.codex\\history.jsonl"
PLAN = "C:\\Users\\ada\\.claude\\plans\\made-up-plan.md"
ASKED = [{"session_id": "s-1", "ts": 1_700_000_000, "text": "add a page"},
         {"session_id": "s-1", "ts": 1_700_000_060, "text": "and a test for it"}]
PLAN_WORDS = "# A plan\n\nFirst the page, then the test.\n".encode()


def ai_package(tmp_path, history_entries=None, plan_entry=None, asked=ASKED):
    """A package with two of the artifacts: one with an entry to each line
    of a file, one with an entry to each file."""
    history = ("".join(json.dumps(line) + "\n" for line in asked)).encode()
    if history_entries is None:
        history_entries = [{"source": HISTORY, "line": number, "text": line["text"],
                            "timestamp": line["ts"] * 1000, "session_id": line["session_id"]}
                           for number, line in enumerate(asked, 1)]
    if plan_entry is None:
        plan_entry = {"source": PLAN, "sha256": sha256(PLAN_WORDS), "size": len(PLAN_WORDS),
                      "text": PLAN_WORDS.decode()}
    manifest = {"artifacts": {
        "codex_history": {"status": "parsed_and_collected", "entries": len(history_entries), "source_files": [
            {"original_path": HISTORY, "sha256": sha256(history), "size": len(history),
             "package_path": "sources/history.jsonl"}]},
        "claude_code_plans": {"status": "parsed_and_collected", "entries": 1, "source_files": [
            {"original_path": PLAN, "sha256": sha256(PLAN_WORDS), "size": len(PLAN_WORDS),
             "package_path": "sources/plan.md"}]},
    }}
    return write_package(tmp_path / "ai.zip", manifest, {
        "sources/history.jsonl": history,
        "sources/plan.md": PLAN_WORDS,
        "results/codex_history.json": {"entries": history_entries},
        "results/claude_code_plans.json": {"entries": [plan_entry]},
    })


@pytest.fixture
def run_ai(monkeypatch, capsys):
    def run(package):
        # What the checker has counted is kept for the whole of a run.
        monkeypatch.setattr(check_ai_tools, "COMPARED", collections.Counter())
        monkeypatch.setattr(check_ai_tools, "CHANGED_SINCE", collections.Counter())
        monkeypatch.setattr(check_ai_tools, "PARTLY", {})
        monkeypatch.setattr(sys, "argv", ["check_ai_tools.py", str(package)])
        code = check_ai_tools.main()
        return code, capsys.readouterr().out
    return run


def test_entries_that_are_what_the_files_hold_pass(tmp_path, run_ai):
    code, said = run_ai(ai_package(tmp_path))
    assert code == 0, said
    assert "EVERY ARTIFACT AGREES WITH THE FILES IT WAS READ FROM (2 artifacts" in said


def test_an_entry_with_a_changed_value_fails(tmp_path, run_ai):
    entries = [{"source": HISTORY, "line": 1, "text": "add a page", "timestamp": 1_700_000_000_000,
                "session_id": "s-1"},
               {"source": HISTORY, "line": 2, "text": "and a test for it", "timestamp": 1_700_000_060_001,
                "session_id": "s-1"}]
    code, said = run_ai(ai_package(tmp_path, history_entries=entries))
    assert code == 1
    assert "codex_history: DIFFERS" in said and "1 DIFFERENCE(S)" in said
    # The other artifact is still found to agree.
    assert "claude_code_plans: AGREES WITH THE FILES" in said


def test_a_missing_entry_and_an_entry_too_many_fail(tmp_path, run_ai):
    one = [{"source": HISTORY, "line": 1, "text": "add a page", "timestamp": 1_700_000_000_000,
            "session_id": "s-1"}]
    code, said = run_ai(ai_package(tmp_path, history_entries=one))
    assert code == 1 and "codex_history: DIFFERS" in said
    three = one + [dict(one[0], line=2, text="and a test for it", timestamp=1_700_000_060_000),
                   dict(one[0], line=3, text="made up", timestamp=1_700_000_120_000)]
    code, said = run_ai(ai_package(tmp_path, history_entries=three))
    assert code == 1 and "codex_history: DIFFERS" in said


def test_a_file_whose_entry_has_another_hash_size_or_words_fails(tmp_path, run_ai):
    right = {"source": PLAN, "sha256": sha256(PLAN_WORDS), "size": len(PLAN_WORDS), "text": PLAN_WORDS.decode()}
    for field, wrong in (("sha256", sha256(b"other")), ("size", len(PLAN_WORDS) + 1), ("text", "# Another plan\n")):
        code, said = run_ai(ai_package(tmp_path, plan_entry=dict(right, **{field: wrong})))
        assert code == 1, field
        assert "claude_code_plans: DIFFERS" in said


def test_a_package_with_nothing_to_compare_is_not_a_pass(tmp_path, run_ai):
    code, said = run_ai(write_package(tmp_path / "empty.zip", {"artifacts": {}}, {}))
    assert code == 1
    assert "NOTHING WAS COMPARED" in said


def test_entries_whose_sources_were_not_kept_are_not_said_to_agree(tmp_path, run_ai):
    made = ai_package(tmp_path)
    with zipfile.ZipFile(made) as held:
        manifest = json.loads(held.read("manifest.json"))
        results = {name: held.read(name) for name in held.namelist() if name.startswith("results/")}
    for outcome in manifest["artifacts"].values():
        for source in outcome["source_files"]:
            source["package_path"] = None
    code, said = run_ai(write_package(tmp_path / "unkept.zip", manifest, results))
    assert code == 1
    assert "NOT CHECKED" in said and "NOTHING WAS COMPARED" in said


def test_the_sizes_of_a_packages_sources_are_listed_largest_first(tmp_path):
    import source_sizes

    manifest = {"log": "collection.log", "artifacts": {
        "small": {"source_files": [{"original_path": "C:/made-up/a.dat", "size": 10}]},
        "large": {"source_files": [
            {"original_path": r"C:\made-up\b.dat", "size": 3 << 20},
            {"original_path": r"C:\made-up\c.dat", "size": 5 << 20},
        ]},
        "live": {"source_files": []},
    }}
    rows = source_sizes.sizes(manifest)
    assert [(row[3], row[4], row[2]) for row in rows] == [("large", "c.dat", 2), ("small", "a.dat", 1)]
    assert rows[0][0] == 5 << 20 and rows[0][1] == 8 << 20

    made = tmp_path / "made_up.zip"
    with zipfile.ZipFile(made, "w") as held:
        held.writestr("manifest.json", json.dumps(manifest))
        held.writestr("collection.log", "12:00:00 the most memory held at one time: 412.0 MB\ncollection finished\n")
    lines = source_sizes.report(made)
    assert "large (c.dat)" in lines[1] and "made-up" not in "\n".join(lines)
    assert lines[-1] == "most memory held at one time: 412.0 MB"
    assert source_sizes.peak("collection finished\n") is None
