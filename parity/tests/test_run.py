"""The side-by-side run: what it counts as a success, and what it does not."""
from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import run as runner  # noqa: E402


def package(folder: Path, artifacts: dict, files: dict | None = None, manifest=True) -> Path:
    """A made-up package: a manifest that lists `artifacts`, and `files`."""
    path = folder / "forensickle_made_up.zip"
    with zipfile.ZipFile(path, "w") as held:
        if manifest:
            held.writestr("manifest.json", json.dumps({"artifacts": artifacts}))
        for name, content in (files or {}).items():
            held.writestr(name, content if isinstance(content, (str, bytes)) else json.dumps(content))
    return path


def test_a_result_with_entries_is_read(tmp_path):
    made = package(tmp_path, {"widgets": {"status": "parsed", "entries": 2}},
                   {"results/widgets.json": {"entries": [{"id": 1}, {"id": 2}]}})
    assert runner.read_ours(made, "widgets") == [{"id": 1}, {"id": 2}]


def test_an_artifact_the_package_says_had_no_sources_is_empty_and_not_unreadable(tmp_path):
    made = package(tmp_path, {"widgets": {"status": "no_sources", "entries": None}})
    assert runner.read_ours(made, "widgets") == []
    # So is a result that holds no entries.
    made = package(tmp_path, {"widgets": {"status": "parsed", "entries": 0}},
                   {"results/widgets.json": {"entries": []}})
    assert runner.read_ours(made, "widgets") == []


@pytest.mark.parametrize("artifacts, files, said", [
    # Not json at all.
    ({"widgets": {"status": "parsed", "entries": 2}}, {"results/widgets.json": "{not json"}, "cannot be read"),
    # Json, and not a result.
    ({"widgets": {"status": "parsed", "entries": 2}}, {"results/widgets.json": {"entries": "two"}}, "cannot be read"),
    # Entries counted, and no result to hold them.
    ({"widgets": {"status": "parsed", "entries": 2}}, {}, "has no result"),
    # Entries said to be in a file that is not there.
    ({"widgets": {"status": "parsed", "entries": 2}},
     {"results/widgets.json": {"entries": [], "entries_files": ["results/widgets.1.jsonl"]}}, "cannot be read"),
    # The agent failed on it.
    ({"widgets": {"status": "error", "messages": ["it fell over"]}}, {}, "it fell over"),
    # macOS kept every source of it.
    ({"widgets": {"status": "kept_by_macos", "messages": ["macOS keeps it"]}}, {}, "macOS keeps it"),
    # The package does not know of it.
    ({"gadgets": {"status": "parsed", "entries": 1}}, {}, "does not list"),
])
def test_a_result_that_cannot_be_read_is_not_an_empty_one(tmp_path, artifacts, files, said):
    made = package(tmp_path, artifacts, files)
    with pytest.raises(runner.Unreadable) as raised:
        runner.read_ours(made, "widgets")
    assert said in str(raised.value)


def test_a_package_that_cannot_be_read_is_not_an_empty_one(tmp_path):
    with pytest.raises(runner.Unreadable):
        runner.read_ours(package(tmp_path, {}, manifest=False), "widgets")
    broken = tmp_path / "broken.zip"
    broken.write_bytes(b"not a zip")
    with pytest.raises(runner.Unreadable):
        runner.read_ours(broken, "widgets")
    with pytest.raises(runner.Unreadable):
        runner.read_ours(tmp_path / "absent.zip", "widgets")


EMPTY = f"{runner.NOTHING}: neither tool found a record on this machine"


def test_a_run_in_which_everything_is_at_parity_succeeds():
    lines, code = runner.summary({"widgets": runner.AT_PARITY, "gadgets": runner.AT_PARITY}, set())
    assert code == 0
    assert "2 at parity" in lines[-1]
    assert not any("NOT A SUCCESS" in line for line in lines)


def test_a_run_with_an_empty_artifact_does_not_succeed_unless_it_is_allowed_by_name():
    results = {"widgets": runner.AT_PARITY, "gadgets": EMPTY}
    lines, code = runner.summary(results, set())
    assert code == 1
    assert "1 nothing to compare" in "\n".join(lines)
    assert lines[-1] == "NOT A SUCCESS: 1 of 2 did not pass (gadgets)"

    lines, code = runner.summary(results, {"gadgets"})
    assert code == 0
    assert any(line.startswith("gadgets") and line.endswith("(allowed by name)") for line in lines)
    # It is still counted as not compared, and not as parity.
    assert "1 at parity" in "\n".join(lines) and "1 nothing to compare" in "\n".join(lines)

    # Allowing another artifact allows nothing here, and is remarked on.
    lines, code = runner.summary(results, {"widgets"})
    assert code == 1
    assert "allowed to be empty and was not: widgets" in lines


def test_allowing_an_artifact_allows_each_of_its_tables_and_nothing_else():
    results = {"gadgets.small": EMPTY, "gadgets.large": EMPTY, "widgets": runner.AT_PARITY}
    assert runner.summary(results, {"gadgets"})[1] == 0
    assert runner.summary(results, {"gadgets.small"})[1] == 1
    # Being allowed to be empty does not excuse a difference.
    results = {"gadgets": "BELOW PAR: Path: 1 of 3 values differ"}
    assert runner.summary(results, {"gadgets"})[1] == 1


def test_a_run_with_a_result_that_did_not_load_fails_whatever_is_allowed():
    results = {"widgets": runner.AT_PARITY, "gadgets": f"{runner.NOT_LOADED}: its result cannot be read"}
    for allowed in (set(), {"gadgets"}):
        lines, code = runner.summary(results, allowed)
        assert code == 1
        assert "1 result not loaded" in "\n".join(lines)
        assert lines[-1] == "NOT A SUCCESS: 1 of 2 did not pass (gadgets)"


def test_a_run_that_compared_nothing_does_not_succeed():
    lines, code = runner.summary({}, set())
    assert code == 1
    assert lines[-1] == "NOT A SUCCESS: nothing was compared"
    assert runner.summary({"widgets": "NOT COMPARED: the reference produced nothing"}, set())[1] == 1
