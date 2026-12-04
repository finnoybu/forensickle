"""The Autopsy comparison, on a case and a package made up for the purpose."""
import io
import json
import sqlite3
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import run_autopsy  # noqa: E402


def case(tmp_path, artifacts, files=()):
    """An Autopsy case database holding `artifacts`: (kind, {attribute: value})."""
    path = tmp_path / "case" / "inner" / "autopsy.db"
    path.parent.mkdir(parents=True)
    # The empty database Autopsy leaves above a case made inside another.
    sqlite3.connect(tmp_path / "case" / "autopsy.db").close()
    db = sqlite3.connect(path)
    db.executescript(
        """create table blackboard_artifacts (artifact_id integer, artifact_type_id integer);
           create table blackboard_artifact_types (artifact_type_id integer, type_name text, display_name text);
           create table blackboard_attributes (artifact_id integer, attribute_type_id integer,
               value_type integer, value_text text, value_int64 integer);
           create table blackboard_attribute_types (attribute_type_id integer, type_name text);
           create table tsk_files (parent_path text, name text, sha256 text);"""
    )
    kinds, names = {}, {}
    for number, (kind, values) in enumerate(artifacts, 1):
        if kind not in kinds:
            kinds[kind] = len(kinds) + 1
            db.execute("insert into blackboard_artifact_types values (?,?,?)", (kinds[kind], kind, kind))
        db.execute("insert into blackboard_artifacts values (?,?)", (number, kinds[kind]))
        for name, value in values.items():
            if name not in names:
                names[name] = len(names) + 1
                db.execute("insert into blackboard_attribute_types values (?,?)", (names[name], "TSK_" + name))
            text = isinstance(value, str)
            db.execute(
                "insert into blackboard_attributes values (?,?,?,?,?)",
                (number, names[name], 0 if text else 5, value if text else None, None if text else value),
            )
    db.executemany("insert into tsk_files values (?,?,?)", files)
    db.commit()
    db.close()
    return tmp_path / "case"


def package(results, sources=()):
    """A package holding `results`: {artifact: [entries]}."""
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        manifest = {"agent_version": "0.3.1", "artifacts": {"registry_user": {"source_files": [
            {"package_path": path, "sha256": sha256} for path, sha256 in sources
        ]}}}
        z.writestr("manifest.json", json.dumps(manifest))
        for artifact, found in results.items():
            z.writestr(f"results/{artifact}.json", json.dumps({"entries": found}))
    data.seek(0)
    return zipfile.ZipFile(data)


def area(report, name):
    return next(a for a in report["areas"] if a["area"].startswith(name))


def test_what_autopsy_has_is_looked_for_in_the_package(tmp_path):
    folder = case(tmp_path, [
        ("TSK_DEVICE_ATTACHED", {"DEVICE_ID": "7&ABC&0&1", "DATETIME": 1700000000}),
        ("TSK_PROG_RUN", {"PROG_NAME": "VIEWER.EXE", "DATETIME": 1700000100, "COMMENT": "Prefetch File"}),
        ("TSK_PROG_RUN", {"PROG_NAME": "VIEWER.EXE", "DATETIME": 1700000050, "COMMENT": "Prefetch File"}),
        ("TSK_PROG_RUN", {"PROG_NAME": "\\Tools\\viewer.exe", "USER_NAME": "S-1-5-21-1-2-3-1001",
                          "DATETIME": 1700000000, "COMMENT": "Recently Executed according to Background Activity Moderator (BAM)"}),
        ("RA_SHELL_BAG", {"RA_SHELL_BAG_KEY": "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU\\0\\1\\"}),
        ("TSK_WEB_HISTORY", {"URL": "https://example.test/a", "DATETIME_ACCESSED": 1700000200, "PROG_NAME": "FireFox Analyzer"}),
        ("TSK_WEB_HISTORY", {"URL": "https://example.test/gone", "DATETIME_ACCESSED": 1700000300, "PROG_NAME": "FireFox Analyzer"}),
        ("TSK_INSTALLED_PROG", {"PROG_NAME": "Viewer v.2.1", "DATETIME": 1700000000}),
        ("TSK_INSTALLED_PROG", {"PROG_NAME": "AddressBook", "DATETIME": 1700000000}),
        ("TSK_INSTALLED_PROG", {"PROG_NAME": "Maps &apos;Bern&apos; v.3", "DATETIME": 1700000000}),
    ], files=[
        ("/LogicalFileSet1/sources/C/Users/ada/", "NTUSER.DAT", "AA11"),
        ("/LogicalFileSet1/sources/C/Users/ada/", "ntuser.dat.LOG1", "ffff"),
        ("/LogicalFileSet1/elsewhere/", "note.txt", "1234"),
    ])
    case_db, found = run_autopsy.open_case(folder)
    assert found.parent.name == "inner"
    report = run_autopsy.compare(case_db, package({
        "usb_devices": [{"instance_id": "7&abc&0&1"}, {"instance_id": "7&def&0&2"}],
        "prefetch": [{"executable_name": "VIEWER.EXE", "last_run": 1700000100999, "previous_runs": [1700000050000]}],
        "bam": [{"user_sid": "S-1-5-21-1-2-3-1001", "program": "\\Device\\HarddiskVolume3\\Tools\\viewer.exe",
                 "last_run": 1700003600000}],
        "shellbags": [{"key_path": "Software\\Microsoft\\Windows\\Shell\\BagMRU\\0\\1"},
                      {"key_path": "Software\\Microsoft\\Windows\\Shell\\BagMRU\\0\\1\\0"}],
        "firefox_history": [{"record": "visit", "url": "https://example.test/a", "visit_time": 1700000200500},
                            {"record": "download", "url": "https://example.test/gone", "visit_time": 1700000300000}],
        "installed_software": [{"display_name": "Viewer", "display_version": "2.1", "key_name": "{1}"},
                               {"display_name": "Maps 'Bern'", "display_version": "3", "key_name": "{2}"},
                               {"display_name": None, "display_version": None, "key_name": "AddressBook"}],
    }, sources=[("sources/C/Users/ada/NTUSER.DAT", "aa11"), ("sources/C/Users/ada/NTUSER.DAT.LOG1", "bbbb"),
                ("sources/C/Windows/x", "cccc")]))

    usb = area(report, "USB")
    assert (usb["autopsy"], usb["forensickle"], usb["both"], usb["forensickle_only"]) == (1, 2, 1, 1)
    assert usb["verdict"] == "AT PARITY"
    # Every run of a program, to the second.
    assert area(report, "Prefetch")["both"] == 2
    # The same program for the same account, with a later time in the package.
    bam = area(report, "BAM")
    assert bam["verdict"] == "AT PARITY"
    assert bam["notes"][0] == "last run: 0 the same to the second, 1 later in the package, 0 earlier"
    assert area(report, "Shellbags")["forensickle_only"] == 1
    # A visit Autopsy has and the package does not is what counts against it.
    firefox = area(report, "Firefox")
    assert firefox["verdict"] == "BELOW PAR"
    assert firefox["autopsy_only"] == ["('https://example.test/gone', 1700000300)"]
    # A program with no name of its own is matched by its key, as Autopsy names it.
    assert area(report, "Installed")["verdict"] == "AT PARITY"
    assert report["hashes"] == {
        "sources_in_package": 3, "seen_by_autopsy": 2, "same_sha256": 1,
        "different_sha256": 1, "not_hashed_by_autopsy": 0,
    }


def test_an_area_autopsy_says_nothing_of_is_not_compared(tmp_path):
    case_db, _ = run_autopsy.open_case(case(tmp_path, []))
    report = run_autopsy.compare(case_db, package({"usb_devices": [{"instance_id": "7&abc&0&1"}]}))
    assert all(a["verdict"].startswith("NOT COMPARED") for a in report["areas"])
