"""The parity harness: it must find every way two collections can differ."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import compare as harness  # noqa: E402

MAPPING = {
    "artifact_id": "widgets",
    "references": {
        "ref": {
            "source": "Test.Widgets",
            "key": ["Id"],
            "fields": {"Id": "id", "Path": "path", "Owner": "user", "Hash.SHA256": "sha256", "Size": "size"},
            "compare": {"Id": "number", "Path": "path", "Owner": "account", "Size": "skip"},
        },
        "strict": {"key": ["Id"], "fields": {"Id": "id", "Signed": None}},
        "loose": {"key": ["Id"], "record_tolerance": 0.5, "value_tolerance": 0.5,
                  "fields": {"Id": "id", "Path": "path"}},
    },
}

OURS = [
    {"id": 1, "path": "C:\\Windows\\a.exe", "user": "NT AUTHORITY\\SYSTEM", "sha256": "AA", "size": 10},
    {"id": 2, "path": "C:\\Tools\\b.exe", "user": "analyst", "sha256": "bb", "size": 20},
    {"id": 3, "path": "C:\\Tools\\c.exe", "user": "analyst", "sha256": "cc", "size": 30},
]
THEIRS = [
    {"Id": "1", "Path": "c:/windows/A.EXE", "Owner": "SYSTEM", "Hash": {"SHA256": "aa"}, "Size": 999},
    {"Id": 2, "Path": "C:\\Tools\\b.exe", "Owner": "WORKSTATION\\analyst", "Hash": {"SHA256": "bb"}, "Size": 20},
    {"Id": 3, "Path": "C:\\Tools\\c.exe", "Owner": "WORKSTATION\\analyst", "Hash": {"SHA256": "cc"}, "Size": 30},
]


@pytest.fixture(autouse=True)
def mappings(tmp_path, monkeypatch):
    (tmp_path / "widgets.json").write_text(json.dumps(MAPPING), encoding="utf-8")
    monkeypatch.setattr(harness, "MAPPINGS", tmp_path)


def test_equivalent_collections_are_at_parity_despite_format_differences():
    report = harness.compare("widgets", "ref", OURS, THEIRS)
    assert report["at_parity"], report["reasons"]
    assert report["records"]["matched"] == 3
    assert report["values"]["Path"] == {"ours_field": "path", "mode": "path", "compared": 3, "equal": 3, "mismatches": []}
    assert report["values"]["Hash.SHA256"]["equal"] == 3, "nested reference fields are read"
    assert "Size" not in report["values"], "skipped fields are covered but not compared"
    assert "VERDICT  AT PARITY" in harness.render(report)


def test_a_field_the_reference_reports_and_we_do_not_is_a_gap():
    report = harness.compare("widgets", "strict", OURS, THEIRS)
    assert not report["at_parity"]
    assert report["fields"]["gaps"] == ["Signed"]
    assert "1 reference field(s) not reported" in report["reasons"]


def test_a_reference_column_missing_from_the_mapping_is_flagged():
    theirs = [dict(row, Signer="Contoso") for row in THEIRS]
    report = harness.compare("widgets", "ref", OURS, theirs)
    assert report["fields"]["unmapped_reference_columns"] == ["Signer"]
    assert not report["at_parity"]


def test_columns_a_tool_adds_about_itself_can_be_ignored(mappings, tmp_path, monkeypatch):
    mapping = json.loads(json.dumps(MAPPING))
    mapping["references"]["ref"]["ignore"] = ["_Source"]
    (tmp_path / "widgets.json").write_text(json.dumps(mapping), encoding="utf-8")
    theirs = [dict(row, _Source="Test.Widgets") for row in THEIRS]
    report = harness.compare("widgets", "ref", OURS, theirs)
    assert report["fields"]["unmapped_reference_columns"] == []
    assert report["at_parity"]


def test_a_mapping_that_reaches_two_levels_in_accounts_for_the_level_between(tmp_path):
    mapping = json.loads(json.dumps(MAPPING))
    ref = mapping["references"]["ref"]
    ref["fields"]["Hash.Extra.Catalog"] = "size"
    ref["compare"]["Hash.Extra.Catalog"] = "skip"
    (tmp_path / "widgets.json").write_text(json.dumps(mapping), encoding="utf-8")
    theirs = [dict(row, Hash=dict(row["Hash"], Extra={"Catalog": "x"})) for row in THEIRS]
    assert harness.compare("widgets", "ref", OURS, theirs)["fields"]["unmapped_reference_columns"] == []


def test_keys_inside_a_nested_column_must_all_be_accounted_for():
    theirs = [dict(row, Hash=dict(row["Hash"], SHA512="x")) for row in THEIRS]
    report = harness.compare("widgets", "ref", OURS, theirs)
    assert report["fields"]["unmapped_reference_columns"] == ["Hash.SHA512"]
    assert not report["at_parity"]


def test_a_record_the_reference_has_and_we_do_not_is_reported():
    theirs = THEIRS + [{"Id": 4, "Path": "C:\\evil.exe", "Owner": "analyst", "Hash": {"SHA256": "dd"}, "Size": 1}]
    report = harness.compare("widgets", "ref", OURS, theirs)
    assert report["records"]["only_theirs"] == 1
    assert report["records"]["sample_only_theirs"] == [[4.0]]
    assert "1 reference record(s) not found" in report["reasons"]
    assert "missing: [4.0]" in harness.render(report)


def test_extra_records_of_ours_do_not_cost_parity():
    report = harness.compare("widgets", "ref", OURS + [dict(OURS[0], id=9)], THEIRS)
    assert report["records"]["only_ours"] == 1
    assert report["at_parity"]


def test_a_differing_value_is_reported_with_both_sides():
    theirs = [dict(THEIRS[0]), dict(THEIRS[1], Hash={"SHA256": "ff"}), dict(THEIRS[2])]
    report = harness.compare("widgets", "ref", OURS, theirs)
    assert report["values"]["Hash.SHA256"]["equal"] == 2
    assert report["values"]["Hash.SHA256"]["mismatches"] == [{"key": [2.0], "ours": "bb", "theirs": "ff"}]
    assert "Hash.SHA256: 1 of 3 values differ" in report["reasons"]


def test_a_value_we_leave_empty_where_the_reference_has_one_is_a_mismatch():
    ours = [dict(OURS[0], user=None)] + OURS[1:]
    report = harness.compare("widgets", "ref", ours, THEIRS)
    assert report["values"]["Owner"]["equal"] == 2
    assert not report["at_parity"]


def test_repeated_rows_are_matched_as_many_times_as_they_occur():
    ours = [OURS[0], OURS[0], OURS[1]]
    theirs = [THEIRS[0], THEIRS[0], THEIRS[0], THEIRS[1]]
    report = harness.compare("widgets", "ref", ours, theirs)
    assert report["records"]["matched"] == 3
    assert report["records"]["only_theirs"] == 1


def test_tolerances_allow_for_state_that_changes_between_two_runs():
    theirs = [{"Id": 1, "Path": "C:\\Windows\\a.exe"}, {"Id": 2, "Path": "C:\\moved.exe"}, {"Id": 7, "Path": "x"}]
    report = harness.compare("widgets", "loose", OURS, theirs)
    assert report["records"]["only_theirs"] == 1 and report["values"]["Path"]["equal"] == 1
    assert report["at_parity"]


def test_a_mapping_that_points_at_a_field_we_do_not_emit_is_caught():
    ours = [{k: v for k, v in row.items() if k != "sha256"} for row in OURS]
    report = harness.compare("widgets", "ref", ours, THEIRS)
    assert report["fields"]["mapped_to_missing_field"] == ["Hash.SHA256 -> sha256"]
    assert not report["at_parity"]


def test_field_coverage_alone_can_be_reported_without_reference_data():
    report = harness.compare("widgets", "strict", [], [])
    assert report["records"] is None and not report["at_parity"]
    assert "RECORDS  not compared" in harness.render(report)


def test_reads_packages_and_every_reference_format(tmp_path):
    package = tmp_path / "p.zip"
    with zipfile.ZipFile(package, "w") as z:
        z.writestr("results/widgets.json", json.dumps({"schema_version": 2, "entries": OURS}))
    assert harness.load_ours(package, "widgets") == OURS
    with pytest.raises(harness.BadInput):
        harness.load_ours(package, "other")

    flat = [{"Id": r["Id"], "Path": r["Path"], "Owner": r["Owner"], "Hash.SHA256": r["Hash"]["SHA256"], "Size": r["Size"]}
            for r in THEIRS]
    (tmp_path / "t.json").write_text(json.dumps(THEIRS), encoding="utf-8")
    (tmp_path / "t.jsonl").write_text("\n".join(json.dumps(r) for r in THEIRS), encoding="utf-8")
    header = list(flat[0])
    (tmp_path / "t.csv").write_text(
        "\ufeff" + ",".join(header) + "\n" + "\n".join(",".join(str(r[h]) for h in header) for r in flat), encoding="utf-8")
    # Two result sets back to back, redirected by Windows PowerShell (UTF-16).
    (tmp_path / "t16.json").write_bytes(
        (json.dumps(THEIRS[:1]) + "\n" + json.dumps(THEIRS[1:])).encode("utf-16"))
    with pytest.raises(harness.BadInput):
        (tmp_path / "bad.json").write_text("Collecting artifact...", encoding="utf-8")
        harness.load_theirs(tmp_path / "bad.json")
    for name in ("t.json", "t.jsonl", "t.csv", "t16.json"):
        report = harness.compare("widgets", "ref", OURS, harness.load_theirs(tmp_path / name))
        assert report["at_parity"], (name, report["reasons"])


def test_command_line_exit_codes(tmp_path, capsys):
    package = tmp_path / "p.zip"
    with zipfile.ZipFile(package, "w") as z:
        z.writestr("results/widgets.json", json.dumps({"entries": OURS}))
    theirs = tmp_path / "t.json"
    theirs.write_text(json.dumps(THEIRS), encoding="utf-8")
    base = ["--artifact", "widgets", "--ours", str(package), "--theirs", str(theirs)]
    assert harness.main(base + ["--reference", "ref", "--json", str(tmp_path / "r.json")]) == 0
    assert json.loads((tmp_path / "r.json").read_text())["at_parity"] is True
    assert harness.main(base + ["--reference", "strict"]) == 1
    assert harness.main(base + ["--reference", "nope"]) == 2
    assert "has no mapping for 'nope'" in capsys.readouterr().err
    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")
    assert harness.main(["--artifact", "widgets", "--reference", "ref", "--ours", str(package), "--theirs", str(empty)]) == 2
    assert "holds no records" in capsys.readouterr().err


def test_timestamps_compare_across_forms_to_the_millisecond():
    ms = harness.epoch_ms
    assert ms("2026-11-11T20:33:35.4368421Z") == 1794429215436
    assert ms("2026-11-11T15:33:35.436-05:00") == 1794429215436
    assert ms("2026-11-11T20:33:35Z") == 1794429215000
    assert ms(1794429215436) == ms("1794429215436") == 1794429215436
    assert harness.normalise("2026-11-11T20:33:35.4368421Z", "time") == harness.normalise(1794429215436, "time")
    assert harness.normalise("2026-11-11T20:33:35.4368421Z", "time") != harness.normalise(1794429215000, "time")


def test_certificate_names_compare_by_content_not_rendering():
    n = lambda v: harness.normalise(v, "x500")
    windows = ('OID.1.3.6.1.4.1.311.60.2.1.3=US, OID.2.5.4.15=Private Organization, SERIALNUMBER=2803747, '
               'C=US, S=California, L=Calabasas, O="DTS, Inc.", CN="DTS, Inc."')
    velociraptor = ('UnknownOID=1.3.6.1.4.1.311.60.2.1.3, UnknownOID=2.5.4.15, SN=2803747, '
                    'C=US, ST=California, L=Calabasas, O=DTS, Inc., CN=DTS, Inc.')
    assert n(windows) == n(velociraptor)
    assert n("C=US, S=Washington, CN=Microsoft Windows") == n("C=US, ST=Washington, CN=Microsoft Windows")
    # Real differences still show.
    assert n("C=US, S=Washington, CN=Microsoft Windows") != n("C=US, ST=Washington, CN=Microsoft Corporation")
    assert n("C=US, S=Oregon, CN=X") != n("C=US, ST=Washington, CN=X")
    assert n("OID.2.5.4.15=A, CN=X") != n("UnknownOID=2.5.4.97, CN=X")
    # A value that merely contains "S=" is left alone.
    assert n("O=ACME S=1, CN=X") == "O=ACME S=1, CN=X"


def test_no_port_is_the_same_as_port_zero():
    n = lambda v: harness.normalise(v, "port")
    assert n(None) == n(0) == n("0") == n("")
    assert n(443) == n("443") != n(None)


def test_a_field_can_be_compared_only_where_both_tools_read_the_same_source(tmp_path):
    mapping = json.loads(json.dumps(MAPPING))
    ref = mapping["references"]["ref"]
    ref["fields"]["Source"] = "source"
    ref["compare"]["Source"] = "skip"
    ref["when_same"] = {"Hash.SHA256": "Source"}
    (tmp_path / "widgets.json").write_text(json.dumps(mapping), encoding="utf-8")
    ours = [dict(r, source=s) for r, s in zip(OURS, ["C:\\cat\\a.cat", None, "C:\\cat\\x.cat"])]
    theirs = [dict(THEIRS[0], Source="c:/cat/A.CAT"),
              dict(THEIRS[1], Source=""),
              dict(THEIRS[2], Source="C:\\cat\\y.cat", Hash={"SHA256": "different-signer"})]
    report = harness.compare("widgets", "ref", ours, theirs)
    value = report["values"]["Hash.SHA256"]
    assert (value["compared"], value["equal"], value["set_aside"]) == (2, 2, 1)
    assert report["at_parity"], report["reasons"]
    assert "1 not compared: Source differs" in harness.render(report)
    # Where the source is the same, a difference still counts.
    theirs[0]["Hash"] = {"SHA256": "zz"}
    assert not harness.compare("widgets", "ref", ours, theirs)["at_parity"]


def test_tcp_states_and_whole_second_times():
    n = harness.normalise
    assert n("ESTAB", "tcp_state") == n("ESTABLISHED", "tcp_state")
    assert n("LISTEN", "tcp_state") != n("ESTABLISHED", "tcp_state")
    assert n("NONE", "tcp_state") is None, "no state, as a UDP socket has"
    assert n("2026-11-11T20:33:53Z", "time_seconds") == n(1794429233015, "time_seconds")
    assert n("2026-11-11T20:33:53Z", "time_seconds") != n(1794429234015, "time_seconds")


def test_command_lines_compare_by_argument_and_trimmed_values_by_content():
    n = harness.normalise
    assert n("'C:\\Windows\\svchost.exe' -k RPCSS -p", "argv") == n("C:\\Windows\\svchost.exe -k RPCSS -p", "argv")
    assert n('"C:\\Program Files\\a.exe"  /x', "argv") == n("'C:\\Program Files\\a.exe' /x", "argv")
    assert n("a.exe /x", "argv") != n("a.exe /y", "argv")
    assert n("System Idle Process", "process_name") == n("[System Process]", "process_name")
    assert n("MemCompression", "process_name") == n("Memory Compression", "process_name")
    assert n("svchost.exe", "process_name") != n("System", "process_name")
    assert n("git add . ", "stripped") == n("git add .", "stripped")
    assert n("git add .", "stripped") != n("git add ..", "stripped")


def test_records_wrapped_under_a_name_are_unwrapped(tmp_path):
    path = tmp_path / "script_output.txt"
    path.write_text(json.dumps({"widgets": {"parse_time": 1, "data": {"entries": [{"Id": 1}, {"Id": 2}]}}}))
    assert harness.load_theirs(path) == [{"Id": 1}, {"Id": 2}]
    path.write_text(json.dumps({"widgets": {"parse_time": 1, "data": {"entries": []}}}))
    assert harness.load_theirs(path) == []


def test_serial_numbers_compare_as_numbers():
    n = lambda v: harness.normalise(v, "serial")
    assert n("0b50cf246b263efd85a729315158f3ff") == n("b50cf246b263efd85a729315158f3ff")
    assert n("3300000016A1") == n("3300000016a1")
    assert n("3300000016a1") != n("3300000017d4")


SHIPPED = Path(__file__).resolve().parent.parent / "mappings"


@pytest.mark.parametrize("path", sorted(SHIPPED.glob("*.json")), ids=lambda p: p.stem)
def test_shipped_mappings_are_well_formed(path, monkeypatch):
    monkeypatch.setattr(harness, "MAPPINGS", SHIPPED)
    mapping = json.loads(path.read_text(encoding="utf-8"))
    assert mapping["artifact_id"] == path.stem
    for name, ref in mapping["references"].items():
        harness.load_mapping(path.stem, name)
        assert all(ref["fields"].get(k) for k in ref["key"]), f"{name}: key fields must be mapped"
        assert set(ref.get("compare", {})) <= set(ref["fields"]), f"{name}: compare names an unknown field"


@pytest.mark.skipif("FORENSICKLE_AGENT_BIN" not in os.environ, reason="set FORENSICKLE_AGENT_BIN to the built agent")
def test_shipped_mappings_only_name_fields_the_agent_declares():
    out = subprocess.run([os.environ["FORENSICKLE_AGENT_BIN"], "schema", "--platform", "windows"],
                         check=True, capture_output=True, text=True).stdout
    schema = json.loads(out)
    for path in sorted(SHIPPED.glob("*.json")):
        mapping = json.loads(path.read_text(encoding="utf-8"))
        declared = set(schema[mapping["artifact_id"]])
        for name, ref in mapping["references"].items():
            mapped = {ours for ours in ref["fields"].values() if ours}
            assert mapped <= declared, f"{path.stem}/{name} maps to undeclared fields: {mapped - declared}"


def test_a_line_naming_several_hosts_matches_one_record_per_host(tmp_path, monkeypatch):
    ours = [{"source": "h", "line": 3, "ip": "10.0.0.5", "hostnames": ["a.example", "b.example"],
             "comment": None, "raw": "10.0.0.5 a.example b.example"},
            {"source": "h", "line": 4, "ip": "127.0.0.1", "hostnames": ["localhost"], "comment": "lo", "raw": "x"}]

    # A tool that writes one record per host name.
    (tmp_path / "hosts_file.json").write_text(json.dumps({"artifact_id": "hosts_file", "references": {"flat": {
        "key": ["address", "name"], "explode_ours": "hostnames",
        "fields": {"address": "ip", "name": "hostnames"},
        "compare": {"address": "text", "name": "text"}}}}))
    monkeypatch.setattr(harness, "MAPPINGS", tmp_path)
    flat = [{"address": "10.0.0.5", "name": "a.example"}, {"address": "10.0.0.5", "name": "b.example"},
            {"address": "127.0.0.1", "name": "localhost"}]
    report = harness.compare("hosts_file", "flat", ours, flat)
    assert report["at_parity"], report["reasons"]
    assert report["records"]["matched"] == 3
    report = harness.compare("hosts_file", "flat", ours, flat + [{"address": "203.0.113.6", "name": "c2.example"}])
    assert not report["at_parity"]

    # A tool that writes one record per line, as the shipped mapping expects.
    monkeypatch.setattr(harness, "MAPPINGS", SHIPPED)
    velociraptor = [{"Resolution": "10.0.0.5", "Hostname": ["a.example", "b.example"], "Comment": None},
                    {"Resolution": "127.0.0.1", "Hostname": "localhost", "Comment": "lo"}]
    report = harness.compare("hosts_file", "velociraptor", ours, velociraptor)
    assert report["at_parity"], report["reasons"]
    assert report["records"]["matched"] == 3


def test_the_reference_tools_own_records_can_be_set_aside(tmp_path, monkeypatch):
    mapping = json.loads(json.dumps(MAPPING))
    mapping["references"]["ref"]["exclude_theirs"] = {"Path": ["C:\\Tools\\REF.exe"]}
    (tmp_path / "widgets.json").write_text(json.dumps(mapping), encoding="utf-8")
    theirs = THEIRS + [{"Id": 9, "Path": "c:\\tools\\ref.exe", "Owner": "analyst", "Hash": {"SHA256": "zz"}, "Size": 1}]
    report = harness.compare("widgets", "ref", OURS, theirs)
    assert report["at_parity"], report["reasons"]
    assert report["records"]["excluded_theirs"] == 1
    assert report["records"]["theirs"] == 3


def test_a_recovered_record_is_compared_for_being_there_and_not_by_value(tmp_path, monkeypatch):
    mapping = json.loads(json.dumps(MAPPING))
    mapping["references"]["ref"]["presence_only_where"] = {"deleted": True}
    (tmp_path / "widgets.json").write_text(json.dumps(mapping), encoding="utf-8")
    monkeypatch.setattr(harness, "MAPPINGS", tmp_path)
    ours = [dict(row, deleted=False) for row in OURS]
    # What the reference reads where the record's value used to be.
    ours.append({"id": 9, "path": "c:\\gone.exe", "user": None, "deleted": True})
    theirs = THEIRS + [{"Id": 9, "Path": "c:\\gone.exe", "Owner": "\x01\x02 left over"}]
    report = harness.compare("widgets", "ref", ours, theirs)
    assert report["at_parity"], report["reasons"]
    assert report["records"]["matched"] == len(THEIRS) + 1
    assert report["records"]["presence_only"] == 1
    assert "values not compared (deleted is true): 1" in harness.render(report)
    # Without the rule the same pair is a difference.
    del mapping["references"]["ref"]["presence_only_where"]
    (tmp_path / "widgets.json").write_text(json.dumps(mapping), encoding="utf-8")
    assert not harness.compare("widgets", "ref", ours, theirs)["at_parity"]


def test_services_compare_whichever_way_each_tool_writes_them():
    c = harness.COMPARATORS
    assert c["control_set"]("ROOT\\ControlSet001\\Services") == c["control_set"](1) == 1
    assert c["service_start"]("Automatic") == c["service_start"](2) == 2
    assert c["service_start"]("Boot") == c["service_start"](0) == 0
    # RECmd's word for "no Start value" is the same as for a real 4.
    assert c["service_start"]("Disabled") is None and c["service_start"](4) is None
    assert c["service_type"]("Win32ShareProcess") == c["service_type"](32) == 32
    assert c["service_type"]("Win32OwnProcess, InteractiveProcess") == c["service_type"](272) == 272
    assert c["service_type"]("96") == c["service_type"](96) == 96
    assert c["service_type"]("Adapter") is None
    both = "Services ServiceDll: a.dll / Parameter ServiceDll: b.dll"
    assert c["service_dll"](both) == c["service_dll"]("b.dll") == "b.dll"
    assert c["service_dll"]("Services ServiceDll: a.dll / Parameter ServiceDll: ") is None
    assert c["words"]("SeA SeB") == c["words"]("SeA; SeB") == "SeA SeB"


def test_usb_and_mounted_devices_compare_whichever_way_each_tool_writes_them():
    c = harness.COMPARATORS
    assert c["device_part"]("Ven_Generic") == c["device_part"]("Generic") == "Generic"
    assert c["device_part"]("Ven__USB") == c["device_part"]("_USB") == "_USB"
    stored = "@usb.inf,%usb\\composite.devicedesc%;USB Composite Device"
    assert c["after_semicolon"](stored) == c["after_semicolon"]("USB Composite Device")
    gpt = "Partition: GPT DMIO:ID: 27-5E-21-D0-B9-E0-45-41-9D-44-22-1D-66-20-73-2D"
    assert c["mounted_data"](gpt) == c["mounted_data"]("444d494f3a49443a275e21d0b9e045419d44221d6620732d")
    assert c["key_leaf"]("ROOT\\Microsoft\\Devices\\USB#VID_1#A") == c["key_leaf"]("usb#vid_1#a")
    name = "_??_USBSTOR#Disk"
    assert c["mounted_data"](name) == c["mounted_data"](name.encode("utf-16-le").hex())


def test_registry_values_compare_whichever_way_each_tool_writes_them():
    c = harness.COMPARATORS
    collected = "D:\\dev\\var\\extracted\\sources\\C\\Users\\Ana\\NTUSER.DAT"
    assert c["hive_file"](collected) == c["hive_file"]("C:\\Users\\Ana\\NTUSER.DAT")
    assert c["key_path"]("ROOT\\Software\\Run") == c["key_path"]("Software\\Run")
    assert c["reg_text"]("setup.exe /uninstall\ufffd") == c["reg_text"]("setup.exe /uninstall")
    assert c["reg_text"]("a\ufffdb") != c["reg_text"]("ab")
    assert c["reg_type"]("RegExpandSz") == c["reg_type"]("REG_EXPAND_SZ")
    assert c["reg_value"]("(Binary data)") is None
    assert c["reg_value"](" a.exe ") == "a.exe"


def test_userassist_names_and_times_compare_whichever_way_each_tool_writes_them():
    c = harness.COMPARATORS
    ours = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\mmc.exe"
    assert c["known_folder_name"]("{System}\\mmc.exe") == c["known_folder_name"](ours)
    unmapped = "Microsoft.AutoGenerated.{Unmapped GUID: 923DD477-5846-686B-A659-0FCCD73851A8}"
    assert c["known_folder_name"](unmapped) == c["known_folder_name"](
        "Microsoft.AutoGenerated.{923DD477-5846-686B-A659-0FCCD73851A8}")
    assert c["duration_seconds"]("0d, 1h, 02m, 03s") == c["duration_seconds"](3723999) == 3723
    assert c["known_folder_name"]("{SystemX86}\\cmd.exe") == c["known_folder_name"](
        "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}\\cmd.exe")


def test_a_drive_is_the_same_place_however_its_backslashes_are_written():
    path = harness.COMPARATORS["shell_path"]
    # A drive by itself, with its backslash and without.
    assert path("E:\\") == path("E:") == path("My Computer\\E:\\") == "e:"
    # A file at the top of a drive, which one tool writes with two.
    assert path("E:\\\\notes.txt") == path("E:\\notes.txt") == "e:\\notes.txt"
    assert path("E:\\work\\notes.txt") == "e:\\work\\notes.txt"
    assert path("\\\\server\\share\\notes.txt") == "\\\\server\\share\\notes.txt"



def test_lists_are_read_by_position_and_compared_however_they_are_joined():
    c = harness.COMPARATORS
    record = {"runs": [30, 20], "volumes": [{"serial": "AB"}]}
    assert harness.lookup(record, "runs.1") == 20
    assert harness.lookup(record, "runs.2") is None
    assert harness.lookup(record, "volumes.0.serial") == "AB"
    assert c["joined"](["\\A\\B", "\\C"]) == c["joined"]("\\A\\B, \\C")
    assert c["hex"]("0D8414F9") == c["hex"]("D8414F9")
    assert c["prefetch_version"]("Windows 10 or Windows 11") == c["prefetch_version"](30)
    assert c["prefetch_version"]("Windows 11") == 31
    assert c["prefetch_version"]("Windows Vista or Windows 7") == 23


def test_file_table_values_compare_however_each_tool_writes_them():
    c = harness.COMPARATORS
    assert c["mft_path"]("C:\\Windows\\System32") == c["mft_path"](".\\Windows\\System32")
    assert c["mft_path"]("C:") == c["mft_path"](".")
    assert c["si_flags"]("Hidden|System|Archive") == c["si_flags"](0x26)
    assert c["si_flags"]("None") == 0
    assert harness.normalise("C:\\Program Files\\\\App\\x\\??", "link_target") is None
    assert harness.normalise("(Zone.Identifier data is non-resident)", "zone_text") is None
    assert harness.normalise("[ZoneTransfer]\r\nZoneId=3\r\n", "zone_text") == "[ZoneTransfer]\r\nZoneId=3"
    assert c["link_target"]("\\\\?\\C:\\Windows\\x.xml") == c["link_target"]("C:\\Windows\\x.xml")
    assert c["link_target"]("\\??\\D:\\Data") == c["link_target"]("d:\\data")
    assert c["si_flags"]("Hidden|IsIndexView") == 0x20000002
    assert harness.normalise("Hidden|SomethingNew", "si_flags") == "Hidden|SomethingNew"
    assert c["squashed"]("DosWindows") == c["squashed"]("dos_windows")
    assert harness.sampled("16", 8) and not harness.sampled("17", 8)


def test_shortcut_values_compare_however_each_tool_writes_them():
    c = harness.COMPARATORS
    assert c["link_flags"]("HasTargetIdList, HasLinkInfo, IsUnicode, Reserved0") == \
        c["link_flags"]("has_link_info, has_target_id_list, is_unicode, unused_1")
    assert c["link_attributes"]("FileAttributeReadonly, FileAttributeArchive") == c["link_attributes"]("read_only, archive")
    assert harness.normalise("0", "link_attributes") is None
    assert c["link_blocks"]("TrackerDataBaseBlock, PropertyStoreDataBlock, DarwinDataBlock") == \
        c["link_blocks"]("installer, tracker, property_store")
    assert c["link_drive_type"]("Fixed storage media (Hard drive)") == c["link_drive_type"]("fixed")
    assert c["link_drive_type"]("Remote storage") == c["link_drive_type"]("network")
    assert c["link_drive_type"]("(None)") is None
    assert c["show_window"]("SwShowminnoactive") == c["show_window"]("minimized")
    assert c["number_or_hex"]("0xC0") == c["number_or_hex"](192)
    assert c["volume_serial"]("801B6F31") == c["volume_serial"]("801B-6F31")
    assert c["droid"]("00000000-0000-0000-0000-000000000000") is None
    assert c["droid"]("{A21B9D4A-92DA-11E5-88E1-00155D016D02}") == c["droid"]("a21b9d4a-92da-11e5-88e1-00155d016d02")
    assert c["before_arrow"]("knownfolder:{X} ==> Documents") == c["before_arrow"]("knownfolder:{x}")
    assert harness.normalise("0x0", "mft_number") is None and c["mft_number"]("0x2DE") == c["mft_number"](734)
    assert c["link_id_path"]("ControlPanelHome\\Programs\\Programs and Features") is None
    assert c["link_id_path"]("CLSID_SearchFolder\\x\\a.csv") is None
    assert c["link_id_path"]("My Computer\\C:\\Users\\a.txt") == c["link_id_path"]("C:\\Users\\a.txt")
    assert c["link_id_path"]("G:\\\\win_x64") == c["link_id_path"]("G:\\win_x64")
    assert c["link_id_path"]("\\\\server\\share\\a") == "\\\\server\\share\\a"
    assert c["volume_path"]("\\\\.\\C:\\Users\\a\\x.md") == c["volume_path"]("c:\\users\\a\\x.md")
    assert c["no_nul"]("https://example.org/\0") == c["no_nul"]("https://example.org/")


def test_browser_and_timeline_values_compare_however_each_tool_writes_them():
    c = harness.COMPARATORS
    assert c["firefox_visit_type"]("TRANSITION_REDIRECT_PERMANENT") == c["firefox_visit_type"]("redirect_permanent")
    assert c["after_known_folder"]("ProgramFilesX64\\Notepad++\\notepad++.exe") == \
        c["after_known_folder"]("{6D809377-6AF0-444B-8957-A3773F02200E}\\Notepad++\\notepad++.exe")
    assert c["after_known_folder"]("C:\\Windows\\notepad.exe") == "c:\\windows\\notepad.exe"
    assert c["after_known_folder"]("Microsoft.WindowsTerminal_8wekyb3d8bbwe!App") == "microsoft.windowsterminal_8wekyb3d8bbwe!app"
    assert c["timeline_display"]("notes.txt (Notepad++)") == c["timeline_display"]("notes.txt")
    assert harness.normalise("(Binary data)", "timeline_payload") is None
    assert harness.normalise("(binary, 3 bytes)", "timeline_payload") is None
    assert c["squashed"]("Content May Be Malicious") == c["squashed"]("content_may_be_malicious")


def test_resource_usage_values_compare_however_each_tool_writes_them():
    c = harness.COMPARATORS
    assert c["interface_type"]("IF_TYPE_IEEE80211") == c["interface_type"](71)
    assert c["interface_type"]("IF_TYPE_ETHERNET_CSMACD") == c["interface_type"]("6")
    # A kind with no number known here is not passed off as equal.
    assert harness.normalise("IF_TYPE_UNHEARD_OF", "interface_type") == "IF_TYPE_UNHEARD_OF"
    assert c["us_time_seconds"]("11/16/2021 19:18:00 +00:00") == c["us_time_seconds"](1637090280000)
    assert harness.normalise("-1", "number_or_minus_one") is None
    assert harness.normalise("0", "number_or_minus_one") == harness.normalise(0, "number_or_minus_one")


def with_mapping(tmp_path, **changes):
    """The widgets mapping with its `ref` reference changed."""
    mapping = json.loads(json.dumps(MAPPING))
    mapping["references"]["ref"].update(changes)
    (tmp_path / "widgets.json").write_text(json.dumps(mapping), encoding="utf-8")


def test_a_blank_in_the_reference_is_passed_over_unless_the_mapping_says_it_must_be_a_blank(tmp_path):
    # The reference has no owner for the first widget; Forensickle names one.
    theirs = [dict(THEIRS[0], Owner=None)] + THEIRS[1:]
    report = harness.compare("widgets", "ref", OURS, theirs)
    assert report["at_parity"], report["reasons"]
    assert report["values"]["Owner"]["compared"] == 2, "the pair is not compared"

    with_mapping(tmp_path, blank_is_blank=["Owner"])
    report = harness.compare("widgets", "ref", OURS, theirs)
    assert not report["at_parity"]
    assert report["values"]["Owner"]["compared"] == 3
    assert report["reasons"] == ["Owner: 1 of 3 values differ"]
    assert "a blank must be a blank" in harness.render(report)
    # Blank on both sides is no difference.
    ours = [dict(OURS[0], user=None)] + OURS[1:]
    assert harness.compare("widgets", "ref", ours, theirs)["at_parity"]

    # Every field at once, and a field that is not mapped is refused.
    with_mapping(tmp_path, blank_is_blank="all")
    assert not harness.compare("widgets", "ref", OURS, theirs)["at_parity"]
    with_mapping(tmp_path, blank_is_blank=["Colour"])
    with pytest.raises(harness.BadInput):
        harness.compare("widgets", "ref", OURS, theirs)


def test_rows_a_filter_leaves_out_are_counted_on_both_sides(tmp_path):
    with_mapping(tmp_path, include_ours={"path": "tools"}, include_theirs={"Path": "tools"})
    report = harness.compare("widgets", "ref", OURS, THEIRS)
    assert report["at_parity"], report["reasons"]
    assert report["records"]["matched"] == 2
    assert report["records"]["excluded_ours"] == 1
    assert report["records"]["excluded_theirs"] == 1
    assert ("left out by the mapping before comparing: 1 of Forensickle's record(s), 1 of the reference's"
            in harness.render(report))
    # With nothing left out, both counts are still said.
    with_mapping(tmp_path)
    assert ("left out by the mapping before comparing: 0 of Forensickle's record(s), 0 of the reference's"
            in harness.render(harness.compare("widgets", "ref", OURS, THEIRS)))


def test_an_allowance_for_one_field_is_not_an_allowance_for_the_others(tmp_path):
    # One owner in three differs, and one path in three.
    ours = [dict(OURS[0], user="someone else", path="C:\\Windows\\other.exe")] + OURS[1:]
    with_mapping(tmp_path, value_tolerances={"Owner": 0.5})
    report = harness.compare("widgets", "ref", ours, THEIRS)
    assert report["reasons"] == ["Path: 1 of 3 values differ"], "the owner's allowance does not cover the path"
    assert report["values"]["Owner"]["tolerance"] == 0.5
    assert "allowed to differ: 50%" in harness.render(report)

    # Past its own allowance a field is a difference all the same.
    with_mapping(tmp_path, value_tolerances={"Owner": 0.1, "Path": 0.5})
    assert harness.compare("widgets", "ref", ours, THEIRS)["reasons"] == ["Owner: 1 of 3 values differ"]
    # A field with an allowance of its own is not held to the general one.
    with_mapping(tmp_path, value_tolerance=0.5, value_tolerances={"Owner": 0.0})
    assert harness.compare("widgets", "ref", ours, THEIRS)["reasons"] == ["Owner: 1 of 3 values differ"]
    with_mapping(tmp_path, value_tolerances={"Colour": 0.5})
    with pytest.raises(harness.BadInput):
        harness.compare("widgets", "ref", ours, THEIRS)


def test_every_allowance_in_the_mappings_names_fields_that_are_compared():
    for path in sorted((Path(harness.__file__).parent / "mappings").glob("*.json")):
        for name, ref in json.loads(path.read_text(encoding="utf-8")).get("references", {}).items():
            for field in ref.get("value_tolerances", {}):
                assert ref["fields"].get(field), f"{path.name}/{name}: {field} is not mapped"
                assert ref.get("compare", {}).get(field) != "skip", f"{path.name}/{name}: {field} is not compared"
                assert field not in ref.get("key", []), f"{path.name}/{name}: {field} is part of the key"
