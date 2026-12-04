"""Compares a Forensickle package with what Autopsy made of the same files.

Autopsy is given the source files of a package as a folder of logical
files, and its Recent Activity module is run on them. This reads the case
database Autopsy leaves and the package, and compares, entry by entry, the
areas where both have something to say.

    1. Collect with sources kept, and unpack the package:
           forensickle-agent collect --profile full --output var\\run
           mkdir var\\autopsy_src
           tar -xf var\\run\\<package>.zip -C var\\autopsy_src
    2. In Autopsy: new case; add data source, Logical Files, the folder
       var\\autopsy_src\\sources; ingest modules Recent Activity, File Type
       Identification and Hash Lookup; wait for it to finish; close the case.
    3. py parity\\run_autopsy.py <case folder or autopsy.db> <package.zip>

An area is AT PARITY when everything Autopsy reports is in the package.
What only the package has is counted and does not count against it. Entries
are matched on what identifies them (an identifier, a name, a time to the
second), not on every field.

The database is copied before it is read, so a case left open is not
disturbed, and nothing is written beside it.
"""
import collections
import html
import json
import re
import shutil
import sqlite3
import sys
import tempfile
import zipfile
from pathlib import Path


def open_case(path):
    """Opens a copy of the case database at, or somewhere under, `path`."""
    path = Path(path)
    if path.is_dir():
        found = sorted(path.rglob("autopsy.db"), key=lambda p: p.stat().st_size)
        if not found:
            raise SystemExit(f"no autopsy.db under {path}")
        # A case made inside another leaves an empty one above it.
        path = found[-1]
    copy = Path(tempfile.mkdtemp()) / "autopsy.db"
    shutil.copyfile(path, copy)
    return sqlite3.connect(copy), path


def artifacts(case, kind):
    """Autopsy's artifacts of one kind, each as {attribute: value}."""
    found = {}
    rows = case.execute(
        """select a.artifact_id, n.type_name, b.value_type, b.value_text, b.value_int64
             from blackboard_artifacts a
             join blackboard_artifact_types t on t.artifact_type_id = a.artifact_type_id
             join blackboard_attributes b on b.artifact_id = a.artifact_id
             join blackboard_attribute_types n on n.attribute_type_id = b.attribute_type_id
            where t.type_name = ?""",
        (kind,),
    )
    for artifact, name, value_type, text, number in rows:
        value = text if value_type == 0 else number
        found.setdefault(artifact, {})[name.removeprefix("TSK_")] = value
    return list(found.values())


def entries(package, artifact):
    """The entries of one artifact of a package, or [] if it has none."""
    try:
        with package.open(f"results/{artifact}.json") as file:
            return json.load(file)["entries"]
    except KeyError:
        return []


def seconds(milliseconds):
    return None if milliseconds is None else int(milliseconds) // 1000


def lower(text):
    return (text or "").strip().lower()


def usb(case, package):
    theirs = {lower(a.get("DEVICE_ID")) for a in artifacts(case, "TSK_DEVICE_ATTACHED")}
    ours = {lower(e.get("instance_id")) for e in entries(package, "usb_devices")}
    return "USB devices (instance)", theirs, ours, []


def prefetch(case, package):
    theirs = {
        (lower(a.get("PROG_NAME")), a.get("DATETIME"))
        for a in artifacts(case, "TSK_PROG_RUN")
        if "Prefetch" in (a.get("COMMENT") or "")
    }
    ours = set()
    for entry in entries(package, "prefetch"):
        for time in [entry.get("last_run"), *(entry.get("previous_runs") or [])]:
            if time:
                ours.add((lower(entry.get("executable_name")), seconds(time)))
    return "Prefetch runs (program, second)", theirs, ours, []


def bam(case, package):
    def program(path):
        return re.sub(r"^\\device\\harddiskvolume\d+", "", lower(path))

    theirs = {
        (a.get("USER_NAME"), lower(a.get("PROG_NAME"))): a.get("DATETIME")
        for a in artifacts(case, "TSK_PROG_RUN")
        if "BAM" in (a.get("COMMENT") or "")
    }
    ours = {
        (e.get("user_sid"), program(e.get("program"))): seconds(e.get("last_run"))
        for e in entries(package, "bam")
    }
    both = set(theirs) & set(ours)
    same = sum(1 for key in both if theirs[key] == ours[key])
    later = sum(1 for key in both if (ours[key] or 0) > (theirs[key] or 0))
    earlier = len(both) - same - later
    notes = [f"last run: {same} the same to the second, {later} later in the package, {earlier} earlier"]
    if later:
        notes.append("a later time is one read with the hive's transaction logs, which the package's entries say were replayed")
    return "BAM (account, program)", set(theirs), set(ours), notes


def shellbags(case, package):
    def key(path):
        return re.sub(r"^.*?(bagmru.*?)\\?$", r"\1", lower(path))

    theirs = {key(a.get("RA_SHELL_BAG_KEY")) for a in artifacts(case, "RA_SHELL_BAG")}
    ours = {key(e.get("key_path")) for e in entries(package, "shellbags")}
    return "Shellbags (key)", theirs, ours, []


def firefox(case, package):
    theirs = {
        (a.get("URL"), a.get("DATETIME_ACCESSED"))
        for a in artifacts(case, "TSK_WEB_HISTORY")
        if "firefox" in lower(a.get("PROG_NAME"))
    }
    ours = {
        (e.get("url"), seconds(e.get("visit_time")))
        for e in entries(package, "firefox_history")
        if e.get("record") == "visit"
    }
    return "Firefox visits (address, second)", theirs, ours, []


def installed(case, package):
    def named(name, version):
        return lower(name) + (f" v.{lower(version)}" if lower(version) else "")

    # Autopsy keeps a name with its quotation marks written as HTML does.
    theirs = {lower(html.unescape(a.get("PROG_NAME") or "")) for a in artifacts(case, "TSK_INSTALLED_PROG")}
    ours = set()
    for entry in entries(package, "installed_software"):
        # Autopsy names a program that gives itself no name by its key.
        name = entry.get("display_name") or entry.get("key_name")
        ours.add(named(name, entry.get("display_version")))
    return "Installed programs (name, version)", theirs, ours, []


AREAS = (usb, prefetch, bam, shellbags, firefox, installed)


def hashes(case, package):
    """How Autopsy's SHA-256 of each source agrees with the manifest's."""
    manifest = json.load(package.open("manifest.json"))
    recorded = {}
    for artifact in manifest["artifacts"].values():
        for source in artifact["source_files"]:
            if source.get("package_path"):
                recorded[source["package_path"].lower()] = source["sha256"].lower()
    same = different = unhashed = 0
    seen = set()
    for folder, name, sha256 in case.execute("select parent_path, name, sha256 from tsk_files"):
        path = ((folder or "") + (name or "")).lower()
        at = path.find("sources/")
        if at < 0 or path[at:] not in recorded or path[at:] in seen:
            continue
        seen.add(path[at:])
        if not sha256:
            unhashed += 1
        elif sha256.lower() == recorded[path[at:]]:
            same += 1
        else:
            different += 1
    return {
        "sources_in_package": len(recorded),
        "seen_by_autopsy": len(seen),
        "same_sha256": same,
        "different_sha256": different,
        "not_hashed_by_autopsy": unhashed,
    }


def compare(case, package):
    """The whole comparison, as a report."""
    report = {"areas": [], "hashes": hashes(case, package)}
    for area in AREAS:
        name, theirs, ours, notes = area(case, package)
        theirs.discard("")
        ours.discard("")
        if not theirs:
            verdict = "NOT COMPARED: Autopsy reported nothing"
        elif theirs <= ours:
            verdict = "AT PARITY"
        else:
            verdict = "BELOW PAR"
        report["areas"].append({
            "area": name,
            "autopsy": len(theirs),
            "forensickle": len(ours),
            "both": len(theirs & ours),
            "autopsy_only": sorted(map(str, theirs - ours)),
            "forensickle_only": len(ours - theirs),
            "notes": notes,
            "verdict": verdict,
        })
    return report


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    case, database = open_case(argv[1])
    package = zipfile.ZipFile(argv[2])
    manifest = json.load(package.open("manifest.json"))
    report = compare(case, package)

    print(f"Autopsy case   {database}")
    print(f"Package        {argv[2]} (agent {manifest.get('agent_version')})\n")
    print(f"{'AREA':36} {'AUTOPSY':>8} {'OURS':>8} {'BOTH':>8} {'THEIRS ONLY':>12} {'OURS ONLY':>10}  VERDICT")
    for area in report["areas"]:
        print(
            f"{area['area']:36} {area['autopsy']:>8} {area['forensickle']:>8} {area['both']:>8} "
            f"{len(area['autopsy_only']):>12} {area['forensickle_only']:>10}  {area['verdict']}"
        )
        for note in area["notes"]:
            print(f"    {note}")
        for missing in area["autopsy_only"][:5]:
            print(f"    only in Autopsy: {missing}")
    found = report["hashes"]
    print(
        f"\nSource files: {found['sources_in_package']} in the package, {found['seen_by_autopsy']} seen by "
        f"Autopsy, {found['same_sha256']} with the SHA-256 the manifest records, "
        f"{found['different_sha256']} with another, {found['not_hashed_by_autopsy']} Autopsy did not hash"
    )
    kinds = collections.Counter(
        name for (name,) in case.execute(
            """select t.display_name from blackboard_artifacts a
                 join blackboard_artifact_types t on t.artifact_type_id = a.artifact_type_id"""
        )
    )
    print("Autopsy also reported, not compared here: " + ", ".join(
        f"{name} ({count})" for name, count in kinds.most_common()
        if name in ("Recent Documents", "Web Cookies", "Web Search", "Web Bookmarks", "Web Downloads", "Web Form Autofill")
    ))

    out = Path(argv[2]).with_suffix(".autopsy.json")
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nreport: {out}")
    bad = any(a["verdict"] == "BELOW PAR" for a in report["areas"]) or found["different_sha256"]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
