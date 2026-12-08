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
    3. py parity\\run_autopsy.py <case folder or autopsy.db> <package.zip> [agent]

A package made by an older agent has no entries for an artifact added
since. Given the agent as a third argument, such an artifact is read from
the package's own source files with that agent's parser, so that the
comparison is still of the same bytes.

An area is AT PARITY when everything Autopsy reports is in the package.
What only the package has is counted and does not count against it. Entries
are matched on what identifies them (an identifier, a name, a time to the
second), not on every field.

The database is copied before it is read, so a case left open is not
disturbed, and nothing is written beside it.
"""
import html
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import layout  # noqa: E402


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


def artifacts(case, kind, files=False):
    """Autopsy's artifacts of one kind, each as {attribute: value}. With
    `files`, each also has under `_file` the file Autopsy read it from."""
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
    if files:
        read_from = case.execute(
            """select a.artifact_id, f.parent_path, f.name
                 from blackboard_artifacts a
                 join blackboard_artifact_types t on t.artifact_type_id = a.artifact_type_id
                 left join tsk_files f on f.obj_id = a.obj_id
                where t.type_name = ?""",
            (kind,),
        )
        for artifact, folder, name in read_from:
            if artifact in found:
                found[artifact]["_file"] = (folder or "") + (name or "")
    return list(found.values())


# The agent to read with what a package has no entries for, and for each
# artifact that may be read so, an artifact every package has that is read
# from the same files.
AGENT = None
SAME_SOURCES = {"applet_history": "typed_urls", "browser_bookmarks": "firefox_history"}
_reparsed = {}


def reparsed(package, artifact):
    """The entries the agent's parser makes of the package's own sources."""
    if artifact in _reparsed:
        return _reparsed[artifact]
    manifest = json.load(package.open("manifest.json"))
    sources = manifest["artifacts"].get(SAME_SOURCES[artifact], {}).get("source_files", [])
    found = []
    with tempfile.TemporaryDirectory() as folder:
        pairs = []
        for number, source in enumerate(sources):
            if not source.get("package_path"):
                continue
            local = Path(folder) / str(number)
            local.write_bytes(package.read(source["package_path"]))
            pairs.append(f"{source['original_path']}={local}")
        out = Path(folder) / "entries.jsonl"
        ran = subprocess.run([AGENT, "parse", artifact, "--output", str(out), *pairs],
                             capture_output=True, encoding="utf-8", errors="replace")
        if ran.returncode != 0:
            raise SystemExit(f"{AGENT} parse {artifact} failed:\n{(ran.stdout + ran.stderr).strip()}")
        with open(out, encoding="utf-8") as lines:
            found = [json.loads(line) for line in lines if line.strip()]
    _reparsed[artifact] = found
    return found


def entries(package, artifact):
    """The entries of one artifact of a package. One the package has none
    for is read from its sources where an agent was given, and is [] where
    none was."""
    try:
        with package.open(f"results/{artifact}.json") as file:
            return json.load(file)["entries"]
    except KeyError:
        if AGENT and artifact in SAME_SOURCES:
            return reparsed(package, artifact)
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


def path(text):
    return lower(text).replace("/", "\\").rstrip("\\")


def recent(case, where):
    """Autopsy's recent documents that it read from one kind of file."""
    return [a for a in artifacts(case, "TSK_RECENT_OBJ", files=True) if where(a["_file"].lower())]


def targets(entry):
    """Every way an entry of a shortcut names what it points to. Autopsy
    picks one, and for some gives none."""
    found = {""}
    for field in ("target_path", "local_path", "id_list_path", "environment_path", "network_share"):
        if entry.get(field):
            found.add(path(entry[field]))
    for field in ("local_path", "network_share"):
        if entry.get(field) and entry.get("common_path"):
            found.add(path(entry[field].rstrip("\\") + "\\" + entry["common_path"]))
    return found


def settle(theirs, ours, same):
    """`theirs` with each key that is not in `ours`, but is the same as
    one that is by `same`, replaced with that one; and how many were."""
    settled, count = set(), 0
    for key in theirs:
        if key not in ours:
            match = next((other for other in ours if same(key, other)), None)
            if match is not None:
                key, count = match, count + 1
        settled.add(key)
    return settled, count


def garbled(theirs, ours):
    """True where two keys differ only in characters outside ASCII, which
    Autopsy reads from a shortcut's older, single-byte copy of the path."""
    if theirs[0] != ours[0] or theirs[1].isascii():
        return False
    pattern = "".join(re.escape(c) if c.isascii() else ".+?" for c in theirs[1])
    return re.fullmatch(re.sub(r"(\.\+\?)+", ".+?", pattern), ours[1]) is not None


NO_PATH = "no preferred path found"


def shortcuts(case, package):
    def name(file):
        return path(file).rsplit("\\", 1)[-1]

    found = recent(case, lambda file: file.endswith(".lnk") and "destinations-ms" not in file)
    theirs = {(name(a["_file"]), "" if lower(a.get("PATH")) == NO_PATH else path(a.get("PATH"))) for a in found}
    ours = {(name(e.get("path")), target) for e in entries(package, "lnk_files") for target in targets(e)}
    without = sum(1 for _, target in theirs if not target)
    theirs, fixed = settle(theirs, ours, garbled)
    notes = [f"{without} shortcuts Autopsy gives no target for are matched on the shortcut alone"]
    if fixed:
        notes.append(f"{fixed} matched apart from characters outside ASCII, which Autopsy shows garbled")
    return "Recent documents: shortcuts", theirs, ours, notes


def jump_lists(case, package):
    def of(file):
        return next(part for part in path(file).split("\\") if "destinations-ms" in part)

    found = recent(case, lambda file: "destinations-ms" in file)
    theirs = {(of(a["_file"]), "" if lower(a.get("PATH")) == NO_PATH else path(a.get("PATH"))) for a in found}
    ours = {(of(e.get("path")), target) for e in entries(package, "jumplist") for target in targets(e)}
    theirs, fixed = settle(theirs, ours, garbled)
    notes = []
    if fixed:
        notes.append(f"{fixed} matched apart from characters outside ASCII, which Autopsy shows garbled")
    return "Recent documents: jump lists", theirs, ours, notes


def from_hive(case, comment):
    return {path(a.get("PATH")) for a in recent(case, lambda file: file.endswith("ntuser.dat"))
            if comment in (a.get("COMMENT") or "")}


def office(case, package):
    theirs = from_hive(case, "Office MRU")
    ours = {path(e.get("path")) for e in entries(package, "office_mru")}
    # Autopsy ends a name at " - " where it has one.
    theirs, cut = settle(theirs, ours, lambda short, whole: whole.startswith(short + " - "))
    notes = [f"{cut} matched on the part before \" - \", where Autopsy ends the name"] if cut else []
    return "Recent documents: Office", theirs, ours, notes


def office_trust(case, package):
    # Autopsy lists under this heading both the documents trusted and the
    # places reading was left off, the second with a time after the name.
    theirs = {re.sub(r" \(\d{4}-\d\d-\d\dt\d\d:\d\d\)$", "", found)
              for found in from_hive(case, "TrustRecords")}
    ours = {path(e.get("path")) for e in entries(package, "office_trusted_documents")}
    ours |= {path(e.get("path")) for e in entries(package, "office_mru") if e.get("list") == "reading_locations"}
    # Of a name with " - " in it Autopsy keeps only what follows.
    theirs, cut = settle(theirs, ours, lambda short, whole: whole.endswith(" - " + short))
    notes = [f"{cut} matched on the part after \" - \", which is all Autopsy keeps of the name"] if cut else []
    return "Office trusted and reading places", theirs, ours, notes


def other_recent(case, package):
    theirs = set()
    for comment in ("Management Console", "Applets", "7Zip"):
        theirs |= from_hive(case, comment)
    ours = {path(e.get("path")) for e in entries(package, "archiver_history")}
    ours |= {path(e.get("path")) for e in entries(package, "applet_history")}
    return "Recent documents: other programs", theirs, ours, []


def firefox_only(found):
    return [e for e in found if e.get("browser") == "firefox"]


def cookies(case, package):
    theirs = {(lower(a.get("URL")), a.get("NAME"), a.get("DATETIME_CREATED"), a.get("VALUE") or "")
              for a in artifacts(case, "TSK_WEB_COOKIE")}
    ours = {(lower(e.get("host")), e.get("name"), seconds(e.get("created")), e.get("value") or "")
            for e in firefox_only(entries(package, "browser_cookies"))}
    return "Firefox cookies (site, name, made, value)", theirs, ours, []


def autofill(case, package):
    theirs = {(a.get("NAME"), a.get("VALUE"), a.get("DATETIME_CREATED"))
              for a in artifacts(case, "TSK_WEB_FORM_AUTOFILL")}
    ours = {(e.get("field_name"), e.get("value"), seconds(e.get("first_used")))
            for e in firefox_only(entries(package, "browser_autofill"))}
    return "Firefox form entries (field, value, first)", theirs, ours, []


def downloads(case, package):
    theirs = {(a.get("URL"), path(a.get("PATH"))) for a in artifacts(case, "TSK_WEB_DOWNLOAD")}
    ours = {(e.get("url"), path(e.get("target_path")))
            for e in entries(package, "firefox_history") if e.get("record") == "download"}
    return "Firefox downloads (address, file)", theirs, ours, []


def bookmarks(case, package):
    theirs = {(a.get("URL"), a.get("TITLE") or "") for a in artifacts(case, "TSK_WEB_BOOKMARK")}
    ours = {(e.get("url"), e.get("name") or "")
            for e in firefox_only(entries(package, "browser_bookmarks")) if e.get("record") == "bookmark"}
    return "Firefox bookmarks (address, title)", theirs, ours, []


def searches(case, package):
    # Autopsy picks the words searched for out of the addresses visited.
    # Forensickle reports the addresses; what is checked is that each
    # search is in one of them.
    visited = [urllib.parse.unquote_plus(e.get("url") or "").lower()
               for e in entries(package, "firefox_history")]
    theirs = {lower(a.get("TEXT")) for a in artifacts(case, "TSK_WEB_SEARCH_QUERY")}
    ours = {text for text in theirs if any(text in address for address in visited)}
    notes = ["Forensickle does not pick the words out; each is counted where an address it reports holds them"]
    return "Firefox searches (words)", theirs, ours, notes


def system(case, package):
    named = {e.get("name"): e.get("value") for e in entries(package, "system_info")}
    theirs, ours = set(), set()
    for a in artifacts(case, "TSK_OS_INFO"):
        for theirs_name, ours_name in (("NAME", "Computer name"), ("PROG_NAME", "Product name"),
                                       ("PRODUCT_ID", "Product ID"), ("OWNER", "Registered owner"),
                                       ("PATH", "Windows folder")):
            if a.get(theirs_name):
                theirs.add((ours_name, lower(str(a[theirs_name]))))
            if named.get(ours_name):
                ours.add((ours_name, lower(str(named[ours_name]))))
    return "Operating system (name, product, owner)", theirs, ours, []


AREAS = (usb, prefetch, bam, shellbags, firefox, installed, shortcuts, jump_lists, office, office_trust,
         other_recent, cookies, autofill, downloads, bookmarks, searches, system)


def hashes(case, package):
    """How Autopsy's SHA-256 of each source agrees with the manifest's."""
    manifest = json.load(package.open("manifest.json"))
    recorded, kept = {}, set()
    for artifact in manifest["artifacts"].values():
        for source in artifact["source_files"]:
            if source.get("package_path"):
                # Autopsy may have been given the package as it is, or as
                # the agent's `extract` writes it out, each source back at
                # the path it had. A source is known by either place.
                kept.add(source["package_path"].lower())
                for place in (source["package_path"], layout.restored(source)):
                    recorded[place.lower()] = (source["package_path"].lower(), source["sha256"].lower())
    same = different = unhashed = 0
    seen = set()
    for folder, name, sha256 in case.execute("select parent_path, name, sha256 from tsk_files"):
        path = ((folder or "") + (name or "")).lower()
        at = max(path.find("sources/"), path.find("sources_reread/"))
        if at < 0 or path[at:] not in recorded or recorded[path[at:]][0] in seen:
            continue
        which, wanted = recorded[path[at:]]
        seen.add(which)
        if not sha256:
            unhashed += 1
        elif sha256.lower() == wanted:
            same += 1
        else:
            different += 1
    return {
        "sources_in_package": len(kept),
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
    global AGENT
    if len(argv) not in (3, 4):
        print(__doc__)
        return 2
    AGENT = argv[3] if len(argv) == 4 else None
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
    out = Path(argv[2]).with_suffix(".autopsy.json")
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nreport: {out}")
    bad = any(a["verdict"] == "BELOW PAR" for a in report["areas"]) or found["different_sha256"]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
