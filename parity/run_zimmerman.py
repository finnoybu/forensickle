#!/usr/bin/env python3
"""Compare Forensickle with Eric Zimmerman's tools.

    python parity/run_zimmerman.py --ez-tools var/tools/ez-tools
    python parity/run_zimmerman.py --ez-tools var/tools/ez-tools \
        --package packages/forensickle_HOST_20240115_120000.zip

Collects each artifact with Forensickle, keeping the source files, then runs
the matching Zimmerman tool on those same collected files and compares the
two results. Both tools read identical bytes, so every difference is a
difference in parsing.

Given --package, nothing is collected: the package is one made earlier,
on this machine or another, with its sources kept. Each artifact is read
again from the package's kept files by the agent given, so that what is
compared is today's parser and not the one that made the package, and the
Zimmerman tool is run on those same files. This is how a second machine
is checked without either tool being run on it again.

Everything is written under var/parity/, which git ignores, or under the
folder --work names.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare as harness  # noqa: E402
import layout  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
# One column can hold every file a program loaded.
csv.field_size_limit(1 << 30)
WINDOWS = os.name == "nt"


# How each tool handled here is run: which collected source it reads, and
# any extra arguments. Each tool takes -f <file> (or -d <folder>) and --csv <folder>.
TOOLS = {
    # -i adds the files that belong to a program, which it otherwise leaves out.
    "AmcacheParser.exe": {"reads": "amcache.hve", "arguments": ["-i"]},
    "AppCompatCacheParser.exe": {"reads": "\\config\\system", "arguments": []},
    # MFTECmd reads one file table. What it writes is too large to hold, so
    # it is read a row at a time.
    "MFTECmd.exe": {"reads": "\\$mft", "arguments": [], "streamed": True, "tag_source": True},
    # And one change journal, which it knows from the file table by what
    # the file starts with.
    "MFTECmd journal": {"program": "MFTECmd.exe", "reads": "\\$usnjrnl:$j", "arguments": [],
                        "streamed": True, "tag_source": True},
    # And the other files NTFS keeps for itself, each known by what it
    # starts with.
    "MFTECmd boot": {"program": "MFTECmd.exe", "reads": "\\$boot", "arguments": [], "tag_source": True},
    "MFTECmd sds": {"program": "MFTECmd.exe", "reads": "\\$secure:$sds", "arguments": [], "tag_source": True},
    "MFTECmd logfile": {"program": "MFTECmd.exe", "reads": "\\$logfile", "arguments": [], "streamed": True,
                        "tag_source": True},
    # EvtxECmd reads a folder of event logs in one run. A machine's logs hold
    # more events than can be held at once, so its rows are read one at a time.
    "EvtxeCmd\\EvtxECmd.exe": {"reads": ".evtx", "arguments": [], "folder": True, "streamed": True},
    # PECmd reads a folder of prefetch files in one run (-d).
    "PECmd.exe": {"reads": ".pf", "arguments": [], "folder": True},
    # RECmd is told what to read by a batch file. This one lists every key
    # under Services, which is what brings its Services plugin in. {tools}
    # is the folder the tools are in.
    "RECmd\\RECmd.exe": {"reads": "\\config\\system",
                         "arguments": ["--bn", "{tools}\\RECmd\\BatchExamples\\BatchExampleServices.reb"]},
    # RECmd again, with this project's own batch file for the three keys
    # that record USB devices. {root} is the repository.
    "RECmd usb": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\system",
                  "arguments": ["--bn", "{root}\\parity\\recmd\\usb.reb"]},
    # And for the autostart keys, on the machine's hive and each user's.
    # And for UserAssist, on each user's hive. The plugin's rows do not say
    # which hive they came from, so each is tagged with it.
    "RECmd userassist": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat", "\\config\\default"],
                         "arguments": ["--bn", "{root}\\parity\\recmd\\userassist.reb"], "tag_source": True},
    "RECmd mount_points": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat", "\\config\\default"],
                           "arguments": ["--bn", "{root}\\parity\\recmd\\mount_points.reb"]},
    "RECmd portable_devices": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\software",
                               "arguments": ["--bn", "{root}\\parity\\recmd\\portable_devices.reb"]},
    "RECmd installed_software": {"program": "RECmd\\RECmd.exe", "reads": ["\\config\\software", "\\ntuser.dat", "\\config\\default"],
                                 "arguments": ["--bn", "{root}\\parity\\recmd\\installed_software.reb"], "tag_source": True},
    "RECmd typed_paths": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat", "\\config\\default"],
                          "arguments": ["--bn", "{root}\\parity\\recmd\\typed_paths.reb"], "tag_source": True},
    "RECmd word_wheel_query": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat", "\\config\\default"],
                               "arguments": ["--bn", "{root}\\parity\\recmd\\word_wheel_query.reb"], "tag_source": True},
    "RECmd bam": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\system",
                  "arguments": ["--bn", "{root}\\parity\\recmd\\bam.reb"], "tag_source": True},
    "RECmd mru_lists": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat", "\\config\\default"],
                        "arguments": ["--bn", "{root}\\parity\\recmd\\mru_lists.reb"], "tag_source": True},
    # SBECmd finds every user's hives under a folder and writes a table for
    # each: it is given the top of what was collected.
    "SBECmd.exe": {"reads": "\\usrclass.dat", "arguments": [], "folder": "sources", "tag_file": True},
    # LECmd, JLECmd and RBCmd each find their own kind of file under a
    # folder: they are given the top of what was collected.
    "LECmd.exe": {"reads": ".lnk", "arguments": [], "folder": "sources"},
    "JLECmd.exe": {"reads": [".automaticdestinations-ms", ".customdestinations-ms"], "arguments": [],
                   "folder": "sources"},
    "RBCmd.exe": {"reads": "", "arguments": [], "folder": "sources"},
    # SQLECmd finds the databases it has a map for under a folder, and says
    # in each row which file it came from.
    "SQLECmd\\SQLECmd.exe": {"reads": ["\\history", "\\places.sqlite", "\\cookies", "\\cookies.sqlite",
                                       "\\web data", "\\formhistory.sqlite",
                                       "\\wpndatabase.db", "\\store.db", "\\plum.sqlite", "\\mediadb.v1.sqlite",
                                       "\\phone.db", "\\contacts.db", "\\notifications.db", "\\photos.db",
                                       "\\settings.db", "\\eventtranscript.db", "\\media history",
                                       "\\collectionssqlite", "\\webassistdatabase"],
                             "arguments": [], "folder": "sources"},
    # WxTCmd reads one account's activity database.
    "WxTCmd.exe": {"reads": "\\activitiescache.db", "arguments": [], "tag_source": True},
    # SrumECmd reads one database, and with -r the SOFTWARE hive collected
    # beside it, for the names of accounts and Wi-Fi networks.
    # {source:<ending>} is the collected file whose path ends that way.
    "SrumECmd.exe": {"reads": "\\srudb.dat", "arguments": ["-r", "{source:\\config\\software}"]},
    "RECmd feature_usage": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\feature_usage.reb"], "tag_source": True},
    "RECmd jumplist_data": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\jumplist_data.reb"], "tag_source": True},
    "RECmd taskbar_pins": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\taskbar_pins.reb"], "tag_source": True},
    "RECmd app_paths": {"program": "RECmd\\RECmd.exe", "reads": ["\\config\\software", "\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\app_paths.reb"], "tag_source": True},
    "RECmd app_compat_flags": {"program": "RECmd\\RECmd.exe", "reads": ["\\config\\software", "\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\app_compat_flags.reb"], "tag_source": True},
    "RECmd radar_heap_leaks": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\software",
        "arguments": ["--bn", "{root}\\parity\\recmd\\radar_heap_leaks.reb"], "tag_source": True},
    "RECmd file_extensions": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\file_extensions.reb"], "tag_source": True},
    "RECmd desktop_icons": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\desktop_icons.reb"], "tag_source": True},
    "RECmd taskflow_activities": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\taskflow_activities.reb"], "tag_source": True},
    "RECmd scsi_devices": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\system",
        "arguments": ["--bn", "{root}\\parity\\recmd\\scsi_devices.reb"]},
    "RECmd swd_devices": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\system",
        "arguments": ["--bn", "{root}\\parity\\recmd\\swd_devices.reb"]},
    "RECmd bluetooth_devices": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\system",
        "arguments": ["--bn", "{root}\\parity\\recmd\\bluetooth_devices.reb"]},
    "RECmd device_interfaces": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\system",
        "arguments": ["--bn", "{root}\\parity\\recmd\\device_interfaces.reb"]},
    "RECmd volume_info_cache": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\software",
        "arguments": ["--bn", "{root}\\parity\\recmd\\volume_info_cache.reb"]},
    "RECmd installer_products": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\software",
        "arguments": ["--bn", "{root}\\parity\\recmd\\installer_products.reb"], "tag_source": True},
    "RECmd packaged_apps": {"program": "RECmd\\RECmd.exe", "reads": "\\usrclass.dat",
        "arguments": ["--bn", "{root}\\parity\\recmd\\packaged_apps.reb"], "tag_source": True},
    "RECmd adobe": {"program": "RECmd\\RECmd.exe", "reads": "\\ntuser.dat",
        "arguments": ["--bn", "{root}\\parity\\recmd\\adobe.reb"], "tag_source": True},
    "RECmd ares": {"program": "RECmd\\RECmd.exe", "reads": "\\ntuser.dat",
        "arguments": ["--bn", "{root}\\parity\\recmd\\ares.reb"], "tag_source": True},
    "RECmd amcache_mare": {"program": "RECmd\\RECmd.exe", "reads": "amcache.hve",
        "arguments": ["--bn", "{root}\\parity\\recmd\\amcache_mare.reb"], "tag_source": True},
    "RECmd app_settings": {"program": "RECmd\\RECmd.exe", "reads": "\\settings\\settings.dat",
        "arguments": ["--bn", "{root}\\parity\\recmd\\app_settings.reb"], "tag_source": True},
    "RECmd syscache": {"program": "RECmd\\RECmd.exe", "reads": "\\syscache.hve",
        "arguments": ["--bn", "{root}\\parity\\recmd\\syscache.reb"], "tag_source": True},
    "RECmd security_settings": {"program": "RECmd\\RECmd.exe", "reads": ["\\config\\system", "\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\security_settings.reb"]},
    "RECmd program_hijacks": {"program": "RECmd\\RECmd.exe", "reads": ["\\config\\software", "\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\program_hijacks.reb"]},
    "RECmd port_proxy": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\system",
        "arguments": ["--bn", "{root}\\parity\\recmd\\port_proxy.reb"]},
    "RECmd logging_settings": {"program": "RECmd\\RECmd.exe", "reads": ["\\config\\system", "\\config\\software"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\logging_settings.reb"]},
    "RECmd sysinternals_tools": {"program": "RECmd\\RECmd.exe", "reads": "\\ntuser.dat",
        "arguments": ["--bn", "{root}\\parity\\recmd\\sysinternals_tools.reb"]},
    "RECmd ssh_clients": {"program": "RECmd\\RECmd.exe", "reads": "\\ntuser.dat",
        "arguments": ["--bn", "{root}\\parity\\recmd\\ssh_clients.reb"]},
    "RECmd mapped_drives": {"program": "RECmd\\RECmd.exe", "reads": "\\ntuser.dat",
        "arguments": ["--bn", "{root}\\parity\\recmd\\mapped_drives.reb"]},
    "RECmd local_groups": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\sam",
                           "arguments": ["--bn", "{root}\\parity\\recmd\\local_groups.reb"]},
    "RECmd network_interfaces": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\system",
                                 "arguments": ["--bn", "{root}\\parity\\recmd\\network_interfaces.reb"]},
    "RECmd network_adapters": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\system",
                               "arguments": ["--bn", "{root}\\parity\\recmd\\network_adapters.reb"]},
    "RECmd user_profiles": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\software",
                            "arguments": ["--bn", "{root}\\parity\\recmd\\user_profiles.reb"]},
    "RECmd recent_apps": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat", "\\config\\default"],
                          "arguments": ["--bn", "{root}\\parity\\recmd\\recent_apps.reb"], "tag_source": True},
    "RECmd network_history": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\software",
                           "arguments": ["--bn", "{root}\\parity\\recmd\\network_history.reb"]},
    "RECmd environment_vars": {"program": "RECmd\\RECmd.exe", "reads": ["\\config\\system", "\\config\\default", "\\ntuser.dat"],
                               "arguments": ["--bn", "{root}\\parity\\recmd\\environment_vars.reb"]},
    "RECmd registry_system": {"program": "RECmd\\RECmd.exe", "reads": ["\\config\\system", "\\config\\software", "\\config\\sam", "\\config\\security"],
                              "arguments": ["--bn", "{root}\\parity\\recmd\\registry_system.reb"]},
    "RECmd registry_user": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat", "\\usrclass.dat"],
                            "arguments": ["--bn", "{root}\\parity\\recmd\\registry_user.reb"]},
    "RECmd local_accounts": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\sam",
                             "arguments": ["--bn", "{root}\\parity\\recmd\\local_accounts.reb"]},
    "RECmd system_info": {"program": "RECmd\\RECmd.exe", "reads": ["\\config\\system", "\\config\\software"],
                          "arguments": ["--bn", "{root}\\parity\\recmd\\system_info.reb"]},
    "RECmd typed_urls": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\typed_urls.reb"], "tag_source": True},
    "RECmd rdp_connections": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\rdp_connections.reb"], "tag_source": True},
    "RECmd office_mru": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\office_mru.reb"], "tag_source": True},
    "RECmd office_trusted_documents": {"program": "RECmd\\RECmd.exe", "reads": ["\\ntuser.dat"],
        "arguments": ["--bn", "{root}\\parity\\recmd\\office_trusted_documents.reb"], "tag_source": True},
    "RECmd task_cache": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\software",
        "arguments": ["--bn", "{root}\\parity\\recmd\\task_cache.reb"]},
    "RECmd firewall_rules": {"program": "RECmd\\RECmd.exe", "reads": "\\config\\system",
        "arguments": ["--bn", "{root}\\parity\\recmd\\firewall_rules.reb"]},
    "RECmd run_keys": {"program": "RECmd\\RECmd.exe", "reads": ["\\config\\software", "\\config\\system", "\\config\\default", "\\ntuser.dat"],
                       "arguments": ["--bn", "{root}\\parity\\recmd\\run_keys.reb"]},
}

# One run of a tool serves every artifact that reads its output:
# (tool, file) -> (its output folder, what it printed).
_runs: dict[tuple[str, str], tuple[Path, str]] = {}


def run_tool(tool: str, pattern: str, tools: Path, extracted: Path, sources: list[dict], out: Path,
             sample: tuple[str, int] | None = None, optional: bool = False) -> tuple[list[dict], str]:
    """Runs a Zimmerman tool on the source Forensickle collected and returns
    the rows of the CSV files it wrote that match `pattern`."""
    how = TOOLS[tool]
    reads = how["reads"] if isinstance(how["reads"], list) else [how["reads"]]
    wanted = [s for s in sources
              if s.get("preserved") and s["original_path"].lower().replace("/", "\\").endswith(tuple(reads))]
    if not wanted:
        raise harness.BadInput(f"Forensickle collected nothing for {tool} to read")
    arguments = []
    for argument in how["arguments"]:
        if argument.startswith("{source:"):
            ending = argument[len("{source:"):-1]
            beside = [s for s in sources if s.get("preserved")
                      and s["original_path"].lower().replace("/", "\\").endswith(ending)]
            if not beside:
                raise harness.BadInput(f"Forensickle did not keep the file ending {ending} that {tool} is given")
            argument = str(extracted / layout.restored(beside[0]))
        arguments.append(argument.replace("{tools}", str(tools)).replace("{root}", str(ROOT)))
    rows: list[dict] = []
    log = ""
    base, found_any = out, False
    if how.get("folder"):
        # One run on the folder the first file is in reads them all.
        wanted = wanted[:1]
    for number, source in enumerate(wanted):
        local = str(extracted / layout.restored(source))
        if how.get("folder") == "sources":
            local = str(extracted / "sources")
        elif how.get("folder"):
            local = str(Path(local).parent)
        if (tool, local) not in _runs:
            # Each file read gets a folder of its own, so that what the tool
            # wrote for one is not counted again for the next.
            out = base / f"{number:02}" if len(wanted) > 1 else base
            out.mkdir(exist_ok=True)
            ran = subprocess.run(
                [str(tools / how.get("program", tool)), "-d" if how.get("folder") else "-f", local,
                 *arguments,
                 "--csv", str(out)],
                capture_output=True, encoding="utf-8", errors="replace",
            )
            if ran.returncode != 0:
                raise harness.BadInput(
                    f"{tool} failed (exit code {ran.returncode}):\n{(ran.stdout + ran.stderr).strip()}")
            _runs[(tool, local)] = (out, ran.stdout + ran.stderr)
        folder, text = _runs[(tool, local)]
        log += text
        for path in sorted(folder.glob(pattern)):
            if how.get("streamed"):
                with open(path, encoding="utf-8-sig", newline="") as stream:
                    rows_in = csv.DictReader(line.replace("\0", "") for line in stream)
                    found = [row for row in rows_in
                             if not sample or sample[1] <= 1 or harness.sampled(row.get(sample[0]), sample[1])]
            else:
                # RECmd leaves the terminator on some strings it copies out.
                written = path.read_text(encoding="utf-8-sig").replace("\0", "")
                found = list(csv.DictReader(io.StringIO(written, newline="")))
            found_any = True
            print(f"  {path.name}: {len(found)} rows")
            if found:
                print(f"    columns: {', '.join(found[0])}")
            if how.get("tag_file"):
                # A tool that writes a table for each hive says which only
                # in the table's name.
                for row in found:
                    row["CsvFile"] = path.name
            if how.get("tag_source"):
                for row in found:
                    row["CollectedFrom"] = source["original_path"]
            rows.extend(found)
    # A tool may write nothing for one file that holds nothing it looks for
    # (a user's hive with no such key). Writing nothing at all is a failure.
    # Unless the mapping says the tool writes this table only when it has
    # rows for it ("csv_optional").
    if not found_any and optional:
        return [], log
    if not found_any:
        written = ", ".join(sorted(p.name for p in base.rglob("*.csv"))) or "no CSV files"
        raise harness.BadInput(f"{tool} wrote nothing matching {pattern} (it wrote: {written})\n{log.strip()}")
    return rows, log


def tool_name(artifact: str, reference: str = "zimmerman") -> str:
    """The reference tool an artifact is compared with, as a name to print."""
    tool = harness.load_mapping(artifact, reference).get("tool", "the other tool")
    return TOOLS.get(tool, {}).get("program", tool).rsplit("\\", 1)[-1].removesuffix(".exe")


def runners() -> dict:
    """artifact id -> how to get the Zimmerman tool's records for it, for
    every mapping that names one of the tools handled here. An artifact that
    one tool writes as several tables (the lists of recently used things,
    one table to a list) has a reference for each, named zimmerman_<table>:
    the result is {reference name: runner} for each artifact."""
    found = {}
    for path in sorted(harness.MAPPINGS.glob("*.json")):
        mapping = json.loads(path.read_text(encoding="utf-8"))
        for name, reference in mapping.get("references", {}).items():
            tool = reference.get("tool")
            if (name == "zimmerman" or name.startswith("zimmerman_")) and tool in TOOLS:
                found.setdefault(mapping["artifact_id"], {})[name] = (
                    lambda tools, extracted, sources, out, sample=None, tool=tool, pattern=reference["csv"],
                    optional=reference.get("csv_optional", False):
                    run_tool(tool, pattern, tools, extracted, sources, out, sample, optional))
    return found


def without_database_logs(kept: list[dict], extracted: Path) -> list[dict]:
    """The kept sources of an artifact, less the log files of any ESE
    database among them. The logs are kept beside a database so that
    another tool can bring it up to date. The agent replays them when it
    collects and hands its parser the database alone; given to the parser
    as sources, each would come back as a database that could not be
    opened."""
    def place(source: dict) -> tuple[str, str]:
        folder, _, name = source["original_path"].replace("/", "\\").lower().rpartition("\\")
        return folder, name

    def is_database(source: dict) -> bool:
        try:
            with open(extracted / layout.restored(source), "rb") as file:
                return file.read(8)[4:] == bytes.fromhex("efcdab89")
        except OSError:
            return False

    folders = {place(s)[0] for s in kept if is_database(s)}
    return [s for s in kept
            if not (place(s)[0] in folders and place(s)[1].endswith((".log", ".jrs", ".chk")))]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--ez-tools", type=Path, required=True, help="folder holding Eric Zimmerman's tools")
    parser.add_argument("--agent", type=Path, help="path to forensickle-agent (default: the release build)")
    parser.add_argument("--only", nargs="*", help="limit to these artifacts")
    parser.add_argument("--sample", type=int, metavar="N",
                        help="for an artifact too large to compare whole, compare one record in N "
                             "(1 for all of them; the default is what its mapping says)")
    parser.add_argument("--package", type=Path,
                        help="compare a package made earlier, with its sources kept, and collect nothing")
    parser.add_argument("--work", type=Path,
                        help="folder to write reports and both tools' output under (default: var/parity)")
    args = parser.parse_args()
    sys.stdout.reconfigure(errors="replace")

    RUNNERS = runners()
    artifacts = [a for a in RUNNERS if not args.only or a in args.only]
    if not artifacts:
        print("error: no artifacts to compare", file=sys.stderr)
        return 2
    agent = args.agent
    if agent is None:
        built = subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ROOT / "agent")
        if built.returncode != 0:
            print("error: the agent did not build", file=sys.stderr)
            return 2
        agent = ROOT / "agent" / "target" / "release" / ("forensickle-agent.exe" if WINDOWS else "forensickle-agent")

    out = (args.work or ROOT / "var" / "parity") / ("zimmerman_" + time.strftime("%Y%m%d_%H%M%S"))
    (out / "ours").mkdir(parents=True)
    if args.package:
        package = args.package
        if not package.is_file():
            print(f"error: there is no package at {package}", file=sys.stderr)
            return 2
    else:
        profile = out / "profile.json"
        profile.write_text(json.dumps({
            "forensickle_config": True, "version": "2.0", "profile_name": "parity",
            "artifacts": {a: {"parse": True, "collect": "upload"} for a in artifacts},
        }), encoding="utf-8")
        print(f"Collecting {', '.join(artifacts)} with Forensickle...")
        collected = subprocess.run(
            [str(agent), "collect", "--profile", str(profile), "--output", str(out / "ours")],
            capture_output=True, encoding="utf-8", errors="replace",
        )
        if collected.returncode != 0:
            print(f"error: the agent failed: {collected.stderr.strip() or collected.stdout.strip()}",
                  file=sys.stderr)
            return 2
        [package] = (out / "ours").glob("forensickle_*.zip")
    # The other tools expect the endpoint's own folders, so the package is
    # written out by the agent, which puts each source back where it was
    # and checks it against the hash the manifest records.
    extracted = out / ("package" if args.package else "extracted")
    with zipfile.ZipFile(package) as archive:
        manifest = json.loads(archive.read("manifest.json"))
    written = subprocess.run([str(agent), "extract", str(package), "--to", str(extracted)],
                             capture_output=True, encoding="utf-8", errors="replace")
    if written.returncode != 0:
        print(f"error: the package could not be extracted: {written.stderr.strip() or written.stdout.strip()}",
              file=sys.stderr)
        return 2

    if args.package:
        # What the package does not hold, or holds without its files,
        # cannot be given to the other tool.
        held = {a for a, o in manifest["artifacts"].items()
                if any(s.get("preserved") for s in o.get("source_files", []))}
        missing = [a for a in artifacts if a not in held]
        if missing:
            print(f"not in the package with their files kept, and passed over: {', '.join(missing)}")
        artifacts = [a for a in artifacts if a in held]
        # A package made for another purpose holds the files of artifacts
        # that are not compared here, and a tool pointed at a folder reads
        # whatever it finds there: a database of the same kind that some
        # other artifact kept would be counted as a record this artifact
        # missed. So the tools are given a folder holding only the files of
        # the artifacts compared.
        whole, extracted = extracted, out / "extracted"
        for source in (s for a in artifacts for s in manifest["artifacts"][a].get("source_files", [])
                       if s.get("preserved")):
            place = layout.restored(source)
            if (extracted / place).exists() or not (whole / place).is_file():
                continue
            (extracted / place).parent.mkdir(parents=True, exist_ok=True)
            try:
                os.link(whole / place, extracted / place)
            except OSError:
                shutil.copy2(whole / place, extracted / place)

    results = {}
    for artifact, ref in ((a, r) for a in artifacts for r in RUNNERS[a]):
        outcome = manifest["artifacts"].get(artifact, {})
        # An artifact compared a table at a time is named with the table.
        label = artifact if ref == "zimmerman" else f"{artifact}.{ref[len('zimmerman_'):]}"
        print(f"\n--- {label}: {outcome.get('status')}, {outcome.get('entries')} entries")
        for problem in outcome.get("messages", []):
            print(f"  problem: {problem}")
        for note in outcome.get("notes", []):
            print(f"  note: {note}")
        theirs_dir = out / f"{label}.zimmerman"
        theirs_dir.mkdir()
        try:
            # A mapping may say to compare a sample: {"theirs": column,
            # "ours": field, "one_in": n}, chosen by the same number on
            # both sides.
            wanted = harness.load_mapping(artifact, ref).get("sample")
            one_in = (args.sample or wanted["one_in"]) if wanted else 1
            if wanted and one_in > 1:
                print(f"  comparing one record in {one_in}: those whose {wanted['ours']} divides by {one_in}")
            theirs, log = RUNNERS[artifact][ref](args.ez_tools, extracted, outcome.get("source_files", []), theirs_dir,
                                            (wanted["theirs"], one_in) if wanted else None)
            (out / f"{label}.zimmerman.log").write_text(log, encoding="utf-8")
            try:
                reference = harness.load_mapping(artifact, ref)
                if reference.get("parse_collected") or args.package:
                    # A source read from a running volume changes between
                    # the reading the agent parsed and the copy it kept, and
                    # the other tool is given the copy. So the agent's parser
                    # is run on that same copy: the comparison is then of
                    # two readings of the same bytes. A package made
                    # earlier is always read again, so that the parser
                    # compared is the agent's own and not the one that
                    # made the package.
                    kept = [s for s in outcome.get("source_files", []) if s.get("preserved")]
                    kept = without_database_logs(kept, extracted)
                    again = out / f"{label}.same_bytes.jsonl"
                    # Listed in a file: an artifact of thousands of
                    # sources is more than a command line can hold, and a
                    # path with an equals sign in it cannot be given on one.
                    listed = out / f"{label}.sources.txt"
                    listed.write_text(
                        "".join(f"{s['original_path']}\t{extracted / layout.restored(s)}\n" for s in kept),
                        encoding="utf-8")
                    ran = subprocess.run(
                        [str(agent), "parse", artifact, "--output", str(again), f"@{listed}"],
                        capture_output=True, encoding="utf-8", errors="replace")
                    if ran.returncode != 0:
                        raise harness.BadInput(f"the agent could not parse the kept copy: {ran.stderr.strip()}")
                    print(f"  the agent's parser was run again on the copy {tool_name(artifact, ref)} read: "
                          f"{ran.stdout.strip()}")
                    ours = harness.load_ours(again, artifact, (wanted["ours"], one_in) if wanted else None)
                else:
                    ours = harness.load_ours(package, artifact, (wanted["ours"], one_in) if wanted else None)
            except harness.BadInput:
                ours = []
            if not theirs and not ours:
                results[label] = "NOTHING TO COMPARE: neither tool found a record"
                continue
            report = harness.compare(artifact, ref, ours, theirs)
            # With nothing from the tool, the mapping's filters still decide
            # whether Forensickle has anything of the kind compared.
            if not theirs and not report.get("nothing_to_compare"):
                results[label] = ("NOT COMPARED: the tool returned no records; Forensickle returned "
                                  f"{report.get('ours_kept', len(ours))} of the kind compared")
                continue
        except (harness.BadInput, OSError, json.JSONDecodeError) as error:
            results[label] = f"NOT COMPARED: {error}"
            continue
        if report.get("nothing_to_compare"):
            results[label] = "NOTHING TO COMPARE: neither tool found a record of this kind"
            continue
        (out / f"{label}.report.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        (out / f"{label}.report.txt").write_text(harness.render(report), encoding="utf-8")
        print("\n" + harness.render(report) + "\n")
        results[label] = "AT PARITY" if report["at_parity"] else "BELOW PAR: " + "; ".join(report["reasons"])

    print("=" * 72)
    for artifact, verdict in results.items():
        print(f"{artifact:<22} {verdict}")
    print(f"\nreports and both tools' output: {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out}")
    return 0 if all(v == "AT PARITY" for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
