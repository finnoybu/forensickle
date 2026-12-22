#!/usr/bin/env python3
"""Compare Forensickle with mac_apt on a package from a Mac.

    python3 parity/run_mac_apt.py --package forensickle_HOST_....zip \\
        --mac-apt ~/tools/mac_apt --python ~/tools/venv/bin/python

Writes the package's kept sources back out where they were on the Mac
(`forensickle-agent extract`), runs mac_apt's plugins on those files one
at a time (`mac_apt_artifact_only.py`), and compares what each made of
them with the package's own results. Both read identical bytes, so every
difference is a difference in parsing.

mac_apt needs Python 3.10 or later and its requirements installed; give
the interpreter that has them with --python. Everything is written under
var/parity/mac_apt/, which git ignores, or under --work.

It prints counts and the names of fields. With --values it also prints,
for each field that differs, a few of the values from both sides: those
are from the machine the package was made on.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare as harness  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

# What each plugin is given, as patterns under the extracted sources.
# `~` stands for every person's home folder. A pattern that ends in `/`
# names folders, and any other names files.
PLUGINS = {
    "QUARANTINE": ["~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"],
    "TCC": ["Library/Application Support/com.apple.TCC/TCC.db",
            "~/Library/Application Support/com.apple.TCC/TCC.db"],
    "SPOTLIGHTSHORTCUTS": [
        "~/Library/Group Containers/group.com.apple.spotlight/com.apple.spotlight.Shortcuts*",
        "~/Library/Application Support/com.apple.spotlight/com.apple.spotlight.Shortcuts*",
        "~/Library/Application Support/com.apple.spotlight.Shortcuts",
    ],
    "RECENTITEMS": [
        "~/Library/Application Support/com.apple.sharedfilelist/*.sfl*",
        "~/Library/Application Support/com.apple.sharedfilelist/*/*.sfl*",
        "~/Library/Preferences/*.plist",
    ],
    # The second is where macOS 12 and earlier keep it, one for each person.
    "AUTOSTART": [
        "private/var/db/com.apple.backgroundtaskmanagement/*.btm",
        "~/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm",
    ],
    "CHROMIUM": [
        "~/Library/Application Support/Google/Chrome/Default/",
        "~/Library/Application Support/Google/Chrome/Profile */",
        "~/Library/Application Support/Microsoft Edge/Default/",
        "~/Library/Application Support/Microsoft Edge/Profile */",
        "~/Library/Application Support/BraveSoftware/Brave-Browser/Default/",
        "~/Library/Application Support/BraveSoftware/Brave-Browser/Profile */",
    ],
    "FIREFOX": ["~/Library/Application Support/Firefox/Profiles/*/"],
    "SAFARI": ["~/Library/Safari/History.db", "~/Library/Safari/Bookmarks.plist",
               "~/Library/Safari/Downloads.plist"],
    "SAFARICOOKIES": [
        "~/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
        "~/Library/Cookies/Cookies.binarycookies",
    ],
    "INSTALLHISTORY": ["Library/Receipts/InstallHistory.plist"],
    "BIOME": ["~/Library/Biome/streams/", "private/var/db/biome/streams/"],
    "WIFI": ["Library/Preferences/com.apple.wifi.known-networks.plist",
             "Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist"],
    # This one reads folders of logs.
    "ASL": ["var/log/asl/", "var/log/powermanagement/", "var/log/DiagnosticMessages/",
            "private/var/log/asl/", "private/var/log/powermanagement/", "private/var/log/DiagnosticMessages/"],
    "DOCKITEMS": ["~/Library/Preferences/com.apple.dock.plist"],
    "NOTIFICATIONS": ["~/Library/Group Containers/group.com.apple.usernoted/db2/db"],
    "INETACCOUNTS": ["~/Library/Accounts/Accounts4.sqlite"],
    "APPLIST": ["~/Library/Application Support/com.apple.spotlight/appList.dat"],
    "TERMINALSTATE": ["~/Library/Saved Application State/com.apple.Terminal.savedState/"],
    "LESSHST": ["~/.lesshst", "~/.local/state/lesshst"],
    "DOMAINS": ["Library/Preferences/OpenDirectory/Configurations/Active Directory/"],
    "QUICKLOOK": ["var/folders/*/*/C/com.apple.QuickLook.thumbnailcache/", "private/var/folders/*/*/C/com.apple.QuickLook.thumbnailcache/",
                  "var/folders/*/*/C/com.apple.quicklook.ThumbnailsAgent/com.apple.QuickLook.thumbnailcache/", "private/var/folders/*/*/C/com.apple.quicklook.ThumbnailsAgent/com.apple.QuickLook.thumbnailcache/"],
    "AKD": ["~/Library/Application Support/com.apple.akd/"],
    "CALCULATOR": ["~/Library/Containers/com.apple.calculator/Data/Library/Application Support/default.store"],
    "IMESSAGE": ["~/Library/Messages/chat.db"],
    "WIFI_INTELLIGENCE": ["~/Library/IntelligencePlatform/Artifacts/internal/views.db"],
    "SIRI": ["~/Library/Daemon Containers/*/Data/AgentSessionKit/AgentSessionStore.sqlite"],
    "LAUNCHPAD": ["var/folders/*/*/0/com.apple.dock.launchpad/db/db",
                  "private/var/folders/*/*/0/com.apple.dock.launchpad/db/db"],
}

# What is compared: the artifact, the name its mapping has for the
# reference, the plugin, and the table of the plugin's the rows are in. A
# plugin writes a table again, with a number after its name, for each
# input it is given.
PAIRS = [
    ("quarantine_events", "mac_apt", "QUARANTINE", "Quarantine"),
    ("tcc_database", "mac_apt", "TCC", "TCC"),
    ("spotlight_shortcuts", "mac_apt", "SPOTLIGHTSHORTCUTS", "SpotlightShortcuts"),
    ("recent_items", "mac_apt", "RECENTITEMS", "RecentItems"),
    ("login_items", "mac_apt", "AUTOSTART", "AutoStart"),
    ("chrome_history", "mac_apt_visits", "CHROMIUM", "Browser"),
    ("chrome_history", "mac_apt_downloads", "CHROMIUM", "Browser"),
    ("edge_history", "mac_apt_visits", "CHROMIUM", "Browser"),
    ("brave_history", "mac_apt_visits", "CHROMIUM", "Browser"),
    ("browser_extensions", "mac_apt", "CHROMIUM", "Browser_Extensions"),
    ("firefox_history", "mac_apt_visits", "FIREFOX", "Firefox"),
    ("browser_autofill", "mac_apt_firefox", "FIREFOX", "Firefox_FormHistory"),
    ("safari_history", "mac_apt_visits", "SAFARI", "Safari"),
    ("browser_bookmarks", "mac_apt_safari", "SAFARI", "Safari"),
    ("browser_cookies", "mac_apt_safari", "SAFARICOOKIES", "Safari Cookies"),
    ("installed_apps", "mac_apt", "INSTALLHISTORY", "InstallHistory"),
    ("biome", "mac_apt", "BIOME", "Biome"),
    ("network_history", "mac_apt", "WIFI", "Wifi"),
    ("asl_log", "mac_apt", "ASL", "asl_ver2"),
    ("dock_items", "mac_apt", "DOCKITEMS", "Dock Items"),
    ("notifications", "mac_apt", "NOTIFICATIONS", "Notifications"),
    ("internet_accounts", "mac_apt", "INETACCOUNTS", "InternetAccounts"),
    ("spotlight_app_list", "mac_apt", "APPLIST", "Apps"),
    ("launchpad_items", "mac_apt", "LAUNCHPAD", "Launchpad Items"),
    ("terminal_saved_state", "mac_apt", "TERMINALSTATE", "TerminalState"),
    ("less_history", "mac_apt", "LESSHST", "LessHistory"),
    ("directory_services", "mac_apt", "DOMAINS", "Domain_ActiveDirectory"),
    ("quicklook_cache", "mac_apt", "QUICKLOOK", "QuickLook"),
    ("authkit", "mac_apt_apps", "AKD", "AKD_Auths"),
    ("authkit", "mac_apt_devices", "AKD", "AKD_Devices"),
    ("authkit", "mac_apt_emails", "AKD", "AKD_Emails"),
    ("wifi_intelligence", "mac_apt_connects", "WIFI_INTELLIGENCE", "Wifi_Intelligence"),
    ("wifi_intelligence", "mac_apt_disconnects", "WIFI_INTELLIGENCE", "Wifi_Intelligence"),
    ("siri_sessions", "mac_apt", "SIRI", "Siri History"),
    ("calculator_history", "mac_apt", "CALCULATOR", "CalculatorHistory"),
    ("messages", "mac_apt", "IMESSAGE", "IMessages"),
]


def inputs(sources: Path, patterns: list[str]) -> list[Path]:
    """The extracted files and folders a plugin is given."""
    homes = [home for base in ("Users", "var/root", "private/var/root")
             for home in ([sources / base] if "root" in base else sorted((sources / base).glob("*")))
             if home.is_dir() and home.name != "Shared"]
    found: list[Path] = []
    for pattern in patterns:
        folders = pattern.endswith("/")
        pattern = pattern.rstrip("/")
        if pattern.startswith("~/"):
            bases, rest = homes, pattern[2:]
        else:
            bases, rest = [sources], pattern
        for base in bases:
            for path in sorted(base.glob(rest)):
                if path.is_dir() == folders and path not in found:
                    found.append(path)
    return found


def prepare(plugin: str, given: list[Path]) -> None:
    """Makes the folders a plugin expects and a package does not hold. A
    package keeps files, so a folder that was empty on the Mac is not
    written out again, and mac_apt's BIOME plugin stops at a stream that
    has no `local` folder."""
    if plugin == "BIOME":
        for streams in given:
            for stream in streams.glob("*/*"):
                if stream.is_dir():
                    (stream / "local").mkdir(exist_ok=True)
    # Run on loose files, mac_apt's AKD plugin looks for two of the three
    # databases under names macOS does not give them. Each is given a
    # copy under the name looked for, with the files that go with it.
    if plugin == "AKD":
        for folder in given:
            for real, looked_for in (("devicelist.db", "device.db"), ("privateEmails.db", "email.db")):
                for ending in ("", "-wal", "-shm"):
                    if (folder / (real + ending)).is_file():
                        shutil.copyfile(folder / (real + ending), folder / (looked_for + ending))


def run_plugin(plugin: str, given: list[Path], mac_apt: Path, python: str, out: Path) -> str | None:
    """Runs one plugin, writing JSON lines to `out`. Gives back what went
    wrong, if anything did."""
    out.mkdir(parents=True, exist_ok=True)
    command = [python, "mac_apt_artifact_only.py", "-j", "-o", str(out), "-i",
               *[str(path) for path in given], "--", plugin]
    done = subprocess.run(command, cwd=mac_apt, capture_output=True, text=True)
    (out.parent / f"{plugin}.log").write_text(done.stdout + done.stderr, encoding="utf-8")
    if done.returncode != 0:
        return f"mac_apt ended with status {done.returncode}; see {out.parent / (plugin + '.log')}"
    return None


def table_rows(out: Path, table: str) -> list[dict]:
    """The rows of a plugin's table, from every file it wrote of it."""
    wanted = re.compile(re.escape(table) + r"\d*\.jsonl")
    rows: list[dict] = []
    for path in sorted(out.rglob("*.jsonl")):
        if wanted.fullmatch(path.name):
            with open(path, encoding="utf-8") as stream:
                rows.extend(json.loads(line) for line in stream if line.strip())
    return rows


def biome_offsets(ours: list[dict], theirs: list[dict]) -> list[dict]:
    """mac_apt's rows with each record's place given as Forensickle gives
    it: where what the record holds starts. In a file of the current form
    mac_apt gives where the record starts, which is eight bytes before;
    in one of the earlier form (macOS 12 and before) it gives the same
    place as Forensickle. Which form a file is, Forensickle's own rows
    say."""
    earlier = {row.get("source") for row in ours if row.get("format_version") == 1}
    settled = []
    for row in theirs:
        source = str(row.get("Source", ""))
        current = not any(path and source.endswith(path) for path in earlier)
        if current and str(row.get("Offset", "")).strip():
            row = {**row, "Offset": float(row["Offset"]) + 8}
        settled.append(row)
    return settled


def without_values(report: str) -> str:
    """A report with the lines that quote values left out."""
    return "\n".join(line for line in report.splitlines()
                     if not re.match(r"\s+(missing: |.*: ours=)", line))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--package", type=Path, required=True, help="a package collected on a Mac, with its sources kept")
    parser.add_argument("--mac-apt", type=Path, required=True, help="the folder mac_apt is in")
    parser.add_argument("--python", default=sys.executable, help="the Python that has mac_apt's requirements")
    parser.add_argument("--agent", type=Path, default=ROOT / "agent" / "target" / "release" / "forensickle-agent")
    parser.add_argument("--work", type=Path, default=ROOT / "var" / "parity" / "mac_apt")
    parser.add_argument("--only", action="append", help="compare this artifact alone; may be given again")
    parser.add_argument("--values", action="store_true", help="also print values that differ, from both sides")
    args = parser.parse_args()

    extracted = args.work / "root"
    if not (extracted / "sources").is_dir():
        args.work.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(args.agent), "extract", str(args.package), "--to", str(extracted)], check=True)
    sources = extracted / "sources"

    # A folder for each run: mac_apt adds to what a folder already holds.
    outputs = args.work / time.strftime("out-%Y%m%d-%H%M%S")
    pairs = [pair for pair in PAIRS if not args.only or pair[0] in args.only]
    failed: dict[str, str] = {}
    ran: set[str] = set()
    verdicts = []
    for artifact, reference, plugin, table in pairs:
        out = outputs / plugin
        if plugin not in ran:
            ran.add(plugin)
            given = inputs(sources, PLUGINS[plugin])
            if not given:
                failed[plugin] = "the package kept none of the files it reads"
            else:
                prepare(plugin, given)
                wrong = run_plugin(plugin, given, args.mac_apt, args.python, out)
                if wrong:
                    failed[plugin] = wrong
        name = f"{artifact} vs {reference}"
        if plugin in failed:
            print(f"{name}\n\nNOT COMPARED  {failed[plugin]}\n")
            verdicts.append((name, "not compared"))
            continue
        try:
            ours = harness.load_ours(args.package, artifact)
            theirs = table_rows(out, table)
            if artifact == "biome":
                theirs = biome_offsets(ours, theirs)
            report = harness.compare(artifact, reference, ours, theirs)
        except harness.BadInput as error:
            print(f"{name}\n\nNOT COMPARED  {error}\n")
            verdicts.append((name, "not compared"))
            continue
        said = harness.render(report)
        print((said if args.values else without_values(said)) + "\n")
        verdicts.append((name, "at parity" if report["at_parity"] else "BELOW PAR"))

    width = max(len(name) for name, _ in verdicts)
    for name, verdict in verdicts:
        print(f"{name:<{width}}  {verdict}")
    return 0 if all(verdict == "at parity" for _, verdict in verdicts) else 1


if __name__ == "__main__":
    sys.exit(main())
