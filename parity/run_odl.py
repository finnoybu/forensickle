"""Compares Forensickle's reading of OneDrive's logs with odl.py's.

odl.py (Yogesh Khatri, https://github.com/ydkhatri/OneDrive) reads one
folder of logs at a time and writes a CSV. This runs it on each folder of
logs a Forensickle package kept, with -d so that it writes every line, and
compares line for line: when, where in OneDrive's code, and the text.

    py parity\\run_odl.py --odl var\\tools\\odl\\odl.py --package var\\od_run\\<package>.zip

odl.py needs the Python packages pycryptodome and construct.

The logs hold millions of lines, so they are compared a log at a time and
only the counts and a few examples are kept.
"""
import argparse
import ast
import csv
import io
import json
import subprocess
import sys
import time
import zipfile
from collections import Counter
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENDINGS = (".odl", ".odlgz", ".odlsent", ".aodl")


def their_time(text: str):
    """UTC epoch milliseconds from `2026-11-06 16:46:12.345000`."""
    if not text:
        return None
    moment = datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
    return int(moment.timestamp()) * 1000 + moment.microsecond // 1000


def their_params(text: str) -> list:
    """odl.py writes no text as nothing, one as itself and several as a
    Python list."""
    if not text:
        return []
    if text.startswith("[") and text.endswith("]"):
        try:
            listed = ast.literal_eval(text)
            if isinstance(listed, list):
                return [str(item) for item in listed]
        except (ValueError, SyntaxError):
            pass
    return [text]


def theirs_by_log(path: Path) -> dict:
    """{log's file name: [(index, time, code file, function, texts)]}"""
    csv.field_size_limit(1 << 30)
    found: dict = {}
    with open(path, encoding="utf-8", newline="") as stream:
        # Written without a newline setting on Windows, the file has an
        # empty line after each row.
        for row in csv.DictReader(line for line in stream if line.strip("\r\n")):
            found.setdefault(row["Filename"], []).append((
                int(row["File_Index"]), their_time(row["Timestamp"]), row["Code_File"], row["Function"],
                their_params(row["Params_Decoded"])))
    return found


def ours_by_log(package: zipfile.ZipFile):
    """Yields (the log's path, [(index, time, code file, function, texts)])
    in the order the package has them, which is a log at a time."""
    parts = sorted((n for n in package.namelist()
                    if n.startswith("results/onedrive_logs.") and n.endswith(".jsonl")),
                   key=lambda n: int(n.split(".")[-2]))

    def entries():
        for part in parts:
            with package.open(part) as raw:
                for line in io.TextIOWrapper(raw, encoding="utf-8"):
                    if line.strip():
                        yield json.loads(line)

    for source, group in groupby(entries(), key=lambda e: e["source"]):
        yield source, [(e["index"], e["timestamp"], e["code_file"], e["function"], e["params"] or [])
                       for e in group if not e["error"]]


def squashed(texts: list) -> list:
    """Texts as both tools would give them were they to agree: however each
    writes the ends of lines inside one, and without the space either
    leaves at an end."""
    return [" ".join(t.split()) for t in texts if t.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--odl", type=Path, required=True, help="path to odl.py")
    parser.add_argument("--package", type=Path, required=True, help="a package whose onedrive_logs sources were kept")
    args = parser.parse_args()
    sys.stdout.reconfigure(errors="replace")

    out = ROOT / "var" / "parity" / ("odl_" + time.strftime("%Y%m%d_%H%M%S"))
    extracted = out / "extracted"
    extracted.mkdir(parents=True)
    with zipfile.ZipFile(args.package) as package:
        manifest = json.loads(package.read("manifest.json"))
        kept = [s for s in manifest["artifacts"]["onedrive_logs"]["source_files"] if s.get("preserved")]
        if not kept:
            print("error: the package kept no OneDrive sources", file=sys.stderr)
            return 2
        wanted = [s for s in kept
                  if s["original_path"].lower().endswith(ENDINGS + ("general.keystore", "obfuscationstringmap.txt"))]
        for source in wanted:
            package.extract(source["package_path"], extracted)
        # Each folder of logs, with the path its logs had on the machine.
        folders: dict = {}
        for source in wanted:
            if source["original_path"].lower().endswith(ENDINGS):
                local = (extracted / source["package_path"]).parent
                folders.setdefault(local, {})[Path(source["package_path"]).name] = source["original_path"]
        theirs: dict = {}
        for number, (folder, names) in enumerate(sorted(folders.items())):
            written = out / f"odl_{number:02}.csv"
            ran = subprocess.run([sys.executable, str(args.odl), "-d", "-o", str(written), str(folder)],
                                 capture_output=True, encoding="utf-8", errors="replace")
            (out / f"odl_{number:02}.log").write_text(ran.stdout + ran.stderr, encoding="utf-8")
            if ran.returncode != 0 or not written.exists():
                print(f"error: odl.py failed on {folder}:\n{(ran.stdout + ran.stderr)[-2000:]}", file=sys.stderr)
                return 2
            rows = theirs_by_log(written)
            print(f"odl.py: {folder.name}: {sum(map(len, rows.values()))} lines in {len(rows)} logs")
            for name, lines in rows.items():
                if name in names:
                    theirs[names[name]] = lines

        totals = {"logs": 0, "lines_ours": 0, "lines_theirs": 0, "matched": 0}
        fields = ("timestamp", "code_file", "function", "params")
        equal = dict.fromkeys(fields, 0)
        examples: dict = {field: [] for field in fields}
        only_ours, only_theirs = [], []
        kinds: Counter = Counter()
        only_theirs_text: Counter = Counter()
        only_ours_text: Counter = Counter()
        seen = set()
        for source, ours in ours_by_log(package):
            seen.add(source)
            mine = {line[0]: line for line in ours}
            other = {line[0]: line for line in theirs.get(source, [])}
            totals["logs"] += 1
            totals["lines_ours"] += len(mine)
            totals["lines_theirs"] += len(other)
            if len(mine) != len(other) and len(only_ours) + len(only_theirs) < 20:
                (only_ours if len(mine) > len(other) else only_theirs).append(
                    f"{source}: ours {len(mine)}, theirs {len(other)}")
            for index in mine.keys() & other.keys():
                totals["matched"] += 1
                a, b = mine[index], other[index]
                for place, field in enumerate(fields, start=1):
                    left, right = a[place], b[place]
                    if field == "params":
                        left, right = squashed(left), squashed(right)
                    if left == right or (left in (None, "") and right in (None, "")):
                        equal[field] += 1
                    elif field == "params":
                        # What each has that the other lacks.
                        rest = list(left)
                        extra = [t for t in right if t not in rest or rest.remove(t)]
                        kinds["only theirs has text" if extra and not rest else
                              "only ours has text" if rest and not extra else "both have text the other lacks"] += 1
                        only_theirs_text.update(t[:40] for t in extra)
                        only_ours_text.update(t[:40] for t in rest)
                        if len(examples[field]) < 8:
                            examples[field].append({"log": source, "line": index, "ours": left, "theirs": right})
                    elif len(examples[field]) < 8:
                        examples[field].append({"log": source, "line": index, "ours": left, "theirs": right})
        missed = [source for source in theirs if source not in seen and theirs[source]]

    report = {"totals": totals, "equal": equal, "examples": examples,
              "logs_with_more_lines_ours": only_ours, "logs_with_more_lines_theirs": only_theirs,
              "logs_only_theirs": missed[:50], "lines_whose_text_differs": dict(kinds),
              "text_only_theirs_has": only_theirs_text.most_common(60),
              "text_only_ours_has": only_ours_text.most_common(60)}
    (out / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nLOGS     {totals['logs']} read by Forensickle; {len(missed)} that only odl.py has lines for")
    print(f"LINES    ours {totals['lines_ours']}, theirs {totals['lines_theirs']}, "
          f"matched by log and line number {totals['matched']}")
    print("VALUES   on matched lines")
    for field in fields:
        share = 100 * equal[field] / totals["matched"] if totals["matched"] else 0
        print(f"  {field:<10} {equal[field]} of {totals['matched']} equal  {share:.2f}%")
    for kind, count in kinds.most_common():
        print(f"    {kind}: {count} lines")
    for name, texts in (("theirs", only_theirs_text), ("ours", only_ours_text)):
        if texts:
            print(f"    commonest text only {name} has: " + ", ".join(f"{t!r} x{n}" for t, n in texts.most_common(12)))
    whole = (totals["lines_ours"] == totals["lines_theirs"] == totals["matched"] and not missed
             and all(equal[f] == totals["matched"] for f in fields))
    print(f"\nVERDICT  {'AT PARITY' if whole else 'DIFFERENCES: see report.json'}")
    print(f"report and odl.py's output: {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
