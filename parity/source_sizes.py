"""Says how large the sources of a package were, largest first.

For deciding which parsers have to read their source in pieces: a parser
that holds a whole source in memory costs the endpoint as much memory as
the source is large. Each artifact is given with how many sources it had,
their sizes together and its largest one. Only the last part of a
source's path is printed. The package's own log is read for the most
memory the collection held at one time, where the agent recorded it.

    py parity\\source_sizes.py <package.zip> [how many artifacts to list]
"""
import json
import sys
import zipfile

PEAK = "the most memory held at one time: "


def megabytes(size):
    return f"{size / (1 << 20):,.1f} MB"


def sizes(manifest):
    """One row for each artifact with a source: (largest, total, count, id, name)."""
    rows = []
    for artifact, outcome in manifest.get("artifacts", {}).items():
        sources = [s for s in outcome.get("source_files") or [] if isinstance(s.get("size"), int)]
        if not sources:
            continue
        largest = max(sources, key=lambda source: source["size"])
        name = str(largest.get("original_path", "")).replace("/", "\\").rsplit("\\", 1)[-1]
        rows.append((largest["size"], sum(s["size"] for s in sources), len(sources), artifact, name))
    return sorted(rows, reverse=True)


def peak(log_text):
    """What the log says of the most memory held, or None where it says nothing."""
    for line in log_text.splitlines():
        if PEAK in line:
            return line.split(PEAK, 1)[1].strip()
    return None


def report(package, most=30):
    with zipfile.ZipFile(package) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        log_name = manifest.get("log") or "collection.log"
        log_text = archive.read(log_name).decode("utf-8", "replace") if log_name in archive.namelist() else ""
    rows = sizes(manifest)
    lines = [f"{'largest source':>16}  {'all sources':>14}  {'count':>6}  artifact (largest source)"]
    for largest, total, count, artifact, name in rows[:most]:
        lines.append(f"{megabytes(largest):>16}  {megabytes(total):>14}  {count:>6}  {artifact} ({name})")
    if len(rows) > most:
        lines.append(f"... and {len(rows) - most} more artifact(s) with smaller sources")
    if not rows:
        lines.append("the manifest lists no source with a size")
    said = peak(log_text)
    lines.append(f"most memory held at one time: {said}" if said else "the log does not say how much memory was held")
    return lines


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    print("\n".join(report(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 30)))
