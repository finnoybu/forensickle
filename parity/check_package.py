"""Checks a package against its own manifest.

Every source the manifest says was kept is read out of the package and
hashed, and the hash must be the one the agent recorded when it read the
source from the endpoint. Every artifact whose entries are in files of
lines must have as many lines as it says it has entries. Nothing is
extracted: entries are read in a stream. A package with neither a kept
source nor such a file has nothing to check, and is not reported as agreeing.

    py parity\\check_package.py <package.zip>
"""
import hashlib
import json
import sys
import zipfile


def check(package):
    problems = []
    with zipfile.ZipFile(package) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            problems.append("the package holds two entries of the same name")
        manifest = json.loads(archive.read("manifest.json"))
        sources = lines = 0
        for artifact, outcome in manifest["artifacts"].items():
            for source in outcome["source_files"]:
                kept = source.get("package_path")
                if not kept:
                    continue
                digest, size = hashlib.sha256(), 0
                try:
                    with archive.open(kept) as entry:
                        for block in iter(lambda: entry.read(1 << 20), b""):
                            digest.update(block)
                            size += len(block)
                except (zipfile.BadZipFile, KeyError) as error:
                    problems.append(f"{artifact}: {kept} cannot be read from the package: {error}")
                    continue
                sources += 1
                # A file read a second time by a later artifact is kept under
                # the first reading's path when it had not changed, so the
                # hash is checked and the size with it.
                if digest.hexdigest() != source["sha256"] or size != source["size"]:
                    problems.append(f"{artifact}: {kept} is not what was read from the endpoint")
            path = outcome.get("result_path")
            if not path:
                continue
            envelope = json.loads(archive.read(path))
            parts = envelope.get("entries_files") or []
            if not parts:
                continue
            count = 0
            for part in parts:
                try:
                    with archive.open(part) as entry:
                        count += sum(1 for _ in entry)
                except (zipfile.BadZipFile, KeyError) as error:
                    problems.append(f"{artifact}: {part} cannot be read from the package: {error}")
            lines += count
            if count != envelope.get("entry_count"):
                problems.append(
                    f"{artifact}: {count} lines of entries, {envelope.get('entry_count')} recorded"
                )
    print(f"{len(manifest['artifacts'])} artifacts, {sources} kept sources hashed, "
          f"{lines} lines of entries counted")
    for problem in problems:
        print("PROBLEM", problem)
    if not problems and not sources and not lines:
        # A package that keeps no source and has no entries in files of
        # lines has nothing here to be held against. That is not agreement.
        print("NOTHING WAS CHECKED: the package keeps no source and has no entries in files of lines")
        return False
    print("the package agrees with its manifest" if not problems else f"{len(problems)} problem(s)")
    return not problems


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(0 if check(sys.argv[1]) else 1)
