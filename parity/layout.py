"""Where a kept source is once a package has been extracted.

Inside a package each source is under its own name in a folder named for
the folder it was in on the endpoint, which keeps every name short. The
agent's `extract` command puts each one back at the path it had, under
`sources/`, so that a tool which expects the endpoint's own layout can be
pointed at it. This says where that is, from what the manifest records of
a source: the same rules as the agent's (`layout` and `extract` in the
agent's source), kept here so the checks need not ask it file by file.
"""

import re

_FORBIDDEN = re.compile(r'[\x00-\x1f\x7f-\x9f:*?"<>|]')


def _parts(original_path: str) -> list[str]:
    unified = original_path.replace("\\", "/")
    parts = []
    if unified.startswith("//"):
        rest = unified[2:]
        if rest.startswith(("?/", "./")):
            unified = rest[2:]
        else:
            parts.append("UNC")
            unified = rest
    for part in unified.split("/"):
        part = part.rstrip(":")
        if part in ("", "."):
            continue
        cleaned = _FORBIDDEN.sub("_", part)
        parts.append("_" if set(cleaned) == {"."} else cleaned)
    return parts


def original(original_path: str) -> str:
    """`C:\\Windows\\x` is `sources/C/Windows/x`; a network path is under
    `sources/UNC/`."""
    return "/".join(["sources", *_parts(original_path)])


def restored(source: dict) -> str:
    """Where `extract` writes a source the manifest lists as kept. A second
    reading of a file, kept to one side in the package, is to one side here
    too, with the number the package gave it."""
    place = original(source["original_path"])
    package_path = source.get("package_path") or ""
    if not package_path.startswith("sources_reread/"):
        return place
    artifact = package_path.split("/")[1]
    at = place[len("sources/"):]
    own, stored = at.rsplit("/", 1)[-1], package_path.rsplit("/", 1)[-1]
    number = stored[len(own):] if stored.startswith(own) and re.fullmatch(r"\.\d+", stored[len(own):]) else ""
    return f"sources_reread/{artifact}/{at}{number}"
