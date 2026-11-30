"""Verification and storage of collection packages.

A package is the zip an agent writes in standalone mode (see
agent/crates/forensickle-agent/src/package.rs). Nothing in it is trusted: every name,
size and hash is checked before the package is accepted, and the package is
stored exactly as received so the evidence is never rewritten.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

MANIFEST_VERSION = 2
ENVELOPE_SCHEMA_VERSION = 2
MAX_ENTRIES = 100_000
MAX_JSON_BYTES = 512 * 1024 * 1024
_CHUNK = 1024 * 1024
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class PackageRejected(Exception):
    """The package failed verification. `problems` says why, one line each."""

    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


class TenantMismatch(PackageRejected):
    """The package was collected for a different tenant."""


@dataclass
class Verified:
    manifest: dict[str, Any]
    entries_by_artifact: dict[str, int] = field(default_factory=dict)
    sources_verified: int = 0


def _safe_name(name: str) -> bool:
    """True for a plain relative POSIX path that cannot leave its directory."""
    if not name or "\\" in name or "\x00" in name or name.startswith("/"):
        return False
    parts = PurePosixPath(name).parts
    return bool(parts) and all(p not in ("", ".", "..") and ":" not in p for p in parts)


def _sha256_of(archive: zipfile.ZipFile, name: str) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    with archive.open(name) as stream:
        while chunk := stream.read(_CHUNK):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _read_json(archive: zipfile.ZipFile, name: str) -> Any:
    if archive.getinfo(name).file_size > MAX_JSON_BYTES:
        raise ValueError(f"{name} is larger than {MAX_JSON_BYTES} bytes")
    with archive.open(name) as stream:
        return json.load(stream)


def verify(path: Path, tenant_id: str) -> Verified:
    """Check a package end to end. Raises PackageRejected with every problem found."""
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise PackageRejected([f"not a readable zip file: {exc}"]) from exc

    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_ENTRIES:
            raise PackageRejected([f"package has more than {MAX_ENTRIES} entries"])
        names = [info.filename for info in infos]
        problems = [f"unsafe entry name: {name!r}" for name in names if not _safe_name(name)]
        if len(set(names)) != len(names):
            problems.append("package contains duplicate entry names")
        if "manifest.json" not in names:
            problems.append("manifest.json is missing")
        if problems:
            raise PackageRejected(problems)
        present = set(names)

        try:
            manifest = _read_json(archive, "manifest.json")
            if not isinstance(manifest, dict):
                raise ValueError("not a JSON object")
            identity = manifest["identity"]
            instance_id = identity["instance_id"]
            collection_id = manifest["collection_id"]
            package_tenant = identity.get("tenant_id", "")
            artifacts = manifest["artifacts"]
            if not isinstance(artifacts, dict):
                raise ValueError("'artifacts' is not an object")
        except (ValueError, KeyError, TypeError) as exc:
            raise PackageRejected([f"manifest.json is malformed: {exc!r}"]) from exc

        if manifest.get("manifest_version") != MANIFEST_VERSION:
            problems.append(f"unsupported manifest_version {manifest.get('manifest_version')!r}")
        # Null when the agent could not read every input (it was not
        # elevated). Such a package is still evidence; it just cannot be
        # matched to a device without a person.
        if instance_id is not None and not (isinstance(instance_id, str) and _HEX64.match(instance_id)):
            problems.append("identity.instance_id is not a SHA-256 hex digest")
        if identity.get("instance_grade") not in ("strong", "weak", "incomplete"):
            problems.append("identity.instance_grade is not strong, weak or incomplete")
        if (instance_id is None) != (identity.get("instance_grade") == "incomplete"):
            problems.append("identity.instance_id and instance_grade disagree")
        if not isinstance(collection_id, str) or not _GUID.match(collection_id):
            problems.append("collection_id is not a GUID")
        if package_tenant and package_tenant != tenant_id:
            raise TenantMismatch([f"package belongs to tenant {package_tenant!r}, not this one"])
        if problems:
            raise PackageRejected(problems)

        result = Verified(manifest=manifest)
        for artifact_id, outcome in artifacts.items():
            try:
                _verify_artifact(archive, present, artifact_id, outcome, identity, result, problems)
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                problems.append(f"{artifact_id}: malformed record: {exc!r}")
        if problems:
            raise PackageRejected(problems)
        return result


def _verify_artifact(
    archive: zipfile.ZipFile,
    present: set[str],
    artifact_id: str,
    outcome: dict[str, Any],
    identity: dict,
    result: Verified,
    problems: list[str],
) -> None:
    for record in outcome.get("source_files", []):
        if not record.get("preserved"):
            continue
        package_path = record.get("package_path")
        if package_path not in present:
            problems.append(f"{artifact_id}: source {package_path!r} is listed but not in the package")
            continue
        sha256, size = _sha256_of(archive, package_path)
        if sha256 != record["sha256"] or size != record["size"]:
            problems.append(
                f"{artifact_id}: {package_path} does not match its recorded hash "
                f"(recorded {record['sha256']}, found {sha256})"
            )
        else:
            result.sources_verified += 1

    result_path = outcome.get("result_path")
    if result_path is None:
        return
    if result_path not in present:
        problems.append(f"{artifact_id}: result {result_path!r} is listed but not in the package")
        return
    envelope = _read_json(archive, result_path)
    if envelope.get("schema_version") != ENVELOPE_SCHEMA_VERSION:
        problems.append(f"{artifact_id}: unsupported result schema_version {envelope.get('schema_version')!r}")
    if envelope.get("artifact_id") != artifact_id:
        problems.append(f"{artifact_id}: result file is for {envelope.get('artifact_id')!r}")
    if envelope.get("identity") != identity:
        problems.append(f"{artifact_id}: result is from a different endpoint than the manifest")
    entries = envelope.get("entries")
    if not isinstance(entries, list):
        problems.append(f"{artifact_id}: result has no 'entries' list")
    else:
        result.entries_by_artifact[artifact_id] = len(entries)


class PackageStore:
    """Packages on disk, addressed by the SHA-256 of the package file."""

    def __init__(self, data_dir: Path):
        self.root = Path(data_dir) / "packages"
        self.incoming = Path(data_dir) / "incoming"
        self.root.mkdir(parents=True, exist_ok=True)
        self.incoming.mkdir(parents=True, exist_ok=True)

    def receive(self, stream: BinaryIO, max_bytes: int) -> tuple[Path, str, int] | None:
        """Spool an upload to disk, hashing it. Returns None if it exceeds max_bytes."""
        digest, size = hashlib.sha256(), 0
        temp = self.incoming / f"upload-{time.time_ns()}.zip"
        try:
            with temp.open("wb") as out:
                while chunk := stream.read(_CHUNK):
                    size += len(chunk)
                    if size > max_bytes:
                        temp.unlink(missing_ok=True)
                        return None
                    digest.update(chunk)
                    out.write(chunk)
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
        return temp, digest.hexdigest(), size

    def exists(self, package_id: str) -> bool:
        return (self.root / package_id / "ingest.json").is_file()

    def commit(self, temp: Path, package_id: str, record: dict[str, Any], manifest: dict[str, Any]) -> None:
        target = self.root / package_id
        target.mkdir(parents=True, exist_ok=True)
        shutil.move(str(temp), target / "package.zip")
        (target / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        # Written last: its presence is what marks the package as ingested.
        (target / "ingest.json").write_text(json.dumps(record, indent=2), encoding="utf-8")

    def record(self, package_id: str) -> dict[str, Any] | None:
        if not _HEX64.match(package_id) or not self.exists(package_id):
            return None
        return json.loads((self.root / package_id / "ingest.json").read_text(encoding="utf-8"))

    def records(self) -> list[dict[str, Any]]:
        found = [self.record(p.name) for p in self.root.iterdir() if p.is_dir()]
        return sorted((r for r in found if r), key=lambda r: r["received"], reverse=True)
