"""Package ingest: what the tenant accepts, and everything it must refuse."""
from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from forensickle_tenant.app import Settings, create_app

TENANT = "tenant-a"
TOKEN = "test-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ENDPOINT = "ab" * 32  # an instance ID
COLLECTION = "01a22859-d551-7abc-8def-0123456789ab"
HOSTS = b"127.0.0.1 localhost\n10.9.8.7 c2.example.net\n"


def identity(tenant_id: str = TENANT, endpoint_id: str | None = ENDPOINT, grade: str = "strong") -> dict:
    return {
        "tenant_id": tenant_id, "instance_id": endpoint_id, "instance_grade": grade,
        "instance_source": "smbios_uuid+tpm_key+machine_guid",
        "firmware_uuid": "4c4c4544-0042-3510-8056-b4c04f4b4e32", "tpm_key_hash": "9f" * 32,
        "os_install_id": "d2b5e1a0-7c1f-4e0b-9b55-0c6a7e1f2a33", "vm_generation_id": None,
        "virtual_machine": False, "hardware_model": "Dell Inc. XPS 15",
        "hostname": "WS-01", "os": "windows", "os_version": "", "architecture": "x86_64",
    }


def build_package(
    *,
    tenant_id: str = TENANT,
    source_bytes: bytes = HOSTS,
    recorded_bytes: bytes = HOSTS,
    envelope_endpoint: str = ENDPOINT,
    extra_entries: dict[str, bytes] | None = None,
) -> bytes:
    """A package in the shape the agent writes: one artifact, parsed and collected."""
    source = {
        "original_path": "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "size": len(recorded_bytes),
        "sha256": hashlib.sha256(recorded_bytes).hexdigest(),
        "modified": 1_795_000_000_000,
        "preserved": True,
        "package_path": "sources/etc/hosts",
    }
    envelope = {
        "schema_version": 2, "artifact_id": "hosts_file",
        "identity": identity(tenant_id, envelope_endpoint),
        "parse_time": 1_795_000_000_500, "parsed_on": "endpoint", "parser_version": "0.1.0",
        "source_files": [source],
        "entries": [
            {"source": source["original_path"], "line": 1, "ip": "127.0.0.1",
             "hostnames": ["localhost"], "comment": None, "raw": "127.0.0.1 localhost"},
            {"source": source["original_path"], "line": 2, "ip": "10.9.8.7",
             "hostnames": ["c2.example.net"], "comment": None, "raw": "10.9.8.7 c2.example.net"},
        ],
    }
    manifest = {
        "manifest_version": 2, "agent_version": "0.1.0", "mode": "standalone",
        "collection_id": COLLECTION,
        "history": {"current_boot": 1_794_990_000_000, "source": "system_event_log",
                    "boots": [{"id": "4410", "time": 1_794_990_000_000}]},
        "identity": identity(tenant_id), "profile_name": "triage",
        "started": 1_795_000_000_000, "finished": 1_795_000_001_000,
        "artifacts": {
            "hosts_file": {
                "status": "parsed_and_collected", "parse_on": "endpoint", "entries": 2,
                "result_path": "results/hosts_file.json", "source_files": [source],
                "messages": [], "duration_ms": 3,
            },
            "process_list": {
                "status": "collector_not_ported", "parse_on": "endpoint", "entries": None,
                "result_path": None, "source_files": [], "messages": ["not yet"], "duration_ms": 0,
            },
        },
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("sources/etc/hosts", source_bytes)
        z.writestr("results/hosts_file.json", json.dumps(envelope))
        for name, data in (extra_entries or {}).items():
            z.writestr(name, data)
        z.writestr("manifest.json", json.dumps(manifest))
    return buf.getvalue()


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "data"


@pytest.fixture
def client(data_dir: Path) -> TestClient:
    return TestClient(create_app(Settings(tenant_id=TENANT, data_dir=data_dir, ingest_token=TOKEN)))


def upload(client: TestClient, data: bytes, headers: dict | None = AUTH):
    return client.post("/api/v1/packages", files={"package": ("p.zip", data)}, headers=headers or {})


def stored_packages(data_dir: Path) -> list[Path]:
    return list((data_dir / "packages").glob("*/package.zip"))


def test_accepts_a_valid_package_and_stores_it_unchanged(client, data_dir):
    data = build_package()
    response = upload(client, data)
    assert response.status_code == 201, response.text
    record = response.json()
    assert record["package_id"] == hashlib.sha256(data).hexdigest()
    assert record["instance_id"] == ENDPOINT
    assert record["instance_grade"] == "strong"
    assert record["collection_id"] == COLLECTION
    assert record["sources_verified"] == 1
    assert record["artifacts"]["hosts_file"] == {
        "status": "parsed_and_collected", "entries": 2, "sources": 1, "sources_preserved": 1,
    }
    assert record["artifacts"]["process_list"]["entries"] is None

    [stored] = stored_packages(data_dir)
    assert stored.read_bytes() == data
    assert not list((data_dir / "incoming").iterdir())


def test_uploading_the_same_package_twice_is_idempotent(client, data_dir):
    data = build_package()
    first = upload(client, data)
    second = upload(client, data)
    assert (first.status_code, second.status_code) == (201, 200)
    assert second.json() == first.json()
    assert len(stored_packages(data_dir)) == 1
    assert [r["package_id"] for r in client.get("/api/v1/packages", headers=AUTH).json()] == [
        first.json()["package_id"]
    ]
    assert client.get(f"/api/v1/packages/{first.json()['package_id']}", headers=AUTH).status_code == 200
    assert client.get(f"/api/v1/packages/{'0' * 64}", headers=AUTH).status_code == 404


def test_a_package_with_no_tenant_is_accepted_for_this_tenant(client):
    response = upload(client, build_package(tenant_id=""))
    assert response.status_code == 201
    assert response.json()["tenant_id"] == TENANT


def test_refuses_a_package_collected_for_another_tenant(client, data_dir):
    response = upload(client, build_package(tenant_id="tenant-b"))
    assert response.status_code == 409
    assert not stored_packages(data_dir)


def test_refuses_a_source_that_does_not_match_its_recorded_hash(client, data_dir):
    response = upload(client, build_package(source_bytes=HOSTS + b"203.0.113.6 added.later\n"))
    assert response.status_code == 422
    assert "does not match its recorded hash" in response.json()["detail"]["problems"][0]
    assert not stored_packages(data_dir)
    assert not list((data_dir / "incoming").iterdir()), "rejected uploads are not left on disk"


def test_refuses_a_result_from_a_different_endpoint(client):
    response = upload(client, build_package(envelope_endpoint="cd" * 32))
    assert response.status_code == 422
    assert "different endpoint" in response.json()["detail"]["problems"][0]


@pytest.mark.parametrize("name", ["../escape.txt", "/etc/passwd", "a/../../b", "C:/x", "a\\b"])
def test_refuses_entry_names_that_could_leave_the_package(client, data_dir, name):
    response = upload(client, build_package(extra_entries={name: b"x"}))
    assert response.status_code == 422
    assert "unsafe entry name" in response.json()["detail"]["problems"][0]
    assert not stored_packages(data_dir)


def test_refuses_things_that_are_not_packages(client):
    assert upload(client, b"this is not a zip").status_code == 422
    empty = io.BytesIO()
    zipfile.ZipFile(empty, "w").close()
    response = upload(client, empty.getvalue())
    assert response.status_code == 422
    assert response.json()["detail"]["problems"] == ["manifest.json is missing"]


def test_refuses_a_package_over_the_size_limit(data_dir):
    data = build_package()
    small = TestClient(
        create_app(Settings(tenant_id=TENANT, data_dir=data_dir, ingest_token=TOKEN, max_package_bytes=len(data) - 1))
    )
    assert upload(small, data).status_code == 413
    assert not list((data_dir / "incoming").iterdir())


def test_uploads_need_the_bearer_token(client, data_dir):
    assert upload(client, build_package(), headers=None).status_code == 401
    assert upload(client, build_package(), headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/api/v1/packages").status_code == 401
    assert not stored_packages(data_dir)


def test_a_tenant_with_no_token_configured_accepts_nothing(data_dir):
    open_client = TestClient(create_app(Settings(tenant_id=TENANT, data_dir=data_dir)))
    assert upload(open_client, build_package(), headers=None).status_code == 503
    assert open_client.get("/healthz").status_code == 200


@pytest.mark.skipif("FORENSICKLE_AGENT_BIN" not in os.environ, reason="set FORENSICKLE_AGENT_BIN to the built agent")
def test_accepts_a_package_written_by_the_real_agent(client, tmp_path):
    out = tmp_path / "out"
    subprocess.run(
        [os.environ["FORENSICKLE_AGENT_BIN"], "collect", "--profile", "full",
         "--output", str(out), "--tenant-id", TENANT],
        check=True, capture_output=True,
    )
    [package] = out.glob("forensickle_*.zip")
    response = upload(client, package.read_bytes())
    assert response.status_code == 201, response.text
    record = response.json()
    assert record["artifacts"]["hosts_file"]["status"] == "parsed_and_collected"
    assert record["sources_verified"] >= 1
