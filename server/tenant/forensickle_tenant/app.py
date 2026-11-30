"""HTTP API for a Forensickle tenant.

Today: receive a standalone collection package, verify it, store it, list
what has been received. Agent enrolment, check-in, tasking and streamed
uploads are the next layer and are not here yet.
"""
from __future__ import annotations

import hmac
import os
import time
from dataclasses import dataclass
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, UploadFile
from fastapi.responses import JSONResponse

from . import __version__
from .packages import PackageRejected, PackageStore, TenantMismatch, verify


@dataclass(frozen=True)
class Settings:
    tenant_id: str
    data_dir: Path
    #: Bearer token an uploader must present. There is no default: a tenant
    #: with no token configured accepts no uploads.
    ingest_token: str | None = None
    max_package_bytes: int = 16 * 1024**3

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            tenant_id=os.environ.get("FORENSICKLE_TENANT_ID", ""),
            data_dir=Path(os.environ.get("FORENSICKLE_DATA_DIR", "var/forensickle-tenant")),
            ingest_token=os.environ.get("FORENSICKLE_INGEST_TOKEN") or None,
            max_package_bytes=int(os.environ.get("FORENSICKLE_MAX_PACKAGE_BYTES", 16 * 1024**3)),
        )


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = PackageStore(settings.data_dir)
    app = FastAPI(title="Forensickle Tenant", version=__version__)

    def authorized(authorization: str | None = Header(default=None)) -> None:
        if not settings.ingest_token:
            raise HTTPException(503, "this tenant has no ingest token configured")
        supplied = (authorization or "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(supplied.encode(), settings.ingest_token.encode()):
            raise HTTPException(401, "missing or invalid bearer token")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "version": __version__, "tenant_id": settings.tenant_id}

    @app.post("/api/v1/packages", dependencies=[Depends(authorized)])
    def upload_package(package: UploadFile):
        received = store.receive(package.file, settings.max_package_bytes)
        if received is None:
            raise HTTPException(413, f"package is larger than {settings.max_package_bytes} bytes")
        temp, package_id, size = received

        if existing := store.record(package_id):
            temp.unlink(missing_ok=True)
            return JSONResponse(existing, status_code=200)

        try:
            verified = verify(temp, settings.tenant_id)
        except PackageRejected as exc:
            temp.unlink(missing_ok=True)
            status = 409 if isinstance(exc, TenantMismatch) else 422
            raise HTTPException(status, {"error": "package rejected", "problems": exc.problems})

        manifest = verified.manifest
        record = {
            "package_id": package_id,
            "size": size,
            "received": int(time.time() * 1000),
            "tenant_id": settings.tenant_id,
            "collection_id": manifest["collection_id"],
            # What the endpoint calculated about itself. The device ID is
            # this tenant's to issue, and issuing it is not built yet.
            "instance_id": manifest["identity"]["instance_id"],
            "instance_grade": manifest["identity"]["instance_grade"],
            "hostname": manifest["identity"].get("hostname", ""),
            "profile_name": manifest.get("profile_name", ""),
            "collected": manifest.get("started"),
            "sources_verified": verified.sources_verified,
            "artifacts": {
                artifact_id: {
                    "status": outcome.get("status"),
                    "entries": verified.entries_by_artifact.get(artifact_id),
                    "sources": len(outcome.get("source_files", [])),
                    "sources_preserved": sum(1 for s in outcome.get("source_files", []) if s.get("preserved")),
                }
                for artifact_id, outcome in manifest["artifacts"].items()
            },
        }
        store.commit(temp, package_id, record, manifest)
        return JSONResponse(record, status_code=201)

    @app.get("/api/v1/packages", dependencies=[Depends(authorized)])
    def list_packages() -> list[dict]:
        return store.records()

    @app.get("/api/v1/packages/{package_id}", dependencies=[Depends(authorized)])
    def get_package(package_id: str) -> dict:
        record = store.record(package_id)
        if record is None:
            raise HTTPException(404, "no such package")
        return record

    return app
