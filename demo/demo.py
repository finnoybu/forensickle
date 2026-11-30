#!/usr/bin/env python3
"""Forensickle end-to-end demo.

Builds the Rust agent, runs a standalone collection on this machine, starts a
local tenant server, uploads the package, then shows the tenant refusing a
tampered copy. Everything it writes goes under var/demo/, which git ignores.

    python demo/demo.py            run the demo, leave the tenant up until Enter
    python demo/demo.py --no-wait  run the demo and stop

Needs a Rust toolchain (cargo) and Python 3.11 or newer. The tenant server's
Python dependencies are installed into var/demo/venv on the first run.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "var" / "demo"
VENV = DEMO / "venv"
RUN = DEMO / "run"
TENANT_ID = "demo-tenant"
TOKEN = "demo-token"  # local demo only: the server listens on 127.0.0.1
WINDOWS = os.name == "nt"

# A small profile per platform that shows each kind of outcome without
# needing administrator rights or collecting anything large.
PROFILES = {
    "Windows": {
        "hosts_file": {"parse": True, "collect": "upload"},
        # One of its two sources is the SYSTEM registry hive, which Windows
        # keeps locked: it is read from the volume instead.
        "usb_device_history": {"parse": False, "collect": "upload"},
        "process_list": {"parse": True, "collect": "none"},
        "network_connections": {"parse": True, "collect": "none"},
        "dns_cache": {"parse": True, "collect": "none"},
        # Parsed from every user profile this account can read; the history
        # file itself is hashed but not copied.
        "psreadline": {"parse": True, "collect": "none"},
        # Read out of registry hives with no help from Windows. Shimcache reads
        # the same SYSTEM hive as the USB history above, so the hive is read
        # from the volume once and shared between the two.
        "shimcache": {"parse": True, "collect": "none"},
        "amcache": {"parse": True, "collect": "upload"},
        "amcache_programs": {"parse": True, "collect": "none"},
        # No Rust parser yet: shows how unported work is reported.
        "startup_folders": {"parse": True, "collect": "none"},
    },
    "Darwin": {
        "hosts_file": {"parse": True, "collect": "upload"},
        "launch_daemons": {"parse": False, "collect": "upload"},
        "shell_history": {"parse": True, "collect": "none"},
        "process_list": {"parse": True, "collect": "none"},
        "network_connections": {"parse": True, "collect": "none"},
    },
    "Linux": {
        "hosts_file": {"parse": True, "collect": "upload"},
        "dns_config": {"parse": False, "collect": "upload"},
        "shell_history": {"parse": True, "collect": "none"},
        "process_list": {"parse": True, "collect": "none"},
        "network_connections": {"parse": True, "collect": "none"},
    },
}


def step(number: int, title: str) -> None:
    print(f"\n=== {number}. {title} " + "=" * max(4, 66 - len(title)))


def fail(message: str) -> "None":
    print(f"\nDEMO STOPPED: {message}")
    sys.exit(1)


# --------------------------------------------------------------------------
# Setup
# --------------------------------------------------------------------------

def venv_python() -> Path:
    return VENV / ("Scripts/python.exe" if WINDOWS else "bin/python")


def ensure_server_dependencies() -> None:
    """Re-run inside var/demo/venv if this interpreter cannot run the tenant."""
    try:
        import fastapi, multipart, uvicorn  # noqa: F401
        return
    except ImportError:
        pass
    if Path(sys.prefix).resolve() == VENV.resolve():
        fail("the demo environment is missing packages; delete var/demo/venv and run again")
    if not venv_python().exists():
        print("First run: creating var/demo/venv and installing the tenant server's dependencies...")
        DEMO.mkdir(parents=True, exist_ok=True)
        subprocess.run([sys.executable, "-m", "venv", str(VENV)], check=True)
        installed = subprocess.run(
            [str(venv_python()), "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
             "fastapi>=0.115", "python-multipart>=0.0.9", "uvicorn>=0.30"]
        )
        if installed.returncode != 0:
            shutil.rmtree(VENV, ignore_errors=True)
            fail("could not install fastapi, python-multipart and uvicorn (is the network reachable?)")
    sys.exit(subprocess.call([str(venv_python()), str(Path(__file__).resolve()), *sys.argv[1:]]))


def find_cargo() -> str:
    found = shutil.which("cargo")
    if found:
        return found
    fallback = Path.home() / ".cargo" / "bin" / ("cargo.exe" if WINDOWS else "cargo")
    if fallback.exists():
        return str(fallback)
    fail("cargo was not found. Install Rust from https://rustup.rs and run the demo again.")


# --------------------------------------------------------------------------
# Tenant client
# --------------------------------------------------------------------------

def http(method: str, url: str, body: bytes | None = None, content_type: str | None = None):
    request = urllib.request.Request(url, data=body, method=method)
    request.add_header("Authorization", f"Bearer {TOKEN}")
    if content_type:
        request.add_header("Content-Type", content_type)
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"null")


def upload(base: str, package: Path):
    boundary = uuid.uuid4().hex
    body = b"".join([
        f"--{boundary}\r\n".encode(),
        f'Content-Disposition: form-data; name="package"; filename="{package.name}"\r\n'.encode(),
        b"Content-Type: application/zip\r\n\r\n",
        package.read_bytes(),
        f"\r\n--{boundary}--\r\n".encode(),
    ])
    return http("POST", f"{base}/api/v1/packages", body, f"multipart/form-data; boundary={boundary}")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_tenant(port: int) -> subprocess.Popen:
    env = dict(
        os.environ,
        FORENSICKLE_TENANT_ID=TENANT_ID,
        FORENSICKLE_INGEST_TOKEN=TOKEN,
        FORENSICKLE_DATA_DIR=str(RUN / "tenant-data"),
    )
    log = open(RUN / "tenant.log", "w", encoding="utf-8")
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "--factory", "forensickle_tenant.app:create_app",
         "--app-dir", str(ROOT / "server" / "tenant"), "--host", "127.0.0.1", "--port", str(port)],
        env=env, stdout=log, stderr=subprocess.STDOUT,
    )
    deadline = time.time() + 30
    while time.time() < deadline:
        if server.poll() is not None:
            break
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1):
                return server
        except OSError:
            time.sleep(0.2)
    server.kill()
    fail(f"the tenant server did not start. See {RUN / 'tenant.log'}")


# --------------------------------------------------------------------------
# The demo
# --------------------------------------------------------------------------

def tampered_copy(package: Path, target: Path) -> str | None:
    """Copy the package, appending one line to the first collected source."""
    changed = None
    with zipfile.ZipFile(package) as original, zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as copy:
        for info in original.infolist():
            data = original.read(info.filename)
            if changed is None and info.filename.startswith("sources/") and "hosts" in info.filename:
                data += b"\n203.0.113.66 planted-after-collection.example\n"
                changed = info.filename
            copy.writestr(info.filename, data)
    return changed


def print_outcomes(manifest: dict) -> None:
    print(f"  {'ARTIFACT':<20} {'STATUS':<22} {'ENTRIES':>7} {'SOURCES':>7} {'KEPT':>5}")
    for artifact_id, outcome in manifest["artifacts"].items():
        sources = outcome["source_files"]
        entries = "-" if outcome["entries"] is None else outcome["entries"]
        kept = sum(1 for s in sources if s["preserved"])
        print(f"  {artifact_id:<20} {outcome['status']:<22} {entries:>7} {len(sources):>7} {kept:>5}")
        messages = outcome["messages"]
        for message in messages[:2]:
            print(f"      note: {message[:110]}")
        if len(messages) > 2:
            print(f"      ... and {len(messages) - 2} more notes in manifest.json")


def main() -> None:
    parser = argparse.ArgumentParser(description="Forensickle end-to-end demo")
    parser.add_argument("--no-wait", action="store_true", help="stop the tenant server when the demo ends")
    parser.add_argument("--no-open", action="store_true", help="write the report but do not open it in a browser")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")  # never die on a path the console cannot show

    ensure_server_dependencies()
    cargo = find_cargo()
    profile_artifacts = PROFILES.get(platform.system())
    if profile_artifacts is None:
        fail(f"no demo profile for {platform.system()}")

    shutil.rmtree(RUN, ignore_errors=True)
    (RUN / "packages").mkdir(parents=True)

    step(1, "Build the agent")
    built = subprocess.run([cargo, "build", "--release"], cwd=ROOT / "agent")
    if built.returncode != 0:
        fail("the agent did not build. The Rust code has only been built on Linux so far; "
             "the compiler output above says what needs fixing.")
    agent = ROOT / "agent" / "target" / "release" / ("forensickle-agent.exe" if WINDOWS else "forensickle-agent")
    print(f"  built {agent.relative_to(ROOT)} ({agent.stat().st_size / 1024:.0f} KB)")
    listing = subprocess.run([str(agent), "list"], capture_output=True, encoding="utf-8", errors="replace", check=True)
    print(f"  registry: {listing.stdout.strip().splitlines()[-1]}")

    step(2, "Write a profile")
    profile_path = RUN / "demo-profile.json"
    profile_path.write_text(json.dumps({
        "forensickle_config": True, "version": "2.0", "profile_name": "demo",
        "artifacts": profile_artifacts,
    }, indent=2), encoding="utf-8")
    for artifact_id, setting in profile_artifacts.items():
        parse = "parse" if setting["parse"] else "no parse"
        collect = "collect source" if setting["collect"] == "upload" else "hash only"
        print(f"  {artifact_id:<20} {parse:<9} {collect}")

    step(3, "Run a standalone collection on this machine")
    collected = subprocess.run(
        [str(agent), "collect", "--profile", str(profile_path),
         "--output", str(RUN / "packages"), "--tenant-id", TENANT_ID],
        capture_output=True, encoding="utf-8", errors="replace",
    )
    if collected.returncode != 0:
        fail(f"collection failed: {collected.stderr.strip() or collected.stdout.strip()}")
    [package] = (RUN / "packages").glob("forensickle_*.zip")
    with zipfile.ZipFile(package) as archive:
        names = archive.namelist()
        manifest = json.loads(archive.read("manifest.json"))
        hosts = json.loads(archive.read("results/hosts_file.json")) if "results/hosts_file.json" in names else None
    identity = manifest["identity"]
    print(f"  endpoint     {identity['hostname']} ({identity['os']} {identity['architecture']})")
    print(f"  collection   {manifest['collection_id']} (unique to this run)")
    instance = identity["instance_id"]
    print(f"  instance id  {instance[:16] + '...' if instance else 'not calculated'} ({identity['instance_grade']})"
          f" from {identity['instance_source'].replace('+', ', ') or 'nothing readable'}"
          f"{' (virtual machine)' if identity.get('virtual_machine') else ''}")
    boots = manifest["history"]["boots"]
    print(f"  history      {len(boots)} boots on record")
    print(f"  package      {package.relative_to(ROOT)} ({package.stat().st_size / 1024:.1f} KB, {len(names)} entries)\n")
    print_outcomes(manifest)
    if manifest.get("elevated") is False:
        print("\n  NOT ELEVATED: this run could not read locked system files, other users'")
        print("  profiles, or the details of most processes. For complete data, run the demo")
        print("  again from an Administrator PowerShell (or with sudo).")
    if hosts:
        source = hosts["source_files"][0]
        print(f"\n  hosts_file was read from {source['original_path']}")
        print(f"    sha256 {source['sha256']}")
        if hosts["entries"]:
            print(f"    {len(hosts['entries'])} entries, for example:")
        else:
            print("    0 entries: the file holds only comments, which is the Windows default")
        for entry in hosts["entries"][:3]:
            print(f"      line {entry['line']}: {entry['ip']} -> {', '.join(entry['hostnames'])}")

    step(4, "Write a report from the package, for viewing offline")
    report = package.with_suffix(".html")
    viewed = subprocess.run(
        [str(agent), "view", str(package), "--output", str(report)] + ([] if args.no_open else ["--open"]),
        capture_output=True, encoding="utf-8", errors="replace",
    )
    if viewed.returncode != 0:
        fail(f"the report could not be written: {viewed.stderr.strip() or viewed.stdout.strip()}")
    print(f"  report    {report.relative_to(ROOT)} ({report.stat().st_size / 1024:.0f} KB)")
    print("  one file, nothing loaded from the network: it can be copied to removable media")
    print("  and opened on any machine with a browser" + ("" if args.no_open else "; it is opening in yours now"))

    step(5, "Start a tenant server and upload the package")
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    server = start_tenant(port)
    try:
        status, record = upload(base, package)
        if status != 201:
            fail(f"the tenant refused the package: HTTP {status} {record}")
        print(f"  HTTP {status}: accepted and stored")
        print(f"  package id       {record['package_id'][:16]}... (SHA-256 of the package file)")
        print(f"  sources verified {record['sources_verified']} (each re-hashed and matched to the manifest)")
        stored = RUN / "tenant-data" / "packages" / record["package_id"] / "package.zip"
        same = hashlib.sha256(stored.read_bytes()).hexdigest() == record["package_id"]
        print(f"  stored unchanged {same}")
        status, _ = upload(base, package)
        print(f"  uploading it again: HTTP {status} (already held, nothing duplicated)")

        step(6, "Tamper with a copy and try to upload it")
        tampered = RUN / "packages" / "tampered.zip"
        changed = tampered_copy(package, tampered)
        if changed is None:
            print("  skipped: this package has no collected hosts file to alter")
        else:
            print(f"  appended one line to {changed}")
            status, body = upload(base, tampered)
            print(f"  HTTP {status}: {body['detail']['error']}")
            for problem in body["detail"]["problems"]:
                print(f"    {problem}")
            if status != 422:
                fail("the tenant should have refused the tampered package")

        step(7, "What the tenant holds")
        status, records = http("GET", f"{base}/api/v1/packages")
        for held in records:
            parsed = sum(1 for a in held["artifacts"].values() if a["entries"] is not None)
            print(f"  {held['package_id'][:16]}...  {held['hostname']}  profile={held['profile_name']}  "
                  f"{len(held['artifacts'])} artifacts, {parsed} parsed, {held['sources_verified']} sources kept")
        print(f"\n  files on disk: {(RUN / 'tenant-data').relative_to(ROOT)}")

        if not args.no_wait:
            print("\n" + "-" * 72)
            print(f"The tenant is still running. Explore the API in a browser:\n  {base}/docs")
            print(f"Each endpoint asks for an 'authorization' value; use:  Bearer {TOKEN}")
            try:
                input("Press Enter to stop the tenant and finish. ")
            except (EOFError, KeyboardInterrupt):
                print()
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
    print("Demo complete.")


if __name__ == "__main__":
    main()
