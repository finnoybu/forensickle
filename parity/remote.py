"""Running both tools on another machine, over SSH.

A comparison is of one machine: the agent and the reference tool both run
there, as close together as possible. That machine need not be the one
the comparison is made on. Given `--ssh`, each tool is run on the other
machine as root (`sudo -n`, so the account must not be asked for a
password) and what it writes is brought back; the comparing is done here.
That is how a virtual machine with no Python of its own is compared.

    --ssh "-i ~/.ssh/key -o StrictHostKeyChecking=no admin@192.0.2.10"

The value is what would follow `ssh` on a command line: options, then the
account and machine. `--agent` and the reference tool's path are then
paths on that machine.
"""
from __future__ import annotations

import shlex
import subprocess
import time
from pathlib import Path


class Machine:
    """The machine the tools run on: this one, or one reached over SSH."""

    def __init__(self, ssh: str | None = None):
        self.ssh = shlex.split(ssh) if ssh else None

    @property
    def here(self) -> bool:
        return self.ssh is None

    def _over(self, line: str, **kwargs) -> subprocess.CompletedProcess:
        return subprocess.run(["ssh", "-o", "BatchMode=yes", *self.ssh, line], **kwargs)

    def run(self, command: list[str], **kwargs) -> subprocess.CompletedProcess:
        """A command, as root on the other machine or as it is on this one."""
        if self.here:
            return subprocess.run(command, **kwargs)
        return self._over("sudo -n " + shlex.join(str(part) for part in command), **kwargs)

    def has(self, path: Path) -> bool:
        if self.here:
            return Path(path).is_file()
        return self._over(f"sudo -n test -f {shlex.quote(str(path))}").returncode == 0

    def collect(self, agent: Path, profile: Path, into: Path) -> subprocess.CompletedProcess:
        """Runs the agent with a profile written on this machine and leaves
        its package in `into`, on this machine."""
        if self.here:
            return subprocess.run(
                [str(agent), "collect", "--profile", str(profile), "--output", str(into)],
                capture_output=True, encoding="utf-8", errors="replace",
            )
        folder = f"/tmp/forensickle-parity-{time.strftime('%Y%m%d_%H%M%S')}"
        made = self._over(f"mkdir -p {folder} && cat > {folder}/profile.json", input=profile.read_bytes(),
                          capture_output=True)
        if made.returncode != 0:
            return subprocess.CompletedProcess(made.args, made.returncode, "", made.stderr.decode("utf-8", "replace"))
        ran = self._over(
            f"sudo -n {shlex.quote(str(agent))} collect --profile {folder}/profile.json --output {folder} "
            f"&& sudo -n chmod -R a+rX {folder} && ls {folder}",
            capture_output=True, encoding="utf-8", errors="replace",
        )
        if ran.returncode != 0:
            return ran
        for name in ran.stdout.split():
            if name.startswith("forensickle_") and name.endswith(".zip"):
                with (into / name).open("wb") as sink:
                    fetched = self._over(f"cat {folder}/{shlex.quote(name)}", stdout=sink, stderr=subprocess.PIPE)
                if fetched.returncode != 0:
                    return subprocess.CompletedProcess(fetched.args, fetched.returncode, "",
                                                       fetched.stderr.decode("utf-8", "replace"))
        self._over(f"sudo -n rm -rf {folder}", capture_output=True)
        return ran
