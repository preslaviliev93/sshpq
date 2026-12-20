"""Thin wrappers around the local OpenSSH client (`ssh -V`, `-Q`, `-G`)."""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field


class ClientError(Exception):
    pass


@dataclass
class Client:
    ssh: str = "ssh"
    version: str = ""
    kex: list[str] = field(default_factory=list)
    ciphers: list[str] = field(default_factory=list)
    macs: list[str] = field(default_factory=list)

    @classmethod
    def detect(cls, ssh: str | None = None) -> "Client":
        path = ssh or shutil.which("ssh")
        if not path:
            raise ClientError("no `ssh` client found in PATH (OpenSSH is required for audit/upgrade)")
        client = cls(ssh=path)
        client.version = _run([path, "-V"], want="stderr").strip()
        client.kex = _query(path, "kex")
        client.ciphers = _query(path, "cipher")
        client.macs = _query(path, "mac")
        return client

    @property
    def openssh_version(self) -> tuple[int, int] | None:
        m = re.search(r"OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)", self.version)
        return (int(m.group(1)), int(m.group(2))) if m else None

    def supported(self, kind: str) -> list[str]:
        return {"kex": self.kex, "ciphers": self.ciphers, "macs": self.macs}[kind]

    def effective(self, alias: str, config: str | None = None) -> dict[str, str]:
        """`ssh -G alias`: the fully-resolved client options for one host."""
        cmd = [self.ssh]
        if config:
            cmd += ["-F", config]
        cmd += ["-G", alias]
        out = _run(cmd, want="stdout")
        opts: dict[str, str] = {}
        for line in out.splitlines():
            key, _, value = line.partition(" ")
            if key and key not in opts:
                opts[key.lower()] = value.strip()
        return opts


def _query(ssh: str, what: str) -> list[str]:
    return [x.strip() for x in _run([ssh, "-Q", what], want="stdout").splitlines() if x.strip()]


def _run(cmd: list[str], want: str) -> str:
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ClientError(f"failed to run {' '.join(cmd)}: {exc}") from exc
    stdout = proc.stdout.decode("utf-8", "replace")
    stderr = proc.stderr.decode("utf-8", "replace")
    if proc.returncode != 0 and want == "stdout":
        msg = stderr.strip().splitlines()
        raise ClientError(f"{' '.join(cmd)} failed: {msg[-1] if msg else 'exit ' + str(proc.returncode)}")
    return stdout if want == "stdout" else stderr
