"""Find out which algorithms an SSH server offers.

Two backends:

* ``probe_direct`` opens a TCP connection, swaps version banners and reads the
  server's SSH_MSG_KEXINIT (sent in clear text before any crypto happens).
  No ssh binary and no credentials are needed; the connection is closed right
  after the server's algorithm lists are read.
* ``probe_via_ssh`` runs ``ssh -vv`` for a config alias and parses the
  "peer server KEXINIT proposal" debug lines. This honours ProxyJump,
  ProxyCommand, custom ports, etc. BatchMode is forced so it never prompts.
"""

from __future__ import annotations

import os
import socket
import struct
import subprocess
from dataclasses import dataclass, field

from . import __version__
from .algorithms import CLASSICAL_KEX, PQ_KEX, STRONG_CIPHERS, STRONG_MACS, WEAK_CIPHERS, WEAK_KEX, WEAK_MACS

SSH_MSG_DISCONNECT = 1
SSH_MSG_IGNORE = 2
SSH_MSG_DEBUG = 4
SSH_MSG_KEXINIT = 20

CLIENT_BANNER = f"SSH-2.0-sshpq_{__version__}"
MAX_PACKET = 256 * 1024
MAX_PRE_BANNER_LINES = 50


class ProbeError(Exception):
    pass


@dataclass
class ServerInfo:
    host: str
    port: int
    banner: str = ""
    kex: list[str] = field(default_factory=list)
    host_keys: list[str] = field(default_factory=list)
    ciphers: list[str] = field(default_factory=list)  # client -> server
    macs: list[str] = field(default_factory=list)  # client -> server
    method: str = "direct"

    @property
    def software(self) -> str:
        parts = self.banner.split("-", 2)
        return parts[2] if len(parts) == 3 else self.banner

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "banner": self.banner,
            "method": self.method,
            "kex": self.kex,
            "host_keys": self.host_keys,
            "ciphers": self.ciphers,
            "macs": self.macs,
        }


# --------------------------------------------------------------------------
# wire format helpers


def _name_list(names: list[str]) -> bytes:
    data = ",".join(names).encode("ascii")
    return struct.pack(">I", len(data)) + data


def build_kexinit(
    kex: list[str],
    host_keys: list[str],
    ciphers: list[str],
    macs: list[str],
    cookie: bytes | None = None,
) -> bytes:
    """Build an unencrypted SSH binary packet carrying SSH_MSG_KEXINIT."""
    payload = bytes([SSH_MSG_KEXINIT]) + (cookie or os.urandom(16))
    for names in (kex, host_keys, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []):
        payload += _name_list(names)
    payload += b"\x00" + struct.pack(">I", 0)  # first_kex_packet_follows, reserved
    return wrap_packet(payload)


def wrap_packet(payload: bytes) -> bytes:
    block = 8
    pad = block - ((5 + len(payload)) % block)
    if pad < 4:
        pad += block
    packet_length = 1 + len(payload) + pad
    return struct.pack(">IB", packet_length, pad) + payload + b"\x00" * pad


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    """Parse an SSH_MSG_KEXINIT payload (starting at the message-type byte)."""
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        raise ProbeError("not a KEXINIT message")
    off = 17  # type byte + 16-byte cookie
    lists = []
    for _ in range(10):
        if off + 4 > len(payload):
            raise ProbeError("truncated KEXINIT")
        (n,) = struct.unpack(">I", payload[off : off + 4])
        off += 4
        if off + n > len(payload):
            raise ProbeError("truncated KEXINIT name-list")
        raw = payload[off : off + n].decode("ascii", "replace")
        off += n
        lists.append([x for x in raw.split(",") if x])
    return {
        "kex": lists[0],
        "host_keys": lists[1],
        "ciphers": lists[2],
        "macs": lists[4],
    }


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProbeError("connection closed by server")
        buf += chunk
    return buf


def _recv_line(sock: socket.socket, limit: int = 8192) -> str:
    buf = b""
    while not buf.endswith(b"\n"):
        ch = sock.recv(1)
        if not ch:
            raise ProbeError("connection closed before SSH banner")
        buf += ch
        if len(buf) > limit:
            raise ProbeError("banner line too long")
    return buf.decode("utf-8", "replace").rstrip("\r\n")


def _read_banner(sock: socket.socket) -> str:
    for _ in range(MAX_PRE_BANNER_LINES):
        line = _recv_line(sock)
        if line.startswith("SSH-"):
            if not (line.startswith("SSH-2.0-") or line.startswith("SSH-1.99-")):
                raise ProbeError(f"server speaks an unsupported protocol: {line}")
            return line
    raise ProbeError("no SSH banner received")


def _read_payload(sock: socket.socket) -> bytes:
    header = _recv_exact(sock, 5)
    packet_length, pad = struct.unpack(">IB", header)
    if packet_length < 5 or packet_length > MAX_PACKET or pad >= packet_length:
        raise ProbeError(f"bad packet length {packet_length}")
    rest = _recv_exact(sock, packet_length - 1)
    return rest[: packet_length - 1 - pad]


def _disconnect_reason(payload: bytes) -> str:
    try:
        (n,) = struct.unpack(">I", payload[5:9])
        return payload[9 : 9 + n].decode("utf-8", "replace")
    except struct.error:
        return "no reason given"


def _client_kexinit() -> bytes:
    return build_kexinit(
        PQ_KEX + CLASSICAL_KEX + WEAK_KEX + ["ext-info-c"],
        ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
         "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-dss"],
        STRONG_CIPHERS + [c for c in WEAK_CIPHERS if c != "none"],
        STRONG_MACS + WEAK_MACS,
    )


def probe_direct(host: str, port: int = 22, timeout: float = 8.0) -> ServerInfo:
    """Connect to host:port and return the server's advertised algorithms."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        raise ProbeError(f"cannot connect to {host}:{port}: {exc}") from exc
    try:
        sock.settimeout(timeout)
        sock.sendall((CLIENT_BANNER + "\r\n").encode("ascii"))
        banner = _read_banner(sock)
        # Almost every server sends its KEXINIT right after the banners. Wait
        # briefly for it; only if nothing comes do we send ours, offering
        # everything we know so the server has no reason to hang up first.
        first: bytes | None = None
        sock.settimeout(min(timeout, 2.0))
        try:
            first = _read_payload(sock)
        except socket.timeout:
            pass
        sock.settimeout(timeout)
        if first is None:
            sock.sendall(_client_kexinit())
        for _ in range(20):
            payload = first if first is not None else _read_payload(sock)
            first = None
            msg = payload[0] if payload else -1
            if msg == SSH_MSG_KEXINIT:
                lists = parse_kexinit(payload)
                return ServerInfo(host=host, port=port, banner=banner, method="direct", **lists)
            if msg == SSH_MSG_DISCONNECT:
                raise ProbeError(f"server disconnected: {_disconnect_reason(payload)}")
            if msg in (SSH_MSG_IGNORE, SSH_MSG_DEBUG):
                continue
            raise ProbeError(f"unexpected SSH message type {msg} before KEXINIT")
        raise ProbeError("server never sent KEXINIT")
    except socket.timeout as exc:
        raise ProbeError(f"timed out talking to {host}:{port}") from exc
    except OSError as exc:
        raise ProbeError(f"connection error with {host}:{port}: {exc}") from exc
    finally:
        sock.close()


# --------------------------------------------------------------------------
# ssh -vv backend

_DEBUG_KEYS = {
    "KEX algorithms": "kex",
    "host key algorithms": "host_keys",
    "ciphers ctos": "ciphers",
    "MACs ctos": "macs",
}


def parse_ssh_debug(stderr: str) -> tuple[str, dict[str, list[str]]]:
    """Return (banner software, server lists) from `ssh -vv` output.

    When ProxyJump is used the jump hosts' proposals appear first; the last
    "peer server KEXINIT proposal" block belongs to the final destination.
    """
    software = ""
    blocks: list[dict[str, list[str]]] = []
    current: dict[str, list[str]] | None = None
    for raw in stderr.splitlines():
        line = raw.strip()
        if "remote software version" in line:
            software = line.rsplit("remote software version", 1)[1].strip()
        if line.endswith("peer server KEXINIT proposal"):
            current = {}
            blocks.append(current)
            continue
        if current is not None and line.startswith("debug2:"):
            body = line[len("debug2:") :].strip()
            key, sep, value = body.partition(": ")
            if sep and key in _DEBUG_KEYS:
                current[_DEBUG_KEYS[key]] = [x for x in value.split(",") if x]
                continue
            if sep and key in ("ciphers stoc", "MACs stoc", "compression ctos", "compression stoc",
                               "languages ctos", "languages stoc", "first_kex_follows", "reserved"):
                continue
            current = None
    if not blocks or "kex" not in blocks[-1]:
        raise ProbeError("no server KEXINIT proposal in ssh -vv output")
    return software, blocks[-1]


def probe_via_ssh(
    alias: str,
    hostname: str,
    port: int,
    config: str | None = None,
    timeout: float = 8.0,
    ssh: str = "ssh",
) -> ServerInfo:
    cmd = [ssh, "-vv", "-T"]
    if config:
        cmd += ["-F", config]
    cmd += [
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={int(max(1, timeout))}",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "UpdateHostKeys=no",
        "-o", "RequestTTY=no",
        "-o", "LogLevel=DEBUG2",
        alias,
        "true",
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=timeout * 3 + 5,
        )
        stderr = proc.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as exc:
        stderr = (exc.stderr or b"").decode("utf-8", "replace")
    except OSError as exc:
        raise ProbeError(f"cannot run ssh: {exc}") from exc
    software, lists = parse_ssh_debug(stderr)
    return ServerInfo(
        host=hostname,
        port=port,
        banner=f"SSH-2.0-{software}" if software else "",
        method="ssh",
        **{k: lists.get(k, []) for k in ("kex", "host_keys", "ciphers", "macs")},
    )
