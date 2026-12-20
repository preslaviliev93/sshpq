import shutil
import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sshpq.probe import SSH_MSG_IGNORE, build_kexinit, wrap_packet  # noqa: E402

DEFAULT_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "kex-strict-s-v00@openssh.com"]


class FakeSSHServer:
    """Speaks just enough SSH to send a banner and a KEXINIT, then waits."""

    def __init__(self, kex=None, banner="SSH-2.0-OpenSSH_9.9 FakeServer", pre_lines=(), ignore_first=False,
                 disconnect=None, ciphers=None, macs=None, wait_for_client_kexinit=False):
        self.kex = kex or DEFAULT_KEX
        self.banner = banner
        self.pre_lines = pre_lines
        self.ignore_first = ignore_first
        self.disconnect = disconnect
        self.wait_for_client_kexinit = wait_for_client_kexinit
        self.got_client_kexinit = False
        self.ciphers = ciphers or ["chacha20-poly1305@openssh.com", "aes256-ctr"]
        self.macs = macs or ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"]
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.connections = 0
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(5)
            for line in self.pre_lines:
                conn.sendall(line.encode() + b"\r\n")
            conn.sendall(self.banner.encode() + b"\r\n")
            buf = b""
            while not buf.endswith(b"\n"):  # read the client's banner, like a real server
                ch = conn.recv(1)
                if not ch:
                    return
                buf += ch
            if self.disconnect is not None:
                reason = self.disconnect.encode()
                payload = bytes([1]) + (11).to_bytes(4, "big") + len(reason).to_bytes(4, "big") + reason + b"\x00" * 4
                conn.sendall(wrap_packet(payload))
                return
            if self.wait_for_client_kexinit:
                header = conn.recv(6)
                self.got_client_kexinit = len(header) == 6 and header[5] == 20
            if self.ignore_first:
                conn.sendall(wrap_packet(bytes([SSH_MSG_IGNORE]) + b"\x00\x00\x00\x00"))
            conn.sendall(build_kexinit(self.kex, ["ssh-ed25519"], self.ciphers, self.macs))
            try:
                while conn.recv(4096):
                    pass
            except OSError:
                pass
        finally:
            conn.close()

    def close(self):
        self._stop = True
        self.sock.close()
        self._thread.join(timeout=2)


@pytest.fixture
def fake_server():
    servers = []

    def make(**kwargs):
        srv = FakeSSHServer(**kwargs)
        servers.append(srv)
        return srv

    yield make
    for srv in servers:
        srv.close()


@pytest.fixture
def ssh_bin():
    path = shutil.which("ssh")
    if not path:
        pytest.skip("OpenSSH client not installed")
    return path
