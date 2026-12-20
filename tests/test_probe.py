import pytest

from sshpq.probe import ProbeError, build_kexinit, parse_kexinit, parse_ssh_debug, probe_direct


def test_kexinit_roundtrip():
    pkt = build_kexinit(["mlkem768x25519-sha256", "curve25519-sha256"], ["ssh-ed25519"], ["aes256-ctr"], ["hmac-sha2-256"])
    assert len(pkt) % 8 == 0
    packet_length = int.from_bytes(pkt[:4], "big")
    pad = pkt[4]
    payload = pkt[5 : 5 + packet_length - pad - 1]
    lists = parse_kexinit(payload)
    assert lists["kex"] == ["mlkem768x25519-sha256", "curve25519-sha256"]
    assert lists["host_keys"] == ["ssh-ed25519"]
    assert lists["ciphers"] == ["aes256-ctr"]
    assert lists["macs"] == ["hmac-sha2-256"]


def test_parse_kexinit_rejects_garbage():
    with pytest.raises(ProbeError):
        parse_kexinit(b"\x15" + b"\x00" * 20)
    with pytest.raises(ProbeError):
        parse_kexinit(b"\x14" + b"\x00" * 16 + b"\x00\x00\x00\xff")


def test_probe_direct_reads_server_kexinit(fake_server):
    srv = fake_server(kex=["sntrup761x25519-sha512", "curve25519-sha256"], banner="SSH-2.0-OpenSSH_9.6p1 Ubuntu")
    info = probe_direct("127.0.0.1", srv.port, timeout=5)
    assert info.kex == ["sntrup761x25519-sha512", "curve25519-sha256"]
    assert info.software == "OpenSSH_9.6p1 Ubuntu"
    assert info.method == "direct"


def test_probe_direct_handles_pre_banner_lines_and_ignore(fake_server):
    srv = fake_server(pre_lines=["Welcome to the jump box", "Authorized use only"], ignore_first=True)
    info = probe_direct("127.0.0.1", srv.port, timeout=5)
    assert info.kex[0] == "mlkem768x25519-sha256"


def test_probe_direct_reports_disconnect(fake_server):
    srv = fake_server(disconnect="too many connections")
    with pytest.raises(ProbeError, match="too many connections"):
        probe_direct("127.0.0.1", srv.port, timeout=5)


def test_probe_direct_sends_kexinit_to_shy_servers(fake_server):
    srv = fake_server(wait_for_client_kexinit=True)
    info = probe_direct("127.0.0.1", srv.port, timeout=5)
    assert srv.got_client_kexinit
    assert info.kex[0] == "mlkem768x25519-sha256"


def test_probe_direct_connection_refused():
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(ProbeError, match="cannot connect"):
        probe_direct("127.0.0.1", port, timeout=2)


SSH_VV = """\
debug1: Connecting to jump.example [10.0.0.1] port 22.
debug1: Remote protocol version 2.0, remote software version OpenSSH_8.4p1 Debian-5
debug2: local client KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,curve25519-sha256,ext-info-c
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: curve25519-sha256,diffie-hellman-group14-sha256
debug2: host key algorithms: ssh-ed25519
debug2: ciphers ctos: aes256-ctr
debug2: ciphers stoc: aes256-ctr
debug2: MACs ctos: hmac-sha2-256
debug2: MACs stoc: hmac-sha2-256
debug2: compression ctos: none
debug1: Remote protocol version 2.0, remote software version OpenSSH_9.9p1
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,kex-strict-s-v00@openssh.com
debug2: host key algorithms: ssh-ed25519,rsa-sha2-512
debug2: ciphers ctos: chacha20-poly1305@openssh.com
debug2: ciphers stoc: chacha20-poly1305@openssh.com
debug2: MACs ctos: hmac-sha2-512-etm@openssh.com
debug2: MACs stoc: hmac-sha2-512-etm@openssh.com
debug2: compression ctos: none,zlib@openssh.com
debug2: languages ctos:
debug1: kex: algorithm: mlkem768x25519-sha256
"""


def test_parse_ssh_debug_takes_last_proposal_for_proxyjump():
    software, lists = parse_ssh_debug(SSH_VV)
    assert software == "OpenSSH_9.9p1"
    assert lists["kex"][0] == "mlkem768x25519-sha256"
    assert lists["host_keys"] == ["ssh-ed25519", "rsa-sha2-512"]
    assert lists["ciphers"] == ["chacha20-poly1305@openssh.com"]
    assert lists["macs"] == ["hmac-sha2-512-etm@openssh.com"]


def test_parse_ssh_debug_without_proposal():
    with pytest.raises(ProbeError):
        parse_ssh_debug("ssh: connect to host x port 22: Connection refused\n")
