from pathlib import Path

import pytest

import sshpq.planner as planner
from sshpq.algorithms import PQ
from sshpq.client import Client
from sshpq.planner import CLIENT, FIXABLE, MANUAL, OK, SERVER, build_plan, render
from sshpq.probe import ServerInfo
from sshpq.sshconfig import ConfigFile, SSHConfig
from sshpq.writer import WriteError, apply, unified_diff

PQ_SERVER = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "kex-strict-s-v00@openssh.com"]
OLD_SERVER = ["curve25519-sha256", "diffie-hellman-group14-sha256"]
MODERN_DEFAULT = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,diffie-hellman-group14-sha256"
OLD_DEFAULT = "curve25519-sha256,diffie-hellman-group14-sha256"
ALL_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
           "curve25519-sha256", "diffie-hellman-group14-sha256"]


class FakeClient(Client):
    """Emulates `ssh -G` with sshpq's own parser so planner logic can be tested without OpenSSH."""

    def __init__(self, kex=None, default_kex=MODERN_DEFAULT, ignore_config=False):
        super().__init__(ssh="ssh", version="OpenSSH_9.9p1", kex=kex if kex is not None else ALL_KEX,
                         ciphers=["chacha20-poly1305@openssh.com", "aes256-ctr"],
                         macs=["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"])
        self.default_kex = default_kex
        self.ignore_config = ignore_config
        self.first_config = None

    def effective(self, alias, config=None):
        if self.first_config is None:
            self.first_config = config
        if self.ignore_config:
            config = self.first_config
        cfg = SSHConfig.load(config)
        hn, _ = cfg.winning("HostName", alias)
        port, _ = cfg.winning("Port", alias)
        kex, _ = cfg.winning("KexAlgorithms", alias)
        value = kex.value if kex else self.default_kex
        if value.startswith("+"):
            value = self.default_kex + "," + value[1:]
        return {
            "hostname": hn.value if hn else alias,
            "port": port.value if port else "22",
            "kexalgorithms": value,
            "ciphers": "chacha20-poly1305@openssh.com,aes256-ctr",
            "macs": "hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
            "proxyjump": "none",
            "proxycommand": "none",
        }


@pytest.fixture
def servers(monkeypatch):
    table = {}

    def fake_probe(host, port=22, timeout=8.0):
        kex, banner = table.get(host, (PQ_SERVER, "SSH-2.0-OpenSSH_9.9"))
        return ServerInfo(host=host, port=port, banner=banner, kex=list(kex),
                          ciphers=["chacha20-poly1305@openssh.com"], macs=["hmac-sha2-256-etm@openssh.com"])

    monkeypatch.setattr(planner, "probe_direct", fake_probe)
    return table


def cfg(tmp_path, text):
    p = tmp_path / "config"
    p.write_bytes(text.encode())
    return p


def test_global_line_gets_pq_prepended(tmp_path, servers):
    path = cfg(tmp_path, "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\nHost a\n  HostName a.example\nHost b\n")
    plan = build_plan(path, client=FakeClient())
    assert [h.kex.status for h in plan.hosts] == [FIXABLE, FIXABLE]
    assert len(plan.edits) == 1 and plan.edits[0].lineno == 1
    assert sorted(plan.edits[0].hosts) == ["a", "b"]
    assert plan.verified, plan.verify_errors
    assert all(h.kex.after == "mlkem768x25519-sha256" for h in plan.hosts)
    new_line = [ln for ln in plan.new_text.splitlines() if ln.startswith("KexAlgorithms")][0]
    # nothing removed, PQ first
    assert new_line.endswith("curve25519-sha256,diffie-hellman-group14-sha256")
    assert new_line.startswith("KexAlgorithms mlkem768x25519-sha256,")


def test_already_pq_means_no_edits(tmp_path, servers):
    path = cfg(tmp_path, "Host a\n")
    plan = build_plan(path, client=FakeClient())
    assert plan.hosts[0].kex.status == OK and plan.hosts[0].kex.tier == PQ
    assert plan.edits == [] and plan.new_text is None


def test_old_client_default_inserts_into_host_block(tmp_path, servers):
    path = cfg(tmp_path, "Host a\n\tUser me\nHost b\n")
    plan = build_plan(path, hosts=["a"], client=FakeClient(default_kex=OLD_DEFAULT))
    assert plan.hosts[0].kex.status == FIXABLE
    assert plan.edits[0].after_lineno == 1
    lines = plan.new_text.splitlines()
    assert lines[0] == "Host a"
    assert lines[1].startswith("\t# sshpq")
    assert lines[2].startswith("\tKexAlgorithms mlkem768x25519-sha256")
    assert lines[3] == "\tUser me"
    assert plan.verified


def test_unknown_alias_gets_new_block(tmp_path, servers):
    path = cfg(tmp_path, "Host other\n  User x")  # no trailing newline
    plan = build_plan(path, hosts=["fresh.example"], client=FakeClient(default_kex=OLD_DEFAULT))
    assert plan.edits[0].new_block_for == "fresh.example"
    assert "\nHost fresh.example\n    KexAlgorithms mlkem768x25519-sha256" in plan.new_text
    assert plan.new_text.startswith("Host other\n  User x\n")
    assert plan.verified


def test_server_without_pq(tmp_path, servers):
    servers["old.example"] = (OLD_SERVER, "SSH-2.0-OpenSSH_8.4p1 Debian-5")
    path = cfg(tmp_path, "Host old\n  HostName old.example\n")
    plan = build_plan(path, client=FakeClient())
    kr = plan.hosts[0].kex
    assert kr.status == SERVER and "OpenSSH 8.4" in kr.note
    assert plan.edits == []


def test_client_without_pq(tmp_path, servers):
    path = cfg(tmp_path, "Host a\n")
    client = FakeClient(kex=["curve25519-sha256", "diffie-hellman-group14-sha256"], default_kex=OLD_DEFAULT)
    plan = build_plan(path, client=client)
    assert plan.hosts[0].kex.status == CLIENT
    assert plan.edits == []


def test_winner_in_include_is_manual(tmp_path, servers):
    (tmp_path / "legacy.conf").write_text("KexAlgorithms curve25519-sha256\n")
    path = cfg(tmp_path, "Include legacy.conf\nHost a\n")
    plan = build_plan(path, client=FakeClient())
    assert plan.hosts[0].kex.status == MANUAL
    assert "legacy.conf" in plan.hosts[0].kex.note
    assert plan.edits == []


def test_plus_syntax_is_made_explicit(tmp_path, servers):
    path = cfg(tmp_path, "Host a\n  KexAlgorithms +diffie-hellman-group1-sha1\n")
    plan = build_plan(path, client=FakeClient(default_kex=OLD_DEFAULT))
    assert plan.hosts[0].kex.status == FIXABLE
    new = plan.edits[0].new_value.split(",")
    assert new[0] == "mlkem768x25519-sha256"
    assert "diffie-hellman-group1-sha1" in new  # kept, never removed
    assert plan.verified


def test_verification_catches_ineffective_edit(tmp_path, servers):
    path = cfg(tmp_path, "KexAlgorithms curve25519-sha256\nHost a\n")
    plan = build_plan(path, client=FakeClient(ignore_config=True))
    assert not plan.verified
    assert any("did not take effect" in e for e in plan.verify_errors)
    with pytest.raises(WriteError):
        apply(plan)


def test_render_preserves_crlf_and_comments(tmp_path, servers):
    path = cfg(tmp_path, "# mine\r\nKexAlgorithms curve25519-sha256\r\nHost a\r\n")
    plan = build_plan(path, client=FakeClient())
    assert "\r\n" in plan.new_text and "\n" not in plan.new_text.replace("\r\n", "")
    assert plan.new_text.startswith("# mine\r\n# sshpq ")


def test_apply_writes_backup_and_refuses_stale(tmp_path, servers):
    path = cfg(tmp_path, "KexAlgorithms curve25519-sha256\nHost a\n")
    plan = build_plan(path, client=FakeClient())
    assert "+KexAlgorithms mlkem768x25519-sha256" in unified_diff(plan)
    backup = apply(plan)
    assert backup.exists() and backup.read_text() == "KexAlgorithms curve25519-sha256\nHost a\n"
    assert path.read_text() == plan.new_text
    # Second run: nothing to do.
    again = build_plan(path, client=FakeClient())
    assert again.edits == [] and again.hosts[0].kex.status == OK
    # Stale plan is refused.
    plan2 = build_plan(cfg(tmp_path, "KexAlgorithms curve25519-sha256\nHost a\n"), client=FakeClient())
    path.write_text("KexAlgorithms curve25519-sha256\nHost a\n# edited meanwhile\n")
    with pytest.raises(WriteError, match="changed"):
        apply(plan2)


def test_render_multiple_edits_bottom_up():
    cf = ConfigFile(path=Path("config"), lines=["Host a\n", "  KexAlgorithms x\n", "Host b\n", "  User u\n"])
    e1 = planner.Edit(kind="kex", path=cf.path, keyword="KexAlgorithms", new_value="pq,x", old_value="x", lineno=2)
    e2 = planner.Edit(kind="kex", path=cf.path, keyword="KexAlgorithms", new_value="pq,y", old_value=None, after_lineno=3)
    out = render(cf, [e1, e2], today="2026-01-01").splitlines()
    assert out == [
        "Host a",
        "  # sshpq 2026-01-01: was KexAlgorithms x",
        "  KexAlgorithms pq,x",
        "Host b",
        "  # sshpq 2026-01-01: added post-quantum key exchange",
        "  KexAlgorithms pq,y",
        "  User u",
    ]


# ------------------------------------------------- real OpenSSH, fake server


def test_end_to_end_with_real_ssh_client(tmp_path, fake_server, ssh_bin):
    client = Client.detect(ssh_bin)
    if not any(k.startswith(("mlkem", "sntrup")) for k in client.kex):
        pytest.skip(f"{client.version} has no post-quantum kex")
    srv = fake_server(kex=PQ_SERVER)
    path = cfg(tmp_path, f"Host fake\n    HostName 127.0.0.1\n    Port {srv.port}\n    KexAlgorithms curve25519-sha256\n")
    plan = build_plan(path, client=client, timeout=5)
    host = plan.hosts[0]
    assert host.error == "", host.error
    assert host.kex.status == FIXABLE
    assert plan.verified, plan.verify_errors
    assert host.kex.after_tier == PQ
    apply(plan)
    again = build_plan(path, client=client, timeout=5)
    assert again.hosts[0].kex.status == OK and again.edits == []
