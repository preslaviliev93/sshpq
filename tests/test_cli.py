import json

import pytest

from sshpq.cli import _split_target, main


def test_split_target():
    assert _split_target("host") == ("host", 22)
    assert _split_target("host:2222") == ("host", 2222)
    assert _split_target("[::1]:2200") == ("::1", 2200)
    assert _split_target("[::1]") == ("::1", 22)


def test_scan_pq_server_exit_0(fake_server, capsys):
    srv = fake_server()
    assert main(["scan", f"127.0.0.1:{srv.port}", "--color", "never"]) == 0
    out = capsys.readouterr().out
    assert "mlkem768x25519-sha256" in out


def test_scan_old_server_exit_1_with_hint(fake_server, capsys):
    srv = fake_server(kex=["curve25519-sha256", "diffie-hellman-group1-sha1"], banner="SSH-2.0-OpenSSH_7.4")
    assert main(["scan", f"127.0.0.1:{srv.port}", "--color", "never"]) == 1
    out = capsys.readouterr().out
    assert "none" in out and "OpenSSH 7.4" in out and "diffie-hellman-group1-sha1" in out


def test_scan_json(fake_server, capsys):
    srv = fake_server()
    main(["scan", f"127.0.0.1:{srv.port}", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data[0]["pq_kex"][0] == "mlkem768x25519-sha256"


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "sshpq" in capsys.readouterr().out


@pytest.mark.live
def test_live_scan_github(capsys):
    code = main(["scan", "github.com", "--color", "never"])
    out = capsys.readouterr().out
    if "error" in out:
        pytest.skip("no network")
    assert code == 0 and "mlkem768x25519-sha256" in out
