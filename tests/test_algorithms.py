from sshpq.algorithms import CLASSICAL, PQ, WEAK, classify_cipher, classify_kex, classify_mac, negotiate, prefixed, real


def test_classify_kex():
    assert classify_kex("mlkem768x25519-sha256") == PQ
    assert classify_kex("sntrup761x25519-sha512@openssh.com") == PQ
    assert classify_kex("curve25519-sha256") == CLASSICAL
    assert classify_kex("diffie-hellman-group1-sha1") == WEAK
    assert classify_kex("diffie-hellman-group14-sha1") == WEAK


def test_classify_cipher_and_mac():
    assert classify_cipher("chacha20-poly1305@openssh.com") == CLASSICAL
    assert classify_cipher("aes128-cbc") == WEAK
    assert classify_mac("hmac-sha2-256-etm@openssh.com") == CLASSICAL
    assert classify_mac("hmac-md5") == WEAK


def test_negotiate_uses_client_order():
    client = ["curve25519-sha256", "mlkem768x25519-sha256"]
    server = ["mlkem768x25519-sha256", "curve25519-sha256"]
    assert negotiate(client, server) == "curve25519-sha256"
    assert negotiate(list(reversed(client)), server) == "mlkem768x25519-sha256"


def test_negotiate_ignores_pseudo_algorithms_and_no_match():
    assert negotiate(["ext-info-c", "a"], ["ext-info-c", "b"]) is None
    assert negotiate(["x"], ["y"]) is None


def test_prefixed_never_removes():
    out = prefixed(["pq1", "pq2"], ["c1", "pq2", "c2"])
    assert out == ["pq1", "pq2", "c1", "c2"]
    assert set(["c1", "c2"]).issubset(out)


def test_real_drops_pseudo():
    assert real(["a", "kex-strict-s-v00@openssh.com", "ext-info-s", "b"]) == ["a", "b"]
