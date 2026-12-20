"""Algorithm catalog: which SSH algorithms are post-quantum, fine, or weak.

Order inside each list is the preference order sshpq writes into configs.
"""

from __future__ import annotations

from typing import Iterable

# Hybrid post-quantum key exchange (classical ECDH + a PQ KEM).
# mlkem768x25519-sha256: RFC 10042, OpenSSH >= 9.9 (default from 10.0).
# sntrup761x25519-sha512: OpenSSH >= 8.5 (default from 9.0).
PQ_KEX = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem1024nistp384-sha384",
    "mlkem768nistp256-sha256",
]

CLASSICAL_KEX = [
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp521",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group14-sha256",
]

WEAK_KEX = [
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group1-sha1",
    "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==",
]

STRONG_CIPHERS = [
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-ctr",
    "aes192-ctr",
    "aes128-ctr",
]

WEAK_CIPHERS = [
    "aes256-cbc",
    "aes192-cbc",
    "aes128-cbc",
    "3des-cbc",
    "blowfish-cbc",
    "cast128-cbc",
    "arcfour",
    "arcfour128",
    "arcfour256",
    "none",
]

STRONG_MACS = [
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "umac-128-etm@openssh.com",
    "hmac-sha2-512",
    "hmac-sha2-256",
    "umac-128@openssh.com",
]

WEAK_MACS = [
    "hmac-sha1",
    "hmac-sha1-96",
    "hmac-sha1-etm@openssh.com",
    "hmac-sha1-96-etm@openssh.com",
    "hmac-md5",
    "hmac-md5-96",
    "hmac-md5-etm@openssh.com",
    "hmac-md5-96-etm@openssh.com",
    "umac-64@openssh.com",
    "umac-64-etm@openssh.com",
]

# Names that appear in KEXINIT but are protocol signals, not algorithms.
_PSEUDO_PREFIXES = ("ext-info-", "kex-strict-")

PQ = "pq"
CLASSICAL = "classical"
WEAK = "weak"
UNKNOWN = "unknown"


def is_pseudo(name: str) -> bool:
    return name.startswith(_PSEUDO_PREFIXES)


def real(names: Iterable[str]) -> list[str]:
    """Drop pseudo-algorithms such as ext-info-c / kex-strict-s-v00@openssh.com."""
    return [n for n in names if n and not is_pseudo(n)]


def classify_kex(name: str) -> str:
    if name in PQ_KEX or name.startswith(("mlkem", "sntrup")):
        return PQ
    if name in CLASSICAL_KEX:
        return CLASSICAL
    if name in WEAK_KEX or name.endswith("-sha1"):
        return WEAK
    return UNKNOWN


def classify_cipher(name: str) -> str:
    if name in STRONG_CIPHERS:
        return CLASSICAL
    if name in WEAK_CIPHERS or name.endswith("-cbc"):
        return WEAK
    return UNKNOWN


def classify_mac(name: str) -> str:
    if name in STRONG_MACS:
        return CLASSICAL
    if name in WEAK_MACS or "sha1" in name or "md5" in name:
        return WEAK
    return UNKNOWN


def negotiate(client: Iterable[str], server: Iterable[str]) -> str | None:
    """RFC 4253 7.1: the first client algorithm that the server also supports."""
    server_set = set(server)
    for name in client:
        if name in server_set and not is_pseudo(name):
            return name
    return None


def prefixed(preferred: Iterable[str], existing: Iterable[str]) -> list[str]:
    """Put `preferred` at the head of `existing`, keeping everything else.

    Only ever adds/reorders, never removes, so a host that negotiated before
    still negotiates afterwards.
    """
    out: list[str] = []
    for name in list(preferred) + list(existing):
        if name not in out:
            out.append(name)
    return out
