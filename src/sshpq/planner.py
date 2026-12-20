"""Work out, per host, what the client will negotiate today and how to fix it.

The fix strategy is deliberately conservative:

* OpenSSH uses the *first* value it reads for an option, so the line that
  matters is the first ``KexAlgorithms`` line that applies to a host.
* sshpq only ever *prepends* algorithms (that the local client supports) to
  that line. Nothing is removed, so every server that could be reached before
  can still be reached afterwards - the only thing that changes is that a
  post-quantum algorithm wins the negotiation when the server offers one.
* If no line sets the option, one is added to the host's own ``Host`` block.
* Every proposed config is checked with ``ssh -G`` before it may be written.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .algorithms import (
    CLASSICAL,
    PQ,
    PQ_KEX,
    STRONG_CIPHERS,
    STRONG_MACS,
    WEAK,
    classify_cipher,
    classify_kex,
    classify_mac,
    negotiate,
    prefixed,
    real,
)
from .client import Client, ClientError
from .probe import ProbeError, ServerInfo, probe_direct, probe_via_ssh
from .sshconfig import ConfigFile, Directive, SSHConfig

# status values
OK = "ok"  # already negotiates the goal tier
FIXABLE = "fixable"  # server + client support it, config is in the way
SERVER = "server-lacks"  # server offers nothing in the goal tier
CLIENT = "client-lacks"  # local ssh is too old
NO_COMMON = "no-common"  # cannot negotiate at all, even today
MANUAL = "manual"  # winning line lives in an Include'd file
ERROR = "error"  # probe / ssh -G failed

_KINDS = {
    #  kind      keyword          ssh -G key        preferred        classify          goal tier
    "kex": ("KexAlgorithms", "kexalgorithms", PQ_KEX, classify_kex, PQ),
    "ciphers": ("Ciphers", "ciphers", STRONG_CIPHERS, classify_cipher, CLASSICAL),
    "macs": ("MACs", "macs", STRONG_MACS, classify_mac, CLASSICAL),
}
_TIER_RANK = {WEAK: 0, "unknown": 0, CLASSICAL: 1, PQ: 2, None: -1}
_AEAD = ("chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com")


@dataclass
class Edit:
    kind: str
    path: Path
    keyword: str
    new_value: str
    old_value: str | None  # None = insertion
    lineno: int | None = None  # line to replace (1-based)
    after_lineno: int | None = None  # insert after this line (block header)
    new_block_for: str | None = None  # append "Host <alias>" block at EOF
    hosts: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple:
        return (self.kind, str(self.path), self.lineno, self.after_lineno, self.new_block_for)

    def describe(self) -> str:
        where = f"{self.path.name}:{self.lineno}" if self.lineno else (
            f"{self.path.name}: new 'Host {self.new_block_for}' block" if self.new_block_for
            else f"{self.path.name}: after line {self.after_lineno}")
        action = "prepend PQ to" if self.kind == "kex" else "prepend strong algorithms to"
        verb = action if self.old_value is not None else "add"
        return f"{where}: {verb} {self.keyword} (hosts: {', '.join(self.hosts)})"


@dataclass
class KindResult:
    kind: str
    status: str
    client_list: list[str] = field(default_factory=list)
    negotiated: str | None = None
    tier: str | None = None
    after: str | None = None
    after_tier: str | None = None
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "negotiated": self.negotiated,
            "tier": self.tier,
            "after": self.after,
            "after_tier": self.after_tier,
            "note": self.note,
        }


@dataclass
class HostResult:
    alias: str
    hostname: str = ""
    port: int = 22
    server: ServerInfo | None = None
    error: str = ""
    kinds: dict[str, KindResult] = field(default_factory=dict)
    effective: dict[str, str] = field(default_factory=dict, repr=False)  # ssh -G output

    @property
    def kex(self) -> KindResult | None:
        return self.kinds.get("kex")

    def to_dict(self) -> dict:
        return {
            "alias": self.alias,
            "hostname": self.hostname,
            "port": self.port,
            "error": self.error or None,
            "server": self.server.to_dict() if self.server else None,
            "results": {k: v.to_dict() for k, v in self.kinds.items()},
        }


@dataclass
class Plan:
    config_path: Path
    client: Client
    hosts: list[HostResult]
    edits: list[Edit]
    new_text: str | None = None
    old_text: str | None = None
    verified: bool = False
    verify_errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- helpers


def default_config_path() -> Path:
    return Path(os.path.expanduser("~/.ssh/config"))


def system_config_path() -> Path | None:
    if sys.platform.startswith("win"):
        base = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
        path = Path(base) / "ssh" / "ssh_config"
    else:
        path = Path("/etc/ssh/ssh_config")
    return path if path.exists() else None


def _classify(kind: str, name: str | None) -> str | None:
    if name is None:
        return None
    return _KINDS[kind][3](name)


def _server_list(server: ServerInfo, kind: str) -> list[str]:
    return real({"kex": server.kex, "ciphers": server.ciphers, "macs": server.macs}[kind])


def openssh_server_version(banner: str) -> tuple[int, int] | None:
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", banner)
    return (int(m.group(1)), int(m.group(2))) if m else None


def server_hint(server: ServerInfo) -> str:
    ver = openssh_server_version(server.banner)
    if ver and ver < (9, 0):
        return f"server runs OpenSSH {ver[0]}.{ver[1]}; upgrade to >= 9.0 (sntrup761) or >= 9.9 (ML-KEM)"
    if ver:
        return f"server runs OpenSSH {ver[0]}.{ver[1]} but has PQ KexAlgorithms disabled in sshd_config"
    return f"server ({server.software or 'unknown software'}) offers no post-quantum key exchange"


# ---------------------------------------------------------------- probing


def probe_host(
    client: Client,
    alias: str,
    config_arg: str | None,
    timeout: float,
    via_ssh: bool,
) -> HostResult:
    res = HostResult(alias=alias)
    try:
        eff = client.effective(alias, config_arg)
    except ClientError as exc:
        res.error = str(exc)
        return res
    res.effective = eff
    res.hostname = eff.get("hostname", alias)
    try:
        res.port = int(eff.get("port", "22"))
    except ValueError:
        res.port = 22
    proxied = eff.get("proxyjump", "none") != "none" or eff.get("proxycommand", "none") != "none"
    try:
        if via_ssh or proxied:
            res.server = probe_via_ssh(alias, res.hostname, res.port, config_arg, timeout, client.ssh)
        else:
            res.server = probe_direct(res.hostname, res.port, timeout)
    except ProbeError as exc:
        res.error = str(exc)
    return res


# ---------------------------------------------------------------- planning


def _evaluate(kind: str, client_list: list[str], server: ServerInfo, client: Client) -> KindResult:
    keyword, _, preferred, _, goal = _KINDS[kind]
    server_list = _server_list(server, kind)
    neg = negotiate(client_list, server_list)
    tier = _classify(kind, neg)
    kr = KindResult(kind=kind, status=OK, client_list=client_list, negotiated=neg, tier=tier)
    if neg is None:
        kr.status = NO_COMMON
        kr.note = f"no {keyword} in common with the server, even today"
        return kr
    if _TIER_RANK[tier] >= _TIER_RANK[goal]:
        return kr
    pref_client = [a for a in preferred if a in client.supported(kind)]
    mutual = [a for a in pref_client if a in server_list]
    if not pref_client:
        kr.status = CLIENT
        kr.note = f"local ssh ({client.version}) supports none of the preferred {keyword}; upgrade OpenSSH"
    elif not mutual:
        kr.status = SERVER
        kr.note = server_hint(server) if kind == "kex" else f"server offers no strong {keyword}"
    else:
        kr.status = FIXABLE
        kr.note = f"server supports {mutual[0]} but your config makes ssh pick {neg}"
    return kr


def _explicit(value: str, fallback: list[str]) -> list[str]:
    """Turn a directive value into an explicit list (resolve +,-,^ and wildcards)."""
    value = value.strip().strip('"')
    if not value or value[0] in "+-^" or any(c in value for c in "*?!"):
        return list(fallback)
    return [x for x in value.split(",") if x]


def _plan_edit(
    cfg: SSHConfig, kind: str, host: HostResult, kr: KindResult, client: Client
) -> tuple[Edit | None, str]:
    keyword, _, preferred, _, _ = _KINDS[kind]
    pref_client = [a for a in preferred if a in client.supported(kind)]
    winner, certain = cfg.winning(keyword, host.alias, host.hostname)
    if winner is not None:
        if winner.path != cfg.root:
            return None, f"{keyword} is set in {winner.path}:{winner.lineno} (Include'd file); edit it by hand"
        new_list = prefixed(pref_client, _explicit(winner.value, kr.client_list))
        return Edit(kind=kind, path=winner.path, keyword=_spelling(cfg, winner, keyword),
                    new_value=",".join(new_list), old_value=winner.value, lineno=winner.lineno), ""
    new_list = prefixed(pref_client, kr.client_list)
    block = cfg.host_block_for(host.alias)
    note = "" if certain else "a Match block may also apply; verified with ssh -G"
    if block is not None:
        return Edit(kind=kind, path=cfg.root, keyword=keyword, new_value=",".join(new_list),
                    old_value=None, after_lineno=block.lineno), note
    return Edit(kind=kind, path=cfg.root, keyword=keyword, new_value=",".join(new_list),
                old_value=None, new_block_for=host.alias), note


def _spelling(cfg: SSHConfig, d: Directive, default: str) -> str:
    raw = cfg.files[d.path].lines[d.lineno - 1].strip()
    word = re.split(r"[\s=]", raw, maxsplit=1)[0]
    return word or default


def build_plan(
    config_path: str | os.PathLike | None = None,
    hosts: list[str] | None = None,
    harden: bool = False,
    timeout: float = 8.0,
    via_ssh: bool = False,
    jobs: int = 16,
    client: Client | None = None,
    verify: bool = True,
) -> Plan:
    explicit_config = config_path is not None and Path(config_path).expanduser() != default_config_path()
    root = Path(config_path).expanduser() if config_path else default_config_path()
    cfg = SSHConfig.load(root)
    client = client or Client.detect()
    config_arg = str(root) if explicit_config else None
    aliases = hosts or cfg.aliases()
    kinds = ["kex"] + (["ciphers", "macs"] if harden else [])

    with ThreadPoolExecutor(max_workers=max(1, min(jobs, len(aliases) or 1))) as pool:
        results = list(pool.map(lambda a: probe_host(client, a, config_arg, timeout, via_ssh), aliases))

    edits: dict[tuple, Edit] = {}
    for host in results:
        if host.server is None:
            continue
        eff = host.effective
        for kind in kinds:
            ssh_g_key = _KINDS[kind][1]
            client_list = [x for x in eff.get(ssh_g_key, "").split(",") if x]
            kr = _evaluate(kind, client_list, host.server, client)
            if kind == "macs" and host.kinds.get("ciphers") and host.kinds["ciphers"].negotiated in _AEAD:
                kr.status, kr.note = OK, "not used: cipher is AEAD"
            host.kinds[kind] = kr
            if kr.status != FIXABLE:
                continue
            edit, note = _plan_edit(cfg, kind, host, kr, client)
            if note:
                kr.note = f"{kr.note}; {note}" if kr.note else note
            if edit is None:
                kr.status = MANUAL
                continue
            existing = edits.setdefault(edit.key, edit)
            existing.hosts.append(host.alias)

    plan = Plan(config_path=root, client=client, hosts=results, edits=list(edits.values()))
    if plan.edits:
        root_file = cfg.files.get(root) or ConfigFile(path=root, lines=[])
        plan.old_text = root_file.text()
        plan.new_text = render(root_file, plan.edits)
        if verify:
            verify_plan(plan, kinds, explicit_config)
    else:
        plan.verified = True
    return plan


# ---------------------------------------------------------------- rendering


def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def render(cf: ConfigFile, edits: list[Edit], today: str | None = None) -> str:
    """Apply edits to a copy of the root file and return the new text."""
    today = today or date.today().isoformat()
    nl = cf.newline
    lines = list(cf.lines)
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] += nl

    replaces = sorted((e for e in edits if e.lineno), key=lambda e: e.lineno, reverse=True)
    inserts = sorted((e for e in edits if e.after_lineno), key=lambda e: (e.after_lineno, e.kind), reverse=True)
    appends = [e for e in edits if e.new_block_for]

    # Work bottom-up so earlier line numbers stay valid.
    ops = [(e.lineno, 1, e) for e in replaces] + [(e.after_lineno, 0, e) for e in inserts]
    for _, _, e in sorted(ops, key=lambda t: (t[0], t[1]), reverse=True):
        if e.lineno:
            old = lines[e.lineno - 1]
            indent = _indent_of(old)
            lines[e.lineno - 1 : e.lineno] = [
                f"{indent}# sshpq {today}: was {e.keyword} {e.old_value}{nl}",
                f"{indent}{e.keyword} {e.new_value}{nl}",
            ]
        else:
            indent = "    "
            if e.after_lineno < len(lines):
                nxt = lines[e.after_lineno]
                if nxt.strip() and not nxt.lstrip().lower().startswith(("host ", "match ", "host\t", "match\t")):
                    indent = _indent_of(nxt) or indent
            lines[e.after_lineno : e.after_lineno] = [
                f"{indent}# sshpq {today}: added post-quantum key exchange{nl}" if e.kind == "kex"
                else f"{indent}# sshpq {today}: added strong {e.keyword}{nl}",
                f"{indent}{e.keyword} {e.new_value}{nl}",
            ]

    by_alias: dict[str, list[Edit]] = {}
    for e in appends:
        by_alias.setdefault(e.new_block_for, []).append(e)
    for alias, group in by_alias.items():
        if lines and lines[-1].strip():
            lines.append(nl)
        lines.append(f"# sshpq {today}: added for {alias}{nl}")
        lines.append(f"Host {alias}{nl}")
        for e in group:
            lines.append(f"    {e.keyword} {e.new_value}{nl}")
    return "".join(lines)


# ---------------------------------------------------------------- verify


def verify_plan(plan: Plan, kinds: list[str], explicit_config: bool) -> None:
    """Check the proposed config with `ssh -G` for every host before writing."""
    text = plan.new_text or ""
    sys_cfg = None if explicit_config else system_config_path()
    if sys_cfg is not None:
        # `ssh -F file` skips the system config; append it so the comparison
        # sees the same option order the real `ssh` will see.
        nl = "\r\n" if "\r\n" in text else "\n"
        if text and not text.endswith(("\n", "\r")):
            text += nl
        text += f"{nl}Match all{nl}Include {sys_cfg.as_posix()}{nl}"
    directory = plan.config_path.parent
    directory.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".sshpq-verify-", suffix=".conf", dir=str(directory))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        for host in plan.hosts:
            if host.server is None:
                continue
            try:
                eff = plan.client.effective(host.alias, tmp)
            except ClientError as exc:
                plan.verify_errors.append(f"{host.alias}: proposed config rejected by ssh: {exc}")
                continue
            for kind in kinds:
                kr = host.kinds.get(kind)
                if kr is None:
                    continue
                new_list = [x for x in eff.get(_KINDS[kind][1], "").split(",") if x]
                after = negotiate(new_list, _server_list(host.server, kind))
                kr.after, kr.after_tier = after, _classify(kind, after)
                if after is None and kr.negotiated is not None:
                    plan.verify_errors.append(f"{host.alias}: {kind} would stop negotiating")
                elif _TIER_RANK[kr.after_tier] < _TIER_RANK[kr.tier]:
                    plan.verify_errors.append(f"{host.alias}: {kind} would get weaker ({kr.negotiated} -> {after})")
                elif kr.status == FIXABLE and kr.after_tier == kr.tier:
                    plan.verify_errors.append(
                        f"{host.alias}: edit did not take effect for {kind} (still {after}); "
                        "another config line wins - fix it by hand")
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    plan.verified = not plan.verify_errors
