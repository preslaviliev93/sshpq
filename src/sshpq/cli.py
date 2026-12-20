"""Command line interface.

    sshpq scan HOST[:PORT] ...     what does a server offer? (no ssh client needed)
    sshpq audit [HOST ...]         what will *my* ssh negotiate with each host?
    sshpq upgrade [HOST ...]       show the config diff; --apply writes it

Exit codes: 0 all good / nothing to do, 1 findings (some host not PQ),
2 usage or runtime error, 3 upgrade refused (verification failed).
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .algorithms import PQ, classify_kex, real
from .client import Client, ClientError
from .planner import CLIENT, ERROR, FIXABLE, MANUAL, NO_COMMON, OK, SERVER, HostResult, Plan, build_plan, server_hint
from .probe import ProbeError, probe_direct
from .writer import WriteError, apply, unified_diff

# ------------------------------------------------------------------ output


class Style:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def green(self, t: str) -> str:
        return self._c("32", t)

    def yellow(self, t: str) -> str:
        return self._c("33", t)

    def red(self, t: str) -> str:
        return self._c("31", t)

    def dim(self, t: str) -> str:
        return self._c("2", t)

    def bold(self, t: str) -> str:
        return self._c("1", t)


def _use_color(flag: str) -> bool:
    if flag == "always":
        return True
    if flag == "never" or os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")  # enables ANSI escape processing on Windows 10+ consoles
    return True


_LABEL = {
    OK: ("ok", "green"),
    FIXABLE: ("fixable", "yellow"),
    SERVER: ("server", "red"),
    CLIENT: ("client", "red"),
    NO_COMMON: ("broken", "red"),
    MANUAL: ("manual", "yellow"),
    ERROR: ("error", "red"),
}


def _label(st: Style, status: str) -> str:
    text, color = _LABEL.get(status, (status, "dim"))
    return getattr(st, color)(text)


def _table(rows: list[list[str]], raw: list[list[str]]) -> str:
    widths = [max(len(r[i]) for r in raw) for i in range(len(raw[0]))]
    out = []
    for styled, plain in zip(rows, raw):
        cells = [s + " " * (widths[i] - len(plain[i])) for i, s in enumerate(styled)]
        out.append("  ".join(cells).rstrip())
    return "\n".join(out)


def print_hosts(hosts: list[HostResult], st: Style, show_after: bool) -> None:
    header = ["HOST", "SERVER", "STATUS", "KEX NOW"] + (["KEX AFTER"] if show_after else [])
    raw = [header]
    styled = [[st.bold(h) for h in header]]
    notes: list[str] = []
    for h in hosts:
        target = h.alias if h.alias == h.hostname or not h.hostname else f"{h.alias} ({h.hostname})"
        if h.error or h.kex is None:
            row = [target, "-", "error", h.error[:60] or "no result"] + (["-"] if show_after else [])
            raw.append(row)
            styled.append([row[0], "-", st.red("error"), st.dim(row[3])] + (["-"] if show_after else []))
            continue
        kr = h.kex
        software = (h.server.software if h.server else "")[:28]
        now = kr.negotiated or "-"
        after = kr.after or kr.negotiated or "-"
        row = [target, software, _LABEL.get(kr.status, (kr.status,))[0], now] + ([after] if show_after else [])
        raw.append(row)
        now_s = st.green(now) if kr.tier == PQ else st.yellow(now)
        after_s = st.green(after) if classify_kex(after) == PQ else st.yellow(after)
        styled.append([target, st.dim(software), _label(st, kr.status), now_s] + ([after_s] if show_after else []))
        for kind, k in h.kinds.items():
            if k.note and k.status != OK:
                notes.append(f"  {h.alias} [{kind}]: {k.note}")
    print(_table(styled, raw))
    if notes:
        print()
        for n in notes:
            print(st.dim(n))


def print_summary(hosts: list[HostResult], st: Style) -> None:
    total = len(hosts)
    pq = sum(1 for h in hosts if h.kex and h.kex.tier == PQ)
    fix = sum(1 for h in hosts if h.kex and h.kex.status == FIXABLE)
    srv = sum(1 for h in hosts if h.kex and h.kex.status == SERVER)
    err = sum(1 for h in hosts if h.error or not h.kex)
    print()
    print(
        f"{st.bold(str(total))} hosts: {st.green(f'{pq} post-quantum')}, "
        f"{st.yellow(f'{fix} fixable in config')}, {st.red(f'{srv} need a server upgrade')}"
        + (f", {st.red(f'{err} unreachable')}" if err else "")
    )


def plan_json(plan: Plan) -> dict:
    return {
        "config": str(plan.config_path),
        "client": {"version": plan.client.version},
        "hosts": [h.to_dict() for h in plan.hosts],
        "edits": [
            {"kind": e.kind, "file": str(e.path), "line": e.lineno, "keyword": e.keyword,
             "old": e.old_value, "new": e.new_value, "hosts": e.hosts}
            for e in plan.edits
        ],
        "verified": plan.verified,
        "verify_errors": plan.verify_errors,
    }


def _exit_code(hosts: list[HostResult]) -> int:
    return 0 if hosts and all(h.kex and h.kex.tier == PQ for h in hosts) else 1


# ----------------------------------------------------------------- commands


def _split_target(target: str) -> tuple[str, int]:
    if target.startswith("["):  # [ipv6]:port
        host, _, rest = target[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else 22
    if target.count(":") == 1:
        host, port = target.split(":")
        return host, int(port)
    return target, 22


def cmd_scan(args: argparse.Namespace, st: Style) -> int:
    results = []
    worst = 0
    for target in args.targets:
        try:
            host, port = _split_target(target)
        except ValueError:
            print(f"bad target: {target}", file=sys.stderr)
            return 2
        try:
            info = probe_direct(host, port, args.timeout)
        except ProbeError as exc:
            results.append({"target": target, "error": str(exc)})
            if not args.json:
                print(f"{st.bold(target)}: {st.red('error')} {exc}")
            worst = max(worst, 1)
            continue
        kex = real(info.kex)
        pq = [k for k in kex if classify_kex(k) == PQ]
        weak = [k for k in kex if classify_kex(k) == "weak"]
        results.append({"target": target, "server": info.to_dict(), "pq_kex": pq, "weak_kex": weak})
        if not pq:
            worst = max(worst, 1)
        if args.json:
            continue
        print(f"{st.bold(target)}  {st.dim(info.software)}")
        print(f"  post-quantum kex: {st.green(', '.join(pq)) if pq else st.red('none')}")
        if not pq:
            print(f"  {st.dim(server_hint(info))}")
        if weak:
            print(f"  weak kex offered: {st.yellow(', '.join(weak))}")
        if args.verbose:
            print(f"  kex:       {', '.join(kex)}")
            print(f"  host keys: {', '.join(info.host_keys)}")
            print(f"  ciphers:   {', '.join(info.ciphers)}")
            print(f"  macs:      {', '.join(info.macs)}")
    if args.json:
        print(json.dumps(results, indent=2))
    return worst


def _build(args: argparse.Namespace, verify: bool) -> Plan:
    return build_plan(
        config_path=args.config,
        hosts=args.hosts or None,
        harden=getattr(args, "harden", False),
        timeout=args.timeout,
        via_ssh=args.via_ssh,
        jobs=args.jobs,
        verify=verify,
    )


def cmd_audit(args: argparse.Namespace, st: Style) -> int:
    plan = _build(args, verify=False)
    if args.json:
        print(json.dumps(plan_json(plan), indent=2))
        return _exit_code(plan.hosts)
    if not plan.hosts:
        print(f"No concrete Host aliases found in {plan.config_path}. Pass hosts as arguments, e.g. `sshpq audit myserver`.")
        return 0
    print(st.dim(f"config: {plan.config_path}   client: {plan.client.version}"))
    print()
    print_hosts(plan.hosts, st, show_after=False)
    print_summary(plan.hosts, st)
    if plan.edits:
        print(st.dim("\nRun `sshpq upgrade` to see the proposed config change."))
    return _exit_code(plan.hosts)


def cmd_upgrade(args: argparse.Namespace, st: Style) -> int:
    plan = _build(args, verify=True)
    if args.json and not args.apply:
        out = plan_json(plan)
        out["diff"] = unified_diff(plan)
        print(json.dumps(out, indent=2))
        return 3 if plan.verify_errors else _exit_code(plan.hosts)
    print(st.dim(f"config: {plan.config_path}   client: {plan.client.version}"))
    print()
    print_hosts(plan.hosts, st, show_after=bool(plan.edits))
    print_summary(plan.hosts, st)
    if not plan.edits:
        print("\nNothing to change in your config.")
        return _exit_code(plan.hosts)
    print()
    for e in plan.edits:
        print(f"  * {e.describe()}")
    print()
    print(unified_diff(plan))
    if plan.verify_errors:
        print(st.red("Verification failed - the config will NOT be written:"))
        for err in plan.verify_errors:
            print(st.red(f"  - {err}"))
        return 3
    print(st.green("Verified with `ssh -G`: every host still negotiates, none gets weaker."))
    if not args.apply:
        print(st.dim("Dry run. Re-run with --apply to write it (a timestamped backup is kept)."))
        return 1
    try:
        backup = apply(plan)
    except WriteError as exc:
        print(st.red(f"Not written: {exc}"), file=sys.stderr)
        return 3
    print(st.green(f"Wrote {plan.config_path}") + (st.dim(f"  (backup: {backup})") if backup else ""))
    return 0


# --------------------------------------------------------------------- main


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sshpq",
        description="Audit SSH hosts and upgrade your ssh client config to post-quantum key exchange.",
    )
    p.add_argument("--version", action="version", version=f"sshpq {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--timeout", type=float, default=8.0, help="seconds per host (default 8)")
    common.add_argument("--json", action="store_true", help="machine-readable output")
    common.add_argument("--color", choices=["auto", "always", "never"], default="auto")

    s = sub.add_parser("scan", parents=[common], help="show what SSH servers offer (no config needed)")
    s.add_argument("targets", nargs="+", metavar="HOST[:PORT]")
    s.add_argument("-v", "--verbose", action="store_true", help="list every algorithm")
    s.set_defaults(func=cmd_scan)

    cfg = argparse.ArgumentParser(add_help=False)
    cfg.add_argument("hosts", nargs="*", metavar="HOST", help="aliases to check (default: every Host in the config)")
    cfg.add_argument("-F", "--config", help="ssh client config (default ~/.ssh/config)")
    cfg.add_argument("--via-ssh", action="store_true", help="probe every host through `ssh -vv` (default: only ProxyJump/ProxyCommand hosts)")
    cfg.add_argument("-j", "--jobs", type=int, default=16, help="parallel probes (default 16)")

    a = sub.add_parser("audit", parents=[common, cfg], help="what will your ssh negotiate with each host?")
    a.set_defaults(func=cmd_audit)

    u = sub.add_parser("upgrade", parents=[common, cfg], help="propose (and with --apply, write) config changes")
    u.add_argument("--apply", action="store_true", help="write the change (backup kept next to the config)")
    u.add_argument("--harden", action="store_true", help="also put strong Ciphers/MACs first")
    u.set_defaults(func=cmd_upgrade)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    st = Style(_use_color(args.color) and not getattr(args, "json", False))
    try:
        return args.func(args, st)
    except ClientError as exc:
        print(f"sshpq: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
