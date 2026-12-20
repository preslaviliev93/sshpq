"""A small, edit-preserving reader for OpenSSH client config files.

It is not a full re-implementation of readconf.c. It only needs to answer:

* which concrete host aliases are defined (``Host foo bar`` without wildcards),
* for a given alias, which line sets a directive first (first value wins),
* and where to insert a new directive for that alias.

Anything it cannot evaluate statically (``Match exec``, ``Match user`` ...)
is reported as *uncertain*; the planner then relies on ``ssh -G`` to verify.
"""

from __future__ import annotations

import fnmatch
import glob
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

_KEY_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.*?)\s*$")
_KEY_ONLY_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)\s*$")
MAX_INCLUDE_DEPTH = 16

# Results of evaluating whether a block applies to a host.
YES, NO, MAYBE = "yes", "no", "maybe"


@dataclass
class Block:
    kind: str  # "host" or "match"
    args: list[str]
    path: Path
    lineno: int  # 1-based


@dataclass
class Directive:
    keyword: str  # lower-cased
    value: str
    path: Path
    lineno: int  # 1-based
    block: Block | None  # None = global section
    include_chain: tuple[Block | None, ...] = ()  # blocks of enclosing Include lines


@dataclass
class ConfigFile:
    path: Path
    lines: list[str]  # with original line endings
    newline: str = "\n"

    @classmethod
    def load(cls, path: Path) -> "ConfigFile":
        with open(path, "r", encoding="utf-8", newline="") as fh:
            text = fh.read()
        lines = text.splitlines(keepends=True)
        newline = "\r\n" if "\r\n" in text else "\n"
        return cls(path=path, lines=lines, newline=newline)

    def text(self) -> str:
        return "".join(self.lines)


@dataclass
class SSHConfig:
    root: Path
    files: dict[Path, ConfigFile] = field(default_factory=dict)
    directives: list[Directive] = field(default_factory=list)
    blocks: list[Block] = field(default_factory=list)

    # ------------------------------------------------------------------ load

    @classmethod
    def load(cls, path: str | os.PathLike) -> "SSHConfig":
        root = Path(path).expanduser()
        cfg = cls(root=root)
        if root.exists():
            cfg._read(root, current=None, chain=(), depth=0)
        return cfg

    def _include_base(self) -> Path:
        # OpenSSH: relative Include paths in a user config are under ~/.ssh.
        # We use the directory of the root file, which is ~/.ssh normally and
        # keeps tests self-contained.
        return self.root.parent

    def _read(self, path: Path, current: Block | None, chain: tuple, depth: int) -> Block | None:
        if depth > MAX_INCLUDE_DEPTH:
            return current
        cf = ConfigFile.load(path)
        self.files[path] = cf
        for idx, raw in enumerate(cf.lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = _KEY_RE.match(raw.rstrip("\r\n")) or _KEY_ONLY_RE.match(raw.rstrip("\r\n"))
            if not m:
                continue
            keyword = m.group(1).lower()
            value = m.group(2) if m.lastindex and m.lastindex >= 2 else ""
            if keyword in ("host", "match"):
                current = Block(kind=keyword, args=split_args(value), path=path, lineno=idx)
                self.blocks.append(current)
                continue
            if keyword == "include":
                saved = current
                for pattern in split_args(value):
                    expanded = os.path.expanduser(pattern)
                    if not os.path.isabs(expanded):
                        expanded = str(self._include_base() / expanded)
                    for inc in sorted(glob.glob(expanded)):
                        inc_path = Path(inc)
                        if inc_path.is_file() and inc_path not in self.files:
                            self._read(inc_path, current, chain + (current,), depth + 1)
                current = saved  # readconf.c restores the active state after Include
                continue
            self.directives.append(
                Directive(keyword=keyword, value=value, path=path, lineno=idx, block=current, include_chain=chain)
            )
        return current

    # --------------------------------------------------------------- queries

    def aliases(self) -> list[str]:
        """Concrete host aliases (no wildcards / negations), in file order."""
        out: list[str] = []
        for block in self.blocks:
            if block.kind != "host":
                continue
            for pat in block.args:
                if pat.startswith("!") or any(c in pat for c in "*?[]"):
                    continue
                if pat not in out:
                    out.append(pat)
        return out

    def applies(self, block: Block | None, alias: str, hostname: str | None = None) -> str:
        if block is None:
            return YES
        if block.kind == "host":
            return YES if host_matches(block.args, alias) else NO
        return match_applies(block.args, alias, hostname)

    def _directive_applies(self, d: Directive, alias: str, hostname: str | None = None) -> str:
        results = [self.applies(b, alias, hostname) for b in d.include_chain] + [self.applies(d.block, alias, hostname)]
        if NO in results:
            return NO
        if MAYBE in results:
            return MAYBE
        return YES

    def winning(self, keyword: str, alias: str, hostname: str | None = None) -> tuple[Directive | None, bool]:
        """First directive for `keyword` that applies to `alias`.

        Returns (directive, certain). `certain` is False when a Match block we
        cannot evaluate could also set the keyword earlier.
        """
        keyword = keyword.lower()
        certain = True
        for d in self.directives:
            if d.keyword != keyword:
                continue
            verdict = self._directive_applies(d, alias, hostname)
            if verdict == YES:
                return d, certain
            if verdict == MAYBE:
                certain = False
        return None, certain

    def host_block_for(self, alias: str) -> Block | None:
        """The first `Host` block in the root file that names `alias` literally."""
        for block in self.blocks:
            if block.kind == "host" and block.path == self.root and alias in block.args:
                return block
        return None


# ------------------------------------------------------------------ helpers


def split_args(value: str) -> list[str]:
    try:
        return shlex.split(value, comments=False, posix=True)
    except ValueError:
        return value.split()


def _pattern_match(pattern: str, name: str) -> bool:
    # ssh patterns only know * and ?; escape [ so fnmatch treats it literally.
    pattern = pattern.replace("[", "[[]")
    return fnmatch.fnmatchcase(name.lower(), pattern.lower())


def host_matches(patterns: list[str], alias: str) -> bool:
    """OpenSSH Host semantics: any positive match and no negated match."""
    positive = False
    for raw in patterns:
        for pat in raw.split(","):
            if not pat:
                continue
            if pat.startswith("!"):
                if _pattern_match(pat[1:], alias):
                    return False
            elif _pattern_match(pat, alias):
                positive = True
    return positive


def match_applies(args: list[str], alias: str, hostname: str | None = None) -> str:
    """Evaluate the parts of a Match line we can know statically."""
    if not args:
        return MAYBE
    result = YES
    i = 0
    while i < len(args):
        word = args[i].lower()
        negate = word.startswith("!")
        word = word.lstrip("!")
        if word == "all":
            verdict = YES
            i += 1
        elif word == "originalhost" and i + 1 < len(args):
            verdict = YES if host_matches(args[i + 1].split(","), alias) else NO
            i += 2
        elif word == "host" and i + 1 < len(args):
            # `Match host` tests the HostName after substitution.
            verdict = YES if host_matches(args[i + 1].split(","), hostname or alias) else NO
            i += 2
        elif word in ("canonical", "final"):
            verdict = MAYBE
            i += 1
        else:
            # exec, user, localuser, localnetwork, tagged, version, ...
            verdict = MAYBE
            i += 2
        if negate and verdict != MAYBE:
            verdict = NO if verdict == YES else YES
        if verdict == NO:
            return NO
        if verdict == MAYBE:
            result = MAYBE
    return result
