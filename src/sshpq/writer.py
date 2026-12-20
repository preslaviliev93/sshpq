"""Diff, back up and atomically write a planned config."""

from __future__ import annotations

import difflib
import os
import shutil
import tempfile
from datetime import datetime
from pathlib import Path

from .planner import Plan


class WriteError(Exception):
    pass


def unified_diff(plan: Plan) -> str:
    if plan.new_text is None:
        return ""
    old = (plan.old_text or "").splitlines(keepends=True)
    new = plan.new_text.splitlines(keepends=True)
    name = str(plan.config_path)
    return "".join(difflib.unified_diff(old, new, fromfile=f"{name} (current)", tofile=f"{name} (sshpq)"))


def apply(plan: Plan, force: bool = False) -> Path | None:
    """Write the new config. Returns the backup path (None if file was new)."""
    if plan.new_text is None:
        raise WriteError("nothing to write")
    if not plan.verified and not force:
        raise WriteError("plan failed verification; refusing to write (see errors above)")
    path = plan.config_path
    current = path.read_text(encoding="utf-8") if path.exists() else ""
    if current.replace("\r\n", "\n") != (plan.old_text or "").replace("\r\n", "\n"):
        raise WriteError(f"{path} changed since it was read; re-run sshpq")

    backup = None
    if path.exists():
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        backup = path.with_name(f"{path.name}.sshpq-{stamp}.bak")
        shutil.copy2(path, backup)

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".sshpq-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(plan.new_text)
        if path.exists():
            shutil.copymode(path, tmp)  # ssh refuses group/world-writable configs
        else:
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return backup
