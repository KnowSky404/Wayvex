"""Read-only checks for a confirmed two-host plan. No live command uses this path."""

import os
import stat
import time

from prepare_client import SetupError, private_directory, read_input
import trial_decision
from trial_gate import load_state
from trial_state import local_answers, sha

_COMMON = {"handoff.txt", "handoff.sha256", "decision.txt"}
_FILES = {"client": _COMMON | {"binary.sha256", "listeners.txt"},
          "vps": _COMMON | {"origin.key"}}


def _stamp(info):
    # Do not count atime changes caused by these reads.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _inventory(root, role):
    expected = _FILES[role]
    directory = private_directory(root).lstat()
    entries = {}
    with os.scandir(root) as items:
        for entry in items:
            if entry.name not in expected or entry.name in entries:
                raise SetupError("plan-files")
            info = entry.stat(follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
                raise SetupError("plan-files")
            entries[entry.name] = _stamp(info)
    if entries.keys() != expected:
        raise SetupError("plan-files")
    return _stamp(directory), entries


def _plan(root, material, expected):
    data = read_input(root / "decision.txt", trial_decision.LIMIT)
    digest = sha(material.encode())
    try:
        return trial_decision.preview(data, expected, material.scope, digest, material.expiry, time.time())
    except ValueError as error:
        # The parser supplies only fixed stages.
        raise SetupError(str(error)) from None


def verify(path, role, check):
    expected, = local_answers("Independently confirmed decision SHA-256")
    root, material = load_state(path)
    before = _inventory(root, role)
    plan = _plan(root, material, expected)
    check(root, material, plan)
    # Recheck the entire handoff and the local files after the role-specific work.
    if (load_state(path) != (root, material) or _plan(root, material, expected) != plan
            or _inventory(root, role) != before):
        raise SetupError("plan-changed")
    now = time.time()
    if not now < plan.end:
        raise SetupError("decision-window")
    window = "future" if now < plan.start else "active"
    print(f"Offline role={role} plan=matched window={window} live=HOLD")
