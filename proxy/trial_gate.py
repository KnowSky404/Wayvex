"""Track the active operator window across waiting, setup, transfers and cleanup."""

import os
import time

from prepare_client import SetupError, private_directory, read_input
import trial_decision
from trial_material import MAX_TRANSFER, decode
from trial_state import deferred_stop, exclusive, outside, sha, sync_directory


def _elapsed():
    # CLOCK_BOOTTIME also charges time spent suspended on Linux.
    return time.clock_gettime(time.CLOCK_BOOTTIME)


class Window:
    def __init__(self, start, end):
        self.start = start
        self.end = end
        self.deadline = _elapsed() + min(300, end - time.time())
        self.remaining()

    def remaining(self):
        now = time.time()
        left = min(self.end - now, self.deadline - _elapsed())
        if now < self.start or left <= 0:
            raise SetupError("window")
        return left


def load_state(path):
    root = private_directory(outside(path))
    try:
        (root / "used").lstat()
    except FileNotFoundError:
        pass
    else:
        raise SetupError("already-used")
    stamp = read_input(root / "handoff.sha256", 65)
    if not stamp.endswith(b"\n"):
        raise SetupError("handoff")
    try:
        return root, decode(read_input(root / "handoff.txt", MAX_TRANSFER), stamp[:-1].decode("ascii"))
    except ValueError:
        raise SetupError("handoff") from None


def authorize(root, material, expected):
    data = read_input(root / "decision.txt", trial_decision.LIMIT)
    digest = sha(material.encode())
    try:
        return trial_decision.parse(data, expected, material.scope, digest, material.expiry, time.time())
    except ValueError as error:
        # The parser emits only fixed stages. Never show a supplied field.
        raise SetupError(str(error)) from None


def consume(root, decision, *, retire=None):
    """Consume once locally. No cleanup path removes or replaces the marker."""
    root, material = load_state(root)
    if authorize(root, material, decision.digest) != decision:
        raise SetupError("decision-changed")
    window = Window(decision.start, decision.end)
    marker = root / "used"
    created = {}
    with deferred_stop():
        try:
            window.remaining()
            exclusive(marker, (decision.digest + "\n").encode("ascii"), created)
            sync_directory(root)
        finally:
            try:
                # Only the winner retires its VPS key, including on sync failure.
                if marker in created and retire is not None:
                    retire()
                    sync_directory(root)
            finally:
                for fd in created.values():
                    os.close(fd)
    window.remaining()
    return window
