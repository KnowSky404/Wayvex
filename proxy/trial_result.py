"""Save local NET-F observations and compare two private, address-free receipts."""

import os
from pathlib import Path
import resource
import sys
import time

if __name__ == "__main__" and sys.version_info < (3, 11):
    print("HOLD stage=python-3.11", file=sys.stderr)
    sys.exit(3)

try:
    from prepare_client import SetupError, private_directory, read_input
    from trial_gate import authorize
    from trial_material import MAX_TRANSFER
    import trial_receipt as receipt
    from trial_state import (cli, deferred_stop, exclusive, host_check, local_answers, outside,
                             sync_directory)
except ImportError:
    if __name__ != "__main__":
        raise
    print("HOLD stage=python-3.11-cryptography-43", file=sys.stderr)
    sys.exit(3)

USAGE = "./proxy/two-host compare CLIENT_RECEIPT ORIGIN_RECEIPT"


def metrics(started, *, children=False):
    elapsed = int((time.monotonic() - started) * 1000)
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if children:
        peak = max(peak, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
    return elapsed, peak


def publish(root, role, decision, material, counts, stats, window):
    """Only called after terminating this host's network operation successfully."""
    root = private_directory(outside(root))
    directory = root.lstat()
    try:
        data = receipt.encode(role, decision.handoff, decision.digest, material.sha, counts, *stats)
    except ValueError:
        raise SetupError("receipt-format") from None
    path = root / ("client.receipt" if role == "client" else "origin.receipt")

    def check():
        window.remaining()
        if (not os.path.samestat(private_directory(root).lstat(), directory)
                or read_input(root / "used", 65) != (decision.digest + "\n").encode("ascii")
                or read_input(root / "handoff.sha256", 65) != (decision.handoff + "\n").encode("ascii")
                or read_input(root / "handoff.txt", MAX_TRANSFER) != material.encode()
                or authorize(root, material, decision.digest) != decision):
            raise SetupError("receipt-state")
        window.remaining()

    def stamp(info):
        # After close a different file could inherit the same inode number.
        return (info.st_dev, info.st_ino, info.st_size, info.st_nlink, info.st_mode,
                info.st_mtime_ns, info.st_ctime_ns)

    def owned():
        try:
            return (identity is not None and os.path.samestat(root.lstat(), directory)
                    and stamp(path.lstat()) == identity)
        except FileNotFoundError:
            return False

    check()
    created = {}
    identity = None
    try:
        try:
            exclusive(path, data, created)
            sync_directory(root)
        finally:
            if path in created:
                # Deliver pending interrupts inside the rollback boundary.
                with deferred_stop():
                    try:
                        identity = stamp(os.fstat(created[path]))
                    finally:
                        os.close(created[path])
        check()
        if (not owned() or read_input(path, receipt.LIMIT) != data or not owned()):
            raise SetupError("receipt-state")
        window.remaining()
    except BaseException:
        with deferred_stop():
            if owned():
                path.unlink()
                sync_directory(root)
        raise


def protected(path):
    path = outside(path)
    private_directory(path.parent)
    return read_input(path, receipt.LIMIT)


def main(argv):
    if len(argv) != 2:
        print(USAGE, file=sys.stderr)
        return 2
    host_check()
    handoff, decision = local_answers("Independently confirmed handoff SHA-256",
                                      "Independently confirmed decision SHA-256")
    client, origin = (protected(Path(path)) for path in argv)
    try:
        content = receipt.compare(client, origin, handoff, decision)
    except ValueError as error:
        raise SetupError(str(error)) from None
    print(f"Receipts match https=1 socks5=1 writes=2 verified_bytes=131072 "
          f"content_sha256={content} live=HOLD")
    return 0


if __name__ == "__main__":
    sys.exit(cli(main, sys.argv[1:]))
