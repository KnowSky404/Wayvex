"""Prepare and use the two-host client, including the loopback rehearsal."""

import os
from pathlib import Path
import signal
import stat
import sys

if __name__ == "__main__" and sys.version_info < (3, 11):
    print("HOLD stage=python-3.11", file=sys.stderr)
    sys.exit(3)

try:
    from prepare_client import SetupError, private_directory, read_input
    from trial_decision import hold
    from trial_preflight import verify as verify_plan
    from trial_material import MAX_TRANSFER, decode, fixture
    from trial_profile import pilot, profile
    from trial_process import CURL, STRACE
    from trial_download import listener_record, rehearse, run
    from trial_state import cli, create_state, host_check, local_answers, outside, sha
except ImportError:
    if __name__ != "__main__":
        raise
    print("HOLD stage=python-3.11-cryptography-43", file=sys.stderr)
    sys.exit(3)

USAGE = "./proxy/two-host client --check | rehearse | prepare NEW_STATE HANDOFF | verify STATE | run STATE"


def prerequisites():
    host_check()
    if (not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal")
            or not hasattr(os, "P_PIDFD") or signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN):
        raise SetupError("child-supervision")
    # Even a version query can create sockets. Test only fixed executable
    # paths here. Tracing and real curl support need the separate rehearsal.
    for path, stage in ((CURL, "curl"), (STRACE, "strace")):
        try:
            info = path.lstat()
        except OSError:
            raise SetupError(stage) from None
        if (not stat.S_ISREG(info.st_mode) or not os.access(path, os.X_OK)
                or info.st_mode & 0o6022 or info.st_uid not in (0, Path("/").stat().st_uid)):
            raise SetupError(stage)


def handoff(path):
    path = outside(path)
    private_directory(path.parent)
    expected, = local_answers("Independently confirmed handoff SHA-256")
    data = read_input(path, MAX_TRANSFER)
    try:
        return decode(data, expected)
    except ValueError:
        raise SetupError("handoff") from None


def validate(binary, material, origin_port=443):
    for method in ("https", "socks5"):
        with profile(binary, material, method, origin_port=origin_port) as current:
            current.check()
    binary.check()


def prepare(path, source):
    material = handoff(source)
    data = material.encode()
    digest = sha(data)
    with pilot() as binary:
        validate(binary, material)
        build = binary.digest
    # A slow or interrupted validation must not publish stale input.
    source = outside(source)
    private_directory(source.parent)
    if read_input(source, MAX_TRANSFER) != data or material.encode() != data:
        raise SetupError("handoff-changed")
    # No reusable client credentials or listener keys in persistent state.
    create_state(path, {
        "handoff.txt": data,
        "handoff.sha256": (digest + "\n").encode("ascii"),
        "binary.sha256": (build + "\n").encode("ascii"),
        "listeners.txt": listener_record(material),
        "decision.txt": hold(material.scope, digest, build),
    })
    print(f"Prepared offline profiles=2 handoff_sha256={digest} binary_sha256={build} live=HOLD")


def check_client(root, material, plan):
    if (read_input(root / "binary.sha256", 65) != (plan.binary + "\n").encode("ascii")
            or read_input(root / "listeners.txt", 64) != listener_record(material)):
        raise SetupError("client-state")
    with pilot(plan.binary) as binary:
        validate(binary, material)


def main(argv):
    if (argv not in (["--check"], ["rehearse"])
            and not (len(argv) == 2 and argv[0] in ("verify", "run"))
            and not (len(argv) == 3 and argv[0] == "prepare")):
        print(USAGE, file=sys.stderr)
        return 2
    prerequisites()
    if argv == ["--check"]:
        with pilot() as binary:
            validate(binary, fixture()[0], 20443)
            print(f"Profiles OK binary_sha256={binary.digest} bind=unknown trace=unknown live=HOLD")
    elif argv == ["rehearse"]:
        rehearse()
    elif argv[0] == "verify":
        verify_plan(Path(argv[1]), "client", check_client)
    elif argv[0] == "run":
        run(Path(argv[1]))
    else:
        prepare(Path(argv[1]), Path(argv[2]))
    return 0


if __name__ == "__main__":
    sys.exit(cli(main, sys.argv[1:]))
