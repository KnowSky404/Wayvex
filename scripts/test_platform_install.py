"""Beta.2 opt-in Linux archive rehearsal in disposable private directories."""

import argparse
import hashlib
import os
from pathlib import Path
import platform
import socket
import subprocess
import tempfile

from test_first_use import LOCAL, REPORT, TIMEOUT, authority, require, serve

DIGESTS = {
    "alpha3": "614464a57a4d2881df84ed60f464b82158e268391644299f54227664c9b4fb80",
    "alpha4": "d67babe3e90a8473ae210563c9f51c930c4550e38a63ac1aca344920db322499",
}


def verify(archive: Path, digest: str) -> None:
    with archive.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != digest:
        raise ValueError("archive digest mismatch")


def activate(root: Path, name: str) -> None:
    # This fixture has one writer and owns the entire temporary directory.
    if name not in DIGESTS:
        raise ValueError("unknown slot")
    slot = root / name
    for parent in (slot, slot / "offline"):
        binary = parent / "wayvex"
        if (parent.is_symlink() or binary.is_symlink() or not binary.is_file()
                or not os.access(binary, os.X_OK)):
            raise ValueError("incomplete slot")
    current = root / "current"
    if current.exists() and not current.is_symlink():
        raise ValueError("unexpected installation")
    with tempfile.TemporaryDirectory(dir=root) as directory:
        link = Path(directory) / "next"
        # The link target must be relative to its final parent.
        link.symlink_to(name)
        link.replace(current)


def install(root, inputs, name):
    version = "0.2.0-alpha." + name[-1]
    prefix = f"wayvex-{version}-x86_64-unknown-linux-gnu"
    with tempfile.TemporaryDirectory(dir=root) as directory:
        private = Path(directory)
        archive = private / "input.tar.gz"
        source = inputs / (prefix + ".tar.gz")
        if source.is_symlink() or not source.is_file() or source.stat().st_size > 4_194_304:
            raise ValueError("unexpected archive")
        archive.write_bytes(source.read_bytes())
        verify(archive, DIGESTS[name])
        # Only the two byte-identical, previously reviewed tarballs may reach tar.
        subprocess.run(["tar", "-xzf", archive], cwd=private, check=True, timeout=30)
        extracted = private / prefix
        subprocess.run(["sha256sum", "--check", "--quiet", "SHA256SUMS"],
                       cwd=extracted, check=True, timeout=30)
        for binary in ("wayvex", "offline/wayvex"):
            check(extracted / binary, ["--version"], (version + "\n").encode())
        extracted.rename(root / name)


def check(binary, args, expected):
    result = subprocess.run([binary, *args], capture_output=True, timeout=TIMEOUT)
    require((result.returncode, result.stdout, result.stderr) == (0, expected, b""),
            "CLI check failed")


def exercise(root, name):
    current = root / "current"
    require(current.readlink() == Path(name), "wrong slot")
    version = f"0.2.0-alpha.{name[-1]}\n".encode()
    policy = root / "policy.wvx"
    policy.write_text("wayvex 1 100 10\ncandidate local direct\ncandidate stop reject\n"
                      "group yes local\ngroup no stop\nrule block ip 127.0.0.2 no\ndefault yes\n")
    proxy = current / "wayvex"
    for binary in (current / "offline/wayvex", proxy):
        check(binary, ["--version"], version)
        check(binary, ["validate", policy], b"valid\n")
        check(binary, ["explain", policy, "ip", LOCAL],
              b"rule=- group=yes candidate=local action=direct reason=default/explicit-direct\n")

    with socket.create_server((LOCAL, 0)) as origin, socket.create_server(("127.0.0.2", 0)) as blocked:
        origin.settimeout(TIMEOUT)
        with socket.create_server((LOCAL, 0)) as reserve:
            address = reserve.getsockname()
            config = root / (name + ".conf")
            text = f"proxy 1\nlisten http {authority(reserve)}\nallow {authority(origin)}\n"
            if name == "alpha4":
                text += f"allow {authority(blocked)}\npolicy policy.wvx\n"
            else:
                text += "default direct\n"
            config.write_text(text)
            check(proxy, ["check", config], b"valid proxy configuration\n")
            check(proxy, ["inspect", config], REPORT if name == "alpha4" else REPORT.splitlines(True)[0])
        serve(proxy, config, address, origin, blocked)


def trial(inputs, order):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name in order:
            if not (root / name).exists():
                install(root, inputs, name)
            activate(root, name)
            exercise(root, name)
            print(name, "passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path)
    args = parser.parse_args()
    print(platform.machine(), platform.release(), platform.libc_ver(), flush=True)
    trial(args.archives, ["alpha4"])
    trial(args.archives, ["alpha3", "alpha4", "alpha3"])
