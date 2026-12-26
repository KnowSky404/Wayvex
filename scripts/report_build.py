"""Report committed inputs and bytes at a local Wayvex output path separately."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tomllib

from check_candidate import git
from check_release import check_lock, manifest_version, precedence


MACHINES = {"x86_64-unknown-linux-gnu": 62, "aarch64-unknown-linux-gnu": 183}
REPORT_LIMIT = 4096
ARTIFACT_LIMIT = 256 * 1024 * 1024


def head():
    raw = git("rev-parse", "--verify", "HEAD")
    if not re.fullmatch(rb"[a-f0-9]{64}\n", raw):
        raise ValueError
    return raw[:-1].decode("ascii")


def committed_file(tree, name):
    entry = git("ls-tree", "-z", tree, "--", name)
    match = re.fullmatch(rb"100644 blob ([0-9a-f]{64})\t" + re.escape(name.encode()) + rb"\0", entry)
    if not match:
        raise ValueError
    return git("cat-file", "blob", match[1])


def source(commit, expected_version=None):
    # Read immutable blobs, independent of index flags and local modifications.
    if git("cat-file", "-t", commit) != b"commit\n":
        raise ValueError
    headers = git("cat-file", "commit", commit)
    match = re.match(rb"tree ([0-9a-f]{64})\n", headers)
    if not match:
        raise ValueError
    tree = match[1].decode("ascii")
    pin = committed_file(tree, "rust-toolchain.toml")
    channel = tomllib.loads(pin.decode("utf-8"))["toolchain"]["channel"]
    lock = committed_file(tree, "Cargo.lock")
    if not lock or not isinstance(channel, str):
        raise ValueError
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2}", channel):
        raise ValueError
    if expected_version is not None:
        manifest = committed_file(tree, "Cargo.toml")
        version = manifest_version(tomllib.loads(manifest.decode("utf-8")))
        check_lock(version, tomllib.loads(lock.decode("utf-8")).get("package"))
        if version != expected_version:
            raise ValueError
    return {
        "commit": commit,
        "tree": tree,
        "rust_channel_pin": channel,
        "cargo_lock_sha256": hashlib.sha256(lock).hexdigest(),
    }


def identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def check_header(header, size, machine):
    # Fixed ELF64 little-endian fields only. Never follow offsets into the file.
    if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError
    kind, observed, version = struct.unpack_from("<HHI", header, 16)
    offset, = struct.unpack_from("<Q", header, 32)
    length, stride, count = struct.unpack_from("<HHH", header, 52)
    if kind not in (2, 3) or observed != machine or version != 1:
        raise ValueError
    if length != 64 or stride != 56 or not 1 <= count < 0xffff:
        raise ValueError
    if offset < length or offset + count * stride > size:
        raise ValueError


def artifact(path, machine=None):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not before.st_size or path.resolve() != path.absolute():
        raise ValueError
    if machine is not None and before.st_size > ARTIFACT_LIMIT:
        raise ValueError
    expected = identity(before)
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        if identity(os.fstat(file.fileno())) != expected:
            raise ValueError
        remaining = before.st_size
        if machine is not None:
            header = file.read(64)
            check_header(header, remaining, machine)
            digest.update(header)
            remaining -= len(header)
        while remaining:
            block = file.read(min(remaining, 1024 * 1024))
            if not block:
                raise ValueError
            digest.update(block)
            remaining -= len(block)
        if file.read(1) or identity(os.fstat(file.fileno())) != expected:
            raise ValueError
    if identity(path.lstat()) != expected or path.resolve() != path.absolute():
        raise ValueError
    return {"path": path.as_posix(), "bytes": before.st_size, "sha256": digest.hexdigest()}


INPUT_ERRORS = (KeyError, TypeError, ValueError, OSError, RuntimeError,
                subprocess.CalledProcessError)


def observe(profile, target, version, *, machine=None):
    if git("rev-parse", "--show-toplevel") != os.fsencode(Path.cwd()) + b"\n":
        raise ValueError
    commit = head()
    report = {
        "committed_source": source(commit, version if machine is not None else None),
        "local_file": artifact(Path("target") / profile / "wayvex", machine),
        "unverified_claims": {"target": target, "version": version},
        "build_provenance_verified": False,
    }
    if head() != commit:
        raise ValueError
    return report


def canonical(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":"))


def recheck(args):
    try:
        marker, profile, target, version = args
        machine = MACHINES[target]
        stream = getattr(sys.stdin, "buffer", None)
        if marker != "--recheck" or profile not in ("debug", "release") or stream is None:
            raise ValueError
        saved = stream.read(REPORT_LIMIT + 1)
        if not saved or len(saved) > REPORT_LIMIT or stream.read(1) != b"":
            raise ValueError
        report = observe(profile, target, version, machine=machine)
        # Compare the complete original wire format, including the final LF.
        # No input JSON parser, type coercion or paths selected by the report.
        if saved != (canonical(report) + "\n").encode("ascii"):
            raise ValueError
    except INPUT_ERRORS:
        print("build evidence rejected", file=sys.stderr)
        return 1
    report["comparison"] = {
        "record_matches": True,
        "elf_machine": machine,
        "committed_version": version,
        "artifact_version_verified": False,
        "target_abi_verified": False,
        "signature_verified": False,
        "release_approved": False,
    }
    print(canonical(report))
    return 0


def main():
    if "--recheck" in sys.argv[1:]:
        return recheck(sys.argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", choices=("debug", "release"))
    parser.add_argument("claimed_target")
    parser.add_argument("claimed_version")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_.]+)+", args.claimed_target):
        parser.error("expected a target label")
    try:
        precedence(args.claimed_version)
    except ValueError:
        parser.error("expected a SemVer version")

    try:
        report = observe(args.output_dir, args.claimed_target, args.claimed_version)
    except INPUT_ERRORS:
        print("cannot verify local inputs, check HEAD, pinned files and stable output", file=sys.stderr)
        return 1
    print(canonical(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
