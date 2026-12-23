"""Report committed inputs and bytes at a local Wayvex output path separately."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tomllib

from check_candidate import git
from check_release import precedence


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


def source(commit):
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
    return {
        "commit": commit,
        "tree": tree,
        "rust_channel_pin": channel,
        "cargo_lock_sha256": hashlib.sha256(lock).hexdigest(),
    }


def identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def artifact(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not before.st_size or path.resolve() != path.absolute():
        raise ValueError
    expected = identity(before)
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        if identity(os.fstat(file.fileno())) != expected:
            raise ValueError
        remaining = before.st_size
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


def main():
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
        if git("rev-parse", "--show-toplevel") != os.fsencode(Path.cwd()) + b"\n":
            raise ValueError
        commit = head()
        report = {
            "committed_source": source(commit),
            "local_file": artifact(Path("target") / args.output_dir / "wayvex"),
            "unverified_claims": {"target": args.claimed_target, "version": args.claimed_version},
            "build_provenance_verified": False,
        }
        if head() != commit:
            raise ValueError
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, subprocess.CalledProcessError):
        print("cannot verify local inputs, check HEAD, pinned files and stable output", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
