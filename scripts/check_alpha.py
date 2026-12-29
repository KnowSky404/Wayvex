"""Compare an already verified, extracted Alpha package with a reviewed commit."""

import argparse
import json
import os
from pathlib import Path
import re
import stat

from check_release import precedence
from package_alpha import BINARIES, TARGET, digest, document, require
from report_build import INPUT_ERRORS, MACHINES, REPORT_LIMIT, artifact, committed_file, source


def reject_constant(_):
    raise ValueError("nonfinite JSON number")


def check(package, commit):
    require(re.fullmatch(r"[0-9a-f]{64}", commit), "expected full commit ID")
    path = package / "BUILD.json"
    info = path.lstat()
    require(path.resolve() == path.absolute() and stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1, "expected a regular build record with one link")
    with path.open("rb") as stream:
        raw = stream.read(REPORT_LIMIT + 1)
    require(len(raw) <= REPORT_LIMIT, "oversized build record")
    record = json.loads(raw.decode("utf-8"), parse_constant=reject_constant)
    require(document(record) == raw, "noncanonical build record")
    precedence(record["version"])
    tree = source(commit, record["version"])["tree"]
    require(record["tree"] == tree and record["target"] == TARGET, "wrong build")

    for name in ("Cargo.toml", "Cargo.lock", "proxy/Cargo.toml", "proxy/Cargo.lock",
                 "rust-toolchain.toml", "LICENSE"):
        expected = committed_file(tree, name)
        observed = artifact(package / "source" / name)
        require(observed["sha256"] == digest(expected), "source input mismatch")

    binaries = {}
    for role in BINARIES:
        path = package / role
        binaries[role] = artifact(path, MACHINES[TARGET])["sha256"]
        require(os.access(path, os.X_OK), "missing executable permission")
    require(record["binaries"] == binaries and len(set(binaries.values())) == len(BINARIES),
            "binary mismatch")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, self.format_usage())


def main():
    parser = Parser(prog="check_alpha.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("package", type=Path)
    parser.add_argument("commit", help="reviewed full Git SHA-256 commit ID")
    args = parser.parse_args()
    try:
        check(args.package, args.commit)
    except INPUT_ERRORS:
        parser.exit(1, "Alpha build record mismatch\n")
    print("Alpha build record matches")


if __name__ == "__main__":
    main()
