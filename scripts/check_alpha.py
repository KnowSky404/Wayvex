"""Compare an already verified, extracted Alpha package with a reviewed commit."""

import argparse
import json
import os
from pathlib import Path
import re
import stat

from check_release import precedence
from package_alpha import BINARIES, FIXED_FILES, TARGET, digest, document, require
from report_build import INPUT_ERRORS, MACHINES, REPORT_LIMIT, artifact, committed_file, source


def reject_constant(_):
    raise ValueError("nonfinite JSON number")


def build_sources(checkout, output, binaries):
    """Read the two simple, absolute dep-info rules from a trusted D5 build."""
    checkout = checkout.resolve(strict=True)
    output = output.resolve(strict=True)
    names = set()
    for role, folder, required in (
        ("wayvex", "target", {"proxy/src/main.rs"}),
        ("offline/wayvex", "offline", {"src/main.rs", "src/lib.rs"}),
    ):
        binary = output / folder / "release/wayvex"
        require(artifact(binary)["sha256"] == binaries[role], "different executable")
        dep = binary.with_suffix(".d")
        require(stat.S_ISREG(dep.lstat().st_mode), "expected regular dep-info")
        rule, = dep.read_text(encoding="utf-8").splitlines()
        target, *inputs = rule.split()
        require(target == f"{binary}:", "wrong dep-info target")
        files = set()
        for item in inputs:
            path = Path(os.path.normpath(item)).relative_to(checkout)
            local = path.is_relative_to("src") or path.is_relative_to("proxy/src")
            require(local and path.suffix == ".rs", "unexpected source")
            files.add(path.as_posix())
        require(required <= files, "missing build inputs")
        names.update(files)
    return names


def check_inventory(package, files):
    # All expected files have already passed the regular-file and path checks.
    paths = {Path(name) for name in files if name.startswith("source/")}
    directories = {parent for path in paths for parent in path.parents if parent != Path(".")}
    allowed = paths | directories
    for directory in directories:
        for entry in (package / directory).iterdir():
            require(entry.relative_to(package) in allowed, "unexpected source entry")


def check(package, commit, build=None):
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

    binaries = {}
    for role in BINARIES:
        path = package / role
        binaries[role] = artifact(path, MACHINES[TARGET])["sha256"]
        require(os.access(path, os.X_OK), "missing executable permission")
    require(record["binaries"] == binaries and len(set(binaries.values())) == len(BINARIES),
            "binary mismatch")

    files = FIXED_FILES.copy()
    if build:
        for name in build_sources(*build, binaries):
            files[f"source/{name}"] = name
    for destination, name in files.items():
        expected = committed_file(tree, name)
        observed = artifact(package / destination)
        require(observed["sha256"] == digest(expected), "source input mismatch")

    if build:
        check_inventory(package, files)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, self.format_usage())


def main():
    parser = Parser(prog="check_alpha.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("package", type=Path)
    parser.add_argument("commit", help="reviewed full Git SHA-256 commit ID")
    parser.add_argument("--build", nargs=2, type=Path, metavar=("CHECKOUT", "OUTPUT"),
                        help="compare binaries and Rust sources with a trusted second build")
    args = parser.parse_args()
    try:
        check(args.package, args.commit, args.build)
    except INPUT_ERRORS:
        parser.exit(1, "Alpha build record mismatch\n")
    print("Alpha build record matches")


if __name__ == "__main__":
    main()
