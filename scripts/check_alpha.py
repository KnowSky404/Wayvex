"""Compare an already verified, extracted Alpha package with a reviewed commit."""

import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tomllib
import zlib

from check_release import precedence
from package_alpha import (BINARIES, FIXED_FILES, INDEX, TARGET, PackageParser, digest, document,
                           native_record, notices, registry_checksums, require)
from report_build import INPUT_ERRORS, MACHINES, REPORT_LIMIT, artifact, committed_file, source


def reject_constant(_):
    raise ValueError("nonfinite JSON number")


def build_sources(checkout, output, record):
    """Check trusted D5 artifacts and read both absolute dep-info rules."""
    checkout = checkout.resolve(strict=True)
    output = output.resolve(strict=True)
    require(record["native"] == native_record(output / "target/release"), "native mismatch")
    names = set()
    for role, folder, required in (
        ("wayvex", "target", {"proxy/src/main.rs"}),
        ("offline/wayvex", "offline", {"src/main.rs", "src/lib.rs"}),
    ):
        binary = output / folder / "release/wayvex"
        require(artifact(binary)["sha256"] == record["binaries"][role], "different executable")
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


def check_inventory(package, paths):
    # Visit only parents of verified files. Never descend into unexpected entries.
    directories = {parent for path in paths for parent in path.parents if parent != Path(".")}
    allowed = paths | directories
    for directory in directories:
        for entry in (package / directory).iterdir():
            require(entry.relative_to(package) in allowed, "unexpected package entry")


def read_record(path, limit):
    info = path.lstat()
    require(path.resolve() == path.absolute() and stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1, "expected a regular record with one link")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "oversized record")
    record = json.loads(raw.decode("utf-8"), parse_constant=reject_constant)
    require(isinstance(record, dict) and document(record) == raw, "noncanonical record")
    return record


def check_license(crate, key, entry):
    require(artifact(crate)["sha256"] == entry["sha256"], "crate mismatch")
    with tarfile.open(crate, "r:gz") as archive:
        manifest, = (item for item in archive if item.name == f"{key}/Cargo.toml")
        require(manifest.isfile(), "expected regular crate manifest")
        package = tomllib.load(archive.extractfile(manifest))["package"]
    require(package["name"] + "-" + package["version"] == key, "wrong crate manifest")
    declared = package["license"]
    require(isinstance(declared, str) and declared.strip() and declared == entry["license"],
            "license mismatch")


def check_notices(package, registry, output):
    cache = output.resolve(strict=True) / "cache/registry/cache" / INDEX
    paths = set()
    for key, entry in registry.items():
        check_license(cache / (key + ".crate"), key, entry)
        if entry["built"] is False:
            require(entry["notices"] == [], "inactive crate notices")
            continue
        require(entry["built"] is True, "invalid build flag")
        originals = dict(notices(cache, key))
        require(originals and sorted(originals) == entry["notices"], "notice list mismatch")
        for name, data in originals.items():
            path = package / name
            require(path.lstat().st_nlink == 1 and artifact(path)["sha256"] == digest(data),
                    "notice mismatch")
            paths.add(Path(name))
    require(paths, "missing crate notices")
    # Rust toolchain notices are reviewed separately.
    check_inventory(package, paths | {Path("notices/rust")})


def check_rust_notices(package, docs):
    docs, package = docs.absolute(), package.absolute()
    require(".." not in docs.parts and docs.resolve(strict=True) == docs
            and not docs.is_relative_to(package) and not package.is_relative_to(docs),
            "expected separate Rust docs")
    licenses = docs / "licenses"
    require(licenses.resolve(strict=True) == licenses, "indirect license directory")
    paths = {item.relative_to(docs) for item in licenses.iterdir() if item.name.endswith(".txt")}
    require(paths, "missing Rust licenses")
    paths.add(Path("COPYRIGHT-library.html"))
    for name in paths:
        path = package / "notices/rust" / name
        expected = artifact(docs / name)["sha256"]
        require(path.lstat().st_nlink == 1 and artifact(path)["sha256"] == expected,
                "Rust notice mismatch")
    check_inventory(package / "notices", {Path("rust") / name for name in paths})


def check_registry(package, lock, version):
    packages = tomllib.loads(lock.decode("utf-8"))["package"]
    expected = registry_checksums(packages, version)
    registry = read_record(package / "REGISTRY.json", 64 * 1024)
    require(registry.keys() == expected.keys(), "registry inventory mismatch")
    for key, checksum in expected.items():
        require(registry[key]["sha256"] == checksum, "registry checksum mismatch")
    return registry


def check(package, commit, build=None):
    require(re.fullmatch(r"[0-9a-f]{64}", commit), "expected full commit ID")
    record = read_record(package / "BUILD.json", REPORT_LIMIT)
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
        for name in build_sources(*build, record):
            files[f"source/{name}"] = name
    for destination, name in files.items():
        expected = committed_file(tree, name)
        observed = artifact(package / destination)
        require(observed["sha256"] == digest(expected), "source input mismatch")
        if name == "proxy/Cargo.lock":
            registry = check_registry(package, expected, record["version"])
            if build:
                check_notices(package, registry, build[1])

    if build:
        check_inventory(package, {Path(name) for name in files if name.startswith("source/")})


def main():
    parser = PackageParser(prog="check_alpha.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("commit", help="reviewed full Git SHA-256 commit ID")
    parser.add_argument("--build", nargs=2, type=Path, metavar=("CHECKOUT", "OUTPUT"),
                        help="compare artifacts and Rust sources with a trusted second build")
    parser.add_argument("--rust-docs", type=Path, metavar="DIR",
                        help="compare Rust notices with the verified toolchain's share/doc/rust")
    args = parser.parse_package()
    try:
        check(args.package, args.commit, args.build)
        if args.rust_docs is not None:
            check_rust_notices(args.package, args.rust_docs)
    except INPUT_ERRORS + (tarfile.TarError, EOFError, zlib.error):
        parser.exit(1, "Alpha build record mismatch\n")
    print("Alpha build record matches")


if __name__ == "__main__":
    main()
