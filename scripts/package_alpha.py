"""Build one unsigned Linux Alpha archive from trusted, frozen local inputs."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib

from check_candidate import check_checkout, git
from check_release import check_proxy_lock, manifest_version, source_version
from report_build import artifact

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-linux-gnu"
INDEX = "index.crates.io-1949cf8c6b5b557f"
BINARIES = {"wayvex", "offline/wayvex"}
# Package destination -> reviewed repository path. Rust sources depend on Cargo dep-info.
FIXED_FILES = {
    "README.md": "proxy/ALPHA.md",
    "PROXY.md": "proxy/README.md",
    "DEPENDENCIES.md": "proxy/DEPENDENCIES.md",
    "LICENSE": "LICENSE",
    **{f"source/{name}": name for name in (
        "Cargo.toml", "Cargo.lock", "proxy/Cargo.toml", "proxy/Cargo.lock",
        "rust-toolchain.toml", "LICENSE",
    )},
}


class PackageParser(argparse.ArgumentParser):
    """Shared, path-redacting CLI for checks on extracted packages."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.add_argument("package", type=Path, help="extracted directory without '..' components")

    def error(self, message):
        self.exit(2, self.format_usage())

    def parse_package(self):
        args = self.parse_args()
        # Normalizing first could hide a symlink in a discarded component.
        if ".." in args.package.parts:
            self.exit(1, "use a package path without '..' components\n")
        return args


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def document(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def manifest(path):
    return tomllib.loads(Path(path).read_text(encoding="utf-8"))


def registry_checksums(packages, version):
    check_proxy_lock(version, packages)
    checksums = {}
    for pkg in packages:
        if "source" not in pkg:
            continue
        require(pkg["source"] == "registry+https://github.com/rust-lang/crates.io-index",
                "unexpected registry")
        key = pkg["name"] + "-" + pkg["version"]
        name = key + ".crate"
        require(Path(name).name == name, "invalid crate name")
        require(key not in checksums, "duplicate registry package")
        require(re.fullmatch(r"[0-9a-f]{64}", pkg["checksum"]), "invalid registry checksum")
        checksums[key] = pkg["checksum"]
    return checksums


def prepare_cache(cache, out, version):
    checksums = registry_checksums(manifest("proxy/Cargo.lock")["package"], version)
    registry = out / "cache/registry"
    shutil.copytree(cache / "registry/index" / INDEX, registry / "index" / INDEX)
    dest = registry / "cache" / INDEX
    dest.mkdir(parents=True)
    for key, expected in checksums.items():
        name = key + ".crate"
        data = (cache / "registry/cache" / INDEX / name).read_bytes()
        require(digest(data) == expected, f"checksum mismatch for {key}")
        (dest / name).write_bytes(data)
    return checksums


def compile_cli(env, directory, package, version):
    manifest_path = directory / "Cargo.toml"
    require(manifest_version(manifest(manifest_path), package) == version, "manifest mismatch")
    messages = subprocess.check_output(
        ["cargo", "build", "--release", "--frozen", "--manifest-path", manifest_path,
         "--message-format=json-render-diagnostics"], env=env)
    artifacts = [json.loads(line) for line in messages.splitlines()]
    artifacts = [item for item in artifacts if item["reason"] == "compiler-artifact"]
    binary, = [item for item in artifacts if item["executable"]]
    release = Path(env["CARGO_TARGET_DIR"]) / "release"
    require(Path(binary["executable"]) == release / "wayvex"
            and Path(binary["manifest_path"]) == manifest_path
            and binary["package_id"].endswith("@" + version), "unexpected Cargo artifact")
    return release, {item["package_id"] for item in artifacts}


def notices(folder, key):
    # Copy original notice bytes directly from the digest-checked archive.
    with tarfile.open(folder / (key + ".crate"), "r:gz") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if not path.name.lower().startswith(("license", "licence", "notice", "copying", "copyright")):
                continue
            require(member.isfile() and path.parts[0] == key and ".." not in path.parts,
                    "invalid notice entry")
            yield f"notices/{path}", archive.extractfile(member).read()


def dependencies(env, checksums, compiled, files):
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--manifest-path", "proxy/Cargo.toml",
         "--frozen", "--format-version", "1"], env=env))
    folder = Path(env["CARGO_HOME"]) / "registry/cache" / INDEX
    result = {}
    for pkg in meta["packages"]:
        if pkg["source"] is None:
            continue
        key = pkg["name"] + "-" + pkg["version"]
        built = pkg["id"] in compiled
        paths = dict(notices(folder, key)) if built else {}
        require(pkg["license"] and (not built or paths), f"review notices for {key}")
        files.update(paths)
        result[key] = dict(sha256=checksums[key], license=pkg["license"],
                           built=built, notices=sorted(paths))
    require(result.keys() == checksums.keys(), "incomplete registry inventory")
    require(sum(item["built"] for item in result.values()) == 38 and len(result) == 59,
            "dependency graph changed, repeat review")
    return document(result)


def archive(destination, name, files):
    require(name and PurePosixPath(name).name == name and name != ".."
            and name.isprintable() and "\\" not in name, "invalid archive name")
    require("SHA256SUMS" not in files, "reserved checksum path")
    # Every path must identify one regular file in both USTAR and sha256sum.
    for path in files:
        entry = PurePosixPath(path)
        require(path != "-" and entry.parts and not entry.is_absolute() and ".." not in entry.parts
                and str(entry) == path and path.isprintable() and "\\" not in path,
                "unsafe archive path")
        require(all(str(parent) not in files and str(parent) != "SHA256SUMS"
                    for parent in entry.parents), "conflicting archive paths")

    checksums = "".join(
        f"{digest(data)}  {path}\n" for path, data in sorted(files.items())).encode()
    files = {**files, "SHA256SUMS": checksums}
    output = destination / (name + ".tar.gz")
    with tempfile.TemporaryDirectory(dir=destination) as stage:
        staged = Path(stage) / "bundle"
        write_archive(staged, name, files)
        verify_archive(staged, name, files)
        checksum = digest(staged.read_bytes())
        # Publish in one create-only operation, even if another writer won.
        output.hardlink_to(staged)
    print(checksum, output.name, sep="  ")


def write_archive(output, name, files):
    with output.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as stream:
        with tarfile.open(mode="w|", fileobj=stream, format=tarfile.USTAR_FORMAT) as bundle:
            for path, data in sorted(files.items()):
                entry = tarfile.TarInfo(f"{name}/{path}")
                entry.mode = 0o755 if path in BINARIES else 0o644
                entry.size = len(data)
                bundle.addfile(entry, io.BytesIO(data))


def verify_archive(output, name, files):
    with gzip.open(output, "rb") as stream, tarfile.open(fileobj=stream, mode="r:") as bundle:
        for path, data in sorted(files.items()):
            entry = bundle.next()
            require(entry is not None and entry.type == tarfile.REGTYPE
                    and entry.name == f"{name}/{path}" and entry.size == len(data)
                    and entry.mode == (0o755 if path in BINARIES else 0o644)
                    and entry.uid == entry.gid == entry.mtime == 0
                    and bundle.extractfile(entry).read() == data, "archive member mismatch")
        # TarFile.next() treats malformed final headers as EOF. Check both
        # end blocks and all remaining padding, reading through the gzip CRC.
        stream.seek(bundle.offset)
        tail = stream.read()
        require(len(tail) >= 2 * tarfile.BLOCKSIZE and not any(tail), "invalid archive end")


def native_record(release):
    native, = release.glob("build/**/out/libaws_lc_*_crypto.a")
    require(native.name == "libaws_lc_0_48_0_crypto.a", "unexpected native provider")
    return {native.name: artifact(native)["sha256"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path, help="trusted prefetched Cargo home")
    parser.add_argument("output", type=Path, help="new directory outside checkout")
    args = parser.parse_args()
    out = args.output.resolve()
    require(Path.cwd() == ROOT and not out.is_relative_to(ROOT), "check working and output paths")
    try:
        tree = git("rev-parse", "HEAD^{tree}").strip()
    except (OSError, ValueError, subprocess.CalledProcessError):
        parser.exit(1, "Cannot read the HEAD tree. Check the checkout and run git --no-lazy-fetch --version\n")
    check_checkout(tree)
    version = source_version(ROOT)
    require(version == "0.2.0-alpha.4", "review version-specific Alpha inputs")
    channel = manifest("rust-toolchain.toml")["toolchain"]["channel"]
    tool = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    for path in (ROOT, tool, out):
        require(not any(c.isspace() or c in ":=" for c in str(path)), "unsupported build path")
    out.mkdir(mode=0o700)
    checksums = prepare_cache(args.cache, out, version)
    # Use a new target, extracted sources and HOME, with no inherited build flags.
    env = dict(PATH=f"{tool}/bin:/usr/bin:/bin", HOME=str(out), LC_ALL="C", TZ="UTC",
               CARGO_HOME=str(out / "cache"), SOURCE_DATE_EPOCH="0",
               # GCC matches raw string prefixes. A sibling named "src-out"
               # must never match the source directory named "src".
               CFLAGS=f"-ffile-prefix-map={out}/=/build/ -ffile-prefix-map={ROOT}/=/src/",
               RUSTFLAGS=f"--remap-path-prefix={out}=/build --remap-path-prefix={ROOT}=/src "
                         f"--remap-path-prefix={tool}=/rust")
    rustc = subprocess.check_output(["rustc", "-vV"], text=True, env=env)
    cargo = subprocess.check_output(["cargo", "-V"], text=True, env=env).strip()
    require(f"host: {TARGET}" in rustc.splitlines() and f"release: {channel}" in rustc.splitlines()
            and cargo.startswith(f"cargo {channel} "), "wrong host or compiler")
    offline, _ = compile_cli(dict(env, CARGO_TARGET_DIR=str(out / "offline")), ROOT, "wayvex", version)
    release, compiled = compile_cli(dict(env, CARGO_TARGET_DIR=str(out / "target"),
                                         RUSTC_WRAPPER=str(ROOT / "scripts/alpha_rustc.py")),
                                    ROOT / "proxy", "wayvex-proxy", version)
    files = {"wayvex": (release / "wayvex").read_bytes(),
             "offline/wayvex": (offline / "wayvex").read_bytes()}
    for destination, name in FIXED_FILES.items():
        files[destination] = Path(name).read_bytes()
    files["BUILD.json"] = document({
        "version": version, "tree": tree.decode(), "target": TARGET,
        "rustc": rustc.splitlines(), "cargo": cargo,
        "native": native_record(release),
        "binaries": {path: digest(files[path]) for path in BINARIES},
    })
    files["REGISTRY.json"] = dependencies(env, checksums, compiled, files)
    doc = tool / "share/doc/rust"
    for path in [doc / "COPYRIGHT-library.html", *sorted((doc / "licenses").glob("*.txt"))]:
        files["notices/rust/" + str(path.relative_to(doc))] = path.read_bytes()
    # Use Cargo dep-info to select the actual Wayvex release sources. Do not
    # package test fixtures, generated state, or a checkout recursively.
    for build in (release, offline):
        for item in (build / "wayvex.d").read_text().split()[1:]:
            path = Path(item).resolve().relative_to(ROOT)
            require(path.suffix == ".rs" and path.parts[0] in ("src", "proxy"), "unknown source")
            files[f"source/{path}"] = git("show", f"{tree.decode()}:{path}")
    check_checkout(tree)
    require(tree == git("rev-parse", "HEAD^{tree}").strip(), "tree moved during build")
    archive(out, f"wayvex-{version}-{TARGET}", files)


if __name__ == "__main__":
    main()
