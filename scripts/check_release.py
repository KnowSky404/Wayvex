"""Read-only checks for the shared Wayvex CLI release line (Python 3.11+)."""

import argparse
from pathlib import Path
import re
import subprocess
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
NUMBER = r"(?:0|[1-9][0-9]*)"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
VERSION = re.compile(
    rf"({NUMBER}\.{NUMBER}\.{NUMBER})(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?"
)


def precedence(version):
    """SemVer 2.0.0 comparison key. Identity checks use the original string."""
    match = VERSION.fullmatch(version) if isinstance(version, str) else None
    if not match:
        raise ValueError("invalid SemVer")
    core, prerelease = match.groups()
    # Canonical decimal strings compare by length, then ASCII, at any size.
    numbers = tuple((len(n), n) for n in core.split("."))
    parts = []
    if prerelease is not None:
        for item in prerelease.split("."):
            if item.isdigit():
                if len(item) > 1 and item.startswith("0"):
                    raise ValueError("leading zero in numeric prerelease identifier")
                parts.append((0, len(item), item))
            else:
                parts.append((1, 0, item))
    # Stable sorts after previews. Tuple ordering also handles shorter prefixes.
    return numbers, prerelease is None, tuple(parts)


def manifest_version(manifest, name="wayvex"):
    package = manifest.get("package")
    if not isinstance(package, dict) or package.get("name") != name:
        raise ValueError(f"expected the {name} package in Cargo.toml")
    if package.get("publish") is not False:
        raise ValueError("expected publish = false")
    version = package.get("version")
    precedence(version)
    return version


def source_version(root):
    with (root / "Cargo.toml").open("rb") as file:
        version = manifest_version(tomllib.load(file))
    with (root / "Cargo.lock").open("rb") as file:
        packages = tomllib.load(file).get("package")
    check_lock(version, packages)

    with (root / "proxy/Cargo.toml").open("rb") as file:
        proxy = tomllib.load(file)
    if manifest_version(proxy, "wayvex-proxy") != version:
        raise ValueError("proxy/Cargo.toml version differs from Cargo.toml")
    dependencies = proxy.get("dependencies")
    core = dependencies.get("wayvex") if isinstance(dependencies, dict) else None
    if (not isinstance(core, dict) or core.get("path") != ".."
            or core.get("package", "wayvex") != "wayvex"):
        raise ValueError("expected proxy dependency on the local wayvex package")
    with (root / "proxy/Cargo.lock").open("rb") as file:
        check_proxy_lock(version, tomllib.load(file).get("package"))
    return version


def local_packages(packages):
    if not isinstance(packages, list) or not all(isinstance(p, dict) for p in packages):
        raise ValueError("invalid Cargo.lock package list")
    return [(p.get("name"), p.get("version")) for p in packages if "source" not in p]


def check_lock(version, packages):
    if [v for name, v in local_packages(packages) if name == "wayvex"] != [version]:
        raise ValueError("Cargo.lock must contain one matching local wayvex version")


def check_proxy_lock(version, packages):
    local = local_packages(packages)
    if len(local) != 2 or ("wayvex", version) not in local or ("wayvex-proxy", version) not in local:
        raise ValueError("proxy lock mismatch in proxy/Cargo.lock")


def git(root, *args):
    return subprocess.check_output(
        ["git", *args], cwd=root, text=True, encoding="utf-8", stderr=subprocess.PIPE
    )


def release_tags(root):
    if git(root, "rev-parse", "--show-toplevel") != str(root) + "\n":
        raise ValueError("run from the Wayvex Git checkout")
    if git(root, "rev-parse", "--is-shallow-repository") != "false\n":
        raise ValueError("use a full checkout with all release tags")
    tags = git(root, "for-each-ref", "--format=%(refname:strip=2)", "refs/tags/")
    return tags.removesuffix("\n").split("\n") if tags else []


def base_version(root, base):
    if not re.fullmatch(r"[0-9a-f]{64}", base):
        raise ValueError("expected a complete SHA-256 base commit")
    # A tree or annotated tag can also resolve :Cargo.toml. Check the
    # original object itself and read its manifest without local replacements.
    if git(root, "--no-replace-objects", "cat-file", "-t", base) != "commit\n":
        raise ValueError("base object must be a commit")
    manifest = git(root, "--no-replace-objects", "cat-file", "blob", base + ":Cargo.toml")
    return manifest_version(tomllib.loads(manifest))


def check_history(version, tags, *, candidate):
    current = precedence(version)
    for tag in tags:
        if not tag.startswith("v"):
            raise ValueError("unclassified historical tag requires review")
        try:
            prior = precedence(tag[1:])
        except ValueError as error:
            raise ValueError("invalid historical tag requires review") from error
        # Ordinary development may still carry the last published version.
        if not candidate and tag == "v" + version:
            continue
        if current <= prior:
            raise ValueError("version must exceed all previous Wayvex releases")


def check(root, tag=None, artifact_version=None, base=None):
    version = source_version(root)
    if artifact_version is not None and tag is None:
        raise ValueError("--artifact-version requires --tag")
    if base is not None:
        previous = base_version(root, base)
        if version != previous:
            if precedence(version) <= precedence(previous):
                raise ValueError("changed version must exceed the base version")
            tag = "v" + version
    if tag is not None:
        if tag != "v" + version:
            raise ValueError("proposed tag must be v followed by the exact source version")
        if artifact_version is not None and artifact_version != version:
            raise ValueError("artifact version differs from Cargo.toml")
        changelog = root / "CHANGELOG.md"
        if changelog.exists():
            headings = (
                line for line in changelog.read_text(encoding="utf-8").splitlines()
                if line.startswith("## ") and line != "## [Unreleased]"
            )
            if next(headings, None) != f"## [{version}]":
                raise ValueError("first release heading must match Cargo.toml")
    check_history(version, release_tags(root), candidate=tag is not None)
    return version, tag is not None


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f"specify {option_string} only once")
        setattr(namespace, self.dest, values)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    proposal = parser.add_mutually_exclusive_group()
    proposal.add_argument("--base", action=Once, help="compare with a base commit")
    proposal.add_argument("--tag", action=Once, help="check a proposed vVERSION before tagging")
    parser.add_argument("--artifact-version", action=Once, help="exact artifact version")
    args = parser.parse_args()
    try:
        version, candidate = check(ROOT, args.tag, args.artifact_version, args.base)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"release check failed: {error}", file=sys.stderr)
        return 1
    mode = "candidate" if candidate else "source"
    print(f"wayvex {version} {mode} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
