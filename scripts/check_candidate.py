"""Compare a local Wayvex checkout with independently recorded merge inputs."""

import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def git(*args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="")
    result = subprocess.run(
        ["git", "--no-lazy-fetch", "--no-optional-locks", "--no-replace-objects",
         "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", *args],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True,
    )
    if result.stderr:
        raise ValueError("unexpected Git diagnostic")
    return result.stdout


def check_refs(base, candidate):
    if git("show-ref", "--verify", "--hash", "refs/remotes/origin/main") != base + b"\n":
        raise ValueError("local origin/main differs from base")
    if git("rev-parse", "--verify", "HEAD") != candidate + b"\n":
        raise ValueError("HEAD differs from candidate")


def check_checkout(tree):
    # Compare the literal stage-zero index, including flags, before reading files.
    index = bytearray()
    files = []
    for entry in git("ls-tree", "-r", "-z", tree).split(b"\0")[:-1]:
        metadata, name = entry.split(b"\t", 1)
        mode, kind, oid = metadata.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError("unsupported tree entry")
        index.extend(b"H " + mode + b" " + oid + b" 0\t" + name + b"\0")
        files.append((Path(os.fsdecode(name)), mode, oid))
    if git("ls-files", "-v", "--stage", "-z") != index:
        raise ValueError("index or tracking flags differ from expected tree")
    # An intent-to-add entry can look identical to a tracked empty blob above.
    if git("diff-index", "--cached", "--name-only", "-z", "--ita-invisible-in-index",
           "--no-ext-diff", "--no-textconv", tree, "--"):
        raise ValueError("staged changes or intent-to-add entries present")
    if git("ls-files", "--others", "--exclude-standard", "-z"):
        raise ValueError("untracked files present")

    # Avoid stat-cache shortcuts, checkout filters and external diff drivers.
    for path, mode, oid in files:
        if path.resolve(strict=True) != path.absolute() or not path.is_file():
            raise ValueError("expected regular files without symlinks")
        executable = bool(path.stat().st_mode & stat.S_IXUSR)
        if executable != (mode == b"100755") or path.read_bytes() != git("cat-file", "blob", oid):
            raise ValueError("tracked content or executable bit differs from tree")


def check(base, head, candidate, tree):
    if git("rev-parse", "--show-toplevel") != os.fsencode(Path.cwd()) + b"\n":
        raise ValueError("run at the worktree root")
    if git("rev-parse", "--is-shallow-repository", "--show-object-format") != b"false\nsha256\n":
        raise ValueError("expected a non-shallow SHA-256 repository")
    # Reading a split index can refresh sharedindex.* mtimes even without locks.
    git_dir = git("rev-parse", "--absolute-git-dir").removesuffix(b"\n")
    if any(name.startswith(b"sharedindex.") for name in os.listdir(git_dir)):
        raise ValueError("shared index files present, use a fresh unsplit checkout")
    check_refs(base, candidate)
    if base == head or any(git("cat-file", "-t", oid) != b"commit\n"
                           for oid in (base, head, candidate)):
        raise ValueError("expected commits with distinct parents")
    headers = git("cat-file", "commit", candidate).split(b"\n\n", 1)[0].split(b"\n")
    if [h for h in headers if h.startswith(b"parent ")] != [b"parent " + base, b"parent " + head]:
        raise ValueError("expected exactly base then head as parents")
    if [h for h in headers if h.startswith(b"tree ")] != [b"tree " + tree]:
        raise ValueError("candidate tree differs from supplied merge result")
    check_checkout(tree)
    check_refs(base, candidate)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("base", "head", "candidate", "tree"):
        parser.add_argument("--" + key, required=True, action="append", metavar="SHA256")
    ids = {}
    for key, values in vars(parser.parse_args()).items():
        if len(values) != 1 or not re.fullmatch("[0-9a-f]{64}", values[0]):
            parser.error(f"expected one full lowercase SHA-256 ID for --{key}")
        ids[key] = values[0]
    try:
        check(**{k: v.encode("ascii") for k, v in ids.items()})
    except ValueError as error:
        print(f"candidate check failed: {error}", file=sys.stderr)
        return 1
    except (OSError, RuntimeError, subprocess.CalledProcessError):
        print("candidate check failed: cannot verify local Git or files", file=sys.stderr)
        return 1
    print("Local candidate and checkout match supplied IDs")
    for key, value in ids.items():
        print(key, value)
    return 0


if __name__ == "__main__":
    sys.exit(main())
