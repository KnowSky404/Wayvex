"""Compare both verified Linux x86-64 package binaries with a glibc baseline."""

import argparse
import os
from pathlib import Path
import re
import subprocess

from report_build import MACHINES, artifact


def version(text):
    if not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", text):
        raise ValueError
    return tuple(map(int, text.split(".")))


def required_version(text):
    # Only version needs carry the dependency and weak/required distinction.
    header = re.search(r"^Version needs section '\.gnu\.version_r' contains ([0-9]+) entr(?:y|ies):$", text, re.M)
    if not header:
        raise ValueError
    files = int(header[1])
    remaining = 0
    required = []
    for line in text[header.end():].splitlines():
        if "File:" in line:
            count = re.search(r"\bCnt:\s+([0-9]+)\s*$", line)
            if remaining or not count:
                raise ValueError
            files -= 1
            remaining = int(count[1])
        elif "Name:" in line:
            row = re.search(r"\bName:\s+(\S+)\s+Flags:\s+(\S+)\s+Version:\s+[0-9]+\s*$", line)
            if not remaining or not row:
                raise ValueError
            remaining -= 1
            name, flags = row.groups()
            if name.startswith("GLIBC_"):
                number = version(name.removeprefix("GLIBC_"))
                if flags == "none":
                    required.append(number)
                elif flags != "WEAK":
                    raise ValueError
    if files or remaining or not required:
        raise ValueError
    return max(required)


def inspect(path):
    machine = MACHINES["x86_64-unknown-linux-gnu"]
    before = artifact(path, machine)
    result = subprocess.run(
        ["readelf", "--wide", "--version-info", "--", path.absolute()],
        env={"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=10, check=True,
    )
    if result.stderr or artifact(path, machine) != before:
        raise ValueError
    return required_version(result.stdout.decode("ascii"))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, self.format_usage())


def main():
    parser = Parser(prog="check_glibc.py", description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("baseline", help="target glibc version, e.g. 2.36")
    args = parser.parse_args()
    try:
        baseline = version(args.baseline)
        proxy = inspect(args.package / "wayvex")
        offline = inspect(args.package / "offline/wayvex")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        parser.exit(1, "cannot check glibc requirements\n")
    for role, number in (("proxy", proxy), ("offline", offline)):
        print(role, "GLIBC_" + ".".join(map(str, number)))
    if max(proxy, offline) > baseline:
        parser.exit(1, "glibc baseline exceeded\n")


if __name__ == "__main__":
    main()
