#!/usr/bin/env python3
"""Give just the two local crates stable identities in the Alpha proxy build."""

import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def arguments(args, env):
    # Cargo includes the absolute out-of-workspace path of the Wayvex
    # dependency in both crate identities. rustc path remapping runs later.
    package = {str(ROOT): "wayvex", str(ROOT / "proxy"): "wayvex-proxy"}.get(
        env.get("CARGO_MANIFEST_DIR"))
    if package is None:
        return args
    if env["CARGO_PKG_NAME"] != package or args[1:3] != ["--crate-name", "wayvex"]:
        raise ValueError("unexpected local crate")
    index, = [i for i, arg in enumerate(args) if i and args[i - 1] == "-C"
              and re.fullmatch(r"metadata=[0-9a-f]{16}", arg)]
    return [*args[:index], f"metadata={package}-{env['CARGO_PKG_VERSION']}", *args[index + 1:]]


if __name__ == "__main__":
    command = arguments(sys.argv[1:], os.environ)
    os.execvp(command[0], command)
