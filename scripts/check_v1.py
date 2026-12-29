"""Compare two trusted local offline CLIs on the B05.1 replacement corpus."""

from collections import Counter
from pathlib import Path
import subprocess
import sys
import tempfile


CONFIG = """wayvex 1 100 10
candidate a {}
candidate b reject
group g a
group safe b
rule r host x.test g
default safe
"""


def invalid_inputs():
    yield from (
        b"", b"\xff", b"wayvex", b"wayvex 1", b"wayvex 3 10 0", b"wayvex 1 0 0",
        b"wayvex 2 0 0\ncandidate a direct\ngroup g first a\ndefault g",
        b"wayvex 1 0 0\ngroup g g\ndefault g", b"wayvex 1 0 0\ndefault nope",
        b"wayvex 1 10 1 extra", b"wayvex 1 1 18446744073709551616",
    )
    for name in ("a", "g", "r", "-", "x.x", "a!", "/bad"):
        for declaration in (
            "candidate {} direct", "candidate {} reject", "candidate {} route 0 up",
            "candidate {} route", "group {} a", "group {} g",
            "rule {} host y.test g", "rule {} ip 192.0.2.1 safe",
        ):
            yield (CONFIG.format("direct") + declaration.format(name)).encode()


def cases(path):
    validate = ["validate", path]
    explain = ["explain", path, "host", "x.test"]
    for action in ("direct", "reject", "route 93 up"):
        data = CONFIG.format(action).encode()
        for args in (
            validate, validate + ["--summary"], validate + ["--diagnostics"],
            validate + ["--max-config-bytes", str(len(data))],
            explain, explain + ["--trace"], ["explain", path, "host", "X.TEST"],
            ["explain", path, "ip", "::1", "--trace"],
        ):
            yield data, args, 0
    for action in ("route", "route 97 down", "route 89 up"):
        for args in (explain, explain + ["--trace"]):
            yield CONFIG.format(action).encode(), args, 4
    for args in (
        ["validate"], ["explain"], validate + ["--trace"], explain + ["--summary"],
        validate + ["--max-config-bytes", "0"], validate + ["--max-config-bytes", "67108865"],
    ):
        yield b"", args, 2
    for data in invalid_inputs():
        for args in (validate, explain + ["--trace"]):
            yield data, args, 3


def run(binary, args):
    result = subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    return result.returncode, result.stdout, result.stderr


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: check_v1.py REFERENCE CANDIDATE")
    counts = Counter()
    try:
        reference, candidate = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
        if reference.samefile(candidate):
            sys.exit("Provide two distinct offline executables")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.wvx"
            for index, (data, args, status) in enumerate(cases(path), 1):
                path.write_bytes(data)
                expected = run(reference, args)
                if expected[0] != status:
                    sys.exit(f"Unexpected reference status in case {index}")
                if run(candidate, args) != expected:
                    sys.exit(f"CLI mismatch in case {index}")
                counts[status] += 1
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        sys.exit("Could not run offline comparison")
    if counts != {0: 24, 2: 6, 3: 134, 4: 6}:
        sys.exit("Unexpected case totals")
    print("B05.1 CLI parity passed (170 cases)")


if __name__ == "__main__":
    main()
