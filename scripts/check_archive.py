"""Check one unsigned Alpha.4 archive against a separately recorded SHA-256 before extraction."""

import argparse
from pathlib import Path
import stat
import tarfile
import zlib

from package_alpha import BINARIES, TARGET, digest, require

NAME = f"wayvex-0.2.0-alpha.4-{TARGET}"
INVENTORY = Path(__file__).with_name("alpha4-files.txt")
MIB = 1024 * 1024


def snapshot(path, expected):
    require(".." not in path.parts and path.resolve() == path.absolute(), "indirect path")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "expected regular archive")
    with path.open("rb") as stream:
        raw = stream.read(4 * MIB + 1)
    require(len(raw) <= 4 * MIB and digest(raw) == expected, "digest or size mismatch")
    gzip = zlib.decompressobj(wbits=31)
    data = gzip.decompress(raw, 16 * MIB + 1)
    require(len(data) <= 16 * MIB and gzip.eof and not gzip.unused_data, "invalid gzip stream")
    return data


def check(data):
    paths = INVENTORY.read_text(encoding="ascii").splitlines()
    require(paths == sorted(set(paths)) and "SHA256SUMS" not in paths and BINARIES <= set(paths),
            "invalid inventory")
    offset = 0
    checksums = []
    for path in sorted([*paths, "SHA256SUMS"]):
        # Read just the size from this physical header. A logical tar reader
        # can skip extension headers and treat a damaged final header as EOF.
        block = data[offset:offset + tarfile.BLOCKSIZE]
        entry = tarfile.TarInfo(f"{NAME}/{path}")
        entry.size = tarfile.TarInfo.frombuf(block, "ascii", "strict").size
        entry.mode = 0o755 if path in BINARIES else 0o644
        require(0 <= entry.size <= len(data) and block == entry.tobuf(tarfile.USTAR_FORMAT),
                "unexpected header")
        start = offset + tarfile.BLOCKSIZE
        end = start + entry.size
        offset = end + (-end % tarfile.BLOCKSIZE)
        require(offset <= len(data) and not any(data[end:offset]), "invalid payload padding")
        if path == "SHA256SUMS":
            recorded = data[start:end]
        else:
            checksums.append(f"{digest(data[start:end])}  {path}\n")

    end = offset + 2 * tarfile.BLOCKSIZE
    require(len(data) == end + (-end % tarfile.RECORDSIZE) and not any(data[offset:]),
            "invalid tar terminator")
    require(recorded == "".join(checksums).encode(), "checksum mismatch")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, self.format_usage())


def main():
    parser = Parser(prog="check_archive.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    args = parser.parse_args()
    try:
        check(snapshot(args.archive, args.sha256))
    except (OSError, RuntimeError, ValueError, tarfile.TarError, zlib.error):
        parser.exit(1, "Alpha archive mismatch\n")
    print("Alpha archive matches")


if __name__ == "__main__":
    main()
