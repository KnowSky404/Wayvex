"""Check the fixed reference release's bytes. Never grant executable trust."""

import hashlib
import io
import stat
import struct
import sys
import zipfile
import zlib


# Review changes against docs/specs/reference-peer.md, never against the input.
CLAIMS = (
    "XTLS/Xray-core",
    "v26.11.9",
    "676eaf66f8f05d4d558ee7a74b4736623d3feeb9",
    "linux/amd64",
    "Xray-linux-64.zip",
)
ARCHIVE = (
    16_754_078,
    "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
)
MEMBERS = {
    "xray": (
        35_434_620,
        "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d",
    ),
    "geosite.dat": (
        7_760_982,
        "daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7",
    ),
    "geoip.dat": (
        2_950_563,
        "283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4",
    ),
    "README.md": (
        12_750,
        "067de2af6dc3cfdd17e64ce8e9d47fd0dd4371570f0aa69938a9d51acd0143b3",
    ),
    "LICENSE": (
        16_725,
        "1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5",
    ),
}
MIB = 1024 * 1024
CHUNK = 64 * 1024


def _archive(stream):
    """Hash one bounded snapshot. Never seek or reopen the supplied stream."""
    size, expected = ARCHIVE
    if not 0 < size <= 24 * MIB:
        return None
    data = io.BytesIO()
    digest = hashlib.sha256()
    while data.tell() <= size:
        block = stream.read(min(CHUNK, size + 1 - data.tell()))
        if not isinstance(block, bytes):
            return None
        if not block:
            break
        digest.update(block)
        data.write(block)
    if data.tell() != size or digest.hexdigest() != expected:
        return None
    data.seek(0)
    return data


def _inventory(entries):
    if len(entries) != 5 or len(MEMBERS) != 5:
        return False
    remaining = set(MEMBERS)
    total = 0
    for entry in entries:
        name = entry.filename
        if name != entry.orig_filename or name not in remaining:
            return False
        remaining.remove(name)
        # UNIX file type may be absent. Reject DOS directory and reparse bits.
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if kind not in (0, stat.S_IFREG) or entry.external_attr & 0x410:
            return False
        if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            return False
        # Only compression level, streaming descriptor and UTF-8 flags.
        if entry.flag_bits & ~0x80E:
            return False
        if entry.file_size != MEMBERS[name][0] or not 0 < entry.file_size <= 48 * MIB:
            return False
        total += entry.file_size
    return total <= 96 * MIB


def _matches(archive, entry):
    expected_size, expected_digest = MEMBERS[entry.filename]
    digest = hashlib.sha256()
    size = 0
    with archive.open(entry) as member:
        while block := member.read(CHUNK):
            size += len(block)
            if size > expected_size:
                return False
            digest.update(block)
    return size == expected_size and digest.hexdigest() == expected_digest


def check(claims, stream):
    """1 rejects the observation. 2 still blocks use for lack of provenance."""
    if tuple(claims) != CLAIMS or stream is None:
        return 1
    try:
        data = _archive(stream)
        if data is None:
            return 1
        with zipfile.ZipFile(data) as archive:
            entries = archive.infolist()
            if _inventory(entries) and all(_matches(archive, item) for item in entries):
                return 2
    except (OSError, EOFError, ValueError, RuntimeError, OverflowError,
            zipfile.BadZipFile, zipfile.LargeZipFile, struct.error, zlib.error):
        return 1
    return 1


def main():
    result = check(sys.argv[1:], getattr(sys.stdin, "buffer", None))
    if result == 2:
        print("pins match, build provenance unverified", file=sys.stderr)
    else:
        print("reference rejected", file=sys.stderr)
    return result


if __name__ == "__main__":
    sys.exit(main())
