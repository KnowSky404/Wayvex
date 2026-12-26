"""R1 acceptance using inert, in-memory ZIPs. No peer or release asset is needed."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
from pathlib import Path
import stat
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch
import warnings
import zipfile

import check_reference as checker


CLAIMS = (
    "XTLS/Xray-core", "v26.11.9", "676eaf66f8f05d4d558ee7a74b4736623d3feeb9",
    "linux/amd64", "Xray-linux-64.zip",
)
# Independent transcription from the reviewed static archive table.
PINS = {
    "xray": (35_434_620, "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"),
    "geosite.dat": (7_760_982, "daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7"),
    "geoip.dat": (2_950_563, "283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4"),
    "README.md": (12_750, "067de2af6dc3cfdd17e64ce8e9d47fd0dd4371570f0aa69938a9d51acd0143b3"),
    "LICENSE": (16_725, "1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5"),
}
FILES = {name: b"fixture-" + name.encode() for name in PINS}
FILES["xray"] = b"inert" * 14_000  # Force more than one 64 KiB read.


def pin(data):
    return len(data), hashlib.sha256(data).hexdigest()


MEMBERS = {name: pin(data) for name, data in FILES.items()}


def archive(names=tuple(FILES), *, files=FILES, mode=stat.S_IFREG, method=zipfile.ZIP_STORED):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z, warnings.catch_warnings():
        warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
        for name in names:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = ((mode if name == "LICENSE" else stat.S_IFREG) | 0o600) << 16
            z.writestr(info, files.get(name, b"inert"), compress_type=method)
    return raw.getvalue()


class Reader(io.BytesIO):
    def __init__(self, data, budget):
        super().__init__(data)
        self.budget = budget
        self.requests = []

    def read(self, size=-1):
        self.requests.append(size)
        result = super().read(size)
        self.budget -= len(result)
        return result


class ReferenceTests(unittest.TestCase):
    def test_reviewed_constants(self):
        self.assertEqual(checker.CLAIMS, CLAIMS)
        self.assertEqual(checker.ARCHIVE, (
            16_754_078, "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
        ))
        self.assertEqual(checker.MEMBERS, PINS)

    def verify(self, data, *, claims=CLAIMS, outer=None, members=MEMBERS, expected=1, stream=None):
        outer = pin(data) if outer is None else outer
        if stream is None:
            stream = Reader(data, min(24 << 20, outer[0]) + 1)

        def spy(cls, name):
            return patch.object(cls, name, autospec=True, side_effect=getattr(cls, name))

        out, err = io.StringIO(), io.StringIO()
        with (
            patch.multiple(checker, ARCHIVE=outer, MEMBERS=members),
            spy(zipfile.ZipFile, "__init__") as parse,
            spy(zipfile.ZipFile, "open") as extract,
            spy(zipfile.ZipExtFile, "read") as read,
            redirect_stdout(out), redirect_stderr(err),
        ):
            code = checker.check(list(claims), stream)
        self.parsed = parse.called
        self.opened = extract.called
        self.chunks = [args[1] if len(args) > 1 else kw.get("n", -1)
                       for args, kw in read.call_args_list]
        self.assertEqual((code, out.getvalue(), err.getvalue()), (expected, "", ""))
        if isinstance(stream, Reader):
            self.assertGreaterEqual(stream.budget, 0)
            self.assertTrue(all(0 <= size <= outer[0] + 1 for size in stream.requests))
        return stream

    def test_claims_checked_before_any_read(self):
        raw = archive()
        for claims in [CLAIMS[:-1], CLAIMS + ("--trusted",)] + [
            CLAIMS[:i] + (value.swapcase(),) + CLAIMS[i+1:] for i, value in enumerate(CLAIMS)
        ]:
            self.assertFalse(self.verify(raw, claims=claims).requests)
            self.assertFalse(self.parsed)

    def test_outer_pin_and_read_failures_precede_parsing(self):
        raw = archive()
        for bad in [raw[:-1], raw + b"MARKER", b"!" + raw[1:]]:
            self.verify(bad, outer=pin(raw))
            self.assertFalse(self.parsed)

        class Broken:
            def read(self, size=-1):
                raise OSError("MARKER")

        self.verify(raw, stream=Broken())
        self.assertFalse(self.parsed)
        self.verify(b"MARKER")  # Correct synthetic outer digest but no ZIP.

    def test_complete_pins_are_never_success(self):
        for method in [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED]:
            self.verify(archive(method=method), expected=2)
            self.assertTrue(self.parsed)
            self.assertTrue(self.chunks)
            self.assertTrue(all(0 < n <= 65_536 for n in self.chunks))

    def test_inventory_checked_before_first_member_read(self):
        names = tuple(FILES)
        raw = archive()
        # Alter the last member so a checker reading as it scans would already have read data.
        encrypted = bytearray(raw)
        encrypted[raw.rindex(b"PK\x03\x04") + 6] |= 1
        encrypted[raw.rindex(b"PK\x01\x02") + 8] |= 1
        unsupported = bytearray(raw)
        unsupported[raw.rindex(b"PK\x03\x04") + 8] = 99
        unsupported[raw.rindex(b"PK\x01\x02") + 10] = 99
        truncated = archive(names[:-1] + ("LICENSE!",)).replace(b"LICENSE!", b"LICENSE\0")
        for bad in [
            archive(names[:-1]), archive(names + ("extra",)), archive(names + ("xray",)),
            archive(names[:-1] + ("xray",)),
            archive(names[:-1] + ("../LICENSE",)), archive(names[:-1] + ("LICENSE/",)),
            archive(names[:-1] + ("license",)), archive(mode=stat.S_IFLNK),
            archive(mode=stat.S_IFDIR), bytes(encrypted), bytes(unsupported), truncated,
        ]:
            self.verify(bad)
            self.assertFalse(self.opened)

    def test_expansion_ceilings_without_large_allocations(self):
        for sizes in [((48 << 20) + 1,), (48 << 20, 48 << 20)]:
            raw, members = bytearray(archive()), MEMBERS.copy()
            for name, size in zip(FILES, sizes):
                offset = raw.rindex(name.encode()) - 46  # Fixed central header.
                struct.pack_into("<I", raw, offset + 24, size)
                members[name] = (size, members[name][1])
            self.verify(bytes(raw), members=members)
            self.assertFalse(self.opened)

    def test_outer_match_cannot_hide_content_size_or_crc_drift(self):
        for name, value in FILES.items():
            # Same length, valid CRC and freshly pinned outer archive.
            self.verify(archive(files={**FILES, name: value[:-1] + b"!"}))
            self.verify(archive(files={**FILES, name: value + b"!"}))
            self.assertFalse(self.opened)
        changed = b"!" + FILES["LICENSE"][1:]
        damaged = archive().replace(FILES["LICENSE"], changed)
        # Even matching inner and outer pins must not excuse a stale CRC.
        self.verify(damaged, members={**MEMBERS, "LICENSE": pin(changed)})
        self.assertTrue(self.chunks)

    def test_main_closed_stdin_and_matching_pins(self):
        raw = archive()
        with io.TextIOWrapper(io.BytesIO(raw)) as source:
            for stream, status, line in [
                (None, 1, "reference rejected"),
                (source, 2, "pins match, build provenance unverified"),
            ]:
                out, err = io.StringIO(), io.StringIO()
                with (
                    patch.multiple(checker, ARCHIVE=pin(raw), MEMBERS=MEMBERS),
                    patch.object(sys, "argv", ["check_reference.py", *CLAIMS]),
                    patch.object(sys, "stdin", stream),
                    redirect_stdout(out), redirect_stderr(err),
                ):
                    code = checker.main()
                self.assertEqual((code, out.getvalue(), err.getvalue()), (status, "", line + "\n"))

    def test_cli_rejects_without_disclosing_claims_input_or_detail(self):
        script = Path(__file__).with_name("check_reference.py")
        for args in [CLAIMS, CLAIMS[:-1], ("MARKER",), CLAIMS + ("--trusted",)]:
            result = subprocess.run(
                [sys.executable, "-I", "-B", script, *args],
                input=b"MARKER", capture_output=True, timeout=10,
            )
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (1, b"", b"reference rejected\n"))


if __name__ == "__main__":
    unittest.main()
