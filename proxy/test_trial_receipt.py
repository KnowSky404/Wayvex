"""Synthetic offline NET-F receipt checks."""

import unittest

from trial_receipt import LIMIT, compare, encode

HANDOFF, DECISION, CONTENT = "a" * 64, "b" * 64, "c" * 64
CLIENT = ("https", "socks5")
ORIGIN = (2, 2, 2, 2)


def receipt(role, counts, elapsed_ms=15, peak_kib=1000):
    return encode(role, HANDOFF, DECISION, CONTENT, counts, elapsed_ms, peak_kib)


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.client = receipt("client", CLIENT, 0, 1)
        self.origin = receipt("origin", ORIGIN, 300000, 2**63 - 1)

    def invalid(self, function, *args):
        with self.assertRaisesRegex(ValueError, "^receipt-format$"):
            function(*args)

    def invalid_record(self, role, data):
        if role == "client":
            self.invalid(compare, data, self.origin, HANDOFF, DECISION)
        else:
            self.invalid(compare, self.client, data, HANDOFF, DECISION)

    def test_exact_receipts_and_independent_measurements(self):
        common = (f"handoff {HANDOFF}\ndecision {DECISION}\ncontent {CONTENT}\nbytes 65536\n").encode()
        self.assertEqual(self.client, b"version 1\nrole client\n" + common +
                         b"listeners https socks5\nclient_connects 1 1\naccepts 1 1\negress 1 1\n"
                         b"http 200 200\nfailures 0\nelapsed_ms 0\npeak_kib 1\n")
        self.assertEqual(self.origin, b"version 1\nrole origin\n" + common +
                         b"tcp 2\ntls 2\nrequests 2\nwrites 2\nfailures 0\nelapsed_ms 300000\n"
                         b"peak_kib 9223372036854775807\n")
        self.assertLessEqual(max(len(self.client), len(self.origin)), LIMIT)
        self.assertEqual(compare(self.client, self.origin, HANDOFF, DECISION), CONTENT)

    def test_only_exact_success_can_be_encoded(self):
        for role in ("", "vps", "client\n", "CLIENT", b"origin", ["client"], None):
            self.invalid(receipt, role, CLIENT)
        for bad in (("socks5", "https"), ("https", "https"), ("https", "socks5h"),
                    ("https",), (*CLIENT, "socks5"), list(CLIENT), ORIGIN, True):
            self.invalid(receipt, "client", bad)
        for bad in ((2, 2, 2), (*ORIGIN, 2), (2.0, 2, 2, 2), list(ORIGIN), None):
            self.invalid(receipt, "origin", bad)
        for index in range(4):
            for bad in (1, 3, False, "2"):
                self.invalid(receipt, "origin", ORIGIN[:index] + (bad,) + ORIGIN[index + 1:])

    def test_measurements_cannot_be_coerced_or_overflow(self):
        for invalid in (True, "15", 1.0, -1, 300001, None):
            self.invalid(receipt, "origin", ORIGIN, invalid, 1)
        for invalid in (True, "1000", 1.0, -1, 0, 2**63, None):
            self.invalid(receipt, "client", CLIENT, 0, invalid)
        for bad in (b"01", b"+1", b"-1", b"1.0", b"1_0", b"1e1", b"9" * 100):
            self.invalid_record("client", self.client.replace(b"peak_kib 1", b"peak_kib " + bad))
        self.invalid_record("client", self.client.replace(b"peak_kib 1", b"peak_kib 0"))
        self.invalid_record("origin", self.origin.replace(b"300000", b"300001"))
        self.invalid_record("origin", self.origin.replace(b"9223372036854775807", b"9223372036854775808"))

    def test_require_canonical_nonzero_hashes(self):
        for bad in ("", "0" * 64, "a" * 63, "b" * 65, "F" * 64, "g" * 64, HANDOFF + "\n", None, b"a" * 64):
            self.invalid(compare, self.client, self.origin, bad, DECISION)
            self.invalid(compare, self.client, self.origin, HANDOFF, bad)
            for i, digest in enumerate((HANDOFF, DECISION, CONTENT)):
                values = [HANDOFF, DECISION, CONTENT]
                values[i] = bad
                self.invalid(encode, "origin", *values, ORIGIN, 1, 1)
                if isinstance(bad, str):
                    self.invalid_record("client", self.client.replace(digest.encode(), bad.encode()))

    def test_bind_transfer_decision_and_content(self):
        for old in (HANDOFF, DECISION, CONTENT):
            for side in (0, 1):
                pair = [self.client, self.origin]
                pair[side] = pair[side].replace(old.encode(), b"d" * 64)
                with self.assertRaisesRegex(ValueError, "^receipt-mismatch$"):
                    compare(*pair, HANDOFF, DECISION)
        for expected in ((DECISION, HANDOFF), (CONTENT, DECISION), (HANDOFF, CONTENT)):
            with self.assertRaisesRegex(ValueError, "^receipt-mismatch$"):
                compare(self.client, self.origin, *expected)

    def test_every_line_is_mandatory_and_ordered(self):
        for role, data in (("origin", self.origin), ("client", self.client)):
            lines = data.splitlines(keepends=True)
            for line in lines:
                self.invalid_record(role, data.replace(line, b""))
                self.invalid_record(role, data.replace(line, line * 2))
            for first, second in zip(lines, lines[1:]):
                self.invalid_record(role, data.replace(first + second, second + first))

    def test_reject_failed_or_incomplete_measurements(self):
        self.invalid(compare, self.origin, self.client, HANDOFF, DECISION)
        for role, data in (("origin", self.origin), ("client", self.client)):
            self.invalid_record(role, data.replace(b"failures 0", b"failures 1"))
            self.invalid_record(role, data.replace(b"bytes 65536", b"bytes 65535"))
        for key in (b"tcp", b"tls", b"requests", b"writes"):
            self.invalid_record("origin", self.origin.replace(key + b" 2", key + b" 1"))
        for key in (b"client_connects", b"accepts", b"egress"):
            self.invalid_record("client", self.client.replace(key + b" 1 1", key + b" 0 1"))
        self.invalid_record("client", self.client.replace(b"https socks5", b"socks5 https"))
        self.invalid_record("client", self.client.replace(b"200 200", b"200 302"))

    def test_bounded_complete_ascii_only(self):
        for role, data in (("origin", self.origin), ("client", self.client)):
            for bad in (None, data.decode(), bytearray(data), b"", b"x" * 1025, data[:-1],
                        data + b"\n", data + b"extra private\n", data.replace(b" 1\n", b"  1\n"),
                        data.replace(b"version 1", b"version 2"), data.replace(b" ", b"\t"),
                        data.replace(b"\n", b"\r\n"), data + b"\x00\n", data + b"\xff\n"):
                self.invalid_record(role, bad)


if __name__ == "__main__":
    unittest.main()
