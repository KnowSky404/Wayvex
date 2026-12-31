"""Isolated, opt-in pilot CLI checks. Trace only socket operations, never file input."""

import pathlib
import subprocess
import sys
import unittest

from auth_loopback import AuthFixture
from loopback import BINARY, authority

ORDINARY = pathlib.Path(sys.argv.pop(1)).resolve()


class PilotCheck(AuthFixture):
    def setUp(self):
        super().setUp()
        self.path = self.root / "pilot.conf"
        self.policy = self.root / "policy"
        self.policy.write_text("wayvex 1 100 10\ncandidate a direct\ngroup g a\ndefault g\n")
        self.text = (f"pilot 1\nlisten https {authority(self.listen)} listener.key listener issuer "
                     f"auth basic local\norigin loopback {self.addr}\npolicy policy\n")
        self.path.write_text(self.text)

    def invoke(self, binary, command, *args):
        trace = self.root / "trace"
        result = subprocess.run(
            ["strace", "-f", "-qq", "--kill-on-exit", "-e", "trace=socket,connect,bind",
             "-o", trace, binary, command, *args], capture_output=True, timeout=5,
        )
        self.assertFalse(trace.read_bytes().strip())
        return result.returncode, result.stdout, result.stderr

    def test_no_implicit_mode_switch(self):
        for command in ("check", "inspect", "serve"):
            for binary in (ORDINARY, BINARY):
                self.assertEqual(self.invoke(binary, command, self.path)[0], 3)
        for command in ("pilot-check", "pilot-inspect", "pilot-serve"):
            self.assertEqual(self.invoke(ORDINARY, command, self.path)[0], 2)
        ordinary = self.settings()
        for command in ("pilot-check", "pilot-inspect", "pilot-serve"):
            self.assertEqual(self.invoke(BINARY, command, ordinary)[0], 3)
            for args in ((), (self.path, "private-extra")):
                self.assertEqual(self.invoke(BINARY, command, *args),
                                 (2, b"", f"Usage: wayvex {command} FILE\n".encode()))

    def test_policy_is_mandatory_and_denials_are_valid(self):
        for action, expected in (("direct", "direct"), ("reject", "deny"),
                                 ("route 100 down", "deny"), ("route 100 up", "deny")):
            with self.subTest(action=action):
                self.policy.write_text(
                    f"wayvex 1 100 10\ncandidate a {action}\ncandidate b reject\n"
                    "group g a\ngroup fallback b\nrule match ip 127.0.0.1 g\ndefault fallback\n"
                )
                self.assertEqual(self.invoke(BINARY, "pilot-check", self.path),
                                 (0, b"valid pilot configuration\n", b""))
                report = f"grant=1 protocol=connect decision={expected} dns=off runtime=unknown\n"
                self.assertEqual(self.invoke(BINARY, "pilot-inspect", self.path),
                                 (0, report.encode(), b""))

    def test_explicit_names_are_socket_free_and_require_both_decisions(self):
        resolver = authority(self.spare.getsockname())
        named = self.text.replace("pilot 1", "pilot 2").replace(
            "policy policy", f"dns Service.Example {resolver}\npolicy policy")
        self.path.write_text(named)
        for binary in (ORDINARY, BINARY):
            for command in ("check", "serve", "inspect"):
                self.assertEqual(self.invoke(binary, command, self.path)[0], 3)
        self.assertEqual(self.invoke(ORDINARY, "pilot-check", self.path)[0], 2)
        for host, ip, expected in (("yes", "yes", "direct"), ("no", "yes", "deny"),
                                   ("yes", "no", "deny"), ("no", "no", "deny")):
            self.policy.write_text(
                "wayvex 1 100 10\ncandidate allow direct\ncandidate block reject\n"
                "group yes allow\ngroup no block\n"
                f"rule h host service.example {host}\nrule i ip 127.0.0.1 {ip}\ndefault no\n")
            self.assertEqual(self.invoke(BINARY, "pilot-check", self.path)[0], 0)
            report = f"grant=1 protocol=connect decision={expected} dns=required runtime=unknown\n"
            self.assertEqual(self.invoke(BINARY, "pilot-inspect", self.path), (0, report.encode(), b""))
        for bad in ("service", "a.local", "LOCALHOST", "x.lOcAlHoSt", "home.arpa",
                    "x.home.arpa", "0.in-addr.arpa", "ip6.arpa", "a.test.", "host..name",
                    "127.0.0.1", "127.1", "0x7f.1", "a@site.test", "é.site", "*.example"):
            self.path.write_text(named.replace("Service.Example", bad))
            self.assertEqual(self.invoke(BINARY, "pilot-check", self.path)[0], 3)
        for bad in (self.addr, authority(self.listen), "resolver.test:53", "10.0.0.1:53",
                    "127.0.0.1:0", "127.0.0.1:053", resolver + " extra"):
            self.path.write_text(named.replace(resolver, bad))
            self.invalid()
        for bad in (named.replace("pilot 2", "pilot 1"), self.text.replace("pilot 1", "pilot 2"),
                    named.replace("dns ", "dns x.test 127.0.0.1:53\ndns ")):
            self.path.write_text(bad)
            self.invalid()

    def test_redacted_rejections(self):
        bind = authority(self.listen)
        for before, after in (
            ("pilot 1", "proxy 1"),
            (bind, "0.0.0.0:443"),
            ("https", "http"),
            (" auth basic local", ""),
            ("auth basic local", "auth basic missing-private-file"),
            ("listener.key", "missing-private-key"),
            (self.addr, bind),
            ("origin loopback", "origin public"),
            ("origin loopback", "origin private"),
            (self.addr, "origin.test:443"),
            ("policy policy", "default direct"),
            ("policy policy", "policy absent"),
            ("policy policy", "policy policy\nallow 127.0.0.1:1"),
            ("origin ", "resolver 127.0.0.1:53\norigin "),
            ("policy ", "outlet extra http 127.0.0.1:1\npolicy "),
        ):
            with self.subTest(change=after):
                self.path.write_text(self.text.replace(before, after))
                self.invalid()
        self.path.write_text(self.text)
        (self.root / "local").chmod(0o644)
        self.invalid()

    def invalid(self):
        for command in ("pilot-check", "pilot-inspect", "pilot-serve"):
            result = self.invoke(BINARY, command, self.path)
            self.assertTrue(result == (3, b"", b"invalid pilot configuration\n"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
