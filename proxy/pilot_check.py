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

    def test_gateway_requires_verified_tls_and_independent_credentials(self):
        upstream = authority(self.proxy.getsockname())
        resolver = authority(self.spare.getsockname())
        line = f"upstream https {upstream} proxy.test pin=proxy ca auth basic remote"
        text = self.text.replace("pilot 1", "pilot 3").replace("policy policy", line + "\npolicy policy")
        for named in (False, True):
            cfg = text.replace(line, f"dns origin.test {resolver}\n{line}") if named else text
            self.path.write_text(cfg)
            for selected, decision in (("gateway route 100 up", "https"), ("other route 100 up", "deny"),
                                       ("gateway route 100 down", "deny"), ("gateway direct", "deny")):
                self.policy.write_text(f"wayvex 1 100 10\ncandidate {selected}\n"
                                       f"candidate deny reject\ngroup g {selected.split()[0]}\n"
                                       "group no deny\nrule n host origin.test g\n"
                                       "rule i ip 127.0.0.1 g\ndefault no\n")
                self.assertEqual(self.invoke(BINARY, "pilot-check", self.path)[0], 0)
                dns = "required" if named else "off"
                report = f"grant=1 protocol=connect decision={decision} dns={dns} runtime=unknown\n"
                self.assertEqual(self.invoke(BINARY, "pilot-inspect", self.path), (0, report.encode(), b""))
        self.path.write_text(text)
        self.assertEqual(self.invoke(ORDINARY, "pilot-serve", self.path)[0], 2)
        self.assertEqual(self.invoke(BINARY, "serve", self.path)[0], 3)
        for bad in (line.replace(upstream, self.addr), line.replace(upstream, authority(self.listen)),
                    line.replace(upstream, "10.0.0.1:443"), line.replace(upstream, "proxy.test:443"),
                    line.replace("https", "http"), line.replace("pin=proxy", "-"),
                    line.replace(" ca ", " "), line.replace(" ca ", " ca other "),
                    line.replace(" auth basic remote", ""), line.replace("remote", "local"),
                    line.replace("basic", "rfc1929"), line + "\n" + line,
                    f"dns origin.test {upstream}\n{line}"):
            self.path.write_text(text.replace(line, bad))
            self.invalid()
        self.path.write_text(text)
        (self.root / "remote").write_bytes(self.local)  # inbound file has a final newline
        self.invalid()

    def test_socks_only_with_explicit_auth_on_new_profiles(self):
        listener = f"listen socks5 {authority(self.listen)} auth rfc1929 local"
        text = self.text.replace("pilot 1", "pilot 2").replace(self.text.splitlines()[1], listener)
        dns = f"dns origin.test {authority(self.spare.getsockname())}"
        up = f"upstream https {authority(self.proxy.getsockname())} proxy.test pin=proxy ca auth basic remote"
        remote = text.replace("pilot 2", "pilot 3").replace("policy policy", up + "\npolicy policy")
        for base, decision in ((text, "direct"), (remote, "deny")):
            for named in (False, True):
                trial = base.replace(self.addr, self.addr + "\n" + dns) if named else base
                self.path.write_text(trial)
                state = "required" if named else "off"
                report = f"grant=1 protocol=socks5 decision={decision} dns={state} runtime=unknown\n"
                self.assertEqual(self.invoke(BINARY, "pilot-inspect", self.path), (0, report.encode(), b""))
                self.assertEqual(self.invoke(BINARY, "serve", self.path)[0], 3)
                self.assertEqual(self.invoke(ORDINARY, "pilot-serve", self.path)[0], 2)
        for before, after in (("pilot 2", "pilot 1"), ("socks5", "socks5h"), ("socks5", "mixed"),
                              ("socks5", "http"), ("auth rfc1929", "auth basic"),
                              (" auth rfc1929 local", ""), ("127.0.0.1", "0.0.0.0")):
            self.path.write_text(text.replace(before, after, 1))
            self.invalid()
        self.path.write_text(remote)
        (self.root / "remote").write_bytes(self.local)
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

    def test_delegated_sites_are_explicit_bounded_and_redacted(self):
        peer = authority(self.proxy.getsockname())
        listener = self.text.splitlines()[1]
        gateway = f"upstream https loopback {peer} proxy.test pin=proxy ca auth basic remote"
        line = "site Origin.TEST:443"
        text = f"pilot 4\n{listener}\n{gateway}\n{line}\npolicy policy\n"
        self.policy.write_text(
            "wayvex 1 100 10\ncandidate gateway route 100 up\ncandidate block reject\n"
            "group yes gateway\ngroup no block\nrule one host origin.test yes\ndefault no\n")
        variants = ((listener, "connect"),
                    (f"listen socks5 {authority(self.listen)} auth rfc1929 local", "socks5"))
        for bind, protocol in variants:
            for count, allowed in ((1, 1), (32, 1), (1, 0)):
                names = ["origin.test" if allowed else "denied.test"]
                names += [f"s{i}.test" for i in range(count - 1)]
                rows = "\n".join(f"site {n}:443" for n in names)
                self.path.write_text(text.replace(listener, bind).replace(line, rows))
                decision = "https" if allowed else "deny"
                report = (f"sites={count} allowed={allowed} protocol={protocol} "
                          f"decision={decision} dns=delegated runtime=unknown\n").encode()
                self.assertEqual(self.invoke(BINARY, "pilot-check", self.path),
                                 (0, b"valid pilot configuration\n", b""))
                self.assertEqual(self.invoke(BINARY, "pilot-inspect", self.path), (0, report, b""))
            for command in ("check", "inspect", "serve"):
                self.assertEqual(self.invoke(BINARY, command, self.path)[0], 3)
            self.assertEqual(self.invoke(ORDINARY, "pilot-serve", self.path)[0], 2)
            self.path.write_text(text.replace(listener, bind).replace("basic remote", "basic local"))
            self.invalid()
        for bad in ("", "site origin.test:0443", "site *.test:443", "site 127.0.0.1:443",
                    "site 192.0x.2.1:443", "site 0X.1:443", "site 0x7f.0X:443",
                    "site a.onion:443", "site b.invalid:443", "site name.local:443",
                    line + "\nsite origin.test:443", line + "\ndns origin.test " + peer,
                    "\n".join(f"site site{n}.test:443" for n in range(33)),
                    "site a.test:443\npolicy policy\n" + line):
            self.path.write_text(text.replace(line, bad))
            self.invalid()
        for bad in (gateway.replace("loopback ", ""), gateway.replace("loopback", "public"),
                    gateway.replace(peer, authority(self.listen)), gateway.replace("pin=proxy", "-"),
                    gateway.replace(" ca ", " ca other "), gateway.replace("https", "http"),
                    gateway.split(" auth")[0], gateway + "\n" + gateway):
            self.path.write_text(text.replace(gateway, bad))
            self.invalid()
        self.path.write_text(text.replace("pilot 4", "pilot 3"))
        self.invalid()
        # No lookups or dials even for syntactically valid non-loopback peers.
        for scope in ("private 10.1.2.3", "public 172.32.0.1"):
            for port in (443, 1024, 65535, 0, 80, 1023, 65536):
                profile = text.replace("loopback " + peer, f"{scope}:{port}")
                self.path.write_text(profile)
                self.assertEqual(self.invoke(BINARY, "pilot-check", self.path)[0], 3)
                self.path.write_text(profile.replace("Origin.TEST", "site.example"))
                expected = 0 if port in (443, 1024, 65535) else 3
                self.assertEqual(self.invoke(BINARY, "pilot-check", self.path)[0], expected)

    def invalid(self):
        for command in ("pilot-check", "pilot-inspect", "pilot-serve"):
            result = self.invoke(BINARY, command, self.path)
            self.assertTrue(result == (3, b"", b"invalid pilot configuration\n"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
