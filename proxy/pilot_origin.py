"""Opt-in curl over two verified TLS connections, both on owned IPv4 loopback."""

import base64
from contextlib import contextmanager
import hashlib
import shutil
import ssl
import subprocess
import unittest

from cryptography.hazmat.primitives import serialization

from auth_loopback import AuthFixture
from https_loopback import issue
from loopback import authority

FILE = bytes(range(256)) * 257
SHA256 = "120c518a83325c66464701a6ee080302f332bc768ea3f60473b209f1bfb091df"


class PilotOrigin(AuthFixture):
    def setUp(self):
        super().setUp()
        # AuthFixture's second root is independent of the proxy listener CA.
        (self.root / "origin-ca.pem").write_bytes(self.other[0].public_bytes(serialization.Encoding.PEM))
        (self.root / "policy").write_text(
            "wayvex 1 100 10\ncandidate a direct\ncandidate b reject\n"
            "group g a\ngroup fallback b\nrule r ip 127.0.0.1 g\ndefault fallback\n"
        )
        path = self.root / "pilot.conf"
        path.write_text(
            f"pilot 1\nlisten https {authority(self.listen)} listener.key listener issuer auth basic local\n"
            f"origin loopback {self.addr}\npolicy policy\n"
        )
        self.trace = self.root / "trace"
        self.launch(path, trace=self.trace, command="pilot-serve")
        self.download = self.root / "download"

    @contextmanager
    def curl(self, proxy_ca="ca.pem", origin_ca="origin-ca.pem", *, sizes=False):
        report = "%{http_connect} %{response_code}"
        if sizes:
            report += " %{size_request} %{size_download} %{size_upload}"
        args = [
            shutil.which("curl"), "-q", "--config", "-", "--silent", "--max-time", "5",
            "--noproxy", "", "--proxy", f"https://{authority(self.listen)}", "--proxy-basic",
            "--proxy-cacert", self.root / proxy_ca, "--cacert", self.root / origin_ca,
            "--http1.1", "--no-location", "--output", self.download,
            "--write-out", report, f"https://{self.addr}/fixture",
        ]
        with subprocess.Popen(args, env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as client:
            try:
                client.stdin.write(b'proxy-user = "' + self.local + b'"\n')
                client.stdin.close()
                yield client
            finally:
                if client.poll() is None:
                    client.kill()

    @contextmanager
    def origin(self, *, san=True):
        issue(self.root, "origin", "origin.test", self.other, san=san)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.num_tickets = 0
        tls.load_cert_chain(self.root / "origin.pem")
        with self.target.accept()[0] as conn:
            conn.settimeout(5)
            with tls.wrap_socket(conn, server_side=True) as secure:
                yield secure

    def result(self, client, status, *codes):
        try:
            code = client.wait(7)
        except subprocess.TimeoutExpired:
            raise AssertionError("curl timed out") from None
        self.assertIn(code, codes)
        self.assertTrue(client.stdout.read() == status)
        self.stop()
        self.no_more()
        trace = self.trace.read_text()
        self.assertFalse("SOCK_DGRAM" in trace)
        self.assertEqual(trace.count("connect("), int(status.startswith(b"200 ")))
        if code:
            self.assertFalse(self.download.exists() and self.download.stat().st_size)

    def test_verified_download_and_credential_isolation(self):
        with self.curl() as client:
            with self.origin() as origin:
                head = bytearray()
                while not head.endswith(b"\r\n\r\n"):
                    block = origin.recv(4096)
                    self.assertTrue(bool(block))
                    head.extend(block)
                    self.assertLessEqual(len(head), 16384)
                self.assertTrue(head.startswith(b"GET /fixture HTTP/1.1\r\n"))
                self.assertTrue(f"Host: {self.addr}\r\n".encode() in head)
                self.assertFalse(b"proxy-authorization:" in head.lower())
                self.assertFalse(self.local in head or base64.b64encode(self.local) in head)
                origin.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(FILE)}\r\n"
                               "Connection: close\r\n\r\n".encode() + FILE)
            self.result(client, b"200 200", 0)
        self.assertEqual(hashlib.sha256(self.download.read_bytes()).hexdigest(), SHA256)

    def test_untrusted_proxy_never_reaches_origin(self):
        with self.curl(proxy_ca="origin-ca.pem") as client:
            self.result(client, b"000 000", 60)

    def test_untrusted_origin_stops_at_handshake(self):
        with self.curl(origin_ca="ca.pem") as client:
            with self.assertRaises(ssl.SSLError) as failure:
                with self.origin():
                    self.fail("unexpected origin handshake")
            # curl can report the inner TLS failure as either handshake
            # failure (35) or peer verification failure (60).
            self.assertEqual(failure.exception.reason, "TLSV1_ALERT_UNKNOWN_CA")
            self.result(client, b"200 000", 35, 60)

    def test_missing_origin_ip_san_stops_before_http(self):
        with self.curl(sizes=True) as client:
            with self.origin(san=False) as origin:
                # After rejecting the IP identity curl may close with a reset
                # instead of EOF. Require independent zero-byte counters too.
                try:
                    self.assertEqual(origin.recv(1), b"")
                except ConnectionResetError:
                    pass
            self.result(client, b"200 000 0 0 0", 60)


if __name__ == "__main__":
    unittest.main(verbosity=2)
