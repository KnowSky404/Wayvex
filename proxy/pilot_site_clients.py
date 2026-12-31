"""Pilot 4. Real clients and an authenticated, single-site loopback gateway."""

import select
import socket
import ssl
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

from auth_loopback import basic
from https_loopback import issue
from loopback import OK, authority, receive
from pilot_clients import ClientFixture

ALLOW = ("wayvex 1 100 10\ncandidate gateway route 100 up\ncandidate block reject\n"
         "group yes gateway\ngroup no block\nrule site host origin.test yes\ndefault no\n")


def relay(peer, origin, *, failed_handshake):
    """One worker owns the TLS stream for the lifetime of a single tunnel."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        ready = [peer] if peer.pending() else select.select([peer, origin], [], [], 1)[0]
        for source in ready:
            block = source.recv(16384)
            if not block:
                # In the negative CA case the origin has sent a fatal TLS
                # alert. The client can abort first, so there is no clean
                # TLS shutdown to negotiate on the frontend or gateway.
                if source is peer or failed_handshake:
                    return
                # Send close_notify without waiting for the other side to close.
                peer.setblocking(False)
                try:
                    peer.unwrap().close()
                except (ssl.SSLWantReadError, ssl.SSLEOFError):
                    # The origin has finished and all writes completed.
                    # A client can already have closed this last TLS hop.
                    pass
                return
            (origin if source is peer else peer).sendall(block)
    raise AssertionError("fixture tunnel timed out")


class SiteFixture(ClientFixture):
    def setUp(self):
        super().setUp()
        self.host = "origin.test"
        self.dest = (self.host, 443)
        self.allow = ALLOW
        self.policy.write_text(self.allow)
        # The listener, gateway and origin each have a different trust root.
        issue(self.root, "gateway", "gateway.test", self.other)
        self.gateway_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.gateway_tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self.gateway_tls.num_tickets = 0
        self.gateway_tls.load_cert_chain(self.root / "gateway.pem")
        self.gateway_tls.set_alpn_protocols(["http/1.1"])
        self.workers = self.enterContext(ThreadPoolExecutor(max_workers=1))

    def quiet(self, *extra):
        super().quiet(self.proxy, *extra)

    def forward_site(self, failed_handshake=False):
        expected = (b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n"
                    + basic(self.remote) + b"\r\n")
        with self.proxy.accept()[0] as raw:
            raw.settimeout(5)
            with self.gateway_tls.wrap_socket(raw, server_side=True) as peer:
                self.assertEqual(peer.version(), "TLSv1.3")
                self.assertEqual(peer.selected_alpn_protocol(), "http/1.1")
                self.assertTrue(receive(peer, len(expected)) == expected, "unexpected CONNECT")
                self.assertFalse(peer.pending())
                self.quiet(peer)
                # The accepted bytes never supply an address or port.
                endpoint = self.target.getsockname()
                self.assertEqual(endpoint[0], "127.0.0.1")
                with socket.socket() as origin:
                    origin.settimeout(5)
                    origin.connect(endpoint)
                    peer.sendall(OK)
                    relay(peer, origin, failed_handshake=failed_handshake)

    @contextmanager
    def tunnel(self, *, failed_handshake=False):
        gateway = self.workers.submit(self.forward_site, failed_handshake)
        try:
            yield
        finally:
            gateway.result(timeout=12)

    def launch_site(self, socks):
        self.is_socks = socks
        listener = (f"listen socks5 {authority(self.listen)} auth rfc1929 local" if socks
                    else self.text.splitlines()[1])
        self.text = (f"pilot 4\n{listener}\nupstream https loopback {authority(self.gateway_addr)} "
                     "gateway.test pin=gateway other auth basic remote\n"
                     "site origin.test:443\npolicy policy\n")
        self.rejected(7)
        self.launch_pilot()

    def allowed(self, tool, query=False):
        self.assertFalse(query)
        with self.tunnel():
            super().allowed(tool)

    def verify_gateway_only(self, attempts):
        self.stop()
        self.check_dials(self.trace, [self.gateway_addr] * attempts)
        self.assertFalse("SOCK_DGRAM" in self.trace.read_text())
        self.quiet()


class SiteClients(SiteFixture):
    def test_https(self):
        self.launch_site(False)
        self.check_recovery(False, query=False)
        self.verify_gateway_only(4)
        self.assertEqual(self.arrivals, 4)

    def test_socks5h(self):
        self.launch_site(True)
        self.check_recovery(True, query=False)
        self.verify_gateway_only(4)
        self.assertEqual(self.arrivals, 4)

    def test_untrusted_listener(self):
        self.launch_site(False)
        self.proxy_ca = self.origin_ca
        self.rejected(60)
        self.verify_gateway_only(0)

    def bad_origin(self, socks):
        self.launch_site(socks)
        self.origin_ca = self.proxy_ca
        for tool in ("curl", "git"):
            with self.tunnel(failed_handshake=True):
                process = self.pool.submit(self.client_run, tool)
                with self.target.accept()[0] as raw:
                    raw.settimeout(5)
                    with self.assertRaises(ssl.SSLError) as failed:
                        with self.context.wrap_socket(raw, server_side=True):
                            self.fail("unexpected origin trust")
                    self.assertEqual(failed.exception.reason, "TLSV1_ALERT_UNKNOWN_CA")
                code, data = process.result(timeout=12)
                self.assertIn(code, (35, 60) if tool == "curl" else (128,))
                self.assertFalse(bool(data))
        self.verify_gateway_only(2)

    def test_untrusted_origin_https(self):
        self.bad_origin(False)

    def test_untrusted_origin_socks5h(self):
        self.bad_origin(True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
