"""Exact site lists and revocation. Only owned loopback peers, no DNS."""

import os
import socket
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor

from auth_loopback import CHALLENGE, GATEWAY, basic, pair, password
from https_loopback import issue
from loopback import OK, authority, receive
from matrix import address
from pilot_socks import AUTH_OK, CONNECT, HELLO, METHOD
from pilot_upstream import GatewayFixture


def policy(first="yes", second="yes", default="no"):
    return ("wayvex 1 100 10\ncandidate gateway route 100 up\ncandidate other route 100 up\n"
            "candidate deny reject\ncandidate pass direct\ngroup yes gateway\ngroup no deny\n"
            "group bypass pass\ngroup wrong other\n"
            f"rule a host a.test {first}\nrule b host b.test {second}\ndefault {default}\n")


def head(host, port=443):
    return f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n".encode()


class Sites(GatewayFixture):
    def setUp(self):
        super().setUp()
        self.pinned = self.text
        self.text = (f"pilot 4\n{self.text.splitlines()[1]}\n"
                     f"upstream https loopback {self.upstream} proxy.test pin=proxy ca auth basic remote\n"
                     "site A.Test:443\nsite b.test:443\nsite denied.test:443\npolicy policy\n")
        self.policy.write_text(policy())

    def request_site(self, host, credential=None):
        client = self.secure()
        client.sendall(head(host) + basic(credential or self.local) + b"X-Local: private\r\n\r\nheld")
        return client

    def accept_site(self, host, credential=None):
        peer = self.upstream_tls()
        self.assertEqual(peer.version(), "TLSv1.3")
        self.assertEqual(peer.selected_alpn_protocol(), "http/1.1")
        expected = head(host) + basic(credential or self.remote) + b"\r\n"
        self.assertTrue(receive(peer, len(expected)) == expected, "unexpected gateway request")
        self.assertFalse(peer.pending())
        self.quiet(peer)
        return peer

    def establish_site(self, host, local=None, remote=None):
        client = self.request_site(host, local)
        peer = self.accept_site(host.lower(), remote)
        peer.sendall(OK[:-1])
        self.quiet(peer, client)
        peer.sendall(OK[-1:])
        self.assertTrue(receive(client, len(OK)) == OK)
        self.assertTrue(receive(peer, 4) == b"held")
        return client, peer

    def test_exact_intersection_before_any_socket(self):
        self.launch_pilot()
        self.denied(head("a.test"), 407, basic(self.remote))
        self.denied(head("a.test").replace(b"a.test", b"b.test", 1), 400)
        for target in (head("denied.test"), head("sub.a.test"), head("a.test", 444),
                       head("127.0.0.1"), head("unknown.test")):
            self.denied(target, 403)
        for generation, new in enumerate((
                policy("no", "no"), policy("wrong", "bypass"),
                policy().replace("100 up", "100 down"), policy("no", "no", "yes")), 2):
            self.policy.write_text(new)
            self.reload(self.text, generation)
            for host in ("a.test", "b.test", "unlisted.test"):
                self.denied(head(host), 403)
        self.quiet()
        self.verify(0)

    def test_normalized_connect_and_complete_stream(self):
        self.launch_pilot()
        client, peer = self.establish_site("A.tESt")
        client.sendall(b"tail")
        peer.sendall(b"received")
        self.assertTrue(receive(client, 8) == b"received")
        with ThreadPoolExecutor(max_workers=1) as worker:
            closing = worker.submit(client.unwrap)
            self.assertTrue(receive(peer) == b"tail", "extra tunnel bytes")
            peer.unwrap().close()
            closing.result(timeout=5).close()
        self.verify(0, self.proxy)

    def test_socks5h_exact_site_denials_and_complete_stream(self):
        listen = f"listen socks5 {authority(self.listen)} auth rfc1929 local"
        self.text = self.text.replace(self.text.splitlines()[1], listen)
        self.launch_pilot()
        with self.client() as client:
            client.sendall(HELLO + password(self.remote))
            self.assertTrue(receive(client) == METHOD + b"\x01\x01")
        for host, port in (("unlisted.test", 443), ("b.test", 444), ("127.0.0.1", 443)):
            with self.client() as client:
                client.sendall(HELLO + password(self.local) + CONNECT + address(host, port))
                self.assertTrue(receive(client) == METHOD + AUTH_OK + b"\x05\x02\0\x01" + bytes(6))
        self.quiet()
        with self.client() as client:
            target = address("b.test", 443).replace(b"b.test", b"B.TEST")
            client.sendall(HELLO + password(self.local) + CONNECT + target + b"held")
            self.assertTrue(receive(client, 4) == METHOD + AUTH_OK)
            peer = self.accept_site("b.test")
            peer.sendall(OK)
            self.assertTrue(receive(client, 10) == b"\x05\0\0" + address(*peer.getpeername()))
            client.sendall(b"tail")
            client.shutdown(socket.SHUT_WR)
            self.assertTrue(receive(peer) == b"heldtail", "extra tunnel bytes")
        self.verify(0, self.proxy)

    def test_revoke_one_site_during_parallel_use_and_setup(self):
        self.revoke(socks=False)

    def test_socks5h_parallel_revocation(self):
        self.revoke(socks=True)

    def revoke(self, socks):
        original = self.text.splitlines()[1]
        alternate = f"listen socks5 {authority(self.listen)} auth rfc1929 local"
        if socks:
            original, alternate = alternate, original
            self.text = self.text.replace(alternate, original)

        def request(host):
            if not socks:
                return self.request_site(host)
            client = self.client()
            client.sendall(HELLO + password(self.local) + CONNECT + address(host, 443))
            self.assertTrue(receive(client, 4) == METHOD + AUTH_OK)
            return client

        def connected(host):
            if not socks:
                return self.establish_site(host)
            client = request(host)
            peer = self.accept_site(host)
            peer.sendall(OK)
            expected = b"\x05\0\0" + address(*peer.getpeername())
            self.assertTrue(receive(client, len(expected)) == expected)
            return client, peer

        def denied(host):
            if socks:
                self.assertTrue(receive(request(host)) == b"\x05\x02\0\x01" + bytes(6))
            else:
                self.denied(head(host), 403)

        self.launch_pilot()
        left, a = connected("a.test")
        right, b = connected("b.test")
        pending = request("a.test")
        waiting = self.accept_site("a.test")
        self.stats(generation=1, active=2, pending=1)
        for replacement in (self.pinned, self.text.replace(original, alternate),
                            self.text.replace("A.Test", "unused.test"),
                            self.text.replace("site b.test:443\n", ""),
                            self.text.replace("pin=proxy", "pin=listener"),
                            self.text.replace(self.upstream, authority(self.spare.getsockname()))):
            self.reload(replacement, 1, False)
        for client, peer in ((left, a), (right, b)):
            peer.sendall(b"active")
            self.assertTrue(receive(client, 6) == b"active")
        self.stats(generation=1, active=2, pending=1)
        self.policy.write_text(policy(first="no"))
        self.reload(self.text, 2)
        self.stats(generation=2, active=0, pending=0, closed=3)
        for stream in (left, right, pending, a, b, waiting):
            try:
                self.assertFalse(bool(stream.recv(1)))
            except (ConnectionError, ssl.SSLEOFError):
                pass
        denied("a.test")
        connected("b.test")
        self.policy.write_text(policy("no", "no"))
        self.reload(self.text, 3)
        self.reload(self.text.replace("b.test", "renamed.test"), 3, False)
        # Even with no policy routes, replacing a root or pin in place
        # changes the immutable grant and requires a controlled restart.
        for filename, alternate in (("ca", "other"), ("proxy", "listener")):
            path = self.root / filename
            saved = path.read_bytes()
            path.write_bytes((self.root / alternate).read_bytes())
            self.reload(self.text, 3, False)
            path.write_bytes(saved)
        denied("b.test")
        self.verify(0, *([self.proxy] * 4))

    def test_rotate_both_credentials_and_reject_reuse(self):
        self.launch_pilot()
        self.establish_site("a.test")
        inbound, outbound = pair(), pair()
        for label, value in (("fresh", inbound), ("next-hop", outbound), ("copy", inbound)):
            with (self.root / label).open("xb") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(value + b"\n")
        text = self.text.replace("basic local", "basic fresh")
        self.reload(text.replace("basic remote", "basic copy"), 1, False)
        self.stats(generation=1, active=1)
        self.reload(text.replace("basic remote", "basic next-hop"), 2)
        self.stats(generation=2, active=0, pending=0)
        self.denied(head("a.test"), 407)
        self.establish_site("a.test", inbound, outbound)
        self.verify(0, self.proxy, self.proxy)

    def test_no_secrets_or_data_on_failed_gateway(self):
        self.launch_pilot()
        issue(self.root, "changed", "proxy.test", self.issuer)
        for args in ({"cert": "changed"}, {"alpn": None}, {"old": True}):
            client = self.request_site("a.test")
            try:
                peer = self.upstream_tls(**args)
                self.assertFalse(bool(peer.recv(1)))
            except (ssl.SSLError, ConnectionError):
                pass
            self.assertTrue(receive(client) == GATEWAY)
        for reply in (CHALLENGE, OK[:-1]):
            client = self.request_site("b.test")
            peer = self.accept_site("b.test")
            peer.sendall(reply)
            if reply != CHALLENGE:
                self.quiet(peer, client)
                peer.shutdown(socket.SHUT_WR)
            self.assertTrue(receive(client) == GATEWAY)
            try:
                self.assertFalse(bool(peer.recv(1)))
            except (ssl.SSLEOFError, ConnectionError):
                pass
        self.verify(0, *([self.proxy] * 5))

    def test_unavailable_gateway_has_no_dns_or_direct_fallback(self):
        with socket.socket() as offline:
            offline.bind(("127.0.0.1", 0))
            self.text = self.text.replace(self.upstream, authority(offline.getsockname()))
            self.launch_pilot()
            client = self.request_site("b.test")
            self.assertTrue(receive(client) == GATEWAY)
            self.verify(0, offline)


if __name__ == "__main__":
    unittest.main(verbosity=2)
