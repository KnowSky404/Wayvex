"""Authenticated SOCKS5 TCP ingress, controlled loopback only."""

import os
import socket
import unittest

from auth_loopback import CHALLENGE, pair, password
from loopback import OK, authority, receive
from matrix import address, expect
from pilot_upstream import GatewayFixture, policy

HELLO = b"\x05\x02\x00\x02"
METHOD = b"\x05\x02"
AUTH_OK = b"\x01\x00"
CONNECT = b"\x05\x01\x00"


class Socks(GatewayFixture):
    def setUp(self):
        super().setUp()
        self.direct_policy = "wayvex 1 100 10\ncandidate a direct\ngroup g a\ndefault g\n"
        self.https = self.text
        self.text = self.socks(self.text)

    def socks(self, text):
        listener = f"listen socks5 {authority(self.listen)} auth rfc1929 local"
        return text.replace("pilot 1", "pilot 2").replace(text.splitlines()[1], listener)

    def start_direct(self, named=False):
        self.text = self.socks(self.direct if named else self.numeric)
        self.policy.write_text(self.direct_policy)
        self.launch_pilot()

    def request(self, dest=None, *, credential=None, fragmented=False):
        client = self.client()
        payload = (HELLO + password(credential or self.local)
                   + CONNECT + address(*(dest or self.dest)) + b"early")
        if fragmented:
            for byte in payload:
                client.sendall(bytes([byte]))
        else:
            client.sendall(payload)
        expect(client, METHOD + AUTH_OK)
        return client

    def acknowledged(self, client, peer):
        host, port = peer.getpeername()
        expect(client, b"\x05\0\0" + address(host, port))

    def success(self, client, peer):
        self.acknowledged(client, peer)
        expect(peer, b"early")
        peer.sendall(b"response")
        expect(client, b"response")

    def direct_peer(self, client):
        peer = self.enterContext(self.target.accept()[0])
        peer.settimeout(3)
        self.success(client, peer)
        return peer

    def failed_request(self, client, status):
        expect(client, bytes([5, status, 0, 1]) + bytes(6))
        self.quiet()

    def test_auth_and_command_rejections_never_resolve_or_dial(self):
        self.launch_pilot()
        for offer in (b"\x05\x01\0", b"\x05\0", b"\x05\x02\x01\x03"):
            with self.client() as client:
                client.sendall(offer)
                expect(client, b"\x05\xff")
        for wrong in (password(self.remote), b"\x01\0", b"\x01\x01x\0"):
            with self.client() as client:
                client.sendall(HELLO + wrong)
                expect(client, METHOD + b"\x01\x01")
                self.assertFalse(client.recv(1))
        for command, kind, expected in ((2, 1, 7), (3, 1, 7), (1, 9, 8)):
            with self.client() as client:
                client.sendall(HELLO + password(self.local) + bytes([5, command, 0, kind]))
                expect(client, METHOD + AUTH_OK)
                self.failed_request(client, expected)
        for dest in (self.target.getsockname(), ("other.test", self.dest[1]), (self.dest[0], 1)):
            self.failed_request(self.request(dest), 2)
        self.verify(0)

    def test_numeric_direct_quota_and_recovery(self):
        self.start_direct()
        endpoint = self.target.getsockname()
        self.direct_peer(self.request(endpoint, fragmented=True))
        pending = [self.client() for _ in range(7)]
        self.stats(active=1, pending=7)
        with self.client() as overflow:
            self.assertFalse(overflow.recv(1))
        self.stats(overflow=1)
        for client in pending:
            client.close()
        self.stats(pending=0)
        self.direct_peer(self.request(endpoint))
        self.verify(0, self.target, self.target)

    def test_named_direct_and_resolver_failures(self):
        self.start_direct(named=True)
        for answers, status in (([], 4), ([("127.0.0.2", 60)], 2)):
            client = self.request()
            self.answer(answers, client)
            self.failed_request(client, status)
        stalled = self.request()
        self.query(stalled)
        self.failed_request(stalled, 4)
        client = self.request()
        self.answer([("127.0.0.1", 30)], client)
        peer = self.direct_peer(client)
        client.sendall(b"tail")
        client.shutdown(socket.SHUT_WR)
        self.assertTrue(receive(peer) == b"tail")
        self.verify(4, self.target)

    def test_dns_path_uses_numeric_authenticated_gateway_only(self):
        self.launch_pilot()
        client = self.request(fragmented=True)
        self.answer([("127.0.0.1", 30)], client)
        peer = self.gateway()
        # The fixture has an independent fixed destination. Compare the
        # complete stream at the origin, including the bytes following setup.
        with socket.create_connection(self.target.getsockname(), 3) as hop:
            with self.target.accept()[0] as origin:
                origin.settimeout(3)
                peer.sendall(OK)
                self.acknowledged(client, peer)
                client.sendall(b"tail")
                client.shutdown(socket.SHUT_WR)
                hop.sendall(receive(peer))
                hop.shutdown(socket.SHUT_WR)
                self.assertTrue(receive(origin) == b"earlytail")
                origin.sendall(b"confirmed")
                peer.sendall(receive(hop, 9))
                expect(client, b"confirmed")
        refused = self.request()
        other = self.gateway()
        other.sendall(CHALLENGE)
        self.failed_request(refused, 1)
        self.verify(1, self.proxy, self.proxy)

    def test_numeric_gateway_no_client_dns(self):
        self.text = self.socks(self.via(self.numeric))
        self.launch_pilot()
        client = self.request(self.target.getsockname())
        peer = self.gateway()
        peer.sendall(OK)
        self.success(client, peer)
        self.verify(0, self.proxy)

    def test_credential_rotation_revokes_pending_and_active_sessions(self):
        self.launch_pilot()
        client = self.request()
        self.answer([("127.0.0.1", 30)], client)
        peer = self.gateway()
        peer.sendall(OK)
        self.success(client, peer)
        pending = self.client()
        pending.sendall(HELLO)
        expect(pending, METHOD)
        self.stats(active=1, pending=1)
        for bad in (self.https, self.text.replace(" auth rfc1929 local", ""),
                    self.text.replace("rfc1929 local", "rfc1929 remote")):
            self.reload(bad, 1, False)
            self.stats(active=1, pending=1)
            peer.sendall(b"still")
            expect(client, b"still")
        rotated = pair()
        with (self.root / "rotated").open("xb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(rotated)
        updated = self.text.replace("rfc1929 local", "rfc1929 rotated")
        self.reload(updated, 2)
        self.stats(active=0, pending=0)
        self.assertFalse(pending.recv(1))
        self.assertFalse(client.recv(1))
        with self.client() as revoked:
            revoked.sendall(HELLO + password(self.local))
            expect(revoked, METHOD + b"\x01\x01")
        new = self.request(credential=rotated)
        self.answer([("127.0.0.1", 30)], new)
        gateway = self.gateway()
        gateway.sendall(OK)
        self.success(new, gateway)
        self.policy.write_text(policy(name="denied"))
        self.reload(updated, 3)
        self.assertFalse(new.recv(1))
        self.failed_request(self.request(credential=rotated), 2)
        self.verify(2, self.proxy, self.proxy)


if __name__ == "__main__":
    unittest.main(verbosity=2)
