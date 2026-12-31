"""Opt-in pilot runtime tests on owned IPv4 loopback. No external connections."""

import os
import select
import signal
import ssl
import time
import unittest

import reload_loopback
from auth_loopback import basic, pair
from https_loopback import TlsFixture
from loopback import OK, authority, receive


class PilotFixture(TlsFixture):
    reload = reload_loopback.Controls.reload
    stats = reload_loopback.Controls.stats

    def setUp(self):
        super().setUp()
        self.local, self.remote = pair(), pair()
        for name, data in (("local", self.local), ("remote", self.remote)):
            with (self.root / name).open("xb") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(data)
        self.get = f"GET http://{self.addr}/ HTTP/1.1\r\nHost: {self.addr}\r\n".encode()
        self.trace = self.root / "trace"
        self.path = self.root / "proxy.conf"
        self.policy = self.root / "policy"
        self.policy.write_text("wayvex 1 100 10\ncandidate a direct\ngroup g a\ndefault g\n")
        listener = f"listen https {authority(self.listen)} listener.key listener issuer auth basic local"
        self.text = f"pilot 1\n{listener}\norigin loopback {self.addr}\npolicy policy\n"
        self.ordinary = f"proxy 1\n{listener}\nallow {self.addr}\npolicy policy\n"

    def command(self, sig):
        # The process handle is strace. Signal only the owned proxy child.
        signal.pidfd_send_signal(self.tracee, sig)
        self.assertTrue(select.select([self.process.stderr], [], [], 7)[0])
        return self.process.stderr.readline()

    def launch_pilot(self, ordinary=False):
        self.path.write_text(self.ordinary if ordinary else self.text)
        self.launch(self.path, trace=self.trace, command="serve" if ordinary else "pilot-serve")

    def dials(self, expected):
        self.stop()
        trace = self.trace.read_text().splitlines()
        self.assertFalse(any("SOCK_DGRAM" in line for line in trace))
        calls = [line for line in trace if "connect(" in line]
        self.assertEqual(len(calls), expected)
        for call in calls:
            self.assertIn(f"htons({self.addr.split(':')[1]})", call)
            self.assertIn('inet_addr("127.0.0.1")', call)

    def opened(self, credential=None):
        client = self.secure()
        client.sendall(self.head + basic(credential or self.local) + b"\r\nfirst")
        self.assertEqual(receive(client, len(OK)), OK)
        peer = self.enterContext(self.target.accept()[0])
        peer.settimeout(8)
        self.assertTrue(receive(peer, 5) == b"first")
        return client, peer

    def denied(self, head, code, auth=None):
        with self.secure() as client:
            client.sendall(head + (basic(self.local) if auth is None else auth) + b"\r\n")
            reply = receive(client)
            self.assertTrue(reply.startswith(f"HTTP/1.1 {code} ".encode()))
            if code == 405:
                self.assertIn(b"\r\nAllow: CONNECT\r\n", reply)
            self.assertTrue(self.addr.encode() not in reply and basic(self.local) not in reply)


class Pilot(PilotFixture):
    def test_denials_never_dial(self):
        self.launch_pilot()
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            self.secure(old=True)
        with self.client() as plain:
            plain.sendall(self.head + b"\r\n")
            self.assertTrue(select.select([plain], [], [], 3)[0])
        for auth in (b"", basic(self.remote), basic(self.local) * 2):
            self.denied(self.head, 407, auth)
        for method in (b"GET", b"HEAD", b"POST", b"OPTIONS"):
            self.denied(self.get.replace(b"GET", method), 405)
        for alt in (b"127.0.0.1:1", b"[::ffff:127.0.0.1]:443", b"origin.test:443"):
            self.denied(self.head.replace(self.addr.encode(), alt), 403)
        for bad in (self.head + b"Content-Length: 0\r\n", self.head.replace(b"1.1\r\n", b"1.0\r\n"),
                    self.head.replace(b"127.0.0.1", b"127.1"), self.head.split(b"Host:")[0],
                    self.head.replace(b"Host: 127", b"Host: 126")):
            self.denied(bad, 400)
        self.no_dial()
        self.dials(0)

    def test_refusal_is_not_retried(self):
        self.launch_pilot()
        self.target.close()
        self.denied(self.head, 502)
        self.dials(1)

    def test_replacement_and_revocation(self):
        self.launch_pilot()
        client, peer = self.opened()
        pending = self.secure()
        pending.sendall(self.head + basic(self.local))
        self.stats(active=1, pending=1)
        changed = self.text.replace(self.addr, authority(self.spare.getsockname()))
        for bad in (self.ordinary, changed, self.text.replace("auth basic local", "")):
            self.reload(bad, 1, False)
            peer.sendall(b"still")
            self.assertEqual(receive(client, 5), b"still")
        rotated = self.text.replace("basic local", "basic remote")
        self.reload(rotated, 2)
        self.stats(generation=2, pending=0, active=0, closed=2)
        self.assertEqual(peer.recv(1), b"")
        with self.assertRaises((ssl.SSLEOFError, ConnectionError)):
            pending.recv(1)
        self.denied(self.head, 407)
        _, current = self.opened(self.remote)
        self.policy.write_text("wayvex 1 100 10\ncandidate a reject\ngroup g a\ndefault g\n")
        self.reload(rotated, 3)
        self.assertEqual(current.recv(1), b"")
        # Even identical empty route tables must retain the original grant.
        self.reload(changed, 3, False)
        self.denied(self.head, 403, basic(self.remote))
        self.no_dial()
        self.dials(2)

    def test_ordinary_listener_cannot_promote_itself(self):
        self.launch_pilot(ordinary=True)
        self.reload(self.text, 1, False)
        self.opened()
        self.dials(1)

    def test_setup_idle_and_shutdown(self):
        self.launch_pilot()
        stalled = self.client()
        start = time.monotonic()
        self.assertEqual(stalled.recv(1), b"")
        self.assertAlmostEqual(time.monotonic() - start, 5, delta=1)
        _, idle = self.opened()
        start = time.monotonic()
        idle.settimeout(34)
        self.assertEqual(idle.recv(1), b"")
        self.assertAlmostEqual(time.monotonic() - start, 30, delta=1)
        _, peer = self.opened()
        pending = self.client()
        self.stats(pending=1, active=1)
        start = time.monotonic()
        self.dials(2)
        self.assertAlmostEqual(time.monotonic() - start, 2, delta=1)
        self.assertEqual(pending.recv(1), b"")
        self.assertEqual(peer.recv(1), b"")

    def test_capacity_recovers(self):
        self.launch_pilot()
        self.opened()
        pending = [self.client() for _ in range(7)]
        self.stats(pending=7, active=1)
        with self.client() as ninth:
            self.assertEqual(ninth.recv(1), b"")
        self.stats(overflow=1)
        for client in pending:
            client.close()
        self.stats(pending=0)
        self.opened()
        self.stats(active=2)
        self.dials(2)

    @unittest.skipUnless(os.environ.get("WAYVEX_LONG_PILOT") == "1", "five-minute wall-clock check")
    def test_absolute_limit_while_transferring(self):
        self.launch_pilot()
        start = time.monotonic()
        client, peer = self.opened()
        for tick in range(20, 300, 20):
            time.sleep(max(0, start + tick - time.monotonic()))
            client.sendall(b"more")
            self.assertEqual(receive(peer, 4), b"more")
        peer.settimeout(25)
        self.assertEqual(peer.recv(1), b"")
        self.assertAlmostEqual(time.monotonic() - start, 300, delta=2)
        self.stats(active=0, pending=0)
        self.opened()
        self.dials(2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
