"""Alpha.4 opt-in Linux controls. Use only synthetic, owned loopback peers."""

import os
import re
import select
import signal
import socket
import subprocess
import time
import unittest

from loopback import BINARY, Fixture, OK, authority, receive
from dns_loopback import response
from auth_loopback import password


class Controls(Fixture):
    def command(self, sig):
        self.process.send_signal(sig)
        self.assertTrue(select.select([self.process.stderr], [], [], 7)[0])
        return self.process.stderr.readline()

    def reload(self, text, generation, valid=True):
        temp = self.root / "next"
        temp.write_text(text)
        temp.replace(self.root / "proxy.conf")
        result = "reloaded" if valid else "reload rejected"
        self.assertEqual(self.command(signal.SIGHUP),
                         f"proxy {result} generation={generation}\n".encode())

    def stats(self, **expected):
        until = time.monotonic() + 2
        while True:
            line = self.command(signal.SIGUSR1)
            keys = "generation admitted pending active closed overflow payload_bytes".split()
            pattern = b"proxy stats" + b"".join(b" " + k.encode() + b"=([0-9]+)" for k in keys)
            match = re.fullmatch(pattern + b"\n", line)
            self.assertIsNotNone(match)
            counts = dict(zip(keys, map(int, match.groups())))
            self.assertEqual(counts["admitted"], counts["active"] + counts["pending"] + counts["closed"])
            if all(counts[key] == value for key, value in expected.items()):
                return
            self.assertLess(time.monotonic(), until, counts)
            time.sleep(0.01)


class Reload(Controls):
    def test_invalid_replacements_preserve_sessions_then_revoke_and_restore(self):
        self.start()
        saved = (self.root / "proxy.conf").read_text()
        self.stats(generation=1, admitted=0, payload_bytes=0)
        client, peer = self.establish(b"early")
        self.assertEqual(receive(peer, 5), b"early")
        pending = self.client()
        self.stats(active=1, pending=1, payload_bytes=5)
        changed = saved.replace(authority(self.listen), f"127.0.0.2:{self.listen[1]}")
        probe = self.root / "probe.conf"
        probe.write_text(changed)
        subprocess.run([BINARY, "check", probe], capture_output=True, timeout=5, check=True)
        for bad in ["sentinel", saved.replace("http", "mixed"), changed,
                    saved.replace("default direct", "policy sentinel")]:
            self.reload(bad, 1, False)
            peer.sendall(b"pong")
            self.assertEqual(receive(client, 4), b"pong")
        self.stats(active=1, pending=1, payload_bytes=21)
        (self.root / "p").write_text("wayvex 1 100 10\ncandidate a reject\ngroup g a\ndefault g\n")
        self.reload(saved.replace("default direct", "policy p"), 2)
        for sock in (pending, peer, client):
            self.assertEqual(sock.recv(1), b"")
        self.stats(generation=2, active=0, pending=0, closed=2)
        self.reject(self.head + b"\r\n", 403)
        self.no_dial()
        self.reload(saved, 3)
        self.establish()
        self.stats(generation=3, admitted=4, active=1, closed=3, payload_bytes=21)

    def test_http_counts_only_body_bytes_across_multiple_replacements(self):
        self.start()
        saved = (self.root / "proxy.conf").read_text()
        for generation in range(2, 7):
            self.reload(saved, generation)
            self.stats(generation=generation, active=0, closed=0)
        with self.client() as client:
            client.sendall(f"POST http://{self.addr}/ HTTP/1.1\r\nHost: {self.addr}\r\n"
                           "Content-Length: 3\r\n\r\nabc".encode())
            with self.target.accept()[0] as peer:
                peer.settimeout(3)
                with peer.makefile("rb") as stream:
                    while (line := stream.readline()) != b"\r\n":
                        self.assertTrue(line)
                    self.assertEqual(stream.read(3), b"abc")
                    peer.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                                 b"4\r\npong\r\n0\r\n\r\n")
                    self.assertIn(b"pong", receive(client))
        self.stats(generation=6, closed=1, payload_bytes=7)

    def test_capacity_and_shutdown(self):
        self.start()
        sockets = [self.client() for _ in range(32)]
        self.stats(pending=32)
        self.assertEqual(self.client().recv(1), b"")
        self.stats(admitted=32, overflow=1)
        self.reload((self.root / "proxy.conf").read_text(), 2)
        self.stats(closed=32, active=0, pending=0)
        for sock in sockets:
            self.assertEqual(sock.recv(1), b"")
        client, peer = self.establish()
        self.process.terminate()
        peer.sendall(b"bye")
        self.assertEqual(receive(client, 3), b"bye")
        self.assertEqual(client.recv(1), b"")

    def test_warm_cache_and_inflight_dns_are_generation_local(self):
        dns = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        dns.bind(("127.0.0.1", 0))
        dns.settimeout(3)
        target = f"sentinel.test:{self.target.getsockname()[1]}"
        head = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()
        text = (f"proxy 1\nlisten http {authority(self.listen)}\nresolver {authority(dns.getsockname())}\n"
                f"allow {target} dns A 127.0.0.1\ndefault direct\n")
        path = self.root / "proxy.conf"
        path.write_text(text)
        self.launch(path)

        def connect(query):
            client = self.client()
            client.sendall(head)
            if query:
                data, sender = dns.recvfrom(512)
                dns.sendto(response(data, [("127.0.0.1", 60)]), sender)
            with self.target.accept()[0]:
                self.assertEqual(receive(client, len(OK)), OK)
            client.close()

        connect(True)
        self.reload("bad", 1, False)
        connect(False)
        self.assertFalse(select.select([dns], [], [], 0.05)[0])
        self.reload(text, 2)
        connect(True)
        self.reload(text, 3)
        client = self.client()
        client.sendall(head)
        data, sender = dns.recvfrom(512)
        self.reload(f"proxy 1\nlisten http {authority(self.listen)}\nallow {self.addr}\ndefault direct\n", 4)
        self.assertEqual(client.recv(1), b"")
        dns.sendto(response(data, [("127.0.0.1", 60)]), sender)
        self.reject(head, 403)
        self.no_dial()
        self.assertFalse(select.select([dns], [], [], 0.05)[0])

    def test_auth_rotation_cannot_disable_auth(self):
        secret = self.root / "sentinel"
        old, new = b"user:old-synthetic", b"user:new-synthetic"
        secret.write_bytes(old)
        os.chmod(secret, 0o600)
        text = (f"proxy 1\nlisten socks5 {authority(self.listen)} auth rfc1929 sentinel\n"
                f"allow {self.addr}\ndefault direct\n")
        path = self.root / "proxy.conf"
        path.write_text(text)
        self.launch(path)

        def auth(value, success):
            with self.client() as client:
                client.sendall(b"\x05\x01\x02")
                self.assertEqual(receive(client, 2), b"\x05\x02")
                client.sendall(password(value))
                self.assertEqual(receive(client, 2), b"\x01\x00" if success else b"\x01\x01")

        self.reload(text.replace(" auth rfc1929 sentinel", ""), 1, False)
        secret.write_bytes(b"malformed")
        self.reload(text, 1, False)
        auth(old, True)
        secret.write_bytes(new)
        self.reload(text, 2)
        auth(old, False)
        auth(new, True)
        self.no_dial()


if __name__ == "__main__":
    unittest.main(verbosity=2)
