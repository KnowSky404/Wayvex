"""Owned loopback only. Generate fresh, per-hop secrets and never print wire bytes."""

import base64
import os
import secrets
import select
import shutil
import socket
import ssl
import subprocess
import unittest

from https_loopback import TlsFixture
from loopback import BINARY, OK, listen, receive


def pair(size=24):
    return b":".join(secrets.token_urlsafe(size).encode()[:size] for _ in range(2))


def basic(value):
    return b"Proxy-Authorization: Basic " + base64.b64encode(value) + b"\r\n"


def password(value):
    user, secret = value.split(b":", 1)
    return bytes([1, len(user)]) + user + bytes([len(secret)]) + secret


CHALLENGE = (b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="Wayvex"\r\n'
             b'Content-Length: 0\r\nConnection: close\r\n\r\n')
GATEWAY = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
REPLY = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"
BOUND = b"\x05\x00\x00\x01" + bytes(6)


class Auth(TlsFixture):
    def setUp(self):
        super().setUp()
        self.local, self.remote = pair(), pair()
        for name, data in (("local", self.local + b"\n"), ("remote", self.remote)):
            with (self.root / name).open("xb") as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(data)
        self.get = f"GET http://{self.addr}/ HTTP/1.1\r\nHost: {self.addr}\r\n".encode()
        self.port = self.target.getsockname()[1].to_bytes(2, "big")
        self.command = b"\x05\x01\x00\x01\x7f\x00\x00\x01" + self.port

    def settings(self, listener="https", outlet="https", trust="proxy.test pin=proxy ca",
                 allowed=None, inbound="auth basic local", outbound="auth basic remote"):
        path = self.config(listener, trust if outlet == "https" else None)
        rows = path.read_text().splitlines()
        if inbound:
            rows[1] += " " + inbound
        if allowed:
            rows[2] = "allow " + allowed
        if outlet:
            if outlet != "https":
                host, port = self.proxy.getsockname()[:2]
                addr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
                if outlet.startswith("mixed "):
                    spec = f"mixed {addr} {outlet.split()[1]}"
                else:
                    spec = f"{outlet} {addr}"
                rows[-1:] = [f"outlet up {spec}", "default via up"]
            if outbound:
                rows[-2] += " " + outbound
            rows.insert(-1, "outlet spare http %s:%d" % self.spare.getsockname())
        path.write_text("\n".join(rows))
        return path

    def test_challenge_before_policy_or_dial(self):
        self.launch(self.settings())
        good = basic(self.local)
        for request in (self.get, self.head, self.head.replace(self.addr.encode(), b"127.0.0.1:1")):
            for auth in (b"", basic(self.remote), good + good, good.replace(b"Basic", b"Bearer"),
                         good[:-3] + b"!\r\n", b"Authorization: Basic " + base64.b64encode(self.local) + b"\r\n"):
                with self.secure() as client:
                    client.sendall(request + auth + b"\r\nheld")
                    self.assertTrue(receive(client) == CHALLENGE)
        with self.secure() as client:
            denied = self.head.replace(self.addr.encode(), b"127.0.0.1:1")
            client.sendall(denied + good + b"\r\n")
            self.assertTrue(receive(client).startswith(b"HTTP/1.1 403 "))
        with self.secure() as client:
            # Regeneration adds Connection and must count the new hop credential.
            client.sendall(self.get + good + b"X: a\r\n" * 62 + b"\r\n")
            self.assertTrue(receive(client).startswith(b"HTTP/1.1 431 "))
        self.no_more()

    def test_forward_hop_isolation_and_connect(self):
        self.launch(self.settings())
        origin = b"Authorization: Bearer " + secrets.token_hex(24).encode() + b"\r\n"
        auth = basic(self.local).replace(b"Basic ", b"bASic   ")
        client = self.secure()
        for fragment in [self.get, auth[:16], auth[16:], origin, b"\r\n"]:
            client.sendall(fragment)
        peer = self.upstream_tls()
        expected = self.get + basic(self.remote) + origin + b"Connection: close\r\n\r\n"
        self.assertTrue(receive(peer, len(expected)) == expected)
        peer.sendall(REPLY.replace(b"Content-Length", basic(self.remote) + b"Content-Length"))
        self.assertTrue(receive(client) == REPLY)
        client = self.secure()
        client.sendall(self.head + auth + b"\r\nheld")
        peer = self.upstream_tls()
        expected = self.head + basic(self.remote) + b"\r\n"
        self.assertTrue(receive(peer, len(expected)) == expected)
        self.assertFalse(select.select([peer, client], [], [], 0.05)[0])
        peer.sendall(OK + b"back")
        self.assertTrue(receive(client, len(OK)+4) == OK + b"back")
        self.assertTrue(receive(peer, 4) == b"held")
        self.no_more()

    def test_no_basic_to_plaintext_outlet(self):
        self.launch(self.settings(outlet="http", outbound=None))
        client = self.secure()
        client.sendall(self.get + basic(self.local) + b"\r\n")
        peer = self.enterContext(self.proxy.accept()[0])
        peer.settimeout(5)
        expected = self.get + b"Connection: close\r\n\r\n"
        self.assertTrue(receive(peer, len(expected)) == expected)
        peer.sendall(REPLY)
        self.assertTrue(receive(client) == REPLY)
        self.no_more()

    def test_no_credentials_before_verified_tls(self):
        for trust in ["wrong.test - ca", "proxy.test pin=listener ca", "proxy.test - other"]:
            self.launch(self.settings("mixed", trust=trust, inbound=None))
            for request in (self.head, self.get):
                client = self.client()
                client.sendall(request + b"\r\n")
                try:
                    peer = self.upstream_tls()
                    self.assertTrue(peer.recv(1) == b"")
                except (ssl.SSLError, ConnectionResetError):
                    pass
                self.assertTrue(receive(client) == GATEWAY)
            self.no_more()
            self.stop()

    def test_upstream_challenge_no_replay(self):
        self.launch(self.settings("http", inbound=None))
        for request in (self.head, self.get):
            client = self.client()
            client.sendall(request + b"\r\n")
            peer = self.upstream_tls()
            end = b"" if request == self.head else b"Connection: close\r\n"
            expected = request + basic(self.remote) + end + b"\r\n"
            self.assertTrue(receive(peer, len(expected)) == expected)
            peer.sendall(CHALLENGE)
            self.assertTrue(receive(client) == GATEWAY)
            try:
                self.assertTrue(peer.recv(1) == b"")
            except (ssl.SSLEOFError, ConnectionResetError):
                pass
        self.no_more()

    def negotiate(self):
        client = self.client()
        client.sendall(b"\x05\x02\x00\x02")
        self.assertTrue(receive(client, 2) == b"\x05\x02")
        return client

    def test_socks_required_before_connect(self):
        self.launch(self.settings("socks5", inbound="auth rfc1929 local"))
        for offer in (b"\x05\x01\x00", b"\x05\x01\x01"):
            with self.client() as client:
                client.sendall(offer)
                self.assertTrue(receive(client) == b"\x05\xff")
        wire = password(self.local)
        for bad in (b"\x02\x01", b"\x01\x00", b"\x01\x01x\x00", wire[:-1],
                    password(self.remote), wire[:-1] + b"!", b"\x01\xff"):
            with self.negotiate() as client:
                client.sendall(bad)
                client.shutdown(socket.SHUT_WR)
                self.assertTrue(receive(client) == b"\x01\x01")
        self.no_more()

    def test_socks_fragmented_both_hops_ipv6_remote_dns(self):
        self.proxy = self.enterContext(listen("::1"))
        name = "origin.test:%d" % self.target.getsockname()[1]
        self.local = pair(255)
        (self.root / "local").write_bytes(self.local + b"\n")
        trace = self.root / "calls"
        self.launch(self.settings("socks5h", "mixed socks5h", allowed=name,
                                  inbound="auth rfc1929 local", outbound="auth rfc1929 remote"),
                    prefix=("strace", "-D", "-f", "-qq", "-e", "trace=socket,connect", "-o", trace))
        client = self.negotiate()
        wire = password(self.local)
        command = b"\x05\x01\x00\x03\x0borigin.test" + self.port
        for byte in wire[:-1]:
            client.sendall(bytes([byte]))
        self.no_more()
        client.sendall(wire[-1:] + command + b"held")
        self.assertTrue(receive(client, 2) == b"\x01\x00")
        peer = self.upstream(b"\x05\x01\x02")
        peer.sendall(b"\x05")
        self.assertFalse(select.select([peer], [], [], 0.05)[0])
        peer.sendall(b"\x02")
        expected = password(self.remote)
        self.assertTrue(receive(peer, len(expected)) == expected)
        peer.sendall(b"\x01")
        self.assertFalse(select.select([peer, client], [], [], 0.05)[0])
        peer.sendall(b"\x00")
        self.assertTrue(receive(peer, len(command)) == command)
        self.assertFalse(select.select([peer, client], [], [], 0.05)[0])
        peer.sendall(BOUND + b"back")
        self.assertTrue(receive(client, 22)[:4] == b"\x05\x00\x00\x04")
        self.assertTrue(receive(client, 4) == b"back")
        self.assertTrue(receive(peer, 4) == b"held")
        self.no_more()
        self.stop()
        calls = trace.read_text().splitlines()
        sockets = [line for line in calls if "socket(" in line]
        connects = [line for line in calls if "connect(" in line]
        self.assertEqual(len(sockets), 2)
        self.assertTrue(all("SOCK_STREAM" in line for line in sockets))
        self.assertEqual(len(connects), 1)
        self.assertIn(f"sin6_port=htons({self.proxy.getsockname()[1]})", connects[0])

    def test_https_to_socks_forward(self):
        self.launch(self.settings(outlet="socks5", outbound="auth rfc1929 remote"))
        client = self.secure()
        client.sendall(self.get + basic(self.local) + b"\r\n")
        peer = self.upstream(b"\x05\x01\x02")
        peer.sendall(b"\x05\x02")
        expected = password(self.remote)
        self.assertTrue(receive(peer, len(expected)) == expected)
        peer.sendall(b"\x01\x00")
        self.assertTrue(receive(peer, len(self.command)) == self.command)
        self.assertFalse(select.select([peer], [], [], 0.05)[0])
        peer.sendall(BOUND)
        head = f"GET / HTTP/1.1\r\nHost: {self.addr}\r\nConnection: close\r\n\r\n".encode()
        self.assertTrue(receive(peer, len(head)) == head)
        peer.sendall(REPLY)
        self.assertTrue(receive(client) == REPLY)
        self.no_more()

    def test_socks_upstream_wrong_method_or_status(self):
        self.launch(self.settings("mixed", "socks5", inbound=None, outbound="auth rfc1929 remote"))
        for method, status in [(b"\x05\x00", None), (b"\x05\xff", None), (b"\x04\x02", None),
                               (b"\x05\x02", b"\x01\x01"), (b"\x05\x02", b"\x02\x00"),
                               (b"\x05\x02", b"\x01")]:
            client = self.client()
            client.sendall(self.head + b"\r\nheld")
            peer = self.upstream(b"\x05\x01\x02")
            peer.sendall(method)
            if status:
                expected = password(self.remote)
                self.assertTrue(receive(peer, len(expected)) == expected)
                peer.sendall(status)
            peer.shutdown(socket.SHUT_WR)
            self.assertTrue(receive(peer) == b"")
            self.assertTrue(receive(client) == GATEWAY)
            self.no_more()

    def test_curl_independent_clients(self):
        for mode, method, flags in [("https", "basic", ["--proxy-cacert", self.root / "ca.pem"]),
                                    ("socks5", "rfc1929", ["--socks5-basic"])]:
            self.launch(self.settings(mode, None, inbound=f"auth {method} local"))
            proxy = f"{mode}://%s:%d" % self.listen
            with subprocess.Popen([shutil.which("curl"), "-q", "--config", "-", "--silent", "--max-time", "5",
                                   "--noproxy", "", "--proxy", proxy, *flags, f"http://{self.addr}/"],
                                  env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as client:
                client.stdin.write(b'proxy-user = "' + self.local + b'"\n')
                client.stdin.close()
                with self.target.accept()[0] as origin:
                    origin.settimeout(5)
                    with origin.makefile("rb") as stream:
                        self.assertTrue(stream.readline() == b"GET / HTTP/1.1\r\n")
                        for line in stream:
                            if line == b"\r\n":
                                break
                            self.assertFalse(line.lower().startswith(b"proxy-authorization:"))
                    origin.sendall(REPLY)
                self.assertEqual(client.wait(6), 0)
                self.assertTrue(client.stdout.read() == b"pong" and client.stderr.read() == b"")
            self.no_more()
            self.stop()

    def invalid(self, path):
        proc = subprocess.run([BINARY, "serve", path], capture_output=True, timeout=3)
        self.assertTrue((proc.returncode, proc.stdout, proc.stderr) == (3, b"", b"invalid proxy configuration\n"))

    def test_invalid_settings_and_files(self):
        for mode in ("http", "mixed", "socks5", "socks5h"):
            self.invalid(self.settings(listener=mode))
            self.invalid(self.settings(outlet=mode))
        self.invalid(self.settings("mixed", inbound="auth rfc1929 local"))
        self.invalid(self.settings(outlet="mixed http"))
        self.invalid(self.settings(outlet="https", outbound="auth rfc1929 remote"))
        for suffix in ("auth", "auth basic", "auth none local", "auth basic local auth basic remote",
                       "auth rfc1929 local", "auth basic missing"):
            self.invalid(self.settings(inbound=suffix))
        (self.root / "link").symlink_to("local")
        os.mkfifo(self.root / "pipe")
        for path in ("link", "pipe"):
            self.invalid(self.settings(outbound="auth basic " + path))
        conf = self.settings()
        conf.write_text(conf.read_text().replace("default via up", "default direct"))
        file = self.root / "remote"
        file.chmod(0o644)
        self.invalid(conf)
        file.chmod(0o600)
        for data in (b"", b":", self.remote.split(b":")[0], self.remote + b"\r\n", self.remote + b"\x00",
                     pair(256), pair(255) + b"x", pair(255) + b"\n\n"):
            file.write_bytes(data)
            self.invalid(conf)
        self.no_more()


if __name__ == "__main__":
    unittest.main(verbosity=2)
