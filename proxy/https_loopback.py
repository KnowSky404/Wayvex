"""Opt-in TLS 1.3 acceptance. Independent OpenSSL peers and temporary test PKI."""

import concurrent.futures
import datetime
import ipaddress
import os
import select
import shutil
import socket
import ssl
import subprocess
import time
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from loopback import BINARY, OK, OutletFixture, listen, receive


def issue(root, label, cn, issuer=None, *, ca=False, san=True, usage=x509.OID_SERVER_AUTH,
          window=(-1, 1), signer=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(issuer[0].subject if issuer else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now + datetime.timedelta(days=window[0]))
               .not_valid_after(now + datetime.timedelta(days=window[1]))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if not ca:
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        if san:
            builder = builder.add_extension(x509.SubjectAlternativeName([
                x509.DNSName(cn), x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                x509.IPAddress(ipaddress.ip_address("::1"))]), critical=False)
    cert = builder.sign(signer or (issuer[1] if issuer else key), hashes.SHA256())
    (root / label).write_bytes(cert.public_bytes(serialization.Encoding.DER))
    if not ca:
        private = root / (label + ".key")
        with private.open("xb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        with (root / (label + ".pem")).open("xb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(cert.public_bytes(serialization.Encoding.PEM))
            f.write(issuer[0].public_bytes(serialization.Encoding.PEM))
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    return cert, key


class TlsFixture(OutletFixture):
    def setUp(self):
        super().setUp()
        ca = issue(self.root, "ca", "Test root", ca=True)
        (self.root / "ca.pem").write_bytes(ca[0].public_bytes(serialization.Encoding.PEM))
        self.issuer = issue(self.root, "issuer", "Test intermediate", ca, ca=True)
        self.other = issue(self.root, "other", "Other root", ca=True)
        issue(self.root, "listener", "listener.test", self.issuer)
        issue(self.root, "proxy", "proxy.test", self.issuer)

    def config(self, listener="https", trust="proxy.test pin=proxy ca"):
        conf = self.root / "tls.conf"
        bind = "%s:%d" % self.listen
        if listener == "https":
            bind += " listener.key listener issuer"
        rows = ["proxy 1", f"listen {listener} {bind}", f"allow {self.addr}"]
        if trust is None:
            rows.append("default direct")
        else:
            host, port = self.proxy.getsockname()[:2]
            endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            rows.extend([f"outlet up https {endpoint} {trust}", "default via up"])
        conf.write_text("\n".join(rows))
        return conf

    def secure(self, alpn="http/1.1", old=False):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.hostname_checks_common_name = False
        context.load_verify_locations(cadata=(self.root / "ca").read_bytes())
        if old:
            context.maximum_version = ssl.TLSVersion.TLSv1_2
        if alpn:
            context.set_alpn_protocols([alpn])
        return self.enterContext(context.wrap_socket(
            self.client(), server_hostname="listener.test", suppress_ragged_eofs=False))

    def upstream_tls(self, cert="proxy", alpn="http/1.1", old=False):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.root / (cert + ".pem"))
        context.num_tickets = 0
        if old:
            context.maximum_version = ssl.TLSVersion.TLSv1_2
        if alpn:
            context.set_alpn_protocols([alpn])
        sock = self.enterContext(self.proxy.accept()[0])
        sock.settimeout(8)
        return self.enterContext(context.wrap_socket(sock, server_side=True, suppress_ragged_eofs=False))

class Https(TlsFixture):
    def test_both_hops_forward(self):
        self.launch(self.config())
        for _ in range(2):
            client = self.secure()
            head = f"POST http://{self.addr}/x?a HTTP/1.1\r\nHost: {self.addr}\r\n".encode()
            client.sendall(head + b"Proxy-Connection: close\r\nContent-Length: 4\r\n\r\ndata")
            peer = self.upstream_tls()
            for tls in (client, peer):
                self.assertEqual(tls.version(), "TLSv1.3")
                self.assertEqual(tls.selected_alpn_protocol(), "http/1.1")
                self.assertFalse(tls.session_reused)
            expected = head + b"Content-Length: 4\r\nConnection: close\r\n\r\ndata"
            self.assertEqual(receive(peer, len(expected)), expected)
            reply = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"
            peer.sendall(reply)
            self.assertEqual(receive(client), reply)
            self.assertEqual(receive(peer), b"")
            self.no_more()

    def duplex(self, sock, outbound, expected):
        # One thread owns each SSL object. Alternate reads and writes under
        # pressure so the two directions must make progress concurrently.
        deadline = time.monotonic() + 15
        sent = 0
        received = bytearray()
        sock.setblocking(False)
        try:
            while sent < len(outbound) or len(received) < len(expected):
                self.assertLess(time.monotonic(), deadline)
                reads = [sock] if len(received) < len(expected) else []
                writes = [sock] if sent < len(outbound) else []
                ready, writable, _ = select.select(reads, writes, [], 0 if sock.pending() else 0.1)
                if writable:
                    try:
                        sent += sock.send(outbound[sent:sent+16384])
                    except ssl.SSLWantWriteError:
                        pass
                if ready or sock.pending():
                    try:
                        block = sock.recv(16384)
                    except ssl.SSLWantReadError:
                        continue
                    self.assertTrue(block)
                    received.extend(block)
            self.assertEqual(received, expected)
        finally:
            sock.settimeout(8)

    def test_both_hops_connect(self):
        self.proxy = self.enterContext(listen("::1"))
        self.launch(self.config(trust="::1 - other ca"))
        client = self.secure()
        opaque = b"\x16\x03\x03\x00\xff\x00opaque"
        client.sendall(self.head + b"\r\n" + opaque)
        peer = self.upstream_tls()
        self.assertEqual(receive(peer, len(self.head)+2), self.head + b"\r\n")
        peer.sendall(OK[:-1])
        self.assertFalse(select.select([client, peer], [], [], 0.1)[0])
        peer.sendall(OK[-1:] + b"early")
        self.assertEqual(receive(client, len(OK)+5), OK + b"early")
        self.assertEqual(receive(peer, len(opaque)), opaque)
        data = bytes(range(256)) * 32768
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            reverse = data[::-1]
            pending = pool.submit(self.duplex, client, data, reverse)
            time.sleep(0.05)
            self.duplex(peer, reverse, data)
            pending.result()
            pending = pool.submit(client.unwrap)
            self.assertEqual(peer.recv(1), b"")
            peer.unwrap().close()
            pending.result().close()
        self.no_more()

    def test_untrusted_upstream_no_http_or_retry(self):
        for label, options in [
                ("expired", dict(window=(-3, -2))), ("future", dict(window=(1, 2))),
                ("wrong-purpose", dict(usage=x509.OID_CLIENT_AUTH)),
                ("cn", dict(san=False)), ("bad-signature", dict(signer=self.other[1]))]:
            issue(self.root, label, "proxy.test", self.issuer, **options)
        for cert, trust, alpn, old in [
                ("proxy", "wrong.test pin=proxy ca", "http/1.1", False),
                ("proxy", "127.0.0.2 pin=proxy ca", "http/1.1", False),
                ("proxy", "proxy.test pin=proxy other", "http/1.1", False),
                ("proxy", "proxy.test pin=listener ca", "http/1.1", False),
                ("proxy", "proxy.test - ca", "h2", False),
                ("proxy", "proxy.test - ca", None, False),
                ("proxy", "proxy.test - ca", "http/1.1", True),
                *((c, f"proxy.test pin={c} ca", "http/1.1", False)
                  for c in ("expired", "future", "wrong-purpose", "cn", "bad-signature"))]:
            with self.subTest(cert=cert, trust=trust, alpn=alpn, old=old):
                self.launch(self.config(listener="http", trust=trust))
                client = self.client()
                client.sendall(self.head + b"\r\nheld")
                try:
                    peer = self.upstream_tls(cert, alpn, old)
                    self.assertEqual(peer.recv(1), b"")
                except (ssl.SSLError, ConnectionResetError):
                    pass
                self.assertEqual(receive(client),
                                 b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                self.no_more()
                self.stop()

    def test_listener_no_plaintext_or_conflicting_alpn(self):
        self.launch(self.config(trust=None))
        with self.client() as plain:
            plain.sendall(self.head + b"\r\n")
            try:
                self.assertFalse(plain.recv(256).startswith(b"HTTP"))
            except ConnectionResetError:
                pass
        for alpn, old in (("h2", False), ("http/1.1", True)):
            try:
                client = self.secure(alpn, old)
                client.sendall(self.head + b"\r\n")
                self.assertEqual(client.recv(1), b"")
            except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
                pass
        without_alpn = self.secure(alpn=None)
        without_alpn.sendall(b"GET / HTTP/1.0\r\n\r\n")
        self.assertTrue(receive(without_alpn).startswith(b"HTTP/1.1 400 "))
        client = self.secure()
        client.sendall(self.head + b"Proxy-Authorization: sensitive\r\n\r\n")
        self.assertTrue(receive(client).startswith(b"HTTP/1.1 400 "))
        self.no_more()

    def test_curl_https_listener(self):
        self.launch(self.config(trust=None))
        proxy = "https://%s:%d" % self.listen
        with subprocess.Popen([shutil.which("curl"), "-q", "--silent", "--show-error", "--max-time", "5",
                               "--noproxy", "", "--proxy", proxy, "--proxy-cacert", self.root / "ca.pem",
                               f"http://{self.addr}/test"], env={}, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as client:
            ready = select.select([self.target, client.stderr], [], [], 6)[0]
            if self.target not in ready:
                self.fail(client.communicate(timeout=5))
            with self.target.accept()[0] as origin:
                origin.settimeout(5)
                with origin.makefile("rb") as stream:
                    self.assertEqual(stream.readline(), b"GET /test HTTP/1.1\r\n")
                    for line in stream:
                        if line == b"\r\n":
                            break
                origin.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
            self.assertEqual(client.communicate(timeout=6), (b"pong", b""))
            self.assertEqual(client.returncode, 0)
        self.no_more()

    def test_close_delimited_truncation(self):
        self.launch(self.config(listener="http"))
        for clean in (True, False):
            client = self.client()
            request = f"GET http://{self.addr}/ HTTP/1.1\r\nHost: {self.addr}\r\n".encode()
            client.sendall(request + b"\r\n")
            peer = self.upstream_tls()
            expected = request + b"Connection: close\r\n\r\n"
            self.assertEqual(receive(peer, len(expected)), expected)
            peer.sendall(b"HTTP/1.1 200 OK\r\n\r\nabc")
            prefix = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n"
            self.assertEqual(receive(client, len(prefix)), prefix)
            if clean:
                peer.unwrap().close()
                self.assertEqual(receive(client), b"0\r\n\r\n")
            else:
                peer.close()
                self.assertEqual(receive(client), b"")
        self.no_more()

    def test_half_close_and_truncated_tunnel(self):
        self.launch(self.config(listener="mixed", trust="127.0.0.1 - ca"))
        for clean in (True, False):
            client = self.client()
            port = self.target.getsockname()[1]
            client.sendall(b"\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01"
                           + port.to_bytes(2, "big") + b"early")
            self.assertEqual(receive(client, 2), b"\x05\x00")
            peer = self.upstream_tls()
            self.assertEqual(receive(peer, len(self.head)+2), self.head + b"\r\n")
            self.assertFalse(select.select([client, peer], [], [], 0.05)[0])
            peer.sendall(OK)
            self.assertEqual(receive(client, 10)[:4], b"\x05\x00\x00\x01")
            self.assertEqual(receive(peer, 5), b"early")
            if clean:
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(peer.recv(1), b"")
                peer.sendall(b"last")
                peer.unwrap().close()
                self.assertEqual(receive(client), b"last")
            else:
                peer.close()
                with self.assertRaises(ConnectionResetError):
                    client.recv(1)
        self.no_more()

    def test_shared_deadline_and_stop(self):
        self.launch(self.config())
        before = time.monotonic()
        raw = self.client()
        time.sleep(1.5)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=(self.root / "ca").read_bytes())
        context.set_alpn_protocols(["http/1.1"])
        client = self.enterContext(context.wrap_socket(raw, server_hostname="listener.test",
                                                       suppress_ragged_eofs=False))
        client.sendall(self.head + b"\r\n")
        with self.proxy.accept()[0] as stalled:
            stalled.settimeout(6)
            self.assertTrue(receive(client).startswith(b"HTTP/1.1 504 "))
            self.assertAlmostEqual(time.monotonic() - before, 5, delta=0.8)
            self.assertTrue(receive(stalled).startswith(b"\x16"))
        # No plaintext admission or extra task under handshake pressure.
        pending = [self.client() for _ in range(32)]
        self.assertEqual(self.client().recv(1), b"")
        self.stop()
        for sock in pending:
            self.assertEqual(sock.recv(1), b"")
        self.no_more()

    def test_plaintext_peer_cannot_trigger_retry(self):
        self.launch(self.config(listener="http"))
        client = self.client()
        client.sendall(self.head + b"\r\nheld")
        with self.proxy.accept()[0] as peer:
            peer.settimeout(3)
            # Consume a single ClientHello record before returning cleartext.
            header = receive(peer, 5)
            self.assertEqual(header[0], 22)
            receive(peer, int.from_bytes(header[3:], "big"))
            peer.sendall(OK)
            self.assertTrue(receive(client).startswith(b"HTTP/1.1 502 "))
            self.assertNotIn(b"CONNECT", receive(peer))
        self.no_more()

    def test_tls_shutdown_during_active_relay(self):
        self.launch(self.config())
        client = self.secure()
        client.sendall(self.head + b"\r\n")
        peer = self.upstream_tls()
        self.assertEqual(receive(peer, len(self.head)+2), self.head + b"\r\n")
        peer.sendall(OK)
        self.assertEqual(receive(client, len(OK)), OK)
        before = time.monotonic()
        self.stop()
        self.assertAlmostEqual(time.monotonic() - before, 2, delta=0.8)
        for stream in (client, peer):
            with self.assertRaises((ssl.SSLEOFError, ConnectionResetError)):
                stream.recv(1)
        self.launch(self.config())
        self.no_more()

    def test_407_never_replayed(self):
        self.launch(self.config())
        client = self.secure()
        client.sendall(self.head + b"\r\nheld")
        peer = self.upstream_tls()
        self.assertEqual(receive(peer, len(self.head)+2), self.head + b"\r\n")
        peer.sendall(b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: sensitive\r\n\r\n")
        reply = receive(client)
        self.assertTrue(reply.startswith(b"HTTP/1.1 502 "))
        self.assertNotIn(b"sensitive", reply)
        self.no_more()

    def test_invalid_files_and_grammar(self):
        (self.root / "garbage").write_bytes(b"invalid")
        (self.root / "symlink").symlink_to("listener.key")
        os.mkfifo(self.root / "pipe")
        conf = self.config()
        valid = conf.read_text()
        for before, after in [
                ("listener.key", "proxy.key"), ("listener.key", "symlink"),
                ("listener.key", "pipe"), ("listener.key", "missing"),
                ("listener issuer", "listener garbage"), ("listener issuer", ""),
                ("listener issuer", "listener listener"), ("issuer", "pipe"),
                ("pin=proxy ca", "pin=garbage ca"), ("pin=proxy ca", "-"),
                ("pin=proxy ca", "- garbage"), ("pin=proxy ca", "- ca ca"),
                ("pin=proxy ca", "- pipe"), ("proxy.test", "127.1"),
                ("proxy.test", "*.test"), ("https ", "mixed "),
                ("outlet up https", "outlet up mixed"), ("pin=proxy", "insecure")]:
            with self.subTest(before=before, after=after):
                conf.write_text(valid.replace(before, after))
                self.invalid(conf)
        conf.write_text(valid)
        (self.root / "listener.key").chmod(0o644)
        self.invalid(conf)
        self.no_more()

    def invalid(self, conf):
        run = subprocess.run([BINARY, "serve", conf], capture_output=True, timeout=3)
        self.assertEqual((run.returncode, run.stdout, run.stderr),
                         (3, b"", b"invalid proxy configuration\n"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
