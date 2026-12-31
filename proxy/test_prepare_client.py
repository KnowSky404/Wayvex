"""Protected pilot 4 generation and actual client use, only on owned loopback."""

import hashlib
import os
from pathlib import Path
import re
import select
import ssl
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509

from loopback import BINARY, authority
from pilot_client_tools import _check_calls
from pilot_site_clients import SiteFixture
from prepare_client import SetupError, prepare, write_private

TOOL = Path(__file__).with_name("prepare_client.py").resolve()
PATH = "/usr/local/bin:/usr/bin:/bin"


class PreparedFixture(SiteFixture):
    def setUp(self):
        super().setUp()
        self.source = self.root / "input"
        self.source.mkdir(mode=0o700)
        self.dest_dir = self.root / "profile"
        self.settings = self.source / "settings"
        self.settings_text = (
            f"listen https {authority(self.listen)}\n"
            f"upstream https loopback {authority(self.gateway_addr)} gateway.test\n"
            "site Origin.TEST:443\nsite second.test:443\n")
        write_private(self.settings, self.settings_text.encode())
        write_private(self.source / "gateway.auth", self.remote + b"\n")
        for name, label in (("gateway.der", "gateway"), ("root.der", "other"),
                            ("origins.pem", "origin-ca.pem")):
            write_private(self.source / name, (self.root / label).read_bytes())

    def invoke(self, expected=0, *, source=None, dest=None, binary=BINARY):
        trace = self.root / "preparation.trace"
        result = subprocess.run(
            ["strace", "-f", "-qq", "--kill-on-exit", "-e", "trace=socket,bind,connect", "-e", "signal=none",
             "-o", trace, sys.executable, "-B", "-W", "error", TOOL,
             binary, source or self.source, dest or self.dest_dir],
            cwd=self.root, capture_output=True, timeout=10, env={"PATH": PATH, "LC_ALL": "C", "HOME": str(self.root)})
        self.assertFalse(bool(trace.read_bytes()), "offline setup attempted a socket")
        self.assertEqual(result.returncode, expected)
        if expected:
            self.assertFalse(bool(result.stdout))
            self.assertTrue(re.fullmatch(rb"profile rejected stage=[a-z-]+\n", result.stderr)
                            is not None, "unexpected setup diagnostic")
        else:
            self.assertFalse(bool(result.stderr))
            self.assertTrue(result.stdout in (
                b"sites=2 allowed=2 protocol=connect decision=https dns=delegated runtime=unknown\n",
                b"sites=2 allowed=2 protocol=socks5 decision=https dns=delegated runtime=unknown\n"))
        for secret in (self.remote, self.local, b"gateway.test", b"origin.test"):
            self.assertTrue(secret not in result.stdout + result.stderr)

    def client_run(self, tool):
        with tempfile.TemporaryDirectory(dir=self.root) as home:
            env = {"HOME": home, "XDG_CONFIG_HOME": home, "LC_ALL": "C", "PATH": PATH}
            if tool == "curl":
                args = ["curl", "-q", "--config", self.dest_dir / "curl.conf",
                        "https://origin.test/file"]
            else:
                env.update(GIT_CONFIG_GLOBAL=str(self.dest_dir / "git.conf"), GIT_CONFIG_NOSYSTEM="1",
                           GIT_CEILING_DIRECTORIES=str(self.root), GIT_TERMINAL_PROMPT="0",
                           GIT_ALLOW_PROTOCOL="https")
                args = ["git", "-c", "protocol.version=0", "ls-remote", "--quiet", "--exit-code",
                        "--refs", "https://origin.test/repo.git", "refs/heads/main"]
            trace = ["strace", "-ff", "-qq", "--kill-on-exit", "-e", "trace=socket,connect",
                     "-o", "calls"]
            result = subprocess.run(trace + args, capture_output=True, timeout=12, cwd=home, env=env)
            self.assertTrue(all(s not in result.stdout + result.stderr for s in (self.local, self.remote)))
            calls = sum(_check_calls(p.read_bytes(), self.listen[1]) for p in Path(home).glob("calls.*"))
            self.assertGreater(calls, 0)
            return result.returncode, result.stdout


class Prepared(PreparedFixture):
    def run_profile(self, socks):
        if socks:
            self.settings.write_text(self.settings_text.replace("listen https", "listen socks5"))
        self.invoke()
        self.local = (self.dest_dir / "client.auth").read_bytes()
        self.assertTrue(self.local != self.remote)
        self.assertEqual(stat.S_IMODE(self.dest_dir.stat().st_mode), 0o700)
        for file in self.dest_dir.iterdir():
            self.assertFalse(file.is_symlink())
            if file.name == "empty":
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o700)
                self.assertFalse(list(file.iterdir()))
                continue
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            self.assertEqual(file.stat().st_nlink, 1)
            data = file.read_bytes()
            self.assertEqual(self.remote in data, file.name == "gateway.auth")
            self.assertEqual(self.local in data, file.name in ("client.auth", "git.conf", "curl.conf"))
            self.assertFalse(b"PRIVATE KEY" in data)
        self.assertEqual((self.dest_dir / "local.key").exists(), not socks)
        self.assertEqual((self.dest_dir / "listener-ca.pem").exists(), not socks)
        self.launch(self.dest_dir / "pilot.conf", trace=self.trace, command="pilot-serve")
        self.allowed("curl")
        self.allowed("git")
        self.verify_gateway_only(2)
        self.assertEqual(self.arrivals, 2)

    def test_https_profile_with_curl_and_git(self):
        self.run_profile(False)

    def test_socks5h_profile_with_curl_and_git(self):
        self.run_profile(True)

    def test_fresh_identities_and_bounded_site_list(self):
        self.settings.write_text(self.settings_text + "".join(
            f"site s{n}.test:443\n" for n in range(30)))
        p = prepare(BINARY, self.source, self.dest_dir)
        self.assertEqual(len(p.sites), 32)
        again = prepare(BINARY, self.source, self.root / "again")
        for name in ("local.key", "local.der", "listener-ca.pem", "client.auth"):
            self.assertTrue((p.root / name).read_bytes() != (again.root / name).read_bytes())
        cert = x509.load_der_x509_certificate((p.root / "local.der").read_bytes())
        self.assertLessEqual((cert.not_valid_after_utc - cert.not_valid_before_utc).days, 7)
        self.settings.write_text(self.settings.read_text() + "site extra.test:443\n")
        self.invoke(3, dest=self.root / "overflow")
        self.assertFalse((self.root / "overflow").exists())

    def test_refuse_overwrite_or_path_injection(self):
        self.invoke()
        before = {p.name: hashlib.sha256(p.read_bytes()).digest() for p in self.dest_dir.iterdir()
                  if p.is_file()}
        self.invoke(3)
        self.assertTrue(before == {p.name: hashlib.sha256(p.read_bytes()).digest()
                                   for p in self.dest_dir.iterdir() if p.is_file()})
        for name in ("bad path", 'x"bad', "untrusted\nproxy"):
            self.invoke(3, dest=self.root / name)
            self.assertFalse((self.root / name).exists())
        link = self.root / "dangling"
        link.symlink_to(self.root / "missing")
        self.invoke(3, dest=link)
        self.assertTrue(link.is_symlink())
        self.assertFalse((self.root / "missing").exists())

    def test_gateway_trust_must_not_authorize_origins(self):
        trust = self.source / "origins.pem"
        original = trust.read_bytes()
        for label in ("root.der", "gateway.der"):
            cert = ssl.DER_cert_to_PEM_cert((self.source / label).read_bytes()).encode()
            for bundle in (cert, original + cert):
                trust.write_bytes(bundle)
                self.invoke(3)
                self.assertFalse(self.dest_dir.exists())

    def test_only_audited_standard_ca_blocks_reach_the_client(self):
        source = self.source / "origins.pem"
        ordinary = source.read_bytes()
        extra = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-trustout", "-addtrust", "serverAuth"],
            input=(self.source / "root.der").read_bytes(), capture_output=True,
            check=True, timeout=5).stdout
        self.assertTrue(extra.startswith(b"-----BEGIN TRUSTED CERTIFICATE-----"))
        for bundle in (ordinary + extra, extra + ordinary, ordinary + b"trailing junk",
                       ordinary + b"-----BEGIN CERTIFICATE-----\nnot-a-certificate\n",
                       ordinary + ssl.DER_cert_to_PEM_cert((self.root / "origin").read_bytes()).encode()):
            source.write_bytes(bundle)
            self.invoke(3)
            self.assertFalse(self.dest_dir.exists())
        source.write_bytes(b"\n" + ordinary.replace(b"\n", b"\r\n") + b"\n")
        self.invoke()
        published = self.dest_dir / "origins.pem"
        self.assertTrue(published.read_bytes() == ordinary)
        trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        before = set(trust.get_ca_certs(binary_form=True))
        trust.load_verify_locations(cafile=str(published))
        self.assertTrue(set(trust.get_ca_certs(binary_form=True)) - before
                        == {(self.root / "origin-ca").read_bytes()})

    def test_wrong_listener_ca_fails_before_gateway(self):
        self.invoke()
        (self.dest_dir / "listener-ca.pem").write_bytes((self.source / "origins.pem").read_bytes())
        self.launch(self.dest_dir / "pilot.conf", trace=self.trace, command="pilot-serve")
        for tool in ("curl", "git"):
            code, data = self.client_run(tool)
            self.assertNotEqual(code, 0)
            self.assertFalse(bool(data))
        self.verify_gateway_only(0)

    def test_untrusted_parent_and_changed_directory(self):
        original = Path.lstat

        def foreign(folder):
            info = original(folder)
            if folder == self.root:
                values = list(info)
                values[stat.ST_UID] = os.geteuid() + 10
                return os.stat_result(values)
            return info

        with patch.object(Path, "lstat", foreign), self.assertRaises(SetupError):
            prepare(BINARY, self.source, self.dest_dir)
        self.assertFalse(self.dest_dir.exists())

        def replace_output(binary, profile):
            profile.root.rename(self.root / "moved")
            profile.root.mkdir(mode=0o700)
            (profile.root / "unrelated").touch()

        with patch("prepare_client.check_files", replace_output), self.assertRaises(SetupError):
            prepare(BINARY, self.source, self.dest_dir)
        self.assertTrue((self.dest_dir / "unrelated").exists())

    def test_interrupted_validation_discards_incomplete_files(self):
        # Signal only the test child. Wait until all temporary files exist.
        code = """
import prepare_client as tool, signal, sys
def blocked(*_):
    print("checking", flush=True)
    signal.pause()
tool.check_files = blocked
signal.signal(signal.SIGTERM, signal.default_int_handler)
sys.exit(tool.main(sys.argv[1:]))
"""
        with subprocess.Popen([sys.executable, "-B", "-c", code, BINARY, self.source, self.dest_dir],
                              cwd=TOOL.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                self.assertTrue(child.stdout.readline() == b"checking\n")
                self.assertTrue((self.dest_dir / "client.auth").is_file())
                child.terminate()
                out, err = child.communicate(timeout=5)
                self.assertEqual(child.returncode, 130)
                self.assertTrue(not out and err == b"profile creation interrupted\n")
            finally:
                if child.poll() is None:
                    child.kill()
        self.assertFalse(self.dest_dir.exists())

    def test_unsafe_directories_and_files(self):
        parent = self.root / "unprotected"
        parent.mkdir()
        parent.chmod(0o755)
        self.invoke(3, dest=parent / "new")
        self.assertFalse((parent / "new").exists())
        link = self.root / "alias"
        link.symlink_to(self.source)
        self.invoke(3, source=link)
        self.invoke(3, dest=link / "child")
        self.source.chmod(0o750)
        self.invoke(3)
        self.source.chmod(0o700)
        file = self.source / "gateway.auth"
        file.chmod(0o644)
        self.invoke(3)
        file.chmod(0o600)
        saved = self.root / "saved"
        os.link(file, saved)
        self.invoke(3)
        file.unlink()
        file.symlink_to(saved)
        self.invoke(3)
        file.unlink()
        os.mkfifo(file, 0o600)
        self.invoke(3)
        self.assertFalse(self.dest_dir.exists())

    def test_reject_invalid_inputs_and_clean_partial_state(self):
        for text in (
                self.settings_text.replace("Origin.TEST", "192.0x.2.1"),
                self.settings_text.replace("Origin.TEST", "untrusted.onion"),
                self.settings_text.replace("second.test", "origin.test"),
                self.settings_text.replace("https ", "http "),
                self.settings_text.replace("127.0.0.1", "0.0.0.0"),
                self.settings_text.replace("gateway.test", "gateway.test auth basic new"),
                self.settings_text + "site x.test:443\npolicy replacement\n"):
            self.settings.write_text(text)
            self.invoke(3)
            self.assertFalse(self.dest_dir.exists())
        self.settings.write_text(self.settings_text)
        self.invoke(3, binary=Path("/bin/false"))
        self.assertFalse(self.dest_dir.exists())
        for item, data in (("gateway.auth", b"missing-colon"), ("root.der", b"bad"),
                           ("gateway.der", b"x" * 65537), ("origins.pem", b"bad")):
            path = self.source / item
            original = path.read_bytes()
            path.write_bytes(data)
            self.invoke(3)
            self.assertFalse(self.dest_dir.exists())
            path.write_bytes(original)


if __name__ == "__main__":
    unittest.main(verbosity=2)
