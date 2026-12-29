"""Opt-in OpenSSH distribution rehearsal with disposable keys and synthetic bytes."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


PRINCIPAL = "wayvex-release"
NAMESPACE = "wayvex-release-v1.0.0-x86_64-unknown-linux-gnu"
ARCHIVE = b"synthetic archive\x00\xff\n"


@unittest.skipUnless(__name__ == "__main__", "run this rehearsal explicitly")
class Distribution(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for key in ("signer", "other"):
            self.ssh("-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", key)
        self.allow("signer")
        self.signature = self.root / "archive.sig"
        signed = self.ssh("-Y", "sign", "-f", "signer", "-n", NAMESPACE, data=ARCHIVE)
        self.signature.write_bytes(signed.stdout)
        self.verify(True)

    def ssh(self, *args, data=b"", check=True):
        return subprocess.run(
            ["ssh-keygen", *args], cwd=self.root, env={"PATH": os.environ["PATH"]},
            input=data, capture_output=True, check=check, timeout=10,
        )

    def allow(self, key):
        public = (self.root / f"{key}.pub").read_text()
        (self.root / "allowed_signers").write_text(f"{PRINCIPAL} {public}")

    def verify(self, accepted, *, data=ARCHIVE, principal=PRINCIPAL, namespace=NAMESPACE):
        result = self.ssh("-Y", "verify", "-f", "allowed_signers", "-I", principal,
                          "-n", namespace, "-s", "archive.sig", data=data, check=False)
        self.assertGreaterEqual(result.returncode, 0)
        self.assertEqual(result.returncode == 0, accepted)

    def test_exact_bytes_and_release_identity(self):
        self.verify(False, data=ARCHIVE[:-1] + b"X")
        self.verify(False, principal="another-project")
        self.verify(False, namespace=NAMESPACE.replace("1.0.0", "1.0.1"))
        self.verify(False, namespace=NAMESPACE.replace("x86_64", "aarch64"))
        self.allow("other")
        self.verify(False)

    def test_corrupt_or_missing_signature(self):
        self.signature.write_bytes(b"invalid")
        self.verify(False)
        self.signature.unlink()
        self.verify(False)


if __name__ == "__main__":
    unittest.main()
