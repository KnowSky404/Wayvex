"""Synthetic, in-memory tests for the NET-F handoff and origin key."""

from base64 import b64encode
from datetime import timedelta
from hashlib import sha256
from ipaddress import IPv4Address
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import trial_material as trial


def transfer(der):
    # Recompute the file digest even for bad certificates to test identity
    # validation independently of both integrity checks.
    body = (sha256(der).hexdigest()[:63] + "\n").encode() * 1024
    return (b"version 1\nscope private\norigin 10.0.0.1\nclient 10.0.0.2\nbytes 65536\nsha256 "
            + sha256(body).hexdigest().encode() + b"\nleaf " + b64encode(der) + b"\n")


def checked(data):
    return trial.decode(data, sha256(data).hexdigest())


class TrialMaterial(unittest.TestCase):
    def setUp(self):
        self.material, self.key = trial.issue("private", "10.0.0.1", "10.0.0.2")
        self.cert = x509.load_der_x509_certificate(self.material.der)
        self.data = self.material.encode()

    def test_exact_public_handoff_and_dedicated_key(self):
        item = checked(self.data)
        self.assertEqual(item, self.material)
        self.assertTrue(self.data == transfer(item.der))
        self.assertLessEqual(len(self.data), 2048)
        self.assertEqual(len(item.body), 65536)
        self.assertEqual(item.sha, sha256(item.body).hexdigest())
        self.assertNotIn(item.origin, repr(item))
        self.assertNotIn(item.client, repr(item))
        self.assertTrue(self.key.startswith(b"-----BEGIN PRIVATE KEY-----\n"))
        self.assertIsNone(trial.verify_key(item, self.key))
        self.assertEqual(x509.load_pem_x509_certificate(item.leaf_pem), self.cert)
        key = serialization.load_pem_private_key(self.key, None).public_key()
        spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(item.pin, "sha256//" + b64encode(sha256(spki).digest()).decode())
        self.assertEqual(item.expiry, self.cert.not_valid_after_utc.timestamp())
        self.cert.verify_directly_issued_by(self.cert)
        san = self.cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(list(san), [x509.IPAddress(IPv4Address(item.origin))])
        other, _ = trial.issue(item.scope, item.origin, item.client)
        self.assertNotEqual(item.pin, other.pin)
        self.assertNotEqual(item.sha, other.sha)

    def test_p3_boundaries_for_both_roles(self):
        for scope, a, b in (("private", "172.16.0.1", "172.31.255.254"),
                            ("private", "10.0.0.1", "192.168.0.1"),
                            ("public", "172.15.255.254", "172.32.0.1")):
            item, _ = trial.issue(scope, a, b)
            self.assertEqual(checked(item.encode()), item)
            for invalid in (a, "127.0.0.1", "172.32.0.1" if scope == "private" else "10.0.0.1",
                            "172.032.0.1", "10.1", "0x0a.1", "::ffff:10.0.0.1", "origin.test",
                            b"\x0a\0\0\1", "10.0.0.1:443", "10.0.0.1\n"):
                with self.assertRaisesRegex(ValueError, "^address$"):
                    trial.issue(scope, a, invalid)
                with self.assertRaisesRegex(ValueError, "^address$"):
                    trial.issue(scope, invalid, a)

    def test_public_excludes_every_p3_special_block(self):
        for ip in ("0.0.0.0", "0.255.255.255", "10.1.2.3", "100.64.0.0", "100.127.255.255",
                   "127.255.255.255", "168.63.129.16", "169.254.169.254", "172.16.0.1",
                   "192.0.0.9", "192.0.0.255", "192.0.2.1", "192.31.196.1", "192.52.193.1",
                   "192.88.99.2", "192.168.1.1", "192.175.48.1", "198.18.0.0", "198.19.255.255",
                   "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.255.255.255",
                   "240.0.0.0", "255.255.255.255"):
            with self.assertRaisesRegex(ValueError, "^address$"):
                trial.issue("public", ip, "172.32.0.1")
            with self.assertRaisesRegex(ValueError, "^address$"):
                trial.issue("public", "172.32.0.1", ip)

    def test_fixture_cannot_cross_handoff(self):
        local, key = trial.fixture()
        self.assertEqual((local.scope, local.origin, local.client), ("loopback", "127.0.0.1", "127.0.0.1"))
        trial.verify_key(local, key)
        with self.assertRaises(ValueError):
            local.encode()
        with self.assertRaises(ValueError):
            trial.issue("loopback", "127.0.0.1", "127.0.0.1")
        with self.assertRaises(ValueError):
            checked(transfer(local.der))
        with self.assertRaises(ValueError):
            checked(transfer(local.der).replace(b"private", b"loopback")
                    .replace(b"10.0.0.1", b"127.0.0.1").replace(b"10.0.0.2", b"127.0.0.1"))

    def test_digest_and_bound_precede_parsing(self):
        digest = sha256(self.data).hexdigest()
        with patch.object(x509, "load_der_x509_certificate") as parse:
            for expected in (digest + "\n", "0" * 64, digest.encode(), None):
                with self.assertRaisesRegex(ValueError, "^transfer-digest$"):
                    trial.decode(self.data, expected)
            with self.assertRaisesRegex(ValueError, "^transfer-digest$"):
                trial.decode(b"malformed", digest)
            with self.assertRaisesRegex(ValueError, "^transfer-digest$"):
                checked(b"x" * 2049)
            parse.assert_not_called()

    def test_framing_and_fields_with_updated_transfer_digest(self):
        for data in (self.data[:-1], self.data + b"\n", self.data.replace(b"\n", b"\r\n"),
                     b"version 1\n" + self.data, self.data + b"key hidden\n",
                     self.data.replace(b"version 1", b"version 2"),
                     self.data.replace(b"scope ", b"scope  "),
                     self.data.replace(b"private", b"public"),
                     self.data.replace(b"10.0.0.1", b"10.0.0.3"),
                     self.data.replace(b"10.0.0.2", b"10.0.0.1"),
                     self.data.replace(b"65536", b"65535"), self.data.replace(b"65536", b"065536"),
                     self.data.replace(self.material.sha.encode(), b"0" * 64),
                     self.data.replace(b"leaf ", b"leaf %"), self.data[:-1] + b"=\n",
                     self.data.replace(b"leaf ", b"leaf \xff"), transfer(self.key)):
            with self.assertRaises(ValueError):
                checked(data)

    def test_expiry_rechecked_for_export_and_use(self):
        for now in (self.cert.not_valid_before_utc - timedelta(seconds=1), self.cert.not_valid_after_utc):
            with patch.object(trial, "_now", return_value=now):
                with self.assertRaisesRegex(ValueError, "^validity$"):
                    checked(self.data)
                with self.assertRaises(ValueError):
                    self.material.encode()
                with self.assertRaises(ValueError):
                    trial.verify_key(self.material, self.key)

    def test_only_one_matching_canonical_pkcs8_key(self):
        _, other = trial.fixture()
        key = serialization.load_pem_private_key(self.key, None)
        legacy = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption())
        for bad in (other, legacy, b"", b"x" * 1024, self.key + b"\n", self.key + self.key,
                    self.key[:-1], self.key.replace(b"\n", b"\r\n"), self.material.leaf_pem):
            with self.assertRaisesRegex(ValueError, "^key$"):
                trial.verify_key(self.material, bad)

    def test_wrong_curve(self):
        key = ec.generate_private_key(ec.SECP384R1())
        cert = (x509.CertificateBuilder().subject_name(self.cert.subject).issuer_name(self.cert.issuer)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(self.cert.not_valid_before_utc).not_valid_after(self.cert.not_valid_after_utc))
        for extension, critical in trial._extensions(IPv4Address(self.material.origin), key.public_key()):
            cert = cert.add_extension(extension, critical)
        der = cert.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        with self.assertRaisesRegex(ValueError, "^certificate$"):
            checked(transfer(der))

    def test_invalid_signature_and_noncanonical_der(self):
        der = self.material.der
        for invalid in (der + b"\0", der[:-1], der[:-1] + bytes([der[-1] ^ 1])):
            with self.assertRaisesRegex(ValueError, "^certificate$"):
                checked(transfer(invalid))

    def test_signed_but_wrong_certificate_profile(self):
        key = serialization.load_pem_private_key(self.key, None)
        start = self.cert.not_valid_before_utc
        base = (x509.CertificateBuilder().subject_name(self.cert.subject).issuer_name(self.cert.issuer)
                .public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(start))
        extensions = [(ext.value, ext.critical) for ext in self.cert.extensions]

        def signed(fields, *, days=1, algorithm=hashes.SHA256()):
            builder = base.not_valid_after(start + timedelta(days=days))
            for value, critical in fields:
                builder = builder.add_extension(value, critical)
            return transfer(builder.sign(key, algorithm).public_bytes(serialization.Encoding.DER))

        checked(signed(extensions))
        extra = x509.DNSName("extra.test")
        for invalid in (signed(extensions, days=2), signed(extensions, algorithm=hashes.SHA384()),
                        signed(extensions[1:]), signed([(x509.BasicConstraints(True, None), True)] + extensions[1:]),
                        signed([(extensions[0][0], False)] + extensions[1:]),
                        signed(extensions[:1] + extensions[2:]),
                        signed(extensions[:2] + [(x509.ExtendedKeyUsage([x509.OID_CLIENT_AUTH]), False)]
                               + extensions[3:]),
                        signed(extensions[:3] + [(x509.SubjectAlternativeName([*extensions[3][0], extra]), False)]
                               + extensions[4:])):
            with self.assertRaises(ValueError):
                checked(invalid)


if __name__ == "__main__":
    unittest.main()
