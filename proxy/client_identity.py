"""Issue a fresh HTTPS listener identity without exporting the signing key."""

from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def listener_identity() -> dict[str, bytes]:
    now = datetime.now(timezone.utc)
    signer = ec.generate_private_key(ec.SECP256R1())
    listener = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Wayvex listener CA")])
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Wayvex listener")])
    authority = x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key())

    def issue(name, public_key, *, ca):
        usage = x509.KeyUsage(
            digital_signature=not ca, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=ca,
            crl_sign=False, encipher_only=False, decipher_only=False,
        )
        constraints = x509.BasicConstraints(ca=ca, path_length=0 if ca else None)
        identifier = x509.SubjectKeyIdentifier.from_public_key(public_key)
        builder = (x509.CertificateBuilder()
                   .subject_name(name).issuer_name(issuer).public_key(public_key)
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=5))
                   .not_valid_after(now + timedelta(days=7))
                   .add_extension(constraints, critical=True)
                   .add_extension(usage, critical=True)
                   .add_extension(x509.ExtendedKeyUsage([x509.OID_SERVER_AUTH]), critical=False)
                   .add_extension(identifier, critical=False)
                   .add_extension(authority, critical=False))
        if not ca:
            san = x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))])
            builder = builder.add_extension(san, critical=False)
        return builder.sign(signer, hashes.SHA256())

    root = issue(issuer, signer.public_key(), ca=True)
    leaf = issue(subject, listener.public_key(), ca=False)
    return {
        "local.key": listener.private_bytes(serialization.Encoding.DER,
                                            serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()),
        "local.der": leaf.public_bytes(serialization.Encoding.DER),
        "listener-ca.pem": root.public_bytes(serialization.Encoding.PEM),
    }
