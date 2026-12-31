"""Offline NET-F origin identity and handoff. No permissions or file operations."""

from base64 import b64decode, b64encode
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from hmac import compare_digest
from ipaddress import IPv4Address, IPv4Network
import re

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.utils import CryptographyDeprecationWarning

MAX_TRANSFER = 2048
BODY_SIZE = 65536

# Match src/config/pilot.rs explicitly. Python's is_private includes non-RFC1918
# addresses and the special-purpose classifications vary by Python version.
_PRIVATE = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_EXCLUDED = tuple(map(IPv4Network, (
    "0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "168.63.129.16/32", "169.254.0.0/16",
    "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
    "192.88.99.0/24", "192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/3",
)))
_NAME = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Wayvex trial origin")])
_BACKDATE = timedelta(minutes=5)
_LIFETIME = timedelta(days=1)
_INVALID = (ValueError, TypeError, OverflowError, UnsupportedAlgorithm, InvalidSignature,
            x509.DuplicateExtension, x509.InvalidVersion, x509.UnsupportedGeneralNameType,
            CryptographyDeprecationWarning)


def _address(scope, value):
    if type(value) is not str or len(value) > 15:
        raise ValueError("address")
    try:
        ip = IPv4Address(value)
    except ValueError:
        raise ValueError("address") from None
    if (str(ip) != value or any(ip in net for net in _EXCLUDED)
            or scope != ("private" if any(ip in net for net in _PRIVATE) else "public")):
        raise ValueError("address")
    return ip


def _origin(scope, origin, client):
    if (scope, origin, client) == ("loopback", "127.0.0.1", "127.0.0.1"):
        return IPv4Address(origin)
    if origin == client:
        raise ValueError("address")
    _address(scope, client)
    return _address(scope, origin)


def _extensions(ip, key):
    usage = x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=False,
        crl_sign=False, encipher_only=False, decipher_only=False,
    )
    return (
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (usage, True),
        (x509.ExtendedKeyUsage([x509.OID_SERVER_AUTH]), False),
        (x509.SubjectAlternativeName([x509.IPAddress(ip)]), False),
        (x509.SubjectKeyIdentifier.from_public_key(key), False),
        (x509.AuthorityKeyIdentifier.from_issuer_public_key(key), False),
    )


def _now():
    return datetime.now(timezone.utc)


def _check_time(cert):
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    if not start <= _now() < end or end - start > _LIFETIME + _BACKDATE:
        raise ValueError("validity")


def _certificate(der, ip):
    try:
        if type(der) is not bytes or len(der) > MAX_TRANSFER:
            raise ValueError
        cert = x509.load_der_x509_certificate(der)
        key = cert.public_key()
        if (cert.public_bytes(serialization.Encoding.DER) != der
                or cert.version != x509.Version.v3 or not 0 < cert.serial_number < 2**159
                or cert.issuer != _NAME or cert.subject != _NAME
                or not isinstance(key, ec.EllipticCurvePublicKey)
                or not isinstance(key.curve, ec.SECP256R1)
                or cert.signature_algorithm_oid != x509.SignatureAlgorithmOID.ECDSA_WITH_SHA256
                or tuple((ext.value, ext.critical) for ext in cert.extensions) != _extensions(ip, key)):
            raise ValueError
        cert.verify_directly_issued_by(cert)
    except _INVALID:
        raise ValueError("certificate") from None
    _check_time(cert)
    return cert


@dataclass(frozen=True, repr=False, slots=True)
class Material:
    scope: str
    origin: str
    client: str
    der: bytes
    _cert: x509.Certificate = field(init=False, compare=False)

    def __post_init__(self):
        ip = _origin(self.scope, self.origin, self.client)
        object.__setattr__(self, "_cert", _certificate(self.der, ip))

    @property
    def leaf_pem(self) -> bytes:
        return self._cert.public_bytes(serialization.Encoding.PEM)

    @property
    def pin(self) -> str:
        spki = self._cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return "sha256//" + b64encode(sha256(spki).digest()).decode("ascii")

    @property
    def body(self) -> bytes:
        return (sha256(self.der).hexdigest()[:63] + "\n").encode("ascii") * (BODY_SIZE // 64)

    @property
    def sha(self) -> str:
        return sha256(self.body).hexdigest()

    @property
    def expiry(self) -> float:
        return self._cert.not_valid_after_utc.timestamp()

    def encode(self) -> bytes:
        if self.scope == "loopback":
            raise ValueError("scope")
        _check_time(self._cert)
        leaf = b64encode(self.der).decode("ascii")
        data = (f"version 1\nscope {self.scope}\norigin {self.origin}\nclient {self.client}\n"
                f"bytes {BODY_SIZE}\nsha256 {self.sha}\nleaf {leaf}\n").encode("ascii")
        if len(data) > MAX_TRANSFER:
            raise ValueError("transfer")
        return data


def _pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _issue(scope, origin, client):
    ip = _origin(scope, origin, client)
    now = _now()
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key()
    builder = (x509.CertificateBuilder().subject_name(_NAME).issuer_name(_NAME)
               .public_key(public).serial_number(x509.random_serial_number())
               .not_valid_before(now - _BACKDATE).not_valid_after(now + _LIFETIME))
    for extension, critical in _extensions(ip, public):
        builder = builder.add_extension(extension, critical)
    cert = builder.sign(key, hashes.SHA256())
    return Material(scope, origin, client, cert.public_bytes(serialization.Encoding.DER)), _pem(key)


def issue(scope: str, origin: str, client: str) -> tuple[Material, bytes]:
    if scope not in ("private", "public"):
        raise ValueError("scope")
    return _issue(scope, origin, client)


def fixture() -> tuple[Material, bytes]:
    return _issue("loopback", "127.0.0.1", "127.0.0.1")


def verify_key(material: Material, key: bytes) -> None:
    if not isinstance(material, Material):
        raise ValueError("key")
    _check_time(material._cert)
    try:
        if type(key) is not bytes or not 0 < len(key) <= 512:
            raise ValueError
        private = serialization.load_pem_private_key(key, None)
        if not isinstance(private, ec.EllipticCurvePrivateKey) or not isinstance(private.curve, ec.SECP256R1):
            raise ValueError
        public = material._cert.public_key()
        if not compare_digest(key, _pem(private)) or private.public_key() != public:
            raise ValueError
        # Confirm possession independently of the public point embedded in PKCS#8.
        algorithm = ec.ECDSA(hashes.SHA256())
        public.verify(private.sign(material.der, algorithm), material.der, algorithm)
    except _INVALID:
        raise ValueError("key") from None


def decode(data: bytes, expected: str) -> Material:
    if (type(data) is not bytes or not 0 < len(data) <= MAX_TRANSFER
            or type(expected) is not str or sha256(data).hexdigest() != expected):
        raise ValueError("transfer-digest")
    match = re.fullmatch(rb"version 1\nscope (private|public)\norigin ([0-9.]{7,15})\n"
                         rb"client ([0-9.]{7,15})\nbytes [0-9]+\nsha256 [0-9a-f]{64}\n"
                         rb"leaf ([A-Za-z0-9+/]+={0,2})\n", data)
    if not match:
        raise ValueError("transfer")
    try:
        der = b64decode(match[4], validate=True)
    except ValueError:
        raise ValueError("transfer") from None
    material = Material(match[1].decode(), match[2].decode(), match[3].decode(), der)
    # Recompute the payload digest and reject even noncanonical padding bits.
    if material.encode() != data:
        raise ValueError("transfer")
    return material
