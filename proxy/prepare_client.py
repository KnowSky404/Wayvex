"""Prepare a private pilot 4 profile offline. See CLIENTS.md for inputs and scope."""

import base64
from dataclasses import dataclass
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import warnings

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.utils import CryptographyDeprecationWarning

from client_identity import listener_identity

SAFE_PATH = re.compile(r"/[A-Za-z0-9_./-]+")
MAX_BUNDLE = 4 * 1024 * 1024


class SetupError(Exception):
    """Fixed stage only. Never include paths or material in diagnostics."""


@dataclass(frozen=True, repr=False)
class Profile:
    root: Path
    listener: str
    protocol: str
    sites: tuple[str, ...]

    def report(self):
        count = len(self.sites)
        method = "connect" if self.protocol == "https" else "socks5"
        return (f"sites={count} allowed={count} protocol={method} "
                "decision=https dns=delegated runtime=unknown")


def trusted_parents(path):
    """Check every ancestor without requiring the final directory to exist."""
    path = path.absolute()
    if ".." in path.parts or not SAFE_PATH.fullmatch(str(path)):
        raise SetupError("directory")
    # User namespaces may map the owner of the system root to a different
    # uid. Trust that mapping only on these actual system ancestors.
    root_owner = Path("/").stat().st_uid
    for parent in reversed(path.parents):
        info = parent.lstat()
        system = str(parent) in ("/", "/tmp", "/home") and info.st_uid == root_owner
        if not system and info.st_uid not in (0, os.geteuid()):
            raise SetupError("parent-owner")
        sticky_tmp = str(parent) == "/tmp" and info.st_mode & stat.S_ISVTX
        if not stat.S_ISDIR(info.st_mode) or (info.st_mode & 0o022 and not sticky_tmp):
            raise SetupError("parent")
    return path


def private_directory(path):
    """Require a trusted private tree. Do not follow any directory links."""
    path = trusted_parents(path)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise SetupError("directory")
    return path


def new_directory(path):
    parent = private_directory(path.absolute().parent)
    if path.name in ("", ".", "..") or not re.fullmatch(r"[A-Za-z0-9_.-]+", path.name):
        raise SetupError("destination")
    dest = parent / path.name
    dest.mkdir(mode=0o700)
    return dest


def read_input(path, limit):
    # Do not open devices or block on a FIFO, even if the file changes at open.
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise SetupError("input-file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not os.path.samestat(info, before) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)
                or not 1 <= info.st_size <= limit):
            raise SetupError("input-permissions-or-size")
        data = stream.read(info.st_size + 1)
        if len(data) != info.st_size:
            raise SetupError("input-changed")
    return data


def write_private(path, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)


def settings(data, destination):
    # Only literal tokens can enter a policy or a client configuration.
    # The pilot loader validates all addresses, scopes and site names again.
    rows = data.decode("ascii").removesuffix("\n").split("\n")
    if not 3 <= len(rows) <= 34:
        raise SetupError("settings")
    bind = re.fullmatch(r"listen (https|socks5) (127\.0\.0\.1:([1-9][0-9]{0,4}))", rows[0])
    upstream = re.fullmatch(r"upstream https (loopback|private|public) "
                            r"[0-9.]+:[0-9]{1,5} [a-zA-Z0-9.:-]+", rows[1])
    if not bind or not 1024 <= int(bind[3]) <= 65535 or not upstream:
        raise SetupError("listener-or-gateway")
    names = []
    for item in rows[2:]:
        site = re.fullmatch(r"site ([A-Za-z0-9.-]{1,253}):443", item)
        if not site or site[1].lower() in names:
            raise SetupError("sites")
        names.append(site[1].lower())
    return Profile(destination, bind[2], bind[1], tuple(names)), rows[1]


def policy(sites):
    rows = ["wayvex 1 100 10", "candidate gateway route 100 up", "candidate block reject",
            "group yes gateway", "group no block"]
    rows.extend(f"rule site{i} host {name} yes" for i, name in enumerate(sites))
    return ("\n".join(rows) + "\ndefault no\n").encode("ascii")


def client_files(profile, upstream):
    path, listener = profile.root, profile.listener
    # Generate URL-safe values locally. The upstream pair never enters these settings.
    pair = secrets.token_hex(16) + ":" + secrets.token_hex(32)
    https = profile.protocol == "https"
    scheme = "https" if https else "socks5h"
    bind = (f"listen https {listener} local.key local.der auth basic client.auth" if https else
            f"listen socks5 {listener} auth rfc1929 client.auth")
    config = (f"pilot 4\n{bind}\n{upstream} pin=gateway.der root.der auth basic gateway.auth\n"
              + "".join(f"site {host}:443\n" for host in profile.sites) + "policy policy.wvx\n")
    curl = [f'proxy = "{scheme}://{listener}"', f'proxy-user = "{pair}"', 'noproxy = ""',
            'proto = "=https"', "http1.1", "globoff", "no-location", "retry = 0", "fail", "silent",
            "connect-timeout = 6", "max-time = 270", f'cacert = "{path}/origins.pem"',
            f'capath = "{path}/empty"']
    git = ["[credential]", "\thelper =", "\tinteractive = false", "[http]",
           f"\tproxy = {scheme}://{pair}@{listener}", "\tversion = HTTP/1.1",
           "\tfollowRedirects = false", "\tmaxRetries = 0", "\tsslVerify = true",
           f"\tsslCAInfo = {path}/origins.pem", f"\tsslCAPath = {path}/empty"]
    if https:
        curl.extend(["proxy-basic", f'proxy-cacert = "{path}/listener-ca.pem"',
                     f'proxy-capath = "{path}/empty"'])
        git.extend(["\tproxyAuthMethod = basic",
                    f"\tproxySSLCAInfo = {path}/listener-ca.pem"])
    else:
        curl.append("socks5-basic")
    return {"pilot.conf": config.encode("ascii"), "client.auth": pair.encode("ascii"),
            "policy.wvx": policy(profile.sites), "curl.conf": ("\n".join(curl) + "\n").encode("ascii"),
            "git.conf": ("\n".join(git) + "\n").encode("ascii")}


def check_files(binary, profile):
    for command, expected in (("pilot-check", "valid pilot configuration"),
                              ("pilot-inspect", profile.report())):
        result = subprocess.run([binary, command, profile.root / "pilot.conf"],
                                stdin=subprocess.DEVNULL, capture_output=True, env={},
                                cwd=profile.root, timeout=5)
        if result.returncode or result.stderr or result.stdout != (expected + "\n").encode("ascii"):
            raise SetupError(command)


def public_key(der):
    # Some system bundles contain older roots issued with zero serials.
    # A future parser that rejects a certificate fails this check closed.
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message=".*serial number.*",
                                category=CryptographyDeprecationWarning)
        certificate = x509.load_der_x509_certificate(der)
    return certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def check_origin_trust(material):
    # OpenSSL CAfile and cadata can recognize different PEM labels. Parse
    # every input block ourselves and export only the checked certificates.
    excluded = {public_key(material[name]) for name in ("root.der", "gateway.der")}
    trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    certificates = []
    block = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)"
                       rb"\r?\n-----END CERTIFICATE-----(?:\r?\n|\Z)")
    bundle = material["origins.pem"].strip(b" \t\r\n")
    offset = 0
    while offset < len(bundle):
        match = block.match(bundle, offset)
        if not match:
            raise SetupError("origin-trust")
        der = base64.b64decode(b"".join(match[1].splitlines()), validate=True)
        if public_key(der) in excluded:
            raise SetupError("shared-trust")
        trust.load_verify_locations(cadata=der)
        certificates.append(der)
        offset = re.compile(rb"[ \t\r\n]*").match(bundle, match.end()).end()
    if not certificates or not set(certificates).issubset(trust.get_ca_certs(binary_form=True)):
        raise SetupError("origin-trust")
    # A fresh context may already have platform roots. Never export those.
    return "".join(ssl.DER_cert_to_PEM_cert(der) for der in certificates).encode("ascii")


def prepare(binary: Path, source: Path, destination: Path) -> Profile:
    """Leave a new profile only after both socket-free checks succeed."""
    binary = binary.resolve(strict=True)
    source = private_directory(source)
    data = read_input(source / "settings", 16384)
    material = {name: read_input(source / name, limit) for name, limit in (
        ("gateway.auth", 512), ("gateway.der", 65536), ("root.der", 65536),
        ("origins.pem", MAX_BUNDLE))}
    material["origins.pem"] = check_origin_trust(material)
    root = new_directory(destination)
    created = root.lstat()
    try:
        private_directory(root)
        profile, upstream = settings(data, root)
        material.update(client_files(profile, upstream))
        if profile.protocol == "https":
            material.update(listener_identity())
        (root / "empty").mkdir(mode=0o700)
        for name, content in material.items():
            write_private(root / name, content)
        check_files(binary, profile)
        if not os.path.samestat(created, root.lstat()):
            raise SetupError("output-changed")
        return profile
    except BaseException:
        # Only remove the new child opened exclusively by this invocation.
        if os.path.samestat(created, root.lstat()):
            shutil.rmtree(root)
        raise


def main(argv):
    if len(argv) != 3:
        print("Usage: prepare_client.py PILOT INPUT NEW_PROFILE", file=sys.stderr)
        return 2
    try:
        profile = prepare(*(Path(arg) for arg in argv))
    except KeyboardInterrupt:
        print("profile creation interrupted", file=sys.stderr)
        return 130
    except SetupError as error:
        print(f"profile rejected stage={error}", file=sys.stderr)
        return 3
    except (OSError, ValueError, UnsupportedAlgorithm, subprocess.SubprocessError):
        print("profile rejected stage=files-or-validation", file=sys.stderr)
        return 3
    print(profile.report())
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    sys.exit(main(sys.argv[1:]))
