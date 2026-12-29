"""Screen the isolated acceptance host without starting the proxy or opening sockets."""

import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys


def supports(command, marker):
    try:
        output = subprocess.check_output(command, stderr=subprocess.DEVNULL, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return marker in output.split()


def missing():
    if sys.version_info < (3, 11):
        yield "Python 3.11+"
    try:
        import ssl
        if not ssl.HAS_TLSv1_3:
            yield "Python TLS 1.3"
    except ImportError:
        yield "Python ssl"
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        if not hasattr(x509, "OID_SERVER_AUTH") or not hasattr(ec, "SECP256R1"):
            yield "Python cryptography with server authentication and P-256 support"
    except ImportError:
        yield "Python cryptography with X.509 and EC support"
    if not socket.has_ipv6:
        yield "Python IPv6 support"
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        yield "Python pidfd support"
    if not Path("/proc/self/status").is_file() or not Path("/proc/self/fd").is_dir():
        yield "Linux procfs"
    if not shutil.which("sha256sum"):
        yield "sha256sum"
    if not supports(["nm", "--version"], b"GNU"):
        yield "GNU nm"
    if not supports(["curl", "-q", "--version"], b"HTTPS-proxy"):
        yield "curl with HTTPS proxy support"
    if not supports(["strace", "--help"], b"--kill-on-exit"):
        yield "strace with --kill-on-exit"


if __name__ == "__main__":
    failures = list(missing())
    for requirement in failures:
        print(f"Missing or unsupported: {requirement}", file=sys.stderr)
    sys.exit(bool(failures))
