"""Offline checks for the Linux client fixtures. Never print tool output."""

import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys

import check_prerequisites

ROOT = Path(__file__).resolve().parents[1]
CLIENT_PATH = "/usr/local/bin:/usr/bin:/bin"
_CLIENT = {"PATH": CLIENT_PATH, "LC_ALL": "C",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


def _output(*args, data=b"", build=False):
    env = dict(os.environ, RUSTUP_AUTO_INSTALL="0", CARGO_NET_OFFLINE="true") if build else _CLIENT
    try:
        return subprocess.check_output(args, input=data, stderr=subprocess.DEVNULL,
                                       timeout=5, cwd=ROOT if build else "/", env=env)
    except (OSError, subprocess.SubprocessError):
        return b""


def _base():
    # The shared checker looks up its tools through PATH. Restore the build
    # path before returning any result, including on an interrupted probe.
    previous = os.environ.get("PATH")
    try:
        os.environ["PATH"] = CLIENT_PATH
        return list(check_prerequisites.missing())
    finally:
        if previous is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = previous


def _channel():
    try:
        import tomllib
        pin = tomllib.loads((ROOT / "rust-toolchain.toml").read_text("utf-8"))["toolchain"]["channel"]
        if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", pin):
            return pin
    except (ImportError, OSError, KeyError, TypeError, ValueError):
        pass
    return None


def _shim(path):
    # Older rustup proxies can provision a missing toolchain on -vV.
    # Check both symlinks and hard links without executing any proxy.
    if path.resolve().name == "rustup":
        return True
    candidates = {path.with_name("rustup"), path.resolve().with_name("rustup")}
    command = shutil.which("rustup")
    if command:
        candidates.add(Path(command))
    return any(other.exists() and path.samefile(other) for other in candidates)


def native_tools():
    pin = _channel()
    if not pin:
        return None
    names = ("rustc", "cargo")
    paths = [Path(found).absolute() for tool in names if (found := shutil.which(tool))]
    if len(paths) != 2 or any(_shim(path) for path in paths):
        home = os.environ.get("RUSTUP_HOME")
        if not home and os.environ.get("HOME"):
            home = os.path.join(os.environ["HOME"], ".rustup")
        if not home or not os.path.isabs(home):
            return None
        folder = Path(home) / "toolchains" / f"{pin}-x86_64-unknown-linux-gnu" / "bin"
        paths = [folder / name for name in names]
        if any(not p.is_file() or not os.access(p, os.X_OK) or _shim(p) for p in paths):
            return None
    return tuple(str(path.resolve()) for path in paths)


def _rust_ready():
    paths = native_tools()
    if not paths:
        return False
    pin = _channel()
    required = {f"release: {pin}".encode(), b"host: x86_64-unknown-linux-gnu"}
    return all(required.issubset(_output(tool, "-vV", build=True).splitlines())
               for tool in paths)


def _pidfd_ready():
    try:
        fd = os.pidfd_open(os.getpid())
        try:
            signal.pidfd_send_signal(fd, 0)
            # The kernel must recognize P_PIDFD and reject us as a non-child.
            try:
                os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                return True
        finally:
            os.close(fd)
    except (AttributeError, OSError, ValueError):
        return False
    return False


def _git_ready():
    flags = ["git", "--no-lazy-fetch"]
    config = _output(*flags, "help", "--config").splitlines()
    path = _output(*flags, "--exec-path").strip()
    helper = os.path.join(path, b"git-remote-https")
    return (b"http.maxRetries" in config and b"http.proxySSLCAInfo" in config
            and os.path.isabs(path) and os.path.isfile(helper) and os.access(helper, os.X_OK))


# The suites disable Python user packages. Check their actual interpreter,
# issuing the fixture in memory and returning only the public leaf.
_CERTIFICATE = """
import sys
sys.path.insert(0, sys.argv[1])
from cryptography import x509
from client_identity import listener_identity
leaf = listener_identity()["local.der"]
cert = x509.load_der_x509_certificate(leaf)
if cert.not_valid_after_utc > cert.not_valid_before_utc:
    sys.stdout.buffer.write(leaf)
"""


def _certificates():
    leaf = _output(sys.executable, "-I", "-B", "-W", "error", "-c", _CERTIFICATE, ROOT / "proxy")
    if not leaf:
        yield "Python cryptography with P-256 and UTC certificate dates"
        return
    trusted = _output("openssl", "x509", "-inform", "DER", "-trustout", "-addtrust", "serverAuth",
                      data=leaf)
    if not trusted.startswith(b"-----BEGIN TRUSTED CERTIFICATE-----"):
        yield "OpenSSL x509 with -trustout and -addtrust"


def missing(*, git=True):
    if (sys.platform != "linux" or os.uname().machine != "x86_64"
            or "CS_GNU_LIBC_VERSION" not in os.confstr_names
            or not (os.confstr("CS_GNU_LIBC_VERSION") or "").startswith("glibc ")):
        yield "Linux x86-64 GNU"
        return
    if sys.version_info < (3, 11):
        yield "Python 3.11+"
        return
    if signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN:
        yield "waitable child processes (SIGCHLD)"
        return
    yield from _base()
    yield from _certificates()
    if not _pidfd_ready():
        yield "Linux pidfd_open, pidfd_send_signal and waitid(P_PIDFD)"
    python = [sys.executable, "-I", "-B", "-S", "-c"]
    # Only a fresh interpreter may acquire the subreaper role.
    probe = "import ctypes; print(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0))"
    if _output(*python, probe) != b"0\n":
        yield "Linux child subreaper support"
    trace = ("from pathlib import Path; status = Path('/proc/self/status').read_text(); "
             "print(int(status.split('TracerPid:')[1].split()[0]) > 0)")
    if _output("strace", "-f", "-qq", "--kill-on-exit", "-e", "trace=socket,connect",
               *python, trace) != b"True\n":
        yield "strace permission for owned children"
    options = {b"--proxy-basic", b"--proxy-cacert", b"--socks5-basic", b"--socks5-hostname"}
    if not ({b"https", b"HTTPS-proxy"}.issubset(_output("curl", "-q", "--version").split())
            and options.issubset(_output("curl", "-q", "--help", "all").split())):
        yield "system curl with HTTPS proxy CA and SOCKS5h authentication"
    if git and not _git_ready():
        yield "system Git with HTTPS, --no-lazy-fetch, http.maxRetries and http.proxySSLCAInfo"
    if not all(_output(tool, "--version", build=True) for tool in ("cc", "ar", "ld")):
        yield "native C compiler, archiver and linker (cc, ar, ld)"
    if not _rust_ready():
        yield "rustc and cargo matching rust-toolchain.toml (x86_64-unknown-linux-gnu)"


if __name__ == "__main__":
    if sys.argv[1:] not in (["daily"], ["tcp"]):
        sys.exit(2)
    print(json.dumps(list(missing(git=sys.argv[1] == "daily"))))
