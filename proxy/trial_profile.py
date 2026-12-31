"""NET-F offline checks on a trusted exclusive host. Keep the build tree quiescent."""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import secrets
import stat
import subprocess
import tempfile

from client_identity import listener_identity
from prepare_client import SetupError, private_directory, read_input, trusted_parents
from trial_material import Material
from trial_state import ROOT, deferred_stop, exclusive

PILOT = ROOT / "proxy/target/pilot/debug/wayvex"


def _executable():
    try:
        info = trusted_parents(PILOT).lstat()
    except FileNotFoundError:
        raise SetupError("pilot-build") from None
    # Cargo may hardlink the final executable into deps/. Only the operator
    # or root may own it. Holding an fd prevents path substitution, not writes.
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o6022 or not info.st_size or not os.access(PILOT, os.X_OK, follow_symlinks=False)):
        raise SetupError("pilot-file")
    return info


def _stamp(info):
    # Reading and executing a freshly built file can update atime.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def _digest(fd, original):
    def unchanged():
        if _stamp(_executable()) != _stamp(original) or _stamp(os.fstat(fd)) != _stamp(original):
            raise SetupError("pilot-changed")

    unchanged()
    with os.fdopen(fd, "rb", closefd=False) as stream:
        stream.seek(0)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    unchanged()
    return digest


@dataclass(frozen=True, repr=False)
class Pilot:
    fd: int
    digest: str
    _original: os.stat_result

    @property
    def path(self) -> str:
        return f"/proc/self/fd/{self.fd}"

    def check(self):
        if _digest(self.fd, self._original) != self.digest:
            raise SetupError("pilot-digest")


@contextmanager
def pilot(expected: str | None = None):
    """Omit expected only for trusted build preparation or a local rehearsal."""
    original = _executable()
    fd = None
    try:
        with deferred_stop():
            fd = os.open(PILOT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
        digest = _digest(fd, original)
        if expected is not None and expected != digest:
            raise SetupError("pilot-digest")
        yield Pilot(fd, digest, original)
    finally:
        if fd is not None:
            os.close(fd)


def ports(material: Material, origin_port=443) -> tuple[int, int]:
    """Use disjoint bands above Linux’s default ephemeral pool (32768–60999)."""
    if not isinstance(material, Material) or type(origin_port) is not int:
        raise SetupError("origin-endpoint")
    if material.scope == "loopback":
        if material.origin != "127.0.0.1" or not 1024 <= origin_port <= 65535:
            raise SetupError("origin-endpoint")
    elif material.scope not in ("private", "public") or origin_port != 443:
        raise SetupError("origin-endpoint")
    seed = hashlib.sha256(material.der).digest()

    def choose(base, word):
        offset = int.from_bytes(word, "big") % 2048
        if base + offset == origin_port:
            offset ^= 1
        return base + offset

    # Occupied ports (including on hosts with a custom range) still stop the run.
    return choose(61440, seed[:2]), choose(63488, seed[2:4])


@dataclass(frozen=True, repr=False)
class Profile:
    root: Path
    protocol: str
    port: int
    credential: bytes
    _directory: int
    _empty: int
    _files: tuple[tuple[Path, int, bytes], ...]

    def check(self):
        for directory, fd in ((self.root, self._directory), (self.root / "empty", self._empty)):
            if not os.path.samestat(private_directory(directory).lstat(), os.fstat(fd)):
                raise SetupError("profile-directory")
        expected = {path.name for path, _, _ in self._files} | {"empty"}
        if set(os.listdir(self._directory)) != expected or os.listdir(self._empty):
            raise SetupError("profile-contents")
        for path, fd, data in self._files:
            info = path.lstat()
            if (not os.path.samestat(info, os.fstat(fd)) or stat.S_IMODE(info.st_mode) != 0o600
                    or read_input(path, len(data)) != data):
                raise SetupError("profile-changed")


def _remove(path, fd, parent=None):
    # Use the original directory descriptor even if its name was replaced.
    try:
        info = os.stat(path, dir_fd=parent, follow_symlinks=False)
        if not os.path.samestat(info, os.fstat(fd)):
            raise SetupError("profile-cleanup")
        remove = os.rmdir if stat.S_ISDIR(info.st_mode) else os.unlink
        remove(path, dir_fd=parent)
    except OSError:
        raise SetupError("profile-cleanup") from None
    finally:
        os.close(fd)


def _directory(cleanup, path, parent=None):
    identity = os.stat(path, dir_fd=parent, follow_symlinks=False)
    try:
        fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    except OSError:
        if os.path.samestat(identity, os.stat(path, dir_fd=parent, follow_symlinks=False)):
            os.rmdir(path, dir_fd=parent)
        raise
    if not os.path.samestat(identity, os.fstat(fd)):
        os.close(fd)
        raise SetupError("profile-directory")
    cleanup.callback(_remove, path, fd, parent)
    return fd


@contextmanager
def _temporary(files, protocol, port):
    cleanup = ExitStack()
    created = {}
    try:
        with deferred_stop():
            root = Path(tempfile.mkdtemp(prefix="wv-pair-", dir="/tmp"))
            directory = _directory(cleanup, root)
            os.mkdir("empty", 0o700, dir_fd=directory)
            empty = _directory(cleanup, "empty", directory)
        private_directory(root)
        # Anchor the file operations to the pinned directory even if its
        # public /tmp name is moved. Profile.check also verifies that name.
        owned = Path(f"/proc/self/fd/{directory}")
        for name, data in files.items():
            exclusive(owned / name, data, created)
        entries = tuple((path, fd, files[path.name]) for path, fd in created.items())
        yield Profile(root, protocol, port, files["client.auth"], directory, empty, entries)
    finally:
        with deferred_stop():
            for path, fd in created.items():
                cleanup.callback(_remove, path.name, fd, directory)
            cleanup.close()


@contextmanager
def profile(pilot: Pilot, material: Material, protocol: str, *, origin_port=443):
    https, socks = ports(material, origin_port)
    files = {}
    if protocol == "https":
        port, method = https, "connect"
        files.update(listener_identity())
        listen = f"pilot 1\nlisten https 127.0.0.1:{port} local.key local.der auth basic"
    elif protocol == "socks5":
        port, method = socks, "socks5"
        listen = f"pilot 2\nlisten socks5 127.0.0.1:{port} auth rfc1929"
    else:
        raise SetupError("profile-protocol")
    files["pilot.conf"] = (f"{listen} client.auth\norigin {material.scope} {material.origin}:{origin_port}\n"
                           "policy policy.wvx\n").encode("ascii")
    files["policy.wvx"] = ("wayvex 1 100 10\ncandidate allow direct\ncandidate block reject\n"
                           f"group yes allow\ngroup no block\nrule exact ip {material.origin} yes\n"
                           "default no\n").encode("ascii")
    files["client.auth"] = f"{secrets.token_hex(16)}:{secrets.token_hex(32)}".encode("ascii")
    files["origin.pem"] = material.leaf_pem
    report = f"grant=1 protocol={method} decision=direct dns=off runtime=unknown\n".encode("ascii")
    with _temporary(files, protocol, port) as item:
        for command, output in (("pilot-check", b"valid pilot configuration\n"), ("pilot-inspect", report)):
            pilot.check()
            item.check()
            # Finish or time out this socket-free command before discarding
            # its working directory, even if stopped during child creation.
            with deferred_stop():
                result = subprocess.run([pilot.path, command, "pilot.conf"], pass_fds=(pilot.fd,),
                                        cwd=item.root, stdin=subprocess.DEVNULL, capture_output=True,
                                        env={}, timeout=5)
            if result.returncode or result.stderr or result.stdout != output:
                raise SetupError(command)
        pilot.check()
        item.check()
        yield item
