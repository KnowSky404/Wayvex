"""Private state and local input for the two-host helpers. No socket operations."""

from contextlib import contextmanager, suppress
import getpass
import hashlib
import os
from pathlib import Path
import re
import signal
import ssl
import sys
import warnings

import cryptography

from prepare_client import SetupError, private_directory, read_input, trusted_parents

ROOT = Path(__file__).resolve().parents[1]
STOP = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def host_check():
    if (sys.version_info < (3, 11) or sys.platform != "linux" or os.uname().machine != "x86_64"
            or not (os.confstr("CS_GNU_LIBC_VERSION") or "").startswith("glibc ")):
        raise SetupError("linux-x86-64-gnu-python-3.11")
    if os.getuid() == 0 or os.geteuid() != os.getuid() or os.getpid() == 1:
        raise SetupError("ordinary-user")
    if not ssl.HAS_TLSv1_3 or int(cryptography.__version__.split(".")[0]) < 43:
        raise SetupError("tls13-cryptography-43")
    if not hasattr(os, "memfd_create") or not Path("/proc/self/fd").is_dir():
        raise SetupError("memfd-procfs")


def local_answers(*prompts):
    """Read short ASCII fields without echo, or from an anonymous pipe."""
    if sys.stdin.isatty():
        with warnings.catch_warnings():
            # Never accept the echoing fallback if terminal protection fails.
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                values = [getpass.getpass(prompt + " > ") for prompt in prompts]
            except getpass.GetPassWarning:
                raise SetupError("private-terminal") from None
    else:
        if not os.readlink("/proc/self/fd/0").startswith("pipe:["):
            raise SetupError("private-terminal")
        lines = sys.stdin.buffer.read(65 * len(prompts) + 1).split(b"\n")
        if len(lines) != len(prompts) + 1 or lines[-1]:
            raise SetupError("input")
        values = [item.decode("ascii") for item in lines[:-1]]
    if any(not re.fullmatch(r"[!-~]{1,64}", item) for item in values):
        raise SetupError("input")
    return values


def sha(data):
    return hashlib.sha256(data).hexdigest()


def outside(path):
    """Validate a new or existing location before accessing any contents."""
    path = trusted_parents(path)
    if (path.anchor != "/" or not path.name or ".git" in path.parts
            or path == ROOT or ROOT in path.parents):
        raise SetupError("state-location")
    for parent in path.parents:
        # The shared system temp root itself is not an operator checkout.
        if parent == Path("/tmp"):
            continue
        try:
            (parent / ".git").lstat()
        except FileNotFoundError:
            continue
        raise SetupError("state-location")
    return path


@contextmanager
def deferred_stop():
    """Keep creation and registration together for handled interruptions."""
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, STOP)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def exclusive(path, data, created):
    """Never replace a previous file. Remember only inodes we created."""
    with deferred_stop():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        # Keep it open until commit or cleanup, so an unlinked inode cannot be reused.
        created[path] = fd
    os.fchmod(fd, 0o600)
    if os.write(fd, data) != len(data):
        raise SetupError("state-write")
    os.fsync(fd)
    if read_input(path, len(data)) != data:
        raise SetupError("state-write")


def create_state(path, files):
    """Use only on a trusted exclusive host. The caller supplies fixed file names."""
    root = outside(path)
    identity = None
    created = {}
    try:
        with deferred_stop():
            root.mkdir(mode=0o700)
            identity = root.lstat()
        private_directory(root)
        for name, data in files.items():
            exclusive(root / name, data, created)
        sync_directory(root)
        if not os.path.samestat(root.lstat(), identity):
            raise SetupError("state-changed")
        for entry, fd in created.items():
            data = files[entry.name]
            if not os.path.samestat(entry.lstat(), os.fstat(fd)) or read_input(entry, len(data)) != data:
                raise SetupError("state-changed")
        return root
    except BaseException:
        with deferred_stop():
            # A hard stop can leave partial state. Refuse reuse or recursive removal.
            if identity and os.path.samestat(root.lstat(), identity):
                for entry, fd in created.items():
                    with suppress(OSError):
                        if os.path.samestat(entry.lstat(), os.fstat(fd)):
                            entry.unlink()
                with suppress(OSError):
                    root.rmdir()
        raise
    finally:
        with deferred_stop():
            for fd in created.values():
                os.close(fd)


def cli(action, argv):
    """Map all private errors, including uncaught library errors, to fixed stages."""
    os.umask(0o077)
    for sig in STOP:
        signal.signal(sig, signal.default_int_handler)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            return action(argv)
    except KeyboardInterrupt:
        print("HOLD stage=interrupted", file=sys.stderr)
        return 130
    except SetupError as error:
        print(f"HOLD stage={error}", file=sys.stderr)
    except FileExistsError:
        print("HOLD stage=already-exists", file=sys.stderr)
    except Exception:
        print("HOLD stage=files-or-validation", file=sys.stderr)
    return 3
