"""Bounded local verification of one E5 download in a private Linux directory."""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat

from prepare_client import SetupError, private_directory

LIMIT = 64 * 1024 * 1024
_CHUNK = 256 * 1024


class DownloadError(Exception):
    """Only a fixed stage may reach the caller."""


@dataclass(frozen=True, repr=False)
class Snapshot:
    sha256: str
    dev: int
    ino: int
    mode: int
    nlink: int
    uid: int
    gid: int
    size: int
    mtime_ns: int
    ctime_ns: int


def digest(value: str) -> str:
    if type(value) is not str or not re.fullmatch(r"[0-9A-Fa-f]{64}", value):
        raise DownloadError("digest")
    return value.lower()


def _stamp(info):
    # Reading can update atime. Keep metadata changes, including ctime.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _io(operation, *args, **kwargs):
    # Translate only filesystem errors. The caller's check must propagate.
    try:
        return operation(*args, **kwargs)
    except (OSError, SetupError, ValueError):
        raise DownloadError("output") from None


def _directory_stamp(root):
    return _stamp(private_directory(root).lstat())


@contextmanager
def _directory(root):
    # Pin every step without following links, retaining only the final fd.
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = _io(os.open, root.anchor, flags)
    try:
        for part in root.parts[1:]:
            previous = fd
            fd = _io(os.open, part, flags, dir_fd=previous)
            _io(os.close, previous)
        yield fd
    finally:
        _io(os.close, fd)


@contextmanager
def _regular(parent, name, original):
    # Pin the inode without opening a potential replacement device or FIFO.
    pin = _io(os.open, name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    try:
        if _stamp(_io(os.fstat, pin)) != original:
            raise DownloadError("output")
        fd = _io(os.open, f"/proc/self/fd/{pin}", os.O_RDONLY)
        try:
            yield fd
        finally:
            _io(os.close, fd)
    finally:
        _io(os.close, pin)


def _hash(fd, remaining, check):
    result = hashlib.sha256()
    while remaining:
        check()
        chunk = _io(os.read, fd, min(_CHUNK, remaining))
        if not chunk:
            raise DownloadError("length")
        result.update(chunk)
        remaining -= len(chunk)
    check()
    if _io(os.read, fd, 1):
        raise DownloadError("length")
    check()
    return result.hexdigest()


@dataclass(repr=False)
class Reservation:
    fd: int
    verified: tuple | None = None

    def confirm(self, snapshot: Snapshot):
        # Keep the stamp from content verification through the final close.
        current = _stamp(_io(os.fstat, self.fd))
        if Snapshot(snapshot.sha256, *current) != snapshot:
            raise DownloadError("output")
        self.verified = current


@contextmanager
def reserve(root: Path, check):
    """Retain the created inode and never sweep an unexpected file on rollback."""
    parent = _io(root.lstat)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
    pin = _io(os.open, root / "partial", flags, 0o600)
    released = None
    try:
        pending = Reservation(pin)
        yield pending
        if pending.verified is None or _stamp(_io(os.fstat, pin)) != pending.verified:
            raise DownloadError("output")
        released = pending.verified
        _io(os.close, pin)
        check()
        if (not os.path.samestat(parent, _io(private_directory, root).lstat())
                or _io(os.listdir, root) != ["file.bin"]
                or _stamp(_io(os.lstat, root / "file.bin")) != released):
            raise DownloadError("output")
        check()
    except BaseException:
        if os.path.samestat(parent, root.lstat()):
            for name in ("partial", "file.bin"):
                entry = root / name
                try:
                    info = entry.lstat()
                    # A closed descriptor no longer prevents inode reuse.
                    ours = (os.path.samestat(info, os.fstat(pin)) if released is None
                            else _stamp(info) == released)
                    if ours:
                        entry.unlink()
                except FileNotFoundError:
                    pass
        raise
    finally:
        if released is None:
            _io(os.close, pin)


def inspect_file(path: Path, size: int, check) -> Snapshot:
    if type(size) is not int or not 0 <= size <= LIMIT:
        raise DownloadError("length")
    if not isinstance(path, Path) or path.name in ("", "..") or not callable(check):
        raise DownloadError("output")
    root = _io(path.parent.absolute)
    directory = _io(_directory_stamp, root)
    with _directory(root) as parent:
        pinned = _io(os.fstat, parent)
        if (_stamp(pinned) != directory or stat.S_IMODE(pinned.st_mode) != 0o700
                or pinned.st_uid != os.geteuid()):
            raise DownloadError("output")
        info = _io(os.lstat, path.name, dir_fd=parent)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.geteuid() or info.st_nlink != 1):
            raise DownloadError("output")
        if info.st_size != size:
            raise DownloadError("length")
        original = _stamp(info)
        with _regular(parent, path.name, original) as fd:
            if _stamp(_io(os.fstat, fd)) != original:
                raise DownloadError("output")
            value = _hash(fd, size, check)
            if (_stamp(_io(os.fstat, fd)) != original
                    or _stamp(_io(os.lstat, path.name, dir_fd=parent)) != original
                    or _stamp(_io(os.fstat, parent)) != directory
                    or _io(_directory_stamp, root) != directory):
                raise DownloadError("output")
    # Recheck the name after closing the read and directory descriptors.
    if (_io(_directory_stamp, root) != directory
            or _stamp(_io(os.lstat, root / path.name)) != original):
        raise DownloadError("output")
    return Snapshot(value, *original)
