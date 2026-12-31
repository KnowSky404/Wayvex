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
    return Snapshot(value, *original)
