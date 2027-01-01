"""One supervised, read-only Linux client action. See CLIENTS.md for scope."""

from contextlib import contextmanager
import ctypes
from dataclasses import replace
import os
from pathlib import Path
import re
import resource
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

from cryptography.exceptions import UnsupportedAlgorithm

from client_download import LIMIT, DownloadError, digest, inspect_file, reserve
from prepare_client import (SetupError, new_directory, policy, prepare,
                            private_directory, read_input, write_private)

DEADLINE = 270
TEXT_LIMIT = 65536
PATH = "/usr/local/bin:/usr/bin:/bin"
OID = rb"(?:[0-9a-f]{40}|[0-9a-f]{64})"
GIT = ["git", "--no-replace-objects", "--no-lazy-fetch",
       "-c", "core.hooksPath=/dev/null", "-c", "core.logAllRefUpdates=false",
       "-c", "protocol.version=0", "-c", "transfer.bundleURI=false",
       "-c", "fetch.fsckObjects=true", "-c", "fetch.unpackLimit=1",
       "-c", "gc.auto=0", "-c", "maintenance.auto=false"]
PACK_ENTRY = re.compile(r"(?:tmp_(?:pack|idx|rev)_[A-Za-z0-9]{6}|"
                        r"pack-(?:[0-9a-f]{40}|[0-9a-f]{64})\.(?:pack|idx|rev))")
cancelled = False


class Rejected(Exception):
    """Only fixed stage names may reach the terminal."""


def cancel(*_):
    # Never interrupt creation of a process group or cleanup of an owned tree.
    global cancelled
    cancelled = True


def check(deadline, proxy=None):
    if cancelled:
        raise Rejected("interrupted")
    if time.monotonic() >= deadline:
        raise Rejected("deadline")
    if proxy is not None and proxy.poll() is not None:
        raise Rejected("listener")


def target(url):
    if len(url) > 2048:
        raise Rejected("url")
    match = re.fullmatch(r"https://([a-z0-9.-]{1,253})(?::443)?(/[A-Za-z0-9._~/-]*)?", url)
    if not match or any(part in (".", "..") for part in (match[2] or "").split("/")):
        raise Rejected("url")
    if "//" in (match[2] or ""):
        raise Rejected("url")
    # The pilot has to validate the same exact name in the site list.
    return match[1]


def checked_settings(profile, client):
    # Keep application settings in protected files. Missing Git configuration
    # must never become an implicit permission to connect directly.
    data = read_input(profile.root / f"{client}.conf", 65536)
    pair = read_input(profile.root / "client.auth", 512)
    scheme = "https" if profile.protocol == "https" else "socks5h"
    if client == "git":
        required = [f"\tproxy = {scheme}://{pair.decode('ascii')}@{profile.listener}".encode()]
    else:
        required = [f'proxy = "{scheme}://{profile.listener}"'.encode(),
                    b'proxy-user = "' + pair + b'"']
    if not all(line in data.splitlines() for line in required):
        raise Rejected("settings")
    return data


def restrict(binary, profile, name):
    if name not in profile.sites:
        raise Rejected("site")
    root = profile.root
    write_private(root / "only.wvx", policy((name,)))
    (root / "only.wvx").replace(root / "policy.wvx")
    expected = profile.report().replace(f"allowed={len(profile.sites)}", "allowed=1")
    result = subprocess.run([binary, "pilot-inspect", root / "pilot.conf"], cwd=root,
                            stdin=subprocess.DEVNULL, env={}, capture_output=True, timeout=5)
    if result.returncode or result.stderr or result.stdout != (expected + "\n").encode():
        raise Rejected("policy")


@contextmanager
def listener(binary, profile, deadline):
    check(deadline)
    proxy = subprocess.Popen([binary, "pilot-serve", profile.root / "pilot.conf"],
                             cwd=profile.root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, env={}, start_new_session=True)
    try:
        ready_by = min(deadline, time.monotonic() + 5)
        while not select.select([proxy.stderr], [], [], 0.05)[0]:
            check(ready_by, proxy)
        if os.read(proxy.stderr.fileno(), 64) != b"proxy ready\n":
            raise Rejected("listener")
        check(ready_by, proxy)
        yield proxy
        check(deadline, proxy)
    finally:
        proxy.terminate()
        try:
            proxy.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proxy.kill()
            proxy.wait()
            raise Rejected("shutdown")
        finally:
            proxy.stderr.close()
    if proxy.returncode:
        raise Rejected("shutdown")


@contextmanager
def output_entries(root, parts, git_running, deadline, proxy):
    # Reopen each component without following replacements between scans.
    # Keep only the current directory open, even for a wide output tree.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        for index, name in enumerate(parts):
            if index and index % 64 == 0:
                check(deadline, proxy)
            try:
                child = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                if not git_running:
                    raise
                yield fd, ()
                return
            os.close(fd)
            fd = child
        with os.scandir(fd) as children:
            yield fd, children
    finally:
        os.close(fd)


def directory_size(root, *, git_running=False, deadline=None, proxy=None):
    total = entries = 0
    pending = [()]
    waited = False
    recount = False
    if deadline is None:
        deadline = float("inf")

    def inspect(fd, parts, name):
        nonlocal waited
        info = os.lstat(name, dir_fd=fd)
        if not git_running or recount:
            return info
        # Git unlinks a temporary file and probes symlink support during
        # init. All transient entries share one bounded wait per scan.
        probe = stat.S_ISLNK(info.st_mode) and info.st_nlink <= 1
        unlinked = stat.S_ISREG(info.st_mode) and info.st_nlink == 0
        installing = (stat.S_ISREG(info.st_mode) and info.st_nlink == 2
                      and parts == ("partial", ".git", "objects", "pack")
                      and PACK_ENTRY.fullmatch(name))
        if probe or unlinked or installing:
            if not waited:
                check(deadline, proxy)
                time.sleep(min(0.02, max(0, deadline - time.monotonic())))
                check(deadline, proxy)
                waited = True
            # Git installs a pack by linking and then removing its temporary
            # name. The first listing can miss the new name or see both.
            if installing:
                try:
                    current = os.lstat(name, dir_fd=fd)
                except FileNotFoundError:
                    return None
                if (stat.S_ISREG(current.st_mode) and current.st_nlink == 1
                        and os.path.samestat(info, current)):
                    return None
                raise Rejected("output")
            # A symlink must disappear. An unlinked regular file can also
            # be atomically replaced by a new regular file. Count its size
            # using a fresh lookup, never a cached DirEntry or a link target.
            current = os.lstat(name, dir_fd=fd)
            if unlinked and stat.S_ISREG(current.st_mode) and current.st_nlink == 1:
                return current
            raise Rejected("output")
        return info

    while pending:
        check(deadline, proxy)
        parts = pending.pop()
        with output_entries(root, parts, git_running, deadline, proxy) as (fd, children):
            for child in children:
                entries += 1
                if entries > 4096:
                    raise Rejected("size")
                if entries % 64 == 0:
                    check(deadline, proxy)
                try:
                    info = inspect(fd, parts, child.name)
                except FileNotFoundError:
                    if git_running:
                        continue
                    raise
                if info is None:
                    # Discard every subtotal and start over once. Git can
                    # still remove locks during this pass, but no link or
                    # unlinked file gets another grace period.
                    recount = True
                    total = entries = 0
                    pending = [()]
                    break
                if stat.S_ISDIR(info.st_mode):
                    pending.append((*parts, child.name))
                elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                    total += info.st_size
                    if total > LIMIT:
                        raise Rejected("size")
                else:
                    raise Rejected("output")
    check(deadline, proxy)
    return total


def file_limit():
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def reap(client):
    # The single-purpose CLI is a Linux child subreaper. Stop any helpers
    # still in this client's session, including orphaned git-remote-https.
    try:
        os.killpg(client.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    client.wait()
    while True:
        try:
            os.waitpid(-client.pid, 0)
        except ChildProcessError:
            return


def execute(args, home, deadline, *, proxy=None, config=None, output=None, pass_fds=()):
    check(deadline, proxy)
    env = {"PATH": PATH, "HOME": str(home), "XDG_CONFIG_HOME": str(home), "LC_ALL": "C",
           "GIT_CEILING_DIRECTORIES": str(home.parent), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": str(config) if config else os.devnull,
           "GIT_ALLOW_PROTOCOL": "https" if config else "", "GIT_TERMINAL_PROMPT": "0"}
    with tempfile.TemporaryFile(dir=home) as result:
        client = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=result,
                                  stderr=subprocess.DEVNULL, cwd=home, env=env,
                                  start_new_session=True, preexec_fn=file_limit, pass_fds=pass_fds)
        try:
            # Observe exit without releasing the group leader's PID. It must
            # remain reserved until the last signal to this group is sent.
            descriptor = os.pidfd_open(client.pid)
            try:
                while not select.select([descriptor], [], [], 0.05)[0]:
                    check(deadline, proxy)
                    if os.fstat(result.fileno()).st_size > TEXT_LIMIT:
                        raise Rejected("response")
                    if output:
                        directory_size(output, git_running=args[:len(GIT)] == GIT,
                                       deadline=deadline, proxy=proxy)
            finally:
                os.close(descriptor)
        finally:
            reap(client)
        check(deadline, proxy)
        if client.returncode:
            raise Rejected("client" if proxy else "repository")
        if output:
            directory_size(output, deadline=deadline, proxy=proxy)
        result.seek(0)
        data = result.read(TEXT_LIMIT + 1)
        if len(data) > TEXT_LIMIT:
            raise Rejected("response")
        return data


def response(headers, download):
    if not headers.endswith(b"\r\n\r\n"):
        raise Rejected("response")
    line, *fields = headers[:-4].split(b"\r\n")
    match = re.fullmatch(rb"HTTP/1\.[01] (2[0-9]{2}) [ -~]*", line)
    if not match or download and match[1] != b"200":
        raise Rejected("status")
    length = None
    chunked = False
    for field in fields:
        if not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[\t -~\x80-\xff]*", field):
            raise Rejected("response")
        key, _, value = field.partition(b":")
        key, value = key.lower(), value.strip(b" \t")
        if key == b"content-length":
            if length is not None or chunked or not re.fullmatch(rb"[0-9]{1,20}", value):
                raise Rejected("length")
            length = int(value)
        if key == b"transfer-encoding":
            if download or chunked or length is not None or value.lower() != b"chunked":
                raise Rejected("length")
            chunked = True
        if download and key == b"content-range":
            raise Rejected("length")
    if match[1] == b"204" and (length is not None or chunked):
        raise Rejected("length")
    if download and (length is None or length > LIMIT):
        raise Rejected("length")
    return int(match[1]), length


def curl(action, url, profile, home, proxy, deadline, output, pending):
    download = action == "download"
    args = ["curl", "-q", "--config", profile.root / "curl.conf",
            "--suppress-connect-headers", "--dump-header", "-"]
    if download:
        # Write only to the reserved inode, even if the staging name changes.
        args.extend(["--max-filesize", str(LIMIT), "--output", f"/proc/self/fd/{pending.fd}"])
    else:
        args.extend(["--head", "--output", os.devnull])
    headers = execute([*args, "--url", url], home, deadline, proxy=proxy, output=output,
                      pass_fds=(pending.fd,) if download else ())
    status, size = response(headers, download)
    if not download:
        return f"status={status}"
    return inspect_file(output / "partial", size, lambda: check(deadline, proxy))


def promote(directory):
    # The output directory is new and private. Never replace a file that
    # appeared between the last directory scan and publication.
    try:
        rename = ctypes.CDLL(None).renameat2
    except AttributeError:
        raise Rejected("output") from None
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    if rename(directory, b"partial", directory, b"file.bin", 1):  # RENAME_NOREPLACE
        raise Rejected("output")


def finish_download(output, received, expected, deadline):
    def active():
        check(deadline)

    active()
    if expected is not None and received.sha256 != expected:
        raise Rejected("digest")
    directory = private_directory(output).lstat()
    fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        staged = inspect_file(output / "partial", received.size, active)
        if (staged != received or not os.path.samestat(directory, os.fstat(fd))
                or os.listdir(fd) != ["partial"]):
            raise Rejected("output")
        active()
        promote(fd)
        active()
        final = inspect_file(output / "file.bin", received.size, active)
        # A rename can change ctime. All other fields and the content must match.
        if (final != replace(received, ctime_ns=final.ctime_ns)
                or os.listdir(fd) != ["file.bin"] or not os.path.samestat(directory, output.lstat())):
            raise Rejected("output")
    finally:
        os.close(fd)
    active()
    return final


def git(action, url, profile, home, proxy, deadline, output):
    if action == "ref":
        args = ["ls-remote", "--quiet", "--exit-code", "--", url, "HEAD"]
    else:
        args = ["clone", "--quiet", "--depth=1", "--single-branch", "--no-tags",
                "--no-checkout", "--no-recurse-submodules", "--template=", "--",
                url, output / "partial"]
    data = execute([*GIT, *args], home, deadline, proxy=proxy,
                   config=profile.root / "git.conf", output=output)
    if action == "ref":
        match = re.fullmatch(rb"(" + OID + rb")\tHEAD\n", data)
        if not match or not match[1].strip(b"0"):
            raise Rejected("head")
        return "head=" + match[1].decode("ascii")
    if data:
        raise Rejected("clone-output")


def verified_clone(output, home, deadline):
    repo = output / "partial"
    db = repo / ".git"
    if (list(repo.iterdir()) != [db] or not db.is_dir() or (db / "hooks").exists()
            or any((db / "objects/info" / name).exists() for name in ("alternates", "http-alternates"))
            or any((db / "objects/pack").glob("*.promisor"))):
        raise Rejected("clone-files")

    # All subsequent operations run offline, without the application profile.
    def offline(*args):
        return execute([*GIT, "--git-dir", db, *args], home, deadline, output=output)

    offline("remote", "remove", "origin")
    # Some Git versions leave a dangling remote HEAD after a single-branch
    # clone. Remove only the symbolic reference, never its local target.
    offline("update-ref", "--no-deref", "-d", "refs/remotes/origin/HEAD")
    config = offline("config", "--local", "--name-only", "-z", "--list")
    if offline("remote") or any(not key.startswith((b"core.", b"extensions.objectformat"))
                                for key in config.split(b"\0") if key):
        raise Rejected("config")
    branch = offline("symbolic-ref", "--quiet", "HEAD")
    head = offline("rev-parse", "--verify", "HEAD^{commit}")
    if (not re.fullmatch(OID + rb"\n", head)
            or not branch.startswith(b"refs/heads/") or branch.count(b"\n") != 1
            or offline("for-each-ref", "--format=%(refname)") != branch
            or offline("rev-list", "--count", "HEAD") != b"1\n"):
        raise Rejected("head")
    if offline("fsck", "--full", "--strict", "--no-reflogs", "--no-progress", "--unreachable"):
        raise Rejected("connectivity")
    return "head=" + head.strip().decode("ascii")


@contextmanager
def destination(path, deadline, *, download=False):
    if path is None:
        yield None, None
        return
    root = new_directory(path)
    original = root.lstat()
    try:
        private_directory(root)
        if download:
            with reserve(root, lambda: check(deadline)) as pending:
                yield root, pending
        else:
            yield root, None
    except BaseException:
        if os.path.samestat(original, root.lstat()):
            if not download:
                shutil.rmtree(root)
            elif not os.listdir(root):
                root.rmdir()
        raise


def run(binary, source, action, url, path, expected_digest=None):
    deadline = time.monotonic() + DEADLINE
    if expected_digest is not None:
        expected_digest = digest(expected_digest)
    name = target(url)
    binary = binary.resolve(strict=True)
    source = private_directory(source)
    with destination(path, deadline, download=action == "download") as (output, pending):
        with tempfile.TemporaryDirectory(prefix="wv-", dir=source) as scratch:
            home = Path(scratch) / "home"
            home.mkdir(mode=0o700)
            profile = prepare(binary, source, Path(scratch) / "profile")
            kind = "curl" if action in ("head", "download") else "git"
            expected = checked_settings(profile, kind)
            restrict(binary, profile, name)
            with listener(binary, profile, deadline) as proxy:
                if checked_settings(profile, kind) != expected:
                    raise Rejected("settings")
                if kind == "curl":
                    result = curl(action, url, profile, home, proxy, deadline, output, pending)
                else:
                    result = git(action, url, profile, home, proxy, deadline, output)
            if action == "clone":
                result = verified_clone(output, home, deadline)
        check(deadline)
        if output:
            directory_size(output, deadline=deadline)
            partial = output / "partial"
            if list(output.iterdir()) != [partial]:
                raise Rejected("output")
            check(deadline)
            if action == "download":
                pending.confirm(result)
                final = finish_download(output, result, expected_digest, deadline)
                pending.confirm(final)
                return f"status=200 bytes={final.size} sha256={final.sha256}"
            partial.rename(output / "repo")
        return result


def main(argv):
    expected_digest = None
    if len(argv) == 7 and argv[2] == "download" and argv[5] == "--sha256":
        expected_digest = argv[6]
        argv = argv[:5]
    if (len(argv) < 4 or len(argv) != {"head": 4, "download": 5, "ref": 4, "clone": 5}.get(argv[2])
            or len(argv) == 5 and str(argv[4]).rstrip("/") == "--sha256"):
        print("Usage: use_client.py PILOT INPUT head|download|ref|clone URL [NEW_DIR]\n"
              "       use_client.py PILOT INPUT download URL NEW_DIR --sha256 HEX", file=sys.stderr)
        return 2
    os.umask(0o077)
    # A launcher may ignore SIGCHLD across exec. Keep every leader waitable
    # so its PID stays reserved and client failures retain their exit code.
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, cancel)
    signal.signal(signal.SIGINT, cancel)
    signal.signal(signal.SIGHUP, cancel)
    try:
        if sys.platform != "linux" or ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
            raise Rejected("supervision")
        result = run(Path(argv[0]), Path(argv[1]), argv[2], argv[3],
                     Path(argv[4]) if len(argv) == 5 else None, expected_digest)
    except (Rejected, SetupError, DownloadError) as error:
        print(f"task rejected stage={error}", file=sys.stderr)
        return 130 if cancelled else 3
    except (OSError, ValueError, UnsupportedAlgorithm, subprocess.SubprocessError):
        print("task rejected stage=files-or-client", file=sys.stderr)
        return 130 if cancelled else 3
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
