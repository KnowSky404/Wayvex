"""In-memory smart HTTP replies from a synthetic, read-only Git v0 origin."""

import os
from pathlib import Path
import re
import subprocess


class GitOrigin:
    def __init__(self, root: Path):
        self._root = root.resolve() / "git-origin"
        self._root.mkdir(mode=0o700)
        home = self._root / "home"
        home.mkdir(mode=0o700)
        self._env = {
            "HOME": str(home), "XDG_CONFIG_HOME": str(home), "LC_ALL": "C",
            "PATH": "/usr/local/bin:/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CEILING_DIRECTORIES": str(self._root.parent),
            "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "",
        }
        self._git("init", "--bare", "--initial-branch=main", "--template=", "source.git")
        self.blob = b"Wayvex synthetic file at the tip of main.\n"
        first = self._commit(b"Initial version.\n")
        self.oid = self._commit(self.blob, first)
        other = self._commit(b"Separate branch.\n", first)
        self._git("-C", "source.git", "update-ref", "refs/heads/main", self.oid)
        self._git("-C", "source.git", "update-ref", "refs/heads/other", other)
        self.gets = self.posts = 0

    def _git(self, *args, data=b""):
        try:
            result = subprocess.run(
                ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.version=0",
                 "-c", "user.name=Fixture", "-c", "user.email=git@origin.test", *args],
                cwd=self._root, env=self._env, input=data, capture_output=True,
                check=True, timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            raise AssertionError("synthetic Git command failed") from None
        return result.stdout

    def _commit(self, content, parent=None):
        blob = self._git("-C", "source.git", "hash-object", "-w", "--stdin", data=content)
        entry = b"100644 blob " + blob.strip() + b"\tsample.txt\n"
        tree = self._git("-C", "source.git", "mktree", data=entry).strip().decode("ascii")
        parents = ("-p", parent) if parent else ()
        return self._git("-C", "source.git", "commit-tree", tree, *parents,
                         "-m", "Synthetic change").strip().decode("ascii")

    def missing_head(self):
        self._git("-C", "source.git", "symbolic-ref", "HEAD", "refs/heads/missing")

    def reply(self, request: bytes) -> bytes:
        head, separator, body = request.partition(b"\r\n\r\n")
        if not separator or len(head) > 16384 or len(body) > 65536:
            raise AssertionError("invalid Git request size")
        method, *lines = head.split(b"\r\n")
        headers = {}
        for line in lines:
            name, colon, value = line.partition(b":")
            name = name.lower()
            if (not colon or not re.fullmatch(rb"[a-z0-9-]+", name) or name in headers
                    or not re.fullmatch(rb"[ -~]*", value)
                    or name in (b"authorization", b"proxy-authorization", b"cookie",
                                b"transfer-encoding", b"content-encoding")):
                raise AssertionError("unexpected Git request header")
            headers[name] = value.strip()
        if (headers.get(b"host") not in (b"origin.test", b"origin.test:443")
                or headers.get(b"git-protocol", b"version=0") != b"version=0"
                or headers.get(b"content-length", b"0") != str(len(body)).encode()):
            raise AssertionError("unexpected Git authority, protocol or length")

        rpc = ("upload-pack", "--strict", "--stateless-rpc")
        if method == b"GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1" and not body:
            kind = "advertisement"
            refs = self._git(*rpc, "--advertise-refs", "source.git")
            content = b"001e# service=git-upload-pack\n0000" + refs
            self.gets += 1
        elif (method == b"POST /repo.git/git-upload-pack HTTP/1.1" and body
              and headers.get(b"content-type") == b"application/x-git-upload-pack-request"):
            # Each shallow negotiation round carries its own upload-pack state.
            kind = "result"
            content = self._git(*rpc, "source.git", data=body)
            self.posts += 1
        else:
            raise AssertionError("unexpected Git request")
        return (f"HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-{kind}\r\n"
                f"Content-Length: {len(content)}\r\nConnection: close\r\n\r\n").encode() + content
