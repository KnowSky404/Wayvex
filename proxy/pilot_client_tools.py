"""Command-scoped clients for the isolated pilot fixtures. Never print client output."""

import base64
import os
from pathlib import Path
import re
import subprocess
import tempfile


def _check_calls(trace: bytes, port: int) -> int:
    # Each trace belongs to one client or helper. A socket alone (for example
    # an IPv6 availability probe) does not establish a connection.
    streams = set()
    attempts = 0
    expected = (f'{{sa_family=AF_INET, sin_port=htons({port}), '
                'sin_addr=inet_addr("127.0.0.1")}, 16').encode()
    for line in trace.splitlines():
        if line.startswith(b"socket("):
            if line.startswith((b"socket(AF_INET,", b"socket(AF_INET6,")) and b"SOCK_STREAM" not in line:
                raise AssertionError("unexpected client datagram socket")
            opened = re.fullmatch(rb"socket\(([^)]*)\)\s+= ([0-9]+)", line)
            if opened:
                kind, fd = opened.groups()
                streams.discard(fd)
                if kind.startswith(b"AF_INET, SOCK_STREAM"):
                    streams.add(fd)
        elif line.startswith(b"connect("):
            # glibc may probe for a local name-service cache, even for literals.
            if b"sa_family=AF_UNIX," in line and b'/nscd/socket"' in line and b" = -1 ENOENT" in line:
                continue
            call = re.fullmatch(rb"connect\(([0-9]+), (.*)\)\s+= .*", line)
            if not call or call[1] not in streams or call[2] != expected:
                raise AssertionError("client attempted a non-listener connection")
            attempts += 1
        elif line and not line.startswith((b"--- ", b"+++ ")):
            raise AssertionError("incomplete client trace")
    return attempts


def run_client(root: Path, tool: str, listener: tuple[str, int], socks: bool, credential: bytes,
               url: str, proxy_ca: Path, origin_ca: Path) -> tuple[int, bytes]:
    host, port = listener
    target = re.fullmatch(r"https://(origin\.test|127\.0\.0\.1):([1-9][0-9]{0,4})/(file|repo\.git)", url)
    if (host != "127.0.0.1" or type(port) is not int or not 1 <= port <= 65535
            or not target or int(target[2]) > 65535 or int(target[2]) == port
            or target[3] != {"curl": "file", "git": "repo.git"}.get(tool)
            or not re.fullmatch(rb"[A-Za-z0-9_.~-]{1,255}:[A-Za-z0-9_.~-]{1,255}", credential)):
        raise ValueError("invalid client fixture")

    scheme = "socks5h" if socks else "https"
    with tempfile.TemporaryDirectory(dir=root.resolve()) as directory:
        home = Path(directory)
        env = {"HOME": directory, "XDG_CONFIG_HOME": directory, "LC_ALL": "C",
               "PATH": "/usr/local/bin:/usr/bin:/bin"}
        if tool == "curl":
            args = ["curl", "-q", "--config", "-", "--silent", "--fail", "--http1.1",
                    "--max-time", "8", "--retry", "0", "--no-location", "--proto", "=https",
                    "--noproxy", "", "--proxy", f"{scheme}://{host}:{port}",
                    "--cacert", origin_ca.resolve()]
            if socks:
                args.append("--socks5-basic")
            else:
                args.extend(["--proxy-basic", "--proxy-cacert", proxy_ca.resolve()])
            args.append(url)
            data = b'proxy-user = "' + credential + b'"\n'
        else:
            # Git forwards -c values in its helper environment. Put the secret
            # only in an isolated config, never in arguments or the environment.
            config = home / "config"
            with config.open("xb") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(b"[http]\n\tproxy = " + scheme.encode() + b"://"
                           + credential + f"@{host}:{port}\n".encode())
            env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=str(config),
                       GIT_CEILING_DIRECTORIES=str(home.parent), GIT_TERMINAL_PROMPT="0",
                       GIT_ALLOW_PROTOCOL="https")
            args = ["git", "-c", "credential.helper=", "-c", "credential.interactive=false",
                    "-c", "protocol.version=0", "-c", "http.version=HTTP/1.1",
                    "-c", "http.followRedirects=false", "-c", "http.maxRetries=0",
                    "-c", "http.sslVerify=true", "-c", f"http.sslCAInfo={origin_ca.resolve()}"]
            if not socks:
                args.extend(["-c", "http.proxyAuthMethod=basic", "-c",
                             f"http.proxySSLCAInfo={proxy_ca.resolve()}"])
            args.extend(["ls-remote", "--quiet", "--exit-code", "--refs", url, "refs/heads/main"])
            data = b""

        trace = ["strace", "-ff", "-qq", "--kill-on-exit",
                 "-e", "trace=socket,connect", "-o", "calls"]
        try:
            result = subprocess.run(trace + args, cwd=home, env=env, input=data,
                                    capture_output=True, timeout=12)
        except (OSError, subprocess.SubprocessError):
            raise AssertionError("client launch failed or timed out") from None
        secrets = (credential, base64.b64encode(credential))
        attempts = 0
        for output in (result.stdout, result.stderr):
            if any(value in output for value in secrets):
                raise AssertionError("credential in client output")
        for path in home.glob("calls.*"):
            calls = path.read_bytes()
            if any(value in calls for value in secrets):
                raise AssertionError("credential in client trace")
            attempts += _check_calls(calls, port)
        if not attempts:
            raise AssertionError("client did not attempt the configured listener")
        return result.returncode, result.stdout
