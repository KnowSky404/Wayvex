"""One-command local Wayvex pilot verification. No live targets or system changes."""

import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

from quickstart_host import CLIENT_PATH, native_tools

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "proxy/target/pilot"
PILOT = TARGET / "debug/wayvex"
TCP = (("pilot_origin", 4), ("pilot_socks", 6))
DAILY = (("pilot_clients", 12), ("pilot_site_clients", 10),
         ("test_prepare_client", 11), ("test_use_client", 35))
REPEAT = (("pilot_repeat", 2),)
USAGE = "python3 -B proxy/quickstart.py [--tcp-only | --repeat] [--check | --fetch]"
interrupted = False


class Failed(Exception):
    """Only report a fixed stage, never a raw compiler or test error."""


def cancel(*_):
    global interrupted
    interrupted = True


def collect():
    # This CLI is single-threaded, has no background jobs, and runs just one
    # stage at a time. After its leader exits only adopted descendants remain.
    end = time.monotonic() + 5
    stray = False
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return stray
        if pid:
            stray |= status != 0
            continue
        stray = True
        if time.monotonic() >= end:
            raise Failed("cleanup")
        # Some Linux kernels omit /proc/thread-self/children. Only signal
        # waitable children, via the same stable handle that proved ownership.
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                status = (entry / "status").read_bytes().splitlines()
                if f"PPid:\t{os.getpid()}".encode() not in status:
                    continue
                handle = os.pidfd_open(int(entry.name))
                try:
                    flags = os.WEXITED | os.WNOHANG | os.WNOWAIT
                    if os.waitid(os.P_PIDFD, handle, flags) is None:
                        signal.pidfd_send_signal(handle, signal.SIGKILL)
                finally:
                    os.close(handle)
            except (FileNotFoundError, PermissionError, ProcessLookupError, ChildProcessError):
                pass
        time.sleep(0.02)


def run(stage, command, env, seconds):
    if interrupted:
        raise Failed("interrupted")
    end = time.monotonic() + seconds
    print(f"Checking {stage} ...", flush=True)
    with tempfile.TemporaryFile(dir="/tmp") as output:
        proc = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=output,
                                stderr=subprocess.STDOUT, env=env, start_new_session=True)
        try:
            while proc.poll() is None:
                if interrupted or time.monotonic() >= end:
                    raise Failed(stage)
                time.sleep(0.1)
        finally:
            if proc.returncode is None:
                # Only signal our own new session, never the caller's group.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            if collect():
                raise Failed(stage)
        if proc.returncode or interrupted or time.monotonic() >= end:
            raise Failed(stage)
        output.seek(0)
        data = output.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024 or interrupted or time.monotonic() >= end:
            raise Failed(stage)
        return data


def artifact(messages):
    files = []
    for line in messages.splitlines():
        if not line.startswith(b"{"):
            continue
        record = json.loads(line)
        if (record["reason"] == "compiler-artifact" and record["target"]["kind"] == ["bin"]
                and record["target"]["name"] == "wayvex" and "network-pilot" in record["features"]):
            files.append(record["executable"])
    if files != [str(PILOT)] or PILOT.resolve() != PILOT or not PILOT.is_file():
        raise Failed("build-output")


def digest():
    with PILOT.open("rb") as binary:
        return hashlib.file_digest(binary, "sha256").hexdigest()


def build_env():
    # Use the same trusted, installed tools in the probe and in the build.
    env = dict(os.environ, LC_ALL="C", RUSTUP_AUTO_INSTALL="0", CARGO_NET_OFFLINE="true")
    pair = native_tools()
    if pair:
        env["RUSTC"], env["CARGO"] = pair
    else:
        env.pop("RUSTC", None)
        env.pop("CARGO", None)
    for key in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        env[key] = ""
    for key in ("CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"):
        env.pop(key, None)
    return env


def probe(build, git):
    command = [sys.executable, "-E", "-s", "-B", "-W", "error",
               "proxy/quickstart_host.py", "daily" if git else "tcp"]
    report = json.loads(run("host", command, build, 90))
    if not isinstance(report, list) or not all(isinstance(item, str) for item in report):
        raise Failed("host")
    return report


def verify(args):
    build = build_env()
    problems = probe(build, git="--tcp-only" not in args)
    if problems:
        for problem in problems:
            print(f"Missing or unsupported: {problem}", file=sys.stderr)
        raise Failed("host")
    if "CARGO" not in build or native_tools() != (build["RUSTC"], build["CARGO"]):
        raise Failed("toolchain")
    if interrupted:
        raise Failed("interrupted")
    if "--check" in args:
        print("Host prerequisites OK. No build or network test performed.")
        return

    # Use the trusted builder's tools and cache, never a caller-selected
    # test target, client config or application proxy.
    manifest = ["--manifest-path", "proxy/Cargo.toml"]
    if "--fetch" in args:
        env = build.copy()
        del env["CARGO_NET_OFFLINE"]
        run("fetch", [build["CARGO"], "fetch", "--locked", *manifest], env, 600)
    messages = run("build", [build["CARGO"], "build", *manifest, "--target-dir", TARGET,
                             "--features", "network-pilot", "--frozen", "--message-format=json"],
                   build, 1800)
    artifact(messages)
    before = digest()
    suites = TCP
    if "--tcp-only" not in args:
        suites += DAILY
    if "--repeat" in args:
        suites += REPEAT
    for name, expected in suites:
        with tempfile.TemporaryDirectory(prefix="wv-local-", dir="/tmp") as home:
            env = {"PATH": CLIENT_PATH, "LC_ALL": "C", "HOME": home, "TMPDIR": home}
            result = run(name, [sys.executable, "-E", "-s", "-B", "-W", "error",
                                f"proxy/{name}.py", PILOT, "-f"], env,
                         1200 if name == "pilot_repeat" else 300)
            summary = rb"\nRan " + str(expected).encode() + rb" tests in [0-9.]+s\n\nOK\n\Z"
            if not re.search(summary, result):
                raise Failed(name)
            if digest() != before:
                raise Failed("changed-binary")
    if interrupted:
        raise Failed("interrupted")
    print(f"Loopback OK: HTTPS + SOCKS5 TCP, {sum(count for _, count in suites)} tests.")
    print(f"sha256={before}  proxy/target/pilot/debug/wayvex")


def main(args):
    if args in (["-h"], ["--help"]):
        print(USAGE)
        return 0
    flags = set(args)
    if (len(flags) != len(args) or flags - {"--check", "--fetch", "--repeat", "--tcp-only"}
            or {"--tcp-only", "--repeat"} <= flags or {"--check", "--fetch"} <= flags):
        print(USAGE, file=sys.stderr)
        return 2
    os.umask(0o077)
    signal.signal(signal.SIGINT, cancel)
    signal.signal(signal.SIGTERM, cancel)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, cancel)
    try:
        import ctypes
        if (os.getpid() == 1 or sys.platform != "linux" or sys.version_info < (3, 11)
                or signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
                or ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)):  # PR_SET_CHILD_SUBREAPER
            raise Failed("linux-python-or-supervision")
        os.chdir(ROOT)
        verify(flags)
        return 0
    except Failed as error:
        stage = str(error)
    except (ImportError, OSError, ValueError, TypeError, KeyError, AttributeError,
            RuntimeError, subprocess.SubprocessError):
        stage = "environment-or-output"
    if interrupted:
        stage = "interrupted"
    print(f"Stopped: {stage}. See proxy/CLIENTS.zh-CN.md", file=sys.stderr)
    return 130 if interrupted else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
