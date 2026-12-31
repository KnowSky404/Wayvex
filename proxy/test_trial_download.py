"""F2b/F2c. All real children use owned loopback. The live path uses a fake transfer."""

from contextlib import contextmanager, redirect_stdout
import io
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from prepare_client import SetupError
from test_trial_decision import START, record
import trial_download as download
from trial_material import fixture, issue
import trial_profile
from trial_state import create_state, sha
from vps import tls_context


class Decision(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(area.cleanup)
        material, _ = issue("private", "10.0.0.2", "10.0.0.3")
        data = material.encode()
        with trial_profile.pilot() as binary:
            build = binary.digest
        self.build = build
        self.approval = record(handoff=sha(data), binary=build)
        self.root = create_state(Path(area.name) / "state", {
            "handoff.txt": data, "decision.txt": self.approval,
            "handoff.sha256": (sha(data) + "\n").encode("ascii"),
            "binary.sha256": (build + "\n").encode("ascii"),
            "listeners.txt": download.listener_record(material),
        })
        self.marker = self.root / "used"
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch("time.time", return_value=START + 30))
        self.prompt = self.enterContext(patch.object(download, "local_answers", return_value=[sha(self.approval)]))
        self.pair = self.enterContext(patch.object(download, "pair"))
        self.launch = self.enterContext(patch("subprocess.Popen", side_effect=AssertionError))

    def test_expired_unconfirmed_or_damaged_input_prevents_consumption(self):
        with patch("time.time", return_value=START + 300), self.assertRaises(SetupError):
            download.run(self.root)
        with patch.object(download, "local_answers", return_value=["f" * 64]), self.assertRaises(SetupError):
            download.run(self.root)
        for path in self.root.iterdir():
            saved = path.read_bytes()
            path.write_bytes(saved + b"x")
            with self.assertRaises(SetupError):
                download.run(self.root)
            path.write_bytes(saved)
        self.assertFalse(self.marker.exists())
        self.pair.assert_not_called()
        self.launch.assert_not_called()

    def test_missing_or_disordered_transfers_cannot_report_success(self):
        for order in ([], ["https"], ["socks5", "https"], ["https", "https"], ["https", "socks5", "socks5"]):
            with self.assertRaisesRegex(SetupError, "^client-counts$"):
                download.require_both(order)
        with self.assertRaisesRegex(SetupError, "^client-counts$"):
            download.run(self.root)
        self.assertIn("Client result=HOLD", self.output.getvalue())
        self.assertTrue(self.marker.exists())

    def test_mismatched_pilot_before_consumption(self):
        stamp = self.root / "binary.sha256"
        fake = "a" * 64
        stamp.write_bytes((fake + "\n").encode())
        approval = self.approval.replace(self.build.encode(), fake.encode())
        (self.root / "decision.txt").write_bytes(approval)
        self.prompt.return_value = [sha(approval)]
        with self.assertRaisesRegex(SetupError, "^pilot-digest$"):
            download.run(self.root)
        self.assertFalse(self.marker.exists())
        self.pair.assert_not_called()

    def test_consumed_before_transfer_change_prevents_use_and_no_retry(self):
        def change(_binary, _material, port, check, verify, _completed):
            self.assertEqual(port, 443)
            check()
            verify()
            self.assertTrue(self.marker.read_bytes() == (sha(self.approval) + "\n").encode())
            (self.root / "listeners.txt").write_bytes(b"x")
            verify()

        self.pair.side_effect = change
        with self.assertRaises(SetupError):
            download.run(self.root)
        self.assertIn("Client result=HOLD", self.output.getvalue())
        with self.assertRaisesRegex(SetupError, "^already-used$"):
            download.run(self.root)
        self.assertEqual(self.pair.call_count, 1)
        self.launch.assert_not_called()


class Rehearsal(unittest.TestCase):
    def setUp(self):
        self.material, key = fixture()
        self.context = tls_context(self.material, key)
        self.binary = self.enterContext(trial_profile.pilot())
        self.paths = []
        original = trial_profile._temporary

        @contextmanager
        def track(*args):
            with original(*args) as profile:
                self.paths.append(profile.root)
                yield profile

        self.enterContext(patch.object(trial_profile, "_temporary", track))

    def attempt(self, error=None):
        self.completed = []
        self.job = download.Rehearsal()

        def launch():
            self.job.run(self.binary, self.material, self.context, self.completed)

        if error:
            with self.assertRaises(error) as raised:
                launch()
            self.reason = str(raised.exception)
        else:
            launch()
            self.assertEqual(self.completed, ["https", "socks5"])
            self.assertEqual(self.job.counts, download.trial_origin.Counts(2, 2, 2, 2))
        self.assertFalse(any(path.exists() for path in self.paths))
        with self.assertRaises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG)

    def test_credentials_isolated_per_listener_and_per_run(self):
        credentials = set()
        real = download.curl_config

        def collect(item, *args):
            self.assertFalse(item.credential in credentials)
            credentials.add(item.credential)
            result = real(item, *args)
            self.assertTrue(result.count(item.credential) == 1)
            self.assertNotIn(b"socks5h", result)
            self.assertNotIn(b"insecure", result)
            return result

        with patch.object(download, "curl_config", side_effect=collect):
            self.attempt()
            self.attempt()
        self.assertEqual(len(credentials), 4)

    def test_wrong_credential_at_either_listener_stops_and_recovers(self):
        real = download.curl_config
        for protocol, expected in (("https", []), ("socks5", ["https"])):
            def corrupt(item, *args):
                data = real(item, *args)
                return data.replace(item.credential, b"invalid:invalid") if item.protocol == protocol else data

            with patch.object(download, "curl_config", side_effect=corrupt):
                self.attempt(SetupError)
            self.assertEqual(self.completed, expected)
            self.assertEqual(self.job.counts.tcp, len(expected))
        self.attempt()

    def test_occupied_port_does_not_receive_a_connection_or_credential(self):
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen(1)
            port = occupied.getsockname()[1]
            with (patch.object(trial_profile, "ports", return_value=(port, 61445)),
                  patch.object(download, "curl_config") as send):
                self.attempt(SetupError)
            self.assertEqual(self.reason, "listener-busy")
            send.assert_not_called()
            self.assertFalse(select.select([occupied], [], [], 0)[0])
            self.assertEqual(self.job.counts.tcp, 0)
            self.assertEqual(self.completed, [])

    def test_denied_policy_no_arrival_then_recovery(self):
        original = trial_profile._temporary

        @contextmanager
        def deny(files, protocol, port):
            changed = files["policy.wvx"].replace(b" yes\ndefault", b" no\ndefault")
            self.assertNotEqual(changed, files["policy.wvx"])
            with original(dict(files, **{"policy.wvx": changed}), protocol, port) as item:
                yield item

        # The preflight must reject a valid deny report before launching.
        with patch.object(trial_profile, "_temporary", deny), patch.object(download, "traced") as start:
            self.attempt(SetupError)
            start.assert_not_called()
            self.assertEqual(self.job.counts.tcp, 0)
        self.attempt()

    def test_untrusted_listener_and_origin_do_not_receive_a_request(self):
        real = download.curl_config

        def untrusted(*args):
            return real(*args).replace(b"listener-ca.pem", b"origin.pem")

        with patch.object(download, "curl_config", side_effect=untrusted):
            self.attempt(SetupError)
            self.assertEqual(self.job.counts.tcp, 0)
        self.context = tls_context(*fixture())
        self.attempt(SetupError)
        self.assertEqual(self.job.counts.tcp, 1)
        self.assertEqual(self.job.counts.requests, 0)
        self.assertEqual(self.completed, [])

    def test_pin_required_even_with_correct_origin_certificate(self):
        real = download.curl_config
        other = fixture()[0].pin.encode()

        def changed(*args):
            return real(*args).replace(self.material.pin.encode(), other)

        with patch.object(download, "curl_config", side_effect=changed):
            self.attempt(SetupError)
        self.assertEqual(self.job.counts.tcp, 1)
        self.assertEqual(self.job.counts.requests, 0)
        self.assertEqual(self.completed, [])

    def test_bad_metadata_stops_before_next_listener(self):
        with patch.object(download.trial_trace, "listener", side_effect=SetupError("socket-trace")):
            self.attempt(SetupError)
        self.assertEqual(self.completed, [])
        self.assertEqual(self.job.counts.tcp, 1)

    def test_inconsistent_origin_counts(self):
        real = download.trial_origin.serve

        def bad(*args):
            real(*args)
            args[-1].writes -= 1

        with patch.object(download.trial_origin, "serve", side_effect=bad):
            self.attempt(SetupError)
        self.assertEqual(self.job.counts.writes, 1)

    def test_interrupt_or_deadline_while_listener_and_curl_are_running(self):
        real = download.curl_config

        def expire(*args):
            result = real(*args)
            self.job.window.deadline = 0
            return result

        def interrupt(*args):
            result = real(*args)
            os.kill(os.getpid(), signal.SIGTERM)
            return result

        for fault, error in ((expire, SetupError), (interrupt, KeyboardInterrupt)):
            with patch.object(download, "curl_config", side_effect=fault):
                self.attempt(error)
            self.assertEqual(self.completed, [])
            self.assertEqual(self.job.counts.tcp, 0)
        self.attempt()

    def test_recheck_immutable_profile_before_credentials(self):
        real = download.traced

        @contextmanager
        def change(check, root, **kwargs):
            with real(check, root, **kwargs) as child:
                if "binary" not in kwargs:
                    (root / "client.auth").write_bytes(b"invalid:invalid")
                yield child

        with patch.object(download, "traced", change), patch.object(download, "curl_config") as send:
            self.attempt(SetupError)
            send.assert_not_called()
        self.assertEqual(self.job.counts.tcp, 0)

    def test_strict_headers_size_and_digest(self):
        head = (b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nContent-Type: text/plain\r\n"
                b"Cache-Control: no-store\r\nConnection: close\r\n\r\n")
        valid = head + self.material.body
        download.verify_response(valid, self.material)
        for invalid in (valid[:-1], valid + b"x", valid[:-1] + b"x", valid.replace(b"200 OK", b"302 Found", 1),
                        valid.replace(b"65536", b"65535", 1), valid.replace(b"close", b"close\r\nX-Tail: 1", 1)):
            with self.assertRaisesRegex(SetupError, "^download-content$"):
                download.verify_response(invalid, self.material)


class Command(unittest.TestCase):
    def test_rehearsal_does_not_read_live_settings(self):
        command = [Path(__file__).with_name("two-host").resolve(), "client"]
        with tempfile.TemporaryDirectory(dir="/tmp") as home:
            env = {"HOME": home, "CURL_HOME": home, "SSLKEYLOGFILE": str(Path(home) / "leak"),
                   "NO_PROXY": "*", "ALL_PROXY": "http://127.0.0.1:1", "CURL_CA_BUNDLE": "/nonexistent",
                   "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin"}
            config = Path(home) / ".curlrc"
            config.write_text("invalid-option\n")
            for args in (["rehearse", home], ["run"], ["rehearse", "run", home], ["run", home, "extra"]):
                result = subprocess.run(command + args, env=env, cwd=home,
                                        stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 2)
            result = subprocess.run(command + ["rehearse"], env=env, cwd=home,
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=65)
            self.assertEqual(result.returncode, 0)
            self.assertFalse(result.stderr)
            pattern = (rb"\ALoopback result=OK https=1 socks5=1 verified_bytes=131072 "
                       rb"expected_sha256=[0-9a-f]{64} elapsed_ms=[0-9]+ peak_kib=[0-9]+\n\Z")
            self.assertRegex(result.stdout, pattern)
            self.assertEqual(list(Path(home).iterdir()), [config])


if __name__ == "__main__":
    unittest.main(verbosity=2)
