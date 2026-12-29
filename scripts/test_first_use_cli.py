"""Offline first-use argument and version checks with no proxy processes."""

import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import test_first_use as cli


def result(stdout, code=0, stderr=b""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


CURRENT = result(b"0.2.0-alpha.4\n")
PREVIOUS = result(b"0.2.0-alpha.2\n")
USAGE = b"Usage: wayvex serve FILE\n"
PROXY = result(b"", 2, USAGE)


class FirstUseCLI(unittest.TestCase):
    def invoke(self, *args, replies=(), status=0):
        with (patch("sys.argv", ["first-use", *args]),
              patch("sys.stdout", new_callable=io.StringIO) as out,
              patch("sys.stderr", new_callable=io.StringIO) as err,
              patch("subprocess.run", side_effect=replies) as run,
              patch.object(cli, "trial") as trial):
            if status:
                with self.assertRaises(SystemExit) as exit:
                    cli.main()
                self.assertEqual(exit.exception.code, status)
                trial.assert_not_called()
            else:
                cli.main()
                trial.assert_called_once()
            if replies:
                expected = [[Path(path).resolve(), flag] for path in args if path != "--smoke"
                            for flag in ("--version", "serve")]
                self.assertEqual([c.args[0] for c in run.call_args_list], expected[:len(replies)])
            else:
                run.assert_not_called()
            return out.getvalue(), err.getvalue()

    def test_smoke_is_not_upgrade_acceptance(self):
        for release in (2, 3, 4):
            reply = result(f"0.2.0-alpha.{release}\n".encode())
            out, err = self.invoke("--smoke", __file__, replies=[reply, PROXY])
            self.assertTrue(out.startswith("Smoke passed"))
            self.assertNotIn("A67 passed", out)
            self.assertEqual(err, "")

    def test_two_distinct_files_still_run_upgrade_acceptance(self):
        replies = [CURRENT, PROXY, PREVIOUS, PROXY]
        self.assertEqual(self.invoke(__file__, cli.__file__, replies=replies), ("A67 passed\n", ""))

    def test_proxy_role_requires_exact_usage_without_echoing_output(self):
        for bad in (result(b"", 0, USAGE), result(b"private-output", 2, USAGE),
                    result(b"", 2, b"private-error")):
            out, err = self.invoke("--smoke", __file__, replies=[CURRENT, bad], status=1)
            self.assertEqual((out, err), ("", "Smoke failed: candidate must be the proxy executable\n"))
        offline = result(b"", 2, b"private-error")
        for replies, role in (([CURRENT, offline], "candidate"),
                              ([CURRENT, PROXY, PREVIOUS, offline], "previous")):
            out, err = self.invoke(__file__, cli.__file__, replies=replies, status=1)
            self.assertEqual((out, err), ("", f"A67 failed: {role} must be the proxy executable\n"))

    def test_wrong_arity_stops_before_version_check(self):
        self.invoke(__file__, status=2)
        self.invoke("--smoke", __file__, cli.__file__, status=2)

    def test_bad_usage_does_not_echo_paths(self):
        for args in (("a", "b", "/private/binary"), ("--smoke=/private/binary",)):
            out, err = self.invoke(*args, status=2)
            self.assertEqual(out, "")
            self.assertIn("--smoke", err)
            self.assertNotIn("private", err)

    def test_invalid_versions_are_redacted(self):
        for reply in (result(b"0.2.0-alpha.5\n"), result(b"0.2.0-alpha.4"),
                      result(b"private-output", 1, b"private-error"),
                      result(b"0.2.0-alpha.4\n", stderr=b"private-error")):
            out, err = self.invoke("--smoke", __file__, replies=[reply], status=1)
            self.assertEqual(out, "")
            self.assertNotIn("private-", err)
            self.assertNotIn("0.2.0-alpha.", err)


if __name__ == "__main__":
    unittest.main()
