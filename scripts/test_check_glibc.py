"""Offline GNU version requirements and two-binary package checks."""

import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import call, patch

import check_glibc as cli


REPORT = """Version symbols section '.gnu.version' contains 1 entry:
  000:   2 (GLIBC_99.0)

Version needs section '.gnu.version_r' contains 2 entries:
 Addr: 0x0000000000000500  Offset: 0x000500  Link: 7 (.dynstr)
  000000: Version: 1  File: libgcc_s.so.1  Cnt: 1
  0x0010:   Name: GCC_3.0  Flags: none  Version: 2
  0x0020: Version: 1  File: libc.so.6  Cnt: 3
  0x0030:   Name: GLIBC_2.10  Flags: none  Version: 3
  0x0040:   Name: GLIBC_2.9  Flags: none  Version: 4
  0x0050:   Name: GLIBC_2.38  Flags: WEAK  Version: 5
"""


class GlibcScreen(unittest.TestCase):
    def test_only_strong_needs_count_in_numeric_order(self):
        self.assertEqual(cli.required_version(REPORT), (2, 10))
        patched = REPORT.replace("GLIBC_2.10", "GLIBC_2.9.1")
        self.assertEqual(cli.required_version(patched), (2, 9, 1))

    def test_missing_or_unrecognized_requirements_fail_closed(self):
        for text in ("", REPORT.split("Version needs")[0],
                     REPORT.rsplit("  0x0050:", 1)[0], REPORT.replace("Cnt: 3", "Cnt: 2"),
                     REPORT.replace("Flags: none", "Flags: WEAK"),
                     REPORT.replace("2 entries", "3 entries"),
                     REPORT.replace("Cnt: 3", "Cnt: 4"),
                     REPORT.replace("GLIBC_2.9", "GLIBC_PRIVATE"),
                     REPORT.replace("GLIBC_2.9", "GLIBC_2.9extra"),
                     REPORT.replace("GLIBC_2.9  Flags: none", "GLIBC_2.9  Flags: BASE")):
            with self.assertRaises(ValueError):
                cli.required_version(text)

    def test_readelf_warnings_and_changed_files_invalidate_the_report(self):
        path = Path("example/wayvex")
        for warning, after in [(b"warning", "original"), (b"", "changed")]:
            result = subprocess.CompletedProcess([], 0, REPORT.encode(), warning)
            with (patch.object(cli, "artifact", side_effect=["original", after]),
                  patch("subprocess.run", return_value=result) as run,
                  self.assertRaises(ValueError)):
                cli.inspect(path)
            self.assertEqual(run.call_args.args[0], [
                "readelf", "--wide", "--version-info", "--", path.absolute()
            ])
            self.assertEqual(run.call_args.kwargs["env"]["LC_ALL"], "C")

    def invoke(self, args, results, status, error=None):
        with (patch("sys.argv", ["check_glibc.py", *args]),
              patch("sys.stdout", new_callable=io.StringIO) as out,
              patch("sys.stderr", new_callable=io.StringIO) as err,
              patch.object(cli, "inspect", side_effect=results) as inspect):
            if status:
                with self.assertRaises(SystemExit) as exit:
                    cli.main()
                self.assertEqual(exit.exception.code, status)
            else:
                cli.main()
            self.assertNotIn("PRIVATE", out.getvalue() + err.getvalue())
            if error is not None:
                self.assertEqual(err.getvalue(), error)
            return out.getvalue(), inspect.call_args_list

    def test_package_parent_component_stops_before_inspection(self):
        parent = "PRIVATE/../package"
        error = "use a package path without '..' components\n"
        self.assertEqual(self.invoke([parent, "2.38"], [], 1, error), ("", []))
        self.assertEqual(self.invoke([parent], [], 2), ("", []))
        self.invoke(["PRIVATE..archive", "2.38"], [(2, 38), (2, 36)], 0)

    def test_equality_passes_and_either_excess_still_reports_both(self):
        package = Path("PRIVATE")
        for proxy, offline, status in [(38, 36, 0), (39, 36, 1), (36, 39, 1)]:
            out, calls = self.invoke([str(package), "2.38"], [(2, proxy), (2, offline)], status)
            self.assertEqual(calls, [call(package / "wayvex"), call(package / "offline/wayvex")])
            self.assertEqual(out, f"proxy GLIBC_2.{proxy}\noffline GLIBC_2.{offline}\n")

    def test_failures_never_emit_partial_results(self):
        for error in (OSError("PRIVATE"), ValueError("PRIVATE")):
            out, _ = self.invoke(["PRIVATE", "2.38"], [(2, 36), error], 1)
            self.assertEqual(out, "")
        self.assertEqual(self.invoke(["PRIVATE", "2.bad"], [], 1), ("", []))
        self.assertEqual(self.invoke(["PRIVATE"], [], 2), ("", []))
        self.assertEqual(self.invoke(["pkg", "2.38", "PRIVATE"], [], 2), ("", []))


if __name__ == "__main__":
    unittest.main()
