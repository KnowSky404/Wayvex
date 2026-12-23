"""Exercise the real candidate CLI against disposable local Git repositories."""

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


SCRIPT = Path(__file__).resolve().with_name("check_candidate.py")
TRACKING = "refs/remotes/origin/main"


class CandidateTests(unittest.TestCase):
    def git(self, *args):
        return subprocess.run(
            ["git", *args], cwd=self.root, env=self.env, text=True,
            input="", capture_output=True, check=True,
        ).stdout.strip()

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(
            GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="",
            GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
            GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
        )
        self.git("init", "--template=", "--object-format=sha256", "-b", "fixture")
        self.file = self.root / "source"
        self.file.write_bytes(b"base\n")
        (self.root / "empty").touch()
        self.git("add", "source", "empty")
        self.git("commit", "-m", "base")
        self.base = self.git("rev-parse", "HEAD")
        self.git("update-ref", TRACKING, self.base)
        self.git("switch", "-c", "topic")
        self.file.write_bytes(b"head\n")
        self.git("commit", "-am", "head")
        self.head = self.git("rev-parse", "HEAD")
        self.git("switch", "fixture")
        self.git("merge", "--no-ff", "-m", "candidate", self.head)
        self.tree = self.git("merge-tree", "--write-tree", self.base, self.head)
        self.ids = dict(base=self.base, head=self.head,
                        candidate=self.git("rev-parse", "HEAD"), tree=self.tree)

    def snapshot(self):
        return {p.relative_to(self.root): (p.lstat().st_mtime_ns, p.read_bytes())
                for p in self.root.rglob("*") if p.is_file()}

    def verify(self, code, reason="", *, extra=(), cwd=None, **changes):
        ids = self.ids | changes
        args = [arg for k, v in ids.items() for arg in ("--" + k, v)]
        before = self.snapshot()
        result = subprocess.run(
            [sys.executable, "-B", SCRIPT, *args, *extra], env=self.env,
            cwd=cwd or self.root, text=True, capture_output=True,
        )
        self.assertEqual(before, self.snapshot())
        self.assertEqual(result.returncode, code, result.stderr)
        if code:
            self.assertEqual(result.stdout, "")
            self.assertIn(reason, result.stderr)
        else:
            self.assertEqual(result.stderr, "")
            self.assertEqual(result.stdout.splitlines(),
                             ["Local candidate and checkout match supplied IDs",
                              *(f"{k} {v}" for k, v in ids.items())])

    def test_clean_checkout_and_ignored_outputs(self):
        (self.root / ".git/info").mkdir(exist_ok=True)
        (self.root / ".git/info/exclude").write_text("/output\n")
        (self.root / "output").write_bytes(b"ignored")
        self.verify(0)

    def test_diverged_clean_merge_and_unusual_filename(self):
        self.git("switch", "--detach", self.base)
        (self.root / "base\taddition").write_bytes(b"additional\n")
        self.git("add", "--all")
        self.git("commit", "-m", "advance base")
        base = self.git("rev-parse", "HEAD")
        self.git("update-ref", TRACKING, base)
        tree = self.git("merge-tree", "--write-tree", base, self.head)
        self.assertNotEqual(tree, self.tree)
        self.git("merge", "--no-ff", "-m", "integrate", self.head)
        self.verify(0, base=base, tree=tree, candidate=self.git("rev-parse", "HEAD"))

    def test_ambiguous_inputs(self):
        for value in ("HEAD", self.head[:12], "A" * 64, self.head + "\n"):
            with self.subTest(value=value):
                self.verify(2, "expected one", head=value)
        self.verify(2, "expected one", extra=("--base", self.base))

    def test_local_identity(self):
        self.verify(1, "HEAD differs", candidate=self.head)
        self.verify(1, "candidate tree differs", tree=self.git("rev-parse", "HEAD^1^{tree}"))
        self.git("update-ref", TRACKING, self.head)
        self.verify(1, "origin/main differs")
        self.git("update-ref", "-d", TRACKING)
        self.verify(1, "cannot verify")

    def test_parent_count_and_order_even_with_matching_tree(self):
        for parents in ((self.head,), (self.head, self.base), (self.base,)):
            with self.subTest(parents=parents):
                args = [arg for oid in parents for arg in ("-p", oid)]
                commit = self.git("commit-tree", self.tree, *args, "-m", "wrong parents")
                self.git("switch", "--detach", commit)
                self.verify(1, "exactly base then head", candidate=commit)

    def test_wrong_result_with_correct_parents_and_clean_checkout(self):
        wrong = self.git("rev-parse", "HEAD^1^{tree}")
        commit = self.git("commit-tree", wrong, "-p", self.base, "-p", self.head, "-m", "wrong")
        self.git("switch", "--detach", commit)
        self.git("replace", commit, self.ids["candidate"])
        self.verify(1, "candidate tree differs", candidate=commit)

    def test_incomplete_or_misplaced_checkout(self):
        subdir = self.root / "subdir"
        subdir.mkdir()
        self.verify(1, "worktree root", cwd=subdir)
        (self.root / ".git/shallow").write_text(self.base + "\n")
        self.verify(1, "non-shallow")

    def test_reject_split_index_before_git_refreshes_shared_file(self):
        self.git("update-index", "--split-index")
        self.verify(1, "shared index files present")

    def test_intent_to_add_for_tracked_empty_file(self):
        self.git("rm", "--cached", "empty")
        self.git("add", "-N", "empty")
        self.verify(1, "staged changes")

    def test_dirty_index_even_with_restored_bytes(self):
        self.file.write_bytes(b"staged\n")
        self.git("add", "source")
        self.file.write_bytes(b"head\n")
        self.verify(1, "index")

    def test_untracked_despite_status_settings(self):
        self.git("config", "status.showUntrackedFiles", "no")
        (self.root / "extra").touch()
        self.verify(1, "untracked")

    def test_hidden_or_unstaged_edit(self):
        self.file.write_bytes(b"edit\n")
        self.verify(1, "tracked content")
        for flag in ("assume-unchanged", "skip-worktree"):
            self.git("update-index", "--" + flag, "source")
            self.verify(1, "tracking flags")
            self.git("update-index", "--no-" + flag, "source")

    def test_mode_and_symlink(self):
        self.git("config", "core.filemode", "false")
        self.file.chmod(0o755)
        self.verify(1, "executable bit")
        target = self.root / ".git/copy"
        self.file.rename(target)
        self.file.symlink_to(target)
        self.verify(1, "without symlinks")


if __name__ == "__main__":
    unittest.main()
