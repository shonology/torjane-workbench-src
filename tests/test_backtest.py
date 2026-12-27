"""Tests of risk predictor v2 (minicomp/backtest.py).

A tiny git repository is built on the fly with fixed commit dates, so the
tests can check the two promises that matter: renames are followed, and no
feature ever uses a commit from after the snapshot date (no look-ahead)."""

import math
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from minicomp import backtest as bt
from minicomp.cli import main as cli_main


def _git(repo, *args, date=None):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date + "T12:00:00Z"
    subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, env=env)


def _write(repo, path, text):
    full = os.path.join(repo, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as f:
        f.write(text)


@unittest.skipUnless(shutil.which("git"), "needs git")
class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(prefix="mc-bt-")
        self.addCleanup(shutil.rmtree, self.repo, True)
        # Keep the cache out of the user's home folder.
        home = tempfile.mkdtemp(prefix="mc-bt-home-")
        self.addCleanup(shutil.rmtree, home, True)
        patcher = mock.patch.dict(os.environ, {"HOME": home})
        patcher.start()
        self.addCleanup(patcher.stop)
        _git(self.repo, "init", "-q", "-b", "master")
        _write(self.repo, "ssl/a.c", "int a;\n" * 50 + "memcpy(x, y, n);\n")
        _write(self.repo, "ssl/b.c", "int b;\n" * 10)
        _write(self.repo, "test/t.c", "int t;\n")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "start", date="2014-01-10")
        _write(self.repo, "ssl/a.c", "int a;\n" * 60 + "memcpy(x, y, n);\n")
        _git(self.repo, "commit", "-q", "-am", "Fix CVE-2014-0001 in a", date="2014-06-01")
        os.makedirs(os.path.join(self.repo, "ssl", "new"))
        _git(self.repo, "mv", "ssl/b.c", "ssl/new/b2.c")
        _git(self.repo, "commit", "-q", "-m", "move b", date="2016-03-01")
        _write(self.repo, "ssl/new/b2.c", "int b;\n" * 12)
        _git(self.repo, "commit", "-q", "-am", "Fix CVE-2016-0002 (b2)", date="2016-09-01")
        _write(self.repo, "ssl/a.c", "int a;\n" * 500)
        _git(self.repo, "commit", "-q", "-am", "big later change", date="2017-05-01")

    def test_mine_finds_fixes_and_renames(self):
        hist = bt.mine(self.repo)
        self.assertEqual(len(hist.commits), 5)
        self.assertEqual(sum(c[2] for c in hist.commits), 2)
        self.assertIn(("ssl/b.c", "ssl/new/b2.c"), [(o, n) for _t, o, n in hist.renames])
        # The cache gives the same history back.
        again = bt.mine(self.repo)
        self.assertEqual(again.commits, hist.commits)

    def test_label_follows_the_rename(self):
        hist = bt.mine(self.repo)
        rows = {r.path: r for r in bt.snapshot(self.repo, hist, bt._date("2016-01"), 24,
                                                now=bt._date("2019-01"))}
        self.assertNotIn("test/t.c", rows)                   # tests are not scored
        self.assertEqual(rows["ssl/b.c"].label, 1)           # fixed later as ssl/new/b2.c
        self.assertEqual(rows["ssl/a.c"].label, 0)           # its fix was before the date

    def test_no_look_ahead(self):
        hist = bt.mine(self.repo)
        when = bt._date("2015-07")
        x = {r.path: r.x for r in bt.snapshot(self.repo, hist, when, 24)}["ssl/a.c"]
        self.assertAlmostEqual(x["past_fixes"], math.log1p(1))
        self.assertEqual(x["recent_fix"], 1.0)
        self.assertEqual(x["churn"], 0.0)                    # nothing in the 12 months before
        # The size is the size AT the date, not the 2017 size (500 lines).
        self.assertLess(x["size"], math.log1p(1000))
        self.assertGreater(x["risky_calls"], 0)

    def test_outcome_unknown_near_the_end(self):
        hist = bt.mine(self.repo)
        rows = bt.snapshot(self.repo, hist, bt._date("2017-01"), 24)
        self.assertTrue(all(r.label is None for r in rows))  # the 2 years have not passed

    def test_cli_errors(self):
        self.assertEqual(cli_main(["risk-repo", "/no/such/folder", "--as-of", "2016-01"]), 3)
        self.assertEqual(cli_main(["backtest", self.repo, "--branch=--evil"]), 3)


class ModelAndMetricTests(unittest.TestCase):
    def test_auc_and_recalls(self):
        self.assertEqual(bt.auc([0.9, 0.8, 0.1, 0.2], [1, 1, 0, 0]), 1.0)
        self.assertEqual(bt.auc([0.1, 0.2, 0.9, 0.8], [1, 1, 0, 0]), 0.0)
        self.assertEqual(bt.auc([0.5, 0.5], [1, 0]), 0.5)          # a tie counts half
        self.assertEqual(bt.recall_at([3, 2, 1, 0], [1, 0, 1, 0], 0.5), 0.5)
        # Effort-aware: the big fixed file does not fit in 20% of the code.
        self.assertEqual(bt.effort_recall([2, 1, 0], [1, 1, 0], [900, 50, 50], 0.2), 0.5)

    def test_training_learns_a_simple_rule(self):
        rows = [bt.Row(str(i), i, 0, {f: 0.0 for f in bt.FEATURES}, int(i % 2 == 0))
                for i in range(200)]
        for r in rows:
            r.x["size"] = 5.0 + (2.0 if r.label else 0.0) + (r.ident % 7) / 10
        model = bt.train(rows, l2=1.0)
        fixed = [model.score(r.x) for r in rows if r.label]
        clean = [model.score(r.x) for r in rows if not r.label]
        self.assertGreater(min(fixed), max(clean))
        with self.assertRaises(bt.BacktestError):
            bt.train([r for r in rows if r.label])         # one class only

    def test_eigenvalues_and_absorption_ratio(self):
        self.assertEqual([round(e, 6) for e in bt.jacobi_eigenvalues([[2, 1], [1, 2]])], [3, 1])
        same = [[1, 2, 3, 4, 5, 6]] * 5                    # everything moves together
        self.assertAlmostEqual(bt.absorption_ratio(same), 1.0, places=6)
        import random
        rnd = random.Random(1)
        noise = [[rnd.random() for _ in range(200)] for _ in range(10)]
        self.assertLess(bt.absorption_ratio(noise), 0.45)   # independent: ~ top 2 of 10

    def test_spearman(self):
        self.assertAlmostEqual(bt.spearman([1, 2, 3, 4], [10, 20, 30, 40]), 1.0)
        self.assertAlmostEqual(bt.spearman([1, 2, 3, 4], [4, 3, 2, 1]), -1.0)

    def test_rename_parsing(self):
        self.assertEqual(bt._split_rename("ssl/{s3_srvr.c => statem/statem_srvr.c}"),
                         ("ssl/s3_srvr.c", "ssl/statem/statem_srvr.c"))
        self.assertEqual(bt._split_rename("a/{ => b}/c.c"), ("a/c.c", "a/b/c.c"))
        self.assertEqual(bt._split_rename("x.c => y.c"), ("x.c", "y.c"))
        self.assertEqual(bt._split_rename("plain.c"), (None, "plain.c"))


if __name__ == "__main__":
    unittest.main()
