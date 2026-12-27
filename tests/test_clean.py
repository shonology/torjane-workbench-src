"""`python -m minicomp clean`: lists, then deletes, only MiniComp's own cache files."""
import os
import tempfile
import unittest
from pathlib import Path

from minicomp import clean


class CleanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache = Path(self.tmp.name) / "cache"
        (self.cache / "agent_logs").mkdir(parents=True)
        (self.cache / "agent_logs" / "run1.jsonl").write_text("{}")
        (self.cache / "abc.json").write_text("{}")                  # cached AI answer
        (self.cache / "agent_logs" / "notes.docx").write_text("x")  # not ours: kept
        # A file OUTSIDE the cache, and a link to it planted inside the cache.
        self.outside = Path(self.tmp.name) / "precious.jsonl"
        self.outside.write_text("keep me")
        if hasattr(os, "symlink"):
            try:
                os.symlink(self.outside, self.cache / "agent_logs" / "evil.jsonl")
            except OSError:                       # Windows without the privilege
                pass

    def test_dry_run_deletes_nothing(self):
        n = clean.clean(yes=False, cache_dir=self.cache)
        self.assertEqual(n, 2)
        self.assertTrue((self.cache / "agent_logs" / "run1.jsonl").exists())

    def test_yes_deletes_only_our_files_and_never_follows_links(self):
        clean.clean(yes=True, cache_dir=self.cache)
        self.assertFalse((self.cache / "agent_logs" / "run1.jsonl").exists())
        self.assertFalse((self.cache / "abc.json").exists())
        self.assertTrue((self.cache / "agent_logs" / "notes.docx").exists())
        self.assertEqual(self.outside.read_text(), "keep me")      # the link target lives

    def test_missing_cache_is_fine(self):
        self.assertEqual(clean.clean(yes=True, cache_dir=self.cache / "nope"), 0)


if __name__ == "__main__":
    unittest.main()
