"""The gate index must lead reviewers to existing decisions and headings."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.check import check_links


class ReviewLinks(unittest.TestCase):
    def test_stale_gate_anchor_and_unindexed_decision(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            docs = root / "docs"
            (docs / "decisions").mkdir(parents=True)
            adr = docs / "decisions/0013-scope.md"
            adr.write_text("# Scope\n## Release gates\n")
            index = docs / "decisions.md"
            index.write_text("[Review](#missing)\n")
            problems = check_links(root)
            self.assertTrue(any("missing" in p for p in problems))
            self.assertTrue(any("0013-scope.md" in p for p in problems))
            index.write_text("[Review](decisions/0013-scope.md#release-gates)\n")
            self.assertEqual(check_links(root), [])
