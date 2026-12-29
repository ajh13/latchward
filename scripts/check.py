"""Offline design checks. Run from any directory with Python 3.10+."""

from pathlib import Path
import re
import sys
import unittest
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True


def check_links():
    errors = []
    for directory in (ROOT, ROOT / "docs", ROOT / "examples", ROOT / ".github"):
        pattern = "*.md" if directory == ROOT else "**/*.md"
        for page in sorted(directory.glob(pattern)):
            for number, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
                for link in re.findall(r"\]\(([^)\s]+)\)", line):
                    parsed = urlsplit(link)
                    if parsed.scheme == "https":
                        continue
                    target = (page.parent / unquote(parsed.path)).resolve()
                    if not target.is_relative_to(ROOT) or not target.is_file():
                        errors.append(f"{page.relative_to(ROOT)}:{number}: bad link {link}")
    return errors


if __name__ == "__main__":
    problems = check_links()
    for problem in problems:
        print(problem, file=sys.stderr)
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
    if suite.countTestCases() == 0:
        sys.exit("No contract tests found")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(1 if problems or not result.wasSuccessful() else 0)
