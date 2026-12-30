"""Offline design checks. Run from any directory with Python 3.10+."""

from pathlib import Path
import re
import sys
import unittest
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True


def headings(page):
    # GitHub-style fragments for this repository's plain ATX headings.
    seen = set()
    for line in page.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^#{1,6} +(.+)", line)
        if match:
            base = re.sub(r"[^\w -]", "", match[1].strip().lower()).replace(" ", "-")
            anchor = base
            suffix = 0
            while anchor in seen:
                suffix += 1
                anchor = f"{base}-{suffix}"
            seen.add(anchor)
    return seen


def check_links(root=ROOT):
    root = root.resolve()
    errors = []
    pages = list(root.glob("*.md"))
    for directory in ("docs", "examples", ".github", "fuzz"):
        pages.extend((root / directory).rglob("*.md"))
    indexed = set()
    for page in sorted(pages):
        for number, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
            for link in re.findall(r"\]\(([^)\s]+)\)", line):
                parsed = urlsplit(link)
                if parsed.scheme == "https" and parsed.netloc:
                    continue
                target = (page.parent / unquote(parsed.path)).resolve() if parsed.path else page
                if parsed.scheme or parsed.netloc or not target.is_relative_to(root) or not target.is_file():
                    errors.append(f"{page.relative_to(root)}:{number}: bad link {link}")
                    continue
                if page == root / "docs/decisions.md":
                    indexed.add(target)
                if parsed.fragment and target.suffix == ".md" and unquote(parsed.fragment) not in headings(target):
                    errors.append(f"{page.relative_to(root)}:{number}: bad heading {link}")
    for record in sorted((root / "docs/decisions").glob("*.md")):
        if record not in indexed:
            errors.append(f"Missing from docs/decisions.md: {record.name}")
    return errors


if __name__ == "__main__":
    problems = check_links()
    for problem in problems:
        print(problem, file=sys.stderr)
    sys.path.insert(0, str(ROOT))
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
    if suite.countTestCases() == 0:
        sys.exit("No contract tests found")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(1 if problems or not result.wasSuccessful() else 0)
