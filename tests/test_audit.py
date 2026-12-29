"""Offline checks of a synthetic investigation export, not a production verifier."""

from hashlib import sha256
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXPORT = ROOT / "examples" / "audit" / "incident.jsonl"
# A separate known receipt for the entire synthetic export, including its final LF.
RECEIPT = "67b93333469662ac1711e2b6cbab31b78fecbcb740095b16bcfc06e14feed3ea"


def check_export(data):
    if sha256(data).hexdigest() != RECEIPT:
        raise ValueError("export differs from known receipt")
    return [json.loads(line) for line in data.splitlines()]


class InvestigationExamples(unittest.TestCase):
    def test_timeline_and_denials(self):
        rows = check_export(EXPORT.read_bytes())
        self.assertEqual([e["seq"] for e in rows], list(range(101, 109)))
        self.assertEqual({e["agent"] for e in rows}, {"triage-1"})
        self.assertEqual({e["grant"] for e in rows}, {"sg-1.1"})
        by_operation = {}
        for e in rows:
            by_operation.setdefault(e["op"], []).append(e["event"])
        self.assertEqual(by_operation["op-1"],
                         ["allow", "admit", "provider_ok", "release"])
        self.assertEqual(by_operation["op-2"], ["deny"])
        self.assertEqual(by_operation["op-3"], ["deny"])
        self.assertEqual(rows[3]["records"], 3)
        self.assertEqual(rows[4]["reason"], "action_out_of_scope")
        self.assertEqual(rows[5]["event"], "revoke")
        self.assertEqual(rows[6]["reason"], "grant_revoked")
        self.assertEqual(rows[7]["event"], "export")

    def test_changed_missing_or_reordered_evidence(self):
        data = EXPORT.read_bytes()
        lines = data.splitlines(keepends=True)
        for altered in (data.replace(b"repo-7", b"repo-8"), b"".join(lines[:-1]),
                        b"".join(lines[:2][::-1] + lines[2:])):
            with self.assertRaises(ValueError):
                check_export(altered)

    def test_projection_is_bounded(self):
        allowed = {"seq", "utc", "agent", "grant", "actor", "op", "event", "resource",
                   "action", "reason", "records", "provider_ref", "connection", "task"}
        for event in check_export(EXPORT.read_bytes()):
            self.assertFalse(set(event) - allowed)
            for value in event.values():
                self.assertRegex(str(value), r"^[a-zA-Z0-9._:-]{1,48}$")
