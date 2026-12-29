"""Executable design examples only. No OAuth, Cedar, WebAuthn or provider code."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import unittest

INTENT = json.loads(Path(__file__).with_name("intent.json").read_text(encoding="utf-8"))
EXPECTED = "be1e8d45cd7cda5bdea86cce19e952597052473ef6b6b121d8702482725f56ab"


def digest(record):
    # This fixture uses ASCII strings and small integers. This is NOT a JCS codec.
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(encoded.encode("ascii")).hexdigest()


def route(tier, category, *, eligible, named=False, standing=False, errors=False):
    """Pre-approval outcome after task, device and policy checks."""
    if not eligible or errors or tier not in ("internal", "external"):
        return "deny"
    if category == "read":
        return "allow"
    if category == "change":
        if tier == "external":
            return "prompt" if named else "deny"
        return "allow" if standing else "prompt"
    if category == "high_risk" and tier == "internal":
        return "step-up"
    return "deny"


def standing_route(grant, request, tier="internal"):
    """Model a standing permission to make a change after authentication and task checks."""
    if not grant or grant.get("active") is not True:
        return "deny"
    if not grant.get("id") or not grant.get("revision"):
        return "deny"
    if request.get("source") != (grant["id"], grant["revision"]):
        return "deny"
    for field in ("owner", "agent", "provider", "resource", "generation", "action"):
        if not grant.get(field) or grant[field] != request.get(field):
            return "deny"
    return route(tier, "change", eligible=True, named=True, standing=True)


class StandingGrantExamples(unittest.TestCase):
    def setUp(self):
        self.grant = dict(id="sg-1", revision=1, active=True, owner="operator-1",
                          agent="worker-1", provider="account-1", resource="repo-7",
                          generation="a", action="pull_request.create")
        self.request = dict(owner="operator-1", agent="worker-1", provider="account-1",
                            resource="repo-7", generation="a", action="pull_request.create")

    def test_successive_tasks_until_revoked(self):
        for task in ("morning", "evening"):
            request = dict(self.request, task=task, source=("sg-1", 1))
            self.assertEqual(standing_route(self.grant, request), "allow")
        self.grant["active"] = False
        self.assertEqual(standing_route(self.grant, request), "deny")

    def test_no_transfer_or_revival(self):
        request = dict(self.request, source=("sg-1", 1))
        for field in self.request:
            with self.subTest(field=field):
                self.assertEqual(standing_route(self.grant, {**request, field: "other"}), "deny")
        self.assertEqual(standing_route(None, request), "deny")
        self.assertEqual(standing_route(dict(self.grant, revision=2), request), "deny")
        self.assertEqual(standing_route(dict(self.grant, id="sg-2"), request), "deny")

    def test_external_change_still_requires_approval(self):
        request = dict(self.request, source=("sg-1", 1))
        self.assertEqual(standing_route(self.grant, request, "external"), "prompt")
        self.grant["active"] = False
        self.assertEqual(standing_route(self.grant, request, "external"), "deny")


class PolicyExamples(unittest.TestCase):
    def test_external_ceiling(self):
        for standing in (True, False):
            for named in (True, False):
                for category, expected in (
                    ("read", "allow"),
                    ("change", "prompt" if named else "deny"),
                    ("high_risk", "deny"),
                    ("other", "deny"),
                ):
                    with self.subTest(standing=standing, named=named, category=category):
                        self.assertEqual(route("external", category, eligible=True,
                                               named=named, standing=standing), expected)

    def test_no_approval_overrides_ineligibility_or_errors(self):
        for tier in ("internal", "external"):
            for category in ("read", "change", "high_risk"):
                self.assertEqual(route(tier, category, eligible=False, named=True), "deny")
                self.assertEqual(route(tier, category, eligible=True, errors=True), "deny")
        self.assertEqual(route("unknown", "read", eligible=True), "deny")

    def test_internal_rules(self):
        self.assertEqual(route("internal", "change", eligible=True), "prompt")
        self.assertEqual(route("internal", "change", eligible=True, standing=True), "allow")
        self.assertEqual(route("internal", "high_risk", eligible=True, standing=True), "step-up")

    def test_approval_binds_action_category(self):
        self.assertEqual(INTENT["actionCategory"], "change")
        self.assertNotEqual(digest({**INTENT, "actionCategory": "read"}), EXPECTED)

    def test_fixture_digest_and_object_order(self):
        self.assertEqual(digest(INTENT), EXPECTED)
        self.assertEqual(digest(dict(reversed(list(INTENT.items())))), EXPECTED)


def admit(db, intent, now=1799999900):
    """One eligible change with one-time approval. Model local admission only."""
    with db:
        db.execute("BEGIN IMMEDIATE")
        paused, epoch, policy = db.execute("SELECT * FROM control").fetchone()
        if paused or epoch != intent["epoch"] or policy != intent["policy"]:
            return False
        if now >= intent["expires"]:
            return False
        consumption = db.execute(
            "UPDATE grants SET used=1 WHERE hash=? AND used=0", (digest(intent),)
        )
        if consumption.rowcount != 1:
            return False
        db.execute("INSERT INTO audit VALUES (?)", (digest(intent),))
        return True


def stop(db):
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("UPDATE control SET paused=1, epoch=epoch+1")


class AdmissionExamples(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level="DEFERRED")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE control(paused INTEGER, epoch INTEGER, policy TEXT);
            INSERT INTO control VALUES(0, 7, 'revision-7');
            CREATE TABLE grants(hash TEXT PRIMARY KEY, used INTEGER);
            CREATE TABLE audit(hash TEXT);
        """)
        with self.db:
            self.db.execute("INSERT INTO grants VALUES (?, 0)", (EXPECTED,))

    def test_target_or_arguments_changed(self):
        for section, field, value in (
            ("target", "id", "repo-8"),
            ("target", "generation", "generation-b"),
            ("arguments", "sourceCommit", "commit-2"),
        ):
            changed = deepcopy(INTENT)
            changed[section][field] = value
            self.assertFalse(admit(self.db, changed))
        for field in ("agent", "task", "sender", "nonce", "manifest", "idempotencyKey",
                      "connection", "route"):
            self.assertFalse(admit(self.db, {**INTENT, field: "different"}))
        self.assertFalse(admit(self.db, {**INTENT, "connectionRevision": 3}))
        self.assertTrue(admit(self.db, INTENT))

    def test_expiry_and_policy_change(self):
        self.assertFalse(admit(self.db, INTENT, now=INTENT["expires"]))
        with self.db:
            self.db.execute("UPDATE control SET policy='revision-8'")
        self.assertFalse(admit(self.db, INTENT))

    def test_one_time_approval_cannot_be_replayed(self):
        self.assertTrue(admit(self.db, INTENT))
        self.assertFalse(admit(self.db, INTENT))
        self.assertEqual(self.db.execute("SELECT count(*) FROM audit").fetchone(), (1,))

    def test_stop_before_admission_then_resume(self):
        stop(self.db)
        self.assertFalse(admit(self.db, INTENT))
        with self.db:
            self.db.execute("UPDATE control SET paused=0")
        self.assertFalse(admit(self.db, INTENT))

    def test_stop_after_admission_preserves_dispatch_record(self):
        self.assertTrue(admit(self.db, INTENT))
        stop(self.db)
        self.assertEqual(self.db.execute("SELECT hash FROM audit").fetchone(), (EXPECTED,))

    def test_audit_failure_rolls_back_consumption(self):
        self.db.execute("""
            CREATE TRIGGER fail BEFORE INSERT ON audit
            BEGIN SELECT RAISE(ABORT, 'unavailable'); END
        """)
        with self.assertRaises(sqlite3.IntegrityError):
            admit(self.db, INTENT)
        self.assertEqual(self.db.execute("SELECT used FROM grants").fetchone(), (0,))
