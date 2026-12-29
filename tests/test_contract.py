"""Executable design examples only. No OAuth, Cedar, WebAuthn or provider code."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import unittest

INTENT = json.loads(Path(__file__).with_name("intent.json").read_text(encoding="utf-8"))
EXPECTED = "4335759390497390ef94b64c39a2427f57893f0391e5ce44b9396fa85f184e5e"


def digest(record):
    # This fixture uses ASCII strings and small integers. This is NOT a JCS codec.
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(encoded.encode("ascii")).hexdigest()


def route(tier, action, *, eligible, errors=False):
    """D11 pre-approval decision after enrollment, task and policy checks."""
    if tier != "internal" or eligible is not True or errors is not False:
        return "deny"
    if action in {
        "repository.list", "repository.read", "file.read", "code.search", "branch.list",
        "commit.read", "issue.list", "issue.read", "pull_request.list", "pull_request.read",
        "diff.read", "ci.read", "ci.log.read", "release.read",
    }:
        return "allow"
    if action in {
        "issue.create", "issue.update", "issue.comment", "pull_request.comment",
        "branch.create", "commit.publish", "pull_request.create", "pull_request.update",
        "pull_request.merge", "workflow.dispatch",
    }:
        return "prompt"
    return "deny"


def standing_route(grant, request, tier="internal"):
    """A matching grant establishes eligibility, never one-time consent."""
    if not grant or grant.get("active") is not True:
        return "deny"
    if not grant.get("id") or not grant.get("revision"):
        return "deny"
    if request.get("source") != (grant["id"], grant["revision"]):
        return "deny"
    for field in ("owner", "agent", "provider", "resource", "generation", "action"):
        if not grant.get(field) or grant[field] != request.get(field):
            return "deny"
    decision = route(tier, request["action"], eligible=True)
    # Only model the explicit PR exception. Assume the content and budget checks passed.
    if decision == "prompt" and request["action"] == "pull_request.create":
        if grant.get("automatic") is True:
            for field in ("head", "base"):
                if not grant.get(field) or grant[field] != request.get(field):
                    return "deny"
            return "allow"
    return decision


class StandingGrantExamples(unittest.TestCase):
    def setUp(self):
        self.grant = dict(id="sg-1", revision=1, active=True, owner="operator-1",
                          agent="worker-1", provider="account-1", resource="repo-7",
                          generation="a", action="issue.list")
        self.request = dict(owner="operator-1", agent="worker-1", provider="account-1",
                            resource="repo-7", generation="a", action="issue.list")

    def test_each_pull_request_needs_fresh_approval_by_default(self):
        grant = dict(self.grant, action="pull_request.create")
        for task in ("morning", "evening"):
            request = dict(self.request, task=task, action=grant["action"], source=("sg-1", 1))
            self.assertEqual(standing_route(grant, request), "prompt")

    def test_pr_grant_requires_explicit_automatic_mode(self):
        request = dict(self.request, action="pull_request.create", source=("sg-1", 1),
                       head="work/one", base="main")
        grant = dict(self.grant, action=request["action"], automatic=True,
                     head="work/one", base="main")
        self.assertEqual(standing_route(grant, request), "allow")
        self.assertEqual(standing_route(grant, dict(request, head="other")), "deny")
        self.assertEqual(standing_route(grant, dict(request, base="other")), "deny")
        self.assertEqual(standing_route(grant, request, tier="external"), "deny")

    def test_standing_permission_never_auto_releases(self):
        for action in ("pull_request.merge", "workflow.dispatch"):
            grant = dict(self.grant, action=action, automatic=True)
            request = dict(self.request, action=action, source=("sg-1", 1))
            self.assertEqual(standing_route(grant, request), "prompt")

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

    def test_unknown_resource_identity(self):
        request = dict(self.request, source=("sg-1", 1))
        del request["generation"]
        self.assertEqual(standing_route(self.grant, request), "deny")


class PolicyExamples(unittest.TestCase):
    def test_release_and_collaboration_are_separate(self):
        for action in ("issue.comment", "commit.publish", "workflow.dispatch", "pull_request.merge"):
            self.assertEqual(route("internal", action, eligible=True), "prompt")
            self.assertEqual(route("internal", action, eligible=False), "deny")
            self.assertEqual(route("external", action, eligible=True), "deny")

    def test_only_enrolled_internal_agents(self):
        for tier in ("external", "unknown", None):
            for action in ("issue.list", "pull_request.create"):
                self.assertEqual(route(tier, action, eligible=True), "deny")

    def test_deny_missing_authority_or_policy_errors(self):
        for action in ("issue.list", "pull_request.create"):
            for eligible, errors in ((False, False), (None, False), (True, True), (True, None)):
                self.assertEqual(route("internal", action, eligible=eligible, errors=errors), "deny")

    def test_unsupported_actions_stay_disabled(self):
        for action in ("status.write", "pull_request.approve", "repository.delete",
                       "document.read", "unknown", None):
            self.assertEqual(route("internal", action, eligible=True), "deny")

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
            ("arguments", "sourceRepository", "repo-8"),
            ("arguments", "head", "other-branch"),
            ("arguments", "base", "other-base"),
            ("arguments", "title", "Another title"),
            ("arguments", "body", "Another description"),
            ("grant", "revision", 2),
        ):
            changed = deepcopy(INTENT)
            changed[section][field] = value
            self.assertFalse(admit(self.db, changed))
        for field in ("agent", "task", "sender", "nonce", "manifest", "idempotencyKey",
                      "connection", "route", "installation"):
            self.assertFalse(admit(self.db, {**INTENT, field: "different"}))
        self.assertFalse(admit(self.db, {**INTENT, "connectionRevision": 3}))
        self.assertTrue(admit(self.db, INTENT))

    def test_expiry_and_policy_change(self):
        self.assertFalse(admit(self.db, INTENT, now=INTENT["expires"]))
        with self.db:
            self.db.execute("UPDATE control SET policy='revision-8'")
        self.assertFalse(admit(self.db, INTENT))

    def test_approval_cannot_authorize_a_second_request(self):
        self.assertTrue(admit(self.db, INTENT))
        next_request = {**INTENT, "nonce": "new", "idempotencyKey": "pr-2"}
        self.assertFalse(admit(self.db, next_request))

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
