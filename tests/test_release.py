"""T12 examples with synthetic GitHub and deployment evidence only."""

import unittest


def matches_review(approved, current):
    """Compare already verified evidence. This does not authenticate an issuer or admit work."""
    fields = ("repository", "pull", "base", "head", "method", "issuer", "context",
              "environment", "artifact")
    return (
        current.get("passed") is True
        and bool(current.get("publisher"))
        and current["publisher"] != current.get("issuer")
        and all(approved.get(k) and approved[k] == current.get(k) for k in fields)
    )


def confirmed_healthy(merge, artifact, observed):
    """Compare an independently collected observation to the intended rollout."""
    return (
        bool(merge and artifact)
        and observed.get("revision") == merge
        and observed.get("artifact") == artifact
        and observed.get("healthy") is True
    )


class ReleaseExamples(unittest.TestCase):
    def setUp(self):
        self.approved = dict(repository="repo-7", pull=12, base="base-a", head="head-a",
                             method="merge", issuer="verifier", context="review",
                             environment="staging", artifact="build-a")
        self.current = dict(self.approved, publisher="publisher", passed=True)

    def test_matches_reviewed_operation(self):
        self.assertTrue(matches_review(self.approved, self.current))

    def test_status_name_alone_cannot_authorize_release(self):
        for issuer in ("publisher", "unexpected"):
            evidence = dict(self.current, issuer=issuer)
            self.assertFalse(matches_review(self.approved, evidence))
        self.assertFalse(matches_review(self.approved, dict(self.current, publisher="verifier")))

    def test_changed_or_missing_evidence(self):
        for field in self.current:
            with self.subTest(field=field):
                evidence = self.current.copy()
                del evidence[field]
                self.assertFalse(matches_review(self.approved, evidence))
        for field in self.approved:
            self.assertFalse(matches_review(self.approved, {**self.current, field: "other"}))
        self.assertFalse(matches_review(self.approved, dict(self.current, passed=False)))

    def test_merge_alone_cannot_confirm_rollout(self):
        self.assertFalse(confirmed_healthy("merge-a", "build-a", {}))
        observed = dict(revision="merge-a", artifact="build-a", healthy=True)
        self.assertTrue(confirmed_healthy("merge-a", "build-a", observed))
        for field, value in (("revision", "old"), ("artifact", "wrong"), ("healthy", False)):
            self.assertFalse(confirmed_healthy("merge-a", "build-a", {**observed, field: value}))
