# D20 · Who authorizes the first schema-2 catalog?

Proposed · Operator decision required · Synthetic only · Supersedes nothing

## Decision requested

May the fixture start from an independently pinned, read-only catalog
and Cedar bundle that describe **only** the first administrative requests?
The first operational catalog would still require its own Red review.

[D18](0018-effect-closure.md) requires a trusted catalog to resolve every
request, including a change to that catalog. It also invalidates all
schema-1 grants, tasks and approvals. If the candidate supplies the rules
for its own publication, it can call its maintainer ordinary, omit a
dependent effect or redirect its own target. The [legacy administrative
simulation](../../crates/broker/src/deployment.rs) only records a digest.
A successful simulation cannot establish schema-2 authority.
[Scoped policy diagnostics](../evidence/effect-closure.md#scoped-policy-diagnostics)
likewise cannot install a policy.

## Recommendation

Make the initial trust assumption explicit in the fixture. The fixture
owner supplies an immutable manifest independently of the broker database,
requester and candidate. Model this as a precondition established outside
the system under test, like the independent executor identity in
[D17](0017-stop-reconciliation.md). There is no runtime installer, default
maintainer, agent tool or fallback on an empty database.

The manifest commits to the fixture owner and generation, existing operator
verifier, separately enrolled maintainer identity, exact initial inventory,
schema floor, resolver version, administrative catalog and scoped Cedar
bundle digests. Include the exact first candidate digest, grant bounds and
expiry. The administrative catalog covers the full effects of the initial
`inventory.map` and `policy.grant` requests. It confers no data access,
standing privilege, policy replacement, recovery authority or permission
to change its own pins.

1. **Before admission**, verify the independent manifest and the
   [D19](0019-audit-custody.md) checkpoint for this owner and generation.
   Anchor the manifest commitment with the schema floor. For migration,
   first freeze requests, fence STOP, invalidate previous authority and
   reconcile old reservations as specified in D18. Preserve budget
   history and held slots. No new operation may run while stopped.
2. **After explicit resume and executor acknowledgement**, enable only
   the pinned administrative scope. The initial condition includes an
   independently reviewed, expiring schema-2 request grant for the
   maintainer, limited to publishing the exact candidate once. Require
   evidence of that grant review tied to the manifest. Never derive it
   from the old grant database. Issue a fresh sender-bound task at the
   current epoch. The maintainer cannot approve it.
3. **Publish under the prior authority.** Derive the exact Red
   `inventory.map` intent from the pinned administrative view. Require
   explicit zero-error permissions and fresh operator passkey consent.
   Display actor, old and new versions and digests, changed mappings,
   sensitivity, rules, limits, reason and expiry. Consume approval and
   reserve once. Record admission and obtain synchronous witness custody.
   Revalidate the pins, grant, task, epoch and expected predecessor
   before committing the change. No candidate rule participates in
   authorization. A race loser is audited and cannot retry spent consent.
4. **Keep ordinary access disabled** until the publication outcome and
   release are witnessed. Data grants require distinct reviewed Red
   `policy.grant` requests, fresh IDs and attenuated tasks. If the fixture
   needs an initial grant issuer, pin its separately reviewed and bounded
   request grant in the same manifest. It cannot grant to itself, extend
   bootstrap authority or use the publication grant. Retire each initial
   permission on use or expiry. Later catalog updates require the current
   trusted catalog and fresh independent authority.

The witness records custody. It cannot appoint the maintainer. Missing
pins, expired initial authority, replay, partial activation, a lost reply
or a restored earlier snapshot never recreate an initial grant. Keep
unresolved work held for D17 reconciliation and apply D19 quarantine
and dual control on restore. Broker loss requires fresh enrollment
under a new generation. Never reset the same generation to first use.

## Alternatives and consequences

- **Supply an already operational fixture snapshot.** This minimizes
  setup and proves steady-state changes. It leaves the first publication
  and transition untested. Choose this if first publication should remain
  outside the v0.2 proof.
- **Let the candidate or a legacy mapping grant authorize publication.**
  Reject. The former permits self-authorization. The latter crosses the
  D18 invalidation boundary.
- **Use the proposed fixed administrative snapshot.** This exercises
  the first publication and the transition with narrowly bounded inputs.
  It relies on an independently provisioned initial review and does
  not prove secure provisioning. Revisit before any real backend or
  change in who can establish the initial pins.

## Evidence required after approval

These are proposed tests. None has run or counts toward a gate.

- `first_publication_requires_pinned_authority` checks the allowed
  path, missing review, wrong maintainer, candidate self-authorization,
  substituted digest and attempted use of schema-1 consent.
- `initial_grants_cannot_be_exchanged` checks publication versus grant
  issuance, self-grant, expiry, attenuation and replay.
- `publication_rechecks_after_custody` races STOP, revocation and a
  second publisher against witness delivery. Verify zero unauthorized
  commits and no refund of spent approval.
- `restore_cannot_reseed_catalog` checks missing and rolled-back stores,
  stale checkpoints and a crash after publication before release.
  Recover the existing outcome or quarantine. Never publish twice.

Assert the denial and bounded audit evidence in every negative case.
For unavailable audit storage assert no effect and an independent
integrity signal per D19.
