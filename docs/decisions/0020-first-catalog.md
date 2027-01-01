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

Provision one independently reviewed fixture manifest outside the broker.
Give its maintainer a single expiring right to **request** the exact first
release. The existing operator must approve its complete Red intent. This
proposal depends on [D19 synchronous Red custody](0019-audit-custody.md)
and the [D21 predicate proposal](0021-typed-predicates.md). Keep publication
disabled until the prerequisites in the [plan](../plan.md#publication-and-migration-blockers)
are implemented and tested.

The owner establishes the snapshot outside the system under test. No
runtime installer, agent tool, default maintainer or empty-store fallback.
The administrative catalog covers the complete effects of the initial
`inventory.map` publication and separate `policy.grant` requests. It confers
no data access or general policy replacement right. Bind the independent
grant review to the manifest. Never derive it from the old grant database.

### Bind one release

Compute one domain-separated release digest over a canonical, versioned
tuple. Include owner, stream generation, release number, catalog bytes,
Cedar bundle bytes, both Cedar schemas
([base](../../crates/broker/src/policy.cedarschema) and
[scoped](../../crates/broker/src/scoped.cedarschema)), catalog and intent
schema identifiers and digests, resolver version, exact predecessor
release digest and monotone schema floor. Pin the witness event schema
in the manifest too. Use typed, length-delimited component commitments
in a fixed order. Reject missing, extra, duplicate, ambiguous or
incompatible components. A change to any member changes the release.

The administrative snapshot is the first predecessor. The initial
manifest pins its digest and the permitted first successor. Keep the
manifest digest outside the release tuple to avoid circular references.
Stage validated bytes immutably by digest. One conditional transaction
switches the active release pointer, its floor and the recorded outcome
together. Readers resolve every member through that one pointer. No
independent policy, schema or catalog switch. This initial right covers
only the pre-reviewed first bundle. Later changes require the preceding
release's explicit authority for every affected administrative action,
including policy changes. The current broker cannot rotate a stored
policy pin.

### Startup and independent authority

- **Required input.** Supply the expected manifest digest through a
  trusted fixture-owner input outside the broker store on every create
  and open. Recompute it over the supplied canonical manifest bytes.
  Bind owner, generation, inventory, administrative and first release
  digests, schema floor, witness and monitor pins, operator verifier,
  enrolled maintainer identity, separately reviewed grant IDs, predicates,
  budgets, revocation status, validity interval and pin generation.
  Neither a local row nor the candidate may choose the expected digest.
- **Create once.** Require a fresh path and independently confirmed unused
  generation. Record the genesis manifest commitment and floor. Obtain signed custody
  before enabling requests. An interrupted create enters recovery. Never
  retry it as an empty installation.
- **Open existing.** Require an existing initialized store. Never create a
  file, run initialization DDL, seed rows or install defaults on open.
  Verify the manifest, active release bytes, supported schemas, floor and
  generation against a fresh independent checkpoint. Refuse startup if
  the witness is unavailable or a checkpoint, pin or history is missing,
  stale or inconsistent. Preserve local containment and evidence repair.
- **Consumption.** Through a separately authorized recovery verifier,
  compare the complete witnessed history from genesis with the retained
  monitor head and local tail. Derive initial grant consumption from
  witnessed reservations keyed by owner, generation, manifest and grant
  ID. A witnessed spend is permanent. A local spend awaiting custody,
  possible lost tail or ambiguous history blocks reuse and startup until
  resolved. Absence from a stale copy cannot prove unused authority.
  The delivery worker gains no readback. Broker loss requires a new
  generation, fresh enrollment and grant review.
- **Separation.** Pin an operator verifier distinct from the maintainer.
  One maintainer holding separate keys cannot provide independent review.
  Require independently controlled fixture roles. Record opaque maintainer
  and operator IDs, operator verifier fingerprint, manifest and release
  digests, prior authority, review evidence, decision and reason in the
  witnessed security history. Never export passkey material.
- **Pin lifecycle.** Rotate through a separately approved Red transition
  binding the old and new pins, effective generation, revocations and
  predecessor. Witness the transition before switching the external input.
  Fail closed on disagreement. Recheck revocation and expiry before issue,
  reservation and use. Revocation before use invalidates outstanding
  authority. Expiry has no extension, including after STOP or downtime.
  Rotation never renews a grant or unspends it. Lost trust requires D19
  dual-control recovery. The bootstrap grant cannot rotate its own pins.

### Publication ceremony

1. For migration, freeze ordinary work, obtain effective executor STOP,
   reconcile invalidated reservations under [D17](0017-stop-reconciliation.md),
   invalidate schema-1 authority and synchronously anchor D18's floor.
   Preserve held slots and charges. After explicit resume and executor
   acknowledgement allow only the pinned administrative scope. Issue a
   fresh sender-bound task under the reviewed schema-2 grant.
2. The broker reads bounded candidate bytes, rejects noncanonical input,
   validates schemas, typed predicates, aliases, graph limits, resolver
   compatibility and Cedar with zero errors. Recompute every digest
   locally. Derive the displayed diff from those same retained bytes and
   the verified predecessor. Show exact old and new digests, mapping,
   sensitivity, rule, policy, schema and limit changes, actors, effects,
   obligations, reason and expiry. Discard caller-supplied hashes and diff
   text as evidence. Rehash before use.
3. Resolve the complete closure under the prior authority only. Require
   explicit zero-error Cedar authorization for every affected action,
   all permits and fresh operator passkey approval of the exact Red
   intent. Atomically reserve once, consume approval, grant and permits,
   and record admission. Obtain synchronous witness custody outside the
   writer lock. Before switching, reacquire the writer and recheck the
   reservation, witnessed receipt, bytes, task, grant, pins, revocation,
   predecessor, expiry, floor and STOP epoch. Only one publisher can win.
4. Require synchronous custody of the outcome and bounded release decision
   before returning a result or enabling ordinary access. Revalidate again
   after waiting. Data grants require separate Red `policy.grant` review,
   new IDs and attenuated tasks. If needed, pin a separate initial issuer
   with its own expiring single-use grant. No self-grant, standing
   administrative authority, transfer between grants or recovery powers.

### Interrupted or refused publication

| Boundary | Required disposition |
| --- | --- |
| Invalid candidate, policy refusal or operator rejection before reservation | Audit the rejection. Leave the predecessor active. Discard the challenge. No spend or automatic retry. Require fresh review if still eligible. |
| Expiry, revocation, rejection of custody or STOP during the admission wait | No switch. Burn reserved authority permanently. Record abort if non-execution is proven. Keep Unknown held otherwise. Enforce local STOP immediately and report requested until executor acknowledgement. |
| Crash before switch commit | Verify local and witnessed history. A proven uncommitted switch leaves the predecessor active. Preserve every committed spend. If the reservation or outcome is uncertain, quarantine and reconcile without another publication attempt. |
| Crash after switch commit, before reply | Verify the exact committed successor and recover its existing outcome. Complete custody and release checks only. Never rerun the switch or roll back the floor. |
| STOP, expiry or custody loss after switch, before release | Keep the committed history, withhold release and ordinary access, record the interruption and reconcile. No timeout, refund or automatic resume. A conflicting history requires D19 recovery. |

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
- `release_is_indivisible` changes each component and replaces staged bytes
  after review. Verify the diff, release identity and predecessor check.
- `opening_never_initializes` removes the store, external pin or witness.
  Check that no file, grant or authority is seeded.
- `witnessed_spend_survives_pin_rotation` exercises stale restoration,
  role overlap, pre-use revocation, expiry and both sides of switch commit.

Assert the denial and bounded audit evidence in every negative case.
For unavailable audit storage assert no effect and an independent
integrity signal per D19.
