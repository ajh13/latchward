# D22 · New generations and content-addressed visits

Proposed · Synthetic only · Blocks D20 and D21 implementation pending review

This would amend the migration and first-grant rules in
[D20](0020-first-catalog.md) and the identity required **at match time**
in [D21](0021-typed-predicates.md). All other requirements remain.
The [D19 event v2 proposal](../d19-event-v2.md) needs separate review.
Neither proposal grants runtime authority.

## D20 applies only to new generations

A restored schema-1 database cannot establish an unused bootstrap right.
It may also omit a reservation that still excludes another change. Using
a new database alone would lose that exclusion. The owner must prove
both the lineage and the complete set of held targets.

1. Freeze new work on the predecessor. Obtain effective executor STOP
   above retained epochs, reconcile under [D17](0017-stop-reconciliation.md)
   and invalidate old authority before sealing. Preserve unresolved slots,
   charges, spent approvals, nonce history and fence floors. Record and
   independently verify the final heads and freeze boundary. STOP stays
   requested until executor acknowledgement.
2. Keep sealed schema-1 stores read-only, including on restore. Permit
   verified evidence reads only. No DDL, migration, publication, reseeding,
   resume or new grant in those stores. Never run bootstrap on an existing
   generation. A missing predecessor is not proof of a first installation.
3. Extend D20's externally pinned manifest with predecessor owner, stream,
   generation, sealed heads and a canonical sorted list of **every** held
   slot. Bind each entry to its stable provider, service and environment
   identities, original generation, reservation evidence and fence floor.
   Include active, quarantined and unresolved Unknown slots and inherit
   exclusions from earlier generations. Preserve independent Stale blocks.
   Require a positively verified empty list even for a first installation.
4. Recompute the list against the sealed history, independently retained
   monitor and witness checkpoints and executor evidence. Require exact
   agreement at create and open. Refuse activation on an omission, duplicate,
   unknown target, stale pin, irreconcilable gap or unprovable completeness.
   No generation change, rename, alias or inventory remap frees a target.
   Where correspondence cannot be proven, keep the ambiguity quarantined.
5. Create once on a fresh path with independently proven unused generation,
   fresh enrollment and grant review. Anchor the new genesis, predecessor
   commitment and monotone floor synchronously. Retain D20's independent
   administrative snapshot, distinct operator, explicit resume, Red passkey
   approval and witnessed publication. Reject rights covering excluded
   targets and refuse any direct or downstream visit to them at resolution,
   review, reservation and dispatch. Require the executor to verify the
   pinned exclusions before execution. A policy allow cannot waive a hold.

### One first-publication grant

An expired, revoked or burned initial grant ends that generation. Permanently
record the disposition and witness it. If custody fails, block locally and
raise an independent alarm. Never replace, extend or refund the right.
Starting again requires a fresh generation and the entire predecessor check,
including holds from a failed generation.

Reservation consumes the grant once. A **burn** is a spend that cannot
complete the authorized first publication. Successful publication exhausts
the bootstrap right and leaves the published generation operational only
after all D20 custody and release checks. A refusal before reservation
leaves an unexpired, unrevoked, unspent grant subject to fresh review.
Uncertain spend or switch status blocks the generation pending verified
reconciliation. Recover only an existing committed result. Never repeat
the switch or infer non-execution from missing evidence.

[Terminal retirement](../plan.md#proposed-red-retirement-for-terminal-legacy-history-only)
remains a separate proposal. D22 supplies no way to remove an exclusion,
release Unknown, reconstruct a missing nonce or retire Stale history.

## D21 matches facts before binding content

[Direct dependencies](../../crates/core/src/closure/seed.rs) use the
content digest as both resource ID and input for an artifact. Requiring
a literal future ID in every standing alternative makes a new image
impossible to match. Omitting the ID from the resulting permission would
let a second image reuse it.

For content-addressed dependencies only, permit a bounded predicate on
attested facts about the specific digest and broker-computed comparisons
between the pinned previous and desired snapshots. Pin the fact source,
subject, scope, freshness, resource kind, provider, permitted generations
and relation to the exact parent. Use D21's finite grammar and prove task
containment in a single parent alternative. Keep ordinary resource identities
and generations exact. No arbitrary digest wildcard, agent-supplied diff,
tag, inferred attestation or combining partial matches.

The broker verifies the evidence for each digest, recomputes comparisons
and instantiates the exact resource ID, generation, action and input digest
for **each** visit. Retain both sides of the diff and every dependency in
[D18](0018-effect-closure.md) closure. Bind the concrete digests, facts,
comparisons and paths in the graph, intent, review when required, permits
and admission. Recheck at dispatch and verify at execution. Another matching
digest always needs a new intent and permits. Rollback stays limited to the
exact authorized predecessor and window.

### Proposed failing examples

These tests are proposals only. No gate credit.

- `standing_image_grant_covers_new_digest_only` uses D18's enrolled worker,
  explicitly ordinary service and environment, and proven empty trigger
  list. An unexpired grant names the trusted artifact source and permits
  one image change. A new attested digest B replacing A can qualify without
  prelisting B. Check unchanged configuration, data, privileges, inventory,
  routing and disruption bounds, including unchanged access dependencies.
  Require complete closure, Green eligibility, task, budget and every Cedar
  permit. Check distinct exact visits for A and B. Substitute C after
  reservation, even with valid facts, and reject the old permits. Also test
  a tag, wrong attestation subject, simultaneous config change, protected
  service and missing trigger evidence. None gets standing access.
- `new_generation_preserves_every_hold` checks an omitted Unknown, alias,
  indirect visit, prior exclusion, stale head, read-only restore and verified
  empty genesis. Check no write to old stores or dispatch to a held target.
- `failed_first_grant_ends_generation` races expiry, revocation and STOP
  with reservation and custody. Reopen after burn and after a successful
  commit with a lost reply. Assert no second spend, switch or seed.

Assert bounded audit evidence and no unauthorized effect or release on
each refusal. If audit fails, require independent evidence of the outage.

## Alternatives and consequences

In-place migration would require proving legacy recovery completeness and
safe policy rotation in the original store. A fresh store without inherited
holds can double-book a target. Literal content lists still suit singletons.
Open-ended matching cannot prove containment. This choice costs independent
inventory review, retained storage and potentially permanent exclusions.
Revisit before changing the evidence model, adding a release path for held
targets or supporting a new class of attestation.
