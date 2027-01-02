# Implementation plan

Use the [v0.1 release checklist](v0.1-gates.md) for current work. The historical roadmap predates the amended scope.

## D17 follow-up

- [x] **Cold-start journal load** · [Synthetic process evidence](v0.1-gates.md#gate-7-evidence-boundary)
  covers interrupted start, retained replay barriers, terminal proof and
  invalid history with an independent fixture identity and exact head.
- [x] **Executor loss quarantine** · [Fixture tests](../crates/broker/src/tests/rollout/loss.rs)
  cover permanent loss evidence, retained slots and rejection of returning
  journals. A verified audit suffix carries quarantine across restore.
- [x] **Generation replacement after permanent loss** · [Synthetic tests](../crates/broker/src/tests/rollout/replacement.rs)
  verify revocation and passkey attestation before the pinned generation
  changes. Prior Unknown slots stay held. Broker loss requires fresh
  enrollment and grants.
- [x] **Generation audit follow-ups** · Retain historical revocation proof
  across binding changes. Audit repeat reads. Verify delayed fence and
  seal rejection, independent ceremony replay and spent-review recovery.
- [x] **Restart inputs** · [Recovery tests](../crates/broker/src/tests/rollout/recovery.rs)
  reconstruct the admitted intent by digest for evidence lookup. A legacy
  reservation without the recovery record stays held.
- [x] **Interrupted cancellation** · Recover a signed seal after a failed
  broker commit. Require the exact spent cancellation admission before
  releasing the held slot, even after restart.
- [x] **Recovery scheduling** · [Worker tests](../crates/broker/src/tests/rollout/scheduler.rs)
  cover startup, the first tick, queue expiry, retained incidents and
  minute retries across restart. The fixture owner runs the worker.
- [x] **Retained synthetic service evidence** · Signed observations of
  start and terminal state survive executor-file loss. Require the original
  verifier and exact revocation. No release on evidence alone.
- [x] **Closure evidence review** · Check the admitted plan against
  the paired observations and original generation. Keep damaged cases
  visible and held. A proposal grants no authority.
- [x] **Attested closure** · [Passkey tests](../crates/broker/src/tests/rollout/closure.rs)
  cover fresh consent, revoked authority, rechecks, replay and atomic
  release of one exact reservation after permanent executor loss.
- [x] **Incident visibility and repeat review** · [Tests](../crates/broker/src/tests/rollout/repeat.rs)
  cover held standing requests, stale passkey challenges and consent,
  nonce reuse and incomplete reservation history.
- [x] **Pinned ticket and seal signatures** · [Lineage tests](../crates/broker/src/tests/rollout/lineage.rs)
  cover two generations sharing an issuer, retained ticket corruption
  and a changed fence before sealing.
- [x] **Signed outcome history** · [History tests](../crates/broker/src/tests/rollout/history.rs)
  check ordering, health, ledger and prior evidence even with a valid
  signature. Recover a missed start atomically with the terminal result.
- [x] **Terminal readback** · [Process tests](../crates/broker/src/tests/rollout/cold_start.rs)
  cover lost replies before and after broker commit. A conflicting
  restored projection cannot release the slot.
- [x] **Remaining process exits** · [Five child-process cases](../crates/broker/src/tests/rollout/exits.rs)
  cover reservation failure, exit before signing, dispatch before start,
  a lost start and failed seal audit. Independent fixture pins required.

## D18 follow-up

- [x] **Bounded topology** · [Core tests](../crates/core/src/closure/tests.rs)
  exercise reachability, path floors, SCC depth and raw limits.
  [Resolver assumptions](evidence/effect-closure.md) require trusted facts.
- [x] [Catalog identity and aliases](evidence/effect-closure.md#alias-and-identity-boundary)
  bind complete mappings, preserve arguments and count alias edges.
- [x] [Typed root and mandatory dependencies](../crates/core/tests/properties/seed.rs)
  include previous and desired access, disruption and environment floors.
- [x] [Bounded Red review](evidence/effect-closure.md#bounded-uncertainty)
  models one binary fixture selector. Eight distinct permits maximum.
  All other unresolved cases stay blocked. Executor enforcement remains open.
- [x] [Scoped intent and permit requests](evidence/effect-closure.md#schema-2-binding)
  preserve original bindings, all paths and each argument in one set.
  Equality does not authorize admission.
- [x] [Grant and task containment](evidence/effect-closure.md#grant-and-task-containment)
  checks proposed rights against a single parent, without installing it.
- [x] [Unsupported operations](evidence/effect-closure.md#unsupported-downstream-execution)
  stay disabled in scoped diagnostics even with permissive Cedar rules.
- [x] [Scoped Cedar diagnostics](evidence/effect-closure.md#scoped-policy-diagnostics)
  check every input with audited results, separate from the legacy bundle.
- [x] Approve the designs for [first catalog authority](decisions/0020-first-catalog.md)
  and [typed predicates](decisions/0021-typed-predicates.md). The broker
  must instantiate exact visits under independent predecessor authority.
- [ ] Implement bounded predicate validation, containment and exact visits.
  Keep publication disabled pending [migration prerequisites](#publication-and-migration-blockers).
- [ ] Reviewed catalog publication, scoped grants, pinned policy, review and
  atomic permits. Recheck the full binding at admission and dispatch.
- [ ] Schema 2 cutover, executor enforcement and witnessed recovery.

## D19 follow-up

- [x] [Event boundary](evidence/witness.md#event-boundary) · Canonical
  fixture format, explicit closure absence and negative decoder tests.
- [x] [Batch boundary](evidence/witness.md#batch-boundary) · Reject
  discontinuity, cross-stream substitution, oversized ranges and rollback.
- [x] [Witness commit](evidence/witness.md#witness-commit) · One pinned
  append handle, exact signed checkpoints and atomic ingress records.
- [x] [Replacement insert guards](evidence/witness.md#replacement-insert-regression)
  cover broker and synthetic evidence stores, including row ID conflicts.
- [x] [Cold reopen](evidence/witness.md#cold-reopen) · Replay the entire
  signed prefix against an independently retained identity and head.
- [x] [Checkpoint comparison](evidence/witness.md#independent-checkpoint-comparison)
  checks both copies and the prior pin in one witness snapshot.
- [x] [Transport history](evidence/witness.md#monitor-transport-history)
  records attempts, failures, matched receipts, repeats and alarms.
- [x] [Read-only monitor replay](evidence/witness.md#monitor-replay)
  recovers signed positions, interruptions, failures and retained alarms.
- [x] [Checkpoint time](evidence/witness.md#checkpoint-time) · Exercise
  fresh skew, replay without time credit, heartbeat due and idle expiry.
- [x] [Pending age](evidence/witness.md#oldest-pending-age) · Pin commit
  ticks and check lag before applying partial acknowledgements.
- [x] [Delivery evidence](evidence/witness.md#delivery-faults-and-late-replies)
  distinguishes transient failure, integrity alarm and exact duplicates.
- [x] [Monitor recovery](evidence/witness.md#interrupted-monitor-confirmation)
  persists independent outage notices and repairs one missing monitor
  confirmation under separately retained pins. Use only the combined
  queue health for later lag checks.
- [ ] Keep ambiguous attempts, lost pins and integrity alarms blocked.
  Independent operational notification and dual-control recovery remain open.
- [x] [Source transaction](evidence/witness.md#source-transaction) · Roll
  back the whole fixture decision on schema or queue insertion failure.
- [x] [Ignored inserts](evidence/witness.md#ignored-evidence-writes) ·
  Require each audit, custody, monitor, ticket and receipt row.
- [x] [Authorization writes](../crates/broker/src/tests/authority_writes.rs)
  require registration, task changes, approval issue and spend, budget
  debits and idempotency before success.
- [x] [Required control changes](evidence/witness.md#required-control-changes)
  cover the STOP target, epoch, resume acknowledgement, restored grants
  and executor generation replacement.
- [x] [Rollout transitions](evidence/witness.md#rollout-transitions) ·
  Reject skipped phase changes and synthetic admin mutations. Withhold
  the live fence from an already recorded attempt.
- [x] [D17 dispatch durability](evidence/witness.md#dispatch-commit-boundary)
  commits Executing before handoff and rechecks authority under the
  final writer lock. Exercise deferred commit failure and lost delivery.
- [x] [Outstanding delivery](evidence/witness.md#outstanding-delivery) ·
  Commit exact request bytes before send and replay them after reply loss.
- [x] [Atomic receipt cursor](evidence/witness.md#atomic-receipt-cursor) ·
  Verify prior history, request and clock before committing the next proof.
- [x] [Source restart](evidence/witness.md#source-restart) · Replay a
  healthy file against independent owner evidence. Keep access blocked
  until verified catch-up in the timing model.
- [x] [Monitored delivery attempt](evidence/witness.md#monitored-delivery-attempt)
  compares the exact signed checkpoint and records transport failures.
- [x] [Scheduled delivery](evidence/witness.md#scheduled-delivery) · Start
  at boot, wake after commit, poll, drain the queue and retry with a
  bounded delay. Keep idle checkpoints fresh in the synthetic fixture.
- [ ] Integrate safe producers and negotiate the event version before
  activating writers. Cover every security event, including denials.
- [ ] Enforce lag at admission, dispatch and release. Require synchronous
  Red custody and recheck authority after each wait.
- [ ] Verify dual-control quarantine exit, gap commitments and restore
  against independently retained floors.

## Publication and migration blockers

These are open requirements for [D20](decisions/0020-first-catalog.md)
and [D21](decisions/0021-typed-predicates.md). Design approval grants
no runtime authority. The following work needs review before implementation.

- [ ] **Rotate policy on an existing store.** [Broker startup](../crates/broker/src/lib.rs)
  pins the policy fingerprint and rejects a mismatch. There is no rotation
  path. Reopening with new bytes cannot publish a release. Require an
  atomic predecessor-authorized transition, independently pinned startup
  and witnessed consumption. Never delete or reseed the store to change pins.
- [ ] **Carry recovery evidence in custody.** The current [D19 event](../crates/synthetic/src/witness.rs)
  lacks explicit slot, fence, ticket digest, recovery pin and policy bundle
  digest. A policy version and generic evidence digest cannot reconstruct
  those bindings. Version the event and deploy compatible validators,
  witness readers and monitor first. Require synchronous Red custody
  before cutover. Preserve the original immutable stream.
- [ ] **Account for permanently Stale slots.** The [repeat decision](../crates/broker/src/deployment.rs)
  checks every attributable approved reservation. Pre-pin history missing
  its nonce commitment or a missing admission with no fence leaves a slot
  permanently `Stale` once replay and busy checks clear. A fresh approval
  cannot repair that history. If attribution itself is missing, quarantine
  the ambiguity. Never infer success or a free slot from absence.

### Proposed Red retirement for terminal legacy history only

**Separate operator decision pending.** Keep affected slots blocked.
D20 and D21 approval does not authorize retirement or nonce derivation.

Freeze the exact slot at effective STOP. Require continuous independently
verified history, executor identity and fence evidence, plus a signed
terminal receipt, proven NeverStarted or an already validated terminal
attestation for every reservation. Any active reservation, unresolved
Unknown, conflicting proof or unprovable terminal state keeps the slot
held. Neither timeout nor retirement closes Unknown.

Require fresh Red passkey review of the slot, generation, chain head,
terminal evidence, fence high-water mark, reason and proposed retirement
boundary. Apply D19 dual control when recovery is involved. Obtain
synchronous witness custody and recheck all facts under the serialized
writer before recording a permanent retirement marker. Witness the result
before reuse. Preserve the full history, consumed nonces and fence floor.
Require a newer epoch, fresh grants and new admissions for future work.
Retirement cannot authorize an old request or clear other slots.

No backfill. The only exception proposed is a nonce commitment derived
from a retained record whose reconstructed canonical intent hashes to
the exact audited intent digest. Append the verified derivation as separate
witnessed evidence. Never rewrite a row or invent a missing admission,
fence, ticket, pin or outcome. Any mismatch leaves the slot blocked.

## Remaining v0.2 queue

1. [D18](decisions/0018-effect-closure.md) synthetic effect closure,
   permits and schema migration. Coordinate the rollback floor with D19.
2. [D19](decisions/0019-audit-custody.md) synthetic custody and recovery.
   Finish the [D17 restore requirements](decisions/0017-stop-reconciliation.md)
   for witnessed high-water marks, dual control and missing reservations.
3. GitHub handoff STOP design. The broker still releases its writer before
   the fake send. Require operator approval and a merged design before code.
4. Review dependency updates and reconcile final gates, evidence and CI.
   Keep deferred operator decisions and the phone gate separate.

## Historical roadmap

Status at draft 0.2 is design only. The [local checks](../scripts/check.py) exercise examples. The experiments below have **not** run. Each row can become an independent issue using the [task template](../.github/ISSUE_TEMPLATE/task.md). Record versions, disposable setup, expected and observed results, sanitized evidence and a recommendation.

## Phase 0 · Resolve the high-risk assumptions

| ID | Deliverable | Acceptance evidence |
| --- | --- | --- |
| T01 | Compare candidate identity providers using the same disposable client and protected resource | Record login, discovery, PKCE, exact audience, DPoP access-token binding, wrong-key rejection, replay, mTLS, same-client exchange and cross-client rejection or constrained behavior. Record RAR and CIMD separately. Update D06 with gaps and operating cost. |
| T02 | Minimal Rust rmcp adapter over a fake broker | Exercise list, call and pending status. Test [Codex, Claude Code and OpenCode](../examples/clients/README.md) separately for proof binding, task metadata, retries and revocation. Reject header/body mismatch, bad origin, unknown action and wrong audience. Compare agentgateway guardrail and authorization stages against the same inputs. |
| T03 | Native Cedar schema and table-driven policies | Test explicit permit, forbid, missing facts, diagnostic errors, approval for individually authorized external agents and denial of high-risk external actions. Verify [standing grants](design.md#standing-grants) across runs, agent and resource replacement, and revocation during an active task. Compare decisions with [the model](../tests/test_contract.py). |
| T04 | Rust intent codec and WebAuthn approval experiment | Verify RFC 8785 vectors including Unicode order and numeric edge cases. Reject duplicate fields, changed targets, stale policy, wrong origin, reused challenges and consent for another session. No production passkeys. |
| T05 | SQLite admission prototype with two independent connections and a fake provider | Exercise contention, competing approval consumers, STOP and standing grant revocation in both orders against admission, rollback on audit failure, duplicate key conflicts, crash before send and lost response after send. No duplicate effect or automatic resend. |
| T06 | Deployment and recovery drill | Test separated service identities, blocked direct gateway egress, vault backup and restore, independent witness continuity, a new generation and failure of old grants. Measure recovery time and data loss. Propose lag and retention limits for D05. |
| T07 | Release toolchain and transport experiment | Build on proposed targets. Capture negotiated TLS groups for capable and fallback peers. Check SSH settings and offline backup recovery. Document fallback policy. |
| T08 | Provider and platform evidence | Check provider permissions, resource identity and local file consent with disposable fixtures on exact versions. Keep unsupported operations off. |
| T09 | Naming and release governance | Review the recorded name collision, domain and package names before release. Choose release-signing and recovery identities. Do not publish packages as part of this task. |
| T10 | Audit and incident reconstruction | Run the [incident exercise](audit.md#worked-incident) with fake data. Verify independent evidence after broker loss, gap detection, redaction, clock skew, denied reads, unknown writes and refusal on storage failure. |
| T11 | Native and upstream connectors | Exercise [GitHub](../examples/github/README.md) against fakes. Compare scoped App access and an isolated read-only MCP connection. Test tool drift, destination substitution, revoked credentials, multi-agent attribution and no automatic fallback. |

**Suggested first implementation PR** pairs the decision evidence in T10 with T03. Create the smallest Rust workspace and policy crate with a locked dependency graph, test a synthetic principal and resource, and make diagnostics fail closed. No HTTP server or real credential is needed. Add working format, Clippy and test commands to CI and the agent guide in that PR.

## Phase 1 · First complete request

Use fake providers to show an agent listing issues in an authorized repository and a named external agent [opening a pull request after approval](design.md#a-pull-request-from-start-to-finish). Demonstrate an altered request, a denied merge, an ambiguous provider outcome and a signed audit receipt. Require enrollment, sender proof, task and policy checks, approval, STOP and reconciliation.

For the [first deployment](../examples/README.md), require the applicable T01–T06 checks, T08 and T10. Start with a bounded read, review its evidence independently, then enable one reviewed write. Keep destructive actions off. This plan authorizes no live tests.

Complete T11 before enabling a real upstream MCP connection. Add each [backend](backends.md) independently. Test the personal profile and selected document access next. Later work includes a local helper, additional workload attestation, isolated plugins, multiple owners and signature migration. Revisit offline delegation only with a revised STOP guarantee.

## Release gates

Before distributing a binary, require an audited dependency lockfile, Rust unsafe-code prohibition in project crates, formatting and Clippy gates, cargo-deny and cargo-audit, property tests for attenuation and revocation, fuzzing of parsers and paths, reproducible build instructions, SBOM, signed artifacts and provenance. Complete T07 and T09, publish measured recovery limits and document residual risks. No telemetry by default.
