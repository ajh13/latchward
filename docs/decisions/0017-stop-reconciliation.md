# D17 · Reclaiming a reservation after STOP

Direction approved with amendments · Implementation pending · Synthetic deployment only · Supersedes nothing

## Failure to resolve

In [the rollout test](../../crates/broker/src/tests/rollout.rs)
`stop_veto_without_receipt_remains_fenced`, STOP and resume invalidate a
signed ticket. The executor correctly refuses it. The broker still records
Executing, reconciliation returns Unknown and the next valid request gets
Conflict. The test can count zero effects. The broker cannot use that counter
as evidence. [Execution](../../crates/broker/src/deployment.rs) calls the
controller before committing the phase change. [Receipts and replay
state](../../crates/synthetic/src/lib.rs) live in memory.

**Recommendation.** Once a ticket could exist, require a durable signed
terminal result for that exact reservation for automatic release. Only the
attested Unknown procedure below can close an unresolved case. Add a
`NeverStarted` result that permanently prevents execution. An ordinary
veto, an empty lookup, an unchanged digest, expiry and STOP itself all leave
open the possibility of a lost reply or a delayed copy. A timeout unlock
would break [D13](0013-v01-scope.md) fencing. Permanent quarantine on every
veto preserves safety but needlessly blocks recoverable targets.

## STOP linearization and proof requirements

Broker commit blocks new admissions and dispatches locally. Show **STOP
requested** until every affected executor has acknowledged the exact
generation and epoch with a verified durable receipt. A lost reply keeps
reporting conservative. For each executor, **STOP effective** for unstarted
work linearizes at its durable pause and epoch commit. Start checks the
stored generation and epoch for equality and pause for false inside the
same single-writer transaction as the effect. A previously delivered ticket
can win before that fence. Record that outcome. Resume requires confirmed
STOP, a newer durable epoch and matching acknowledgement before reopening.

NeverStarted requires all of the following.

1. The executor is the sole path to the effect. No usable upstream credential
   exists elsewhere. Model this with a closed fixture, without credentials.
2. One writer serializes start, seal and epoch transitions. Require durable
   commit with fsync through the storage stack, continuous history and no
   pruning before reconciliation. Suspect continuity yields Unknown.
3. The canonical request digest binds typed arguments, exact destination,
   grant and policy versions and epoch via the immutable intent. Bind both
   generations too. Require evidence of the committed admission before start.
4. Start is the atomic fixture effect commit. For multi-call plans reserve
   and fence each sub-effect separately before any call. Start each at the
   durable point of no return before its call. A crash after that point may
   mean Unknown. Never attest the whole plan as unstarted unless every
   sub-effect is sealed unused. Disable unsupported decomposition.

## Two durable records

- The broker commits intent, spent approval if required, admission, exclusive
  service/environment slot, monotonic fence, expected verifier and immutable
  ticket body together **before signing or exposing it**. Recovery can
  identify the reservation even if the signer never returned. Treat every
  such Approved row as possibly issued. Never refund or reissue authority.
- The synthetic executor owns a separate durable journal per stable slot.
  Persist the highest fence, active operation, consumed identities, previous
  authorized revision pair (including absence), observed fixture state,
  decision and signed receipts. Commit the simulated effect, replay barrier
  and Verifying receipt atomically. Likewise commit each terminal transition,
  ledger update and receipt together before replying. A restart reopens the
  same journal. Never silently initialize an empty replacement.
- Version and domain-separate admission, reconciliation request and receipt
  signatures. Bind issuer, executor identity and journal lineage, slot,
  inventory generation, intent hash, fence, ticket epoch and expiry. Receipts
  also bind sequence, outcome, observed epoch, event time, reason code and
  applicable observation and health evidence hashes. Pin the verifier at
  admission. Never take it from a response. Retain evidence through recovery
  and reject superseded fences permanently. No live signing service is in scope.

## Who may change state

| Broker state | Required evidence or action | Next state and slot |
| --- | --- | --- |
| Approved | Commit a dispatch attempt and audit before handoff | Executing, held |
| Approved or Executing | Confirmed pre-effect veto with signed NeverStarted | Aborted, released |
| Executing | Signed start and observed desired digest | Verifying, held |
| Any active phase | Lost reply, restart, incomplete or inconsistent evidence | Unknown, held with last verified phase |
| Unknown | Consistent durable start only | Verifying, held |
| Unknown with no verified start | Valid NeverStarted | Reconciled as Aborted, released |
| Executing, Verifying or Unknown | Verified start and matching terminal evidence, including any missed transitions | Committed or RolledBack, released and marked reconciled on recovery |

1. Serialize the broker's final dispatch check against local STOP requests.
   Recheck exact active row, task, grant, policy, dependencies, revision and
   execution window. The executor independently verifies the signed admission,
   its own durable epoch fence, current plan and slot before the effect.
   Keep lock order broker then executor, with bounded local transactions only.
   If STOP wins, no start. If start wins, only D13 verification and exact
   pre-authorized rollback may finish within the original window.
2. On a verified pre-start veto, serialize refusal with start in the same
   executor journal. Validate provenance and reservation identity even for
   stale tickets. With continuous history, no start and no conflicting fence,
   durably consume the fence and sign NeverStarted in one transaction.
   Every delayed copy must fail, even after resume or restart. A bad signature
   cannot consume a fence. If start won, return existing evidence instead.
3. For recovery, commit an audited lookup before executor access, even while
   paused. An authenticated broker request may seal an unused reservation
   only after a proven epoch fence or a separately
   authorized cancellation. Serialize this with dispatch. A missing row alone
   cannot authorize sealing. Recovery has no start or approval operation.
4. Verify the signed history, phase order, exact binding and current
   observation against the admitted plan. Commit requires health obligations.
   Rollback requires the previous digest and restored prior ledger tuple.
   Effect timestamps must precede expiry. A later lookup or seal can record
   history without extending execution time. Reject contradictory evidence
   even if signed. Under `BEGIN IMMEDIATE`, compare the active slot, intent,
   fence and prior phase, persist verified evidence, append the outcome and
   release exactly one matching row atomically. Replay of identical evidence
   is read-only. Audit mismatches and retain the fence. Include intent,
   policy and grant versions and evidence hashes in the audit.

## Failure and progress budget

| Interruption | Recovery |
| --- | --- |
| Before reservation commit | No ticket can escape. No work to resume. |
| After reservation or attempt, before executor commit | Lookup only. A still-valid unused ticket remains fenced until authorized cancellation or invalidation permits sealing. |
| After start, before health | Recover Verifying. Never repeat start. Missing evidence or expired recovery authority leaves Unknown. |
| After seal, commit or rollback, before broker commit | Re-read the same durable proof. Broker transaction failure including audit failure leaves the slot held. |
| After broker commit, before response | Read terminal history by intent. A later reservation is untouched. |

Operator wait targets only. With an injected clock, scan on restart and every
five seconds, allow two seconds per full lookup and application. With a
healthy worker, intact stores and available proof (or eligible seal), close
within seven seconds of eligibility. Count queue delay against this budget.
After 30 seconds unresolved, raise an operator-visible incident with the
slot, age and evidence IDs. Continue bounded read/repair attempts once per
minute. Missing either target or reaching execution expiry without proof
leaves Unknown. Expiry never proves NeverStarted. Before admission, expired
approval requires fresh review. Once spent, approval stays burned. Its TTL
cannot shorten or extend the separately bound execution window. Neither
clock restarts on STOP, resume or lookup.

## Unknown closure and retention

If definitive receipts remain unavailable, require a separately authorized
operator attestation with independently verified upstream evidence (fixture
observations only), exact reservation, final disposition and proof delayed
work is fenced. Atomically audit actor, reason, evidence digest, old and new
state and release of the matching slot. Preserve the Unknown event. Without
evidence keep the lock indefinitely. No timeout or force-clear path.

The review UI shows the previous intent, reservation and NeverStarted versus
Unknown explicitly. Block repeats while unresolved. Require a new request,
nonce, exact review and fresh consent for re-approval. No one-click replay.
Retain fixture history indefinitely. Future pruning requires reconciliation,
witnessed archival and expiry of retention and holds. Retain generation,
epoch and fence maxima and consumed-ticket barriers permanently.

## Store loss and seams with D18 and D19

Broker-store loss is unrecoverable by design. Re-enroll from scratch and
reissue grants in a new generation. Executor-store loss means permanent
quarantine unless old executor credentials are revoked and operator
attestation of that revocation is recorded as a security event. Only then
allow a new executor generation. Replacement cannot clear historical Unknown.

For a verifiable stale restore, remain paused, disable restored grants and
advance the epoch above broker, executor and D19 witnessed high-water marks.
Executors monotonically reject older broker generations and epochs, including
after restart. Require D19 recovery authorization and effective STOP before
resuming. D18 schema invalidation aborts outstanding old-schema authority.
Reconcile old reservations as evidence only, never dispatch or finish under
invalidated authority. D19 records catalog and graph versions on each event.
Compare both histories and fence maxima before resuming any affected slot,
including reservations missing from a stale broker copy. Lost journal
continuity, unknown verifier continuity or an unprovable restore point keeps
the affected scope quarantined. Revisit before any non-atomic executor or
independent restore model. A real effect outside this journal would require
its own durable observation protocol.

## Acceptance criteria

Proposed tests only. First add receipt and journal tests, then broker recovery
and crash injection. Keep the existing no-proof conflict test.

- `requested_until_durable_epoch`, `lost_executor_requires_revocation` and
  `unknown_requires_attestation` cover acknowledgement loss, store replacement,
  retained evidence and the repeat-review interlock.
- `stop_seals_before_start` and `start_wins_stop` force both orders, resume,
  delayed replay and a new fence. Assert zero or one start and precise audit.
- `seal_cannot_erase_start` and `foreign_proof_cannot_release` vary signature,
  generation, epoch, slot, fence and verifier. Assert denial and retained slot.
- `restart_both_at_each_commit` kills both fixtures at every row above,
  including failed broker audit. Check ledger, bounded rollback, no duplicate
  effect and no reused approval.
- `recovery_deadlines` and `restore_without_continuity` cover delayed evidence,
  escalation, lost journal and stale backup. Time alone never authorizes access.
