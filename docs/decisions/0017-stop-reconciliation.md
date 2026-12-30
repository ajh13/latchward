# D17 · Reclaiming a reservation after STOP

Proposed for review · Synthetic deployment only · Supersedes nothing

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
terminal result for that exact reservation before releasing it. Add a
`NeverStarted` result that permanently prevents execution. An ordinary
veto, an empty lookup, an unchanged digest, expiry and STOP itself all leave
open the possibility of a lost reply or a delayed copy. A timeout unlock
would break [D13](0013-v01-scope.md) fencing. Permanent quarantine on every
veto preserves safety but needlessly blocks recoverable targets.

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

1. Serialize final dispatch against STOP under the broker writer lock.
   Recheck exact active row, task, grant, policy, dependencies, revision and
   execution window. The executor independently verifies the signed admission,
   current locked pause/epoch, fence and plan before the synthetic effect.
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
   only after an irreversible veto (e.g. epoch change or expiry) or a separately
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

Proposed fixture bound with an injected clock: scan on restart and every
five seconds, allow two seconds per full lookup and application. With a
healthy worker, intact stores and available proof (or eligible seal), close
within seven seconds of eligibility. Count queue delay against this budget.
After 30 seconds unresolved, raise an operator-visible incident with the
slot, age and evidence IDs. Continue bounded read/repair attempts once per
minute. After escalation the healthy recovery bound is 62 seconds. No
unconditional unlock deadline exists. Operators can restore matching
evidence and request a recheck. There is no force-clear path.

On restore, remain paused, disable restored grants and advance the epoch.
Compare both histories and fence maxima before resuming any affected slot,
including reservations missing from a stale broker copy. Lost journal
continuity, unknown verifier continuity or an unprovable restore point keeps
the affected scope quarantined. Revisit before any non-atomic executor or
independent restore model. A real effect outside this journal would require
its own durable observation protocol.

## Acceptance after approval

Proposed tests only. First add receipt and journal tests, then broker recovery
and crash injection. Keep the existing no-proof conflict test.

- `stop_seals_before_start` and `start_wins_stop` force both orders, resume,
  delayed replay and a new fence. Assert zero or one start and precise audit.
- `seal_cannot_erase_start` and `foreign_proof_cannot_release` vary signature,
  generation, epoch, slot, fence and verifier. Assert denial and retained slot.
- `restart_both_at_each_commit` kills both fixtures at every row above,
  including failed broker audit. Check ledger, bounded rollback, no duplicate
  effect and no reused approval.
- `recovery_deadlines` and `restore_without_continuity` cover delayed evidence,
  escalation, lost journal and stale backup. Time alone never authorizes access.
