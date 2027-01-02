# Synthetic witness evidence

## Event boundary

[D19](../decisions/0019-audit-custody.md) requires an allowlisted event
before sealing an audit row. A valid hash chain can carry a leaked input
or an event a witness cannot read. Test the same strict decoder at both
boundaries, including duplicate fields, alternate encodings and unsupported
versions. Never repair stored bytes or skip an unsafe event.

Keep event format version separate from intent schema floor. Include
the catalog, resolver, graph and invalidation state, or a bounded reason
why there was no resolution. An admission permitting access requires
the resolved binding and principal, task and grant evidence.

The wire model permits fixed codes, counters and opaque references only.
Fixture IDs stand for independent opaque identifiers. A decoder cannot
tell whether a producer supplied a guessable hash in a fixed-width field.
Actual producers must use an independent opaque ID mapping. Never forward
the legacy JSON or drop its fields silently. Broker integration, producer
provenance, activation, backlog handling and custody remain open.

## Batch boundary

The sender must persist the exact canonical batch. The decoder checks the
independently pinned stream and prior checkpoint, every row including
its predecessor, and the claimed terminal position. A recomputed outer
digest cannot rescue a broken middle link. The first row must immediately
follow the last committed sequence. Owner, source, stream ID and generation
are part of the chain domain. Count all encoded bytes, including framing.
Reject the whole batch on overflow. Never truncate the proposed range.

An empty batch is a heartbeat, bound to a challenge and the same position.
It can advance a checkpoint only. The broker still needs to prove that
its own pending queue is empty before treating this as catch-up.
The versioned range uses checked counters. Exhaustion is an error.

## Witness commit

Give the delivery worker a handle for one stream with exactly one
operation, submitting canonical bytes. Keep signing, database access
and the clock behind that handle. Commit each complete batch and its
signed checkpoint with a witness-side ingress entry before returning
the receipt. Rejecting a batch records a bounded fault without echoing
untrusted input. A lost reply permits replay of only the exact bytes.
Returning the old receipt must not advance time or the chain.

Verify a receipt against independently pinned witness identity, verifier,
stream, expected cursor and outstanding request. A valid signature for
another request cannot move this cursor. Keep the proof synthetic.
Process isolation, clock skew, external monitoring, recovery and
delivery retries each need separate evidence.

## Replacement insert regression

SQLite replacement inserts can discard a row without running the delete
guard when recursive triggers are off. Reproduce against populated audit,
ticket, signed history, executor journal and observation stores, including
a conflicting row ID with a different composite key. Require refusal
before replacement. Leave the verified audit and normal append path
intact. These are database integrity guards against erroneous writes.
They cannot protect against an administrator dropping triggers or
substituting a complete file.

The broker installs the guards when opening its schema. The executor
installs both guards at its first successful journal write, including
older fixture pairs. Until that write, an older pair has its original
protections only. Read-only recovery does not change historical rows.

## Cold reopen

An intact final receipt can hide a missing earlier batch. The fixture
owner must independently retain the verifier and exact checkpoint,
including heartbeat number. Recover a healthy, exclusively held witness
by replaying from genesis, never by trusting the last database row.
Even a provisioned empty store belongs to a single identity. Exercise
replacement inserts against that pin as well as the event rows.

Keep a rejected open outside the suspect file. Return no append handle
and report a bounded fault to the fixture owner's independent incident
sink. A missing or stale external pin blocks reopening even if the file
looks newer. This path cannot restore a backup, leave quarantine, or
decide which side of a fork to trust.

[Reopen cases](../../crates/broker/src/tests/witness/reopen.rs) cover
a changed guard, missing prefix or tail, altered indexes, missing or
retimed ingress, a stale or conflicting checkpoint and an exact lost
reply. The fixture pins its initial SQLite schema. Older unpinned
fixtures cannot be reopened through this path. The test replaces the
handle in process and retains the independent verifier in memory.
It checks contiguous ingress positions and every accepted append.
Failed and duplicate attempts have no signed commitment here. Their
independent transport history still needs the monitor.

## Independent checkpoint comparison

Two signed heartbeats can have identical owner, stream, event head,
challenge and checkpoint number yet disagree on witness time. Give
the fixture monitor its own read-only feed from the original witness
and its own cursor. Keep both outside the worker. Compare the exact
receipt reported as relied on against the independent copy and verify
the signature, request and succession. Pin the last matched checkpoint.

Run this comparison on a **reported confirmation**. A lost reply
before confirmation remains outstanding. Missing evidence for a claimed
confirmation, conflicting bytes or invalid succession require an alert
and sticky quarantine. An exact duplicate of the last confirmation
must not refresh health. Preserve the last good head for investigation.

[Monitor cases](../../crates/broker/src/tests/witness/monitor.rs) read
the current and previously pinned receipt in one snapshot. Recheck the
last match even when the broker is silent. This detects a missing or
conflicting retained checkpoint. Older prefix damage still requires the
full replay. The monitor retains the matched bytes, alert and conflict
digests in memory for this fixture. It has no reset or release operation.

The harness supplies the reported confirmation. Capturing the actual
broker cursor commit, independent notification, freshness and broker
enforcement remain open. A matching pair alone cannot authorize dispatch.

## Monitor transport history

The last signed receipt alone cannot show a lost reply, downtime or
a retry. Keep the monitor's transport history in a separate SQLite
file, outside the broker and witness. Hash each position, previous
commitment and typed record under the provisioned witness identity.
The fixture owner retains the expected head separately.

Persist the attempt before sending. After a failure keep the same batch
pending. A confirmed checkpoint requires the matching open attempt and
the independent comparison. A repeat confirmation of the last match
never advances the witness cursor. Record alerts separately from the
replicated security stream. Avoid raw request bytes, error strings and
unverified receipts. Test missing earlier attempts with a valid tail.

A monitor storage error or interrupted recording can leave uncertainty
about the last commit. Stop issuing acknowledgements, report the gap
outside the failed log and retain the last confirmed history pin.

[Transport cases](../../crates/broker/src/tests/witness/history.rs)
exercise the recording handle with a new fixture before first delivery.
The owner must keep both provisioning and the independent head outside
the worker. A contiguous position check and the expected last link
guard each append. A failed or cancelled write blocks this handle. A
failure to record returns an explicit outage to the owner. The tests
retain the independent pin in memory. Outage notification, attempt timing
and writable recovery still need evidence. No broker gate consumes
the cursor yet. Position zero has no signed checkpoint.

The fixture owner must withhold the sole append handle until provisioning
finishes. Refuse a new monitor log if witness ingress or custody already
exists. Preserve existing witness evidence for investigation.

## Monitor replay

Losing an alarm between runs must never reset the stream. Open the
transport file read-only. Start at the independently pinned verifier
and require the exact separately retained head, including its position.
Check all records, links, checkpoint signatures and attempt transitions.
Recover a pending identity or a recorded alert as evidence. Preserve
the difference between an interrupted send and a known transport
failure. Neither implies a successful delivery.

This is an investigation boundary. It must work with the witness
unavailable and must never grant a write handle, clear an external
outage, renew freshness or release quarantine. A missing independent
pin or a possible lost tail requires separate recovery authority.

[Replay tests](../../crates/broker/src/tests/witness/history/replay.rs)
cover a missing witness, equivocation commitments, a different verifier,
a same-length fork, stale head and interior damage. Verify signed
checkpoint succession and the exact history commitment offline. The
request digest paired with a receipt is protected by that commitment.
Rechecking full original event bytes requires the source or witness
copy. Never infer a clean outage history from the readable prefix.

## Checkpoint time

A duplicate can be authentic and hours old. The broker must pin a
single outstanding canonical request and remember its first send time.
Use trusted fixture samples with wall and monotonic seconds. A first
transmission bounds a fresh challenge between send and verification.
Require at most five seconds of absolute skew at **both** endpoints,
including elapsed round-trip uncertainty. A backwards sample, broken
receipt succession or impossible interval latches an integrity fault.

For a repeat transmission the signing instant is ambiguous. Check that
the signed time is possible over the original exchange, require
nondecreasing witness time and verify the exact outstanding receipt.
Give retries and duplicate confirmations no new freshness credit.
The worker needs a new challenge. A verified time sample ages from the
earliest possible instant with monotonic elapsed time. Never move the
upper estimate of witness time backwards.

[Timing tests](../../crates/broker/src/tests/witness/timing.rs) cover
the inclusive five-second tolerance, uncertainty, delayed retries,
changed requests, a due heartbeat at 900 seconds and stale proof at
3,600. This clock starts at initial provisioning. The fixture supplies
continuous elapsed seconds or signals loss of continuity. A detected
fault remains latched. Restart catch-up, atomic persistence, independent
alerts, pending-age accounting and enforcement are still separate.

## Oldest pending age

A partial acknowledgement must never reset the age of the remaining
rows. Track each committed link with its original monotonic sample.
Never use event wall time, a retry or first poll to establish that
sample. A batch must match a prefix of these commitments, including
the exact terminal hash. A heartbeat already in flight when an event
commits can still confirm the earlier head. It cannot drain that row.

Check the threshold before advancing on a receipt, even if no poll
ran while the reply was pending. At 300 seconds block until verified
catch-up. Keep the block across partial progress even when the new
oldest pending event is young. A stale idle checkpoint also requires
catch-up. No status here establishes authority or satisfies the Red
synchronous obligation.

[Lag cases](../../crates/broker/src/tests/witness/lag.rs) check
299 and 300 seconds, an unpolled boundary, a heartbeat racing a commit,
a signed different prefix and a late retry that drains the backlog
while the checkpoint remains stale. The component models one run
with trusted, ordered commit observations in memory. Atomic publication,
durable queue recovery and audited broker enforcement are still open.

## Source transaction

A broker decision must never outlive a failed audit write. On a fresh
synthetic source, the publisher opens its own top-level `BEGIN IMMEDIATE`
and runs the trusted fixture decision write inside it. The callback is
internal decision DML only. It must never issue transaction control.
Validate every event under the fixture reader version, append each
canonical event with its chain position and commit only after the
whole group succeeds. Roll back the decision and every earlier row on
any error. Send nothing inside the transaction. Use the immutable
rows themselves as the queue.

Retain the source head independently of the file in this exercise.
Bind the clock run and pre-commit tick with the event position. Fail
closed on a changed stream or damaged prefix. Signal rejected writes
to the fixture owner outside the rolled-back transaction. Never
initialize over a populated source or enroll an existing legacy log.

[Publisher tests](../../crates/broker/src/tests/witness/source.rs)
use a disposable decision table, a pinned v1 reader and an independent
clock run ID. The publisher checks the full prefix on every new group.
This is linear in the current log size and holds the writer for the
check. A cancelled commit with an uncertain outcome requires comparing
the file with independent evidence before further work. Any head
mismatch prevents extension. No automatic repair.

The source models storage only. It relies on a trusted producer for
event meaning, independent opaque identifiers and the tick immediately
before commit. The existing broker still writes its legacy audit rows.
No cutover, schema upgrade, active delivery or end-to-end gate credit.

## Ignored evidence writes

A synthetic SQLite fault can skip an insert and return success. Require
a row for every mandatory audit or proof append. Drop the transaction
if a row is missing. A failed audit cannot certify its own failure.
Require an explicit storage error, unchanged history and no access
or slot release. If the independent executor fails to retain a service
observation, the broker can still audit that denial.

[Broker and executor cases](../../crates/broker/src/tests/rollout/immutable.rs)
cover reservation state, ticket and recovery records, local audit,
export, start observation, seal and signed terminal proof. The journal
already checks the affected row count. The [witness test](../../crates/broker/src/tests/witness.rs)
requires custody and ingress together before returning a receipt.
The [transport test](../../crates/broker/src/tests/witness/history.rs)
blocks an unrecorded attempt without moving the monitor pin. These
tests inject a skipped write in a disposable database. They do not
prove isolation from a malicious database administrator.

[Authorization write cases](../../crates/broker/src/tests/authority_writes.rs)
check that an ignored request binding, task charge or grant debit
prevents fake GitHub access. If an approval spend fails, the reservation,
task charge and success event must all roll back. A subsequent successful
reservation still consumes the approval exactly once. Preserve storage
failures as unavailable, with no claim that issuance or revocation
succeeded. This does not resolve GitHub handoff atomicity.

## Required control changes

Distinguish an unbound broker from a bound executor whose target update
was skipped. Check binding under the same writer lock before changing
the target. A skipped epoch advance, target or pause flag must never
produce a successful control event. If only the executor committed the
fence, retain the broker request for exact resynchronization. Restore
must verify that no active grant remains. A failed generation swap
retains the old pins, quarantine and spent attestation.

[Control tests](../../crates/broker/src/tests/quarantine.rs) require
a storage error without false success and verify resynchronization.
A failed STOP request leaves the prior committed state in force.
A failed restore must not be served as a recovered store.
[Replacement tests](../../crates/broker/src/tests/rollout/replacement.rs)
require the exact old issuer, verifier and epoch if either swap write
was skipped. The new local candidate remains unbound.

## Rollout transitions

A missing transition to Executing must prevent start. Require the
current Approved row before offering a live fence. Keep the executor's
independent refusal of delayed tickets. In particular a failed journal
commit followed by Unknown must never allow another start through
the broker. Only reconciliation can settle that reservation.

Require the NeverStarted phase update in the same broker transaction
as release of the slot and retention of its signed proof. A failed
projection keeps the slot held. A skipped simulated administration
write must not manufacture a successful outcome or refund approval.

[Transition tests](../../crates/broker/src/tests/rollout/immutable.rs)
reproduce a rejected journal append followed by a restart and an
attempt to use the same ticket. Only an active Approved row can
initiate a dispatch. The executor continues to check delayed tickets.

## Dispatch commit boundary

A deferred constraint can let the phase update succeed and fail only at
commit. A pending audit event alone cannot authorize a start in that
window. Commit Executing before handoff, then recheck current authority
under the broker writer lock. A crash between those steps must leave a
held reservation with no way to reconstruct dispatch authority.

The [dispatch regressions](../../crates/broker/src/tests/rollout/immutable.rs)
cover three boundaries.

- `failed_executing_commit_prevents_executor_start` reproduced one start
  before the fix. The pending attempt survives. A failed phase commit
  now leaves Approved and zero starts.
- `dispatch_rechecks_stop_revocation_and_policy_after_commit` interposes
  STOP, grant revocation or a changed policy pin before delivery. The
  final writer lock spans the executor call. This is local fixture
  behavior only. Revisit the protocol before any RPC.
- `abandoned_committed_dispatch_cannot_be_recreated` drops the one-use
  handoff. A retry gets fence zero. Reconciliation returns Unknown
  and retains the slot. A later failure recording an executor outcome
  likewise leaves a durable dispatch attempt for lookup.

## Outstanding delivery

A lost response after witness commit can leave a longer source prefix
waiting for delivery. Changing the old range or heartbeat challenge on
retry would fork the stream. Persist one exact request before returning
bytes, pin its digest outside the file for this run, and validate it
against the original source on retry. A failed local commit must
release no bytes. Keep transport failures out of the replicated queue.

[Outbox tests](../../crates/broker/src/tests/witness/source/outbox.rs)
exercise the [source writer](../../crates/synthetic/src/witness/source/outbox.rs)
and a separately provisioned synthetic witness.

- `lost_reply_resends_exact_prefix_even_after_more_commits` covers a
  heartbeat, one event and 129 events. The first request holds at most
  128 events and 256 KiB. New commits do not change its bytes. The
  witness returns its original receipt and retains one copy.
- `outbox_must_commit_before_delivery` rejects both a skipped insert
  and a deferred commit failure. The decision and event remain queued.
- `damaged_or_replaced_pending_range_never_rebatches` simulates missing
  events and removal or substitution of a request, even with matching
  replacement digest and challenge. Check the incident callback on each
  failure. Durable independent alert delivery is separate work.

This proves request persistence for one running publisher. The pending
digest and source head are independently retained in memory. For cursor advancement see [atomic receipt cursor](#atomic-receipt-cursor).
Restart and automatic delivery are separate gates. No broker access or release depends on this fixture yet.

## Atomic receipt cursor

The signed receipt itself is the next durable cursor. A reply can
arrive after another source commit, with a stale signature or just
before a local disk failure. Recheck local continuity, the prior cursor,
the exact outstanding request and the time sample under the writer lock. Publish the proposed progress and clock
state together only after the receipt commits. No new source event
is generated by delivery.

[Receipt tests](../../crates/broker/src/tests/witness/source/receipts.rs)
exercise the [commit path](../../crates/synthetic/src/witness/source/receipts.rs).

- `receipt_is_the_cursor_and_does_not_ack_later_events` leaves the next
  event pending, protects stored proofs and rejects a reused challenge.
- `failed_receipt_commit_leaves_original_request_and_no_credit` retries
  after ignored inserts and deferred constraint errors. A retry confirms
  custody without supplying a fresh time anchor.
- `forged_or_stale_receipt_cannot_advance` latches an integrity fault
  for signature tampering, a receipt two positions old or excessive skew.
- `signed_successor_cannot_bridge_missing_local_confirmation` rejects
  a valid reply after the local prefix loses a signed checkpoint.

The source records commit ticks even during delivery quarantine. Each
attempt replays the full local history under the writer lock. This is
a single-run synthetic proof with linear verification cost. A failed
write raises a fixture incident. Application access, independent alerts,
monitor agreement, recovery and automatic delivery remain separate.

## Source restart

Reopening a healthy source requires an independently retained high-water
mark. A complete older database can pass local chain checks. Refuse a
different prefix, signer, run, schema or pending request. Verify the
full file before resuming one writer. Restore no freshness credit from
disk. Preserve the original exchange for retry and require verified
catch-up before reporting healthy progress. This is separate from an
exit from quarantine.

[Restart cases](../../crates/broker/src/tests/witness/source/restart.rs)
exercise [source reopen](../../crates/synthetic/src/witness/source/reopen.rs).

- `source_reopens_after_lost_reply_and_needs_fresh_catch_up` drops the
  publisher and closes the connection pool. Rebuild pending positions
  and original ticks from verified rows. A pending heartbeat still
  returns its original proof. Only a fresh challenge and a drained
  backlog clear the timing block.
- `source_restart_rejects_stale_pins_wrong_run_clock_and_schema` rejects
  an earlier outbox state, changed verifier, different clock run,
  backwards sample and lost immutability guard.
- `valid_older_source_or_substituted_delivery_cannot_pass_reopen` and
  `different_valid_receipt_at_same_position_fails_source_reopen` reject
  individually valid histories against the expected commitment.

A trusted fixture owner retains a fixed-size pin in memory outside
SQLite, including source head, schema, receipt cursor, clock observations
and pending digest. Require the latest healthy pin, continuous clock
run, exclusive writer and independent incident status. The pin cannot
resolve an ambiguous local commit, joint rollback or a lost clock.
No process-death recovery of that owner, monitor agreement, application
access decision or automatic quarantine exit is proven.

## Monitored delivery attempt

A source can have a valid signed checkpoint even when the monitor
observes a different signed checkpoint at the same position. Report a
successful attempt only after the exact bytes committed by the publisher
match the independently read copy and the monitor records the match.
Check recipient identity before disclosing the request. Keep witness
submission outside the source transaction. A lost reply must leave one
retryable request and an independent failure record.

[Attempt tests](../../crates/broker/src/tests/witness/source/delivery.rs)
use a [fixture coordinator](../../crates/synthetic/src/witness/delivery.rs)
with one provisioned append handle and a separate recording monitor.

- `wrong_witness_pin_never_receives_metadata` checks identity before
  disclosure and verifies zero witness ingress.
- `monitored_delivery_survives_offline_and_lost_reply` verifies the
  independent retry record, one stored copy and subsequent catch-up.
- `forked_independent_copy_blocks_success_after_source_commit` compares
  two valid signatures over the same range with different times. Retain
  both proof digests and the previous independently confirmed position.
- `delivery_refuses_credit_if_either_local_commit_fails` permits exact
  retransmission after a failed source write. Losing the monitor commit
  leaves an open attempt and blocks further delivery through this handle.

An incident callback reports each failure to the fixture owner.
Cancellation leaves the coordinator blocked. A source cursor or local
backlog status alone cannot establish monitored custody. This synchronous
attempt alone cannot schedule delivery, repair interrupted monitor
history or authorize application access.

## Transaction and replay boundaries

A released savepoint can still roll back. Only a top-level source commit
may advance the independent head. Check duplicate confirmations against
the matched request without refreshing the clock. Keep both commitments
on signed disagreement. Retry a transient witness write failure with
the original bytes and retain integrity faults.

[Source tests](../../crates/broker/src/tests/witness/source.rs) exercise
savepoint rollback. [Receipt tests](../../crates/broker/src/tests/witness/source/receipts.rs)
cover late duplicates with and without an open request and signed disagreement
for the last match. The [monitor](../../crates/broker/src/tests/witness/monitor.rs)
uses the original predecessor to verify a second signature. The source
incident and monitor alarm carry the incoming and retained proof digests.
The [delivery test](../../crates/broker/src/tests/witness/source/delivery.rs)
injects witness storage failure before commit, extends the queue and
checks that retransmission still sends the original bytes. Retrying
delivery conveys no release authority.

## Scheduled delivery

A new commit during an outage must wake a healthy idle worker without
shortening an outstanding retry delay. In particular, a lost heartbeat
reply leaves the original challenge pending even after an event commits.
Replay that request first. Verify the monitor match, drain later commits
in order and obtain fresh time evidence. Never schedule another send after
an integrity fault. Keep retries separate from authorization and release.

Even after a new signature, the conservative age estimate can remain
overdue if both wall clocks stall together. Avoid a tight loop of signed
heartbeats. Space idle probes by the fallback interval in that case.
A new event must still wake the worker immediately.

The fixture owner runs [one worker](../../crates/broker/src/delivery.rs)
with a trusted clock and a pinned delivery handle. The queue wakes it
only after the publisher commits. A five-second poll covers a missed
wake. A signed checkpoint ages on the existing conservative clock.
At 900 seconds the worker requests a heartbeat if no rows are due.
Only transient source or witness storage failures and transport loss
permit retries. A retry can confirm custody without refreshing the clock.

[Paused-clock tests](../../crates/broker/src/tests/witness/source/delivery/schedule.rs)
exercise a 129-event boot backlog, a new commit, idle time at 899 and
900 seconds, and a lost heartbeat followed by seven new commits. The
retry delays are 1, 2, 4, 8, 16, 30 and 30 seconds. The monitor confirms
one original heartbeat and the later batch. A clock regression during
an idle poll stops further sends and leaves new events queued. Stopping
and running the same worker retains its deadline and fault state.

The synthetic publisher mutex spans one local exchange. No source
SQLite writer is held during witness access. Do not put a remote wait
or local STOP behind this mutex. The worker assumes continuous owner
state and reports attempts to a local callback. See the
[monitor recovery boundary](#interrupted-monitor-confirmation) below.
Version negotiation, broker producers and custody enforcement remain
open. No release gate changes.

## Delivery faults and late replies

An offline send can retry. Invalid signature, chain, scope or clock
evidence must instead leave a specific durable alarm. If that write
fails, preserve both causes outside the transport store. Do not grant
freshness, advance the monitor or turn a failed alarm into a retry.
An exact copy of the most recent receipt confers no credit and cannot
consume a newer outstanding request. Older proofs still fail closed.

## Interrupted monitor confirmation

Treat the monitor as independent of both delivery endpoints. Persist a
bounded outage notice outside all three stores. Recovery is limited to
one missing confirmation after a successful comparison and a committed
source receipt. Require the exact separately held source, witness,
monitor and outage pins, replay all histories and record the gap and
verified receipt together. No inference from a bare open attempt. No
integrity alarm is eligible. Restart without a time anchor and block
until fresh verified catch-up.

Use a single combined health result for future lag enforcement. A local
cursor caught up while its monitor write failed has no delivery credit.
Keep a failed independent alert write visible and stop the worker.

A batch ID alone is insufficient to identify a missed confirmation.
Two valid signatures for the same request can differ in witness time.
Bind the independently compared receipt digest in the outage record.
Reject a mix of otherwise valid pins from those two branches.

The [recovery tests](../../crates/broker/src/tests/witness/source/delivery/recovery.rs)
exercise a failed monitor insert after the source commit, rollback of
each independent pin, changed monitor guards, a second signed head for
one request and an existing integrity alarm. The owner supplies the
original verifier, exclusive stores, latest pins and continuous clock
run to [resume](../../crates/synthetic/src/witness/delivery/recovery.rs).
The monitor appends one gap record with the alert commitment and exact
receipt. A fresh exchange must still anchor time. No effect is retried.

The [alert journal](../../crates/synthetic/src/witness/monitor/alerts.rs)
uses a separate SQLite file with the suffix `.alerts` beside the
transport file. One child process reads the alert history with a retained
pin after the writer handles are dropped. Entries retain a bounded reason,
last confirmed cursor, source tip, monitor commitment and any missed
confirmation. A failed alert write blocks progress and must be handled
out of band. The owner still needs to retain pins outside the stores.
This fixture cannot prove independent administration, survival of a
shared disk outage, notification to a human or recovery after owner loss.

[DeliveryQueue::health](../../crates/broker/src/delivery.rs) is the sole
input for future lag enforcement. It combines worker state, publisher
age, local prefix validation, monitor replay, alert continuity and a
witness head comparison. A retry, pending refresh or blocked worker
cannot report caught up. Publisher backlog alone is diagnostic. Checks
replay history under the fixture lock and have linear cost. No broker
access or release decision uses this result yet.

Even if both the witness read and the alarm write fail with the same
offline code, retain both failures. A failed comparison is never a
recoverable missing confirmation.
