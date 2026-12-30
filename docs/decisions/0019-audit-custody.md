# D19 · Independent custody of audit evidence

Direction approved with amendments · Implementation pending · Synthetic witness only · Supersedes nothing

## What the current copy proves

[Broker::export](../../crates/broker/src/audit.rs) verifies the local chain
and destination prefix. It commits a local export Allow before extending
and committing the destination. A crash between commits can leave an allowed
attempt with no copy. The same operator controls both files.
[restart_restore](../../crates/broker/src/tests.rs) tests continuity with a
retained copy. It cannot establish independent custody or ongoing delivery.

**Recommendation.** Model one fixed append-only witness, autonomous delivery
of every committed security event and independent monitoring of signed
checkpoints. A verified receipt proves custody through one sequence. It
cannot establish that the broker reported every action truthfully, that an
unwitnessed suffix survived or that an agent received a result.

## Separate rights

| Actor | Only permitted operations |
| --- | --- |
| Broker | Commit bounded security events, consult verified delivery health, fail closed |
| Delivery worker | Read the ordered event stream, append to the pinned witness and persist verified acknowledgements |
| Witness | Validate and durably append a contiguous range, sign checkpoints and keep its own access history |
| Independent monitor | Compare source and witness heads, verify continuity and freshness, raise alerts without broker cooperation |
| Authorized investigator | Request a scoped, audited, separately approved copy with manifest and gaps |

Under [D13](0013-v01-scope.md), mandatory replication is an obligation of
each event, including denials. It has no caller, destination selector, filter,
agent tool or investigator read privilege. Keep discretionary `audit.export` Red,
separately authorized and never standing. Never use a background grant to
bypass it. Destination, verifier or retention changes require separate
administrative review and continuity evidence. The fixture pins them.

The witness operator is a data custodian for full security-event metadata,
including opaque principal, relationship and timing information. Restrict
custodial access to audited maintenance and scoped investigations with fresh
authorization. No secondary use. Retain fixtures through the exercise.
Proposed operational terms are 30 days searchable and 90 days total,
extended for unresolved reservations or recorded incident holds. Record
expiry and deletion boundaries. Retain permanent non-content gap commitments
and monotonic security floors. Enforce the worker credential's append-only,
one-stream scope at the witness, including owner and generation. No readback,
listing or deletion. Only a receipt for the submitted append or heartbeat
may return. Model capability checks without real credentials.

Model distinct stores and narrow interfaces. The broker has no witness
rewrite, delete, signing or arbitrary query capability. A shared process
cannot prove independent administration. Real isolation, encryption,
verification key custody, rotation and recovery remain outside this proof.

## Delivery protocol

1. Commit each canonical, versioned event and its chain link in the same
   transaction as the decision it records. Use these immutable rows as the
   durable queue. Preserve pre-access intent and admission, denial reasons,
   policy and grant versions, outcome including Unknown, and pre-release
   disposition. Validate the allowlist before append. Use opaque IDs and
   bounded codes. Never send raw inputs, secrets, tokens, replies, free-form
   errors or guessable identifier hashes. Reject unsafe rows without skipping
   them or rewriting the chain. Before making any event immutable, require
   the negotiated version, canonical encoding, bounded size and validation
   against the pinned witness schema. Upgrade reader first, retain prior
   readers through backlog drain, then activate the writer in an audited
   transition. Reject incompatible producers before effect. Quarantine
   an incompatible stored head until a compatible reader is restored.
   Never skip the row.
2. Start on boot, wake after commit and poll every five seconds as fallback.
   Read the next contiguous range after the last verified cursor, at most
   128 events or 256 KiB per batch. Cap single events below that byte limit.
   Persist the exact pending range and digest before sending. Drain backlog
   without waiting for a new action. Use one in-flight batch per stream.
   Keep witness access outside broker writer transactions.
3. Bind protocol version, owner, stream ID, generation, first and last
   sequence, predecessor, terminal head and canonical batch digest. Witness
   verifies the pinned source, schema, every link and expected predecessor.
   Commit immutable events and the signed receipt together before replying.
   Bind the receipt to the full envelope, witness and verifier IDs, preceding
   checkpoint, monotone checkpoint number and witness time. The same exact
   batch returns its original receipt. Reject gaps, partial overlaps,
   conflicting bytes, wrong stream and forks.
4. Verify the pinned witness signature, exact outstanding range, local chain,
   checkpoint succession and clock bounds. Compare and advance the cursor
   and store the receipt atomically. A lost reply or crash before this commit
   resends the identical range. A stale duplicate never refreshes health.
   Retry transport failures after 1, 2, 4 seconds and so on, capped at 30
   seconds. Integrity failures quarantine the stream immediately.
5. Even when idle, request a fresh challenge-bound checkpoint of the same
   head every 15 minutes. Serialize these with batches and persist request
   IDs for replay-safe recovery. A heartbeat cannot acknowledge missing rows.
   The monitor pins its own last checkpoint outside broker restore scope.
   Record delivery attempts, failures and confirmations in a separate
   append-only transport history linked by batch ID. Never enqueue an
   acknowledgement of an acknowledgement. Investigator access and changes
   to controls remain ordinary replicated security events. The independent
   monitor holds the transport history, including failed attempts, under
   the same metadata access and retention terms. Witness-side ingress
   records corroborate it. Signal monitor outages as evidence gaps.

## Failure policy

Threat model from the [audit contract](../audit.md) includes broker compromise
and deletion of the unwitnessed suffix during an outage. For Green and Yellow
accept at most five minutes of pending exposure while serving requests.
Replication is asynchronous. An old backlog may still be lost after access
stops. For Red require synchronous custody of the committed admission before
dispatch and of the outcome and release decision before any result leaves.
Wait outside local transactions and revalidate authority, STOP and expiry
after waiting. A lost acknowledgement never authorizes an effect or release.
Emergency STOP remains local-first and its requested status stays visible.

Require a verified initial checkpoint. Check at admission, dispatch and
release. Age the oldest pending event with monotonic broker elapsed time
since commit. Never reset on retry. After lost monotonic continuity block
until verified catch-up. Use signed witness time for checkpoint age,
advancing the last trusted sample by monotonic elapsed time between contacts.
A clock regression, uncertain elapsed time or absolute skew above five
seconds between broker and fresh challenge-bound witness time is an
integrity failure. Account conservatively for round-trip uncertainty.
Heartbeat every 15 minutes even when idle. Alert on the first missed beat.
The one-hour stale limit allows four intervals only when there is no backlog.
The earlier threshold always wins. Red has no grace period.

| Observation | Response |
| --- | --- |
| Short delivery outage with valid history | Alert independently on first failure. Retain unsent rows and retry within the lag budget. |
| Oldest pending age at least 5 minutes or signed checkpoint age at least 1 hour | Block new protected access and release until verified catch-up. An idle stream still needs checkpoints. |
| Missing initial proof, unverifiable time, fork, local append failure or exhausted storage | Block immediately. Never trim pending rows. Report the last verified sequence and uncertain range out of band. |
| Admission durable but outcome missing | Record Unknown on recovery, reconcile independent evidence and never repeat an uncertain effect. |

Preserve STOP, revocation, evidence repair and already bound safety actions.
Reserve capacity for containment. If recording fails, keep ordinary access
disabled, signal through the independent monitor and disclose the evidence
gap. Never claim a durable STOP transition that could not be persisted.

## Restore, quarantine and seams

On restore keep grants disabled, pause and advance the STOP epoch above
retained evidence. Compare the local history with the independent checkpoint.
Recover a missing local suffix only from verified witness rows under
separate recovery authority. Replay a provably continuous pending tail.
A divergent history or possible lost unwitnessed tail stays quarantined.
Burn outstanding approvals, invalidate tasks and fence pending reservations.
Abort unstarted authority and reconcile only against D17 evidence. Never
complete an invalidated schema-1 operation. Require effective executor STOP
above all retained epochs before recovery. Broker-store loss requires fresh
enrollment and grants. Witness metadata cannot reconstruct broker authority.

For witness restore, freeze ingestion, isolate the failed generation and
compare the restored chain and receipts to the monitor's independently
retained signed head. Verify every missing range from independent copies.
Reject rollback or a second head at one sequence. Preserve both branches
for investigation. Resume a continuous stream only after proving the exact
prefix and obtaining a fresh anchored checkpoint.

Only a separate recovery authority under dual control (distinct fixture
recovery approver and custodian) may exit quarantine. Both attest the same
evidence, disposition, epoch and successor identity. If a tail cannot be
recovered, permanently bind the lost range or unknown upper bound, last
trusted head, cause and both attestations into a new stream's signed
genesis. The monitor must verify the link and restored floors first.
Never declare the gap repaired. Unresolved slots remain individually
quarantined. No automatic resume or blanket restoration of permissions.

D19 does not establish end-to-end audit integrity. D17 requires executor
verification of committed admission before dispatch regardless of delivery
health. Carry D18 graph and catalog versions and digests, schema floor and
invalidation state in versioned event fields, with explicit absence reasons
on unresolved requests. Anchor increasing schema floors synchronously.
Reject restores below witnessed floors.

## Before any real backend

One synthetic witness suffices for this exercise. Require a written
key-custody and rotation procedure, independent alert channel, retention
and holds, signed deletion boundaries and a restore drill. To detect
equivocation, the monitor obtains the exact signed checkpoint bytes relied
on by the broker and compares them to the witness's independently delivered
copy at the same generation and sequence, including checkpoint number.
Missing or conflicting copies trigger quarantine and independent alerts.

## Trade-offs and acceptance

Manual copies leave an unbounded exposure window. A synchronous witness for
every event minimizes that window but couples every decision to witness
availability. Bounded asynchronous delivery accepts possible loss before
acknowledgement. Revisit if the incident exercise requires zero such loss.

Prove the protocol before enforcing the availability policy.
These are planned tests only.

- `red_waits_for_custody`, `append_only_stream`, `skew_blocks_dispatch`,
  `reader_before_writer` and `dual_control_preserves_gap` exercise the
  synchronous fences, rights, version skew, clock bounds and lost tail.
- `delivery_survives_each_commit` crashes both sides around every commit,
  including a lost reply. Assert one contiguous copy and exact cursor.
- `forged_or_stale_receipt_cannot_advance` and `fork_blocks_release` exercise
  wrong scope, replay, tampering, truncation and witness rollback.
- `lag_blocks_at_boundary` advances an injected clock across both thresholds,
  restart and idle periods. Assert audited denials, zero protected calls or
  release, continued containment and verified recovery.
- `worker_cannot_export_or_redirect` and `incident_under_witness_outage`
  check independent alerts, missing ranges, redaction sentinels, restore,
  no recursive delivery and no discretionary export without fresh authority.
