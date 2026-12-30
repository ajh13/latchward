# D19 · Independent custody of audit evidence

Proposed for review · Synthetic witness only · Supersedes nothing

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

Propose treating mandatory replication as part of the audit obligation of
each event, including denials. It has no caller, destination selector, filter,
agent tool or investigator read privilege. This distinction needs explicit
review under [D13](0013-v01-scope.md). Keep discretionary `audit.export` Red,
separately authorized and never standing. Never use a background grant to
bypass it. Destination, verifier or retention changes require separate
administrative review and continuity evidence. The fixture pins them.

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
   them or rewriting the chain. Admit only compatible synthetic streams.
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
   to controls remain ordinary replicated security events.

## Failure policy

Use the [audit contract](../audit.md) as the starting point. Require a
verified initial checkpoint. Check health at admission, dispatch and release
using the oldest unacknowledged event's original commit time and last fresh
signed witness time. Recompute on restart. Never reset age on a retry.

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

On restore keep grants disabled, pause and advance the STOP epoch above
retained evidence. Compare the local history with the independent checkpoint.
Recover a missing local suffix only from verified witness rows under
separate recovery authority. Replay a provably continuous pending tail.
A divergent history or possible lost unwitnessed tail stays quarantined.
Never start a blank stream to hide a gap. Preserve all fixture rows.
Before any real backend, require independent retention and incident holds,
signed deletion boundaries and a recovery drill.

## Trade-offs and acceptance

Manual copies leave an unbounded exposure window. A synchronous witness for
every event minimizes that window but couples every decision to witness
availability. Bounded asynchronous delivery accepts possible loss before
acknowledgement. Revisit if the incident exercise requires zero such loss.

After approval, prove the protocol before enforcing the availability policy.
These are planned tests only.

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
