# Incident exercise · A worker keeps its task after revocation

Follow [the README demo](../../README.md#try-a-synthetic-rollout). All times are fixture seconds. A and B are short display labels for two distinct intent hashes. The test prints selected audit fields and deletes both temporary databases on exit.

## What happened

At time 10 a worker requests an image and configuration change. Its expiring grant covers automatic image changes only. A pauses for review. A software authenticator approves the exact intent. The controller accepts a signed admission, enters verification and returns a signed commit receipt at time 16. The broker exports the chain.

Assume the worker is now compromised. The operator revokes the grant without waiting for task expiry. The worker retains the authenticated session and submits B, a new image with matching fixture CI evidence and unchanged configuration. This ordinarily fits the effect predicate. The broker records the proposal and denies admission because the grant has been revoked.

## Reconstruct the incident

| Question | Check in the exported copy | Corroboration |
| --- | --- | --- |
| Was A authorized before execution? | Match the grant hash, task hash and intent A. Find pending admission, approval, allowed admission and execution in sequence. | The test asserts zero controller executions before approval. The approval is bound to A. |
| Did A finish? | Compare the receipt hash in the committed event with the hash of the controller receipt body and signature. | The broker verifies the signature on receipt acceptance. The test compares the receipt's observed digest with controller state. |
| Did the worker try again? | Find revocation under the same grant, then B under the same task. B has its own intent hash. Its admission result is Revoked. | No allowed event for B. One total execution. The observed digest still matches A. |
| Could the first export have been replaced? | Inspect the first copy, append the second export and close the source database. Verify the chain and that the entire first sequence is still a prefix. | This detects divergence from the retained prefix. Both stores are under the same test process. |

**Conclusion.** The fixture shows one authorized effect and a blocked second attempt. It cannot identify who controlled the worker or prove the integrity of a compromised host. The copy contains a receipt hash. A separate receipt is needed to check the signature independently. A missing receipt or inconsistent observation leaves an uncertain outcome. Preserve evidence, pause new admissions and reconcile before considering another request. Never replay an uncertain write.

The separate [gate 5 exercise](incident.md) covers disclosure through the GitHub fixture.

## Evidence consistency under loss

A replacement baseline must agree with the latest established revision
of the slot. Show unresolved history during review and keep its slot held.
A separately signed observation must agree with any verified start before
an Unknown may close. Check retained seal bytes against the audited digest
even if the broker projection still says NeverStarted.

The [replacement tests](../../crates/broker/src/tests/rollout/replacement.rs)
check both commit and rollback. Review binds the full revision hash
and history under `attest-revocation-v2`. Obtain fresh review when the
history changes. The [closure tests](../../crates/broker/src/tests/rollout/closure.rs)
interpose an attested outcome between review and install and compare
independently signed observations against the audit-pinned start.
[Seal tests](../../crates/broker/src/tests/rollout/immutable.rs) check
SQLite statement rejection, including row ID replacement, and audited
readback denial after simulated corruption. The storage guards return
SQLite errors. The broker records `history_conflict` on a proof mismatch.
