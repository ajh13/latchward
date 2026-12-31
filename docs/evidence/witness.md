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
