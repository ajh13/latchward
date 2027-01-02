# D19 event v2 · Reservation evidence in custody

Proposed · Synthetic only · Review before any producer integration

[Event v1](../crates/synthetic/src/witness.rs) carries a policy revision
and a general evidence digest. Neither identifies the reserved fence or
proves which ticket and recovery bytes were committed. For example, two
admissions for one service can share policy and plan evidence while only
one owns the live fence. A restore must distinguish them without trusting
the restored admission table.

## Canonical record

Use an explicit version discriminator. Preserve the existing event fields
and checks, set `version` to 2 and require three additional fields,
`operation`, `policy_bundle_digest` and `reservation`. Keep [D19](decisions/0019-audit-custody.md)
redaction and the 16 KiB event limit. Use [canonical digests](../crates/core/src/lib.rs)
of 64 lowercase hexadecimal characters. Reject missing, duplicate,
extra, noncanonical, null or placeholder values in the additions.

| Field | Required binding |
| --- | --- |
| `policy_bundle_digest` | On every event, commit to the independently pinned bundle governing this decision. Hash the canonical tuple of domain `policy-bundle-v1`, revision, base policy digest, base schema digest, scoped policy digest and scoped schema digest, in that order. Digest exact reviewed bytes. Require the matching numeric `policy` revision. |
| `reservation.Bound.slot` | Opaque 32-byte ID for the stable service and environment pair, encoded as a digest. Require an independently pinned one-to-one inventory mapping to the broker slot across aliases and generations. Never export names or a guessable local identifier hash. |
| `reservation.Bound.fence` | Exact positive committed SQLite i64, encoded as canonical decimal text from 1 through 9223372036854775807. Reject zero, signs, padding, rounding or overflow. |
| `reservation.Bound.ticket_digest` | SHA-256 of the exact destination-bound admission message persisted in `tickets.body` before signing. |
| `reservation.Bound.recovery_pin` | SHA-256 of the exact canonical private reconstruction record in `recovery.body` for that admission. |

Take the two byte commitments from the same transaction as the reservation,
as in the [local audit](../crates/broker/src/audit.rs) and
[recovery writer](../crates/broker/src/recovery.rs). Never transmit the
bodies, raw principal, secret reference value, signature material or
bearer capabilities. Refuse activation without a pinned slot mapping and
complete policy components. The current broker fingerprint alone cannot
supply this tuple.

## Presence and verification

Use exactly one tag. A `Bound` object contains all four reservation fields.
An `Absent` value is one of the closed reasons below. Require `operation`
on every row. Derive it from the typed broker action using the closed
classes `Deployment`, `Other`, `Control` and `Unresolved`. Pin allowed
class, kind, result and tag combinations in the schema. Unresolved
requests cannot authorize access. Unknown classes and unlisted
combinations fail closed.

- **Bound** on every successful deployment reservation. Repeat the same
  tuple and exact intent digest on every subsequent decision for it,
  including refused dispatch, Unknown, reconciliation and release.
  Each event carries the policy governing its own decision. Verify the
  original policy separately by joining to the immutable admission by
  stream, generation, intent, slot and fence. A later policy cannot
  retroactively authorize that reservation.
- **BeforeReservation** only for prior stages and refusals with no spend.
  **NotApplicable** only for an allowlisted operation with no deployment
  reservation. Neither can stand in for a missing required field.
- **Unverifiable** only for recording an integrity refusal or quarantine
  when the reservation cannot be established. Record the bounded reason,
  keep the slot held and alert independently. Never grant credit, free a
  target or proceed on that evidence. If a safe event cannot be formed,
  prohibit access and signal the outage independently. Containment and
  STOP remain available.

Commit the event, decision and link atomically before access. Bind every
field into the [row link](../crates/synthetic/src/witness/batch.rs) using
a distinct `audit-link-v2` domain and the same stream, sequence and prior
head. Validate canonical bytes and permitted tag combinations at source
and witness. Check continuity against prior admissions even across batch
boundaries. Reject conflicting tuples and non-increasing fences on new
reservations for the same slot. An executor still verifies the exact
committed admission and live fence independently.

On restore, an independent verifier compares the monitor and signed witness
prefix, resolves the pinned mapping, checks the original policy bundle,
rehashes retained ticket and recovery bytes and rebuilds the exact intent
against the admitted generation. Missing, conflicting or rolled-back
evidence quarantines the affected scope. Custody cannot regenerate missing
bodies, grants or authority. Keep Unknown held under D17.

## Activation and proposed tests

Event version, batch protocol and intent schema floor are separate.
Install strict dual readers at source, witness, monitor, investigator
and restore verifier first. Pin schema digest, generation and first v2
sequence in a reviewed transition. Drain v1 through a verified checkpoint,
obtain synchronous Red custody of the transition and confirm independent
monitor agreement before enabling v2 writers. Start a fresh generation at
its pinned genesis when required. Forbid downgrade, mixed-version batches
or a writer chosen by a peer. Preserve v1 bytes, links and verification
indefinitely. Never rewrite an old event to infer a missing binding.
Require proven continuity for outstanding reservations at cutover.
An unbound predecessor hold stays excluded and cannot acquire a v2
admission through replay.
An incompatible pending row blocks the stream. No skipping.

Before enabling producers, write failing tests for each substituted
commitment, absent or partial reservation, wrong operation, duplicate
field, same revision with different bundle bytes, fence bounds, slot
remapping, replay across generations and a mismatch after batch rollover.
Exercise v1 replay, activation with an old reader, lost acknowledgement,
downgrade and restore with a missing body. Assert refusal, bounded audit
or independent outage alert, no dispatch or release and unchanged prior
evidence. Include a successful admission through reconciliation and a
pre-reservation denial. These are proposed cases with no gate credit.
