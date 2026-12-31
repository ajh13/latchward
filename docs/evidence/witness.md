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
