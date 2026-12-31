# Effect closure evidence

## Resolution boundary

[D18](../decisions/0018-effect-closure.md) requires trusted, exhaustive
rules for each reachable operation. A missing list cannot stand for an
empty one. A diamond can hide a second, more sensitive incoming path
if a traversal treats the first visit as final. Resolve the topology
first, then propagate maximum floors over reachability. Only the depth
test collapses cycles. A bound on repetitions must cover the entire
operation, including retries through cycles. A per-hop fanout limit
alone is insufficient.

The core takes one pinned rules source and an already resolved root.
It cannot authorize access. Exercise permutations, diamonds, bounded
cycles, missing lists, unbounded repetitions and the exact graph limits
before wiring a trusted catalog or changing admission. No partial graph
may escape on overflow.

## Alias and identity boundary

Treat an alias as a versioned resource with its own visit and one
mapping edge. It preserves the verb and input. Count the visit and edge
before collapsing cycles for depth. Only the canonical destination is an
operation requiring a permit. A mapping can raise the floor and cannot
introduce its own authority. Reject ambiguous mappings, cycles, missing
destinations and inconsistent generations before using a snapshot.
A service alias pointing at a controller must still surface self-deploy.

The immutable catalog commitment covers the publisher identifier,
version, complete sorted rules and alias records. The identifier alone
does not authenticate publication. Red publication review and broker
pinning remain separate obligations.

Check the reverse case too. If the alias is control-plane sensitive,
resolving it to an ordinary service cannot remove a self-deploy
obligation. Search all visits for that obligation, including mappings.
