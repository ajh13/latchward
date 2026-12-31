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
