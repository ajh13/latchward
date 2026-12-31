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

## Root and dependency binding

Recompute the root from the typed operation. An image-only diff still
depends on the environment, source, both revision digests and every
access-bearing resource in the running and proposed configurations.
A catalog author cannot relabel a deployment as a dependency, drop an
unchanged mount, or present an interruption as harmless. Require exact
direct edges and typed dependency effects even when a resource is
reachable on some other path. A containing environment raises the
service floor. Dependency access does not issue another tool verb.

Exercise missing and changed dependencies independently. Keep the
argument digest separate from the destination through aliases and
bind the exact operation as the root input. This resolver does not
issue permits, grant access or change schema-1 execution.

## Bounded uncertainty

Use one synthetic proof for a dynamic identity read. The fixture
configuration can choose between exactly two predeclared identity
records. Its only selector accepts a boolean. The evidence must name
the exact closed program, configuration input, both destinations and
generations. The catalog supplies both identities as canonical leaves.
An unrecognized program, alias substitution, second missing rule or
unbounded repetition cannot use this proof. In particular, a list
of suggested destinations is insufficient.

Resolve from scratch with both possible reads, including both floors
and permits. Keep the original uncertainty reason and Red floor.
Changing either branch invalidates the proof. The review bound counts
distinct destination/action pairs including the root. It does not
truncate graph inputs. This tests review eligibility only. At dispatch
the executor must recompute the binding and use only the bound selector.

## Schema-2 binding

Keep scoped proposals a separate Rust type. They share the typed
schema-1 validation and original intent fields, but cannot be passed
to the old approval, admission or executor interfaces. The new plan
hash covers the operation and complete envelope. A permit request
commits to that proposal and all arguments for one resource/action.
An input change anywhere must invalidate even an unrelated permit.
Retain every per-input floor and effect set under a shared action.

Compare the entire recomputed set and check expiry. Reject partial,
duplicate and mixed proposals. This is an equality check on required
permissions. It cannot authorize or spend them. Issuance must ensure
each authority outlives the bound expiry. Broker admission must verify
current grants, task, policy and STOP and spend the set atomically.

## Scoped policy diagnostics

The existing policy pin includes its Cedar schema. Changing that schema
in place could strand a historical store before recovery. Use a separate
schema and bundle fingerprint for scoped checks. Do not inherit a legacy
allow. Evaluate every argument under its canonical destination and action,
including downstream dependencies. A missing permit, forbid or evaluation
error anywhere blocks the proposal. Collect bounded counts and commitments
for audit without copying policy text or identifiers into events.

These are local diagnostics. A successful diagnostic can report Pending
only. It cannot spend a budget or approval, issue a permit or start an
operation. Cutover must independently pin the reviewed policy and bind it
to the new grants before use.

## Unsupported downstream execution

A fully permitted graph can still lack an executor. In particular, a PR
can trigger a workflow that writes to another repository. Neither action
is safe to dispatch under the single GitHub handoff. Even if the policy
permits every input, the fixture cannot execute a second operation,
a control-flow trigger or a secondary data write. A single deploy
targeting the controller through an alias also requires independent
self-deploy authority.

Keep checking the complete graph for policy errors and explicit forbids.
Record a bounded capability reason alongside the decision. A policy
allow on an unsupported plan must never lead to Pending or admission.
Exercise both the direct and aliased case and inspect the audit record.

## Grant and task containment

Check one proposed schema-2 grant and one proposed task restriction
at a time. Each right binds the complete visit (provider, destination,
generation, action and arguments) and the effect set. Never join a
destination from one right to effects from another. Bind the exact root,
including an alias, as well as all resolved operations. Keep alias
mappings and path evidence pinned through the catalog commitment.

The task must reference the same grant contents, policy and catalog.
Reject a task that adds a permission, even if the extra permission
is unused by the current operation. A matching permit in another grant
does not help. A policy forbid or evaluation failure still blocks the
entire request. Record the comparison and the exact scope commitments.

This is a pre-issuance check. A match reaches Pending at most. Only a
separately reviewed grant and a live sender-bound task can supply authority
at admission. No task handles are issued here.
