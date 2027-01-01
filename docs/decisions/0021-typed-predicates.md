# D21 · Match typed predicates and authorize exact visits

Proposed · Operator decision required · Synthetic only · Supersedes nothing

## Decision requested

May catalog rules and grants describe bounded sets of typed inputs, with
the broker responsible for instantiating each request into exact visits?
Keep [D18](0018-effect-closure.md) unchanged. This proposal concerns lookup
and issuance. An executor still receives authority for one exact intent.

## Why exact rows block publication and standing grants

The current [catalog](../../crates/core/src/closure/catalog.rs) indexes
rules by [Visit](../../crates/core/src/closure.rs). Each key includes a
resource identity and generation, action and input digest. This works for
known fixtures. Consider a request to publish release v3 under v2.

- The bytes of v3 normally become known after v2 is fixed. A v2 row for
  some other digest cannot resolve that request. With [D20](0020-first-catalog.md),
  v3 also commits to its predecessor v2. Embedding the exact v3 input in
  v2 would make each digest depend on the other. Letting v3 supply the
  matching rule would let the candidate authorize its own publication.
- The current [grant comparison](../../crates/broker/src/policy/containment.rs)
  checks a root visit and a set of exact visit/effect pairs. Enumerating
  known requests permits repeats of those inputs. It cannot express
  a hypothetical rule like “allow an issue listing for this repository
  with any page size from 1 through 25 during this window” without listing each digest. Every new
  admissible combination needs another row. Dropping the digest comparison
  would also admit out-of-bounds inputs.

## Recommendation

### Match before instantiation

Version the predicate grammar with the release. Review rules, grants and
their bounds as security events. Give each a stable ID, version and
canonical digest. Use a finite list of alternatives with a fixed maximum
size. Each alternative is a conjunction over one typed operation. Limit
tests to equality, bounded integer intervals and membership in finite
sets. Require explicit identities and generations, permitted fields,
destinations, evidence sources, effect ceilings and multiplicities.
No executable expressions, free-form patterns, implicit defaults or
unbounded wildcards. Reject unknown fields, duplicate keys, invalid
ranges and ambiguous mappings.

The broker resolves the enrolled workload and task, normalizes typed
arguments and resolves aliases under the pinned predecessor. Only trusted
inventory, attested facts and broker-computed comparisons may supply
predicate inputs. Never accept an agent's match, effect list or lane.
Require unambiguous resource resolution. Include **all** applicable causal
rules and every possible bounded branch. An empty dependency list needs
positive evidence. Neither a missing rule nor a first matching row can
erase effects.

For publication, v2 could describe a request to stage the next release
for the same owner and generation. Compare the candidate predecessor to
the active digest at evaluation, require the next sequence number, enforce
the schema floor and check an explicit set of permitted changes. Compute
the v3 digest from validated bytes. The rule only describes the request
and its effects. Publication always requires separate request authority,
Cedar and fresh Red review of that exact successor. No standing publication.

### Preserve grant containment

Bind one parent grant to the workload, release, request bounds, narrower
standing bounds if any, TTL, window, rate and budget. At issuance require
each task alternative to be contained in **one complete** parent alternative.
Compare sets and intervals by field and prove all effect, destination, time
and spend bounds narrow or stay equal. Reject unprovable containment.
Never join the destination from one alternative with the effects of another,
borrow another grant or issue a child task.

For the listing example, the broker binds the exact repository generation,
filters, page size and resolved read effects on each invocation. A size of
20 and a size of 21 can satisfy one standing predicate but produce distinct
visits. A size of 26 requires review only if within the wider request
bounds. No match outside request scope grants authority. Only eligible
Green effects can skip review. Revoked or expired authority cannot escalate.

### Authorize only the concrete result

1. Instantiate each visit with its exact provider, kind, identity,
   generation, action and canonical input digest. Expand to D18's fixed
   point, preserving paths, evidence and both data and control edges.
   Keep the 64-visit, 256-edge and SCC depth-8 limits. Incomplete or
   over-limit closure is Red and explicitly unmodeled. Discard partial
   results. Require an independently proven finite enforceable envelope
   for fresh Red review or deny. Apply the maximum sensitivity and harm
   floors throughout. Disabled operations remain disabled.
2. Check every concrete effect against the task and its grant. Require
   explicit zero-error Cedar permits everywhere. Any forbid denies the
   whole request. Bind matched rule and grant commitments alongside
   [D18's exact bindings](../../crates/core/src/closure/scoped.rs),
   including the release, graph, arguments, destinations, workload,
   task, revisions, artifact and config digests, reference versions,
   inventory, executor, plan, obligations, policy, STOP epoch, expiry
   and nonce. Display each causal path and exact result of resolution.
3. Bind approval and every permit to that concrete intent hash. Reserve
   all permits together, at most eight distinct resource/action permits
   including the root. Atomically consume once and audit before access.
   Revalidate authority, evidence, time, counters and bindings at admission
   and dispatch. Any drift invalidates the admission. Never substitute
   another matching input or refund a spent approval.

## Trade-offs and evidence required

Exact rows remain useful for singletons. Arbitrary policy code would make
containment hard to prove. The bounded grammar costs a validator and may
reject safe combinations. Keep unsupported forms disabled. Revisit only
with concrete cases and a testable containment rule.

These proposed tests have no gate credit yet.

- `successor_matches_predecessor_without_self_authority` changes one
  reviewed byte and verifies that the old approval cannot publish it.
- `standing_match_never_reuses_a_visit` checks both valid sizes, a
  standing miss, expiry and an unauthorized destination.
- `containment_cannot_join_alternatives` swaps fields across two valid
  alternatives and checks that no task is minted.
- `overlapping_rules_preserve_every_cause` checks an extra trigger,
  graph overflow and a forbidden downstream effect. Assert audited
  denials, no partial permits or effects and retained reservations
  wherever applicable.
