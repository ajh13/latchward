# D18 · Authorize downstream effects and sensitive resources

Direction approved with amendments · Implementation pending · Synthetic fixtures only · Supersedes nothing

## Why the root operation is insufficient

[Core](../../crates/core/src/lib.rs) derives a set of effect kinds from
the operation. Pull creation contributes Publish. A digest change alone
contributes Image. Classification combines verb, tier and kinds. The
[broker](../../crates/broker/src/lib.rs) also checks deployment repository
and environment bindings. Neither a set of kinds nor those direct bindings
distinguishes Image on a worker from Image on the broker itself.

**Recommendation.** Resolve a bounded graph from trusted fixture evidence.
Require permission for every affected resource and use the highest applicable
sensitivity as a lower bound on review. Keep [D13](0013-v01-scope.md) as the
authority. No new MCP verbs, live workflows, staging exception or automatic
self-replacement follow from this proposal.

| Fixture | Proposed result |
| --- | --- |
| Enrolled worker changes one image on an explicitly ordinary service, with a complete empty trigger list | Eligible for an exact unexpired standing predicate if all other checks pass |
| Same change on a protected service | At least Yellow, fresh review if eligible |
| Alias resolves to the controller, including through a dependent rollout | Red self-deploy obligation. Reject the ordinary Deploy request even with a passkey |
| PR publication triggers workflow A, which can publish to repository B | Include both hops. Disable the request while workflow execution or independent authorization of B is unsupported |
| Trigger inventory missing or conditional on untrusted script output | Red with `unmodeled` set. Require an enforceable worst-case envelope for review |

## Resolution contract

Only an independently authorized catalog maintainer may publish an immutable
catalog through a Red administrative decision. Treat alias edits, new edges,
limit changes and sensitivity changes as versioned security events. Record
actor, old and new version and digest, approval and reason. Pin the trusted
publisher and revision. Never accept alias ownership or classification from
an agent, repository content or tool descriptions. Alias cycles and
ambiguous identity cannot identify a destination and block approval.

1. The broker resolves the enrolled workload × task and typed request.
   Only the trusted inventory and [planner](../../crates/synthetic/src/planner.rs)
   supply plans, evidence, relationships and sensitivity. Reject caller
   fields for any of those, lane, principal or consent. Never execute a
   workflow or interpret free text to discover effects.
2. Pin a consistent fixture snapshot. Each resource has kind, provider
   namespace, stable ID, positive generation and explicit sensitivity.
   Resolve aliases through a unique versioned mapping to the canonical ID.
   Bind the mapping and apply the most restrictive classification along the
   path, including containing environments. Abort on ambiguity, dangling
   references, conflicting records or unknown classifications.
3. Seed with the direct typed diff. For each reachable operation require a
   versioned, exhaustive set of outbound rules for the pinned revision and
   event. Distinguish membership and read dependencies from triggers that
   produce additional operations. Evaluate only bounded typed conditions.
   Include every possible branch when its entire effect set is known.
   Follow both data-flow edges (reads, copies, caches, derivatives and
   backups) and control-flow edges (webhooks, scheduled jobs, retries and
   notifications). Include recipients, timing, multiplicity and secondary
   writes. Only an evidenced empty rule list terminates a path.
4. Expand to a fixed point in canonical order. Key each visit by resource
   identity and generation, operation and input digest. Preserve all incoming
   edges and their evidence in a diamond. Deduplicate identical facts only.
   Count at most 64 distinct visit keys and 256 distinct directed typed
   edges (including alias and parallel edges with different conditions).
   Retain every effect fact. Collapse strongly connected components (SCCs)
   for depth only. Count members and internal edges against the raw limits.
   Allow depth 8 measured as the longest path of edges from the root
   component at depth zero. Evaluate cyclic dependencies to a fixed point.
   Unbounded repeated triggers, including self-loops, are unmodeled.
   These are tunable safety limits pending real catalog measurements.
   Exceeding any limit discards the partial result for authorization and
   always defaults to Red. Never silently cut off traversal.

Represent each effect as a typed operation, affected resource and generation,
effect kind, bound parameters or digest, cause and evidence reference.
Include unchanged dependencies that confer access, such as a writable mount
or privileged identity, in sensitivity and authority checks. A new image can
use an existing privilege. Secret references contain name and version only.
Incomplete, dynamic or over-limit closure yields Red with an explicit
`unmodeled` flag and bound reason. This classification alone does not deny.
Offer fresh Red review only over a separately proven, finite conservative
envelope of all possible effects, destinations and limits that the executor
can enforce. Bind that whole envelope instead of any partial graph.
For example, a conditional notification can cover both known recipients.
If arbitrary code could reach an unknown third recipient, exact Red consent
is impossible. Deny and audit. Existing hard denials still apply.

## Classification and authorization

For each reachable operation apply the current tier, verb and effect rules.
Take the maximum of those lanes, sensitivity, harm or irreversibility and
the unmodeled floor across all paths. Ordinary maps to Green, protected
to Yellow and control plane to Red. Bound reversible disruption at least
Yellow and destructive or irreversible changes Red even on public data.
Disabled destructive verbs stay disabled. No declassification in v1.
Transforms, aggregates and derivatives inherit the maximum input floor.
Propagate that maximum through SCCs. Adding a
reachable effect, dependency or stricter floor can only raise the lane or
block execution. Display causal paths and obligations before review.

A lane grants nothing. V1 pre-authorizes all resource permits or none
before the first effect. Bind each to workload × task, operation, canonical
arguments, destination and generation, scoped effects, path evidence, exact
intent, graph digest and version, catalog version, grant and policy versions,
epoch, nonce and expiry. Use the earliest expiry. Atomically spend the set
once. Never partially dispatch if any permit fails. This does not guarantee
atomic upstream outcomes.

Show each causal path, data recipients, harm, uncertainty and expiry on
one review. Limit the fixture to eight distinct resource/action permits per
review, including the root. Above eight, require a smaller independently
safe plan. No hidden rows, split approvals for one closure or bulk override.
Require all of the following in one admission.

- The task and its parent grant explicitly cover the root and every scoped
  effect. Bind the authorized set at issuance and allow attenuation only.
  Never borrow another grant, mint a child task or infer write permission
  from a dependency. Until multi-target fencing and execution are proven,
  disable operations that mutate more than one independently fenced target.
- Extend the [Cedar schema and evaluation](../../crates/broker/src/policy.rs)
  to require explicit zero-error permits for the root and every affected
  resource/action with its scoped effects, floor and overall lane. A forbid
  anywhere denies the whole intent. Preserve distinct disabled, denied and
  not-granted outcomes. Report evaluation errors separately and deny.
- Only Green with exact scoped standing effects, valid TTL, window, rate
  and budget may skip review. A standing miss inside request authority goes
  to fresh review. Revocation, expiry and missing authority cannot escalate
  into permission. Charge atomically once for the complete admission.
  PR creation always needs fresh approval. Meta actions require their own
  explicit Red permission and obligations, never standing. Real self-deploy
  remains disabled without an independent keeper.

## Exact consent and dispatch

Propose intent schema 2. Include the canonical sorted graph, root, alias
mappings, generations, per-resource effects and floors, rule and evidence
digests, resolver version and snapshot commitment in the plan hash. Keep
all original D13 bindings, including obligations and rollback. A schema 1
approval or unscoped effect grant cannot authorize schema 2. Require fresh
issuance. Preserve old evidence for read-only investigation.

Persist an audited request before any external access. Resolve from local
evidence. Record closure digest, decision, policy and grant versions and
bounded reason codes, including failed resolution. At serialized admission
and again before dispatch, recompute from current trusted state. Compare the
entire binding, recheck authority and STOP, and reject drift even if the lane
is unchanged. The executor verifies the signed plan and pinned versions at
the effect boundary. Disable a path if its version preconditions cannot be
enforced there. Approval never repairs a stale hash.

## Migration and seams with D17 and D19

Freeze issuance and dispatch, request D17 STOP and wait for durable executor
fences. Persist the monotone schema floor of 2 at broker and executor and
synchronously anchor it with the independent D19 witness before reopening.
Require matching or higher floors at boot and restore, including a binary
compatibility check outside any restored broker state. Old binaries cannot
obtain a current fence. Missing or conflicting proof keeps the system
quarantined. D19 records schema floor, graph and catalog versions and
digests, including invalidations.

Invalidate schema-1 approvals, grants and tasks. Abort and reconcile all
in-flight schema-1 reservations via D17. Never start or complete under old
authority. Preserve already observed effects and hold Unknown slots.
A safety action requiring new authority gets a new schema-2 intent.
After D19 recovery and epoch checks, an operator reviews the new scoped
predicate, effects, bounds and TTL, issues a new grant ID and revision,
then issues fresh attenuated tasks. No implicit conversion or budget reset
to evade prior charges.

## Alternatives and proof required

A flat union loses target identity. Prompting on every operation still
leaves hidden effects outside consent. The proposed graph costs additional
inventory maintenance and can reject legitimate cycles. Revisit bounds
using fixture measurements before supporting another adapter.

Separate resolver tests from policy and dispatch changes.
The following are planned tests, with no current gate credit.

- `diamond_keeps_both_causes`, `closure_order_is_stable` and
  `reachable_floor_is_monotone` check deduplication, permutation and extension.
- `unmodeled_requires_bounded_red` covers SCCs, aliases, missing rules,
  exact limits, overflow and a permitted conservative envelope.
- `harm_floor_survives_transform`, `all_permits_or_none` and
  `restored_schema_one_cannot_resume` check public destructive actions,
  permit count, catalog drift and migration with pending reservations.
  `agent_cannot_supply_graph` checks strict ingress.
- `controller_alias_requires_self_deploy`, `downstream_forbid_wins` and
  `workflow_cannot_borrow_grant` cover hidden authority and Cedar errors.
- `graph_change_spends_no_new_authority` mutates each binding after review
  and between admission and dispatch. Pair with an unchanged control.
  Assert an audited refusal and zero effects on every negative path.
