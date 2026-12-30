# D14 · Which revision may run?

Proposed for v0.2 · No deployment capability enabled

**Recommendation.** Once a service and environment have cut over, only their authorized-revision ledger may select a deployment. A merge to main creates a candidate. If main moves from A to B while the ledger still authorizes A, the service stays at A. Even a passing build for B needs an eligible deployment intent. Code review, release publication and deployment remain independently grantable.

## Options

| Authority | Benefit | Cost or failure mode |
| --- | --- | --- |
| Follow main | Existing automation can keep working | Every merge capable of triggering convergence needs deployment authorization for all affected targets, including indirect changes. |
| Require both ledger approval and equality with current main | Prevents promotion of superseded candidates | Unrelated merges can strand a rollout or block rollback. Two systems must agree at every reconciliation. |
| Follow the ledger per target | Separates release timing, permits deliberate promotion and bounds rollback | Requires durable state, independent evidence and a safe recovery path when the ledger is unavailable. |

## Proposed transition

1. Inventory every trigger and writer per target, including reconciliation loops, queued jobs, emergency paths and direct access. While shadowing, compare hypothetical decisions with observed results. Only the existing owner can write. Continue to treat a merge that can deploy as carrying that effect.
2. Pause and drain work. Independently establish the observed commit, immutable artifact digest and configuration. Require explicit operator authorization to seed that exact baseline. Fence the old writer and demonstrate that branch events and stale queue entries cannot affect the target. Keep the target disabled if any writer remains unaccounted for.
3. Serialize a new intent against the previous ledger generation. Bind the candidate commit and digest, full plan, evidence, inventory generation, obligations and expiry. Atomically reserve the next generation and fence. The executor must verify fresh authority before applying it. Keep the last committed pair separate from the pending revision until a verified receipt and health evidence establish the outcome.
4. A failed health gate permits only the bound previous digest within the execution window. Record rollback as a new ledger event. On timeout, missing evidence, drift or a stale fence, freeze and reconcile. A ledger entry alone never authorizes replay or automatic repair. Never fall back to branch HEAD.

**Acceptance experiment.** Build B with valid evidence while A is authorized. Simulate a merge, restart and queued stale writer. Require zero executions until B has its own admission. Race B against C from the same generation. Exactly one may start. Lose its receipt and prove recovery cannot duplicate execution. After a restore, require STOP and independent reconciliation before any new authority. Reversing the cutover requires the same drain, fencing and explicit handoff as the forward transition.

Related [D13 scope](0013-v01-scope.md) and [broker migration](0016-broker-transition.md).
