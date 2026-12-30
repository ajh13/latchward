# D16 · What happens to the incumbent broker?

Proposed for v0.2 · Migration design only

**Recommendation.** Replace overlapping policy decisions incrementally. Use a narrow wrapper during transition only where the incumbent can enforce Latchward admissions. Keep distinct provider identities where a release rule requires separation. A single agent endpoint need not concentrate publishing and release authority in one identity.

This proposal identifies the incumbent by role. Its actual capabilities, callers and bypass paths have not been verified. Treat each action and target as unmigrated until proven otherwise.

## Options

| Option | Advantage | Main trade-off |
| --- | --- | --- |
| Replace at once | One decision log and one policy model | Risks losing existing controls, recovery tools and identity separation before parity is demonstrated. |
| Wrap permanently | Retains provider integration and operational knowledge | A second policy engine, arbitrary forwarding or direct callers can bypass the new boundary. |
| Coexist with disjoint ownership | Can migrate one action and target at a time | Requires explicit ownership, a complete inventory and two evidence sources during transition. |

## Handoff by action and target

1. **Observe.** Record each caller, provider permission, side effect, approval, destination, audit record and recovery owner. Include background queues and direct credentials. Compare decisions offline with sanitized fixtures. The incumbent remains the sole writer. Shadow decisions cannot dispatch.
2. **Prove equivalence.** Separate code publication, release authorization and deployment. Exercise cases where one identity can publish but cannot authorize release. Verify the provider still enforces the split. Require correlated evidence for allow, deny, timeout and restore.
3. **Transfer one scope.** Pause, drain pending work and reconcile unknowns. Fence old entry points before enabling the new owner. A retained adapter may verify an exact signed admission, check expiry, STOP, audience and fence, perform one typed action and sign its receipt. It cannot approve, widen scope, forward arbitrary requests or issue credentials. If that contract is impossible, leave the scope exclusively on the incumbent.
4. **Retire overlap.** Demonstrate that no direct or stale caller can write, both audit trails reconcile, and recovery works without the retiring component. Retire redundant permissions and routes only after parity review. Keep any required independent release or recovery authority outside the component it protects.

**Failure and reversal.** If both paths can act, halt that scope. Reconcile observed state and outstanding receipts, advance the fence and explicitly transfer ownership back under operator control. Never automatically fail over to the old endpoint. [D14](0014-revision-authority.md) governs deployment truth after cutover. Self-replacement requires an independent keeper.
