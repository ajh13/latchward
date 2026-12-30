# Add an action or adapter

Start with [D13](../decisions/0013-v01-scope.md). An action outside its catalog stays in a proposal until a successor authorizes implementation. Work against local fixtures only.

1. **Define the operation.** Write an allowed example and an audited denial. Define a narrow typed request and a separate resolved operation. Reject extra keys, duplicates, ambiguous selectors, mutable artifact tags and supplied identity, authority or plan fields.
2. **Resolve and classify.** Bind trusted provider IDs, account, generations, expected revisions and evidence. Walk all downstream effects. Include config, mounts, routes, secrets, data and triggered workflows. Deny unknowns. Add an effect and prove the lane cannot fall.
3. **Constrain authority.** Define the Cedar schema, allow and forbid cases, task attenuation, standing eligibility and required obligations. Bind every effect and precondition to the intent. Change one field after approval and prove the old approval cannot authorize it.
4. **Dispatch once.** Recheck live authority, inventory, STOP and idempotency under serialization. Validate fences and signed receipts where applicable. Commit intent and admission before access. A timeout after submission is unknown. Define reconciliation before enabling the action.
5. **Bound disclosure.** Define the result projection and [audit fields](../audit.md). Record outcome, release or denial, correlation ID, versions and evidence hashes. Exercise unavailable audit storage and a secret sentinel in provider errors.
6. **Prove the boundary.** Run wrong-target, expiry, revocation, replay, concurrent admission and STOP cases. Assert the denial, audit entry and unchanged effect state. Add named evidence to the [gate checklist](../v0.1-gates.md). Expose a typed tool only once its approved scope, policy, review surface and failure behavior agree.

Use the [existing denial suite](../../crates/broker/src/tests/rollout.rs) as a pattern. Document missing prerequisites as blockers.
