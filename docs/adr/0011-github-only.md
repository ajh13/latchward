# D11 · Latchward v0.1 scope — GitHub vertical only

**Status** Proposed

**Date** 2026-12-29

## Context

[Design draft 0.2](../design.md) describes several providers, upstream MCP connections, delegation, external clients and three deployment profiles. Implementing them together would expand the security boundary before a single request had traversed it. The first release should prove the entire path from a standing grant to a short-lived task, a decision on the exact intent, serialized admission and independently preserved evidence.

## Decision

Build one native GitHub integration for one operator and enrolled internal agents. Offer a single MCP endpoint. The broker owns GitHub App credentials, and agents receive bounded results. Bind each short-lived task to the agent's enrollment and mTLS certificate. Keep the deployment system responsible for applying and verifying releases.

**First end-to-end milestone.** Prove `issue.list` and `pull_request.create` with a synthetic adapter first. These are the first two tests of the model. The release goal is a usable development and release workflow.

| Capability | Example actions | Authorization |
| --- | --- | --- |
| Inspect a repository | List and read selected repositories, files, branches and commits, search code, review diffs, issues, PRs and CI results | Explicit scoped reads. Filter results and bound log access. |
| Collaborate | Create or update issues, comment, create and update PRs | Fresh approval by default. A trusted internal agent may use an explicit standing grant for a constrained operation. |
| Publish a proposal | Create a task branch and commit reviewed changes on that branch | Require a permitted ref, paths and expected base. No direct protected-branch pushes or workflow changes. |
| Release | Request a protected merge or dispatch a reviewed workflow | Fresh passkey approval for each exact operation plus independent checks. No standing authorization to merge or deploy. |
| Verify | Read release evidence and reconcile provider outcomes | A separate read grant. A successful merge alone cannot prove deployment. |

See the [GitHub migration plan](../github-migration.md) for per-action limits, release identity and cutover. An action absent from the reviewed catalog is denied. The private embedded UI provides passkey approval, STOP and resume. STOP blocks new admissions. Resume cannot revive an old task.

- **Interface.** MCP Streamable HTTP with `tools/list` and `tools/call`. Confine `rmcp` to the inbound adapter crate.
- **Policy.** Validate the Cedar schema and policies. Require an explicit allow with zero evaluation errors. Deny on missing or stale facts.
- **Storage.** Use SQLite through SQLx. Serialize admission, approval consumption, revocation and STOP with `BEGIN IMMEDIATE`. Keep provider I/O outside the transaction.
- **Audit.** Record intent before any provider access, including resolution. Record a bounded release decision before returning data. Export an independent append-only copy of the evidence.
- **Stack.** Rust workspace, Tokio, Axum, Tower, rustls with aws-lc-rs, webauthn-rs and an embedded Svelte/TypeScript UI. No production Node service.

### Deferred beyond v0.1

Keep upstream MCP adapters, PAT registration, other providers, external agents, DPoP, OAuth authorization server integration, delegation, child tasks, the team profile, multiple operators, PostgreSQL and the JSON mirror in the design for future work. Destructive operations, self-approval, administrative changes and direct deployment credentials stay disabled. Disable any capability whose prerequisites are missing.

## Release gates

**All five must pass before connecting a real GitHub App.** Use synthetic data, disposable identities and a fake provider. Record reproducible evidence in the [implementation plan](../plan.md). No gate is claimed complete by this proposal.

1. **End to end.** Demonstrate grant → task → `issue.list` → bounded release. Demonstrate grant → task → `pull_request.create` → pending → passkey approval → dispatch → reconciliation. Also exercise a restricted standing grant for PR creation and a release rehearsal with a simulated independent gate.
2. **Denials and races.** Exercise the wrong repository, expired task, grant revoked mid-task, STOP racing admission, replayed approval, duplicate idempotency key with a different target, Cedar evaluation error and unknown resource identity. Verify the expected outcome and absence of unauthorized provider effects. Deny self-certification, wrong status issuers and substitution of the approved release ref or inputs.
3. **Investigation.** Run the [incident exercise](../audit.md#worked-incident) against synthetic data and reconstruct the timeline from independent evidence.
4. **Phone approval.** Check that the operator can inspect the exact intent and approve it on a phone in under roughly ten seconds. Record review time and verify that a changed intent cannot reuse consent.
5. **Continuity.** Verify audit continuity after broker restart and after restore. Restored grants start disabled, STOP generation advances and pre-restore tasks and approvals fail.

## Consequences

A narrow first release makes the trust boundary testable. Later support for external clients must preserve sender binding. Revisit DPoP then. The public README should distinguish the first release from the wider design. Trademark, domain and crate name clearance remain open before further branding investment.

## Alternatives considered

- **Generic broker core first.** Delays end-to-end evidence while committing to untested abstractions.
- **Upstream MCP proxy first.** Adds untrusted schemas and resource resolution before native enforcement is proven.
- **Personal assistant or calendar first.** GitHub offers stable repository identifiers and scoped App credentials. The operator's enrolled agents can exercise this path in the [first deployment](../../examples/homelab/README.md).
