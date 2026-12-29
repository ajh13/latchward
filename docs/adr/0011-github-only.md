# D11 · Latchward v0.1 scope — GitHub vertical only

**Status** Proposed

**Date** 2026-12-29

## Context

[Design draft 0.2](../design.md) describes several providers, upstream MCP connections, delegation, external clients and three deployment profiles. Implementing them together would expand the security boundary before a single request had traversed it. The first release should prove the entire path from a standing grant to a short-lived task, a decision on the exact intent, serialized admission and independently preserved evidence.

## Decision

Build one native GitHub App integration for one operator and enrolled internal agents. The broker alone holds the installation credentials. Enroll each agent with its own mTLS client certificate and bind its task to that identity.

| Agent action | Authority | Result |
| --- | --- | --- |
| `issue.list` | A standing grant can authorize repeated reads in the selected repository. Each run needs a current task. | Return only authorized issue fields within the release limits. |
| `pull_request.create` | A grant permits requesting the action. Every new operation needs fresh passkey approval of the exact immutable intent. | Return a pending reference, dispatch after approval and revalidation, then reconcile with GitHub. |

These are the only two agent tools. No comments, merges or additional writes. The private embedded UI provides passkey approval, STOP and resume. STOP blocks new admissions. Resume cannot revive an old task.

- **Interface.** MCP Streamable HTTP with `tools/list` and `tools/call`. Confine `rmcp` to the inbound adapter crate.
- **Policy.** Validate the Cedar schema and policies. Require an explicit allow with zero evaluation errors. Deny on missing or stale facts.
- **Storage.** Use SQLite through SQLx. Serialize admission, approval consumption, revocation and STOP with `BEGIN IMMEDIATE`. Keep provider I/O outside the transaction.
- **Audit.** Record intent before any provider access, including resolution. Record a bounded release decision before returning data. Export an independent append-only copy of the evidence.
- **Stack.** Rust workspace, Tokio, Axum, Tower, rustls with aws-lc-rs, webauthn-rs and an embedded Svelte/TypeScript UI. No production Node service.

### Deferred beyond v0.1

Keep upstream MCP adapters, PAT registration, other providers, external agents, DPoP, OAuth authorization server integration, delegation, child tasks, the team profile, multiple operators, PostgreSQL and the JSON mirror in the design for future work. High-risk and destructive actions stay disabled. Disable any capability whose prerequisites are missing.

## Release gates

**All five must pass before connecting a real GitHub App.** Use synthetic data, disposable identities and a fake provider. Record reproducible evidence in the [implementation plan](../plan.md). No gate is claimed complete by this proposal.

1. **End to end.** Demonstrate grant → task → `issue.list` → bounded release. Demonstrate grant → task → `pull_request.create` → pending → passkey approval → dispatch → reconciliation.
2. **Denials and races.** Exercise the wrong repository, expired task, grant revoked mid-task, STOP racing admission, replayed approval, duplicate idempotency key with a different target, Cedar evaluation error and unknown resource identity. Verify the expected outcome and absence of unauthorized provider effects.
3. **Investigation.** Run the [incident exercise](../audit.md#worked-incident) against synthetic data and reconstruct the timeline from independent evidence.
4. **Phone approval.** Check that the operator can inspect the exact intent and approve it on a phone in under roughly ten seconds. Record review time and verify that a changed intent cannot reuse consent.
5. **Continuity.** Verify audit continuity after broker restart and after restore. Restored grants start disabled, STOP generation advances and pre-restore tasks and approvals fail.

## Consequences

A narrow first release makes the trust boundary testable. Later support for external clients must preserve sender binding. Revisit DPoP then. The public README should distinguish the first release from the wider design. Trademark, domain and crate name clearance remain open before further branding investment.

## Alternatives considered

- **Generic broker core first.** Delays end-to-end evidence while committing to untested abstractions.
- **Upstream MCP proxy first.** Adds untrusted schemas and resource resolution before native enforcement is proven.
- **Personal assistant or calendar first.** GitHub offers stable repository identifiers and scoped App credentials. The operator's enrolled agents can exercise this path in the [first deployment](../../examples/homelab/README.md).
