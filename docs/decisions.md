# Decision record

Updated 29 December 2026. Accepted decisions guide the proposed implementation. Provisional defaults allow design work to proceed and can change after experiments. No entry represents a deployed control.

## D11 · Proposed · [GitHub only for v0.1](adr/0011-github-only.md)

D11 scopes the first release within design draft 0.2. The two version numbers refer to different things. D08 covers recurring reads and narrowly scoped internal proposals. Merges and workflow dispatch always require fresh consent and independent checks. External agents (D03), authorization server selection (D06), portable token flows (D07) and upstream connectors (D10) are deferred. Use mTLS-bound server-side tasks in v0.1.

## D01 · Accepted · Product boundary

Build a self-hostable access gateway for AI agents, with MCP as its first interface. Keep policy, identity, approval, audit and dispatch in a protocol-independent broker. Use replaceable integrations for identity, credential storage, certificate issuance and notifications. Own the typed provider verbs. Routing alone cannot enforce task-specific approval and revocation. Reconsider a third-party core only after it passes the same [admission and isolation tests](plan.md).

## D02 · Accepted · Implementation and license

Use Rust, Tokio, Axum, Tower, an isolated rmcp adapter, native Cedar, SQLx, SQLite first and optional PostgreSQL. Use webauthn-rs, embedded Svelte, rustls and aws-lc-rs. This trades build complexity for typed transitions and shared policy tooling. Verify native builds before promising supported platforms. License the project under Apache-2.0. Keep Latchward as the working name pending [clearance](research.md).

## D03 · Accepted · Access for external agents

External agents can read or search only the resources explicitly shared with them. To make a change, the operator must grant that specific agent permission to request the action and approve each request with a passkey. A standing grant or a parent agent’s permission cannot replace this approval. External agents cannot perform high-risk actions, even with approval. Disable any client unable to meet proof requirements. Revisit only through an explicit security decision.

## D04 · Accepted · Secret custody and human approval

Execute through the broker. Keep provider secrets out of agents. A notification only directs an operator to a separate approval origin. Vending even a narrowed short-lived credential would bypass local STOP until provider revocation or expiry. Any exception needs a separate threat review, a bounded audience, tested provider revocation and explicit operator opt-in.

## D05 · Provisional · Operations

Start with one operator and an independent audit witness. Carry an owner ID throughout to avoid implicit cross-user sharing. Choose witness storage, retention, maximum lag and recovery objectives after a restore drill. Revisit topology if measured downtime or data loss exceeds those objectives. Keep the agent API private until external authentication and egress tests pass.

## D06 · Open · Identity provider

Test operator login separately from agent authorization for each candidate provider. Select based on observed proof binding, protocol conformance, operational cost and recovery. Exchange, rich authorization requests and dynamic client onboarding are separate capabilities. A successful login cannot settle this decision. See [T01](plan.md).

## D07 · Proposed · Server-side task state

Prefer a sender-bound access token plus a server-side task record over minting another portable bearer credential. A task handle is a lookup key with no independent authority. This simplifies online STOP and ancestor checks at the cost of an online dependency. Revisit the transport mapping after client experiments. Keep offline delegation disabled.

## D08 · Accepted · Standing grants until revoked

An operator can authorize a named enrollment to perform specific actions on a resolved resource until revoked. The broker can issue successive short-lived tasks within that permission without asking the operator to renew it. Each task remains dependent on the live grant. Revocation blocks further admissions under it, including from previously approved tasks. The restrictions on external agents in D03 still apply. See [standing grants](design.md#standing-grants).

## D09 · Accepted · Evidence for incident investigations

Require a durable, unsampled [audit trail](audit.md) for access decisions, data release, effects and administrative changes. An operator must be able to identify the authority, affected resource, evidence of delivery and any gaps after suspected compromise. Keep content and credentials out of logs. Verify results against independent evidence before trusting a compromised broker's account. Make the incident exercise a gate for the first deployment.

## D10 · Proposed · One agent endpoint, reviewed upstream connections

Let the operator choose between a native provider API and a reviewed upstream MCP tool per action. Keep connection credentials separate from grants. Prefer an installation-scoped App for ongoing GitHub automation and permit a narrowly scoped, expiring PAT only at the executor for a verified destination. Start upstream MCP with a read-only mapping. Revisit broader support after [T11](plan.md) demonstrates isolation, auditability and safe failure on tool changes.

## D12 · Accepted · One endpoint with independent release authority

Provide one Latchward endpoint with broker-selected credentials per operation. Retain a separate release identity wherever GitHub or the deployment policy checks who authorized a release. The migration sequence remains proposed. Start with existing identities and consolidate only where the [migration checks](github-migration.md) prove that independence, deployment attribution and recovery survive. Keep the rollout controller outside the agent interface. High-impact actions require independent evidence and fresh operator approval.
