# Decision record

Updated 28 December 2026. Accepted decisions guide the proposed implementation. Provisional defaults allow design work to proceed and can change after experiments. No entry represents a deployed control.

## D01 · Accepted · Product boundary

Build a self-hostable access gateway for AI agents, with MCP as its first interface. Keep policy, identity, approval, audit and dispatch in a protocol-independent broker. Use replaceable integrations for identity, credential storage, certificate issuance and notifications. Own the typed provider verbs. Routing alone cannot enforce task-specific approval and revocation. Reconsider a third-party core only after it passes the same [admission and isolation tests](plan.md).

## D02 · Accepted · Implementation and license

Use Rust, Tokio, Axum, Tower, an isolated rmcp adapter, native Cedar, SQLx, SQLite first and optional PostgreSQL. Use webauthn-rs, embedded Svelte, rustls and aws-lc-rs. This trades build complexity for typed transitions and shared policy tooling. Verify native builds before promising supported platforms. License the project under Apache-2.0. Keep Latchward as the working name pending [clearance](research.md).

## D03 · Accepted · External ceiling

External agents may use explicitly granted green actions. An individually named agent may request a matching yellow operation with fresh one-time passkey approval on every invocation. Neither a standing grant nor a parent's name substitutes for that approval. External red is always denied. Disable any client unable to meet proof requirements. Revisit only through an explicit security decision.

## D04 · Accepted · Secret custody and human approval

Execute through the broker. Keep provider secrets out of agents. A notification only directs an operator to a separate approval origin. Vending even a narrowed short-lived credential would bypass local STOP until provider revocation or expiry. Any exception needs a separate threat review, a bounded audience, tested provider revocation and explicit operator opt-in.

## D05 · Provisional · Operations

Use the [homelab](../examples/homelab/README.md) as the first real-world deployment. Its service choices are examples. Start with one operator and an independent audit witness. Carry an owner ID throughout to avoid implicit cross-user sharing. Choose witness storage, retention, maximum lag and recovery objectives after a restore drill. Revisit topology if measured downtime or data loss exceeds those objectives. Keep the agent API private until external authentication and egress tests pass.

## D06 · Open · Identity provider

Evaluate candidate providers in the [first deployment](../examples/homelab/README.md). Evaluate operator login separately from agent authorization. Select based on observed proof binding, protocol conformance, operational cost and recovery. Exchange, rich authorization requests and dynamic client onboarding are separate capabilities. A successful login cannot settle this decision. See [T01](plan.md).

## D07 · Proposed · Server-side task state

Prefer a sender-bound access token plus a server-side task record over minting another portable bearer credential. A task handle is a lookup key with no independent authority. This simplifies online STOP and ancestor checks at the cost of an online dependency. Revisit the transport mapping after client experiments. Keep offline delegation disabled.

## D08 · Accepted · Standing grants until revoked

An operator can authorize a named enrollment to perform specific actions on a resolved resource until revoked. The broker can issue successive short-lived tasks within that permission without asking the operator to renew it. Each task remains dependent on the live grant. Revocation blocks further admissions under it, including from previously approved tasks. D03 still requires fresh approval for external yellow actions and forbids external red. See [standing grants](design.md#standing-grants).

## D09 · Accepted · Evidence for incident investigations

Require a durable, unsampled [audit trail](audit.md) for access decisions, data release, effects and administrative changes. An operator must be able to identify the authority, affected resource, evidence of delivery and any gaps after suspected compromise. Keep content and credentials out of logs. Verify results against independent evidence before trusting a compromised broker's account. Make the incident exercise a gate for the first deployment.

## D10 · Proposed · One agent endpoint, reviewed upstream connections

Let the operator choose between a native provider API and a reviewed upstream MCP tool per action. Keep connection credentials separate from grants. Prefer an installation-scoped App for ongoing GitHub automation and permit a narrowly scoped, expiring PAT only at the executor for a verified destination. Start upstream MCP with a read-only mapping. Revisit broader support after [T11](plan.md) demonstrates isolation, auditability and safe failure on tool changes.
