# Decision record

Updated 28 December 2026. Accepted decisions guide the proposed implementation. Provisional defaults allow design work to proceed and can change after experiments. No entry represents a deployed control.

## D01 · Accepted · Product boundary

Build a self-hosted MCP capability gateway for homelab agents. Keep policy, identity, approval, audit and dispatch in a protocol-independent broker. Assemble an existing identity provider, OpenBao and step-ca. Own the typed provider verbs. Routing alone cannot enforce task-specific approval and revocation. Reconsider a third-party core only after it passes the same [admission and isolation tests](plan.md).

## D02 · Accepted · Implementation and license

Use Rust, Tokio, Axum, Tower, an isolated rmcp adapter, native Cedar, SQLx, SQLite first and optional PostgreSQL. Use webauthn-rs, embedded Svelte, rustls and aws-lc-rs. This trades build complexity for typed transitions and shared policy tooling. Verify native builds before promising supported platforms. License the project under Apache-2.0. Keep Latchward as the working name pending [clearance](research.md).

## D03 · Accepted · External ceiling

External agents may use explicitly granted green actions. An individually named agent may request a matching yellow operation with fresh one-time passkey approval on every invocation. Neither a standing grant nor a parent's name substitutes for that approval. External red is always denied. Disable any client unable to meet proof requirements. Revisit only through an explicit security decision.

## D04 · Accepted · Secret custody and human approval

Execute through the broker. Keep provider secrets out of agents. Discord only directs an operator to a separate approval origin. Vending even a narrowed short-lived credential would bypass local STOP until provider revocation or expiry. Any exception needs a separate threat review, a bounded audience, tested provider revocation and explicit operator opt-in.

## D05 · Provisional · Operations

Start with one operator, a private approval origin over Tailscale, a dedicated broker guest, single-node OpenBao and an independent signed checkpoint witness. Carry an owner ID throughout to avoid implicit cross-user sharing. Choose witness storage, retention, maximum lag and recovery objectives after a restore drill. Revisit topology if measured downtime or data loss exceeds those objectives. Keep the agent API private until external authentication and egress tests pass.

## D06 · Open · Identity provider

Keep authentik and Keycloak under consideration. Evaluate operator login separately from agent authorization. Select based on observed proof binding, protocol conformance, operational cost and recovery. Exchange, rich authorization requests and dynamic client onboarding are separate capabilities. A successful login cannot settle this decision. See [T01](plan.md).

## D07 · Proposed · Server-side task state

Prefer a sender-bound access token plus a server-side task record over minting another portable bearer credential. A task handle is a lookup key with no independent authority. This simplifies online STOP and ancestor checks at the cost of an online dependency. Revisit the transport mapping after client experiments. Keep offline delegation disabled.

## D08 · Accepted · Standing grants until revoked

An operator can authorize a named enrollment to perform specific actions on a resolved resource until revoked. The broker can issue successive short-lived tasks within that permission without asking the operator to renew it. Each task remains dependent on the live grant. Revocation blocks further admissions under it, including from previously approved tasks. D03 still requires fresh approval for external yellow actions and forbids external red. See [standing grants](design.md#standing-grants).
