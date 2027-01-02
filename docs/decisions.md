# Decision record

D13 governs the fixture-only v0.1 implementation. It supersedes the indefinite duration in D08. D11 and D12 were proposals in superseded PR #3. Preserve numbered ADRs as written. Add and link a new record naming the prior decision, rationale, alternatives and consequences. After acceptance, mark the supersession here. Never reuse an ID or silently rewrite a decision.

Accepted decisions guide the proposed implementation. Provisional defaults allow design work to proceed and can change after experiments. No entry represents a deployed control.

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

## D13 · [Amended v0.1 scope](decisions/0013-v01-scope.md)

The amendment governs implementation. It supersedes D08's indefinite duration and the wider GitHub catalog proposed in PR #3 (D11–12). Standing predicates expire. Only issue listing and freshly approved PR creation use the fixture GitHub adapter. Deployment authorization is a simulation. See the [seven release gates](v0.1-gates.md).

The amendment references a separate review named `latchward-deployment-permissions-review.md`. Its source was unavailable at intake. Preserve it alongside D13 when supplied. The rationale in D13 is the available primary record.

## v0.2 proposals for review

These are open decisions. D13 still governs the fixture-only implementation.

- [D14 · Which revision may run?](decisions/0014-revision-authority.md)
- [D15 · When may staging update without a prompt?](decisions/0015-staging-grant.md)
- [D16 · What happens to the incumbent broker?](decisions/0016-broker-transition.md)
- [D22 · New generations and content-addressed visits](decisions/0022-generation-boundaries.md)
  proposes amendments to D20 and D21. Both implementations are blocked.
- [D19 event v2](d19-event-v2.md) is a separate wire format proposal
  for review before producer integration.

## Approved v0.2 designs

- [D17 · Reclaiming a reservation after STOP](decisions/0017-stop-reconciliation.md)
- [D18 · Authorize downstream effects and sensitive resources](decisions/0018-effect-closure.md)
- [D19 · Independent custody of audit evidence](decisions/0019-audit-custody.md)
- [D20 · Who authorizes the first schema-2 catalog?](decisions/0020-first-catalog.md)
- [D21 · Match typed predicates and authorize exact visits](decisions/0021-typed-predicates.md)
