# Latchward system design

**Draft 0.1 · 28 December 2026** · [Decisions](decisions.md) · [Evidence](research.md) · [Threat model](threat-model.md)

A **standing grant** lets an operator give an agent ongoing access to a specific resource. A short-lived **task** limits what the agent may do during one run. When an action also needs **one-time approval**, the operator reviews that exact request. The broker checks all applicable permissions before dispatch.

## Standing grants

Suppose you want an internal maintenance agent to read VM 104 every morning. In the private operator app, select the enrolled agent, choose the VM and the read action, select **Until revoked**, and confirm the resolved scope with a passkey. The agent can run tomorrow without another prompt. It cannot read VM 105, restart VM 104 or pass its permission to another agent.

An illustrative broker record for that permission would look like this.

```yaml
id: sg-1
revision: 1
owner: operator-1
agent: worker-1
resource: {provider: cluster-1, vm: "104", generation: a}
actions: [proxmox.vm.read]
approval: automatic
duration: until_revoked
state: active
```

**Scope.** Bind the grant to the owner's enrolled agent ID and the provider account, stable resource identity and generation. Display names are labels. Recreating an agent or replacing a VM under the same number gives it no access from the old grant. Deny if the backend cannot verify the binding. List each allowed action explicitly. Additional resources require separate grants. Only an operator can create or change grants.

**Recurring work.** On each run the agent authenticates and requests a short-lived task. The broker can issue it automatically within the intersection of the live grant, current policy and requested scope. Bind the task to the grant ID and revision. Check that binding at issuance, on each request and again at dispatch. Expiring a task leaves the standing grant intact. Starting another task cannot reset grant-wide quotas. No persistent provider credential goes to the agent.

**Approval.** Automatic access covers permitted green actions and explicitly authorized internal yellow actions. An operator can instead require review for each yellow action. A named external agent always needs a fresh approval for yellow. Policy can always demand stricter review. A standing grant never bypasses red safeguards or permits external red. A one-time approval cannot create a standing grant.

**Revocation.** The operator can list grants by agent or resource, inspect actions and last use, and revoke a grant. Show any other permissions that still cover the same access. Serialize revocation with admission. Once revocation commits, block new tasks and further admissions relying on that grant, even for active tasks and pending or approved requests. Never silently substitute a different grant. Work admitted earlier may still finish and needs reconciliation. Editing scope advances the revision. Regranting after revocation requires a new ID. Neither change revives old tasks.

**STOP and recovery.** STOP pauses grant use without deleting standing grants. After operator resume, require new tasks against current grants. On backup restore, keep restored permissions disabled until the operator verifies them against subsequent revocations. Record grant creation, changes, use and revocation with actor, grant ID and revision in the audit trail.

## A snapshot from start to finish

An operator grants an external release agent permission to request snapshots in one sandbox pool for 15 minutes. The permission names the enrolled agent, a client and device key, the pool, the snapshot action and a budget of one. Its task has separate read rights. A generic “external” tag cannot supply the named permission.

```mermaid
sequenceDiagram
    participant A as Agent
    participant G as MCP gateway
    participant B as Broker
    participant H as Approval app
    participant P as Provider
    A->>G: tools/call snapshot(vm=104, name=preflight)
    G->>B: Authenticated envelope over mTLS
    B->>B: Verify task, resolve VM, check eligibility, persist intent
    B-->>G: Pending operation ID
    G-->>A: Pending, no side effect
    H->>B: Fetch immutable intent as operator
    B-->>H: Resolved target, effects, fresh challenge
    H->>B: Operator confirms with passkey
    B->>B: Verify assertion and bind one-time approval
    B->>B: Recheck, consume approval, reserve budget, record dispatch
    B->>P: Execute fixed operation with broker credential
    P-->>B: Provider job ID
    B->>B: Reconcile job, redact, audit
    A->>G: Read operation status
    G->>B: Check caller and task again
    B-->>G: Bounded result
    G-->>A: Completed
```

The agent may see `pending`, `running`, `succeeded`, `denied`, `expired`, `failed` or `unknown`. The operation ID is a reference. Reading status needs a current grant for that operation and the same owner, agent and task. If the task expires, only an authorized operator can reconcile it. A repeated submit with the same key returns the existing status after access checks. A different target under that key fails with a conflict.

## Boundaries and deployment

| Component | Owns | Must never do |
| --- | --- | --- |
| Gateway | Streamable HTTP, SDK translation, resource-server checks, rate limits, optional JSON mirror | Read OpenBao, reach provider control planes, authorize an effect on its own |
| Broker | Enrollment records, task lineage, resolution, Cedar, grant verification, admission, execution and audit | Accept caller-supplied lane, identity, approval or credential selection as facts |
| Approval service | Private browser origin and embedded UI, operator session, presentation | Turn notification access or ordinary login into consent |
| Trusted backend | Typed resolver, bounded execution and result projection | Choose its own privileges or forward arbitrary provider data |
| Operator | Policy review, enrollment, passkeys, STOP and recovery | Use an agent account as a recovery identity |

Use distinct service identities, filesystems and network policies. Only the broker's runtime identity reads the required OpenBao paths. Allow provider traffic only from the corresponding executor. The approval origin connects directly to the broker over authenticated service transport, outside the agent route. Keep enrollment and recovery private. The initial profile assumes one operator, a separate broker guest, Tailscale-only approvals and a single authoritative database. A shared-host Compose installation is for evaluation. Separation does not protect against a compromised hypervisor.

One Rust workspace uses Tokio, Axum and Tower. Keep `rmcp` within the gateway adapter. Put protocol-neutral types, identity, policy, approval, audit and backend interfaces behind separate crate boundaries. Use SQLx with SQLite first, PostgreSQL after equivalent concurrency tests. Embed the Svelte/TypeScript UI and verify assertions using `webauthn-rs`. Use rustls with aws-lc-rs. No production Node service is required.

## Wire contract and identity

Target [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http). Support `tools/list` and `tools/call` on one HTTPS endpoint. Validate Origin, size, content type, request metadata and routing headers against the parsed body. Reject inconsistent or ambiguous input. Authorize each call independently. Treat list responses as private and avoid shared caching. Expose only supported, visible tools. A listing grants no rights. Exclude arbitrary HTTP, shell and credential retrieval entirely.

Use [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization). Return a 401 challenge with protected resource metadata for missing or invalid credentials. Pin trusted issuers, check discovery, issuer, audience, expiry, scopes and sender binding. Require the canonical MCP resource URI, pre-registered clients initially, exact redirects and PKCE S256 for interactive code flows. Validate the authorization response issuer. Never put tokens in URLs or pass MCP credentials to a downstream API. Add another resource URI for a JSON mirror only with separate audience tests.

The gateway and broker verifier form **one logical protected resource**. On the private authenticated hop the verifier receives the original access evidence and request, validates them against the configured external URI and independently derives the principal. Replay tracking is authoritative at the broker. Never trust client forwarding headers or a gateway-supplied allow bit. Never log the envelope. A distinct downstream resource requires its own credentials.

- **Guest enrollment.** An operator issues a short-lived, single-use invitation bound to a guest. Generate a key in the guest, verify possession, record the approved identity and enroll a short-lived step-ca certificate. Check certificate binding at the terminating TLS peer. If the gateway terminates mTLS, it is trusted for peer evidence. An internal TLS certificate proves only the gateway's identity.
- **Laptop and local model.** Bind human login to a registered device key where supported. Treat a model or image digest as inventory unless separately attested. A Tailscale tag limits reachability. It cannot prove which process issued a request.
- **External client.** Require DPoP with access-token binding, key thumbprint, method, external URI, token hash, time window and replay checks. Require a fresh server nonce where configured. Reject bearer fallback. DPoP leaves request bodies outside the proof. A compromised TLS terminator can substitute an eligible request. Independent approval protects the operator-reviewed action but cannot recover agent intent. See [threat model](threat-model.md).
- **Task.** Keep an opaque broker-side task record bound to the authenticated subject, client, key, operator, rights, constraints, budget, expiry, policy revision and STOP generation. Pass a non-secret task reference and idempotency key in namespaced request metadata. They convey no standalone authority. Verify actual client support before freezing the mapping. Prefer 15 minutes with a 60-minute ceiling, capped by parent and identity expiry. Identity lifetime is at most one hour.
- **Delegation.** Children must narrow actions, resources, time, lane ceiling and shared ancestor budgets. Check all ancestors online. Register the child's key independently and keep the actor chain. A named external permission never transfers implicitly. Disable delegation until tests cover escalation, revocation and simultaneous children. An IdP exchange alone cannot enforce these constraints.

Use an existing authorization server. If neither provider passes the [interoperability tests](plan.md), keep the affected client profile disabled. Do not silently drop sender constraints or implement a new OAuth server.

## Authorization stages

1. Parse strictly with a versioned tool schema. Derive owner, agent, task and device from verified records. Check STOP, expiry, policy generation, rate and coarse eligibility **before** resolving resources. For protected lookups, use only a bounded read identity and audit access.
2. Resolve immutable resource IDs, provider account, tenant, current generation or preconditions and effective defaults. Recheck membership and classification. If identity cannot be established, deny. A VM number or path alone is insufficient.
3. Evaluate a schema-validated Cedar policy over principal, action, resource and trusted context. Require an explicit allow with zero evaluation errors. Validate the complete policy bundle on load. Reject unknown facts. Lanes and obligations are application rules layered on Cedar's allow/deny decision. An explicit deny never becomes an approval prompt.
4. Apply the stricter of the tool's minimum lane, resource rules and policy. Enforce obligations such as an independent backup, change window, result filters or dry run. If any obligation is unavailable, deny.
5. Obtain one-time approval when required. Repeat all mutable checks at admission, including resolution, policy, revocation, current trust and remaining budget.

| Lane | Enrolled internal agent | External agent |
| --- | --- | --- |
| Green | Explicit bounded read or search grant | Same, with external data restrictions |
| Yellow | Constrained standing grant or one-time operator approval for an eligible action | Only individually named agents with an explicit matching permission may request it. Fresh per-operation approval always required |
| Red | Enabled tools only, fresh step-up, typed target confirmation and required safeguards | Always deny, including named clients |

No general write grant follows from a read. An operator cannot override an absent task right by approving a prompt. Destructive tools stay disabled until their individual safety gates pass.

## What the operator approves

The broker constructs an immutable versioned record. A [synthetic example](../tests/intent.json) shows the fields. Include deployment and owner, actor chain, sender binding, task, tool definition revision, provider identity, resolved targets and preconditions, effective arguments, obligations, lane, policy revision, STOP generation, expiry, random nonce and idempotency key. For a task derived from a standing grant, also bind its grant ID and revision into the digest.

Reject duplicate keys before mapping, unknown fields, unsupported numbers and ambiguous strings. Apply typed defaults before hashing. Use [RFC 8785 JCS](https://www.rfc-editor.org/rfc/rfc8785.html) with SHA-256, versioned by the record format. Do not normalize opaque IDs. Avoid floats and encode large provider IDs as strings. Treat stored intents as sensitive. Expose a redacted summary in audit and restrict full detail to the operator.

Discord sends an expiring locator with minimal metadata. Following it cannot change state. The private UI shows the exact action, account, agent, resolved name and ID, effects, expiry and inspectable details from the same stored intent. Escape untrusted text and flag misleading characters. Disable framing and third-party scripts. Use short Secure, HttpOnly, SameSite sessions and CSRF protection.

Issue a fresh random WebAuthn challenge and persist its one-use association with the intent digest, decision, operator, session and deadline. Verify server-side against the registered credential, RP ID, exact origin, challenge, signature, user presence and verification. Atomically spend the challenge and record the decision. A passkey authenticates a challenge. It provides no trusted display of the transaction. A compromised approval UI remains dangerous.

Cap yellow approval at ten minutes and red at five, always within task expiry. Red requires fresh verification and typed target confirmation. Deny on timeout. Suppress duplicate notifications, rate-limit prompts, and cool down after denial. Changing the request, policy or resolved target requires a new intent. No blanket approvals.

## Dispatch, STOP and recovery

Use separate types for parsed, authenticated, eligible, authorized and dispatchable work. Keep the dispatch constructor private. Store unique keys on `(owner, agent, task, idempotency_key)` and on the use of each one-time approval. Reserve the key with a digest of stable caller input before generating the server nonce. Reuse the same persisted intent on a retry. Never regenerate its deadline.

Serialize admission with STOP and grant changes using a short SQLite write transaction (`BEGIN IMMEDIATE`). For PostgreSQL, lock the same control row first and all mutable authority rows in a stable order. Within the transaction recheck current authority, expiration, resource evidence and immutable policy version. Verify any standing grant remains active at the bound revision. Compare the digest, consume only the required one-time approval if applicable, decrement shared budget, record the dispatch attempt and append its audit event. Any failed condition or storage error rolls back all local effects. No provider I/O inside the transaction.

**The commit is the admission boundary.** A single executor sends the admitted operation promptly. Abort unsent work if it observes STOP or stale preconditions. Require provider-side conditions where available. Resource state can change between resolution and the remote call. Refuse sensitive operations if the residual race is unacceptable. Local transactions cannot guarantee exactly-once remote effects.

| Event | Required behavior |
| --- | --- |
| STOP | Authenticated control path sets paused and advances generation in the same serialized store. No later admissions until operator passkey resume. Old tasks remain invalid. |
| STOP races with a committed dispatch | Attempt cancellation where supported. Treat the action as potentially executed and reconcile it. |
| Crash after intent to dispatch or ambiguous provider timeout | Mark unknown, query by provider job ID or unique operation marker. Never automatically resubmit an uncertain write. Require operator reconciliation if evidence is incomplete. |
| Broker, policy, vault or audit admission unavailable | Refuse new effects. If STOP cannot be committed, show failure and isolate provider access out of band. Read-only history depends on store availability. |
| Restore | Start paused with network egress blocked. Establish a fresh deployment generation, disable restored standing grants, invalidate one-time approvals and tasks, reconcile the audit tail and provider state, rotate affected credentials and require operator resume. |

Disabling an agent or ancestor task invalidates its descendants at the next check. Certificate revocation, tailnet isolation and upstream credential rotation have different scopes and propagation delays. Use them as complementary controls.

## Audit and operations

Record enrollment, policy changes, authentication outcomes, requests including denies, approvals, dispatch, outcome, STOP, recovery and administrative access. Assign a monotonic sequence, previous digest, schema version, opaque actor and request references, credential identifier, reason code and bounded redacted summary. Never persist raw credentials, body text or personal filenames in logs. Protect low-entropy details with keyed digests or omit them. Separate access-controlled short-lived intent storage from long-lived audit.

Chain canonical events and export a signed head with deployment ID, sequence, key ID and timestamp to an independently administered append-only witness at least hourly. Check continuity against the last witnessed head during restore. Alert on missed receipts and pause writes after the agreed lag limit. An unwitnessed tail can be lost. A compromised signer can misrepresent new events. Keep telemetry opt-in and separate.

Prefer hybrid X25519MLKEM768 TLS where negotiated and record the actual group in release tests. Encrypt offline backups with dedicated age recipients and drill restores including unseal material. Keep signature formats versioned. No homegrown cryptography. See [research](research.md) for implementation caveats and [the plan](plan.md) for release gates.
