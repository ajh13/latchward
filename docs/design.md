# Latchward system design

## Implemented v0.1 boundary

[Amended ADR D13](decisions/0013-v01-scope.md) governs the [release gates](v0.1-gates.md). This implementation is a fixture-based proof for one operator. GitHub is the only modeled external provider. The adapter constructs requests for a fake installation. No live provider or deployment support is available.

1. **Identity.** A completed mTLS handshake identifies the enrolled workload. A server-side grant binds an inventory generation, action, effect predicate, budget, rate, time window and expiry. Task issuance can narrow authority. The identity is workload × task. The broker rechecks revocation on use and admission.
2. **Classification.** The MCP boundary accepts only issue listing and PR creation. The synthetic planner independently computes the deployment diff. The core resolves effects, derives a severity floor and hashes the complete record using JCS and SHA-256. Green still requires an explicit standing predicate. Configuration, network, mount, secret reference and data changes escalate. Any PR requires fresh approval.
3. **Decision.** Strictly validated Cedar must permit the request without any evaluation error. No matching grant, an explicit prohibition and a disabled resource have separate results. Eligible requests outside the automatic predicate require approval. Missing identity, stale authority and expired grants cannot be approved away.
4. **Review.** The private Svelte interface displays trusted fields and labels agent-provided text. Server-held WebAuthn challenges bind a single session, action and hash. SQLite serializes admission, one-time spending, quota use and the audit event. Mutating an approved intent invalidates its use. STOP advances the epoch. Restoring a witnessed history leaves the broker paused with grants disabled.
5. **Effects.** The GitHub fixture returns bounded numbers only after an audited release decision. In the independent deployment simulation the proposed revision can advance only under a signed admission. The controller checks the current fence, execution deadline, epoch and graph. A simulated merge has no deploy authority. A failed health check can return only to the exact bound predecessor within the window. The controller signs observations. Recovery reads receipts without resubmitting uncertain work.
6. **Evidence.** [The incident exercise](evidence/incident.md) reconstructs read exposure, a denied PR and a deployment attempt using the independent append-only copy. The fixture lacks a separately administered witness, verified live provenance and real bypass protection. Administrative actions update only synthetic state. Future self-replacement requires independent authorization and recovery.

## Longer-term design draft 0.2

The remaining sections are proposals. In particular, indefinite grants, external clients, upstream connectors, additional actions and provider credentials are outside v0.1. The implemented constraints above supersede examples below.

Latchward manages AI agent access to files, repositories, calendars, services and infrastructure. Operators can set permissions and investigate unexpected actions in one place. MCP is the first interface. All interfaces use the same authorization and audit path.

## What happened and why?

An unexpected pull request appears in a repository. The operator should be able to look up the provider reference and find the originating client enrollment, task, resolved repository, exact policy and grant revisions, operator decision, credential version and outcome. If the broker cannot establish a link, show the gap. A shared provider identity alone cannot identify the agent.

**Every protected read, denied attempt, write and administrative change needs an audit record.** Record intent before provider access, record a bounded release decision before returning data, and distinguish local admission from provider confirmation. Keep operational logs separate from unsampled security evidence. Preserve an independent copy so loss of the broker does not erase the investigation. See the [event contract and incident exercise](audit.md).

## How access works

```mermaid
flowchart LR
    A[Agent clients] --> G[MCP gateway]
    G --> B[Capability broker]
    H[Operator app] --> B
    B --> D[(Decisions and audit)]
    D --> W[Independent evidence store]
    B --> N[Native adapter]
    B --> M[Reviewed MCP adapter]
    N --> P[Provider API]
    M --> S[Upstream MCP server]
```

An **agent** is an enrolled principal acting through an authenticated client. A **resource** is an object resolved within an owner and provider account. An **action** is a typed operation with defined inputs, effects and a bounded output. Each backend maps these concepts to provider semantics. Client names, model labels and server descriptions carry no authority.

A **standing grant** lets an operator give an agent ongoing access to a specific resource. A short-lived **task** limits what the agent may do during one run. When an action also needs **one-time approval**, the operator reviews that exact request. The broker checks all applicable permissions before dispatch.

## Standing grants

Suppose you want an agent to summarize open issues in one repository every morning. In the private operator app, select the enrollment, repository and list action, choose **Until revoked**, and confirm with a passkey. Tomorrow the agent can list those issues again. It cannot read a second repository, post a comment or transfer its grant.

An illustrative broker record for that permission would look like this.

```yaml
id: sg-1
revision: 1
owner: operator-1
agent: triage-1
resource: {account: account-1, kind: repository, id: repo-7, generation: a}
actions: [issue.list]
approval: automatic
duration: until_revoked
state: active
```

**Scope.** Bind the grant to the owner's enrolled agent ID and the provider account, stable resource identity and generation. Display names are labels. Recreating an agent or replacing a resource under the same name gives it no access from the old grant. Deny if the backend cannot verify the binding. List each allowed action explicitly. Additional resources require separate grants. Only an operator can create or change grants.

**Recurring work.** On each run the agent authenticates and requests a short-lived task. The broker can issue it automatically within the intersection of the live grant, current policy and requested scope. Bind the task to the grant ID and revision. Check that binding at issuance, on each request and again at dispatch. Expiring a task leaves the standing grant intact. Starting another task cannot reset grant-wide quotas. No persistent provider credential goes to the agent.

**Approval.** You can let an internal agent repeat an approved change, such as adding a label to issues in one repository, or require review each time. External agents need individual permission and fresh approval for every change. Standing grants cannot bypass the [rules for high-risk actions](design.md#authorization-stages). Approving one request never creates a standing grant.

**Revocation.** The operator can list grants by agent or resource, inspect actions and last use, and revoke a grant. Show any other permissions that still cover the same access. Serialize revocation with admission. Once revocation commits, block new tasks and further admissions relying on that grant, even for active tasks and pending or approved requests. Never silently substitute a different grant. Work admitted earlier may still finish and needs reconciliation. Editing scope advances the revision. Regranting after revocation requires a new ID. Neither change revives old tasks.

**STOP and recovery.** STOP pauses grant use without deleting standing grants. After operator resume, require new tasks against current grants. On backup restore, keep restored permissions disabled until the operator verifies them against subsequent revocations. Record grant creation, changes, use and revocation with actor, grant ID and revision in the audit trail.

## Connected services

Point [Codex, Claude Code or OpenCode](../examples/clients/README.md) at one Latchward endpoint. Operators add a provider connection once and grant actions independently to each enrollment. A connection identifies the destination, account, reviewed adapter revision and credential reference. Its presence grants zero access by itself.

- **Native API.** Use typed adapters when the broker needs precise control over resource identity, request construction or reconciliation. A GitHub App installation is the preferred path for ongoing repository automation.
- **Upstream MCP.** The broker acts as a separate MCP client. Expose only reviewed, namespaced mappings with pinned schemas, explicit resource resolution and redaction. Treat discovery and results as untrusted. A changed tool is disabled until reviewed.
- **Provider credentials.** Prefer narrowly scoped, short-lived provider credentials. Where supported, an operator may register an expiring, fine-grained personal access token (PAT) in the credential store. Only the executor retrieves it for a fixed, trusted destination. Never accept agent-selected endpoints, authorization headers or secrets as tool arguments.

Choose one execution route for each operation. Record it in the immutable intent and audit trail. Never switch routes on denial or timeout. See the [upstream contract](backends.md#upstream-mcp) and [GitHub walkthrough](../examples/github/README.md).

## A pull request from start to finish

An operator authorizes a named external reviewer to propose one pull request in a specific repository within 15 minutes. The operator must approve the resolved source commit, destination and content. Read access and merge permission are separate.

```mermaid
sequenceDiagram
    participant A as Agent
    participant G as MCP gateway
    participant B as Broker
    participant H as Approval app
    participant P as Provider
    A->>G: tools/call pull_request.create
    G->>B: Authenticated envelope over mTLS
    B->>B: Verify task, resolve repository and commit, check eligibility, persist intent
    B-->>G: Pending operation ID
    G-->>A: Pending, no side effect
    H->>B: Fetch immutable intent as operator
    B-->>H: Resolved target, effects, fresh challenge
    H->>B: Operator confirms with passkey
    B->>B: Verify assertion and bind one-time approval
    B->>B: Recheck, consume approval, reserve budget, record dispatch
    B->>P: Execute fixed operation with broker credential
    P-->>B: Provider reference
    B->>B: Reconcile outcome, record provider evidence
    A->>G: Read operation status
    G->>B: Recheck authority, redact and audit release
    B-->>G: Bounded result
    G-->>A: Completed
```

The agent may see `pending`, `running`, `succeeded`, `denied`, `expired`, `failed` or `unknown`. The operation ID is a reference. Reading status needs a current grant for that operation and the same owner, agent and task. If the task expires, only an authorized operator can reconcile it. A repeated submit with the same key returns the existing status after access checks. A different target under that key fails with a conflict.

## Boundaries and deployment

| Component | Owns | Must never do |
| --- | --- | --- |
| Gateway | Streamable HTTP, SDK translation, resource-server checks, rate limits, optional JSON mirror | Access provider credentials, reach provider control planes, authorize an effect on its own |
| Broker | Enrollment records, task lineage, resolution, Cedar, grant verification, admission, execution and audit | Accept caller-supplied action category, identity, approval or credential selection as facts |
| Approval service | Private browser origin and embedded UI, operator session, presentation | Turn notification access or ordinary login into consent |
| Trusted backend | Typed resolver, bounded execution and result projection | Choose its own privileges or forward arbitrary provider data |
| Operator | Policy review, enrollment, passkeys, STOP and recovery | Use an agent account as a recovery identity |

Use distinct service identities, filesystems and network policies. Only the broker executor's service identity can read the necessary credential store entries. Allow provider traffic only from the corresponding executor. The approval origin connects directly to the broker over authenticated service transport, outside the agent route. Keep enrollment and recovery private. Keep identities, signed policy revisions, credential references and audit history scoped to an owner. A shared host weakens isolation against local compromise.

One Rust workspace uses Tokio, Axum and Tower. Keep `rmcp` within the inbound and upstream MCP adapters. Put protocol-neutral types, identity, policy, approval, audit and backend interfaces behind separate crate boundaries. Use SQLx with SQLite first, PostgreSQL after equivalent concurrency tests. Embed the Svelte/TypeScript UI and verify assertions using `webauthn-rs`. Use rustls with aws-lc-rs. No production Node service is required.

## Deployment profiles

| Proposed profile | Operational model | Assurance boundary |
| --- | --- | --- |
| Personal | Local app and dashboard, SQLite, OS-backed credentials, one operator | Use a separate service identity. A same-user demo cannot isolate secrets from arbitrary local commands. |
| Self-hosted | Independent service identities, private approval origin, external secrets service and evidence store | Isolate provider credentials from agents and keep an independent copy of audit evidence. |
| Team | Central identity, scoped administrators, PostgreSQL and independent audit readers | Future work. Require tenant isolation, concurrency and recovery tests before shared use. |

All profiles enforce the same authorization and evidence rules. Disable a capability if its prerequisites are missing. The [personal assistant](../examples/personal/README.md) illustrates a small deployment. The proposed team profile does not imply tested enterprise support.

## Wire contract and identity

Target [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http). Support `tools/list` and `tools/call` on one HTTPS endpoint. Validate Origin, size, content type, request metadata and routing headers against the parsed body. Reject inconsistent or ambiguous input. Authorize each call independently. Treat list responses as private and avoid shared caching. Expose only supported, visible tools. A listing grants no rights. Exclude arbitrary HTTP, shell and credential retrieval entirely.

Use [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization). Return a 401 challenge with protected resource metadata for missing or invalid credentials. Pin trusted issuers, check discovery, issuer, audience, expiry, scopes and sender binding. Require the canonical MCP resource URI, pre-registered clients initially, exact redirects and PKCE S256 for interactive code flows. Validate the authorization response issuer. Never put tokens in URLs or pass MCP credentials to a downstream API. Add another resource URI for a JSON mirror only with separate audience tests.

The gateway and broker verifier form **one logical protected resource**. On the private authenticated hop the verifier receives the original access evidence and request, validates them against the configured external URI and independently derives the principal. Replay tracking is authoritative at the broker. Never trust client forwarding headers or a gateway-supplied allow bit. Never log the envelope. A distinct downstream resource requires its own credentials.

- **Managed workload.** An operator issues a short-lived, single-use invitation bound to a workload. Generate a key there, verify possession, record the approved identity and enroll a short-lived certificate from the configured issuer. Check certificate binding at the terminating TLS peer. If the gateway terminates mTLS, it is trusted for peer evidence. An internal TLS certificate proves only the gateway's identity.
- **Laptop and local model.** Bind human login to a registered device key where supported. Treat a model or image digest as inventory unless separately attested. Network policy limits reachability. It cannot prove which process issued a request.
- **External client.** Require DPoP with access-token binding, key thumbprint, method, external URI, token hash, time window and replay checks. Require a fresh server nonce where configured. Reject bearer fallback. DPoP leaves request bodies outside the proof. A compromised TLS terminator can substitute an eligible request. Independent approval protects the operator-reviewed action but cannot recover agent intent. See [threat model](threat-model.md).
- **Task.** Keep an opaque broker-side task record bound to the authenticated subject, client, key, operator, rights, constraints, budget, expiry, policy revision and STOP generation. Pass a non-secret task reference and idempotency key in namespaced request metadata. They convey no standalone authority. Verify actual client support before freezing the mapping. Prefer 15 minutes with a 60-minute ceiling, capped by parent and identity expiry. Identity lifetime is at most one hour.
- **Delegation.** Child tasks must narrow the allowed actions, resources, duration and shared budgets. They cannot relax approval requirements. Check all ancestors online. Register the child's key independently and keep the actor chain. A named external permission never transfers implicitly. Disable delegation until tests cover escalation, revocation and simultaneous children. An IdP exchange alone cannot enforce these constraints.

Use an existing authorization server. If neither provider passes the [interoperability tests](plan.md), keep the affected client profile disabled. Do not silently drop sender constraints or implement a new OAuth server.

## Authorization stages

1. Parse strictly with a versioned tool schema. Derive owner, agent, task and device from verified records. Check STOP, expiry, policy generation, rate and coarse eligibility **before** resolving resources. For protected lookups, use only a bounded read identity and commit the audit event before access.
2. Resolve immutable resource IDs, provider account, tenant, current generation or preconditions and effective defaults. Recheck membership and classification. If identity cannot be established, deny. A display name or path alone is insufficient.
3. Evaluate a schema-validated Cedar policy over principal, action, resource and trusted context. Require an explicit allow with zero evaluation errors. Validate the complete policy bundle on load. Reject unknown facts. The broker enforces approval requirements and other safeguards after Cedar permits the request. An explicit deny never becomes an approval prompt.
4. Apply the strictest requirements from the tool definition, resource rules and policy. Enforce obligations such as an independent backup, change window, result filters or dry run. If any obligation is unavailable, deny.
5. Obtain one-time approval when required. Repeat all mutable checks at admission, including resolution, policy, revocation, current trust and remaining budget.

The broker derives the action category from the operation and its effects. For example, reading a document can be routine while exporting an entire collection can be high risk. The default is to deny any action without explicit permission.

| Action | Internal agent | External agent |
| --- | --- | --- |
| Read or search, such as listing issues | Allow only the resources and fields covered by the grant | Apply the same limits and any restrictions on sharing data externally |
| Make a change, such as posting a comment | Ask for approval each time unless a standing grant explicitly allows that change | Only an individually authorized agent can request it. Require fresh passkey approval every time |
| Perform a high-risk action, such as deleting a repository | Only if enabled. Require fresh verification, typed confirmation of the target and all required safeguards | Always deny |

No general write grant follows from a read. An operator cannot override an absent task right by approving a prompt. Destructive tools stay disabled until their individual safety gates pass.

## What the operator approves

The broker constructs an immutable versioned record. A [synthetic example](../tests/intent.json) shows the fields. Include deployment and owner, actor chain, sender binding, task, tool definition revision, provider account, connection ID and revision, execution route, resolved targets and preconditions, effective arguments, obligations, action category, policy revision, STOP generation, expiry, random nonce and idempotency key. For a task derived from a standing grant, also bind its grant ID and revision into the digest.

Reject duplicate keys before mapping, unknown fields, unsupported numbers and ambiguous strings. Apply typed defaults before hashing. Use [RFC 8785 JCS](https://www.rfc-editor.org/rfc/rfc8785.html) with SHA-256, versioned by the record format. Do not normalize opaque IDs. Avoid floats and encode large provider IDs as strings. Treat stored intents as sensitive. Expose a redacted summary in audit and restrict full detail to the operator.

An optional notification service sends an expiring locator with minimal metadata. Following it cannot change state. The private UI shows the exact action, account, agent, resolved name and ID, effects, expiry and inspectable details from the same stored intent. Escape untrusted text and flag misleading characters. Disable framing and third-party scripts. Use short Secure, HttpOnly, SameSite sessions and CSRF protection.

Issue a fresh random WebAuthn challenge and persist its one-use association with the intent digest, decision, operator, session and deadline. Verify server-side against the registered credential, RP ID, exact origin, challenge, signature, user presence and verification. Atomically spend the challenge and record the decision. A passkey authenticates a challenge. It provides no trusted display of the transaction. A compromised approval UI remains dangerous.

One-time approvals expire after at most ten minutes for changes and five minutes for high-risk actions. Neither can outlast the task. High-risk actions require fresh verification and typed confirmation of the target. Deny on timeout. Suppress duplicate notifications, rate-limit prompts, and cool down after denial. Changing the request, policy or resolved target requires a new intent. No blanket approvals.

## Dispatch, STOP and recovery

Use separate types for parsed, authenticated, eligible, authorized and dispatchable work. Keep the dispatch constructor private. Store unique keys on `(owner, agent, task, idempotency_key)` and on the use of each one-time approval. Reserve the key with a digest of stable caller input before generating the server nonce. Reuse the same persisted intent on a retry. Never regenerate its deadline.

Serialize admission with STOP and grant changes using a short SQLite write transaction (`BEGIN IMMEDIATE`). For PostgreSQL, lock the same control row first and all mutable authority rows in a stable order. Within the transaction recheck current authority, expiration, resource evidence and immutable policy version. Verify any standing grant remains active at the bound revision. Compare the digest, consume only the required one-time approval if applicable, decrement shared budget, record the dispatch attempt and append its audit event. Any failed condition or storage error rolls back all local effects. No provider I/O inside the transaction.

**The commit is the admission boundary.** A single executor sends the admitted operation promptly. Abort unsent work if it observes STOP or stale preconditions. Require provider-side conditions where available. Resource state can change between resolution and the remote call. Refuse sensitive operations if the residual race is unacceptable. Local transactions cannot guarantee exactly-once remote effects.

| Event | Required behavior |
| --- | --- |
| STOP | Authenticated control path sets paused and advances generation in the same serialized store. No later admissions until operator passkey resume. Old tasks remain invalid. |
| STOP races with a committed dispatch | Attempt cancellation where supported. Treat the action as potentially executed and reconcile it. |
| Crash after intent to dispatch or ambiguous provider timeout | Mark unknown, query by provider job ID or unique operation marker. Never automatically resubmit an uncertain write. Require operator reconciliation if evidence is incomplete. |
| Broker, policy, vault or audit admission unavailable | Refuse new protected access and result releases. If STOP cannot be committed, show failure and isolate provider access out of band. Read-only history depends on store availability. |
| Restore | Start paused with network egress blocked. Establish a fresh deployment generation, disable restored standing grants, invalidate one-time approvals and tasks, reconcile the audit tail and provider state, rotate affected credentials and require operator resume. |

Disabling an agent or ancestor task invalidates its descendants at the next check. Certificate revocation, tailnet isolation and upstream credential rotation have different scopes and propagation delays. Use them as complementary controls.

## Operational assurance

Run the [incident exercise](audit.md#worked-incident) before enabling a real backend. Preserve the audit trail independently of the runtime database. Verify receipt continuity after recovery. Default to no external product telemetry.

Prefer hybrid X25519MLKEM768 TLS where negotiated and record the actual group in release tests. Encrypt offline backups with dedicated age recipients and drill restores including unseal material. Keep signature formats versioned. No homegrown cryptography. See [research](research.md) for implementation caveats and [the plan](plan.md) for release gates.
