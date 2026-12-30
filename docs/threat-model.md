# Threat model

Assume an attacker can control an agent's next request through tool output or prompt injection. Also consider one compromised component at a time. Protect provider credentials, personal data, operator intent, service availability and the integrity of the audit trail. The [system design](design.md) defines the proposed controls. Nothing here claims implementation assurance.

| Boundary and failure | Required control | Negative test or residual risk |
| --- | --- | --- |
| Untrusted input → agent | Task-specific rights, output minimization, separate read and send grants, egress controls | A document tells a reader to send a file. Deny the send. Data the reader could already see may still be exposed. |
| Agent → gateway | Trusted issuer and audience, sender binding, metadata consistency, replay cache, bounded input | Reject a proof used twice, a mismatched header or another resource's token before provider access. |
| Gateway → broker | Independently verify evidence, resolve resources and check policy at the broker. No trusted allow flag. | Substituting a target after approval fails. A compromised TLS endpoint can alter a permitted read request or misstate peer evidence. Limit grants accordingly. |
| Agent → task store | Check live ancestors, key, owner, ceiling and shared budgets | A child cannot reuse a parent's individual naming exception. Concurrent siblings cannot both spend the last unit. |
| Notification → operator | Non-authorizing locator, direct private approval origin, explicit confirmation, passkey and one-time challenge | Opening or forwarding a link does nothing. A compromised browser or UI can mislead a human. |
| Policy → dispatch | Strict schema, deny on diagnostics, check obligations and recompute the digest | A broken forbid, changed policy, moved target or expired approval cannot dispatch. A malicious policy administrator remains trusted. |
| Broker → provider | Narrow credentials, typed operations, constrained network, resource preconditions | A redirected request cannot send credentials elsewhere. A provider may accept work before communication fails. Record unknown and reconcile. |
| Broker → audit | Durable event before dispatch, separate witness, restricted access and redaction | Detect a missing witnessed prefix. Post-checkpoint loss and a compromised signer limit guarantees. |
| Vault or broker compromise | Isolate services and credentials, restrict paths and egress, monitor provider logs independently | A compromised executor can exercise its own credentials. Isolate it, revoke at providers, rebuild from reviewed sources and rotate affected keys. |
| Source → CI | Immutable action pins, read-only checkout, no secrets in PR jobs, review build changes | An untrusted fork must never run on a trusted internal runner or publish a release. |
| Broker → upstream MCP | Pin reviewed definitions and credential destinations. Enforce resource and output scope independently. | A changed tool, cross-owner cursor or redirect must fail before data release. A server with unchanged metadata can still misbehave. |
| Administrator → audit history | Separate append, investigation and retention rights. Replicate evidence independently and audit exports. | A compromised broker can omit events or lie about new work. Compare with provider and identity records. Mark gaps explicitly. |

## ENG-4 · Ambiguous authorization inputs

Reject duplicate keys before JSON becomes a map, including escaped spellings and control messages. For this fixture profile, initialization advertises no client capabilities, list and initialized accept empty or omitted params, and calls carry only their declared string arguments. A null PR field on a read is an extra field. Malformed frames must leave a denial before any provider access. Only broker-derived values may reach Cedar.

## Recovery exercise

Start with the [worked incident](audit.md#worked-incident).

1. Simulate vault and audit failure independently with fakes. Verify new actions fail closed and the UI distinguishes unavailable from denied.
2. Race STOP against admission in both orders. Record any provider job that may have started. Pause ingress and isolate egress externally if the broker is unavailable.
3. Restore the database and vault in an isolated environment. Validate the witness, identify missing events and inventory uncertain provider jobs. Never replay the dispatch queue.
4. Change deployment generation, invalidate all previous sessions and grants, rotate exposed credentials and verify a previously valid request fails after resume.
5. Record elapsed time, lost state, unresolved jobs and manual steps without identifying infrastructure. Require a human passkey to resume.

Report sensitive findings [privately](../SECURITY.md).

### D13-R1 · Rollback after an earlier commit

A failed second rollout must preserve the controller's last authorized commit and digest together. A candidate on the simulated branch cannot supply the fallback commit. A first rollback to an initial fixture with no ledger entry must leave it unauthorized.
