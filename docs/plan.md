# Implementation plan

## Proposed v0.1 · GitHub only

[D11](adr/0011-github-only.md) narrows the first release to one GitHub integration with two tools for enrolled internal agents. Design draft 0.2 remains the longer-term architecture. The [local examples](../scripts/check.py) are design checks. They cannot establish readiness for a live connection.

### Build order

1. **T03 and T10.** Start with a Rust workspace, locked dependencies, native Cedar policies and decision evidence for the two GitHub actions. Require an explicit allow with no errors. Deny external clients and unknown actions. Test a recurring read and a pull request that needs fresh consent despite an active grant.
2. **T02 and T08.** Enroll an internal agent using a disposable mTLS identity. Exercise Streamable HTTP with only the two supported tools through the inbound rmcp crate. Bind short-lived tasks to enrollment, certificate and current grant. Use a fake GitHub App adapter with stable repository identity, scoped credentials and no real network route. Record intent before any provider access and authorize bounded output before release.
3. **T04 and T05.** Bind immutable intents to one-use passkey approvals in the private UI. Use SQLx and two independent SQLite connections to exercise competing admissions, revocation and STOP. Simulate a lost response and reconcile without automatic resubmission.
4. **T06 and T10.** Export append-only evidence independently, investigate a synthetic incident and restart and restore the broker. Verify old authority cannot be reused. Measure the evidence gap and document any unresolved outcomes.

### Evidence required before a real GitHub App connection

All [five gates](adr/0011-github-only.md#release-gates) are mandatory. For each, record the tested commit, versions, synthetic setup, expected and observed results and sanitized evidence. A missing prerequisite keeps the capability disabled.

| Gate | Tasks | Required evidence | Status |
| --- | --- | --- | --- |
| 1 · End to end | T02, T03, T04, T05, T08 | Complete both flows against the synthetic adapter, including pending, approval, dispatch and reconciliation for the write | Unverified |
| 2 · Denials | T03, T04, T05, T08 | All eight denial and race cases in D11 with provider call counts and audit outcomes | Unverified |
| 3 · Investigation | T10 | Reconstruct the [incident](audit.md#worked-incident) from independent evidence and identify gaps | Unverified |
| 4 · Phone review | T04 | Time a complete review and passkey approval of the exact intent on a phone. Target under roughly ten seconds | Unverified |
| 5 · Continuity | T06, T10 | Verify restart and restore separately, evidence continuity, disabled restored grants and advanced STOP generation | Unverified |

The first real deployment starts with enrolled agents using GitHub. The [deployment example](../examples/homelab/README.md) keeps its infrastructure tools for later.

## Parallel release preparation

| ID | Deliverable | Acceptance evidence |
| --- | --- | --- |
| T07 | Release toolchain and transport experiment | Build on proposed targets. Capture negotiated TLS groups for capable and fallback peers. Check SSH settings and offline backup recovery. Document fallback policy. |
| T09 | Naming and release governance | Review the recorded name collision, domain and package names before release. Choose release-signing and recovery identities. Do not publish packages as part of this task. |

Before distributing a binary, require an audited dependency lockfile, Rust unsafe-code prohibition in project crates, formatting and Clippy gates, cargo-deny and cargo-audit, property tests for attenuation and revocation, fuzzing of parsers and paths, reproducible build instructions, SBOM, signed artifacts and provenance. Complete T07 and T09, publish measured recovery limits and document residual risks. No telemetry by default.

## Deferred beyond v0.1

Preserve these design tasks without making them prerequisites for the two GitHub actions.

| ID | Deliverable | Acceptance evidence |
| --- | --- | --- |
| T01 | Compare candidate identity providers using the same disposable client and protected resource | Record login, discovery, PKCE, exact audience, DPoP access-token binding, wrong-key rejection, replay, mTLS, same-client exchange and cross-client rejection or constrained behavior. Record RAR and CIMD separately. Update D06 with gaps and operating cost. |
| T02 extension | Client interoperability | Evaluate [Codex, Claude Code and OpenCode](../examples/clients/README.md) separately, including sender proof, task metadata, retries and revocation. |
| T08 extension | Additional adapters | Test provider-specific ownership, permission and local consent rules with disposable fixtures. |
| T11 | Native and upstream connectors | Exercise [GitHub](../examples/github/README.md) against fakes. Compare scoped App access and an isolated read-only MCP connection. Test tool drift, destination substitution, revoked credentials, multi-agent attribution and no automatic fallback. |

External access and DPoP, delegated tasks, other providers, upstream MCP, PATs, the JSON mirror and multi-operator storage remain [future work](design.md). High-risk and destructive actions stay disabled.
