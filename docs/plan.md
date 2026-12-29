# Implementation plan

Status at draft 0.1 is design only. The [local checks](../scripts/check.py) exercise examples. The experiments below have **not** run. Each row can become an independent issue using the [task template](../.github/ISSUE_TEMPLATE/task.md). Record versions, disposable setup, expected and observed results, sanitized evidence and a recommendation.

## Phase 0 · Resolve the high-risk assumptions

| ID | Deliverable | Acceptance evidence |
| --- | --- | --- |
| T01 | Compare authentik and Keycloak using the same disposable client and protected resource | Record login, discovery, PKCE, exact audience, DPoP access-token binding, wrong-key rejection, replay, mTLS, same-client exchange and cross-client rejection or constrained behavior. Record RAR and CIMD separately. Update D06 with gaps and operating cost. |
| T02 | Minimal Rust rmcp adapter over a fake broker | Exercise list, call and pending status. Verify task metadata survives a real client round trip. Reject header/body mismatch, bad origin, unknown action and wrong audience. Compare agentgateway guardrail and authorization stages against the same inputs. |
| T03 | Native Cedar schema and table-driven policies | Test explicit permit, forbid, missing facts, diagnostic errors, external named yellow and external red. Verify [standing grants](design.md#standing-grants) across runs, agent and resource replacement, and revocation during an active task. Compare decisions with [the model](../tests/test_contract.py). |
| T04 | Rust intent codec and WebAuthn approval experiment | Verify RFC 8785 vectors including Unicode order and numeric edge cases. Reject duplicate fields, changed targets, stale policy, wrong origin, reused challenges and consent for another session. No production passkeys. |
| T05 | SQLite admission prototype with two independent connections and a fake provider | Exercise contention, competing approval consumers, STOP and standing grant revocation in both orders against admission, rollback on audit failure, duplicate key conflicts, crash before send and lost response after send. No duplicate effect or automatic resend. |
| T06 | Deployment and recovery drill | Test separated service identities, blocked direct gateway egress, vault backup and restore, independent witness continuity, a new generation and failure of old grants. Measure recovery time and data loss. Propose lag and retention limits for D05. |
| T07 | Release toolchain and transport experiment | Build on proposed targets. Capture negotiated TLS groups for capable and fallback peers. Check SSH settings and offline backup recovery. Document fallback policy. |
| T08 | Provider and platform evidence | Check VM privilege boundaries, UniFi roles and macOS folder consent with disposable fixtures on exact versions. Keep unsupported operations off. |
| T09 | Naming and release governance | Review the recorded name collision, domain and package names before release. Choose release-signing and recovery identities. Do not publish packages as part of this task. |

**Suggested first PR** takes T03. Create the smallest Rust workspace and policy crate with a locked dependency graph, test a synthetic principal and resource, and make diagnostics fail closed. No HTTP server or real credential is needed. Add working format, Clippy and test commands to CI and the agent guide in that PR.

## Phase 1 · First complete request

Deliver an internal green VM list against a fake provider, then an externally named yellow snapshot from [the worked example](design.md). Require enrollment, sender proof, task and policy checks, approval, audit receipt, STOP and reconciliation. Demonstrate a denied external deletion and an altered snapshot. Gate actual lab access on T01–T06 for the relevant profiles and the provider-specific checks in T08.

Next add the fixed HTTP adapter, GitHub App and NAS read/drop independently. Include evaluation Compose and separate-guest deployment instructions. Keep provisioning and destructive verbs disabled until independently reviewed.

## Later work

- Phase 2 adds UniFi inventory, selected Drive files, isolated Proton Bridge, a signed local helper and controlled upstream tool pinning. Each needs the [backend gates](backends.md).
- Phase 3 considers photo selection, additional workload attestation, relationship policies, third-party plugin isolation and signature migration. Reassess offline delegation only with a documented use case and a revised STOP guarantee.

## Release gates

Before distributing a binary, require an audited dependency lockfile, Rust unsafe-code prohibition in project crates, formatting and Clippy gates, cargo-deny and cargo-audit, property tests for attenuation and revocation, fuzzing of parsers and paths, reproducible build instructions, SBOM, signed artifacts and provenance. Complete T07 and T09, publish measured recovery limits and document residual risks. No telemetry by default.
