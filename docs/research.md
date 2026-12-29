# Research notes and design consequences

Reviewed 28 December 2026. This is a primary-source review of protocol requirements, implementation guides and provider boundaries. It does not establish interoperability on a particular installation. [Phase 0](plan.md) lists experiments that can change the recommendations. [Backend feasibility](backends.md) covers provider-specific sources.

## Corrections that affect the architecture

| Question | Evidence | Consequence |
| --- | --- | --- |
| Is Rust SDK maturity a blocker? | The [official SDK matrix](https://modelcontextprotocol.io/docs/2026-07-28/sdk) places Rust in Tier 1. The [rmcp 3.x migration guide](https://github.com/modelcontextprotocol/rust-sdk/discussions/969) documents the July protocol revision. | Discard pre-1.0 and Tier 3 assumptions. Keep an adapter for version churn and test actual wire behavior. |
| Does agentgateway see arguments? | [MCP authorization documentation](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/mcp-authz/) distinguishes `mcpAuthorization`, which lacks the arguments, from expression guardrails reading `mcp.params.arguments` and route authorization reading `mcp.tool.arguments`. | A proxy can filter arguments. A raw argument check cannot establish resolved identity, approval consumption or remaining task budget. Test rule ordering before adding another process. |
| Does a Cedar permit suffice? | [Cedar security guidance](https://docs.cedarpolicy.com/other/security.html) explains default deny, forbid precedence and skipping a policy that errors. [Authorization results](https://docs.cedarpolicy.com/auth/authorization.html) include diagnostics. | Require a clean allow and deny on evaluation errors. A malformed forbid must never silently remove protection. |
| Does proof of possession bind an approved action? | [RFC 9449 section 11](https://www.rfc-editor.org/rfc/rfc9449.html#section-11) leaves the request payload outside DPoP protection. [WebAuthn verification](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion) validates an assertion against server expectations. | The broker binds each challenge to one immutable request and decision. Trust in the browser display and TLS termination remains explicit. |

The [identity comparison](../examples/homelab/README.md#identity-comparison) is specific to the first deployment.

## Protocol baseline

The [July release](https://blog.modelcontextprotocol.io/posts/2026-07-28/) and [Streamable HTTP specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) replace protocol-level sessions with per-request metadata. The [transport overview](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports) makes the body authoritative. Reconcile routing headers with that body. Application state for pending actions belongs in durable broker records. Do not hold an HTTP stream open for human consent.

[MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) and [discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery) define the protected resource contract. Follow [resource indicators](https://www.rfc-editor.org/rfc/rfc8707.html), [protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728.html) and [OAuth security BCP](https://www.rfc-editor.org/rfc/rfc9700.html). The [OAuth 2.1 tracker](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) lists an Internet-Draft at review time. Pin the MCP revision and relevant published RFCs in conformance tests.

| Mechanism | Useful for | Still required locally |
| --- | --- | --- |
| [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) | Token exchange and actor representation | Parent revocation, resource containment, budgets and binding the right client |
| [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396.html) | Structured authorization details | A shared schema and a tested IdP mapping before any reliance |
| [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html) and [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) | Certificate or proof-key binding | Trusted TLS peer evidence, audience validation, replay state and independent approval |
| [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) | Deterministic JSON representation | Reject duplicates early, resolve actual targets and bind the complete effect |
| [SQLite transaction semantics](https://www.sqlite.org/lang_transaction.html) | Serialize local writers and reject contention | Reconciliation after an ambiguous network result and a separate restore generation |

## Build versus reuse

Evaluate the smallest component that solves each problem. The criterion for the broker is whether one authority can resolve a changing target, enforce an agent's task lineage, consume operator authorization exactly once locally and serialize that decision with STOP.

- [agentgateway](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/mcp-authz/) merits an optional filter experiment. Its multiple policy stages make evidence about the specific hook essential.
- [ToolHive architecture](https://docs.stacklok.com/toolhive/concepts/architecture) is relevant when operating containerized upstream MCP servers. Its [registry Cedar rules](https://docs.stacklok.com/toolhive/guides-registry/authorization-cedar) concern registry visibility. A registry decision alone cannot authorize provider side effects.
- [ContextForge plugins](https://ibm.github.io/mcp-context-forge/1.0.0/using/plugins/) provide a pre-invocation hook for authorization and validation. A plugin approach merits reconsideration if a pinned implementation demonstrates the full admission contract, safe failure on plugin outage and a smaller trusted footprint.

These sources establish useful integration points. They do not prove that every available gateway lacks a feature. Use native typed backends first. Add a proxy only if it demonstrably reduces isolation or routing work without creating an alternate execution path.

## Trust and operations

The [homelab example](../examples/homelab/README.md) records the candidate trust and secret services and their source material. [Client examples](../examples/clients/README.md) cite the registration guides. Client support remains an experimental question.

The [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) recommends linking events by interaction and excluding sensitive data. [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) frames incident response across preparation, detection, response and recovery. The [audit design](audit.md) translates these into project-specific evidence, storage and failure rules. The proposed time limits are local choices.

[rustls aws-lc-rs groups](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/index.html) include X25519MLKEM768. [OpenSSH guidance](https://www.openssh.org/pq.html) covers hybrid key exchange. [age releases](https://github.com/FiloSottile/age/releases) describe post-quantum recipients and migration. Confirm negotiated groups on every relevant hop and restore backups with the actual recovery tooling. A classical decryption recipient weakens any hybrid-only backup claim. Do not claim end-to-end post-quantum protection, tailnet coverage or post-quantum signatures from a library feature flag.

## Project hygiene

Follow [GitHub workflow security guidance](https://docs.github.com/en/actions/reference/security/secure-use) for immutable action pins, minimal permissions and untrusted contributions. Run pull requests on disposable hosted runners without secrets. Require explicit human authorization for release actions. Keep [private reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately) available.

A preliminary name search found an unrelated [Latchward puzzle game](https://www.stackforgestudios.com/products/latchward/). This is a naming collision. No trademark, domain, organization or package availability conclusion follows. Resolve those questions before branding a release.
