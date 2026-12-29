# Audit and incident response

**Design contract · T10.** If a credential is suspected compromised, an operator needs to identify the authenticated principal, the authority actually used, which data may have left the broker, what changed upstream and where the evidence ends. Every adapter must answer these questions before it can handle a real resource.

## Worked incident

An alert reports an unexpected write attempt by an issue reader. Search by enrollment `triage-1` and expand the window to the last known good checkpoint. This [synthetic, redacted JSON Lines export](../examples/audit/incident.jsonl) shows a subset of the timeline. Times are UTC.

| Sequence | Observation | What it establishes |
| --- | --- | --- |
| 101–102 | Broker allowed and admitted `issue.list` for `repo-7` under grant `sg-1` revision 1 | An authenticated client exercised the standing grant. Admission alone cannot confirm a provider result. |
| 103–104 | Provider reference `p-31` returned successfully. The broker authorized release of three projected records. | Treat three records as potentially disclosed. Delivery to a human or a model remains unproven. |
| 105 | The same task requested `issue.comment`. Policy denied the action. | No dispatch appears for this operation. Check provider history independently for comments or alternate access. |
| 106–107 | The operator revoked the grant. A subsequent read on the existing task was denied. | Revocation blocked this path. Check overlapping grants, delegated tasks and direct credentials. |
| 108 | An investigator exported the timeline through event 107. | Access to evidence itself leaves a record. This later view includes that export event. |

**Finding.** Investigate the possible read exposure even though the write was denied. A client label cannot identify who controlled the enrolled key. Look for changes to the client, device, identity session or policy. The fixture cannot establish a root cause. The [offline checks](../tests/test_audit.py) compare a fixed export against a known digest and check the sequence. Production needs independent signed receipts and provider correlation.

## Records to retain

Assign identifiers on the trusted side. Preserve untrusted caller IDs separately only when bounded and necessary. Record a schema version, event ID, deployment generation, monotonic sequence, event time and ingestion time in UTC, source service, event class, outcome and stable reason code. Record clock skew. Partition by owner and restrict cross-owner queries. Use opaque references for sensitive objects. A failed login may have no established principal. Mark unknowns explicitly.

| Stage | Additional evidence |
| --- | --- |
| Connection and identity | Enrollment, client registration, verified subject and sender key references, device or workload, trust tier, issuer, authentication result, key rotation and revocation. Keep claimed and verified identity separate. |
| Attempt and decision | Request and operation IDs, task and delegation lineage, action, account and resource references, generation, action category, grant revision, budget, STOP generation, policy bundle ID, matched rules, diagnostic codes and denied reason. Preserve reviewed policy and manifest versions for later comparison. |
| Consent | Request digest reference, approval ID, approver, decision, time, verification level, expiry and one-time consumption. Distinguish standing, interactive and denied requests. |
| Execution | Attempt ID, connection and credential version references, native or upstream route, reviewed tool fingerprint, provider request or job reference, allowed preconditions, timeout, retry classification and final reconciliation. |
| Release | Recipient enrollment, destination class, resource references or protected manifest, projected field set, classification, record and byte counts, redaction profile and disposition. Record each bounded chunk for streamed results. |
| Administration | Who changed a grant, policy, connection, enrollment, audit destination or retention setting, before and after revision references, effective time, STOP, recovery, searches, exports and access denials. |

An operation can span several requests. Link the attempt, approval, dispatch, response and any later reconciliation by the same broker operation ID. Append corrections. Never rewrite an unknown result to hide the original uncertainty.

## Release investigations

Join each operation to its specific App, installation, credential version and revocation outcome. Preserve the proposal author, verifier and expected status issuer, operator approval, actual merge actor, reviewed head and base, resulting commit and run attempt. Correlate the deployment observer's independent revision, artifact digest, health and rollback evidence. Show missing links as unknown. An accepted GitHub write is insufficient evidence of a successful rollout. See [T12](github-migration.md).

## Operational logs and alerts

Emit structured service logs with UTC time, severity, component and build, deployment, operation or request ID, latency, bounded error code and dependency health. Set rotation and disk quotas separately from audit storage. Keep debug logging off by default, time-limit changes and audit who enabled it. Redaction applies at every level. Diagnostics can be sampled, security evidence cannot.

Alert the operator through an independent channel on unexpected credential use, repeated denials, new sender keys, sudden increases in read volume, an admin expanding their own access, unknown write outcomes and provider activity without a matching admission. Include the time range, severity, opaque event reference and a link to the authenticated investigation view. Group duplicate alerts while preserving underlying events. Test notification failure separately from log ingestion.

## Collection and failure rules

1. Give the gateway an independent security event sink for rejected requests and authentication failures, including malformed input. Log bounded reason codes. Detect floods and report dropped counts and time ranges rather than silently sampling. Keep audit records separate from optional metrics, traces and debug logs.
2. Commit an access attempt before protected resolution. Persist the policy outcome, including denials. Admission, applicable approval consumption, budget and dispatch evidence commit together. Storage failure prevents dispatch. Require a durable release record before returning protected data. Record confirmed delivery only when independently observable.
3. Keep an append-only chain over versioned canonical events using established libraries. Continuously replicate encrypted records to a separate security account or independently administered store. A hash alone cannot recover deleted records. At least hourly, sign and witness the deployment generation, sequence, chain head, signing key ID and time. Keep verification keys and rotation history outside the broker.
4. Verify sequences, signatures, prior heads and receipts on an independent monitor. Alarm on gaps, forks, rollback, stale clocks, failed exports and disabled logging. Require a healthy independent sink before enabling real writes. Proposed initial limit for replication lag is five minutes. Block new protected dispatch and release when lag exceeds that limit or the last signed receipt is over an hour old. Keep STOP and containment available. If local audit storage fails, deny ordinary access immediately and signal failure independently.
5. If an effect may have occurred before outcome logging failed, retain the admission, alert and mark it unknown on recovery. Check provider history before another attempt. An unavailable log is never evidence that nothing happened.

## Privacy and investigation access

Use an allowlist of typed fields and sanitize lengths and control characters before serialization. Exclude passwords, tokens, authorization headers, cookies, proofs, raw arguments, prompts, responses, filenames, message bodies and tool errors from **all** log paths. Avoid bare hashes of guessable data. Keep any necessary ID mapping encrypted, access-controlled and time-limited. Without the mapping, disclose the resulting limits on attribution. Test with fake secret sentinels across success, rejection, tracing and crash handling.

Provide an owner-scoped activity view with filters for time, principal, device, grant, action, connection, resource, provider reference and outcome. Restrict investigation exports to authorized reviewers with fresh verification. Separate append, read, export and retention rights. Protect evidence with independent keys. Record who queried or exported what, when, why and where it went. Keep event payloads out of alerts.

Set explicit retention before enabling any backend. Proposed starting point is 30 days searchable and 90 days total, subject to operator privacy and storage needs. Apply expiry to replicas, mappings and exports. Support scoped incident holds with owner, reason and review deadline. Record deletions and preserve signed range boundaries.

## Respond to suspected compromise

1. **Contain.** Disable the affected enrollment or connection. Use STOP if scope is uncertain. If the broker is suspect, isolate it externally and revoke exposed credentials at the issuer or provider. Keep an independent record of emergency actions.
2. **Preserve.** From a trusted device, capture the last verified receipt, independent logs, provider activity, identity events and policy versions. Export a read-only timeline with a signed manifest, filters, gaps, clock offsets, collection time and custody history.
3. **Scope.** Search from the last known good point through containment. Expand across shared credential versions, grant changes, task descendants and destination resources. Separate rejected attempts, possible disclosures, confirmed changes and uncertain outcomes. Compare upstream events with broker admissions in both directions.
4. **Recover.** Rebuild compromised services, rotate affected keys, reconcile uncertain work and verify grants against revocations. Test a denied old task and a fresh authorized read. Require operator sign-off before resuming and preserve a report of unresolved gaps.

A compromised broker can omit events or fabricate new entries. An independent witness can expose some changes to past history. It cannot prove every event was recorded. Direct provider use and local shell access require separate evidence. See [threat model](threat-model.md) and [research sources](research.md#trust-and-operations).
