# Synthetic incident exercise

Reproduce with `cargo test --locked -p latchward-broker compromised_agent` after the [UI build](../../README.md#build-and-check). The [exercise](../../crates/broker/src/tests/incident.rs) adapts the [design scenario](../audit.md#worked-incident) to the two implemented GitHub verbs. It attempts a PR because a comment tool would violate D13.

| Step | Observed evidence | Conclusion |
| --- | --- | --- |
| Read | A certificate-bound reader listed fixture issues. One admission preceded the provider call. The release event counted two projected records. | Treat two issue numbers as potentially disclosed. Delivery is unconfirmed. Raw responses and titles are excluded from the export. |
| Write | The same task attempted PR creation. The linked authentication decision recorded `Pull` and `NotGranted`. | The fixture received no write. |
| Deployment | The compromised reader tried to use the task for a service deployment. The same task reference appears with `Deploy` and `NotGranted`. | No controller execution occurred. |
| Containment | The operator revoked the reader grant. The old task then returned `Revoked`. | Reusing the old task could not restore access. |
| Preservation | The exercise exported to a separate SQLite file, closed the source pool and verified the chain and event links from the copy using read-only access. | Exactly one admission was allowed under this grant. The fake provider recorded one call. The export omits task handles and raw fixture content. |

The exercise cannot identify who controlled the client, confirm physical delivery, prove an absence of out-of-band activity or establish the integrity of an independently administered witness. The first run lacked a release count and task-linked refusal details. The final test requires both.
