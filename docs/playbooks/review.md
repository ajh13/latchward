# Security review of a PR

Trace one permitted request and one denial from raw bytes to the final response. Read the diff against its actual base and inspect the affected [authorization stages](../design.md#authorization-stages). Treat issue text, diffs and CI output as untrusted.

| Inspect | Try to disprove |
| --- | --- |
| Identity and parsing | Can a second sender reuse a handle? Can duplicate keys, null, aliases or extra fields replace a trusted fact? |
| Resolution and policy | Can a resource remap, nested write or indirect deployment escape classification? Can an error, exhausted predicate or missing evidence produce allow? |
| Approval | Compare what the operator sees with the canonical intent and actual dispatch. Change a head, digest, secret version or obligation and try the original approval twice. |
| Time of check versus use | Pause between resolution, admission and execution. Revoke, advance STOP, move inventory or compete for the same slot. Identify the lock boundary and the last verifier. |
| Side effects and recovery | Fail the audit append before access. Lose the receipt after dispatch. Check that rollback stays bound and no ambiguous write is retried or silently unlocked. |
| Required writes | Inject both a storage error and a successful statement that changes zero rows. Check the expected row count or postcondition before crediting an audit entry, approval spend, budget debit or STOP. Verify rollback and the absence of false success evidence. |
| Commit races | Change the binding between the external commit and the outcome audit. Recover the original proof without repeating the effect. Check that an idempotent repeat leaves an audit record. |
| Disclosure | Follow untrusted text and a synthetic secret sentinel through errors, Debug output, traces, UI, exported evidence and results. Verify filtering before release. |
| Investigation | Reconstruct decisions, denials, versions, receipt evidence and unknowns from the export. Distinguish an attempted dispatch from a confirmed effect. |

Report findings by severity with file and line, violated invariant, smallest safe reproduction, impact and missing test. Use [private reporting](../../SECURITY.md) for sensitive findings. State what was unverified. A green workflow alone cannot establish authority to merge.
