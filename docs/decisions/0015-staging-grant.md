# D15 · When may staging update without a prompt?

Proposed for v0.2 · Trial values for a synthetic exercise only

**Recommendation.** Start with one opt-in, stateless staging service after [D14](0014-revision-authority.md) cutover. Require the conjunction below. The operator grants one named internal enrollment permission to request deployment. Each qualifying plan still needs a distinct short-lived task and signed single-use admission.

## Options

- **Approve every staging change.** Simplest baseline and the fallback for environments with shared data or privileges. Frequent prompts can encourage inattentive approval.
- **Allow a narrowly bounded image change.** Reduces prompts for routine builds while limiting the reach and rate of a compromised worker. A malicious image can still misuse existing privileges.
- **Trust any passing build on main.** Low friction, but lets a code writer change runtime behavior, mounts or credentials through the same path. Reject for this trial.

## Proposed predicate

| Bound | All required for automatic admission |
| --- | --- |
| Identity and target | One mTLS enrollment, one repository, one service, one staging environment, pinned IDs and generations. No aliases, delegation, control-plane targets, production secrets, shared writable volumes or production network access. |
| Revision | Exact reviewed main commit, PR head, approved builder identity and workflow revision, successful signed CI evidence no older than 30 minutes, matching artifact digest in the pinned registry. No tag resolution at execution. |
| Difference | Only the image digest changes. Compare against the last verified revision. Configuration, secret names and versions, mounts, routes, ports, data, migration, permissions, executor and health policy stay fixed. No extra restart, downtime or downstream rollout. |
| Time and cost | Seven-day grant with explicit renewal, weekdays 16:00–20:00 UTC, at most one automatic admission per rolling 30 minutes, four per UTC day and twelve per grant. One active intent. Charge atomically at admission even on failure. |
| Task and recovery | One attempt per task, task TTL at most ten minutes. Finish the entire five-minute execution window inside the task, grant and schedule. Require a known previous digest, fresh recovery evidence and three passing checks over at least 60 seconds. Reserve time for rollback. |

The short weekly trial and daily ceiling limit exposure between reviews. The UTC window is an example to replace with staffed hours. A digest identifies the build. Its behavior still depends on the code it contains. Require isolation and independent build evidence before considering this exception.

## Decision examples

- A fresh, image-only candidate meeting every bound may proceed after explicit policy allow, audit and executor verification.
- A known configuration change, an off-hours request or exhausted automatic allowance requires fresh exact approval if separately eligible. No automatic budget reset through task renewal. A missing grant requires a new grant.
- Deny on STOP, revocation, expiry, wrong target, a forbid, evaluation error, uncertain effects, drift, missing evidence or a busy target. Approval cannot override these conditions. Keep unsupported operations disabled.
- After failed health, use only the bound rollback within expiry. Suspend automatic admission pending investigation. An uncertain result stays fenced.

**Before adoption**, test the exact window edges, simultaneous budget races across tasks, changed secret version, forged provenance, production dependency, STOP after admission and failure just before expiry. Record denials and compare execution counts. The current fixture's minute bucket and simulated health input cannot establish these guarantees.
