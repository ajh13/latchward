# Migrating a GitHub release pipeline to Latchward

**T12 · Proposed v0.1 migration.** Give each enrolled agent one MCP connection and one set of resource grants. Move GitHub App selection, credential handling and operation history into the broker. Preserve the repository's independent release controls and existing deployer. The examples below are synthetic.

## What the operator changes

Today a pipeline may require different GitHub Apps to read source, publish a proposal and report release eligibility. Start by routing those roles through Latchward with their existing identities. Retire redundant installations only after proving that repository protections, event consumers and deployment checks still work.

| Existing responsibility | Latchward operation | Boundary to preserve |
| --- | --- | --- |
| Reader | Inspect a selected repository, PR, commit, checks or workflow runs | No write access. Read results disclose only permitted fields. |
| Publisher | Create an assigned branch, publish a bounded change and open or update a PR | Cannot publish its own required release status, approve its own PR or write to a protected branch. |
| Release verifier | Validate the exact proposed change and report a fixed status for that commit | Only the trusted verifier derives the conclusion. Agents cannot supply status values, check names or issuer identity. |
| Merger | Request a merge of a particular approved PR head into an expected base | Separate authorization, fresh consent and GitHub protections. The submitting worker cannot certify its own evidence. |
| Deployer | Observe the accepted merge, run existing rollout checks and report the actual deployed revision | Keep deployment keys and host operations outside Latchward. Preserve independent STOP, health and rollback controls. |

### How many Apps?

Start with existing App identities. The [D12 target](decisions.md) is one development App for compatible read and proposal operations, plus a separately protected release identity wherever repository policy or the deployer relies on an independent actor. Keep a distinct read-only identity if the reader must remain safe even after compromise of the development signer. One endpoint does not guarantee one safe signing key.

GitHub lets a repository [pin required statuses to a particular App](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches#require-status-checks-before-merging). Two restricted tokens minted by one App still represent that App. A compromised signer can request its installation's full permissions. Process labels and log fields cannot restore independent identity. Isolate the verifier's signer and authorization path from the development executor. If that separation is unavailable, keep the existing release service in control.

Demonstrate that the development App cannot both submit and certify a release, bypass required reviews or change the deployment policy. Never relax the expected status source to make a cutover work.

## Action catalog

Every row requires a verified internal enrollment, live task, exact repository, current grant and clean Cedar permit. Check the action and its consequences. A read grant does not imply access to every file, workflow log or repository in an installation.

| Actions | Scope and default behavior |
| --- | --- |
| `repository.list`, `repository.read`, `file.read`, `code.search`, `branch.list`, `commit.read` | Standing reads on selected IDs and paths. Filter search and pagination by scope. Pin content reads to a resolved commit. |
| `issue.list`, `issue.read`, `pull_request.list`, `pull_request.read`, `diff.read` | Standing reads with projected fields and response budgets. Resolve linked targets independently. |
| `ci.read`, `ci.log.read`, `release.read` | Scope by repository, workflow, run, attempt and revision. Grant log access separately. Suppress logs when reliable redaction is unavailable. |
| `issue.create`, `issue.update`, `issue.comment`, `pull_request.comment` | Approval by default. Allow standing grants only for reviewed fields and bounded destinations. Treat commands that trigger automation as that automation's privilege level. |
| `branch.create`, `commit.publish` | Approval by default. Standing grants require task-owned refs, permitted paths and a verified parent. No force updates, protected destinations, workflow files or release control changes. |
| `pull_request.create`, `pull_request.update` | Approval by default. Optional standing grants require a specific enrollment, repository, assigned head, base, content policy and budget. Reject out-of-scope changes. Never bundle merge or automatic merge. |
| `pull_request.merge`, `workflow.dispatch` | Separate, explicit grants and fresh passkey consent per operation. Keep disabled until independent checks and the migration rehearsal pass. |
| Everything else | Deny. No arbitrary Git or API passthrough, raw logs, review submission, release publication, secret management, destructive operations or direct execution on a host. |

The broker exposes typed operations. It never hands a Git remote token to an agent. A release verifier may write a fixed commit status as a trusted service operation. There is no general status-write tool. A controller that deploys automatically on merge makes that merge a deployment decision. Show the affected target and expected rollout in the approval. If policy requires separate deployment authorization, retain the downstream hold.

## Credential and release checks

1. Resolve the owner, repository ID, operation and approved connection revision from broker state. Select the App internally. Verify App and installation IDs, selected repositories, effective permissions and expected account. Reject unexpected expansion. Do not let an agent choose the signer.
2. Request a fresh [installation token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) with explicit repository IDs and minimum permissions. Verify its returned scope and expiry. Isolate it to the executor, attempt revocation on every exit, and block further use of that credential path if cleanup is uncertain. Record opaque references only.
3. Re-evaluate repository rules, trusted workflow identity, exact head and base, required checks and their issuers, review state, outstanding changes, deployment environment and STOP. Require current evidence. Reject a changed head, stale review or mismatched required status, even if the check name matches.
4. Bind the action, actor, installation, grant revision, resolved target and reviewed parameters to the intent. For merge include PR number, expected head and base commit, method and release consequences. Supply GitHub's [expected head SHA](https://docs.github.com/en/rest/pulls/pulls#merge-a-pull-request). That check does not pin the base. Require independent protection against a moving base or keep the operation disabled.
5. For [workflow dispatch](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event), allowlist the workflow ID, immutable definition revision, target ref, exact typed inputs, environment and artifact digest where applicable. A mutable ref can move. Require a trusted downstream verifier to reject mismatched revisions before effects. Preserve existing [deployment protections](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments). Never assume those features are enabled.
6. Record the operation before access, consume any approval once at admission and emit independent evidence. Correlate the provider request, commit, check source, reviewer, merge actor and SHA, workflow run and attempt, artifact, deployer observation, health and rollback. Report merged, deployed and healthy separately. An uncertain outcome blocks automatic resend and fallback to a legacy App.

GitHub's [reference operations](https://docs.github.com/en/rest/git/refs) and merge API can both require Contents write. Granting a publisher only that permission does not prove it cannot merge. Test enforcement outside the broker, including indirect writes from workflows triggered by pushes, PRs, labels or comments.

## Cutover and rollback

**Existing automation.** A pipeline that automatically merges eligible changes has a different approval policy from the proposed release operations. Keep its existing release controller as the sole writer during the read and proposal stages. Record an automatic merge as an externally observed event. Never describe it as a Latchward-approved merge. To transfer that responsibility, either accept per-operation approval or separately review a policy for unattended releases. No implicit exception applies.

**Before live access**, pass every [D11 gate](adr/0011-github-only.md#release-gates) with synthetic inputs, including one successful rehearsal and each failure below. These steps describe a future operator-approved migration.

1. **Inventory privately.** For each App record its owner, installation, repositories, key custodian, token permissions, operations, event subscriptions, consumers, required status source, actor checks, timers, fallback owner and rollback path. Look for shared installations and unrelated automation. Do not store live identifiers or secrets here.
2. **Compare offline.** Replay sanitized historical cases against fakes. Compare actor, decision, intended effects and audit fields. Include stale checks, wrong actor, changed branch, unexpected repository, reused approval, STOP, uncertain revocation, duplicate delivery and failed rollout. Require zero unexplained differences. Never shadow-execute a write.
3. **Move reads first.** After approval, pilot one repository with a read-only connection. Verify redaction, receipt continuity and independent evidence. Compare release state against the existing reader.
4. **Move publishing.** Freeze new jobs, drain pending work, reconcile outstanding credentials and record the last known healthy revision. Enable one publisher for one assigned branch. Keep one active writer per operation. Verify that it cannot merge, spoof the verifier or trigger an unapproved deployment.
5. **Move release authority last.** Keep existing checks authoritative while comparing the candidate offline. Verify required status source, reviewer rules, allowed merge actors, branch protections and downstream actor pins before any switch. Rehearse a healthy rollout, an unhealthy rollout with recovery and an emergency pause. Keep the existing gate if independent enforcement cannot be demonstrated.
6. **Retire only proven redundancies.** After an operator-defined observation period, confirm no outstanding grants, shared consumers or unexplained activity. Disable one legacy path at a time and monitor. Retiring an installation or deleting keys requires separate approval.

**Rollback:** pause both paths, isolate suspect credentials, preserve evidence, reconcile merged commits and actual deployment state, and restore only the last verified writer and matching protections. Require operator authorization before resuming. Never reactivate a compromised credential or replay the queue blindly.
