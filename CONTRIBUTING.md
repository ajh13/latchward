# Contributing

Pick a task in the [plan](docs/plan.md) or open a scoped issue. Include a concrete example, a denial or failure case and an observable exit condition. Reproduce with a fake provider. Remove identifying details, credentials, raw traces and environment names. Use [private reporting](SECURITY.md) for security findings.

Use one branch and one draft pull request per concern. Keep unrelated formatting separate. Describe which actor gains or loses authority. For design changes, add a numbered proposal and link it in the [decision index](docs/decisions.md). Name the record it supersedes, the reason and a revisit condition. Preserve the original decision and mark its replacement in the index after acceptance. Include primary sources for provider behavior and distinguish documented capabilities from experiments. Mark proposed features as such.

Run the [workspace checks](README.md#build-and-check). Keep test fixtures offline. New authorization behavior needs both allowed and denied examples. Include a race or outage example when relevant. A maintainer should review every change, especially work produced by agents. Automation does not authorize a merge.

## Review and merge

Use the [template](.github/pull_request_template.md). Keep the PR in draft until its latest checks pass. Mark it ready and use **Reviewers** to request the code owner's review. Highlight changes to authorization, audit, secrets, dependencies or CI permissions. Resolve feedback and request a fresh review after changes. An agent cannot approve its own work. Only merge with explicit maintainer authorization. Prefer a squash merge per concern. For stacked work, verify each base and remaining diff before merging the next PR.

### Recommended main rules

Once the jobs are present on main, require GitHub Actions checks `check`, `dependencies` and `fuzz` on the current revision, PRs, resolved conversations, and no force pushes or branch deletion. Require an independent owner approval and dismiss stale reviews when another eligible reviewer is available. A sole owner cannot approve their own PR. Add a second eligible owner before enforcing that rule for owner-authored PRs. Linear history is optional and would require squash or rebase merges. CODEOWNERS routes reviews. Enforcing these settings requires repository rules.

See the [release plan](docs/releasing.md) before proposing any release.

Contributions are under [Apache-2.0](LICENSE).

## Adding a check

Name the failure it catches or the [D13 invariant](docs/v0.1-gates.md#invariant-coverage) it protects. Show a failing case and the local command that reproduces it. Measure CI time on the draft. Prefer extending an existing check over adding a second tool for the same failure. Preserve denial assertions when fixing a regression.
