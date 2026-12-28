# Contributing

Pick a task in the [plan](docs/plan.md) or open a scoped issue. Include a concrete example, a denial or failure case and an observable exit condition. Reproduce with a fake provider. Remove identifying details, credentials, raw traces and environment names. Use [private reporting](SECURITY.md) for security findings.

Use a branch and a small pull request. Describe which actor gains or loses authority. If the design changes, update the [decision record](docs/decisions.md) with rationale and a condition for revisiting it. Include primary sources for provider behavior and distinguish documented capabilities from experiments. Mark proposed features as such.

Run `python3 scripts/check.py` and `git diff --check`. Python 3.10+ with SQLite is sufficient. The checks are offline. New authorization behavior needs both allowed and denied examples. Include a race or outage example when relevant. A maintainer should review every change, especially work produced by agents. Automation does not authorize a merge.

Contributions are under [Apache-2.0](LICENSE).
