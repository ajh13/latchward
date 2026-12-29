# Latchward

Latchward is an open-source access gateway for AI agents. Choose which resources an agent can use, decide which actions need approval, and investigate what happened afterward. The broker holds provider credentials and exposes narrow actions through MCP.

**Design draft · No deployable gateway yet.** Start with the [system design](docs/design.md) and [audit and incident response guide](docs/audit.md).

## Proposed first release

[The v0.1 proposal](docs/adr/0011-github-only.md) covers GitHub development and release workflows for one operator and enrolled internal agents using mTLS. Agents connect to one MCP endpoint. The broker manages GitHub App credentials and keeps them out of agent configuration. Release checks retain a separate identity wherever GitHub or the deployer requires one.

| Job | Access |
| --- | --- |
| Investigate a change | Read selected repositories, source files, issues, diffs, pull requests and CI results. |
| Prepare a proposal | Publish changes on assigned branches, update issues, comment and open pull requests. Require approval by default or allow specific recurring work with a [standing grant](docs/design.md#standing-grants). |
| Request a release | Merge a reviewed pull request or start a specific workflow only with fresh passkey approval and independent checks. |
| Confirm rollout | Compare the merged revision with deployment and health evidence. The existing deployer keeps control of production. |

Start with issue listing and opening a pull request against a fake GitHub adapter. The [release gates](docs/adr/0011-github-only.md#release-gates) must pass before any real GitHub App connection. The [migration guide](docs/github-migration.md) explains how to move existing Apps behind one endpoint and retire redundant credentials without losing independent checks.

## Longer-term examples

The [coding client examples](examples/clients/README.md) cover Codex, Claude Code and OpenCode. The [broader design](docs/design.md) also explores personal assistants, other providers and upstream MCP. These examples describe future integrations. Client compatibility remains unverified.

## Investigate an unexpected action

Start from an agent, resource or operation ID. Follow the [example incident](docs/audit.md#worked-incident) from a permitted read through a denied write and revocation. The design tracks what the broker returned, the authority it used and whether a provider confirmed a change. It also identifies missing evidence. Direct access outside Latchward falls outside this record.

## Work on the design

Run `python3 scripts/check.py` from the checkout with Python 3.10+ and SQLite support. Offline checks cover local documentation links and synthetic [authorization](tests/test_contract.py), [release](tests/test_release.py) and [audit](tests/test_audit.py) examples. They provide no security boundary.

- [Decisions](docs/decisions.md) · [Implementation plan](docs/plan.md) · [Research](docs/research.md)
- [Threat model](docs/threat-model.md) · [Backend feasibility](docs/backends.md)
- [Contribution guide](CONTRIBUTING.md) · [Agent instructions](AGENTS.md) · [Private reports](SECURITY.md)

Licensed under [Apache-2.0](LICENSE). Latchward is the working project name. Name clearance is still open.
