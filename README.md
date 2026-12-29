# Latchward

Latchward is an open-source access gateway for AI agents. Choose which resources an agent can use, decide which actions need approval, and investigate what happened afterward. The broker holds provider credentials and exposes narrow actions through MCP.

**Design draft · No deployable gateway yet.** Start with the [system design](docs/design.md) and [audit and incident response guide](docs/audit.md).

## Proposed first release

[The v0.1 proposal](docs/adr/0011-github-only.md) scopes Latchward to one operator, enrolled internal agents authenticated with mTLS and a GitHub App. The broker keeps installation credentials out of agent configuration.

| Action | What the operator authorizes |
| --- | --- |
| `issue.list` | List issues in a selected repository. A [standing grant](docs/design.md#standing-grants) can cover recurring reads until revoked. |
| `pull_request.create` | The operator reviews the exact pull request and approves it with a passkey every time. |

Each run uses a short-lived task. No comments, merges or other writes. The [five release gates](docs/adr/0011-github-only.md#release-gates) must pass with a simulated provider before any real GitHub App is connected.

## Longer-term examples

The [coding client examples](examples/clients/README.md) cover Codex, Claude Code and OpenCode. The [broader design](docs/design.md) also explores personal assistants, other providers and upstream MCP. These examples describe future integrations. Client compatibility remains unverified.

## Investigate an unexpected action

Start from an agent, resource or operation ID. Follow the [example incident](docs/audit.md#worked-incident) from a permitted read through a denied write and revocation. The design tracks what the broker returned, the authority it used and whether a provider confirmed a change. It also identifies missing evidence. Direct access outside Latchward falls outside this record.

## Work on the design

Run `python3 scripts/check.py` from the checkout with Python 3.10+ and SQLite support. Offline checks cover local documentation links and synthetic [authorization](tests/test_contract.py) and [audit](tests/test_audit.py) examples. They provide no security boundary.

- [Decisions](docs/decisions.md) · [Implementation plan](docs/plan.md) · [Research](docs/research.md)
- [Threat model](docs/threat-model.md) · [Backend feasibility](docs/backends.md)
- [Contribution guide](CONTRIBUTING.md) · [Agent instructions](AGENTS.md) · [Private reports](SECURITY.md)

Licensed under [Apache-2.0](LICENSE). Latchward is the working project name. Name clearance is still open.
