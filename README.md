# Latchward

Latchward is an open-source access gateway for AI agents. Choose which resources an agent can use, decide which actions need approval, and investigate what happened afterward. The broker holds provider credentials and exposes narrow actions through MCP.

**Design draft · No deployable gateway yet.** Start with the [system design](docs/design.md) and [audit and incident response guide](docs/audit.md).

## What can an agent do?

| Example | Allowed | Limits |
| --- | --- | --- |
| [Codex](examples/clients/README.md#codex) | Read issues in one repository | Other repositories are blocked |
| [Claude Code](examples/clients/README.md#claude-code) | Review a proposed change | Opening a pull request needs your approval |
| [OpenCode](examples/clients/README.md#opencode) | Read a selected project document | No edits or access to other files |
| [Personal assistant](examples/personal/README.md) | Find open time in a calendar | Sending an invitation needs your approval |

You choose the permissions for each agent. A [standing grant](docs/design.md#standing-grants) lets an agent repeat a specific action on a resource until you revoke access. Each run still uses a short-lived task. See [all examples](examples/README.md) for setup and deployment scenarios.

[Connect GitHub once](examples/github/README.md) through an App or a reviewed upstream MCP integration. The broker keeps provider tokens out of agent configuration.

## Investigate an unexpected action

Start from an agent, resource or operation ID. Follow the [example incident](docs/audit.md#worked-incident) from a permitted read through a denied write and revocation. The design tracks what the broker returned, the authority it used and whether a provider confirmed a change. It also identifies missing evidence. Direct access outside Latchward falls outside this record.

## Work on the design

Run `python3 scripts/check.py` from the checkout with Python 3.10+ and SQLite support. Offline checks cover local documentation links and synthetic [authorization](tests/test_contract.py) and [audit](tests/test_audit.py) examples. They provide no security boundary.

- [Decisions](docs/decisions.md) · [Implementation plan](docs/plan.md) · [Research](docs/research.md)
- [Threat model](docs/threat-model.md) · [Backend feasibility](docs/backends.md)
- [Contribution guide](CONTRIBUTING.md) · [Agent instructions](AGENTS.md) · [Private reports](SECURITY.md)

Licensed under [Apache-2.0](LICENSE). Latchward is the working project name. Name clearance is still open.
