# Latchward

Latchward is a Rust prototype for giving enrolled agents tightly scoped access through one MCP endpoint. The broker checks the workload, task, grant, policy and full effects of each action. An operator can pause access and trace decisions in an audit log.

**v0.1 is incomplete. Keep real GitHub Apps disconnected.** The [release checklist](docs/v0.1-gates.md) records the evidence and the outstanding timed phone check. The [amended scope](docs/decisions/0013-v01-scope.md) takes precedence over the broader design.

## What runs

| MCP tool | Authority | Result |
| --- | --- | --- |
| `issue.list` | A scoped, expiring standing grant can authorize reads | At most 20 issue numbers from a fixture repository |
| `pull_request.create` | Each exact request requires fresh passkey approval | A simulated PR number after dispatch and reconciliation |

Tests send Streamable HTTP requests through the official Rust MCP SDK in memory. A disposable test CA authenticates workload certificates. GitHub requests terminate in a fake installation. There is no live GitHub connection, merge or comment tool.

A separate **synthetic deployment experiment** exercises effect classification, fencing, signed admissions, health checks, exact rollback and crash reconciliation. It cannot deploy anything. It has no MCP tools and no host integration.

## Build and check

Use Rustup with the [pinned toolchain](rust-toolchain.toml), a native C build toolchain, Python 3.10+ with SQLite, and Node with npm for compiling the embedded UI. Dependency installation needs package registry access. Tests use local fixtures.

The pinned compiler is also the tested minimum (MSRV). Update the workspace minimum and toolchain together. CI runs this same command, including locked workspace tests and Rust documentation examples. After fetching dependencies, Rust checks run offline.

```sh
sh scripts/quality.sh
```

Run `cargo test --locked -p latchward-broker compromised_agent` to reproduce the [incident exercise](docs/evidence/incident.md). For the final operator check, use the [loopback review exercise](docs/v0.1-gates.md#phone-exercise). The Rust example binary embeds the assets and requires no Node process at runtime.

## Project guide

- [Implemented boundary and longer-term design](docs/design.md) · [Decisions](docs/decisions.md) · [Evidence](docs/research.md)
- [Threat model](docs/threat-model.md) · [Audit contract](docs/audit.md) · [Future examples](examples/README.md)
- [Agent instructions](AGENTS.md) · [Contribution guide](CONTRIBUTING.md) · [Security reports](SECURITY.md)

Apache-2.0. Latchward is a working name.
