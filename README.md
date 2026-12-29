# Latchward

Latchward is a self-hosted MCP gateway and capability broker that lets agents request narrow, approval-gated access to infrastructure and personal data without receiving reusable secrets.

**Design draft · No deployable gateway yet.** Start with the [system design](docs/design.md), [research and source notes](docs/research.md) or [first implementation tasks](docs/plan.md).

For recurring work, a [standing grant](docs/design.md#standing-grants) lets you give one enrolled agent specific actions on one resource **until you revoke access**. Each run still uses a short-lived task.

Suppose a release agent needs a snapshot before a deployment. It can list the VMs its task covers. To snapshot one, it submits a specific VM and snapshot name. The operator sees the resolved target and consequences, approves once with a passkey, and the broker uses its own provider credential. Changing the VM invalidates that approval.

| Request | Named external agent | Other enrolled external agent |
| --- | --- | --- |
| List approved resources | Within a green grant | Within a green grant |
| Snapshot one VM | Fresh approval if explicitly eligible | Denied |
| Delete a VM | Denied | Denied |
| Retrieve a provider token | No such tool | No such tool |

All access also requires a valid sender-bound identity, task, policy and budget. No anonymous actions.

## Work on the design

Run `python3 scripts/check.py` from the checkout with Python 3.10+ and SQLite support. It runs offline, checks the documentation and exercises the [executable design examples](tests/test_contract.py). The examples model decisions and database races. They provide no security boundary.

- [Security boundaries and failure cases](docs/threat-model.md)
- [Backend feasibility and test requirements](docs/backends.md)
- [Decisions and open questions](docs/decisions.md)
- [Contribution guide](CONTRIBUTING.md) · [Agent instructions](AGENTS.md) · [Private reports](SECURITY.md)

Licensed under [Apache-2.0](LICENSE). Latchward is the working project name. Name clearance is still open.
