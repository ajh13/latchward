# Latchward examples

The [v0.1 proposal](../docs/adr/0011-github-only.md) covers only the native GitHub App path with enrolled internal agents. Other integrations are future work.

Each example shows how to scope access, review a request and investigate activity. These are proposed workflows using synthetic data.

| Goal | Example |
| --- | --- |
| Connect a coding assistant | [Codex, Claude Code and OpenCode](clients/README.md) |
| Give different agents access to the same repository | [GitHub Apps, personal access tokens and upstream MCP](github/README.md) |
| Check availability without revealing meeting details | [Personal calendar assistant](personal/README.md) |
| Investigate an unexpected write attempt | [Audit timeline](../docs/audit.md#worked-incident) |
| Run a self-hosted gateway | [Homelab deployment](homelab/README.md) |

The homelab is the first planned real-world deployment. Its network, identity and storage choices apply to that example only.
