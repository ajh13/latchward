# Coding agents over MCP

**Future compatibility examples.** The OAuth configurations below do not apply to [v0.1](../../docs/adr/0011-github-only.md), which requires enrolled internal clients with mTLS. No client compatibility is assumed.

Use a separate enrollment, OAuth registration and sender key for each example. The names below describe client software. The broker trusts the authenticated enrollment and its execution environment. A hosted agent remains external even if it uses the same software as a local developer.

These examples use synthetic public client IDs and a reserved `.invalid` endpoint. They illustrate documented client syntax and proposed permissions. There is no live Latchward server. Do not add provider credentials to client configuration.

## Codex

**Job.** “Summarize the open issues in Project Atlas and group them by priority.”

Give `triage-1` a standing `issue.list` grant on repository `repo-7`, restricted to issue numbers, labels and titles. A request for `repo-8` or a comment write is denied. The audit trail records the resolved repository reference, policy revision, record count and projected fields. Issue text stays out of logs.

The [Codex MCP guide](https://developers.openai.com/codex/mcp/) documents remote registration and login. For a disposable profile with a pre-registered public client, try this configuration in the planned compatibility test.

```sh
codex mcp add latchward --url https://gateway.example.invalid/mcp --oauth-client-id codex-demo
codex mcp login latchward
codex mcp list
```

## Claude Code

**Job.** “Open a pull request for the reviewed change. Leave merging to me.”

Give `review-1` read access and eligibility to request `pull_request.create` on `repo-7`. Require a passkey review of the destination, source commit, base, title and body. If the source changes, discard the approval. Never infer merge permission. Correlate the approval ID and provider result with the broker operation ID. An uncertain result requires reconciliation.

The [Claude Code MCP guide](https://code.claude.com/docs/en/mcp) documents HTTP servers and preconfigured public clients. Use local scope in a disposable project. Register the exact callback for the tested client version, then authenticate through `/mcp`.

```sh
claude mcp add --transport http --scope local --client-id claude-demo --callback-port 18101 latchward https://gateway.example.invalid/mcp
claude mcp list
```

## OpenCode

**Job.** “Read the selected design document and flag breaking changes.”

Give `docs-1` a standing `document.read` grant on `doc-7`. Deny sibling documents, updates and exports. Revoke it during the task. The next read should show a denial linked to the revoked grant, even if the client still lists the tool.

The [OpenCode MCP guide](https://opencode.ai/docs/mcp-servers/) uses this V2 `opencode.jsonc` shape. Run `opencode mcp auth latchward` and inspect `opencode mcp list` in the test profile.

```json
{
  "mcp": {
    "servers": {
      "latchward": {
        "type": "remote",
        "url": "https://gateway.example.invalid/mcp",
        "oauth": { "client_id": "opencode-demo", "callback_port": 18102 }
      }
    }
  }
}
```

## What a passing client test means

Record exact client version, execution location, transport revision, issuer, redirect behavior and redacted outcomes under [T02](../../docs/plan.md). None of these combinations has been run against Latchward.

1. Test discovery, audience, PKCE and sender binding. Wrong key, wrong audience, missing proof and replay must fail. OAuth login alone is insufficient.
2. Verify that task references and idempotency keys survive actual calls. Test pending status, expiry and a retry without duplicating a write. Leave unsupported combinations disabled. Do not weaken proof or silently mint a new task on retry.
3. Compare the allowed and denied examples against the [audit contract](../../docs/audit.md). Verify that the client cannot choose its logged principal or erase evidence by disconnecting.
4. Remove alternate credentials and direct routes to the same test resources. Shell, local filesystem, other MCP servers and native integrations can bypass the gateway. Test these boundaries separately. Treat sending results to a hosted model as a potential disclosure.
