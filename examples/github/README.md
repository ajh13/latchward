# One GitHub connection for your agents

**[Proposed v0.1](../../docs/adr/0011-github-only.md)** uses native GitHub App connections for the [development and release workflow](../../docs/github-migration.md). Use a fake adapter until all five gates pass. PATs, upstream MCP and other tools below are future options.

**Proposed operator workflow.** Connect GitHub once in Latchward, then point [each coding client](../clients/README.md) at Latchward. A GitHub connection establishes what the broker can do. The operator separately decides what each agent may do.

## Connection choices including future work

| Route | Use it for | What the broker holds |
| --- | --- | --- |
| GitHub App → GitHub API | Recommended for ongoing repository automation, including carefully scoped writes | An isolated App signing key or signing service and short-lived installation tokens |
| GitHub MCP → hosted server | Reuse selected upstream tools, starting with a read-only issue list | A separate credential accepted by that server, such as a compatible fine-grained PAT |
| PAT → GitHub API | Personal trial when installing an App is impractical | An expiring fine-grained PAT for selected repositories and minimal permissions |

An MCP server is a way to call tools. A PAT is a credential. These choices are independent. GitHub recommends [Apps for long-lived integrations](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens). For selected repository installations, request only the necessary repository IDs and permissions when [minting an installation token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app). Verify the returned scope and expiry. Keep the token in the executor. Do not assume installation tokens work with hosted MCP.

## Connect and grant

1. Choose the owner and selected repositories. Resolve the installation or account and immutable repository IDs. Show effective permissions before enabling the connection. Reject broader access than configured. Recheck transfers and owner changes.
2. For the App path, install on selected repositories and grant only the operations needed. For the PAT path, set a short expiry and enter the token directly into the secret store. Save only its opaque reference in Latchward. Keep read and write credentials separate. Never give a PAT to the agent or include it in a prompt, issue, repository, trace or client configuration.
3. Select reviewed actions. Bind each grant to its enrollment, resource and actions. Show all grants relying on a connection before changing it. A shared GitHub identity still needs independent per-agent evidence.
4. Before first use, run the [connector tests](../../docs/plan.md) with a fake GitHub service. Verify the case where an organization disallows the credential or a tool needs unsupported permissions. Leave it unavailable. Never broaden scopes or switch credentials automatically.

| Enrollment | Resource | Request | Expected decision |
| --- | --- | --- | --- |
| Codex triage | Project Atlas | List issues | Allowed until the operator revokes access |
| Claude Code reviewer | Project Atlas | Open a pull request | Requires approval for each pull request |
| OpenCode documentation assistant | Project Atlas | Read a selected document | Allowed for this document only |
| Any of these | Project Atlas | Merge or dispatch a workflow | Deny without a separate release grant, fresh approval and independent checks |
| Any of these | Another repository | Any action | Deny |

## Future work · Reuse GitHub MCP safely

[GitHub's MCP server](https://github.com/github/github-mcp-server) documents OAuth and PAT authentication. Its [remote configuration](https://github.com/github/github-mcp-server/blob/main/docs/remote-server.md) and [tool filters](https://github.com/github/github-mcp-server/blob/main/docs/server-configuration.md) support narrowing the offered tools. Verify the actual credential, permissions and returned schema in a disposable environment. These settings illustrate one proposed internal mapping, **not a live configuration**.

```yaml
connection: github-issues
revision: 3
endpoint: https://api.githubcopilot.com/mcp/
credential_reference: github-read-1
upstream_headers:
  X-MCP-Readonly: "true"
  X-MCP-Tools: list_issues
mapping:
  public_tool: github_issues_list
  action: issue.list
  upstream_tool: list_issues
  resource: repo-7
  result_fields: [number, title, labels]
```

The adapter must pin a reviewed tool description and schema before enabling this mapping. Derive owner and repository arguments from the trusted resolver. Reject extra arguments and any unbounded query or cursor. Check each result's repository and project the permitted fields. If repository membership cannot be established, fail closed. GitHub’s [scope filtering documentation](https://github.com/github/github-mcp-server/blob/main/docs/scope-filtering.md) explains that fine-grained PATs do not support automatic scope detection. A listed tool can still fail at the API. Maintain a separate Latchward allowlist and deny unexpected scope challenges. The fixed upstream is trusted to receive the selected credential. Never send a GitHub token to an unrelated MCP server.

For pull requests, prefer a native action that binds the destination, source commit, base, title and body. Refuse execution if the approved effect cannot be preserved. Check GitHub for the provider reference after an uncertain write. Do not retry through the other route.

## Investigate and disconnect

Filter [audit history](../../docs/audit.md) by connection and credential version. Correlate agent and task, grant or approval, route, tool revision, repository and provider reference. GitHub may attribute several agents to the same App or PAT owner. Preserve that distinction in the report.

To remove one agent, revoke its grants and check overlapping permissions. To contain a suspected credential leak, disable the connection for every agent, revoke or rotate the credential at GitHub, reconcile uncertain operations and review independent provider history. Latchward cannot stop use of a copied credential outside the gateway.
