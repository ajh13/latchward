# Backend feasibility and acceptance gates

All entries are proposed. Use synthetic providers for conformance tests. Require denial and redaction tests before enabling any new verb.

## Proposed v0.1 GitHub adapter

[D11](adr/0011-github-only.md) uses a native GitHub App connection. Only the broker handles [installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app). Scope requests to the selected repository ID and minimum permissions. Record the attempt before contacting GitHub, including credential issuance and protected resolution. Deny unknown identity, ownership changes and broader-than-requested scope.

- **`issue.list`.** [GitHub issue endpoints](https://docs.github.com/en/rest/issues/issues#list-repository-issues) can return pull requests. Exclude entries with the `pull_request` key, enforce the repository boundary and cap pagination, fields, counts and bytes before release. Exercise mixed pages with synthetic responses.
- **`pull_request.create`.** Bind the installation, repository ID, source repository, head branch, resolved source commit, base, title, body and effective options. Revalidate at admission and before sending. [GitHub's create endpoint](https://docs.github.com/en/rest/pulls/pulls#create-a-pull-request) accepts branch names. A last-minute check cannot atomically pin a moving branch. Test a branch change between lookup and dispatch. If the adapter cannot preserve the approved intent, keep the write disabled. A mismatch discovered during reconciliation is an incident, never a reason to resubmit.

Apply the [operation-specific checks](github-migration.md#credential-and-release-checks) to branch publication, repository changes, merge and workflow requests. Preserve independent status issuers and deny self-certification.

These are design requirements from a documentation review. Live behavior remains unverified. The other providers and upstream mechanisms below are future work.

## Adapter contract

A versioned manifest declares action name, input and output schemas, minimum approval requirements, owner and resource resolver, credential reference, network destinations, cost limits, retry semantics, provider preconditions, dry-run support and result projection. Bind its revision into the intent. Resolution may only use narrowly authorized reads. Execute accepts a broker-created dispatch permit for the resolved operation. Return a typed outcome and sanitized provider reference. The broker owns policies, grants, budget and secrets.

Every adapter defines its [audit projection](audit.md) before enablement. Supply opaque resource, account, credential version and provider operation references, the class and volume of data released, and the distinction between rejection, acceptance and confirmed completion. Document how an investigator checks independent provider history and what happens if it is unavailable. Verify both denial and timeout under a fake provider. Never log the raw request or response.

Built-in adapters are trusted code. Keep untrusted plugins disabled until isolation, credential mediation, tool-definition pinning and egress tests exist. Test every adapter with a fake credential sentinel across errors, redirects, telemetry, logs, responses and notifications.

## Upstream MCP

Use a reviewed mapping for each action. Start with [GitHub issue listing](../examples/github/README.md). Other servers must satisfy the same tests.

1. **Register.** Only an operator may bind an owner, fixed HTTPS endpoint, approved network path, supported protocol revision and scoped credential reference. Treat the server as a recipient of any credential it receives. Use separate upstream OAuth grants or compatible scoped tokens. Never forward the inbound MCP token. Disable redirects, validate DNS and destination on connection, and isolate discovery from runtime secrets. No arbitrary commands or user-supplied servers.
2. **Review.** Discover tools in isolation with minimum access. Pin the server identity, upstream name, description, schemas, annotations and adapter revision. Define a stable public name, resource resolver, minimum approval requirements, bounded argument transform, output projection and audit fields. Reject name collisions. Never copy upstream instructions into the agent catalog. New or changed tools default to disabled. Refresh on catalog changes and before use. Reject drift or unavailable verification and invalidate pending approvals affected by changes.
3. **Authorize.** Resolve trusted account and object IDs. Validate every selector, pagination token, nested argument and destination. Bind the connection revision, tool fingerprint, effective arguments and resources to the policy decision and approval. Deny tools whose effects cannot be bounded. A read-only hint is insufficient. Keep prompts, resources, sampling, elicitation and server-initiated requests disabled on this path.
4. **Execute.** Serialize admission with grant and connection revocation. The executor uses a new outbound request with only approved headers. Separate sessions, caches and credentials by owner, principal and connection. Bound response size and time. Treat output as untrusted data. Never follow embedded links or launch tools from server instructions. Reject out-of-scope results before release.
5. **Investigate.** Audit discovery, changes, denials, credential version, sanitized upstream references, data release and reconciliation. A malicious server can change behavior without changing its schema. Restrict its effective credentials and disable sensitive effects without adequate independent evidence.

## Developer and filesystem integrations

| Backend | Smallest useful scope | Blocker or test before expansion |
| --- | --- | --- |
| GitHub App | Resolve installation and repository IDs, request minimum permissions and project a few fields. Require approval for pull requests unless an explicit internal grant permits the scoped proposal. | [Installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) normally expire after an hour and can be narrowed for repository installations. Check the permissions actually returned. Keep tokens in the broker. Reject unsupported installation types and test a transferred repository. |
| Fixed HTTP adapter | One provider, fixed scheme, host, path template, method and allowlisted fields. Inject a broker-held PAT or OAuth credential only after destination validation. | Reject arbitrary URLs, redirects, alternate authorities and ambiguous encodings. Pin a validated address for the connection while retaining TLS hostname checks. Block loopback, link-local, metadata and private destinations except exact configured internal services. Cap time, decompressed size and response type. |
| Local files | Separate read and create-only roots, dedicated accounts, size/type budgets, no overwrite. | Use directory handles and [openat2 containment](https://man7.org/linux/man-pages/man2/openat2.2.html) on Linux. Forbid symlinks and mount escapes, reject special files and account for hard links. Hold the verified descriptor. Test rename races, case aliases, Unicode and network filesystem semantics. Disable writes if equivalent isolation is unavailable. |

A short-lived provider token can still outlive a task or bypass STOP. Do not vend tokens in the MVP.

## Personal data integrations

| Backend | Supported direction | Skip or verify |
| --- | --- | --- |
| Google Drive | Prefer [`drive.file`](https://developers.google.com/workspace/drive/api/guides/api-specific-auth) for app-selected or app-created files. Check immutable file IDs and ownership on every call. | A folder allowlist cannot expand provider scope. Test moved files, shortcuts and shared drives. Broader scopes require a separate review. |
| Google Photos | User-selected media through Picker, or permitted operations on app-created media. | [Google removed broad library scopes on 31 March 2025](https://developers.google.com/photos/support/updates). Do not offer unattended full-library search through these APIs. |
| Apple files and Photos | Start with a user-selected export directory. Consider a signed local helper with [PhotoKit authorization](https://developer.apple.com/documentation/photokit/delivering-an-enhanced-privacy-experience-in-your-photos-app). | [CloudKit](https://developer.apple.com/documentation/cloudkit) describes application containers. It does not establish general server access to personal Drive or Photos. Validate local consent and revocation on each supported OS. Avoid private library databases, broad disk grants and unofficial clients. |
| Proton Mail | Isolate [Bridge IMAP and SMTP](https://proton.me/support/imap-smtp-and-pop3-setup) on a dedicated host. Keep Bridge credentials local. Start with classified folder search. | Test subscription, unlock and restart behavior. Sending requires separate rights and approval over frozen recipients including Bcc, subject, body and attachment digests. Draft changes void approval. SMTP timeout can mean unknown delivery. Never auto-resend. |

Assume mail, documents, filenames and tool output may contain hostile instructions. Restrict who can read sensitive material and independently restrict outbound destinations. A permitted read can disclose data to the model provider even if no send tool exists.
