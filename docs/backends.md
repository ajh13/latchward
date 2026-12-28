# Backend feasibility and acceptance gates

All entries are proposed. Prioritize a fake VM provider, then a read-only lab integration, then one reversible yellow action. Require denial and redaction tests before enabling any new verb.

## Adapter contract

A versioned manifest declares action name, input and output schemas, minimum lane, owner and resource resolver, credential reference, network destinations, cost limits, retry semantics, provider preconditions, dry-run support and result projection. Bind its revision into the intent. Resolution may only use narrowly authorized reads. Execute accepts a broker-created dispatch permit for the resolved operation. Return a typed outcome and sanitized provider reference. The broker owns policies, grants, budget and secrets.

Built-in adapters are trusted code. Keep untrusted plugins disabled until isolation, credential mediation, tool-definition pinning and egress tests exist. Test every adapter with a fake credential sentinel across errors, redirects, telemetry, logs, responses and notifications.

## First integrations

| Backend | Smallest useful scope | Blocker or test before expansion |
| --- | --- | --- |
| Proxmox VE | Pool-filtered VM list with a read-only identity. Snapshot creation uses a separate operator identity and a fixed snapshot name. | [Privilege definitions](https://github.com/proxmox/pve-access-control/blob/master/README) couple snapshot creation with deletion under `VM.Snapshot` and VM creation with removal under `VM.Allocate`. Verify endpoint rights on the installed version. Test VMID reuse, moves, job polling and ambiguous timeouts. Keep delete, rollback, host shell and provisioning off. |
| GitHub App | Resolve installation and repository IDs, request minimum permissions and project a few fields. PR creation is yellow. | [Installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) normally expire after an hour and can be narrowed for repository installations. Check the permissions actually returned. Keep tokens in the broker. Reject unsupported installation types and test a transferred repository. |
| Fixed HTTP adapter | One provider, fixed scheme, host, path template, method and allowlisted fields. Inject a broker-held PAT or OAuth credential only after destination validation. | Reject arbitrary URLs, redirects, alternate authorities and ambiguous encodings. Pin a validated address for the connection while retaining TLS hostname checks. Block loopback, link-local, metadata and private destinations except exact configured internal services. Cap time, decompressed size and response type. |
| NAS and local files | Separate read and create-only roots, dedicated accounts, size/type budgets, no overwrite. | Use directory handles and [openat2 containment](https://man7.org/linux/man-pages/man2/openat2.2.html) on Linux. Forbid symlinks and mount escapes, reject special files and account for hard links. Hold the verified descriptor. Test rename races, case aliases, Unicode and network filesystem semantics. Disable writes if equivalent isolation is unavailable. |

A snapshot on the same datastore cannot satisfy a requirement for an independent backup. A short-lived provider token can still outlive a task or bypass STOP. Do not vend tokens in the MVP.

## Personal data and network integrations

| Backend | Supported direction | Skip or verify |
| --- | --- | --- |
| UniFi | Start with inventory from a dedicated account using the [versioned Network API](https://developer.ui.com/network/v10.4.57/gettingstarted). | Authentication documentation alone does not establish per-action key scopes. Test effective permissions on disposable equipment. Keep configuration exports and network changes disabled until recovery and change-window tests pass. |
| Google Drive | Prefer [`drive.file`](https://developers.google.com/workspace/drive/api/guides/api-specific-auth) for app-selected or app-created files. Check immutable file IDs and ownership on every call. | A folder allowlist cannot expand provider scope. Test moved files, shortcuts and shared drives. Broader scopes require a separate review. |
| Google Photos | User-selected media through Picker, or permitted operations on app-created media. | [Google removed broad library scopes on 31 March 2025](https://developers.google.com/photos/support/updates). Do not offer unattended full-library search through these APIs. |
| Apple files and Photos | Start with a user-selected export directory. Consider a signed local helper with [PhotoKit authorization](https://developer.apple.com/documentation/photokit/delivering-an-enhanced-privacy-experience-in-your-photos-app). | [CloudKit](https://developer.apple.com/documentation/cloudkit) describes application containers. It does not establish general server access to personal Drive or Photos. Validate local consent and revocation on each supported OS. Avoid private library databases, broad disk grants and unofficial clients. |
| Proton Mail | Isolate [Bridge IMAP and SMTP](https://proton.me/support/imap-smtp-and-pop3-setup) on a dedicated host. Keep Bridge credentials local. Start with classified folder search. | Test subscription, unlock and restart behavior. Sending requires separate rights and approval over frozen recipients including Bcc, subject, body and attachment digests. Draft changes void approval. SMTP timeout can mean unknown delivery. Never auto-resend. |

Assume mail, documents, filenames and tool output may contain hostile instructions. Restrict who can read sensitive material and independently restrict outbound destinations. A permitted read can disclose data to the model provider even if no send tool exists.
