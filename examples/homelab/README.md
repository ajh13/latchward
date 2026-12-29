# Homelab · first real-world deployment

**[Proposed v0.1](../../docs/adr/0011-github-only.md)** starts with enrolled internal agents using the [GitHub release migration](../../docs/github-migration.md) after all five gates pass. Keep existing release and rollback controls active while migrating one responsibility at a time. The infrastructure adapters, external identity services and snapshot workflow below are future work.

This is the first planned deployment of Latchward. All names, IDs and records here are synthetic. No live environment has been configured. The [core contract](../../docs/design.md) must work without these products.

## Proposed layout

Use one operator, a dedicated broker guest, a separate gateway and a private approval app over Tailscale. Keep agent workers away from provider networks. Use step-ca for short-lived workload certificates, single-node OpenBao for scoped credentials and an independently administered append-only destination for audit events and signed checkpoints. Discord may carry an expiring locator with no approval authority. Never send resource details there. Keep remote access closed until the client and identity tests pass.

## Future infrastructure workload

Start with a fake provider, then a read-only Proxmox inventory in an isolated pool. Grant one maintenance agent access to VM 104 until revoked. Verify that VM 105 and a replacement reusing 104 remain inaccessible. A numeric ID alone cannot establish identity. Disable the operation if the adapter cannot reliably detect replacement.

Next test a snapshot request that requires operator approval. Inspect the [sample resolved intent](snapshot-intent.json) for VM 104. Require a fresh passkey approval, pin the snapshot parameters and use a separate operator credential. Record the provider job reference and check completion against provider history. A timeout leaves the outcome unknown. Keep snapshot deletion and rollback unavailable. A snapshot on the same datastore cannot meet an independent backup requirement.

| Adapter | Initial scope | Tests and limits |
| --- | --- | --- |
| Proxmox VE | Pool-filtered VM list with a read-only identity. Snapshot creation uses a separate operator identity and a fixed snapshot name. | [Privilege definitions](https://github.com/proxmox/pve-access-control/blob/master/README) couple snapshot creation with deletion under `VM.Snapshot` and VM creation with removal under `VM.Allocate`. Verify endpoint rights on the installed version. Test VMID reuse, moves, job polling and ambiguous timeouts. Keep delete, rollback, host shell and provisioning off. |
| NAS and local files | Separate read and create-only roots, dedicated accounts, size/type budgets, no overwrite. | Use directory handles and [openat2 containment](https://man7.org/linux/man-pages/man2/openat2.2.html) on Linux. Forbid symlinks and mount escapes, reject special files and account for hard links. Hold the verified descriptor. Test rename races, case aliases, Unicode and network filesystem semantics. Disable writes if equivalent isolation is unavailable. |
| UniFi | Start with inventory from a dedicated account using the [versioned Network API](https://developer.ui.com/network/v10.4.57/gettingstarted). | Authentication documentation alone does not establish per-action key scopes. Test effective permissions on disposable equipment. Keep configuration exports and network changes disabled until recovery and change-window tests pass. |

## Identity comparison

Keep both candidates open. Use identical synthetic clients for [T01](../../docs/plan.md). Evaluate operator login separately from sender-bound agent access.

| Question | Evidence | Consequence |
| --- | --- | --- |
| Does authentik support exchange? | Its [exchange guide](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/token_exchange) covers impersonation and delegation. Its [OIDC key binding guide](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/key-binding) describes binding **ID tokens** while access tokens remain bearer tokens in that flow. | Do not infer DPoP access-token support from the presence of a key-bound login. Test the protected resource separately. |
| Can Keycloak exchange any sender-bound token? | [Standard token exchange](https://www.keycloak.org/securing-apps/token-exchange) restricts exchange of a sender-constrained subject token to the same requesting client. [DPoP guidance](https://www.keycloak.org/securing-apps/dpop) covers proof and binding. | Do not assume a broker can exchange another client's bound credential. Test same-client and cross-client flows separately. |

## Trust and recovery

[step-ca](https://smallstep.com/docs/step-ca/) supports certificate provisioning. [Tailscale identity](https://tailscale.com/docs/concepts/tailscale-identity) helps classify network peers. Neither proves an agent is following its instructions. [SPIRE plugins](https://spiffe.io/docs/latest/planning/extending/) distinguish node and workload attestation. Defer SPIRE until a lab demonstrates an attestor that meaningfully distinguishes workloads on the intended guests.

[OpenBao audit devices](https://openbao.org/docs/audit/) can affect request availability. Their records describe secret access and cannot replace a broker's account of approvals and effects. [Raft snapshot commands](https://openbao.org/docs/commands/operator/raft/) cover the vault store. The task database, audit witness, recovery keys and configuration need separate recovery tests. A successfully restored vault alone says nothing about revoked tasks.

Before enabling real access, pass [the incident exercise](../../docs/audit.md#worked-incident) and restore tests with synthetic records. Check that an independent operator can link an enrollment, grant, authorization decision and provider job, and identify missing evidence if the broker is lost. Confirm that a restored grant cannot undo revocation. Record measured recovery time, witnessed lag and residual loss. No shared-host evaluation substitutes for these checks.
