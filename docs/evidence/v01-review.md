# D13 review · Merged v0.1

Reviewed [main at 0625cf8](https://github.com/ajh13/latchward/tree/0625cf8e1b9ccc1322ee073c24a85d1cc192190f) against the [amended ADR](../decisions/0013-v01-scope.md) and twelve implementation invariants. The [evidence register](../v0.1-gates.md) maps the seven gates. This review does not change their status.

| Merge | Area inspected |
| --- | --- |
| [#4](https://github.com/ajh13/latchward/pull/4) · [#5](https://github.com/ajh13/latchward/pull/5) | Scope, workspace, CI, canonical model and classification |
| [#6](https://github.com/ajh13/latchward/pull/6) · [#7](https://github.com/ajh13/latchward/pull/7) | Cedar, persistence, STOP, audit, mTLS and task scope |
| [#8](https://github.com/ajh13/latchward/pull/8) · [#9](https://github.com/ajh13/latchward/pull/9) | Operator approval, MCP boundary and fixture GitHub calls |
| [#10](https://github.com/ajh13/latchward/pull/10) · [#11](https://github.com/ajh13/latchward/pull/11) | Synthetic controller, reconciliation, incident and gate evidence |

**Disposition.** Keep v0.1 fixture-only. Six gates have recorded synthetic evidence. Gate 6 awaits a timed operator review. Even a successful phone exercise would leave the findings below for review. The GitHub adapter is a closed fake transport. The ADR describes an eventual installation, while the implementation instructions prohibit a real connection. There is no production deployment or provider integration to enable.

## Reproduced on the merged revision

- **Stale authority at dispatch, invariants 6–10.** Simulation accepted an Expired revalidation decision. The common check omitted the live grant expiry. Ordinary issuance caps task expiry, so reproducing this requires shortening a stored lifetime after issuance. The initial service binding checked all three resources, but admission did not revisit the live dependency entries. Dispatch selected a fence without comparing the recorded commit and artifact. [Draft #13](https://github.com/ajh13/latchward/pull/13) adds audited denials and checks for zero controller effects in disposable databases. The new tests are `admission_requires_current_dependencies` and `dispatch_requires_current_authority`.
- **Lost authorization after rollback, invariant 11.** After A committed, failed B restored A's digest and erased A's authorized pair. [Draft #12](https://github.com/ajh13/latchward/pull/12) retains the prior tuple and preserves an empty initial ledger. See `rollback_preserves_last_authorized_revision`. This is an in-memory correction only.

Both fixes are proposals against the reviewed baseline. Neither is assumed in the evidence below.

## Invariants and limits

1. **Effect closure · partial.** [Plan::effects](../../crates/core/src/lib.rs) derives image, configuration, secret reference, mount, network, volume, migration and restart effects from trusted revisions and planner input. [effect_escalation](../../crates/broker/src/tests/rollout.rs) checks all eight variants. The graph is a fixed set of relationships. There is no transitive workflow or dependency resolver. Pull creation models publication alone. Real downstream effects must be enumerated or denied before expansion.
2. **Classification · partial.** [Request](../../crates/core/src/lib.rs) and the [MCP boundary](../../crates/mcp/src/lib.rs) exclude caller-supplied plan, lane and effects. `untrusted_fields`, `frame_limit_and_forgery` and `monotone_lane` cover this. The classifier takes tier, verb and effects. Resource identity is checked separately by the broker and Cedar. There is no resource sensitivity floor or automatic recognition of a control-plane service reached through an ordinary deploy. Explicit self-deploy uses the red administrative path.
3. **Exact consent · covered for modeled inputs.** [Intent::new](../../crates/core/src/lib.rs) hashes the operation and binds it, derived effects, lane, task and binding via canonical JSON and SHA-256. [Review](../../crates/broker/src/approval.rs) matches a digest, and admission atomically spends the approval. The approval TTL and execution expiry are distinct. The policy revision is in the hash. Policy content is pinned at database open. [typed_approval_bindings](../../crates/core/tests/properties.rs) adds pre-serialization mutations for commit, PR head, both digests, configuration, secret version, generations, evidence, executor, obligations, policy, grant, epoch, expiry and nonce, and checks the derived plan hash. The original property only perturbs serialized leaves. GitHub head values are fixed fixtures.
4. **Audit before access · normal path covered.** [admit_for](../../crates/broker/src/lib.rs) commits intent and admission before [fixture dispatch](../../crates/broker/src/github.rs) or a signed ticket. Local planner input is trusted fixture state. The GitHub path records confirmation or unknown and a bounded release decision before returning numbers. The [audit copy](../../crates/broker/src/audit.rs) is an explicit prefix-checked export. It lacks autonomous delivery and independent custody. A failure after send can interrupt outcome recording. An executing event records an attempt. A receipt establishes the observed effect.
5. **Secrets · covered within scope.** The [fake installation](../../crates/github/src/lib.rs) has no upstream credentials. Agents receive bounded numbers. The model uses name and version for secret references, and [handles](../../crates/broker/src/identity.rs) are redacted. `compromised_agent` checks exported evidence for sentinels. No live secret custody or hostile provider error handling has been demonstrated.
6. **Default deny · gap on merged revision.** [Cedar](../../crates/broker/src/policy.rs) strictly validates, requires explicit authorization and rejects evaluation errors. `cedar_error`, `distinct_negatives` and `unknown_resource` cover refusals. [Snapshot::check](../../crates/synthetic/src/planner.rs) checks evidence and recomputes the plan. See #13 for stale database dependencies.
7. **Standing predicates · qualified.** [Broker::check](../../crates/broker/src/lib.rs) requires exact resource, verb, effect set, lane, TTL, half-open window, minute bucket and remaining budget. Eligible misses become Pending. Expired or revoked authority fails closed. New tasks exceeding remaining budget cannot be issued. `expired_grant` and the added [predicate_edges_are_independent](../../crates/broker/src/tests.rs) test the boundaries. Cedar distinguishes no permit from forbid. Disabled is resolved before Cedar. The [UI](../../ui/Review.svelte) displays the status of an existing review. A refusal before review creation has no equivalent operator screen.
8. **Workload and task · covered in the harness.** [Identity](../../crates/broker/src/identity.rs) checks the verified peer, hashed opaque handle, task, enrollment, grant version, verb, target, budget, epoch and lifetime capped at 900 seconds. `wrong_cert`, `expired_task`, `revoked_task` and `attenuation` exercise refusals. The test CA and private operator session are fixture assumptions.
9. **Serialization · recovery gap.** BEGIN IMMEDIATE, the [unique active slot](../../crates/broker/src/schema.sql) and monotonic controller fence serialize a service and environment. `concurrent_intent` and `wrong_fence` pass. [Simulation::execute](../../crates/broker/src/deployment.rs) can persist Executing after a controller veto with no receipt. Cancellation accepts only Approved. The added `stop_veto_without_receipt_remains_fenced` reproduces the recovery gap. STOP and resume invalidate the ticket, execution count stays zero, reconciliation yields Unknown and a fresh valid task receives an audited Conflict. Passing this test confirms the limitation. Releasing the slot on every error would risk duplicate execution after an uncertain outcome.
10. **Verification · model only.** The [controller](../../crates/synthetic/src/lib.rs) checks the broker signature, intent, expiry, epoch, replay, fence and plan. It signs observations using a different key and has no approval API. The broker checks receipt binding and signature. The controller trusts a caller-supplied execution view, keeps receipts in memory and derives health counts from one simulated result. `crash_reconcile` retains the controller while restarting the broker. This does not prove independent recovery after both restart.
11. **Pre-authorized rollback · gap on merged revision.** `health_rollback` and `rollback_mismatch` demonstrate the bound previous digest, expiry and refusal of substitution. See #12 for repeated rollouts. Image rollback provides no proof of data recovery after an irreversible migration.
12. **Execution-time STOP · covered in the simulation.** [Execution](../../crates/broker/src/deployment.rs) samples control state under the writer lock and the executor rejects pause or epoch mismatch even after resume. A verifying rollout may finish its bound rollback. [Restore](../../crates/broker/src/audit.rs) pauses, advances the epoch above retained evidence and disables grants. See `executor_stop`, `health_rollback` and `restart_restore`. GitHub performs a final broker check then releases the lock before sending. There is no atomic STOP guarantee across that handoff.

## Larger changes requiring a decision

1. **Before broadening authority**, define resource sensitivity and trusted dependency expansion. Exercise aliases for the broker itself and a PR that triggers a workflow. Deny incomplete closure. Require an independent keeper for any real self-replacement.
2. **Before treating execution as recoverable**, separate definitive pre-effect rejection from uncertainty. Test STOP or drift after ticket issuance, followed by a new request. Require signed evidence of no effect or reconciliation before releasing a fence. Persist receipts, anti-replay state and the last committed revision across controller loss. Never infer success or failure from a missing receipt.
3. **Before connecting a provider**, define the final dispatch boundary and durable write recovery. The public in-process fixture send method takes an intent without a permit. This is a trusted library interface, outside the MCP catalog. Require enforced admission at the adapter boundary, a STOP interleaving test, and a crash-after-send exercise with independent outcome evidence. Ensure export gaps are observable.
4. **Before granting standing deployment**, require independent build, health and recovery evidence and test data compatibility. The new [passing_ci_does_not_authorize_main](../../crates/broker/src/tests/rollout.rs) demonstrates that a valid candidate cannot reuse an old ticket. The original test rejected stale CI. Neither test exercises a continuous real reconciler.

No direct infrastructure, phone, credential, or live provider tests formed part of this review.

## D17 implementation evidence · executor journal

The original crash exercise retains the controller. In the same process,
`executor_restart_retains_fence_and_receipts` reloads authenticated journal
state before health and again after the terminal commit. It checks an
audited replay denial.
`failed_executor_commit_has_no_effect` must preserve the prior revision
when persistence fails. This exercise retains the synthetic signer and
expected head outside the database. It cannot establish recovery after
identity loss, independent backup rollback or physical disk failure.

## D17 implementation evidence · STOP handshake

A broker pause alone cannot prove that an already delivered ticket is inert.
`requested_until_durable_epoch` drops the acknowledgement after the
executor commit. A stale execution view must fail at the controller even
after reopening the journal. The broker must display requested until the
exact signed acknowledgement is durably recorded. In this fixture a pinned
issuer/verifier pair identifies one generation. A generation change requires the separate replacement
procedure below. No provider handoff guarantee follows from this test.

### Restore quarantine and epoch ordering

A restore must advance beyond both the local epoch and retained evidence
even when STOP was already effective. Request the pause and invalidate the
old acknowledgement in that same transaction. Only a fresh signed response
may change the display from STOP requested to STOP effective. A repeated
operator STOP may reuse an already verified effective fence.

A signed pause may skip epochs. Restore can discover newer evidence and
STOP can overtake an undelivered transition. Advancing directly to a paused
epoch invalidates all older admissions. Resume may advance only one epoch
from a durable pause. A duplicate acknowledgement for the current state
remains safe. No jump can move the executor into Running.

## D17 implementation evidence · explicit sealing

The ordinary lookup still leaves an ambiguous slot active. The separate
`reconcile_stopped` operation asks the synthetic executor to prove that an
older epoch never started. A cancellation must present its own admitted
intent. Both paths require a durable barrier and an exact signed answer.
Inject lost broker audit after executor seal, restart, repeat the lookup and
verify that the next slot remains protected against delayed proof. Expiry
alone and a missing receipt remain Unknown. Recovery scheduling and manual
attestation are separate work.

### Seal lookup and liveness

`phase(Unknown)` records a pending lookup in the audit log before access.
It never writes the rollout phase. A stale lookup can append an audited
replay denial but cannot replace the terminal NeverStarted row, receipt or
proof. `stale_reconcile_preserves_never_started` checks all three.
`approved_then_effective_stop_seals_without_cancel` covers a ticket that
never reached dispatch. A newer acknowledged STOP permits reconciliation
without a cancellation task.

The fixture executor serializes one active operation. While another
reservation is active it refuses to issue a new seal, even for a different
slot. The waiting reservation stays fenced until the active operation
finishes or is reconciled and a repair pass obtains the proof. There is no
guaranteed wait bound or timeout release.

### Re-audit limits

- A broker-signed future pause can move the executor ahead of the broker.
  Resume then fails closed until restore or quarantine advances the broker
  past that epoch. An unsigned command cannot cause this wedge.
- For other inconsistent control rows, `control_status` trusts the local
  paused bit for display. The executor still fences starts independently.
- Repeating STOP while requested advances the epoch, invalidating outstanding
  acknowledgements. Only verified effective STOP is idempotent.
- `seal` holds the broker writer transaction while awaiting the local
  executor. Before any RPC, commit preparation, wait outside the lock, then
  revalidate the exact reservation and control state in a new transaction.
- A STOP seal requires a strictly newer executor epoch, even after resume.
  It need not observe `paused=true`. Monotone epochs permanently invalidate
  the ticket. The executor must still prove absence of a start and consume
  its fence.

### Cold-start trust boundary

An older signed prefix can omit a start. Trust a fixture checkpoint held
outside the journal, binding the slot, inventory generations, sequence and
last signature. Verify every link under the independently established
executor identity and check both generation pins before exposing any state.
On missing or inconsistent evidence, audit the failed lookup and leave the
slot held. Never infer loss, authorize a new generation or create a database
on this path. The fixture assumes a single writer and an exact external pin.
Losing that pin, including a crash before its handoff, precludes recovery.

### Process-exit experiment

Keep a trusted parent outside both executor lifetimes. Child one exits
without destructors after durable start and Verifying. Child two must
reopen that history, reject a delayed copy and exit after a terminal
commit but before broker receipt delivery. Reopen again, compare the
exact signed receipt, then reconcile once. Exercise both health outcomes.
Only public fixture labels reproduce the two test identities. The parent
retains each checkpoint out of band. This experiment assumes successful
checkpoint handoff and an intact broker database. It does not exercise
power loss, independent backup restore or a crash at every instruction.

### Permanent executor loss · quarantine boundary

A failed read is insufficient to declare loss. Only a trusted local fixture
report for the pinned broker and executor pair can record permanent loss.
The evidence digest identifies the synthetic incident. It proves neither
credential revocation nor operator consent. There is no agent or HTTP input.

Use the immutable security event as the quarantine record, including on
restore of a verified audit suffix. A loss locks the whole fixture until a verified
replacement switches both pins. Advance STOP under the same writer lock and
report requested. An old acknowledgement, intact-looking database or late
terminal proof cannot restore continuity. Preserve unresolved reservations
and prior phase evidence. Without an executor fence a delayed ticket may
still win at the old executor. Local quarantine cannot prove NeverStarted.

Replacement requires separate proof of revocation and audited
operator attestation. A replacement must never inherit old authority or
resolve historical Unknown. A broker with no surviving store requires
fresh enrollment and grants. An unwitnessed tail remains outside this test.

### Loss during a resume handoff

Commit the handoff audit before executor access. Reacquire the broker
writer after signing, reject a lost generation or superseded command,
and keep that writer through local fence delivery and acknowledgement.
If loss commits first, the pending resume cannot reach the executor.
If delivery wins, the executor may resume before loss commits. Loss then
advances the epoch and leaves STOP requested. This does not retract a
previously applied resume or prove the unavailable executor is paused.
As with seal, restructure this bounded local transaction before any RPC.

### Synthetic revocation boundary

A loss report alone cannot stop a disconnected copy with an unused signed
ticket. Model the upstream authority with a separate SQLite file per
generation in the trusted fixture directory. It contains only public hashes.
The journal insert (the simulated effect) checks the exact generation is
still enabled in the same SQLite statement. A revocation that commits
first prevents an old process or restored journal from appending. Earlier
effects remain Unknown until reconciled. No credential exists in the model.

Require a recorded loss and a committed revocation attempt before accessing
the authority. Bind revocation to the loss event digest. A failed outcome
audit cannot undo revocation. Repeating the same request can recover that
proof, without authorizing replacement. Assume independent, continuous
authority storage and one trusted fixture directory. A missing authority
fails closed. Rolling back all stores together is outside this proof. Old
journals without a provisioned authority cannot be upgraded by guessing.

### Single-operator revocation attestation

Only a verified passkey challenge in a private review can attest the exact
lost generation, loss event, synthetic revocation proof and proposed
successor. Bind the service, environment, repository and starting revision,
policy, STOP epoch, expiry and broker nonce. The typed target confirms
the successor fingerprint. Keep this security event separate from ordinary
approvals. An attestation cannot authorize a deployment, clear a slot,
resume a generation or stand for another successor. Recheck at use.

### Replacement and delayed evidence

Reserve the attested request once in committed audit before provisioning.
Recheck the exact generation, revocation, inventory, expiry and epoch.
Initialize a fresh local journal paused at a higher epoch. Atomically
switch both pins and record the successor under the broker writer. Require
a new signed STOP acknowledgement before resume. Never transfer prior
tickets, receipts, grants of execution or ledger authority to a new signer.
Keep historical Unknown slots active. Reject old-generation messages,
including terminal evidence arriving after the swap. A restored binding
that disagrees with the retained generation history stays quarantined.

A failed final audit can leave an unbound paused fixture on disk. The
reservation remains spent. Discard the candidate and require fresh review.
A process crash cannot recover its ephemeral identity without independently
retained fixture inputs. No cleanup, attested Unknown closure or recovery
from simultaneous loss of the broker and witness is claimed.

### Revocation outcomes across a changed binding

A recorded attempt anchors the original generation and loss digest. The
authority commit determines revocation. Changing the broker binding cannot
turn that commit into a refusal. Record the proof against the original loss
even if it is now historical. Recovery of a superseded attempt is read-only
at the authority. Repeated proof reads get their own audit event. Only the
current loss can enter replacement review. Exercise both a changed binding
and a missing outcome audit. A spent installation attempt after a missing
authority needs the original evidence restored, a fresh candidate, path
and operator ceremony. Never refund the first attestation.

### Recovering evidence without reissuing authority

Record the inputs to a single synthetic deployment at admission, in the
same writer transaction as its fence and any spent approval. Pin a hash of
the recovery bytes in the immutable approval event. Rebuild the intent
only inside the broker and rederive classification before matching its
digest, generation, slot and fence. Never load a task handle, passkey,
approval or admission signature from recovery storage. The only consumer
is evidence lookup. Malformed, missing or transplanted records leave the
reservation held. A valid terminal receipt from the original execution
window can still be reconciled after task expiry and grant revocation.

### Cancellation after an interrupted broker commit

A separately approved cancellation may seal an unused ticket before the
broker commits the outcome. Recovery must read the existing signed seal,
match its cancellation to a spent admission for this exact reservation and
verify the original epoch and verifier. Do not sign a different request,
require a later STOP or spend the approval twice. Missing admission evidence
leaves the slot held, even after expiry.

### Synthetic recovery worker

The fixture owner runs one worker with the same exclusive simulation handle
as dispatch. A scan on startup and each five-second tick covers held slots.
Measure two seconds from the scheduled tick including queue delay. Never
extend an execution window, retry a start or release on timeout. A cancelled
journal write requires verified reload. Preserve the last verified phase
and record uncertainty separately. At 30 seconds from reservation, surface
the unresolved slot and evidence IDs to the operator. Continue once per
minute with the cadence recorded in durable audit across worker restarts.
An incident is evidence for investigation. It grants no authority.

### Service observations after executor loss

In this closed model the authority database represents the simulated
upstream service. Retain its observed revision and ledger hashes at start
and at the health decision, separately from the executor journal. Both
files must commit together using [SQLite attached databases](https://www.sqlite.org/lang_attach.html)
with file-backed DELETE journals and FULL synchronization on local storage.
A failed service write must prevent the effect. A missing generation,
wrong verifier, absent start or incomplete terminal observation is not
evidence of a final disposition.

The fixture trusts the independent authority store, the pinned executor
identity and the same local effect transaction. Verify the signed
observations against that identity and the revoked generation. This
models loss of an executor file. It does not model compromise of both
stores, an independent service signing key or a non-atomic provider.
Observations do not release a slot. Only a separate operator ceremony
can close Unknown after permanent fencing.

### Reconstructing a closure request

A trusted operator can request review of one held deployment by its
intent digest. Pin the original issuer digest in the approved audit event
so replacement never substitutes a new verifier. Compare the stored record,
last verified phase, receipt, exact loss and revocation before consulting
the simulated service. Commit the lookup audit first. A proposal needs
matching start and terminal observations inside the original window,
including the previous ledger on rollback and health evidence on commit.
Never treat a timeout, a caller's chosen disposition, or a replacement
baseline as proof. Bind the disposition, evidence, fence, versions, STOP
epoch, nonce and expiry together. A proposal leaves the slot held.

### Passkey-bound closure

Only the private operator review can confirm a proposed disposition.
Require exact target confirmation and a fresh verified passkey assertion.
After the challenge, re-read the admission, phase, evidence, loss,
revocation, epoch and time under the broker writer lock. Release exactly
one matching reservation and append its attestation in the same commit.
Record who closed it, why, which evidence was checked, the last phase and
the change from Unknown to the attested disposition. A failed commit
leaves the slot held and consumes the challenge. A second valid assertion
cannot repeat a committed closure. Neither success nor failure resumes
the executor, issues a deployment approval or changes its ledger.

### Repeat review after a held deployment

The private review shows the reservation digest and last state. At the
incident threshold it also shows age, slot, recovery digest and latest
verified receipt. Keep unresolved work visible even if a new request
would otherwise fit standing policy. A challenge started before another
reservation and a prior unspent approval cannot count as fresh review
of a subsequent repeat. Compare the slot history during verification
and admission. Compare the prior reservation digest from that specific
view with broker history before issuing a challenge. Refreshing a second
tab must not refresh the first. Reject a previously admitted deployment nonce on that
slot, including after cancellation and a changed expiry.

### Binding the recipient of a reservation

Exercise two isolated synthetic generations sharing a fixture issuer. An
admission for the first generation must be unusable on the second even
with an identical slot, epoch, fence and snapshot. The same applies to
requests to consume unused fences. Bind the broker and executor public
key digests, stable slot and inventory generations in the signed messages.
Use the unique fixture key pair as journal lineage. Store the exact
unsigned ticket bytes and audit pin with the reservation before signing.
Require a matching committed admission before local handoff. Never sign
again from retained bytes. A missing or legacy pin cannot authorize start.

### Checking signed history before releasing the slot

A signed terminal digest alone cannot prove the ordered start, required
soak or restored ledger. Retain the signed start with the terminal proof.
Bind both transitions to the committed ticket, journal sequence, destination,
observed epoch and state, original window, revision and ledger hashes.
Verify the health decision against the required checks and start time.
A contradictory signed result or locally changed prior phase must retain
the slot. A missed start must be verified and recorded with the terminal
outcome in one broker transaction, without another effect.

### Lost broker response

A private operator may read an exact final disposition from the verified
audit history by reservation digest. Distinguish a signed outcome from an
operator attestation. Missing terminal evidence remains unresolved.
A read must never involve the controller or change the slot, even when
a new reservation already owns it. Replaying the identical, retained
terminal proof is read-only. Damaged history fails closed. Keep callback
loss distinct from a power failure or destruction of both fixture stores.

### Remaining process exits

Drive the existing broker and executor in a disposable child process.
Leave both fixtures without a graceful shutdown, passing the independently
captured executor head and reservation digest to the parent. Reconstruct
the task facts only from pinned admission evidence. Compare zero or one
effect and approval spend on each side of the commit. For handoff, exit
while the broker writer is still open both before and after executor
start. Failed reservation and seal audits use SQLite fault injection.
This tests process death with working storage and checkpoint handoff.
Power loss, torn storage and untrusted checkpoint custody remain outside
this experiment.
