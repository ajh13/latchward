#![forbid(unsafe_code)]
//! Synthetic service and registry with a local SQLite executor journal.
mod authority;
pub use authority::{Authority, generation};
mod journal;
mod observations;
pub use observations::{Observation, Observations};
mod planner;
pub mod witness;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use latchward_core::*;
pub use planner::*;
use std::collections::BTreeMap;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Active {
    destination: Destination,
    ticket_epoch: u32,
    id: Digest,
    fence: i64,
    expires: u32,
    started: u32,
    previous: Digest,
    desired: Revision,
    previous_authorization: Option<(String, Digest)>,
    soak: u32,
    checks: u32,
}
pub struct Controller {
    // Inputs below are trusted fixture mutations, never deserialized from an agent.
    pub snapshot: Snapshot,
    issuer: Vec<u8>,
    signer: Ed25519KeyPair,
    journal: journal::Journal,
    state: State,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct State {
    control: EpochFence,
    current: Revision,
    last_fence: i64,
    active: Option<Active>,
    receipts: BTreeMap<Digest, Signed<Receipt>>,
    seals: BTreeMap<Digest, Signed<NeverStarted>>,
    authorized: Option<(String, Digest)>,
    observed: Digest,
}
impl Controller {
    pub async fn new(
        snapshot: Snapshot,
        issuer: Vec<u8>,
        path: &std::path::Path,
    ) -> Result<Self, Veto> {
        let signer = Ed25519KeyPair::generate().map_err(|_| Veto::Signature)?;
        Self::with_identity(snapshot, issuer, path, signer, Authority::beside(path)).await
    }

    pub async fn with_identity(
        snapshot: Snapshot,
        issuer: Vec<u8>,
        path: &std::path::Path,
        signer: Ed25519KeyPair,
        authority: Authority,
    ) -> Result<Self, Veto> {
        Self::initialize(snapshot, issuer, path, signer, authority, None).await
    }

    /// A successor must be paused from its first durable journal entry.
    pub async fn initialize(
        snapshot: Snapshot,
        issuer: Vec<u8>,
        path: &std::path::Path,
        signer: Ed25519KeyPair,
        authority: Authority,
        paused_epoch: Option<u32>,
    ) -> Result<Self, Veto> {
        let state = State {
            control: EpochFence {
                broker: Digest::of(&issuer),
                executor: Digest::of(signer.public_key().as_ref()),
                epoch: paused_epoch.unwrap_or(1),
                paused: paused_epoch.is_some(),
            },
            current: snapshot.current.clone(),
            last_fence: 0,
            active: None,
            receipts: BTreeMap::new(),
            seals: BTreeMap::new(),
            authorized: None,
            observed: snapshot.current.artifact,
        };

        let id = generation(state.control.broker, signer.public_key().as_ref())
            .map_err(|_| Veto::Evidence)?;
        let mut journal = journal::Journal::create(path, authority.clone()).await?;
        authority.provision(id).await?;
        journal.append(&state, &signer, None).await?;
        Ok(Self {
            snapshot,
            issuer,
            signer,
            journal,
            state,
        })
    }
    /// Capture at a trusted fixture commit. Never obtain this pin from a recovery candidate.
    pub fn checkpoint(&self) -> Result<Digest, Veto> {
        self.journal.checkpoint(&self.snapshot)
    }

    /// Reconstruct from independent fixture inputs. No enrollment or empty-store fallback.
    pub async fn load(
        mut snapshot: Snapshot,
        issuer: Vec<u8>,
        path: &std::path::Path,
        signer: Ed25519KeyPair,
        authority: Authority,
        expected: Digest,
        acknowledged: u32,
    ) -> Result<Self, Veto> {
        let verifier = signer.public_key().as_ref();
        let (journal, state) =
            journal::Journal::load(path, verifier, &snapshot, expected, authority).await?;
        if state.control.broker != Digest::of(&issuer)
            || state.control.executor != Digest::of(verifier)
        {
            return Err(Veto::Signature);
        }
        if state.control.epoch < acknowledged {
            return Err(Veto::Stopped);
        }
        snapshot.current = state.current.clone();
        Ok(Self {
            snapshot,
            issuer,
            signer,
            journal,
            state,
        })
    }

    /// Reload durable state with the same trusted synthetic identity.
    pub async fn restart(&mut self) -> Result<(), Veto> {
        let verifier = self.verifier();
        self.state = self.journal.reload(&verifier).await?;
        self.snapshot.current = self.state.current.clone();
        Ok(())
    }
    pub fn verifier(&self) -> Vec<u8> {
        self.signer.public_key().as_ref().to_vec()
    }
    pub fn authorized(&self) -> Option<&(String, Digest)> {
        self.state.authorized.as_ref()
    }
    pub fn observed(&self) -> Digest {
        self.state.observed
    }
    pub fn executions(&self) -> usize {
        self.state.receipts.len()
    }
    pub fn merge(&mut self, commit: String, desired: Revision) {
        self.snapshot.source.commit = commit;
        self.snapshot.candidate = desired;
    }
    async fn record(
        &mut self,
        mut next: State,
        phase: Phase,
        at: u32,
        health_checks: u32,
    ) -> Result<Signed<Receipt>, Veto> {
        let a = next.active.as_ref().ok_or(Veto::State)?;
        let (reason, start) = match phase {
            Phase::Verifying => (Reason::Started, None),
            Phase::Committed | Phase::RolledBack => {
                let proof = next.receipts.get(&a.id).ok_or(Veto::Evidence)?;
                let reason = if phase == Phase::Committed {
                    Reason::Healthy
                } else {
                    Reason::HealthFailed
                };
                (reason, Some(Box::new(proof.clone())))
            }
            _ => return Err(Veto::State),
        };
        let body = Receipt {
            destination: a.destination,
            ticket_epoch: a.ticket_epoch,
            expires: a.expires,
            observed_epoch: next.control.epoch,
            sequence: self.journal.next_sequence()?,
            reason,
            revision: hash(&next.current).map_err(|_| Veto::Evidence)?,
            ledger: hash(&next.authorized).map_err(|_| Veto::Evidence)?,
            previous_ledger: if start.is_none() {
                Some(hash(&a.previous_authorization).map_err(|_| Veto::Evidence)?)
            } else {
                None
            },
            health: hash(&(
                "health-v1",
                a.id,
                a.started,
                at,
                phase,
                next.observed,
                health_checks,
            ))
            .map_err(|_| Veto::Evidence)?,
            start,
            intent: a.id,
            fence: a.fence,
            phase,
            observed: next.observed,
            at,
            health_checks,
        };
        let msg = body.message().map_err(|_| Veto::Signature)?;
        let signature = self
            .signer
            .try_sign(&msg)
            .map_err(|_| Veto::Signature)?
            .as_ref()
            .to_vec();
        let receipt = Signed { body, signature };
        next.receipts.insert(a.id, receipt.clone());
        if phase != Phase::Verifying {
            next.active = None;
        }
        self.journal
            .append(&next, &self.signer, Some(&receipt.body))
            .await?;
        self.snapshot.current = next.current.clone();
        self.state = next;
        Ok(receipt)
    }
    pub async fn verify_health(
        &mut self,
        id: Digest,
        now: u32,
        healthy: bool,
        rollback: Digest,
    ) -> Result<Signed<Receipt>, Veto> {
        let a = self.state.active.as_ref().ok_or(Veto::State)?;
        if id != a.id {
            return Err(Veto::State);
        }
        if now < a.started {
            return Err(Veto::State);
        }
        if now >= a.expires {
            return Err(Veto::Expired);
        }
        if rollback != a.previous {
            return Err(Veto::Rollback);
        }
        if healthy && now < a.started.saturating_add(a.soak) {
            return Err(Veto::State);
        }
        let checks = a.checks;
        let mut next = self.state.clone();
        let phase = if healthy {
            next.current = a.desired.clone();
            Phase::Committed
        } else {
            next.observed = rollback;
            next.authorized = a.previous_authorization.clone();
            Phase::RolledBack
        };
        self.record(next, phase, now, if healthy { checks } else { 1 })
            .await
    }
}
impl Executor for Controller {
    async fn execute(
        &mut self,
        i: &Intent,
        ticket: &Signed<Admission>,
        view: ExecutionView,
    ) -> Result<Signed<Receipt>, Veto> {
        let a = &ticket.body;
        let Operation::Deploy(plan) = i.operation() else {
            return Err(Veto::State);
        };
        let destination = Destination::new(
            self.state.control.broker,
            self.state.control.executor,
            &plan.service,
            &plan.environment,
        )
        .map_err(|_| Veto::Evidence)?;
        let msg = destination.ticket(a).map_err(|_| Veto::Signature)?;
        UnparsedPublicKey::new(&ED25519, &self.issuer)
            .verify(&msg, &ticket.signature)
            .map_err(|_| Veto::Signature)?;
        if a.intent != i.digest().map_err(|_| Veto::Drift)? || a.expires != i.binding().expires {
            return Err(Veto::Drift);
        }
        if self.state.receipts.contains_key(&a.intent) {
            return Err(Veto::Replay);
        }
        if self.state.control.paused
            || self.state.control.epoch != a.epoch
            || view.paused
            || view.epoch != a.epoch
            || a.epoch != i.task().epoch
        {
            return Err(Veto::Stopped);
        }
        if self.state.seals.contains_key(&a.intent)
            || a.fence != view.fence
            || a.fence <= self.state.last_fence
        {
            return Err(Veto::Fence);
        }
        if self.state.active.is_some() {
            return Err(Veto::Busy);
        }
        self.snapshot.check(i, view.now)?;
        if self.state.observed != plan.previous.artifact {
            return Err(Veto::Drift);
        }
        let mut next = self.state.clone();
        next.last_fence = a.fence;
        let previous_authorization = next
            .authorized
            .replace((plan.source.commit.clone(), plan.desired.artifact));
        next.active = Some(Active {
            destination,
            ticket_epoch: a.epoch,
            id: a.intent,
            fence: a.fence,
            expires: a.expires,
            started: view.now,
            previous: plan.previous.artifact,
            desired: plan.desired.clone(),
            previous_authorization,
            soak: i.binding().obligations.soak_seconds,
            checks: i.binding().obligations.health_checks,
        });
        next.observed = plan.desired.artifact;
        self.record(next, Phase::Verifying, view.now, 0).await
    }
    fn receipt(&self, id: Digest) -> Option<&Signed<Receipt>> {
        if !self.journal.available {
            return None;
        }
        self.state.receipts.get(&id)
    }
}

pub mod scenario;

impl Controller {
    /// Only a broker-authenticated transition can advance the local fence.
    /// A repeated request after a lost reply returns the same acknowledgement.
    pub async fn fence(
        &mut self,
        command: &Signed<EpochFence>,
    ) -> Result<Signed<EpochFence>, Veto> {
        let body = command.body;
        let msg = canonical(&("epoch-request-v1", body)).map_err(|_| Veto::Signature)?;
        UnparsedPublicKey::new(&ED25519, &self.issuer)
            .verify(&msg, &command.signature)
            .map_err(|_| Veto::Signature)?;
        let prior = self.state.control;
        if !self.journal.available
            || body.broker != prior.broker
            || body.executor != prior.executor
            || body.epoch < prior.epoch
            || (body.epoch == prior.epoch && body != prior)
        {
            return Err(Veto::Stopped);
        }
        // A restore may jump forward to a more restrictive epoch. Reopening
        // requires the immediate successor of a durable pause. Exact retries
        // above the same signed head can still recover a lost response.
        if body != prior
            && !body.paused
            && (!prior.paused || prior.epoch.checked_add(1) != Some(body.epoch))
        {
            return Err(Veto::Stopped);
        }
        if body != prior {
            let mut next = self.state.clone();
            next.control = body;
            self.journal.append(&next, &self.signer, None).await?;
            self.state = next;
        }
        let msg = canonical(&("epoch-receipt-v1", body)).map_err(|_| Veto::Signature)?;
        let signature = self
            .signer
            .try_sign(&msg)
            .map_err(|_| Veto::Signature)?
            .as_ref()
            .to_vec();
        Ok(Signed { body, signature })
    }
}

impl Controller {
    /// Evidence lookup only. Never recreate a lost cancellation request.
    pub fn sealed(&self, id: Digest) -> Option<&Signed<NeverStarted>> {
        if !self.journal.available {
            return None;
        }
        self.state.seals.get(&id)
    }

    /// Serialize the terminal tombstone with starts. Never infer a refusal
    /// from absence, expiry, an observed digest or a caller's execution view.
    pub async fn seal(
        &mut self,
        request: &Signed<Seal>,
        now: u32,
    ) -> Result<Signed<NeverStarted>, Veto> {
        let reservation = request.body;
        let destination = Destination::new(
            self.state.control.broker,
            self.state.control.executor,
            &self.snapshot.service,
            &self.snapshot.environment,
        )
        .map_err(|_| Veto::Evidence)?;
        let msg = destination
            .seal(&reservation)
            .map_err(|_| Veto::Signature)?;
        UnparsedPublicKey::new(&ED25519, &self.issuer)
            .verify(&msg, &request.signature)
            .map_err(|_| Veto::Signature)?;
        if !self.journal.available {
            return Err(Veto::Evidence);
        }
        if let Some(r) = self.state.seals.get(&reservation.intent) {
            if r.body.reservation == reservation {
                return Ok(r.clone());
            }
            return Err(Veto::Replay);
        }
        if self.state.receipts.contains_key(&reservation.intent) {
            return Err(Veto::Replay);
        }
        let observed = self.state.control;
        let slot = hash(&(
            &self.snapshot.service.provider_id,
            &self.snapshot.environment.provider_id,
        ))
        .map_err(|_| Veto::Drift)?;
        if slot != reservation.slot
            || self.state.active.is_some()
            || reservation.fence <= self.state.last_fence
        {
            return Err(Veto::Fence);
        }
        if reservation.cancellation.is_some() {
            if observed.paused || observed.epoch != reservation.epoch {
                return Err(Veto::Stopped);
            }
        } else if observed.epoch <= reservation.epoch {
            return Err(Veto::Stopped);
        }
        let body = NeverStarted {
            sequence: self.journal.next_sequence()?,
            reservation,
            observed,
            at: now,
        };
        let msg = destination
            .never_started(&body)
            .map_err(|_| Veto::Signature)?;
        let signature = self
            .signer
            .try_sign(&msg)
            .map_err(|_| Veto::Signature)?
            .as_ref()
            .to_vec();
        let receipt = Signed { body, signature };
        let mut next = self.state.clone();
        next.last_fence = reservation.fence;
        next.seals.insert(reservation.intent, receipt.clone());
        self.journal.append(&next, &self.signer, None).await?;
        self.state = next;
        Ok(receipt)
    }
}
