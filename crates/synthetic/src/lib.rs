#![forbid(unsafe_code)]
//! In-memory service and registry fixture. No filesystem or transport dependencies.
mod planner;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use latchward_core::*;
pub use planner::*;
use std::collections::BTreeMap;

struct Active {
    id: Digest,
    fence: i64,
    expires: u32,
    started: u32,
    plan: Box<Plan>,
    previous_authorization: Option<(String, Digest)>,
    soak: u32,
    checks: u32,
}
pub struct Controller {
    // Inputs below are trusted fixture mutations, never deserialized from an agent.
    pub snapshot: Snapshot,
    issuer: Vec<u8>,
    signer: Ed25519KeyPair,
    last_fence: i64,
    active: Option<Active>,
    receipts: BTreeMap<Digest, Signed<Receipt>>,
    authorized: Option<(String, Digest)>,
    observed: Digest,
}
impl Controller {
    pub fn new(snapshot: Snapshot, issuer: Vec<u8>) -> Result<Self, Veto> {
        let observed = snapshot.current.artifact;
        Ok(Self {
            snapshot,
            issuer,
            signer: Ed25519KeyPair::generate().map_err(|_| Veto::Signature)?,
            last_fence: 0,
            active: None,
            receipts: BTreeMap::new(),
            authorized: None,
            observed,
        })
    }
    pub fn verifier(&self) -> Vec<u8> {
        self.signer.public_key().as_ref().to_vec()
    }
    pub fn authorized(&self) -> Option<&(String, Digest)> {
        self.authorized.as_ref()
    }
    pub fn observed(&self) -> Digest {
        self.observed
    }
    pub fn executions(&self) -> usize {
        self.receipts.len()
    }
    pub fn merge(&mut self, commit: String, desired: Revision) {
        self.snapshot.source.commit = commit;
        self.snapshot.candidate = desired;
    }
    fn record(
        &mut self,
        phase: Phase,
        at: u32,
        health_checks: u32,
    ) -> Result<Signed<Receipt>, Veto> {
        let a = self.active.as_ref().ok_or(Veto::State)?;
        let body = Receipt {
            intent: a.id,
            fence: a.fence,
            phase,
            observed: self.observed,
            at,
            health_checks,
        };
        let msg = canonical(&("receipt-v1", &body)).map_err(|_| Veto::Signature)?;
        let signature = self
            .signer
            .try_sign(&msg)
            .map_err(|_| Veto::Signature)?
            .as_ref()
            .to_vec();
        let receipt = Signed { body, signature };
        self.receipts.insert(a.id, receipt.clone());
        Ok(receipt)
    }
    pub fn verify_health(
        &mut self,
        id: Digest,
        now: u32,
        healthy: bool,
        rollback: Digest,
    ) -> Result<Signed<Receipt>, Veto> {
        let a = self.active.as_ref().ok_or(Veto::State)?;
        if id != a.id {
            return Err(Veto::State);
        }
        if now >= a.expires {
            return Err(Veto::Expired);
        }
        if rollback != a.plan.previous.artifact {
            return Err(Veto::Rollback);
        }
        if healthy && now < a.started.saturating_add(a.soak) {
            return Err(Veto::State);
        }
        let checks = a.checks;
        let phase = if healthy {
            self.snapshot.current = a.plan.desired.clone();
            Phase::Committed
        } else {
            self.observed = rollback;
            self.authorized = a.previous_authorization.clone();
            Phase::RolledBack
        };
        let r = self.record(phase, now, if healthy { checks } else { 1 })?;
        self.active = None;
        Ok(r)
    }
}
impl Executor for Controller {
    fn execute(
        &mut self,
        i: &Intent,
        ticket: &Signed<Admission>,
        view: ExecutionView,
    ) -> Result<Signed<Receipt>, Veto> {
        let a = &ticket.body;
        let msg = canonical(&("admission-v1", a)).map_err(|_| Veto::Signature)?;
        UnparsedPublicKey::new(&ED25519, &self.issuer)
            .verify(&msg, &ticket.signature)
            .map_err(|_| Veto::Signature)?;
        if a.intent != i.digest().map_err(|_| Veto::Drift)? || a.expires != i.binding().expires {
            return Err(Veto::Drift);
        }
        if self.receipts.contains_key(&a.intent) {
            return Err(Veto::Replay);
        }
        if view.paused || view.epoch != a.epoch || a.epoch != i.task().epoch {
            return Err(Veto::Stopped);
        }
        if a.fence != view.fence || a.fence <= self.last_fence {
            return Err(Veto::Fence);
        }
        if self.active.is_some() {
            return Err(Veto::Busy);
        }
        self.snapshot.check(i, view.now)?;
        let Operation::Deploy(plan) = i.operation() else {
            return Err(Veto::State);
        };
        if self.observed != plan.previous.artifact {
            return Err(Veto::Drift);
        }
        self.last_fence = a.fence;
        let previous_authorization = self
            .authorized
            .replace((plan.source.commit.clone(), plan.desired.artifact));
        self.active = Some(Active {
            id: a.intent,
            fence: a.fence,
            expires: a.expires,
            started: view.now,
            plan: plan.clone(),
            previous_authorization,
            soak: i.binding().obligations.soak_seconds,
            checks: i.binding().obligations.health_checks,
        });
        self.observed = plan.desired.artifact;
        self.record(Phase::Verifying, view.now, 0)
    }
    fn receipt(&self, id: Digest) -> Option<&Signed<Receipt>> {
        self.receipts.get(&id)
    }
}

pub mod scenario;
