use latchward_core::*;
use serde::Serialize;

#[derive(Clone, Serialize)]
pub struct Evidence {
    pub artifact: Digest,
    pub commit: String,
    pub ci_passed: bool,
    pub backup_until: u32,
    pub rehearsed: bool,
    pub plan_version: String,
    pub checks: u32,
    pub soak: u32,
}
#[derive(Clone)]
pub struct Snapshot {
    pub service: Inventory,
    pub environment: Inventory,
    pub source: Source,
    pub current: Revision,
    pub candidate: Revision,
    pub evidence: Evidence,
    pub restart: bool,
    pub interruption: u32,
}
impl Snapshot {
    pub fn plan(&self, task: Task, nonce: Digest, expires: u32) -> Result<Intent, Error> {
        let e = &self.evidence;
        let op = Operation::Deploy(Box::new(Plan {
            source: self.source.clone(),
            environment: self.environment.clone(),
            service: self.service.clone(),
            previous: self.current.clone(),
            desired: self.candidate.clone(),
            evidence: hash(e)?,
            restart: self.restart,
            interruption_seconds: self.interruption,
        }));
        Intent::new(
            task,
            op,
            Binding {
                executor_version: e.plan_version.clone(),
                obligations: Obligations {
                    backup: true,
                    rehearsal: true,
                    health_checks: e.checks,
                    soak_seconds: e.soak,
                },
                expires,
                nonce,
                idempotency: hash(&("rollout", nonce))?,
            },
        )
    }
    pub fn check(&self, i: &Intent, now: u32) -> Result<(), Veto> {
        let e = &self.evidence;
        if e.artifact != self.candidate.artifact
            || !e.ci_passed
            || e.commit != self.source.commit
            || e.backup_until < i.binding().expires
            || !e.rehearsed
            || e.checks == 0
            || e.soak == 0
            || e.plan_version != "synthetic-1"
            || self.environment.generation == 0
            || self.source.repository.generation == 0
            || self.environment.provider_id.is_empty()
            || self.source.repository.provider_id.is_empty()
            || [&self.source.commit, &self.source.pr_head]
                .iter()
                .any(|s| s.len() != 40 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
            || self
                .candidate
                .config
                .secrets
                .iter()
                .any(|s| s.version.is_empty() || s.name.is_empty())
        {
            return Err(Veto::Evidence);
        }
        if now >= i.binding().expires {
            return Err(Veto::Expired);
        }
        let expected = self
            .plan(i.task().clone(), i.binding().nonce, i.binding().expires)
            .map_err(|_| Veto::Drift)?;
        if expected.digest().map_err(|_| Veto::Drift)? != i.digest().map_err(|_| Veto::Drift)? {
            return Err(Veto::Drift);
        }
        Ok(())
    }
}
