//! Synthetic admission and evidence only. No host or GitHub execution path.
use super::*;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use latchward_synthetic::{Controller, Snapshot};

pub struct Simulation {
    pub controller: Controller,
    pub(super) issuer: Ed25519KeyPair,
    verifier: Vec<u8>,
}
impl Simulation {
    pub async fn new(b: &Broker, snapshot: Snapshot, path: &Path) -> Result<Self> {
        let issuer = Ed25519KeyPair::generate().map_err(|_| Error::Input)?;
        let controller = Controller::new(snapshot, issuer.public_key().as_ref().to_vec(), path)
            .await
            .map_err(|_| Error::Input)?;
        let verifier = controller.verifier();
        let mut tx = b.begin().await?;
        // Only an initial fixture generation may enroll. No automatic replacement.
        let bound = sqlx::query(
            "INSERT OR IGNORE INTO executor_control(id,verifier,issuer,target_paused,acknowledged)
             SELECT 1,?,?,0,1 FROM control WHERE paused=0 AND epoch=1
             AND NOT EXISTS(SELECT 1 FROM rollouts)",
        )
        .bind(&verifier)
        .bind(Digest::of(issuer.public_key().as_ref()).hex())
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        b.event(
            &mut tx,
            None,
            "executor_bind",
            if bound {
                Decision::Allow
            } else {
                Decision::Denied
            },
        )
        .await?;
        tx.commit().await?;
        if !bound {
            return Err(Error::Refused(Decision::Denied));
        }
        Ok(Self {
            controller,
            issuer,
            verifier,
        })
    }
    pub async fn admit(&self, b: &Broker, s: &Session, i: &Intent) -> Result<Signed<Admission>> {
        b.phase(i, Phase::Proposed).await?;
        if let Err(v) = self.controller.snapshot.check(i, b.now()) {
            return b.veto(i, v).await;
        }
        b.phase(i, Phase::Planned).await?;
        let Operation::Deploy(_) = i.operation() else {
            return b.veto(i, Veto::State).await;
        };
        let (d, f) = b.admit_for(s.task(), i, Some(&self.verifier)).await?;
        let Some(fence) = f else {
            return Err(Error::Refused(d));
        };
        let body = Admission {
            intent: i.digest()?,
            fence,
            epoch: i.task().epoch,
            expires: i.binding().expires,
        };
        let msg = canonical(&("admission-v1", &body))?;
        let signature = self
            .issuer
            .try_sign(&msg)
            .map_err(|_| Error::Input)?
            .as_ref()
            .to_vec();
        Ok(Signed { body, signature })
    }
    pub async fn execute(
        &mut self,
        b: &Broker,
        i: &Intent,
        a: &Signed<Admission>,
    ) -> Result<Phase> {
        b.phase(i, Phase::Executing).await?;
        // Hold the serialized control view through the bounded local journal commit.
        // Lock order is broker then executor. No network access.
        let mut tx = b.begin().await?;
        let id = i.digest()?.hex();
        let (paused, epoch): (bool, u32) = sqlx::query_as("SELECT paused,epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        let Operation::Deploy(plan) = i.operation() else {
            tx.rollback().await?;
            return b.veto(i, Veto::State).await;
        };
        let entry: Option<(i64, String, String)> = sqlx::query_as(
            "SELECT a.fence, r.commit_id, r.artifact FROM admissions a
             JOIN rollouts r ON a.intent=r.intent WHERE a.active AND a.intent=? AND r.verifier=?",
        )
        .bind(&id)
        .bind(&self.verifier)
        .fetch_optional(&mut *tx)
        .await?;
        let mut live = b.revalidate(&mut tx, i.task()).await?;
        if live == Decision::Allow {
            live = Broker::scope_status(&mut tx, i).await?;
        }
        // A missing active entry yields fence zero, which the executor rejects.
        let mut fence = 0;
        if let Some((current, commit, artifact)) = entry {
            if live == Decision::Allow
                && (commit != plan.source.commit || artifact != plan.desired.artifact.hex())
            {
                live = Decision::Stale;
            }
            fence = current;
        }
        // STOP is enforced independently against the locked control view.
        if !matches!(live, Decision::Allow | Decision::Stopped) {
            b.event(&mut tx, Some(i), "aborted", live).await?;
            tx.commit().await?;
            return Err(Error::Refused(live));
        }
        let view = ExecutionView {
            now: b.now(),
            paused,
            epoch,
            fence,
        };
        if fence != 0 {
            sqlx::query(
                "UPDATE rollouts SET phase='Executing' WHERE intent=? AND phase='Approved'",
            )
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        }
        let outcome = self.controller.execute(i, a, view).await;
        tx.commit().await?;
        match outcome {
            Ok(receipt) => b.accept(i, &receipt).await,
            Err(v) => b.veto(i, v).await,
        }
    }
    pub async fn health(
        &mut self,
        b: &Broker,
        i: &Intent,
        healthy: bool,
        rollback: Digest,
    ) -> Result<Phase> {
        let id = i.digest()?;
        b.phase(i, Phase::Verifying).await?;
        match self
            .controller
            .verify_health(id, b.now(), healthy, rollback)
            .await
        {
            Ok(r) => b.accept(i, &r).await,
            Err(v) => b.veto(i, v).await,
        }
    }
    pub async fn reconcile(&self, b: &Broker, i: &Intent) -> Result<Phase> {
        let id = i.digest()?;
        b.phase(i, Phase::Unknown).await?;
        let Some(r) = self.controller.receipt(id) else {
            return Ok(Phase::Unknown);
        };
        if r.body.phase == Phase::Verifying || r.body.observed != self.controller.observed() {
            return Ok(Phase::Unknown);
        }
        let phase = b.accept(i, r).await?;
        if matches!(phase, Phase::Committed | Phase::RolledBack) {
            b.phase(i, Phase::Reconciled).await?;
            Ok(phase)
        } else {
            Ok(Phase::Unknown)
        }
    }
}
impl Broker {
    /// Trusted, one-time fixture binding. No remap API.
    pub async fn bind_service(&self, s: &Snapshot) -> Result<()> {
        let mut tx = self.begin().await?;
        for resource in [&s.service, &s.environment, &s.source.repository] {
            let enabled: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM inventory WHERE name=? AND binding=? AND enabled)",
            )
            .bind(&resource.name)
            .bind(hash(resource)?.hex())
            .fetch_one(&mut *tx)
            .await?;
            if !enabled {
                self.event(&mut tx, None, "bind", Decision::UnknownResource)
                    .await?;
                tx.commit().await?;
                return Err(Error::Refused(Decision::UnknownResource));
            }
        }
        sqlx::query("INSERT INTO deployment_scope VALUES(?,?,?)")
            .bind(hash(&s.service)?.hex())
            .bind(hash(&s.environment)?.hex())
            .bind(hash(&s.source.repository)?.hex())
            .execute(&mut *tx)
            .await?;
        self.event(&mut tx, None, "bind", Decision::Allow).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn phase(&self, i: &Intent, p: Phase) -> Result<()> {
        let mut tx = self.begin().await?;
        let kind = match p {
            Phase::Proposed => "proposed",
            Phase::Executing => "executing",
            Phase::Planned => "planned",
            Phase::Verifying => "health",
            Phase::Unknown => "unknown",
            Phase::Reconciled => "reconciled",
            _ => return Err(Error::Input),
        };
        self.event(&mut tx, Some(i), kind, Decision::Pending)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    async fn veto<T>(&self, i: &Intent, v: Veto) -> Result<T> {
        let mut tx = self.begin().await?;
        let reason = match v {
            Veto::Stopped => "executor_stop",
            Veto::Replay => "replay",
            Veto::Signature => "signature",
            Veto::Drift => "drift",
            Veto::Expired => "expired",
            Veto::Fence => "fence",
            Veto::Rollback => "rollback",
            Veto::Evidence => "evidence",
            Veto::Busy => "busy",
            Veto::State => "state",
        };
        self.event(&mut tx, Some(i), reason, Decision::Denied)
            .await?;
        tx.commit().await?;
        Err(Error::Refused(Decision::Denied))
    }
    pub(super) async fn accept(&self, i: &Intent, r: &Signed<Receipt>) -> Result<Phase> {
        let id = i.digest()?;
        let mut tx = self.begin().await?;
        let row:Option<(i64,Vec<u8>,String)>=sqlx::query_as("SELECT a.fence,r.verifier,r.phase FROM admissions a JOIN rollouts r ON a.intent=r.intent WHERE a.intent=? AND a.active=1").bind(id.hex()).fetch_optional(&mut *tx).await?;
        let Some((fence, key, prior)) = row else {
            tx.rollback().await?;
            return self.veto(i, Veto::Replay).await;
        };
        let Operation::Deploy(p) = i.operation() else {
            return Err(Error::Input);
        };
        let body = &r.body;
        let phase = body.phase;
        let valid = match phase {
            Phase::Verifying => prior == "Executing" && body.observed == p.desired.artifact,
            Phase::Committed => {
                body.observed == p.desired.artifact
                    && body.health_checks >= i.binding().obligations.health_checks
            }
            Phase::RolledBack => body.observed == p.previous.artifact,
            _ => false,
        };
        let msg = canonical(&("receipt-v1", body))?;
        if !valid
            || body.intent != id
            || body.fence != fence
            || body.at >= i.binding().expires
            || UnparsedPublicKey::new(&ED25519, key)
                .verify(&msg, &r.signature)
                .is_err()
        {
            tx.rollback().await?;
            return self.veto(i, Veto::Signature).await;
        }
        let terminal = phase != Phase::Verifying;
        let kind = if !terminal {
            "verifying"
        } else if phase == Phase::RolledBack {
            "rolled_back"
        } else {
            "committed"
        };
        sqlx::query("UPDATE rollouts SET phase=?,receipt=? WHERE intent=?")
            .bind(kind)
            .bind(hash(&(body, &r.signature))?.hex())
            .bind(id.hex())
            .execute(&mut *tx)
            .await?;
        if terminal {
            sqlx::query("UPDATE admissions SET active=0 WHERE intent=?")
                .bind(id.hex())
                .execute(&mut *tx)
                .await?;
        }
        self.event(&mut tx, Some(i), kind, Decision::Allow).await?;
        tx.commit().await?;
        Ok(phase)
    }
    /// A separate simulated administrative namespace. No mutation of live policy or inventory.
    pub async fn simulate_admin(&self, s: &Session, i: &Intent) -> Result<()> {
        let Operation::Admin { action, change, .. } = i.operation() else {
            return self.veto(i, Veto::State).await;
        };
        if i.lane() != Lane::Red
            || !i.binding().obligations.backup
            || !i.binding().obligations.rehearsal
        {
            return self.veto(i, Veto::Evidence).await;
        }
        let (d, f) = self.dispatch(s, i).await?;
        if f.is_none() {
            return Err(Error::Refused(d));
        }
        let mut tx = self.begin().await?;
        let d = self.revalidate(&mut tx, i.task()).await?;
        if d == Decision::Allow {
            sqlx::query("INSERT OR REPLACE INTO synthetic_admin VALUES(?,?)")
                .bind(format!("{action:?}"))
                .bind(change.hex())
                .execute(&mut *tx)
                .await?;
        }
        self.event(&mut tx, Some(i), "simulated_admin", d).await?;
        tx.commit().await?;
        if d == Decision::Allow {
            Ok(())
        } else {
            Err(Error::Refused(d))
        }
    }
}

impl Broker {
    /// Cancellation owns a separate task and approval. Only an unstarted rollout may abort.
    pub async fn cancel(&self, s: &Session, i: &Intent) -> Result<Phase> {
        let Operation::Cancel {
            service,
            environment,
            active,
        } = i.operation()
        else {
            return self.veto(i, Veto::State).await;
        };
        let (d, f) = self.dispatch(s, i).await?;
        if f.is_none() {
            return Err(Error::Refused(d));
        }
        let mut tx = self.begin().await?;
        let live = self.revalidate(&mut tx, i.task()).await?;
        let slot = hash(&(&service.provider_id, &environment.provider_id))?.hex();
        let aborted=live==Decision::Allow&&sqlx::query("UPDATE admissions SET active=0 WHERE slot=? AND intent=? AND active=1 AND EXISTS(SELECT 1 FROM rollouts WHERE intent=? AND phase='Approved')")
        .bind(slot).bind(active.hex()).bind(active.hex()).execute(&mut *tx).await?.rows_affected()==1;
        if aborted {
            sqlx::query("UPDATE rollouts SET phase='Aborted' WHERE intent=?")
                .bind(active.hex())
                .execute(&mut *tx)
                .await?;
        }
        self.event(
            &mut tx,
            Some(i),
            "cancel",
            if aborted {
                Decision::Allow
            } else {
                Decision::Denied
            },
        )
        .await?;
        tx.commit().await?;
        if aborted {
            Ok(Phase::Aborted)
        } else {
            Err(Error::Refused(Decision::Denied))
        }
    }
}
