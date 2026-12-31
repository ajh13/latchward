//! Synthetic admission and evidence only. No host or GitHub execution path.
use super::*;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use latchward_synthetic::{Controller, Snapshot};

pub struct Simulation {
    pub controller: Controller,
    pub(super) issuer: Ed25519KeyPair,
    pub(super) verifier: Vec<u8>,
}
impl Simulation {
    pub async fn new(b: &Broker, snapshot: Snapshot, path: &Path) -> Result<Self> {
        let signer = Ed25519KeyPair::generate().map_err(|_| Error::Input)?;
        let issuer = Ed25519KeyPair::generate().map_err(|_| Error::Input)?;
        Self::with_identity(b, snapshot, path, signer, issuer).await
    }

    pub(super) async fn with_identity(
        b: &Broker,
        snapshot: Snapshot,
        path: &Path,
        signer: Ed25519KeyPair,
        issuer: Ed25519KeyPair,
    ) -> Result<Self> {
        let mut tx = b.executor_tx(None).await?;
        let controller = Controller::with_identity(
            snapshot,
            issuer.public_key().as_ref().to_vec(),
            path,
            signer,
            b.authority.clone(),
        )
        .await
        .map_err(|_| Error::Input)?;
        let verifier = controller.verifier();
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
    /// Reopen a held synthetic reservation without issuing another ticket.
    pub async fn recover(
        b: &Broker,
        i: &Intent,
        snapshot: Snapshot,
        path: &Path,
        issuer: Ed25519KeyPair,
        signer: Ed25519KeyPair,
        expected: Digest,
    ) -> Result<Self> {
        b.phase(i, Phase::Unknown).await?;
        if !matches!(i.operation(), Operation::Deploy(plan)
            if plan.service == snapshot.service
                && plan.environment == snapshot.environment
                && plan.source.repository == snapshot.source.repository)
        {
            return b.veto(i, Veto::Evidence).await;
        }
        let verifier = signer.public_key().as_ref().to_vec();
        let broker = issuer.public_key().as_ref().to_vec();
        let mut tx = b.executor_tx(Some(i)).await?;
        let floor: Option<u32> = sqlx::query_scalar(
            "SELECT e.acknowledged FROM executor_control e JOIN rollouts r ON r.verifier=e.verifier
             JOIN admissions a ON a.intent=r.intent
             WHERE a.active AND a.intent=? AND e.issuer=? AND e.verifier=?",
        )
        .bind(i.digest()?.hex())
        .bind(Digest::of(&broker).hex())
        .bind(&verifier)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(floor) = floor else {
            tx.rollback().await?;
            return b.veto(i, Veto::Signature).await;
        };
        // Same local writer ordering as dispatch. No RPC or live provider.
        let loaded = Controller::load(
            snapshot,
            broker,
            path,
            signer,
            b.authority.clone(),
            expected,
            floor,
        )
        .await;
        match loaded {
            Ok(controller) => {
                b.event(&mut tx, Some(i), "executor_load", Decision::Allow)
                    .await?;
                tx.commit().await?;
                Ok(Self {
                    controller,
                    issuer,
                    verifier,
                })
            }
            Err(v) => {
                tx.rollback().await?;
                b.veto(i, v).await
            }
        }
    }

    pub async fn admit(&self, b: &Broker, s: &Session, i: &Intent) -> Result<Signed<Admission>> {
        b.phase(i, Phase::Proposed).await?;
        if let Err(v) = self.controller.snapshot.check(i, b.now()) {
            return b.veto(i, v).await;
        }
        b.phase(i, Phase::Planned).await?;
        let Operation::Deploy(plan) = i.operation() else {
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
        let msg = self.destination(plan)?.ticket(&body)?;
        let mut db = b.pool.acquire().await?;
        let committed = Self::committed(&mut db, body.intent, &msg).await?;
        drop(db);
        if !committed {
            return b.veto(i, Veto::Evidence).await;
        }
        let signature = self
            .issuer
            .try_sign(&msg)
            .map_err(|_| Error::Input)?
            .as_ref()
            .to_vec();
        Ok(Signed { body, signature })
    }
    fn destination(&self, p: &Plan) -> Result<Destination> {
        Ok(Destination::new(
            Digest::of(self.issuer.public_key().as_ref()),
            Digest::of(&self.verifier),
            &p.service,
            &p.environment,
        )?)
    }

    async fn committed(db: &mut Db, id: Digest, msg: &[u8]) -> Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tickets t JOIN audit v ON json_extract(v.event,'$.intent')=t.intent
             WHERE t.intent=? AND t.body=? AND json_extract(v.event,'$.kind')='approved'
              AND json_extract(v.event,'$.ticket')=? AND EXISTS(
              SELECT 1 FROM audit a WHERE a.seq>v.seq AND json_extract(a.event,'$.intent')=t.intent
              AND json_extract(a.event,'$.kind')='admission' AND json_extract(a.event,'$.result')='Allow'))"
        ).bind(id.hex()).bind(msg).bind(Digest::of(msg).hex()).fetch_one(db).await?)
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
        let mut tx = self.bound_tx(b, Some(i)).await?;
        let id = i.digest()?.hex();
        let (paused, epoch): (bool, u32) = sqlx::query_as("SELECT paused,epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        let Operation::Deploy(plan) = i.operation() else {
            tx.rollback().await?;
            return b.veto(i, Veto::State).await;
        };
        if a.body.intent != i.digest()? {
            tx.rollback().await?;
            return b.veto(i, Veto::Drift).await;
        }
        let msg = self.destination(plan)?.ticket(&a.body)?;
        if !Self::committed(&mut tx, i.digest()?, &msg).await? {
            tx.rollback().await?;
            return b.veto(i, Veto::Evidence).await;
        }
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
        let tx = self.bound_tx(b, Some(i)).await?;
        let outcome = self
            .controller
            .verify_health(id, b.now(), healthy, rollback)
            .await;
        tx.commit().await?;
        match outcome {
            Ok(r) => b.accept(i, &r).await,
            Err(v) => b.veto(i, v).await,
        }
    }
    pub async fn reconcile(&self, b: &Broker, i: &Intent) -> Result<Phase> {
        let id = i.digest()?;
        b.phase(i, Phase::Unknown).await?;
        let tx = self.bound_tx(b, Some(i)).await?;
        let receipt = self.controller.receipt(id);
        let observed = self.controller.observed();
        tx.commit().await?;
        let Some(r) = receipt else {
            return Ok(Phase::Unknown);
        };
        if r.body.phase == Phase::Verifying || r.body.observed != observed {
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

    pub(super) async fn phase(&self, i: &Intent, p: Phase) -> Result<()> {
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
    pub(super) async fn veto<T>(&self, i: &Intent, v: Veto) -> Result<T> {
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
        let mut tx = self.executor_tx(Some(i)).await?;
        let row:Option<(i64,Vec<u8>,String)>=sqlx::query_as("SELECT a.fence,r.verifier,r.phase FROM admissions a JOIN rollouts r ON a.intent=r.intent JOIN executor_control e ON e.verifier=r.verifier WHERE a.intent=? AND a.active=1").bind(id.hex()).fetch_optional(&mut *tx).await?;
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
            Phase::Verifying => {
                matches!(prior.as_str(), "Approved" | "Executing" | "verifying")
                    && body.observed == p.desired.artifact
            }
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
        if phase == Phase::Verifying && prior == "verifying" {
            let stored: String = sqlx::query_scalar("SELECT receipt FROM rollouts WHERE intent=?")
                .bind(id.hex())
                .fetch_one(&mut *tx)
                .await?;
            if stored != hash(&(body, &r.signature))?.hex() {
                tx.rollback().await?;
                return self.veto(i, Veto::Evidence).await;
            }
            tx.commit().await?;
            return Ok(phase);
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

impl Simulation {
    /// Cancellation is separately admitted, never inferred from a stale task.
    pub async fn cancel(
        &mut self,
        b: &Broker,
        s: &Session,
        cancel: &Intent,
        original: &Intent,
    ) -> Result<Phase> {
        let (
            Operation::Cancel {
                service,
                environment,
                active,
            },
            Operation::Deploy(plan),
        ) = (cancel.operation(), original.operation())
        else {
            return b.veto(cancel, Veto::State).await;
        };
        if *active != original.digest()?
            || *service != plan.service
            || *environment != plan.environment
        {
            return b.veto(cancel, Veto::Drift).await;
        }
        let (d, f) = b.dispatch(s, cancel).await?;
        if f.is_none() {
            return Err(Error::Refused(d));
        }
        self.seal(b, original, Some(cancel)).await
    }

    /// Explicit repair pass. An ordinary receipt lookup remains read-only.
    pub async fn reconcile_stopped(&mut self, b: &Broker, i: &Intent) -> Result<Phase> {
        self.seal(b, i, None).await
    }

    async fn seal(&mut self, b: &Broker, i: &Intent, cancel: Option<&Intent>) -> Result<Phase> {
        let Operation::Deploy(p) = i.operation() else {
            return b.veto(i, Veto::State).await;
        };
        let id = i.digest()?;
        let slot = hash(&(&p.service.provider_id, &p.environment.provider_id))?;
        // Audit the lookup before executor access. This pending event cannot
        // change rollouts.phase, including on replay of a terminal seal.
        b.phase(i, Phase::Unknown).await?;
        let mut tx = self.bound_tx(b, Some(i)).await?;
        let row = sqlx::query(
            "SELECT a.fence,r.phase,e.acknowledged,e.issuer FROM admissions a
             JOIN rollouts r ON r.intent=a.intent JOIN executor_control e ON e.verifier=r.verifier
             WHERE a.intent=? AND a.slot=? AND a.active=1 AND r.verifier=?",
        )
        .bind(id.hex())
        .bind(slot.hex())
        .bind(&self.verifier)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            return b.veto(i, Veto::Replay).await;
        };
        let phase: String = row.try_get("phase")?;
        let ack: u32 = row.try_get("acknowledged")?;
        let issuer = Digest::parse(row.try_get("issuer")?)?;
        if issuer != Digest::of(self.issuer.public_key().as_ref())
            || !matches!(phase.as_str(), "Approved" | "Executing")
        {
            tx.rollback().await?;
            return b.veto(i, Veto::State).await;
        }
        // An interrupted cancellation already has a signed seal. Its approval
        // may have expired since. Only read evidence, never re-send a cancel.
        let retained = if cancel.is_none() {
            self.controller.sealed(id).cloned()
        } else {
            None
        };
        let historical = retained
            .as_ref()
            .and_then(|r| r.body.reservation.cancellation);
        if let Some(digest) = historical {
            let admitted: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM admissions a JOIN approvals p USING(intent)
                 JOIN audit v ON json_extract(v.event,'$.intent')=a.intent
                 WHERE a.intent=? AND p.spent=1 AND json_extract(v.event,'$.kind')='admission'
                 AND json_extract(v.event,'$.result')='Allow' AND json_extract(v.event,'$.cancels')=?)",
            ).bind(digest.hex()).bind(id.hex()).fetch_one(&mut *tx).await?;
            if !admitted {
                tx.rollback().await?;
                return b.veto(i, Veto::Evidence).await;
            }
        } else if let Some(c) = cancel {
            if phase != "Approved"
                || b.revalidate(&mut tx, c.task()).await? != Decision::Allow
                || b.now() >= c.binding().expires
                || Broker::scope_status(&mut tx, c).await? != Decision::Allow
            {
                tx.rollback().await?;
                return b.veto(c, Veto::State).await;
            }
        } else if ack <= i.task().epoch {
            tx.rollback().await?;
            return Ok(Phase::Unknown);
        }
        let body = Seal {
            intent: id,
            slot,
            fence: row.try_get("fence")?,
            epoch: i.task().epoch,
            expires: i.binding().expires,
            cancellation: cancel.map(Intent::digest).transpose()?.or(historical),
        };
        let destination = self.destination(p)?;
        let reservation = Admission {
            intent: id,
            epoch: body.epoch,
            expires: body.expires,
            fence: body.fence,
        };
        if !Self::committed(&mut tx, id, &destination.ticket(&reservation)?).await? {
            tx.rollback().await?;
            return b.veto(i, Veto::Evidence).await;
        }
        let proof = if let Some(proof) = retained {
            proof
        } else {
            let signature = self
                .issuer
                .try_sign(&destination.seal(&body)?)
                .map_err(|_| Error::Input)?
                .as_ref()
                .to_vec();
            match self
                .controller
                .seal(&Signed { body, signature }, b.now())
                .await
            {
                Ok(r) => r,
                Err(v) => {
                    tx.rollback().await?;
                    return b.veto(i, v).await;
                }
            }
        };
        let observed = proof.body.observed;
        if proof.body.reservation != body
            || observed.broker != issuer
            || observed.executor != Digest::of(&self.verifier)
            || observed.epoch > ack
            || (body.cancellation.is_none() && observed.epoch <= body.epoch)
            || (body.cancellation.is_some() && (observed.paused || observed.epoch != body.epoch))
            || UnparsedPublicKey::new(&ED25519, &self.verifier)
                .verify(&destination.never_started(&proof.body)?, &proof.signature)
                .is_err()
        {
            tx.rollback().await?;
            return b.veto(i, Veto::Signature).await;
        }
        // The same writer lock protects phase, pin, slot and audit. If the
        // broker commit fails, the executor retains the original signed proof.
        let changed = sqlx::query(
            "UPDATE admissions SET active=0 WHERE active=1 AND intent=? AND slot=? AND fence=?",
        )
        .bind(id.hex())
        .bind(slot.hex())
        .bind(body.fence)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if changed != 1 {
            tx.rollback().await?;
            return b.veto(i, Veto::Fence).await;
        }
        sqlx::query("INSERT INTO seals(intent,proof) VALUES(?,?)")
            .bind(id.hex())
            .bind(canonical(&proof)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE rollouts SET phase='NeverStarted',receipt=? WHERE intent=?")
            .bind(hash(&proof)?.hex())
            .bind(id.hex())
            .execute(&mut *tx)
            .await?;
        b.event(&mut tx, Some(i), "never_started", Decision::Allow)
            .await?;
        if let Some(c) = cancel {
            b.event(&mut tx, Some(c), "cancel", Decision::Allow).await?;
        }
        tx.commit().await?;
        Ok(Phase::Aborted)
    }
}

impl Broker {
    /// A new approval cannot inherit consent issued before an intervening
    /// reservation. Standing requests also require a fresh nonce and free slot.
    pub(super) async fn repeat_decision(
        db: &mut Db,
        i: &Intent,
        decision: Decision,
        approved: bool,
    ) -> Result<Decision> {
        let Operation::Deploy(p) = i.operation() else {
            return Ok(decision);
        };
        if !matches!(
            decision,
            Decision::Allow | Decision::Pending | Decision::Approved
        ) {
            return Ok(decision);
        }
        let slot = hash(&(&p.service.provider_id, &p.environment.provider_id))?.hex();
        let (busy,reused,incomplete,intervening):(bool,bool,bool,bool)=sqlx::query_as(
            "WITH history AS (
              SELECT v.seq,v.event,a.fence FROM audit v
              LEFT JOIN admissions a ON a.intent=json_extract(v.event,'$.intent')
              WHERE json_extract(v.event,'$.kind')='approved'
                AND COALESCE(json_extract(v.event,'$.slot'),a.slot)=?
             )
             SELECT EXISTS(SELECT 1 FROM admissions a WHERE active AND (slot=? OR intent IN
                        (SELECT json_extract(event,'$.intent') FROM history))),
                    EXISTS(SELECT 1 FROM history WHERE json_extract(event,'$.reservation_nonce')=?),
                    EXISTS(SELECT 1 FROM history WHERE fence IS NULL OR
                           json_extract(event,'$.reservation_nonce') IS NULL),
                    EXISTS(SELECT 1 FROM history WHERE seq>COALESCE(
                      (SELECT MAX(seq) FROM audit WHERE json_extract(event,'$.kind')='approval'
                       AND json_extract(event,'$.result')='Approved' AND json_extract(event,'$.intent')=?),0))"
        ).bind(&slot).bind(&slot).bind(hash(&i.binding().nonce)?.hex()).bind(i.digest()?.hex())
            .fetch_one(db).await?;
        Ok(if reused {
            Decision::Replay
        } else if busy {
            Decision::Conflict
        } else if incomplete || (approved && intervening) {
            Decision::Stale
        } else {
            decision
        })
    }
}
