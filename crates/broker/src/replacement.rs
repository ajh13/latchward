//! Trusted synthetic recovery only. No agent operation or upstream connection.
use super::*;
use serde_json::json;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub(super) struct Loss {
    pub generation: Digest,
    pub loss: Digest,
}

impl Broker {
    pub(super) async fn loss(db: &mut Db) -> Result<Option<Loss>> {
        let row = sqlx::query(
            "SELECT issuer,verifier,digest,json_extract(event,'$.generation') AS generation
             FROM executor_control JOIN control USING(id) CROSS JOIN audit
             WHERE paused AND target_paused AND json_extract(event,'$.kind')='executor_lost'
             AND seq > coalesce((SELECT max(seq) FROM audit WHERE json_extract(event,'$.kind')='executor_replaced'),0)
             ORDER BY seq DESC LIMIT 1",
        )
        .fetch_optional(db)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let generation = latchward_synthetic::generation(
            Digest::parse(row.try_get("issuer")?)?,
            row.try_get("verifier")?,
        )?;
        if generation != Digest::parse(row.try_get("generation")?)? {
            return Ok(None);
        }
        Ok(Some(Loss {
            generation,
            loss: Digest::parse(row.try_get("digest")?)?,
        }))
    }

    pub(super) async fn revocation(db: &mut Db, lost: Loss) -> Result<Option<Digest>> {
        let proof: Option<String> = sqlx::query_scalar(
            "SELECT json_extract(event,'$.proof') FROM audit
             WHERE json_extract(event,'$.kind')='executor_revoked'
             AND json_extract(event,'$.generation')=? AND json_extract(event,'$.loss')=?",
        )
        .bind(lost.generation.hex())
        .bind(lost.loss.hex())
        .fetch_optional(db)
        .await?;
        Ok(proof.as_deref().map(Digest::parse).transpose()?)
    }

    pub async fn revoke_lost_executor(&self, expected: Digest) -> Result<Digest> {
        let mut tx = self.begin().await?;
        let current = Self::loss(&mut tx)
            .await?
            .filter(|l| l.generation == expected);
        // A previously committed attempt permits a proof lookup even after a
        // swap. Never use an old attempt to initiate a new authority change.
        let lost = if let Some(active) = current {
            active
        } else {
            let prior: Option<String> = sqlx::query_scalar(
                "SELECT json_extract(event,'$.loss') FROM audit
                 WHERE json_extract(event,'$.kind')='revocation_attempt'
                 AND json_extract(event,'$.generation')=? ORDER BY seq DESC LIMIT 1",
            )
            .bind(expected.hex())
            .fetch_optional(&mut *tx)
            .await?;
            let Some(digest) = prior else {
                self.event(&mut tx, None, "revocation_rejected", Decision::Denied)
                    .await?;
                tx.commit().await?;
                return Err(Error::Refused(Decision::Denied));
            };
            Loss {
                generation: expected,
                loss: Digest::parse(&digest)?,
            }
        };
        if let Some(proof) = Self::revocation(&mut tx, lost).await? {
            self.record_proof(&mut tx, lost, proof, true).await?;
            tx.commit().await?;
            return Ok(proof);
        }
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        let kind = if current.is_some() {
            "revocation_attempt"
        } else {
            "revocation_lookup"
        };
        self.append(
            &mut tx,
            json!({"kind":kind,"result":"Pending","generation":expected,
            "loss":lost.loss,"epoch":epoch,"at":self.now(),"policy":self.policy.revision}),
        )
        .await?;
        tx.commit().await?;
        let result = if current.is_some() {
            self.authority.revoke(expected, lost.loss).await
        } else {
            self.authority.proof(expected, lost.loss).await
        };
        let mut tx = self.begin().await?;
        // The committed fact belongs to the original loss. Current binding
        // controls replacement eligibility separately, never historical truth.
        let saved = Self::revocation(&mut tx, lost).await?;
        if let Some(proof) = saved.or_else(|| result.ok()) {
            self.record_proof(&mut tx, lost, proof, saved.is_some())
                .await?;
            tx.commit().await?;
            return Ok(proof);
        }
        self.event(&mut tx, None, "revocation_rejected", Decision::Denied)
            .await?;
        tx.commit().await?;
        Err(Error::Refused(Decision::Denied))
    }

    async fn record_proof(
        &self,
        db: &mut Db,
        lost: Loss,
        proof: Digest,
        replay: bool,
    ) -> Result<()> {
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *db)
            .await?;
        let current = Self::loss(db).await? == Some(lost);
        let kind = if replay {
            "revocation_replayed"
        } else {
            "executor_revoked"
        };
        self.append(
            db,
            json!({"kind":kind,"result":"Allow","generation":lost.generation,
            "loss":lost.loss,"proof":proof,"current":current,"epoch":epoch,"at":self.now(),
            "policy":self.policy.revision}),
        )
        .await
    }
}

use latchward_synthetic::Snapshot;

// Recover the most recent established revision independently of a proposed
// snapshot. A seal has no revision effect. An unresolved reservation stays
// visible and held even if a replacement is installed.
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize)]
struct BaselineHistory {
    terminal: Option<(Digest, Digest)>,
    unknown: Option<(Digest, i64)>,
}

impl BaselineHistory {
    async fn read(
        db: &mut Db,
        service: &Inventory,
        environment: &Inventory,
    ) -> Result<Option<Self>> {
        let slot = hash(&(&service.provider_id, &environment.provider_id))?.hex();
        let rows = sqlx::query(
            "SELECT c.body,a.slot,a.fence,a.active,r.commit_id,r.artifact,r.verifier,
                    json_extract(v.event,'$.intent') AS id,
                    json_extract(v.event,'$.issuer') AS issuer,
                    json_extract(v.event,'$.recovery') AS pin
             FROM audit v LEFT JOIN admissions a ON a.intent=json_extract(v.event,'$.intent')
             LEFT JOIN recovery c ON c.intent=a.intent LEFT JOIN rollouts r ON r.intent=a.intent
             WHERE json_extract(v.event,'$.kind')='approved'
               AND (json_extract(v.event,'$.slot')=? OR a.slot=?) ORDER BY v.seq DESC",
        )
        .bind(&slot)
        .bind(&slot)
        .fetch_all(&mut *db)
        .await?;
        let mut history = Self::default();
        for row in rows {
            let id = Digest::parse(row.try_get("id")?)?;
            if row.try_get::<Option<&str>, _>("slot")? != Some(&slot) {
                return Ok(None);
            }
            let active: bool = row.try_get("active")?;
            let Some((outcome, receipt)) = Broker::terminal_at(db, id).await? else {
                if !active || history.unknown.is_some() {
                    return Ok(None);
                }
                history.unknown = Some((id, row.try_get("fence")?));
                continue;
            };
            if active || !Broker::seal_matches(db, id, outcome, receipt).await? {
                return Ok(None);
            }
            if outcome == Terminal::NeverStarted {
                continue;
            }
            let Ok(intent) = recovery::decode(&row, id) else {
                return Ok(None);
            };
            let Operation::Deploy(plan) = intent.operation() else {
                return Ok(None);
            };
            let revision = match outcome {
                Terminal::Committed | Terminal::AttestedCommitted => &plan.desired,
                Terminal::RolledBack | Terminal::AttestedRolledBack => &plan.previous,
                Terminal::NeverStarted => continue,
            };
            history.terminal = Some((id, hash(revision)?));
            break;
        }
        Ok(Some(history))
    }
}

// Constructed locally. No deserializer or agent ingress.
#[derive(Clone, serde::Serialize)]
pub struct ReplacementRequest {
    pub(super) lost: Loss,
    pub(super) proof: Digest,
    pub(super) successor: Digest,
    service: Inventory,
    environment: Inventory,
    repository: Inventory,
    baseline: Digest,
    history: BaselineHistory,
    pub(super) epoch: u32,
    pub(super) expires: u32,
    policy: String,
    nonce: Digest,
}
impl Broker {
    pub async fn replacement_request(
        &self,
        successor: Digest,
        snapshot: &Snapshot,
    ) -> Result<ReplacementRequest> {
        let mut tx = self.begin().await?;
        if let Some(lost) = Self::loss(&mut tx).await?
            && successor != lost.generation
            && let Some(proof) = Self::revocation(&mut tx, lost).await?
            && let Some(history) =
                BaselineHistory::read(&mut tx, &snapshot.service, &snapshot.environment).await?
        {
            let epoch = sqlx::query_scalar("SELECT epoch FROM control")
                .fetch_one(&mut *tx)
                .await?;
            let request = ReplacementRequest {
                lost,
                proof,
                successor,
                service: snapshot.service.clone(),
                environment: snapshot.environment.clone(),
                repository: snapshot.source.repository.clone(),
                baseline: hash(&snapshot.current)?,
                history,
                epoch,
                expires: self.now().saturating_add(300),
                policy: self.policy.fingerprint.clone(),
                nonce: Digest::of(&(self.ids)()?),
            };
            if request.status(self, &mut tx).await? == Decision::Pending {
                request
                    .event(self, &mut tx, "replacement_proposed", Decision::Pending)
                    .await?;
                tx.commit().await?;
                return Ok(request);
            }
        }
        self.event(&mut tx, None, "replacement_rejected", Decision::Denied)
            .await?;
        tx.commit().await?;
        Err(Error::Refused(Decision::Denied))
    }
}

impl ReplacementRequest {
    pub fn digest(&self) -> Result<Digest> {
        Ok(hash(&("attest-revocation-v2", self))?)
    }
    pub(super) fn target(&self) -> String {
        format!("{} · {}", self.service.name, &self.successor.hex()[..12])
    }
    pub(super) fn fields(&self) -> [(&'static str, String); 9] {
        [
            ("Environment", self.environment.name.clone()),
            ("Lost generation", self.lost.generation.hex()),
            ("Loss event", self.lost.loss.hex()),
            ("Revocation", self.proof.hex()),
            ("Successor", self.successor.hex()),
            ("Baseline hash", self.baseline.hex()),
            (
                "Last established intent",
                self.history
                    .terminal
                    .map_or_else(|| "None".into(), |(id, _)| id.hex()),
            ),
            (
                "Unresolved outcome",
                self.history.unknown.map_or_else(
                    || "None".into(),
                    |(id, fence)| format!("Unknown · {} · fence {fence} · held", id.hex()),
                ),
            ),
            (
                "Recovery",
                "Starts paused. Prior reservations stay held.".into(),
            ),
        ]
    }
    pub(super) async fn review_status(&self, b: &Broker, db: &mut Db) -> Result<Decision> {
        let status = self.status(b, db).await?;
        if status==Decision::Approved && sqlx::query_scalar::<_,bool>(
            "SELECT EXISTS(SELECT 1 FROM audit WHERE json_extract(event,'$.kind')='replacement_reserved'
             AND json_extract(event,'$.request')=?)"
        ).bind(self.digest()?.hex()).fetch_one(db).await? {
            return Ok(Decision::Replay);
        }
        Ok(status)
    }
    async fn status(&self, b: &Broker, db: &mut Db) -> Result<Decision> {
        if b.now() >= self.expires {
            return Ok(Decision::Expired);
        }
        let (epoch, policy): (u32, String) = sqlx::query_as("SELECT epoch,policy FROM control")
            .fetch_one(&mut *db)
            .await?;
        if self.epoch != epoch {
            return Ok(Decision::Stopped);
        }
        if self.policy != b.policy.fingerprint
            || self.policy != policy
            || self
                .history
                .terminal
                .is_some_and(|(_, revision)| revision != self.baseline)
            || BaselineHistory::read(db, &self.service, &self.environment)
                .await?
                .as_ref()
                != Some(&self.history)
            || Broker::loss(db).await? != Some(self.lost)
            || Broker::revocation(db, self.lost).await? != Some(self.proof)
        {
            return Ok(Decision::Stale);
        }
        for item in [&self.service, &self.environment, &self.repository] {
            if Broker::inventory_status(db, item).await? != Decision::Allow {
                return Ok(Decision::Stale);
            }
        }
        if !sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM deployment_scope WHERE service=? AND environment=? AND repository=?)")
            .bind(hash(&self.service)?.hex()).bind(hash(&self.environment)?.hex()).bind(hash(&self.repository)?.hex())
            .fetch_one(&mut *db).await? {return Ok(Decision::Stale);}
        if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM audit WHERE json_extract(event,'$.kind')='revocation_attested' AND json_extract(event,'$.request')=?)")
            .bind(self.digest()?.hex()).fetch_one(db).await? {return Ok(Decision::Approved);}
        Ok(Decision::Pending)
    }
    pub(super) async fn event(
        &self,
        b: &Broker,
        db: &mut Db,
        kind: &'static str,
        d: Decision,
    ) -> Result<()> {
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *db)
            .await?;
        let mut event = json!({"kind":kind,"result":format!("{d:?}"),"request":self.digest()?,
            "at":b.now(),"epoch":epoch,"policy":b.policy.revision});
        if kind == "revocation_attested" {
            event["actor"] = json!("operator");
            event["binding"] = json!({"generation":self.lost.generation,"loss":self.lost.loss,
                "proof":self.proof,"successor":self.successor,"baseline":self.baseline,"history":self.history,
                "service":hash(&self.service)?,"environment":hash(&self.environment)?,
                "repository":hash(&self.repository)?,"expires":self.expires});
        }
        b.append(db, event).await
    }
}

use crate::deployment::Simulation;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use latchward_synthetic::Controller;

/// Fresh synthetic identities have no authority until the binding commits.
/// Keep the proposal and snapshot immutable for the entire review.
pub struct Candidate {
    request: ReplacementRequest,
    snapshot: Snapshot,
    issuer: Ed25519KeyPair,
    signer: Ed25519KeyPair,
}

impl Candidate {
    pub async fn propose(b: &Broker, snapshot: Snapshot) -> Result<Self> {
        let signer = Ed25519KeyPair::generate().map_err(|_| Error::Input)?;
        let issuer = Ed25519KeyPair::generate().map_err(|_| Error::Input)?;
        let next = latchward_synthetic::generation(
            Digest::of(issuer.public_key().as_ref()),
            signer.public_key().as_ref(),
        )?;
        let request = b.replacement_request(next, &snapshot).await?;
        Ok(Self {
            request,
            snapshot,
            issuer,
            signer,
        })
    }

    pub fn request(&self) -> &ReplacementRequest {
        &self.request
    }

    pub async fn install(self, b: &Broker, path: &Path) -> Result<Simulation> {
        let a = &self.request;
        let mut tx = b.begin().await?;
        if a.review_status(b, &mut tx).await? != Decision::Approved {
            return a.reject(b, tx).await;
        }
        // Spend before accessing the independent authority or new journal.
        a.event(b, &mut tx, "replacement_reserved", Decision::Pending)
            .await?;
        tx.commit().await?;
        let mut tx = b.begin().await?;
        if a.status(b, &mut tx).await? != Decision::Approved
            || b.authority.proof(a.lost.generation, a.lost.loss).await.ok() != Some(a.proof)
        {
            return a.reject(b, tx).await;
        }
        let epoch = a.epoch.checked_add(1).ok_or(Error::Input)?;
        let broker = self.issuer.public_key().as_ref().to_vec();
        let Ok(controller) = Controller::initialize(
            self.snapshot,
            broker.clone(),
            path,
            self.signer,
            b.authority.clone(),
            Some(epoch),
        )
        .await
        else {
            return a.reject(b, tx).await;
        };
        let verifier = controller.verifier();
        if b.now() >= a.expires
            || latchward_synthetic::generation(Digest::of(&broker), &verifier)? != a.successor
        {
            return a.reject(b, tx).await;
        }
        sqlx::query("UPDATE executor_control SET issuer=?,verifier=?,target_paused=1,acknowledged=0,receipt=NULL WHERE id=1 RETURNING 1")
            .bind(Digest::of(&broker).hex()).bind(&verifier).fetch_one(&mut *tx).await?;
        sqlx::query("UPDATE control SET epoch=?,paused=1 WHERE id=1 RETURNING 1")
            .bind(epoch)
            .fetch_one(&mut *tx)
            .await?;
        b.append(&mut tx,json!({"kind":"executor_replaced","result":"Allow","request":a.digest()?,
            "generation":a.lost.generation,"successor":a.successor,"loss":a.lost.loss,"proof":a.proof,
            "epoch":epoch,"at":b.now(),"policy":b.policy.revision})).await?;
        tx.commit().await?;
        Ok(Simulation {
            controller,
            issuer: self.issuer,
            verifier,
        })
    }
}

impl ReplacementRequest {
    async fn reject(&self, b: &Broker, mut tx: Transaction<'static, Sqlite>) -> Result<Simulation> {
        self.event(b, &mut tx, "replacement_rejected", Decision::Denied)
            .await?;
        tx.commit().await?;
        Err(Error::Refused(Decision::Denied))
    }
}
