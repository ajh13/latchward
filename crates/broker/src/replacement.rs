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
        let Some(lost) = Self::loss(&mut tx)
            .await?
            .filter(|l| l.generation == expected)
        else {
            self.event(&mut tx, None, "revocation_rejected", Decision::Denied)
                .await?;
            tx.commit().await?;
            return Err(Error::Refused(Decision::Denied));
        };
        if let Some(proof) = Self::revocation(&mut tx, lost).await? {
            tx.commit().await?;
            return Ok(proof);
        }
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        self.append(
            &mut tx,
            json!({"kind":"revocation_attempt","result":"Pending","generation":expected,
            "loss":lost.loss,"epoch":epoch,"at":self.now(),"policy":self.policy.revision}),
        )
        .await?;
        tx.commit().await?;
        // A crash after the authority commit leaves quarantine intact. Retry
        // only the same loss digest and deduplicate the recovered receipt.
        let result = self.authority.revoke(expected, lost.loss).await;
        let mut tx = self.begin().await?;
        if let Ok(proof) = result
            && Self::loss(&mut tx).await? == Some(lost)
        {
            if Self::revocation(&mut tx, lost).await?.is_none() {
                self.append(&mut tx,json!({"kind":"executor_revoked","result":"Allow","generation":expected,
                    "loss":lost.loss,"proof":proof,"epoch":epoch,"at":self.now(),"policy":self.policy.revision})).await?;
            }
            tx.commit().await?;
            return Ok(proof);
        }
        self.event(&mut tx, None, "revocation_rejected", Decision::Denied)
            .await?;
        tx.commit().await?;
        Err(Error::Refused(Decision::Denied))
    }
}

use latchward_synthetic::Snapshot;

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
        Ok(hash(&("attest-revocation-v1", self))?)
    }
    pub(super) fn target(&self) -> String {
        format!("{} · {}", self.service.name, &self.successor.hex()[..12])
    }
    pub(super) fn fields(&self) -> [(&'static str, String); 7] {
        [
            ("Environment", self.environment.name.clone()),
            ("Lost generation", self.lost.generation.hex()),
            ("Loss event", self.lost.loss.hex()),
            ("Revocation", self.proof.hex()),
            ("Successor", self.successor.hex()),
            ("Baseline hash", self.baseline.hex()),
            (
                "Recovery",
                "Starts paused. Prior reservations stay held.".into(),
            ),
        ]
    }
    pub(super) async fn status(&self, b: &Broker, db: &mut Db) -> Result<Decision> {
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
                "proof":self.proof,"successor":self.successor,"baseline":self.baseline,
                "service":hash(&self.service)?,"environment":hash(&self.environment)?,
                "repository":hash(&self.repository)?,"expires":self.expires});
        }
        b.append(db, event).await
    }
}
