//! Private reconstruction from pinned admission evidence. No issuance or start.
use super::*;
use crate::deployment::Simulation;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    workload: String,
    task: String,
    sender: Digest,
    tier: Tier,
    grant: String,
    grant_version: u32,
    policy_version: u32,
    epoch: u32,
    expires: u32,
    budget: u32,
    binding: Binding,
    source: Source,
    environment: Inventory,
    service: Inventory,
    previous: Revision,
    desired: Revision,
    restart: bool,
    interruption_seconds: u32,
    evidence: Digest,
    generation: Digest,
    fence: i64,
}
impl Record {
    fn rebuild(self) -> Result<Intent> {
        let task = Task {
            principal: Principal {
                workload: self.workload,
                task: self.task,
                sender: self.sender,
                tier: self.tier,
                delegation: vec![],
            },
            verb: Verb::Deploy,
            target: self.service.clone(),
            grant: self.grant,
            grant_version: self.grant_version,
            epoch: self.epoch,
            policy_version: self.policy_version,
            expires: self.expires,
            budget: self.budget,
        };
        let plan = Plan {
            service: self.service,
            environment: self.environment,
            source: self.source,
            previous: self.previous,
            desired: self.desired,
            restart: self.restart,
            interruption_seconds: self.interruption_seconds,
            evidence: self.evidence,
        };
        Ok(Intent::new(
            task,
            Operation::Deploy(Box::new(plan)),
            self.binding,
        )?)
    }
}

impl Broker {
    pub(super) async fn retain_deployment(
        &self,
        db: &mut Db,
        i: &Intent,
        p: &Plan,
        key: &[u8],
        fence: i64,
    ) -> Result<()> {
        let t = i.task();
        let issuer: String =
            sqlx::query_scalar("SELECT issuer FROM executor_control WHERE verifier=?")
                .bind(key)
                .fetch_one(&mut *db)
                .await?;
        let destination = Destination::new(
            Digest::parse(&issuer)?,
            Digest::of(key),
            &p.service,
            &p.environment,
        )?;
        let ticket = Admission {
            intent: i.digest()?,
            fence,
            expires: i.binding().expires,
            epoch: t.epoch,
        };
        sqlx::query("INSERT INTO tickets(intent,body) VALUES(?,?) RETURNING 1")
            .bind(ticket.intent.hex())
            .bind(destination.ticket(&ticket)?)
            .fetch_one(&mut *db)
            .await?;
        let record = Record {
            generation: latchward_synthetic::generation(Digest::parse(&issuer)?, key)?,
            fence,
            workload: t.principal.workload.clone(),
            task: t.principal.task.clone(),
            sender: t.principal.sender,
            tier: t.principal.tier,
            grant: t.grant.clone(),
            grant_version: t.grant_version,
            policy_version: t.policy_version,
            epoch: t.epoch,
            expires: t.expires,
            budget: t.budget,
            binding: i.binding().clone(),
            source: p.source.clone(),
            environment: p.environment.clone(),
            service: p.service.clone(),
            previous: p.previous.clone(),
            desired: p.desired.clone(),
            restart: p.restart,
            interruption_seconds: p.interruption_seconds,
            evidence: p.evidence,
        };
        sqlx::query("INSERT INTO recovery(intent,body) VALUES(?,?) RETURNING 1")
            .bind(i.digest()?.hex())
            .bind(canonical(&record)?)
            .fetch_one(db)
            .await?;
        Ok(())
    }

    pub(super) async fn recovered_intent(&self, id: Digest) -> Result<Intent> {
        let mut tx = self.begin().await?;
        let row = sqlx::query(
            "SELECT c.body,a.slot,a.fence,r.commit_id,r.artifact,r.verifier,e.issuer,
                    json_extract(v.event,'$.recovery') AS pin
             FROM admissions a JOIN recovery c USING(intent) JOIN rollouts r USING(intent)
             JOIN executor_control e ON e.verifier=r.verifier
             JOIN audit v ON json_extract(v.event,'$.intent')=a.intent
             WHERE a.active AND a.intent=? AND json_extract(v.event,'$.kind')='approved'",
        )
        .bind(id.hex())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = row
            && let Ok(i) = decode(&row, id)
        {
            tx.commit().await?;
            return Ok(i);
        }
        // Never take denial identity or version from the rejected blob.
        let version:Option<u32>=sqlx::query_scalar(
            "SELECT json_extract(event,'$.version') FROM audit WHERE json_extract(event,'$.intent')=?
             AND json_extract(event,'$.kind')='approved'"
        ).bind(id.hex()).fetch_optional(&mut *tx).await?;
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        self.append(
            &mut tx,
            json!({"kind":"recovery_rejected","result":"Denied","intent":id,
            "version":version,"policy":self.policy.revision,"epoch":epoch,"at":self.now()}),
        )
        .await?;
        tx.commit().await?;
        Err(Error::Refused(Decision::Denied))
    }
}

pub(super) fn decode(row: &sqlx::sqlite::SqliteRow, id: Digest) -> Result<Intent> {
    let bytes: &[u8] = row.try_get("body")?;
    if Some(Digest::of(bytes).hex()) != row.try_get::<Option<String>, _>("pin")? {
        return Err(Error::Audit);
    }
    let record: Record = serde_json::from_slice(bytes).map_err(|_| Error::Audit)?;
    let slot = hash(&(&record.service.provider_id, &record.environment.provider_id))?;
    if canonical(&record)? != bytes
        || record.fence != row.try_get::<i64, _>("fence")?
        || slot.hex() != row.try_get::<&str, _>("slot")?
        || record.source.commit != row.try_get::<&str, _>("commit_id")?
        || record.desired.artifact.hex() != row.try_get::<&str, _>("artifact")?
        || record.generation
            != latchward_synthetic::generation(
                Digest::parse(row.try_get("issuer")?)?,
                row.try_get("verifier")?,
            )?
    {
        return Err(Error::Audit);
    }
    let i = record.rebuild()?;
    if i.digest()? != id {
        return Err(Error::Audit);
    }
    Ok(i)
}

impl Simulation {
    /// Read durable evidence or request a STOP seal. Never retry a start.
    pub async fn repair(&mut self, b: &Broker, id: Digest) -> Result<Phase> {
        if let Some(phase) = b.signed_outcome(id).await? {
            return Ok(phase);
        }
        let i = b.recovered_intent(id).await?;
        b.phase(&i, Phase::Unknown).await?;
        let tx = self.bound_tx(b, Some(&i)).await?;
        let evidence = self.controller.receipt(id).cloned();
        let observed = self.controller.observed();
        tx.commit().await?;
        let Some(receipt) = evidence else {
            return self.reconcile_stopped(b, &i).await;
        };
        if receipt.body.observed != observed {
            return b.veto(&i, Veto::Evidence).await;
        }
        let phase = b.accept(&i, &receipt).await?;
        if matches!(phase, Phase::Committed | Phase::RolledBack) {
            b.phase(&i, Phase::Reconciled).await?;
        }
        Ok(phase)
    }
}
