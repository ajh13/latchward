//! Operator evidence only. Disposition comes from the revoked generation's
//! service state. The caller can select only the reservation to inspect.
use super::*;
use crate::replacement::Loss;
use latchward_synthetic::Observations;
use serde::Serialize;
use serde_json::json;

#[derive(Clone, Serialize, PartialEq, Eq)]
struct Findings {
    intent: Digest,
    slot: Digest,
    fence: i64,
    grant_version: u32,
    policy: String,
    epoch: u32,
    prior: String,
    receipt: Option<String>,
    lost: Loss,
    revocation: Digest,
    evidence: Digest,
    disposition: Phase,
    observed: Digest,
    reason: &'static str,
}

#[derive(Clone, Serialize)]
pub struct ClosureRequest {
    findings: Findings,
    nonce: Digest,
    expires: u32,
}

impl ClosureRequest {
    pub fn digest(&self) -> Result<Digest> {
        Ok(hash(&("unknown-closure-v1", self))?)
    }
}

fn matches_plan(
    i: &Intent,
    pair: &Observations,
    fence: i64,
    reserved: u32,
    now: u32,
) -> Result<bool> {
    let Operation::Deploy(p) = i.operation() else {
        return Ok(false);
    };
    let (start, end) = (&pair.start, &pair.outcome);
    let o = &i.binding().obligations;
    if start.fence != fence
        || start.at < reserved
        || end.at > now
        || end.at >= i.binding().expires
        || start.observed != p.desired.artifact
        || start.revision != hash(&p.previous)?
        || start.ledger != hash(&Some((&p.source.commit, p.desired.artifact)))?
        || start.health_checks != 0
    {
        return Ok(false);
    }
    Ok(match end.phase {
        Phase::Committed => {
            end.observed == p.desired.artifact
                && end.revision == hash(&p.desired)?
                && end.ledger == start.ledger
                && end.health_checks >= o.health_checks
                && end
                    .at
                    .checked_sub(start.at)
                    .is_some_and(|elapsed| elapsed >= o.soak_seconds)
        }
        Phase::RolledBack => {
            end.observed == p.previous.artifact
                && end.revision == hash(&p.previous)?
                && Some(end.ledger) == start.previous_ledger
        }
        _ => false,
    })
}

impl Broker {
    /// Private operator session. Never invoked by the timer or an agent.
    pub async fn closure_request(&self, id: Digest) -> Result<ClosureRequest> {
        let mut tx = self.begin().await?;
        let version:Option<u32>=sqlx::query_scalar(
            "SELECT json_extract(event,'$.version') FROM audit WHERE json_extract(event,'$.intent')=?
             AND json_extract(event,'$.kind')='approved'"
        ).bind(id.hex()).fetch_optional(&mut *tx).await?;
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        self.append(
            &mut tx,
            json!({"kind":"closure_lookup","intent":id,"result":"Unknown",
            "policy":self.policy.revision,"version":version,"epoch":epoch,"at":self.now()}),
        )
        .await?;
        tx.commit().await?;
        let mut tx = self.begin().await?;
        let Some(findings) = self
            .findings(&mut tx, id)
            .await?
            .filter(|f| f.epoch == epoch && Some(f.grant_version) == version)
        else {
            self.append(
                &mut tx,
                json!({"kind":"closure_rejected","intent":id,"result":"Denied",
                "policy":self.policy.revision,"version":version,"epoch":epoch,"at":self.now()}),
            )
            .await?;
            tx.commit().await?;
            return Err(Error::Refused(Decision::Denied));
        };
        let request = ClosureRequest {
            findings,
            nonce: Digest::of(&(self.ids)()?),
            expires: self.now().saturating_add(300),
        };
        self.append(&mut tx,json!({"kind":"closure_proposed","intent":id,"result":"Pending",
            "request":request.digest()?,"evidence":request.findings.evidence,"disposition":request.findings.disposition,
            "policy":self.policy.revision,"version":version,"epoch":epoch,"at":self.now()})).await?;
        tx.commit().await?;
        Ok(request)
    }

    async fn findings(&self, db: &mut Db, id: Digest) -> Result<Option<Findings>> {
        let row=sqlx::query(
            "SELECT c.body,a.slot,a.fence,r.commit_id,r.artifact,r.verifier,r.phase,r.receipt,
                    json_extract(v.event,'$.issuer') AS issuer,
                    json_extract(v.event,'$.recovery') AS pin,
                    json_extract(v.event,'$.at') AS reserved,v.seq,
                    (SELECT json_extract(e.event,'$.receipt') FROM audit e
                      WHERE json_extract(e.event,'$.intent')=a.intent AND
                      json_extract(e.event,'$.kind')='verifying') AS verified
             FROM admissions a JOIN recovery c USING(intent) JOIN rollouts r USING(intent)
             JOIN audit v ON json_extract(v.event,'$.intent')=a.intent
             WHERE a.active AND a.intent=? AND json_extract(v.event,'$.kind')='approved'
             AND NOT EXISTS(SELECT 1 FROM audit x WHERE json_extract(x.event,'$.kind')='unknown_closed'
                 AND json_extract(x.event,'$.intent')=a.intent)"
        ).bind(id.hex()).fetch_optional(&mut *db).await?;
        let Some(row) = row else { return Ok(None) };
        let Ok(i) = recovery::decode(&row, id) else {
            return Ok(None);
        };
        let prior: String = row.try_get("phase")?;
        let receipt: Option<String> = row.try_get("receipt")?;
        if !matches!(prior.as_str(), "Approved" | "Executing" | "verifying")
            || (prior == "verifying") != receipt.is_some()
            || receipt != row.try_get::<Option<String>, _>("verified")?
        {
            return Ok(None);
        }
        let verifier: &[u8] = row.try_get("verifier")?;
        let generation =
            latchward_synthetic::generation(Digest::parse(row.try_get("issuer")?)?, verifier)?;
        let loss: Option<String> = sqlx::query_scalar(
            "SELECT digest FROM audit WHERE seq>? AND json_extract(event,'$.kind')='executor_lost'
             AND json_extract(event,'$.generation')=? ORDER BY seq DESC LIMIT 1",
        )
        .bind(row.try_get::<i64, _>("seq")?)
        .bind(generation.hex())
        .fetch_optional(&mut *db)
        .await?;
        let Some(loss) = loss else { return Ok(None) };
        let lost = Loss {
            generation,
            loss: Digest::parse(&loss)?,
        };
        let Some(revocation) = Self::revocation(db, lost).await? else {
            return Ok(None);
        };
        let (epoch, policy): (u32, String) = sqlx::query_as("SELECT epoch,policy FROM control")
            .fetch_one(&mut *db)
            .await?;
        if policy != self.policy.fingerprint
            || self.authority.proof(generation, lost.loss).await.ok() != Some(revocation)
        {
            return Ok(None);
        }
        let Ok(pair) = self
            .authority
            .observations(generation, lost.loss, id, verifier)
            .await
        else {
            return Ok(None);
        };
        let fence = row.try_get("fence")?;
        if !matches_plan(&i, &pair, fence, row.try_get("reserved")?, self.now())? {
            return Ok(None);
        }
        Ok(Some(Findings {
            intent: id,
            slot: Digest::parse(row.try_get("slot")?)?,
            fence,
            grant_version: i.task().grant_version,
            policy,
            epoch,
            prior,
            receipt,
            lost,
            revocation,
            evidence: hash(&pair)?,
            disposition: pair.outcome.phase,
            observed: pair.outcome.observed,
            reason: "ExecutorStoreLost",
        }))
    }
}
