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
    pub(super) expires: u32,
}

impl ClosureRequest {
    pub fn digest(&self) -> Result<Digest> {
        Ok(hash(&("unknown-closure-v1", self))?)
    }
}

// The immutable audit pins the start accepted by Broker::accept. A second
// valid service signature cannot replace any of those observed facts.
fn matches_start(
    seen: &latchward_synthetic::Observation,
    pin: Option<&str>,
    proof: Option<&[u8]>,
) -> Result<bool> {
    let (Some(pin), Some(proof)) = (pin, proof) else {
        return Ok(pin.is_none() && proof.is_none());
    };
    let Ok(start) = serde_json::from_slice::<Signed<Receipt>>(proof) else {
        return Ok(false);
    };
    let b = &start.body;
    Ok(canonical(&start)? == proof
        && hash(&(b, &start.signature))?.hex() == pin
        && b.phase == Phase::Verifying
        && b.intent == seen.intent
        && b.at == seen.at
        && b.fence == seen.fence
        && b.observed == seen.observed
        && b.revision == seen.revision
        && b.ledger == seen.ledger
        && b.previous_ledger == seen.previous_ledger
        && b.health_checks == seen.health_checks)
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
        let row = sqlx::query(
            "SELECT c.body,a.slot,a.fence,r.commit_id,r.artifact,r.verifier,r.phase,r.receipt,
                    json_extract(v.event,'$.issuer') AS issuer,
                    json_extract(v.event,'$.recovery') AS pin,
                    json_extract(v.event,'$.at') AS reserved,v.seq,
                    (SELECT proof FROM signed_history WHERE intent=a.intent AND phase='verifying') AS start_proof,
                    (SELECT json_extract(e.event,'$.receipt') FROM audit e
                      WHERE json_extract(e.event,'$.intent')=a.intent AND
                      json_extract(e.event,'$.kind')='verifying') AS verified
             FROM admissions a JOIN recovery c USING(intent) JOIN rollouts r USING(intent)
             JOIN audit v ON json_extract(v.event,'$.intent')=a.intent
             WHERE a.active AND a.intent=? AND json_extract(v.event,'$.kind')='approved'
             AND NOT EXISTS(SELECT 1 FROM audit x WHERE json_extract(x.event,'$.kind')
                 IN ('unknown_closed','committed','rolled_back','never_started')
                 AND json_extract(x.event,'$.intent')=a.intent)",
        )
        .bind(id.hex())
        .fetch_optional(&mut *db)
        .await?;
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
        if !matches_plan(&i, &pair, fence, row.try_get("reserved")?, self.now())?
            || !matches_start(&pair.start, receipt.as_deref(), row.try_get("start_proof")?)?
        {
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

impl ClosureRequest {
    pub(super) fn target(&self) -> String {
        format!(
            "Slot {} · fence {}",
            &self.findings.slot.hex()[..12],
            self.findings.fence
        )
    }

    pub(super) fn fields(&self) -> [(&'static str, String); 9] {
        let f = &self.findings;
        [
            ("Reservation", f.intent.hex()),
            ("Slot", f.slot.hex()),
            ("Reason", f.reason.to_owned()),
            ("Disposition", format!("Unknown → {:?}", f.disposition)),
            ("Observed", f.observed.hex()),
            ("Generation", f.lost.generation.hex()),
            ("Revocation", f.revocation.hex()),
            ("Evidence", f.evidence.hex()),
            ("STOP epoch", f.epoch.to_string()),
        ]
    }

    pub(super) async fn status(&self, b: &Broker, db: &mut Db) -> Result<Decision> {
        let f = &self.findings;
        let (epoch, policy): (u32, String) = sqlx::query_as("SELECT epoch,policy FROM control")
            .fetch_one(&mut *db)
            .await?;
        if epoch != f.epoch {
            return Ok(Decision::Stopped);
        }
        if b.now() >= self.expires {
            return Ok(Decision::Expired);
        }
        if policy != f.policy || b.policy.fingerprint != f.policy {
            return Ok(Decision::Stale);
        }
        let (proposed,closed):(bool,bool)=sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM audit WHERE json_extract(event,'$.kind')='closure_proposed'
                AND json_extract(event,'$.request')=?),
             EXISTS(SELECT 1 FROM audit WHERE json_extract(event,'$.kind')='unknown_closed'
                AND json_extract(event,'$.intent')=?)"
        ).bind(self.digest()?.hex()).bind(f.intent.hex()).fetch_one(db).await?;
        Ok(if closed {
            Decision::Replay
        } else if proposed {
            Decision::Pending
        } else {
            Decision::Denied
        })
    }

    /// Called only on a verified assertion, in the outcome audit transaction.
    pub(super) async fn close(&self, b: &Broker, db: &mut Db) -> Result<Decision> {
        let status = self.status(b, db).await?;
        if status != Decision::Pending {
            return Ok(status);
        }
        let f = &self.findings;
        if b.findings(db, f.intent).await?.as_ref() != Some(f) {
            return Ok(Decision::Denied);
        }
        if b.now() >= self.expires {
            return Ok(Decision::Expired);
        }
        let phase = match f.disposition {
            Phase::Committed => "AttestedCommitted",
            Phase::RolledBack => "AttestedRolledBack",
            _ => return Ok(Decision::Denied),
        };
        let changed = sqlx::query(
            "UPDATE admissions SET active=0 WHERE active=1 AND slot=? AND intent=? AND fence=?",
        )
        .bind(f.slot.hex())
        .bind(f.intent.hex())
        .bind(f.fence)
        .execute(&mut *db)
        .await?;
        if changed.rows_affected() != 1 {
            return Ok(Decision::Conflict);
        }
        let updated = sqlx::query("UPDATE rollouts SET phase=? WHERE intent=? AND phase=?")
            .bind(phase)
            .bind(f.intent.hex())
            .bind(&f.prior)
            .execute(db)
            .await?;
        if updated.rows_affected() != 1 {
            return Err(Error::Storage);
        }
        Ok(Decision::Approved)
    }

    pub(super) async fn event(
        &self,
        b: &Broker,
        db: &mut Db,
        kind: &'static str,
        d: Decision,
    ) -> Result<()> {
        let f = &self.findings;
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *db)
            .await?;
        let mut event = json!({"kind":kind,"request":self.digest()?,"intent":f.intent,
            "at":b.now(),"epoch":epoch,"policy":b.policy.revision,"version":f.grant_version,
            "result":format!("{d:?}")});
        if kind == "unknown_closed" {
            event["actor"] = json!("operator");
            event["reason"] = json!(f.reason);
            event["old"] = json!("Unknown");
            event["last_phase"] = json!(f.prior);
            event["new"] = json!(f.disposition);
            event["slot"] = json!(f.slot);
            event["fence"] = json!(f.fence);
            event["released"] = json!(true);
            event["evidence"] = json!(f.evidence);
            event["observed"] = json!(f.observed);
            event["generation"] = json!(f.lost.generation);
            event["loss"] = json!(f.lost.loss);
            event["revocation"] = json!(f.revocation);
        }
        b.append(db, event).await
    }
}
