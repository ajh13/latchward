//! Validate the two signed transitions before changing any rollout state.
use super::*;
use crate::deployment::Simulation;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

struct Pin<'a> {
    ticket: Admission,
    target: Destination,
    key: &'a [u8],
    admitted: u32,
    now: u32,
    epoch: u32,
}

impl Pin<'_> {
    fn verifies(&self, r: &Signed<Receipt>, started: u32) -> Result<bool> {
        let b = &r.body;
        let a = &self.ticket;
        Ok(b.destination == self.target
            && b.intent == a.intent
            && b.ticket_epoch == a.epoch
            && b.expires == a.expires
            && b.fence == a.fence
            && b.at >= self.admitted
            && b.at <= self.now
            && b.at < a.expires
            && b.sequence > 1
            && b.observed_epoch >= a.epoch
            && b.observed_epoch <= self.epoch
            && b.health
                == hash(&(
                    "health-v1",
                    b.intent,
                    started,
                    b.at,
                    b.phase,
                    b.observed,
                    b.health_checks,
                ))?
            && UnparsedPublicKey::new(&ED25519, self.key)
                .verify(&b.message()?, &r.signature)
                .is_ok())
    }

    fn valid(
        &self,
        plan: &Plan,
        o: &Obligations,
        start: &Signed<Receipt>,
        end: &Signed<Receipt>,
    ) -> Result<bool> {
        let a = &start.body;
        let b = &end.body;
        if a.phase != Phase::Verifying
            || a.start.is_some()
            || a.reason != Reason::Started
            || a.observed_epoch != self.ticket.epoch
            || a.health_checks != 0
            || a.previous_ledger.is_none()
            || a.observed != plan.desired.artifact
            || a.revision != hash(&plan.previous)?
            || a.ledger != hash(&Some((&plan.source.commit, plan.desired.artifact)))?
            || !self.verifies(start, a.at)?
        {
            return Ok(false);
        }
        if b.phase == Phase::Verifying {
            return Ok(b.start.is_none());
        }
        if b.previous_ledger.is_some()
            || b.sequence <= a.sequence
            || b.at < a.at
            || !self.verifies(end, a.at)?
        {
            return Ok(false);
        }
        Ok(match b.phase {
            Phase::Committed => {
                b.reason == Reason::Healthy
                    && b.observed == plan.desired.artifact
                    && b.revision == hash(&plan.desired)?
                    && b.ledger == a.ledger
                    && b.health_checks >= o.health_checks
                    && b.at - a.at >= o.soak_seconds
            }
            Phase::RolledBack => {
                b.reason == Reason::HealthFailed
                    && b.observed == plan.previous.artifact
                    && b.revision == hash(&plan.previous)?
                    && Some(b.ledger) == a.previous_ledger
                    && b.health_checks == 1
            }
            _ => false,
        })
    }
}

fn evidence_id(r: &Signed<Receipt>) -> Result<String> {
    Ok(hash(&(&r.body, &r.signature))?.hex())
}

impl Broker {
    pub(super) async fn accept(&self, i: &Intent, r: &Signed<Receipt>) -> Result<Phase> {
        let id = i.digest()?;
        let mut tx = self.executor_tx(Some(i)).await?;
        let row=sqlx::query(
            "SELECT a.fence,a.slot,r.verifier,r.phase,r.receipt,e.issuer,c.epoch,
             json_extract(v.event,'$.at') AS admitted,
             (SELECT proof FROM signed_history WHERE intent=a.intent AND phase='verifying') AS proof,
             (SELECT json_extract(event,'$.receipt') FROM audit WHERE json_extract(event,'$.intent')=a.intent
              AND json_extract(event,'$.kind')='verifying') AS prior
             FROM admissions a JOIN rollouts r USING(intent) JOIN executor_control e ON e.verifier=r.verifier
             JOIN control c ON c.id=e.id JOIN audit v ON json_extract(v.event,'$.intent')=a.intent
             WHERE a.intent=? AND a.active=1 AND json_extract(v.event,'$.kind')='approved'"
        ).bind(id.hex()).fetch_optional(&mut *tx).await?;
        let Some(row) = row else {
            if Self::same_terminal(&mut tx, id, r).await? {
                tx.commit().await?;
                return Ok(r.body.phase);
            }
            tx.rollback().await?;
            return self.veto(i, Veto::Replay).await;
        };
        let Operation::Deploy(p) = i.operation() else {
            return Err(Error::Input);
        };
        let key: &[u8] = row.try_get("verifier")?;
        let target = Destination::new(
            Digest::parse(row.try_get("issuer")?)?,
            Digest::of(key),
            &p.service,
            &p.environment,
        )?;
        let pin = Pin {
            ticket: Admission {
                intent: id,
                fence: row.try_get("fence")?,
                epoch: i.task().epoch,
                expires: i.binding().expires,
            },
            target,
            key,
            admitted: row.try_get("admitted")?,
            now: self.now(),
            epoch: row.try_get("epoch")?,
        };
        let start = r.body.start.as_deref().unwrap_or(r);
        if !pin.valid(p, &i.binding().obligations, start, r)? {
            tx.rollback().await?;
            return self.veto(i, Veto::Signature).await;
        }
        let prior: &str = row.try_get("phase")?;
        let seen = prior == "verifying";
        let stored: Option<String> = row.try_get("receipt")?;
        if Self::terminal_at(&mut tx, id).await?.is_some()
            || !matches!(prior, "Approved" | "Executing" | "verifying")
            || stored != row.try_get::<Option<String>, _>("prior")?
            || stored != seen.then(|| evidence_id(start)).transpose()?
            || row.try_get::<Option<Vec<u8>>, _>("proof")?
                != seen.then(|| canonical(start)).transpose()?
            || target.slot.hex() != row.try_get::<&str, _>("slot")?
            || !Simulation::committed(&mut tx, id, &target.ticket(&pin.ticket)?).await?
        {
            tx.rollback().await?;
            return self.veto(i, Veto::Evidence).await;
        }
        if !seen {
            self.retain_receipt(&mut tx, i, start, "verifying", prior)
                .await?;
        }
        let phase = r.body.phase;
        if phase != Phase::Verifying {
            let kind = if phase == Phase::Committed {
                "committed"
            } else {
                "rolled_back"
            };
            self.retain_receipt(&mut tx, i, r, kind, "verifying")
                .await?;
            let changed = sqlx::query(
                "UPDATE admissions SET active=0 WHERE intent=? AND active=1 AND slot=? AND fence=?",
            )
            .bind(id.hex())
            .bind(target.slot.hex())
            .bind(pin.ticket.fence)
            .execute(&mut *tx)
            .await?;
            if changed.rows_affected() != 1 {
                return Err(Error::Storage);
            }
        }
        tx.commit().await?;
        Ok(phase)
    }

    async fn same_terminal(db: &mut Db, id: Digest, r: &Signed<Receipt>) -> Result<bool> {
        let (kind, terminal) = match r.body.phase {
            Phase::Committed => ("committed", Terminal::Committed),
            Phase::RolledBack => ("rolled_back", Terminal::RolledBack),
            _ => return Ok(false),
        };
        let digest = hash(&(&r.body, &r.signature))?;
        if Self::terminal_at(db, id).await? != Some((terminal, Some(digest))) {
            return Ok(false);
        }
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM admissions a JOIN rollouts r USING(intent)
             JOIN signed_history h ON h.intent=a.intent AND h.phase=r.phase
             JOIN executor_control e ON e.verifier=r.verifier
             WHERE a.intent=? AND a.active=0 AND r.phase=? AND r.receipt=? AND h.proof=?)",
        )
        .bind(id.hex())
        .bind(kind)
        .bind(digest.hex())
        .bind(canonical(r)?)
        .fetch_one(db)
        .await?)
    }

    async fn retain_receipt(
        &self,
        db: &mut Db,
        i: &Intent,
        r: &Signed<Receipt>,
        kind: &'static str,
        prior: &str,
    ) -> Result<()> {
        let id = i.digest()?.hex();
        let digest = evidence_id(r)?;
        sqlx::query("INSERT INTO signed_history(intent,phase,proof) VALUES(?,?,?) RETURNING 1")
            .bind(&id)
            .bind(kind)
            .bind(canonical(r)?)
            .fetch_one(&mut *db)
            .await?;
        let changed =
            sqlx::query("UPDATE rollouts SET phase=?,receipt=? WHERE intent=? AND phase=?")
                .bind(kind)
                .bind(digest)
                .bind(id)
                .bind(prior)
                .execute(&mut *db)
                .await?;
        if changed.rows_affected() != 1 {
            return Err(Error::Storage);
        }
        self.event(db, Some(i), kind, Decision::Allow).await
    }
}
