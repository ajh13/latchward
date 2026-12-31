//! Local-first pause, executor acknowledgement and fail-closed resume.
use super::*;
use crate::deployment::Simulation;
use aws_lc_rs::signature::{ED25519, KeyPair, UnparsedPublicKey};

pub(super) enum ControlRequest {
    Stop,
    ExecutorLoss,
    Resume,
    Restore { retained_epoch: u32 },
}

#[derive(serde::Serialize)]
pub(crate) enum ControlStatus {
    Running,
    #[serde(rename = "Broker paused")]
    Local,
    #[serde(rename = "STOP requested")]
    Requested,
    #[serde(rename = "STOP effective")]
    Effective,
    #[serde(rename = "Resume requested")]
    Resuming,
}

fn verified(body: EpochFence, key: &[u8], signature: &[u8]) -> Result<bool> {
    Ok(UnparsedPublicKey::new(&ED25519, key)
        .verify(&canonical(&("epoch-receipt-v1", body))?, signature)
        .is_ok())
}

impl Broker {
    // A restored control row may predate the verified audit suffix.
    // Require the latest transition to agree with both local pins.
    async fn executor_lost(db: &mut Db) -> Result<bool> {
        let transition: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT json_extract(event,'$.kind'),json_extract(event,'$.successor')
             FROM audit WHERE json_extract(event,'$.kind') IN ('executor_lost','executor_replaced')
             ORDER BY seq DESC LIMIT 1",
        )
        .fetch_optional(&mut *db)
        .await?;
        let Some((kind, next)) = transition else {
            return Ok(false);
        };
        if kind != "executor_replaced" {
            return Ok(true);
        }
        let pins: Option<(String, Vec<u8>)> =
            sqlx::query_as("SELECT issuer,verifier FROM executor_control")
                .fetch_optional(db)
                .await?;
        let Some((issuer, key)) = pins else {
            return Ok(true);
        };
        Ok(Some(generation(Digest::parse(&issuer)?, &key)?.hex()) != next)
    }

    pub(super) async fn executor_tx(
        &self,
        i: Option<&Intent>,
    ) -> Result<Transaction<'static, Sqlite>> {
        let mut tx = self.begin().await?;
        if Self::executor_lost(&mut tx).await? {
            self.event(&mut tx, i, "executor_quarantined", Decision::Denied)
                .await?;
            tx.commit().await?;
            return Err(Error::Refused(Decision::Denied));
        }
        Ok(tx)
    }

    /// Trusted synthetic incident input only. No revocation, replacement or slot release.
    pub async fn record_executor_loss(&self, expected: Digest, evidence: Digest) -> Result<()> {
        let mut tx = self.executor_tx(None).await?;
        let pair: Option<(String, Vec<u8>)> =
            sqlx::query_as("SELECT issuer,verifier FROM executor_control WHERE id=1")
                .fetch_optional(&mut *tx)
                .await?;
        let bound = pair
            .map(|(issuer, key)| generation(Digest::parse(&issuer)?, &key))
            .transpose()?;
        if bound != Some(expected) {
            self.event(&mut tx, None, "loss_rejected", Decision::Denied)
                .await?;
            tx.commit().await?;
            return Err(Error::Refused(Decision::Denied));
        }
        Self::request_control(&mut tx, ControlRequest::ExecutorLoss).await?;
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        self.append(
            &mut tx,
            serde_json::json!({
                "kind":"executor_lost", "generation":expected, "evidence":evidence,
                "epoch":epoch, "policy":self.policy.revision, "result":"Unknown", "at":self.now()
            }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn control_status(db: &mut Db) -> Result<ControlStatus> {
        if Self::executor_lost(db).await? {
            return Ok(ControlStatus::Requested);
        }
        let row = sqlx::query(
            "SELECT paused,epoch,target_paused,acknowledged,issuer,verifier,receipt,
             EXISTS(SELECT 1 FROM rollouts) AS history
             FROM control LEFT JOIN executor_control USING(id)",
        )
        .fetch_one(db)
        .await?;
        let target = row.try_get::<Option<bool>, _>("target_paused")?;
        if !row.try_get::<bool, _>("paused")? {
            return Ok(if target == Some(true) {
                ControlStatus::Requested
            } else {
                ControlStatus::Running
            });
        }
        match target {
            None if !row.try_get::<bool, _>("history")? => return Ok(ControlStatus::Local),
            None => return Ok(ControlStatus::Requested),
            Some(false) => return Ok(ControlStatus::Resuming),
            Some(true) => {}
        }
        let epoch = row.try_get("epoch")?;
        let key: Vec<u8> = row.try_get("verifier")?;
        let body = EpochFence {
            broker: Digest::parse(row.try_get("issuer")?)?,
            executor: Digest::of(&key),
            epoch,
            paused: true,
        };
        if row.try_get::<u32, _>("acknowledged")? == epoch
            && let Some(signature) = row.try_get::<Option<Vec<u8>>, _>("receipt")?
            && verified(body, &key, &signature)?
        {
            return Ok(ControlStatus::Effective);
        }
        Ok(ControlStatus::Requested)
    }

    pub(super) async fn request_control(db: &mut Db, request: ControlRequest) -> Result<Decision> {
        let (pause, floor) = match request {
            // Restore must advance even if the restored snapshot looked stopped.
            ControlRequest::Restore { retained_epoch } => (true, retained_epoch),
            // Invalidate even an effective ack or outstanding resume for the lost identity.
            ControlRequest::ExecutorLoss => (true, 0),
            ControlRequest::Stop => {
                if matches!(Self::control_status(db).await?, ControlStatus::Effective) {
                    return Ok(Decision::Allow);
                }
                (true, 0)
            }
            ControlRequest::Resume => {
                if !matches!(
                    Self::control_status(db).await?,
                    ControlStatus::Effective | ControlStatus::Local
                ) {
                    return Ok(Decision::Stopped);
                }
                (false, 0)
            }
        };
        // A skipped update does not prove that no executor is enrolled.
        let bound: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM executor_control WHERE id=1)")
                .fetch_one(&mut *db)
                .await?;
        if bound {
            sqlx::query(
                "UPDATE executor_control SET target_paused=?,receipt=NULL WHERE id=1 RETURNING 1",
            )
            .bind(pause)
            .fetch_one(&mut *db)
            .await?;
        }
        sqlx::query(
            "UPDATE control SET paused=?,epoch=max(epoch,?,coalesce((SELECT acknowledged FROM executor_control),0))+1 WHERE id=1 RETURNING 1"
        )
            .bind(pause || bound)
            .bind(floor)
            .fetch_one(db)
            .await?;
        Ok(if bound {
            Decision::Pending
        } else {
            Decision::Allow
        })
    }
}

fn generation(issuer: Digest, verifier: &[u8]) -> Result<Digest> {
    Ok(latchward_synthetic::generation(issuer, verifier)?)
}

pub(super) struct Handoff {
    key: Vec<u8>,
    command: Signed<EpochFence>,
}

impl Simulation {
    pub fn generation(&self) -> Result<Digest> {
        generation(
            Digest::of(self.issuer.public_key().as_ref()),
            &self.controller.verifier(),
        )
    }

    pub(super) async fn bound_tx(
        &self,
        b: &Broker,
        i: Option<&Intent>,
    ) -> Result<Transaction<'static, Sqlite>> {
        let mut tx = b.executor_tx(i).await?;
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM executor_control WHERE issuer=? AND verifier=?)",
        )
        .bind(Digest::of(self.issuer.public_key().as_ref()).hex())
        .bind(self.controller.verifier())
        .fetch_one(&mut *tx)
        .await?;
        if !current {
            b.event(&mut tx, i, "generation_rejected", Decision::Denied)
                .await?;
            tx.commit().await?;
            return Err(Error::Refused(Decision::Denied));
        }
        Ok(tx)
    }

    /// Fixture delivery step. Loss of either commit never opens the broker.
    pub async fn sync_control(&mut self, b: &Broker) -> Result<()> {
        let pending = self.prepare_control(b).await?;
        self.deliver_control(b, pending).await
    }

    pub(super) async fn prepare_control(&self, b: &Broker) -> Result<Handoff> {
        let mut tx = self.bound_tx(b, None).await?;
        let (epoch, paused, key): (u32, bool, Vec<u8>) = sqlx::query_as(
            "SELECT epoch,target_paused,verifier FROM control JOIN executor_control USING(id)",
        )
        .fetch_one(&mut *tx)
        .await?;
        let body = EpochFence {
            broker: Digest::of(self.issuer.public_key().as_ref()),
            executor: Digest::of(&key),
            epoch,
            paused,
        };
        b.event(&mut tx, None, "epoch_handoff", Decision::Pending)
            .await?;
        tx.commit().await?;
        let signature = self
            .issuer
            .try_sign(&canonical(&("epoch-request-v1", body))?)
            .map_err(|_| Error::Input)?
            .as_ref()
            .to_vec();
        Ok(Handoff {
            key,
            command: Signed { body, signature },
        })
    }

    pub(super) async fn deliver_control(&mut self, b: &Broker, pending: Handoff) -> Result<()> {
        let Handoff { key, command } = pending;
        let body = command.body;
        let EpochFence { epoch, paused, .. } = body;
        // Audit and signing are complete. Serialize the bounded local fence
        // with loss and STOP through ack commit. Never hold this across RPC.
        let mut tx = self.bound_tx(b, None).await?;
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM control JOIN executor_control USING(id)
             WHERE epoch=? AND target_paused=? AND issuer=? AND verifier=?)",
        )
        .bind(epoch)
        .bind(paused)
        .bind(body.broker.hex())
        .bind(&key)
        .fetch_one(&mut *tx)
        .await?;
        let mut accepted = false;
        if current
            && let Ok(r) = self.controller.fence(&command).await
            && r.body == body
            && verified(body, &key, &r.signature)?
        {
            accepted = sqlx::query(
                "UPDATE executor_control SET acknowledged=?, receipt=? WHERE verifier=?
                 AND target_paused=? AND issuer=? AND ?=(SELECT epoch FROM control)",
            )
            .bind(epoch)
            .bind(&r.signature)
            .bind(&key)
            .bind(paused)
            .bind(body.broker.hex())
            .bind(epoch)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1;
        }
        if !accepted {
            b.event(&mut tx, None, "epoch_rejected", Decision::Denied)
                .await?;
            tx.commit().await?;
            return Err(Error::Refused(Decision::Denied));
        }
        sqlx::query("UPDATE control SET paused=? WHERE id=1 RETURNING 1")
            .bind(paused)
            .fetch_one(&mut *tx)
            .await?;
        let kind = if paused {
            "stop_effective"
        } else {
            "resume_effective"
        };
        b.event(&mut tx, None, kind, Decision::Allow).await?;
        tx.commit().await?;
        Ok(())
    }
}
