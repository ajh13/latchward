//! Local-first pause, executor acknowledgement and fail-closed resume.
use super::*;
use crate::deployment::Simulation;
use aws_lc_rs::signature::{ED25519, KeyPair, UnparsedPublicKey};

pub(super) enum ControlRequest {
    Stop,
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
    pub(crate) async fn control_status(db: &mut Db) -> Result<ControlStatus> {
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
        let bound = sqlx::query("UPDATE executor_control SET target_paused=?,receipt=NULL")
            .bind(pause)
            .execute(&mut *db)
            .await?
            .rows_affected()
            != 0;
        sqlx::query(
            "UPDATE control SET paused=?,epoch=max(epoch,?,coalesce((SELECT acknowledged FROM executor_control),0))+1"
        )
            .bind(pause || bound)
            .bind(floor)
            .execute(db)
            .await?;
        Ok(if bound {
            Decision::Pending
        } else {
            Decision::Allow
        })
    }
}

impl Simulation {
    /// Fixture delivery step. Loss of either commit never opens the broker.
    pub async fn sync_control(&mut self, b: &Broker) -> Result<()> {
        let mut tx = b.begin().await?;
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
        let response = self.controller.fence(&Signed { body, signature }).await;
        let mut tx = b.begin().await?;
        let mut accepted = false;
        if let Ok(r) = response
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
        sqlx::query("UPDATE control SET paused=?")
            .bind(paused)
            .execute(&mut *tx)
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
