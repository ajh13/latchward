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
