//! One pending request per provisioned stream, including idle heartbeats.
//! No witness or monitor calls while holding the source writer.
use super::*;
use crate::witness::batch::{Batch, MAX_BYTES, MAX_ROWS};

impl Publisher {
    /// The worker supplies a fresh challenge for a new request. While a
    /// request is outstanding the original challenge and range always win.
    pub async fn prepare(
        &mut self,
        db: &SqlitePool,
        challenge: Digest,
        now: Sample,
        incident: impl FnOnce(&Fault),
    ) -> Result<Vec<u8>, Fault> {
        self.sendable(db, challenge, now)
            .await
            .inspect_err(|error| {
                self.report(*error);
                incident(error);
            })
    }
    async fn sendable(
        &mut self,
        db: &SqlitePool,
        challenge: Digest,
        now: Sample,
    ) -> Result<Vec<u8>, Fault> {
        self.ready(now)?;
        let bytes = self.stage(db, challenge).await?;
        self.pending = Some(Digest::of(&bytes));
        self.lag.begin(&bytes, now)?;
        Ok(bytes)
    }

    async fn stage(&self, db: &SqlitePool, challenge: Digest) -> Result<Vec<u8>, Fault> {
        let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
        self.delivery_prefix(&mut tx).await?;
        let number = self.position().number.checked_add(1).ok_or(Fault::Chain)?;
        let bytes = if let Some(digest) = self.pending {
            self.outstanding(&mut tx, number, digest).await?
        } else {
            if sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM source_outbox WHERE challenge=?)",
            )
            .bind(challenge.hex())
            .fetch_one(&mut *tx)
            .await?
            {
                return Err(Fault::Replay);
            }
            let bytes = self.range(&mut tx, challenge).await?;
            sqlx::query("INSERT INTO source_outbox(number,challenge,digest,request) VALUES(?,?,?,?) RETURNING 1")
                .bind(number).bind(challenge.hex()).bind(Digest::of(&bytes).hex()).bind(&bytes)
                .fetch_one(&mut *tx).await?;
            bytes
        };
        tx.commit().await?;
        Ok(bytes)
    }

    pub(super) async fn outstanding(
        &self,
        db: &mut SqliteConnection,
        number: u32,
        digest: Digest,
    ) -> Result<Vec<u8>, Fault> {
        let (challenge,bytes): (String, Vec<u8>) = sqlx::query_as(
            "SELECT challenge,request FROM source_outbox WHERE number=? AND digest=? AND length(request)<=?",
        )
        .bind(number).bind(digest.hex()).bind(MAX_BYTES as i64)
        .fetch_optional(&mut *db).await?.ok_or(Fault::Chain)?;
        if Digest::of(&bytes) != digest {
            return Err(Fault::Chain);
        }
        let manifest = Batch::decode(&bytes, self.stream, self.position())?.manifest();
        if manifest.challenge.hex() != challenge {
            return Err(Fault::Chain);
        }
        Ok(bytes)
    }

    async fn range(&self, db: &mut SqliteConnection, challenge: Digest) -> Result<Vec<u8>, Fault> {
        // The same transaction has verified every source row against
        // the independent head. Link the next contiguous prefix only.
        let events: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT body FROM source_events WHERE seq>? ORDER BY seq LIMIT ?")
                .bind(self.position().tip.sequence)
                .bind(MAX_ROWS as i64)
                .fetch_all(&mut *db)
                .await?;
        let mut rows = Vec::with_capacity(events.len());
        let mut tip = self.position().tip;
        for bytes in events {
            let row = Row::link(self.stream, tip, Event::decode(&bytes)?)?;
            tip = row.tip();
            rows.push(row);
        }
        loop {
            match Batch::new(self.stream, self.position(), challenge, rows.clone()) {
                Err(Fault::Size) if rows.len() > 1 => rows.truncate(rows.len() / 2),
                result => return result?.encode(),
            }
        }
    }
}
