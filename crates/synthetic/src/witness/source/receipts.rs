use super::*;
use crate::witness::batch::MAX_BYTES;

impl Publisher {
    /// Last committed position, even during quarantine. No access authority.
    pub fn position(&self) -> Cursor {
        self.lag.position()
    }

    pub(super) fn ready(
        &mut self,
        now: Sample,
    ) -> Result<crate::witness::timing::lag::Backlog, Fault> {
        if let Some(error) = self.blocked.or(self.lag.fault()) {
            return Err(error);
        }
        if now.tick < self.head.tick {
            return Err(Fault::Clock);
        }
        self.lag.status(now)
    }
    pub(super) fn report(&mut self, fault: Fault) {
        if fault != Fault::Storage {
            self.blocked.get_or_insert(fault);
        }
    }

    // Recheck prior receipts against the independent cursor and their
    // original canonical requests. No progress is inferred from storage.
    pub(super) async fn delivery_prefix(&self, db: &mut SqliteConnection) -> Result<(), Fault> {
        self.verify(db, |_, _| {}).await?;
        self.receipt_prefix(db).await.map(|_| ())
    }

    pub(super) async fn receipt_prefix(
        &self,
        db: &mut SqliteConnection,
    ) -> Result<Option<(Cursor, Vec<u8>)>, Fault> {
        let (requests, proofs): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM source_outbox),count(*) FROM source_receipts",
        )
        .fetch_one(&mut *db)
        .await?;
        if proofs != i64::from(self.position().number)
            || requests != proofs + i64::from(self.pending.is_some())
        {
            return Err(Fault::Chain);
        }
        let mut last = None;
        let mut prior = Cursor::genesis(self.stream)?;
        for number in 1..=self.position().number {
            let (request, proof, digest, challenge): (Vec<u8>, Vec<u8>, String, String) = sqlx::query_as(
                "SELECT request,proof,digest,challenge FROM source_outbox JOIN source_receipts USING(number)
                 WHERE number=? AND length(request)<=? AND length(proof)<=?"
            ).bind(number).bind(MAX_BYTES as i64).bind(MAX_EVENT_BYTES as i64)
            .fetch_optional(&mut *db).await?.ok_or(Fault::Chain)?;
            let (verified, manifest) = self.lag.pins().checked(prior, &request, &proof)?;
            if digest != Digest::of(&request).hex() || challenge != manifest.challenge.hex() {
                return Err(Fault::Chain);
            }
            last = Some((prior, request));
            prior = verified.cursor();
        }
        if prior != self.position() {
            return Err(Fault::Chain);
        }
        Ok(last)
    }

    pub async fn acknowledge(
        &mut self,
        db: &SqlitePool,
        proof: &[u8],
        now: Sample,
        incident: impl FnOnce(&Fault),
    ) -> Result<Credit, Fault> {
        let (next, credit) = self.advance(db, proof, now).await.inspect_err(|error| {
            self.report(*error);
            incident(error);
        })?;
        self.lag = next;
        if credit != Credit::Duplicate {
            self.pending = None;
        }
        Ok(credit)
    }

    async fn advance(
        &mut self,
        db: &SqlitePool,
        proof: &[u8],
        now: Sample,
    ) -> Result<(Lag, Credit), Fault> {
        self.ready(now)?;
        let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
        self.verify(&mut tx, |_, _| {}).await?;
        let last = self.receipt_prefix(&mut tx).await?;
        if proof.len() > MAX_EVENT_BYTES {
            return Err(Fault::Size);
        }
        if let Some((before, request)) = last {
            let reported = Digest::of(proof);
            let retained = self.position().checkpoint;
            if reported == retained {
                // Validate but never consume or re-time a later request.
                if let Some(digest) = self.pending {
                    let number = self.position().number.checked_add(1).ok_or(Fault::Chain)?;
                    self.outstanding(&mut tx, number, digest).await?;
                }
                tx.commit().await?;
                return Ok((self.lag.staged(), Credit::Duplicate));
            }
            if reported != retained && self.lag.pins().verify(before, &request, proof).is_ok() {
                return Err(Fault::Conflict { reported, retained });
            }
        }
        // A reply offered for a newer outstanding request must match it.
        let digest = self.pending.ok_or(Fault::Replay)?;
        let number = self.position().number.checked_add(1).ok_or(Fault::Chain)?;
        let bytes = self.outstanding(&mut tx, number, digest).await?;
        let mut next = self.lag.staged();
        let credit = next.confirm(&bytes, proof, now)?;
        if next.position().number != number || next.position().checkpoint != Digest::of(proof) {
            return Err(Fault::Chain);
        }
        sqlx::query("INSERT INTO source_receipts(number,proof) VALUES(?,?) RETURNING 1")
            .bind(number)
            .bind(proof)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok((next, credit))
    }
}

impl Publisher {
    pub(in crate::witness) async fn check_delivery(&self, db: &SqlitePool) -> Result<(), Fault> {
        let mut tx = db.begin().await?;
        self.delivery_prefix(&mut tx).await?;
        if reopen::schema(&mut tx).await? != self.schema || self.pending.is_some() {
            return Err(Fault::Chain);
        }
        tx.commit().await?;
        Ok(())
    }

    pub(in crate::witness) async fn last_confirmation(
        &self,
        db: &SqlitePool,
    ) -> Result<(Vec<u8>, Vec<u8>), Fault> {
        if self.pending.is_some() {
            return Err(Fault::Chain);
        }
        let mut tx = db.begin().await?;
        self.verify(&mut tx, |_, _| {}).await?;
        let (_, request) = self.receipt_prefix(&mut tx).await?.ok_or(Fault::Chain)?;
        let proof: Vec<u8> = sqlx::query_scalar("SELECT proof FROM source_receipts WHERE number=?")
            .bind(self.position().number)
            .fetch_one(&mut *tx)
            .await?;
        if Digest::of(&proof) != self.position().checkpoint {
            return Err(Fault::Chain);
        }
        tx.commit().await?;
        Ok((request, proof))
    }
}
