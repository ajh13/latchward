//! Owner-only healthy restart with independent pins. No file creation,
//! suffix repair, cursor discovery or quarantine exit.
use super::*;
use latchward_core::hash;

pub(super) async fn schema(db: &mut SqliteConnection) -> Result<Digest, Fault> {
    let ddl: Vec<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY type,name",
    )
    .fetch_all(db)
    .await?;
    hash(&("witness-ddl-v1", ddl)).map_err(|_| Fault::Encoding)
}

impl Verifier {
    pub(in crate::witness) fn identity(&self) -> Result<Digest, Fault> {
        hash(&(
            "witness-identity-v1",
            self.stream,
            self.witness,
            &self.public,
            self.schema,
        ))
        .map_err(|_| Fault::Encoding)
    }

    /// Fixture owner retains the expected head independently. Report
    /// failures outside the suspect database before returning the error.
    pub async fn reopen(
        &self,
        path: &Path,
        expected: Cursor,
        signer: Ed25519KeyPair,
        clock: impl Fn() -> u32 + Send + Sync + 'static,
        incident: impl FnOnce(&Fault),
    ) -> Result<AppendOnly, Fault> {
        let (pool, last) = self
            .load(path, expected, &signer)
            .await
            .inspect_err(incident)?;
        Ok(AppendOnly {
            pool,
            signer,
            pins: self.clone(),
            last,
            clock: Box::new(clock),
        })
    }

    async fn load(
        &self,
        path: &Path,
        expected: Cursor,
        signer: &Ed25519KeyPair,
    ) -> Result<(SqlitePool, Verified), Fault> {
        if signer.public_key().as_ref() != self.public {
            return Err(Fault::Scope);
        }
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(false)
                .synchronous(SqliteSynchronous::Full),
        )
        .await?;
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        if schema(&mut tx).await? != self.schema {
            return Err(Fault::Chain);
        }
        let identity: Vec<u8> = sqlx::query_scalar("SELECT identity FROM provision WHERE slot=1")
            .fetch_one(&mut *tx)
            .await?;
        if identity != self.identity()?.bytes() {
            return Err(Fault::Scope);
        }
        let last = self.replay(&mut tx, expected).await?;
        tx.commit().await?;
        Ok((pool, last))
    }

    async fn replay(&self, db: &mut SqliteConnection, expected: Cursor) -> Result<Verified, Fault> {
        let (total, appends, continuous): (i64, i64, bool) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM custody),count(*) FILTER(WHERE result='Appended'),
             count(*)=0 OR (min(seq)=1 AND max(seq)=count(*)) FROM ingress",
        )
        .fetch_one(&mut *db)
        .await?;
        if total != i64::from(expected.number) || total != appends || !continuous {
            return Err(Fault::Chain);
        }
        let mut last = Verified {
            cursor: Cursor::genesis(self.stream)?,
            at: 0,
        };
        let mut prior_seq = 0;
        for number in 1..=expected.number {
            let (request, proof, digest, challenge, at, seq): (
                Vec<u8>,
                Vec<u8>,
                String,
                String,
                u32,
                i64,
            ) = sqlx::query_as(
                "SELECT request,receipt,digest,challenge,at,seq FROM custody
                 JOIN ingress ON batch=digest AND result='Appended' WHERE number=?
                 AND length(request)<=? AND length(receipt)<=?",
            )
            .bind(number)
            .bind(MAX_BYTES as i64)
            .bind(super::super::MAX_EVENT_BYTES as i64)
            .fetch_optional(&mut *db)
            .await?
            .ok_or(Fault::Chain)?;
            let (next, batch) = self.checked(last.cursor, &request, &proof)?;
            if digest != Digest::of(&request).hex()
                || challenge != batch.challenge.hex()
                || next.at != at
                || next.at < last.at
                || seq <= prior_seq
            {
                return Err(Fault::Chain);
            }
            last = next;
            prior_seq = seq;
        }
        if last.cursor != expected {
            return Err(Fault::Chain);
        }
        Ok(last)
    }
}
