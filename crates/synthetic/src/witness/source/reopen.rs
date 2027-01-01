//! Healthy single-writer restart only. The owner retains the latest pin
//! outside the source and ensures the previous writer is gone.
use super::*;
use crate::witness::timing::lag::{Backlog, Continuity};

pub struct SourcePin {
    genesis: Head,
    schema: Digest,
    head: Head,
    pending: Option<Digest>,
    time: Continuity,
}

impl Head {
    pub(super) fn genesis(pins: &Verifier, run: Digest) -> Result<Self, Fault> {
        let link = hash(&("source-genesis-v1", pins.identity()?, EVENT_VERSION, run))
            .map_err(|_| Fault::Encoding)?;
        Ok(Self {
            tip: Cursor::genesis(pins.stream())?.tip,
            tick: 0,
            link,
        })
    }
}

// The caller can add decision tables after source provisioning.
pub(super) async fn schema(db: &mut SqliteConnection) -> Result<Digest, Fault> {
    let ddl: Vec<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL
         AND tbl_name IN ('source_identity','source_events','source_outbox','source_receipts')
         ORDER BY type,name",
    )
    .fetch_all(db)
    .await?;
    hash(&("source-schema-v1", ddl)).map_err(|_| Fault::Encoding)
}

impl Publisher {
    pub fn checkpoint(&self) -> Result<SourcePin, Fault> {
        if let Some(error) = self.blocked.or(self.lag.fault()) {
            return Err(error);
        }
        Ok(SourcePin {
            genesis: self.genesis,
            schema: self.schema,
            head: self.head,
            pending: self.pending,
            time: self.lag.continuity(),
        })
    }

    /// Local timing diagnostic only. No monitor or access decision.
    pub fn backlog(&mut self, now: Sample) -> Result<Backlog, Fault> {
        self.ready(now).inspect_err(|error| self.report(*error))
    }

    /// A lost pin, uncertain clock run or divergent store needs recovery.
    pub async fn reopen(
        db: &SqlitePool,
        pins: &Verifier,
        run: Digest,
        expected: SourcePin,
        now: Sample,
        incident: impl FnOnce(&Fault),
    ) -> Result<Self, Fault> {
        Self::load(db, pins, run, expected, now)
            .await
            .inspect_err(incident)
    }
    async fn load(
        db: &SqlitePool,
        pins: &Verifier,
        run: Digest,
        expected: SourcePin,
        now: Sample,
    ) -> Result<Self, Fault> {
        let genesis = Head::genesis(pins, run)?;
        if genesis != expected.genesis {
            return Err(Fault::Scope);
        }
        let mut publisher = Self {
            genesis,
            head: expected.head,
            schema: expected.schema,
            stream: pins.stream(),
            pending: expected.pending,
            lag: Lag::resume(pins.clone(), expected.time)?,
            blocked: None,
        };
        let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
        if schema(&mut tx).await? != publisher.schema {
            return Err(Fault::Chain);
        }
        let mut rebuilt = publisher.lag.staged();
        publisher
            .verify(&mut tx, |tip, tick| rebuilt.restore_pending(tip, tick))
            .await?;
        publisher.lag = rebuilt;
        publisher.receipt_prefix(&mut tx).await?;
        publisher.ready(now)?;
        if let Some(digest) = publisher.pending {
            let number = publisher
                .position()
                .number
                .checked_add(1)
                .ok_or(Fault::Chain)?;
            let bytes = publisher.outstanding(&mut tx, number, digest).await?;
            // This request may already have been delivered. Even a valid
            // receipt cannot provide fresh time until a new challenge.
            publisher.lag.begin(&bytes, now)?;
        }
        tx.commit().await?;
        Ok(publisher)
    }
}
