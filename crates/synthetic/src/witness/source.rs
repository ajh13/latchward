//! Single-writer synthetic publication. The publisher owns the writer
//! and stages a trusted fixture decision in the same transaction. No external access while it is held.
mod outbox;
mod receipts;
mod reopen;
use super::{
    EVENT_VERSION, Event, Fault, MAX_EVENT_BYTES,
    batch::{Cursor, Row, Stream, Tip},
    store::Verifier,
    timing::{Age, Credit, HEARTBEAT_SECONDS, Sample, lag::Lag},
};
use latchward_core::{Digest, hash};
pub use reopen::SourcePin;
use sqlx::{Connection, SqliteConnection, SqlitePool};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Head {
    tip: Tip,
    tick: u64,
    link: Digest,
}
impl Head {
    fn extend(self, stream: Stream, event: Event, tick: u64) -> Result<Self, Fault> {
        if tick < self.tick {
            return Err(Fault::Clock);
        }
        let tip = Row::link(stream, self.tip, event)?.tip();
        let link = hash(&("source-link-v1", self.link, tip, tick)).map_err(|_| Fault::Encoding)?;
        Ok(Self { tip, tick, link })
    }
}
pub struct Publisher {
    stream: Stream,
    genesis: Head,
    schema: Digest,
    head: Head,
    lag: Lag,
    blocked: Option<Fault>,
    pending: Option<Digest>,
}
impl Publisher {
    pub(super) fn identity(&self) -> Result<Digest, Fault> {
        self.lag.pins().identity()
    }
    /// Fresh fixtures only. The provisioned reader and writer share the
    /// strict v1 codec. Each independent monotonic clock run has a new ID.
    pub async fn create(db: &SqlitePool, pins: &Verifier, run: Digest) -> Result<Self, Fault> {
        let stream = pins.stream();
        let lag = Lag::new(pins.clone())?;
        let genesis = Head::genesis(pins, run)?;
        let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
        if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM sqlite_schema)")
            .fetch_one(&mut *tx)
            .await?
        {
            return Err(Fault::Storage);
        }
        sqlx::raw_sql(include_str!("source/schema.sql"))
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO source_identity VALUES(1,?) RETURNING 1")
            .bind(genesis.link.hex())
            .fetch_one(&mut *tx)
            .await?;
        let schema = reopen::schema(&mut tx).await?;
        tx.commit().await?;
        Ok(Self {
            stream,
            schema,
            head: genesis,
            lag,
            blocked: None,
            pending: None,
            genesis,
        })
    }
    pub fn tip(&self) -> Tip {
        self.head.tip
    }

    /// Delay in seconds before the next batch or challenge is due.
    /// This reports work only. A retry deadline still takes precedence.
    pub fn delivery_in(&mut self, now: Sample) -> Result<u64, Fault> {
        self.backlog(now)?;
        if self.pending.is_some() || self.tip() != self.position().tip {
            return Ok(0);
        }
        Ok(match self.lag.checkpoint_age(now)? {
            Age::Current(age) => HEARTBEAT_SECONDS.saturating_sub(age),
            Age::Missing | Age::HeartbeatDue(_) | Age::Stale => 0,
        })
    }

    /// Only trusted fixture decision DML belongs in the callback.
    /// The publisher advances only after SQLite confirms the commit.
    pub async fn commit(
        &mut self,
        db: &mut SqliteConnection,
        events: &[Event],
        tick: u64,
        decide: impl AsyncFnOnce(&mut SqliteConnection) -> Result<(), Fault>,
        incident: impl FnOnce(&Fault),
    ) -> Result<Tip, Fault> {
        let (next, tips) = self
            .publish(db, events, tick, decide)
            .await
            .inspect_err(incident)?;
        for tip in tips {
            self.lag.published(tip, tick);
        }
        self.head = next;
        Ok(next.tip)
    }
    async fn publish(
        &self,
        db: &mut SqliteConnection,
        events: &[Event],
        tick: u64,
        decide: impl AsyncFnOnce(&mut SqliteConnection) -> Result<(), Fault>,
    ) -> Result<(Head, Vec<Tip>), Fault> {
        if events.is_empty() {
            return Err(Fault::Schema);
        }
        // RELEASE of a nested savepoint is not a durable commit.
        if db.is_in_transaction() {
            return Err(Fault::Storage);
        }
        let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
        self.verify(&mut tx, |_, _| {}).await?;
        decide(&mut tx).await?;
        let mut tips = Vec::with_capacity(events.len());
        let mut next = self.head;
        for event in events {
            next = next.extend(self.stream, event.clone(), tick)?;
            tips.push(next.tip);
            let inserted =
                sqlx::query("INSERT INTO source_events(seq,body,tick,head,link) VALUES(?,?,?,?,?)")
                    .bind(next.tip.sequence)
                    .bind(event.encode()?)
                    .bind(i64::try_from(tick).map_err(|_| Fault::Clock)?)
                    .bind(next.tip.head.hex())
                    .bind(next.link.hex())
                    .execute(&mut *tx)
                    .await?;
            if inserted.rows_affected() != 1 {
                return Err(Fault::Storage);
            }
        }
        tx.commit().await?;
        Ok((next, tips))
    }

    // The fixture deliberately replays the prefix before extending it.
    // Never skip an unreadable event or infer a new head from this file.
    async fn verify(
        &self,
        db: &mut SqliteConnection,
        mut observe: impl FnMut(Tip, u64),
    ) -> Result<(), Fault> {
        let pin: String = sqlx::query_scalar("SELECT pin FROM source_identity WHERE slot=1")
            .fetch_one(&mut *db)
            .await?;
        if pin != self.genesis.link.hex() {
            return Err(Fault::Scope);
        }
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM source_events")
            .fetch_one(&mut *db)
            .await?;
        if total != i64::from(self.head.tip.sequence) {
            return Err(Fault::Chain);
        }
        let mut prior = self.genesis;
        for seq in 1..=self.head.tip.sequence {
            let (body, tick, head, link): (Vec<u8>, i64, String, String) = sqlx::query_as(
                "SELECT body,tick,head,link FROM source_events WHERE seq=? AND length(body)<=?",
            )
            .bind(seq)
            .bind(MAX_EVENT_BYTES as i64)
            .fetch_optional(&mut *db)
            .await?
            .ok_or(Fault::Chain)?;
            prior = prior.extend(
                self.stream,
                Event::decode(&body)?,
                u64::try_from(tick).map_err(|_| Fault::Clock)?,
            )?;
            observe(prior.tip, prior.tick);
            if head != prior.tip.head.hex() || link != prior.link.hex() {
                return Err(Fault::Chain);
            }
        }
        if prior != self.head {
            return Err(Fault::Chain);
        }
        Ok(())
    }
}
