//! Independent, single-writer transport log. No write to the source stream.
mod replay;
use super::{Alert, Comparison, Monitor, Verifier};
use crate::witness::{
    Fault,
    batch::{Batch, Cursor, MAX_BYTES},
};
use latchward_core::{Digest, canonical, hash};
pub use replay::Evidence;
use serde::Serialize;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteSynchronous},
};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Head {
    position: u32,
    link: Digest,
}
impl Head {
    pub fn position(self) -> u32 {
        self.position
    }
    fn genesis(pins: &Verifier) -> Result<Self, Fault> {
        let link =
            hash(&("transport-genesis-v1", pins.identity()?)).map_err(|_| Fault::Encoding)?;
        Ok(Self { position: 0, link })
    }
    fn next(self, record: &[u8]) -> Result<Self, Fault> {
        let position = self.position.checked_add(1).ok_or(Fault::Chain)?;
        let link = hash(&("transport-link-v1", self, position, Digest::of(record)))
            .map_err(|_| Fault::Encoding)?;
        Ok(Self { position, link })
    }
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
enum Record {
    Attempt(Digest),
    Failure(Digest),
    Confirmed {
        batch: Digest,
        receipt: Vec<u8>,
    },
    Duplicate(Digest),
    Alarm {
        batch: Option<Digest>,
        reason: Alert,
        conflict: Option<(Digest, Digest)>,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pending {
    Idle,
    Sending(Digest),
    Retry(Digest),
}
pub struct Recording {
    monitor: Monitor,
    pool: SqlitePool,
    head: Head,
    pending: Pending,
    blocked: Option<Alert>,
}

impl Monitor {
    /// Start recording at provision, never from a partial comparison history.
    pub async fn record(self, path: &Path) -> Result<Recording, Fault> {
        if self.alarm.is_some() || self.matched.is_some() {
            return Err(Fault::Chain);
        }
        // The owner keeps the submission handle private until provisioning
        // finishes. Even a rejected earlier attempt leaves ingress.
        if sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM ingress) OR EXISTS(SELECT 1 FROM custody)",
        )
        .fetch_one(&self.feed)
        .await?
        {
            return Err(Fault::Chain);
        }
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(true)
                .synchronous(SqliteSynchronous::Full),
        )
        .await?;
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM sqlite_schema)")
            .fetch_one(&mut *tx)
            .await?
        {
            return Err(Fault::Storage);
        }
        sqlx::raw_sql(include_str!("history.sql"))
            .execute(&mut *tx)
            .await?;
        let head = Head::genesis(&self.pins)?;
        tx.commit().await?;
        Ok(Recording {
            monitor: self,
            pool,
            head,
            pending: Pending::Idle,
            blocked: None,
        })
    }
}
impl Recording {
    pub(in crate::witness) fn identity(&self) -> Result<Digest, Fault> {
        self.monitor.pins.identity()
    }
    pub fn head(&self) -> Head {
        self.head
    }
    pub fn cursor(&self) -> Result<Cursor, Alert> {
        match self.blocked {
            Some(a) => Err(a),
            None => Ok(self.monitor.last_good()),
        }
    }
    pub async fn attempt(&mut self, request: &[u8]) -> Result<(), Alert> {
        let prior = self.cursor()?;
        if Batch::decode(request, self.monitor.pins.stream(), prior).is_err() {
            return self.reject(Alert::Invalid).await;
        }
        let batch = Digest::of(request);
        match self.pending {
            Pending::Idle => {}
            Pending::Retry(id) if batch == id => {}
            _ => return self.reject(Alert::Invalid).await,
        }
        self.save(Record::Attempt(batch)).await?;
        self.pending = Pending::Sending(batch);
        Ok(())
    }
    pub async fn failed(&mut self) -> Result<(), Alert> {
        self.cursor()?;
        let Pending::Sending(batch) = self.pending else {
            return self.reject(Alert::Invalid).await;
        };
        self.save(Record::Failure(batch)).await?;
        self.pending = Pending::Retry(batch);
        Ok(())
    }
    pub async fn confirm(
        &mut self,
        request: &[u8],
        proof: Option<&[u8]>,
    ) -> Result<Comparison, Alert> {
        self.cursor()?;
        if request.len() > MAX_BYTES {
            return self.reject(Alert::Invalid).await;
        }
        let batch = Digest::of(request);
        match self.pending {
            Pending::Sending(id) if batch == id => {}
            Pending::Idle
                if self
                    .monitor
                    .matched
                    .as_ref()
                    .is_some_and(|m| m.request == batch) => {}
            _ => return self.reject(Alert::Invalid).await,
        }
        // Cancellation at either await leaves an explicit evidence gap.
        self.blocked = Some(Alert::Offline);
        let compared = match self.monitor.compare(request, proof).await {
            Ok(result) => result,
            Err(a) => return self.reject(a).await,
        };
        let record = match (&compared, &self.monitor.matched) {
            (Comparison::Advanced, Some(m)) => Record::Confirmed {
                batch,
                receipt: m.proof.clone(),
            },
            (Comparison::Duplicate, _) => Record::Duplicate(batch),
            _ => return self.reject(Alert::Invalid).await,
        };
        self.save(record).await?;
        self.pending = Pending::Idle;
        Ok(compared)
    }
    async fn reject<T>(&mut self, reason: Alert) -> Result<T, Alert> {
        let batch = match self.pending {
            Pending::Idle => None,
            Pending::Sending(id) | Pending::Retry(id) => Some(id),
        };
        self.save(Record::Alarm {
            batch,
            reason,
            conflict: self.monitor.conflict(),
        })
        .await?;
        self.blocked = Some(reason);
        Err(reason)
    }
    async fn save(&mut self, record: Record) -> Result<(), Alert> {
        self.blocked = Some(Alert::Offline);
        self.head = self.append(record).await.map_err(|_| Alert::Offline)?;
        self.blocked = None;
        Ok(())
    }
    async fn append(&self, record: Record) -> Result<Head, Fault> {
        let bytes = canonical(&record).map_err(|_| Fault::Encoding)?;
        let next = self.head.next(&bytes)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (count, tail, link): (i64, i64, Option<String>) = sqlx::query_as(
            "SELECT count(*),coalesce(max(position),0),
             (SELECT link FROM transport ORDER BY position DESC LIMIT 1) FROM transport",
        )
        .fetch_one(&mut *tx)
        .await?;
        if count != i64::from(self.head.position)
            || tail != count
            || (count > 0 && link != Some(self.head.link.hex()))
        {
            return Err(Fault::Chain);
        }
        sqlx::query("INSERT INTO transport VALUES(?,?,?) RETURNING 1")
            .bind(next.position)
            .bind(bytes)
            .bind(next.link.hex())
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(next)
    }
}
