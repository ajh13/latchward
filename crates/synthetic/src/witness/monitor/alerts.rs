//! Independent fixture incident sink. The owner keeps the latest pin
//! outside the four databases. It is never inferred from a file on open.
use super::history::Head;
use crate::witness::{
    Fault,
    batch::{Cursor, Tip},
    delivery::Incident,
    store::Verifier,
};
use latchward_core::{Digest, canonical, hash};
use serde::{Deserialize, Serialize};
use sqlx::{
    Connection, SqliteConnection, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteSynchronous},
};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertPin {
    pub(in crate::witness) monitor_schema: Digest,
    number: u32,
    pub(in crate::witness) link: Digest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub cause: Incident,
    pub confirmed: Cursor,
    pub source: Tip,
    pub monitor: Head,
    /// Request and receipt digests. Only set after the independent comparison succeeded and saving
    /// that exact confirmation failed.
    pub gap: Option<(Digest, Digest)>,
}

pub(in crate::witness) struct Journal {
    pool: SqlitePool,
    pub(in crate::witness) pin: AlertPin,
    verifier: Verifier,
}

fn options(history: &Path) -> SqliteConnectOptions {
    let mut file = history.as_os_str().to_owned();
    file.push(".alerts");
    SqliteConnectOptions::new()
        .filename(file)
        .synchronous(SqliteSynchronous::Full)
}

pub(super) async fn schema(db: &mut SqliteConnection) -> Result<Digest, Fault> {
    let ddl: Vec<String> = sqlx::query_scalar(
        "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY type,name",
    )
    .fetch_all(db)
    .await?;
    hash(&("monitor-ddl-v1", ddl)).map_err(|_| Fault::Encoding)
}

impl AlertPin {
    async fn genesis(
        db: &mut SqliteConnection,
        verifier: &Verifier,
        monitor_schema: Digest,
    ) -> Result<Self, Fault> {
        let link = hash(&(
            "outage-root-v1",
            verifier.identity()?,
            monitor_schema,
            schema(db).await?,
        ))
        .map_err(|_| Fault::Encoding)?;
        Ok(Self {
            monitor_schema,
            number: 0,
            link,
        })
    }
    fn next(self, bytes: &[u8]) -> Result<Self, Fault> {
        let number = self.number.checked_add(1).ok_or(Fault::Chain)?;
        let link = hash(&("outage-link-v1", self, number, Digest::of(bytes)))
            .map_err(|_| Fault::Encoding)?;
        Ok(Self {
            number,
            link,
            ..self
        })
    }
}

impl Notice {
    pub async fn read(
        history: &Path,
        verifier: &Verifier,
        expected: AlertPin,
    ) -> Result<Vec<Self>, Fault> {
        let mut db = SqliteConnection::connect_with(&options(history).read_only(true)).await?;
        let mut tx = db.begin().await?;
        let rows = replay(&mut tx, verifier, expected).await?;
        tx.commit().await?;
        Ok(rows)
    }
}

async fn replay(
    db: &mut SqliteConnection,
    verifier: &Verifier,
    expected: AlertPin,
) -> Result<Vec<Notice>, Fault> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM notices")
        .fetch_one(&mut *db)
        .await?;
    if count != i64::from(expected.number) {
        return Err(Fault::Chain);
    }
    let mut pin = AlertPin::genesis(db, verifier, expected.monitor_schema).await?;
    let mut rows = Vec::new();
    for n in 1..=expected.number {
        let (bytes, link): (Vec<u8>, String) =
            sqlx::query_as("SELECT body,link FROM notices WHERE n=? AND length(body)<=4096")
                .bind(n)
                .fetch_optional(&mut *db)
                .await?
                .ok_or(Fault::Chain)?;
        pin = pin.next(&bytes)?;
        let row: Notice = serde_json::from_slice(&bytes).map_err(|_| Fault::Schema)?;
        if pin.link.hex() != link || canonical(&row).map_err(|_| Fault::Encoding)? != bytes {
            return Err(Fault::Chain);
        }
        rows.push(row);
    }
    if pin != expected {
        return Err(Fault::Chain);
    }
    Ok(rows)
}

impl Journal {
    pub(super) async fn create(
        path: &Path,
        verifier: &Verifier,
        monitor_schema: Digest,
    ) -> Result<Self, Fault> {
        let pool = SqlitePool::connect_with(options(path).create_if_missing(true)).await?;
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM sqlite_schema)")
            .fetch_one(&mut *tx)
            .await?
        {
            return Err(Fault::Storage);
        }
        sqlx::raw_sql("CREATE TABLE notices(n INTEGER PRIMARY KEY CHECK(n>0),body BLOB NOT NULL,link TEXT NOT NULL);
        CREATE TRIGGER permanent BEFORE DELETE ON notices BEGIN SELECT RAISE(ABORT,'permanent'); END;
        CREATE TRIGGER immutable BEFORE UPDATE ON notices BEGIN SELECT RAISE(ABORT,'immutable'); END;
        CREATE TRIGGER unique_notice BEFORE INSERT ON notices WHEN EXISTS(SELECT 1 FROM notices WHERE n=NEW.n)
        BEGIN SELECT RAISE(ABORT,'duplicate'); END;").execute(&mut *tx).await?;
        let pin = AlertPin::genesis(&mut tx, verifier, monitor_schema).await?;
        tx.commit().await?;
        Ok(Self {
            pool,
            pin,
            verifier: verifier.clone(),
        })
    }

    pub(super) async fn reopen(
        path: &Path,
        verifier: &Verifier,
        pin: AlertPin,
    ) -> Result<(Self, Notice), Fault> {
        let pool = SqlitePool::connect_with(options(path)).await?;
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let last = replay(&mut tx, verifier, pin)
            .await?
            .pop()
            .ok_or(Fault::Chain)?;
        tx.commit().await?;
        Ok((
            Self {
                pool,
                pin,
                verifier: verifier.clone(),
            },
            last,
        ))
    }

    pub(super) async fn check(&self) -> Result<(), Fault> {
        let mut tx = self.pool.begin().await?;
        replay(&mut tx, &self.verifier, self.pin).await?;
        tx.commit().await?;
        Ok(())
    }

    pub(in crate::witness) async fn append(&mut self, notice: Notice) -> Result<(), Fault> {
        let bytes = canonical(&notice).map_err(|_| Fault::Encoding)?;
        if bytes.len() > 4096 {
            return Err(Fault::Size);
        }
        let next = self.pin.next(&bytes)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        replay(&mut tx, &self.verifier, self.pin).await?;
        sqlx::query("INSERT INTO notices VALUES(?,?,?) RETURNING 1")
            .bind(next.number)
            .bind(bytes)
            .bind(next.link.hex())
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        self.pin = next;
        Ok(())
    }
}
