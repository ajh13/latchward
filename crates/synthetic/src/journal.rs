//! One local executor, one journal. An append is the simulated effect.
//! The fixture retains the expected head and signer independently on restart.
use super::*;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqliteSynchronous};
use sqlx::{Connection, SqliteConnection};
use std::path::{Path, PathBuf};

pub(super) struct Journal {
    pool: SqlitePool,
    path: PathBuf,
    authority: Authority,
    head: Vec<u8>,
    sequence: i64,
    pub(super) available: bool,
}

async fn connect(path: &Path, create: bool) -> Result<SqlitePool, Veto> {
    SqlitePool::connect_with(
        SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(create)
            .synchronous(SqliteSynchronous::Full),
    )
    .await
    .map_err(|_| Veto::Evidence)
}

impl Journal {
    pub async fn create(path: &Path, authority: Authority) -> Result<Self, Veto> {
        let pool = connect(path, true).await?;
        // Never adopt an existing executor's history as a fresh generation.
        sqlx::raw_sql(
            "CREATE TABLE journal(seq INTEGER PRIMARY KEY, body BLOB NOT NULL, signature BLOB NOT NULL);
             CREATE TRIGGER immutable BEFORE UPDATE ON journal BEGIN SELECT RAISE(ABORT,'immutable'); END;
             CREATE TRIGGER permanent BEFORE DELETE ON journal BEGIN SELECT RAISE(ABORT,'permanent'); END;",
        )
        .execute(&pool)
        .await
        .map_err(|_| Veto::Evidence)?;
        Ok(Self {
            pool,
            path: path.into(),
            authority,
            head: Vec::new(),
            sequence: 0,
            available: true,
        })
    }

    pub(super) fn next_sequence(&self) -> Result<i64, Veto> {
        self.sequence.checked_add(1).ok_or(Veto::Evidence)
    }

    pub async fn append(
        &mut self,
        state: &State,
        signer: &Ed25519KeyPair,
        transition: Option<&Receipt>,
    ) -> Result<(), Veto> {
        if !self.available {
            return Err(Veto::Evidence);
        }
        let seq = self.next_sequence()?;
        let bytes = canonical(state).map_err(|_| Veto::Evidence)?;
        let msg = message(seq, &self.head, &bytes)?;
        let signature = signer
            .try_sign(&msg)
            .map_err(|_| Veto::Signature)?
            .as_ref()
            .to_vec();
        // Compare the predecessor inside the same SQLite write as the new
        // state. A stale writer cannot commit after an intervening fence.
        // Cancellation or a failed commit requires verified reload before reuse.
        self.available = false;
        // Use a fresh connection to keep the attachment scoped to this
        // append. SQLite holds the authority writer lock through the effect.
        let id = generation(state.control.broker, signer.public_key().as_ref())
            .map_err(|_| Veto::Evidence)?;
        let mut db = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&self.path)
                .create_if_missing(false)
                .synchronous(SqliteSynchronous::Full),
        )
        .await
        .map_err(|_| Veto::Evidence)?;
        self.authority.attach(&mut db, id).await?;
        // One local rollback-journal transaction spans the effect and
        // service observation. WAL cannot guarantee cross-file atomicity.
        sqlx::query("PRAGMA authority.synchronous=FULL")
            .execute(&mut db)
            .await
            .map_err(|_| Veto::Evidence)?;
        let mut tx = db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|_| Veto::Evidence)?;
        for query in ["PRAGMA main.journal_mode", "PRAGMA authority.journal_mode"] {
            let mode: String = sqlx::query_scalar(query)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Veto::Evidence)?;
            if mode != "delete" {
                return Err(Veto::Evidence);
            }
        }
        // Install at the first write, including on older fixture pairs.
        // REPLACE need not run DELETE triggers. Keep recovery reads pure.
        sqlx::raw_sql(
            "CREATE TRIGGER IF NOT EXISTS main.journal_unique BEFORE INSERT ON journal
             WHEN EXISTS(SELECT 1 FROM journal WHERE seq=NEW.seq)
             BEGIN SELECT RAISE(ABORT,'duplicate'); END;
             CREATE TRIGGER IF NOT EXISTS authority.observation_unique BEFORE INSERT ON observations
             WHEN EXISTS(SELECT 1 FROM observations WHERE (intent=NEW.intent AND start=NEW.start) OR rowid=NEW.rowid)
             BEGIN SELECT RAISE(ABORT,'duplicate'); END;",
        )
        .execute(&mut *tx)
        .await
        .map_err(|_| Veto::Evidence)?;
        let result = sqlx::query(
            "INSERT INTO main.journal SELECT ?,?,?
             WHERE EXISTS(SELECT 1 FROM authority.binding WHERE id=? AND loss IS NULL)
             AND COALESCE((SELECT max(seq) FROM journal),0)=?
             AND COALESCE((SELECT signature FROM journal ORDER BY seq DESC LIMIT 1),x'')=?",
        )
        .bind(seq)
        .bind(bytes)
        .bind(&signature)
        .bind(id.hex())
        .bind(self.sequence)
        .bind(&self.head)
        .execute(&mut *tx)
        .await
        .map_err(|_| Veto::Evidence)?;
        if result.rows_affected() != 1 {
            return Err(Veto::Evidence);
        }
        if let Some(receipt) = transition {
            Authority::observe(&mut tx, id, state, receipt, signer).await?;
        }
        tx.commit().await.map_err(|_| Veto::Evidence)?;
        self.sequence = seq;
        self.head = signature;
        self.available = true;
        Ok(())
    }

    pub async fn reload(&mut self, verifier: &[u8]) -> Result<State, Veto> {
        self.available = false;
        self.pool.close().await;
        let (loaded, state) = Self::open(&self.path, verifier, self.authority.clone()).await?;
        if loaded.sequence != self.sequence || loaded.head != self.head {
            return Err(Veto::Evidence);
        }
        *self = loaded;
        Ok(state)
    }

    // The final signature commits to every previous signature and body.
    pub fn checkpoint(&self, slot: &Snapshot) -> Result<Digest, Veto> {
        if !self.available || self.sequence == 0 {
            return Err(Veto::Evidence);
        }
        hash(&(
            "executor-head-v1",
            &slot.service,
            &slot.environment,
            &slot.source.repository,
            self.sequence,
            &self.head,
        ))
        .map_err(|_| Veto::Evidence)
    }

    pub async fn load(
        path: &Path,
        verifier: &[u8],
        slot: &Snapshot,
        expected: Digest,
        authority: Authority,
    ) -> Result<(Self, State), Veto> {
        let (journal, state) = Self::open(path, verifier, authority).await?;
        if journal.checkpoint(slot)? != expected {
            return Err(Veto::Evidence);
        }
        Ok((journal, state))
    }

    async fn open(
        path: &Path,
        verifier: &[u8],
        authority: Authority,
    ) -> Result<(Self, State), Veto> {
        let pool = connect(path, false).await?;
        let rows: Vec<(i64, Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT seq,body,signature FROM journal ORDER BY seq")
                .fetch_all(&pool)
                .await
                .map_err(|_| Veto::Evidence)?;
        let mut head = Vec::new();
        let mut last = None;
        let mut sequence = 0;
        for (expected, (seq, bytes, sig)) in (1_i64..).zip(rows) {
            if expected != seq {
                return Err(Veto::Evidence);
            }
            UnparsedPublicKey::new(&ED25519, verifier)
                .verify(&message(seq, &head, &bytes)?, &sig)
                .map_err(|_| Veto::Signature)?;
            head = sig;
            sequence = seq;
            last = Some(bytes);
        }
        let state =
            serde_json::from_slice(&last.ok_or(Veto::Evidence)?).map_err(|_| Veto::Evidence)?;
        Ok((
            Self {
                pool,
                path: path.into(),
                authority,
                head,
                sequence,
                available: true,
            },
            state,
        ))
    }
}

fn message(seq: i64, previous: &[u8], bytes: &[u8]) -> Result<Vec<u8>, Veto> {
    canonical(&("executor-journal-v1", seq, previous, Digest::of(bytes)))
        .map_err(|_| Veto::Evidence)
}
