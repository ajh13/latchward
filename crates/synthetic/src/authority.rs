//! Independent synthetic effect authority. Only public hashes cross this boundary.
use super::*;
use sqlx::{
    Connection, SqliteConnection,
    sqlite::{SqliteConnectOptions, SqliteSynchronous},
};
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Authority(PathBuf);

pub fn generation(issuer: Digest, verifier: &[u8]) -> Result<Digest, Error> {
    hash(&("executor-generation-v1", issuer, Digest::of(verifier)))
}

impl Authority {
    pub fn beside(store: &Path) -> Self {
        Self(store.to_owned())
    }
    fn path(&self, id: Digest) -> PathBuf {
        self.0.with_file_name(format!("fixture-{}.db", id.hex()))
    }
    pub(super) async fn connect(&self, id: Digest, create: bool) -> Result<SqliteConnection, Veto> {
        SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(self.path(id))
                .create_if_missing(create)
                .synchronous(SqliteSynchronous::Full),
        )
        .await
        .map_err(|_| Veto::Evidence)
    }
    pub(super) async fn provision(&self, id: Digest) -> Result<(), Veto> {
        let mut db = self.connect(id, true).await?;
        // Never reset or re-enroll an existing generation.
        sqlx::query("CREATE TABLE binding(id TEXT PRIMARY KEY, loss TEXT)")
            .execute(&mut db)
            .await
            .map_err(|_| Veto::Evidence)?;
        sqlx::raw_sql("CREATE TABLE observations(
            intent TEXT NOT NULL, start INTEGER NOT NULL CHECK(start IN(0,1)),
            body BLOB NOT NULL,signature BLOB NOT NULL, PRIMARY KEY(intent,start));
            CREATE TRIGGER immutable BEFORE UPDATE ON observations BEGIN SELECT RAISE(ABORT,'immutable'); END;
            CREATE TRIGGER permanent BEFORE DELETE ON observations BEGIN SELECT RAISE(ABORT,'permanent'); END;")
            .execute(&mut db).await.map_err(|_|Veto::Evidence)?;
        let inserted = sqlx::query("INSERT INTO binding VALUES(?,NULL)")
            .bind(id.hex())
            .execute(&mut db)
            .await
            .map_err(|_| Veto::Evidence)?;
        if inserted.rows_affected() != 1 {
            return Err(Veto::Evidence);
        }
        Ok(())
    }

    pub async fn revoke(&self, id: Digest, loss: Digest) -> Result<Digest, Veto> {
        let proof = hash(&("synthetic-revocation-v1", id, loss)).map_err(|_| Veto::Evidence)?;
        let mut db = self.connect(id, false).await?;
        let changed =
            sqlx::query("UPDATE binding SET loss=? WHERE id=? AND (loss IS NULL OR loss=?)")
                .bind(loss.hex())
                .bind(id.hex())
                .bind(loss.hex())
                .execute(&mut db)
                .await
                .map_err(|_| Veto::Evidence)?;
        if changed.rows_affected() != 1 {
            return Err(Veto::Evidence);
        }
        // No fallible second read after the durable update.
        Ok(proof)
    }

    pub async fn proof(&self, id: Digest, loss: Digest) -> Result<Digest, Veto> {
        let mut db = self.connect(id, false).await?;
        sqlx::query("SELECT 1 FROM binding WHERE id=? AND loss=?")
            .bind(id.hex())
            .bind(loss.hex())
            .fetch_one(&mut db)
            .await
            .map_err(|_| Veto::Evidence)?;
        hash(&("synthetic-revocation-v1", id, loss)).map_err(|_| Veto::Evidence)
    }

    pub(super) async fn attach(&self, db: &mut SqliteConnection, id: Digest) -> Result<(), Veto> {
        let path = self.path(id);
        sqlx::query("ATTACH DATABASE ? AS authority")
            .bind(path.to_str().ok_or(Veto::Evidence)?)
            .execute(db)
            .await
            .map_err(|_| Veto::Evidence)?;
        Ok(())
    }
}
