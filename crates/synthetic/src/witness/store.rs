//! Single-writer synthetic witness. The only worker operation is submit.
//! There is no redirect, readback or standalone signing interface.
use super::{Fault, batch::*, monitor::Monitor};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use latchward_core::{Digest, canonical};
use serde::{Deserialize, Serialize};
use sqlx::{
    SqliteConnection, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteSynchronous},
};
use std::path::Path;
mod reopen;

impl From<sqlx::Error> for Fault {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    witness: Digest,
    verifier: Digest,
    batch: Manifest,
    number: u32,
    at: u32,
}
impl Checkpoint {
    fn message(&self) -> Result<Vec<u8>, Fault> {
        canonical(&("witness-checkpoint-v1", self)).map_err(|_| Fault::Encoding)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    body: Checkpoint,
    signature: Vec<u8>,
}

#[derive(Clone, Copy)]
pub struct Verified {
    cursor: Cursor,
    at: u32,
}

impl Verified {
    pub fn cursor(&self) -> Cursor {
        self.cursor
    }
    pub fn at(&self) -> u32 {
        self.at
    }
}
#[derive(Clone)]
pub struct Verifier {
    stream: Stream,
    witness: Digest,
    public: Vec<u8>,
    schema: Digest,
}
impl Verifier {
    pub(super) fn stream(&self) -> Stream {
        self.stream
    }
    /// Verify the exact outstanding request as well as the signature.
    /// The caller still checks time bounds and commits the cursor.
    pub fn verify(&self, prior: Cursor, request: &[u8], proof: &[u8]) -> Result<Verified, Fault> {
        self.checked(prior, request, proof)
            .map(|(verified, _)| verified)
    }
    pub(super) fn checked(
        &self,
        prior: Cursor,
        request: &[u8],
        proof: &[u8],
    ) -> Result<(Verified, Manifest), Fault> {
        let expected = Batch::decode(request, self.stream, prior)?.manifest();
        let (verified, signed) = self.retained(prior, proof)?;
        if signed != expected {
            return Err(Fault::Chain);
        }
        Ok((verified, expected))
    }

    /// Authenticate a checkpoint in an externally pinned monitor history.
    /// Only checked() above verifies the original request bytes.
    pub(super) fn retained(
        &self,
        prior: Cursor,
        proof: &[u8],
    ) -> Result<(Verified, Manifest), Fault> {
        if proof.len() > super::MAX_EVENT_BYTES {
            return Err(Fault::Size);
        }
        let receipt: Receipt = serde_json::from_slice(proof).map_err(|_| Fault::Schema)?;
        if canonical(&receipt).map_err(|_| Fault::Encoding)? != proof {
            return Err(Fault::Encoding);
        }
        let body = receipt.body;
        if body.witness != self.witness
            || body.verifier != Digest::of(&self.public)
            || body.batch.stream != self.stream
            || body.batch.protocol != 1
            || body.batch.before != prior
            || Some(body.number) != prior.number.checked_add(1)
        {
            return Err(Fault::Chain);
        }
        UnparsedPublicKey::new(&ED25519, &self.public)
            .verify(&body.message()?, &receipt.signature)
            .map_err(|_| Fault::Signature)?;
        Ok((
            Verified {
                cursor: Cursor {
                    number: body.number,
                    tip: body.batch.through,
                    checkpoint: Digest::of(proof),
                },
                at: body.at,
            },
            body.batch,
        ))
    }
}

pub struct AppendOnly {
    pool: SqlitePool,
    signer: Ed25519KeyPair,
    pins: Verifier,
    last: Verified,
    clock: Box<dyn Fn() -> u32 + Send + Sync>,
}
impl AppendOnly {
    pub(super) fn identity(&self) -> Result<Digest, Fault> {
        self.pins.identity()
    }
    /// Provision a new isolated fixture. Never initialize over an existing stream.
    pub async fn create(
        path: &Path,
        stream: Stream,
        witness: Digest,
        signer: Ed25519KeyPair,
        clock: impl Fn() -> u32 + Send + Sync + 'static,
    ) -> Result<(Self, Monitor, Verifier), Fault> {
        let cursor = Cursor::genesis(stream)?;
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(true)
                .synchronous(SqliteSynchronous::Full),
        )
        .await?;
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::raw_sql(include_str!("store.sql"))
            .execute(&mut *tx)
            .await?;
        let pins = Verifier {
            stream,
            witness,
            public: signer.public_key().as_ref().to_vec(),
            schema: reopen::schema(&mut tx).await?,
        };
        sqlx::query("INSERT INTO provision VALUES(1,?) RETURNING 1")
            .bind(pins.identity()?.bytes().as_slice())
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok((
            Self {
                pool,
                signer,
                pins: pins.clone(),
                last: Verified { cursor, at: 0 },
                clock: Box::new(clock),
            },
            Monitor::new(path, pins.clone(), cursor),
            pins,
        ))
    }

    pub async fn submit(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Fault> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let now = (self.clock)();
        let result = self.process(&mut tx, bytes, now).await;
        if matches!(result, Err(Fault::Storage)) {
            return Err(Fault::Storage);
        }
        let (code, batch) = match &result {
            Ok((_, Some(_))) => ("Appended".to_owned(), Some(Digest::of(bytes).hex())),
            Ok((_, None)) => ("Duplicate".to_owned(), Some(Digest::of(bytes).hex())),
            Err(e) => (format!("{e:?}"), None),
        };
        sqlx::query("INSERT INTO ingress(at,result,batch) VALUES(?,?,?) RETURNING 1")
            .bind(now)
            .bind(code)
            .bind(batch)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        let (proof, advance) = result?;
        if let Some(next) = advance {
            self.last = next
        }
        Ok(proof)
    }

    async fn process(
        &self,
        db: &mut SqliteConnection,
        bytes: &[u8],
        now: u32,
    ) -> Result<(Vec<u8>, Option<Verified>), Fault> {
        if bytes.len() > MAX_BYTES {
            return Err(Fault::Size);
        }
        let last: Option<(u32, Vec<u8>)> =
            sqlx::query_as("SELECT number,receipt FROM custody ORDER BY number DESC LIMIT 1")
                .fetch_optional(&mut *db)
                .await?;
        let before = self.last.cursor;
        match last {
            None if before.number == 0 => {}
            Some((n, r)) if n == before.number && Digest::of(&r) == before.checkpoint => {}
            _ => return Err(Fault::Chain),
        }
        let request = Digest::of(bytes).hex();
        let previous: Option<(Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT request,receipt FROM custody WHERE digest=?")
                .bind(&request)
                .fetch_optional(&mut *db)
                .await?;
        if let Some((original, proof)) = previous {
            if original != bytes {
                return Err(Fault::Chain);
            }
            let batch: Batch = serde_json::from_slice(bytes).map_err(|_| Fault::Schema)?;
            self.pins.verify(batch.manifest().before, bytes, &proof)?;
            return Ok((proof, None));
        }
        let batch = Batch::decode(bytes, self.pins.stream, before)?.manifest();
        if now < self.last.at {
            return Err(Fault::Clock);
        }
        if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM custody WHERE challenge=?)")
            .bind(batch.challenge.hex())
            .fetch_one(&mut *db)
            .await?
        {
            return Err(Fault::Replay);
        }
        let number = before.number.checked_add(1).ok_or(Fault::Chain)?;
        let body = Checkpoint {
            witness: self.pins.witness,
            verifier: Digest::of(&self.pins.public),
            batch,
            number,
            at: now,
        };
        let signature = self
            .signer
            .try_sign(&body.message()?)
            .map_err(|_| Fault::Signature)?
            .as_ref()
            .to_vec();
        let proof = canonical(&Receipt { body, signature }).map_err(|_| Fault::Encoding)?;
        let next = self.pins.verify(before, bytes, &proof)?;
        sqlx::query(
            "INSERT INTO custody(number,digest,challenge,request,receipt) VALUES(?,?,?,?,?) RETURNING 1",
        )
        .bind(number)
        .bind(request)
        .bind(batch.challenge.hex())
        .bind(bytes)
        .bind(&proof)
        .fetch_one(&mut *db)
        .await?;
        Ok((proof, Some(next)))
    }
}

impl AppendOnly {
    pub(in crate::witness) fn retained(&self) -> Cursor {
        self.last.cursor()
    }
}
