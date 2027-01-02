use super::*;
use serde_json::{Value, json};

type Entry = (i64, String, String, String);
async fn verified(db: &mut Db) -> Result<Vec<Entry>> {
    let rows: Vec<Entry> =
        sqlx::query_as("SELECT seq,event,previous,digest FROM audit ORDER BY seq")
            .fetch_all(&mut *db)
            .await?;
    let mut prior = "";
    for (n, (seq, event, prev, digest)) in (1_i64..).zip(&rows) {
        if n != *seq || prior != prev || hash(&(n, event, prev))?.hex() != *digest {
            return Err(Error::Audit);
        }
        prior = digest;
    }
    Ok(rows)
}

async fn extend(db: &mut Db, rows: &[Entry]) -> Result<()> {
    let prefix = verified(db).await?;
    if !rows.starts_with(&prefix) {
        return Err(Error::Audit);
    }
    for (n, body, prev, digest) in rows.iter().skip(prefix.len()) {
        sqlx::query("INSERT INTO audit VALUES(?,?,?,?) RETURNING 1")
            .bind(n)
            .bind(body)
            .bind(prev)
            .bind(digest)
            .fetch_one(&mut *db)
            .await?;
    }
    Ok(())
}

impl Broker {
    pub(crate) async fn event(
        &self,
        db: &mut Db,
        i: Option<&Intent>,
        kind: &'static str,
        decision: Decision,
    ) -> Result<()> {
        self.project(db, i, kind, decision, None).await
    }
    pub(super) async fn project(
        &self,
        db: &mut Db,
        i: Option<&Intent>,
        kind: &'static str,
        decision: Decision,
        records: Option<usize>,
    ) -> Result<()> {
        let mut data = json!({"kind":kind,"result":format!("{decision:?}"),"at":self.now(),"policy":self.policy.revision,
        "epoch":sqlx::query_scalar::<_,u32>("SELECT epoch FROM control").fetch_one(&mut *db).await?});
        if let Some(n) = records {
            data["records"] = json!(n);
        }
        if let Some(i) = i {
            let t = i.task();
            data["intent"] = json!(i.digest()?);
            data["grant"] = json!(hash(&t.grant)?);
            data["version"] = json!(t.grant_version);
            data["workload"] = json!(hash(&t.principal.workload)?);
            data["task"] = json!(hash(&t.principal.task)?);
            data["target"] = json!(hash(&t.target)?);
            data["verb"] = json!(t.verb);
            data["plan"] = json!(i.plan_hash());
            data["effects"] = json!(i.effects());
            if let Operation::Cancel { active, .. } = i.operation() {
                data["cancels"] = json!(active);
            }
            if let Operation::Deploy(plan) = i.operation() {
                if kind == "never_started" {
                    let cancellation: Option<String> = sqlx::query_scalar(
                        "SELECT json_extract(CAST(proof AS TEXT),'$.body.reservation.cancellation')
                         FROM seals WHERE intent=?",
                    )
                    .bind(i.digest()?.hex())
                    .fetch_one(&mut *db)
                    .await?;
                    data["cancellation"] = json!(cancellation);
                }
                data["evidence"] = json!(plan.evidence);
                if kind == "approved" {
                    let body: Vec<u8> =
                        sqlx::query_scalar("SELECT body FROM recovery WHERE intent=?")
                            .bind(i.digest()?.hex())
                            .fetch_one(&mut *db)
                            .await?;
                    data["recovery"] = json!(Digest::of(&body));
                    let ticket: Vec<u8> =
                        sqlx::query_scalar("SELECT body FROM tickets WHERE intent=?")
                            .bind(i.digest()?.hex())
                            .fetch_one(&mut *db)
                            .await?;
                    data["ticket"] = json!(Digest::of(&ticket));
                    data["reservation_nonce"] = json!(hash(&i.binding().nonce)?);
                    // Historical verification must survive generation replacement.
                    data["issuer"] = json!(
                        sqlx::query_scalar::<_, String>("SELECT issuer FROM executor_control")
                            .fetch_one(&mut *db)
                            .await?
                    );
                    data["slot"] = json!(hash(&(
                        &plan.service.provider_id,
                        &plan.environment.provider_id
                    ))?);
                }
                let receipt: Option<String> =
                    sqlx::query_scalar("SELECT receipt FROM rollouts WHERE intent=?")
                        .bind(i.digest()?.hex())
                        .fetch_optional(&mut *db)
                        .await?
                        .flatten();
                data["receipt"] = json!(receipt);
            }
        }
        self.append(db, data).await
    }
    pub(crate) async fn append(&self, db: &mut Db, data: Value) -> Result<()> {
        let (n, prev) = sqlx::query_as::<_, (i64, String)>(
            "SELECT seq,digest FROM audit ORDER BY seq DESC LIMIT 1",
        )
        .fetch_optional(&mut *db)
        .await?
        .unwrap_or_default();
        let n = n.checked_add(1).ok_or(Error::Audit)?;
        let body = String::from_utf8(canonical(&data)?).map_err(|_| Error::Audit)?;
        let digest = hash(&(n, &body, &prev))?.hex();
        sqlx::query("INSERT INTO audit VALUES(?,?,?,?) RETURNING 1")
            .bind(n)
            .bind(body)
            .bind(prev)
            .bind(digest)
            .fetch_one(db)
            .await?;
        Ok(())
    }

    pub async fn timeline(&self) -> Result<Vec<Value>> {
        let mut db = self.pool.acquire().await?;
        verified(&mut db)
            .await?
            .iter()
            .map(|(_, s, _, _)| serde_json::from_str(s).map_err(|_| Error::Audit))
            .collect()
    }
    /// Operator-side backup copy. Verify the complete existing prefix before appending.
    pub async fn export(&self, path: &Path) -> Result<()> {
        let witness = open(path).await?;
        let mut tx = witness.begin_with("BEGIN IMMEDIATE").await?;
        let mut src = self.begin().await?;
        let baseline = verified(&mut src).await?;
        if !baseline.starts_with(&verified(&mut tx).await?) {
            return Err(Error::Audit);
        }
        self.event(&mut src, None, "export", Decision::Allow)
            .await?;
        let rows = verified(&mut src).await?;
        src.commit().await?;
        extend(&mut tx, &rows).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn restore(&self, path: &Path) -> Result<()> {
        let mut tx = self.begin().await?;
        let witness =
            SqlitePool::connect_with(SqliteConnectOptions::new().filename(path).read_only(true))
                .await?;
        let mut db = witness.acquire().await?;
        let rows = verified(&mut db).await?;
        let local = verified(&mut tx).await?;
        if rows.is_empty() {
            return Err(Error::Audit);
        }
        if rows.len() >= local.len() {
            extend(&mut tx, &rows).await?
        } else if !local.starts_with(&rows) {
            return Err(Error::Audit);
        }
        let high: u32 = sqlx::query_scalar("SELECT max(json_extract(event,'$.epoch')) FROM audit")
            .fetch_one(&mut *tx)
            .await?;
        Self::request_control(
            &mut tx,
            ControlRequest::Restore {
                retained_epoch: high,
            },
        )
        .await?;
        sqlx::query("UPDATE grants SET active=0")
            .execute(&mut *tx)
            .await?;
        // Zero grants is valid. A partial disable must fail the entire restore.
        if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM grants WHERE active<>0)")
            .fetch_one(&mut *tx)
            .await?
        {
            return Err(Error::Storage);
        }
        self.event(&mut tx, None, "restore", Decision::Stopped)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Read and verify an existing evidence copy without initializing or modifying it.
pub async fn inspect(path: &Path) -> Result<Vec<Value>> {
    let pool = SqlitePool::connect_with(SqliteConnectOptions::new().read_only(true).filename(path))
        .await?;
    let mut db = pool.acquire().await?;
    verified(&mut db)
        .await?
        .iter()
        .map(|(_, s, _, _)| serde_json::from_str(s).map_err(|_| Error::Audit))
        .collect()
}

/// Read-only historical evidence. None of these values is an execution permit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Terminal {
    Committed,
    RolledBack,
    NeverStarted,
    AttestedCommitted,
    AttestedRolledBack,
}

impl Broker {
    // Only executor-proven outcomes can stand in for an executor reply.
    pub(super) async fn signed_outcome(&self, id: Digest) -> Result<Option<Phase>> {
        let mut tx = self.begin().await?;
        let Some((outcome, receipt)) = Self::terminal_at(&mut tx, id).await? else {
            tx.commit().await?;
            return Ok(None);
        };
        let (phase, label) = match outcome {
            Terminal::Committed => (Phase::Committed, "committed"),
            Terminal::RolledBack => (Phase::RolledBack, "rolled_back"),
            Terminal::NeverStarted => (Phase::Aborted, "NeverStarted"),
            // Do not report an operator disposition as an executor reply.
            _ => return Ok(None),
        };
        let settled: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM admissions a JOIN rollouts r USING(intent)
             WHERE a.intent=? AND a.active=0 AND r.phase=? AND r.receipt=?)",
        )
        .bind(id.hex())
        .bind(label)
        .bind(receipt.ok_or(Error::Audit)?.hex())
        .fetch_one(&mut *tx)
        .await?;
        if !settled || !Self::seal_matches(&mut tx, id, outcome, receipt).await? {
            return self.history_conflict(tx, id).await;
        }
        tx.commit().await?;
        Ok(Some(phase))
    }

    pub(super) async fn seal_matches(
        db: &mut Db,
        id: Digest,
        outcome: Terminal,
        receipt: Option<Digest>,
    ) -> Result<bool> {
        if outcome != Terminal::NeverStarted {
            return Ok(true);
        }
        let proof: Option<Vec<u8>> = sqlx::query_scalar("SELECT proof FROM seals WHERE intent=?")
            .bind(id.hex())
            .fetch_optional(db)
            .await?;
        // hash(&proof) at seal commit hashes the exact canonical bytes.
        Ok(proof.is_some_and(|bytes| Some(Digest::of(&bytes)) == receipt))
    }

    async fn history_conflict<T>(
        &self,
        mut tx: Transaction<'static, Sqlite>,
        id: Digest,
    ) -> Result<T> {
        let version: Option<u32> = sqlx::query_scalar(
            "SELECT json_extract(event,'$.version') FROM audit
                WHERE json_extract(event,'$.intent')=? AND json_extract(event,'$.kind')='approved'",
        )
        .bind(id.hex())
        .fetch_optional(&mut *tx)
        .await?;
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        self.append(
            &mut tx,
            json!({"kind":"history_conflict","intent":id,"result":"Denied",
                "epoch":epoch,"version":version,"policy":self.policy.revision,"at":self.now()}),
        )
        .await?;
        tx.commit().await?;
        Err(Error::Refused(Decision::Denied))
    }

    /// Operator lookup after a lost broker reply. Never contact the executor.
    pub async fn terminal(&self, id: Digest) -> Result<Option<Terminal>> {
        let mut tx = self.begin().await?;
        let result = Self::terminal_at(&mut tx, id).await?;
        if let Some((phase, digest)) = result
            && !Self::seal_matches(&mut tx, id, phase, digest).await?
        {
            return self.history_conflict(tx, id).await;
        }
        tx.commit().await?;
        Ok(result.map(|(phase, _)| phase))
    }

    pub(super) async fn terminal_at(
        db: &mut Db,
        id: Digest,
    ) -> Result<Option<(Terminal, Option<Digest>)>> {
        let mut found = None;
        let intent = id.hex();
        for (_, body, _, _) in verified(db).await? {
            let event: Value = serde_json::from_str(&body).map_err(|_| Error::Audit)?;
            if event["intent"] != intent {
                continue;
            }
            let phase = match event["kind"].as_str() {
                Some("committed") => Terminal::Committed,
                Some("rolled_back") => Terminal::RolledBack,
                Some("never_started") => Terminal::NeverStarted,
                Some("unknown_closed") => match event["new"].as_str() {
                    Some("Committed") => Terminal::AttestedCommitted,
                    Some("RolledBack") => Terminal::AttestedRolledBack,
                    _ => return Err(Error::Audit),
                },
                _ => continue,
            };
            let digest = if event["kind"] == "unknown_closed" {
                if event["result"] != "Approved" || event["released"] != true {
                    return Err(Error::Audit);
                }
                None
            } else {
                if event["result"] != "Allow" {
                    return Err(Error::Audit);
                }
                Some(
                    Digest::parse(event["receipt"].as_str().ok_or(Error::Audit)?)
                        .map_err(|_| Error::Audit)?,
                )
            };
            if found.replace((phase, digest)).is_some() {
                return Err(Error::Audit);
            }
        }
        Ok(found)
    }
}
