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
        sqlx::query("INSERT INTO audit VALUES(?,?,?,?)")
            .bind(n)
            .bind(body)
            .bind(prev)
            .bind(digest)
            .execute(&mut *db)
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
        let mut data = json!({"kind":kind,"result":format!("{decision:?}"),"at":self.now(),"policy":self.policy.revision,
        "epoch":sqlx::query_scalar::<_,u32>("SELECT epoch FROM control").fetch_one(&mut *db).await?});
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
            if let Operation::Deploy(plan) = i.operation() {
                data["evidence"] = json!(plan.evidence);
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
        sqlx::query("INSERT INTO audit VALUES(?,?,?,?)")
            .bind(n)
            .bind(body)
            .bind(prev)
            .bind(digest)
            .execute(db)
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
        let mut src = self.pool.acquire().await?;
        extend(&mut tx, &verified(&mut src).await?).await?;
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
        sqlx::query("UPDATE control SET paused=1, epoch=max(epoch,?)+1")
            .bind(high)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE grants SET active=0")
            .execute(&mut *tx)
            .await?;
        self.event(&mut tx, None, "restore", Decision::Stopped)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
