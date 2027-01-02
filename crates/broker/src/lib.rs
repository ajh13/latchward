#![forbid(unsafe_code)]
pub mod approval;
mod audit;
pub use audit::{Terminal, inspect};
pub mod delivery;
pub mod deployment;
mod deployment_control;
pub mod replacement;
use deployment_control::ControlRequest;
pub mod github;
mod identity;
pub use identity::{Handle, Peer, Scope, Session};
mod closure;
mod history;
mod policy;
mod recovery;
pub use closure::ClosureRequest;
mod scheduler;
use latchward_core::*;
pub use policy::{GrantScope, Policy, Right, ScopedPolicy, TaskScope};
pub use scheduler::RecoveryIncident;
use sqlx::{
    Row, Sqlite, SqliteConnection as Db, SqlitePool, Transaction, sqlite::SqliteConnectOptions,
};
use std::{path::Path, sync::Arc};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("storage unavailable")]
    Storage,
    #[error("audit discontinuity")]
    Audit,
    #[error("invalid policy")]
    Policy,
    #[error("invalid input")]
    Input,
    #[error("request refused")]
    Refused(Decision),
}
impl From<sqlx::Error> for Error {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}
impl From<latchward_core::Error> for Error {
    fn from(_: latchward_core::Error) -> Self {
        Self::Input
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Pending,
    NotGranted,
    Denied,
    Disabled,
    PolicyError,
    Stopped,
    Expired,
    Revoked,
    UnknownResource,
    Stale,
    Conflict,
    Replay,
    WrongSender,
    Mismatch,
    Approved,
}

pub struct Grant {
    pub id: String,
    pub version: u32,
    pub workload: String,
    pub target: Inventory,
    pub verb: Verb,
    pub automatic: Effects,
    pub start: u32,
    pub end: u32,
    pub expires: u32,
    pub budget: u32,
    pub per_minute: u32,
}
pub struct Broker {
    authority: latchward_synthetic::Authority,
    ids: Arc<dyn Fn() -> Result<[u8; 32]> + Send + Sync>,
    pool: SqlitePool,
    policy: Policy,
    clock: Arc<dyn Fn() -> u32 + Send + Sync>,
}
async fn open(path: &Path) -> Result<SqlitePool> {
    let pool = SqlitePool::connect_with(
        SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true),
    )
    .await?;
    sqlx::raw_sql(include_str!("schema.sql"))
        .execute(&pool)
        .await?;
    Ok(pool)
}
impl Broker {
    pub async fn new(
        path: &Path,
        policy: Policy,
        clock: impl Fn() -> u32 + Send + Sync + 'static,
    ) -> Result<Self> {
        let pool = open(path).await?;
        sqlx::query("INSERT OR IGNORE INTO control VALUES(1,1,0,?)")
            .bind(&policy.fingerprint)
            .execute(&pool)
            .await?;
        let pinned: String = sqlx::query_scalar("SELECT policy FROM control")
            .fetch_one(&pool)
            .await?;
        if pinned != policy.fingerprint {
            return Err(Error::Policy);
        }
        let b = Self {
            authority: latchward_synthetic::Authority::beside(path),
            ids: Arc::new(identity::random),
            pool,
            policy,
            clock: Arc::new(clock),
        };
        b.timeline().await?;
        Ok(b)
    }
    fn now(&self) -> u32 {
        (self.clock)()
    }
    async fn begin(&self) -> Result<Transaction<'static, Sqlite>> {
        Ok(self.pool.begin_with("BEGIN IMMEDIATE").await?)
    }
    pub async fn enroll_resource(&self, r: &Inventory, enabled: bool) -> Result<()> {
        if r.generation == 0 || r.provider_id.is_empty() || r.name.is_empty() {
            return Err(Error::Input);
        }
        let mut tx = self.begin().await?;
        sqlx::query("INSERT INTO inventory VALUES(?,?,?) RETURNING 1")
            .bind(&r.name)
            .bind(hash(r)?.hex())
            .bind(enabled)
            .fetch_one(&mut *tx)
            .await?;
        self.event(&mut tx, None, "inventory", Decision::Allow)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn grant(&self, g: &Grant) -> Result<()> {
        if g.expires <= self.now()
            || g.start >= g.end
            || g.end > g.expires
            || g.id.is_empty()
            || g.workload.is_empty()
            || g.version == 0
        {
            return Err(Error::Input);
        }
        let mut tx = self.begin().await?;
        sqlx::query("INSERT INTO grants(id,rev,workload,target,verb,allowed,start,end,expires,remaining,per_minute) VALUES(?,?,?,?,?,?,?,?,?,?,?) RETURNING 1")
        .bind(&g.id).bind(g.version).bind(&g.workload).bind(hash(&g.target)?.hex()).bind(hash(&g.verb)?.hex()).bind(hash(&g.automatic)?.hex())
        .bind(g.start).bind(g.end).bind(g.expires).bind(g.budget).bind(g.per_minute).fetch_one(&mut *tx).await?;
        self.grant_event(&mut tx, "grant", &g.id, g.version).await?;
        tx.commit().await?;
        Ok(())
    }
    async fn grant_event(&self, db: &mut Db, kind: &str, id: &str, v: u32) -> Result<()> {
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *db)
            .await?;
        self.append(db,serde_json::json!({"kind":kind,"grant":hash(&id)?,"version":v,"policy":self.policy.revision,"epoch":epoch,"at":self.now()})).await
    }
    pub async fn revoke(&self, id: &str) -> Result<()> {
        let mut tx = self.begin().await?;
        let v = sqlx::query_scalar("UPDATE grants SET active=0 WHERE id=? RETURNING rev")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        self.grant_event(&mut tx, "revoke", id, v).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn stop(&self) -> Result<()> {
        self.pause(true).await
    }
    #[cfg(test)]
    async fn resume(&self) -> Result<()> {
        self.pause(false).await
    }
    async fn pause(&self, paused: bool) -> Result<()> {
        let mut tx = self.begin().await?;
        let request = if paused {
            ControlRequest::Stop
        } else {
            ControlRequest::Resume
        };
        let d = Self::request_control(&mut tx, request).await?;
        self.event(&mut tx, None, if paused { "stop" } else { "resume" }, d)
            .await?;
        tx.commit().await?;
        if d == Decision::Stopped {
            return Err(Error::Refused(d));
        }
        Ok(())
    }
    async fn inventory_status(db: &mut Db, resource: &Inventory) -> Result<Decision> {
        let Some((binding, enabled)) = sqlx::query_as::<_, (String, bool)>(
            "SELECT binding,enabled FROM inventory WHERE name=?",
        )
        .bind(&resource.name)
        .fetch_optional(&mut *db)
        .await?
        else {
            return Ok(Decision::UnknownResource);
        };
        if !enabled {
            return Ok(Decision::Disabled);
        }
        if binding != hash(resource)?.hex() {
            return Ok(Decision::Stale);
        }
        Ok(Decision::Allow)
    }
    async fn scope_status(db: &mut Db, i: &Intent) -> Result<Decision> {
        let target = Self::inventory_status(db, &i.task().target).await?;
        if target != Decision::Allow {
            return Ok(target);
        }
        if let Operation::Deploy(plan) = i.operation() {
            let pair: Option<(String, String)> = sqlx::query_as(
                "SELECT environment,repository FROM deployment_scope WHERE service=?",
            )
            .bind(hash(&i.task().target)?.hex())
            .fetch_optional(&mut *db)
            .await?;
            if pair
                != Some((
                    hash(&plan.environment)?.hex(),
                    hash(&plan.source.repository)?.hex(),
                ))
            {
                return Ok(Decision::Stale);
            }
            for dependency in [&plan.environment, &plan.source.repository] {
                let decision = Self::inventory_status(db, dependency).await?;
                if decision != Decision::Allow {
                    return Ok(decision);
                }
            }
        }
        Ok(Decision::Allow)
    }
    async fn check(&self, db: &mut Db, i: &Intent) -> Result<Decision> {
        let t = i.task();
        let now = self.now();
        let (epoch, paused, pin): (u32, bool, String) =
            sqlx::query_as("SELECT epoch,paused,policy FROM control")
                .fetch_one(&mut *db)
                .await?;
        if paused || epoch != t.epoch {
            return Ok(Decision::Stopped);
        }
        if t.policy_version != self.policy.revision || pin != self.policy.fingerprint {
            return Ok(Decision::Stale);
        }
        if now >= t.expires || now >= i.binding().expires {
            return Ok(Decision::Expired);
        }
        let scope = Self::scope_status(db, i).await?;
        if scope != Decision::Allow {
            return Ok(scope);
        }
        let binding = hash(&t.target)?.hex();
        let Some(g) = sqlx::query("SELECT * FROM grants WHERE id=?")
            .bind(&t.grant)
            .fetch_optional(&mut *db)
            .await?
        else {
            return Ok(Decision::NotGranted);
        };
        if !g.try_get::<bool, _>("active")? || g.try_get::<u32, _>("rev")? != t.grant_version {
            return Ok(Decision::Revoked);
        }
        if g.try_get::<u32, _>("expires")? <= now {
            return Ok(Decision::Expired);
        }
        if g.try_get::<String, _>("workload")? != t.principal.workload
            || g.try_get::<String, _>("target")? != binding
            || g.try_get::<String, _>("verb")? != hash(&t.verb)?.hex()
        {
            return Ok(Decision::NotGranted);
        }
        let rate = g.try_get::<u32, _>("per_minute")?;
        let standing = i.lane() == Lane::Green
            && g.try_get::<String, _>("allowed")? == hash(i.effects())?.hex()
            && now >= g.try_get::<u32, _>("start")?
            && now < g.try_get::<u32, _>("end")?
            && g.try_get::<u32, _>("remaining")? > 0
            && rate > 0
            && (g.try_get::<Option<u32>, _>("bucket")? != Some(now / 60)
                || g.try_get::<u32, _>("uses")? < rate);
        Ok(self.policy.evaluate(i, standing))
    }
    pub async fn dispatch(&self, session: &Session, i: &Intent) -> Result<(Decision, Option<i64>)> {
        self.admit_for(session.task(), i, None).await
    }
    #[cfg(test)]
    async fn admit(&self, i: &Intent) -> Result<(Decision, Option<i64>)> {
        self.admit_for(i.task(), i, None).await
    }
    async fn admit_for(
        &self,
        authenticated: &Task,
        i: &Intent,
        verifier: Option<&[u8]>,
    ) -> Result<(Decision, Option<i64>)> {
        let mut tx = self.begin().await?;
        self.event(&mut tx, Some(i), "intent", Decision::Pending)
            .await?;
        let mut d = self.check(&mut tx, i).await?;
        if authenticated != i.task() {
            d = Decision::WrongSender
        } else if matches!(d, Decision::Allow | Decision::Pending) {
            let live = self.live(&mut tx, i.task()).await?;
            if live != Decision::Allow {
                d = live
            }
        }
        let mut approved = false;
        if matches!(d, Decision::Allow | Decision::Pending)
            && let Some((until, spent)) = sqlx::query_as::<_, (u32, bool)>(
                "SELECT valid_until,spent FROM approvals WHERE intent=?",
            )
            .bind(i.digest()?.hex())
            .fetch_optional(&mut *tx)
            .await?
        {
            d = if spent {
                Decision::Replay
            } else if self.now() >= until {
                Decision::Expired
            } else {
                approved = true;
                Decision::Allow
            };
        }
        if matches!(i.operation(), Operation::Deploy(_)) && verifier.is_none() {
            d = Decision::Disabled
        }
        if let Some(key) = verifier
            && !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM executor_control WHERE verifier=?)",
            )
            .bind(key)
            .fetch_one(&mut *tx)
            .await?
        {
            d = Decision::Denied;
        }
        d = Self::repeat_decision(&mut tx, i, d, approved).await?;
        let mut fence = None;
        if d == Decision::Allow {
            let slot = match i.operation() {
                Operation::Deploy(p) => {
                    Some(hash(&(&p.service.provider_id, &p.environment.provider_id))?.hex())
                }
                _ => None,
            };
            fence=sqlx::query_scalar("INSERT INTO admissions(intent,slot) VALUES(?,?) ON CONFLICT DO NOTHING RETURNING fence")
                .bind(i.digest()?.hex()).bind(slot).fetch_optional(&mut *tx).await?;
            if fence.is_none() {
                d = Decision::Conflict
            } else {
                if let (Operation::Deploy(p), Some(key)) = (i.operation(), verifier) {
                    sqlx::query("INSERT INTO rollouts(intent,commit_id,artifact,verifier,phase) VALUES(?,?,?,?,'Approved') RETURNING 1")
                    .bind(i.digest()?.hex()).bind(&p.source.commit).bind(p.desired.artifact.hex()).bind(key).fetch_one(&mut *tx).await?;
                    self.retain_deployment(&mut tx, i, p, key, fence.ok_or(Error::Storage)?)
                        .await?;
                    self.event(&mut tx, Some(i), "admitted", Decision::Allow)
                        .await?;
                    self.event(&mut tx, Some(i), "approved", Decision::Approved)
                        .await?;
                }
                sqlx::query("UPDATE tasks SET used=used+1 WHERE id=? RETURNING 1")
                    .bind(&i.task().principal.task)
                    .fetch_one(&mut *tx)
                    .await?;
                if approved {
                    sqlx::query("UPDATE approvals SET spent=1 WHERE intent=? RETURNING 1")
                        .bind(i.digest()?.hex())
                        .fetch_one(&mut *tx)
                        .await?;
                } else {
                    let bucket = self.now() / 60;
                    sqlx::query("UPDATE grants SET remaining=remaining-1, uses=CASE WHEN bucket=? THEN uses+1 ELSE 1 END,bucket=? WHERE id=? RETURNING 1").bind(bucket).bind(bucket).bind(&i.task().grant).fetch_one(&mut *tx).await?;
                }
            }
        }
        self.event(&mut tx, Some(i), "admission", d).await?;
        tx.commit().await?;
        Ok((d, fence))
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod tls_fixture;
