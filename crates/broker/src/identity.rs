use super::*;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

/// The TLS terminator supplies its connection, never a forwarded certificate header.
#[derive(Clone)]
pub struct Peer(pub(super) Digest);
impl Peer {
    pub fn verified(connection: &rustls::ServerConnection) -> Result<Self> {
        if connection.is_handshaking() {
            return Err(Error::Input);
        }
        let cert = connection
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or(Error::Input)?;
        Ok(Self(Digest::of(cert.as_ref())))
    }
}

pub struct Handle(Zeroizing<[u8; 32]>);
impl Handle {
    pub fn parse(raw: &str) -> Result<Self> {
        Ok(Self(Zeroizing::new(*Digest::parse(raw)?.bytes())))
    }
    pub fn wire(&self) -> Zeroizing<String> {
        Zeroizing::new(self.0.iter().map(|b| format!("{b:02x}")).collect())
    }
    pub(super) fn key(&self) -> String {
        Digest::of(self.0.as_slice()).hex()
    }
}
impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}
pub struct Session {
    pub(super) task: Task,
}
impl Session {
    pub fn task(&self) -> &Task {
        &self.task
    }
}
pub struct Scope<'a> {
    pub grant: &'a str,
    pub target: &'a Inventory,
    pub verb: Verb,
    pub expires: u32,
    pub budget: u32,
}

pub(super) fn random() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Input)?;
    Ok(bytes)
}

impl Broker {
    /// Trusted enrollment operation after the test issuer verifies possession.
    pub async fn enroll(&self, p: &Peer, workload: &str, tier: Tier, expires: u32) -> Result<()> {
        let now = self.now();
        if workload.is_empty() || expires <= now || expires - now > 3600 {
            return Err(Error::Input);
        }
        let mut tx = self.begin().await?;
        sqlx::query(
            "INSERT INTO agents(sender,workload,expires,restricted) VALUES(?,?,?,?) RETURNING 1",
        )
        .bind(p.0.hex())
        .bind(workload)
        .bind(expires)
        .bind(tier == Tier::Restricted)
        .fetch_one(&mut *tx)
        .await?;
        self.identity_event(&mut tx, "enroll", p, None, Decision::Allow)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    pub(super) async fn identity_event(
        &self,
        db: &mut Db,
        kind: &str,
        p: &Peer,
        grant: Option<&str>,
        d: Decision,
    ) -> Result<()> {
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *db)
            .await?;
        let rev: Option<u32> = sqlx::query_scalar("SELECT rev FROM grants WHERE id=?")
            .bind(grant)
            .fetch_optional(&mut *db)
            .await?;
        self.append(db,serde_json::json!({"kind":kind,"sender":p.0,"grant":grant.map(|id|hash(&id)).transpose()?,"version":rev,"policy":self.policy.revision,"epoch":epoch,"at":self.now(),"result":format!("{d:?}")})).await
    }
    pub async fn issue(&self, p: &Peer, s: Scope<'_>) -> Result<Handle> {
        let mut tx = self.begin().await?;
        let result = self.issue_in(&mut tx, p, &s).await;
        self.identity_event(&mut tx, "issue", p, Some(s.grant), outcome(&result)?)
            .await?;
        tx.commit().await?;
        result
    }
    async fn issue_in(&self, db: &mut Db, p: &Peer, s: &Scope<'_>) -> Result<Handle> {
        let now = self.now();
        let g=sqlx::query("SELECT g.*,a.expires AS until,c.epoch,c.paused,i.enabled,i.binding
        FROM grants g JOIN agents a ON a.workload=g.workload JOIN inventory i ON i.name=? CROSS JOIN control c
        WHERE g.id=? AND a.sender=? AND a.active=1").bind(&s.target.name).bind(s.grant).bind(p.0.hex()).fetch_optional(&mut *db).await?.ok_or(Error::Refused(Decision::NotGranted))?;
        if g.try_get::<bool, _>("paused")? {
            return refuse(Decision::Stopped);
        }
        if !g.try_get::<bool, _>("enabled")? {
            return refuse(Decision::Disabled);
        }
        if !g.try_get::<bool, _>("active")? {
            return refuse(Decision::Revoked);
        }
        if s.expires <= now
            || s.expires > g.try_get::<u32, _>("until")?
            || s.expires > g.try_get::<u32, _>("expires")?
            || s.expires - now > 900
        {
            return refuse(Decision::Expired);
        }
        if s.budget == 0
            || s.budget > g.try_get::<u32, _>("remaining")?
            || g.try_get::<String, _>("target")? != hash(s.target)?.hex()
            || g.try_get::<String, _>("binding")? != hash(s.target)?.hex()
            || g.try_get::<String, _>("verb")? != hash(&s.verb)?.hex()
        {
            return refuse(Decision::NotGranted);
        }
        let h = Handle(Zeroizing::new((self.ids)()?));
        let id = Digest::of(&(self.ids)()?).hex();
        sqlx::query("INSERT INTO tasks(handle,id,sender,grant_id,rev,epoch,expires,budget) VALUES(?,?,?,?,?,?,?,?) RETURNING 1")
        .bind(h.key()).bind(id).bind(p.0.hex()).bind(s.grant).bind(g.try_get::<u32,_>("rev")?).bind(g.try_get::<u32,_>("epoch")?).bind(s.expires).bind(s.budget).fetch_one(db).await?;
        Ok(h)
    }
    pub async fn authenticate(
        &self,
        p: &Peer,
        h: &Handle,
        verb: Verb,
        target: &Inventory,
    ) -> Result<Session> {
        let mut tx = self.begin().await?;
        let row: Option<(String, u32, String, u32)> =
            sqlx::query_as("SELECT grant_id,rev,id,epoch FROM tasks WHERE handle=?")
                .bind(h.key())
                .fetch_optional(&mut *tx)
                .await?;
        let result = self.lookup(&mut tx, p, h, verb, target).await;
        let decision = outcome(&result)?;
        if let Some((id, version, task, issued_epoch)) = row {
            let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
                .fetch_one(&mut *tx)
                .await?;
            self.append(&mut tx,serde_json::json!({"kind":"authenticate","at":self.now(),"sender":p.0,
                "grant":hash(&id)?,"version":version,"task":hash(&task)?,"verb":verb,"target":hash(target)?,
                "epoch":epoch,"issuedEpoch":issued_epoch,"policy":self.policy.revision,"result":format!("{decision:?}")})).await?;
        } else {
            self.identity_event(&mut tx, "authenticate", p, None, decision)
                .await?
        }
        tx.commit().await?;
        result
    }
    async fn lookup(
        &self,
        db: &mut Db,
        p: &Peer,
        h: &Handle,
        verb: Verb,
        target: &Inventory,
    ) -> Result<Session> {
        let r=sqlx::query("SELECT t.*,a.workload,a.restricted,g.verb,g.target FROM tasks t JOIN agents a ON a.sender=t.sender JOIN grants g ON g.id=t.grant_id WHERE handle=?")
        .bind(h.key()).fetch_optional(&mut *db).await?.ok_or(Error::Refused(Decision::NotGranted))?;
        if p.0.hex() != r.try_get::<String, _>("sender")? {
            return refuse(Decision::WrongSender);
        }
        if hash(&verb)?.hex() != r.try_get::<String, _>("verb")?
            || hash(target)?.hex() != r.try_get::<String, _>("target")?
        {
            return refuse(Decision::NotGranted);
        }
        let task = Task {
            principal: Principal {
                workload: r.try_get("workload")?,
                task: r.try_get("id")?,
                sender: p.0,
                tier: if r.try_get("restricted")? {
                    Tier::Restricted
                } else {
                    Tier::Enrolled
                },
                delegation: vec![],
            },
            grant: r.try_get("grant_id")?,
            grant_version: r.try_get("rev")?,
            epoch: r.try_get("epoch")?,
            expires: r.try_get("expires")?,
            budget: r.try_get("budget")?,
            policy_version: self.policy.revision,
            target: target.clone(),
            verb,
        };
        let d = self.live(db, &task).await?;
        if d != Decision::Allow {
            return refuse(d);
        }
        Ok(Session { task })
    }
    pub(super) async fn live(&self, db: &mut Db, t: &Task) -> Result<Decision> {
        let decision = self.revalidate(db, t).await?;
        if decision != Decision::Allow {
            return Ok(decision);
        }
        let remaining: bool = sqlx::query_scalar("SELECT used < budget FROM tasks WHERE id=?")
            .bind(&t.principal.task)
            .fetch_one(db)
            .await?;
        Ok(if remaining {
            Decision::Allow
        } else {
            Decision::NotGranted
        })
    }
    // A dispatch already consumed one budget unit. Revocations still apply to its release.
    pub(super) async fn revalidate(&self, db: &mut Db, t: &Task) -> Result<Decision> {
        let row=sqlx::query("SELECT t.*,a.expires AS until,a.active AS enrolled,g.active AS granted,g.expires AS grant_expires,g.rev AS current_rev,c.paused,c.epoch AS current_epoch
        FROM tasks t JOIN agents a ON a.sender=t.sender JOIN grants g ON g.id=t.grant_id CROSS JOIN control c WHERE t.id=? AND t.sender=? AND t.grant_id=?")
        .bind(&t.principal.task).bind(t.principal.sender.hex()).bind(&t.grant).fetch_optional(db).await?;
        let Some(r) = row else {
            return Ok(Decision::NotGranted);
        };
        if r.try_get::<bool, _>("paused")? || r.try_get::<u32, _>("current_epoch")? != t.epoch {
            return Ok(Decision::Stopped);
        }
        if !r.try_get::<bool, _>("active")?
            || !r.try_get::<bool, _>("enrolled")?
            || !r.try_get::<bool, _>("granted")?
            || r.try_get::<u32, _>("current_rev")? != t.grant_version
        {
            return Ok(Decision::Revoked);
        }
        if self.now()
            >= r.try_get::<u32, _>("expires")?
                .min(r.try_get("until")?)
                .min(r.try_get("grant_expires")?)
        {
            return Ok(Decision::Expired);
        }
        Ok(Decision::Allow)
    }
    pub async fn revoke_task(&self, s: &Session) -> Result<()> {
        let mut tx = self.begin().await?;
        sqlx::query("UPDATE tasks SET active=0 WHERE id=? RETURNING 1")
            .bind(&s.task.principal.task)
            .fetch_one(&mut *tx)
            .await?;
        self.identity_event(
            &mut tx,
            "revoke_task",
            &Peer(s.task.principal.sender),
            Some(&s.task.grant),
            Decision::Revoked,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
fn refuse<T>(d: Decision) -> Result<T> {
    Err(Error::Refused(d))
}
fn outcome<T>(r: &Result<T>) -> Result<Decision> {
    match r {
        Ok(_) => Ok(Decision::Allow),
        Err(Error::Refused(d)) => Ok(*d),
        Err(_) => Err(Error::Storage),
    }
}
