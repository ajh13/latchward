//! One inbound context per authenticated channel and task handle.
use super::*;
use latchward_github::Fixture;
use std::{collections::BTreeMap, sync::Mutex};

pub struct Channel {
    b: Arc<Broker>,
    peer: Peer,
    handle: Handle,
    repo: Inventory,
    fixture: Arc<Fixture>,
    pending: Mutex<BTreeMap<Digest, Intent>>,
}
impl Channel {
    pub fn new(
        b: Arc<Broker>,
        peer: Peer,
        handle: Handle,
        repo: Inventory,
        fixture: Arc<Fixture>,
    ) -> Self {
        Self {
            b,
            peer,
            handle,
            repo,
            fixture,
            pending: Mutex::default(),
        }
    }
    pub fn review(&self, id: Digest) -> Option<Intent> {
        self.pending.lock().ok()?.get(&id).cloned()
    }
    async fn frame(&self, valid: bool) -> Result<bool> {
        let b = &self.b;
        let mut tx = b.begin().await?;
        let hits:u32=sqlx::query_scalar("INSERT INTO frames VALUES(?,?,1) ON CONFLICT(sender) DO UPDATE SET hits=CASE WHEN minute=excluded.minute THEN hits+1 ELSE 1 END, minute=excluded.minute RETURNING hits")
        .bind(self.peer.0.hex()).bind(b.now()/60).fetch_one(&mut *tx).await?;
        let g:Option<String>=sqlx::query_scalar("SELECT t.grant_id FROM tasks t JOIN agents a ON a.sender=t.sender JOIN grants g ON t.grant_id=g.id CROSS JOIN control c WHERE t.handle=? AND t.sender=? AND t.active AND a.active AND g.active AND NOT c.paused AND t.epoch=c.epoch AND min(t.expires,a.expires,g.expires)>?")
        .bind(self.handle.key()).bind(self.peer.0.hex()).bind(b.now()).fetch_optional(&mut *tx).await?;
        let ok = valid && hits <= 60 && g.is_some();
        b.identity_event(
            &mut tx,
            "frame",
            &self.peer,
            g.as_deref(),
            if ok {
                Decision::Allow
            } else {
                Decision::Denied
            },
        )
        .await?;
        tx.commit().await?;
        Ok(ok)
    }
    async fn run(&self, request: Request, key: String) -> Result<Reply> {
        let b = &self.b;
        let verb = match request {
            Request::Issues { .. } => Verb::Issues,
            Request::Pull { .. } => Verb::Pull,
        };
        let s = b
            .authenticate(&self.peer, &self.handle, verb, &self.repo)
            .await?;
        let t = s.task();
        let shape = hash(&request)?;
        let key = hash(&(&t.principal.workload, &t.principal.task, &key))?;
        let mut tx = b.begin().await?;
        let prior: Option<(String, String, u32)> =
            sqlx::query_as("SELECT shape,nonce,expires FROM requests WHERE key=?")
                .bind(key.hex())
                .fetch_optional(&mut *tx)
                .await?;
        let (nonce, expires) = match prior {
            Some((old, _, _)) if old != shape.hex() => {
                b.identity_event(
                    &mut tx,
                    "key",
                    &self.peer,
                    Some(&t.grant),
                    Decision::Conflict,
                )
                .await?;
                tx.commit().await?;
                return Err(Error::Refused(Decision::Conflict));
            }
            Some((_, nonce, e)) => (Digest::parse(&nonce)?, e),
            None => {
                let nonce = Digest::of(&(b.ids)()?);
                let expires = t.expires.min(b.now().saturating_add(600));
                sqlx::query("INSERT INTO requests VALUES(?,?,?,?) RETURNING 1")
                    .bind(key.hex())
                    .bind(shape.hex())
                    .bind(nonce.hex())
                    .bind(expires)
                    .fetch_one(&mut *tx)
                    .await?;
                (nonce, expires)
            }
        };
        // This immutable snapshot is local fixture inventory, never a provider lookup.
        let repository = self.repo.clone();
        let op = match request {
            Request::Issues { repo } if repo == repository.name => Operation::Issues { repository },
            Request::Pull {
                repo,
                head,
                base,
                title,
            } if repo == repository.name
                && head == "fix"
                && base == "main"
                && !title.is_empty() =>
            {
                Operation::Pull {
                    source: Source {
                        repository,
                        commit: "a".repeat(40),
                        pr_head: "b".repeat(40),
                    },
                    head,
                    base,
                    title,
                }
            }
            _ => {
                b.identity_event(
                    &mut tx,
                    "target",
                    &self.peer,
                    Some(&t.grant),
                    Decision::NotGranted,
                )
                .await?;
                tx.commit().await?;
                return Err(Error::Refused(Decision::NotGranted));
            }
        };
        tx.commit().await?;
        let i = Intent::new(
            t.clone(),
            op,
            Binding {
                executor_version: "github-fixture-1".into(),
                obligations: Obligations {
                    backup: false,
                    rehearsal: false,
                    soak_seconds: 0,
                    health_checks: 0,
                },
                expires,
                nonce,
                idempotency: key,
            },
        )?;
        let id = i.digest()?;
        let (decision, fence) = b.dispatch(&s, &i).await?;
        if decision == Decision::Pending {
            self.pending
                .lock()
                .map_err(|_| Error::Storage)?
                .insert(id, i);
            return Ok(Reply {
                status: "Pending".into(),
                intent: Some(id),
                numbers: vec![],
            });
        }
        if decision != Decision::Allow || fence.is_none() {
            return Err(Error::Refused(decision));
        }
        self.pending.lock().map_err(|_| Error::Storage)?.remove(&id);
        let mut tx = b.begin().await?;
        let mut d = b.revalidate(&mut tx, t).await?;
        if d == Decision::Allow {
            d = b.check(&mut tx, &i).await?;
        }
        if !matches!(d, Decision::Allow | Decision::Pending) {
            b.event(&mut tx, Some(&i), "abort", d).await?;
            tx.commit().await?;
            return Err(Error::Refused(d));
        }
        tx.commit().await?;
        let result = self.fixture.send(&i);
        let confirmed = match (&result, verb) {
            (Some(v), Verb::Pull) => {
                v.first().copied() == self.fixture.reconcile(id) && v.len() == 1
            }
            (Some(v), Verb::Issues) => v.len() <= 20,
            _ => false,
        };
        let mut tx = b.begin().await?;
        b.event(
            &mut tx,
            Some(&i),
            if confirmed { "confirmed" } else { "unknown" },
            if confirmed {
                Decision::Allow
            } else {
                Decision::Denied
            },
        )
        .await?;
        let mut d = b.revalidate(&mut tx, t).await?;
        if d == Decision::Allow {
            d = b.check(&mut tx, &i).await?;
        }
        let release = confirmed && matches!(d, Decision::Allow | Decision::Pending);
        b.project(
            &mut tx,
            Some(&i),
            "release",
            if release {
                Decision::Allow
            } else {
                Decision::Denied
            },
            Some(if release {
                result.as_ref().map_or(0, Vec::len)
            } else {
                0
            }),
        )
        .await?;
        tx.commit().await?;
        if !release {
            return Err(Error::Refused(Decision::Denied));
        }
        Ok(Reply {
            status: "Confirmed".into(),
            intent: Some(id),
            numbers: result.unwrap_or_default(),
        })
    }
}
impl Endpoint for Channel {
    async fn admit_frame(&self, valid: bool) -> bool {
        self.frame(valid).await.unwrap_or(false)
    }
    async fn call(&self, req: Request, key: String) -> Reply {
        match self.run(req, key).await {
            Ok(reply) => reply,
            Err(e) => Reply {
                status: match e {
                    Error::Refused(d) => format!("{d:?}"),
                    _ => "Unavailable".into(),
                },
                intent: None,
                numbers: vec![],
            },
        }
    }
}
