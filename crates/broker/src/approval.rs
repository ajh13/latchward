//! Single-operator review. Each instance belongs to one private authenticated session.
use super::*;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::Html,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Mutex;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PublicKeyCredential, RequestChallengeResponse, Webauthn,
};

#[derive(Deserialize, PartialEq, Eq, Copy, Clone)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Action {
    Approve,
    Stop,
    Resume,
}
struct Challenge {
    state: PasskeyAuthentication,
    action: Action,
    until: u32,
    epoch: u32,
}
pub struct Review {
    broker: Arc<Broker>,
    intent: Intent,
    auth: Webauthn,
    passkey: Passkey,
    challenge: Mutex<Option<Challenge>>,
    origin: String,
    until: u32,
}
impl Review {
    pub fn new(
        broker: Arc<Broker>,
        intent: Intent,
        auth: Webauthn,
        passkey: Passkey,
        origin: String,
    ) -> Self {
        let until = broker.now().saturating_add(600);
        Self {
            broker,
            intent,
            auth,
            passkey,
            origin,
            until,
            challenge: Mutex::new(None),
        }
    }
    async fn prior(&self, db: &mut Db) -> Result<Option<(String, String, bool)>> {
        let Operation::Deploy(p) = self.intent.operation() else {
            return Ok(None);
        };
        let slot = hash(&(&p.service.provider_id, &p.environment.provider_id))?.hex();
        Ok(sqlx::query_as(
            "SELECT a.intent,r.phase,a.active FROM admissions a JOIN rollouts r ON a.intent=r.intent
             WHERE a.slot=? ORDER BY a.fence DESC LIMIT 1"
        ).bind(slot).fetch_optional(db).await?)
    }
    async fn status(&self, db: &mut Db) -> Result<Decision> {
        let i = &self.intent;
        let b = &self.broker;
        let mut d = b.check(db, i).await?;
        if matches!(d, Decision::Pending | Decision::Allow) {
            let live = b.live(db, i.task()).await?;
            if live != Decision::Allow {
                return Ok(live);
            }
            if let Some((until, spent)) = sqlx::query_as::<_, (u32, bool)>(
                "SELECT valid_until,spent FROM approvals WHERE intent=?",
            )
            .bind(i.digest()?.hex())
            .fetch_optional(&mut *db)
            .await?
            {
                d = if spent {
                    Decision::Replay
                } else if b.now() >= until {
                    Decision::Expired
                } else {
                    Decision::Approved
                };
            }
        }
        if d == Decision::Pending && self.prior(db).await?.is_some_and(|(_, _, active)| active) {
            return Ok(Decision::Conflict);
        }
        Ok(d)
    }
    pub(crate) fn target(&self) -> String {
        let t = &self.intent.task().target;
        format!("{} · {} #{}", t.name, t.provider_id, t.generation)
    }
    pub async fn summary(&self) -> Result<Value> {
        let mut db = self.broker.pool.acquire().await?;
        let i = &self.intent;
        let d = self.status(&mut db).await?;
        let mut fields = vec![("Workload", i.task().principal.workload.clone())];
        let action = match i.operation() {
            Operation::Deploy(p) => {
                if let Some((id, phase, active)) = self.prior(&mut db).await? {
                    let status = if active && matches!(phase.as_str(), "Executing" | "Approved") {
                        "Unknown · held"
                    } else {
                        &phase
                    };
                    fields.push(("Prior reservation", format!("{status} · {id}")));
                }
                fields.extend([
                    ("Environment", p.environment.name.clone()),
                    ("Digest", p.desired.artifact.hex()),
                    ("Effects", format!("{:?}", i.effects())),
                    ("Rollback", p.previous.artifact.hex()),
                ]);
                "Simulated deployment"
            }
            Operation::Pull {
                source,
                head,
                base,
                title,
            } => {
                fields.extend([
                    ("From (agent)", head.clone()),
                    ("To (agent)", base.clone()),
                    ("Title (agent)", title.clone()),
                    ("Head", source.pr_head.clone()),
                    ("Base", source.commit.clone()),
                ]);
                "Open pull request"
            }
            Operation::Issues { .. } => "List issues",
            Operation::Cancel { .. } => "Simulate cancellation",
            Operation::Admin { .. } => "Simulate administration",
        };
        let o = &i.binding().obligations;
        fields.push((
            "Obligations",
            format!(
                "{} checks · {}s soak · backup {} · rehearsal {}",
                o.health_checks, o.soak_seconds, o.backup, o.rehearsal
            ),
        ));
        Ok(
            json!({"control":Broker::control_status(&mut db).await?,"hash":i.digest()?,"action":action,"target":self.target(),"fields":fields,"status":format!("{d:?}"),"lane":i.lane(),"expires":i.binding().expires,"details":i}),
        )
    }
    pub(crate) async fn start(
        &self,
        action: Action,
        digest: &str,
        confirm: &str,
    ) -> Result<RequestChallengeResponse> {
        let b = &self.broker;
        let mut tx = b.begin().await?;
        let status = self.status(&mut tx).await?;
        let reason = if digest != self.intent.digest()?.hex()
            || (action == Action::Approve
                && self.intent.lane() == Lane::Red
                && confirm != self.target())
        {
            Decision::Mismatch
        } else if self.until <= b.now() {
            Decision::Expired
        } else if action == Action::Approve {
            status
        } else {
            Decision::Pending
        };
        b.event(&mut tx, Some(&self.intent), "challenge", reason)
            .await?;
        let epoch = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        if reason != Decision::Pending {
            return Err(Error::Refused(reason));
        }
        let (options, state) = self
            .auth
            .start_passkey_authentication(std::slice::from_ref(&self.passkey))
            .map_err(|_| Error::Input)?;
        let until = b.now().saturating_add(60).min(self.until);
        *self.challenge.lock().map_err(|_| Error::Storage)? = Some(Challenge {
            state,
            action,
            until,
            epoch,
        });
        Ok(options)
    }
    pub(crate) async fn finish(
        &self,
        action: Action,
        digest: &str,
        credential: &PublicKeyCredential,
    ) -> Result<Decision> {
        let c = self.challenge.lock().map_err(|_| Error::Storage)?.take();
        let b = &self.broker;
        let i = &self.intent;
        let verified = c.as_ref().is_some_and(|c| {
            self.auth
                .finish_passkey_authentication(credential, &c.state)
                .is_ok_and(|r| r.user_verified())
        });
        let mut tx = b.begin().await?;
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        let d = match c {
            None => Decision::Replay,
            Some(c) if c.action != action || digest != i.digest()?.hex() => Decision::Mismatch,
            Some(c) if c.until <= b.now() => Decision::Expired,
            Some(c) if c.epoch != epoch => Decision::Stopped,
            _ if !verified => Decision::Denied,
            _ if action != Action::Approve => {
                let request = if action == Action::Stop {
                    ControlRequest::Stop
                } else {
                    ControlRequest::Resume
                };
                Broker::request_control(&mut tx, request).await?
            }
            _ => {
                let status = self.status(&mut tx).await?;
                if status == Decision::Pending {
                    let ttl = if i.lane() == Lane::Red { 300 } else { 600 };
                    let until = i.binding().expires.min(b.now().saturating_add(ttl));
                    sqlx::query("INSERT INTO approvals(intent,valid_until) VALUES(?,?)")
                        .bind(digest)
                        .bind(until)
                        .execute(&mut *tx)
                        .await?;
                    Decision::Approved
                } else {
                    status
                }
            }
        };
        let kind = match action {
            Action::Approve => "approval",
            Action::Stop => "stop",
            Action::Resume => "resume",
        };
        b.event(&mut tx, Some(i), kind, d).await?;
        tx.commit().await?;
        Ok(d)
    }
    /// Mount only inside the private operator session. No agent route references this router.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new().route("/",get(||async{Html(include_str!("../../../ui/index.html"))}))
        .route("/review.js",get(||async{([(header::CONTENT_TYPE,"text/javascript")],include_str!("../../../ui/dist/review.js"))}))
        .route("/review.css",get(||async{([(header::CONTENT_TYPE,"text/css")],include_str!("../../../ui/dist/review.css"))}))
        .route("/review",post(summary)).route("/start",post(start)).route("/finish",post(finish))
        .layer(axum::middleware::map_response(|mut r:axum::response::Response|async move{
            r.headers_mut().insert(header::CACHE_CONTROL,axum::http::HeaderValue::from_static("no-store"));
            r.headers_mut().insert(header::CONTENT_SECURITY_POLICY,axum::http::HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"));
            r
        })).with_state(self)
    }
    fn private(&self, h: &HeaderMap) -> std::result::Result<(), StatusCode> {
        if self.broker.now() < self.until
            && h.get("origin").is_some_and(|v| v == self.origin.as_str())
            && h.get("x-latchward").is_some_and(|v| v == "review")
        {
            Ok(())
        } else {
            Err(StatusCode::FORBIDDEN)
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    action: Action,
    hash: String,
    confirm: String,
    credential: Option<PublicKeyCredential>,
}
type Reply<T> = std::result::Result<Json<T>, StatusCode>;
async fn summary(State(r): State<Arc<Review>>, h: HeaderMap) -> Reply<Value> {
    r.private(&h)?;
    r.summary()
        .await
        .map(Json)
        .map_err(|_| StatusCode::FORBIDDEN)
}
async fn start(
    State(r): State<Arc<Review>>,
    h: HeaderMap,
    Json(b): Json<Body>,
) -> Reply<RequestChallengeResponse> {
    r.private(&h)?;
    r.start(b.action, &b.hash, &b.confirm)
        .await
        .map(Json)
        .map_err(|_| StatusCode::FORBIDDEN)
}
async fn finish(State(r): State<Arc<Review>>, h: HeaderMap, Json(b): Json<Body>) -> Reply<Value> {
    r.private(&h)?;
    let result = r
        .finish(
            b.action,
            &b.hash,
            &b.credential.ok_or(StatusCode::BAD_REQUEST)?,
        )
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    Ok(Json(json!({"status":format!("{result:?}")})))
}
