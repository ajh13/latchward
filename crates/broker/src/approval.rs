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
type Prior = Option<(String, String, bool)>;
struct Challenge {
    state: PasskeyAuthentication,
    action: Action,
    until: u32,
    epoch: u32,
    prior: Prior,
}
use crate::replacement::ReplacementRequest;
enum Subject {
    Intent(Box<Intent>),
    Attestation(Box<ReplacementRequest>),
    Closure(Box<ClosureRequest>),
}
pub struct Review {
    broker: Arc<Broker>,
    subject: Subject,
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
        Self::session(
            broker,
            Subject::Intent(Box::new(intent)),
            auth,
            passkey,
            origin,
        )
    }
    pub fn replacement(
        broker: Arc<Broker>,
        request: ReplacementRequest,
        auth: Webauthn,
        passkey: Passkey,
        origin: String,
    ) -> Self {
        Self::session(
            broker,
            Subject::Attestation(Box::new(request)),
            auth,
            passkey,
            origin,
        )
    }
    pub fn closure(
        broker: Arc<Broker>,
        request: ClosureRequest,
        auth: Webauthn,
        passkey: Passkey,
        origin: String,
    ) -> Self {
        Self::session(
            broker,
            Subject::Closure(Box::new(request)),
            auth,
            passkey,
            origin,
        )
    }

    fn session(
        broker: Arc<Broker>,
        subject: Subject,
        auth: Webauthn,
        passkey: Passkey,
        origin: String,
    ) -> Self {
        let until = broker.now().saturating_add(600);
        Self {
            broker,
            subject,
            auth,
            passkey,
            origin,
            until,
            challenge: Mutex::new(None),
        }
    }
    fn digest(&self) -> Result<Digest> {
        match &self.subject {
            Subject::Intent(i) => Ok(i.digest()?),
            Subject::Attestation(a) => a.digest(),
            Subject::Closure(a) => a.digest(),
        }
    }
    async fn event(&self, db: &mut Db, kind: &'static str, d: Decision) -> Result<()> {
        match &self.subject {
            Subject::Intent(i) => self.broker.event(db, Some(i), kind, d).await,
            Subject::Attestation(a) => a.event(&self.broker, db, kind, d).await,
            Subject::Closure(a) => a.event(&self.broker, db, kind, d).await,
        }
    }
    async fn prior(&self, db: &mut Db) -> Result<Prior> {
        let Subject::Intent(i) = &self.subject else {
            return Ok(None);
        };
        let Operation::Deploy(p) = i.operation() else {
            return Ok(None);
        };
        let slot = hash(&(&p.service.provider_id, &p.environment.provider_id))?.hex();
        Ok(sqlx::query_as(
            "SELECT a.intent,CASE WHEN a.active AND NOT EXISTS(
                 SELECT 1 FROM executor_control WHERE verifier=r.verifier
             ) THEN 'Unknown' ELSE r.phase END,a.active
             FROM admissions a JOIN rollouts r ON a.intent=r.intent
             LEFT JOIN audit v ON json_extract(v.event,'$.intent')=a.intent
               AND json_extract(v.event,'$.kind')='approved'
             WHERE COALESCE(json_extract(v.event,'$.slot'),a.slot)=? ORDER BY a.fence DESC LIMIT 1",
        )
        .bind(slot)
        .fetch_optional(db)
        .await?)
    }
    async fn status(&self, db: &mut Db) -> Result<Decision> {
        let i = match &self.subject {
            Subject::Intent(i) => i,
            Subject::Closure(a) => return a.status(&self.broker, db).await,
            Subject::Attestation(a) => return a.review_status(&self.broker, db).await,
        };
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
        Broker::repeat_decision(db, i, d, d == Decision::Approved).await
    }
    pub(crate) fn target(&self) -> String {
        let t = match &self.subject {
            Subject::Intent(i) => &i.task().target,
            Subject::Attestation(a) => return a.target(),
            Subject::Closure(a) => return a.target(),
        };
        format!("{} · {} #{}", t.name, t.provider_id, t.generation)
    }
    pub async fn summary(&self) -> Result<Value> {
        let mut db = self.broker.pool.begin().await?;
        let d = self.status(&mut db).await?;
        let i = match &self.subject {
            Subject::Intent(i) => i,
            Subject::Closure(a) => {
                return Ok(json!({
                    "control":Broker::control_status(&mut db).await?,"hash":a.digest()?,"closure":true,
                    "action":"Close Unknown reservation","target":a.target(),"fields":a.fields(),
                    "status":format!("{d:?}"),"lane":"Red","expires":a.expires,"details":a
                }));
            }
            Subject::Attestation(a) => {
                return Ok(json!({
                    "control":Broker::control_status(&mut db).await?, "hash":a.digest()?, "attestation":true,
                    "action":"Attest synthetic executor revocation","target":a.target(),"fields":a.fields(),
                    "status":format!("{d:?}"),"lane":"Red","expires":a.expires,"details":a
                }));
            }
        };
        let mut displayed = None;
        let mut fields = vec![("Workload", i.task().principal.workload.clone())];
        let action = match i.operation() {
            Operation::Deploy(p) => {
                let prior = self.prior(&mut db).await?;
                displayed = prior.as_ref().map(hash).transpose()?;
                if let Some((id, phase, active)) = prior {
                    let incident = self
                        .broker
                        .incidents(&mut db)
                        .await?
                        .into_iter()
                        .find(|case| case.intent.hex() == id);
                    let status = if active
                        && (incident.is_some()
                            || matches!(phase.as_str(), "Executing" | "Approved" | "Unknown"))
                    {
                        "Unknown · held"
                    } else {
                        &phase
                    };
                    fields.push(("Prior reservation", format!("{status} · {id}")));
                    if let Some(case) = incident {
                        fields.push(("Held for", format!("{}s", case.age_seconds)));
                        for (label, value) in [
                            ("Slot", case.slot),
                            ("Admission", case.admission),
                            ("Receipt", case.receipt),
                        ] {
                            fields.push((
                                label,
                                value
                                    .map(|d| d.hex())
                                    .unwrap_or_else(|| "Unavailable".to_owned()),
                            ));
                        }
                    }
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
            json!({"control":Broker::control_status(&mut db).await?,"hash":i.digest()?,"prior":displayed,"action":action,"target":self.target(),"fields":fields,"status":format!("{d:?}"),"lane":i.lane(),"expires":i.binding().expires,"details":i}),
        )
    }
    #[cfg(test)]
    pub(crate) async fn start(
        &self,
        action: Action,
        digest: &str,
        confirm: &str,
    ) -> Result<RequestChallengeResponse> {
        self.start_view(action, digest, confirm, None).await
    }

    pub(crate) async fn start_view(
        &self,
        action: Action,
        digest: &str,
        confirm: &str,
        displayed: Option<Digest>,
    ) -> Result<RequestChallengeResponse> {
        let b = &self.broker;
        let mut tx = b.begin().await?;
        let status = self.status(&mut tx).await?;
        let red = match &self.subject {
            Subject::Attestation(_) | Subject::Closure(_) => true,
            Subject::Intent(i) => i.lane() == Lane::Red,
        };
        let prior = self.prior(&mut tx).await?;
        let reason = if digest != self.digest()?.hex()
            || (action == Action::Approve && red && confirm != self.target())
        {
            Decision::Mismatch
        } else if self.until <= b.now() {
            Decision::Expired
        } else if action == Action::Approve
            && status == Decision::Pending
            && prior.as_ref().map(hash).transpose()? != displayed
        {
            Decision::Stale
        } else if action == Action::Approve {
            status
        } else {
            Decision::Pending
        };
        self.event(&mut tx, "challenge", reason).await?;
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
            prior,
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
            Some(c) if c.action != action || digest != self.digest()?.hex() => Decision::Mismatch,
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
            Some(ref challenge) if challenge.prior != self.prior(&mut tx).await? => Decision::Stale,
            _ if let Subject::Closure(a) = &self.subject => a.close(b, &mut tx).await?,
            _ if matches!(self.subject, Subject::Attestation(_)) => {
                match self.status(&mut tx).await? {
                    Decision::Pending => Decision::Approved,
                    Decision::Approved => Decision::Replay,
                    other => other,
                }
            }
            _ => {
                let Subject::Intent(i) = &self.subject else {
                    return Err(Error::Input);
                };
                let status = self.status(&mut tx).await?;
                if status == Decision::Pending {
                    let ttl = if i.lane() == Lane::Red { 300 } else { 600 };
                    let until = i.binding().expires.min(b.now().saturating_add(ttl));
                    sqlx::query(
                        "INSERT INTO approvals(intent,valid_until) VALUES(?,?) RETURNING 1",
                    )
                    .bind(digest)
                    .bind(until)
                    .fetch_one(&mut *tx)
                    .await?;
                    Decision::Approved
                } else {
                    status
                }
            }
        };
        let kind = match action {
            Action::Approve if matches!(self.subject, Subject::Closure(_)) => {
                if d == Decision::Approved {
                    "unknown_closed"
                } else {
                    "closure_rejected"
                }
            }
            Action::Approve if matches!(self.subject, Subject::Attestation(_)) => {
                if d == Decision::Approved {
                    "revocation_attested"
                } else {
                    "attestation_rejected"
                }
            }
            Action::Approve => "approval",
            Action::Stop => "stop",
            Action::Resume => "resume",
        };
        self.event(&mut tx, kind, d).await?;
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
    prior: Option<Digest>,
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
    r.start_view(b.action, &b.hash, &b.confirm, b.prior)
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
