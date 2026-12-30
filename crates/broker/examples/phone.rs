#![forbid(unsafe_code)]
//! Opt-in loopback test harness. No real account, remote provider or deployment.
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::post,
};
use latchward_broker::{
    Broker, Decision, Error, Grant, Peer, Policy, Scope, approval::Review, deployment::Simulation,
};
use latchward_core::*;
use std::{
    sync::{Arc, Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;
use webauthn_rs::prelude::{
    CreationChallengeResponse, PasskeyRegistration, RegisterPublicKeyCredential, Url, Uuid,
    Webauthn, WebauthnBuilder,
};
#[path = "../src/tls_fixture.rs"]
mod tls_fixture;

const ORIGIN: &str = "http://localhost:8124";
type Failure = Box<dyn std::error::Error + Send + Sync>;
struct Exercise {
    broker: Arc<Broker>,
    intent: Intent,
    registration: Mutex<Option<(Webauthn, PasskeyRegistration)>>,
    review: OnceLock<Router>,
}
fn private(h: &HeaderMap) -> Result<(), StatusCode> {
    if h.get("origin").is_some_and(|v| v == ORIGIN)
        && h.get("host").is_some_and(|v| v == "localhost:8124")
    {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}
async fn options(
    State(e): State<Arc<Exercise>>,
    h: HeaderMap,
) -> Result<Json<CreationChallengeResponse>, StatusCode> {
    private(&h)?;
    if e.review.get().is_some() {
        return Err(StatusCode::CONFLICT);
    }
    let fail = StatusCode::INTERNAL_SERVER_ERROR;
    let url = Url::parse(ORIGIN).map_err(|_| fail)?;
    let auth = WebauthnBuilder::new("localhost", &url)
        .and_then(|builder| builder.build())
        .map_err(|_| fail)?;
    let (opts, state) = auth
        .start_passkey_registration(
            Uuid::from_bytes([13; 16]),
            "fixture",
            "Latchward test only",
            None,
        )
        .map_err(|_| fail)?;
    *e.registration.lock().map_err(|_| fail)? = Some((auth, state));
    Ok(Json(opts))
}
async fn register(
    State(e): State<Arc<Exercise>>,
    h: HeaderMap,
    Json(reg): Json<RegisterPublicKeyCredential>,
) -> Result<StatusCode, StatusCode> {
    private(&h)?;
    let (auth, state) = e
        .registration
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .take()
        .ok_or(StatusCode::CONFLICT)?;
    let passkey = auth
        .finish_passkey_registration(&reg, &state)
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let review = Review::new(
        e.broker.clone(),
        e.intent.clone(),
        auth,
        passkey,
        ORIGIN.into(),
    );
    e.review
        .set(Arc::new(review).router())
        .map_err(|_| StatusCode::CONFLICT)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn review(State(e): State<Arc<Exercise>>, req: Request) -> Response {
    if let Some(app) = e.review.get() {
        return app
            .clone()
            .oneshot(req)
            .await
            .unwrap_or_else(|never| match never {});
    }
    if req.uri().path() != "/" {
        return StatusCode::NOT_FOUND.into_response();
    }
    Html(include_str!("phone.html")).into_response()
}
fn now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|v| v.as_secs().try_into().ok())
        .unwrap_or(u32::MAX)
}
async fn harness(dir: &std::path::Path, clock: fn() -> u32) -> Result<Router, Failure> {
    let now = clock();
    let expires = now.checked_add(900).ok_or(Error::Input)?;
    let b = Arc::new(
        Broker::new(
            &dir.join("exercise.db"),
            Policy::load(
                1,
                "permit(principal,action,resource) when {context.verb == \"Deploy\"};",
            )?,
            clock,
        )
        .await?,
    );
    let mut snapshot = latchward_synthetic::scenario::snapshot();
    snapshot.evidence.backup_until = expires;
    snapshot.candidate.config.hash = Digest::of(b"updated fixture configuration");
    let p = tls_fixture::handshake()?;
    b.enroll(&p, "review-fixture", Tier::Enrolled, expires)
        .await?;
    for r in [
        &snapshot.source.repository,
        &snapshot.environment,
        &snapshot.service,
    ] {
        b.enroll_resource(r, true).await?
    }
    b.bind_service(&snapshot).await?;
    b.grant(&Grant {
        id: "example".into(),
        version: 1,
        workload: "review-fixture".into(),
        target: snapshot.service.clone(),
        verb: Verb::Deploy,
        automatic: [Effect::Image].into(),
        start: now,
        end: expires,
        expires,
        budget: 1,
        per_minute: 1,
    })
    .await?;
    let h = b
        .issue(
            &p,
            Scope {
                grant: "example",
                target: &snapshot.service,
                verb: Verb::Deploy,
                expires,
                budget: 1,
            },
        )
        .await?;
    let s = b
        .authenticate(&p, &h, Verb::Deploy, &snapshot.service)
        .await?;
    let intent = snapshot.plan(s.task().clone(), Digest::of(b"single fixture"), expires)?;
    let sim = Simulation::new(&b, snapshot, &dir.join("executor.db")).await?;
    if !matches!(
        sim.admit(&b, &s, &intent).await,
        Err(Error::Refused(Decision::Pending))
    ) {
        return Err(Error::Input.into());
    }
    let state = Arc::new(Exercise {
        broker: b,
        intent,
        registration: Mutex::default(),
        review: OnceLock::new(),
    });
    Ok(Router::new()
        .route("/setup", post(options))
        .route("/register", post(register))
        .fallback(review)
        .with_state(state))
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let dir = tempfile::tempdir()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8124").await?;
    let app = harness(dir.path(), now).await?;
    println!("Synthetic review only. Open {ORIGIN} locally. Stop with Ctrl-C.");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use serde_json::{Value, json};
    use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};

    async fn post_json(app: &Router, path: &str, body: Value) -> Result<Value, Failure> {
        let r = Request::post(path)
            .header("origin", ORIGIN)
            .header("host", "localhost:8124")
            .header("content-type", "application/json")
            .header("x-latchward", "review")
            .body(Body::from(body.to_string()))?;
        let response = app.clone().oneshot(r).await?;
        assert!(
            response.status().is_success(),
            "{path} {}",
            response.status()
        );
        let buf = to_bytes(response.into_body(), 32768).await?;
        if buf.is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&buf)?)
    }
    #[tokio::test]
    async fn phone_ceremony() -> Result<(), Failure> {
        let dir = tempfile::tempdir()?;
        let app = harness(dir.path(), || 1_800_000_000).await?;
        let opts = serde_json::from_value(post_json(&app, "/setup", json!({})).await?)?;
        let mut key = SoftPasskey::new(true);
        let reg = key
            .do_registration(Url::parse(ORIGIN)?, opts)
            .map_err(|_| Error::Input)?;
        post_json(&app, "/register", json!(reg)).await?;
        let review = post_json(&app, "/review", json!({})).await?;
        assert_eq!(review["status"], "Pending");
        let mut params = json!({"action":"approve","hash":review["hash"],"confirm":""});
        let opts = serde_json::from_value(post_json(&app, "/start", params.clone()).await?)?;
        params["credential"] = json!(
            key.do_authentication(Url::parse(ORIGIN)?, opts)
                .map_err(|_| Error::Input)?
        );
        assert_eq!(
            post_json(&app, "/finish", params).await?["status"],
            "Approved"
        );
        Ok(())
    }
}
