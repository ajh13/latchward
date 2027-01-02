// Fixtures fail on setup errors and missing evidence. Production must return typed errors.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod walkthrough;

use super::*;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
const PERMIT: &str = "permit(principal, action, resource);";
fn repo() -> Inventory {
    Inventory {
        name: "repo".into(),
        provider_id: "r1".into(),
        generation: 1,
    }
}
fn grant() -> Grant {
    Grant {
        id: "g".into(),
        version: 1,
        workload: "agent".into(),
        target: repo(),
        verb: Verb::Issues,
        automatic: [Effect::Read].into(),
        start: 5,
        end: 80,
        expires: 100,
        budget: 2,
        per_minute: 1,
    }
}
fn task() -> Task {
    Task {
        principal: Principal {
            workload: "agent".into(),
            task: "t".into(),
            sender: Digest::of(b"sender"),
            tier: Tier::Enrolled,
            delegation: vec![],
        },
        grant: "g".into(),
        grant_version: 1,
        policy_version: 2,
        epoch: 1,
        target: repo(),
        verb: Verb::Issues,
        expires: 150,
        budget: 3,
    }
}
fn binding(n: u8) -> Binding {
    Binding {
        executor_version: "1".into(),
        obligations: Obligations {
            backup: false,
            rehearsal: false,
            soak_seconds: 0,
            health_checks: 0,
        },
        expires: 140,
        nonce: Digest::of(&[n]),
        idempotency: Digest::of(&[n]),
    }
}
fn read(t: Task, n: u8) -> Intent {
    let repository = t.target.clone();
    Intent::new(t, Operation::Issues { repository }, binding(n)).unwrap()
}
struct Fixture {
    dir: tempfile::TempDir,
    clock: Arc<AtomicU32>,
    b: Broker,
}
async fn broker(path: &Path, rules: &str, clock: Arc<AtomicU32>) -> Broker {
    Broker::new(path, Policy::load(2, rules).unwrap(), move || {
        clock.load(SeqCst)
    })
    .await
    .unwrap()
}
async fn setup(rules: &str, enabled: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(AtomicU32::new(10));
    let b = broker(&dir.path().join("state"), rules, clock.clone()).await;
    b.enroll_resource(&repo(), enabled).await.unwrap();
    b.grant(&grant()).await.unwrap();
    sqlx::query("INSERT INTO agents VALUES(?, 'agent', 200,0,1)")
        .bind(task().principal.sender.hex())
        .execute(&b.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tasks VALUES('seed','t',?,'g',1,1,150,3,0,1)")
        .bind(task().principal.sender.hex())
        .execute(&b.pool)
        .await
        .unwrap();
    Fixture { dir, clock, b }
}
async fn decision(b: &Broker, i: Intent, expected: Decision) {
    let (d, f) = b.admit(&i).await.unwrap();
    assert_eq!(d, expected);
    assert_eq!(f.is_some(), d == Decision::Allow);
    let rows = b.timeline().await.unwrap();
    let last = rows.last().expect("a decision must leave an audit event");
    assert_eq!(last["result"], format!("{expected:?}"));
    assert_eq!(last["intent"], i.digest().unwrap().hex());
    assert_eq!(last["policy"], 2);
    assert_eq!(last["version"], 1);
}
#[tokio::test]
async fn cedar_error() {
    assert!(
        Policy::load(
            1,
            "permit(principal,action,resource) when {context.unknown};"
        )
        .is_err()
    );
    let f=setup(&format!("{PERMIT} forbid(principal, action, resource) when {{ context.generation + 9223372036854775807 > 0 }};"),true).await;
    decision(&f.b, read(task(), 0), Decision::PolicyError).await;
}
#[tokio::test]
async fn distinct_negatives() {
    for (rules, enabled, d) in [
        ("", true, Decision::NotGranted),
        (PERMIT, false, Decision::Disabled),
        (
            "permit(principal,action,resource); forbid(principal,action,resource);",
            true,
            Decision::Denied,
        ),
    ] {
        let f = setup(rules, enabled).await;
        decision(&f.b, read(task(), 0), d).await;
    }
}
#[tokio::test]
async fn expired_grant() {
    let f = setup(PERMIT, true).await;
    for (n, at, d) in [
        (1, 4, Decision::Pending),
        (2, 10, Decision::Allow),
        (3, 11, Decision::Pending),
        (4, 60, Decision::Allow),
        (5, 75, Decision::Pending),
        (6, 100, Decision::Expired),
    ] {
        f.clock.store(at, SeqCst);
        decision(&f.b, read(task(), n), d).await;
    }
}
#[tokio::test]
async fn predicate_edges_are_independent() {
    // Isolate the exclusive end time from rate and remaining budget.
    let f = setup(PERMIT, true).await;
    f.clock.store(80, SeqCst);
    decision(&f.b, read(task(), 1), Decision::Pending).await;
    // The last automatic unit was spent in a different minute.
    let f = setup(PERMIT, true).await;
    sqlx::query("UPDATE grants SET remaining=1")
        .execute(&f.b.pool)
        .await
        .unwrap();
    decision(&f.b, read(task(), 1), Decision::Allow).await;
    f.clock.store(60, SeqCst);
    decision(&f.b, read(task(), 2), Decision::Pending).await;
}

#[tokio::test]
async fn revoked_grant() {
    let f = setup(PERMIT, true).await;
    let i = read(task(), 0);
    f.b.revoke("g").await.unwrap();
    decision(&f.b, i, Decision::Revoked).await;
}
#[tokio::test]
async fn stop_race() {
    let f = setup(PERMIT, true).await;
    let peer = broker(&f.dir.path().join("state"), PERMIT, f.clock.clone()).await;
    let queued = read(task(), 1);
    decision(&peer, read(task(), 0), Decision::Allow).await;
    f.b.stop().await.unwrap();
    decision(&peer, queued, Decision::Stopped).await;
    f.b.resume().await.unwrap();
    decision(&peer, read(task(), 2), Decision::Stopped).await;
}
#[tokio::test]
async fn unknown_resource() {
    let f = setup(PERMIT, true).await;
    let mut t = task();
    t.target.name = "absent".into();
    decision(&f.b, read(t, 0), Decision::UnknownResource).await;
    let mut t = task();
    t.target.generation += 1;
    decision(&f.b, read(t, 1), Decision::Stale).await;
}
#[tokio::test]
async fn restart_restore() {
    let f = setup(PERMIT, true).await;
    let path = f.dir.path().join("state");
    let restored = f.dir.path().join("older");
    let witness = f.dir.path().join("copy");
    f.b.pool.close().await;
    std::fs::copy(&path, &restored).unwrap();
    let b = broker(&path, PERMIT, f.clock.clone()).await;
    b.export(&witness).await.unwrap();
    b.stop().await.unwrap();
    b.resume().await.unwrap();
    b.export(&witness).await.unwrap();
    let previous = b.timeline().await.unwrap();
    b.pool.close().await;
    let b = broker(&path, PERMIT, f.clock.clone()).await;
    assert_eq!(b.timeline().await.unwrap(), previous);
    let r = broker(&restored, PERMIT, f.clock.clone()).await;
    assert!(matches!(r.export(&witness).await, Err(Error::Audit)));
    r.restore(&witness).await.unwrap();
    let log = r.timeline().await.unwrap();
    assert!(log.starts_with(&previous));
    assert_eq!(log.last().unwrap()["epoch"], 4);
    decision(&r, read(task(), 1), Decision::Stopped).await;
    r.resume().await.unwrap();
    let mut t = task();
    t.epoch = 5;
    decision(&r, read(t, 2), Decision::Revoked).await;
    r.export(&witness).await.unwrap();
    assert!(
        sqlx::query("DELETE FROM audit")
            .execute(&r.pool)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn queued_admission_rechecks_stop_under_writer_lock() {
    let f = setup(PERMIT, true).await;
    let mut tx = f.b.begin().await.unwrap();
    sqlx::query("UPDATE control SET paused=1, epoch=epoch+1")
        .execute(&mut *tx)
        .await
        .unwrap();
    f.b.event(&mut tx, None, "stop", Decision::Allow)
        .await
        .unwrap();
    let queued = decision(&f.b, read(task(), 0), Decision::Stopped);
    tokio::pin!(queued);
    tokio::select! {biased;
        ()=&mut queued => unreachable!("writer lock held"),
        ()=std::future::ready(())=>{}
    }
    tx.commit().await.unwrap();
    queued.await;
}

#[tokio::test]
async fn audit_failure_aborts_admission() {
    let f = setup(PERMIT, true).await;
    sqlx::raw_sql("CREATE TRIGGER fail BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='admission' BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&f.b.pool).await.unwrap();
    assert!(matches!(
        f.b.admit(&read(task(), 1)).await,
        Err(Error::Storage)
    ));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admissions")
        .fetch_one(&f.b.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    sqlx::query("DROP TRIGGER fail")
        .execute(&f.b.pool)
        .await
        .unwrap();
    decision(&f.b, read(task(), 1), Decision::Allow).await;
}

async fn enrolled() -> (Fixture, Peer, Handle) {
    let mut f = setup(PERMIT, true).await;
    let n = AtomicU32::new(1);
    f.b.ids = Arc::new(move || Ok(*Digest::of(&n.fetch_add(1, SeqCst).to_be_bytes()).bytes()));
    let p = tls_fixture::handshake().unwrap();
    f.b.enroll(&p, "worker", Tier::Enrolled, 200).await.unwrap();
    f.b.grant(&Grant {
        id: "worker-g".into(),
        workload: "worker".into(),
        ..grant()
    })
    .await
    .unwrap();
    let h = f.b.issue(&p, scope(&repo())).await.unwrap();
    (f, p, h)
}
fn scope(target: &Inventory) -> Scope<'_> {
    Scope {
        grant: "worker-g",
        target,
        verb: Verb::Issues,
        expires: 90,
        budget: 1,
    }
}
async fn refused<T>(b: &Broker, r: Result<T>, expected: Decision) {
    assert!(matches!(r,Err(Error::Refused(d)) if d==expected));
    let rows = b.timeline().await.unwrap();
    let last = rows.last().expect("a decision must leave an audit event");
    assert_eq!(last["result"], format!("{expected:?}"));
    assert_eq!(last["policy"], 2);
    assert_eq!(last["version"], 1);
}
#[tokio::test]
async fn wrong_cert() {
    let (f, p, h) = enrolled().await;
    let other = tls_fixture::handshake().unwrap();
    f.b.enroll(&other, "another", Tier::Enrolled, 200)
        .await
        .unwrap();
    refused(
        &f.b,
        f.b.authenticate(&other, &h, Verb::Issues, &repo()).await,
        Decision::WrongSender,
    )
    .await;
    let wire = h.wire();
    let parsed = Handle::parse(&wire).unwrap();
    f.b.authenticate(&p, &parsed, Verb::Issues, &repo())
        .await
        .unwrap();
    assert_eq!(format!("{h:?}"), "[redacted]");
    assert!(!format!("{:?}", f.b.timeline().await.unwrap()).contains(wire.as_str()));
}
#[tokio::test]
async fn expired_task() {
    let (f, p, h) = enrolled().await;
    f.clock.store(90, SeqCst);
    refused(
        &f.b,
        f.b.authenticate(&p, &h, Verb::Issues, &repo()).await,
        Decision::Expired,
    )
    .await;
}
#[tokio::test]
async fn revoked_task() {
    let (f, p, h) = enrolled().await;
    let s =
        f.b.authenticate(&p, &h, Verb::Issues, &repo())
            .await
            .unwrap();
    let mut bind = binding(1);
    bind.expires = 89;
    let i = Intent::new(
        s.task().clone(),
        Operation::Issues { repository: repo() },
        bind,
    )
    .unwrap();
    f.b.revoke_task(&s).await.unwrap();
    refused(
        &f.b,
        f.b.authenticate(&p, &h, Verb::Issues, &repo()).await,
        Decision::Revoked,
    )
    .await;
    assert_eq!(f.b.dispatch(&s, &i).await.unwrap().0, Decision::Revoked);
    assert_eq!(
        f.b.timeline().await.unwrap().last().unwrap()["result"],
        "Revoked"
    );
}
#[tokio::test]
async fn attenuation() {
    let (f, p, h) = enrolled().await;
    let r = repo();
    for s in [
        Scope {
            budget: 3,
            ..scope(&r)
        },
        Scope {
            verb: Verb::Pull,
            ..scope(&r)
        },
    ] {
        refused(&f.b, f.b.issue(&p, s).await, Decision::NotGranted).await;
    }
    refused(
        &f.b,
        f.b.issue(
            &p,
            Scope {
                expires: 101,
                ..scope(&r)
            },
        )
        .await,
        Decision::Expired,
    )
    .await;
    refused(
        &f.b,
        f.b.authenticate(&p, &h, Verb::Pull, &r).await,
        Decision::NotGranted,
    )
    .await;
    let s = f.b.authenticate(&p, &h, Verb::Issues, &r).await.unwrap();
    let mut bind = binding(4);
    bind.expires = 89;
    let i = Intent::new(
        s.task().clone(),
        Operation::Issues {
            repository: r.clone(),
        },
        bind,
    )
    .unwrap();
    assert_eq!(f.b.dispatch(&s, &i).await.unwrap().0, Decision::Allow);
    refused(
        &f.b,
        f.b.authenticate(&p, &h, Verb::Issues, &r).await,
        Decision::NotGranted,
    )
    .await;
}

use approval::{Action, Review};
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs::prelude::{Url, Uuid, WebauthnBuilder};

fn origin() -> Url {
    Url::parse("https://operator.example.test").unwrap()
}
fn review(b: Arc<Broker>, i: Intent) -> (Review, SoftPasskey) {
    let (auth, passkey, key) = operator_fixture();
    (
        Review::new(b, i, auth, passkey, "https://operator.example.test".into()),
        key,
    )
}
fn operator_fixture() -> (
    webauthn_rs::prelude::Webauthn,
    webauthn_rs::prelude::Passkey,
    SoftPasskey,
) {
    let auth = WebauthnBuilder::new("operator.example.test", &origin())
        .unwrap()
        .build()
        .unwrap();
    let (options, state) = auth
        .start_passkey_registration(Uuid::from_bytes([1; 16]), "operator", "Operator", None)
        .unwrap();
    let mut key = SoftPasskey::new(true);
    let reg = key.do_registration(origin(), options).unwrap();
    let passkey = auth.finish_passkey_registration(&reg, &state).unwrap();
    (auth, passkey, key)
}
async fn approve(b: Arc<Broker>, i: &Intent) {
    let digest = i.digest().unwrap().hex();
    let (r, mut key) = review(b.clone(), i.clone());
    let view = r.summary().await.unwrap();
    assert_eq!(view["hash"], digest);
    let options = r
        .start_view(
            Action::Approve,
            &digest,
            &r.target(),
            serde_json::from_value(view["prior"].clone()).unwrap(),
        )
        .await
        .unwrap();
    let proof = key.do_authentication(origin(), options).unwrap();
    assert_eq!(
        r.finish(Action::Approve, &digest, &proof).await.unwrap(),
        Decision::Approved
    );
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["result"],
        "Approved"
    );
}
async fn pull_setup() -> (Fixture, Session, Intent) {
    let (f, p, _) = enrolled().await;
    sqlx::query("UPDATE agents SET expires=1500 WHERE workload='worker'")
        .execute(&f.b.pool)
        .await
        .unwrap();
    f.b.grant(&Grant {
        id: "write".into(),
        workload: "worker".into(),
        verb: Verb::Pull,
        expires: 1200,
        end: 1100,
        automatic: [Effect::Publish].into(),
        ..grant()
    })
    .await
    .unwrap();
    let r = repo();
    let h =
        f.b.issue(
            &p,
            Scope {
                grant: "write",
                target: &r,
                verb: Verb::Pull,
                expires: 850,
                budget: 2,
            },
        )
        .await
        .unwrap();
    let s = f.b.authenticate(&p, &h, Verb::Pull, &r).await.unwrap();
    let op = Operation::Pull {
        source: Source {
            repository: r,
            commit: "a".repeat(40),
            pr_head: "b".repeat(40),
        },
        head: "fix".into(),
        base: "main".into(),
        title: "Synthetic".into(),
    };
    let i = Intent::new(
        s.task().clone(),
        op,
        Binding {
            expires: 810,
            ..binding(4)
        },
    )
    .unwrap();
    assert_eq!(f.b.dispatch(&s, &i).await.unwrap().0, Decision::Pending);
    (f, s, i)
}
#[tokio::test]
async fn approval_replay() {
    let (f, s, i) = pull_setup().await;
    let b = Arc::new(f.b);
    approve(b.clone(), &i).await;
    let (left, right) = tokio::join!(b.dispatch(&s, &i), b.dispatch(&s, &i));
    let decisions = [left.unwrap().0, right.unwrap().0];
    assert!(decisions.contains(&Decision::Allow) && decisions.contains(&Decision::Replay));
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["result"],
        "Replay"
    );
}
#[tokio::test]
async fn approval_expiry() {
    let (f, s, i) = pull_setup().await;
    let b = Arc::new(f.b);
    approve(b.clone(), &i).await;
    f.clock.store(610, SeqCst);
    assert!(i.binding().expires > 610);
    assert_eq!(b.dispatch(&s, &i).await.unwrap().0, Decision::Expired);
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["result"],
        "Expired"
    );
}
#[tokio::test]
async fn approval_mismatch() {
    let (f, _, i) = pull_setup().await;
    let hash = i.digest().unwrap().hex();
    let b = Arc::new(f.b);
    let (r, mut key) = review(b.clone(), i);
    let opts = r.start(Action::Approve, &hash, "").await.unwrap();
    let proof = key.do_authentication(origin(), opts).unwrap();
    for (id, expected) in [
        ("other", Decision::Mismatch),
        (hash.as_str(), Decision::Replay),
    ] {
        assert_eq!(
            r.finish(Action::Approve, id, &proof).await.unwrap(),
            expected
        );
        assert_eq!(
            b.timeline().await.unwrap().last().unwrap()["result"],
            format!("{expected:?}")
        );
    }
}

#[tokio::test]
async fn approval_controls() {
    let (f, s, i) = pull_setup().await;
    let hash = i.digest().unwrap().hex();
    let b = Arc::new(f.b);
    let (r, mut key) = review(b.clone(), i.clone());
    let opts = r.start(Action::Approve, &hash, "").await.unwrap();
    let proof = key.do_authentication(origin(), opts).unwrap();
    f.clock.store(70, SeqCst);
    assert_eq!(
        r.finish(Action::Approve, &hash, &proof).await.unwrap(),
        Decision::Expired
    );
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["result"],
        "Expired"
    );
    for a in [Action::Stop, Action::Resume] {
        let opts = r.start(a, &hash, "").await.unwrap();
        let proof = key.do_authentication(origin(), opts).unwrap();
        assert_eq!(r.finish(a, &hash, &proof).await.unwrap(), Decision::Allow);
        assert_eq!(b.dispatch(&s, &i).await.unwrap().0, Decision::Stopped);
        assert_eq!(
            b.timeline().await.unwrap().last().unwrap()["result"],
            "Stopped"
        );
    }
}

use axum::{
    body::{Body, to_bytes},
    http::Request as Http,
};
use github::Channel;
use latchward_github::Fixture as Github;
use serde_json::{Value, json};
use tower::ServiceExt;
async fn rpc(c: &Arc<Channel>, method: &str, params: Value) -> Value {
    let req = Http::post("/mcp")
        .header("host", "gateway.test")
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .header("mcp-protocol-version", "2025-11-25")
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string(),
        ))
        .unwrap();
    let res = latchward_mcp::router(c.clone()).oneshot(req).await.unwrap();
    let code = res.status();
    let bytes = to_bytes(res.into_body(), 16384).await.unwrap();
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&bytes));
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v.get("result").is_some(), "{v}");
    v["result"].clone()
}
async fn issue_call(c: &Arc<Channel>, repo: &str) -> Value {
    rpc(
        c,
        "tools/call",
        json!({"name":"issue.list","arguments":{"key":"one","repo":repo}}),
    )
    .await["structuredContent"]
        .clone()
}
#[tokio::test]
async fn list_issues() {
    let (f, p, h) = enrolled().await;
    let b = Arc::new(f.b);
    let git = Arc::new(Github::default());
    let c = Arc::new(Channel::new(b.clone(), p, h, repo(), git.clone()));
    let list = rpc(&c, "tools/list", json!({})).await;
    assert_eq!(
        list["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["issue.list", "pull_request.create"]
    );
    let result = issue_call(&c, "repo").await;
    assert_eq!(result["numbers"], json!([41, 53]));
    assert_eq!(git.calls(), Some(1));
    let log = b.timeline().await.unwrap();
    let kinds: Vec<_> = log
        .iter()
        .filter(|v| v["intent"] == result["intent"])
        .map(|v| v["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["intent", "admission", "confirmed", "release"]);
    assert!(!format!("{log:?}{result}").contains("untrusted-sentinel"));
}
#[tokio::test]
async fn approve_create_reconcile() {
    let (f, p, _) = enrolled().await;
    f.b.grant(&Grant {
        id: "write".into(),
        workload: "worker".into(),
        verb: Verb::Pull,
        automatic: [Effect::Publish].into(),
        ..grant()
    })
    .await
    .unwrap();
    let h =
        f.b.issue(
            &p,
            Scope {
                grant: "write",
                verb: Verb::Pull,
                budget: 2,
                ..scope(&repo())
            },
        )
        .await
        .unwrap();
    let b = Arc::new(f.b);
    let git = Arc::new(Github::default());
    let c = Arc::new(Channel::new(b.clone(), p, h, repo(), git.clone()));
    let params = json!({"name":"pull_request.create","arguments":{"repo":"repo","head":"fix","base":"main","title":"Synthetic PR","key":"x"}});
    let pending = rpc(&c, "tools/call", params.clone()).await["structuredContent"].clone();
    assert_eq!(pending["status"], "Pending");
    assert_eq!(git.calls(), Some(0));
    let id = Digest::parse(pending["intent"].as_str().unwrap()).unwrap();
    approve(b.clone(), &c.review(id).unwrap()).await;
    let result = rpc(&c, "tools/call", params.clone()).await;
    assert_eq!(result["structuredContent"]["numbers"], json!([100]));
    assert_eq!(git.reconcile(id), Some(100));
    assert_eq!(
        rpc(&c, "tools/call", params).await["structuredContent"]["status"],
        "Replay"
    );
    assert_eq!(git.calls(), Some(1));
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["result"],
        "Replay"
    );
}
#[tokio::test]
async fn wrong_repo() {
    let (f, p, h) = enrolled().await;
    let b = Arc::new(f.b);
    let git = Arc::new(Github::default());
    let c = Arc::new(Channel::new(b.clone(), p, h, repo(), git.clone()));
    assert_eq!(issue_call(&c, "other").await["status"], "NotGranted");
    assert_eq!(git.calls(), Some(0));
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["result"],
        "NotGranted"
    );
}
#[tokio::test]
async fn idempotency_conflict() {
    let (f, p, _) = enrolled().await;
    let h =
        f.b.issue(
            &p,
            Scope {
                budget: 2,
                ..scope(&repo())
            },
        )
        .await
        .unwrap();
    let b = Arc::new(f.b);
    let git = Arc::new(Github::default());
    let c = Arc::new(Channel::new(b.clone(), p, h, repo(), git.clone()));
    assert_eq!(issue_call(&c, "repo").await["status"], "Confirmed");
    assert_eq!(issue_call(&c, "other").await["status"], "Conflict");
    assert_eq!(git.calls(), Some(1));
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["result"],
        "Conflict"
    );
}
#[tokio::test]
async fn frame_limit_and_forgery() {
    let (f, p, h) = enrolled().await;
    let b = Arc::new(f.b);
    let git = Arc::new(Github::default());
    let c = Arc::new(Channel::new(b.clone(), p, h, repo(), git.clone()));
    for arg in [
        r#""lane":"green""#,
        r#""plan":{}"#,
        r#""effects":[]"#,
        r#""repo":"repo""#,
    ] {
        let frame = format!(
            r#"{{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{{"name":"issue.list","arguments":{{"repo":"repo","key":"a",{arg}}}}}}}"#
        );
        let req = Http::post("/mcp").body(Body::from(frame)).unwrap();
        let res = latchward_mcp::router(c.clone()).oneshot(req).await.unwrap();
        assert_eq!(res.status(), 403);
        assert_eq!(
            b.timeline().await.unwrap().last().unwrap()["result"],
            "Denied"
        );
    }
    for _ in 4..60 {
        assert!(c.admit_frame(true).await);
    }
    assert!(!c.admit_frame(true).await);
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["result"],
        "Denied"
    );
    assert_eq!(git.calls(), Some(0));
}

mod authority_writes;
mod boundary;
mod incident;
mod quarantine;
mod rollout;
mod rollout_authority;
mod scoped_policy;
mod witness;

// SQLite runs outside the runtime. Prevent Tokio from auto-advancing
// through a timeout while that thread is completing an operation.
async fn fixed_clock() -> tokio::sync::oneshot::Sender<()> {
    let (hold, release) = tokio::sync::oneshot::channel();
    let (ready, started) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let _ = ready.send(());
        let _ = release.blocking_recv();
    });
    started.await.unwrap();
    hold
}
