#![allow(clippy::unwrap_used, clippy::expect_used)]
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
    let last = rows.last().unwrap();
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
    let p = tls_fixture::peer();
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
    let last = rows.last().unwrap();
    assert_eq!(last["result"], format!("{expected:?}"));
    assert_eq!(last["policy"], 2);
    assert_eq!(last["version"], 1);
}
#[tokio::test]
async fn wrong_cert() {
    let (f, p, h) = enrolled().await;
    let other = tls_fixture::peer();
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
