use super::*;
use crate::delivery::DeliveryWorker;
use latchward_synthetic::witness::{
    delivery::Recovery,
    monitor::alerts::{AlertPin, Notice},
    timing::lag::Backlog,
};
use std::path::Path;

fn now() -> Sample {
    Sample { wall: 12, tick: 12 }
}

async fn fail_confirmation(path: &Path) -> SqlitePool {
    let log = SqlitePool::connect_with(SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER offline BEFORE INSERT ON transport WHEN NEW.position=4 BEGIN SELECT RAISE(IGNORE); END")
        .execute(&log).await.unwrap();
    log
}

#[tokio::test]
async fn only_verified_monitor_gap_can_resume() {
    for damage in ["source", "witness", "monitor", "outage", "guard", "none"] {
        let (_dir, mut p, db) = setup().await;
        let w = lab(41).await;
        let path = w._dir.path().join("history");
        let witness = w._dir.path().join("witness");
        let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
        send(&mut d, &mut p, &db, 1, Link::Online).await.unwrap();
        let before = d.pins(&p).unwrap();
        let log = fail_confirmation(&path).await;
        decide(&db, &mut p, &[event()], 12).await.unwrap();
        assert_eq!(
            send(&mut d, &mut p, &db, 2, Link::Online).await,
            Err(Incident::Monitor(Alert::Offline))
        );
        assert_eq!(p.backlog(now()).unwrap(), Backlog::CaughtUp);
        let mut expected = d.pins(&p).unwrap();
        let head = d.head();
        assert_eq!(head.position(), 3);
        let confirmed = p.position();
        drop((d, p));
        sqlx::query("DROP TRIGGER offline")
            .execute(&log)
            .await
            .unwrap();
        match damage {
            "source" => expected.source = before.source,
            "witness" => expected.witness = before.witness,
            "monitor" => expected.monitor = before.monitor,
            "outage" => expected.alerts = before.alerts,
            "guard" => {
                sqlx::query("DROP TRIGGER transport_unique")
                    .execute(&log)
                    .await
                    .unwrap();
            }
            _ => {}
        }
        let mut incidents = vec![];
        let result = Recovery {
            verifier: &w.verifier,
            db: &db,
            run: id(33),
            monitor: &path,
            witness: &witness,
            expected,
        }
        .resume(
            Ed25519KeyPair::from_seed_unchecked(id(41).bytes()).unwrap(),
            || 12,
            now(),
            |e| incidents.push(*e),
        )
        .await;
        if damage != "none" {
            assert!(result.is_err());
            assert_eq!(incidents.len(), 1);
            assert!(matches!(
                Evidence::read(&path, &w.verifier, head, |_| {})
                    .await
                    .unwrap()
                    .pending(),
                Pending::Sending(_)
            ));
            assert_eq!(count(&w.db).await, 2);
            continue;
        }
        let (mut p, mut d) = result.unwrap();
        assert!(incidents.is_empty());
        let evidence = Evidence::read(&path, &w.verifier, d.head(), |_| {})
            .await
            .unwrap();
        assert_eq!(evidence.gaps(), 1);
        assert_eq!(evidence.pending(), Pending::Idle);
        assert!(evidence.last_good() == confirmed);
        assert_eq!(p.backlog(now()).unwrap(), Backlog::Blocked);
        assert_eq!(count(&w.db).await, 2);
        assert_eq!(
            send(&mut d, &mut p, &db, 3, Link::Online).await,
            Ok(Credit::Fresh)
        );
        let after = Evidence::read(&path, &w.verifier, d.head(), |_| {})
            .await
            .unwrap();
        assert_eq!(after.gaps(), 1);
        assert_eq!(after.last_good().number, 3);
        assert_eq!(counts(&db).await, (1, 1));
    }
}

#[tokio::test]
async fn recovery_cannot_clear_an_integrity_alarm() {
    let (_dir, mut p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let witness = w._dir.path().join("witness");
    let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let mut expected = d.pins(&p).unwrap();
    w.clock.store(18, SeqCst);
    assert_eq!(
        send(&mut d, &mut p, &db, 1, Link::Online).await,
        Err(Incident::Source(Fault::Clock))
    );
    assert!(d.pins(&p).is_err());
    expected.monitor = d.head();
    expected.alerts = d.alert_pin();
    let head = d.head();
    drop((d, p));
    let mut notes = vec![];
    let result = Recovery {
        verifier: &w.verifier,
        db: &db,
        run: id(33),
        monitor: &path,
        witness: &witness,
        expected,
    }
    .resume(
        Ed25519KeyPair::from_seed_unchecked(id(41).bytes()).unwrap(),
        || 12,
        now(),
        |e| notes.push(*e),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(notes.len(), 1);
    let evidence = Evidence::read(&path, &w.verifier, head, |_| {})
        .await
        .unwrap();
    assert_eq!(evidence.alarm(), Some(Alert::Source(Fault::Clock)));
    assert_eq!(evidence.gaps(), 0);
}

#[tokio::test]
async fn worker_health_requires_monitor_confirmation() {
    let (_dir, p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let (q, mut worker) = DeliveryWorker::new(p, db.clone(), d, now);
    assert_eq!(worker.health().await, Backlog::Unverified);
    worker
        .run_until(|| Link::Online, |_| {}, std::future::ready(()))
        .await
        .unwrap();
    assert_eq!(worker.health().await, Backlog::CaughtUp);
    super::schedule::publish(&q).await;
    assert_eq!(worker.health().await, Backlog::Pending(0));
    let _log = fail_confirmation(&path).await;
    let mut reports = vec![];
    let reason = Incident::Monitor(Alert::Offline);
    assert_eq!(
        worker
            .run_until(|| Link::Online, |r| reports.push(r), std::future::ready(()))
            .await,
        Err(reason.clone())
    );
    assert_eq!(reports, [Err(reason)]);
    assert_eq!(worker.health().await, Backlog::Blocked);
    assert_eq!(worker.head().position(), 3);
    assert_eq!(count(&w.db).await, 2);
    assert_eq!(worker.pins().await.unwrap().witness.number, 2);
}

#[tokio::test]
async fn independent_outage_survives_process_restart() {
    const PATH: &str = "LATCHWARD_FIXTURE_NOTICE";
    let w = lab(41).await;
    if let Some(path) = std::env::var_os(PATH) {
        let expected: AlertPin =
            serde_json::from_str(&std::env::var("LATCHWARD_FIXTURE_PIN").unwrap()).unwrap();
        let alerts = Notice::read(Path::new(&path), &w.verifier, expected)
            .await
            .unwrap();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].cause, Incident::Unavailable);
        assert_eq!(alerts[1].cause, Incident::Monitor(Alert::Offline));
        assert_eq!(alerts[1].confirmed.number, 0);
        assert_eq!(alerts[1].source.sequence, 1);
        assert!(alerts[1].gap.is_some());
        println!("independent alerts verified");
        return;
    }
    let (_dir, mut p, db) = setup().await;
    let path = w._dir.path().join("history");
    let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    decide(&db, &mut p, &[event()], 1).await.unwrap();
    assert_eq!(
        send(&mut d, &mut p, &db, 1, Link::Offline).await,
        Err(Incident::Unavailable)
    );
    let stale = d.alert_pin();
    let _log = fail_confirmation(&path).await;
    assert_eq!(
        send(&mut d, &mut p, &db, 2, Link::Online).await,
        Err(Incident::Monitor(Alert::Offline))
    );
    let expected = d.alert_pin();
    drop((d, p));
    assert!(Notice::read(&path, &w.verifier, stale).await.is_err());
    let output=std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","tests::witness::source::delivery::recovery::independent_outage_survives_process_restart","--nocapture"])
        .env(PATH,&path).env("LATCHWARD_FIXTURE_PIN",serde_json::to_string(&expected).unwrap()).output().unwrap();
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("independent alerts verified")
    );
}

#[tokio::test]
async fn failed_independent_alert_stops_delivery() {
    let (_dir, mut p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let old = d.alert_pin();
    let log = SqlitePool::connect_with(
        SqliteConnectOptions::new().filename(w._dir.path().join("history.alerts")),
    )
    .await
    .unwrap();
    sqlx::query("CREATE TRIGGER offline BEFORE INSERT ON notices BEGIN SELECT RAISE(IGNORE); END")
        .execute(&log)
        .await
        .unwrap();
    let reason = send(&mut d, &mut p, &db, 1, Link::Offline)
        .await
        .unwrap_err();
    assert!(matches!(
        reason,
        Incident::AlertStorage {
            original: Alert::Unavailable,
            ..
        }
    ));
    assert!(!reason.retryable());
    assert_eq!(
        send(&mut d, &mut p, &db, 2, Link::Online).await,
        Err(reason)
    );
    assert!(old == d.alert_pin());
    assert_eq!(count(&w.db).await, 0);
}

#[tokio::test]
async fn lost_monitor_history_blocks_previously_healthy_queue() {
    let (_dir, p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let (q, mut worker) = DeliveryWorker::new(p, db.clone(), d, now);
    worker
        .run_until(|| Link::Online, |_| {}, std::future::ready(()))
        .await
        .unwrap();
    assert_eq!(q.health().await, Backlog::CaughtUp);
    let log = SqlitePool::connect_with(SqliteConnectOptions::new().filename(&path))
        .await
        .unwrap();
    sqlx::raw_sql("DROP TRIGGER transport_permanent;DELETE FROM transport WHERE position=1")
        .execute(&log)
        .await
        .unwrap();
    assert_eq!(q.health().await, Backlog::Blocked);
    let notes = Notice::read(&path, &w.verifier, worker.pins().await.unwrap().alerts)
        .await
        .unwrap();
    assert_eq!(
        notes.last().unwrap().cause,
        Incident::Monitor(Alert::Invalid)
    );
    assert_eq!(
        worker
            .run_until(|| Link::Online, |_| {}, std::future::ready(()))
            .await,
        Err(Incident::Monitor(Alert::Invalid))
    );
    assert_eq!(count(&w.db).await, 1);
}

#[tokio::test]
async fn skipped_source_commit_alerts_without_waking_delivery() {
    let (_dir, p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let (q, mut worker) = DeliveryWorker::new(p, db.clone(), d, now);
    worker
        .run_until(|| Link::Online, |_| {}, std::future::ready(()))
        .await
        .unwrap();
    sqlx::query(
        "CREATE TRIGGER skip BEFORE INSERT ON source_events BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(&db)
    .await
    .unwrap();
    let mut alarms = vec![];
    assert_eq!(
        q.commit(&[event()], async |_| Ok(()), |e| alarms.push(*e))
            .await,
        Err(Fault::Storage)
    );
    assert_eq!(alarms, [Fault::Storage]);
    assert_eq!(q.health().await, Backlog::Blocked);
    let notes = Notice::read(&path, &w.verifier, worker.pins().await.unwrap().alerts)
        .await
        .unwrap();
    assert_eq!(
        notes.last().unwrap().cause,
        Incident::Source(Fault::Storage)
    );
    assert_eq!(count(&w.db).await, 1);
    assert_eq!(counts(&db).await, (0, 0));
}

#[tokio::test]
async fn queue_cannot_credit_a_dropped_worker() {
    let (_dir, p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let (q, mut worker) = DeliveryWorker::new(p, db, d, now);
    worker
        .run_until(|| Link::Online, |_| {}, std::future::ready(()))
        .await
        .unwrap();
    assert_eq!(q.health().await, Backlog::CaughtUp);
    drop(worker);
    assert_eq!(q.health().await, Backlog::Blocked);
    let notes = Notice::read(&path, &w.verifier, q.alert_pin().await)
        .await
        .unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].cause, Incident::Interrupted);
    assert_eq!(count(&w.db).await, 1);
}

#[tokio::test]
async fn missing_alert_history_blocks_credit_after_transport_recovers() {
    let (_dir, p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let mut p = p;
    assert_eq!(
        send(&mut d, &mut p, &db, 1, Link::Offline).await,
        Err(Incident::Unavailable)
    );
    assert_eq!(
        send(&mut d, &mut p, &db, 2, Link::Online).await,
        Ok(Credit::Retried)
    );
    let (q, mut worker) = DeliveryWorker::new(p, db, d, now);
    worker
        .run_until(|| Link::Online, |_| {}, std::future::ready(()))
        .await
        .unwrap();
    assert_eq!(q.health().await, Backlog::CaughtUp);
    let log = SqlitePool::connect_with(
        SqliteConnectOptions::new().filename(w._dir.path().join("history.alerts")),
    )
    .await
    .unwrap();
    for sql in [
        "UPDATE notices SET body=x'00'",
        "DELETE FROM notices",
        "INSERT OR REPLACE INTO notices SELECT * FROM notices",
    ] {
        assert!(sqlx::query(sql).execute(&log).await.is_err());
    }
    sqlx::raw_sql("DROP TRIGGER permanent;DELETE FROM notices")
        .execute(&log)
        .await
        .unwrap();
    assert_eq!(q.health().await, Backlog::Blocked);
    assert!(matches!(
        worker
            .run_until(|| Link::Online, |_| {}, std::future::ready(()))
            .await,
        Err(Incident::AlertStorage { .. })
    ));
    assert_eq!(count(&w.db).await, 2);
}

#[tokio::test]
async fn gap_cannot_be_transplanted_between_signed_heads_for_one_request() {
    let (_dir, mut p, db) = setup().await;
    let (_dir2, mut other, db2) = setup().await;
    let a = lab(41).await;
    let b = lab(41).await;
    b.clock.store(13, SeqCst);
    let path = a._dir.path().join("history");
    let path2 = b._dir.path().join("history");
    let mut first = Delivery::new(a.channel, a.monitor.record(&path).await.unwrap());
    let mut second = Delivery::new(b.channel, b.monitor.record(&path2).await.unwrap());
    for (d, source, pool, history) in [
        (&mut first, &mut p, &db, &path),
        (&mut second, &mut other, &db2, &path2),
    ] {
        let log = SqlitePool::connect_with(SqliteConnectOptions::new().filename(history))
            .await
            .unwrap();
        sqlx::query("CREATE TRIGGER offline BEFORE INSERT ON transport WHEN NEW.position=2 BEGIN SELECT RAISE(IGNORE); END").execute(&log).await.unwrap();
        assert_eq!(
            send(d, source, pool, 1, Link::Online).await,
            Err(Incident::Monitor(Alert::Offline))
        );
        sqlx::query("DROP TRIGGER offline")
            .execute(&log)
            .await
            .unwrap();
    }
    let mut expected = second.pins(&other).unwrap();
    assert_ne!(p.position().checkpoint, other.position().checkpoint);
    expected.monitor = first.head();
    expected.alerts = first.alert_pin();
    let head = first.head();
    drop((first, second, p, other));
    let mut notes = vec![];
    let result = Recovery {
        verifier: &a.verifier,
        db: &db2,
        run: id(33),
        monitor: &path,
        witness: &b._dir.path().join("witness"),
        expected,
    }
    .resume(
        Ed25519KeyPair::from_seed_unchecked(id(41).bytes()).unwrap(),
        || 13,
        now(),
        |e| notes.push(*e),
    )
    .await;
    assert_eq!(result.err(), Some(Fault::Chain));
    assert_eq!(notes, [Fault::Chain]);
    assert_eq!(
        Evidence::read(&path, &a.verifier, head, |_| {})
            .await
            .unwrap()
            .gaps(),
        0
    );
}

#[tokio::test]
async fn trusted_monitor_records_foreign_channel_refusal() {
    let (_dir, mut p, db) = setup().await;
    let w = lab(41).await;
    let foreign = lab(42).await;
    let path = w._dir.path().join("history");
    let mut d = Delivery::new(foreign.channel, w.monitor.record(&path).await.unwrap());
    assert_eq!(
        send(&mut d, &mut p, &db, 1, Link::Online).await,
        Err(Incident::Source(Fault::Scope))
    );
    let evidence = Evidence::read(&path, &w.verifier, d.head(), |_| {})
        .await
        .unwrap();
    assert_eq!(evidence.alarm(), Some(Alert::Source(Fault::Scope)));
    assert_eq!(count(&foreign.db).await, 0);
}

#[tokio::test]
async fn health_rejects_missing_source_confirmation() {
    let (_dir, p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let (q, mut worker) = DeliveryWorker::new(p, db.clone(), d, now);
    worker
        .run_until(|| Link::Online, |_| {}, std::future::ready(()))
        .await
        .unwrap();
    assert_eq!(q.health().await, Backlog::CaughtUp);
    sqlx::raw_sql("DROP TRIGGER receipt_permanent; DELETE FROM source_receipts")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(q.health().await, Backlog::Blocked);
    let notes = Notice::read(&path, &w.verifier, worker.pins().await.unwrap().alerts)
        .await
        .unwrap();
    assert_eq!(notes.last().unwrap().cause, Incident::Source(Fault::Chain));
    assert_eq!(count(&w.db).await, 1);
}
