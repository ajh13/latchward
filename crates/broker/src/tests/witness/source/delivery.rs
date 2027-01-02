use super::*;
use latchward_synthetic::witness::{
    delivery::{Delivery, Incident, Link},
    monitor::{
        Alert,
        history::{Evidence, Pending},
    },
    timing::{Credit, Sample},
};

async fn send(
    d: &mut Delivery,
    p: &mut Publisher,
    db: &SqlitePool,
    challenge: u8,
    link: Link,
) -> std::result::Result<Credit, Incident> {
    let mut alarms = Vec::new();
    let result = d
        .attempt(
            p,
            db,
            id(challenge),
            link,
            || Sample { wall: 12, tick: 12 },
            |a| alarms.push(*a),
        )
        .await;
    assert_eq!(
        alarms,
        result
            .as_ref()
            .err()
            .copied()
            .into_iter()
            .collect::<Vec<_>>()
    );
    result
}

#[tokio::test]
async fn monitored_delivery_survives_offline_and_lost_reply() {
    let (_dir, mut p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    decide(&db, &mut p, &[event()], 1).await.unwrap();
    for (link, expected) in [(Link::Offline, 0), (Link::LoseReply, 1)] {
        assert_eq!(
            send(&mut d, &mut p, &db, 1, link).await,
            Err(Incident::Unavailable)
        );
        assert_eq!(count(&w.db).await, expected);
        let evidence = Evidence::read(&path, &w.verifier, d.head(), |_| {})
            .await
            .unwrap();
        assert!(evidence.last_good() == start());
        assert!(matches!(evidence.pending(), Pending::Retry(_)));
    }
    decide(&db, &mut p, &[event()], 12).await.unwrap();
    assert_eq!(
        send(&mut d, &mut p, &db, 2, Link::Online).await,
        Ok(Credit::Retried)
    );
    assert_eq!(p.position().tip.sequence, 1);
    assert_eq!(
        send(&mut d, &mut p, &db, 3, Link::Online).await,
        Ok(Credit::Fresh)
    );
    let evidence = Evidence::read(&path, &w.verifier, d.head(), |_| {})
        .await
        .unwrap();
    assert!(evidence.last_good() == p.position());
    assert_eq!(evidence.pending(), Pending::Idle);
    assert_eq!(d.head().position(), 8);
    assert_eq!(count(&w.db).await, 2);
    assert_eq!(counts(&db).await, (2, 2));
}

#[tokio::test]
async fn wrong_witness_pin_never_receives_metadata() {
    let (_dir, mut p, db) = setup().await;
    let w = lab(42).await;
    let path = w._dir.path().join("history");
    let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    decide(&db, &mut p, &[event()], 1).await.unwrap();
    assert_eq!(
        send(&mut d, &mut p, &db, 1, Link::Online).await,
        Err(Incident::Source(Fault::Scope))
    );
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM ingress")
        .fetch_one(&w.db)
        .await
        .unwrap();
    assert_eq!(total, 0);
    assert_eq!(d.head().position(), 0);
    assert!(p.position() == start());
}

#[tokio::test]
async fn forked_independent_copy_blocks_success_after_source_commit() {
    let (_dir, mut p, db) = setup().await;
    let w = lab(41).await;
    let mut other = lab(41).await;
    let path = other._dir.path().join("history");
    let mut d = Delivery::new(w.channel, other.monitor.record(&path).await.unwrap());
    other.clock.store(13, SeqCst);
    let request = batch(stream(), start(), 1);
    let fork = other.channel.submit(&request).await.unwrap();
    decide(&db, &mut p, &[event()], 1).await.unwrap();
    for challenge in [1, 2] {
        assert_eq!(
            send(&mut d, &mut p, &db, challenge, Link::Online).await,
            Err(Incident::Monitor(Alert::Conflict))
        );
    }
    assert_eq!(count(&w.db).await, 1);
    assert_eq!(p.position().number, 1);
    let evidence = Evidence::read(&path, &other.verifier, d.head(), |_| {})
        .await
        .unwrap();
    assert_eq!(
        evidence.conflict(),
        Some((p.position().checkpoint, Digest::of(&fork)))
    );
    assert_eq!(evidence.alarm(), Some(Alert::Conflict));
    assert!(evidence.last_good() == start());
}

#[tokio::test]
async fn delivery_refuses_credit_if_either_local_commit_fails() {
    for monitor in [false, true] {
        let (_dir, mut p, db) = setup().await;
        let w = lab(41).await;
        let path = w._dir.path().join("history");
        let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
        let log = SqlitePool::connect_with(SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap();
        let reason = if monitor {
            sqlx::query("CREATE TRIGGER offline BEFORE INSERT ON transport WHEN NEW.position=2 BEGIN SELECT RAISE(IGNORE); END")
                .execute(&log).await.unwrap();
            Incident::Monitor(Alert::Offline)
        } else {
            sqlx::query("CREATE TRIGGER offline BEFORE INSERT ON source_receipts BEGIN SELECT RAISE(IGNORE); END")
                .execute(&db).await.unwrap();
            Incident::Source(Fault::Storage)
        };
        assert_eq!(
            send(&mut d, &mut p, &db, 1, Link::Online).await,
            Err(reason)
        );
        let evidence = Evidence::read(&path, &w.verifier, d.head(), |_| {})
            .await
            .unwrap();
        assert!(evidence.last_good() == start());
        assert_eq!(count(&w.db).await, 1);
        if monitor {
            assert_eq!(p.position().number, 1);
            assert!(matches!(evidence.pending(), Pending::Sending(_)));
            assert_eq!(
                send(&mut d, &mut p, &db, 2, Link::Online).await,
                Err(reason)
            );
        } else {
            assert!(p.position() == start());
            assert!(matches!(evidence.pending(), Pending::Retry(_)));
            sqlx::query("DROP TRIGGER offline")
                .execute(&db)
                .await
                .unwrap();
            assert_eq!(
                send(&mut d, &mut p, &db, 2, Link::Online).await,
                Ok(Credit::Retried)
            );
            assert_eq!(count(&w.db).await, 1);
        }
    }
}

#[tokio::test]
async fn transient_witness_storage_failure_retries() {
    let (_dir, mut p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    decide(&db, &mut p, &[event()], 1).await.unwrap();
    sqlx::query(
        "CREATE TRIGGER full BEFORE INSERT ON custody BEGIN SELECT RAISE(ABORT,'full'); END",
    )
    .execute(&w.db)
    .await
    .unwrap();
    assert_eq!(
        send(&mut d, &mut p, &db, 1, Link::Online).await,
        Err(Incident::Witness(Fault::Storage))
    );
    assert_eq!(count(&w.db).await, 0);
    assert!(p.position() == start());
    let first: Vec<u8> = sqlx::query_scalar("SELECT request FROM source_outbox")
        .fetch_one(&db)
        .await
        .unwrap();
    let evidence = Evidence::read(&path, &w.verifier, d.head(), |_| {})
        .await
        .unwrap();
    assert_eq!(evidence.pending(), Pending::Retry(Digest::of(&first)));
    sqlx::query("DROP TRIGGER full")
        .execute(&w.db)
        .await
        .unwrap();
    decide(&db, &mut p, &[event()], 12).await.unwrap();
    assert_eq!(
        send(&mut d, &mut p, &db, 2, Link::Online).await,
        Ok(Credit::Retried)
    );
    let delivered: Vec<u8> = sqlx::query_scalar("SELECT request FROM custody")
        .fetch_one(&w.db)
        .await
        .unwrap();
    assert_eq!(delivered, first);
    assert_eq!(count(&w.db).await, 1);
    assert_eq!(p.position().tip.sequence, 1);
}

mod schedule;
