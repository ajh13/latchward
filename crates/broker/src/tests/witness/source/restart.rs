use super::outbox::prepare;
use super::*;
use latchward_synthetic::witness::{
    source::SourcePin,
    timing::{Credit, Sample, lag::Backlog},
};

fn sample(n: u32) -> Sample {
    Sample {
        wall: n,
        tick: u64::from(n),
    }
}
async fn load(
    db: &SqlitePool,
    verifier: &Verifier,
    expected: SourcePin,
    run: u8,
    now: u32,
) -> std::result::Result<Publisher, Fault> {
    let mut alarms = vec![];
    let result = Publisher::reopen(db, verifier, id(run), expected, sample(now), |a| {
        alarms.push(*a)
    })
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
async fn source_reopens_after_lost_reply_and_needs_fresh_catch_up() {
    for replied in [true, false] {
        let mut alarms = vec![];
        let (dir, mut p, db) = setup().await;
        let mut w = lab(41).await;
        let first = prepare(&mut p, &db, 1).await.unwrap();
        let proof = w.channel.submit(&first).await.unwrap();
        if replied {
            p.acknowledge(&db, &proof, sample(12), |a| alarms.push(*a))
                .await
                .unwrap();
        }
        decide(&db, &mut p, &[event()], 13).await.unwrap();
        let expected = p.checkpoint().unwrap();
        drop(p);
        db.close().await;
        let db = SqlitePool::connect_with(
            SqliteConnectOptions::new().filename(dir.path().join("source")),
        )
        .await
        .unwrap();
        let mut p = load(&db, &w.verifier, expected, 33, 315).await.unwrap();
        assert_eq!(p.backlog(sample(315)).unwrap(), Backlog::Blocked);
        w.clock.store(315, SeqCst);
        if !replied {
            let retry = p
                .prepare(&db, id(2), sample(315), |a| alarms.push(*a))
                .await
                .unwrap();
            assert_eq!(retry, first);
            let again = w.channel.submit(&retry).await.unwrap();
            assert_eq!(again, proof);
            assert_eq!(
                p.acknowledge(&db, &again, sample(315), |a| alarms.push(*a))
                    .await
                    .unwrap(),
                Credit::Retried
            );
            assert_eq!(p.backlog(sample(315)).unwrap(), Backlog::Blocked);
        }
        let next = p
            .prepare(&db, id(3), sample(315), |a| alarms.push(*a))
            .await
            .unwrap();
        let reply = w.channel.submit(&next).await.unwrap();
        p.acknowledge(&db, &reply, sample(315), |a| alarms.push(*a))
            .await
            .unwrap();
        assert_eq!(p.backlog(sample(315)).unwrap(), Backlog::CaughtUp);
        assert!(alarms.is_empty());
        assert_eq!(count(&w.db).await, 2);
        assert_eq!(p.position().tip, p.tip());
    }
}

#[tokio::test]
async fn source_restart_rejects_stale_pins_wrong_run_clock_and_schema() {
    let (_dir, mut p, db) = setup().await;
    let w = lab(41).await;
    let early = p.checkpoint().unwrap();
    prepare(&mut p, &db, 1).await.unwrap();
    assert_eq!(
        load(&db, &w.verifier, early, 33, 12).await.err(),
        Some(Fault::Chain)
    );
    for (signer, run, t, reason) in [
        (42, 33, 12, Fault::Scope),
        (41, 34, 12, Fault::Scope),
        (41, 33, 11, Fault::Clock),
    ] {
        let other = lab(signer).await;
        assert_eq!(
            load(&db, &other.verifier, p.checkpoint().unwrap(), run, t)
                .await
                .err(),
            Some(reason)
        );
    }
    let pin = p.checkpoint().unwrap();
    sqlx::query("DROP TRIGGER source_permanent")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        load(&db, &w.verifier, pin, 33, 12).await.err(),
        Some(Fault::Chain)
    );
}

#[tokio::test]
async fn valid_older_source_or_substituted_delivery_cannot_pass_reopen() {
    for advanced in [false, true] {
        let (_dir, mut p, db) = setup().await;
        let (_copy, mut prior, old) = setup().await;
        let w = lab(41).await;
        decide(&db, &mut p, &[event()], 1).await.unwrap();
        if !advanced {
            decide(&old, &mut prior, &[event()], 1).await.unwrap();
            prepare(&mut prior, &old, 2).await.unwrap();
        }
        prepare(&mut p, &db, 1).await.unwrap();
        let expected = p.checkpoint().unwrap();
        assert_eq!(
            load(&old, &w.verifier, expected, 33, 12).await.err(),
            Some(Fault::Chain)
        );
    }
}

#[tokio::test]
async fn different_valid_receipt_at_same_position_fails_source_reopen() {
    let mut alarms = vec![];
    let (_a, mut p, db) = setup().await;
    let (_b, mut other, copy) = setup().await;
    let mut w = lab(41).await;
    let mut fork = lab(41).await;
    fork.clock.store(13, SeqCst);
    let request = prepare(&mut p, &db, 1).await.unwrap();
    assert_eq!(request, prepare(&mut other, &copy, 1).await.unwrap());
    let proof = w.channel.submit(&request).await.unwrap();
    let changed = fork.channel.submit(&request).await.unwrap();
    p.acknowledge(&db, &proof, sample(13), |a| alarms.push(*a))
        .await
        .unwrap();
    other
        .acknowledge(&copy, &changed, sample(13), |a| alarms.push(*a))
        .await
        .unwrap();
    assert!(alarms.is_empty());
    assert_eq!(p.position().tip, other.position().tip);
    assert_ne!(p.position().checkpoint, other.position().checkpoint);
    assert_eq!(
        load(&copy, &w.verifier, p.checkpoint().unwrap(), 33, 13)
            .await
            .err(),
        Some(Fault::Chain)
    );
}
