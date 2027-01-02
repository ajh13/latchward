use super::outbox::prepare;
use super::*;
use latchward_synthetic::witness::timing::{Credit, Sample};

async fn ack(
    p: &mut Publisher,
    db: &SqlitePool,
    proof: &[u8],
) -> std::result::Result<Credit, Fault> {
    let mut alerts = vec![];
    let r = p
        .acknowledge(db, proof, Sample { wall: 12, tick: 12 }, |a| {
            alerts.push(*a)
        })
        .await;
    assert_eq!(
        alerts,
        r.as_ref().err().copied().into_iter().collect::<Vec<_>>()
    );
    r
}
async fn receipts(db: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM source_receipts")
        .fetch_one(db)
        .await
        .unwrap()
}

#[tokio::test]
async fn receipt_is_the_cursor_and_does_not_ack_later_events() {
    let (_dir, mut p, db) = setup().await;
    let mut w = lab(41).await;
    decide(&db, &mut p, &[event()], 1).await.unwrap();
    let first = prepare(&mut p, &db, 1).await.unwrap();
    let proof = w.channel.submit(&first).await.unwrap();
    let cursor = w.verifier.verify(start(), &first, &proof).unwrap().cursor();
    decide(&db, &mut p, &[event()], 12).await.unwrap();
    assert_eq!(ack(&mut p, &db, &proof).await, Ok(Credit::Fresh));
    assert!(p.position() == cursor);
    assert_eq!(receipts(&db).await, 1);
    let stored: Vec<u8> = sqlx::query_scalar("SELECT proof FROM source_receipts WHERE number=1")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(stored, proof);
    for sql in [
        "UPDATE source_receipts SET proof=x'00'",
        "DELETE FROM source_receipts",
        "INSERT OR REPLACE INTO source_receipts SELECT * FROM source_receipts",
    ] {
        assert!(sqlx::query(sql).execute(&db).await.is_err());
    }
    let second = prepare(&mut p, &db, 2).await.unwrap();
    let manifest = Batch::decode(&second, stream(), cursor).unwrap().manifest();
    assert_eq!(manifest.first, Some(2));
    assert_eq!(manifest.through, p.tip());
    let next = w.channel.submit(&second).await.unwrap();
    assert_eq!(ack(&mut p, &db, &next).await, Ok(Credit::Fresh));
    assert_eq!(receipts(&db).await, 2);
    assert_eq!(counts(&db).await, (2, 2));
    assert_eq!(prepare(&mut p, &db, 1).await, Err(Fault::Replay));
}

#[tokio::test]
async fn failed_receipt_commit_leaves_original_request_and_no_credit() {
    for sql in [
        "CREATE TRIGGER offline BEFORE INSERT ON source_receipts BEGIN SELECT RAISE(IGNORE); END;",
        "CREATE TABLE missing(id INTEGER PRIMARY KEY);
         CREATE TABLE interrupted(id INTEGER REFERENCES missing(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER offline AFTER INSERT ON source_receipts
         BEGIN INSERT INTO interrupted VALUES(1); END;",
    ] {
        let (_dir, mut p, db) = setup().await;
        let mut w = lab(41).await;
        let first = prepare(&mut p, &db, 1).await.unwrap();
        let proof = w.channel.submit(&first).await.unwrap();
        sqlx::raw_sql(sql).execute(&db).await.unwrap();
        assert_eq!(ack(&mut p, &db, &proof).await, Err(Fault::Storage));
        assert!(p.position() == start());
        assert_eq!(receipts(&db).await, 0);
        sqlx::query("DROP TRIGGER offline")
            .execute(&db)
            .await
            .unwrap();
        let retry = prepare(&mut p, &db, 2).await.unwrap();
        assert_eq!(first, retry);
        let again = w.channel.submit(&retry).await.unwrap();
        assert_eq!(ack(&mut p, &db, &again).await, Ok(Credit::Retried));
        assert_eq!(count(&w.db).await, 1);
        assert_eq!(receipts(&db).await, 1);
    }
}

#[tokio::test]
async fn forged_or_stale_receipt_cannot_advance() {
    for failure in [Fault::Clock, Fault::Chain, Fault::Signature] {
        let (_dir, mut p, db) = setup().await;
        let mut w = lab(41).await;
        let first = prepare(&mut p, &db, 1).await.unwrap();
        let prior = w.channel.submit(&first).await.unwrap();
        ack(&mut p, &db, &prior).await.unwrap();
        // Only the immediately preceding exact receipt is inert. A
        // receipt two positions back must still latch a chain fault.
        if failure == Fault::Chain {
            let middle = prepare(&mut p, &db, 4).await.unwrap();
            let signed = w.channel.submit(&middle).await.unwrap();
            assert_eq!(ack(&mut p, &db, &signed).await, Ok(Credit::Fresh));
        }
        let cursor = p.position();
        let next = prepare(&mut p, &db, 2).await.unwrap();
        let proof = match failure {
            Fault::Clock => {
                w.clock.store(18, SeqCst);
                w.channel.submit(&next).await.unwrap()
            }
            Fault::Signature => {
                let mut j = lab(41).await;
                j.channel.submit(&first).await.unwrap();
                let signed = j.channel.submit(&next).await.unwrap();
                let mut parsed: serde_json::Value = serde_json::from_slice(&signed).unwrap();
                parsed["signature"][0] =
                    serde_json::json!(parsed["signature"][0].as_u64().unwrap() ^ 1);
                latchward_core::canonical(&parsed).unwrap()
            }
            _ => prior,
        };
        assert_eq!(ack(&mut p, &db, &proof).await, Err(failure));
        assert_eq!(prepare(&mut p, &db, 3).await, Err(failure));
        assert!(p.position() == cursor);
        assert_eq!(
            receipts(&db).await,
            if failure == Fault::Chain { 2 } else { 1 }
        );
    }
}

#[tokio::test]
async fn signed_successor_cannot_bridge_missing_local_confirmation() {
    let (_dir, mut p, db) = setup().await;
    let mut w = lab(41).await;
    let first = prepare(&mut p, &db, 1).await.unwrap();
    let prior = w.channel.submit(&first).await.unwrap();
    ack(&mut p, &db, &prior).await.unwrap();
    let cursor = p.position();
    let next = prepare(&mut p, &db, 2).await.unwrap();
    let proof = w.channel.submit(&next).await.unwrap();
    sqlx::raw_sql("DROP TRIGGER receipt_permanent; DELETE FROM source_receipts")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(ack(&mut p, &db, &proof).await, Err(Fault::Chain));
    assert!(p.position() == cursor);
    assert_eq!(receipts(&db).await, 0);
    assert_eq!(count(&w.db).await, 2);
}

#[tokio::test]
async fn late_duplicate_is_inert() {
    let (_dir, mut p, db) = setup().await;
    let mut w = lab(41).await;
    let first = prepare(&mut p, &db, 1).await.unwrap();
    let proof = w.channel.submit(&first).await.unwrap();
    ack(&mut p, &db, &proof).await.unwrap();
    let cursor = p.position();
    let mut alarms = vec![];
    let now = Sample {
        wall: 3612,
        tick: 3612,
    };
    let result = p.acknowledge(&db, &proof, now, |a| alarms.push(*a)).await;
    assert_eq!(result, Ok(Credit::Duplicate));
    assert!(alarms.is_empty());
    assert!(p.position() == cursor);
    assert_eq!(
        p.backlog(now).unwrap(),
        latchward_synthetic::witness::timing::lag::Backlog::Blocked
    );
    assert_eq!(receipts(&db).await, 1);
    assert_eq!(count(&w.db).await, 1);
}

#[tokio::test]
async fn source_retains_signed_equivocation_after_match() {
    let (_dir, mut p, db) = setup().await;
    let mut w = lab(41).await;
    let mut other = lab(41).await;
    let request = prepare(&mut p, &db, 1).await.unwrap();
    let proof = w.channel.submit(&request).await.unwrap();
    ack(&mut p, &db, &proof).await.unwrap();
    let cursor = p.position();
    other.clock.store(13, SeqCst);
    let changed = other.channel.submit(&request).await.unwrap();
    let error = ack(&mut p, &db, &changed).await.unwrap_err();
    assert_eq!(
        error,
        Fault::Conflict {
            reported: Digest::of(&changed),
            retained: Digest::of(&proof)
        }
    );
    assert_eq!(p.checkpoint().err(), Some(error));
    assert!(p.position() == cursor);
    assert_eq!(receipts(&db).await, 1);
    assert_eq!(count(&w.db).await, 1);
}

#[tokio::test]
async fn late_duplicate_is_inert_with_outstanding_request() {
    for fork in [false, true] {
        let (_dir, mut p, db) = setup().await;
        let mut w = lab(41).await;
        let first = prepare(&mut p, &db, 1).await.unwrap();
        let proof = w.channel.submit(&first).await.unwrap();
        ack(&mut p, &db, &proof).await.unwrap();
        let cursor = p.position();
        decide(&db, &mut p, &[event()], 12).await.unwrap();
        let second = prepare(&mut p, &db, 2).await.unwrap();
        let real = w.channel.submit(&second).await.unwrap();
        if fork {
            let mut other = lab(41).await;
            other.clock.store(13, SeqCst);
            let changed = other.channel.submit(&first).await.unwrap();
            let error = Fault::Conflict {
                reported: Digest::of(&changed),
                retained: Digest::of(&proof),
            };
            assert_eq!(ack(&mut p, &db, &changed).await, Err(error));
            assert_eq!(ack(&mut p, &db, &real).await, Err(error));
            assert!(p.position() == cursor);
            assert_eq!(receipts(&db).await, 1);
        } else {
            assert_eq!(ack(&mut p, &db, &proof).await, Ok(Credit::Duplicate));
            assert!(p.position() == cursor);
            assert_eq!(receipts(&db).await, 1);
            assert_eq!(ack(&mut p, &db, &real).await, Ok(Credit::Fresh));
            assert_eq!(p.position().tip.sequence, 1);
            assert_eq!(receipts(&db).await, 2);
        }
    }
}
