use super::*;
use latchward_synthetic::witness::monitor::{Alert, Comparison, history::*};

async fn setup() -> (tempfile::TempDir, AppendOnly, Recording, SqlitePool) {
    let l = lab(41).await;
    let path = l._dir.path().join("monitor");
    let watch = l.monitor.record(&path).await.unwrap();
    let db = SqlitePool::connect_with(SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    (l._dir, l.channel, watch, db)
}
async fn entries(db: &SqlitePool) -> Vec<Vec<u8>> {
    sqlx::query_scalar("SELECT record FROM transport ORDER BY position")
        .fetch_all(db)
        .await
        .unwrap()
}
#[tokio::test]
async fn transport_history_distinguishes_lost_reply_retry_and_duplicate() {
    let (_dir, mut channel, mut w, db) = setup().await;
    let a = batch(stream(), start(), 1);
    w.attempt(&a).await.unwrap();
    let p = channel.submit(&a).await.unwrap();
    w.failed().await.unwrap();
    w.attempt(&a).await.unwrap();
    assert_eq!(channel.submit(&a).await.unwrap(), p);
    assert_eq!(w.confirm(&a, Some(&p)).await, Ok(Comparison::Advanced));
    let last = w.cursor().unwrap();
    assert_eq!(w.confirm(&a, Some(&p)).await, Ok(Comparison::Duplicate));
    assert!(w.cursor().unwrap() == last);
    assert_eq!(w.head().position(), 5);
    let rows = entries(&db).await;
    assert_eq!(rows.len(), 5);
    for (row, code) in rows
        .iter()
        .zip(["Attempt", "Failure", "Attempt", "Confirmed", "Duplicate"])
    {
        let json = std::str::from_utf8(row).unwrap();
        assert!(json.contains(code) && json.contains(&Digest::of(&a).hex()));
        assert!(!json.contains("workload"));
    }
    for sql in [
        "DELETE FROM transport",
        "UPDATE transport SET record=x'00'",
        "INSERT OR REPLACE INTO transport SELECT * FROM transport WHERE position=1",
    ] {
        assert!(sqlx::query(sql).execute(&db).await.is_err());
    }
    assert_eq!(rows, entries(&db).await);
}

#[tokio::test]
async fn failed_batch_cannot_be_replaced_or_confirmed_without_an_attempt() {
    for skip in [false, true] {
        let (_dir, mut channel, mut w, db) = setup().await;
        let a = batch(stream(), start(), 1);
        w.attempt(&a).await.unwrap();
        w.failed().await.unwrap();
        if skip {
            let p = channel.submit(&a).await.unwrap();
            assert_eq!(w.confirm(&a, Some(&p)).await, Err(Alert::Invalid));
        } else {
            assert_eq!(
                w.attempt(&batch(stream(), start(), 2)).await,
                Err(Alert::Invalid)
            );
        }
        assert_eq!(w.cursor().err(), Some(Alert::Invalid));
        let rows = entries(&db).await;
        assert_eq!(rows.len(), 3);
        assert!(std::str::from_utf8(&rows[2]).unwrap().contains("Invalid"));
    }
}

#[tokio::test]
async fn monitor_commit_failure_never_publishes_a_match() {
    let (_dir, mut channel, mut w, db) = setup().await;
    let a = batch(stream(), start(), 1);
    w.attempt(&a).await.unwrap();
    let prior = w.head();
    let p = channel.submit(&a).await.unwrap();
    sqlx::query("CREATE TRIGGER offline BEFORE INSERT ON transport BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&db).await.unwrap();
    assert_eq!(w.confirm(&a, Some(&p)).await, Err(Alert::Offline));
    assert_eq!(w.cursor().err(), Some(Alert::Offline));
    assert!(prior == w.head());
    assert_eq!(entries(&db).await.len(), 1);
    sqlx::query("DROP TRIGGER offline")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(w.confirm(&a, Some(&p)).await, Err(Alert::Offline));
}

#[tokio::test]
async fn valid_tail_cannot_hide_deleted_failed_attempt() {
    let (_dir, _channel, mut w, db) = setup().await;
    let a = batch(stream(), start(), 1);
    w.attempt(&a).await.unwrap();
    w.failed().await.unwrap();
    w.attempt(&a).await.unwrap();
    let pin = w.head();
    sqlx::raw_sql("DROP TRIGGER transport_permanent; DELETE FROM transport WHERE position=2")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(w.failed().await, Err(Alert::Offline));
    assert_eq!(w.cursor().err(), Some(Alert::Offline));
    assert!(w.head() == pin);
    assert_eq!(entries(&db).await.len(), 2);
}

#[tokio::test]
async fn invalid_confirmation_persists_only_a_bounded_alarm() {
    let (_dir, _channel, mut w, db) = setup().await;
    let a = batch(stream(), start(), 1);
    w.attempt(&a).await.unwrap();
    assert_eq!(
        w.confirm(&a, Some(b"untrusted-sentinel")).await,
        Err(Alert::Invalid)
    );
    let rows = entries(&db).await;
    let expected =
        serde_json::json!({"Alarm":{"reason":"Invalid","batch":Digest::of(&a),"conflict":null}});
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1], canonical(&expected).unwrap());
    assert_eq!(w.cursor().err(), Some(Alert::Invalid));
}

#[tokio::test]
async fn late_monitor_cannot_erase_an_unobserved_delivery() {
    let mut l = lab(41).await;
    l.channel
        .submit(&batch(stream(), start(), 1))
        .await
        .unwrap();
    let path = l._dir.path().join("monitor");
    assert_eq!(l.monitor.record(&path).await.err(), Some(Fault::Chain));
    assert!(!path.exists());
    assert_eq!(count(&l.db).await, 1);
    let result: String = sqlx::query_scalar("SELECT result FROM ingress")
        .fetch_one(&l.db)
        .await
        .unwrap();
    assert_eq!(result, "Appended");
}
mod replay;

#[tokio::test]
async fn skipped_attempt_blocks_delivery_and_preserves_pin() {
    let (_dir, _, mut w, db) = setup().await;
    let before = w.head();
    sqlx::query(
        "CREATE TRIGGER offline BEFORE INSERT ON transport BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(&db)
    .await
    .unwrap();
    assert_eq!(
        w.attempt(&batch(stream(), start(), 1)).await,
        Err(Alert::Offline)
    );
    assert_eq!(w.cursor().err(), Some(Alert::Offline));
    assert!(w.head() == before);
    assert!(entries(&db).await.is_empty());
}
