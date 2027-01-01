use super::*;
use latchward_synthetic::witness::source::Publisher;

async fn setup() -> (tempfile::TempDir, Publisher, SqlitePool) {
    let l = lab(41).await;
    let db = SqlitePool::connect_with(
        SqliteConnectOptions::new()
            .filename(l._dir.path().join("source"))
            .create_if_missing(true),
    )
    .await
    .unwrap();
    let publisher = Publisher::create(&db, &l.verifier, id(33)).await.unwrap();
    sqlx::query("CREATE TABLE decisions(n INTEGER PRIMARY KEY)")
        .execute(&db)
        .await
        .unwrap();
    (l._dir, publisher, db)
}
async fn decide(
    db: &SqlitePool,
    publisher: &mut Publisher,
    events: &[Event],
    tick: u64,
) -> std::result::Result<Tip, Fault> {
    let mut connection = db.acquire().await.unwrap();
    let mut alarms = vec![];
    let result = publisher
        .commit(
            &mut connection,
            events,
            tick,
            async |tx| {
                sqlx::query("INSERT INTO decisions DEFAULT VALUES")
                    .execute(tx)
                    .await?;
                Ok(())
            },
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
async fn counts(db: &SqlitePool) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM decisions),count(*) FROM source_events")
        .fetch_one(db)
        .await
        .unwrap()
}
#[tokio::test]
async fn decision_and_whole_queue_group_roll_back_together() {
    let (_dir, mut publisher, db) = setup().await;
    let mut bad = event();
    bad.version = 2;
    assert_eq!(
        decide(&db, &mut publisher, &[event(), bad], 5).await,
        Err(Fault::Schema)
    );
    assert_eq!(counts(&db).await, (0, 0));
    sqlx::query("CREATE TRIGGER full BEFORE INSERT ON source_events WHEN NEW.seq=2 BEGIN SELECT RAISE(ABORT,'full'); END;").execute(&db).await.unwrap();
    assert_eq!(
        decide(&db, &mut publisher, &[event(), event()], 6).await,
        Err(Fault::Storage)
    );
    assert_eq!(counts(&db).await, (0, 0));
    assert_eq!(publisher.tip(), start().tip);
    sqlx::query("DROP TRIGGER full").execute(&db).await.unwrap();
    let mut denied = event();
    denied.result = Outcome::Denied;
    let head = decide(&db, &mut publisher, &[event(), denied.clone()], 7)
        .await
        .unwrap();
    assert_eq!(counts(&db).await, (1, 2));
    let expected = Row::link(
        stream(),
        Row::link(stream(), start().tip, event()).unwrap().tip(),
        denied.clone(),
    )
    .unwrap();
    assert_eq!(head, expected.tip());
    let (body, tick): (Vec<u8>, i64) =
        sqlx::query_as("SELECT body,tick FROM source_events WHERE seq=2")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(body, denied.encode().unwrap());
    assert_eq!(tick, 7);
    for sql in [
        "DELETE FROM source_events",
        "UPDATE source_events SET tick=8",
        "INSERT OR REPLACE INTO source_events SELECT * FROM source_events WHERE seq=1",
    ] {
        assert!(sqlx::query(sql).execute(&db).await.is_err());
    }
    assert_eq!(counts(&db).await, (1, 2));
}
#[tokio::test]
async fn wrong_source_empty_group_and_regressed_commit_tick_cannot_persist() {
    let (_dir, mut publisher, db) = setup().await;
    let l = lab(42).await;
    let other = SqlitePool::connect_with(
        SqliteConnectOptions::new()
            .filename(l._dir.path().join("source"))
            .create_if_missing(true),
    )
    .await
    .unwrap();
    Publisher::create(&other, &l.verifier, id(33))
        .await
        .unwrap();
    sqlx::query("CREATE TABLE decisions(n INTEGER PRIMARY KEY)")
        .execute(&other)
        .await
        .unwrap();
    assert_eq!(
        decide(&other, &mut publisher, &[event()], 5).await,
        Err(Fault::Scope)
    );
    assert_eq!(counts(&other).await, (0, 0));
    assert_eq!(
        decide(&db, &mut publisher, &[], 5).await,
        Err(Fault::Schema)
    );
    assert_eq!(counts(&db).await, (0, 0));
    decide(&db, &mut publisher, &[event()], 5).await.unwrap();
    assert_eq!(
        decide(&db, &mut publisher, &[event()], 4).await,
        Err(Fault::Clock)
    );
    assert_eq!(counts(&db).await, (1, 1));
    assert_eq!(
        Publisher::create(&db, &l.verifier, id(33)).await.err(),
        Some(Fault::Storage)
    );
    assert_eq!(counts(&db).await, (1, 1));
}
#[tokio::test]
async fn source_head_detects_retimed_or_missing_prefix() {
    for sql in [
        "DROP TRIGGER source_permanent; DELETE FROM source_events WHERE seq=1",
        "DROP TRIGGER source_immutable; UPDATE source_events SET tick=1 WHERE seq=1",
    ] {
        let (_dir, mut publisher, db) = setup().await;
        let head = decide(&db, &mut publisher, &[event(), event()], 5)
            .await
            .unwrap();
        sqlx::raw_sql(sql).execute(&db).await.unwrap();
        let prior = counts(&db).await;
        assert_eq!(
            decide(&db, &mut publisher, &[event()], 6).await,
            Err(Fault::Chain)
        );
        assert_eq!(publisher.tip(), head);
        assert_eq!(counts(&db).await, prior);
    }
}

#[tokio::test]
async fn ignored_queue_insert_is_not_a_commit() {
    let (_dir, mut publisher, db) = setup().await;
    sqlx::query(
        "CREATE TRIGGER ignored BEFORE INSERT ON source_events BEGIN SELECT RAISE(IGNORE); END;",
    )
    .execute(&db)
    .await
    .unwrap();
    assert_eq!(
        decide(&db, &mut publisher, &[event()], 8).await,
        Err(Fault::Storage)
    );
    assert_eq!(publisher.tip(), start().tip);
    assert_eq!(counts(&db).await, (0, 0));
}

mod delivery;
mod outbox;
mod receipts;
mod restart;

#[tokio::test]
async fn savepoint_cannot_advance_source_head() {
    use sqlx::Acquire;
    let (_dir, mut p, db) = setup().await;
    let mut outer = db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let mut incidents = vec![];
    let mut nested = outer.begin().await.unwrap();
    let result = p
        .commit(
            &mut nested,
            &[event()],
            1,
            async |tx| {
                sqlx::query("INSERT INTO decisions DEFAULT VALUES")
                    .execute(tx)
                    .await?;
                Ok(())
            },
            |a| incidents.push(*a),
        )
        .await;
    nested.commit().await.unwrap();
    outer.rollback().await.unwrap();
    assert_eq!(counts(&db).await, (0, 0));
    assert_eq!(p.tip(), start().tip);
    assert_eq!(result, Err(Fault::Storage));
    assert_eq!(incidents, [Fault::Storage]);
}
