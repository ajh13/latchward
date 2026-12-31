use super::*;

pub(super) async fn prepare(
    publisher: &mut Publisher,
    db: &SqlitePool,
    challenge: u8,
) -> std::result::Result<Vec<u8>, Fault> {
    let mut alerts = vec![];
    let result = publisher
        .prepare(
            db,
            id(challenge),
            latchward_synthetic::witness::timing::Sample { wall: 12, tick: 12 },
            |a| alerts.push(*a),
        )
        .await;
    assert_eq!(
        alerts,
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
async fn lost_reply_resends_exact_prefix_even_after_more_commits() {
    for n in [0, 1, MAX_ROWS + 1] {
        let (_dir, mut publisher, db) = setup().await;
        let mut witness = lab(41).await;
        if n > 0 {
            decide(&db, &mut publisher, &vec![event(); n], 1)
                .await
                .unwrap();
        }
        let first = prepare(&mut publisher, &db, 1).await.unwrap();
        let manifest = Batch::decode(&first, stream(), start()).unwrap().manifest();
        assert_eq!(manifest.challenge, id(1));
        assert_eq!(manifest.through.sequence as usize, n.min(MAX_ROWS));
        let proof = witness.channel.submit(&first).await.unwrap();
        decide(&db, &mut publisher, &[event()], 12).await.unwrap();
        witness.clock.store(80, SeqCst);
        let retry = prepare(&mut publisher, &db, 2).await.unwrap();
        assert_eq!(retry, first);
        assert_eq!(witness.channel.submit(&retry).await.unwrap(), proof);
        assert_eq!(count(&witness.db).await, 1);
        let row: (String, Vec<u8>) =
            sqlx::query_as("SELECT digest,request FROM source_outbox WHERE number=1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(row, (Digest::of(&first).hex(), first));
        assert_eq!(counts(&db).await.1, n as i64 + 1);
    }
}

#[tokio::test]
async fn outbox_must_commit_before_delivery() {
    for sql in [
        "CREATE TRIGGER ignored BEFORE INSERT ON source_outbox BEGIN SELECT RAISE(IGNORE); END;",
        "CREATE TABLE missing(id INTEGER PRIMARY KEY);
         CREATE TABLE interrupted(id INTEGER REFERENCES missing(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER deferred_failure AFTER INSERT ON source_outbox
         BEGIN INSERT INTO interrupted VALUES(1); END;",
    ] {
        let (_dir, mut publisher, db) = setup().await;
        decide(&db, &mut publisher, &[event()], 1).await.unwrap();
        sqlx::raw_sql(sql).execute(&db).await.unwrap();
        assert_eq!(prepare(&mut publisher, &db, 2).await, Err(Fault::Storage));
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM source_outbox")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(total, 0);
        assert_eq!(counts(&db).await, (1, 1));
    }
}

#[tokio::test]
async fn damaged_or_replaced_pending_range_never_rebatches() {
    for failure in 0..3 {
        let (_dir, mut publisher, db) = setup().await;
        decide(&db, &mut publisher, &[event()], 1).await.unwrap();
        prepare(&mut publisher, &db, 1).await.unwrap();
        for sql in [
            "DELETE FROM source_outbox",
            "UPDATE source_outbox SET challenge='different'",
            "INSERT OR REPLACE INTO source_outbox SELECT * FROM source_outbox",
        ] {
            assert!(sqlx::query(sql).execute(&db).await.is_err());
        }
        match failure {
            0 => {
                sqlx::raw_sql("DROP TRIGGER outbox_permanent; DELETE FROM source_outbox")
                    .execute(&db)
                    .await
                    .unwrap();
            }
            1 => {
                let changed = batch(stream(), start(), 2);
                sqlx::query("DROP TRIGGER outbox_immutable")
                    .execute(&db)
                    .await
                    .unwrap();
                sqlx::query("UPDATE source_outbox SET request=?,digest=?,challenge=?")
                    .bind(&changed)
                    .bind(Digest::of(&changed).hex())
                    .bind(id(2).hex())
                    .execute(&db)
                    .await
                    .unwrap();
            }
            _ => {
                sqlx::raw_sql("DROP TRIGGER source_permanent; DELETE FROM source_events")
                    .execute(&db)
                    .await
                    .unwrap();
            }
        }
        assert_eq!(prepare(&mut publisher, &db, 2).await, Err(Fault::Chain));
    }
}
