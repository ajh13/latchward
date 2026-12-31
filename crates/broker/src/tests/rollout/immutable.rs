use super::*;

#[tokio::test]
async fn immutable_evidence_rejects_replacement_inserts() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    let audit = l.b.timeline().await.unwrap();
    let pool = |name: String| {
        SqlitePool::connect_with(SqliteConnectOptions::new().filename(l.dir.path().join(name)))
    };
    let journal = pool("executor.db".into()).await.unwrap();
    let observations = pool(format!("fixture-{}.db", l.sim.generation().unwrap().hex()))
        .await
        .unwrap();
    let mut accepted = vec![];
    for (name, db, sql) in [
        (
            "audit",
            &l.b.pool,
            "INSERT OR REPLACE INTO audit SELECT * FROM audit LIMIT 1",
        ),
        (
            "ticket",
            &l.b.pool,
            "INSERT OR REPLACE INTO tickets SELECT * FROM tickets LIMIT 1",
        ),
        (
            "proof",
            &l.b.pool,
            "INSERT OR REPLACE INTO signed_history SELECT * FROM signed_history LIMIT 1",
        ),
        (
            "proof rowid",
            &l.b.pool,
            "INSERT OR REPLACE INTO signed_history(rowid,intent,phase,proof) SELECT rowid,intent,'other',proof FROM signed_history LIMIT 1",
        ),
        (
            "journal",
            &journal,
            "INSERT OR REPLACE INTO journal SELECT * FROM journal LIMIT 1",
        ),
        (
            "observation",
            &observations,
            "INSERT OR REPLACE INTO observations SELECT * FROM observations LIMIT 1",
        ),
        (
            "observation rowid",
            &observations,
            "INSERT OR REPLACE INTO observations(rowid,intent,start,body,signature) SELECT rowid,intent,0,body,signature FROM observations LIMIT 1",
        ),
    ] {
        let mut tx = db.begin().await.unwrap();
        sqlx::query("PRAGMA recursive_triggers=OFF")
            .execute(&mut *tx)
            .await
            .unwrap();
        match sqlx::query(sql).execute(&mut *tx).await {
            Ok(_) => accepted.push(name),
            Err(e) => assert_eq!(
                e.as_database_error().unwrap().message(),
                "duplicate",
                "{name}"
            ),
        }
        tx.rollback().await.unwrap();
    }
    assert!(accepted.is_empty(), "{accepted:?}");
    assert_eq!(audit, l.b.timeline().await.unwrap());
    l.clock.store(16, SeqCst);
    assert_eq!(
        l.sim.health(&l.b, &i, true, old()).await.unwrap(),
        Phase::Committed
    );
}

#[tokio::test]
async fn legacy_guard_install_keeps_the_verified_prefix() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    let audit = l.b.timeline().await.unwrap();
    let journal = SqlitePool::connect_with(
        SqliteConnectOptions::new().filename(l.dir.path().join("executor.db")),
    )
    .await
    .unwrap();
    let obs = SqlitePool::connect_with(
        SqliteConnectOptions::new().filename(
            l.dir
                .path()
                .join(format!("fixture-{}.db", l.sim.generation().unwrap().hex())),
        ),
    )
    .await
    .unwrap();
    let guards = [
        (&l.b.pool, "audit_unique"),
        (&journal, "journal_unique"),
        (&obs, "observation_unique"),
    ];
    for (db, sql) in [
        (&l.b.pool, "DROP TRIGGER audit_unique"),
        (&journal, "DROP TRIGGER journal_unique"),
        (&obs, "DROP TRIGGER observation_unique"),
    ] {
        sqlx::query(sql).execute(db).await.unwrap();
    }
    let b = broker(&l.dir.path().join("state"), PERMIT, l.clock.clone()).await;
    assert_eq!(audit, b.timeline().await.unwrap());
    l.sim.controller.restart().await.unwrap();
    l.clock.store(16, SeqCst);
    assert_eq!(
        l.sim.health(&b, &i, true, old()).await.unwrap(),
        Phase::Committed
    );
    for (db, name) in guards {
        assert!(
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='trigger' AND name=?)"
            )
            .bind(name)
            .fetch_one(db)
            .await
            .unwrap()
        );
    }
    assert!(b.timeline().await.unwrap().starts_with(&audit));
}
