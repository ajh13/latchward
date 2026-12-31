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

#[tokio::test]
async fn skipped_reservation_evidence_aborts_before_signing() {
    for sql in [
        "CREATE TRIGGER offline BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='admission' BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TRIGGER offline BEFORE INSERT ON rollouts BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TRIGGER offline BEFORE INSERT ON tickets BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TRIGGER offline BEFORE INSERT ON recovery BEGIN SELECT RAISE(IGNORE); END",
    ] {
        let l = lab().await;
        let i = l.plan(1);
        let history = l.b.timeline().await.unwrap();
        sqlx::query(sql).execute(&l.b.pool).await.unwrap();
        assert!(
            matches!(l.sim.admit(&l.b, &l.session, &i).await, Err(Error::Storage)),
            "{sql}"
        );
        let after = l.b.timeline().await.unwrap();
        assert!(after.starts_with(&history));
        assert!(
            !after[history.len()..]
                .iter()
                .any(|e| e["kind"] == "approved" || e["kind"] == "admission")
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM admissions")
                .fetch_one(&l.b.pool)
                .await
                .unwrap(),
            0
        );
        assert_eq!(l.sim.controller.executions(), 0);
    }
}
#[tokio::test]
async fn skipped_export_row_cannot_claim_a_complete_copy() {
    let l = lab().await;
    let path = l.dir.path().join("copy");
    l.b.export(&path).await.unwrap();
    let prior = inspect(&path).await.unwrap();
    let db = SqlitePool::connect_with(SqliteConnectOptions::new().filename(&path))
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER offline BEFORE INSERT ON audit BEGIN SELECT RAISE(IGNORE); END")
        .execute(&db)
        .await
        .unwrap();
    assert!(matches!(l.b.export(&path).await, Err(Error::Storage)));
    assert_eq!(prior, inspect(&path).await.unwrap());
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "export"
    );
}

#[tokio::test]
async fn skipped_service_observation_rolls_back_executor_start() {
    let mut l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    let path = l
        .dir
        .path()
        .join(format!("fixture-{}.db", l.sim.generation().unwrap().hex()));
    let db = SqlitePool::connect_with(SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    sqlx::query(
        "CREATE TRIGGER offline BEFORE INSERT ON observations BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(&db)
    .await
    .unwrap();
    let before = l.sim.controller.checkpoint().unwrap();
    let result = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(result, "evidence").await;
    l.sim.controller.restart().await.unwrap();
    assert_eq!(before, l.sim.controller.checkpoint().unwrap());
    assert_eq!(l.sim.controller.executions(), 0);
}
#[tokio::test]
async fn skipped_terminal_evidence_keeps_the_slot() {
    for seal in [false, true] {
        let mut l = lab().await;
        let i = l.plan(1);
        let ticket = l.ticket(&i).await;
        let sql = if seal {
            l.b.stop().await.unwrap();
            l.sim.sync_control(&l.b).await.unwrap();
            "CREATE TRIGGER offline BEFORE INSERT ON seals BEGIN SELECT RAISE(IGNORE); END"
        } else {
            l.sim.execute(&l.b, &i, &ticket).await.unwrap();
            l.clock.store(16, SeqCst);
            "CREATE TRIGGER offline BEFORE INSERT ON signed_history BEGIN SELECT RAISE(IGNORE); END"
        };
        sqlx::query(sql).execute(&l.b.pool).await.unwrap();
        let result = if seal {
            l.sim.reconcile_stopped(&l.b, &i).await
        } else {
            l.sim.health(&l.b, &i, true, old()).await
        };
        assert!(matches!(result, Err(Error::Storage)));
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                .fetch_one(&l.b.pool)
                .await
                .unwrap()
        );
        assert!(
            !l.b.timeline()
                .await
                .unwrap()
                .iter()
                .any(|e| e["kind"] == "committed" || e["kind"] == "never_started")
        );
    }
}
