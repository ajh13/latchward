use super::*;

#[tokio::test]
async fn lost_journal_requires_paired_service_observations_and_exact_revocation() {
    for healthy in [false, true] {
        let mut l = lab().await;
        let (_, ticket) = l.start().await;
        let id = ticket.body.intent;
        let generation = l.sim.generation().unwrap();
        let key = l.sim.controller.verifier();
        l.sim
            .controller
            .verify_health(id, 16, healthy, old())
            .await
            .unwrap();
        let path = l.dir.path().join("executor.db");
        drop(l.sim);
        std::fs::remove_file(path).unwrap();
        l.b.record_executor_loss(generation, Digest::of(b"lost"))
            .await
            .unwrap();
        let loss = Broker::loss(&mut l.b.pool.acquire().await.unwrap())
            .await
            .unwrap()
            .unwrap()
            .loss;
        let observe = |loss, key: Vec<u8>| {
            let authority = l.b.authority.clone();
            async move { authority.observations(generation, loss, id, &key).await }
        };
        assert!(matches!(
            observe(loss, key.clone()).await,
            Err(Veto::Evidence)
        ));
        l.b.revoke_lost_executor(generation).await.unwrap();
        assert!(matches!(
            observe(Digest::of(b"foreign"), key.clone()).await,
            Err(Veto::Evidence)
        ));
        assert!(matches!(
            observe(loss, vec![0; 32]).await,
            Err(Veto::Signature)
        ));
        let pair = observe(loss, key).await.unwrap();
        assert_eq!(pair.start.phase, Phase::Verifying);
        assert_eq!(pair.start.fence, ticket.body.fence);
        assert_eq!(
            pair.outcome.phase,
            if healthy {
                Phase::Committed
            } else {
                Phase::RolledBack
            }
        );
        let expected = snapshot();
        let revision = if healthy {
            &expected.candidate
        } else {
            &expected.current
        };
        assert_eq!(pair.outcome.observed, revision.artifact);
        assert_eq!(pair.outcome.revision, hash(revision).unwrap());
        assert_eq!(
            pair.outcome.ledger,
            if healthy {
                pair.start.ledger
            } else {
                pair.start.previous_ledger.unwrap()
            }
        );
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                .fetch_one(&l.b.pool)
                .await
                .unwrap()
        );
        assert_eq!(
            l.b.timeline().await.unwrap().last().unwrap()["kind"],
            "executor_revoked"
        );
    }
}

#[tokio::test]
async fn failed_service_observation_cannot_commit_a_start() {
    let mut l = lab().await;
    let i = l.plan(7);
    let ticket = l.ticket(&i).await;
    let generation = l.sim.generation().unwrap();
    let path = l
        .dir
        .path()
        .join(format!("fixture-{}.db", generation.hex()));
    let db = SqlitePool::connect_with(SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TRIGGER unavailable BEFORE INSERT ON observations BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&db).await.unwrap();
    let before = l.sim.controller.checkpoint().unwrap();
    let result = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(result, "evidence").await;
    l.sim.controller.restart().await.unwrap();
    assert_eq!(l.sim.controller.checkpoint().unwrap(), before);
    assert_eq!(l.sim.controller.executions(), 0);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn wal_service_store_denies_before_effect() {
    let mut l = lab().await;
    let i = l.plan(8);
    let ticket = l.ticket(&i).await;
    let generation = l.sim.generation().unwrap();
    let path = l
        .dir
        .path()
        .join(format!("fixture-{}.db", generation.hex()));
    let db = SqlitePool::connect_with(SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("PRAGMA journal_mode=WAL")
            .fetch_one(&db)
            .await
            .unwrap(),
        "wal"
    );
    db.close().await;
    let result = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(result, "evidence").await;
    l.sim.controller.restart().await.unwrap();
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn revoked_start_alone_is_not_a_final_disposition() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    let generation = l.sim.generation().unwrap();
    l.b.record_executor_loss(generation, Digest::of(b"lost"))
        .await
        .unwrap();
    l.b.revoke_lost_executor(generation).await.unwrap();
    let loss = Broker::loss(&mut l.b.pool.acquire().await.unwrap())
        .await
        .unwrap()
        .unwrap()
        .loss;
    assert!(matches!(
        l.b.authority
            .observations(
                generation,
                loss,
                i.digest().unwrap(),
                &l.sim.controller.verifier()
            )
            .await,
        Err(Veto::Evidence)
    ));
    let r = l.sim.repair(&l.b, i.digest().unwrap()).await;
    l.denied(r, "executor_quarantined").await;
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}
