use super::*;

#[tokio::test]
async fn restart_recovers_terminal_after_expiry_without_reissuing_authority() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    let id = i.digest().unwrap();
    l.sim
        .controller
        .verify_health(id, 16, true, old())
        .await
        .unwrap();
    l.b.revoke(&i.task().grant).await.unwrap();
    drop(i);
    l.b.pool.close().await;
    l.clock.store(110, SeqCst);
    let b = broker(&l.dir.path().join("state"), PERMIT, l.clock.clone()).await;
    let before = l.sim.controller.checkpoint().unwrap();
    assert_eq!(l.sim.repair(&b, id).await.unwrap(), Phase::Committed);
    assert_eq!(l.sim.controller.checkpoint().unwrap(), before);
    let log = b.timeline().await.unwrap();
    assert_eq!(log.last().unwrap()["kind"], "reconciled");
    assert_eq!(log.iter().filter(|e| e["kind"] == "admission").count(), 1);
    assert_eq!(l.sim.controller.executions(), 1);
}

#[tokio::test]
async fn recovery_refuses_unpinned_or_missing_inputs_before_lookup() {
    for fault in [
        "DELETE FROM recovery",
        "UPDATE recovery SET body=x'7b7d'",
        "UPDATE recovery SET body=cast(cast(body as text)||' ' as blob)",
        "UPDATE admissions SET fence=fence+1",
        "UPDATE admissions SET slot='other'",
        "UPDATE rollouts SET verifier=zeroblob(32)",
    ] {
        let mut l = lab().await;
        let i = l.plan(1);
        l.ticket(&i).await;
        l.b.stop().await.unwrap();
        l.sim.sync_control(&l.b).await.unwrap();
        let before = l.sim.controller.checkpoint().unwrap();
        sqlx::query(fault).execute(&l.b.pool).await.unwrap();
        let r = l.sim.repair(&l.b, i.digest().unwrap()).await;
        refused(&l.b, r, Decision::Denied).await;
        assert_eq!(
            l.b.timeline().await.unwrap().last().unwrap()["kind"],
            "recovery_rejected"
        );
        assert_eq!(l.sim.controller.checkpoint().unwrap(), before);
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                .fetch_one(&l.b.pool)
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn restart_seals_only_after_executor_ack() {
    let mut l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    l.b.stop().await.unwrap();
    assert_eq!(
        l.sim.repair(&l.b, ticket.body.intent).await.unwrap(),
        Phase::Unknown
    );
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(
        l.sim.repair(&l.b, ticket.body.intent).await.unwrap(),
        Phase::Aborted
    );
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "never_started"
    );
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn recovered_start_is_verified_once_and_never_reissued() {
    let mut l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    let id = ticket.body.intent;
    let view = ExecutionView {
        now: 10,
        paused: false,
        epoch: ticket.body.epoch,
        fence: ticket.body.fence,
    };
    l.sim.controller.execute(&i, &ticket, view).await.unwrap();
    for _ in 0..2 {
        assert_eq!(l.sim.repair(&l.b, id).await.unwrap(), Phase::Verifying);
    }
    let events = l.b.timeline().await.unwrap();
    assert_eq!(
        events.iter().filter(|e| e["kind"] == "verifying").count(),
        1
    );
    assert_eq!(l.sim.controller.executions(), 1);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn missing_recovery_write_aborts_reservation_and_approval_spend() {
    let mut l = lab().await;
    l.sim.controller.snapshot.restart = true;
    let i = l.plan(1);
    approve(l.b.clone(), &i).await;
    sqlx::raw_sql("CREATE TRIGGER offline BEFORE INSERT ON recovery BEGIN SELECT RAISE(ABORT,'offline'); END;")
        .execute(&l.b.pool).await.unwrap();
    let log = l.b.timeline().await.unwrap();
    assert!(matches!(
        l.sim.admit(&l.b, &l.session, &i).await,
        Err(Error::Storage)
    ));
    let (count, spent): (i64, bool) =
        sqlx::query_as("SELECT (SELECT count(*) FROM admissions),spent FROM approvals")
            .fetch_one(&l.b.pool)
            .await
            .unwrap();
    assert_eq!((count, spent), (0, false));
    let after = l.b.timeline().await.unwrap();
    assert!(after.starts_with(&log));
    assert!(!after.iter().any(|e| e["kind"] == "approved"));
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn lost_cancel_response_recovers_only_with_matching_spent_admission() {
    for missing in [false, true] {
        let mut l = lab().await;
        let i = l.plan(4);
        let id = l.ticket(&i).await.body.intent;
        let s = right(&l.b, &l.peer, Verb::Cancel).await;
        let cancel = Intent::new(
            s.task().clone(),
            Operation::Cancel {
                service: s.task().target.clone(),
                environment: target("test"),
                active: id,
            },
            red_binding(5),
        )
        .unwrap();
        approve(l.b.clone(), &cancel).await;
        sqlx::raw_sql("CREATE TRIGGER fail_cancel BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='cancel' BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&l.b.pool).await.unwrap();
        assert!(matches!(
            l.sim.cancel(&l.b, &s, &cancel, &i).await,
            Err(Error::Storage)
        ));
        sqlx::query("DROP TRIGGER fail_cancel")
            .execute(&l.b.pool)
            .await
            .unwrap();
        let pin = l.sim.controller.checkpoint().unwrap();
        l.sim.controller.restart().await.unwrap();
        l.clock.store(110, SeqCst);
        if missing {
            sqlx::query("DELETE FROM approvals WHERE intent=?")
                .bind(cancel.digest().unwrap().hex())
                .execute(&l.b.pool)
                .await
                .unwrap();
            let result = l.sim.repair(&l.b, id).await;
            l.denied(result, "evidence").await;
        } else {
            assert_eq!(l.sim.repair(&l.b, id).await.unwrap(), Phase::Aborted);
            let log = l.b.timeline().await.unwrap();
            let e = log.last().unwrap();
            assert_eq!(e["kind"], "never_started");
            assert_eq!(e["cancellation"], cancel.digest().unwrap().hex());
            assert_eq!(log.iter().filter(|e| e["kind"] == "admission").count(), 2);
        }
        assert_eq!(
            sqlx::query_scalar::<_, bool>("SELECT active FROM admissions WHERE intent=?")
                .bind(id.hex())
                .fetch_one(&l.b.pool)
                .await
                .unwrap(),
            missing
        );
        assert_eq!(l.sim.controller.checkpoint().unwrap(), pin);
        assert_eq!(l.sim.controller.executions(), 0);
    }
}
