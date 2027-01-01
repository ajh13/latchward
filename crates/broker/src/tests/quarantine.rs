use super::{rollout::lab, *};

#[tokio::test]
async fn bound_executor_quarantine_requests_then_confirms_stop() {
    let mut l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    let (r, _) = review(l.b.clone(), i.clone());
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "Running");
    let copy = l.dir.path().join("retained");
    l.b.export(&copy).await.unwrap();
    l.b.restore(&copy).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    let row:(u32,bool,bool,bool)=sqlx::query_as(
        "SELECT epoch,paused,target_paused,receipt IS NULL FROM control JOIN executor_control USING(id)"
    ).fetch_one(&l.b.pool).await.unwrap();
    assert_eq!(row, (ticket.body.epoch + 1, true, true, true));
    let log = l.b.timeline().await.unwrap();
    assert_eq!(log.last().unwrap()["kind"], "restore");
    assert_eq!(log.last().unwrap()["result"], "Stopped");
    assert_eq!(log.last().unwrap()["epoch"], row.0);
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP effective");
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "stop_effective"
    );
    assert_eq!(l.sim.controller.executions(), 0);
    // Recovery always advances, even from a verified pause.
    l.b.restore(&copy).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["epoch"],
        row.0 + 1
    );
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP effective");
}

#[tokio::test]
async fn quarantine_target_never_displays_running_without_ack() {
    let mut l = lab().await;
    let (r, _) = review(l.b.clone(), l.plan(1));
    l.sim.sync_control(&l.b).await.unwrap();
    // Reproduce a mismatched persisted target and local flag.
    sqlx::query("UPDATE executor_control SET target_paused=1,receipt=NULL")
        .execute(&l.b.pool)
        .await
        .unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP effective");
}

#[tokio::test]
async fn repeated_stop_preserves_verified_epoch() {
    let mut l = lab().await;
    let (r, _) = review(l.b.clone(), l.plan(1));
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    let before = l.b.timeline().await.unwrap().last().unwrap()["epoch"].clone();
    l.b.stop().await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP effective");
    let log = l.b.timeline().await.unwrap();
    assert_eq!(log.last().unwrap()["epoch"], before);
    assert_eq!(log.last().unwrap()["kind"], "stop");
}

#[tokio::test]
async fn pause_can_skip_epochs_but_resume_cannot() {
    let mut l = lab().await;
    let (r, _) = review(l.b.clone(), l.plan(1));
    // Retained history can be ahead of a restored control row.
    sqlx::query("UPDATE control SET epoch=7")
        .execute(&l.b.pool)
        .await
        .unwrap();
    let copy = l.dir.path().join("retained");
    l.b.export(&copy).await.unwrap();
    sqlx::query("UPDATE control SET epoch=1")
        .execute(&l.b.pool)
        .await
        .unwrap();
    l.b.restore(&copy).await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(l.b.timeline().await.unwrap().last().unwrap()["epoch"], 8);
    assert_eq!(r.summary().await.unwrap()["control"], "STOP effective");
    l.b.resume().await.unwrap();
    sqlx::query("UPDATE control SET epoch=10")
        .execute(&l.b.pool)
        .await
        .unwrap();
    assert!(matches!(
        l.sim.sync_control(&l.b).await,
        Err(Error::Refused(Decision::Denied))
    ));
    let log = l.b.timeline().await.unwrap();
    let event = log.last().unwrap();
    assert_eq!(event["kind"], "epoch_rejected");
    assert_eq!(event["result"], "Denied");
    assert_eq!(event["epoch"], 10);
    assert_eq!(r.summary().await.unwrap()["control"], "Resume requested");
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn ignored_control_update_never_reports_success() {
    for sql in [
        "CREATE TRIGGER offline BEFORE UPDATE OF target_paused ON executor_control BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TRIGGER offline BEFORE UPDATE OF epoch ON control BEGIN SELECT RAISE(IGNORE); END",
    ] {
        let mut l = lab().await;
        l.sim.sync_control(&l.b).await.unwrap();
        let before = l.b.timeline().await.unwrap();
        sqlx::query(sql).execute(&l.b.pool).await.unwrap();
        assert!(matches!(l.b.stop().await, Err(Error::Storage)));
        assert_eq!(before, l.b.timeline().await.unwrap());
        let state:(u32,bool,bool,bool)=sqlx::query_as("SELECT epoch,paused,target_paused,receipt IS NOT NULL FROM control JOIN executor_control USING(id)").fetch_one(&l.b.pool).await.unwrap();
        assert_eq!(state, (1, false, false, true));
    }
}
#[tokio::test]
async fn skipped_resume_ack_preserves_broker_pause_until_resync() {
    let mut l = lab().await;
    let (r, _) = review(l.b.clone(), l.plan(1));
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    l.b.resume().await.unwrap();
    sqlx::query(
        "CREATE TRIGGER offline BEFORE UPDATE OF paused ON control BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(&l.b.pool)
    .await
    .unwrap();
    assert!(matches!(
        l.sim.sync_control(&l.b).await,
        Err(Error::Storage)
    ));
    assert_eq!(r.summary().await.unwrap()["control"], "Resume requested");
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "epoch_handoff"
    );
    sqlx::query("DROP TRIGGER offline")
        .execute(&l.b.pool)
        .await
        .unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "Running");
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "resume_effective"
    );
}
#[tokio::test]
async fn skipped_grant_disable_cannot_claim_restore() {
    let l = lab().await;
    let path = l.dir.path().join("copy");
    l.b.export(&path).await.unwrap();
    let prior = l.b.timeline().await.unwrap();
    sqlx::query("CREATE TRIGGER offline BEFORE UPDATE OF active ON grants WHEN OLD.id='g' BEGIN SELECT RAISE(IGNORE); END").execute(&l.b.pool).await.unwrap();
    assert!(matches!(l.b.restore(&path).await, Err(Error::Storage)));
    assert_eq!(l.b.timeline().await.unwrap(), prior);
    sqlx::query("DROP TRIGGER offline")
        .execute(&l.b.pool)
        .await
        .unwrap();
    l.b.restore(&path).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM grants WHERE active")
            .fetch_one(&l.b.pool)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "restore"
    );
}
