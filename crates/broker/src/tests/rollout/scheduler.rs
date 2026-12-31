use super::*;
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant};

// SQLite runs outside the runtime. Prevent Tokio from auto-advancing
// through a timeout while that thread is completing an operation.
async fn fixed_clock() -> tokio::sync::oneshot::Sender<()> {
    let (hold, release) = tokio::sync::oneshot::channel();
    let (ready, started) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let _ = ready.send(());
        let _ = release.blocking_recv();
    });
    started.await.unwrap();
    hold
}

#[tokio::test(start_paused = true)]
async fn restart_scan_recovers_terminal_without_another_start() {
    let _clock = fixed_clock().await;
    let mut l = lab().await;
    let (i, _) = l.start().await;
    let id = i.digest().unwrap();
    l.sim
        .controller
        .verify_health(id, 16, true, old())
        .await
        .unwrap();
    l.clock.store(20, SeqCst);
    l.b.pool.close().await;
    let b = broker(&l.dir.path().join("state"), PERMIT, l.clock.clone()).await;
    let sim = Mutex::new(l.sim);
    // Immediate shutdown still completes the initial recovery pass.
    b.recover_until(&sim, std::future::ready(())).await.unwrap();
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["kind"],
        "reconciled"
    );
    assert!(b.recovery_incidents().await.unwrap().is_empty());
    assert_eq!(sim.lock().await.controller.executions(), 1);
}

#[tokio::test(start_paused = true)]
async fn recovery_deadlines_preserve_unknown_and_restart_cadence() {
    let _clock = fixed_clock().await;
    let l = lab().await;
    let i = l.plan(1);
    let id = l.ticket(&i).await.body.intent;
    let sim = Mutex::new(l.sim);
    // A missed tick has already spent its budget waiting in the queue.
    let queued = Instant::now() - Duration::from_secs(3);
    l.clock.store(15, SeqCst);
    l.b.recovery_scan(&sim, queued).await.unwrap();
    let events = l.b.timeline().await.unwrap();
    let e = events.last().unwrap();
    assert_eq!(e["kind"], "recovery_timeout");
    assert_eq!(e["result"], "Unknown");
    assert_eq!(e["intent"], id.hex());
    assert_eq!(
        (e["version"].as_u64(), e["policy"].as_u64()),
        (Some(1), Some(2))
    );
    l.clock.store(39, SeqCst);
    l.b.recovery_scan(&sim, Instant::now()).await.unwrap();
    assert!(l.b.recovery_incidents().await.unwrap().is_empty());
    l.clock.store(40, SeqCst);
    l.b.recovery_scan(&sim, Instant::now()).await.unwrap();
    let incidents = l.b.recovery_incidents().await.unwrap();
    assert_eq!(incidents.len(), 1);
    let item = &incidents[0];
    assert_eq!((item.intent, item.age_seconds), (id, 30));
    assert_eq!(
        item.admission,
        events
            .iter()
            .find(|e| e["kind"] == "approved")
            .map(|e| Digest::parse(e["recovery"].as_str().unwrap()).unwrap())
    );
    let prior = l.b.timeline().await.unwrap();
    let incident = prior
        .iter()
        .find(|e| e["kind"] == "recovery_incident")
        .unwrap();
    assert_eq!(incident["slot"], item.slot.unwrap().hex());
    assert_eq!(incident["age_seconds"], 30);
    l.b.pool.close().await;
    let b = broker(&l.dir.path().join("state"), PERMIT, l.clock.clone()).await;
    l.clock.store(99, SeqCst);
    b.recover_until(&sim, std::future::ready(())).await.unwrap();
    assert_eq!(b.timeline().await.unwrap(), prior);
    assert_eq!(b.recovery_incidents().await.unwrap()[0].age_seconds, 89);
    l.clock.store(100, SeqCst);
    b.recovery_scan(&sim, Instant::now()).await.unwrap();
    let after = b.timeline().await.unwrap();
    assert_eq!(
        after
            .iter()
            .filter(|e| e["kind"] == "recovery_retry")
            .count(),
        1
    );
    assert_eq!(
        after
            .iter()
            .filter(|e| e["kind"] == "recovery_incident")
            .count(),
        1
    );
    assert_eq!(b.recovery_incidents().await.unwrap().len(), 1);
    b.stop().await.unwrap();
    sim.lock().await.sync_control(&b).await.unwrap();
    l.clock.store(160, SeqCst);
    b.recovery_scan(&sim, Instant::now()).await.unwrap();
    assert!(b.recovery_incidents().await.unwrap().is_empty());
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["kind"],
        "never_started"
    );
    assert_eq!(sim.lock().await.controller.executions(), 0);
}

#[tokio::test(start_paused = true)]
async fn incident_survives_missing_recovery_record_without_releasing() {
    let _clock = fixed_clock().await;
    let l = lab().await;
    let i = l.plan(1);
    l.ticket(&i).await;
    sqlx::query("DELETE FROM recovery")
        .execute(&l.b.pool)
        .await
        .unwrap();
    l.clock.store(45, SeqCst);
    let sim = Mutex::new(l.sim);
    let result = l.b.recover_until(&sim, std::future::ready(())).await;
    result.unwrap();
    assert_eq!(l.b.recovery_incidents().await.unwrap().len(), 1);
    let log = l.b.timeline().await.unwrap();
    let denial = log.last().unwrap();
    assert_eq!(denial["kind"], "recovery_rejected");
    assert_eq!(denial["result"], "Denied");
    assert_eq!(denial["intent"], i.digest().unwrap().hex());
    assert_eq!(sim.lock().await.controller.executions(), 0);
}

#[tokio::test(start_paused = true)]
async fn next_tick_seals_a_newly_acknowledged_stop() {
    let _clock = fixed_clock().await;
    let l = lab().await;
    let i = l.plan(1);
    l.ticket(&i).await;
    let sim = Mutex::new(l.sim);
    let (scanned, ready) = tokio::sync::oneshot::channel();
    let (finish, finished) = tokio::sync::oneshot::channel();
    let worker = l.b.recover_until(&sim, async {
        scanned.send(()).unwrap();
        finished.await.unwrap();
    });
    let control = async {
        ready.await.unwrap();
        l.b.stop().await.unwrap();
        sim.lock().await.sync_control(&l.b).await.unwrap();
        l.clock.store(15, SeqCst);
        tokio::time::advance(Duration::from_secs(5)).await;
        // Poll the worker first at the tick before finishing. It must
        // complete that scan, including the seal, before shutdown.
        tokio::task::yield_now().await;
        finish.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(biased; worker,control);
    result.unwrap();
    let log = l.b.timeline().await.unwrap();
    assert_eq!(log.last().unwrap()["kind"], "never_started");
    assert_eq!(log.last().unwrap()["at"], 15);
    assert_eq!(sim.lock().await.controller.executions(), 0);
}

#[tokio::test(start_paused = true)]
async fn corrupt_slot_still_reports_unknown_and_denies_repair() {
    let _clock = fixed_clock().await;
    let l = lab().await;
    let i = l.plan(1);
    l.ticket(&i).await;
    sqlx::query("UPDATE admissions SET slot='invalid'")
        .execute(&l.b.pool)
        .await
        .unwrap();
    l.clock.store(45, SeqCst);
    let sim = Mutex::new(l.sim);
    l.b.recover_until(&sim, std::future::ready(()))
        .await
        .unwrap();
    let items = l.b.recovery_incidents().await.unwrap();
    assert_eq!(items[0].intent, i.digest().unwrap());
    assert!(items[0].slot.is_some());
    let log = l.b.timeline().await.unwrap();
    let denial = log.last().unwrap();
    assert_eq!(denial["kind"], "recovery_rejected");
    assert_eq!(denial["result"], "Denied");
    assert_eq!(sim.lock().await.controller.executions(), 0);
}
