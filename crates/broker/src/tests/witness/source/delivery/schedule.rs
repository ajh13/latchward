use super::*;
use crate::delivery::{DeliveryQueue, DeliveryWorker};
use tokio::time::{Duration, Instant, advance};

pub(super) async fn publish(q: &DeliveryQueue) {
    q.commit(
        &[event()],
        async |db| {
            sqlx::query("INSERT INTO decisions DEFAULT VALUES")
                .execute(db)
                .await?;
            Ok(())
        },
        |_| {},
    )
    .await
    .unwrap();
}

fn sample(clock: &AtomicU32) -> Sample {
    let wall = clock.load(SeqCst);
    Sample {
        wall,
        tick: u64::from(wall),
    }
}

#[tokio::test(start_paused = true)]
async fn commit_cannot_bypass_backoff_or_replace_a_lost_heartbeat() {
    let _clock = fixed_clock().await;
    let (_dir, p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let clock = w.clock.clone();
    let (q, mut worker) = DeliveryWorker::new(p, db.clone(), d, move || sample(&clock));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut links = [Link::LoseReply; 7].into_iter();
        worker
            .run_until(
                || links.next().unwrap_or(Link::Online),
                |result| tx.send((Instant::now(), result)).unwrap(),
                async {
                    shutdown.await.unwrap();
                },
            )
            .await
            .unwrap();
        worker
    });
    let mut now = Instant::now();
    for wait in [1, 2, 4, 8, 16, 30, 30] {
        assert_eq!(rx.recv().await.unwrap(), (now, Err(Incident::Unavailable)));
        assert_eq!(count(&w.db).await, 1);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM source_receipts")
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );
        publish(&q).await;
        tokio::task::yield_now().await;
        w.clock.fetch_add(wait, SeqCst);
        let elapsed = Duration::from_secs(u64::from(wait));
        now += elapsed;
        advance(elapsed).await;
    }
    assert_eq!(rx.recv().await.unwrap(), (now, Ok(Credit::Retried)));
    assert_eq!(rx.recv().await.unwrap(), (now, Ok(Credit::Fresh)));
    stop.send(()).unwrap();
    let worker = task.await.unwrap();
    let log = Evidence::read(&path, &w.verifier, worker.head(), |_| {})
        .await
        .unwrap();
    assert_eq!(log.pending(), Pending::Idle);
    assert_eq!(log.last_good().tip.sequence, 7);
    assert_eq!(worker.head().position(), 18);
    assert_eq!(count(&w.db).await, 2);
    assert_eq!(counts(&db).await, (7, 7));
}

#[tokio::test(start_paused = true)]
async fn boot_drains_multiple_batches_then_commit_wakes_idle_worker() {
    let _clock = fixed_clock().await;
    let (_dir, mut p, db) = setup().await;
    decide(&db, &mut p, &vec![event(); 129], 1).await.unwrap();
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let clock = w.clock.clone();
    let (q, mut worker) = DeliveryWorker::new(p, db.clone(), d, move || sample(&clock));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        worker
            .run_until(
                || Link::Online,
                |result| tx.send((Instant::now(), result)).unwrap(),
                async {
                    shutdown.await.unwrap();
                },
            )
            .await
            .unwrap();
        worker
    });
    let boot = Instant::now();
    for _ in 0..2 {
        assert_eq!(rx.recv().await.unwrap(), (boot, Ok(Credit::Fresh)));
    }
    publish(&q).await;
    assert_eq!(rx.recv().await.unwrap(), (boot, Ok(Credit::Fresh)));
    w.clock.store(911, SeqCst);
    advance(Duration::from_secs(899)).await;
    tokio::task::yield_now().await;
    assert_eq!(count(&w.db).await, 3);
    w.clock.store(912, SeqCst);
    advance(Duration::from_secs(1)).await;
    assert_eq!(
        rx.recv().await.unwrap(),
        (Instant::now(), Ok(Credit::Fresh))
    );
    stop.send(()).unwrap();
    let worker = task.await.unwrap();
    let log = Evidence::read(&path, &w.verifier, worker.head(), |_| {})
        .await
        .unwrap();
    assert_eq!(log.pending(), Pending::Idle);
    assert_eq!(log.last_good().tip.sequence, 130);
    assert_eq!(log.last_good().number, 4);
    assert_eq!(counts(&db).await, (2, 130));
}

#[tokio::test(start_paused = true)]
async fn fallback_poll_detects_clock_regression_and_stops_delivery() {
    let _clock = fixed_clock().await;
    let (_dir, mut p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    send(&mut d, &mut p, &db, 1, Link::Online).await.unwrap();
    let initial = d.head();
    let boot = Instant::now();
    let clock = w.clock.clone();
    let (q, mut worker) = DeliveryWorker::new(p, db.clone(), d, move || {
        let mut now = sample(&clock);
        if Instant::now() > boot {
            assert_eq!(Instant::now() - boot, Duration::from_secs(5));
            now.tick = 11;
        }
        now
    });
    let mut reports = vec![];
    let failure = Incident::Source(Fault::Clock);
    // The poll now performs a durable alert write. Advance only the
    // idle timer, keeping Tokio paused while SQLite is running.
    let (result, ()) = tokio::join!(biased;
        worker.run_until(
            || Link::Online,
            |result| reports.push(result),
            tokio::time::sleep(Duration::from_secs(6)),
        ),
        async {
            advance(Duration::from_secs(4)).await;
            tokio::task::yield_now().await;
            advance(Duration::from_secs(1)).await;
        }
    );
    assert_eq!(result, Err(failure.clone()));
    assert_eq!(Instant::now() - boot, Duration::from_secs(5));
    assert_eq!(reports, [Err(failure.clone())]);
    w.clock.store(20, SeqCst);
    publish(&q).await;
    assert_eq!(
        worker
            .run_until(|| Link::Online, |_| {}, std::future::ready(()))
            .await,
        Err(failure)
    );
    assert!(worker.head() == initial);
    assert_eq!(count(&w.db).await, 1);
    assert_eq!(counts(&db).await, (1, 1));
    let log = Evidence::read(&path, &w.verifier, initial, |_| {})
        .await
        .unwrap();
    assert_eq!(log.last_good().tip.sequence, 0);
}

#[tokio::test(start_paused = true)]
async fn shutdown_does_not_reset_retry_or_give_a_replay_time_credit() {
    let _clock = fixed_clock().await;
    let (_dir, p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    let clock = w.clock.clone();
    let (_q, mut worker) = DeliveryWorker::new(p, db.clone(), d, move || sample(&clock));
    let mut reports = vec![];
    worker
        .run_until(
            || Link::LoseReply,
            |r| reports.push(r),
            std::future::ready(()),
        )
        .await
        .unwrap();
    worker
        .run_until(|| Link::Online, |r| reports.push(r), std::future::ready(()))
        .await
        .unwrap();
    assert_eq!(reports, [Err(Incident::Unavailable)]);
    assert_eq!(worker.head().position(), 2);
    let log = Evidence::read(&path, &w.verifier, worker.head(), |_| {})
        .await
        .unwrap();
    assert!(matches!(log.pending(), Pending::Retry(_)));
    w.clock.store(13, SeqCst);
    advance(Duration::from_secs(1)).await;
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let mut stop = Some(stop);
    worker
        .run_until(
            || Link::Online,
            |r| {
                if r == Ok(Credit::Fresh) {
                    stop.take().unwrap().send(()).unwrap();
                }
                reports.push(r);
            },
            async { shutdown.await.unwrap() },
        )
        .await
        .unwrap();
    assert_eq!(
        reports,
        [
            Err(Incident::Unavailable),
            Ok(Credit::Retried),
            Ok(Credit::Fresh)
        ]
    );
    let log = Evidence::read(&path, &w.verifier, worker.head(), |_| {})
        .await
        .unwrap();
    assert_eq!(log.pending(), Pending::Idle);
    assert_eq!(log.last_good().number, 2);
    assert_eq!(count(&w.db).await, 2);
    assert_eq!(counts(&db).await, (0, 0));
}

#[tokio::test(start_paused = true)]
async fn overdue_time_estimate_cannot_spin_on_successful_heartbeats() {
    let _clock = fixed_clock().await;
    let (_dir, mut p, db) = setup().await;
    let w = lab(41).await;
    let path = w._dir.path().join("history");
    let mut d = Delivery::new(w.channel, w.monitor.record(&path).await.unwrap());
    send(&mut d, &mut p, &db, 1, Link::Online).await.unwrap();
    // Both wall clocks stalled. The old upper bound still ages monotonically.
    let (_q, mut worker) = DeliveryWorker::new(p, db, d, || Sample {
        wall: 12,
        tick: 912,
    });
    let mut reports = Vec::new();
    for elapsed in [0, 4, 1] {
        advance(Duration::from_secs(elapsed)).await;
        worker
            .run_until(
                || Link::Online,
                |r| reports.push((Instant::now(), r)),
                std::future::ready(()),
            )
            .await
            .unwrap();
    }
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[1].0 - reports[0].0, Duration::from_secs(5));
    assert!(reports.iter().all(|(_, r)| *r == Ok(Credit::Fresh)));
    assert_eq!(worker.head().position(), 6);
    assert_eq!(count(&w.db).await, 3);
}
