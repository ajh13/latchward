use super::*;

async fn recorded() -> (tempfile::TempDir, AppendOnly, Recording, Verifier) {
    let l = lab(41).await;
    let w = l
        .monitor
        .record(&l._dir.path().join("monitor"))
        .await
        .unwrap();
    (l._dir, l.channel, w, l.verifier)
}
async fn inspect(dir: &tempfile::TempDir, pins: &Verifier, head: Head) -> Evidence {
    let mut incidents = vec![];
    let evidence = Evidence::read(&dir.path().join("monitor"), pins, head, |e| {
        incidents.push(format!("{e:?}"))
    })
    .await
    .unwrap();
    assert!(incidents.is_empty());
    evidence
}
async fn damaged(dir: &tempfile::TempDir, pins: &Verifier, head: Head) {
    let mut incidents = vec![];
    let result = Evidence::read(&dir.path().join("monitor"), pins, head, |e| {
        incidents.push(format!("{e:?}"))
    })
    .await;
    assert_eq!(result.err(), Some(Fault::Chain));
    assert_eq!(incidents, ["Chain"]);
}

#[tokio::test]
async fn replay_distinguishes_interruption_from_known_failure() {
    let (dir, _, mut w, pins) = recorded().await;
    let a = batch(stream(), start(), 1);
    let digest = Digest::of(&a);
    w.attempt(&a).await.unwrap();
    let interrupted = inspect(&dir, &pins, w.head()).await;
    assert_eq!(interrupted.pending(), Pending::Sending(digest));
    assert!(interrupted.last_good() == start());
    w.failed().await.unwrap();
    let retry = inspect(&dir, &pins, w.head()).await;
    assert_eq!(retry.pending(), Pending::Retry(digest));
    assert!(retry.last_good() == start());
    w.attempt(&a).await.unwrap();
    assert_eq!(w.confirm(&a, None).await, Err(Alert::MissingBroker));
    let head = w.head();
    drop(w);
    let blocked = inspect(&dir, &pins, head).await;
    assert_eq!(blocked.alarm(), Some(Alert::MissingBroker));
    assert_eq!(blocked.pending(), Pending::Sending(digest));
}

#[tokio::test]
async fn monitor_replay_retains_exact_heartbeat_without_a_witness() {
    let (dir, mut channel, mut w, pins) = recorded().await;
    let a = batch(stream(), start(), 1);
    w.attempt(&a).await.unwrap();
    let receipt = channel.submit(&a).await.unwrap();
    w.confirm(&a, Some(&receipt)).await.unwrap();
    let first = w.cursor().unwrap();
    let beat = Batch::new(stream(), first, id(2), vec![])
        .unwrap()
        .encode()
        .unwrap();
    w.attempt(&beat).await.unwrap();
    let receipt = channel.submit(&beat).await.unwrap();
    w.confirm(&beat, Some(&receipt)).await.unwrap();
    w.confirm(&beat, Some(&receipt)).await.unwrap();
    let last = w.cursor().unwrap();
    let head = w.head();
    drop(w);
    drop(channel);
    std::fs::remove_file(dir.path().join("witness")).unwrap();
    let result = inspect(&dir, &pins, head).await;
    assert_eq!(result.pending(), Pending::Idle);
    assert_eq!(result.alarm(), None);
    assert!(result.last_good() == last);
    assert_eq!(last.checkpoint, Digest::of(&receipt));
    assert_eq!(first.tip, last.tip);
    assert!(!dir.path().join("witness").exists());
}

#[tokio::test]
async fn replay_refuses_same_length_fork_rollback_and_middle_edits() {
    let (dir, _, mut w, pins) = recorded().await;
    let (_other, _, mut other, other_pins) = recorded().await;
    w.attempt(&batch(stream(), start(), 1)).await.unwrap();
    other.attempt(&batch(stream(), start(), 2)).await.unwrap();
    damaged(&dir, &other_pins, other.head()).await;
    let stale = w.head();
    w.failed().await.unwrap();
    w.attempt(&batch(stream(), start(), 1)).await.unwrap();
    let head = w.head();
    drop(w);
    damaged(&dir, &pins, stale).await;
    let wrong = lab(42).await;
    damaged(&dir, &wrong.verifier, head).await;
    let db =
        SqlitePool::connect_with(SqliteConnectOptions::new().filename(dir.path().join("monitor")))
            .await
            .unwrap();
    sqlx::raw_sql("DROP TRIGGER transport_immutable; UPDATE transport SET record=(SELECT record FROM transport WHERE position=1) WHERE position=2").execute(&db).await.unwrap();
    let before = entries(&db).await;
    damaged(&dir, &pins, head).await;
    assert_eq!(before, entries(&db).await);
}

#[tokio::test]
async fn signed_equivocation_remains_quarantined_in_independent_evidence() {
    let (dir, mut channel, mut w, pins) = recorded().await;
    let mut other = lab(41).await;
    other.clock.store(13, SeqCst);
    let a = batch(stream(), start(), 1);
    w.attempt(&a).await.unwrap();
    let local = channel.submit(&a).await.unwrap();
    let reported = other.channel.submit(&a).await.unwrap();
    assert_eq!(w.confirm(&a, Some(&reported)).await, Err(Alert::Conflict));
    let head = w.head();
    drop(w);
    let blocked = inspect(&dir, &pins, head).await;
    assert_eq!(blocked.alarm(), Some(Alert::Conflict));
    assert_eq!(
        blocked.conflict(),
        Some((Digest::of(&reported), Digest::of(&local)))
    );
    assert!(blocked.last_good() == start());
}
