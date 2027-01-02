use super::*;
use latchward_synthetic::witness::monitor::*;

async fn confirmed(l: &mut Lab, request: &[u8]) -> Vec<u8> {
    let proof = l.channel.submit(request).await.unwrap();
    let matched = l.monitor.compare(request, Some(&proof)).await.unwrap();
    assert_eq!(matched, Comparison::Advanced);
    proof
}
fn quarantined(l: &Lab, prior: Cursor, reason: Alert) {
    assert_eq!(l.monitor.alarm(), Some(reason));
    assert!(l.monitor.last_good() == prior);
}

#[tokio::test]
async fn valid_heartbeat_fork_at_the_same_sequence_quarantines() {
    let mut l = lab(41).await;
    let mut fork = lab(41).await;
    let first = batch(stream(), start(), 1);
    let p = confirmed(&mut l, &first).await;
    assert_eq!(confirmed(&mut fork, &first).await, p);
    let prior = l.monitor.last_good();
    let beat = Batch::new(stream(), prior, id(2), vec![])
        .unwrap()
        .encode()
        .unwrap();
    let true_copy = l.channel.submit(&beat).await.unwrap();
    fork.clock.store(13, SeqCst);
    let other = fork.channel.submit(&beat).await.unwrap();
    // Both are valid for the same challenge, generation, head and checkpoint number.
    let a = l.verifier.verify(prior, &beat, &true_copy).unwrap();
    let b = l.verifier.verify(prior, &beat, &other).unwrap();
    assert_eq!(a.cursor().number, b.cursor().number);
    assert_eq!(a.cursor().tip, b.cursor().tip);
    assert_ne!(a.at(), b.at());
    assert_eq!(
        l.monitor.compare(&beat, Some(&other)).await,
        Err(Alert::Conflict)
    );
    quarantined(&l, prior, Alert::Conflict);
    assert_eq!(
        l.monitor.conflict(),
        Some((Digest::of(&other), Digest::of(&true_copy)))
    );
    assert_eq!(
        l.monitor.compare(&beat, Some(&true_copy)).await,
        Err(Alert::Conflict)
    );
    quarantined(&l, prior, Alert::Conflict);
}
#[tokio::test]
async fn missing_copy_on_either_side_cannot_confirm() {
    let mut l = lab(41).await;
    let mut empty = lab(41).await;
    assert_eq!(
        empty.monitor.recheck().await,
        Ok(Observation::AwaitingInitial)
    );
    let first = batch(stream(), start(), 1);
    let proof = l.channel.submit(&first).await.unwrap();
    assert_eq!(
        empty.monitor.compare(&first, Some(&proof)).await,
        Err(Alert::MissingWitness)
    );
    quarantined(&empty, start(), Alert::MissingWitness);
    assert_eq!(
        l.monitor.compare(&first, None).await,
        Err(Alert::MissingBroker)
    );
    quarantined(&l, start(), Alert::MissingBroker);
}
#[tokio::test]
async fn stale_confirmation_cannot_advance_or_reset_a_monitor() {
    let mut l = lab(41).await;
    let first = batch(stream(), start(), 1);
    let proof = confirmed(&mut l, &first).await;
    let prior = l.monitor.last_good();
    assert_eq!(
        l.monitor.compare(&first, Some(&proof)).await,
        Ok(Comparison::Duplicate)
    );
    assert!(l.monitor.last_good() == prior);
    let second = batch(stream(), prior, 2);
    confirmed(&mut l, &second).await;
    let last = l.monitor.last_good();
    assert_eq!(last.number, 2);
    assert_eq!(
        l.monitor.compare(&first, Some(&proof)).await,
        Err(Alert::Invalid)
    );
    quarantined(&l, last, Alert::Invalid);
}
#[tokio::test]
async fn matching_copies_still_require_the_exact_outstanding_request() {
    let mut l = lab(41).await;
    let proof = l
        .channel
        .submit(&batch(stream(), start(), 1))
        .await
        .unwrap();
    assert_eq!(
        l.monitor
            .compare(&batch(stream(), start(), 2), Some(&proof))
            .await,
        Err(Alert::Invalid)
    );
    quarantined(&l, start(), Alert::Invalid);
}

#[tokio::test]
async fn monitor_detects_witness_rollback_without_a_new_broker_claim() {
    let mut l = lab(41).await;
    let first = batch(stream(), start(), 1);
    confirmed(&mut l, &first).await;
    let last = l.monitor.last_good();
    assert_eq!(l.monitor.recheck().await, Ok(Observation::Matched));
    sqlx::raw_sql("DROP TRIGGER custody_permanent; DELETE FROM custody")
        .execute(&l.db)
        .await
        .unwrap();
    assert_eq!(l.monitor.recheck().await, Err(Alert::MissingWitness));
    quarantined(&l, last, Alert::MissingWitness);
}

#[tokio::test]
async fn new_confirmation_cannot_cover_a_missing_previous_checkpoint() {
    let mut l = lab(41).await;
    confirmed(&mut l, &batch(stream(), start(), 1)).await;
    let last = l.monitor.last_good();
    let second = batch(stream(), last, 2);
    let proof = l.channel.submit(&second).await.unwrap();
    sqlx::raw_sql("DROP TRIGGER custody_permanent; DELETE FROM custody WHERE number=1")
        .execute(&l.db)
        .await
        .unwrap();
    assert_eq!(
        l.monitor.compare(&second, Some(&proof)).await,
        Err(Alert::MissingWitness)
    );
    quarantined(&l, last, Alert::MissingWitness);
}

#[tokio::test]
async fn equivocation_after_match_retains_both_digests() {
    let mut l = lab(41).await;
    let mut other = lab(41).await;
    let request = batch(stream(), start(), 1);
    let proof = confirmed(&mut l, &request).await;
    let cursor = l.monitor.last_good();
    other.clock.store(13, SeqCst);
    let fork = other.channel.submit(&request).await.unwrap();
    assert_eq!(
        l.monitor.compare(&request, Some(&fork)).await,
        Err(Alert::Conflict)
    );
    quarantined(&l, cursor, Alert::Conflict);
    assert_eq!(
        l.monitor.conflict(),
        Some((Digest::of(&fork), Digest::of(&proof)))
    );
    assert_eq!(count(&l.db).await, 1);
}
