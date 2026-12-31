use super::*;
use latchward_synthetic::witness::timing::{Credit, Sample, lag::*};

fn at(t: u32) -> Sample {
    Sample {
        tick: u64::from(t),
        wall: t,
    }
}
async fn initial(l: &mut Lab) -> Lag {
    let mut q = Lag::new(l.verifier.clone()).unwrap();
    let beat = Batch::new(stream(), start(), id(20), vec![])
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(q.status(at(12)), Ok(Backlog::Unverified));
    q.begin(&beat, at(12)).unwrap();
    let p = l.channel.submit(&beat).await.unwrap();
    q.confirm(&beat, &p, at(12)).unwrap();
    assert_eq!(q.status(at(12)), Ok(Backlog::CaughtUp));
    q
}

#[tokio::test]
async fn pending_age_survives_retries_and_partial_progress() {
    let mut l = lab(41).await;
    let mut q = initial(&mut l).await;
    let a = batch(stream(), q.position(), 1);
    q.committed(event(), at(13)).unwrap();
    q.begin(&a, at(14)).unwrap();
    l.clock.store(14, SeqCst);
    let reply = l.channel.submit(&a).await.unwrap();
    q.committed(event(), at(310)).unwrap();
    q.begin(&a, at(311)).unwrap();
    assert_eq!(q.status(at(312)), Ok(Backlog::Pending(299)));
    assert_eq!(q.status(at(313)), Ok(Backlog::Blocked));
    assert_eq!(q.confirm(&a, &reply, at(314)), Ok(Credit::Retried));
    assert_eq!(q.status(at(314)), Ok(Backlog::Blocked));
    let b = batch(stream(), q.position(), 2);
    q.begin(&b, at(315)).unwrap();
    l.clock.store(315, SeqCst);
    let p = l.channel.submit(&b).await.unwrap();
    q.confirm(&b, &p, at(315)).unwrap();
    assert_eq!(q.status(at(315)), Ok(Backlog::CaughtUp));
}
#[tokio::test]
async fn acknowledgement_checks_age_even_without_a_boundary_poll() {
    let mut l = lab(41).await;
    let mut q = initial(&mut l).await;
    q.committed(event(), at(13)).unwrap();
    q.committed(event(), at(312)).unwrap();
    let a = batch(stream(), q.position(), 1);
    q.begin(&a, at(312)).unwrap();
    l.clock.store(313, SeqCst);
    let p = l.channel.submit(&a).await.unwrap();
    q.confirm(&a, &p, at(313)).unwrap();
    assert_eq!(q.status(at(313)), Ok(Backlog::Blocked));
}
#[tokio::test]
async fn idle_heartbeat_cannot_ack_a_concurrent_commit() {
    let mut l = lab(41).await;
    let mut q = initial(&mut l).await;
    let beat = Batch::new(stream(), q.position(), id(21), vec![])
        .unwrap()
        .encode()
        .unwrap();
    q.begin(&beat, at(912)).unwrap();
    q.committed(event(), at(913)).unwrap();
    l.clock.store(914, SeqCst);
    let proof = l.channel.submit(&beat).await.unwrap();
    q.confirm(&beat, &proof, at(914)).unwrap();
    assert_eq!(q.status(at(914)), Ok(Backlog::Pending(1)));
    assert_eq!(q.position().tip.sequence, 0);
    assert_eq!(q.status(at(1213)), Ok(Backlog::Blocked));
}
#[tokio::test]
async fn signed_alternative_cannot_displace_pending_commitments() {
    let mut l = lab(41).await;
    let mut q = initial(&mut l).await;
    let before = q.position();
    let mut changed = event();
    changed.intent = Some(id(30));
    q.committed(changed, at(13)).unwrap();
    let other = batch(stream(), before, 1);
    let proof = l.channel.submit(&other).await.unwrap();
    assert!(l.verifier.verify(before, &other, &proof).is_ok());
    assert_eq!(q.begin(&other, at(13)), Err(Fault::Chain));
    assert_eq!(q.fault(), Some(Fault::Chain));
    assert!(q.position() == before);
    assert_eq!(q.status(at(13)), Err(Fault::Chain));
}

#[tokio::test]
async fn retry_does_not_clear_stale_checkpoint_when_backlog_drains() {
    let mut l = lab(41).await;
    let mut q = initial(&mut l).await;
    q.committed(event(), at(13)).unwrap();
    let a = batch(stream(), q.position(), 1);
    q.begin(&a, at(13)).unwrap();
    let p = l.channel.submit(&a).await.unwrap();
    q.begin(&a, at(3612)).unwrap();
    assert_eq!(q.confirm(&a, &p, at(3612)), Ok(Credit::Retried));
    assert_eq!(q.status(at(3612)), Ok(Backlog::Blocked));
    let beat = Batch::new(stream(), q.position(), id(21), vec![])
        .unwrap()
        .encode()
        .unwrap();
    q.begin(&beat, at(3613)).unwrap();
    l.clock.store(3613, SeqCst);
    let fresh = l.channel.submit(&beat).await.unwrap();
    q.confirm(&beat, &fresh, at(3613)).unwrap();
    assert_eq!(q.status(at(3613)), Ok(Backlog::CaughtUp));
}
