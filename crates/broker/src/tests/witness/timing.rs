use super::*;
use latchward_synthetic::witness::timing::*;

fn sample(s: u32) -> Sample {
    Sample {
        wall: s,
        tick: u64::from(s),
    }
}
fn beat(prior: Cursor, id_byte: u8) -> Vec<u8> {
    Batch::new(stream(), prior, id(id_byte), vec![])
        .unwrap()
        .encode()
        .unwrap()
}
fn timer(l: &Lab) -> Freshness {
    Freshness::new(l.verifier.clone()).unwrap()
}

#[tokio::test]
async fn checkpoint_age_includes_round_trip_and_expires_at_one_hour() {
    let mut l = lab(41).await;
    let mut time = timer(&l);
    let a = beat(start(), 1);
    assert_eq!(time.status(sample(7)), Ok(Age::Missing));
    time.begin(&a, sample(7)).unwrap();
    let proof = l.channel.submit(&a).await.unwrap();
    assert_eq!(time.confirm(&a, &proof, sample(17)), Ok(Credit::Fresh));
    assert_eq!(time.status(sample(17)), Ok(Age::Current(10)));
    assert_eq!(time.status(sample(906)), Ok(Age::Current(899)));
    assert_eq!(time.status(sample(907)), Ok(Age::HeartbeatDue(900)));
    assert_eq!(time.status(sample(3606)), Ok(Age::HeartbeatDue(3599)));
    assert_eq!(
        time.confirm(&a, &proof, sample(3607)),
        Ok(Credit::Duplicate)
    );
    assert_eq!(time.status(sample(3607)), Ok(Age::Stale));
}
#[tokio::test]
async fn six_seconds_at_either_clock_endpoint_latches_a_fault() {
    for (send, receive) in [(6, 12), (12, 18)] {
        let mut l = lab(41).await;
        let mut time = timer(&l);
        let a = beat(start(), 1);
        time.begin(&a, sample(send)).unwrap();
        let proof = l.channel.submit(&a).await.unwrap();
        assert_eq!(time.confirm(&a, &proof, sample(receive)), Err(Fault::Clock));
        assert_eq!(time.fault(), Some(Fault::Clock));
        assert!(time.position() == start());
        assert_eq!(time.status(sample(20)), Err(Fault::Clock));
    }
}
#[tokio::test]
async fn delayed_retransmission_needs_a_new_challenge_for_time() {
    let mut l = lab(41).await;
    let mut time = timer(&l);
    let a = beat(start(), 1);
    time.begin(&a, sample(12)).unwrap();
    let p = l.channel.submit(&a).await.unwrap();
    time.begin(&a, sample(1200)).unwrap();
    assert_eq!(l.channel.submit(&a).await.unwrap(), p);
    assert_eq!(time.confirm(&a, &p, sample(1200)), Ok(Credit::Retried));
    assert_eq!(time.status(sample(1200)), Ok(Age::Missing));
    let b = beat(time.position(), 2);
    time.begin(&b, sample(1201)).unwrap();
    l.clock.store(1202, SeqCst);
    let q = l.channel.submit(&b).await.unwrap();
    assert_eq!(time.confirm(&b, &q, sample(1202)), Ok(Credit::Fresh));
    assert_eq!(time.status(sample(1202)), Ok(Age::Current(1)));
}
#[tokio::test]
async fn clock_regression_or_outstanding_request_swap_blocks_new_samples() {
    for now in [Sample { tick: 11, wall: 13 }, Sample { tick: 13, wall: 11 }] {
        let l = lab(41).await;
        let mut time = timer(&l);
        time.begin(&beat(start(), 1), sample(12)).unwrap();
        assert_eq!(time.status(now), Err(Fault::Clock));
        assert_eq!(time.fault(), Some(Fault::Clock));
    }
    let l = lab(41).await;
    let mut time = timer(&l);
    time.begin(&beat(start(), 1), sample(12)).unwrap();
    assert_eq!(time.begin(&beat(start(), 2), sample(13)), Err(Fault::Chain));
    assert_eq!(time.fault(), Some(Fault::Chain));
}

#[tokio::test]
async fn time_uncertainty_cannot_extend_a_checkpoint() {
    let mut l = lab(41).await;
    let mut time = timer(&l);
    let a = beat(start(), 1);
    time.begin(&a, sample(10)).unwrap();
    let proof = l.channel.submit(&a).await.unwrap();
    let received = Sample { tick: 11, wall: 13 };
    time.confirm(&a, &proof, received).unwrap();
    assert_eq!(time.status(received), Ok(Age::Current(3)));
    time.lose_continuity();
    assert_eq!(time.status(sample(14)), Err(Fault::Clock));
    assert_eq!(time.fault(), Some(Fault::Clock));
}
