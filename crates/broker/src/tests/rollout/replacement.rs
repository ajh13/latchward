use super::*;
use crate::replacement::ReplacementRequest;

fn ceremony(l: &Lab, request: &ReplacementRequest) -> (Review, SoftPasskey) {
    let (auth, passkey, key) = operator_fixture();
    (
        Review::replacement(
            l.b.clone(),
            request.clone(),
            auth,
            passkey,
            "https://operator.example.test".into(),
        ),
        key,
    )
}

async fn revoke(l: &Lab) -> Digest {
    let old = l.sim.generation().unwrap();
    l.b.record_executor_loss(old, Digest::of(b"lost"))
        .await
        .unwrap();
    l.b.revoke_lost_executor(old).await.unwrap()
}

#[tokio::test]
async fn attestation_requires_revocation_and_exact_successor() {
    let l = lab().await;
    let next = Digest::of(b"proposed");
    let request = || l.b.replacement_request(next, &l.sim.controller.snapshot);
    assert!(matches!(
        request().await,
        Err(Error::Refused(Decision::Denied))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "replacement_rejected"
    );
    let proof = revoke(&l).await;
    let a = request().await.unwrap();
    let other =
        l.b.replacement_request(Digest::of(b"different"), &snapshot())
            .await
            .unwrap();
    let (r, mut key) = ceremony(&l, &a);
    let summary = r.summary().await.unwrap();
    assert_eq!(summary["lane"], "Red");
    for value in [proof, next, l.sim.generation().unwrap()] {
        assert!(summary["fields"].to_string().contains(&value.hex()));
    }
    let digest = a.digest().unwrap().hex();
    assert!(matches!(
        r.start(Action::Approve, &digest, "").await,
        Err(Error::Refused(Decision::Mismatch))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["result"],
        "Mismatch"
    );
    let options = r
        .start(Action::Approve, &digest, &r.target())
        .await
        .unwrap();
    let assertion = key.do_authentication(origin(), options).unwrap();
    assert_eq!(
        r.finish(Action::Approve, &other.digest().unwrap().hex(), &assertion)
            .await
            .unwrap(),
        Decision::Mismatch
    );
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["result"],
        "Mismatch"
    );
    let options = r
        .start(Action::Approve, &digest, &r.target())
        .await
        .unwrap();
    let assertion = key.do_authentication(origin(), options).unwrap();
    assert_eq!(
        r.finish(Action::Approve, &digest, &assertion)
            .await
            .unwrap(),
        Decision::Approved
    );
    let events = l.b.timeline().await.unwrap();
    let event = events.last().unwrap();
    assert_eq!(event["kind"], "revocation_attested");
    assert_eq!(event["actor"], "operator");
    assert_eq!(event["request"], digest);
    assert_eq!(event["binding"]["proof"], proof.hex());
    assert_eq!(
        r.finish(Action::Approve, &digest, &assertion)
            .await
            .unwrap(),
        Decision::Replay
    );
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["result"],
        "Replay"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM approvals")
            .fetch_one(&l.b.pool)
            .await
            .unwrap(),
        0
    );
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
}

#[tokio::test]
async fn attestation_rechecks_epoch_and_expiry() {
    for expected in [Decision::Stopped, Decision::Expired] {
        let l = lab().await;
        revoke(&l).await;
        let a =
            l.b.replacement_request(Digest::of(b"new"), &snapshot())
                .await
                .unwrap();
        let (r, mut key) = ceremony(&l, &a);
        let digest = a.digest().unwrap().hex();
        let options = r
            .start(Action::Approve, &digest, &r.target())
            .await
            .unwrap();
        let assertion = key.do_authentication(origin(), options).unwrap();
        if expected == Decision::Stopped {
            l.b.stop().await.unwrap()
        } else {
            l.clock.store(70, SeqCst);
        }
        assert_eq!(
            r.finish(Action::Approve, &digest, &assertion)
                .await
                .unwrap(),
            expected
        );
        let log = l.b.timeline().await.unwrap();
        assert_eq!(log.last().unwrap()["result"], format!("{expected:?}"));
        assert!(!log.iter().any(|e| e["kind"] == "revocation_attested"));
    }
}
