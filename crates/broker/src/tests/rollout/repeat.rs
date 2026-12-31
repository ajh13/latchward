use super::*;

async fn cancel_unused(l: &mut Lab, original: &Intent) {
    let s = right(&l.b, &l.peer, Verb::Cancel).await;
    let cancel = Intent::new(
        s.task().clone(),
        Operation::Cancel {
            service: s.task().target.clone(),
            environment: target("test"),
            active: original.digest().unwrap(),
        },
        red_binding(20),
    )
    .unwrap();
    approve(l.b.clone(), &cancel).await;
    assert_eq!(
        l.sim.cancel(&l.b, &s, &cancel, original).await.unwrap(),
        Phase::Aborted
    );
}

#[tokio::test]
async fn review_exposes_incident_and_blocks_standing_repeat() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    l.clock.store(41, SeqCst);
    let next = l.plan(2);
    let (r, _) = review(l.b.clone(), next.clone());
    let view = r.summary().await.unwrap();
    assert_eq!(view["status"], "Conflict");
    let cases = l.b.recovery_incidents().await.unwrap();
    let prior = &cases[0];
    let fields = view["fields"].to_string();
    for s in [
        i.digest().unwrap().hex(),
        prior.slot.unwrap().hex(),
        prior.admission.unwrap().hex(),
        prior.receipt.unwrap().hex(),
        "31s".into(),
        "Unknown · held".into(),
    ] {
        assert!(fields.contains(&s), "{s}");
    }
    refused(
        &l.b,
        r.start(Action::Approve, &next.digest().unwrap().hex(), &r.target())
            .await,
        Decision::Conflict,
    )
    .await;
    refused(
        &l.b,
        l.sim.admit(&l.b, &l.session, &next).await,
        Decision::Conflict,
    )
    .await;
}

#[tokio::test]
async fn intervening_cancel_invalidates_challenge_and_prior_consent() {
    let mut l = lab().await;
    l.sim.controller.snapshot.restart = true;
    let approved = l.plan(1);
    approve(l.b.clone(), &approved).await;
    let proposed = l.plan(2);
    let (r, mut key) = review(l.b.clone(), proposed.clone());
    let digest = proposed.digest().unwrap().hex();
    let options = r
        .start(Action::Approve, &digest, &r.target())
        .await
        .unwrap();
    let assertion = key.do_authentication(origin(), options).unwrap();
    let intervening = l.plan(3);
    approve(l.b.clone(), &intervening).await;
    l.ticket(&intervening).await;
    cancel_unused(&mut l, &intervening).await;
    assert_eq!(
        r.finish(Action::Approve, &digest, &assertion)
            .await
            .unwrap(),
        Decision::Stale
    );
    let event = l.b.timeline().await.unwrap().pop().unwrap();
    assert_eq!(event["kind"], "approval");
    assert_eq!(event["result"], "Stale");
    refused(
        &l.b,
        l.sim.admit(&l.b, &l.session, &approved).await,
        Decision::Stale,
    )
    .await;
    let fresh = l.plan(4);
    let (new, _) = review(l.b.clone(), fresh.clone());
    let summary = new.summary().await.unwrap();
    assert!(summary["fields"].to_string().contains("NeverStarted"));
    assert_eq!(summary["status"], "Pending");
    approve(l.b.clone(), &fresh).await;
    l.ticket(&fresh).await;
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn changed_expiry_cannot_reuse_a_cancelled_nonce() {
    let mut l = lab().await;
    let original = l.plan(1);
    l.ticket(&original).await;
    cancel_unused(&mut l, &original).await;
    let repeat = l
        .sim
        .controller
        .snapshot
        .plan(l.session.task().clone(), original.binding().nonce, 79)
        .unwrap();
    assert_ne!(repeat.digest().unwrap(), original.digest().unwrap());
    refused(
        &l.b,
        l.sim.admit(&l.b, &l.session, &repeat).await,
        Decision::Replay,
    )
    .await;
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn incomplete_prior_nonce_history_cannot_prove_freshness() {
    let l = lab().await;
    let next = l.plan(3);
    let snapshot = &l.sim.controller.snapshot;
    let slot = hash(&(
        &snapshot.service.provider_id,
        &snapshot.environment.provider_id,
    ))
    .unwrap();
    let mut tx = l.b.begin().await.unwrap();
    l.b.append(
        &mut tx,
        serde_json::json!({"kind":"approved","slot":slot,"intent":Digest::of(b"old")}),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    refused(
        &l.b,
        l.sim.admit(&l.b, &l.session, &next).await,
        Decision::Stale,
    )
    .await;
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn stale_render_cannot_start_repeat_review() {
    let mut l = lab().await;
    l.sim.controller.snapshot.restart = true;
    let next = l.plan(2);
    let (r, _) = review(l.b.clone(), next.clone());
    assert_eq!(r.summary().await.unwrap()["status"], "Pending");
    let earlier = l.plan(1);
    approve(l.b.clone(), &earlier).await;
    l.ticket(&earlier).await;
    cancel_unused(&mut l, &earlier).await;
    let hash = next.digest().unwrap().hex();
    refused(
        &l.b,
        r.start(Action::Approve, &hash, &r.target()).await,
        Decision::Stale,
    )
    .await;
    let fresh = r.summary().await.unwrap();
    assert!(fresh["fields"].to_string().contains("NeverStarted"));
    // Rendering a second tab cannot refresh the first tab's old view.
    refused(
        &l.b,
        r.start(Action::Approve, &hash, &r.target()).await,
        Decision::Stale,
    )
    .await;
    let prior = Digest::parse(fresh["prior"].as_str().unwrap()).unwrap();
    assert!(
        r.start_view(Action::Approve, &hash, &r.target(), Some(prior))
            .await
            .is_ok()
    );
}
