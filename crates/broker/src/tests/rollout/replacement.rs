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

use crate::replacement::Candidate;

pub(super) async fn attest(l: &Lab, candidate: &Candidate) {
    let request = candidate.request();
    let (r, mut key) = ceremony(l, request);
    let digest = request.digest().unwrap().hex();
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
}

#[tokio::test]
async fn replacement_starts_paused_and_old_receipts_cannot_close_unknown() {
    let mut l = lab().await;
    let (i, ticket) = l.start().await;
    let late = l
        .sim
        .controller
        .verify_health(i.digest().unwrap(), 16, true, old())
        .await
        .unwrap();
    revoke(&l).await;
    let dir = l.dir.path();
    let stale = dir.join("stale");
    sqlx::query("VACUUM INTO ?")
        .bind(stale.to_str().unwrap())
        .execute(&l.b.pool)
        .await
        .unwrap();
    let candidate = Candidate::propose(&l.b, snapshot()).await.unwrap();
    let competing = Candidate::propose(&l.b, snapshot()).await.unwrap();
    attest(&l, &candidate).await;
    attest(&l, &competing).await;
    let expected = candidate.request().successor;
    let mut next = candidate.install(&l.b, &dir.join("next")).await.unwrap();
    assert_eq!(next.generation().unwrap(), expected);
    let (r, _) = review(l.b.clone(), i.clone());
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    assert!(matches!(
        l.b.resume().await,
        Err(Error::Refused(Decision::Stopped))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["result"],
        "Stopped"
    );
    let head = next.controller.checkpoint().unwrap();
    next.sync_control(&l.b).await.unwrap();
    assert_eq!(next.controller.checkpoint().unwrap(), head);
    assert_eq!(r.summary().await.unwrap()["control"], "STOP effective");
    l.b.resume().await.unwrap();
    next.sync_control(&l.b).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "Running");
    assert!(
        r.summary().await.unwrap()["fields"]
            .to_string()
            .contains("Unknown · held")
    );
    let replay = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(replay, "generation_rejected").await;
    let old_health = l.sim.health(&l.b, &i, true, old()).await;
    l.denied(old_health, "generation_rejected").await;
    l.denied(l.b.accept(&i, &late).await, "replay").await;
    assert!(matches!(
        l.sim.sync_control(&l.b).await,
        Err(Error::Refused(Decision::Denied))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "generation_rejected"
    );
    assert!(matches!(
        competing.install(&l.b, &dir.join("other")).await,
        Err(Error::Refused(_))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "replacement_rejected"
    );
    assert!(!dir.join("other").exists());
    assert_eq!(next.controller.executions(), 0);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions WHERE intent=?")
            .bind(i.digest().unwrap().hex())
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
    let witness = dir.join("history");
    l.b.export(&witness).await.unwrap();
    let b = broker(&stale, PERMIT, l.clock.clone()).await;
    b.restore(&witness).await.unwrap();
    assert!(matches!(
        l.sim.sync_control(&b).await,
        Err(Error::Refused(Decision::Denied))
    ));
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["kind"],
        "executor_quarantined"
    );
}

#[tokio::test]
async fn replacement_denies_unattested_expired_or_missing_evidence() {
    for fault in ["unattested", "expired", "authority", "stop"] {
        let l = lab().await;
        revoke(&l).await;
        let candidate = Candidate::propose(&l.b, snapshot()).await.unwrap();
        if fault != "unattested" {
            attest(&l, &candidate).await;
        }
        match fault {
            "expired" => l.clock.store(310, SeqCst),
            "authority" => std::fs::remove_file(
                l.dir
                    .path()
                    .join(format!("fixture-{}.db", l.sim.generation().unwrap().hex())),
            )
            .unwrap(),
            "stop" => l.b.stop().await.unwrap(),
            _ => {}
        }
        let path = l.dir.path().join("unused");
        assert!(
            matches!(candidate.install(&l.b, &path).await, Err(Error::Refused(_))),
            "{fault}"
        );
        let log = l.b.timeline().await.unwrap();
        assert_eq!(log.last().unwrap()["kind"], "replacement_rejected");
        assert!(!log.iter().any(|e| e["kind"] == "executor_replaced"));
        assert!(!path.exists());
    }
}

#[tokio::test]
async fn failed_swap_audit_keeps_old_pins_and_spent_attestation() {
    let l = lab().await;
    revoke(&l).await;
    let candidate = Candidate::propose(&l.b, snapshot()).await.unwrap();
    attest(&l, &candidate).await;
    let old = l.sim.controller.verifier();
    sqlx::raw_sql("CREATE TRIGGER fail_swap BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='executor_replaced' BEGIN SELECT RAISE(ABORT,'offline'); END;")
        .execute(&l.b.pool).await.unwrap();
    assert!(matches!(
        candidate.install(&l.b, &l.dir.path().join("unbound")).await,
        Err(Error::Storage)
    ));
    let (pins, paused): (Vec<u8>, bool) =
        sqlx::query_as("SELECT verifier,paused FROM executor_control JOIN control USING(id)")
            .fetch_one(&l.b.pool)
            .await
            .unwrap();
    assert_eq!(pins, old);
    assert!(paused);
    let events = l.b.timeline().await.unwrap();
    assert_eq!(events.last().unwrap()["kind"], "replacement_reserved");
    assert!(!events.iter().any(|e| e["kind"] == "executor_replaced"));
}

#[tokio::test]
async fn successor_requires_a_fresh_task_after_resume() {
    let mut l = lab().await;
    let stale = l.plan(1);
    revoke(&l).await;
    let candidate = Candidate::propose(&l.b, snapshot()).await.unwrap();
    attest(&l, &candidate).await;
    l.sim = candidate
        .install(&l.b, &l.dir.path().join("next"))
        .await
        .unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    l.b.resume().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    refused(
        &l.b,
        l.sim.admit(&l.b, &l.session, &stale).await,
        Decision::Stopped,
    )
    .await;
    let service = target("worker-service");
    let handle =
        l.b.issue(
            &l.peer,
            Scope {
                grant: &l.session.task().grant,
                target: &service,
                verb: Verb::Deploy,
                expires: 90,
                budget: 1,
            },
        )
        .await
        .unwrap();
    l.session =
        l.b.authenticate(&l.peer, &handle, Verb::Deploy, &service)
            .await
            .unwrap();
    let (_, ticket) = l.start().await;
    assert!(ticket.body.epoch > stale.task().epoch);
    assert_eq!(l.sim.controller.executions(), 1);
}

#[tokio::test]
async fn fresh_assertion_after_another_ceremony_is_audited_replay() {
    let l = lab().await;
    revoke(&l).await;
    let c = Candidate::propose(&l.b, snapshot()).await.unwrap();
    let (r, mut key) = ceremony(&l, c.request());
    let digest = c.request().digest().unwrap().hex();
    let options = r
        .start(Action::Approve, &digest, &r.target())
        .await
        .unwrap();
    attest(&l, &c).await;
    let fresh = key.do_authentication(origin(), options).unwrap();
    assert_eq!(
        r.finish(Action::Approve, &digest, &fresh).await.unwrap(),
        Decision::Replay
    );
    let events = l.b.timeline().await.unwrap();
    assert_eq!(events.last().unwrap()["kind"], "attestation_rejected");
    assert_eq!(events.last().unwrap()["result"], "Replay");
    assert_eq!(
        events
            .iter()
            .filter(|e| e["kind"] == "revocation_attested")
            .count(),
        1
    );
}

#[tokio::test]
async fn missing_authority_spends_review_and_requires_fresh_candidate() {
    let l = lab().await;
    revoke(&l).await;
    let c = Candidate::propose(&l.b, snapshot()).await.unwrap();
    attest(&l, &c).await;
    let old = c.request().clone();
    let dir = l.dir.path();
    let path = dir.join(format!("fixture-{}.db", l.sim.generation().unwrap().hex()));
    let offline = dir.join("offline");
    std::fs::rename(&path, &offline).unwrap();
    assert!(matches!(
        c.install(&l.b, &dir.join("failed")).await,
        Err(Error::Refused(Decision::Denied))
    ));
    let log = l.b.timeline().await.unwrap();
    assert_eq!(log[log.len() - 2]["kind"], "replacement_reserved");
    assert_eq!(log.last().unwrap()["kind"], "replacement_rejected");
    std::fs::rename(&offline, &path).unwrap();
    let (r, _) = ceremony(&l, &old);
    assert!(matches!(
        r.start(Action::Approve, &old.digest().unwrap().hex(), &r.target())
            .await,
        Err(Error::Refused(Decision::Replay))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["result"],
        "Replay"
    );
    let fresh = Candidate::propose(&l.b, snapshot()).await.unwrap();
    assert_ne!(old.successor, fresh.request().successor);
    attest(&l, &fresh).await;
    fresh.install(&l.b, &dir.join("fresh")).await.unwrap();
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "executor_replaced"
    );
}

#[tokio::test]
async fn skipped_replacement_update_retains_loss_and_spends_review() {
    for sql in [
        "CREATE TRIGGER offline BEFORE UPDATE OF verifier ON executor_control BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TRIGGER offline BEFORE UPDATE OF epoch ON control BEGIN SELECT RAISE(IGNORE); END",
    ] {
        let l = lab().await;
        revoke(&l).await;
        let candidate = Candidate::propose(&l.b, snapshot()).await.unwrap();
        attest(&l, &candidate).await;
        let pins = || {
            sqlx::query_as::<_, (Vec<u8>, String, u32, bool)>(
                "SELECT verifier,issuer,epoch,paused FROM executor_control JOIN control USING(id)",
            )
            .fetch_one(&l.b.pool)
        };
        let before = pins().await.unwrap();
        assert!(before.3);
        sqlx::query(sql).execute(&l.b.pool).await.unwrap();
        assert!(matches!(
            candidate.install(&l.b, &l.dir.path().join("unbound")).await,
            Err(Error::Storage)
        ));
        assert_eq!(pins().await.unwrap(), before);
        let log = l.b.timeline().await.unwrap();
        assert_eq!(log.last().unwrap()["kind"], "replacement_reserved");
        assert!(!log.iter().any(|event| event["kind"] == "executor_replaced"));
    }
}

#[tokio::test]
async fn replacement_rejects_baseline_behind_last_terminal() {
    for healthy in [true, false] {
        let mut l = lab().await;
        let (i, _) = l.start().await;
        l.clock.store(16, SeqCst);
        l.sim.health(&l.b, &i, healthy, old()).await.unwrap();
        revoke(&l).await;
        let mut wrong = snapshot();
        if !healthy {
            wrong.current = wrong.candidate.clone();
        }
        let head = l.sim.controller.checkpoint().unwrap();
        let result = Candidate::propose(&l.b, wrong).await;
        assert!(matches!(result, Err(Error::Refused(Decision::Denied))));
        let log = l.b.timeline().await.unwrap();
        assert_eq!(log.last().unwrap()["kind"], "replacement_rejected");
        assert_eq!(log.last().unwrap()["result"], "Denied");
        assert_eq!(l.sim.controller.checkpoint().unwrap(), head);
        assert!(!log.iter().any(|e| e["kind"] == "executor_replaced"));
        Candidate::propose(&l.b, l.sim.controller.snapshot.clone())
            .await
            .unwrap();
    }
}
