use super::*;

fn incident() -> Digest {
    Digest::of(b"synthetic incident: permanently lost executor store")
}

async fn held(b: &Broker) {
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions WHERE slot IS NOT NULL")
            .fetch_one(&b.pool)
            .await
            .unwrap()
    );
    assert!(matches!(
        b.resume().await,
        Err(Error::Refused(Decision::Stopped))
    ));
    let events = b.timeline().await.unwrap();
    assert_eq!(events.last().unwrap()["kind"], "resume");
    assert_eq!(events.last().unwrap()["result"], "Stopped");
}

#[tokio::test]
async fn lost_executor_requires_revocation() {
    let mut l = lab().await;
    let (i, ticket) = l.start().await;
    let id = i.digest().unwrap();
    let generation = l.sim.generation().unwrap();
    let before = l.dir.path().join("before");
    sqlx::query("VACUUM INTO ?")
        .bind(before.to_str().unwrap())
        .execute(&l.b.pool)
        .await
        .unwrap();
    // Simulate terminal evidence in transit when the executor store is lost.
    let late = l
        .sim
        .controller
        .verify_health(id, 16, true, old())
        .await
        .unwrap();
    l.b.record_executor_loss(generation, incident())
        .await
        .unwrap();
    let log = l.b.timeline().await.unwrap();
    let event = log.last().unwrap();
    assert_eq!(event["kind"], "executor_lost");
    assert_eq!(event["generation"], generation.hex());
    assert_eq!(event["evidence"], incident().hex());
    assert_eq!(event["epoch"], ticket.body.epoch + 1);
    assert_eq!(event["result"], "Unknown");
    let witness = l.dir.path().join("witness");
    l.b.export(&witness).await.unwrap();
    let (r, _) = review(l.b.clone(), i.clone());
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    let replay = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(replay, "executor_quarantined").await;
    let health = l.sim.health(&l.b, &i, true, old()).await;
    l.denied(health, "executor_quarantined").await;
    let seal = l.sim.reconcile_stopped(&l.b, &i).await;
    l.denied(seal, "executor_quarantined").await;
    l.denied(l.b.accept(&i, &late).await, "executor_quarantined")
        .await;
    let head = l.sim.controller.checkpoint().unwrap();
    l.b.pool.close().await;
    for path in [l.dir.path().join("state"), before.clone()] {
        let b = broker(&path, PERMIT, l.clock.clone()).await;
        if path == before {
            b.restore(&witness).await.unwrap();
        }
        let result = l.sim.reconcile(&b, &i).await;
        refused(&b, result, Decision::Denied).await;
        assert!(matches!(
            l.sim.sync_control(&b).await,
            Err(Error::Refused(Decision::Denied))
        ));
        assert_eq!(
            b.timeline().await.unwrap().last().unwrap()["kind"],
            "executor_quarantined"
        );
        assert_eq!(l.sim.controller.checkpoint().unwrap(), head);
        held(&b).await;
        let fresh = path.with_extension("replacement");
        let replacement = Simulation::new(&b, snapshot(), &fresh).await;
        assert!(!fresh.exists());
        assert!(matches!(replacement, Err(Error::Refused(Decision::Denied))));
        assert_eq!(
            b.timeline().await.unwrap().last().unwrap()["result"],
            "Denied"
        );
    }
}

#[tokio::test]
async fn loss_requires_exact_generation_and_atomic_audit() {
    let l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    assert!(matches!(
        l.b.record_executor_loss(Digest::of(b"foreign"), incident())
            .await,
        Err(Error::Refused(Decision::Denied))
    ));
    let log = l.b.timeline().await.unwrap();
    assert_eq!(log.last().unwrap()["kind"], "loss_rejected");
    assert_eq!(log.last().unwrap()["result"], "Denied");
    sqlx::raw_sql("CREATE TRIGGER fail_loss BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='executor_lost' BEGIN SELECT RAISE(ABORT,'offline'); END;")
        .execute(&l.b.pool).await.unwrap();
    assert!(matches!(
        l.b.record_executor_loss(l.sim.generation().unwrap(), incident())
            .await,
        Err(Error::Storage)
    ));
    assert_eq!(l.b.timeline().await.unwrap(), log);
    assert_eq!(
        sqlx::query_as::<_, (u32, bool)>("SELECT epoch,paused FROM control")
            .fetch_one(&l.b.pool)
            .await
            .unwrap(),
        (ticket.body.epoch, false)
    );
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn loss_overrides_prior_ack_and_returning_journal() {
    let mut l = lab_with(Some(cold_start::identity())).await;
    let i = l.plan(1);
    l.ticket(&i).await;
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    let (r, _) = review(l.b.clone(), i.clone());
    assert_eq!(r.summary().await.unwrap()["control"], "STOP effective");
    let path = l.dir.path().join("executor.db");
    let backup = std::fs::read(&path).unwrap();
    let head = l.sim.controller.checkpoint().unwrap();
    let generation = l.sim.generation().unwrap();
    drop(l.sim.controller);
    std::fs::remove_file(&path).unwrap();
    l.b.record_executor_loss(generation, incident())
        .await
        .unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    std::fs::write(&path, backup).unwrap();
    let result = Simulation::recover(
        &l.b,
        &i,
        snapshot(),
        &path,
        l.sim.issuer,
        cold_start::identity(),
        head,
    )
    .await;
    refused(&l.b, result, Decision::Denied).await;
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "executor_quarantined"
    );
    held(&l.b).await;
}

#[tokio::test]
async fn loss_mid_resume_handoff_prevents_stale_unpause() {
    let mut l = lab().await;
    let (r, _) = review(l.b.clone(), l.plan(1));
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP effective");
    let paused = l.sim.controller.checkpoint().unwrap();
    l.b.resume().await.unwrap();
    let pending = l.sim.prepare_control(&l.b).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "Resume requested");
    l.b.record_executor_loss(l.sim.generation().unwrap(), incident())
        .await
        .unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    assert!(matches!(
        l.sim.deliver_control(&l.b, pending).await,
        Err(Error::Refused(Decision::Denied))
    ));
    let events = l.b.timeline().await.unwrap();
    let tail = &events[events.len() - 3..];
    assert_eq!(tail[0]["kind"], "epoch_handoff");
    assert_eq!(tail[1]["kind"], "executor_lost");
    assert_eq!(tail[2]["kind"], "executor_quarantined");
    assert_eq!(tail[2]["result"], "Denied");
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    l.sim.controller.restart().await.unwrap();
    // A resume would have appended a new state even if the broker refused its ack.
    assert_eq!(l.sim.controller.checkpoint().unwrap(), paused);
}

#[tokio::test]
async fn newer_stop_supersedes_prepared_resume_before_delivery() {
    let mut l = lab().await;
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    let paused = l.sim.controller.checkpoint().unwrap();
    l.b.resume().await.unwrap();
    let pending = l.sim.prepare_control(&l.b).await.unwrap();
    l.b.stop().await.unwrap();
    assert!(matches!(
        l.sim.deliver_control(&l.b, pending).await,
        Err(Error::Refused(Decision::Denied))
    ));
    assert_eq!(l.sim.controller.checkpoint().unwrap(), paused);
    let events = l.b.timeline().await.unwrap();
    let denied = events.last().unwrap();
    assert_eq!(denied["kind"], "epoch_rejected");
    assert_eq!(denied["result"], "Denied");
    l.sim.sync_control(&l.b).await.unwrap();
    let (r, _) = review(l.b.clone(), l.plan(1));
    assert_eq!(r.summary().await.unwrap()["control"], "STOP effective");
}

#[tokio::test]
async fn revoked_generation_cannot_start_a_delayed_ticket() {
    let mut l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    let generation = l.sim.generation().unwrap();
    assert!(matches!(
        l.b.revoke_lost_executor(generation).await,
        Err(Error::Refused(Decision::Denied))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "revocation_rejected"
    );
    l.b.record_executor_loss(generation, incident())
        .await
        .unwrap();
    assert!(matches!(
        l.b.revoke_lost_executor(Digest::of(b"wrong")).await,
        Err(Error::Refused(Decision::Denied))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["result"],
        "Denied"
    );
    let proof = l.b.revoke_lost_executor(generation).await.unwrap();
    let events = l.b.timeline().await.unwrap();
    let tail = &events[events.len() - 2..];
    assert_eq!(tail[0]["kind"], "revocation_attempt");
    assert_eq!(tail[1]["kind"], "executor_revoked");
    assert_eq!(tail[1]["proof"], proof.hex());
    assert_eq!(tail[1]["generation"], generation.hex());
    let path = l.dir.path().join("executor.db");
    let before = std::fs::read(&path).unwrap();
    for _ in 0..2 {
        let stale = ExecutionView {
            now: 10,
            epoch: ticket.body.epoch,
            paused: false,
            fence: ticket.body.fence,
        };
        assert!(matches!(
            l.sim.controller.execute(&i, &ticket, stale).await,
            Err(Veto::Evidence)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        l.sim.controller.restart().await.unwrap();
        assert_eq!(l.sim.controller.executions(), 0);
    }
    let result = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(result, "executor_quarantined").await;
    held(&l.b).await;
}

#[tokio::test]
async fn revocation_recovers_lost_outcome_only_for_same_loss() {
    let l = lab().await;
    let generation = l.sim.generation().unwrap();
    let i = l.plan(1);
    l.ticket(&i).await;
    l.b.record_executor_loss(generation, incident())
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TRIGGER fail_revocation BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='executor_revoked' BEGIN SELECT RAISE(ABORT,'offline'); END;")
        .execute(&l.b.pool).await.unwrap();
    assert!(matches!(
        l.b.revoke_lost_executor(generation).await,
        Err(Error::Storage)
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "revocation_attempt"
    );
    sqlx::query("DROP TRIGGER fail_revocation")
        .execute(&l.b.pool)
        .await
        .unwrap();
    let proof = l.b.revoke_lost_executor(generation).await.unwrap();
    assert_eq!(l.b.revoke_lost_executor(generation).await.unwrap(), proof);
    let repeat = l.b.timeline().await.unwrap().pop().unwrap();
    assert_eq!(repeat["kind"], "revocation_replayed");
    assert_eq!(repeat["current"], true);
    let events = l.b.timeline().await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e["kind"] == "executor_revoked")
            .count(),
        1
    );
    held(&l.b).await;
}

#[tokio::test]
async fn missing_authority_denies_start_and_revocation_proof() {
    let mut l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    let generation = l.sim.generation().unwrap();
    let path = l
        .dir
        .path()
        .join(format!("fixture-{}.db", generation.hex()));
    std::fs::remove_file(&path).unwrap();
    let result = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(result, "evidence").await;
    assert_eq!(l.sim.controller.executions(), 0);
    l.b.record_executor_loss(generation, incident())
        .await
        .unwrap();
    assert!(matches!(
        l.b.revoke_lost_executor(generation).await,
        Err(Error::Refused(Decision::Denied))
    ));
    let events = l.b.timeline().await.unwrap();
    assert_eq!(events.last().unwrap()["kind"], "revocation_rejected");
    assert_eq!(events.last().unwrap()["result"], "Denied");
    assert!(!path.exists());
    held(&l.b).await;
}

#[tokio::test]
async fn changed_loss_retains_revocation_truth_and_audits_repeats() {
    for interrupted in [false, true] {
        let l = lab().await;
        let generation = l.sim.generation().unwrap();
        l.b.record_executor_loss(generation, incident())
            .await
            .unwrap();
        let lost = Broker::loss(&mut l.b.pool.acquire().await.unwrap())
            .await
            .unwrap()
            .unwrap();
        if interrupted {
            sqlx::raw_sql("CREATE TRIGGER fail_outcome BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='executor_revoked'
                BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&l.b.pool).await.unwrap();
            assert!(matches!(
                l.b.revoke_lost_executor(generation).await,
                Err(Error::Storage)
            ));
            sqlx::query("DROP TRIGGER fail_outcome")
                .execute(&l.b.pool)
                .await
                .unwrap();
            // The authority committed before the broker lost its outcome.
            l.b.authority.proof(generation, lost.loss).await.unwrap();
            sqlx::query("UPDATE executor_control SET verifier=zeroblob(32)")
                .execute(&l.b.pool)
                .await
                .unwrap();
        } else {
            // Change the live binding between authorization and recording the outcome.
            sqlx::raw_sql("CREATE TRIGGER change_loss AFTER INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='revocation_attempt'
            BEGIN UPDATE executor_control SET verifier=zeroblob(32); END;").execute(&l.b.pool).await.unwrap();
        }
        let proof = l.b.revoke_lost_executor(generation).await.unwrap();
        assert_eq!(
            proof,
            l.b.authority.proof(generation, lost.loss).await.unwrap()
        );
        assert_eq!(l.b.revoke_lost_executor(generation).await.unwrap(), proof);
        let events = l.b.timeline().await.unwrap();
        let tail = &events[events.len() - 2..];
        assert_eq!(tail[0]["kind"], "executor_revoked");
        assert_eq!(tail[1]["kind"], "revocation_replayed");
        for event in tail {
            assert_eq!(event["loss"], lost.loss.hex());
            assert_eq!(event["proof"], proof.hex());
            assert_eq!(event["current"], false);
        }
        assert!(!events.iter().any(|e| e["kind"] == "revocation_rejected"));
        assert!(matches!(
            l.b.replacement_request(Digest::of(b"next"), &snapshot())
                .await,
            Err(Error::Refused(Decision::Denied))
        ));
        assert_eq!(
            l.b.timeline().await.unwrap().last().unwrap()["kind"],
            "replacement_rejected"
        );
    }
}

#[tokio::test]
async fn revoked_fence_and_seal_cannot_append_on_replay() {
    use aws_lc_rs::signature::KeyPair;
    let mut l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    let s = &l.sim.controller.snapshot;
    let seal = Seal {
        intent: ticket.body.intent,
        slot: hash(&(&s.service.provider_id, &s.environment.provider_id)).unwrap(),
        fence: ticket.body.fence,
        epoch: ticket.body.epoch,
        expires: ticket.body.expires,
        cancellation: None,
    };
    let resume = EpochFence {
        broker: Digest::of(l.sim.issuer.public_key().as_ref()),
        executor: Digest::of(&l.sim.controller.verifier()),
        epoch: ticket.body.epoch + 2,
        paused: false,
    };
    let sign = |msg: Vec<u8>| l.sim.issuer.try_sign(&msg).unwrap().as_ref().to_vec();
    let command = Signed {
        body: resume,
        signature: sign(canonical(&("epoch-request-v1", resume)).unwrap()),
    };
    let request = Signed {
        body: seal,
        signature: sign(
            Destination::new(resume.broker, resume.executor, &s.service, &s.environment)
                .unwrap()
                .seal(&seal)
                .unwrap(),
        ),
    };
    let generation = l.sim.generation().unwrap();
    let head = l.sim.controller.checkpoint().unwrap();
    l.b.record_executor_loss(generation, incident())
        .await
        .unwrap();
    l.b.revoke_lost_executor(generation).await.unwrap();
    for _ in 0..2 {
        assert!(matches!(
            l.sim.controller.fence(&command).await,
            Err(Veto::Evidence)
        ));
        l.sim.controller.restart().await.unwrap();
        assert!(matches!(
            l.sim.controller.seal(&request, 12).await,
            Err(Veto::Evidence)
        ));
        l.sim.controller.restart().await.unwrap();
        assert_eq!(l.sim.controller.checkpoint().unwrap(), head);
    }
    assert!(matches!(
        l.sim.sync_control(&l.b).await,
        Err(Error::Refused(Decision::Denied))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "executor_quarantined"
    );
    let result = l.sim.reconcile_stopped(&l.b, &i).await;
    l.denied(result, "executor_quarantined").await;
    held(&l.b).await;
}
