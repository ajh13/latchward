use super::*;

#[tokio::test]
async fn terminal_proof_cannot_override_an_inconsistent_prior_phase() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    l.clock.store(16, SeqCst);
    let receipt = l
        .sim
        .controller
        .verify_health(i.digest().unwrap(), 16, true, old())
        .await
        .unwrap();
    sqlx::query("UPDATE rollouts SET phase='NeverStarted'")
        .execute(&l.b.pool)
        .await
        .unwrap();
    let result = l.b.accept(&i, &receipt).await;
    l.denied(result, "evidence").await;
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn missing_start_is_audited_atomically_with_verified_completion() {
    let mut l = lab().await;
    let i = l.plan(8);
    let ticket = l.ticket(&i).await;
    let id = ticket.body.intent;
    l.sim
        .controller
        .execute(
            &i,
            &ticket,
            ExecutionView {
                now: 10,
                paused: false,
                epoch: ticket.body.epoch,
                fence: ticket.body.fence,
            },
        )
        .await
        .unwrap();
    l.sim
        .controller
        .verify_health(id, 16, true, old())
        .await
        .unwrap();
    l.clock.store(17, SeqCst);
    sqlx::raw_sql("CREATE TRIGGER offline BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='committed' BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&l.b.pool).await.unwrap();
    assert!(matches!(l.sim.repair(&l.b, id).await, Err(Error::Storage)));
    assert!(
        l.b.timeline()
            .await
            .unwrap()
            .iter()
            .all(|e| e["kind"] != "verifying")
    );
    sqlx::query("DROP TRIGGER offline")
        .execute(&l.b.pool)
        .await
        .unwrap();
    assert_eq!(l.sim.repair(&l.b, id).await.unwrap(), Phase::Committed);
    let log = l.b.timeline().await.unwrap();
    assert!(
        log.windows(2)
            .any(|events| events[0]["kind"] == "verifying" && events[1]["kind"] == "committed")
    );
    assert_eq!(l.sim.controller.executions(), 1);
}

#[tokio::test]
async fn contradictory_signed_history_cannot_release() {
    for healthy in [true, false] {
        let mut l = lab_with(Some(cold_start::identity())).await;
        let (i, _) = l.start().await;
        let id = i.digest().unwrap();
        let r = l
            .sim
            .controller
            .verify_health(id, 16, healthy, old())
            .await
            .unwrap();
        l.clock.store(17, SeqCst);
        for fault in [
            "sequence",
            "epoch",
            "generation",
            "missing",
            "start",
            "reason",
            "expiry",
            "ledger",
            "revision",
            "health",
            "future",
            "checks",
        ] {
            let mut bad = r.clone();
            let b = &mut bad.body;
            match fault {
                "sequence" => b.sequence = b.start.as_ref().unwrap().body.sequence,
                "epoch" => b.observed_epoch += 1,
                "generation" => b.destination.service_generation += 1,
                "missing" => b.start = None,
                "start" => b.start.as_mut().unwrap().signature[0] ^= 1,
                "reason" => b.reason = Reason::Started,
                "expiry" => b.expires += 1,
                "ledger" => b.ledger = Digest::of(b"other ledger"),
                "revision" => b.revision = Digest::of(b"other revision"),
                "health" => b.health = Digest::of(b"other health"),
                "future" | "checks" => {
                    if fault == "future" {
                        b.at = 18;
                    } else {
                        b.health_checks = 0;
                    }
                    b.health = hash(&(
                        "health-v1",
                        id,
                        b.start.as_ref().unwrap().body.at,
                        b.at,
                        b.phase,
                        b.observed,
                        b.health_checks,
                    ))
                    .unwrap();
                }
                _ => unreachable!(),
            }
            bad.signature = cold_start::identity()
                .try_sign(&b.message().unwrap())
                .unwrap()
                .as_ref()
                .to_vec();
            l.denied(l.b.accept(&i, &bad).await, "signature").await;
            assert!(
                sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                    .fetch_one(&l.b.pool)
                    .await
                    .unwrap()
            );
        }
        assert_eq!(l.b.accept(&i, &r).await.unwrap(), r.body.phase);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM signed_history")
            .fetch_one(&l.b.pool)
            .await
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(l.sim.controller.executions(), 1);
    }
}

#[tokio::test]
async fn deleted_start_proof_cannot_release_from_a_cached_digest() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    let receipt = l
        .sim
        .controller
        .verify_health(i.digest().unwrap(), 16, true, old())
        .await
        .unwrap();
    l.clock.store(17, SeqCst);
    sqlx::raw_sql("DROP TRIGGER proof_permanent; DELETE FROM signed_history")
        .execute(&l.b.pool)
        .await
        .unwrap();
    l.denied(l.b.accept(&i, &receipt).await, "evidence").await;
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}
