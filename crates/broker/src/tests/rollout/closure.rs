use super::*;

async fn lost_terminal(healthy: bool) -> (Lab, Intent) {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    let generation = l.sim.generation().unwrap();
    l.clock.store(16, SeqCst);
    l.sim
        .controller
        .verify_health(i.digest().unwrap(), 16, healthy, old())
        .await
        .unwrap();
    l.b.record_executor_loss(generation, Digest::of(b"lost"))
        .await
        .unwrap();
    l.b.revoke_lost_executor(generation).await.unwrap();
    (l, i)
}

#[tokio::test]
async fn closure_review_requires_revocation_and_terminal_evidence() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    let id = i.digest().unwrap();
    let generation = l.sim.generation().unwrap();
    let attempt = || l.b.closure_request(id);
    refused(&l.b, attempt().await, Decision::Denied).await;
    l.b.record_executor_loss(generation, Digest::of(b"lost"))
        .await
        .unwrap();
    refused(&l.b, attempt().await, Decision::Denied).await;
    l.b.revoke_lost_executor(generation).await.unwrap();
    l.clock.store(500, SeqCst);
    refused(&l.b, attempt().await, Decision::Denied).await;
    let log = l.b.timeline().await.unwrap();
    assert_eq!(log.last().unwrap()["kind"], "closure_rejected");
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn closure_proposal_binds_disposition_without_releasing() {
    for healthy in [true, false] {
        let (l, i) = lost_terminal(healthy).await;
        let id = i.digest().unwrap();
        l.clock.store(150, SeqCst);
        let a = l.b.closure_request(id).await.unwrap();
        let b = l.b.closure_request(id).await.unwrap();
        assert_ne!(a.digest().unwrap(), b.digest().unwrap());
        let events = l.b.timeline().await.unwrap();
        let proposal = events.last().unwrap();
        assert_eq!(proposal["kind"], "closure_proposed");
        assert_eq!(proposal["request"], b.digest().unwrap().hex());
        assert_eq!(proposal["intent"], id.hex());
        assert_eq!(
            proposal["disposition"],
            if healthy { "Committed" } else { "RolledBack" }
        );
        assert_eq!(proposal["result"], "Pending");
        assert_eq!(events[events.len() - 2]["kind"], "closure_lookup");
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                .fetch_one(&l.b.pool)
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn closure_rejects_changed_reservation_and_corrupt_service_evidence() {
    for fault in [
        "UPDATE rollouts SET verifier=zeroblob(32)",
        "UPDATE admissions SET fence=fence+1",
        "UPDATE rollouts SET phase='NeverStarted'",
        "UPDATE recovery SET body=x'00'",
        "UPDATE rollouts SET receipt='corrupt'",
        "service",
    ] {
        let (l, i) = lost_terminal(true).await;
        if fault == "service" {
            let path = l
                .dir
                .path()
                .join(format!("fixture-{}.db", l.sim.generation().unwrap().hex()));
            let db = SqlitePool::connect_with(SqliteConnectOptions::new().filename(path))
                .await
                .unwrap();
            sqlx::raw_sql(
                "DROP TRIGGER immutable; UPDATE observations SET signature=x'00' WHERE start=0",
            )
            .execute(&db)
            .await
            .unwrap();
        } else {
            sqlx::query(fault).execute(&l.b.pool).await.unwrap();
        }
        refused(
            &l.b,
            l.b.closure_request(i.digest().unwrap()).await,
            Decision::Denied,
        )
        .await;
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                .fetch_one(&l.b.pool)
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn audit_receipt_remains_visible_when_local_projection_is_damaged() {
    let (l, i) = lost_terminal(true).await;
    let id = i.digest().unwrap();
    let evidence =
        l.b.timeline()
            .await
            .unwrap()
            .into_iter()
            .find(|e| e["kind"] == "verifying")
            .unwrap();
    sqlx::query("UPDATE rollouts SET receipt='damaged'")
        .execute(&l.b.pool)
        .await
        .unwrap();
    l.clock.store(45, SeqCst);
    let cases = l.b.recovery_incidents().await.unwrap();
    assert_eq!(cases[0].receipt.unwrap().hex(), evidence["receipt"]);
    refused(&l.b, l.b.closure_request(id).await, Decision::Denied).await;
}

#[tokio::test]
async fn future_terminal_proof_cannot_enter_review() {
    let (l, i) = lost_terminal(true).await;
    l.clock.store(15, SeqCst);
    refused(
        &l.b,
        l.b.closure_request(i.digest().unwrap()).await,
        Decision::Denied,
    )
    .await;
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "closure_rejected"
    );
}

fn ceremony(l: &Lab, request: &ClosureRequest) -> (Review, SoftPasskey) {
    let (auth, passkey, key) = operator_fixture();
    (
        Review::closure(
            l.b.clone(),
            request.clone(),
            auth,
            passkey,
            "https://operator.example.test".into(),
        ),
        key,
    )
}

async fn assertion(
    r: &Review,
    key: &mut SoftPasskey,
    digest: &str,
) -> webauthn_rs::prelude::PublicKeyCredential {
    let challenge = r.start(Action::Approve, digest, &r.target()).await.unwrap();
    key.do_authentication(origin(), challenge).unwrap()
}

#[tokio::test]
async fn unknown_requires_attestation() {
    for committed in [true, false] {
        let (l, i) = lost_terminal(committed).await;
        let id = i.digest().unwrap();
        l.clock.store(60, SeqCst);
        let request = l.b.closure_request(id).await.unwrap();
        let hash = request.digest().unwrap().hex();
        let (review, mut key) = ceremony(&l, &request);
        let summary = review.summary().await.unwrap();
        assert_eq!(summary["lane"], "Red");
        assert_eq!(summary["hash"], hash);
        assert_eq!(summary["control"], "STOP requested");
        let disposition = if committed { "Committed" } else { "RolledBack" };
        let fields = summary["fields"].to_string();
        for value in [
            id.hex(),
            disposition.into(),
            "ExecutorStoreLost".into(),
            l.sim.generation().unwrap().hex(),
        ] {
            assert!(fields.contains(&value));
        }
        refused(
            &l.b,
            review.start(Action::Approve, &hash, "").await,
            Decision::Mismatch,
        )
        .await;
        let a = assertion(&review, &mut key, &hash).await;
        let (other, mut second) = ceremony(&l, &request);
        let b = assertion(&other, &mut second, &hash).await;
        assert_eq!(l.b.recovery_incidents().await.unwrap().len(), 1);
        assert_eq!(
            review.finish(Action::Approve, &hash, &a).await.unwrap(),
            Decision::Approved
        );
        let log = l.b.timeline().await.unwrap();
        let event = log.last().unwrap();
        assert_eq!(event["kind"], "unknown_closed");
        assert_eq!(event["actor"], "operator");
        assert_eq!(event["reason"], "ExecutorStoreLost");
        assert_eq!(event["old"], "Unknown");
        assert_eq!(event["new"], disposition);
        assert_eq!(event["request"], hash);
        assert_eq!(event["intent"], id.hex());
        assert_eq!(event["released"], true);
        assert_eq!(
            event["evidence"],
            summary["details"]["findings"]["evidence"]
        );
        assert!(
            log.iter()
                .any(|e| e["kind"] == "executor_lost" && e["result"] == "Unknown")
        );
        assert!(l.b.recovery_incidents().await.unwrap().is_empty());
        assert_eq!(
            l.b.terminal(id).await.unwrap(),
            Some(if committed {
                Terminal::AttestedCommitted
            } else {
                Terminal::AttestedRolledBack
            })
        );
        assert_eq!(
            other.finish(Action::Approve, &hash, &b).await.unwrap(),
            Decision::Replay
        );
        let log = l.b.timeline().await.unwrap();
        assert_eq!(log.last().unwrap()["result"], "Replay");
        assert_eq!(
            log.iter().filter(|e| e["kind"] == "unknown_closed").count(),
            1
        );
        assert_eq!(review.summary().await.unwrap()["control"], "STOP requested");
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM approvals")
                .fetch_one(&l.b.pool)
                .await
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn closure_rechecks_evidence_epoch_expiry_and_binding_after_challenge() {
    for fault in ["changed", "missing", "expired", "epoch", "digest", "audit"] {
        let (l, i) = lost_terminal(true).await;
        let id = i.digest().unwrap();
        let request = l.b.closure_request(id).await.unwrap();
        let mut hash = request.digest().unwrap().hex();
        let (r, mut key) = ceremony(&l, &request);
        let a = assertion(&r, &mut key, &hash).await;
        let expected = match fault {
            "changed" => {
                sqlx::query("UPDATE admissions SET fence=fence+1")
                    .execute(&l.b.pool)
                    .await
                    .unwrap();
                Decision::Denied
            }
            "missing" => {
                std::fs::remove_file(
                    l.dir
                        .path()
                        .join(format!("fixture-{}.db", l.sim.generation().unwrap().hex())),
                )
                .unwrap();
                Decision::Denied
            }
            "expired" => {
                l.clock.store(400, SeqCst);
                Decision::Expired
            }
            "epoch" => {
                l.b.stop().await.unwrap();
                Decision::Stopped
            }
            "digest" => {
                hash =
                    l.b.closure_request(id)
                        .await
                        .unwrap()
                        .digest()
                        .unwrap()
                        .hex();
                Decision::Mismatch
            }
            _ => {
                sqlx::raw_sql("CREATE TRIGGER offline BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='unknown_closed' BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&l.b.pool).await.unwrap();
                Decision::Replay
            }
        };
        if fault == "audit" {
            assert!(matches!(
                r.finish(Action::Approve, &hash, &a).await,
                Err(Error::Storage)
            ));
        }
        assert_eq!(
            r.finish(Action::Approve, &hash, &a).await.unwrap(),
            expected
        );
        let log = l.b.timeline().await.unwrap();
        let event = log.last().unwrap();
        assert_eq!(event["kind"], "closure_rejected");
        assert_eq!(event["result"], format!("{expected:?}"));
        assert_eq!(event["version"], 1);
        assert_eq!(event["policy"], 2);
        assert!(!log.iter().any(|e| e["kind"] == "unknown_closed"));
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                .fetch_one(&l.b.pool)
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn successor_cannot_supply_or_erase_historical_closure_authority() {
    let (l, i) = lost_terminal(false).await;
    let id = i.digest().unwrap();
    let old = l.b.closure_request(id).await.unwrap();
    let candidate = crate::replacement::Candidate::propose(&l.b, snapshot())
        .await
        .unwrap();
    super::replacement::attest(&l, &candidate).await;
    let successor = candidate
        .install(&l.b, &l.dir.path().join("new"))
        .await
        .unwrap();
    let (r, _) = ceremony(&l, &old);
    refused(
        &l.b,
        r.start(Action::Approve, &old.digest().unwrap().hex(), &r.target())
            .await,
        Decision::Stopped,
    )
    .await;
    let fresh = l.b.closure_request(id).await.unwrap();
    let digest = fresh.digest().unwrap().hex();
    let (r, mut key) = ceremony(&l, &fresh);
    let a = assertion(&r, &mut key, &digest).await;
    assert_eq!(
        r.finish(Action::Approve, &digest, &a).await.unwrap(),
        Decision::Approved
    );
    let log = l.b.timeline().await.unwrap();
    let event = log.last().unwrap();
    assert_eq!(event["generation"], l.sim.generation().unwrap().hex());
    assert_ne!(event["generation"], successor.generation().unwrap().hex());
    assert_eq!(event["new"], "RolledBack");
    assert_eq!(successor.controller.executions(), 0);
}

#[tokio::test]
async fn replacement_rechecks_attested_baseline_during_install() {
    use crate::replacement::Candidate;
    let (l, i) = lost_terminal(true).await;
    let id = i.digest().unwrap();
    let stale = Candidate::propose(&l.b, snapshot()).await.unwrap();
    super::replacement::attest(&l, &stale).await;
    let request = l.b.closure_request(id).await.unwrap();
    let digest = request.digest().unwrap().hex();
    let (review, mut key) = ceremony(&l, &request);
    let a = assertion(&review, &mut key, &digest).await;
    assert_eq!(
        review.finish(Action::Approve, &digest, &a).await.unwrap(),
        Decision::Approved
    );
    let path = l.dir.path().join("contradictory");
    let prior = l.sim.controller.checkpoint().unwrap();
    assert!(matches!(
        stale.install(&l.b, &path).await,
        Err(Error::Refused(Decision::Denied))
    ));
    assert!(!path.exists());
    assert!(matches!(
        Candidate::propose(&l.b, snapshot()).await,
        Err(Error::Refused(Decision::Denied))
    ));
    let log = l.b.timeline().await.unwrap();
    assert!(
        log.iter()
            .rev()
            .take(2)
            .all(|e| e["kind"] == "replacement_rejected" && e["result"] == "Denied")
    );
    assert!(!log.iter().any(|e| e["kind"] == "executor_replaced"));
    assert_eq!(l.sim.controller.checkpoint().unwrap(), prior);
    Candidate::propose(&l.b, l.sim.controller.snapshot.clone())
        .await
        .unwrap();
}

#[tokio::test]
async fn replacement_review_identifies_unresolved_reservation() {
    let (l, i) = lost_terminal(false).await;
    let candidate = crate::replacement::Candidate::propose(&l.b, snapshot())
        .await
        .unwrap();
    let (auth, passkey, _) = operator_fixture();
    let review = Review::replacement(
        l.b.clone(),
        candidate.request().clone(),
        auth,
        passkey,
        "https://operator.example.test".into(),
    );
    let summary = review.summary().await.unwrap()["fields"].to_string();
    assert!(summary.contains("Unknown") && summary.contains(&i.digest().unwrap().hex()));
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn closure_rejects_observation_conflicting_with_verified_start() {
    for field in ["at", "previous_ledger", "ledger", "fence"] {
        let mut l = lab_with(Some(cold_start::identity())).await;
        let (i, _) = l.start().await;
        let id = i.digest().unwrap();
        let generation = l.sim.generation().unwrap();
        l.clock.store(16, SeqCst);
        l.sim
            .controller
            .verify_health(id, 16, true, old())
            .await
            .unwrap();
        l.b.record_executor_loss(generation, Digest::of(b"lost"))
            .await
            .unwrap();
        l.b.revoke_lost_executor(generation).await.unwrap();
        let prior = l.sim.controller.checkpoint().unwrap();
        let db = SqlitePool::connect_with(
            SqliteConnectOptions::new().filename(
                l.dir
                    .path()
                    .join(format!("fixture-{}.db", generation.hex())),
            ),
        )
        .await
        .unwrap();
        let bytes: Vec<u8> = sqlx::query_scalar("SELECT body FROM observations WHERE start=1")
            .fetch_one(&db)
            .await
            .unwrap();
        let mut body: latchward_synthetic::Observation = serde_json::from_slice(&bytes).unwrap();
        match field {
            "at" => body.at += 1,
            "previous_ledger" => body.previous_ledger = Some(Digest::of(b"other")),
            "ledger" => body.ledger = Digest::of(b"other"),
            _ => body.fence += 1,
        }
        let message = canonical(&("service-observation-v1", &body)).unwrap();
        let signature = cold_start::identity().try_sign(&message).unwrap();
        sqlx::query("DROP TRIGGER immutable")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("UPDATE observations SET body=?,signature=? WHERE start=1")
            .bind(canonical(&body).unwrap())
            .bind(signature.as_ref())
            .execute(&db)
            .await
            .unwrap();
        refused(&l.b, l.b.closure_request(id).await, Decision::Denied).await;
        assert_eq!(
            l.b.timeline().await.unwrap().last().unwrap()["kind"],
            "closure_rejected"
        );
        assert_eq!(l.sim.controller.checkpoint().unwrap(), prior);
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                .fetch_one(&l.b.pool)
                .await
                .unwrap()
        );
    }
}
