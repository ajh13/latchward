use super::{rollout::lab, *};

#[tokio::test]
async fn synthetic_release_walkthrough() {
    let mut l = lab().await;
    let grant = &l.session.task().grant;
    let previous = l.sim.controller.observed();
    l.sim.controller.snapshot.candidate.config.hash = Digest::of(b"settings-v2");
    let first = l.plan(1);
    assert_eq!(first.effects(), &[Effect::Image, Effect::Config].into());
    refused(
        &l.b,
        l.sim.admit(&l.b, &l.session, &first).await,
        Decision::Pending,
    )
    .await;
    assert_eq!(l.sim.controller.executions(), 0);

    approve(l.b.clone(), &first).await;
    let ticket = l.ticket(&first).await;
    assert_eq!(
        l.sim.execute(&l.b, &first, &ticket).await.unwrap(),
        Phase::Verifying
    );
    l.clock.store(16, SeqCst);
    assert_eq!(
        l.sim.health(&l.b, &first, true, previous).await.unwrap(),
        Phase::Committed
    );
    let known = l.sim.controller.observed();
    let copy = l.dir.path().join("evidence");
    l.b.export(&copy).await.unwrap();
    let prefix = inspect(&copy).await.unwrap();

    // A compromised worker retains its session and proposes another image.
    l.b.revoke(grant).await.unwrap();
    let s = &mut l.sim.controller.snapshot;
    s.source.commit = "c".repeat(40);
    s.evidence.commit = s.source.commit.clone();
    s.candidate.artifact = Digest::of(b"another-build");
    s.evidence.artifact = s.candidate.artifact;
    let next = l.plan(2);
    assert_eq!(next.effects(), &[Effect::Image].into());
    refused(
        &l.b,
        l.sim.admit(&l.b, &l.session, &next).await,
        Decision::Revoked,
    )
    .await;
    assert_eq!(l.sim.controller.executions(), 1);
    assert_eq!(l.sim.controller.observed(), known);

    l.b.export(&copy).await.unwrap();
    l.b.pool.close().await;
    let log = inspect(&copy).await.unwrap();
    assert!(log.starts_with(&prefix));
    let grant_id = hash(grant).unwrap().hex();
    let first_id = first.digest().unwrap().hex();
    let next_id = next.digest().unwrap().hex();
    let task_id = hash(&first.task().principal.task).unwrap().hex();
    let mut trace = vec![];
    for event in log.iter().filter(|e| e["grant"] == grant_id) {
        let label = if event["intent"].is_null() {
            "scope"
        } else {
            assert_eq!(event["task"], task_id);
            if event["intent"] == first_id {
                "A"
            } else {
                assert_eq!(event["intent"], next_id);
                "B"
            }
        };
        let kind = event["kind"].as_str().unwrap();
        if kind == "committed" {
            let receipt = l.sim.controller.receipt(first.digest().unwrap()).unwrap();
            assert_eq!(
                event["receipt"],
                hash(&(&receipt.body, &receipt.signature)).unwrap().hex()
            );
            assert_eq!(receipt.body.observed, known);
        }
        let result = event["result"].as_str().unwrap_or("-");
        println!("{label:5} {kind:14} {result}");
        trace.push((label, kind, result));
    }
    assert_eq!(
        trace.iter().filter(|(_, k, _)| *k == "executing").count(),
        1
    );
    let mut ordered = trace.iter();
    for required in [
        ("scope", "grant", "-"),
        ("scope", "issue", "Allow"),
        ("scope", "authenticate", "Allow"),
        ("A", "intent", "Pending"),
        ("A", "admission", "Pending"),
        ("A", "approval", "Approved"),
        ("A", "admission", "Allow"),
        ("A", "executing", "Pending"),
        ("A", "verifying", "Allow"),
        ("A", "committed", "Allow"),
        ("scope", "revoke", "-"),
        ("B", "admission", "Revoked"),
    ] {
        assert!(
            ordered.any(|e| *e == required),
            "missing or reordered {required:?}"
        );
    }
    assert!(
        !trace
            .iter()
            .any(|(id, _, result)| *id == "B" && *result == "Allow")
    );
}
