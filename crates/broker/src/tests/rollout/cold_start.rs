use super::*;
use aws_lc_rs::signature::Ed25519KeyPair;

// Public deterministic test label, confined to the fixture test binary.
fn identity() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(Digest::of(b"public D17 test executor").bytes()).unwrap()
}

async fn fixture() -> Lab {
    lab_with(Some(identity())).await
}

#[tokio::test]
async fn cold_load_rejects_discontinuous_or_foreign_history() {
    for fault in [
        "missing",
        "body",
        "gap",
        "truncated",
        "rollback",
        "head",
        "slot",
        "issuer",
        "stale_epoch",
        "executor",
    ] {
        let mut l = fixture().await;
        let path = l.dir.path().join("executor.db");
        let prior = std::fs::read(&path).unwrap();
        let (i, _) = l.start().await;
        let mut head = l.sim.controller.checkpoint().unwrap();
        if fault == "stale_epoch" {
            let stale = std::fs::read(&path).unwrap();
            l.b.stop().await.unwrap();
            l.sim.sync_control(&l.b).await.unwrap();
            std::fs::write(&path, stale).unwrap();
        }
        let mut snap = snapshot();
        let mut issuer = l.sim.issuer;
        drop(l.sim.controller);
        let mut executor = identity();
        let reason = match fault {
            "missing" => {
                std::fs::remove_file(&path).unwrap();
                "evidence"
            }
            "body" | "gap" => {
                let db = SqlitePool::connect_with(SqliteConnectOptions::new().filename(&path))
                    .await
                    .unwrap();
                let sql = if fault == "body" {
                    "DROP TRIGGER immutable; UPDATE journal SET body=x'00' WHERE seq=1"
                } else {
                    "DROP TRIGGER permanent; DELETE FROM journal WHERE seq=1"
                };
                sqlx::raw_sql(sql).execute(&db).await.unwrap();
                db.close().await;
                if fault == "body" {
                    "signature"
                } else {
                    "evidence"
                }
            }
            "truncated" => {
                std::fs::write(&path, b"SQLite format 3").unwrap();
                "evidence"
            }
            "rollback" => {
                std::fs::write(&path, prior).unwrap();
                "evidence"
            }
            "head" => {
                head = Digest::of(b"wrong head");
                "evidence"
            }
            "slot" => {
                snap.environment.generation += 1;
                "evidence"
            }
            "stale_epoch" => "executor_stop",
            "issuer" => {
                issuer = Ed25519KeyPair::generate().unwrap();
                "signature"
            }
            _ => {
                executor = Ed25519KeyPair::generate().unwrap();
                "signature"
            }
        };
        let before = std::fs::read(&path).ok();
        let result = Simulation::recover(&l.b, &i, snap, &path, issuer, executor, head).await;
        refused(&l.b, result, Decision::Denied).await;
        let events = l.b.timeline().await.unwrap();
        assert_eq!(events[events.len() - 2]["kind"], "unknown");
        assert_eq!(events.last().unwrap()["kind"], reason, "{fault}");
        assert_eq!(std::fs::read(&path).ok(), before);
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                .fetch_one(&l.b.pool)
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn cold_load_preserves_active_fence_and_broker_binding() {
    let mut l = fixture().await;
    let (i, ticket) = l.start().await;
    let head = l.sim.controller.checkpoint().unwrap();
    drop(l.sim.controller);
    l.sim = Simulation::recover(
        &l.b,
        &i,
        snapshot(),
        &l.dir.path().join("executor.db"),
        l.sim.issuer,
        identity(),
        head,
    )
    .await
    .unwrap();
    let replay = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(replay, "replay").await;
    assert_eq!(l.sim.controller.executions(), 1);
    assert_eq!(l.sim.reconcile(&l.b, &i).await.unwrap(), Phase::Unknown);
}
