use super::*;
use aws_lc_rs::signature::Ed25519KeyPair;

// Public deterministic test label, confined to the fixture test binary.
pub(super) fn identity() -> Ed25519KeyPair {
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

pub(super) fn issuer() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(Digest::of(b"public D17 test broker").bytes()).unwrap()
}

// Private pipe to this exact test executable. No new wire parser for trusted types.
#[derive(serde::Serialize, serde::Deserialize)]
struct Probe {
    head: Digest,
    task_id: String,
    sender: Digest,
    fence: i64,
    signature: Vec<u8>,
    healthy: Option<bool>,
    finalize: bool,
}

impl Probe {
    fn run(&self, dir: &Path) -> (Digest, Digest) {
        use std::process::{Command, Stdio};
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::rollout::cold_start::process_exit_recovers_once",
                "--nocapture",
            ])
            .current_dir(dir)
            .env_clear()
            .env("D17_TEST_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        serde_json::to_writer(child.stdin.take().unwrap(), self).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(73));
        let stdout = String::from_utf8(out.stdout).unwrap();
        let result = stdout
            .lines()
            .find_map(|line| line.strip_prefix("checkpoint="))
            .unwrap();
        serde_json::from_str(result).unwrap()
    }

    async fn worker(self) {
        use std::io::Write;
        let clock = Arc::new(AtomicU32::new(if self.healthy.is_some() { 16 } else { 10 }));
        let b = broker(Path::new("state"), PERMIT, clock).await;
        let snap = snapshot();
        // Rebuild only the fixed lab plan. The real admission signature binds every field.
        let task = Task {
            principal: Principal {
                workload: "worker".into(),
                task: self.task_id,
                sender: self.sender,
                tier: Tier::Enrolled,
                delegation: vec![],
            },
            grant: "Deploy".into(),
            grant_version: 1,
            policy_version: 2,
            epoch: 1,
            target: snap.service.clone(),
            verb: Verb::Deploy,
            expires: 90,
            budget: 10,
        };
        let i = snap.plan(task, Digest::of(&[1]), 80).unwrap();
        let id = i.digest().unwrap();
        let ticket = Signed {
            body: Admission {
                intent: id,
                fence: self.fence,
                expires: 80,
                epoch: 1,
            },
            signature: self.signature,
        };
        let mut sim = Simulation::recover(
            &b,
            &i,
            snap,
            Path::new("executor.db"),
            issuer(),
            identity(),
            self.head,
        )
        .await
        .unwrap();
        if self.finalize {
            assert_eq!(
                sim.repair(&b, id).await.unwrap(),
                if self.healthy.unwrap() {
                    Phase::Committed
                } else {
                    Phase::RolledBack
                }
            );
        } else if let Some(healthy) = self.healthy {
            assert_eq!(
                sim.controller.receipt(id).unwrap().body.phase,
                Phase::Verifying
            );
            let replay = sim.execute(&b, &i, &ticket).await;
            refused(&b, replay, Decision::Denied).await;
            assert_eq!(
                b.timeline().await.unwrap().last().unwrap()["kind"],
                "replay"
            );
            // Lose the reply between executor commit and Broker::accept.
            let mut tx = b.begin().await.unwrap();
            b.event(&mut tx, Some(&i), "health", Decision::Pending)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            sim.controller
                .verify_health(id, b.now(), healthy, old())
                .await
                .unwrap();
        } else {
            assert_eq!(
                sim.execute(&b, &i, &ticket).await.unwrap(),
                Phase::Verifying
            );
        }
        assert_eq!(sim.controller.executions(), 1);
        let pin = sim.controller.checkpoint().unwrap();
        let proof = hash(sim.controller.receipt(id).unwrap()).unwrap();
        println!(
            "\ncheckpoint={}",
            serde_json::to_string(&(pin, proof)).unwrap()
        );
        std::io::stdout().flush().unwrap();
        std::process::exit(73);
    }
}

#[tokio::test]
async fn process_exit_recovers_once() {
    if std::env::var_os("D17_TEST_CHILD").is_some() {
        let input: Probe = serde_json::from_reader(std::io::stdin()).unwrap();
        return input.worker().await;
    }
    for healthy in [true, false] {
        let mut l = fixture().await;
        let i = l.plan(1);
        let ticket = l.ticket(&i).await;
        let principal = &i.task().principal;
        let mut probe = Probe {
            head: l.sim.controller.checkpoint().unwrap(),
            task_id: principal.task.clone(),
            sender: principal.sender,
            fence: ticket.body.fence,
            signature: ticket.signature,
            healthy: None,
            finalize: false,
        };
        drop(l.sim);
        let dir = l.dir.path();
        let (started, _) = probe.run(dir);
        probe.head = started;
        probe.healthy = Some(healthy);
        let (terminal, proof) = probe.run(dir);
        l.clock.store(17, SeqCst);
        l.sim = Simulation::recover(
            &l.b,
            &i,
            snapshot(),
            &dir.join("executor.db"),
            issuer(),
            identity(),
            terminal,
        )
        .await
        .unwrap();
        assert_eq!(
            hash(l.sim.controller.receipt(i.digest().unwrap()).unwrap()).unwrap(),
            proof
        );
        assert_eq!(
            l.sim.reconcile(&l.b, &i).await.unwrap(),
            if healthy {
                Phase::Committed
            } else {
                Phase::RolledBack
            }
        );
        assert_eq!(l.sim.controller.executions(), 1);
        assert_eq!(l.sim.controller.authorized().is_some(), healthy);
        assert_eq!(
            l.sim.controller.observed(),
            if healthy {
                snapshot().candidate.artifact
            } else {
                old()
            }
        );
        let events = l.b.timeline().await.unwrap();
        for kind in ["verifying", "replay", "reconciled"] {
            assert_eq!(events.iter().filter(|e| e["kind"] == kind).count(), 1);
        }
        assert!(
            !sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                .fetch_one(&l.b.pool)
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn process_exit_after_broker_commit_is_read_only() {
    for healthy in [true, false] {
        let l = fixture().await;
        let i = l.plan(1);
        let ticket = l.ticket(&i).await;
        let principal = &i.task().principal;
        let mut probe = Probe {
            head: l.sim.controller.checkpoint().unwrap(),
            task_id: principal.task.clone(),
            sender: principal.sender,
            fence: ticket.body.fence,
            signature: ticket.signature,
            healthy: None,
            finalize: false,
        };
        let dir = l.dir.path();
        drop(l.sim);
        l.b.pool.close().await;
        probe.head = probe.run(dir).0;
        probe.healthy = Some(healthy);
        let outcome = probe.run(dir);
        probe.head = outcome.0;
        probe.finalize = true;
        assert_eq!(probe.run(dir), outcome);
        l.clock.store(17, SeqCst);
        let b = broker(&dir.join("state"), PERMIT, l.clock.clone()).await;
        let log = b.timeline().await.unwrap();
        assert_eq!(log.last().unwrap()["kind"], "reconciled");
        let expected = if healthy {
            Terminal::Committed
        } else {
            Terminal::RolledBack
        };
        for _ in 0..2 {
            assert_eq!(
                b.terminal(i.digest().unwrap()).await.unwrap(),
                Some(expected)
            );
        }
        assert_eq!(b.timeline().await.unwrap(), log);
        assert_eq!(log.iter().filter(|e| e["kind"] == "admission").count(), 1);
        assert_eq!(log.iter().filter(|e| e["kind"] == "verifying").count(), 1);
    }
}

#[tokio::test]
async fn restart_before_signing_and_after_interrupted_seal_never_reissues() {
    let mut l = fixture().await;
    l.sim.controller.snapshot.restart = true;
    let i = l.plan(5);
    approve(l.b.clone(), &i).await;
    // Stop immediately after the real reservation commit, before signing.
    let (_, fence) =
        l.b.admit_for(l.session.task(), &i, Some(&l.sim.verifier))
            .await
            .unwrap();
    assert!(fence.is_some());
    let mut head = l.sim.controller.checkpoint().unwrap();
    let original = l.sim.controller.snapshot.clone();
    let dir = l.dir.path();
    let id = i.digest().unwrap();
    drop(l.sim);
    l.b.pool.close().await;
    for interrupted in [true, false] {
        let b = broker(&dir.join("state"), PERMIT, l.clock.clone()).await;
        let mut sim = Simulation::recover(
            &b,
            &i,
            original.clone(),
            &dir.join("executor.db"),
            issuer(),
            identity(),
            head,
        )
        .await
        .unwrap();
        assert_eq!(b.terminal(id).await.unwrap(), None);
        if interrupted {
            assert_eq!(sim.repair(&b, id).await.unwrap(), Phase::Unknown);
            b.stop().await.unwrap();
            sim.sync_control(&b).await.unwrap();
            sqlx::raw_sql("CREATE TRIGGER fail_response BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='never_started' BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&b.pool).await.unwrap();
            assert!(matches!(sim.repair(&b, id).await, Err(Error::Storage)));
            head = sim.controller.checkpoint().unwrap();
        } else {
            sqlx::query("DROP TRIGGER fail_response")
                .execute(&b.pool)
                .await
                .unwrap();
            assert_eq!(sim.repair(&b, id).await.unwrap(), Phase::Aborted);
            assert_eq!(b.terminal(id).await.unwrap(), Some(Terminal::NeverStarted));
            assert_eq!(sim.controller.checkpoint().unwrap(), head);
        }
        assert_eq!(sim.controller.executions(), 0);
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT spent FROM approvals")
                .fetch_one(&b.pool)
                .await
                .unwrap()
        );
        assert_eq!(
            b.timeline()
                .await
                .unwrap()
                .iter()
                .filter(|e| e["kind"] == "admission")
                .count(),
            1
        );
        b.pool.close().await;
    }
}
