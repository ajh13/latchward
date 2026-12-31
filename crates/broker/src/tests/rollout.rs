use super::*;
use deployment::Simulation;
pub(super) use latchward_synthetic::scenario::{snapshot, target};

pub(super) struct Lab {
    pub b: Arc<Broker>,
    pub sim: Simulation,
    pub session: Session,
    pub peer: Peer,
    pub clock: Arc<AtomicU32>,
    pub dir: tempfile::TempDir,
}
async fn right(b: &Broker, p: &Peer, verb: Verb) -> Session {
    let id = format!("{verb:?}");
    let r = target("worker-service");
    b.grant(&Grant {
        id: id.clone(),
        version: 1,
        workload: "worker".into(),
        target: r.clone(),
        verb,
        automatic: [Effect::Image].into(),
        start: 1,
        end: 95,
        expires: 100,
        budget: 10,
        per_minute: 10,
    })
    .await
    .unwrap();
    let h = b
        .issue(
            p,
            Scope {
                grant: &id,
                target: &r,
                verb,
                expires: 90,
                budget: 10,
            },
        )
        .await
        .unwrap();
    b.authenticate(p, &h, verb, &r).await.unwrap()
}
pub(super) async fn lab() -> Lab {
    lab_with(None).await
}
async fn lab_with(identity: Option<aws_lc_rs::signature::Ed25519KeyPair>) -> Lab {
    let (f, peer, _) = enrolled().await;
    let snap = snapshot();
    f.b.enroll_resource(&snap.service, true).await.unwrap();
    f.b.enroll_resource(&snap.environment, true).await.unwrap();
    f.b.bind_service(&snap).await.unwrap();
    let session = right(&f.b, &peer, Verb::Deploy).await;
    let path = f.dir.path().join("executor.db");
    let sim = match identity {
        Some(signer) => {
            Simulation::with_identity(&f.b, snap, &path, signer, cold_start::issuer()).await
        }
        None => Simulation::new(&f.b, snap, &path).await,
    }
    .unwrap();
    Lab {
        b: Arc::new(f.b),
        peer,
        session,
        sim,
        clock: f.clock,
        dir: f.dir,
    }
}
impl Lab {
    pub fn plan(&self, n: u8) -> Intent {
        self.sim
            .controller
            .snapshot
            .plan(self.session.task().clone(), Digest::of(&[n]), 80)
            .unwrap()
    }
    pub async fn ticket(&self, i: &Intent) -> Signed<Admission> {
        self.sim.admit(&self.b, &self.session, i).await.unwrap()
    }
    async fn start(&mut self) -> (Intent, Signed<Admission>) {
        let i = self.plan(1);
        let a = self.ticket(&i).await;
        assert_eq!(
            self.sim.execute(&self.b, &i, &a).await.unwrap(),
            Phase::Verifying
        );
        (i, a)
    }
    async fn denied<T>(&self, r: Result<T>, reason: &str) {
        refused(&self.b, r, Decision::Denied).await;
        assert_eq!(
            self.b.timeline().await.unwrap().last().unwrap()["kind"],
            reason
        );
    }
}
fn old() -> Digest {
    snapshot().current.artifact
}
#[tokio::test]
async fn digest_only_commit() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    assert_eq!(i.lane(), Lane::Green);
    l.clock.store(15, SeqCst);
    assert_eq!(
        l.sim.health(&l.b, &i, true, old()).await.unwrap(),
        Phase::Committed
    );
    assert_eq!(
        l.sim.controller.authorized(),
        Some(&("a".repeat(40), snapshot().candidate.artifact))
    );
    let r = l.sim.controller.receipt(i.digest().unwrap()).unwrap();
    assert_eq!(r.body.health_checks, 3);
    let log = l.b.timeline().await.unwrap();
    assert!(log.last().unwrap()["receipt"].is_string());
}
#[tokio::test]
async fn approved_commit() {
    let mut l = lab().await;
    l.sim.controller.snapshot.candidate.config.hash = Digest::of(b"config");
    let i = l.plan(1);
    refused(
        &l.b,
        l.sim.admit(&l.b, &l.session, &i).await,
        Decision::Pending,
    )
    .await;
    let (r, _) = review(l.b.clone(), i.clone());
    let summary = r.summary().await.unwrap().to_string();
    for field in [
        old().hex(),
        snapshot().candidate.artifact.hex(),
        "Effects".into(),
        "Obligations".into(),
        "worker-service".into(),
    ] {
        assert!(summary.contains(&field))
    }
    approve(l.b.clone(), &i).await;
    l.start().await;
    l.clock.store(16, SeqCst);
    assert_eq!(
        l.sim.health(&l.b, &i, true, old()).await.unwrap(),
        Phase::Committed
    );
}
#[tokio::test]
async fn health_rollback() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    l.sim.controller.restart().await.unwrap();
    assert_eq!(
        l.sim.health(&l.b, &i, false, old()).await.unwrap(),
        Phase::RolledBack
    );
    assert_eq!(l.sim.controller.observed(), old());
    assert!(l.sim.controller.authorized().is_none());
    assert!(
        !l.b.timeline()
            .await
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "approval")
    );
}
#[tokio::test]
async fn merge_without_authority() {
    let mut l = lab().await;
    l.sim.controller.merge("d".repeat(40), snapshot().candidate);
    let i = l.plan(0);
    l.denied(l.sim.admit(&l.b, &l.session, &i).await, "evidence")
        .await;
    assert_eq!(l.sim.controller.observed(), old());
    assert!(l.sim.controller.authorized().is_none());
}
#[tokio::test]
async fn passing_ci_does_not_authorize_main() {
    let mut l = lab().await;
    let (first, ticket) = l.start().await;
    l.clock.store(15, SeqCst);
    assert_eq!(
        l.sim.health(&l.b, &first, true, old()).await.unwrap(),
        Phase::Committed
    );
    let prior = l.sim.controller.authorized().cloned().unwrap();

    let mut revision = snapshot().candidate;
    revision.artifact = Digest::of(b"candidate");
    let commit = "c".repeat(40);
    let evidence = &mut l.sim.controller.snapshot.evidence;
    evidence.commit = commit.clone();
    evidence.artifact = revision.artifact;
    l.sim.controller.merge(commit, revision);
    let next = l.plan(2);
    assert!(l.sim.controller.snapshot.check(&next, 15).is_ok());
    assert_eq!(l.sim.controller.authorized(), Some(&prior));
    assert_eq!(l.sim.controller.observed(), prior.1);

    // Even presenting the previous signed ticket cannot promote this valid plan.
    let result = l.sim.execute(&l.b, &next, &ticket).await;
    l.denied(result, "drift").await;
    assert_eq!(l.sim.controller.executions(), 1);
    assert_eq!(l.sim.controller.authorized(), Some(&prior));
    assert_eq!(l.sim.controller.observed(), prior.1);
}

#[tokio::test]
async fn effect_escalation() {
    let mut l = lab().await;
    for n in 0..8 {
        let s = &mut l.sim.controller.snapshot;
        *s = snapshot();
        let c = &mut s.candidate.config;
        match n {
            0 => c.hash = Digest::of(b"other"),
            1 => {
                c.mounts.insert("data".into());
            }
            2 => {
                c.secrets.insert(SecretRef {
                    name: "db".into(),
                    version: "2".into(),
                });
            }
            3 => {
                c.ports.insert(443);
            }
            4 => {
                c.routes.insert("route".into());
            }
            5 => s.candidate.data.migration = Migration::Reversible,
            6 => {
                s.candidate.data.volumes.insert("archive".into());
            }
            _ => s.restart = true,
        }
        let i = l.plan(n);
        assert!(i.lane() > Lane::Green);
        refused(
            &l.b,
            l.sim.admit(&l.b, &l.session, &i).await,
            Decision::Pending,
        )
        .await;
    }
    assert_eq!(l.sim.controller.executions(), 0);
}
#[tokio::test]
async fn stale_target() {
    let mut l = lab().await;
    l.sim.controller.snapshot.restart = true;
    let i = l.plan(0);
    approve(l.b.clone(), &i).await;
    let clean = l.sim.controller.snapshot.clone();
    for n in 0..4 {
        let s = &mut l.sim.controller.snapshot;
        *s = clean.clone();
        match n {
            0 => s.service.provider_id = "moved".into(),
            1 => s.service.generation += 1,
            2 => s.candidate.config.hash = Digest::of(b"new"),
            _ => s.environment.generation += 1,
        }
        l.denied(l.sim.admit(&l.b, &l.session, &i).await, "drift")
            .await;
    }
}
#[tokio::test]
async fn admission_replay() {
    let mut l = lab().await;
    let (i, a) = l.start().await;
    let r = l.sim.execute(&l.b, &i, &a).await;
    l.denied(r, "replay").await;
    assert_eq!(l.sim.controller.executions(), 1);
}
#[tokio::test]
async fn expired_window() {
    let mut l = lab().await;
    let i = l.plan(1);
    let a = l.ticket(&i).await;
    l.clock.store(80, SeqCst);
    let r = l.sim.execute(&l.b, &i, &a).await;
    l.denied(r, "expired").await;
}
#[tokio::test]
async fn wrong_fence() {
    let mut l = lab().await;
    let i = l.plan(1);
    let a = l.ticket(&i).await;
    sqlx::query("UPDATE admissions SET fence=fence+1")
        .execute(&l.b.pool)
        .await
        .unwrap();
    let r = l.sim.execute(&l.b, &i, &a).await;
    l.denied(r, "fence").await;
}
#[tokio::test]
async fn concurrent_intent() {
    let l = lab().await;
    let i = l.plan(1);
    let j = l.plan(2);
    let (a, b) = tokio::join!(
        l.sim.admit(&l.b, &l.session, &i),
        l.sim.admit(&l.b, &l.session, &j)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert!(
        matches!(a, Err(Error::Refused(Decision::Conflict)))
            || matches!(b, Err(Error::Refused(Decision::Conflict)))
    );
    assert!(
        l.b.timeline()
            .await
            .unwrap()
            .iter()
            .any(|v| v["result"] == "Conflict")
    );
}
#[tokio::test]
async fn rollback_mismatch() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    let r = l.sim.health(&l.b, &i, false, Digest::of(b"other")).await;
    l.denied(r, "rollback").await;
    l.clock.store(81, SeqCst);
    let r = l.sim.health(&l.b, &i, false, old()).await;
    l.denied(r, "expired").await;
}
#[tokio::test]
async fn executor_stop() {
    let mut l = lab().await;
    let i = l.plan(1);
    let a = l.ticket(&i).await;
    l.b.stop().await.unwrap();
    refused(
        &l.b,
        l.sim.admit(&l.b, &l.session, &l.plan(2)).await,
        Decision::Stopped,
    )
    .await;
    l.sim.sync_control(&l.b).await.unwrap();
    l.b.resume().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    let r = l.sim.execute(&l.b, &i, &a).await;
    l.denied(r, "executor_stop").await;
    assert_eq!(l.sim.controller.executions(), 0);
}
// Characterize the unresolved recovery case. Revisit when signed refusals exist.
#[tokio::test]
async fn stop_veto_without_receipt_remains_fenced() {
    let mut l = lab().await;
    let first = l.plan(1);
    let ticket = l.ticket(&first).await;
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    l.b.resume().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    let result = l.sim.execute(&l.b, &first, &ticket).await;
    l.denied(result, "executor_stop").await;
    assert_eq!(l.sim.controller.executions(), 0);
    assert_eq!(l.sim.reconcile(&l.b, &first).await.unwrap(), Phase::Unknown);
    let row: (bool, String) = sqlx::query_as(
        "SELECT a.active, r.phase FROM admissions a JOIN rollouts r ON r.intent=a.intent",
    )
    .fetch_one(&l.b.pool)
    .await
    .unwrap();
    assert_eq!(row, (true, "Executing".into()));
    let target = target("worker-service");
    let scope = Scope {
        grant: &l.session.task().grant,
        target: &target,
        verb: Verb::Deploy,
        expires: 90,
        budget: 1,
    };
    let h = l.b.issue(&l.peer, scope).await.unwrap();
    let fresh =
        l.b.authenticate(&l.peer, &h, Verb::Deploy, &target)
            .await
            .unwrap();
    let next = l
        .sim
        .controller
        .snapshot
        .plan(fresh.task().clone(), Digest::of(b"after-stop"), 80)
        .unwrap();
    refused(
        &l.b,
        l.sim.admit(&l.b, &fresh, &next).await,
        Decision::Conflict,
    )
    .await;
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn crash_reconcile() {
    for healthy in [Some(true), Some(false), None] {
        let mut l = lab().await;
        let (i, _) = l.start().await;
        l.b.pool.close().await;
        if let Some(ok) = healthy {
            l.sim
                .controller
                .verify_health(i.digest().unwrap(), 16, ok, old())
                .await
                .unwrap();
        }
        l.clock.store(17, SeqCst);
        let b = broker(&l.dir.path().join("state"), PERMIT, l.clock.clone()).await;
        let phase = l.sim.reconcile(&b, &i).await.unwrap();
        assert_eq!(
            phase,
            match healthy {
                Some(true) => Phase::Committed,
                Some(false) => Phase::RolledBack,
                None => Phase::Unknown,
            }
        );
        assert_eq!(l.sim.controller.executions(), 1);
        assert_eq!(
            b.timeline().await.unwrap().last().unwrap()["kind"],
            if healthy.is_some() {
                "reconciled"
            } else {
                "unknown"
            }
        );
    }
}

fn red_binding(n: u8) -> Binding {
    Binding {
        expires: 80,
        obligations: Obligations {
            backup: true,
            rehearsal: true,
            health_checks: 1,
            soak_seconds: 1,
        },
        ..binding(n)
    }
}
#[tokio::test]
async fn remap_denied() {
    let l = lab().await;
    let grant = format!("{:?}", Verb::Deploy);
    refused(
        &l.b,
        l.b.issue(
            &l.peer,
            Scope {
                grant: &grant,
                target: &target("worker-service"),
                verb: Verb::Meta(Meta::Map),
                expires: 60,
                budget: 1,
            },
        )
        .await,
        Decision::NotGranted,
    )
    .await;
    assert_eq!(l.sim.controller.snapshot.service.generation, 1);
}
#[tokio::test]
async fn red_only() {
    let l = lab().await;
    for action in [
        Meta::Grant,
        Meta::Revoke,
        Meta::Map,
        Meta::Rotate,
        Meta::Enroll,
        Meta::DisableStop,
        Meta::Export,
        Meta::SelfDeploy,
    ] {
        let s = right(&l.b, &l.peer, Verb::Meta(action)).await;
        let i = Intent::new(
            s.task().clone(),
            Operation::Admin {
                action,
                target: s.task().target.clone(),
                change: Digest::of(b"dummy"),
            },
            red_binding(1),
        )
        .unwrap();
        assert_eq!(i.lane(), Lane::Red);
        refused(&l.b, l.b.simulate_admin(&s, &i).await, Decision::Pending).await;
        approve(l.b.clone(), &i).await;
        l.b.simulate_admin(&s, &i).await.unwrap();
        refused(&l.b, l.b.simulate_admin(&s, &i).await, Decision::Replay).await;
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM synthetic_admin")
        .fetch_one(&l.b.pool)
        .await
        .unwrap();
    assert_eq!(n, 8);
    assert_eq!(l.sim.controller.executions(), 0);
}
#[tokio::test]
async fn authorized_cancel() {
    let mut l = lab().await;
    let i = l.plan(0);
    let ticket = l.ticket(&i).await;
    let s = right(&l.b, &l.peer, Verb::Cancel).await;
    let cancel = Intent::new(
        s.task().clone(),
        Operation::Cancel {
            service: s.task().target.clone(),
            environment: target("test"),
            active: i.digest().unwrap(),
        },
        red_binding(2),
    )
    .unwrap();
    refused(
        &l.b,
        l.sim.cancel(&l.b, &s, &cancel, &i).await,
        Decision::Pending,
    )
    .await;
    approve(l.b.clone(), &cancel).await;
    assert_eq!(
        l.sim.cancel(&l.b, &s, &cancel, &i).await.unwrap(),
        Phase::Aborted
    );
    l.sim.controller.restart().await.unwrap();
    let stale = ExecutionView {
        now: 10,
        paused: false,
        epoch: ticket.body.epoch,
        fence: ticket.body.fence,
    };
    assert!(matches!(
        l.sim.controller.execute(&i, &ticket, stale).await,
        Err(Veto::Fence)
    ));
    let r = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(r, "fence").await;
    assert_eq!(l.sim.controller.executions(), 0);
}
#[tokio::test]
async fn forged_signatures() {
    let mut l = lab().await;
    let i = l.plan(1);
    let mut a = l.ticket(&i).await;
    a.signature[0] ^= 1;
    let r = l.sim.execute(&l.b, &i, &a).await;
    l.denied(r, "signature").await;
    assert_eq!(l.sim.controller.executions(), 0);
    let mut other = lab().await;
    let (i, _) = other.start().await;
    let mut receipt = other
        .sim
        .controller
        .verify_health(i.digest().unwrap(), 15, true, old())
        .await
        .unwrap();
    receipt.signature[0] ^= 1;
    other
        .denied(other.b.accept(&i, &receipt).await, "signature")
        .await;
}
#[tokio::test]
async fn changed_environment_cannot_inherit_grant() {
    let mut l = lab().await;
    l.sim.controller.snapshot.environment = target("other");
    refused(
        &l.b,
        l.sim.admit(&l.b, &l.session, &l.plan(1)).await,
        Decision::Stale,
    )
    .await;
    assert_eq!(l.sim.controller.executions(), 0);
}
#[tokio::test]
async fn drift_after_admission() {
    let mut l = lab().await;
    let i = l.plan(0);
    let a = l.ticket(&i).await;
    l.sim.controller.snapshot.candidate.config.hash = Digest::of(b"changed");
    let r = l.sim.execute(&l.b, &i, &a).await;
    l.denied(r, "drift").await;
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn rollback_preserves_last_authorized_revision() {
    let mut l = lab().await;
    let (first, _) = l.start().await;
    l.clock.store(15, SeqCst);
    assert_eq!(
        l.sim.health(&l.b, &first, true, old()).await.unwrap(),
        Phase::Committed
    );
    let prior = l.sim.controller.authorized().cloned().unwrap();
    let s = &mut l.sim.controller.snapshot;
    s.source.commit = "c".repeat(40);
    s.evidence.commit = s.source.commit.clone();
    s.candidate.artifact = Digest::of(b"second");
    s.evidence.artifact = s.candidate.artifact;
    let next = l.plan(2);
    let ticket = l.ticket(&next).await;
    l.sim.execute(&l.b, &next, &ticket).await.unwrap();
    assert_eq!(
        l.sim.health(&l.b, &next, false, prior.1).await.unwrap(),
        Phase::RolledBack
    );
    assert_eq!(l.sim.controller.observed(), prior.1);
    assert_eq!(l.sim.controller.authorized(), Some(&prior));
    assert_eq!(l.sim.controller.executions(), 2);
}

#[tokio::test]
async fn executor_restart_retains_fence_and_receipts() {
    for healthy in [true, false] {
        let mut l = lab().await;
        let (i, ticket) = l.start().await;
        l.sim.controller.restart().await.unwrap();
        let replay = l.sim.execute(&l.b, &i, &ticket).await;
        l.denied(replay, "replay").await;
        l.clock.store(16, SeqCst);
        let phase = l.sim.health(&l.b, &i, healthy, old()).await.unwrap();
        l.sim.controller.restart().await.unwrap();
        let receipt = l.sim.controller.receipt(i.digest().unwrap()).unwrap();
        assert_eq!(receipt.body.phase, phase);
        assert_eq!(
            l.sim.controller.observed(),
            if healthy {
                snapshot().candidate.artifact
            } else {
                old()
            }
        );
        assert_eq!(l.sim.controller.authorized().is_some(), healthy);
        assert_eq!(l.sim.controller.executions(), 1);
    }
}

#[tokio::test]
async fn failed_executor_commit_has_no_effect() {
    let mut l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    let db = SqlitePool::connect_with(
        SqliteConnectOptions::new().filename(l.dir.path().join("executor.db")),
    )
    .await
    .unwrap();
    sqlx::raw_sql(
        "CREATE TRIGGER offline BEFORE INSERT ON journal BEGIN SELECT RAISE(ABORT,'offline'); END;",
    )
    .execute(&db)
    .await
    .unwrap();
    let result = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(result, "evidence").await;
    l.sim.controller.restart().await.unwrap();
    assert_eq!(l.sim.controller.executions(), 0);
    assert_eq!(l.sim.controller.observed(), old());
    assert!(l.sim.controller.authorized().is_none());
    assert_eq!(l.sim.reconcile(&l.b, &i).await.unwrap(), Phase::Unknown);
}

#[tokio::test]
async fn damaged_history_cannot_release_from_cache() {
    let mut l = lab().await;
    let (i, _) = l.start().await;
    l.sim
        .controller
        .verify_health(i.digest().unwrap(), 16, true, old())
        .await
        .unwrap();
    let db = SqlitePool::connect_with(
        SqliteConnectOptions::new().filename(l.dir.path().join("executor.db")),
    )
    .await
    .unwrap();
    sqlx::raw_sql("DROP TRIGGER permanent; DELETE FROM journal WHERE seq=1")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(l.sim.controller.restart().await, Err(Veto::Evidence));
    assert_eq!(l.sim.reconcile(&l.b, &i).await.unwrap(), Phase::Unknown);
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "unknown"
    );
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn requested_until_durable_epoch() {
    let mut l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    let (r, _) = review(l.b.clone(), i.clone());
    l.b.stop().await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    assert!(matches!(
        l.b.resume().await,
        Err(Error::Refused(Decision::Stopped))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["result"],
        "Stopped"
    );
    sqlx::raw_sql("CREATE TRIGGER loss BEFORE UPDATE ON executor_control BEGIN SELECT RAISE(ABORT,'lost'); END;").execute(&l.b.pool).await.unwrap();
    assert!(matches!(
        l.sim.sync_control(&l.b).await,
        Err(Error::Storage)
    ));
    l.sim.controller.restart().await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    let stale = ExecutionView {
        now: 10,
        epoch: ticket.body.epoch,
        paused: false,
        fence: ticket.body.fence,
    };
    assert!(matches!(
        l.sim.controller.execute(&i, &ticket, stale).await,
        Err(Veto::Stopped)
    ));
    let result = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(result, "executor_stop").await;
    sqlx::query("DROP TRIGGER loss")
        .execute(&l.b.pool)
        .await
        .unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP effective");
    l.b.resume().await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "Resume requested");
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "Running");
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn forged_stop_ack_cannot_enable_resume() {
    let mut l = lab().await;
    let i = l.plan(1);
    let (r, _) = review(l.b.clone(), i);
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    sqlx::query("UPDATE executor_control SET receipt=zeroblob(64)")
        .execute(&l.b.pool)
        .await
        .unwrap();
    assert_eq!(r.summary().await.unwrap()["control"], "STOP requested");
    assert!(matches!(
        l.b.resume().await,
        Err(Error::Refused(Decision::Stopped))
    ));
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["result"],
        "Stopped"
    );
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn stale_broker_epoch_rejected_after_executor_restart() {
    let mut l = lab().await;
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    l.sim.controller.restart().await.unwrap();
    sqlx::query("UPDATE control SET epoch=1")
        .execute(&l.b.pool)
        .await
        .unwrap();
    let result = l.sim.sync_control(&l.b).await;
    assert!(matches!(result, Err(Error::Refused(Decision::Denied))));
    // A control exchange is scoped to the executor generation, with no task grant.
    let log = l.b.timeline().await.unwrap();
    let event = log.last().unwrap();
    assert_eq!(event["kind"], "epoch_rejected");
    assert_eq!(event["result"], "Denied");
    assert_eq!(event["epoch"], 1);
    assert_eq!(event["policy"], 2);
    assert!(event.get("grant").is_none());
    assert_eq!(l.sim.controller.executions(), 0);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT paused FROM control")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn stop_seal_survives_lost_audit_and_cannot_release_next_fence() {
    let mut l = lab().await;
    l.sim.controller.snapshot.restart = true;
    let i = l.plan(1);
    approve(l.b.clone(), &i).await;
    let ticket = l.ticket(&i).await;
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    let rejection = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(rejection, "executor_stop").await;
    let (r, _) = review(l.b.clone(), i.clone());
    assert!(r.summary().await.unwrap().to_string().contains("Unknown"));
    sqlx::raw_sql("CREATE TRIGGER fail_seal BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='never_started' BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&l.b.pool).await.unwrap();
    assert!(matches!(
        l.sim.reconcile_stopped(&l.b, &i).await,
        Err(Error::Storage)
    ));
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
    sqlx::query("DROP TRIGGER fail_seal")
        .execute(&l.b.pool)
        .await
        .unwrap();
    l.sim.controller.restart().await.unwrap();
    assert_eq!(
        l.sim.reconcile_stopped(&l.b, &i).await.unwrap(),
        Phase::Aborted
    );
    let events = l.b.timeline().await.unwrap();
    let event = events.last().unwrap();
    assert_eq!(event["kind"], "never_started");
    assert!(event["receipt"].is_string());
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT spent FROM approvals")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
    l.b.resume().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    let target = target("worker-service");
    let handle =
        l.b.issue(
            &l.peer,
            Scope {
                grant: &l.session.task().grant,
                target: &target,
                verb: Verb::Deploy,
                expires: 90,
                budget: 1,
            },
        )
        .await
        .unwrap();
    l.session =
        l.b.authenticate(&l.peer, &handle, Verb::Deploy, &target)
            .await
            .unwrap();
    let next = l.plan(2);
    let (r, _) = review(l.b.clone(), next.clone());
    let view = r.summary().await.unwrap();
    assert!(view.to_string().contains("NeverStarted"));
    assert_eq!(view["status"], "Pending");
    approve(l.b.clone(), &next).await;
    let fresh = l.ticket(&next).await;
    assert!(fresh.body.fence > ticket.body.fence);
    let stale = l.sim.reconcile_stopped(&l.b, &i).await;
    l.denied(stale, "replay").await;
    assert_eq!(
        l.sim.execute(&l.b, &next, &fresh).await.unwrap(),
        Phase::Verifying
    );
    assert_eq!(l.sim.controller.executions(), 1);
}

#[tokio::test]
async fn expiry_never_proves_non_execution() {
    let mut l = lab().await;
    let i = l.plan(1);
    let _ticket = l.ticket(&i).await;
    l.clock.store(80, SeqCst);
    assert_eq!(
        l.sim.reconcile_stopped(&l.b, &i).await.unwrap(),
        Phase::Unknown
    );
    assert_eq!(
        l.b.timeline().await.unwrap().last().unwrap()["kind"],
        "unknown"
    );
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn seal_cannot_erase_start_before_broker_observation() {
    let mut l = lab().await;
    let i = l.plan(1);
    let a = l.ticket(&i).await;
    let view = ExecutionView {
        now: 10,
        epoch: a.body.epoch,
        paused: false,
        fence: a.body.fence,
    };
    l.sim.controller.execute(&i, &a, view).await.unwrap();
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    l.sim.controller.restart().await.unwrap();
    let result = l.sim.reconcile_stopped(&l.b, &i).await;
    l.denied(result, "replay").await;
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
    assert_eq!(l.sim.controller.executions(), 1);
}

#[tokio::test]
async fn unresolved_reservation_blocks_new_approval() {
    let mut l = lab().await;
    let original = l.plan(1);
    let _ticket = l.ticket(&original).await;
    l.sim.controller.snapshot.restart = true;
    let next = l.plan(2);
    let (review, _) = review(l.b.clone(), next.clone());
    assert_eq!(review.summary().await.unwrap()["status"], "Conflict");
    refused(
        &l.b,
        review
            .start(
                Action::Approve,
                &next.digest().unwrap().hex(),
                &review.target(),
            )
            .await,
        Decision::Conflict,
    )
    .await;
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn approved_then_effective_stop_seals_without_cancel() {
    let mut l = lab().await;
    l.sim.controller.snapshot.restart = true;
    let i = l.plan(1);
    approve(l.b.clone(), &i).await;
    let ticket = l.ticket(&i).await;
    let id = i.digest().unwrap();
    let phase: String = sqlx::query_scalar("SELECT phase FROM rollouts WHERE intent=?")
        .bind(id.hex())
        .fetch_one(&l.b.pool)
        .await
        .unwrap();
    assert_eq!(phase, "Approved");
    l.b.stop().await.unwrap();
    assert_eq!(
        l.sim.reconcile_stopped(&l.b, &i).await.unwrap(),
        Phase::Unknown
    );
    l.sim.sync_control(&l.b).await.unwrap();
    let (review, _) = review(l.b.clone(), i.clone());
    assert_eq!(review.summary().await.unwrap()["control"], "STOP effective");
    assert_eq!(
        l.sim.reconcile_stopped(&l.b, &i).await.unwrap(),
        Phase::Aborted
    );
    let bytes: Vec<u8> = sqlx::query_scalar("SELECT proof FROM seals WHERE intent=?")
        .bind(id.hex())
        .fetch_one(&l.b.pool)
        .await
        .unwrap();
    let proof: Signed<NeverStarted> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(proof.body.reservation.intent, id);
    assert_eq!(proof.body.reservation.fence, ticket.body.fence);
    assert_eq!(proof.body.reservation.cancellation, None);
    assert!(proof.body.observed.paused);
    assert!(proof.body.observed.epoch > ticket.body.epoch);
    let events = l.b.timeline().await.unwrap();
    assert_eq!(events.last().unwrap()["kind"], "never_started");
    assert!(
        !events
            .iter()
            .any(|e| matches!(e["kind"].as_str(), Some("cancel" | "executing")))
    );
    assert_eq!(l.sim.controller.executions(), 0);
}

#[tokio::test]
async fn stale_reconcile_preserves_never_started() {
    let mut l = lab().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    assert_eq!(
        l.sim.reconcile_stopped(&l.b, &i).await.unwrap(),
        Phase::Aborted
    );
    let read_terminal = || async {
        sqlx::query_as::<_, (String, String, Vec<u8>, bool)>(
            "SELECT r.phase,r.receipt,s.proof,a.active FROM rollouts r
             JOIN seals s USING(intent) JOIN admissions a USING(intent) WHERE a.intent=?",
        )
        .bind(ticket.body.intent.hex())
        .fetch_one(&l.b.pool)
        .await
        .unwrap()
    };
    let terminal = read_terminal().await;
    assert_eq!(terminal.0, "NeverStarted");
    assert!(!terminal.3);
    let stale = l.sim.reconcile_stopped(&l.b, &i).await;
    l.denied(stale, "replay").await;
    assert_eq!(read_terminal().await, terminal);
    let events = l.b.timeline().await.unwrap();
    let attempt = &events[events.len() - 2];
    assert_eq!(attempt["kind"], "unknown");
    assert_eq!(attempt["result"], "Pending");
    assert_eq!(attempt["receipt"], terminal.1);
    assert_eq!(
        events
            .iter()
            .filter(|e| e["kind"] == "never_started")
            .count(),
        1
    );
    assert_eq!(l.sim.controller.executions(), 0);
}
mod closure;
mod cold_start;
mod exits;
mod history;
mod immutable;
mod lineage;
mod loss;
mod observations;
mod recovery;
mod repeat;
mod replacement;
mod scheduler;
