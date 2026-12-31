//! Abrupt fixture process exits. Only public fixture identities and a
//! trusted checkpoint cross the boundary. No recovered ticket is signed.
use super::cold_start::{identity, issuer};
use super::*;
use std::process::Command;

const STAGE: &str = "D17_CRASH_STAGE";

#[derive(serde::Deserialize, serde::Serialize, Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    BeforeReservation,
    BeforeSigning,
    BeforeStart,
    LostStart,
    LostSeal,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Checkpoint {
    folder: String,
    head: Digest,
    intent: Digest,
}

async fn interrupt(stage: Stage) {
    use std::io::Write;
    let mut l = lab_with(Some(identity())).await;
    l.sim.controller.snapshot.restart = true;
    let i = l.plan(1);
    let id = i.digest().unwrap();
    approve(l.b.clone(), &i).await;
    let mut writer = None;
    match stage {
        Stage::BeforeReservation => {
            sqlx::raw_sql("CREATE TRIGGER offline BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='admission' BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&l.b.pool).await.unwrap();
            assert!(matches!(
                l.sim.admit(&l.b, &l.session, &i).await,
                Err(Error::Storage)
            ));
        }
        Stage::BeforeSigning => {
            let (d, f) =
                l.b.admit_for(l.session.task(), &i, Some(&l.sim.verifier))
                    .await
                    .unwrap();
            assert_eq!(d, Decision::Allow);
            assert!(f.is_some());
        }
        Stage::BeforeStart | Stage::LostStart => {
            let ticket = l.ticket(&i).await;
            l.b.phase(&i, Phase::Executing).await.unwrap();
            // Exit while holding the same writer transaction as handoff.
            let mut tx = l.sim.bound_tx(&l.b, Some(&i)).await.unwrap();
            sqlx::query("UPDATE rollouts SET phase='Executing' WHERE intent=?")
                .bind(id.hex())
                .execute(&mut *tx)
                .await
                .unwrap();
            if stage == Stage::LostStart {
                l.sim
                    .controller
                    .execute(
                        &i,
                        &ticket,
                        ExecutionView {
                            now: 10,
                            epoch: ticket.body.epoch,
                            paused: false,
                            fence: ticket.body.fence,
                        },
                    )
                    .await
                    .unwrap();
            }
            writer = Some(tx);
        }
        Stage::LostSeal => {
            l.ticket(&i).await;
            l.b.stop().await.unwrap();
            l.sim.sync_control(&l.b).await.unwrap();
            sqlx::raw_sql("CREATE TRIGGER offline BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='never_started' BEGIN SELECT RAISE(ABORT,'offline'); END;").execute(&l.b.pool).await.unwrap();
            assert!(matches!(l.sim.repair(&l.b, id).await, Err(Error::Storage)));
        }
    }
    let pin = Checkpoint {
        folder: l.dir.path().file_name().unwrap().to_str().unwrap().into(),
        head: l.sim.controller.checkpoint().unwrap(),
        intent: id,
    };
    assert_eq!(
        writer.is_some(),
        matches!(stage, Stage::BeforeStart | Stage::LostStart)
    );
    println!("\ncheckpoint={}", serde_json::to_string(&pin).unwrap());
    std::io::stdout().flush().unwrap();
    std::process::exit(73);
}

#[tokio::test]
async fn restart_both_at_each_commit() {
    if let Ok(value) = std::env::var(STAGE) {
        return interrupt(serde_json::from_str(&value).unwrap()).await;
    }
    for stage in [
        Stage::BeforeReservation,
        Stage::BeforeSigning,
        Stage::BeforeStart,
        Stage::LostStart,
        Stage::LostSeal,
    ] {
        let root = tempfile::tempdir().unwrap();
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::rollout::exits::restart_both_at_each_commit",
                "--nocapture",
            ])
            .env_clear()
            .env("TMPDIR", root.path())
            .env(STAGE, serde_json::to_string(&stage).unwrap())
            .current_dir(root.path())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(73),
            "{stage:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let pin: Checkpoint = serde_json::from_str(
            stdout
                .lines()
                .find_map(|line| line.strip_prefix("checkpoint="))
                .unwrap(),
        )
        .unwrap();
        let dir = root.path().join(pin.folder).canonicalize().unwrap();
        assert_eq!(dir.parent().unwrap(), root.path().canonicalize().unwrap());
        let clock = Arc::new(AtomicU32::new(16));
        let b = broker(&dir.join("state"), PERMIT, clock).await;
        let spent: bool = sqlx::query_scalar("SELECT spent FROM approvals")
            .fetch_one(&b.pool)
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM tickets")
            .fetch_one(&b.pool)
            .await
            .unwrap();
        let reserved = stage != Stage::BeforeReservation;
        assert_eq!((spent, count), (reserved, i64::from(reserved)));
        let initial = b.timeline().await.unwrap();
        assert_eq!(
            initial.iter().filter(|e| e["kind"] == "admission").count(),
            usize::from(reserved)
        );
        if !reserved {
            assert_eq!(b.terminal(pin.intent).await.unwrap(), None);
            continue;
        }
        let i = b.recovered_intent(pin.intent).await.unwrap();
        let mut snap = snapshot();
        snap.restart = true;
        let mut sim = Simulation::recover(
            &b,
            &i,
            snap,
            &dir.join("executor.db"),
            issuer(),
            identity(),
            pin.head,
        )
        .await
        .unwrap();
        assert_eq!(
            sim.controller.executions(),
            usize::from(stage == Stage::LostStart)
        );
        if stage == Stage::LostSeal {
            sqlx::query("DROP TRIGGER offline")
                .execute(&b.pool)
                .await
                .unwrap();
        }
        let phase = sim.repair(&b, pin.intent).await.unwrap();
        if stage == Stage::LostStart {
            assert_eq!(phase, Phase::Verifying);
            assert_eq!(
                sim.health(&b, &i, false, old()).await.unwrap(),
                Phase::RolledBack
            );
            assert_eq!(sim.controller.observed(), old());
            assert!(sim.controller.authorized().is_none());
            assert_eq!(sim.controller.executions(), 1);
        } else {
            if stage != Stage::LostSeal {
                assert_eq!(phase, Phase::Unknown);
                b.stop().await.unwrap();
                sim.sync_control(&b).await.unwrap();
            } else {
                assert_eq!(phase, Phase::Aborted);
                assert_eq!(sim.controller.checkpoint().unwrap(), pin.head);
            }
            assert_eq!(sim.repair(&b, pin.intent).await.unwrap(), Phase::Aborted);
            assert_eq!(sim.controller.executions(), 0);
        }
        let events = b.timeline().await.unwrap();
        for kind in ["admission", "approval"] {
            assert_eq!(events.iter().filter(|e| e["kind"] == kind).count(), 1);
        }
        assert!(
            !sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
                .fetch_one(&b.pool)
                .await
                .unwrap()
        );
    }
}
