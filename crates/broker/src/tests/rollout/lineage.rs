use super::*;
use aws_lc_rs::signature::KeyPair;

async fn pair() -> (Lab, Lab) {
    let first = lab_with(Some(cold_start::identity())).await;
    let second = lab_with(Some(
        aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(
            Digest::of(b"second public D17 fixture").bytes(),
        )
        .unwrap(),
    ))
    .await;
    assert_eq!(
        first.sim.issuer.public_key().as_ref(),
        second.sim.issuer.public_key().as_ref()
    );
    assert_ne!(
        first.sim.generation().unwrap(),
        second.sim.generation().unwrap()
    );
    (first, second)
}

#[tokio::test]
async fn same_issuer_cannot_move_ticket_between_executor_generations() {
    let (l, mut other) = pair().await;
    let i = l.plan(1);
    let ticket = l.ticket(&i).await;
    let view = ExecutionView {
        epoch: ticket.body.epoch,
        fence: ticket.body.fence,
        paused: false,
        now: 10,
    };
    assert!(matches!(
        other.sim.controller.execute(&i, &ticket, view).await,
        Err(Veto::Signature)
    ));
    assert_eq!(other.sim.controller.executions(), 0);
    let result = other.sim.execute(&l.b, &i, &ticket).await;
    l.denied(result, "generation_rejected").await;
}

#[tokio::test]
async fn foreign_seal_cannot_consume_an_unused_fence() {
    let (mut l, mut other) = pair().await;
    let i = l.plan(2);
    let ticket = l.ticket(&i).await.body;
    let snapshot = &l.sim.controller.snapshot;
    let destination = Destination::new(
        Digest::of(l.sim.issuer.public_key().as_ref()),
        Digest::of(&l.sim.controller.verifier()),
        &snapshot.service,
        &snapshot.environment,
    )
    .unwrap();
    let body = Seal {
        intent: ticket.intent,
        slot: destination.slot,
        fence: ticket.fence,
        epoch: ticket.epoch,
        expires: ticket.expires,
        cancellation: None,
    };
    let signature = l
        .sim
        .issuer
        .try_sign(&destination.seal(&body).unwrap())
        .unwrap()
        .as_ref()
        .to_vec();
    let request = Signed { body, signature };
    for lab in [&mut l, &mut other] {
        lab.b.stop().await.unwrap();
        lab.sim.sync_control(&lab.b).await.unwrap();
    }
    let before = other.sim.controller.checkpoint().unwrap();
    assert!(matches!(
        other.sim.controller.seal(&request, 11).await,
        Err(Veto::Signature)
    ));
    assert_eq!(other.sim.controller.checkpoint().unwrap(), before);
    let r = other.sim.reconcile_stopped(&l.b, &i).await;
    l.denied(r, "generation_rejected").await;
    assert_eq!(
        l.sim.reconcile_stopped(&l.b, &i).await.unwrap(),
        Phase::Aborted
    );
}

#[tokio::test]
async fn handoff_requires_the_immutable_committed_ticket() {
    let mut l = lab().await;
    let i = l.plan(3);
    let ticket = l.ticket(&i).await;
    let body: Vec<u8> = sqlx::query_scalar("SELECT body FROM tickets")
        .fetch_one(&l.b.pool)
        .await
        .unwrap();
    let log = l.b.timeline().await.unwrap();
    let event = log.iter().find(|e| e["kind"] == "approved").unwrap();
    assert_eq!(event["ticket"], Digest::of(&body).hex());
    assert!(
        sqlx::query("UPDATE tickets SET body=x'00'")
            .execute(&l.b.pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM tickets")
            .execute(&l.b.pool)
            .await
            .is_err()
    );
    sqlx::raw_sql("DROP TRIGGER ticket_immutable; UPDATE tickets SET body=x'00'")
        .execute(&l.b.pool)
        .await
        .unwrap();
    let result = l.sim.execute(&l.b, &i, &ticket).await;
    l.denied(result, "evidence").await;
    assert_eq!(l.sim.controller.executions(), 0);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn changed_broker_fence_cannot_mint_a_different_seal() {
    let mut l = lab().await;
    let i = l.plan(4);
    l.ticket(&i).await;
    l.b.stop().await.unwrap();
    l.sim.sync_control(&l.b).await.unwrap();
    let before = l.sim.controller.checkpoint().unwrap();
    sqlx::query("UPDATE admissions SET fence=fence+1")
        .execute(&l.b.pool)
        .await
        .unwrap();
    let result = l.sim.reconcile_stopped(&l.b, &i).await;
    l.denied(result, "evidence").await;
    assert_eq!(l.sim.controller.checkpoint().unwrap(), before);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM admissions")
            .fetch_one(&l.b.pool)
            .await
            .unwrap()
    );
}
