use super::{rollout::lab, *};

#[tokio::test]
async fn dispatch_requires_current_authority() {
    for (mutation, decision) in [
        ("UPDATE agents SET expires=10", Decision::Expired),
        ("UPDATE grants SET expires=10", Decision::Expired),
        ("UPDATE tasks SET expires=10", Decision::Expired),
        (
            "UPDATE inventory SET enabled=0 WHERE name='test'",
            Decision::Disabled,
        ),
        (
            "UPDATE inventory SET binding='moved' WHERE name='worker-service'",
            Decision::Stale,
        ),
        ("UPDATE rollouts SET commit_id='different'", Decision::Stale),
        ("UPDATE rollouts SET artifact='different'", Decision::Stale),
    ] {
        let mut l = lab().await;
        let intent = l.plan(1);
        let permit = l.ticket(&intent).await;
        assert!(
            sqlx::query(mutation)
                .execute(&l.b.pool)
                .await
                .unwrap()
                .rows_affected()
                > 0
        );
        let result = l.sim.execute(&l.b, &intent, &permit).await;
        refused(&l.b, result, decision).await;
        assert_eq!(l.sim.controller.executions(), 0);
        assert!(l.sim.controller.authorized().is_none());
    }
}

#[tokio::test]
async fn admission_requires_current_dependencies() {
    let l = lab().await;
    let i = l.plan(1);
    let s = &l.sim.controller.snapshot;
    for name in [&s.environment.name, &s.source.repository.name] {
        sqlx::query("UPDATE inventory SET enabled = (name != ?)")
            .bind(name)
            .execute(&l.b.pool)
            .await
            .unwrap();
        refused(
            &l.b,
            l.sim.admit(&l.b, &l.session, &i).await,
            Decision::Disabled,
        )
        .await;
    }
}
