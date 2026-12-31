use super::*;

#[tokio::test]
async fn missing_budget_or_request_binding_prevents_github_access() {
    for sql in [
        "CREATE TRIGGER offline BEFORE INSERT ON requests BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TRIGGER offline BEFORE UPDATE OF used ON tasks BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TRIGGER offline BEFORE UPDATE OF remaining ON grants BEGIN SELECT RAISE(IGNORE); END",
    ] {
        let (f, p, h) = enrolled().await;
        let b = Arc::new(f.b);
        let git = Arc::new(Github::default());
        let c = Arc::new(Channel::new(b.clone(), p, h, repo(), git.clone()));
        sqlx::query(sql).execute(&b.pool).await.unwrap();
        assert_eq!(
            issue_call(&c, "repo").await["status"],
            "Unavailable",
            "{sql}"
        );
        assert_eq!(git.calls(), Some(0));
        let counts:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM admissions),sum(used),(SELECT remaining FROM grants WHERE id='worker-g') FROM tasks").fetch_one(&b.pool).await.unwrap();
        assert_eq!(counts, (0, 0, 2));
        assert!(
            !b.timeline()
                .await
                .unwrap()
                .iter()
                .any(|e| e["kind"] == "admission" || e["kind"] == "release")
        );
        sqlx::query("DROP TRIGGER offline")
            .execute(&b.pool)
            .await
            .unwrap();
        assert_eq!(issue_call(&c, "repo").await["status"], "Confirmed");
        assert_eq!(git.calls(), Some(1));
    }
}
#[tokio::test]
async fn missing_approval_spend_cannot_reserve_or_charge() {
    let (f, s, i) = pull_setup().await;
    let b = Arc::new(f.b);
    approve(b.clone(), &i).await;
    sqlx::query("CREATE TRIGGER offline BEFORE UPDATE OF spent ON approvals BEGIN SELECT RAISE(IGNORE); END").execute(&b.pool).await.unwrap();
    let before = b.timeline().await.unwrap();
    assert!(matches!(b.dispatch(&s, &i).await, Err(Error::Storage)));
    let state:(i64,i64,bool)=sqlx::query_as("SELECT (SELECT count(*) FROM admissions),(SELECT sum(used) FROM tasks),spent FROM approvals").fetch_one(&b.pool).await.unwrap();
    assert_eq!(state, (0, 0, false));
    let after = b.timeline().await.unwrap();
    assert!(after.starts_with(&before));
    assert!(
        !after[before.len()..]
            .iter()
            .any(|e| e["kind"] == "admission")
    );
    sqlx::query("DROP TRIGGER offline")
        .execute(&b.pool)
        .await
        .unwrap();
    assert_eq!(b.dispatch(&s, &i).await.unwrap().0, Decision::Allow);
    assert_eq!(b.dispatch(&s, &i).await.unwrap().0, Decision::Replay);
    assert_eq!(
        b.timeline().await.unwrap().last().unwrap()["result"],
        "Replay"
    );
}
#[tokio::test]
async fn skipped_passkey_record_cannot_report_approval() {
    let (f, _, i) = pull_setup().await;
    let b = Arc::new(f.b);
    let digest = i.digest().unwrap().hex();
    let (r, mut key) = review(b.clone(), i);
    let opts = r.start(Action::Approve, &digest, "").await.unwrap();
    let proof = key.do_authentication(origin(), opts).unwrap();
    sqlx::query(
        "CREATE TRIGGER offline BEFORE INSERT ON approvals BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(&b.pool)
    .await
    .unwrap();
    let before = b.timeline().await.unwrap();
    assert!(matches!(
        r.finish(Action::Approve, &digest, &proof).await,
        Err(Error::Storage)
    ));
    assert_eq!(b.timeline().await.unwrap(), before);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM approvals")
            .fetch_one(&b.pool)
            .await
            .unwrap(),
        0
    );
}
#[tokio::test]
async fn skipped_task_write_never_issues_a_handle_or_claims_revocation() {
    let (f, p, h) = enrolled().await;
    let s =
        f.b.authenticate(&p, &h, Verb::Issues, &repo())
            .await
            .unwrap();
    let before = f.b.timeline().await.unwrap();
    sqlx::raw_sql(
        "CREATE TRIGGER offline BEFORE INSERT ON tasks BEGIN SELECT RAISE(IGNORE); END;
    CREATE TRIGGER skipped BEFORE UPDATE OF active ON tasks BEGIN SELECT RAISE(IGNORE); END;",
    )
    .execute(&f.b.pool)
    .await
    .unwrap();
    assert!(matches!(
        f.b.issue(&p, scope(&repo())).await,
        Err(Error::Storage)
    ));
    assert!(matches!(f.b.revoke_task(&s).await, Err(Error::Storage)));
    assert_eq!(f.b.timeline().await.unwrap(), before);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT active FROM tasks WHERE grant_id='worker-g'")
            .fetch_one(&f.b.pool)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn omitted_authority_registration_has_no_success_evidence() {
    let f = setup(PERMIT, true).await;
    let b = &f.b;
    let peer = tls_fixture::handshake().unwrap();
    let snap = rollout::snapshot();
    b.enroll_resource(&snap.service, true).await.unwrap();
    b.enroll_resource(&snap.environment, true).await.unwrap();
    let before = b.timeline().await.unwrap();
    sqlx::raw_sql("CREATE TRIGGER no_binding BEFORE INSERT ON deployment_scope BEGIN SELECT RAISE(IGNORE); END;
    CREATE TRIGGER no_agent BEFORE INSERT ON agents BEGIN SELECT RAISE(IGNORE); END;
    CREATE TRIGGER no_target BEFORE INSERT ON inventory BEGIN SELECT RAISE(IGNORE); END;
    CREATE TRIGGER no_grant BEFORE INSERT ON grants BEGIN SELECT RAISE(IGNORE); END;").execute(&b.pool).await.unwrap();
    let target = Inventory {
        name: "other".into(),
        ..repo()
    };
    for result in [
        b.bind_service(&snap).await,
        b.enroll(&peer, "new-worker", Tier::Enrolled, 200).await,
        b.enroll_resource(&target, true).await,
        b.grant(&Grant {
            id: "another".into(),
            ..grant()
        })
        .await,
    ] {
        assert!(matches!(result, Err(Error::Storage)));
    }
    assert_eq!(b.timeline().await.unwrap(), before);
}
