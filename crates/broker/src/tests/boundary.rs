use super::*;
use latchward_mcp::valid_frame;
use proptest::{prelude::*, test_runner::RngSeed};

#[tokio::test]
async fn malformed_envelopes_are_denied_before_tool_selection() {
    let (f, p, h) = enrolled().await;
    let b = Arc::new(f.b);
    let git = Arc::new(Github::default());
    let c = Arc::new(Channel::new(b.clone(), p, h, repo(), git.clone()));
    for body in [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"issue.list","arguments":{"repo":"repo","r\u0065po":"extra","key":"x"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"lane":"green"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","approval":true}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"issue.list","arguments":{"repo":"repo","key":"x","head":null}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"a","name":"b","version":"1"}}}"#,
    ] {
        let req = Http::post("/mcp")
            .header("host", "gateway.test")
            .body(Body::from(body))
            .unwrap();
        let res = latchward_mcp::router(c.clone()).oneshot(req).await.unwrap();
        assert_eq!(res.status(), 403);
        let log = b.timeline().await.unwrap();
        let event = log.last().unwrap();
        assert_eq!(event["kind"], "frame");
        assert_eq!(event["result"], "Denied");
        assert_eq!(event["version"], 1);
        assert_eq!(event["policy"], 2);
    }
    assert_eq!(git.calls(), Some(0));
}

#[test]
fn minimal_handshake_and_listing_survive_the_guard() {
    for body in [
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    ] {
        assert!(valid_frame(body.as_bytes()));
    }
}

proptest! {
    #![proptest_config(ProptestConfig{rng_seed:RngSeed::Fixed(21),failure_persistence:None,cases:48,..Default::default()})]
    #[test]
    fn wire_input_cannot_supply_policy_facts(repo in "[a-z]{1,12}", extra in "[a-z]{1,10}") {
        let original = format!(r#"{{"verb":"issue.list","repo":"{repo}"}}"#);
        let swapped = format!(r#"{{"repo":"{repo}","verb":"issue.list"}}"#);
        let a: Request = serde_json::from_str(&original).unwrap();
        let b: Request = serde_json::from_str(&swapped).unwrap();
        prop_assert_eq!(canonical(&a).unwrap(), canonical(&b).unwrap());
        prop_assert_eq!(hash(&a).unwrap(), hash(&b).unwrap());
        for key in ["repo", r"r\u0065po", "verb", "principal", "lane", "effects", "plan", "standing", "approval", &extra] {
            let raw = format!(r#"{{"verb":"issue.list","repo":"{repo}","{key}":"other"}}"#);
            prop_assert!(serde_json::from_str::<Request>(&raw).is_err());
            let frame = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"issue.list","arguments":{{"repo":"{repo}","key":"x","{key}":"other"}}}}}}"#);
            prop_assert!(!valid_frame(frame.as_bytes()));
        }
    }

    #[test]
    fn cedar_forbid_overrides_standing_on_resolved_generation(generation in 1u32..=100000, standing in any::<bool>()) {
        let mut t = task();
        t.target.generation = generation;
        let policy = Policy::load(2, &format!("{PERMIT} forbid(principal, action, resource) when {{ context.generation == {generation} }};")).unwrap();
        prop_assert_eq!(policy.evaluate(&read(t.clone(),1),standing), Decision::Denied);
        t.target.generation += 1;
        prop_assert_eq!(policy.evaluate(&read(t,2),standing), if standing { Decision::Allow } else { Decision::Pending });
    }
}

#[tokio::test]
async fn failed_intent_or_admission_append_prevents_provider_access() {
    for trigger in [
        "CREATE TRIGGER offline BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='intent' BEGIN SELECT RAISE(ABORT,'offline'); END;",
        "CREATE TRIGGER offline BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.kind')='admission' BEGIN SELECT RAISE(ABORT,'offline'); END;",
    ] {
        let (f, p, h) = enrolled().await;
        let b = Arc::new(f.b);
        let git = Arc::new(Github::default());
        let c = Arc::new(Channel::new(b.clone(), p, h, repo(), git.clone()));
        sqlx::raw_sql(trigger).execute(&b.pool).await.unwrap();
        let failed = issue_call(&c, "repo").await;
        assert_eq!(failed["status"], "Unavailable");
        assert_eq!(failed["numbers"], json!([]));
        assert_eq!(git.calls(), Some(0));
        let events = b.timeline().await.unwrap();
        assert_eq!(events.last().unwrap()["kind"], "authenticate");
        assert!(!events.iter().any(|e| e["kind"] == "release"));
        sqlx::query("DROP TRIGGER offline")
            .execute(&b.pool)
            .await
            .unwrap();
        assert_eq!(issue_call(&c, "repo").await["status"], "Confirmed");
    }
}

#[tokio::test]
async fn changed_pr_head_cannot_spend_exact_approval() {
    let (f, s, first) = pull_setup().await;
    let b = Arc::new(f.b);
    approve(b.clone(), &first).await;
    let mut op = first.operation().clone();
    if let Operation::Pull { source, .. } = &mut op {
        source.pr_head = "c".repeat(40);
    }
    let other = Intent::new(s.task().clone(), op, first.binding().clone()).unwrap();
    assert_ne!(first.digest().unwrap(), other.digest().unwrap());
    assert_eq!(
        b.dispatch(&s, &other).await.unwrap(),
        (Decision::Pending, None)
    );
    let events = b.timeline().await.unwrap();
    let event = events.last().unwrap();
    assert_eq!(event["result"], "Pending");
    assert_eq!(event["intent"], other.digest().unwrap().hex());
    assert_eq!(b.dispatch(&s, &first).await.unwrap().0, Decision::Allow);
}
