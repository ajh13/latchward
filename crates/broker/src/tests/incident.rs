use super::*;

// Reconstruct from an independent database after dropping access to the original.
#[tokio::test]
async fn compromised_agent() {
    let (f, p, _) = enrolled().await;
    let h =
        f.b.issue(
            &p,
            Scope {
                budget: 2,
                ..scope(&repo())
            },
        )
        .await
        .unwrap();
    let forwarded = Handle::parse(&h.wire()).unwrap();
    let b = Arc::new(f.b);
    let git = Arc::new(Github::default());
    let c = Arc::new(Channel::new(b.clone(), p.clone(), h, repo(), git.clone()));
    assert_eq!(issue_call(&c, "repo").await["numbers"], json!([41, 53]));
    let attempted=rpc(&c,"tools/call",json!({"name":"pull_request.create","arguments":{"repo":"repo","head":"fix","base":"main","title":"untrusted-title","key":"attempt"}})).await;
    assert_eq!(attempted["structuredContent"]["status"], "NotGranted");
    let snap = rollout::snapshot();
    let simulated =
        deployment::Simulation::new(&b, snap.clone(), &f.dir.path().join("executor.db"))
            .await
            .unwrap();
    refused(
        &b,
        b.authenticate(&p, &forwarded, Verb::Deploy, &snap.service)
            .await,
        Decision::NotGranted,
    )
    .await;
    b.revoke("worker-g").await.unwrap();
    refused(
        &b,
        b.authenticate(&p, &forwarded, Verb::Issues, &repo()).await,
        Decision::Revoked,
    )
    .await;
    assert_eq!(git.calls(), Some(1));
    assert_eq!(simulated.controller.executions(), 0);
    let copy = f.dir.path().join("independent");
    b.export(&copy).await.unwrap();
    b.pool.close().await;
    let log = inspect(&copy).await.unwrap();
    let grant = hash(&"worker-g").unwrap().hex();
    let events: Vec<_> = log.iter().filter(|v| v["grant"] == grant).collect();
    let released = events.iter().find(|v| v["kind"] == "release").unwrap();
    assert_eq!(released["records"], 2);
    for verb in ["Pull", "Deploy"] {
        assert!(events.iter().any(|v| v["verb"] == verb
            && v["result"] == "NotGranted"
            && v["task"] == released["task"]));
    }
    assert!(events.iter().any(|v| v["kind"] == "revoke"));
    assert!(
        events
            .iter()
            .any(|v| v["result"] == "Revoked" && v["verb"] == "Issues")
    );
    assert_eq!(log.last().unwrap()["kind"], "export");
    assert_eq!(
        events
            .iter()
            .filter(|v| v["kind"] == "admission" && v["result"] == "Allow")
            .count(),
        1
    );
    let text = format!("{log:?}");
    assert!(
        !text.contains("untrusted-title")
            && !text.contains("untrusted-sentinel")
            && !text.contains(&*forwarded.wire())
    );
}

#[test]
fn bounded_parser_fuzz() {
    let seeds:&[&[u8]]=&[br#"{"verb":"issue.list","repo":"repo"}"#,br#"{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"issue.list","arguments":{"repo":"repo","key":"1"}}}"#,
        br#"{"verb":"pull_request.create","repo":"repo","head":"fix","base":"main","title":"example"}"#,
        br#"{"verb":"issue.list","repo":"a","repo":"b"}"#,b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",b"",b"\xff\x80\0",b"[[[["];
    let mut state = 13u32;
    for n in 0..16384 {
        let mut bytes = seeds[n % seeds.len()].to_vec();
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        let idx = (state as usize) % (bytes.len() + 1);
        match n / 8 % 5 {
            0 => bytes.insert(idx, (state >> 24) as u8),
            1 => bytes.truncate(idx),
            2 => bytes.extend_from_slice(&state.to_le_bytes()),
            3 if idx < bytes.len() => bytes[idx] ^= (state >> 16) as u8,
            _ => bytes.extend_from_within(0..idx),
        }
        let _ = latchward_mcp::valid_frame(&bytes);
        if let Ok(text) = std::str::from_utf8(&bytes)
            && let Ok(h) = Handle::parse(text)
        {
            assert_eq!(h.wire().as_str(), text)
        }
        if let Ok(req) = serde_json::from_slice::<Request>(&bytes) {
            let output = canonical(&req).unwrap();
            let round: Request = serde_json::from_slice(&output).unwrap();
            assert_eq!(canonical(&round).unwrap(), output);
        }
    }
    assert!(!latchward_mcp::valid_frame(&[b' '; 8193]));
}
