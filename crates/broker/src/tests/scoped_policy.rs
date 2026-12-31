use super::*;
use latchward_core::closure::Action;
use latchward_core::closure::{catalog::Catalog, scoped::ScopedIntent, seed::Seed, *};
use std::num::NonZeroU32;

fn proposal() -> ScopedIntent {
    let op = Operation::Issues { repository: repo() };
    let seed = Seed::derive(&op).unwrap();
    let mut links = std::collections::BTreeSet::new();
    let mut rows = vec![];
    for n in 1..=2 {
        let to = Visit {
            resource: Resource {
                provider: "synthetic".into(),
                kind: Kind::Data,
                id: "related".into(),
                generation: 3,
            },
            action: Action::Dependency,
            input: hash(&n).unwrap(),
        };
        links.insert(Link {
            to: to.clone(),
            condition: hash(&n).unwrap(),
            evidence: hash(&"link").unwrap(),
            flow: Flow::Data(DataFlow::Read),
            delay_seconds: 0,
            total: NonZeroU32::new(1),
        });
        rows.push((
            to,
            Rules {
                sensitivity: Sensitivity::Protected,
                harm: Harm::None,
                effects: [Effect::Data].into(),
                evidence: hash(&n).unwrap(),
                outbound: Some(Default::default()),
            },
        ));
    }
    rows.push((
        seed.root().clone(),
        Rules {
            sensitivity: Sensitivity::Ordinary,
            harm: Harm::None,
            effects: [Effect::Read].into(),
            evidence: hash(&1).unwrap(),
            outbound: Some(links),
        },
    ));
    let c = Catalog::new(hash(&"publisher").unwrap(), 7, rows, vec![]).unwrap();
    ScopedIntent::resolve(task(), op, binding(1), &c, None).unwrap()
}

async fn assessed(text: &str, expected: Decision) {
    let f = setup(PERMIT, true).await;
    let p = ScopedPolicy::load(2, text).unwrap();
    let i = proposal();
    assert_eq!(p.inspect(&f.b, &i).await.unwrap(), expected);
    let events = f.b.timeline().await.unwrap();
    let last = events.last().unwrap();
    assert_eq!(last["kind"], "scoped_policy_check");
    assert_eq!(last["result"], format!("{expected:?}"));
    assert_eq!(last["policy"], 2);
    assert_eq!(last["bundle"], p.digest().hex());
    assert_eq!(last["version"], 1);
    assert_eq!(last["intent"], i.digest().unwrap().hex());
    assert_eq!(last["catalog_version"], 7);
    assert_eq!(last["graph"], hash(i.envelope().graph()).unwrap().hex());
    assert_eq!(last["checked"], 3);
    assert!(!last.to_string().contains("related"));
    assert!(!events.iter().any(|e| e["kind"] == "admission"));
}

#[tokio::test]
async fn downstream_forbid_wins() {
    let i = proposal();
    let input = i
        .permits()
        .unwrap()
        .into_iter()
        .find(|p| p.resource().kind == Kind::Data)
        .unwrap()
        .arguments()[1]
        .input;
    let forbid = format!(
        r#"forbid(principal, action, resource) when {{
        context.input == "{}" && context.kind == "Data" &&
        context.generation == 3 && context.effects.contains("Data") &&
        context.floor == "Red" && context.lane == "Red"
    }};"#,
        input.hex()
    );
    assessed(&format!("{PERMIT} {forbid}"), Decision::Denied).await;
    // The missing permit at the root must not mask this explicit forbid.
    assessed(&forbid, Decision::Denied).await;
}
#[tokio::test]
async fn scoped_policy_needs_every_argument_and_zero_errors() {
    assessed(PERMIT, Decision::Pending).await;
    assessed(
        "permit(principal,action,resource) when { context.verb == \"Issues\" };",
        Decision::NotGranted,
    )
    .await;
    assessed(&format!("{PERMIT} forbid(principal,action,resource) when {{ context.generation + 9223372036854775805 > 0 }};"),Decision::PolicyError).await;
    assert!(
        ScopedPolicy::load(
            2,
            "permit(principal,action,resource) when {context.unknown};"
        )
        .is_err()
    );
}
#[tokio::test]
async fn scoped_diagnostic_cannot_escape_an_audit_failure() {
    let f = setup(PERMIT, true).await;
    let p = ScopedPolicy::load(2, PERMIT).unwrap();
    sqlx::raw_sql(
        "CREATE TRIGGER failed BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'offline'); END;",
    )
    .execute(&f.b.pool)
    .await
    .unwrap();
    assert!(matches!(
        p.inspect(&f.b, &proposal()).await,
        Err(Error::Storage)
    ));
    assert!(
        !f.b.timeline()
            .await
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "admission")
    );
}

#[tokio::test]
async fn legacy_policy_pin_survives_scoped_diagnostics() {
    let f = setup(PERMIT, true).await;
    let expected = hash(&(2, PERMIT, include_str!("../policy.cedarschema"))).unwrap();
    assert_eq!(f.b.policy.fingerprint, expected.hex());
    let policy = ScopedPolicy::load(3, PERMIT).unwrap();
    assert_ne!(ScopedPolicy::load(2, PERMIT).unwrap().digest(), expected);
    assert_eq!(
        policy.inspect(&f.b, &proposal()).await.unwrap(),
        Decision::Stale
    );
    let log = f.b.timeline().await.unwrap();
    let event = log.last().unwrap();
    assert_eq!(event["result"], "Stale");
    assert_eq!(event["version"], 1);
    assert_eq!(event["policy"], 3);
    assert_eq!(event["checked"], 0);
    let reopened = broker(&f.dir.path().join("state"), PERMIT, f.clock.clone()).await;
    assert_eq!(reopened.policy.fingerprint, expected.hex());
}

mod capability;
mod containment;
