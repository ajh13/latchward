// Unexpected resolution variants fail these fixture assertions immediately.
#![allow(clippy::panic)]
use super::*;
use latchward_core::closure::{catalog::Catalog, seed::Seed, *};
use std::collections::BTreeSet;

fn check(
    op: &Operation,
    omit: Option<Kind>,
    harm: Harm,
    replace: Option<Effects>,
) -> Result<Resolution, Error> {
    let seed = Seed::derive(op)?;
    let mut rows = vec![];
    let mut links = BTreeSet::new();
    for dep in seed.dependencies() {
        if Some(dep.kind()) == omit {
            continue;
        }
        let link = dep.link(1, hash(&"planner")?)?;
        rows.push((
            link.to.clone(),
            Rules {
                effects: dep.effects(),
                sensitivity: if dep.kind() == Kind::Environment {
                    Sensitivity::Protected
                } else {
                    Sensitivity::Ordinary
                },
                harm: Harm::None,
                evidence: hash(&"inventory")?,
                outbound: Some(BTreeSet::new()),
            },
        ));
        links.insert(link);
    }
    rows.push((
        seed.root().clone(),
        Rules {
            effects: replace.unwrap_or_else(|| op.resolve().2),
            sensitivity: Sensitivity::Ordinary,
            harm,
            evidence: hash(&"diff")?,
            outbound: Some(links),
        },
    ));
    let c = Catalog::new(hash(&"maintainer")?, 1, rows, vec![])?;
    seed.resolve(&c, Tier::Enrolled)
}

#[test]
fn unchanged_privileges_and_rollback_inputs_are_mandatory() {
    let i = example(1);
    let op = i.operation();
    assert_eq!(op.resolve().2, [Effect::Image].into());
    for kind in [
        Kind::Repository,
        Kind::Environment,
        Kind::Artifact,
        Kind::Configuration,
        Kind::Mount,
        Kind::SecretReference,
        Kind::Data,
        Kind::Port,
        Kind::Route,
    ] {
        assert!(matches!(
            check(op, Some(kind), Harm::Disruption, None),
            Err(Error::Scope)
        ));
    }
    let Resolution::Complete(g) = check(op, None, Harm::Disruption, None).unwrap() else {
        panic!("expected complete fixture")
    };
    assert_eq!(
        g.operations()
            .filter(|n| n.key.resource.kind == Kind::Artifact)
            .count(),
        2
    );
    assert_eq!(g.lane(), Lane::Red);
}
#[test]
fn root_diff_and_disruption_cannot_be_downgraded() {
    let i = example(2);
    let op = i.operation();
    assert!(check(op, None, Harm::None, None).is_err());
    assert!(check(op, None, Harm::Disruption, Some([Effect::Read].into())).is_err());
    let mut changed = op.clone();
    if let Operation::Deploy(p) = &mut changed {
        p.desired.config.mounts.insert("another".into());
    }
    assert!(Seed::derive(op).unwrap().root() != Seed::derive(&changed).unwrap().root());
    assert!(
        check(
            &changed,
            None,
            Harm::Disruption,
            Some([Effect::Image].into())
        )
        .is_err()
    );
}
#[test]
fn protected_environment_raises_the_root_floor() {
    let mut op = example(3).operation().clone();
    if let Operation::Deploy(p) = &mut op {
        p.interruption_seconds = 0;
        p.desired.config.mounts.clear();
        p.desired.config.ports.clear();
        p.desired.config.routes.clear();
        p.desired.config.secrets.clear();
        p.desired.data.volumes.clear();
        p.previous.config = p.desired.config.clone();
        p.previous.data = p.desired.data.clone();
    }
    let Resolution::Complete(g) = check(&op, None, Harm::None, None).unwrap() else {
        panic!("expected complete fixture")
    };
    assert_eq!(
        g.operations().find(|n| &n.key == g.root()).unwrap().floor,
        Lane::Yellow
    );
}
#[test]
fn agent_cannot_supply_graph() {
    for field in [
        "graph",
        "catalog",
        "dependency",
        "harm",
        "sensitivity",
        "alias",
        "permits",
    ] {
        let mut v = serde_json::json!({"verb":"issue.list","repo":"repo1"});
        v[field] = serde_json::json!([]);
        assert!(serde_json::from_value::<Request>(v).is_err());
    }
}
