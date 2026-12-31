use super::*;
use crate::closure::{
    envelope::{Block, Choice, Envelope},
    seed::Seed,
};
use crate::{Inventory, Operation};

fn root() -> Seed {
    Seed::derive(&Operation::Issues {
        repository: Inventory {
            name: "fixture".into(),
            provider_id: "1".into(),
            generation: 1,
        },
    })
    .unwrap()
}
fn dependency(kind: Kind, n: u32) -> Visit {
    let mut visit = key(n);
    visit.resource.kind = kind;
    visit.action = Action::Dependency;
    visit
}
fn read() -> Rules {
    Rules {
        effects: [Effect::Read].into(),
        ..fact()
    }
}
fn program() -> Choice {
    Choice::new(
        dependency(Kind::Configuration, 1),
        [dependency(Kind::Identity, 2), dependency(Kind::Identity, 3)],
    )
    .unwrap()
}
fn build(p: &Choice, extra: u32) -> Catalog {
    customized(p, extra, |_| {})
}
fn customized(p: &Choice, extra: u32, edit: impl FnOnce(&mut [(Visit, Rules)])) -> Catalog {
    let mut links = BTreeSet::from([Link {
        to: p.source().clone(),
        flow: Flow::Dependency,
        ..edge(1)
    }]);
    let mut rows = vec![(
        p.source().clone(),
        Rules {
            evidence: p.evidence().unwrap(),
            outbound: None,
            ..read()
        },
    )];
    for branch in [false, true] {
        rows.push((p.select(branch).clone(), read()));
    }
    for n in 0..extra {
        let to = dependency(Kind::Identity, n + 4);
        rows.push((to.clone(), read()));
        links.insert(Link {
            to,
            flow: Flow::Dependency,
            ..edge(n + 4)
        });
    }
    rows.push((
        root().root().clone(),
        Rules {
            outbound: Some(links),
            ..read()
        },
    ));
    edit(&mut rows);
    Catalog::new(hash(&1).unwrap(), 1, rows, vec![]).unwrap()
}
#[test]
fn unmodeled_requires_bounded_red() {
    let p = program();
    let c = build(&p, 0);
    assert!(matches!(
        Envelope::resolve(&root(), Tier::Enrolled, &c, None),
        Err(Block::Unmodeled(Unmodeled::MissingRules))
    ));
    let e = Envelope::resolve(&root(), Tier::Enrolled, &c, Some(&p)).unwrap();
    assert_eq!(e.lane(), Lane::Red);
    assert_eq!(e.graph().lane(), Lane::Red);
    assert!(matches!(e.unmodeled(), Some(Unmodeled::MissingRules)));
    assert_eq!(e.graph().operations().count(), 4);
    for b in [false, true] {
        assert!(e.graph().operations().any(|n| n.key == *p.select(b)));
    }
}
#[test]
fn dynamic_proof_binds_even_the_unchosen_recipient() {
    let p = program();
    let c = build(&p, 0);
    let mut other = p.select(true).clone();
    other.resource.generation += 1;
    let substituted = Choice::new(p.source().clone(), [p.select(false).clone(), other]).unwrap();
    assert!(Envelope::resolve(&root(), Tier::Enrolled, &c, Some(&substituted)).is_err());
    let e = Envelope::resolve(&root(), Tier::Enrolled, &c, Some(&p)).unwrap();
    let changed = Envelope::resolve(
        &root(),
        Tier::Enrolled,
        &build(&substituted, 0),
        Some(&substituted),
    )
    .unwrap();
    assert_ne!(hash(&e).unwrap(), hash(&changed).unwrap());
}
#[test]
fn review_refuses_nine_distinct_permits_without_truncation() {
    let p = program();
    let eight = Envelope::resolve(&root(), Tier::Enrolled, &build(&p, 4), Some(&p)).unwrap();
    assert_eq!(eight.graph().operations().count(), 8);
    assert!(matches!(
        Envelope::resolve(&root(), Tier::Enrolled, &build(&p, 5), Some(&p)),
        Err(Block::PermitLimit)
    ));
}

#[test]
fn one_branch_proof_cannot_repair_another_unknown() {
    let p = program();
    let c = customized(&p, 1, |rows| rows[3].1.outbound = None);
    assert!(matches!(
        Envelope::resolve(&root(), Tier::Enrolled, &c, Some(&p)),
        Err(Block::Unmodeled(Unmodeled::MissingRules))
    ));
    let c = customized(&p, 0, |rows| {
        rows[2].1.outbound = Some(
            [Link {
                to: p.source().clone(),
                ..edge(1)
            }]
            .into(),
        )
    });
    assert!(matches!(
        Envelope::resolve(&root(), Tier::Enrolled, &c, Some(&p)),
        Err(Block::Invalid(_))
    ));
    let c = customized(&p, 0, |rows| {
        rows[0].1.evidence = hash(&"unrecognized").unwrap()
    });
    assert!(matches!(
        Envelope::resolve(&root(), Tier::Enrolled, &c, Some(&p)),
        Err(Block::Invalid(_))
    ));
}
