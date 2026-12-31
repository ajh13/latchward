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

use crate::closure::scoped::ScopedIntent;
use crate::{Binding, Intent, Obligations, Principal, Task};
fn base() -> Intent {
    let r = Inventory {
        name: "fixture".into(),
        provider_id: "1".into(),
        generation: 1,
    };
    Intent::new(
        Task {
            principal: Principal {
                workload: "agent".into(),
                task: "task".into(),
                sender: hash(&1).unwrap(),
                tier: Tier::Enrolled,
                delegation: vec![],
            },
            grant: "grant".into(),
            grant_version: 1,
            policy_version: 2,
            epoch: 3,
            target: r.clone(),
            verb: Verb::Issues,
            expires: 20,
            budget: 1,
        },
        Operation::Issues { repository: r },
        Binding {
            executor_version: "fixture".into(),
            obligations: Obligations {
                backup: false,
                rehearsal: false,
                soak_seconds: 0,
                health_checks: 0,
            },
            expires: 15,
            nonce: hash(&2).unwrap(),
            idempotency: hash(&3).unwrap(),
        },
    )
    .unwrap()
}
fn scoped(c: &Catalog) -> ScopedIntent {
    let i = base();
    ScopedIntent::resolve(
        i.task().clone(),
        i.operation().clone(),
        i.binding().clone(),
        c,
        Some(&program()),
    )
    .unwrap()
}

#[test]
fn scoped_intent_keeps_the_highest_lane_and_separates_legacy_consent() {
    let old = base();
    let new = scoped(&build(&program(), 0));
    assert_eq!(old.lane(), Lane::Green);
    assert_eq!(new.lane(), Lane::Red);
    assert_eq!(new.lane(), new.envelope().graph().lane());
    assert_ne!(old.digest().unwrap(), new.digest().unwrap());
    assert_ne!(old.plan_hash(), new.plan_hash());
    let wire = serde_json::to_value(&new).unwrap();
    assert_eq!(wire["schema"], 2);
    for field in ["task", "operation", "binding"] {
        assert_eq!(wire[field], serde_json::to_value(&old).unwrap()[field]);
    }
    assert_eq!(hash(&wire).unwrap(), new.digest().unwrap());
}
#[test]
fn permit_bindings_reject_missing_duplicate_mixed_and_expired() {
    let p = program();
    let i = scoped(&build(&p, 0));
    let other = scoped(&customized(&p, 0, |rows| {
        rows[2].1.evidence = hash(&"revised").unwrap()
    }));
    assert_eq!(i.lane(), other.lane());
    assert_ne!(i.plan_hash(), other.plan_hash());
    let mut all = i.permits().unwrap();
    assert_eq!(all.len(), 4);
    assert!(i.verify_set(&all, 14).is_ok());
    assert!(i.verify_set(&all, 15).is_err());
    assert!(i.verify_set(&all[1..], 14).is_err());
    let other_set = other.permits().unwrap();
    for index in 0..all.len() {
        let mut copy = all.clone();
        copy[index] = other_set[index].clone();
        assert!(i.verify_set(&copy, 14).is_err());
    }
    all[1] = all[0].clone();
    assert!(i.verify_set(&all, 14).is_err());
}
#[test]
fn repeated_destination_keeps_every_input_in_one_permit() {
    let c = customized(&program(), 1, |rows| {
        let second = Visit {
            input: hash(&"another").unwrap(),
            ..rows[1].0.clone()
        };
        let links = rows[4].1.outbound.as_mut().unwrap();
        links.retain(|link| link.to.resource.kind != Kind::Identity);
        links.insert(Link {
            to: second.clone(),
            flow: Flow::Dependency,
            ..edge(4)
        });
        rows[3].0 = second;
    });
    let i = scoped(&c);
    assert_eq!(i.envelope().graph().operations().count(), 5);
    let set = i.permits().unwrap();
    assert_eq!(set.len(), 4);
    assert!(set.iter().any(|b| b.arguments().len() == 2));
}

#[test]
fn unchanged_graph_cannot_reuse_authority_after_task_or_stop_drift() {
    let p = program();
    let c = build(&p, 0);
    let old = scoped(&c);
    let original = old.permits().unwrap();
    let change = |edit: fn(&mut Task, &mut Binding)| {
        let mut task = old.task().clone();
        let mut binding = old.binding().clone();
        edit(&mut task, &mut binding);
        let other =
            ScopedIntent::resolve(task, old.operation().clone(), binding, &c, Some(&p)).unwrap();
        assert_eq!(old.plan_hash(), other.plan_hash());
        assert_ne!(old.digest().unwrap(), other.digest().unwrap());
        assert!(other.verify_set(&original, 10).is_err());
    };
    change(|t, _| t.epoch += 1);
    change(|t, _| t.grant_version += 1);
    change(|t, _| t.policy_version += 1);
    change(|t, _| t.principal.sender = hash(&"different").unwrap());
    change(|t, _| t.principal.task.push('2'));
    change(|t, _| t.principal.workload.push('2'));
    change(|_, b| b.expires -= 1);
    change(|_, b| b.nonce = hash(&"again").unwrap());
    change(|_, b| b.obligations.rehearsal = true);
}
