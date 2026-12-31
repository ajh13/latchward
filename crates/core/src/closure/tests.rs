// Fixture construction and unexpected graph variants fail the test immediately.
#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use crate::Effect;
use crate::hash;

fn key(n: u32) -> Visit {
    Visit {
        resource: Resource {
            provider: "fixture".into(),
            kind: Kind::Service,
            id: n.to_string(),
            generation: 1,
        },
        action: Action::Operation(Verb::Deploy),
        input: hash(&n).unwrap(),
    }
}
fn fact() -> Rules {
    Rules {
        sensitivity: Sensitivity::Ordinary,
        harm: Harm::None,
        effects: [Effect::Image].into(),
        evidence: Digest::of(b"reviewed"),
        outbound: Some(BTreeSet::new()),
    }
}
fn edge(n: u32) -> Link {
    Link {
        to: key(n),
        flow: Flow::Data(DataFlow::Derivative),
        condition: Digest::of(b"always"),
        evidence: hash(&n).unwrap(),
        delay_seconds: 0,
        total: NonZeroU32::new(1),
    }
}
fn graph(rows: Vec<(u32, Rules)>) -> Resolution {
    let table: BTreeMap<_, _> = rows.into_iter().map(|(n, r)| (key(n), r)).collect();
    resolve(key(0), Tier::Enrolled, |k| table.get(k).cloned()).unwrap()
}
fn complete(result: Resolution) -> Graph {
    let Resolution::Complete(g) = result else {
        panic!("missing graph")
    };
    g
}
fn unmodeled(result: Resolution, reason: Unmodeled) {
    assert_eq!(result.lane(), Lane::Red);
    assert!(matches!(result,Resolution::Unmodeled(r) if r==reason));
}
fn row(n: u32, to: impl IntoIterator<Item = u32>) -> (u32, Rules) {
    (
        n,
        Rules {
            outbound: Some(to.into_iter().map(edge).collect()),
            ..fact()
        },
    )
}
#[test]
fn diamond_keeps_both_causes() {
    let mut rows = vec![row(0, [1, 2]), row(1, [3]), row(2, [3]), row(3, [])];
    rows[2].1.sensitivity = Sensitivity::Protected;
    let g = complete(graph(rows));
    assert_eq!(g.nodes().len(), 4);
    assert_eq!(
        g.nodes()
            .iter()
            .filter(|v| v.rules.outbound.as_ref().unwrap().contains(&edge(3)))
            .count(),
        2
    );
    assert_eq!(
        g.nodes().iter().find(|v| v.key == key(3)).unwrap().floor,
        Lane::Yellow
    );
}
#[test]
fn harm_floor_survives_transform() {
    let mut rows = vec![row(0, [1]), row(1, [2]), row(2, [1, 3]), row(3, [])];
    rows[2].1.harm = Harm::Irreversible;
    let g = complete(graph(rows));
    assert_eq!(g.lane(), Lane::Red);
    for n in g.nodes().iter().filter(|n| n.key != key(0)) {
        assert_eq!(n.floor, Lane::Red);
    }
}
#[test]
fn unknown_outbound_or_unbounded_cycle_returns_no_graph() {
    let mut r = fact();
    r.outbound = None;
    unmodeled(graph(vec![(0, r)]), Unmodeled::MissingRules);
    let mut link = edge(0);
    link.flow = Flow::Control(ControlFlow::Retry);
    link.total = None;
    unmodeled(
        graph(vec![(
            0,
            Rules {
                outbound: Some([link].into()),
                ..fact()
            },
        )]),
        Unmodeled::Unbounded,
    );
    assert!(resolve(key(0), Tier::Enrolled, |_| None).is_err());
}
#[test]
fn count_raw_nodes_and_parallel_edges_before_condensing() {
    let cycle = |n: u32| graph((0..n).map(|i| row(i, [(i + 1) % n])).collect());
    assert_eq!(complete(cycle(64)).nodes().len(), 64);
    unmodeled(cycle(65), Unmodeled::Visits);
    let parallel = |n: u32| {
        graph(vec![(
            0,
            Rules {
                outbound: Some(
                    (0..n)
                        .map(|i| Link {
                            condition: hash(&i).unwrap(),
                            ..edge(0)
                        })
                        .collect(),
                ),
                ..fact()
            },
        )])
    };
    assert_eq!(
        complete(parallel(256)).nodes()[0]
            .rules
            .outbound
            .as_ref()
            .unwrap()
            .len(),
        256
    );
    unmodeled(parallel(257), Unmodeled::Edges);
}
#[test]
fn longest_path_in_components_beats_shortcut() {
    let chain = |n: u32| {
        let mut rows = vec![row(0, [1, n]), row(n, [])];
        rows.extend((1..n).map(|i| row(i, [i + 1])));
        graph(rows)
    };
    assert_eq!(complete(chain(8)).nodes().len(), 9);
    unmodeled(chain(9), Unmodeled::Depth);
}
#[test]
fn closure_order_is_stable() {
    let mut rows = vec![row(0, [1, 2]), row(1, [2]), row(2, [])];
    let original = hash(&complete(graph(rows.clone()))).unwrap();
    rows.reverse();
    rows[2] = row(0, [2, 1, 2]);
    assert_eq!(original, hash(&complete(graph(rows.clone()))).unwrap());
    rows[0].1.evidence = Digest::of(b"changed");
    assert_ne!(original, hash(&complete(graph(rows))).unwrap());
}

#[test]
fn reachable_floor_is_monotone() {
    for tier in [Tier::Enrolled, Tier::Restricted] {
        for harm in [Harm::None, Harm::Disruption, Harm::Destructive] {
            let root = Rules { harm, ..fact() };
            let baseline = resolve(key(0), tier, |_| Some(root.clone())).unwrap();
            for (sensitivity, floor) in [
                (Sensitivity::Ordinary, Lane::Green),
                (Sensitivity::Protected, Lane::Yellow),
                (Sensitivity::ControlPlane, Lane::Red),
            ] {
                let extended = resolve(key(0), tier, |k| {
                    Some(if k == &key(0) {
                        Rules {
                            outbound: Some([edge(1)].into()),
                            ..root.clone()
                        }
                    } else {
                        Rules {
                            sensitivity,
                            ..fact()
                        }
                    })
                })
                .unwrap();
                assert_eq!(complete(extended).lane(), baseline.lane().max(floor));
            }
        }
    }
}

#[test]
fn incompatible_generations_cannot_share_a_snapshot() {
    let mut alias = edge(0);
    alias.to.resource.generation = 2;
    let root = Rules {
        outbound: Some([alias].into()),
        ..fact()
    };
    assert!(matches!(
        resolve(key(0), Tier::Enrolled, |_| Some(root.clone())),
        Err(Error::Scope)
    ));
}

use super::catalog::{Alias, Catalog};
// Resolving a name must preserve the caller's exact argument digest.
fn via(from: u32, to: u32) -> Visit {
    Visit {
        resource: key(from).resource,
        ..key(to)
    }
}
fn alias(from: u32, to: u32) -> Alias {
    Alias {
        from: key(from).resource,
        to: key(to).resource,
        sensitivity: Sensitivity::Ordinary,
        evidence: hash(&(from, to)).unwrap(),
    }
}
fn catalog(rows: Vec<(u32, Rules)>, aliases: Vec<Alias>) -> Result<Catalog, Error> {
    Catalog::new(
        Digest::of(b"fixture"),
        1,
        rows.into_iter().map(|(i, r)| (key(i), r)).collect(),
        aliases,
    )
}

#[test]
fn controller_alias_requires_self_deploy() {
    let mut controller = key(2);
    controller.resource.kind = Kind::Controller;
    controller.input = key(1).input;
    let mut mapping = alias(1, 2);
    mapping.to = controller.resource.clone();
    let root = row(0, [1]).1;
    let rules = Rules {
        sensitivity: Sensitivity::ControlPlane,
        ..fact()
    };
    let c = Catalog::new(
        Digest::of(b"fixture"),
        1,
        vec![(key(0), root), (controller.clone(), rules)],
        vec![mapping],
    )
    .unwrap();
    let g = complete(c.resolve(key(0), Tier::Enrolled).unwrap());
    assert!(g.requires_self_deploy());
    assert_eq!(g.lane(), Lane::Red);
    assert_eq!(g.operations().count(), 2);
    assert!(g.operations().any(|n| n.key == controller));
}
#[test]
fn conflicting_aliases_and_dangling_references_fail_closed() {
    for mappings in [
        vec![alias(1, 0), alias(1, 2)],
        vec![alias(1, 2), alias(2, 1)],
        vec![alias(1, 3)],
        vec![alias(0, 2)],
    ] {
        assert!(catalog(vec![row(0, []), row(2, [])], mappings).is_err());
    }
    assert!(catalog(vec![row(0, [1])], vec![]).is_err());
    assert!(catalog(vec![row(0, []), row(0, [0])], vec![]).is_err());
    let mut stale = alias(1, 0);
    stale.to.generation = 2;
    assert!(catalog(vec![row(0, [])], vec![stale]).is_err());
}
#[test]
fn alias_depth_and_edges_share_the_graph_budget() {
    let path = |n: u32| {
        catalog(vec![row(n, [])], (0..n).map(|i| alias(i, i + 1)).collect())
            .unwrap()
            .resolve(via(0, n), Tier::Enrolled)
            .unwrap()
    };
    assert_eq!(complete(path(8)).operations().count(), 1);
    unmodeled(path(9), Unmodeled::Depth);
    let mut leaf = fact();
    leaf.outbound = Some(
        (0..256)
            .map(|i| Link {
                condition: hash(&i).unwrap(),
                ..edge(1)
            })
            .collect(),
    );
    let c = catalog(vec![(1, leaf)], vec![alias(0, 1)]).unwrap();
    unmodeled(
        c.resolve(via(0, 1), Tier::Enrolled).unwrap(),
        Unmodeled::Edges,
    );
}
#[test]
fn alias_floor_and_evidence_survive_canonicalization() {
    let mut a = alias(0, 1);
    a.sensitivity = Sensitivity::Protected;
    let make = |a| catalog(vec![row(2, [])], vec![a, alias(1, 2)]).unwrap();
    let c = make(a.clone());
    let g = complete(c.resolve(via(0, 2), Tier::Enrolled).unwrap());
    assert_eq!(g.operations().next().unwrap().floor, Lane::Yellow);
    let other = catalog(vec![row(2, [])], vec![alias(1, 2), a.clone()]).unwrap();
    assert_eq!(c.digest(), other.digest());
    a.evidence = hash(&"remapped").unwrap();
    assert_ne!(make(a).digest(), c.digest());
    let mut different = key(0);
    different.input = hash(&"other").unwrap();
    assert!(c.resolve(different, Tier::Enrolled).is_err());
}

#[test]
fn forged_alias_edges_and_empty_permissions_cannot_hide_a_write() {
    let mut forged = edge(1);
    forged.flow = Flow::Alias;
    let bad = Rules {
        outbound: Some([forged].into()),
        ..fact()
    };
    assert!(catalog(vec![(0, bad), row(1, [])], vec![]).is_err());
    let empty = Rules {
        effects: Effects::new(),
        ..fact()
    };
    assert!(catalog(vec![(0, empty)], vec![]).is_err());
    let mut controller = key(0);
    controller.resource.kind = Kind::Controller;
    assert!(
        Catalog::new(
            Digest::of(b"fixture"),
            1,
            vec![(controller, fact())],
            vec![]
        )
        .is_err()
    );
}
#[test]
fn control_plane_alias_cannot_shed_self_deploy_on_an_ordinary_destination() {
    let mut mapping = alias(0, 1);
    mapping.sensitivity = Sensitivity::ControlPlane;
    let c = catalog(vec![row(1, [])], vec![mapping]).unwrap();
    let g = complete(c.resolve(via(0, 1), Tier::Enrolled).unwrap());
    assert!(g.requires_self_deploy());
}

#[test]
fn dependency_alias_cannot_substitute_content_or_access_kind() {
    for (from, to) in [
        (Kind::Mount, Kind::Service),
        (Kind::Artifact, Kind::Artifact),
    ] {
        let mut mapping = alias(0, 1);
        mapping.from.kind = from;
        mapping.to.kind = to;
        let end = Visit {
            resource: mapping.to.clone(),
            action: Action::Dependency,
            input: key(1).input,
        };
        let rules = Rules {
            effects: [Effect::Read].into(),
            ..fact()
        };
        assert!(
            Catalog::new(
                hash(&"publisher").unwrap(),
                1,
                vec![(end, rules)],
                vec![mapping]
            )
            .is_err()
        );
    }
}

#[test]
fn environment_floor_returns_through_membership_alias() {
    let mut a = alias(1, 2);
    a.from.kind = Kind::Environment;
    a.to.kind = Kind::Environment;
    let environment = Visit {
        action: Action::Dependency,
        resource: a.to.clone(),
        input: key(2).input,
    };
    let member = Link {
        to: Visit {
            resource: a.from.clone(),
            ..environment.clone()
        },
        flow: Flow::Member,
        ..edge(1)
    };
    let root = Rules {
        outbound: Some([member].into()),
        ..fact()
    };
    let target = Rules {
        effects: [Effect::Read].into(),
        sensitivity: Sensitivity::Protected,
        ..fact()
    };
    let c = Catalog::new(
        hash(&"publisher").unwrap(),
        1,
        vec![(key(0), root), (environment, target)],
        vec![a],
    )
    .unwrap();
    let g = complete(c.resolve(key(0), Tier::Enrolled).unwrap());
    assert_eq!(
        g.nodes().iter().find(|n| n.key == key(0)).unwrap().floor,
        Lane::Yellow
    );
}

mod envelope;
