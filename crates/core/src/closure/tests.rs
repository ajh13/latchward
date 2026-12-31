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
        verb: Verb::Deploy,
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
