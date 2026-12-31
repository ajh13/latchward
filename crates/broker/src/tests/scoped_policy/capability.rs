use super::*;
use latchward_core::closure::catalog::Alias;

fn rules(effects: Effects, links: Vec<Link>) -> Rules {
    Rules {
        sensitivity: Sensitivity::Ordinary,
        harm: Harm::None,
        effects,
        evidence: hash(&"rules").unwrap(),
        outbound: Some(links.into_iter().collect()),
    }
}
fn link(to: Visit, flow: Flow) -> Link {
    Link {
        to,
        flow,
        condition: hash(&true).unwrap(),
        evidence: hash(&"trigger").unwrap(),
        delay_seconds: 0,
        total: NonZeroU32::new(1),
    }
}
pub(super) fn publication(flow: Flow, second_write: bool) -> ScopedIntent {
    let op = Operation::Pull {
        source: Source {
            repository: repo(),
            commit: "a".repeat(40),
            pr_head: "b".repeat(40),
        },
        head: "feature".into(),
        base: "main".into(),
        title: "change".into(),
    };
    let seed = Seed::derive(&op).unwrap();
    let mut target = seed.root().clone();
    target.resource.id = "other".into();
    target.input = hash(&"secondary").unwrap();
    let workflow = Visit {
        resource: Resource {
            provider: "github".into(),
            kind: Kind::Workflow,
            id: "workflow".into(),
            generation: 1,
        },
        action: Action::Dependency,
        input: hash(&"run").unwrap(),
    };
    let mut rows = vec![];
    let mut outbound = vec![];
    if second_write {
        rows.push((target.clone(), rules([Effect::Publish].into(), vec![])));
        outbound.push(link(target, Flow::Dependency));
    }
    rows.push((workflow.clone(), rules([Effect::Read].into(), outbound)));
    rows.push((
        seed.root().clone(),
        rules([Effect::Publish].into(), vec![link(workflow, flow)]),
    ));
    let catalog = Catalog::new(hash(&"publisher").unwrap(), 7, rows, vec![]).unwrap();
    ScopedIntent::resolve(
        Task {
            verb: Verb::Pull,
            ..task()
        },
        op,
        binding(1),
        &catalog,
        None,
    )
    .unwrap()
}
async fn blocked(i: &ScopedIntent, reason: &str, policy: &str, expected: Decision) {
    let f = setup(PERMIT, true).await;
    let p = ScopedPolicy::load(2, policy).unwrap();
    assert_eq!(p.inspect(&f.b, i).await.unwrap(), expected);
    let log = f.b.timeline().await.unwrap();
    let event = log.last().unwrap();
    assert_eq!(event["kind"], "scoped_policy_check");
    assert_eq!(event["result"], format!("{expected:?}"));
    assert_eq!(event["unsupported"], reason);
    assert_eq!(event["checked"], i.envelope().graph().operations().count());
    assert_eq!(event["intent"], i.digest().unwrap().hex());
    assert_eq!(event["version"], 1);
    assert_eq!(event["policy"], 2);
    assert!(!log.iter().any(|e| e["kind"] == "admission"));
}
#[tokio::test]
async fn permissive_policy_cannot_enable_workflow_or_secondary_writes() {
    let trigger = Flow::Control(ControlFlow::Trigger);
    for (flow, write, reason) in [
        (trigger, true, "AdditionalOperation"),
        (Flow::Dependency, true, "AdditionalOperation"),
        (trigger, false, "Trigger"),
        (Flow::Data(DataFlow::Backup), false, "SecondaryDataFlow"),
    ] {
        blocked(
            &publication(flow, write),
            reason,
            PERMIT,
            Decision::Disabled,
        )
        .await;
    }
    let forbid = format!(
        r#"{PERMIT} forbid(principal,action,resource) when {{ context.destination == "other" }};"#
    );
    blocked(
        &publication(trigger, true),
        "AdditionalOperation",
        &forbid,
        Decision::Denied,
    )
    .await;
}
#[tokio::test]
async fn deploy_cannot_substitute_for_self_deploy() {
    let snap = latchward_synthetic::scenario::snapshot();
    let t = Task {
        verb: Verb::Deploy,
        target: snap.service.clone(),
        ..task()
    };
    let old = snap.plan(t.clone(), hash(&1).unwrap(), 80).unwrap();
    let seed = Seed::derive(old.operation()).unwrap();
    for aliased in [false, true] {
        let mut rows = vec![];
        let mut links = vec![];
        for dep in seed.dependencies() {
            let edge = dep.link(1, hash(&"inventory").unwrap()).unwrap();
            rows.push((edge.to.clone(), rules(dep.effects(), vec![])));
            links.push(edge);
        }
        let mut target = seed.root().clone();
        let mut aliases = vec![];
        if aliased {
            target.resource.kind = Kind::Controller;
            aliases.push(Alias {
                from: seed.root().resource.clone(),
                to: target.resource.clone(),
                sensitivity: Sensitivity::Ordinary,
                evidence: hash(&"mapping").unwrap(),
            });
        }
        let mut root = rules(old.effects().clone(), links);
        root.harm = seed.harm();
        root.sensitivity = Sensitivity::ControlPlane;
        rows.push((target, root));
        let c = Catalog::new(hash(&"publisher").unwrap(), 7, rows, aliases).unwrap();
        let i = ScopedIntent::resolve(
            t.clone(),
            old.operation().clone(),
            old.binding().clone(),
            &c,
            None,
        )
        .unwrap();
        assert_eq!(i.lane(), Lane::Red);
        blocked(&i, "SelfDeploy", PERMIT, Decision::Disabled).await;
    }
}
