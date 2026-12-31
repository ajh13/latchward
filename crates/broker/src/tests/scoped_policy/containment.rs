use super::*;
use std::collections::BTreeSet;

fn proposed(i: &ScopedIntent, p: &ScopedPolicy) -> (GrantScope, TaskScope) {
    let t = i.task();
    let rights: BTreeSet<_> = i
        .envelope()
        .graph()
        .operations()
        .map(|n| Right {
            visit: n.key.clone(),
            effects: n.rules.effects.clone(),
        })
        .collect();
    let grant = GrantScope {
        id: t.grant.clone(),
        version: t.grant_version,
        workload: t.principal.workload.clone(),
        policy: p.digest(),
        catalog: i.envelope().catalog_digest(),
        root: i.envelope().graph().root().clone(),
        expires: t.expires,
        budget: t.budget,
        rights: rights.clone(),
    };
    let scope = TaskScope {
        grant: grant.digest().unwrap(),
        task: hash(t).unwrap(),
        rights,
    };
    (grant, scope)
}

async fn inspect(
    i: &ScopedIntent,
    p: &ScopedPolicy,
    g: &GrantScope,
    t: &TaskScope,
    expected: Decision,
) {
    let f = setup(PERMIT, true).await;
    assert_eq!(p.inspect_scope(&f.b, i, g, t).await.unwrap(), expected);
    let log = f.b.timeline().await.unwrap();
    let e = log.last().unwrap();
    assert_eq!(e["kind"], "scoped_authority_check");
    assert_eq!(e["result"], format!("{expected:?}"));
    assert_eq!(e["grant_scope"], g.digest().unwrap().hex());
    assert_eq!(e["task_scope"], t.digest().unwrap().hex());
    assert_eq!(e["intent"], i.digest().unwrap().hex());
    assert_eq!(e["policy"], 2);
    assert_eq!(e["version"], 1);
    assert!(!e.to_string().contains("related"));
    assert!(!log.iter().any(|e| e["kind"] == "admission"));
}

#[tokio::test]
async fn workflow_cannot_borrow_grant() {
    let i = capability::publication(Flow::Control(ControlFlow::Trigger), true);
    let p = ScopedPolicy::load(2, PERMIT).unwrap();
    let (mut g, mut t) = proposed(&i, &p);
    inspect(&i, &p, &g, &t, Decision::Disabled).await;
    let mut other = g.clone();
    other.id = "other-grant".into();
    g.rights.retain(|r| r.visit.resource.id != "other");
    t.grant = g.digest().unwrap();
    inspect(&i, &p, &g, &t, Decision::NotGranted).await;
    t.rights = g.rights.clone();
    inspect(&i, &p, &g, &t, Decision::NotGranted).await;
    t.grant = other.digest().unwrap();
    t.rights = other.rights.clone();
    inspect(&i, &p, &other, &t, Decision::NotGranted).await;
}

#[tokio::test]
async fn scope_attenuation_checks_all_inputs_and_unused_rights() {
    let i = proposal();
    let p = ScopedPolicy::load(2, PERMIT).unwrap();
    let (mut g, t) = proposed(&i, &p);
    let mut extra = t.rights.first().unwrap().clone();
    extra.visit.input = hash(&"additional").unwrap();
    g.rights.insert(extra.clone());
    let mut narrow = t.clone();
    narrow.grant = g.digest().unwrap();
    inspect(&i, &p, &g, &narrow, Decision::Pending).await;
    for right in &t.rights {
        let mut missing = narrow.clone();
        missing.rights.remove(right);
        inspect(&i, &p, &g, &missing, Decision::NotGranted).await;
    }
    extra.visit.resource.generation += 1;
    narrow.rights.insert(extra);
    inspect(&i, &p, &g, &narrow, Decision::NotGranted).await;
}

#[tokio::test]
async fn scope_rejects_substitution_and_expiry_widening() {
    let i = proposal();
    let p = ScopedPolicy::load(2, PERMIT).unwrap();
    let (g, t) = proposed(&i, &p);
    let mutations: [fn(&mut GrantScope); 6] = [
        |g| g.workload.push('x'),
        |g| g.version += 1,
        |g| g.root.resource.generation += 1,
        |g| g.budget -= 1,
        |g| g.policy = hash(&"replacement").unwrap(),
        |g| g.catalog = hash(&"other").unwrap(),
    ];
    for edit in mutations {
        let mut changed = g.clone();
        edit(&mut changed);
        let mut task = t.clone();
        task.grant = changed.digest().unwrap();
        inspect(&i, &p, &changed, &task, Decision::NotGranted).await;
    }
    let mut short = g.clone();
    short.expires -= 1;
    let mut task = t.clone();
    task.grant = short.digest().unwrap();
    inspect(&i, &p, &short, &task, Decision::Expired).await;
    task = t.clone();
    task.task = hash(&"other-task").unwrap();
    inspect(&i, &p, &g, &task, Decision::NotGranted).await;
}

#[tokio::test]
async fn scoped_effects_cannot_move_between_destinations() {
    let i = proposal();
    let p = ScopedPolicy::load(2, PERMIT).unwrap();
    let (mut g, mut t) = proposed(&i, &p);
    let mut root = g.rights.pop_first().unwrap();
    let mut downstream = g.rights.pop_last().unwrap();
    assert_ne!(root.effects, downstream.effects);
    std::mem::swap(&mut root.effects, &mut downstream.effects);
    g.rights.extend([root, downstream]);
    t.rights = g.rights.clone();
    t.grant = g.digest().unwrap();
    inspect(&i, &p, &g, &t, Decision::NotGranted).await;
}
