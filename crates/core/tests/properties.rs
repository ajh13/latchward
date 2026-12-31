#![forbid(unsafe_code)]
// Test fixtures fail immediately on setup errors. Production paths must return typed errors.
#![allow(clippy::unwrap_used)]
use latchward_core::*;
#[test]
fn untrusted_fields() {
    for field in ["lane", "plan", "effects", "grant", "principal"] {
        let mut v = serde_json::json!({"verb":"issue.list","repo":"repo1"});
        v[field] = "green".into();
        assert!(serde_json::from_value::<Request>(v).is_err());
    }
}
use proptest::{prelude::*, test_runner::RngSeed};
use serde_json::Value;

fn target(name: &str) -> Inventory {
    Inventory {
        name: name.into(),
        provider_id: format!("id-{name}"),
        generation: 1,
    }
}
fn example(seed: u32) -> Intent {
    let d = Digest::of(&seed.to_be_bytes());
    let task = Task {
        principal: Principal {
            workload: "agent".into(),
            task: "task".into(),
            sender: d,
            tier: Tier::Enrolled,
            delegation: vec![],
        },
        grant: "grant".into(),
        grant_version: 1,
        policy_version: 1,
        epoch: 2,
        target: target("svc"),
        verb: Verb::Deploy,
        expires: 100,
        budget: 1,
    };
    let previous = Revision {
        artifact: Digest::of(b"old"),
        config: Configuration {
            hash: d,
            secrets: [SecretRef {
                name: "api".into(),
                version: "v1".into(),
            }]
            .into(),
            mounts: ["data".into()].into(),
            ports: [80].into(),
            routes: ["app".into()].into(),
        },
        data: Data {
            volumes: ["db".into()].into(),
            migration: Migration::None,
        },
    };
    let desired = Revision {
        artifact: d,
        ..previous.clone()
    };
    let plan = Plan {
        source: Source {
            repository: target("repo"),
            commit: "a".repeat(40),
            pr_head: "b".repeat(40),
        },
        environment: target("prod"),
        service: target("svc"),
        previous,
        desired,
        restart: false,
        interruption_seconds: 1,
        evidence: d,
    };
    Intent::new(
        task,
        Operation::Deploy(Box::new(plan)),
        Binding {
            executor_version: "v1".into(),
            obligations: Obligations {
                backup: true,
                rehearsal: true,
                soak_seconds: 5,
                health_checks: 3,
            },
            expires: 90,
            nonce: d,
            idempotency: d,
        },
    )
    .unwrap()
}

fn leaves(v: &Value, path: String, out: &mut Vec<String>) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (k, x) in m {
                leaves(x, format!("{path}/{k}"), out)
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for (i, x) in a.iter().enumerate() {
                leaves(x, format!("{path}/{i}"), out)
            }
        }
        _ => out.push(path),
    }
}
fn subset(bits: u16) -> Effects {
    use Effect::*;
    [
        Read,
        Publish,
        Image,
        Config,
        Mount,
        Network,
        SecretReference,
        Migration,
        Restart,
        Data,
        Cancel,
        Administrative,
    ]
    .into_iter()
    .enumerate()
    .filter_map(|(i, e)| (bits & (1 << i) != 0).then_some(e))
    .collect()
}
proptest! {
    #![proptest_config(ProptestConfig{rng_seed:RngSeed::Fixed(13),failure_persistence:None,cases:48,..Default::default()})]
    #[test]
    fn canonical_order(seed in any::<u32>()){
        #[derive(serde::Serialize)]struct A{z:u32,a:String}
        #[derive(serde::Serialize)]struct B{a:String,z:u32}
        prop_assert_eq!(canonical(&A{z:seed,a:seed.to_string()}).unwrap(),canonical(&B{a:seed.to_string(),z:seed}).unwrap());
    }
    #[test]
    fn every_field_is_bound(seed in any::<u32>()){
        let intent=example(seed);
        let digest=intent.digest().unwrap();
        let original=serde_json::to_value(&intent).unwrap();
        prop_assert_eq!(hash(&original).unwrap(),digest);
        let mut paths=vec![];
        leaves(&original,String::new(),&mut paths);
        for path in paths{
            let mut changed=original.clone();
            let leaf=changed.pointer_mut(&path).unwrap();
            *leaf=match &*leaf{
                Value::Bool(b)=>(!b).into(),
                Value::String(s)=>format!("{s}x").into(),
                Value::Number(n)=>(n.as_u64().unwrap()^1).into(),
                _=>Value::Null,
            };
            prop_assert_ne!(hash(&changed).unwrap(),digest,"{}",path);
        }
    }
    #[test]
    fn monotone_lane(a in any::<u16>(),b in any::<u16>()){
        for tier in [Tier::Enrolled,Tier::Restricted]{
            for verb in [Verb::Issues,Verb::Pull,Verb::Deploy,Verb::Cancel,Verb::Meta(Meta::Grant)] {
                prop_assert!(classify(tier,verb,&subset(a))<=classify(tier,verb,&subset(a|b)));
            }
        }
    }
}
#[test]
fn digest_only() {
    assert!(Digest::parse("latest").is_err());
    let i = example(42);
    assert_eq!(i.lane(), Lane::Green);
    assert_eq!(i.effects(), &[Effect::Image].into());
    assert_eq!(
        Digest::parse(&i.digest().unwrap().hex()).unwrap(),
        i.digest().unwrap()
    );
}

// Mutate typed inputs before serialization. Checking only serialized leaves
// cannot detect a field that silently disappears from the canonical form.
#[test]
fn typed_approval_bindings() {
    let initial = example(13);
    let Operation::Deploy(original) = initial.operation() else {
        unreachable!()
    };
    let change = |edit: fn(&mut Task, &mut Plan, &mut Binding)| {
        let mut task = initial.task().clone();
        let mut plan = original.clone();
        let mut binding = initial.binding().clone();
        edit(&mut task, &mut plan, &mut binding);
        let changed = Intent::new(task, Operation::Deploy(plan), binding).unwrap();
        assert_ne!(changed.digest().unwrap(), initial.digest().unwrap());
    };
    change(|_, p, _| p.source.commit = "c".repeat(40));
    change(|_, p, _| p.source.pr_head = "d".repeat(40));
    change(|_, p, _| p.desired.artifact = Digest::of(b"next"));
    change(|_, p, _| p.previous.artifact = Digest::of(b"other"));
    change(|_, p, _| p.desired.config.hash = Digest::of(b"new"));
    change(|_, p, _| {
        let mut reference = p.desired.config.secrets.pop_first().unwrap();
        reference.version = "v2".into();
        p.desired.config.secrets.insert(reference);
    });
    change(|t, p, _| {
        t.target.generation += 1;
        p.service.generation += 1;
    });
    change(|_, p, _| p.environment.generation += 1);
    change(|_, p, _| p.source.repository.generation += 1);
    change(|_, p, _| p.evidence = Digest::of(b"other-evidence"));
    change(|_, _, b| b.executor_version = "v2".into());
    change(|_, _, b| b.obligations.health_checks += 1);
    change(|_, _, b| b.obligations.soak_seconds += 1);
    change(|_, _, b| b.obligations.backup = false);
    change(|_, _, b| b.obligations.rehearsal = false);
    change(|t, _, _| t.policy_version += 1);
    change(|t, _, _| t.grant_version += 1);
    change(|t, _, _| t.epoch += 1);
    change(|_, _, b| b.expires -= 1);
    change(|_, _, b| b.nonce = Digest::of(b"another"));
    let value = serde_json::to_value(&initial).unwrap();
    assert_eq!(value["plan_hash"], hash(initial.operation()).unwrap().hex());
}

#[path = "properties/seed.rs"]
mod seed;
