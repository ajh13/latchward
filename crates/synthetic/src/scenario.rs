use super::*;
pub fn target(s: &str) -> Inventory {
    Inventory {
        name: s.into(),
        provider_id: format!("id-{s}"),
        generation: 1,
    }
}
pub fn snapshot() -> Snapshot {
    let current = Revision {
        artifact: Digest::of(b"previous"),
        config: Configuration {
            hash: Digest::of(b"settings"),
            secrets: Default::default(),
            mounts: Default::default(),
            routes: Default::default(),
            ports: Default::default(),
        },
        data: Data {
            volumes: Default::default(),
            migration: Migration::None,
        },
    };
    let candidate = Revision {
        artifact: Digest::of(b"built"),
        ..current.clone()
    };
    let commit = "a".repeat(40);
    Snapshot {
        source: Source {
            repository: Inventory {
                name: "repo".into(),
                provider_id: "r1".into(),
                generation: 1,
            },
            commit: commit.clone(),
            pr_head: "b".repeat(40),
        },
        service: target("worker-service"),
        environment: target("test"),
        interruption: 1,
        restart: false,
        evidence: Evidence {
            artifact: candidate.artifact,
            commit,
            ci_passed: true,
            backup_until: 100,
            rehearsed: true,
            plan_version: "synthetic-1".into(),
            checks: 3,
            soak: 5,
        },
        current,
        candidate,
    }
}
