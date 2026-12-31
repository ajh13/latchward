//! Derive the minimum direct graph from the broker's typed operation.
//! Catalog rules add causes. They cannot subtract a required dependency.
use super::{catalog::Catalog, *};
use crate::{Effect, Inventory, Migration, Operation, hash};

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Dependency {
    kind: Kind,
    id: String,
    generation: Option<u32>,
    input: Digest,
}

fn provider(kind: Kind) -> String {
    if kind == Kind::Repository {
        "github"
    } else {
        "synthetic"
    }
    .into()
}

impl Dependency {
    fn inventory(kind: Kind, target: &Inventory, input: Digest) -> Self {
        Self {
            kind,
            id: target.provider_id.clone(),
            generation: Some(target.generation),
            input,
        }
    }
    fn content(kind: Kind, digest: Digest) -> Self {
        Self {
            kind,
            id: digest.hex(),
            generation: None,
            input: digest,
        }
    }
    pub fn generation(&self) -> Option<u32> {
        self.generation
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn effects(&self) -> Effects {
        access(self.kind)
    }
    pub fn link(&self, generation: u32, evidence: Digest) -> Result<Link, Error> {
        if generation == 0 || self.generation.is_some_and(|g| g != generation) {
            return Err(Error::Scope);
        }
        Ok(Link {
            to: Visit {
                resource: Resource {
                    kind: self.kind,
                    id: self.id.clone(),
                    generation,
                    provider: provider(self.kind),
                },
                action: Action::Dependency,
                input: self.input,
            },
            flow: if self.kind == Kind::Environment {
                Flow::Member
            } else {
                Flow::Dependency
            },
            condition: Digest::of(b"required"),
            evidence,
            delay_seconds: 0,
            total: NonZeroU32::new(1),
        })
    }
}
pub(super) fn access(kind: Kind) -> Effects {
    [match kind {
        Kind::Mount => Effect::Mount,
        Kind::SecretReference => Effect::SecretReference,
        Kind::Port | Kind::Route => Effect::Network,
        Kind::Data => Effect::Data,
        _ => Effect::Read,
    }]
    .into()
}

pub struct Seed {
    root: Visit,
    effects: Effects,
    harm: Harm,
    dependencies: BTreeSet<Dependency>,
}
impl Seed {
    pub fn root(&self) -> &Visit {
        &self.root
    }
    pub fn dependencies(&self) -> &BTreeSet<Dependency> {
        &self.dependencies
    }
    pub fn harm(&self) -> Harm {
        self.harm
    }

    pub fn derive(op: &Operation) -> Result<Self, Error> {
        let (verb, target, effects) = op.resolve();
        if target.provider_id.is_empty() || target.generation == 0 || effects.is_empty() {
            return Err(Error::Scope);
        }
        let mut dependencies = BTreeSet::new();
        let mut harm = Harm::None;
        let kind = match op {
            Operation::Issues { .. } | Operation::Pull { .. } => Kind::Repository,
            Operation::Admin { .. } => Kind::Controller,
            Operation::Cancel { environment, .. } => {
                dependencies.insert(Dependency::inventory(
                    Kind::Environment,
                    environment,
                    hash(environment)?,
                ));
                Kind::Service
            }
            Operation::Deploy(p) => {
                if p.interruption_seconds > 0 || p.restart {
                    harm = Harm::Disruption
                }
                if p.desired.data.migration == Migration::Irreversible {
                    harm = Harm::Irreversible
                }
                dependencies.insert(Dependency::inventory(
                    Kind::Environment,
                    &p.environment,
                    hash(&p.environment)?,
                ));
                dependencies.insert(Dependency::inventory(
                    Kind::Repository,
                    &p.source.repository,
                    hash(&p.source)?,
                ));
                for r in [&p.previous, &p.desired] {
                    dependencies.insert(Dependency::content(Kind::Artifact, r.artifact));
                    dependencies.insert(Dependency::content(Kind::Configuration, hash(&r.config)?));
                    for m in &r.config.mounts {
                        dependencies.insert(Dependency::content(Kind::Mount, hash(m)?));
                    }
                    for s in &r.config.secrets {
                        if s.name.is_empty() || s.version.is_empty() {
                            return Err(Error::Scope);
                        }
                        dependencies.insert(Dependency::content(Kind::SecretReference, hash(s)?));
                    }
                    for port in &r.config.ports {
                        dependencies.insert(Dependency::content(Kind::Port, hash(port)?));
                    }
                    for route in &r.config.routes {
                        dependencies.insert(Dependency::content(Kind::Route, hash(route)?));
                    }
                    for volume in &r.data.volumes {
                        dependencies.insert(Dependency::content(Kind::Data, hash(volume)?));
                    }
                }
                Kind::Service
            }
        };
        let root = Visit {
            resource: Resource {
                kind,
                id: target.provider_id.clone(),
                provider: provider(kind),
                generation: target.generation,
            },
            action: Action::Operation(verb),
            input: hash(op)?,
        };
        Ok(Self {
            root,
            effects,
            harm,
            dependencies,
        })
    }

    pub fn resolve(&self, catalog: &Catalog, tier: Tier) -> Result<Resolution, Error> {
        let result = catalog.resolve(self.root.clone(), tier)?;
        let Resolution::Complete(g) = &result else {
            return Ok(result);
        };
        let mut key = g.root();
        let root = loop {
            let current = g
                .nodes()
                .iter()
                .find(|n| &n.key == key)
                .ok_or(Error::Scope)?;
            if !current.rules.is_mapping() {
                break current;
            }
            // Catalog construction has rejected every alias cycle.
            key = &current
                .rules
                .outbound
                .as_ref()
                .and_then(|links| links.first())
                .ok_or(Error::Scope)?
                .to;
        };
        if root.rules.effects != self.effects || root.rules.harm < self.harm {
            return Err(Error::Scope);
        }
        let links = root.rules.outbound.as_ref().ok_or(Error::Scope)?;
        for dep in &self.dependencies {
            if !links.iter().any(|link| {
                dep.link(link.to.resource.generation, link.evidence)
                    .is_ok_and(|expected| expected == *link)
            }) {
                return Err(Error::Scope);
            }
        }
        Ok(result)
    }
}
