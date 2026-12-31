//! Immutable local snapshot. Publication and pin verification belong to
//! the broker. Only the resolver may synthesize mapping edges.
use super::*;
use crate::hash;

#[derive(Clone, Serialize)]
pub struct Alias {
    pub from: Resource,
    pub to: Resource,
    pub sensitivity: Sensitivity,
    pub evidence: Digest,
}
pub struct Catalog {
    publisher: Digest,
    version: u32,
    digest: Digest,
    rows: BTreeMap<Visit, Rules>,
    aliases: BTreeMap<Resource, Alias>,
}

impl Catalog {
    pub fn new(
        publisher: Digest,
        version: u32,
        entries: Vec<(Visit, Rules)>,
        mappings: Vec<Alias>,
    ) -> Result<Self, Error> {
        if version == 0 || entries.is_empty() {
            return Err(Error::Scope);
        }
        let mut rows = BTreeMap::new();
        let mut aliases = BTreeMap::new();
        let mut identities = BTreeMap::new();
        let mut register = |r: &Resource, s: Sensitivity| {
            if r.provider.is_empty()
                || r.id.is_empty()
                || r.generation == 0
                || (r.kind == Kind::Controller && s != Sensitivity::ControlPlane)
                || identities
                    .insert(
                        (r.provider.clone(), r.kind, r.id.clone()),
                        (r.generation, s),
                    )
                    .is_some_and(|prior| prior != (r.generation, s))
            {
                return Err(Error::Scope);
            }
            Ok(())
        };
        for a in mappings {
            // A content address is final. An inventory name may resolve to
            // a controller, but cannot silently change its required access.
            if matches!(
                a.from.kind,
                Kind::Artifact
                    | Kind::Configuration
                    | Kind::Mount
                    | Kind::Data
                    | Kind::SecretReference
                    | Kind::Port
                    | Kind::Route
            ) || (a.from.kind != a.to.kind
                && (a.from.kind, a.to.kind) != (Kind::Service, Kind::Controller))
            {
                return Err(Error::Scope);
            }
            register(&a.from, a.sensitivity)?;
            if aliases.insert(a.from.clone(), a).is_some() {
                return Err(Error::Scope);
            }
        }
        let mut destinations = BTreeSet::new();
        for (visit, rules) in entries {
            register(&visit.resource, rules.sensitivity)?;
            if (visit.action == Action::Dependency
                && rules.effects != seed::access(visit.resource.kind))
                || rules.effects.is_empty()
                || aliases.contains_key(&visit.resource)
                || rules
                    .outbound
                    .iter()
                    .flatten()
                    .any(|link| link.flow == Flow::Alias)
            {
                return Err(Error::Scope);
            }
            destinations.insert(visit.resource.clone());
            if rows.insert(visit, rules).is_some() {
                return Err(Error::Scope);
            }
        }

        // Memoize endpoints. Validate even unused aliases, without recursion
        // or following an attacker-controlled cycle until the graph limit.
        let mut endpoints = BTreeMap::<Resource, Resource>::new();
        for start in aliases.keys() {
            let mut path = BTreeSet::new();
            let mut at = start;
            while let Some(a) = aliases.get(at) {
                if let Some(end) = endpoints.get(at) {
                    at = end;
                    break;
                }
                if !path.insert(at.clone()) {
                    return Err(Error::Scope);
                }
                at = &a.to;
            }
            if !destinations.contains(at) {
                return Err(Error::Scope);
            }
            let end = at.clone();
            for item in path {
                endpoints.insert(item, end.clone());
            }
        }
        for link in rows.values().flat_map(|r| r.outbound.iter().flatten()) {
            let mut target = link.to.clone();
            if let Some(end) = endpoints.get(&target.resource) {
                target.resource = end.clone()
            }
            if !rows.contains_key(&target) {
                return Err(Error::Scope);
            }
        }

        let digest = hash(&(
            "catalog-v2",
            publisher,
            version,
            rows.iter().collect::<Vec<_>>(),
            aliases.values().collect::<Vec<_>>(),
        ))?;
        Ok(Self {
            publisher,
            version,
            digest,
            rows,
            aliases,
        })
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }
    pub fn version(&self) -> u32 {
        self.version
    }
    pub fn publisher(&self) -> Digest {
        self.publisher
    }

    pub(super) fn resolve(&self, root: Visit, tier: Tier) -> Result<Resolution, Error> {
        super::resolve(root, tier, |key| {
            let Some(a) = self.aliases.get(&key.resource) else {
                return self.rows.get(key).cloned();
            };
            let to = Visit {
                resource: a.to.clone(),
                ..key.clone()
            };
            Some(Rules {
                sensitivity: a.sensitivity,
                harm: Harm::None,
                effects: Effects::new(),
                evidence: a.evidence,
                outbound: Some(
                    [Link {
                        to,
                        flow: Flow::Alias,
                        condition: Digest::of(b"unconditional-alias"),
                        evidence: a.evidence,
                        delay_seconds: 0,
                        total: NonZeroU32::new(1),
                    }]
                    .into(),
                ),
            })
        })
    }
}

impl Catalog {
    pub(super) fn with_choice(&self, program: &envelope::Choice) -> Result<Self, Error> {
        // Both recipients must be direct canonical leaves. An alias,
        // secondary trigger or missing branch invalidates this proof.
        for branch in [false, true] {
            let leaf = self.rows.get(program.select(branch)).ok_or(Error::Scope)?;
            if !leaf.outbound.as_ref().is_some_and(BTreeSet::is_empty) {
                return Err(Error::Scope);
            }
        }
        let mut rows = self.rows.clone();
        let source = rows.get_mut(program.source()).ok_or(Error::Scope)?;
        if source.outbound.is_some() || source.evidence != program.evidence()? {
            return Err(Error::Scope);
        }
        source.outbound = Some([program.branch(false)?, program.branch(true)?].into());
        Self::new(
            self.publisher,
            self.version,
            rows.into_iter().collect(),
            self.aliases.values().cloned().collect(),
        )
    }
}
