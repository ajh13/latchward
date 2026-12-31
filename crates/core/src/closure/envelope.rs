//! Review inputs only. A finite selector is an executor constraint,
//! never a substitute for catalog authority, a permit or consent.
use super::{catalog::Catalog, seed::Seed, *};
use crate::hash;

#[derive(Clone, Serialize)]
pub struct Choice {
    source: Visit,
    left: Visit,
    right: Visit,
}
impl Choice {
    pub fn new(source: Visit, [left, right]: [Visit; 2]) -> Result<Self, Error> {
        if source.resource.kind != Kind::Configuration
            || source.action != Action::Dependency
            || left.resource == right.resource
            || [&left, &right]
                .iter()
                .any(|v| v.action != Action::Dependency || v.resource.kind != Kind::Identity)
        {
            return Err(Error::Scope);
        }
        Ok(Self {
            source,
            left,
            right,
        })
    }
    pub fn source(&self) -> &Visit {
        &self.source
    }
    pub fn select(&self, branch: bool) -> &Visit {
        if branch { &self.right } else { &self.left }
    }
    pub fn evidence(&self) -> Result<Digest, Error> {
        hash(&("binary-identity-read-v1", self))
    }
    pub(super) fn branch(&self, branch: bool) -> Result<Link, Error> {
        Ok(Link {
            to: self.select(branch).clone(),
            flow: Flow::Data(DataFlow::Read),
            condition: hash(&("branch", branch))?,
            evidence: self.evidence()?,
            delay_seconds: 0,
            total: NonZeroU32::new(1),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Block {
    #[error("conflicting resolution evidence")]
    Invalid(#[from] Error),
    #[error("no provable finite envelope")]
    Unmodeled(Unmodeled),
    #[error("review exceeds the permit limit")]
    PermitLimit,
}

#[derive(Clone, Serialize)]
pub struct Envelope {
    publisher: Digest,
    catalog_version: u32,
    catalog: Digest,
    graph: Graph,
    unmodeled: Option<Unmodeled>,
    selector: Option<Choice>,
}
impl Envelope {
    pub fn resolve(
        seed: &Seed,
        tier: Tier,
        catalog: &Catalog,
        selector: Option<&Choice>,
    ) -> Result<Self, Block> {
        let (graph, unmodeled) = match (seed.resolve(catalog, tier)?, selector) {
            (Resolution::Complete(graph), None) => (graph, None),
            (Resolution::Complete(_), Some(_)) => return Err(Error::Scope.into()),
            (Resolution::Unmodeled(reason @ Unmodeled::MissingRules), Some(program)) => {
                // Re-run every check from the typed root. Never extend a
                // partial graph or reuse an earlier classification.
                let bounded = catalog.with_choice(program)?;
                match seed.resolve(&bounded, tier)? {
                    Resolution::Complete(mut graph) => {
                        // Exposing the graph to review or policy must retain
                        // uncertainty even if both individual reads are Green.
                        graph.lane = Lane::Red;
                        (graph, Some(reason))
                    }
                    Resolution::Unmodeled(r) => return Err(Block::Unmodeled(r)),
                }
            }
            (Resolution::Unmodeled(r), _) => return Err(Block::Unmodeled(r)),
        };
        let permits: BTreeSet<_> = graph
            .operations()
            .map(|n| (&n.key.resource, &n.key.action))
            .collect();
        if permits.len() > 8 {
            return Err(Block::PermitLimit);
        }
        Ok(Self {
            publisher: catalog.publisher(),
            catalog_version: catalog.version(),
            catalog: catalog.digest(),
            graph,
            unmodeled,
            selector: selector.cloned(),
        })
    }
    pub fn graph(&self) -> &Graph {
        &self.graph
    }
    pub fn unmodeled(&self) -> Option<Unmodeled> {
        self.unmodeled
    }
    pub fn selector(&self) -> Option<&Choice> {
        self.selector.as_ref()
    }
    pub fn lane(&self) -> Lane {
        self.graph.lane()
    }
    pub fn catalog_version(&self) -> u32 {
        self.catalog_version
    }
    pub fn catalog_digest(&self) -> Digest {
        self.catalog
    }
}
