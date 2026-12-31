//! D18. Pure resolution over a pinned, trusted source. No wire decoder
//! and no authority to execute, including for complete graphs.
pub mod catalog;
pub mod envelope;
pub mod scoped;
pub mod seed;
use crate::{Digest, Effects, Error, Lane, Tier, Verb, classify};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
};

const VISITS: usize = 64;
const EDGES: usize = 256;
const DEPTH: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Serialize)]
pub enum Kind {
    Repository,
    Service,
    Environment,
    Artifact,
    Configuration,
    Mount,
    SecretReference,
    Port,
    Route,
    Data,
    Identity,
    Workflow,
    Recipient,
    Controller,
}
#[derive(Clone, PartialEq, Eq, Ord, PartialOrd, Serialize)]
pub struct Resource {
    pub provider: String,
    pub kind: Kind,
    pub id: String,
    pub generation: u32,
}
#[derive(Clone, PartialEq, Eq, Ord, PartialOrd, Serialize)]
pub enum Action {
    Operation(Verb),
    Dependency,
}
#[derive(Clone, PartialEq, Eq, Ord, PartialOrd, Serialize)]
pub struct Visit {
    pub resource: Resource,
    pub action: Action,
    pub input: Digest,
}

#[derive(Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Serialize)]
pub enum DataFlow {
    Read,
    Copy,
    Cache,
    Derivative,
    Backup,
}
#[derive(Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Serialize)]
pub enum ControlFlow {
    Webhook,
    Schedule,
    Retry,
    Notification,
    Trigger,
}
#[derive(Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Serialize)]
pub enum Flow {
    Alias,
    Member,
    Dependency,
    Data(DataFlow),
    Control(ControlFlow),
}
#[derive(Clone, PartialEq, Eq, Ord, PartialOrd, Serialize)]
pub struct Link {
    pub to: Visit,
    pub flow: Flow,
    pub condition: Digest,
    pub evidence: Digest,
    pub delay_seconds: u32,
    /// Proven upper bound across the whole operation, including cycles.
    pub total: Option<NonZeroU32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Sensitivity {
    Ordinary,
    Protected,
    ControlPlane,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Harm {
    None,
    Disruption,
    Irreversible,
    Destructive,
}
#[derive(Clone, Serialize)]
pub struct Rules {
    pub sensitivity: Sensitivity,
    pub harm: Harm,
    pub effects: Effects,
    pub evidence: Digest,
    /// All possible branches. Only Some(empty) is a proven leaf.
    pub outbound: Option<BTreeSet<Link>>,
}
impl Rules {
    fn is_mapping(&self) -> bool {
        self.outbound.as_ref().is_some_and(|links| {
            links.len() == 1 && links.first().is_some_and(|link| link.flow == Flow::Alias)
        })
    }
    fn floor(&self, tier: Tier, action: &Action) -> Lane {
        let sensitivity = match self.sensitivity {
            Sensitivity::Ordinary => Lane::Green,
            Sensitivity::Protected => Lane::Yellow,
            Sensitivity::ControlPlane => Lane::Red,
        };
        let harm = match self.harm {
            Harm::None => Lane::Green,
            Harm::Disruption => Lane::Yellow,
            Harm::Irreversible | Harm::Destructive => Lane::Red,
        };
        match action {
            Action::Operation(verb) => classify(tier, *verb, &self.effects),
            Action::Dependency => crate::effect_floor(
                if tier == Tier::Restricted {
                    Lane::Yellow
                } else {
                    Lane::Green
                },
                &self.effects,
            ),
        }
        .max(sensitivity)
        .max(harm)
    }
}

#[derive(Clone, Serialize)]
pub struct Node {
    pub key: Visit,
    pub rules: Rules,
    pub floor: Lane,
}
#[derive(Clone, Serialize)]
pub struct Graph {
    resolver: u32,
    root: Visit,
    nodes: Vec<Node>,
    lane: Lane,
}
impl Graph {
    /// Mapping visits carry evidence but confer no independent authority.
    pub fn operations(&self) -> impl Iterator<Item = &Node> {
        self.nodes.iter().filter(|node| !node.rules.is_mapping())
    }
    pub fn requires_self_deploy(&self) -> bool {
        self.nodes.iter().any(|n| {
            n.key.action == Action::Operation(Verb::Deploy)
                && (n.key.resource.kind == Kind::Controller
                    || n.rules.sensitivity == Sensitivity::ControlPlane)
        })
    }

    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }
    pub fn root(&self) -> &Visit {
        &self.root
    }
    pub fn lane(&self) -> Lane {
        self.lane
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug)]
pub enum Unmodeled {
    MissingRules,
    Unbounded,
    Visits,
    Edges,
    Depth,
}
#[derive(Clone, Serialize)]
pub enum Resolution {
    Complete(Graph),
    Unmodeled(Unmodeled),
}
impl Resolution {
    pub fn lane(&self) -> Lane {
        match self {
            Self::Complete(g) => g.lane,
            Self::Unmodeled(_) => Lane::Red,
        }
    }
}

/// A missing identity or inconsistent classification is a hard error.
/// Unknown expansion or overflow returns a reason without any partial plan.
fn resolve(
    root: Visit,
    tier: Tier,
    lookup: impl Fn(&Visit) -> Option<Rules>,
) -> Result<Resolution, Error> {
    let mut pending = BTreeSet::from([root.clone()]);
    let mut found = BTreeMap::new();
    let mut identities = BTreeMap::new();
    let mut edges = 0;
    while let Some(key) = pending.pop_first() {
        let r = &key.resource;
        let rules = lookup(&key).ok_or(Error::Scope)?;
        if r.generation == 0
            || r.provider.is_empty()
            || r.id.is_empty()
            || rules.effects.is_empty() != rules.is_mapping()
            || identities
                .insert(
                    (r.provider.clone(), r.kind, r.id.clone()),
                    (r.generation, rules.sensitivity),
                )
                .is_some_and(|old| old != (r.generation, rules.sensitivity))
        {
            return Err(Error::Scope);
        }
        let Some(links) = &rules.outbound else {
            return Ok(Resolution::Unmodeled(Unmodeled::MissingRules));
        };
        if links.len() > EDGES - edges {
            return Ok(Resolution::Unmodeled(Unmodeled::Edges));
        }
        edges += links.len();
        for link in links {
            if link.total.is_none() {
                return Ok(Resolution::Unmodeled(Unmodeled::Unbounded));
            }
            if link.to != key && !found.contains_key(&link.to) {
                pending.insert(link.to.clone());
                if found.len() + 1 + pending.len() > VISITS {
                    return Ok(Resolution::Unmodeled(Unmodeled::Visits));
                }
            }
        }
        found.insert(key, rules);
    }
    let mut nodes: Vec<_> = found
        .into_iter()
        .map(|(key, rules)| Node {
            floor: rules.floor(tier, &key.action),
            key,
            rules,
        })
        .collect();
    let mut paths = reachability(&nodes, false)?;
    if exceeds_depth(&paths) {
        return Ok(Resolution::Unmodeled(Unmodeled::Depth));
    }
    // Containment also carries sensitivity back to the member. This
    // reverse classification edge cannot shorten the actual depth.
    paths = reachability(&nodes, true)?;
    for (from, row) in paths.iter().enumerate() {
        let inherited = nodes[from].floor;
        for (to, reachable) in nodes.iter_mut().zip(row) {
            if *reachable {
                to.floor = to.floor.max(inherited)
            }
        }
    }
    let lane = nodes.iter().map(|n| n.floor).max().ok_or(Error::Scope)?;
    Ok(Resolution::Complete(Graph {
        resolver: 2,
        root,
        nodes,
        lane,
    }))
}

// At most 64² booleans. Keep all typed links on the original nodes.
fn reachability(nodes: &[Node], floors: bool) -> Result<Vec<Vec<bool>>, Error> {
    let mut paths = vec![vec![false; nodes.len()]; nodes.len()];
    for (i, n) in nodes.iter().enumerate() {
        paths[i][i] = true;
        for link in n.rules.outbound.as_ref().ok_or(Error::Scope)? {
            let j = nodes
                .binary_search_by(|v| v.key.cmp(&link.to))
                .map_err(|_| Error::Scope)?;
            paths[i][j] = true;
            if floors && matches!(link.flow, Flow::Member | Flow::Alias) {
                paths[j][i] = true;
            }
        }
    }
    for k in 0..nodes.len() {
        let suffix = paths[k].clone();
        for row in &mut paths {
            if row[k] {
                for (cell, add) in row.iter_mut().zip(&suffix) {
                    *cell |= *add
                }
            }
        }
    }
    Ok(paths)
}

// Strict reachability orders SCCs. All nodes are root-reachable, so a
// chain of nine strict steps exists iff the longest root path exceeds 8.
fn exceeds_depth(paths: &[Vec<bool>]) -> bool {
    let mut current = vec![true; paths.len()];
    for _ in 0..=DEPTH {
        current = paths
            .iter()
            .enumerate()
            .map(|(to, row)| {
                current
                    .iter()
                    .enumerate()
                    .any(|(from, enabled)| *enabled && paths[from][to] && !row[from])
            })
            .collect();
    }
    current.into_iter().any(|b| b)
}

#[cfg(test)]
mod tests;
