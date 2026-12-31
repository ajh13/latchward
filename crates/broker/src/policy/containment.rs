//! Pre-issuance comparisons. These are inputs for trusted review, with
//! no wire decoder, no minting path and no ability to dispatch.
use crate::{Decision, Result};
use latchward_core::{
    Digest, Effects,
    closure::{Visit, scoped::ScopedIntent},
    hash,
};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Right {
    pub visit: Visit,
    pub effects: Effects,
}

#[derive(Clone, Serialize)]
pub struct GrantScope {
    pub id: String,
    pub version: u32,
    pub workload: String,
    pub policy: Digest,
    pub catalog: Digest,
    pub root: Visit,
    pub expires: u32,
    pub budget: u32,
    pub rights: BTreeSet<Right>,
}

impl GrantScope {
    pub fn digest(&self) -> Result<Digest> {
        Ok(hash(&("grant-scope-v2", self))?)
    }
}

#[derive(Clone, Serialize)]
pub struct TaskScope {
    pub grant: Digest,
    pub task: Digest,
    pub rights: BTreeSet<Right>,
}
impl TaskScope {
    pub fn digest(&self) -> Result<Digest> {
        Ok(hash(&("task-scope-v2", self))?)
    }

    pub(super) fn compare(
        &self,
        parent: &GrantScope,
        i: &ScopedIntent,
        policy: Digest,
        now: u32,
    ) -> Result<Decision> {
        let t = i.task();
        let graph = i.envelope().graph();
        if self.grant != parent.digest()?
            || self.task != hash(t)?
            || parent.id.is_empty()
            || parent.id != t.grant
            || parent.version == 0
            || parent.version != t.grant_version
            || parent.workload.is_empty()
            || parent.workload != t.principal.workload
            || parent.policy != policy
            || parent.catalog != i.envelope().catalog_digest()
            || &parent.root != graph.root()
            || parent.budget < t.budget
            || !self.rights.is_subset(&parent.rights)
        {
            return Ok(Decision::NotGranted);
        }
        if t.expires > parent.expires || now >= i.binding().expires {
            return Ok(Decision::Expired);
        }
        // Set membership keeps the arguments, effects and destination
        // together. Independent projections would permit cross-joins.
        for n in graph.operations() {
            let right = Right {
                visit: n.key.clone(),
                effects: n.rules.effects.clone(),
            };
            if !self.rights.contains(&right) {
                return Ok(Decision::NotGranted);
            }
        }
        Ok(Decision::Pending)
    }
}
