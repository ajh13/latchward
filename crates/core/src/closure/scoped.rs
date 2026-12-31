//! Schema-2 proposals and required permissions. No conversion to legacy
//! admission and no constructor accepting caller-supplied lanes or graphs.
use super::{
    catalog::Catalog,
    envelope::{Block, Choice, Envelope},
    seed::Seed,
    *,
};
use crate::{Binding, Intent, Operation, Task, hash};

#[derive(Clone, Serialize)]
pub struct ScopedIntent {
    #[serde(flatten)]
    inner: Intent,
    closure: Envelope,
}
impl ScopedIntent {
    pub fn resolve(
        task: Task,
        operation: Operation,
        binding: Binding,
        catalog: &Catalog,
        selector: Option<&Choice>,
    ) -> Result<Self, Block> {
        let mut inner = Intent::new(task, operation, binding)?;
        let seed = Seed::derive(inner.operation())?;
        let closure = Envelope::resolve(&seed, inner.task().principal.tier, catalog, selector)?;
        inner.schema = 2;
        inner.plan_hash = hash(&("scoped-plan-v2", inner.operation(), &closure))?;
        inner.lane = closure.lane();
        inner.effects = closure
            .graph()
            .operations()
            .flat_map(|n| n.rules.effects.iter().copied())
            .collect();
        Ok(Self { inner, closure })
    }
    pub fn digest(&self) -> Result<Digest, Error> {
        hash(self)
    }
    pub fn task(&self) -> &Task {
        self.inner.task()
    }
    pub fn operation(&self) -> &Operation {
        self.inner.operation()
    }
    pub fn binding(&self) -> &Binding {
        self.inner.binding()
    }
    pub fn envelope(&self) -> &Envelope {
        &self.closure
    }
    pub fn lane(&self) -> Lane {
        self.inner.lane()
    }
    pub fn plan_hash(&self) -> Digest {
        self.inner.plan_hash()
    }
    pub fn effects(&self) -> &Effects {
        self.inner.effects()
    }

    /// One request per canonical resource/action. The intent commitment
    /// includes the principal, grant and policy versions, epoch, nonce,
    /// graph, catalog, path evidence and all other scoped operations.
    pub fn permits(&self) -> Result<Vec<PermitRequest>, Error> {
        let intent = self.digest()?;
        let mut requests = BTreeMap::new();
        for n in self.closure.graph().operations() {
            let key = (&n.key.resource, &n.key.action);
            let request = requests.entry(key).or_insert_with(|| PermitRequest {
                intent,
                resource: n.key.resource.clone(),
                action: n.key.action.clone(),
                arguments: Vec::new(),
                expires: self.binding().expires,
            });
            request.arguments.push(Argument {
                input: n.key.input,
                effects: n.rules.effects.clone(),
                floor: n.floor,
            });
        }
        Ok(requests.into_values().collect())
    }

    /// Equality alone cannot authorize. The caller must separately require
    /// explicit permits for every entry and consume them atomically.
    pub fn verify_set(&self, requests: &[PermitRequest], now: u32) -> Result<(), Error> {
        if now >= self.binding().expires || self.permits()? != requests {
            return Err(Error::Scope);
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Argument {
    pub input: Digest,
    pub effects: Effects,
    pub floor: Lane,
}
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct PermitRequest {
    intent: Digest,
    resource: Resource,
    action: Action,
    arguments: Vec<Argument>,
    expires: u32,
}
impl PermitRequest {
    pub fn resource(&self) -> &Resource {
        &self.resource
    }
    pub fn action(&self) -> &Action {
        &self.action
    }
    pub fn arguments(&self) -> &[Argument] {
        &self.arguments
    }
    pub fn expires(&self) -> u32 {
        self.expires
    }
    pub fn digest(&self) -> Result<Digest, Error> {
        hash(&("required-permit-v2", self))
    }
}
