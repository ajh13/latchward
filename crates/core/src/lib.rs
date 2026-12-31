#![forbid(unsafe_code)]
//! Protocol-independent, v1 canonical authorization records.
pub mod closure;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid immutable identifier")]
    Identifier,
    #[error("canonical encoding failed")]
    Encoding,
    #[error("missing evidence or invalid scope")]
    Scope,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Digest([u8; 32]);
impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = String::deserialize(d)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}
impl Digest {
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }
    /// Accept only a canonical digest at the artifact boundary.
    ///
    /// ```
    /// use latchward_core::Digest;
    /// let digest = Digest::of(b"fixture");
    /// assert_eq!(Digest::parse(&digest.hex())?, digest);
    /// assert!(Digest::parse("latest").is_err());
    /// assert!(Digest::parse(&"AB".repeat(32)).is_err());
    /// # Ok::<(), latchward_core::Error>(())
    /// ```
    pub fn parse(hex: &str) -> Result<Self, Error> {
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(Error::Identifier);
        }
        let mut bytes = [0; 32];
        for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            bytes[i] = u8::from_str_radix(
                std::str::from_utf8(chunk).map_err(|_| Error::Identifier)?,
                16,
            )
            .map_err(|_| Error::Identifier)?;
        }
        Ok(Self(bytes))
    }
    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
pub fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    serde_json_canonicalizer::to_vec(value).map_err(|_| Error::Encoding)
}
pub fn hash<T: Serialize>(value: &T) -> Result<Digest, Error> {
    Ok(Digest::of(&canonical(value)?))
}

/// Wire input is deliberately smaller than any trusted operation.
#[derive(Deserialize, Serialize, Clone)]
#[serde(tag = "verb", deny_unknown_fields)]
pub enum Request {
    #[serde(rename = "issue.list")]
    Issues { repo: String },
    #[serde(rename = "pull_request.create")]
    Pull {
        repo: String,
        head: String,
        base: String,
        title: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, PartialOrd, Ord)]
pub enum Meta {
    Grant,
    Revoke,
    Map,
    Rotate,
    Enroll,
    DisableStop,
    Export,
    SelfDeploy,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, PartialOrd, Ord)]
pub enum Verb {
    Issues,
    Pull,
    Deploy,
    Cancel,
    Meta(Meta),
}
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Tier {
    Enrolled,
    Restricted,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Principal {
    pub workload: String,
    pub task: String,
    pub sender: Digest,
    pub tier: Tier,
    pub delegation: Vec<String>,
}
#[derive(Deserialize, Clone, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub name: String,
    pub provider_id: String,
    pub generation: u32,
}
#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Task {
    pub principal: Principal,
    pub grant: String,
    pub grant_version: u32,
    pub policy_version: u32,
    pub epoch: u32,
    pub target: Inventory,
    pub verb: Verb,
    pub expires: u32,
    pub budget: u32,
}
#[derive(Deserialize, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SecretRef {
    pub name: String,
    pub version: String,
}
#[derive(Deserialize, Clone, Serialize, PartialEq, Eq)]
pub struct Configuration {
    pub hash: Digest,
    pub secrets: BTreeSet<SecretRef>,
    pub mounts: BTreeSet<String>,
    pub ports: BTreeSet<u16>,
    pub routes: BTreeSet<String>,
}
#[derive(Deserialize, Clone, Copy, Serialize, PartialEq, Eq)]
pub enum Migration {
    None,
    Reversible,
    Irreversible,
}
#[derive(Deserialize, Clone, Serialize, PartialEq, Eq)]
pub struct Data {
    pub volumes: BTreeSet<String>,
    pub migration: Migration,
}
#[derive(Deserialize, Clone, Serialize, PartialEq, Eq)]
pub struct Revision {
    pub artifact: Digest,
    pub config: Configuration,
    pub data: Data,
}
#[derive(Deserialize, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub repository: Inventory,
    pub commit: String,
    pub pr_head: String,
}
#[derive(Clone, Serialize)]
pub struct Plan {
    pub source: Source,
    pub environment: Inventory,
    pub service: Inventory,
    pub previous: Revision,
    pub desired: Revision,
    pub restart: bool,
    pub interruption_seconds: u32,
    pub evidence: Digest,
}
#[derive(Clone, Serialize)]
pub enum Operation {
    Issues {
        repository: Inventory,
    },
    Pull {
        source: Source,
        head: String,
        base: String,
        title: String,
    },
    Deploy(Box<Plan>),
    Cancel {
        service: Inventory,
        environment: Inventory,
        active: Digest,
    },
    Admin {
        action: Meta,
        target: Inventory,
        change: Digest,
    },
}
#[derive(Clone, Copy, Debug, Serialize, PartialOrd, Ord, PartialEq, Eq)]
pub enum Effect {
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
}
pub type Effects = BTreeSet<Effect>;
#[derive(Clone, Copy, Debug, Serialize, PartialOrd, Ord, PartialEq, Eq)]
pub enum Lane {
    Green,
    Yellow,
    Red,
}

pub fn classify(tier: Tier, verb: Verb, effects: &Effects) -> Lane {
    let floor = match verb {
        Verb::Meta(_) => Lane::Red,
        Verb::Pull | Verb::Cancel => Lane::Yellow,
        _ if tier == Tier::Restricted => Lane::Yellow,
        _ => Lane::Green,
    };
    effect_floor(floor, effects)
}
fn effect_floor(floor: Lane, effects: &Effects) -> Lane {
    effects.iter().fold(floor, |lane, e| {
        lane.max(match e {
            Effect::Read | Effect::Image => Lane::Green,
            Effect::Config
            | Effect::Network
            | Effect::Publish
            | Effect::Restart
            | Effect::Cancel => Lane::Yellow,
            _ => Lane::Red,
        })
    })
}

impl Plan {
    fn effects(&self) -> Effects {
        let (a, b) = (&self.previous, &self.desired);
        let (x, y) = (&a.config, &b.config);
        [
            (a.artifact != b.artifact, Effect::Image),
            (x.hash != y.hash, Effect::Config),
            (x.mounts != y.mounts, Effect::Mount),
            (x.ports != y.ports || x.routes != y.routes, Effect::Network),
            (x.secrets != y.secrets, Effect::SecretReference),
            (a.data.volumes != b.data.volumes, Effect::Data),
            (
                a.data.migration != b.data.migration || b.data.migration != Migration::None,
                Effect::Migration,
            ),
            (self.restart, Effect::Restart),
        ]
        .into_iter()
        .filter_map(|(changed, e)| changed.then_some(e))
        .collect()
    }
}
impl Operation {
    pub fn resolve(&self) -> (Verb, &Inventory, Effects) {
        match self {
            Self::Issues { repository } => (Verb::Issues, repository, [Effect::Read].into()),
            Self::Pull { source, .. } => (Verb::Pull, &source.repository, [Effect::Publish].into()),
            Self::Deploy(p) => (Verb::Deploy, &p.service, p.effects()),
            Self::Cancel { service, .. } => (Verb::Cancel, service, [Effect::Cancel].into()),
            Self::Admin { action, target, .. } => {
                (Verb::Meta(*action), target, [Effect::Administrative].into())
            }
        }
    }
}
#[derive(Deserialize, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Obligations {
    pub backup: bool,
    pub rehearsal: bool,
    pub soak_seconds: u32,
    pub health_checks: u32,
}
#[derive(Deserialize, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub executor_version: String,
    pub obligations: Obligations,
    pub expires: u32,
    pub nonce: Digest,
    pub idempotency: Digest,
}
#[derive(Clone, Serialize)]
pub struct Intent {
    schema: u8,
    task: Task,
    operation: Operation,
    plan_hash: Digest,
    binding: Binding,
    effects: Effects,
    lane: Lane,
}
impl Intent {
    pub fn new(task: Task, operation: Operation, binding: Binding) -> Result<Self, Error> {
        let (verb, target, effects) = operation.resolve();
        if task.verb != verb
            || task.target != *target
            || effects.is_empty()
            || !task.principal.delegation.is_empty()
            || binding.expires > task.expires
            || binding.executor_version.is_empty()
            || target.provider_id.is_empty()
            || target.generation == 0
            || task.budget == 0
        {
            return Err(Error::Scope);
        }
        let lane = classify(task.principal.tier, verb, &effects);
        let plan_hash = hash(&operation)?;
        Ok(Self {
            schema: 1,
            task,
            operation,
            plan_hash,
            binding,
            effects,
            lane,
        })
    }
    pub fn digest(&self) -> Result<Digest, Error> {
        hash(self)
    }
    pub fn task(&self) -> &Task {
        &self.task
    }
    pub fn operation(&self) -> &Operation {
        &self.operation
    }
    pub fn binding(&self) -> &Binding {
        &self.binding
    }
    pub fn effects(&self) -> &Effects {
        &self.effects
    }
    pub fn lane(&self) -> Lane {
        self.lane
    }
    pub fn plan_hash(&self) -> Digest {
        self.plan_hash
    }
}
impl Serialize for Digest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.hex())
    }
}

/// Opaque inbound connection already bound to the authenticated TLS peer.
pub trait Endpoint: Send + Sync + 'static {
    fn admit_frame(&self, valid: bool) -> impl Future<Output = bool> + Send;
    fn call(&self, request: Request, key: String) -> impl Future<Output = Reply> + Send;
}
#[derive(Serialize)]
pub struct Reply {
    pub status: String,
    pub intent: Option<Digest>,
    pub numbers: Vec<u32>,
}

/// The executor accepts signed admissions and produces observations, never approval.
#[derive(Deserialize, Clone, Copy, Serialize, Debug, PartialEq, Eq)]
pub enum Phase {
    Proposed,
    Planned,
    Admitted,
    Approved,
    Executing,
    Verifying,
    Committed,
    RolledBack,
    Aborted,
    Unknown,
    Reconciled,
}
#[derive(Clone, Serialize)]
pub struct Admission {
    pub intent: Digest,
    pub fence: i64,
    pub expires: u32,
    pub epoch: u32,
}
#[derive(Deserialize, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub intent: Digest,
    pub fence: i64,
    pub phase: Phase,
    pub observed: Digest,
    pub health_checks: u32,
    pub at: u32,
    pub destination: Destination,
    pub ticket_epoch: u32,
    pub expires: u32,
    pub sequence: i64,
    pub observed_epoch: u32,
    pub reason: Reason,
    pub revision: Digest,
    pub ledger: Digest,
    pub previous_ledger: Option<Digest>,
    pub health: Digest,
    pub start: Option<Box<Signed<Receipt>>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    Started,
    Healthy,
    HealthFailed,
}

impl Receipt {
    pub fn message(&self) -> Result<Vec<u8>, Error> {
        canonical(&("receipt-v2", self))
    }
}
#[derive(Deserialize, Serialize, Clone)]
pub struct Signed<T> {
    pub body: T,
    pub signature: Vec<u8>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Veto {
    Signature,
    Replay,
    Expired,
    Stopped,
    Fence,
    Drift,
    Evidence,
    Rollback,
    Busy,
    State,
}
pub struct ExecutionView {
    pub now: u32,
    pub paused: bool,
    pub epoch: u32,
    pub fence: i64,
}
pub trait Executor {
    fn execute(
        &mut self,
        intent: &Intent,
        ticket: &Signed<Admission>,
        view: ExecutionView,
    ) -> impl Future<Output = Result<Signed<Receipt>, Veto>> + Send;
    fn receipt(&self, id: Digest) -> Option<&Signed<Receipt>>;
}

/// A fixture generation is pinned to one broker/executor identity pair.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct EpochFence {
    pub broker: Digest,
    pub executor: Digest,
    pub epoch: u32,
    pub paused: bool,
}

/// Broker request to irreversibly fence one exact reservation. A cancellation
/// has its own admitted intent. Without one, an advanced epoch is mandatory.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Seal {
    pub intent: Digest,
    pub slot: Digest,
    pub fence: i64,
    pub epoch: u32,
    pub expires: u32,
    pub cancellation: Option<Digest>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct NeverStarted {
    pub sequence: i64,
    pub reservation: Seal,
    pub observed: EpochFence,
    pub at: u32,
}

/// Fixture journal lineage is the unique pair of enrolled public identities.
/// The verifier reconstructs the destination from its own pins.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub broker: Digest,
    pub executor: Digest,
    pub slot: Digest,
    pub service_generation: u32,
    pub environment_generation: u32,
}

impl Destination {
    pub fn new(
        broker: Digest,
        executor: Digest,
        service: &Inventory,
        environment: &Inventory,
    ) -> Result<Self, Error> {
        Ok(Self {
            broker,
            executor,
            slot: hash(&(&service.provider_id, &environment.provider_id))?,
            service_generation: service.generation,
            environment_generation: environment.generation,
        })
    }
    pub fn ticket(&self, body: &Admission) -> Result<Vec<u8>, Error> {
        canonical(&("admission-v2", self, body))
    }
    pub fn seal(&self, body: &Seal) -> Result<Vec<u8>, Error> {
        canonical(&("seal-request-v2", self, body))
    }
    pub fn never_started(&self, body: &NeverStarted) -> Result<Vec<u8>, Error> {
        canonical(&("never-started-v3", self, body))
    }
}
