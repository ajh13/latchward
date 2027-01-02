//! D19 synthetic custody protocol. Broker and witness must accept the
//! exact same canonical event bytes before committing a row.
pub mod batch;
pub mod delivery;
pub mod monitor;
pub mod source;
pub mod store;
pub mod timing;
use latchward_core::{Digest, canonical};
use serde::{Deserialize, Serialize};

pub const EVENT_VERSION: u32 = 1;
pub const MAX_EVENT_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Fault {
    Storage,
    Signature,
    Clock,
    Replay,
    Conflict { reported: Digest, retained: Digest },
    Chain,
    Scope,
    Size,
    Schema,
    Encoding,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Kind {
    Identity,
    Grant,
    Policy,
    Catalog,
    Intent,
    Resolution,
    Review,
    Admission,
    Dispatch,
    Outcome,
    Release,
    Reconciliation,
    Control,
    Restore,
    Invalidation,
    Export,
    SchemaChange,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Outcome {
    Allow,
    Pending,
    Approved,
    NotGranted,
    Denied,
    Disabled,
    PolicyError,
    Stopped,
    Expired,
    Revoked,
    UnknownResource,
    Stale,
    Conflict,
    Replay,
    WrongSender,
    Mismatch,
    Unknown,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub workload: Digest,
    pub task: Digest,
    pub grant: Digest,
    pub version: u32,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub enum Risk {
    Green,
    Yellow,
    Red,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub enum Absence {
    BeforeResolution,
    Unresolved,
    NotApplicable,
    Legacy,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Closure {
    Absent(Absence),
    Resolved {
        catalog_version: u32,
        catalog: Digest,
        resolver: u32,
        graph: Digest,
        lane: Risk,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub version: u32,
    pub at: u32,
    pub epoch: u32,
    pub floor: u32,
    pub invalidated: bool,
    pub kind: Kind,
    pub result: Outcome,
    pub policy: u32,
    pub principal: Option<Principal>,
    pub intent: Option<Digest>,
    pub evidence: Option<Digest>,
    pub closure: Closure,
}
impl Event {
    fn validate(&self) -> Result<(), Fault> {
        if self.kind == Kind::Outcome && self.intent.is_none() {
            return Err(Fault::Schema);
        }
        if self.version != EVENT_VERSION
            || !matches!(self.floor, 1 | 2)
            || self.epoch == 0
            || self.policy == 0
            || self.principal.is_some_and(|p| p.version == 0)
            || matches!(
                self.closure,
                Closure::Resolved {
                    catalog_version: 0,
                    ..
                } | Closure::Resolved { resolver: 0, .. }
            )
        {
            return Err(Fault::Schema);
        }
        if matches!(self.kind, Kind::Admission | Kind::Dispatch | Kind::Release)
            && self.result == Outcome::Allow
            && (self.principal.is_none()
                || self.intent.is_none()
                || self.evidence.is_none()
                || self.invalidated
                || !matches!(
                    (self.floor, self.closure),
                    (1, Closure::Absent(Absence::Legacy)) | (2, Closure::Resolved { .. })
                ))
        {
            return Err(Fault::Schema);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Fault> {
        self.validate()?;
        let bytes = canonical(self).map_err(|_| Fault::Encoding)?;
        if bytes.len() > MAX_EVENT_BYTES {
            return Err(Fault::Size);
        }
        Ok(bytes)
    }

    /// Re-encoding also rejects alternate spellings, reordered fields and
    /// omitted nulls. Never repair unsafe bytes while checking a chain.
    pub fn decode(bytes: &[u8]) -> Result<Self, Fault> {
        if bytes.len() > MAX_EVENT_BYTES {
            return Err(Fault::Size);
        }
        let event: Self = serde_json::from_slice(bytes).map_err(|_| Fault::Schema)?;
        if event.encode()? != bytes {
            return Err(Fault::Encoding);
        }
        Ok(event)
    }
}
#[cfg(test)]
mod tests;
