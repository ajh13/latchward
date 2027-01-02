//! Fixture owner coordinating four fixture stores. No readback or
//! destination selection on the append-only worker interface.
mod recovery;
use super::{
    Fault,
    monitor::{
        Alert, Comparison,
        alerts::Notice,
        history::{Head, Recording},
    },
    source::Publisher,
    store::AppendOnly,
    timing::{Credit, Sample},
};
use latchward_core::Digest;
pub use recovery::{Recovery, RecoveryPins};
use sqlx::SqlitePool;

#[derive(Clone, Copy)]
pub enum Link {
    Online,
    Offline,
    LoseReply,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Incident {
    Unavailable,
    Challenge,
    Interrupted,
    Source(Fault),
    Witness(Fault),
    Monitor(Alert),
    RecordingFailed {
        original: Alert,
        monitor: Box<Alert>,
    },
    AlertStorage {
        original: Alert,
        monitor: Option<Box<Alert>>,
        fault: Box<Fault>,
    },
}

impl Incident {
    fn causes(self) -> (Alert, Option<Box<Alert>>) {
        let reason = match self {
            Self::Unavailable => Alert::Unavailable,
            Self::Challenge => Alert::Challenge,
            Self::Interrupted => Alert::Interrupted,
            Self::Source(fault) => Alert::Source(fault),
            Self::Witness(fault) => Alert::Witness(fault),
            Self::Monitor(alert) => alert,
            Self::RecordingFailed { original, monitor } => return (original, Some(monitor)),
            Self::AlertStorage {
                original, monitor, ..
            } => return (original, monitor),
        };
        (reason, None)
    }

    pub fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Unavailable | Self::Source(Fault::Storage) | Self::Witness(Fault::Storage)
        )
    }
}

pub struct Delivery {
    channel: AppendOnly,
    monitor: Recording,
    blocked: Option<Incident>,
}
impl Delivery {
    pub fn new(channel: AppendOnly, monitor: Recording) -> Self {
        Self {
            channel,
            monitor,
            blocked: None,
        }
    }
    pub fn head(&self) -> Head {
        self.monitor.head()
    }
    pub async fn attempt(
        &mut self,
        source: &mut Publisher,
        db: &SqlitePool,
        challenge: Digest,
        link: Link,
        clock: impl Fn() -> Sample,
        incident: impl FnOnce(&Incident),
    ) -> Result<Credit, Incident> {
        if let Some(blocked) = self.blocked.clone() {
            return Err(blocked).inspect_err(incident);
        }
        // If the future is cancelled, require evidence review before reuse.
        self.blocked = Some(Incident::Interrupted);
        let result = match self.exchange(source, db, challenge, link, clock).await {
            Ok(credit) => Ok(credit),
            Err(e) => Err(self.notify(source, e).await),
        };
        // The outbox and cursor are revalidated on every retry.
        self.blocked = result.as_ref().err().filter(|e| !e.retryable()).cloned();
        result.inspect_err(incident)
    }

    async fn notify(&mut self, source: &Publisher, cause: Incident) -> Incident {
        // Never send source metadata to a foreign monitor.
        if !matches!((self.monitor.identity(),source.identity()),(Ok(a),Ok(b)) if a==b) {
            return cause;
        }
        let notice = Notice {
            cause: cause.clone(),
            source: source.tip(),
            confirmed: self.monitor.confirmed,
            monitor: self.head(),
            gap: self.monitor.gap,
        };
        if let Err(fault) = self.monitor.alerts.append(notice).await {
            let (original, monitor) = cause.causes();
            return Incident::AlertStorage {
                original,
                monitor,
                fault: Box::new(fault),
            };
        }
        cause
    }

    /// A local fault found before transport also needs independent reporting.
    pub async fn halt(&mut self, source: &Publisher, cause: Incident) -> Incident {
        if let Some(blocked) = self.blocked.clone() {
            return blocked;
        }
        self.blocked = Some(Incident::Interrupted);
        let reason = self.notify(source, cause).await;
        self.blocked = Some(reason.clone());
        reason
    }

    /// Agreement alone cannot grant delivery credit. The owner must
    /// also check its worker state and publisher lag under the same lock.
    pub async fn agreement(&mut self, source: &Publisher, db: &SqlitePool) -> Result<(), Incident> {
        if let Some(reason) = self.blocked.clone() {
            return Err(reason);
        }
        let identity = source.identity().map_err(Incident::Source)?;
        if self.monitor.identity().map_err(Incident::Source)? != identity
            || self.channel.identity().map_err(Incident::Witness)? != identity
            || self.monitor.cursor().map_err(Incident::Monitor)? != source.position()
            || self.channel.retained() != source.position()
        {
            return Err(Incident::Monitor(Alert::Diverged));
        }
        source.check_delivery(db).await.map_err(Incident::Source)?;
        self.monitor.check().await.map_err(Incident::Monitor)
    }

    async fn record_fault(&mut self, reason: Incident) -> Incident {
        let (original, _) = reason.clone().causes();
        let recorded = if reason.retryable() {
            self.monitor.failed().await
        } else {
            self.monitor.alarm(original).await
        };
        match recorded {
            Ok(()) => reason,
            Err(monitor) => Incident::RecordingFailed {
                original,
                monitor: Box::new(monitor),
            },
        }
    }

    fn monitor_error(&self, monitor: Alert) -> Incident {
        match self.monitor.failed_alarm() {
            Some(original) => Incident::RecordingFailed {
                original,
                monitor: Box::new(monitor),
            },
            None => Incident::Monitor(monitor),
        }
    }

    async fn exchange(
        &mut self,
        source: &mut Publisher,
        db: &SqlitePool,
        challenge: Digest,
        link: Link,
        clock: impl Fn() -> Sample,
    ) -> Result<Credit, Incident> {
        let identity = source.identity().map_err(Incident::Source)?;
        if self
            .monitor
            .identity()
            .map_err(|_| Incident::Monitor(Alert::Invalid))?
            != identity
        {
            // No metadata or writes to an untrusted monitor.
            return Err(Incident::Source(Fault::Scope));
        }
        if self.channel.identity().map_err(Incident::Witness)? != identity {
            return Err(self.record_fault(Incident::Source(Fault::Scope)).await);
        }
        if self.monitor.cursor().map_err(Incident::Monitor)? != source.position() {
            return Err(self.record_fault(Incident::Monitor(Alert::Diverged)).await);
        }
        // Forward source failures to the owner once, after recording
        // any attempted transport. Only bounded incident codes leave here.
        let request = match source.prepare(db, challenge, clock(), |_| {}).await {
            Ok(bytes) => bytes,
            Err(Fault::Storage) => return Err(Incident::Source(Fault::Storage)),
            Err(e) => return Err(self.record_fault(Incident::Source(e)).await),
        };
        self.monitor
            .attempt(&request)
            .await
            .map_err(|monitor| self.monitor_error(monitor))?;
        let delivered = async {
            if matches!(link, Link::Offline) {
                return Err(Incident::Unavailable);
            }
            let proof = self
                .channel
                .submit(&request)
                .await
                .map_err(Incident::Witness)?;
            if matches!(link, Link::LoseReply) {
                return Err(Incident::Unavailable);
            }
            let credit = source
                .acknowledge(db, &proof, clock(), |_| {})
                .await
                .map_err(Incident::Source)?;
            Ok((credit, proof))
        }
        .await;
        let (credit, proof) = match delivered {
            Ok(result) => result,
            Err(reason) => return Err(self.record_fault(reason).await),
        };
        let comparison = self
            .monitor
            .confirm(&request, Some(&proof))
            .await
            .map_err(|monitor| self.monitor_error(monitor))?;
        if comparison != Comparison::Advanced
            || self.monitor.cursor().map_err(Incident::Monitor)? != source.position()
        {
            return Err(self.record_fault(Incident::Monitor(Alert::Diverged)).await);
        }
        Ok(credit)
    }
}
