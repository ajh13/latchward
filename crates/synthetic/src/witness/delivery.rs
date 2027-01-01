//! Fixture owner coordinating three independent stores. No readback or
//! destination selection on the append-only worker interface.
use super::{
    Fault,
    monitor::{
        Alert, Comparison,
        history::{Head, Recording},
    },
    source::Publisher,
    store::AppendOnly,
    timing::{Credit, Sample},
};
use latchward_core::Digest;
use sqlx::SqlitePool;

#[derive(Clone, Copy)]
pub enum Link {
    Online,
    Offline,
    LoseReply,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Incident {
    Unavailable,
    Interrupted,
    Source(Fault),
    Witness(Fault),
    Monitor(Alert),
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
        if let Some(blocked) = self.blocked {
            return Err(blocked).inspect_err(incident);
        }
        // If the future is cancelled, require evidence review before reuse.
        self.blocked = Some(Incident::Interrupted);
        let result = self.exchange(source, db, challenge, link, clock).await;
        self.blocked = match result {
            // The outbox and cursor are revalidated on every attempt.
            // Retrying delivery grants no protected access during an outage.
            Ok(_)
            | Err(
                Incident::Unavailable
                | Incident::Source(Fault::Storage)
                | Incident::Witness(Fault::Storage),
            ) => None,
            Err(reason) => Some(reason),
        };
        result.inspect_err(incident)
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
        if self.channel.identity().map_err(Incident::Witness)? != identity
            || self
                .monitor
                .identity()
                .map_err(|_| Incident::Monitor(Alert::Invalid))?
                != identity
        {
            return Err(Incident::Source(Fault::Scope));
        }
        if self.monitor.cursor().map_err(Incident::Monitor)? != source.position() {
            return Err(Incident::Monitor(Alert::Conflict));
        }
        // Forward source failures to the owner once, after recording
        // any attempted transport. Only bounded incident codes leave here.
        let request = source
            .prepare(db, challenge, clock(), |_| {})
            .await
            .map_err(Incident::Source)?;
        self.monitor
            .attempt(&request)
            .await
            .map_err(Incident::Monitor)?;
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
            Err(reason) => {
                self.monitor.failed().await.map_err(Incident::Monitor)?;
                return Err(reason);
            }
        };
        let comparison = self
            .monitor
            .confirm(&request, Some(&proof))
            .await
            .map_err(Incident::Monitor)?;
        if comparison != Comparison::Advanced
            || self.monitor.cursor().map_err(Incident::Monitor)? != source.position()
        {
            return Err(Incident::Monitor(Alert::Conflict));
        }
        Ok(credit)
    }
}
