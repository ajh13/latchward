//! Owner-held fixture. Only the witness supplies the independent copy.
//! The worker receives neither this handle nor any checkpoint read API.
pub mod alerts;
pub mod history;
use super::{MAX_EVENT_BYTES, batch::Cursor, store::Verifier};
use latchward_core::Digest;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Alert {
    Source(super::Fault),
    Witness(super::Fault),
    Unavailable,
    Challenge,
    Interrupted,
    Diverged,
    MissingBroker,
    MissingWitness,
    Offline,
    Conflict,
    Invalid,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Observation {
    AwaitingInitial,
    Matched,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Comparison {
    Advanced,
    Duplicate,
}
struct Match {
    before: Cursor,
    request: Digest,
    at: u32,
    proof: Vec<u8>,
}
pub struct Monitor {
    feed: SqlitePool,
    pins: Verifier,
    last: Cursor,
    matched: Option<Match>,
    conflict: Option<(Digest, Digest)>,
    alarm: Option<Alert>,
}
impl Monitor {
    pub(super) fn new(path: &Path, pins: Verifier, last: Cursor) -> Self {
        let feed = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_lazy_with(
                SqliteConnectOptions::new()
                    .filename(path)
                    .read_only(true)
                    .create_if_missing(false),
            );
        Self {
            feed,
            pins,
            last,
            matched: None,
            conflict: None,
            alarm: None,
        }
    }
    pub fn last_good(&self) -> Cursor {
        self.last
    }
    pub fn alarm(&self) -> Option<Alert> {
        self.alarm
    }

    /// Commitments to the reported and independently read copies, in that order.
    pub fn conflict(&self) -> Option<(Digest, Digest)> {
        self.conflict
    }

    /// Check the retained witness head even if the broker has gone silent.
    /// No initial confirmation means there is no head to check yet.
    pub async fn recheck(&mut self) -> Result<Observation, Alert> {
        if let Some(alarm) = self.alarm {
            return Err(alarm);
        }
        let Some(last) = &self.matched else {
            return Ok(Observation::AwaitingInitial);
        };
        let proof = last.proof.clone();
        let result = self
            .compare_copy(self.last.number, &proof)
            .await
            .map(|()| Observation::Matched);
        if let Err(alarm) = result {
            self.alarm = Some(alarm)
        }
        result
    }

    /// Check a claimed confirmation. A transport failure before a claim
    /// is not a confirmation. Only a new successful match advances state.
    pub async fn compare(
        &mut self,
        request: &[u8],
        reported: Option<&[u8]>,
    ) -> Result<Comparison, Alert> {
        if let Some(alarm) = self.alarm {
            return Err(alarm);
        }
        let result = self.check(request, reported).await;
        if let Err(alarm) = result {
            self.alarm = Some(alarm)
        }
        result
    }
    async fn check(
        &mut self,
        request: &[u8],
        reported: Option<&[u8]>,
    ) -> Result<Comparison, Alert> {
        let proof = reported.ok_or(Alert::MissingBroker)?;
        if proof.len() > MAX_EVENT_BYTES || request.len() > super::batch::MAX_BYTES {
            return Err(Alert::Invalid);
        }
        let digest = Digest::of(request);
        let duplicate = if let Some(prior) = self.matched.as_ref().filter(|m| m.request == digest) {
            if prior.proof != proof {
                // Verify against the original predecessor. Only a second
                // authentic signature over this exact request proves a fork.
                self.pins
                    .verify(prior.before, request, proof)
                    .map_err(|_| Alert::Invalid)?;
                self.conflict = Some((Digest::of(proof), self.last.checkpoint));
                return Err(Alert::Conflict);
            }
            true
        } else {
            false
        };
        let next = if duplicate {
            None
        } else {
            let verified = self
                .pins
                .verify(self.last, request, proof)
                .map_err(|_| Alert::Invalid)?;
            if self
                .matched
                .as_ref()
                .is_some_and(|prior| verified.at() < prior.at)
            {
                return Err(Alert::Invalid);
            }
            Some(verified)
        };
        let number = next.map_or(self.last, |v| v.cursor()).number;
        self.compare_copy(number, proof).await?;
        if let Some(verified) = next {
            let before = self.last;
            self.last = verified.cursor();
            self.matched = Some(Match {
                before,
                request: digest,
                at: verified.at(),
                proof: proof.to_vec(),
            });
            Ok(Comparison::Advanced)
        } else {
            Ok(Comparison::Duplicate)
        }
    }
    async fn compare_copy(&mut self, number: u32, proof: &[u8]) -> Result<(), Alert> {
        // One snapshot. A matching new receipt cannot mask deletion or
        // replacement of the checkpoint we independently retained.
        let (independent, prior): (Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
            "SELECT receipt,(SELECT receipt FROM custody WHERE number=?1 AND length(receipt)<=?2)
             FROM custody WHERE number=?3 AND length(receipt)<=?2",
        )
        .bind(self.last.number)
        .bind(MAX_EVENT_BYTES as i64)
        .bind(number)
        .fetch_optional(&self.feed)
        .await
        .map_err(|_| Alert::Offline)?
        .ok_or(Alert::MissingWitness)?;
        if let Some(last) = &self.matched {
            let retained = prior.ok_or(Alert::MissingWitness)?;
            if retained != last.proof {
                self.conflict = Some((self.last.checkpoint, Digest::of(&retained)));
                return Err(Alert::Conflict);
            }
        }
        if independent != proof {
            self.conflict = Some((Digest::of(proof), Digest::of(&independent)));
            return Err(Alert::Conflict);
        }
        Ok(())
    }
}
