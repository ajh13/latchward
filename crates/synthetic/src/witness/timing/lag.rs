//! One run of the delivery clock. Pending commitments mirror the durable
//! source positions. Only the publisher can supply a commit observation.
use super::*;
use crate::witness::{
    Event,
    batch::{Row, Tip},
};
use std::collections::VecDeque;

#[derive(Debug, PartialEq, Eq)]
pub enum Backlog {
    Unverified,
    CaughtUp,
    Pending(u64),
    Blocked,
}

// Fixed-size owner evidence, independent of the source store. It
// deliberately excludes time credit and the pending event queue.
pub(in crate::witness) struct Continuity {
    position: Cursor,
    last: Option<(Digest, u32)>,
    seen: Option<Sample>,
    inflight: Option<Exchange>,
}
pub struct Lag {
    clock: Freshness,
    pending: VecDeque<(Tip, u64)>,
    catch_up: bool,
}
impl Lag {
    pub fn new(pins: Verifier) -> Result<Self, Fault> {
        Ok(Self {
            clock: Freshness::new(pins)?,
            pending: VecDeque::new(),
            catch_up: false,
        })
    }
    pub(in crate::witness) fn continuity(&self) -> Continuity {
        Continuity {
            position: self.clock.position,
            last: self.clock.last,
            seen: self.clock.seen,
            inflight: self.clock.inflight,
        }
    }
    pub(in crate::witness) fn resume(pins: Verifier, evidence: Continuity) -> Result<Self, Fault> {
        let mut lag = Self::new(pins)?;
        lag.clock.position = evidence.position;
        lag.clock.last = evidence.last;
        lag.clock.inflight = evidence.inflight;
        lag.clock.seen = evidence.seen;
        lag.catch_up = true;
        Ok(lag)
    }
    pub(in crate::witness) fn restore_pending(&mut self, tip: Tip, tick: u64) {
        if tip.sequence > self.position().tip.sequence {
            self.pending.push_back((tip, tick));
        }
    }
    // Keep speculative receipt progress private until the source commits.
    pub(in crate::witness) fn staged(&self) -> Self {
        Self {
            clock: Freshness {
                pins: self.clock.pins.clone(),
                ..self.clock
            },
            pending: self.pending.clone(),
            catch_up: self.catch_up,
        }
    }
    pub(in crate::witness) fn pins(&self) -> &Verifier {
        &self.clock.pins
    }
    // The source has already verified and committed the entire prefix.
    // Broken timing blocks delivery credit without disabling containment writes.
    pub(in crate::witness) fn published(&mut self, tip: Tip, tick: u64) {
        if self.clock.seen.is_some_and(|last| last.tick > tick) {
            self.lose_continuity();
        }
        self.pending.push_back((tip, tick));
    }
    pub fn fault(&self) -> Option<Fault> {
        self.clock.fault()
    }
    pub fn position(&self) -> Cursor {
        self.clock.position()
    }
    pub fn lose_continuity(&mut self) {
        self.clock.lose_continuity()
    }
    fn age(&mut self, now: Sample) -> Result<(Age, Option<u64>), Fault> {
        let proof = self.clock.status(now)?;
        let pending = self
            .pending
            .front()
            .map(|(_, tick)| now.tick.checked_sub(*tick).ok_or(Fault::Clock))
            .transpose()
            .inspect_err(|_| self.clock.lose_continuity())?;
        if proof == Age::Stale || pending.is_some_and(|seconds| seconds >= 300) {
            self.catch_up = true;
        }
        Ok((proof, pending))
    }
    pub fn checkpoint_age(&mut self, now: Sample) -> Result<Age, Fault> {
        self.age(now).map(|(age, _)| age)
    }
    pub fn status(&mut self, now: Sample) -> Result<Backlog, Fault> {
        let (proof, pending) = self.age(now)?;
        Ok(match (proof, pending) {
            _ if self.catch_up => Backlog::Blocked,
            (Age::Missing, _) => Backlog::Unverified,
            (_, None) => Backlog::CaughtUp,
            (_, Some(age)) => Backlog::Pending(age),
        })
    }
    /// Observe each trusted commit exactly once in chain order. Never
    /// infer elapsed age from an event's wall time or a delivery attempt.
    pub fn committed(&mut self, event: Event, now: Sample) -> Result<Tip, Fault> {
        self.age(now)?;
        let prior = self
            .pending
            .back()
            .map_or(self.position().tip, |(tip, _)| *tip);
        let row = self
            .clock
            .observe(now, |c| Row::link(c.pins.stream(), prior, event))?;
        let tip = row.tip();
        self.pending.push_back((tip, now.tick));
        Ok(tip)
    }
    pub fn begin(&mut self, request: &[u8], now: Sample) -> Result<(), Fault> {
        self.age(now)?;
        let rows = &self.pending;
        self.clock.begin_checked(request, now, |batch, retrying| {
            let count = batch.rows.len();
            if count == 0 {
                if !rows.is_empty() && !retrying {
                    return Err(Fault::Chain);
                }
            } else if rows.get(count - 1).map(|(tip, _)| *tip) != Some(batch.manifest().through) {
                return Err(Fault::Chain);
            }
            Ok(())
        })
    }
    pub fn confirm(&mut self, request: &[u8], proof: &[u8], now: Sample) -> Result<Credit, Fault> {
        // Inspect the old prefix before moving the cursor, including
        // replies that land after a deadline with no intervening poll.
        self.age(now)?;
        let credit = self.clock.confirm(request, proof, now)?;
        if credit == Credit::Duplicate {
            return Ok(credit);
        }
        let through = self.position().tip.sequence;
        while self
            .pending
            .front()
            .is_some_and(|(tip, _)| tip.sequence <= through)
        {
            self.pending.pop_front();
        }
        if self.pending.is_empty()
            && matches!(
                self.clock.status(now)?,
                Age::Current(_) | Age::HeartbeatDue(_)
            )
        {
            self.catch_up = false;
        }
        Ok(credit)
    }
}
