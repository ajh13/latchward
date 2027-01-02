//! D19 fresh challenge clock for one provisioned synthetic stream.
//! Inputs are trusted broker observations in whole seconds. This model
//! neither commits a cursor nor authorizes dispatch.
use super::{
    Fault,
    batch::{Batch, Cursor, MAX_BYTES},
    store::Verifier,
};
use latchward_core::Digest;

pub(crate) const HEARTBEAT_SECONDS: u64 = 900;

#[derive(Clone, Copy)]
pub struct Sample {
    pub wall: u32,
    pub tick: u64,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Age {
    Missing,
    Current(u64),
    HeartbeatDue(u64),
    Stale,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Credit {
    Fresh,
    Retried,
    Duplicate,
}
#[derive(Clone, Copy)]
struct Exchange {
    batch: Digest,
    first: Sample,
    retried: bool,
}
#[derive(Clone, Copy)]
struct Anchor {
    signed: u64,
    upper: u64,
    tick: u64,
}
impl Anchor {
    fn estimate(&self, now: Sample) -> Result<u64, Fault> {
        let delta = now.tick.checked_sub(self.tick).ok_or(Fault::Clock)?;
        self.upper.checked_add(delta).ok_or(Fault::Clock)
    }
}
pub struct Freshness {
    pins: Verifier,
    position: Cursor,
    last: Option<(Digest, u32)>,
    seen: Option<Sample>,
    inflight: Option<Exchange>,
    anchor: Option<Anchor>,
    fault: Option<Fault>,
}
impl Freshness {
    /// Initial provision only. Never use a new clock to continue an old stream.
    pub fn new(pins: Verifier) -> Result<Self, Fault> {
        Ok(Self {
            position: Cursor::genesis(pins.stream())?,
            pins,
            last: None,
            seen: None,
            inflight: None,
            anchor: None,
            fault: None,
        })
    }
    pub fn fault(&self) -> Option<Fault> {
        self.fault
    }
    /// The clock provider must report any loss of elapsed-time continuity.
    /// A new verified catch-up is outside this initial-provision model.
    pub fn lose_continuity(&mut self) {
        self.fault.get_or_insert(Fault::Clock);
    }
    pub fn position(&self) -> Cursor {
        self.position
    }

    fn observe<T>(
        &mut self,
        now: Sample,
        check: impl FnOnce(&mut Self) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        if let Some(reason) = self.fault {
            return Err(reason);
        }
        let result = if self
            .seen
            .is_some_and(|prior| prior.tick > now.tick || prior.wall > now.wall)
        {
            Err(Fault::Clock)
        } else {
            check(self)
        };
        self.seen = Some(now);
        self.fault = result.as_ref().err().copied();
        result
    }
    pub fn status(&mut self, now: Sample) -> Result<Age, Fault> {
        self.observe(now, |clock| {
            let Some(anchor) = &clock.anchor else {
                return Ok(Age::Missing);
            };
            let age = anchor
                .estimate(now)?
                .checked_sub(anchor.signed)
                .ok_or(Fault::Clock)?;
            Ok(match age {
                3600.. => Age::Stale,
                HEARTBEAT_SECONDS.. => Age::HeartbeatDue(age),
                _ => Age::Current(age),
            })
        })
    }
    /// The worker calls begin before *each* send of the outstanding bytes.
    pub fn begin(&mut self, request: &[u8], now: Sample) -> Result<(), Fault> {
        self.begin_checked(request, now, |_, _| Ok(()))
    }
    fn begin_checked(
        &mut self,
        request: &[u8],
        now: Sample,
        check: impl FnOnce(&Batch, bool) -> Result<(), Fault>,
    ) -> Result<(), Fault> {
        self.observe(now, |clock| {
            let decoded = Batch::decode(request, clock.pins.stream(), clock.position)?;
            check(&decoded, clock.inflight.is_some())?;
            let batch = Digest::of(request);
            match &mut clock.inflight {
                Some(pending) if pending.batch == batch => pending.retried = true,
                Some(_) => return Err(Fault::Chain),
                None => {
                    clock.inflight = Some(Exchange {
                        batch,
                        first: now,
                        retried: false,
                    })
                }
            }
            Ok(())
        })
    }
    pub fn confirm(&mut self, request: &[u8], proof: &[u8], now: Sample) -> Result<Credit, Fault> {
        self.observe(now, |clock| clock.verify(request, proof, now))
    }
    fn verify(&mut self, request: &[u8], proof: &[u8], now: Sample) -> Result<Credit, Fault> {
        if request.len() > MAX_BYTES || proof.len() > super::MAX_EVENT_BYTES {
            return Err(Fault::Size);
        }
        let batch = Digest::of(request);
        if self.last.is_some_and(|(id, _)| batch == id)
            && Digest::of(proof) == self.position.checkpoint
        {
            return Ok(Credit::Duplicate);
        }
        let pending = self
            .inflight
            .as_ref()
            .filter(|p| p.batch == batch)
            .ok_or(Fault::Chain)?;
        let verified = self.pins.verify(self.position, request, proof)?;
        let signed = u64::from(verified.at());
        let start = u64::from(pending.first.wall);
        let elapsed = now
            .tick
            .checked_sub(pending.first.tick)
            .ok_or(Fault::Clock)?;
        let end = u64::from(now.wall);
        let earliest = start.min(end.checked_sub(elapsed).ok_or(Fault::Clock)?);
        let latest = end.max(start.checked_add(elapsed).ok_or(Fault::Clock)?);
        if self.last.is_some_and(|(_, at)| verified.at() < at)
            || signed.saturating_add(5) < earliest
            || signed > latest.saturating_add(5)
        {
            return Err(Fault::Clock);
        }
        let credit = if pending.retried {
            // Original response or a later send. The exact signing
            // interval is unknown, so this is never a time sample.
            Credit::Retried
        } else {
            if signed.abs_diff(earliest) > 5 || signed.abs_diff(latest) > 5 {
                return Err(Fault::Clock);
            }
            let uncertainty = latest.checked_sub(earliest).ok_or(Fault::Clock)?;
            let mut upper = signed.checked_add(uncertainty).ok_or(Fault::Clock)?;
            if let Some(anchor) = &self.anchor {
                upper = upper.max(anchor.estimate(now)?)
            }
            self.anchor = Some(Anchor {
                signed,
                upper,
                tick: now.tick,
            });
            Credit::Fresh
        };
        self.position = verified.cursor();
        self.last = Some((batch, verified.at()));
        self.inflight = None;
        Ok(credit)
    }
}
pub mod lag;
