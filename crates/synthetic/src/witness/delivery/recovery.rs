//! Exclusive fixture-owner recovery. All expected pins are supplied from
//! outside the four files and the previous writers must be gone.
use super::*;
use crate::witness::{
    batch::Cursor, monitor::alerts::AlertPin, source::SourcePin, store::Verifier,
};
use aws_lc_rs::signature::Ed25519KeyPair;
use std::path::Path;

pub struct RecoveryPins {
    pub source: SourcePin,
    pub witness: Cursor,
    pub monitor: Head,
    pub alerts: AlertPin,
}

impl Delivery {
    pub fn alert_pin(&self) -> AlertPin {
        self.monitor.alerts.pin
    }

    pub fn pins(&self, source: &Publisher) -> Result<RecoveryPins, Fault> {
        Ok(RecoveryPins {
            source: source.checkpoint()?,
            witness: self.channel.retained(),
            monitor: self.head(),
            alerts: self.alert_pin(),
        })
    }
}

pub struct Recovery<'a> {
    pub verifier: &'a Verifier,
    pub db: &'a SqlitePool,
    pub run: Digest,
    pub witness: &'a Path,
    pub monitor: &'a Path,
    pub expected: RecoveryPins,
}

impl Recovery<'_> {
    pub async fn resume(
        self,
        signer: Ed25519KeyPair,
        clock: impl Fn() -> u32 + Send + Sync + 'static,
        now: Sample,
        incident: impl FnOnce(&Fault),
    ) -> Result<(Publisher, Delivery), Fault> {
        async {
            let expected = self.expected;
            let source = Publisher::reopen(
                self.db,
                self.verifier,
                self.run,
                expected.source,
                now,
                |_| {},
            )
            .await?;
            let channel = self
                .verifier
                .reopen(self.witness, expected.witness, signer, clock, |_| {})
                .await?;
            if source.position() != expected.witness {
                return Err(Fault::Chain);
            }
            let (request, proof) = source.last_confirmation(self.db).await?;
            let monitor = Recording::recover(
                self.monitor,
                self.witness,
                self.verifier,
                expected.monitor,
                expected.alerts,
                &request,
                &proof,
            )
            .await?;
            Ok((source, Delivery::new(channel, monitor)))
        }
        .await
        .inspect_err(incident)
    }
}
