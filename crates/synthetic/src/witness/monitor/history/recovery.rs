use super::*;
use crate::witness::{delivery::Incident, monitor::alerts::AlertPin};

impl Recording {
    pub(in crate::witness) async fn recover(
        path: &Path,
        witness: &Path,
        pins: &Verifier,
        head: Head,
        alert_pin: AlertPin,
        request: &[u8],
        proof: &[u8],
    ) -> Result<Self, Fault> {
        let (alerts, notice) = Journal::reopen(path, pins, alert_pin).await?;
        let batch = Digest::of(request);
        if notice.cause != Incident::Monitor(Alert::Offline)
            || notice.gap != Some((batch, Digest::of(proof)))
            || notice.monitor != head
        {
            return Err(Fault::Chain);
        }
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(false)
                .synchronous(SqliteSynchronous::Full),
        )
        .await?;
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        if alerts::schema(&mut tx).await? != alert_pin.monitor_schema {
            return Err(Fault::Chain);
        }
        let evidence = Evidence::replay(&mut tx, pins, head).await?;
        if evidence.alarm().is_some()
            || evidence.pending() != Pending::Sending(batch)
            || evidence.last_good() != notice.confirmed
        {
            return Err(Fault::Chain);
        }
        // The owner has replayed the full witness prefix. Check the
        // exact signed successor of the monitor's last durable match.
        let mut monitor = Monitor::new(witness, pins.clone(), evidence.last_good());
        let compared = monitor
            .compare(request, Some(proof))
            .await
            .map_err(|_| Fault::Chain)?;
        if compared != Comparison::Advanced {
            return Err(Fault::Chain);
        }
        let head = head
            .write(
                &mut tx,
                Record::Recovered {
                    batch,
                    receipt: proof.to_vec(),
                    outage: alert_pin.link,
                },
            )
            .await?;
        tx.commit().await?;
        Ok(Self {
            alerts,
            confirmed: monitor.last_good(),
            gap: None,
            monitor,
            pool,
            head,
            pending: Pending::Idle,
            blocked: None,
            failed_alarm: None,
        })
    }
}
