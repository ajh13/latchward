//! One local synthetic worker. Time can escalate a case, never resolve it.
use super::*;
use crate::deployment::Simulation;
use serde_json::json;
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant, MissedTickBehavior, interval, timeout_at};

const SCAN: Duration = Duration::from_secs(5);
const BUDGET: Duration = Duration::from_secs(2);
const INCIDENT: u32 = 30;
const RETRY: u32 = 60;

/// Private operator projection. Receipt is the last verified evidence, if any.
pub struct RecoveryIncident {
    pub slot: Option<Digest>,
    pub intent: Digest,
    pub age_seconds: u32,
    pub admission: Option<Digest>,
    pub receipt: Option<Digest>,
}

struct Held {
    incident: RecoveryIncident,
    version: Option<u32>,
    reported: Option<u32>,
}

impl Broker {
    /// Run alongside the fixture until shutdown. Finish the current scan
    /// before returning. The first pass runs even on immediate shutdown.
    pub async fn recover_until(
        &self,
        sim: &Mutex<Simulation>,
        shutdown: impl Future<Output = ()>,
    ) -> Result<()> {
        let mut ticks = interval(SCAN);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        tokio::pin!(shutdown);
        let mut due = ticks.tick().await;
        loop {
            self.recovery_scan(sim, due).await?;
            tokio::select! {
                biased;
                () = &mut shutdown => return Ok(()),
                next = ticks.tick() => due = next,
            }
        }
    }

    pub async fn recovery_incidents(&self) -> Result<Vec<RecoveryIncident>> {
        let mut db = self.pool.acquire().await?;
        self.incidents(&mut db).await
    }

    pub(super) async fn incidents(&self, db: &mut Db) -> Result<Vec<RecoveryIncident>> {
        Ok(self
            .held(db)
            .await?
            .into_iter()
            .filter(|h| h.reported.is_some() || h.incident.age_seconds >= INCIDENT)
            .map(|h| h.incident)
            .collect())
    }

    async fn held(&self, db: &mut Db) -> Result<Vec<Held>> {
        // Only active deployments. Missing reconstruction records cannot
        // hide a reservation. Age and backoff survive a worker restart.
        let rows = sqlx::query(
            "SELECT a.intent,COALESCE(json_extract(v.event,'$.slot'),a.slot) AS slot,
             (SELECT json_extract(e.event,'$.receipt') FROM audit e
              WHERE json_extract(e.event,'$.intent')=a.intent AND
              json_extract(e.event,'$.kind')='verifying') AS receipt,
             json_extract(v.event,'$.at') AS reserved,
             json_extract(v.event,'$.version') AS version,
             json_extract(v.event,'$.recovery') AS admission,
             (SELECT MAX(json_extract(e.event,'$.at')) FROM audit e
              WHERE json_extract(e.event,'$.intent')=a.intent AND
              json_extract(e.event,'$.kind') IN ('recovery_incident','recovery_retry')) AS reported
             FROM admissions a LEFT JOIN rollouts r USING(intent)
             LEFT JOIN audit v ON json_extract(v.event,'$.intent')=a.intent AND
             json_extract(v.event,'$.kind')='approved'
             WHERE a.active=1 AND (a.slot IS NOT NULL OR r.intent IS NOT NULL) ORDER BY a.fence",
        )
        .fetch_all(db)
        .await?;
        let now = self.now();
        rows.iter()
            .map(|r| {
                let reserved: Option<u32> = r.try_get("reserved")?;
                Ok(Held {
                    incident: RecoveryIncident {
                        slot: r
                            .try_get::<Option<&str>, _>("slot")?
                            .and_then(|slot| Digest::parse(slot).ok()),
                        intent: Digest::parse(r.try_get("intent")?)?,
                        age_seconds: reserved
                            .and_then(|t| now.checked_sub(t))
                            .unwrap_or(INCIDENT),
                        admission: r
                            .try_get::<Option<&str>, _>("admission")?
                            .map(Digest::parse)
                            .transpose()?,
                        receipt: r
                            .try_get::<Option<&str>, _>("receipt")?
                            .map(Digest::parse)
                            .transpose()?,
                    },
                    version: r.try_get("version")?,
                    reported: r.try_get("reported")?,
                })
            })
            .collect()
    }

    pub(super) async fn recovery_scan(&self, sim: &Mutex<Simulation>, due: Instant) -> Result<()> {
        let deadline = due + BUDGET;
        let cases = {
            let mut db = self.pool.acquire().await?;
            self.held(&mut db).await?
        };
        for held in cases {
            if held
                .reported
                .is_some_and(|at| self.now().saturating_sub(at) < RETRY)
            {
                continue;
            }
            if held.incident.age_seconds >= INCIDENT || held.reported.is_some() {
                let kind = if held.reported.is_some() {
                    "recovery_retry"
                } else {
                    "recovery_incident"
                };
                self.recovery_notice(&held, kind).await?;
            }
            // Include the scan and queue in the common deadline. Tokio can
            // poll a ready future once after expiry, so check before entry.
            if Instant::now() < deadline {
                let attempt = async {
                    let mut executor = sim.lock().await;
                    executor.repair(self, held.incident.intent).await
                };
                match timeout_at(deadline, attempt).await {
                    Ok(Ok(_) | Err(Error::Refused(_))) => continue, // Refusals already audited.
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {}
                }
            }
            self.recovery_notice(&held, "recovery_timeout").await?;
        }
        Ok(())
    }

    async fn recovery_notice(&self, held: &Held, kind: &'static str) -> Result<()> {
        let case = &held.incident;
        let mut tx = self.begin().await?;
        // A concurrent receipt or a commit racing cancellation can win.
        // Never overwrite or report a resolved slot as still held.
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM admissions WHERE intent=? AND active=1)",
        )
        .bind(case.intent.hex())
        .fetch_one(&mut *tx)
        .await?;
        if active {
            let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
                .fetch_one(&mut *tx)
                .await?;
            self.append(
                &mut tx,
                json!({"kind":kind,"at":self.now(),"epoch":epoch,
                "policy":self.policy.revision,"version":held.version,"result":"Unknown",
                "slot":case.slot,"intent":case.intent,"age_seconds":case.age_seconds,
                "recovery":case.admission,"receipt":case.receipt}),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
