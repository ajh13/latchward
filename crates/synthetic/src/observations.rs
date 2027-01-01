//! Service state retained separately from the executor journal. No release operation.
use super::*;
use serde::{Deserialize, Serialize};
use sqlx::SqliteConnection;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub generation: Digest,
    pub intent: Digest,
    pub fence: i64,
    pub phase: Phase,
    pub at: u32,
    pub observed: Digest,
    pub revision: Digest,
    pub ledger: Digest,
    pub previous_ledger: Option<Digest>,
    pub health_checks: u32,
}

#[derive(Clone, Serialize)]
pub struct Observations {
    pub start: Observation,
    pub outcome: Observation,
}

impl Authority {
    pub(super) async fn observe(
        db: &mut SqliteConnection,
        generation: Digest,
        state: &State,
        transition: &Receipt,
        signer: &Ed25519KeyPair,
    ) -> Result<(), Veto> {
        let start = transition.phase == Phase::Verifying;
        if start != state.active.is_some() || state.observed != transition.observed {
            return Err(Veto::Evidence);
        }
        let body = Observation {
            generation,
            intent: transition.intent,
            fence: state.last_fence,
            phase: transition.phase,
            at: transition.at,
            observed: state.observed,
            revision: hash(&state.current).map_err(|_| Veto::Evidence)?,
            ledger: hash(&state.authorized).map_err(|_| Veto::Evidence)?,
            previous_ledger: state
                .active
                .as_ref()
                .map(|a| hash(&a.previous_authorization))
                .transpose()
                .map_err(|_| Veto::Evidence)?,
            health_checks: transition.health_checks,
        };
        let message = canonical(&("service-observation-v1", &body)).map_err(|_| Veto::Evidence)?;
        let signature = signer.try_sign(&message).map_err(|_| Veto::Signature)?;
        sqlx::query("INSERT INTO authority.observations VALUES(?,?,?,?) RETURNING 1")
            .bind(body.intent.hex())
            .bind(start)
            .bind(canonical(&body).map_err(|_| Veto::Evidence)?)
            .bind(signature.as_ref())
            .fetch_one(db)
            .await
            .map_err(|_| Veto::Evidence)?;
        Ok(())
    }
    /// Read only after the exact generation is permanently fenced. The
    /// broker supplies the public key pinned in its original reservation.
    pub async fn observations(
        &self,
        generation: Digest,
        loss: Digest,
        intent: Digest,
        verifier: &[u8],
    ) -> Result<Observations, Veto> {
        let mut db = self.connect(generation, false).await?;
        let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT body,signature FROM observations JOIN binding ON id=? AND loss=?
             WHERE intent=? ORDER BY start DESC",
        )
        .bind(generation.hex())
        .bind(loss.hex())
        .bind(intent.hex())
        .fetch_all(&mut db)
        .await
        .map_err(|_| Veto::Evidence)?;
        let [first, last] = rows.as_slice() else {
            return Err(Veto::Evidence);
        };
        let verify = |(bytes, signature): &(Vec<u8>, Vec<u8>)| -> Result<Observation, Veto> {
            let o: Observation = serde_json::from_slice(bytes).map_err(|_| Veto::Evidence)?;
            if canonical(&o).map_err(|_| Veto::Evidence)? != *bytes
                || o.intent != intent
                || o.generation != generation
            {
                return Err(Veto::Evidence);
            }
            UnparsedPublicKey::new(&ED25519, verifier)
                .verify(
                    &canonical(&("service-observation-v1", &o)).map_err(|_| Veto::Evidence)?,
                    signature,
                )
                .map_err(|_| Veto::Signature)?;
            Ok(o)
        };
        let start = verify(first)?;
        let outcome = verify(last)?;
        if start.phase != Phase::Verifying
            || !matches!(outcome.phase, Phase::Committed | Phase::RolledBack)
            || start.fence != outcome.fence
            || start.at > outcome.at
            || start.previous_ledger.is_none()
            || outcome.previous_ledger.is_some()
        {
            return Err(Veto::Evidence);
        }
        Ok(Observations { start, outcome })
    }
}
