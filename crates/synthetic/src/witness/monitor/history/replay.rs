//! Read-only drill. No witness or worker handle and no freshness credit.
use super::*;
use sqlx::{Connection, SqliteConnection};

pub struct Evidence {
    gaps: u32,
    last: Cursor,
    at: u32,
    matched: Option<Digest>,
    pending: Pending,
    alarm: Option<Alert>,
    conflict: Option<(Digest, Digest)>,
}
impl Evidence {
    pub fn gaps(&self) -> u32 {
        self.gaps
    }
    pub fn last_good(&self) -> Cursor {
        self.last
    }
    pub fn pending(&self) -> Pending {
        self.pending
    }
    pub fn conflict(&self) -> Option<(Digest, Digest)> {
        self.conflict
    }
    pub fn alarm(&self) -> Option<Alert> {
        self.alarm
    }

    pub async fn read(
        path: &Path,
        pins: &Verifier,
        expected: Head,
        incident: impl FnOnce(&Fault),
    ) -> Result<Self, Fault> {
        Self::load(path, pins, expected).await.inspect_err(incident)
    }
    async fn load(path: &Path, pins: &Verifier, expected: Head) -> Result<Self, Fault> {
        let mut db = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(path)
                .read_only(true)
                .create_if_missing(false),
        )
        .await?;
        let mut tx = db.begin().await?;
        let evidence = Self::replay(&mut tx, pins, expected).await?;
        tx.commit().await?;
        Ok(evidence)
    }
    pub(super) async fn replay(
        db: &mut SqliteConnection,
        pins: &Verifier,
        expected: Head,
    ) -> Result<Self, Fault> {
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM transport")
            .fetch_one(&mut *db)
            .await?;
        if total != i64::from(expected.position) {
            return Err(Fault::Chain);
        }
        let mut evidence = Self {
            gaps: 0,
            last: Cursor::genesis(pins.stream())?,
            at: 0,
            matched: None,
            pending: Pending::Idle,
            alarm: None,
            conflict: None,
        };
        let mut head = Head::genesis(pins)?;
        for position in 1..=expected.position {
            // The signed receipt is a JSON byte array with at most four
            // encoded bytes per octet plus fixed framing.
            let (bytes, link): (Vec<u8>, String) = sqlx::query_as(
                "SELECT record,link FROM transport WHERE position=? AND length(record)<=?",
            )
            .bind(position)
            .bind((4 * crate::witness::MAX_EVENT_BYTES + 1024) as i64)
            .fetch_optional(&mut *db)
            .await?
            .ok_or(Fault::Chain)?;
            head = head.next(&bytes)?;
            if head.link.hex() != link {
                return Err(Fault::Chain);
            }
            let record: Record = serde_json::from_slice(&bytes).map_err(|_| Fault::Schema)?;
            if canonical(&record).map_err(|_| Fault::Encoding)? != bytes {
                return Err(Fault::Encoding);
            }
            evidence.apply(pins, record)?;
        }
        if head != expected {
            return Err(Fault::Chain);
        }
        Ok(evidence)
    }
    fn apply(&mut self, pins: &Verifier, record: Record) -> Result<(), Fault> {
        if self.alarm.is_some() {
            return Err(Fault::Chain);
        }
        let record = match record {
            Record::Recovered { batch, receipt, .. } => {
                self.gaps = self.gaps.checked_add(1).ok_or(Fault::Chain)?;
                Record::Confirmed { batch, receipt }
            }
            other => other,
        };
        match (self.pending, record) {
            (Pending::Idle, Record::Attempt(id)) => self.pending = Pending::Sending(id),
            (Pending::Retry(id), Record::Attempt(next)) if next == id => {
                self.pending = Pending::Sending(id)
            }
            (Pending::Sending(id), Record::Failure(batch)) if batch == id => {
                self.pending = Pending::Retry(id)
            }
            (Pending::Sending(id), Record::Confirmed { batch, receipt }) if batch == id => {
                let (verified, manifest) = pins.retained(self.last, &receipt)?;
                if verified.at() < self.at
                    || manifest.through.floor < self.last.tip.floor
                    || manifest.through.epoch < self.last.tip.epoch
                {
                    return Err(Fault::Chain);
                }
                match manifest.first {
                    None if manifest.through == self.last.tip => {}
                    Some(first)
                        if Some(first) == self.last.tip.sequence.checked_add(1)
                            && manifest.through.sequence >= first => {}
                    _ => return Err(Fault::Chain),
                }
                self.last = verified.cursor();
                self.at = verified.at();
                self.matched = Some(id);
                self.pending = Pending::Idle;
            }
            (Pending::Idle, Record::Duplicate(id)) if Some(id) == self.matched => {}
            (
                state,
                Record::Alarm {
                    batch,
                    reason,
                    conflict,
                },
            ) => {
                let prior = match state {
                    Pending::Idle => None,
                    Pending::Sending(id) | Pending::Retry(id) => Some(id),
                };
                if batch != prior || conflict.is_some() != (reason == Alert::Conflict) {
                    return Err(Fault::Chain);
                }
                self.conflict = conflict;
                self.alarm = Some(reason)
            }
            _ => return Err(Fault::Chain),
        }
        Ok(())
    }
}
