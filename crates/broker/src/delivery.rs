//! D19 owner-run scheduling for a single synthetic stream. No broker
//! authority, investigator access or configurable destination.
use latchward_core::Digest;
use latchward_synthetic::witness::{
    Event, Fault,
    batch::Tip,
    delivery::{Delivery, Incident, Link},
    monitor::history::Head,
    source::Publisher,
    timing::{Credit, Sample},
};
use sqlx::{SqliteConnection, SqlitePool};
use std::sync::Arc;
use tokio::{
    sync::{Mutex, Notify},
    time::{Duration, Instant, sleep_until},
};

const POLL: u64 = 5;
const MAX_RETRY: u64 = 30;

pub struct DeliveryQueue {
    db: SqlitePool,
    publisher: Mutex<Publisher>,
    clock: Box<dyn Fn() -> Sample + Send + Sync>,
    wake: Notify,
}

impl DeliveryQueue {
    /// Trusted fixture decision DML only. Signal after the entire group commits.
    pub async fn commit(
        &self,
        events: &[Event],
        decide: impl AsyncFnOnce(&mut SqliteConnection) -> Result<(), Fault>,
        incident: impl FnOnce(&Fault),
    ) -> Result<Tip, Fault> {
        let result = async {
            let mut publisher = self.publisher.lock().await;
            let mut db = self.db.acquire().await?;
            publisher
                .commit(&mut db, events, (self.clock)().tick, decide, |_| {})
                .await
        }
        .await
        .inspect_err(incident)?;
        self.wake.notify_one();
        Ok(result)
    }
}

pub struct DeliveryWorker {
    queue: Arc<DeliveryQueue>,
    delivery: Delivery,
    next: Next,
    delay: u64,
}

enum Next {
    Boot,
    Poll { idle_after: Instant },
    Retry(Instant),
    Refresh,
    Blocked(Incident),
}

impl DeliveryWorker {
    pub fn new(
        source: Publisher,
        db: SqlitePool,
        delivery: Delivery,
        clock: impl Fn() -> Sample + Send + Sync + 'static,
    ) -> (Arc<DeliveryQueue>, Self) {
        let queue = Arc::new(DeliveryQueue {
            publisher: Mutex::new(source),
            db,
            clock: Box::new(clock),
            wake: Notify::new(),
        });
        (
            queue.clone(),
            Self {
                queue,
                delivery,
                next: Next::Boot,
                delay: 1,
            },
        )
    }

    pub fn head(&self) -> Head {
        self.delivery.head()
    }

    /// Finish an exchange before honoring shutdown. A cancelled exchange
    /// requires investigation even if the local cursor already advanced.
    pub async fn run_until(
        &mut self,
        mut link: impl FnMut() -> Link,
        mut report: impl FnMut(Result<Credit, Incident>),
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), Incident> {
        if let Next::Blocked(reason) = self.next {
            return Err(reason);
        }
        tokio::pin!(shutdown);
        loop {
            if let Next::Retry(deadline) = self.next {
                tokio::select! {
                    biased;
                    () = &mut shutdown => return Ok(()),
                    () = sleep_until(deadline) => {}
                }
            }
            let q = &self.queue;
            let mut source = q.publisher.lock().await;
            let due = source
                .delivery_in((q.clock)())
                .map_err(Incident::Source)
                .inspect_err(|e| {
                    self.next = Next::Blocked(*e);
                    report(Err(*e));
                })?;
            let now = Instant::now();
            let deadline = match self.next {
                Next::Retry(_) | Next::Refresh => now,
                // A stalled wall clock can leave even a fresh proof overdue.
                // Limit idle probes only. Never defer a newly committed row.
                Next::Poll { idle_after } if due == 0 && source.tip() == source.position().tip => {
                    idle_after
                }
                _ => now + Duration::from_secs(due.min(POLL)),
            };
            if deadline > now {
                drop(source);
                tokio::select! {
                    biased;
                    () = &mut shutdown => return Ok(()),
                    () = q.wake.notified() => continue,
                    () = sleep_until(deadline) => continue,
                }
            }
            self.next = Next::Blocked(Incident::Interrupted);
            let challenge = crate::identity::random().map(|bytes| Digest::of(&bytes));
            let result = match challenge {
                Ok(id) => {
                    self.delivery
                        .attempt(&mut source, &q.db, id, link(), &q.clock, |_| {})
                        .await
                }
                Err(_) => Err(Incident::Challenge),
            };
            drop(source);
            match &result {
                Ok(credit) => {
                    self.delay = 1;
                    // A replay proves custody but supplies no new time anchor.
                    self.next = if *credit == Credit::Retried {
                        Next::Refresh
                    } else {
                        Next::Poll {
                            idle_after: Instant::now() + Duration::from_secs(POLL),
                        }
                    };
                }
                Err(e) if e.retryable() => {
                    self.next = Next::Retry(Instant::now() + Duration::from_secs(self.delay));
                    self.delay = (self.delay * 2).min(MAX_RETRY);
                }
                Err(e) => {
                    self.next = Next::Blocked(*e);
                    report(Err(*e));
                    return Err(*e);
                }
            }
            report(result);
            tokio::select! {
                biased;
                () = &mut shutdown => return Ok(()),
                () = tokio::task::yield_now() => {}
            }
        }
    }
}
