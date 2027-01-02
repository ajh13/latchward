//! D19 owner-run scheduling for a single synthetic stream. No broker
//! authority, investigator access or configurable destination.
use latchward_core::Digest;
use latchward_synthetic::witness::{
    Event, Fault,
    batch::Tip,
    delivery::{Delivery, Incident, Link, RecoveryPins},
    monitor::{alerts::AlertPin, history::Head},
    source::Publisher,
    timing::{Credit, Sample, lag::Backlog},
};
use sqlx::{SqliteConnection, SqlitePool};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::{
    sync::{Mutex, Notify},
    time::{Duration, Instant, sleep_until},
};

const POLL: u64 = 5;
const MAX_RETRY: u64 = 30;

pub struct DeliveryQueue {
    db: SqlitePool,
    state: Mutex<State>,
    clock: Box<dyn Fn() -> Sample + Send + Sync>,
    wake: Notify,
    worker_present: AtomicBool,
}

impl DeliveryQueue {
    /// Trusted fixture decision DML only. Signal after the entire group commits.
    pub async fn commit(
        &self,
        events: &[Event],
        decide: impl AsyncFnOnce(&mut SqliteConnection) -> Result<(), Fault>,
        incident: impl FnOnce(&Fault),
    ) -> Result<Tip, Fault> {
        let mut state = self.state.lock().await;
        let result = async {
            let mut db = self.db.acquire().await?;
            state
                .publisher
                .commit(&mut db, events, (self.clock)().tick, decide, |_| {})
                .await
        }
        .await;
        if let Err(fault) = result {
            state.stop(Incident::Source(fault)).await;
            incident(&fault);
        }
        drop(state);
        self.wake.notify_one();
        result
    }

    /// The owner can retain the independent alert pin even when no
    /// worker or healthy source checkpoint is available.
    pub async fn alert_pin(&self) -> AlertPin {
        self.state.lock().await.delivery.alert_pin()
    }

    /// The only health input for future broker lag enforcement. No access
    /// authority follows from this snapshot, including for Red requests.
    pub async fn health(&self) -> Backlog {
        let mut state = self.state.lock().await;
        if !self.worker_present.load(Ordering::Acquire) {
            state.stop(Incident::Interrupted).await;
            return Backlog::Blocked;
        }
        let State {
            publisher,
            delivery,
            next,
            ..
        } = &mut *state;
        match next {
            Next::Blocked(_) | Next::Retry(_) | Next::Refresh => return Backlog::Blocked,
            Next::Boot => return Backlog::Unverified,
            Next::Poll { .. } => {}
        }
        let result = match delivery.agreement(publisher, &self.db).await {
            Ok(()) => publisher.backlog((self.clock)()).map_err(Incident::Source),
            Err(fault) => Err(fault),
        };
        match result {
            Ok(lag) if self.worker_present.load(Ordering::Acquire) => lag,
            Ok(_) => {
                state.stop(Incident::Interrupted).await;
                Backlog::Blocked
            }
            Err(reason) => {
                state.stop(reason).await;
                self.wake.notify_one();
                Backlog::Blocked
            }
        }
    }
}

pub struct DeliveryWorker {
    queue: Arc<DeliveryQueue>,
    head: Head,
}

impl Drop for DeliveryWorker {
    fn drop(&mut self) {
        self.queue.worker_present.store(false, Ordering::Release);
    }
}

struct State {
    publisher: Publisher,
    delivery: Delivery,
    next: Next,
    delay: u64,
}
impl State {
    async fn stop(&mut self, reason: Incident) -> Incident {
        if let Next::Blocked(prior) = &self.next {
            return prior.clone();
        }
        self.next = Next::Blocked(Incident::Interrupted);
        let fault = self.delivery.halt(&self.publisher, reason).await;
        self.next = Next::Blocked(fault.clone());
        fault
    }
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
        let head = delivery.head();
        let queue = Arc::new(DeliveryQueue {
            state: Mutex::new(State {
                publisher: source,
                delivery,
                next: Next::Boot,
                delay: 1,
            }),
            db,
            clock: Box::new(clock),
            wake: Notify::new(),
            worker_present: AtomicBool::new(true),
        });
        (queue.clone(), Self { queue, head })
    }

    pub fn head(&self) -> Head {
        self.head
    }
    pub async fn pins(&self) -> Result<RecoveryPins, Fault> {
        let state = self.queue.state.lock().await;
        state.delivery.pins(&state.publisher)
    }
    pub async fn health(&self) -> Backlog {
        self.queue.health().await
    }

    /// Finish an exchange before honoring shutdown. A cancelled exchange
    /// requires investigation even if the local cursor already advanced.
    pub async fn run_until(
        &mut self,
        mut link: impl FnMut() -> Link,
        mut report: impl FnMut(Result<Credit, Incident>),
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), Incident> {
        tokio::pin!(shutdown);
        let q = &self.queue;
        loop {
            let mut state = q.state.lock().await;
            if let Next::Blocked(reason) = &state.next {
                return Err(reason.clone());
            }
            if let Next::Retry(deadline) = state.next
                && deadline > Instant::now()
            {
                drop(state);
                tokio::select! {
                    biased;
                    () = &mut shutdown => return Ok(()),
                    () = q.wake.notified() => continue,
                    () = sleep_until(deadline) => continue,
                }
            }
            let due = match state.publisher.delivery_in((q.clock)()) {
                Ok(due) => due,
                Err(fault) => {
                    let e = state.stop(Incident::Source(fault)).await;
                    drop(state);
                    report(Err(e.clone()));
                    return Err(e);
                }
            };
            let now = Instant::now();
            let deadline = match state.next {
                Next::Retry(_) | Next::Refresh => now,
                // A stalled wall clock can leave even a fresh proof overdue.
                // Limit idle probes only. Never defer a newly committed row.
                Next::Poll { idle_after }
                    if due == 0 && state.publisher.tip() == state.publisher.position().tip =>
                {
                    idle_after
                }
                _ => now + Duration::from_secs(due.min(POLL)),
            };
            if deadline > now {
                drop(state);
                tokio::select! {
                    biased;
                    () = &mut shutdown => return Ok(()),
                    () = q.wake.notified() => continue,
                    () = sleep_until(deadline) => continue,
                }
            }
            state.next = Next::Blocked(Incident::Interrupted);
            let challenge = crate::identity::random().map(|bytes| Digest::of(&bytes));
            let State {
                publisher,
                delivery,
                ..
            } = &mut *state;
            let result = match challenge {
                Ok(id) => {
                    delivery
                        .attempt(publisher, &q.db, id, link(), &q.clock, |_| {})
                        .await
                }
                Err(_) => Err(delivery.halt(publisher, Incident::Challenge).await),
            };
            self.head = delivery.head();
            match &result {
                Ok(credit) => {
                    state.delay = 1;
                    // A replay proves custody but supplies no new time anchor.
                    state.next = if *credit == Credit::Retried {
                        Next::Refresh
                    } else {
                        Next::Poll {
                            idle_after: Instant::now() + Duration::from_secs(POLL),
                        }
                    };
                }
                Err(e) if e.retryable() => {
                    state.next = Next::Retry(Instant::now() + Duration::from_secs(state.delay));
                    state.delay = (state.delay * 2).min(MAX_RETRY);
                }
                Err(e) => {
                    state.next = Next::Blocked(e.clone());
                    drop(state);
                    report(Err(e.clone()));
                    return Err(e.clone());
                }
            }
            drop(state);
            report(result);
            tokio::select! {
                biased;
                () = &mut shutdown => return Ok(()),
                () = tokio::task::yield_now() => {}
            }
        }
    }
}
