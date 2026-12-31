use super::*;
use aws_lc_rs::signature::Ed25519KeyPair;
use latchward_synthetic::witness::{Event, Principal, batch::Row};
use latchward_synthetic::witness::{batch::*, store::*, *};

fn id(n: u8) -> Digest {
    Digest::of(&[n])
}
fn stream() -> Stream {
    Stream {
        owner: id(1),
        source: id(2),
        stream: id(3),
        generation: 1,
    }
}
fn start() -> Cursor {
    Cursor::genesis(stream()).unwrap()
}
fn event() -> Event {
    Event {
        version: 1,
        at: 10,
        epoch: 3,
        floor: 2,
        invalidated: false,
        kind: Kind::Admission,
        result: Outcome::Allow,
        policy: 2,
        principal: Some(Principal {
            workload: id(8),
            task: id(9),
            grant: id(10),
            version: 1,
        }),
        intent: Some(id(11)),
        evidence: Some(id(12)),
        closure: Closure::Resolved {
            catalog_version: 1,
            catalog: id(13),
            resolver: 2,
            graph: id(14),
            lane: Risk::Red,
        },
    }
}
fn batch(s: Stream, c: Cursor, challenge: u8) -> Vec<u8> {
    let r = Row::link(s, c.tip, event()).unwrap();
    Batch::new(s, c, id(challenge), vec![r])
        .unwrap()
        .encode()
        .unwrap()
}
struct Lab {
    _dir: tempfile::TempDir,
    db: SqlitePool,
    channel: AppendOnly,
    monitor: latchward_synthetic::witness::monitor::Monitor,
    verifier: Verifier,
    clock: Arc<AtomicU32>,
}
async fn lab(label: u8) -> Lab {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("witness");
    let clock = Arc::new(AtomicU32::new(12));
    let time = clock.clone();
    // Deterministic, public test labels only.
    let signer = Ed25519KeyPair::from_seed_unchecked(id(label).bytes()).unwrap();
    let (channel, monitor, verifier) =
        AppendOnly::create(&path, stream(), id(15), signer, move || time.load(SeqCst))
            .await
            .unwrap();
    let db = SqlitePool::connect_with(SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    Lab {
        _dir: dir,
        db,
        channel,
        monitor,
        verifier,
        clock,
    }
}
async fn count(db: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM custody")
        .fetch_one(db)
        .await
        .unwrap()
}
async fn rejected(l: &mut Lab, bytes: &[u8], reason: Fault) {
    let before = count(&l.db).await;
    assert_eq!(l.channel.submit(bytes).await.err().as_ref(), Some(&reason));
    assert_eq!(count(&l.db).await, before);
    let code: String = sqlx::query_scalar("SELECT result FROM ingress ORDER BY seq DESC LIMIT 1")
        .fetch_one(&l.db)
        .await
        .unwrap();
    assert_eq!(code, format!("{reason:?}"));
}
#[tokio::test]
async fn append_only_stream() {
    let mut l = lab(41).await;
    let first = batch(stream(), start(), 1);
    let proof = l.channel.submit(&first).await.unwrap();
    let c = l.verifier.verify(start(), &first, &proof).unwrap();
    assert_eq!(c.cursor().tip.sequence, 1);
    assert_eq!(c.at(), 12);
    l.clock.store(13, SeqCst);
    let second = batch(stream(), c.cursor(), 2);
    let next = l.channel.submit(&second).await.unwrap();
    let d = l.verifier.verify(c.cursor(), &second, &next).unwrap();
    assert_eq!(d.cursor().number, 2);
    assert_eq!(l.channel.submit(&first).await.unwrap(), proof);
    assert_eq!(count(&l.db).await, 2);
    rejected(&mut l, &batch(stream(), start(), 3), Fault::Chain).await;
    rejected(&mut l, &batch(stream(), d.cursor(), 1), Fault::Replay).await;
    let wrong = Stream {
        generation: 2,
        ..stream()
    };
    rejected(
        &mut l,
        &batch(wrong, Cursor::genesis(wrong).unwrap(), 4),
        Fault::Scope,
    )
    .await;
    rejected(&mut l, b"untrusted-string", Fault::Schema).await;
    for sql in [
        "DELETE FROM custody",
        "UPDATE custody SET receipt=x'00'",
        "DELETE FROM ingress",
        "UPDATE ingress SET result='ok'",
        "INSERT OR REPLACE INTO custody SELECT * FROM custody WHERE number=1",
        "INSERT OR REPLACE INTO custody SELECT 5,digest,challenge,request,receipt FROM custody WHERE number=2",
        "INSERT OR REPLACE INTO ingress SELECT * FROM ingress WHERE seq=1",
    ] {
        assert!(sqlx::query(sql).execute(&l.db).await.is_err());
    }
}
#[tokio::test]
async fn forged_or_stale_receipt_cannot_advance() {
    let mut l = lab(41).await;
    let mut other = lab(42).await;
    let bytes = batch(stream(), start(), 1);
    let proof = l.channel.submit(&bytes).await.unwrap();
    let ok = l.verifier.verify(start(), &bytes, &proof).unwrap();
    assert!(l.verifier.verify(ok.cursor(), &bytes, &proof).is_err());
    assert!(
        l.verifier
            .verify(start(), &batch(stream(), start(), 2), &proof)
            .is_err()
    );
    let wrong = other.channel.submit(&bytes).await.unwrap();
    assert!(l.verifier.verify(start(), &bytes, &wrong).is_err());
    let mut changed: serde_json::Value = serde_json::from_slice(&proof).unwrap();
    changed["body"]["at"] = 13.into();
    assert!(
        l.verifier
            .verify(start(), &bytes, &canonical(&changed).unwrap())
            .is_err()
    );
}
#[tokio::test]
async fn custody_and_ingress_commit_before_receipt() {
    let mut l = lab(41).await;
    let bytes = batch(stream(), start(), 1);
    sqlx::query(
        "CREATE TRIGGER offline BEFORE INSERT ON ingress BEGIN SELECT RAISE(ABORT,'offline'); END;",
    )
    .execute(&l.db)
    .await
    .unwrap();
    assert_eq!(l.channel.submit(&bytes).await.err(), Some(Fault::Storage));
    assert_eq!(count(&l.db).await, 0);
    sqlx::query("DROP TRIGGER offline")
        .execute(&l.db)
        .await
        .unwrap();
    let proof = l.channel.submit(&bytes).await.unwrap();
    let c = l.verifier.verify(start(), &bytes, &proof).unwrap();
    assert_eq!(count(&l.db).await, 1);
    let heartbeat = Batch::new(stream(), c.cursor(), id(2), vec![])
        .unwrap()
        .encode()
        .unwrap();
    l.clock.store(11, SeqCst);
    rejected(&mut l, &heartbeat, Fault::Clock).await;
    l.clock.store(14, SeqCst);
    let beat = l.channel.submit(&heartbeat).await.unwrap();
    let d = l.verifier.verify(c.cursor(), &heartbeat, &beat).unwrap();
    assert_eq!(d.cursor().tip, c.cursor().tip);
    assert_eq!(d.cursor().number, 2);
}
mod history;
mod lag;
mod monitor;
mod reopen;
mod source;
mod timing;

#[tokio::test]
async fn skipped_custody_or_ingress_never_returns_a_receipt() {
    for sql in [
        "CREATE TRIGGER offline BEFORE INSERT ON custody BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TRIGGER offline BEFORE INSERT ON ingress BEGIN SELECT RAISE(IGNORE); END",
    ] {
        let mut l = lab(41).await;
        sqlx::query(sql).execute(&l.db).await.unwrap();
        let a = batch(stream(), start(), 1);
        assert_eq!(l.channel.submit(&a).await.err(), Some(Fault::Storage));
        assert_eq!(count(&l.db).await, 0);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ingress")
                .fetch_one(&l.db)
                .await
                .unwrap(),
            0
        );
        sqlx::query("DROP TRIGGER offline")
            .execute(&l.db)
            .await
            .unwrap();
        let p = l.channel.submit(&a).await.unwrap();
        assert_eq!(
            l.verifier.verify(start(), &a, &p).unwrap().cursor().number,
            1
        );
    }
}
