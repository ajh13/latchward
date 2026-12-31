use super::*;

#[tokio::test]
async fn empty_witness_has_one_immutable_identity() {
    let l = lab(41).await;
    let identity: Vec<u8> = sqlx::query_scalar("SELECT identity FROM provision")
        .fetch_one(&l.db)
        .await
        .unwrap();
    for sql in [
        "INSERT OR REPLACE INTO provision VALUES(1,x'01')",
        "DELETE FROM provision",
        "UPDATE provision SET identity=x'00'",
    ] {
        assert!(sqlx::query(sql).execute(&l.db).await.is_err());
    }
    assert_eq!(
        sqlx::query_scalar::<_, Vec<u8>>("SELECT identity FROM provision")
            .fetch_one(&l.db)
            .await
            .unwrap(),
        identity
    );
}

fn fixture(label: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(id(label).bytes()).unwrap()
}
async fn refuse(l: &Lab, pins: &Verifier, label: u8, expected: Cursor, reason: Fault) {
    let mut incidents = Vec::new();
    let rows = count(&l.db).await;
    let result = pins
        .reopen(
            &l._dir.path().join("witness"),
            expected,
            fixture(label),
            || 20,
            |fault| incidents.push(format!("{fault:?}")),
        )
        .await;
    assert_eq!(incidents, [format!("{reason:?}")]);
    assert_eq!(result.err(), Some(reason));
    assert_eq!(count(&l.db).await, rows);
}
#[tokio::test]
async fn wrong_pin_or_signer_cannot_take_an_empty_witness() {
    let l = lab(41).await;
    let other = lab(42).await;
    refuse(&l, &other.verifier, 42, start(), Fault::Scope).await;
    refuse(&l, &l.verifier, 42, start(), Fault::Scope).await;
}

async fn beats(l: &mut Lab) -> (Cursor, Cursor, Vec<u8>, Vec<u8>) {
    let request = batch(stream(), start(), 1);
    let proof = l.channel.submit(&request).await.unwrap();
    let first = l
        .verifier
        .verify(start(), &request, &proof)
        .unwrap()
        .cursor();
    let heartbeat = Batch::new(stream(), first, id(2), vec![])
        .unwrap()
        .encode()
        .unwrap();
    l.clock.store(17, SeqCst);
    let second = l.channel.submit(&heartbeat).await.unwrap();
    let tip = l
        .verifier
        .verify(first, &heartbeat, &second)
        .unwrap()
        .cursor();
    (first, tip, heartbeat, second)
}
#[tokio::test]
async fn cold_replay_preserves_lost_reply_and_witness_time() {
    let mut l = lab(41).await;
    let (first, tip, heartbeat, second) = beats(&mut l).await;
    assert_eq!(first.tip, tip.tip);
    refuse(&l, &l.verifier, 41, first, Fault::Chain).await;
    let wrong_head = Cursor {
        checkpoint: id(40),
        ..tip
    };
    refuse(&l, &l.verifier, 41, wrong_head, Fault::Chain).await;
    drop(l.channel);
    let clock = l.clock.clone();
    let mut incidents = vec![];
    l.channel = l
        .verifier
        .reopen(
            &l._dir.path().join("witness"),
            tip,
            fixture(41),
            move || clock.load(SeqCst),
            |fault| incidents.push(format!("{fault:?}")),
        )
        .await
        .unwrap();
    assert!(incidents.is_empty());
    assert_eq!(l.channel.submit(&heartbeat).await.unwrap(), second);
    assert_eq!(count(&l.db).await, 2);
    l.clock.store(16, SeqCst);
    let next = batch(stream(), tip, 3);
    rejected(&mut l, &next, Fault::Clock).await;
    l.clock.store(18, SeqCst);
    let proof = l.channel.submit(&next).await.unwrap();
    assert_eq!(
        l.verifier
            .verify(tip, &next, &proof)
            .unwrap()
            .cursor()
            .number,
        3
    );
}
#[tokio::test]
async fn retained_tip_cannot_hide_a_damaged_prefix() {
    for damage in [
        "DROP TRIGGER custody_unique",
        "DROP TRIGGER custody_permanent; DELETE FROM custody WHERE number=1",
        "DROP TRIGGER custody_permanent; DELETE FROM custody WHERE number=2",
        "DROP TRIGGER custody_immutable; UPDATE custody SET receipt=(SELECT receipt FROM custody WHERE number=2) WHERE number=1",
        "DROP TRIGGER custody_immutable; UPDATE custody SET challenge='other' WHERE number=1",
        "DROP TRIGGER custody_immutable; UPDATE custody SET digest='other' WHERE number=1",
        "DROP TRIGGER ingress_permanent; DELETE FROM ingress WHERE seq=1",
        "DROP TRIGGER ingress_immutable; UPDATE ingress SET at=0 WHERE seq=1",
    ] {
        let mut l = lab(41).await;
        let (_, tip, _, _) = beats(&mut l).await;
        sqlx::raw_sql(damage).execute(&l.db).await.unwrap();
        // Put the exact guard back so the schema pin cannot mask a replay bug.
        if let Some((drop, _)) = damage.split_once(';') {
            let name = drop.strip_prefix("DROP TRIGGER ").unwrap();
            let ddl = include_str!("../../../../synthetic/src/witness/store.sql")
                .lines()
                .find(|line| line.starts_with("CREATE TRIGGER ") && line.contains(name))
                .unwrap();
            sqlx::raw_sql(ddl).execute(&l.db).await.unwrap();
        }
        refuse(&l, &l.verifier, 41, tip, Fault::Chain).await;
    }
}
