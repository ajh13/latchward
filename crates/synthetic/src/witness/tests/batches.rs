use super::*;
use crate::witness::batch::*;

pub(super) fn stream() -> Stream {
    Stream {
        owner: id(10),
        source: id(11),
        stream: id(12),
        generation: 1,
    }
}
pub(super) fn start() -> Cursor {
    Cursor::genesis(stream()).unwrap()
}
pub(super) fn rows(n: usize) -> Vec<Row> {
    let mut tip = start().tip;
    (0..n)
        .map(|_| {
            let row = Row::link(stream(), tip, admission()).unwrap();
            tip = row.tip();
            row
        })
        .collect()
}
#[test]
fn changed_middle_link_rejected_even_with_new_batch_digest() {
    let mut batch = Batch::new(stream(), start(), id(1), rows(3)).unwrap();
    let bytes = batch.encode().unwrap();
    assert!(Batch::decode(&bytes, stream(), start()).is_ok());
    batch.rows[1].event.at += 1;
    batch.manifest.body = body(&batch.rows).unwrap();
    assert_eq!(
        Batch::decode(&canonical(&batch).unwrap(), stream(), start()).err(),
        Some(Fault::Chain)
    );
}

#[test]
fn append_needs_exact_scope_predecessor_and_range() {
    let batch = Batch::new(stream(), start(), id(1), rows(3)).unwrap();
    let bytes = batch.encode().unwrap();
    for wrong in [
        Stream {
            owner: id(99),
            ..stream()
        },
        Stream {
            stream: id(99),
            ..stream()
        },
        Stream {
            source: id(99),
            ..stream()
        },
        Stream {
            generation: 2,
            ..stream()
        },
    ] {
        assert_eq!(
            Batch::decode(&bytes, wrong, start()).err(),
            Some(Fault::Scope)
        );
    }
    for wrong in [
        Cursor {
            checkpoint: id(22),
            ..start()
        },
        Cursor {
            number: 4,
            ..start()
        },
        Cursor {
            tip: Tip {
                sequence: 1,
                ..start().tip
            },
            ..start()
        },
    ] {
        assert!(Batch::decode(&bytes, stream(), wrong).is_err());
    }
    let r = rows(3);
    for indices in [[0, 0], [0, 2], [1, 2], [2, 1]] {
        let malformed = indices.map(|n| r[n].clone()).to_vec();
        assert!(Batch::new(stream(), start(), id(1), malformed).is_err());
    }
}
#[test]
fn batches_are_bounded_and_never_trimmed() {
    let batch = Batch::new(stream(), start(), id(1), rows(128)).unwrap();
    let bytes = batch.encode().unwrap();
    assert_eq!(
        Batch::decode(&bytes, stream(), start()).unwrap().rows.len(),
        128
    );
    assert_eq!(
        Batch::new(stream(), start(), id(1), rows(129)).err(),
        Some(Fault::Size)
    );
    assert_eq!(
        Batch::decode(&vec![b' '; 256 * 1024 + 1], stream(), start()).err(),
        Some(Fault::Size)
    );
    assert!(Batch::decode(&bytes[..bytes.len() - 1], stream(), start()).is_err());
}
#[test]
fn heartbeat_has_no_row_authority() {
    let a = Batch::new(stream(), start(), id(1), vec![]).unwrap();
    let mut b = Batch::new(stream(), start(), id(2), vec![]).unwrap();
    assert_ne!(a.encode().unwrap(), b.encode().unwrap());
    assert_eq!(a.manifest.first, None);
    assert_eq!(a.manifest.through, start().tip);
    b.manifest.through.sequence = 1;
    assert!(Batch::decode(&canonical(&b).unwrap(), stream(), start()).is_err());
}
#[test]
fn chain_preserves_monotone_epoch_and_floor() {
    let tip = rows(1)[0].tip();
    let mut old = admission();
    old.epoch -= 1;
    assert!(Row::link(stream(), tip, old).is_err());
    let mut lower = admission();
    lower.floor = 1;
    lower.closure = Closure::Absent(Absence::Legacy);
    assert!(Row::link(stream(), tip, lower).is_err());
    let end = Tip {
        sequence: u32::MAX,
        ..tip
    };
    assert!(Row::link(stream(), end, admission()).is_err());
}
