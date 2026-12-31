// Malformed fixtures and unexpected test variants should fail immediately.
#![allow(clippy::unwrap_used)]
use super::*;

fn id(n: u8) -> Digest {
    Digest::of(&[n])
}
fn admission() -> Event {
    Event {
        version: 1,
        at: 12,
        epoch: 3,
        floor: 2,
        invalidated: false,
        kind: Kind::Admission,
        result: Outcome::Allow,
        policy: 4,
        principal: Some(Principal {
            workload: id(1),
            task: id(2),
            grant: id(3),
            version: 2,
        }),
        intent: Some(id(4)),
        evidence: Some(id(5)),
        closure: Closure::Resolved {
            catalog_version: 1,
            catalog: id(6),
            resolver: 2,
            graph: id(7),
            lane: Risk::Red,
        },
    }
}
#[test]
fn witness_rejects_noncanonical_duplicate_and_unsafe_events() {
    let bytes = admission().encode().unwrap();
    assert_eq!(Event::decode(&bytes).unwrap().encode().unwrap(), bytes);
    let raw = String::from_utf8(bytes).unwrap();
    for bad in [
        format!(" {raw}"),
        raw.replacen('{', r#"{"epoch":3,"#, 1),
        raw.replacen('{', r#"{"token":"sentinel","#, 1),
        raw.replace(r#""task":"#, r#""input":"sentinel","task":"#),
        raw.replace(r#""Allow""#, r#""sentinel""#),
        raw.replace(r#""version":1"#, r#""version":2"#),
        raw.replace(&id(2).hex(), "sentinel"),
    ] {
        let error = Event::decode(bad.as_bytes()).err().unwrap();
        assert!(!format!("{error:?}").contains("sentinel"));
    }
    assert!(Event::decode(&vec![b' '; MAX_EVENT_BYTES + 1]).is_err());
}
#[test]
fn witness_refuses_incomplete_admission_before_sealing() {
    let edits: [fn(&mut Event); 8] = [
        |e| e.closure = Closure::Absent(Absence::Unresolved),
        |e| e.principal = None,
        |e| e.intent = None,
        |e| e.evidence = None,
        |e| e.invalidated = true,
        |e| e.epoch = 0,
        |e| e.floor = 0,
        |e| e.version = 2,
    ];
    for edit in edits {
        let mut event = admission();
        edit(&mut event);
        assert!(event.encode().is_err());
        assert!(Event::decode(&canonical(&event).unwrap()).is_err());
    }
    let mut denial = admission();
    denial.closure = Closure::Absent(Absence::Unresolved);
    denial.result = Outcome::UnknownResource;
    assert!(Event::decode(&denial.encode().unwrap()).is_ok());
}

#[test]
fn witness_requires_exact_correlation_for_unknown_and_release() {
    for (kind, outcome) in [
        (Kind::Outcome, Outcome::Unknown),
        (Kind::Dispatch, Outcome::Allow),
        (Kind::Release, Outcome::Allow),
    ] {
        let mut event = admission();
        event.kind = kind;
        event.result = outcome;
        assert!(Event::decode(&event.encode().unwrap()).is_ok());
        event.intent = None;
        assert!(event.encode().is_err());
    }
}
#[test]
fn legacy_admission_cannot_claim_a_schema_two_floor() {
    let mut legacy = admission();
    legacy.closure = Closure::Absent(Absence::Legacy);
    legacy.floor = 1;
    assert!(Event::decode(&legacy.encode().unwrap()).is_ok());
    legacy.floor = 2;
    assert!(legacy.encode().is_err());
    assert!(Event::decode(&canonical(&legacy).unwrap()).is_err());
}
mod batches;
