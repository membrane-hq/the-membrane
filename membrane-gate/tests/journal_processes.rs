//! Keep the journal tests that spawn subprocesses in their own test binary.
//! A fork in a multithreaded test runner can inherit another test's open
//! lock description until exec, even though the FD is set close-on-exec.
//! The gate unit-test binary must not spawn these fixture subprocesses.

use membrane_gate::{
    github::ToolInvokeRequest,
    operations::{OperationJournal, Record},
    GateError,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

// The parent fixtures also share a process with each other. Never let one
// spawn a child concurrently with the other checking immediate lock release.
static PROCESS_FIXTURES: Mutex<()> = Mutex::new(());

fn directory() -> PathBuf {
    std::env::temp_dir().join(format!(
        "membrane-journal-process-{}",
        nostr::Keys::generate().public_key().to_hex()
    ))
}

fn op_request(id: &str) -> ToolInvokeRequest {
    serde_json::from_value(serde_json::json!({
        "tool": "github.comment", "model": "demo", "owner": "acme", "repo": "pilot",
        "issue_number": 1, "body": "x", "operation_id": id
    }))
    .unwrap()
}

#[test]
fn second_instance_is_excluded_and_lock_releases_on_drop() {
    let _serial = PROCESS_FIXTURES.lock().unwrap();
    let path = directory();
    let first = OperationJournal::new(path.clone());
    first
        .records()
        .expect("first journal acquires the instance lock");
    let second = OperationJournal::new(path.clone());
    let err = second
        .records()
        .expect_err("second journal must be excluded while the first is open");
    assert!(
        matches!(&err, GateError::Connector(msg) if msg.starts_with("journal failed closed: instance journal already locked:")),
        "expected lock contention, got {err}"
    );
    drop(first);
    second
        .records()
        .expect("dropping the first journal lets the second acquire the lock");
    drop(second);
    fs::remove_dir_all(path).unwrap();
}

fn run_journal_child(dir: &Path, mode: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "journal_child_worker", "--test-threads=1"])
        .env("MEMBRANE_JOURNAL_CHILD_DIR", dir)
        .env("MEMBRANE_JOURNAL_CHILD_MODE", mode)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "journal child {mode}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Worker entry for journal lock fixtures. It is inert unless the parent
/// selected it explicitly and set the fixture environment.
#[test]
fn journal_child_worker() {
    let Ok(dir) = std::env::var("MEMBRANE_JOURNAL_CHILD_DIR") else {
        return;
    };
    let mode = std::env::var("MEMBRANE_JOURNAL_CHILD_MODE").unwrap();
    let j = OperationJournal::new(PathBuf::from(dir));
    let record = |i: i64| Record::Sever {
        scope: format!("child-{i}"),
        reason: "stress".into(),
        at: i,
    };
    match mode.as_str() {
        "contend" => {
            let err = j
                .append(record(0))
                .expect_err("another process must not append while the parent holds the lock");
            assert!(
                matches!(&err, GateError::Connector(msg) if msg.starts_with("journal failed closed: instance journal already locked:")),
                "expected lock contention, got {err}"
            );
        }
        "append" => {
            for i in 0..20i64 {
                j.append(record(i)).unwrap();
            }
        }
        "replay" => {
            let err = j
                .reserve("caller-mp", &op_request("op-shared"))
                .expect_err("the reservation must survive process handover");
            assert!(
                matches!(&err, GateError::Connector(msg) if msg == "journal failed closed: operation already reserved; never automatically retry"),
                "expected duplicate reservation, got {err}"
            );
        }
        _ => panic!("unknown journal fixture mode: {mode}"),
    }
}

/// Exclude other processes while a known holder is alive, then verify
/// handover preserves the chain and a reservation cannot be replayed.
#[test]
fn multiprocess_lock_and_replay() {
    if std::env::var_os("MEMBRANE_JOURNAL_CHILD_DIR").is_some() {
        return;
    }
    let _serial = PROCESS_FIXTURES.lock().unwrap();
    let dir = directory();
    // Hold the lock across every attempt, independent of when a child is
    // scheduled. Counting successful exits from a race can count two
    // successive holders even when they never hold the lock together.
    let holder = OperationJournal::new(dir.clone());
    holder
        .reserve("caller-mp", &op_request("op-shared"))
        .unwrap();
    for _ in 0..6 {
        run_journal_child(&dir, "contend");
    }
    assert_eq!(holder.records().unwrap().len(), 1);
    drop(holder);

    run_journal_child(&dir, "append");
    run_journal_child(&dir, "replay");
    let reopened = OperationJournal::new(dir.clone());
    let records = reopened.records().unwrap();
    assert_eq!(records.len(), 21);
    assert!(matches!(&records[0], Record::Intent { caller, request, .. }
        if caller == "caller-mp" && request.operation_id.as_deref() == Some("op-shared")));
    for (i, record) in records[1..].iter().enumerate() {
        assert!(matches!(record, Record::Sever { scope, at, .. }
            if scope == &format!("child-{i}") && *at == i as i64));
    }
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}
