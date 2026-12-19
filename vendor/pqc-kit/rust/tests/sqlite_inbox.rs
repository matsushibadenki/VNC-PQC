#![cfg(feature = "sqlite-inbox")]

use pqc_kit::{
    Recipient, RecipientKeyring, Signer, VerifierKeyring,
    authenticated_message::{
        MessageError, seal_authenticated,
        sqlite::{ImportError, SqliteInbox},
    },
    seal,
};
use rusqlite::Connection;
use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::tempdir;

const PURPOSE: &str = "documents/import";
const BODY: &[u8] = b"\0binary\xffdocument";
const ACCEPTED: i32 = 0;
const REPLAY: i32 = 10;

fn recipient() -> Recipient {
    Recipient::from_seed(&[1; 32]).unwrap()
}
fn signer() -> Signer {
    Signer::from_seed(&[2; 64]).unwrap()
}

fn inbox(path: &Path) -> Result<SqliteInbox, ImportError> {
    SqliteInbox::new(
        path,
        RecipientKeyring::new(recipient(), []),
        VerifierKeyring::new([signer().public_key()]).unwrap(),
        PURPOSE,
    )
}

fn message() -> Vec<u8> {
    seal_authenticated(&signer(), &recipient().public_key(), PURPOSE, BODY).unwrap()
}

fn counts(db: &Connection) -> (i64, i64) {
    db.query_row(
        "SELECT (SELECT count(*) FROM pqc_receipts), (SELECT count(*) FROM pqc_documents)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .unwrap()
}

fn check_one_document(dir: &Path) {
    let db = Connection::open(dir.join("inbox.db")).unwrap();
    assert_eq!(counts(&db), (1, 1));
    let body: Vec<u8> = db.query_row(
        "SELECT d.body FROM pqc_documents d JOIN pqc_receipts r ON r.id = d.receipt_id WHERE r.purpose = ?1",
        [PURPOSE], |row| row.get(0),
    ).unwrap();
    assert_eq!(body, BODY);
}

// The parent waits until every independent process has opened its own connection
// and read the envelope, then releases them through separate stdin pipes.
#[test]
#[ignore = "launched by the process integration tests"]
fn receiver_process() {
    let dir = PathBuf::from(env::var_os("PQC_TEST_INBOX_DIR").unwrap());
    let ready = env::var_os("PQC_TEST_INBOX_READY").unwrap();
    let mut receiver = inbox(&dir.join("inbox.db")).unwrap();
    let envelope = fs::read(dir.join("envelope")).unwrap();
    fs::write(ready, []).unwrap();
    std::io::stdin().read_exact(&mut [0]).unwrap();
    match receiver.import(&envelope) {
        Ok(_) => std::process::exit(ACCEPTED),
        Err(ImportError::Message(MessageError::Replay)) => std::process::exit(REPLAY),
        Err(error) => panic!("{error}"),
    }
}

fn run_receivers(dir: &Path, count: usize) -> Vec<i32> {
    let mut receivers = Vec::new();
    let executable = env::current_exe().unwrap();
    for index in 0..count {
        let ready = dir.join(format!("ready-{index}"));
        let child = Command::new(&executable)
            .args(["--exact", "receiver_process", "--ignored", "--nocapture"])
            .env("PQC_TEST_INBOX_DIR", dir)
            .env("PQC_TEST_INBOX_READY", &ready)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        receivers.push((child, ready));
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    for (child, ready) in &mut receivers {
        while !ready.exists() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "receiver exited before opening its database"
            );
            assert!(Instant::now() < deadline, "receiver startup timed out");
            thread::sleep(Duration::from_millis(5));
        }
        fs::remove_file(ready).unwrap();
    }
    for (child, _) in &mut receivers {
        child.stdin.take().unwrap().write_all(&[1]).unwrap();
    }
    receivers
        .into_iter()
        .map(|(mut child, _)| child.wait().unwrap().code().unwrap())
        .collect()
}

#[test]
fn fresh_process_rejects_replay_after_restart() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("envelope");
    let envelope = message();
    fs::write(&path, &envelope).unwrap();
    assert_eq!(run_receivers(dir.path(), 1), [ACCEPTED]);
    assert_eq!(run_receivers(dir.path(), 1), [REPLAY]);

    let key = recipient();
    let rewrapped = seal(&key.public_key(), &key.open(&envelope).unwrap()).unwrap();
    fs::write(&path, rewrapped).unwrap();
    assert_eq!(run_receivers(dir.path(), 1), [REPLAY]);
    check_one_document(dir.path());
}

#[test]
fn concurrent_processes_import_one_document() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("envelope"), message()).unwrap();
    let mut outcomes = run_receivers(dir.path(), 8);
    outcomes.sort_unstable();
    assert_eq!(
        outcomes,
        [
            ACCEPTED, REPLAY, REPLAY, REPLAY, REPLAY, REPLAY, REPLAY, REPLAY
        ]
    );
    check_one_document(dir.path());
}

#[test]
fn document_write_failure_rolls_back_receipt_and_permits_retry() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let mut receiver = inbox(&path).unwrap();
    let envelope = message();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_import BEFORE INSERT ON pqc_documents
        BEGIN SELECT RAISE(ABORT, 'test document write failure'); END;",
    )
    .unwrap();
    assert!(matches!(
        receiver.import(&envelope),
        Err(ImportError::Storage(_))
    ));
    assert_eq!(counts(&db), (0, 0));
    db.execute_batch("DROP TRIGGER fail_import").unwrap();
    let id = receiver.import(&envelope).unwrap();
    let body: Vec<u8> = db
        .query_row(
            "SELECT body FROM pqc_documents WHERE receipt_id = ?1",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(body, BODY);
    check_one_document(dir.path());
}

#[test]
fn failed_authentication_creates_no_receipt_or_document() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let mut receiver = inbox(&path).unwrap();
    let wrong_purpose = seal_authenticated(
        &signer(),
        &recipient().public_key(),
        "documents/export",
        BODY,
    )
    .unwrap();
    assert!(matches!(
        receiver.import(&wrong_purpose),
        Err(ImportError::Message(MessageError::InvalidMessage))
    ));
    assert_eq!(counts(&Connection::open(path).unwrap()), (0, 0));
}

#[test]
fn temporary_database_names_are_rejected() {
    for path in ["", ":memory:", "file:inbox?mode=memory"] {
        assert!(matches!(
            inbox(Path::new(path)),
            Err(ImportError::InvalidDatabasePath)
        ));
    }
}

#[test]
fn deleting_a_document_preserves_history_and_fresh_ids_still_import() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let mut receiver = inbox(&path).unwrap();
    let original = message();
    let id = receiver.import(&original).unwrap();
    let db = Connection::open(path).unwrap();
    db.execute("DELETE FROM pqc_documents WHERE receipt_id = ?1", [id])
        .unwrap();
    assert!(matches!(
        receiver.import(&original),
        Err(ImportError::Message(MessageError::Replay))
    ));
    assert_ne!(receiver.import(&message()).unwrap(), id);
    assert_eq!(counts(&db), (2, 1));
}

#[test]
fn oversized_envelopes_create_no_receipts_and_the_exact_limit_imports() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let exact = message();
    let over = seal_authenticated(
        &signer(),
        &recipient().public_key(),
        PURPOSE,
        &[0; BODY.len() + 1],
    )
    .unwrap();
    assert_eq!(over.len(), exact.len() + 1);
    let mut receiver = inbox(&path).unwrap().with_max_envelope_bytes(exact.len());
    assert!(matches!(
        receiver.import(&over),
        Err(ImportError::Message(MessageError::InvalidMessage))
    ));
    assert_eq!(counts(&Connection::open(path).unwrap()), (0, 0));
    receiver.import(&exact).unwrap();
    check_one_document(dir.path());
}
