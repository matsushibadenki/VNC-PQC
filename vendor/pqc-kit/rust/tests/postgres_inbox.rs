//! The Compose runner starts these helpers on distinct receiver hosts.
#![cfg(feature = "postgres-inbox")]

use postgres::{Client, NoTls, error::SqlState};
use pqc_kit::{
    Recipient, RecipientKeyring, Signer, VerifierKeyring,
    authenticated_message::{
        MessageError,
        postgres::{ImportError, PostgresInbox},
        seal_authenticated,
    },
};
use std::{
    env,
    io::{self, Read},
};

const PURPOSE: &str = "test/取込\0v1";
const BODY: &[u8] = b"report\0\xff";

fn recipient() -> Recipient {
    Recipient::from_seed(&[1; 32]).unwrap()
}
fn signer() -> Signer {
    Signer::from_seed(&[2; 64]).unwrap()
}

#[test]
#[ignore = "produces a delivery for the PostgreSQL host test"]
fn emit_envelope() {
    let envelope = seal_authenticated(&signer(), &recipient().public_key(), PURPOSE, BODY).unwrap();
    println!("ENVELOPE {}", hex::encode(envelope));
}

#[test]
#[ignore = "run with tests/postgres-inbox/run.py"]
fn receive() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let envelope = hex::decode(input.trim()).unwrap();
    let client = Client::connect(&env::var("PQC_TEST_DB").unwrap(), NoTls).unwrap();
    let reject_size = env::var_os("TEST_REJECT_SIZE").is_some();
    let limit = envelope.len() - usize::from(reject_size);
    let mut inbox = PostgresInbox::new(
        client,
        RecipientKeyring::new(recipient(), []),
        VerifierKeyring::new([signer().public_key()]).unwrap(),
        PURPOSE,
    )
    .unwrap()
    .with_max_envelope_bytes(limit);
    match inbox.import(&envelope) {
        Ok(id) => println!("OUTCOME accepted {id}"),
        Err(ImportError::Message(MessageError::Replay)) => println!("OUTCOME replay"),
        Err(ImportError::Message(MessageError::InvalidMessage)) if reject_size => {
            println!("OUTCOME oversized")
        }
        Err(ImportError::Storage(error)) if error.code() == Some(&SqlState::CHECK_VIOLATION) => {
            println!("OUTCOME document-failed")
        }
        Err(ImportError::Storage(error))
            if env::var_os("TEST_EXPECT_DISCONNECT").is_some() && error.is_closed() =>
        {
            println!("OUTCOME disconnected")
        }
        Err(other) => panic!("unexpected import error: {other:?}"),
    }
}

#[cfg(feature = "postgres-device-auth")]
#[test]
#[ignore = "run with tests/postgres-inbox/run.py"]
fn device_auth_host() {
    use pqc_kit::device_auth::{
        AuthError, Challenge, Response,
        postgres::{Error, PostgresDeviceVerifier, SessionId, reap_expired_sessions},
    };
    use serde_json::{Value, json};

    let request: Value = serde_json::from_reader(io::stdin().lock()).unwrap();
    let account = request["account"].as_str().unwrap_or("device-鍵");
    let audience = request["audience"].as_str().unwrap_or("login.example");
    let key = signer().public_key();
    let key_id = pqc_kit::signer_key_id(&key).unwrap();
    let session = || {
        let bytes = hex::decode(request["session"].as_str().unwrap()).unwrap();
        SessionId::from_bytes(bytes.try_into().unwrap())
    };
    let mut client = Client::connect(&env::var("PQC_TEST_DB").unwrap(), NoTls).unwrap();
    if request["op"] == "reap" {
        let limit: u8 = serde_json::from_value(request["limit"].clone()).unwrap();
        println!(
            "AUTH {}",
            reap_expired_sessions(&mut client, limit).unwrap()
        );
        return;
    }
    let mut verifier = PostgresDeviceVerifier::new(client, account, audience).unwrap();
    let mut run = || -> Result<Value, Error> {
        Ok(match request["op"].as_str().unwrap() {
            "enroll" => json!(hex::encode(verifier.enroll(&key)?)),
            "remove" => json!(verifier.remove_key(&key_id)?),
            "start" => json!(hex::encode(verifier.start_session()?.as_bytes())),
            "end" => json!(verifier.end_session(&session())?),
            "issue" => json!(verifier.issue_for_session(key_id, &session())?),
            "respond" => {
                let challenge: Challenge =
                    serde_json::from_value(request["challenge"].clone()).unwrap();
                json!(challenge.respond(&signer(), account, audience)?)
            }
            "verify" => {
                let response: Response =
                    serde_json::from_value(request["response"].clone()).unwrap();
                verifier.verify_for_session(&response, &session())?;
                json!("accepted")
            }
            other => panic!("unknown device test operation {other}"),
        })
    };
    let result = match run() {
        Ok(result) => result,
        Err(Error::Auth(AuthError::Rejected)) => json!("rejected"),
        Err(Error::Auth(AuthError::Capacity)) => json!("capacity"),
        Err(err) => panic!("device auth failed: {err:?}"),
    };
    println!("AUTH {result}");
}
