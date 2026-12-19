use pqc_kit::{
    Recipient, RecipientKeyring, Signer, VerifierKeyring,
    authenticated_message::{AuthenticatedInbox, MessageError, seal_authenticated},
    seal, signer_key_id, verify,
};
use std::{sync::Barrier, thread};

const PURPOSE: &str = "documents/import";
const BODY: &[u8] = b"report\0\xff";

fn inbox(
    recipient: &Recipient,
    sender: &Signer,
    purpose: &str,
    capacity: usize,
) -> AuthenticatedInbox {
    AuthenticatedInbox::new(
        RecipientKeyring::new(recipient.clone(), []),
        VerifierKeyring::new([sender.public_key()]).unwrap(),
        purpose,
        capacity,
    )
    .unwrap()
}

#[test]
fn recipient_binding_survives_key_rotation() {
    let sender = Signer::generate().unwrap();
    let old = Recipient::generate().unwrap();
    let current = Recipient::generate().unwrap();
    let archived = seal_authenticated(&sender, &old.public_key(), PURPOSE, BODY).unwrap();
    let old_record = old.open(&archived).unwrap();
    let redirected = seal(&current.public_key(), &old_record).unwrap();
    let receiver = AuthenticatedInbox::new(
        RecipientKeyring::new(current, [old]),
        VerifierKeyring::new([sender.public_key()]).unwrap(),
        PURPOSE,
        1,
    )
    .unwrap();
    assert_eq!(
        receiver.open(&redirected),
        Err(MessageError::InvalidMessage)
    );
    assert_eq!(receiver.open(&archived).unwrap().body.as_slice(), BODY);
}

#[test]
fn purpose_and_trusted_sender_are_required() {
    let sender = Signer::generate().unwrap();
    let key = Recipient::generate().unwrap();
    let envelope = seal_authenticated(&sender, &key.public_key(), PURPOSE, BODY).unwrap();
    let receiver = inbox(&key, &sender, "documents/export", 1);
    assert_eq!(receiver.open(&envelope), Err(MessageError::InvalidMessage));
    let stranger = Signer::generate().unwrap();
    let untrusted =
        seal_authenticated(&stranger, &key.public_key(), "documents/export", BODY).unwrap();
    assert_eq!(receiver.open(&untrusted), Err(MessageError::InvalidMessage));

    let permitted =
        seal_authenticated(&sender, &key.public_key(), "documents/export", BODY).unwrap();
    let accepted = receiver.open(&permitted).unwrap();
    assert_eq!(
        accepted.sender_key_id,
        signer_key_id(&sender.public_key()).unwrap()
    );
    assert_eq!(accepted.body.as_slice(), BODY);
}

#[test]
fn signature_covers_the_wire_fields_and_binary_body() {
    let sender = Signer::generate().unwrap();
    let key = Recipient::generate().unwrap();
    let envelope = seal_authenticated(&sender, &key.public_key(), PURPOSE, BODY).unwrap();
    let record = key.open(&envelope).unwrap();
    // Decode independently using the specified wire offsets.
    let domain = b"PQC-Kit/signed-message\0\x01";
    let sender_offset = domain.len();
    let recipient_offset = sender_offset + 32;
    let id_offset = recipient_offset + 32;
    let length_offset = id_offset + 32;
    let purpose_offset = length_offset + 1;
    let body_offset = purpose_offset + PURPOSE.len();
    let (signed, signature) = record.split_at(body_offset + BODY.len());
    assert_eq!(&signed[..sender_offset], domain);
    assert_eq!(
        &signed[sender_offset..recipient_offset],
        signer_key_id(&sender.public_key()).unwrap()
    );
    assert_eq!(&signed[recipient_offset..id_offset], &envelope[6..38]);
    assert_eq!(signed[length_offset] as usize, PURPOSE.len());
    assert_eq!(&signed[purpose_offset..body_offset], PURPOSE.as_bytes());
    assert_eq!(&signed[body_offset..], BODY);
    assert!(verify(&sender.public_key(), signed, signature));

    let receiver = inbox(&key, &sender, PURPOSE, 1);
    for offset in [
        domain.len() - 1,
        sender_offset,
        recipient_offset,
        id_offset,
        length_offset,
        purpose_offset,
        body_offset,
    ] {
        let mut changed = record.clone();
        changed[offset] ^= 1;
        assert!(!verify(
            &sender.public_key(),
            &changed[..signed.len()],
            signature
        ));
        assert_eq!(
            receiver.open(&seal(&key.public_key(), &changed).unwrap()),
            Err(MessageError::InvalidMessage)
        );
    }
    for len in [0, signature.len(), record.len() - 1] {
        assert_eq!(
            receiver.open(&seal(&key.public_key(), &record[..len]).unwrap()),
            Err(MessageError::InvalidMessage)
        );
    }
    let accepted = receiver.open(&envelope).unwrap();
    assert_eq!(
        accepted.message_id.as_slice(),
        &signed[id_offset..length_offset]
    );
}

#[test]
fn duplicate_delivery_depends_on_signed_id_even_after_reencryption() {
    let sender = Signer::generate().unwrap();
    let key = Recipient::generate().unwrap();
    let receiver = inbox(&key, &sender, PURPOSE, 2);
    let send = || seal_authenticated(&sender, &key.public_key(), PURPOSE, BODY).unwrap();
    let first = send();
    let first_id = receiver.open(&first).unwrap().message_id;
    let repacked = seal(&key.public_key(), &key.open(&first).unwrap()).unwrap();
    assert_ne!(first, repacked);
    assert_eq!(receiver.open(&first), Err(MessageError::Replay));
    assert_eq!(receiver.open(&repacked), Err(MessageError::Replay));
    assert_ne!(receiver.open(&send()).unwrap().message_id, first_id);
    assert_eq!(receiver.open(&send()), Err(MessageError::InboxFull));
    assert_eq!(receiver.open(&first), Err(MessageError::Replay));
}

#[test]
fn concurrent_deliveries_release_one_body() {
    let sender = Signer::generate().unwrap();
    let key = Recipient::generate().unwrap();
    let envelope = seal_authenticated(&sender, &key.public_key(), PURPOSE, BODY).unwrap();
    let receiver = inbox(&key, &sender, PURPOSE, 1);
    let barrier = Barrier::new(16);
    thread::scope(|scope| {
        let attempts: Vec<_> = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    receiver.open(&envelope)
                })
            })
            .collect();
        let mut successes = 0;
        for attempt in attempts {
            match attempt.join().unwrap() {
                Ok(message) => {
                    successes += 1;
                    assert_eq!(message.body.as_slice(), BODY);
                }
                Err(error) => assert_eq!(error, MessageError::Replay),
            }
        }
        assert_eq!(successes, 1);
    });
}

#[test]
fn purpose_length_is_in_utf8_bytes_and_empty_body_is_valid() {
    let sender = Signer::generate().unwrap();
    let key = Recipient::generate().unwrap();
    let longest = "界".repeat(85);
    let envelope = seal_authenticated(&sender, &key.public_key(), &longest, b"").unwrap();
    assert!(
        inbox(&key, &sender, &longest, 1)
            .open(&envelope)
            .unwrap()
            .body
            .is_empty()
    );
    for purpose in ["", &(longest + "a")] {
        assert_eq!(
            seal_authenticated(&sender, &key.public_key(), purpose, b""),
            Err(MessageError::InvalidPurpose)
        );
        assert!(matches!(
            AuthenticatedInbox::new(
                RecipientKeyring::new(key.clone(), []),
                VerifierKeyring::new([sender.public_key()]).unwrap(),
                purpose,
                1
            ),
            Err(MessageError::InvalidPurpose)
        ));
    }
}

#[test]
fn envelope_limit_is_inclusive_and_rejections_preserve_capacity() {
    let key = Recipient::generate().unwrap();
    let sender = Signer::generate().unwrap();
    let send = |body: &[u8]| seal_authenticated(&sender, &key.public_key(), PURPOSE, body).unwrap();
    let exact = send(b"a");
    let over = send(b"ab");
    assert_eq!(over.len(), exact.len() + 1);
    let receiver = inbox(&key, &sender, PURPOSE, 1).with_max_envelope_bytes(exact.len());
    assert_eq!(receiver.open(&over), Err(MessageError::InvalidMessage));
    assert_eq!(receiver.open(&exact).unwrap().body.as_slice(), b"a");
    assert_eq!(receiver.open(&exact), Err(MessageError::Replay));
}
