use pqc_kit::{
    Error, Recipient, RecipientKeyring, Signer, VerifierKeyring, seal, signer_key_id, verify,
};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../swift/Tests/PQCKitTests/Profile1/", $name))
    };
}

#[test]
#[ignore = "run android/test-emulator.py to obtain an installed Java consumer's reply"]
fn android_profile1_reply() {
    let dir = std::path::PathBuf::from(std::env::var_os("PQC_ANDROID_EXCHANGE").unwrap());
    let envelope = std::fs::read(dir.join("android.envelope")).unwrap();
    let signature = std::fs::read(dir.join("android.signature")).unwrap();
    assert_ne!(envelope, fixture!("envelope.bin").as_slice());
    assert!(verify(fixture!("signer.pub"), &envelope, &signature));
    let recipient = Recipient::from_seed(fixture!("recipient.seed")).unwrap();
    assert_eq!(
        recipient.open(&envelope).unwrap(),
        fixture!("plaintext.bin").as_slice()
    );
}

#[test]
fn frozen_profile_survives_recipient_rotation() {
    let old = Recipient::from_seed(fixture!("recipient.seed")).unwrap();
    let signer = Signer::from_seed(fixture!("signer.seed")).unwrap();
    let envelope = fixture!("envelope.bin");
    assert_eq!(old.public_key(), fixture!("recipient.pub").as_slice());
    assert_eq!(signer.public_key(), fixture!("signer.pub").as_slice());
    assert!(verify(
        fixture!("signer.pub"),
        envelope,
        fixture!("signature.bin")
    ));
    assert_eq!(
        old.open(envelope).unwrap(),
        fixture!("plaintext.bin").as_slice()
    );
    let current = Recipient::generate().unwrap();
    let retired = RecipientKeyring::new(current.clone(), []);
    let unsupported = include_bytes!("../swift/Tests/PQCKitTests/XWing/unsupported-suite.bin");
    assert_eq!(old.open(unsupported), Err(Error::InvalidEnvelope));
    let ring = RecipientKeyring::new(current.clone(), [old.clone(), old]);
    assert_eq!(ring.open(unsupported), Err(Error::InvalidEnvelope));
    assert_eq!(ring.public_key(), current.public_key());
    assert_eq!(
        ring.open(&seal(&ring.public_key(), b"new").unwrap())
            .unwrap(),
        b"new"
    );
    assert_eq!(
        ring.open(envelope).unwrap(),
        fixture!("plaintext.bin").as_slice()
    );
    assert_eq!(retired.open(envelope), Err(Error::InvalidEnvelope));
    let mut relabeled = envelope.to_vec();
    let current_envelope = seal(&ring.public_key(), b"").unwrap();
    relabeled[6..38].copy_from_slice(&current_envelope[6..38]);
    assert_eq!(ring.open(&relabeled), Err(Error::InvalidEnvelope));
    assert_eq!(ring.open(&envelope[..38]), Err(Error::InvalidEnvelope));
}

#[test]
fn frozen_signature_survives_only_while_its_key_is_trusted() {
    let old = fixture!("signer.pub").as_slice();
    let message = fixture!("envelope.bin");
    let signature = fixture!("signature.bin");
    let current = Signer::generate().unwrap();
    let key = current.public_key();
    let id = signer_key_id(old).unwrap();
    assert_eq!(
        hex::encode(id),
        "8cd10c2cc5ca933652c2d40496887e0f5d58901a65b0cdbaf2f73663488f1284"
    );
    let ring = VerifierKeyring::new([key.as_slice(), old, old]).unwrap();
    let current_id = signer_key_id(&key).unwrap();
    assert!(ring.verify(&current_id, message, &current.sign(message).unwrap()));
    assert!(ring.verify(&id, message, signature));
    for wrong in [&current_id[..], &id[..8], &[0; 32]] {
        assert!(!ring.verify(wrong, message, signature));
    }
    assert!(!ring.verify(&id, b"changed", signature));
    assert!(
        !VerifierKeyring::new([&key])
            .unwrap()
            .verify(&id, message, signature)
    );
    assert_eq!(signer_key_id(&old[..32]), Err(Error::InvalidKey));
    assert!(matches!(
        VerifierKeyring::new([old, &old[..32]]),
        Err(Error::InvalidKey)
    ));
}
