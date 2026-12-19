use pqc_kit::{Recipient, Signer, seal, verify};

#[test]
fn encryption_and_key_restore() {
    let key = Recipient::generate().unwrap();
    let restored = Recipient::from_seed(&key.export_seed()[..]).unwrap();
    for msg in [&b""[..], &[0, 0xff, 42]] {
        let ct = seal(&key.public_key(), msg).unwrap();
        assert_ne!(ct, seal(&key.public_key(), msg).unwrap());
        assert_eq!(restored.open(&ct).unwrap(), msg);
        assert!(Recipient::generate().unwrap().open(&ct).is_err());
        for i in [0, 4, 5, 6, 38, 1158, 1170, ct.len() - 1] {
            let mut altered = ct.clone();
            altered[i] ^= 1;
            assert!(key.open(&altered).is_err());
        }
        for n in [0, 6, 1169, ct.len() - 1] {
            assert!(key.open(&ct[..n]).is_err());
        }
    }
    assert!(Recipient::from_seed(&[0; 31]).is_err());
    assert!(seal(&[0; 32], b"").is_err());
}

#[test]
fn both_signatures_and_profile_are_required() {
    let signer = Signer::generate().unwrap();
    let copy = Signer::from_seed(&signer.export_seed()[..]).unwrap();
    let pk = signer.public_key();
    let msg = b"binary\0data";
    let sig = copy.sign(msg).unwrap();
    assert!(verify(&pk, msg, &sig));
    assert!(!verify(&pk, b"other", &sig));
    for i in [0, 4, 5, 6, 70, sig.len() - 1] {
        let mut changed = sig.clone();
        changed[i] ^= 1;
        assert!(!verify(&pk, msg, &changed));
    }
    assert!(!verify(&pk, msg, &sig[..70]));
    let other = Signer::generate().unwrap().public_key();
    let mixed = [&other[..32], &pk[32..]].concat();
    assert!(!verify(&mixed, msg, &sig));
    assert!(Signer::from_seed(&[0; 32]).is_err());
}
