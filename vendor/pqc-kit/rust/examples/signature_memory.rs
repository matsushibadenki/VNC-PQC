//! Single-operation worker for tests/signature-memory.py (public test key).
use pqc_kit::{
    Recipient, RecipientKeyring, Signer, VerifierKeyring,
    authenticated_message::{AuthenticatedInbox, MessageError, seal_authenticated},
    verify,
};
use std::{env, error::Error, fs, hint::black_box};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let operation = args.next().ok_or("missing operation")?;
    let size: usize = args
        .next()
        .ok_or("missing byte count")?
        .to_str()
        .ok_or("invalid byte count")?
        .parse()?;
    let fixture = args.next().ok_or("missing fixture path")?;
    let signer = Signer::from_seed(&[0x53; 64])?;
    let public_key = signer.public_key();
    let purpose = "test/memory";
    if operation == "prepare" {
        let key = Recipient::from_seed(&[0x52; 32])?;
        let envelope = seal_authenticated(&signer, &key.public_key(), purpose, &vec![0xa5; size])?;
        fs::write(fixture, envelope)?;
        return Ok(());
    }
    if operation == "accept" || operation == "reject" {
        let envelope = fs::read(fixture)?;
        let max = if operation == "accept" {
            envelope.len()
        } else {
            envelope.len() - 1
        };
        let inbox = AuthenticatedInbox::new(
            RecipientKeyring::new(Recipient::from_seed(&[0x52; 32])?, []),
            VerifierKeyring::new([public_key])?,
            purpose,
            1,
        )?
        .with_max_envelope_bytes(max);
        match (operation.to_str(), inbox.open(&envelope)) {
            (Some("accept"), Ok(message)) if message.body.len() == size => (),
            (Some("reject"), Err(MessageError::InvalidMessage)) => (),
            _ => return Err("unexpected inbox result".into()),
        }
        return Ok(());
    }
    let body = vec![0xa5; size];
    black_box(&body[..]);
    match operation.to_str() {
        Some("baseline") => (),
        Some("sign") => fs::write(fixture, signer.sign(&body)?)?,
        Some("verify") => {
            if !verify(&public_key, &body, &fs::read(fixture)?) {
                return Err("signature verification failed".into());
            }
        }
        _ => return Err("unknown measurement operation".into()),
    }
    Ok(())
}
