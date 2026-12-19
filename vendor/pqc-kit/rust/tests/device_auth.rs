use base64::{Engine, engine::general_purpose::STANDARD};
use pqc_kit::{
    Signer, VerifierKeyring,
    device_auth::{AuthError, Challenge, DeviceVerifier, LoginSession, Response},
    signer_key_id,
};
use std::{sync::Barrier, thread};

const ACCOUNT: &str = "alice";
const FILES: &str = "files.example";
const MAIL: &str = "mail.example";

fn verifier(signer: &Signer, service: &str) -> DeviceVerifier {
    DeviceVerifier::new(
        ACCOUNT,
        service,
        VerifierKeyring::new([signer.public_key()]).unwrap(),
    )
    .unwrap()
}

fn issue(verifier: &DeviceVerifier, signer: &Signer) -> Challenge {
    verifier
        .issue(signer_key_id(&signer.public_key()).unwrap())
        .unwrap()
}

#[test]
fn rejects_a_different_service_on_both_ends() {
    let signer = Signer::generate().unwrap();
    let files = verifier(&signer, FILES);
    let mail = verifier(&signer, MAIL);
    let challenge = issue(&files, &signer);
    assert!(matches!(
        challenge.respond(&signer, ACCOUNT, MAIL),
        Err(AuthError::Rejected)
    ));
    let valid = challenge.respond(&signer, ACCOUNT, FILES).unwrap();
    assert_eq!(mail.verify(&valid), Err(AuthError::Rejected));

    // A real signature on another audience also fails with a known, live nonce.
    let changed = Challenge {
        audience: MAIL.into(),
        ..challenge.clone()
    };
    let other = changed.respond(&signer, ACCOUNT, MAIL).unwrap();
    assert_eq!(files.verify(&other), Err(AuthError::Rejected));
    let changed = Challenge {
        account: "another account".into(),
        ..challenge
    };
    let other = changed.respond(&signer, "another account", FILES).unwrap();
    assert_eq!(files.verify(&other), Err(AuthError::Rejected));
    assert_eq!(files.verify(&valid), Ok(()));
}

#[test]
fn replacing_enrollments_revokes_pending_responses_only_for_removed_keys() {
    let old = Signer::generate().unwrap();
    let kept = Signer::generate().unwrap();
    let old_id = signer_key_id(&old.public_key()).unwrap();
    let both = || VerifierKeyring::new([old.public_key(), kept.public_key()]).unwrap();
    let verifier = DeviceVerifier::new(ACCOUNT, FILES, both()).unwrap();
    let old_response = issue(&verifier, &old)
        .respond(&old, ACCOUNT, FILES)
        .unwrap();
    let kept_response = issue(&verifier, &kept)
        .respond(&kept, ACCOUNT, FILES)
        .unwrap();
    let login = LoginSession::generate().unwrap();
    let old_login_response = verifier
        .issue_for_session(old_id, &login)
        .unwrap()
        .respond(&old, ACCOUNT, FILES)
        .unwrap();
    verifier
        .replace_keys(VerifierKeyring::new([kept.public_key()]).unwrap())
        .unwrap();
    assert!(matches!(verifier.issue(old_id), Err(AuthError::Rejected)));
    assert_eq!(verifier.verify(&old_response), Err(AuthError::Rejected));
    assert_eq!(verifier.verify(&kept_response), Ok(()));
    verifier.replace_keys(both()).unwrap();
    assert_eq!(
        verifier.verify_for_session(&old_login_response, &login),
        Err(AuthError::Rejected)
    );
    assert_eq!(verifier.verify(&old_response), Err(AuthError::Rejected));
    let fresh = issue(&verifier, &old)
        .respond(&old, ACCOUNT, FILES)
        .unwrap();
    assert_eq!(verifier.verify(&fresh), Ok(()));
}

#[test]
fn simultaneous_submissions_accept_exactly_one() {
    let signer = Signer::generate().unwrap();
    let verifier = verifier(&signer, FILES);
    let response = issue(&verifier, &signer)
        .respond(&signer, ACCOUNT, FILES)
        .unwrap();
    let gate = Barrier::new(16);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    gate.wait();
                    verifier.verify(&response)
                })
            })
            .collect();
        let outcomes: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(outcomes.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter(|r| **r == Err(AuthError::Rejected))
                .count(),
            15
        );
    });
    assert_eq!(verifier.verify(&response), Err(AuthError::Rejected));
}

#[derive(serde::Deserialize)]
struct ChallengeVector {
    challenge: Challenge,
    signing_bytes_hex: String,
}

fn frozen_vector() -> ChallengeVector {
    serde_json::from_str(include_str!("vectors/device-auth-v1.json")).unwrap()
}

#[test]
fn frozen_challenge_matches_independent_encoding_and_signature() {
    let vector = frozen_vector();
    let bytes = vector.challenge.signing_bytes().unwrap();
    assert_eq!(hex::encode(&bytes), vector.signing_bytes_hex);
    let keys = VerifierKeyring::new([include_bytes!(
        "../../swift/Tests/PQCKitTests/Profile1/signer.pub"
    )])
    .unwrap();
    assert!(keys.verify(
        &vector.challenge.key_id,
        &bytes,
        include_bytes!("vectors/device-auth-v1.sig")
    ));
}

#[test]
fn serde_round_trip_through_public_api() {
    let signer = Signer::generate().unwrap();
    let verifier = verifier(&signer, FILES);
    let challenge = issue(&verifier, &signer);
    let wire = serde_json::to_vec(&challenge).unwrap();
    let received: Challenge = serde_json::from_slice(&wire).unwrap();
    let response = received.respond(&signer, ACCOUNT, FILES).unwrap();
    let wire = serde_json::to_vec(&response).unwrap();
    let received: Response = serde_json::from_slice(&wire).unwrap();
    assert_eq!(verifier.verify(&received), Ok(()));
}

#[test]
fn session_bound_responses_only_work_in_the_issuing_login() {
    let device = Signer::generate().unwrap();
    let verifier = verifier(&device, FILES);
    let key_id = signer_key_id(&device.public_key()).unwrap();
    let first = LoginSession::generate().unwrap();
    let second = LoginSession::generate().unwrap();
    let respond = |session| {
        verifier
            .issue_for_session(key_id, session)
            .unwrap()
            .respond(&device, ACCOUNT, FILES)
            .unwrap()
    };
    let first_response = respond(&first);
    let second_response = respond(&second);
    assert_eq!(
        verifier.verify_for_session(&first_response, &second),
        Err(AuthError::Rejected)
    );
    assert_eq!(
        verifier.verify_for_session(&second_response, &first),
        Err(AuthError::Rejected)
    );
    assert_eq!(verifier.verify(&first_response), Err(AuthError::Rejected));

    let mut invalid = first_response.clone();
    invalid.signature.clear();
    assert_eq!(
        verifier.verify_for_session(&invalid, &first),
        Err(AuthError::Rejected)
    );
    assert_eq!(
        verifier.verify_for_session(&first_response, &first.clone()),
        Ok(())
    );
    assert_eq!(
        verifier.verify_for_session(&first_response, &first),
        Err(AuthError::Rejected)
    );
    assert_eq!(
        verifier.verify_for_session(&second_response, &second),
        Ok(())
    );

    let unbound = issue(&verifier, &device)
        .respond(&device, ACCOUNT, FILES)
        .unwrap();
    assert_eq!(
        verifier.verify_for_session(&unbound, &first),
        Err(AuthError::Rejected)
    );
    assert_eq!(verifier.verify(&unbound), Ok(()));
}

#[test]
fn concurrent_logins_accept_one_submission_in_the_issuing_session() {
    let signer = Signer::generate().unwrap();
    let verifier = verifier(&signer, FILES);
    let owner = LoginSession::generate().unwrap();
    let other = LoginSession::generate().unwrap();
    let key_id = signer_key_id(&signer.public_key()).unwrap();
    let response = verifier
        .issue_for_session(key_id, &owner)
        .unwrap()
        .respond(&signer, ACCOUNT, FILES)
        .unwrap();
    let barrier = Barrier::new(16);
    thread::scope(|scope| {
        let mut workers = Vec::new();
        for index in 0..16 {
            let is_owner = index % 2 == 0;
            let session = if is_owner { &owner } else { &other };
            let (barrier, verifier, response) = (&barrier, &verifier, &response);
            workers.push(scope.spawn(move || {
                barrier.wait();
                (is_owner, verifier.verify_for_session(response, session))
            }));
        }
        let mut accepted = 0;
        for worker in workers {
            match worker.join().unwrap() {
                (true, Ok(())) => accepted += 1,
                (_, Err(AuthError::Rejected)) => (),
                result => panic!("unexpected login verification outcome {result:?}"),
            }
        }
        assert_eq!(accepted, 1);
    });
}

#[test]
fn ending_login_invalidates_all_its_challenges_and_clones() {
    let device = Signer::generate().unwrap();
    let verifier = verifier(&device, FILES);
    let key_id = signer_key_id(&device.public_key()).unwrap();
    let login = LoginSession::generate().unwrap();
    let request = login.clone();
    let other = LoginSession::generate().unwrap();
    let response = |session| {
        verifier
            .issue_for_session(key_id, session)
            .unwrap()
            .respond(&device, ACCOUNT, FILES)
            .unwrap()
    };
    let first = response(&login);
    let second = response(&request);
    let still_active = response(&other);
    let unbound = issue(&verifier, &device)
        .respond(&device, ACCOUNT, FILES)
        .unwrap();
    request.end();
    login.end();

    assert!(matches!(
        verifier.issue_for_session(key_id, &request),
        Err(AuthError::Rejected)
    ));
    assert_eq!(
        verifier.verify_for_session(&first, &request),
        Err(AuthError::Rejected)
    );
    assert_eq!(
        verifier.verify_for_session(&second, &login),
        Err(AuthError::Rejected)
    );
    assert_eq!(verifier.verify_for_session(&still_active, &other), Ok(()));
    assert_eq!(verifier.verify(&unbound), Ok(()));
    assert_eq!(
        verifier.verify_for_session(&response(&other), &other),
        Ok(())
    );
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "runs the Swift package on macOS with CryptoKit PQC support"]
fn swift_client_exchange() {
    use std::{path::Path, process::Command};

    let swift = Path::new(env!("CARGO_MANIFEST_DIR")).join("../swift");
    // Build before issuance so cold build time is outside the live challenge's 120-second window.
    assert!(
        Command::new("swift")
            .args(["build", "--build-tests"])
            .current_dir(&swift)
            .status()
            .unwrap()
            .success()
    );
    check_client_exchange(|dir| {
        assert!(
            Command::new("swift")
                .args([
                    "test",
                    "--skip-build",
                    "--filter",
                    "DeviceAuthTests.testRustExchange"
                ])
                .current_dir(swift)
                .env("PQC_DEVICE_AUTH_EXCHANGE", dir)
                .status()
                .unwrap()
                .success()
        );
    });
}

#[test]
#[ignore = "build the Node addon before running the cross-language exchange"]
fn node_client_exchange() {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/node-device-auth.cjs");
    check_client_exchange(|dir| {
        assert!(
            std::process::Command::new("node")
                .arg(script)
                .arg(dir)
                .status()
                .unwrap()
                .success()
        );
    });
}

#[test]
#[ignore = "run android/test-emulator.py with the installed arm64 Java sample"]
fn android_client_exchange() {
    check_android_exchange("org.pqckit.sample.test/org.pqckit.sample.Profile1Instrumentation");
}

#[test]
#[ignore = "run android/test-emulator.py --minified with the shrunk arm64 Java sample"]
fn android_minified_client_exchange() {
    check_android_exchange(MINIFIED_COMPONENT);
}

const MINIFIED_COMPONENT: &str = "org.pqckit.sample.r8/org.pqckit.sample.MinifiedInstrumentation";

fn android_instrument(component: &str, arguments: &[(&str, &str)]) -> String {
    use std::{env, process::Command};

    let mut adb = Command::new("adb");
    adb.args([
        "-s",
        &env::var("PQC_ANDROID_SERIAL").unwrap(),
        "shell",
        "am",
        "instrument",
        "-w",
    ]);
    for &(name, value) in arguments {
        adb.args(["-e", name, value]);
    }
    let output = adb.arg(component).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(
        report
            .lines()
            .any(|line| line == "INSTRUMENTATION_CODE: -1"),
        "{report}"
    );
    report
}

fn android_result(report: &str, name: &str) -> Vec<u8> {
    let prefix = format!("INSTRUMENTATION_RESULT: {name}=");
    let value = report
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap();
    STANDARD.decode(value).unwrap()
}

fn check_android_exchange(component: &str) {
    use std::fs;

    check_client_exchange(|dir| {
        let fixture_seed = include_bytes!("../../swift/Tests/PQCKitTests/Profile1/signer.seed");
        let challenge =
            |name| STANDARD.encode(fs::read(dir.join(format!("{name}.challenge"))).unwrap());
        let report = android_instrument(
            component,
            &[
                ("seed", &STANDARD.encode(fixture_seed)),
                ("frozen", &challenge("frozen")),
                ("live", &challenge("live")),
            ],
        );
        for name in ["frozen", "live"] {
            fs::write(
                dir.join(format!("{name}.response")),
                android_result(&report, name),
            )
            .unwrap();
        }
    });
}

enum SplitUpdate {
    SameKey,
    UnrelatedKey,
    Rotate,
    RetiredKey,
    RetryCurrentKey,
    RetiredKeyAfterRetry,
    SecondRetryCurrentKey,
    RetiredKeyAfterSecondRetry,
    ThirdRetryCurrentKey,
    RetiredKeyAfterThirdRetry,
    FourthRetryCurrentKey,
    RetiredKeyAfterFourthRetry,
    FifthRetryCurrentKey,
    RetiredKeyAfterFifthRetry,
    SixthRetryCurrentKey,
    RetiredKeyAfterSixthRetry,
    SeventhRetryCurrentKey,
    RetiredKeyAfterSeventhRetry,
    EighthRetryCurrentKey,
    RetiredKeyAfterEighthRetry,
}

#[test]
#[ignore = "run android/test-emulator.py --splits OLD --upgrade-to NEW on a 16 KiB emulator"]
fn android_split_upgrade_keeps_signer() {
    check_android_split_updates(&[SplitUpdate::SameKey]);
}

#[test]
#[ignore = "run android/test-emulator.py --splits OLD --rotate-upgrade-to NEW on a 16 KiB emulator"]
fn android_rotated_split_upgrade_keeps_signer() {
    check_android_split_updates(&[SplitUpdate::Rotate]);
}

#[test]
#[ignore = "run android/test-emulator.py with --rotate-upgrade-to and --reject-retired-signer"]
fn android_retired_signer_update_rejected_after_rotation() {
    check_android_split_updates(&[SplitUpdate::Rotate, SplitUpdate::RetiredKey]);
}

#[test]
#[ignore = "run android/test-emulator.py with --reject-retired-signer and --retry-current-signer"]
fn android_current_signer_retries_rejected_version() {
    check_android_split_updates(&[
        SplitUpdate::Rotate,
        SplitUpdate::RetiredKey,
        SplitUpdate::RetryCurrentKey,
    ]);
}

#[test]
#[ignore = "run android/test-emulator.py with --reject-after-retry on a 16 KiB emulator"]
fn android_retired_signer_rejected_after_current_signer_retry() {
    check_android_split_updates(&[
        SplitUpdate::Rotate,
        SplitUpdate::RetiredKey,
        SplitUpdate::RetryCurrentKey,
        SplitUpdate::RetiredKeyAfterRetry,
    ]);
}

#[test]
#[ignore = "run android/test-emulator.py with two --retry-current-signer sets on a 16 KiB emulator"]
fn android_current_signer_retries_both_rejected_versions() {
    check_android_split_updates(&[
        SplitUpdate::Rotate,
        SplitUpdate::RetiredKey,
        SplitUpdate::RetryCurrentKey,
        SplitUpdate::RetiredKeyAfterRetry,
        SplitUpdate::SecondRetryCurrentKey,
    ]);
}

#[test]
#[ignore = "run android/test-emulator.py with two --reject-after-retry sets on a 16 KiB emulator"]
fn android_retired_signer_rejected_after_second_current_key_retry() {
    check_android_split_updates(&[
        SplitUpdate::Rotate,
        SplitUpdate::RetiredKey,
        SplitUpdate::RetryCurrentKey,
        SplitUpdate::RetiredKeyAfterRetry,
        SplitUpdate::SecondRetryCurrentKey,
        SplitUpdate::RetiredKeyAfterSecondRetry,
    ]);
}

#[test]
#[ignore = "run android/test-emulator.py with three --retry-current-signer sets on a 16 KiB emulator"]
fn android_current_signer_retries_third_rejected_version() {
    check_android_split_updates(&[
        SplitUpdate::Rotate,
        SplitUpdate::RetiredKey,
        SplitUpdate::RetryCurrentKey,
        SplitUpdate::RetiredKeyAfterRetry,
        SplitUpdate::SecondRetryCurrentKey,
        SplitUpdate::RetiredKeyAfterSecondRetry,
        SplitUpdate::ThirdRetryCurrentKey,
    ]);
}

const UPDATES_THROUGH_VERSION_SIX: &[SplitUpdate] = &[
    SplitUpdate::Rotate,
    SplitUpdate::RetiredKey,
    SplitUpdate::RetryCurrentKey,
    SplitUpdate::RetiredKeyAfterRetry,
    SplitUpdate::SecondRetryCurrentKey,
    SplitUpdate::RetiredKeyAfterSecondRetry,
    SplitUpdate::ThirdRetryCurrentKey,
    SplitUpdate::RetiredKeyAfterThirdRetry,
    SplitUpdate::FourthRetryCurrentKey,
];

#[test]
#[ignore = "run android/test-emulator.py with three --reject-after-retry sets on a 16 KiB emulator"]
fn android_retired_signer_rejected_after_third_current_key_retry() {
    let (_, through_rejection) = UPDATES_THROUGH_VERSION_SIX.split_last().unwrap();
    check_android_split_updates(through_rejection);
}

#[test]
#[ignore = "run android/test-emulator.py with four --retry-current-signer sets on a 16 KiB emulator"]
fn android_current_signer_retries_fourth_rejected_version() {
    check_android_split_updates(UPDATES_THROUGH_VERSION_SIX);
}

#[test]
#[ignore = "run android/test-emulator.py with four --reject-after-retry sets on a 16 KiB emulator"]
fn android_retired_signer_rejected_after_fourth_current_key_retry() {
    check_android_split_updates(
        UPDATES_THROUGH_VERSION_SIX
            .iter()
            .chain([&SplitUpdate::RetiredKeyAfterFourthRetry]),
    );
}

#[test]
#[ignore = "run android/test-emulator.py with five --retry-current-signer sets on a 16 KiB emulator"]
fn android_current_signer_retries_fifth_rejected_version() {
    check_android_split_updates(updates_through_version_seven());
}

fn updates_through_version_seven() -> impl Iterator<Item = &'static SplitUpdate> {
    UPDATES_THROUGH_VERSION_SIX.iter().chain([
        &SplitUpdate::RetiredKeyAfterFourthRetry,
        &SplitUpdate::FifthRetryCurrentKey,
    ])
}

#[test]
#[ignore = "run android/test-emulator.py with five --reject-after-retry sets on a 16 KiB emulator"]
fn android_retired_signer_rejected_after_fifth_current_key_retry() {
    check_android_split_updates(
        updates_through_version_seven().chain([&SplitUpdate::RetiredKeyAfterFifthRetry]),
    );
}

#[test]
#[ignore = "run android/test-emulator.py with six --retry-current-signer sets on a 16 KiB emulator"]
fn android_current_signer_retries_sixth_rejected_version() {
    check_android_split_updates(updates_through_version_eight());
}

fn updates_through_version_eight() -> impl Iterator<Item = &'static SplitUpdate> {
    updates_through_version_seven().chain([
        &SplitUpdate::RetiredKeyAfterFifthRetry,
        &SplitUpdate::SixthRetryCurrentKey,
    ])
}

#[test]
#[ignore = "run android/test-emulator.py with six --reject-after-retry sets on a 16 KiB emulator"]
fn android_retired_signer_rejected_after_sixth_current_key_retry() {
    check_android_split_updates(
        updates_through_version_eight().chain([&SplitUpdate::RetiredKeyAfterSixthRetry]),
    );
}

#[test]
#[ignore = "run android/test-emulator.py with seven --retry-current-signer sets on a 16 KiB emulator"]
fn android_current_signer_retries_seventh_rejected_version() {
    check_android_split_updates(updates_through_version_nine());
}

fn updates_through_version_nine() -> impl Iterator<Item = &'static SplitUpdate> {
    updates_through_version_eight().chain([
        &SplitUpdate::RetiredKeyAfterSixthRetry,
        &SplitUpdate::SeventhRetryCurrentKey,
    ])
}

#[test]
#[ignore = "run android/test-emulator.py with seven --reject-after-retry sets on a 16 KiB emulator"]
fn android_retired_signer_rejected_after_seventh_current_key_retry() {
    check_android_split_updates(
        updates_through_version_nine().chain([&SplitUpdate::RetiredKeyAfterSeventhRetry]),
    );
}

#[test]
#[ignore = "run android/test-emulator.py with eight --retry-current-signer sets on a 16 KiB emulator"]
fn android_current_signer_retries_eighth_rejected_version() {
    check_android_split_updates(updates_through_version_ten());
}

fn updates_through_version_ten() -> impl Iterator<Item = &'static SplitUpdate> {
    updates_through_version_nine().chain([
        &SplitUpdate::RetiredKeyAfterSeventhRetry,
        &SplitUpdate::EighthRetryCurrentKey,
    ])
}

#[test]
#[ignore = "run android/test-emulator.py with eight --reject-after-retry sets on a 16 KiB emulator"]
fn android_retired_signer_rejected_after_eighth_current_key_retry() {
    check_android_split_updates(
        updates_through_version_ten().chain([&SplitUpdate::RetiredKeyAfterEighthRetry]),
    );
}

#[test]
#[ignore = "run android/test-emulator.py --splits OLD --reject-upgrade-to NEW on a 16 KiB emulator"]
fn android_rejected_split_upgrade_keeps_signer() {
    check_android_split_updates(&[SplitUpdate::UnrelatedKey]);
}

fn check_android_rotation() {
    let cert = |name| STANDARD.encode(hex::decode(std::env::var(name).unwrap()).unwrap());
    let old = cert("PQC_ANDROID_OLD_CERT");
    let new = cert("PQC_ANDROID_NEW_CERT");
    assert_ne!(old, new);
    android_instrument(
        MINIFIED_COMPONENT,
        &[
            ("action", "checkRotation"),
            ("oldCert", &old),
            ("newCert", &new),
        ],
    );
}

fn apply_android_update(update: &SplitUpdate) {
    use std::{env, path::Path, process::Command};

    let (splits, version, retained) = match update {
        SplitUpdate::SameKey | SplitUpdate::Rotate => (
            "PQC_ANDROID_UPDATE_SPLITS",
            "PQC_ANDROID_UPDATE_VERSION",
            None,
        ),
        SplitUpdate::UnrelatedKey => (
            "PQC_ANDROID_UPDATE_SPLITS",
            "PQC_ANDROID_UPDATE_VERSION",
            Some("PQC_ANDROID_ORIGINAL_SPLITS"),
        ),
        SplitUpdate::RetiredKey => (
            "PQC_ANDROID_RETIRED_SPLITS",
            "PQC_ANDROID_RETIRED_VERSION",
            Some("PQC_ANDROID_UPDATE_SPLITS"),
        ),
        SplitUpdate::RetryCurrentKey => (
            "PQC_ANDROID_RETRY_SPLITS",
            "PQC_ANDROID_RETIRED_VERSION",
            None,
        ),
        SplitUpdate::RetiredKeyAfterRetry => (
            "PQC_ANDROID_AFTER_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_RETRY_VERSION",
            Some("PQC_ANDROID_RETRY_SPLITS"),
        ),
        SplitUpdate::SecondRetryCurrentKey => (
            "PQC_ANDROID_SECOND_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_RETRY_VERSION",
            None,
        ),
        SplitUpdate::RetiredKeyAfterSecondRetry => (
            "PQC_ANDROID_AFTER_SECOND_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_SECOND_RETRY_VERSION",
            Some("PQC_ANDROID_SECOND_RETRY_SPLITS"),
        ),
        SplitUpdate::ThirdRetryCurrentKey => (
            "PQC_ANDROID_THIRD_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_SECOND_RETRY_VERSION",
            None,
        ),
        SplitUpdate::RetiredKeyAfterThirdRetry => (
            "PQC_ANDROID_AFTER_THIRD_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_THIRD_RETRY_VERSION",
            Some("PQC_ANDROID_THIRD_RETRY_SPLITS"),
        ),
        SplitUpdate::FourthRetryCurrentKey => (
            "PQC_ANDROID_FOURTH_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_THIRD_RETRY_VERSION",
            None,
        ),
        SplitUpdate::RetiredKeyAfterFourthRetry => (
            "PQC_ANDROID_AFTER_FOURTH_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_FOURTH_RETRY_VERSION",
            Some("PQC_ANDROID_FOURTH_RETRY_SPLITS"),
        ),
        SplitUpdate::FifthRetryCurrentKey => (
            "PQC_ANDROID_FIFTH_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_FOURTH_RETRY_VERSION",
            None,
        ),
        SplitUpdate::RetiredKeyAfterFifthRetry => (
            "PQC_ANDROID_AFTER_FIFTH_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_FIFTH_RETRY_VERSION",
            Some("PQC_ANDROID_FIFTH_RETRY_SPLITS"),
        ),
        SplitUpdate::SixthRetryCurrentKey => (
            "PQC_ANDROID_SIXTH_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_FIFTH_RETRY_VERSION",
            None,
        ),
        SplitUpdate::RetiredKeyAfterSixthRetry => (
            "PQC_ANDROID_AFTER_SIXTH_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_SIXTH_RETRY_VERSION",
            Some("PQC_ANDROID_SIXTH_RETRY_SPLITS"),
        ),
        SplitUpdate::SeventhRetryCurrentKey => (
            "PQC_ANDROID_SEVENTH_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_SIXTH_RETRY_VERSION",
            None,
        ),
        SplitUpdate::RetiredKeyAfterSeventhRetry => (
            "PQC_ANDROID_AFTER_SEVENTH_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_SEVENTH_RETRY_VERSION",
            Some("PQC_ANDROID_SEVENTH_RETRY_SPLITS"),
        ),
        SplitUpdate::EighthRetryCurrentKey => (
            "PQC_ANDROID_EIGHTH_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_SEVENTH_RETRY_VERSION",
            None,
        ),
        SplitUpdate::RetiredKeyAfterEighthRetry => (
            "PQC_ANDROID_AFTER_EIGHTH_RETRY_SPLITS",
            "PQC_ANDROID_AFTER_EIGHTH_RETRY_VERSION",
            Some("PQC_ANDROID_EIGHTH_RETRY_SPLITS"),
        ),
    };
    let installer = Path::new(env!("CARGO_MANIFEST_DIR")).join("../android/install_splits.py");
    let mut install = Command::new(env::var_os("PQC_ANDROID_PYTHON").unwrap());
    install
        .arg(installer)
        .arg(env::var_os("PQC_ANDROID_SERIAL").unwrap())
        .arg(env::var_os(splits).unwrap())
        .arg(env::var_os(version).unwrap());
    if let Some(retained) = retained {
        install
            .arg("--rejected-against")
            .arg(env::var_os(retained).unwrap());
    }
    let status = install.status().unwrap();
    assert!(status.success(), "split update check failed: {status}");
    if matches!(update, SplitUpdate::Rotate | SplitUpdate::RetiredKey) {
        check_android_rotation();
    }
}

fn check_android_split_updates<'a>(updates: impl IntoIterator<Item = &'a SplitUpdate>) {
    let report = android_instrument(MINIFIED_COMPONENT, &[("action", "enroll")]);
    let public_key = android_result(&report, "publicKey");
    let key_id = signer_key_id(&public_key).unwrap();
    let keys = VerifierKeyring::new([&public_key]).unwrap();
    let verifier = DeviceVerifier::new("device-鍵", FILES, keys).unwrap();
    let encoded_key = STANDARD.encode(&public_key);
    let authenticate = || {
        let login = LoginSession::generate().unwrap();
        let challenge = verifier.issue_for_session(key_id, &login).unwrap();
        let report = android_instrument(
            MINIFIED_COMPONENT,
            &[
                ("action", "authenticate"),
                ("publicKey", &encoded_key),
                (
                    "live",
                    &STANDARD.encode(serde_json::to_vec(&challenge).unwrap()),
                ),
            ],
        );
        let response: Response = serde_json::from_slice(&android_result(&report, "live")).unwrap();
        assert_eq!(response.nonce, challenge.nonce);
        assert_eq!(verifier.verify_for_session(&response, &login), Ok(()));
        assert_eq!(
            verifier.verify_for_session(&response, &login),
            Err(AuthError::Rejected)
        );
        challenge.nonce
    };

    // One enrollment and verifier cover all installed versions and rejected updates.
    let mut nonces = std::collections::HashSet::from([authenticate()]);
    for update in updates {
        apply_android_update(update);
        assert!(
            nonces.insert(authenticate()),
            "login challenge nonce was reused"
        );
    }
    android_instrument(
        MINIFIED_COMPONENT,
        &[("action", "remove"), ("publicKey", &encoded_key)],
    );
}

fn check_client_exchange(run_client: impl FnOnce(&std::path::Path)) {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let account = "device-鍵";
    let public_key = include_bytes!("../../swift/Tests/PQCKitTests/Profile1/signer.pub");
    let keys = VerifierKeyring::new([public_key]).unwrap();
    let fixture = frozen_vector();
    let frozen = fixture.challenge;
    let expected_bytes = hex::decode(fixture.signing_bytes_hex).unwrap();
    let verifier = DeviceVerifier::new(account, FILES, keys).unwrap();
    let login = LoginSession::generate().unwrap();
    let live = verifier
        .issue_for_session(signer_key_id(public_key).unwrap(), &login)
        .unwrap();

    for (name, challenge) in [("frozen", &frozen), ("live", &live)] {
        fs::write(
            dir.path().join(format!("{name}.challenge")),
            serde_json::to_vec(challenge).unwrap(),
        )
        .unwrap();
    }
    run_client(dir.path());
    let response = |name: &str| -> Response {
        serde_json::from_slice(&fs::read(dir.path().join(format!("{name}.response"))).unwrap())
            .unwrap()
    };
    let frozen_response = response("frozen");
    assert_eq!(frozen_response.nonce, frozen.nonce);
    assert!(pqc_kit::verify(
        public_key,
        &expected_bytes,
        &frozen_response.signature
    ));
    let live_response = response("live");
    assert_eq!(
        verifier.verify_for_session(&live_response, &LoginSession::generate().unwrap()),
        Err(AuthError::Rejected)
    );
    assert_eq!(verifier.verify_for_session(&live_response, &login), Ok(()));
    assert_eq!(
        verifier.verify_for_session(&live_response, &login),
        Err(AuthError::Rejected)
    );
}
