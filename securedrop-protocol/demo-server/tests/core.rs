//! Tests for the core steps of the protocol.
//! These correspond to steps 5-10 of the spec.
mod common;

use rand::seq::IndexedRandom;
use securedrop_demo_server::Server;
use securedrop_protocol_minimal::wire::setup::{
    JournalistEphemeralKeyRequest, JournalistSetupRequest, SignedJournalistEnrollmentBundle,
};

use common::mocks::mock_app;
use common::utils::{get_rng, setup_server};

use std::char::MAX;
use std::iter;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use securedrop_protocol_minimal::api::{
    Api, ApplicationCore, ClientProtocol, DefaultProtocol, JournalistApi, ServerContract,
};
use securedrop_protocol_minimal::challenge::MAX_MESSAGES;
use securedrop_protocol_minimal::keys::{FPFKeyPair, NewsroomKeyPair};

use securedrop_protocol_minimal::{
    Enrollable, Journalist, JournalistPublic, Source, UserPublic, UserSecret, VerifyingKey,
};

use crate::common::untrusted_enrollment;

// TODO: better way (eg parameterize as in benchmarks)
pub const DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST: usize = 3;

// Canonical BIP39 test vector: 16 zero bytes of entropy.
const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// Step 5: Source fetches keys and verifies their authenticity
#[test]
fn protocol_step_5_source_fetch_keys() {
    let mut rng = get_rng();
    let fpf_keys = FPFKeyPair::new(&mut get_rng()).expect("FPF key generation failed");

    // Setup: Create server with (mock) signed newsroom key
    let mut server_session = setup_server(rng, &fpf_keys);

    let nr_key = server_session
        .newsroom_verifying_key()
        .expect("has a key after setup");

    // setup journalist (new)
    let journalist = Journalist::new(&mut get_rng(), DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST);

    // set up application
    let client_app = mock_app(nr_key, &mut server_session);

    #[cfg(feature = "testing")]
    {
        let signed = client_app
            .request_newsroom_signing_test_only(&journalist)
            .unwrap();

        let journalist_enrollment_response =
            client_app.enroll(signed).expect("Journalist can enroll");
    }
    let journalist_short_lived_key_response = client_app
        .upload_short_lived_keys(&journalist)
        .expect("Journalist can upload short-lived keys");

    // Assumptions: DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST is less than the max per epoch
    // and this is the first upload for this journalist
    assert_eq!(
        journalist_short_lived_key_response.stored,
        DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST
    );

    // Step 4: Generate source session from passphrase
    let mut source = Source::from_passphrase(TEST_MNEMONIC).expect("valid test mnemonic");

    // Step 5: Source fetches the welcome bundle and verifies it.
    let welcome = client_app
        .request_keys()
        .expect("Can retrieve welcome bundle");

    // We only have one journalist rn
    assert_eq!(welcome.journalists.len(), 1);

    // Source fetches one ephemeral bundle per journalist (consuming) and
    // assembles the journalist's public view.
    // let ephemeral = server_session.serve_journalist_ephemeral_keys().expect("Can serve ephemeral keys");
    let ephemeral = client_app
        .request_message_keys()
        .expect("Can get message keys");

    assert_eq!(ephemeral.len(), 1);

    let journalist_views = client_app
        .verify_ephemeral(&welcome.journalists, &ephemeral)
        .expect("Journalist ephemeral keys should be valid");
    assert_eq!(journalist_views.len(), 1);
    let journalist_view = &journalist_views[0];

    // Verify the journalist's signing key matches our expectation
    // (todo improve this)
    let journalist_public = &journalist.public(0);

    let &jvk = journalist_public.verifying_key();

    assert_eq!(
        journalist_view.verifying_key().into_bytes(),
        jvk.into_bytes()
    );

    // Verify the journalist's fetch key matches our expectation
    assert_eq!(
        (*journalist_view.fetch_pk()).into_bytes(),
        (*journalist.fetch_keypair().1).into_bytes()
    );

    // Verify the journalist's message (APKE) key matches our expectation
    assert_eq!(
        journalist_view.message_auth_pk().as_bytes(),
        journalist.message_auth_keypair().public_key().as_bytes()
    );
}

// TODO(#99): this changes with epoch handling.
// Preserving this for now since we tested it before
fn protocol_step_5_exhaust_journalist_keys() {
    let mut rng = get_rng();
    let fpf_keys = FPFKeyPair::new(&mut get_rng()).expect("FPF key generation failed");

    // Setup: Create server with (mock) signed newsroom key
    let mut server_session = setup_server(rng, &fpf_keys);

    let nr_key = server_session
        .newsroom_verifying_key()
        .expect("has a key after setup");

    // setup journalist (new)
    let journalist = Journalist::new(&mut get_rng(), DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST);
    let enrollment = journalist.make_enrollment_bundle();

    // set up application
    let client_app = mock_app(nr_key, &mut server_session);

    let jvk = journalist.signing_key();

    // Verify that ephemeral keys were consumed (deleted from server storage)
    // After fetching, the journalist should have no ephemeral keys left
    assert!(
        server_session.is_enrolled(jvk),
        "Journalist should be found"
    );
    assert_eq!(
        server_session.ephemeral_keys_count(jvk),
        DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST - 1
    );

    // Consume the remaining keys

    for _i in 0..DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST - 1 {
        let _ = server_session.serve_journalist_ephemeral_keys();
    }

    assert!(!server_session.has_ephemeral_keys(jvk));

    // Test that subsequent requests return no keys (since they were consumed)
    // TODO(#99): revisit this behaviour
    let empty_responses = server_session
        .serve_journalist_ephemeral_keys()
        .expect("Can still complete request even without available keys");
    assert_eq!(empty_responses.len(), 0);
}

/// Sets up a newsroom with `num_journalists` enrolled journalists, each of
/// whom has uploaded their ephemeral key bundles.
fn setup_newsroom_with_journalists(
    rng: &mut ChaCha20Rng,
    num_journalists: usize,
) -> (Server, FPFKeyPair, Vec<Journalist>) {
    let fpf_keypair = FPFKeyPair::new(rng).expect("FPF key generation failed");

    let mut server_session = setup_server(get_rng(), &fpf_keypair);
    let nr = server_session.newsroom_verifying_key().expect("Has nr key");
    let journalist_client_app = mock_app(nr, &mut server_session);

    let mut journalists = Vec::with_capacity(num_journalists);
    for _ in 0..num_journalists {
        let journalist = Journalist::new(rng, DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST);

        // Must compile with "testing" feature to use offline signing simulation,
        // otherwise produce untrusted enrollment.
        #[cfg(feature = "testing")]
        {
            let signed = journalist_client_app
                .request_newsroom_signing_test_only(&journalist)
                .unwrap();

            assert!(journalist_client_app.enroll(signed).is_ok());
            assert!(
                journalist_client_app
                    .upload_short_lived_keys(&journalist)
                    .is_ok()
            );
            journalists.push(journalist);
        }

        #[cfg(not(feature = "testing"))]
        {
            let signed = untrusted_enrollment(journalist.make_enrollment_bundle());

            assert!(journalist_client_app.enroll(signed).is_err());
            assert!(
                journalist_client_app
                    .upload_short_lived_keys(&journalist)
                    .is_err()
            );
        }
    }

    (server_session, fpf_keypair, journalists)
}

/// Step 5 with multiple journalists: the source gets one public view per
/// enrolled journalist.
#[test]
fn protocol_step_5_source_fetch_keys_multiple_journalists() {
    let mut rng = get_rng();
    let (mut server_session, fpf_keypair, journalists) =
        setup_newsroom_with_journalists(&mut rng, 3);

    let nr_key = server_session
        .newsroom_verifying_key()
        .expect("server setup complete");

    let mut source_keys = Source::from_passphrase(TEST_MNEMONIC).expect("valid test mnemonic");

    let mock_client = mock_app(nr_key, &mut server_session);
    let welcome = mock_client
        .request_keys()
        .expect("Source can fetch welcome package");

    assert_eq!(welcome.journalists.len(), 3);

    let short_lived = mock_client
        .request_message_keys()
        .expect("can fetch short-lived journalist keys");

    assert_eq!(short_lived.len(), 3);
    let views = mock_client
        .verify_ephemeral(&welcome.journalists, &short_lived)
        .expect("Journalist ephemeral keys should be valid");
    assert_eq!(views.len(), 3);

    // Every enrolled journalist appears exactly once
    for journalist in &journalists {
        let jvk = journalist.public(0).verifying_key().into_bytes();
        assert_eq!(
            views
                .iter()
                .filter(|v| v.verifying_key().into_bytes() == jvk)
                .count(),
            1
        );
    }
}

/// Regression test for #166: serve two valid bundles for the same journalist, so that the source would send them the same message twice. Source MUST reject.
#[test]
fn protocol_step_5_source_rejects_duplicate_journalist_bundles() {
    let mut rng = get_rng();
    let (mut server_session, fpf_keypair, _journalists) =
        setup_newsroom_with_journalists(&mut rng, 1);

    let nr_key = server_session
        .newsroom_verifying_key()
        .expect("Server setup successful");

    let mut source = Source::from_passphrase(TEST_MNEMONIC).expect("valid test mnemonic");

    let mut mock_app = mock_app(nr_key, &mut server_session);
    let welcome = mock_app.request_keys().expect("Can fetch welcome bundle");
    mock_app
        .handle_welcome(&welcome, &fpf_keypair.verifying_key())
        .expect("Valid welcome bundle");

    // Get two different bundles for the same journalist // TODO(#99): no longer the case with epochs
    let mut ephemeral = mock_app
        .request_message_keys()
        .expect("Can fetch short-lived keybundles");
    ephemeral.extend(
        mock_app
            .request_message_keys()
            .expect("Can fetch short-lived keybundles again"),
    );

    assert_eq!(ephemeral.len(), 2);
    assert_eq!(ephemeral[0].vk.into_bytes(), ephemeral[1].vk.into_bytes());
    assert_ne!(
        ephemeral[0].ephemeral.0.as_bytes(),
        ephemeral[1].ephemeral.0.as_bytes()
    );

    assert!(
        mock_app
            .verify_ephemeral(&welcome.journalists, &ephemeral)
            .is_err()
    );
}

/// Step 6: Source submits a message
#[test]
fn protocol_step_6_source_submits_message() {
    let mut rng = get_rng();
    let (mut server_session, fpf_keypair, _journalists) =
        setup_newsroom_with_journalists(&mut rng, 1);

    let nr_key = server_session
        .newsroom_verifying_key()
        .expect("Server setup successful");

    let mut source = Source::from_passphrase(TEST_MNEMONIC).expect("valid test mnemonic");

    let mut mock_client = mock_app(nr_key, &mut server_session);

    // Source setup
    // let source = Source::from_passphrase(&[1u8; 32]);
    let mut source = Source::new(&mut rng);

    // Source fetches keys (Step 5)
    let welcome = mock_client.request_keys().expect("Can fetch welcome");
    mock_client
        .handle_welcome(&welcome, &fpf_keypair.verifying_key())
        .expect("Welcome bundle should be valid");

    let short_lived = mock_client
        .request_message_keys()
        .expect("can get journalist short-lived keys");

    let journalist_publics = mock_client
        .verify_ephemeral(&welcome.journalists, &short_lived)
        .expect("Journalist ephemeral keys should be valid");
    assert_eq!(journalist_publics.len(), 1);

    // Step 6: Source submits a message
    let message_content = b"Hello, this is a test message!";
    mock_client
        .send_message(message_content, &source, &journalist_publics[0])
        .expect("Can submit message");

    // Verify that the message was stored. todo: server wont return message_id
    //assert!(server_session.has_message(&message_id));
}

/// Step 7: Privacy-preserving message ID fetch
#[test]
fn protocol_step_7_message_id_fetch() {
    let mut rng = get_rng();

    let num_journalists = 5;

    let (mut server_session, fpf_keys, _journalists) =
        setup_newsroom_with_journalists(&mut get_rng(), num_journalists);

    // Setup: Complete steps 1-6 (reuse from previous test)
    let mut mock_client = mock_app(
        server_session.newsroom_verifying_key().expect("has vk"),
        &mut server_session,
    );

    // Source setup
    let mut source = Source::from_passphrase(TEST_MNEMONIC).expect("valid test mnemonic");

    // Source fetches keys (Step 5)
    let welcome = mock_client
        .request_keys()
        .expect("welcome bundle can be fetched");
    mock_client
        .handle_welcome(&welcome, &fpf_keys.verifying_key())
        .expect("Welcome bundle should be valid");

    let ephemeral = mock_client
        .request_message_keys()
        .expect("can request message keys");
    let journalist_publics = mock_client
        .verify_ephemeral(&welcome.journalists, &ephemeral)
        .expect("Journalist ephemeral keys should be valid");
    assert_eq!(journalist_publics.len(), num_journalists);

    let target_journalist_idx = rand::RngExt::random_range(&mut rng, 0..num_journalists);
    let one_journalist = _journalists.get(target_journalist_idx).unwrap();

    // Submit a message (Step 6)
    let message_content = b"Hello, this is a test message!";

    for j in journalist_publics.iter() {
        mock_client
            .send_message(message_content, &source, j)
            .expect("can send message");
    }

    // Step 7: Test message ID fetch from journalist perspective
    let challenges = mock_client
        .fetch_challenges()
        .expect("can request challenges");
    // let journalist_fetch_response = server_session
    //     .handle_request_challenges(journalist_fetch_request)
    //     .expect("should be able to fetch message IDs");

    // Verify response structure
    assert_eq!(challenges.count, MAX_MESSAGES);
    assert_eq!(challenges.messages.len(), MAX_MESSAGES);

    // Process the response to extract message IDs
    let journalist_message_ids = mock_client
        .solve_challenges(one_journalist, challenges)
        .expect("Can process message ID response");

    // Verify that the journalist can also find a message ID
    // TODO: to check the exact message ID we need to do some server shenanigans
    assert!(
        journalist_message_ids.len() == 1,
        "Journalist should find the message ID"
    );

    // Verify privacy properties: response size is always the same
    let empty_fetch_request = mock_client
        .fetch_challenges()
        .expect("can fetch challenges");
    let empty_fetch_response = server_session
        .handle_request_challenges(
            securedrop_protocol_minimal::wire::core::MessageChallengeFetchRequest {},
        )
        .expect("we should be able to handle message ID fetch");
    assert_eq!(empty_fetch_response.count, MAX_MESSAGES);
    assert_eq!(empty_fetch_response.messages.len(), MAX_MESSAGES);
}
