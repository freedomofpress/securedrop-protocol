//! Tests for the core steps of the protocol.
//! These correspond to steps 5-10 of the spec.
use std::char::MAX;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use securedrop_protocol_minimal::api::{Api, Client, JournalistApi};
use securedrop_protocol_minimal::keys::{FPFKeyPair, NewsroomKeyPair};
use securedrop_protocol_minimal::server::MAX_MESSAGES;

use securedrop_demo_server::Server;
use securedrop_protocol_minimal::{Journalist, JournalistPublic, Source, UserPublic, UserSecret};

// TODO: better way (eg parameterize as in benchmarks)
pub const DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST: usize = 3;

// Canonical BIP39 test vector: 16 zero bytes of entropy.
const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

// Toy implementation purposes
fn get_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    #[allow(clippy::disallowed_methods)]
    getrandom::fill(&mut seed).expect("OS random source failed");
    ChaCha20Rng::from_seed(seed)
}

/// Step 5: Source fetches keys and verifies their authenticity
#[test]
fn protocol_step_5_source_fetch_keys() {
    let mut rng = get_rng();

    // Setup: Create server with newsroom and journalist
    let mut server_session = Server::new();

    // Setup newsroom
    let newsroom_setup_request = server_session
        .create_newsroom_setup_request(&mut rng)
        .expect("Can create newsroom setup request");

    // Store the newsroom verifying key for verification
    let newsroom_verifying_key = newsroom_setup_request.newsroom_verifying_key;

    // Simulate FPF signing (in real implementation, this would be done by FPF)
    let fpf_keypair = FPFKeyPair::new(&mut rng).expect("FPF key generation failed");
    let newsroom_setup_response = newsroom_setup_request
        .sign(&fpf_keypair)
        .expect("Can sign newsroom setup request");

    // Store the FPF signature in the server session for later use
    server_session.set_fpf_signature(newsroom_setup_response.sig);

    // setup journalist (new)
    let journalist = Journalist::new(&mut rng, DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST);

    let journalist_setup_request = journalist
        .create_setup_request()
        .expect("Can create journalist setup request");

    server_session
        .setup_journalist(journalist_setup_request)
        .expect("Can setup journalist");

    // Journalist provides ephemeral keys
    let ephemeral_key_request = journalist.create_ephemeral_key_request();

    assert_eq!(
        ephemeral_key_request.bundles.len(),
        DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST
    );

    server_session
        .handle_ephemeral_key_request(ephemeral_key_request)
        .expect("Can handle ephemeral key request");

    // Step 4: Generate source session from passphrase
    let mut source_session = Source::from_passphrase(TEST_MNEMONIC).expect("valid test mnemonic");

    // Step 5: Source fetches the welcome bundle and verifies it.
    let welcome = server_session
        .handle_welcome()
        .expect("Welcome bundle should be available");
    source_session
        .handle_welcome(&welcome, &fpf_keypair.verifying_key())
        .expect("Welcome bundle should be valid");

    // We only have one journalist rn
    assert_eq!(welcome.journalists.len(), 1);

    // Source fetches one ephemeral bundle per journalist (consuming) and
    // assembles the journalist's public view.
    let ephemeral = server_session.handle_journalist_ephemeral_keys(&mut rng);
    assert_eq!(ephemeral.len(), 1);
    let journalist_views = source_session
        .verify_ephemeral_keys(&welcome.journalists, &ephemeral)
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

    // Verify that ephemeral keys were consumed (deleted from server storage)
    // After fetching, the journalist should have no ephemeral keys left
    assert!(server_session.is_enrolled(&jvk));
    assert_eq!(
        server_session.ephemeral_keys_count(&jvk),
        DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST - 1
    );

    // Consume the remaining keys
    for _i in 0..DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST - 1 {
        let _ = server_session.handle_journalist_ephemeral_keys(&mut rng);
    }
    assert!(!server_session.has_ephemeral_keys(&jvk));

    // Test that subsequent requests return no keys (since they were consumed)
    let empty_responses = server_session.handle_journalist_ephemeral_keys(&mut rng);
    assert_eq!(empty_responses.len(), 0);

    // Test that invalid FPF signatures are rejected
    let wrong_fpf_keypair = FPFKeyPair::new(&mut rng).expect("FPF key generation failed");
    assert!(
        source_session
            .handle_welcome(&welcome, &wrong_fpf_keypair.verifying_key())
            .is_err()
    );

    // Test that invalid newsroom signatures on journalist keys are rejected
    let wrong_newsroom_keypair =
        NewsroomKeyPair::new(&mut rng).expect("Newsroom key generation failed");
    assert!(
        source_session
            .verify_long_term(
                &welcome.journalists[0],
                &wrong_newsroom_keypair.verifying_key()
            )
            .is_err()
    );
}

/// Sets up a newsroom with `num_journalists` enrolled journalists, each of
/// whom has uploaded their ephemeral key bundles.
fn setup_newsroom_with_journalists(
    rng: &mut ChaCha20Rng,
    num_journalists: usize,
) -> (Server, FPFKeyPair, Vec<Journalist>) {
    let mut server_session = Server::new();

    let newsroom_setup_request = server_session
        .create_newsroom_setup_request(rng)
        .expect("Can create newsroom setup request");
    let fpf_keypair = FPFKeyPair::new(rng).expect("FPF key generation failed");
    let newsroom_setup_response = newsroom_setup_request
        .sign(&fpf_keypair)
        .expect("Can sign newsroom setup request");
    server_session.set_fpf_signature(newsroom_setup_response.sig);

    let mut journalists = Vec::with_capacity(num_journalists);
    for _ in 0..num_journalists {
        let journalist = Journalist::new(rng, DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST);
        server_session
            .setup_journalist(
                journalist
                    .create_setup_request()
                    .expect("Can create journalist setup request"),
            )
            .expect("Can setup journalist");
        server_session
            .handle_ephemeral_key_request(journalist.create_ephemeral_key_request())
            .expect("Can handle ephemeral key request");
        journalists.push(journalist);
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

    let mut source_session = Source::from_passphrase(TEST_MNEMONIC).expect("valid test mnemonic");
    let welcome = server_session
        .handle_welcome()
        .expect("Welcome bundle should be available");
    source_session
        .handle_welcome(&welcome, &fpf_keypair.verifying_key())
        .expect("Welcome bundle should be valid");
    assert_eq!(welcome.journalists.len(), 3);

    let ephemeral = server_session.handle_journalist_ephemeral_keys(&mut rng);
    assert_eq!(ephemeral.len(), 3);
    let views = source_session
        .verify_ephemeral_keys(&welcome.journalists, &ephemeral)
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

    let mut source_session = Source::from_passphrase(TEST_MNEMONIC).expect("valid test mnemonic");
    let welcome = server_session
        .handle_welcome()
        .expect("Welcome bundle should be available");
    source_session
        .handle_welcome(&welcome, &fpf_keypair.verifying_key())
        .expect("Welcome bundle should be valid");

    // Get two different bundles for the same journalist
    let mut ephemeral = server_session.handle_journalist_ephemeral_keys(&mut rng);
    ephemeral.extend(server_session.handle_journalist_ephemeral_keys(&mut rng));
    assert_eq!(ephemeral.len(), 2);
    assert_eq!(ephemeral[0].vk.into_bytes(), ephemeral[1].vk.into_bytes());
    assert_ne!(
        ephemeral[0].ephemeral.0.as_bytes(),
        ephemeral[1].ephemeral.0.as_bytes()
    );

    assert!(
        source_session
            .verify_ephemeral_keys(&welcome.journalists, &ephemeral)
            .is_err()
    );
}

/// Step 6: Source submits a message
#[test]
fn protocol_step_6_source_submits_message() {
    let mut rng = get_rng();

    // Setup: Complete steps 1-5 (reuse from previous test)
    let mut server_session = Server::new();

    // Setup newsroom
    let newsroom_setup_request = server_session
        .create_newsroom_setup_request(&mut rng)
        .expect("Can create newsroom setup request");

    let newsroom_verifying_key = newsroom_setup_request.newsroom_verifying_key;

    let fpf_keypair = FPFKeyPair::new(&mut rng).expect("FPF key generation failed");
    let newsroom_setup_response = newsroom_setup_request
        .sign(&fpf_keypair)
        .expect("Can sign newsroom setup request");

    server_session.set_fpf_signature(newsroom_setup_response.sig);

    // Setup journalist: TODO keybundles somewhere else...
    let mut journalist = Journalist::new(&mut rng, 10);
    // let mut journalist_session = JournalistClient::new(
    //     journalist,
    //     newsroom_verifying_key,
    //     newsroom_setup_response.sig,
    // );
    let journalist_setup_request = journalist
        .create_setup_request()
        .expect("Can create journalist setup request");

    server_session
        .setup_journalist(journalist_setup_request)
        .expect("Can setup journalist");

    // Store the newsroom verifying key in the journalist session
    journalist.set_newsroom_verifying_key(newsroom_verifying_key);

    // Journalist provides ephemeral keys
    let ephemeral_key_request = journalist.create_ephemeral_key_request();

    server_session
        .handle_ephemeral_key_request(ephemeral_key_request)
        .expect("Can handle ephemeral key request");

    // Source setup
    // let source = Source::from_passphrase(&[1u8; 32]);
    let mut source = Source::new(&mut rng);

    // Source fetches keys (Step 5)
    let welcome = server_session
        .handle_welcome()
        .expect("Welcome bundle should be available");
    source
        .handle_welcome(&welcome, &fpf_keypair.verifying_key())
        .expect("Welcome bundle should be valid");

    let ephemeral = server_session.handle_journalist_ephemeral_keys(&mut rng);
    let journalist_publics = source
        .verify_ephemeral_keys(&welcome.journalists, &ephemeral)
        .expect("Journalist ephemeral keys should be valid");
    assert_eq!(journalist_publics.len(), 1);

    // Step 6: Source submits a message
    let message_content = b"Hello, this is a test message!";
    let message = source
        .submit_message(&mut rng, message_content, &source, &journalist_publics[0])
        .expect("Can submit message");

    // Submit the message to the server
    let message_id = server_session
        .handle_message_submit(message.clone(), &mut rng)
        .expect("Server accepts message below capacity");

    // Verify that the message was stored
    assert!(server_session.has_message(&message_id));
}

/// Step 7: Privacy-preserving message ID fetch
#[test]
fn protocol_step_7_message_id_fetch() {
    let mut rng = get_rng();

    // Setup: Complete steps 1-6 (reuse from previous test)
    let mut server_session = Server::new();

    // Setup newsroom
    let newsroom_setup_request = server_session
        .create_newsroom_setup_request(&mut rng)
        .expect("Can create newsroom setup request");

    let newsroom_verifying_key = newsroom_setup_request.newsroom_verifying_key;

    let fpf_keypair = FPFKeyPair::new(&mut rng).expect("FPF key generation failed");
    let newsroom_setup_response = newsroom_setup_request
        .sign(&fpf_keypair)
        .expect("Can sign newsroom setup request");

    server_session.set_fpf_signature(newsroom_setup_response.sig);

    // Setup journalist : TODO keybundles
    let mut journalist = Journalist::new(&mut rng, 10);
    // let mut journalist_session = JournalistClient::new(
    //     journalist,
    //     newsroom_verifying_key,
    //     newsroom_setup_response.sig,
    // );
    let journalist_setup_request = journalist
        .create_setup_request()
        .expect("Can create journalist setup request");

    server_session
        .setup_journalist(journalist_setup_request)
        .expect("Can setup journalist");

    // Store the newsroom verifying key in the journalist session
    journalist.set_newsroom_verifying_key(newsroom_verifying_key);

    // Journalist provides ephemeral keys
    let ephemeral_key_request = journalist.create_ephemeral_key_request();

    server_session
        .handle_ephemeral_key_request(ephemeral_key_request)
        .expect("Can handle ephemeral key request");

    // Source setup
    let mut source = Source::from_passphrase(TEST_MNEMONIC).expect("valid test mnemonic");

    // Source fetches keys (Step 5)
    let welcome = server_session
        .handle_welcome()
        .expect("Welcome bundle should be available");
    source
        .handle_welcome(&welcome, &fpf_keypair.verifying_key())
        .expect("Welcome bundle should be valid");

    let ephemeral = server_session.handle_journalist_ephemeral_keys(&mut rng);
    let journalist_publics = source
        .verify_ephemeral_keys(&welcome.journalists, &ephemeral)
        .expect("Journalist ephemeral keys should be valid");
    assert_eq!(journalist_publics.len(), 1);

    // Submit a message (Step 6)
    let message_content = b"Hello, this is a test message!";
    let message = source
        .submit_message(&mut rng, message_content, &source, &journalist_publics[0])
        .expect("Can submit message");

    let message_id = server_session
        .handle_message_submit(message.clone(), &mut rng)
        .expect("Server accepts message below capacity");

    // Step 7: Test message ID fetch from journalist perspective
    let journalist_fetch_request = journalist.fetch_message_ids(&mut rng);
    let journalist_fetch_response =
        server_session.handle_request_challenges(journalist_fetch_request, &mut rng);

    // Verify response structure
    assert_eq!(journalist_fetch_response.count, MAX_MESSAGES);
    assert_eq!(journalist_fetch_response.messages.len(), MAX_MESSAGES);

    // Process the response to extract message IDs
    let journalist_message_ids = journalist
        .solve_fetch_challenges(&journalist_fetch_response.messages)
        .expect("Can process message ID response");

    // Verify that the journalist can also find the message ID
    assert!(
        journalist_message_ids.contains(&message_id),
        "Journalist should find the message ID"
    );

    // Verify privacy properties: response size is always the same
    let empty_fetch_request = source.fetch_message_ids(&mut rng);
    let empty_fetch_response =
        server_session.handle_request_challenges(empty_fetch_request, &mut rng);
    assert_eq!(empty_fetch_response.count, MAX_MESSAGES);
    assert_eq!(empty_fetch_response.messages.len(), MAX_MESSAGES);
}

/// Step 6: The server rejects submissions once it stores `MAX_MESSAGES` messages
#[test]
fn protocol_step_6_reject_submission_at_max_messages() {
    let mut rng = get_rng();

    let mut server_session = Server::new();

    let newsroom_setup_request = server_session
        .create_newsroom_setup_request(&mut rng)
        .expect("Can create newsroom setup request");
    let newsroom_verifying_key = newsroom_setup_request.newsroom_verifying_key;

    let fpf_keypair = FPFKeyPair::new(&mut rng).expect("FPF key generation failed");
    let newsroom_setup_response = newsroom_setup_request
        .sign(&fpf_keypair)
        .expect("Can sign newsroom setup request");
    server_session.set_fpf_signature(newsroom_setup_response.sig);

    let mut journalist = Journalist::new(&mut rng, DEFAULT_NUM_EPHEMERAL_KEYBUNDLES_JOURNALIST);
    let journalist_setup_request = journalist
        .create_setup_request()
        .expect("Can create journalist setup request");
    server_session
        .setup_journalist(journalist_setup_request)
        .expect("Can setup journalist");
    journalist.set_newsroom_verifying_key(newsroom_verifying_key);

    let ephemeral_key_request = journalist.create_ephemeral_key_request();
    server_session
        .handle_ephemeral_key_request(ephemeral_key_request)
        .expect("Can handle ephemeral key request");

    let mut source = Source::new(&mut rng);
    let welcome = server_session
        .handle_welcome()
        .expect("Welcome bundle should be available");
    source
        .handle_welcome(&welcome, &fpf_keypair.verifying_key())
        .expect("Welcome bundle should be valid");
    let ephemeral = server_session.handle_journalist_ephemeral_keys(&mut rng);
    let journalist_publics = source
        .verify_ephemeral_keys(&welcome.journalists, &ephemeral)
        .expect("Journalist ephemeral keys should be valid");

    let message = source
        .submit_message(&mut rng, b"Hello!", &source, &journalist_publics[0])
        .expect("Can submit message");

    // Fill the server up to capacity. The server stores each submission under
    // a fresh ID, so resubmitting the same envelope is enough here.
    let mut message_ids = Vec::with_capacity(MAX_MESSAGES);
    for _ in 0..MAX_MESSAGES {
        let message_id = server_session
            .handle_message_submit(message.clone(), &mut rng)
            .expect("Server accepts message below capacity");
        message_ids.push(message_id);
    }

    // The next submission is rejected.
    assert!(
        server_session
            .handle_message_submit(message.clone(), &mut rng)
            .is_err(),
        "Server should reject a submission once it stores MAX_MESSAGES messages"
    );

    // All accepted messages are still stored.
    assert!(message_ids.iter().all(|id| server_session.has_message(id)));

    // The fetch response still has exactly MAX_MESSAGES challenges, and the
    // journalist can recover every stored message ID.
    let fetch_request = journalist.fetch_message_ids(&mut rng);
    let fetch_response = server_session.handle_request_challenges(fetch_request, &mut rng);
    assert_eq!(fetch_response.count, MAX_MESSAGES);
    assert_eq!(fetch_response.messages.len(), MAX_MESSAGES);

    let recovered = journalist
        .solve_fetch_challenges(&fetch_response.messages)
        .expect("Can process message ID response");
    assert_eq!(recovered.len(), MAX_MESSAGES);
    assert!(message_ids.iter().all(|id| recovered.contains(id)));
}
