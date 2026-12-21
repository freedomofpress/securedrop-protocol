//! Tests for the setup steps of the protocol.
//! These correspond to steps 1-4 of the spec.
mod common;
use common::utils;

use rand::CryptoRng;
use rand_core::RngCore;
use securedrop_demo_server::Server;

use securedrop_protocol_minimal::api::{JournalistApi, ServerContract};
use securedrop_protocol_minimal::keys::{FPFKeyPair, NewsroomKeyPair, fpf};
use securedrop_protocol_minimal::sign::{FpfOnNewsroom, Signature};
use securedrop_protocol_minimal::wire::enrollment;
use securedrop_protocol_minimal::wire::setup::{
    JournalistEphemeralKeyRequest, JournalistSetupRequest,
};

use securedrop_protocol_minimal::VerifyingKey;
use securedrop_protocol_minimal::{DHPublicKey, Enrollable};
use securedrop_protocol_minimal::{Journalist, Source, UserPublic, UserSecret};

use crate::common::mocks::mock_app;
use crate::common::untrusted_enrollment;

fn setup_fpf_key<R: CryptoRng + RngCore>(mut rng: R) -> FPFKeyPair {
    FPFKeyPair::new(&mut rng).expect("FPF key generation failed")
}

/// Step 1: Generate FPF keys
#[test]
fn protocol_step_1_generate_fpf_keys() {
    let mut rng = utils::get_rng();
    let fpf_keys = FPFKeyPair::new(&mut rng).expect("FPF key generation failed");

    let message = b"test message";
    let signature = fpf_keys.sign::<FpfOnNewsroom>(message);
    assert!(fpf_keys.verifying_key().verify(message, &signature).is_ok());
}

/// Step 2: Newsroom setup
#[test]
fn protocol_step_2_generate_newsroom_keys() {
    let mut rng = utils::get_rng();

    // Setup: FPF generates their keys (from previous step)
    let fpf_keys = FPFKeyPair::new(&mut rng).expect("FPF key generation failed");

    // simulated setup that includes signing of nr key
    let server_with_keys = utils::setup_server(rng, &fpf_keys);

    let newsroom_pk_bytes = server_with_keys
        .newsroom_verifying_key()
        .expect("has key")
        .into_bytes();
    let signature = server_with_keys.fpf_signature().unwrap();

    assert!(
        fpf_keys
            .verifying_key()
            .verify(&newsroom_pk_bytes, &signature)
            .is_ok()
    );
}

/// Step 3.1: Journalist enrollment
#[test]
fn protocol_step_3_1_journalist_enrollment() {
    let mut rng = utils::get_rng();

    // Setup: FPF generates their keys (from step 1)
    let fpf_keys = FPFKeyPair::new(&mut rng).expect("FPF key generation failed");

    // set up mock server with new key signed by fpf key
    let mut server_session = utils::setup_server(rng, &fpf_keys);

    let newsroom_vk = server_session
        .newsroom_verifying_key()
        .expect("Has NR key after setup");

    // new journalist
    let mut journalist = Journalist::new(&mut utils::get_rng(), 10);

    let mut client_app = mock_app(newsroom_vk, &mut server_session);

    // Journalist: Create journalist session and generate setup request
    #[cfg(feature = "testing")]
    {
        let signed = client_app
            .request_newsroom_signing_test_only(&journalist)
            .unwrap();

        assert!(client_app.enroll(signed).is_ok());
        // Step 3.2: Journalist generates ephemeral keys and signs them
        assert!(client_app.upload_short_lived_keys(&journalist).is_ok());
    }

    // Extract enrollment bundle for verification before moving the request
    let enrollment = client_app.request_keys().expect("can fetch enrolled users");

    assert_eq!(
        enrollment.newsroom_verifying_key.into_bytes(),
        newsroom_vk.into_bytes()
    );
    assert!(
        fpf_keys
            .verifying_key()
            .verify(
                &enrollment.newsroom_verifying_key.into_bytes(),
                &enrollment.fpf_sig
            )
            .is_ok()
    );

    assert!(
        client_app
            .verify_long_term(enrollment.journalists.clone(), &newsroom_vk)
            .is_ok()
    );

    // Journalist check signature over long-term key after enrolled
    let j = enrollment
        .journalists
        .iter()
        .find(|i| i.vk.into_bytes() == journalist.signing_key().into_bytes())
        .expect("Journalist is enrolled");
    assert!(
        newsroom_vk
            .verify(&j.vk.into_bytes(), &j.nr_signature)
            .is_ok()
    );

    // Test that wrong bundle bytes fail verification.
    let wrong_bundle_bytes = [0u8; 96];
    assert!(
        newsroom_vk
            .verify(&wrong_bundle_bytes, &j.nr_signature)
            .is_err()
    );

    // Journalist: Verify the journalist self-signature on pubkey enrollment bundle (using application)
    let short_lived = client_app
        .request_message_keys()
        .expect("can get short-lived key bundles");
    assert!(
        client_app
            .verify_ephemeral(&enrollment.journalists, &short_lived)
            .is_ok()
    );

    // Journalist: Verify the journalist self-signature on pubkey enrollment bundle (with &journalist)
    let s = short_lived
        .iter()
        .find(|x| x.vk.into_bytes() == journalist.signing_key().into_bytes())
        .expect("Journalist should be enrolled under their signing key");
    assert!(
        journalist
            .signing_key()
            .verify(&s.ephemeral.0.as_bytes(), &s.ephemeral.1)
            .is_ok()
    );

    // Test that wrong journalist signature bytes fail self-sig verification.
    assert!(s.vk.verify(&wrong_bundle_bytes, &s.ephemeral.1).is_err());
}

/// Step 3.2: Journalist ephemeral key replenishment
#[test]
fn protocol_step_3_2_journalist_ephemeral_keys() {
    let mut rng = utils::get_rng();

    // Setup: FPF generates their keys (from step 1)
    let fpf_keys = FPFKeyPair::new(&mut rng).expect("FPF key generation failed");

    // set up mock server with new key signed by fpf key
    let mut server_session = utils::setup_server(rng, &fpf_keys);
    let newsroom_vk = server_session
        .newsroom_verifying_key()
        .expect("has key after setup");

    // new journalist
    let mut journalist = Journalist::new(&mut utils::get_rng(), 10);
    let mut client_app = mock_app(newsroom_vk, &mut server_session);

    // Journalist: Create journalist session and generate setup request
    #[cfg(feature = "testing")]
    {
        let signed = client_app
            .request_newsroom_signing_test_only(&journalist)
            .unwrap();

        assert!(client_app.enroll(signed).is_ok());
        // Step 3.2: Journalist generates ephemeral keys and signs them
        assert!(client_app.upload_short_lived_keys(&journalist).is_ok());

        // Non-enrolled journalist can keygen but cannot enroll
        let unknown_journalist = Journalist::new(&mut utils::get_rng(), 5);
        let unknown_journalist_enrollment =
            untrusted_enrollment(unknown_journalist.make_enrollment_bundle());

        assert!(client_app.enroll(unknown_journalist_enrollment).is_err());

        assert!(
            client_app
                .upload_short_lived_keys(&unknown_journalist)
                .is_err()
        );
    }

    #[cfg(not(feature = "testing"))]
    {
        let bad_signed = untrusted_enrollment(journalist.make_enrollment_bundle());
        assert!(client_app.enroll(bad_signed).is_err());

        // todo: correct case, get nr key and manually sign
    }

    // Non-enrolled Verifying Key cannot enroll short-lived keys with valid signature from another user
    let unknown_journalist_request = JournalistEphemeralKeyRequest {
        verifying_key: VerifyingKey::from_bytes(utils::get_rng().get_seed()),
        bundles: journalist.signed_keybundles(),
    };

    assert!(
        server_session
            .upload_journalist_ephemeral_keys(unknown_journalist_request)
            .is_err()
    );
}

/// Step 4: Source setup - derive keys from passphrase
#[test]
fn protocol_step_4_source_setup() {
    let mut rng = utils::get_rng();

    // Initialize source session with new passphrase (Protocol Step 4)
    let source = Source::new(&mut rng);
    assert_eq!(source.num_bundles(), 1);

    let source_public = source.public();
    let pass = source.passphrase();
    let source2 = Source::from_passphrase(pass).expect("generated mnemonic is valid");
    assert_ne!(
        source_public.fetch_pk().into_bytes(),
        [0u8; DHPublicKey::LEN]
    );
    assert_ne!(
        source_public.message_auth_pk().as_bytes(),
        &[0u8; DHPublicKey::LEN]
    );
    assert_eq!(pass, source2.passphrase());
    assert_eq!(
        source_public.fetch_pk().into_bytes(),
        source2.public().fetch_pk().into_bytes()
    );
}
