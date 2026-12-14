use rand::Rng;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};

use securedrop_demo_server::Server;
use securedrop_protocol_minimal::api::{JournalistApi, ServerContract};
use securedrop_protocol_minimal::keys::{FPFKeyPair, NewsroomKeyPair, fpf};
use securedrop_protocol_minimal::sign::{FpfOnNewsroom, Signature};
use securedrop_protocol_minimal::wire::enrollment;
use securedrop_protocol_minimal::wire::setup::{
    JournalistEphemeralKeyRequest, JournalistSetupRequest, NewsroomSetupRequest,
    SignedJournalistEnrollmentBundle,
};

use securedrop_protocol_minimal::{DHPublicKey, Enrollable};
use securedrop_protocol_minimal::{Enrollment, VerifyingKey};
use securedrop_protocol_minimal::{Journalist, Source, UserPublic, UserSecret};

// Toy implementation purposes
pub(crate) fn get_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    #[allow(clippy::disallowed_methods)]
    getrandom::fill(&mut seed).expect("OS random source failed");
    ChaCha20Rng::from_seed(seed)
}

// Set up server with new keypair and sign with simulated fpf key.
pub(crate) fn setup_server(mut rng: ChaCha20Rng, fpf_keys: &FPFKeyPair) -> Server {
    // Would happen offline
    let newsroom_keypair = NewsroomKeyPair::new(&mut rng).expect("Can create newsroom keypair");

    let newsroom_setup = NewsroomSetupRequest {
        newsroom_verifying_key: newsroom_keypair.verifying_key(),
    };

    // Store the newsroom verifying key for verification
    let newsroom_vk = &newsroom_setup.newsroom_verifying_key.clone();

    // Simulate FPF signing (in real implementation, this would be done by FPF)
    let setup_response = newsroom_setup
        .sign(&fpf_keys)
        .expect("Signing should not fail");

    assert!(
        fpf_keys
            .verifying_key()
            .verify(&newsroom_vk.clone().into_bytes(), &setup_response.sig)
            .is_ok()
    );

    let rand_seed = rng.next_u64();
    let server_session =
        Server::with_newsroom_keys(newsroom_keypair, Some(setup_response.sig), rand_seed);

    server_session
}

pub fn untrusted_enrollment(enrollment: Enrollment) -> SignedJournalistEnrollmentBundle {
    let not_your_real_key = NewsroomKeyPair::from_bytes([0u8; 32]);

    SignedJournalistEnrollmentBundle {
        enrollment: enrollment.clone(),
        sig: not_your_real_key.sign(&enrollment.verification_key.into_bytes()),
    }
}
